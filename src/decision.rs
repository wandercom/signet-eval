//! One-shot decision client. Only the wrapper interprets stdout.
use serde::{Deserialize, Serialize};
use serde_json::{json, value::RawValue, Value};
use std::{
    env, fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    path::PathBuf,
    sync::mpsc,
    thread,
    time::Duration,
};

const LIMIT: usize = 1 << 20;
const BAD: &str = "service-bad-answer";
const SETTINGS: &str = "settings-unreadable";
const INPUT: &str = "input-unreadable";
type Result<T> = std::result::Result<T, &'static str>;

pub fn run(host: String, file: Option<PathBuf>) -> i32 {
    let (result, detail) = evaluate(&host, file).unwrap_or_else(|code| (code, String::new()));
    // One TSV record. Detail is control-free, so it cannot inject fields or records.
    let line = format!("signet-decision-v1\t{result}\t{detail}\tend");
    if writeln!(io::stdout().lock(), "{line}").is_ok() {
        0
    } else {
        1
    }
}

fn field<'a>(v: &'a Value, key: &str, default: &'a str) -> Result<&'a str> {
    v.get(key)
        .map_or(Ok(default), |x| x.as_str().ok_or(SETTINGS))
}
fn override_value(name: &str, default: &str) -> String {
    env::var(name)
        .ok()
        .filter(|x| !x.is_empty())
        .unwrap_or_else(|| default.into())
}

struct Settings {
    socket: String,
    path: String,
    timeout: Duration,
    person: String,
    kind: String,
    reference: String,
    yes: &'static str,
}

fn load_settings(host: &str, file: Option<PathBuf>) -> Result<Settings> {
    let file = file
        .or_else(|| env::var_os("SIGNET_DECISION_SETTINGS").map(PathBuf::from))
        .or_else(|| {
            env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|h| h.is_absolute())
                .map(|h| h.join(".signet/decision.json"))
        })
        .ok_or(SETTINGS)?;
    let config: Value =
        serde_json::from_slice(&fs::read(file).map_err(|_| SETTINGS)?).map_err(|_| SETTINGS)?;
    if !config.is_object()
        || ["service", "instruction_source", "claude"]
            .iter()
            .any(|k| config.get(k).is_some_and(|v| !v.is_object()))
    {
        return Err(SETTINGS);
    }
    let service = &config["service"];
    let socket = field(service, "socket", "")?.to_owned();
    let path = field(service, "path", "/access/v1/evaluation")?.to_owned();
    let ms = service
        .get("timeout_ms")
        .map_or(Ok(3000), |v| v.as_u64().filter(|n| *n > 0).ok_or(SETTINGS))?;
    let yes = match field(&config["claude"], "on_yes", "allow")? {
        "allow" if host == "claude" => "yes-allow",
        "allow" | "prompt" => "yes",
        _ => return Err(SETTINGS),
    };
    let source = &config["instruction_source"];
    let person = override_value(
        "SIGNET_DECISION_PERSON",
        field(&config, "person", "unknown")?,
    );
    let kind = override_value(
        "SIGNET_DECISION_SOURCE_KIND",
        field(source, "kind", "unknown")?,
    );
    let reference = override_value("SIGNET_DECISION_SOURCE_REF", field(source, "ref", "")?);
    if !path.starts_with('/')
        || !path.bytes().all(|b| b.is_ascii_graphic() && b != b'#')
        || socket.contains('\0')
    {
        return Err(SETTINGS);
    }
    if socket.is_empty() {
        return Err("no-service-address");
    }
    if !PathBuf::from(&socket).is_absolute() {
        return Err(SETTINGS);
    }
    Ok(Settings {
        socket,
        path,
        timeout: Duration::from_millis(ms),
        person,
        kind,
        reference,
        yes,
    })
}

#[derive(Deserialize)]
struct Call {
    hook_event_name: String,
    tool_name: String,
    tool_input: Box<RawValue>,
    #[serde(default)]
    model: Value,
    #[serde(default)]
    session_id: Value,
    #[serde(default)]
    cwd: Value,
    #[serde(default)]
    tool_use_id: Value,
}

fn read_call() -> Result<Call> {
    let mut bytes = Vec::new();
    io::stdin()
        .take((2 * LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| INPUT)?;
    if bytes.len() > 2 * LIMIT || bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(INPUT);
    }
    let call: Call = serde_json::from_slice(&bytes).map_err(|_| INPUT)?;
    if call.hook_event_name != "PreToolUse"
        || call.tool_name.is_empty()
        || !call.tool_input.get().starts_with('{')
    {
        return Err(INPUT);
    }
    Ok(call)
}

fn action(host: &str, tool: &str) -> &'static str {
    match (host, tool) {
        (_, "Bash") => "shell",
        ("claude", "Edit" | "Write" | "MultiEdit" | "NotebookEdit") | ("codex", "apply_patch") => {
            "edit"
        }
        _ => "unknown",
    }
}

#[derive(Serialize)]
struct Request<'a> {
    subject: Value,
    action: Value,
    resource: Resource<'a>,
    context: Value,
}

#[derive(Serialize)]
struct Resource<'a> {
    r#type: &'static str,
    id: &'a str,
    properties: Properties<'a>,
}

#[derive(Serialize)]
struct Properties<'a> {
    // Serialize directly to preserve even large numeric literals.
    input: &'a RawValue,
}

fn request<'a>(host: &str, settings: &Settings, call: &'a Call) -> Request<'a> {
    Request {
        subject: json!({"type": "person", "id": settings.person}),
        action: json!({"name": action(host, &call.tool_name)}),
        resource: Resource {
            r#type: "tool",
            id: &call.tool_name,
            properties: Properties {
                input: &call.tool_input,
            },
        },
        context: json!({
            "agent": {
                "program": host,
                "model": call.model.as_str().unwrap_or("unknown"),
                "session_id": call.session_id.as_str().unwrap_or("unknown")
            },
            "instruction_source": {
                "kind": settings.kind,
                "ref": settings.reference
            },
            "cwd": call.cwd.as_str().unwrap_or(""),
            "call_id": call.tool_use_id.as_str().unwrap_or("")
        }),
    }
}

fn evaluate(host: &str, file: Option<PathBuf>) -> Result<(&'static str, String)> {
    let settings = load_settings(host, file)?;
    let call = read_call()?;
    let data = serde_json::to_vec(&request(host, &settings, &call)).map_err(|_| INPUT)?;
    let answer = ask(settings.socket, settings.path, data, settings.timeout)?;
    Ok(outcome(answer, settings.yes))
}

fn ask(socket: String, path: String, data: Vec<u8>, timeout: Duration) -> Result<Answer> {
    // Process exit cancels even a blocked connect. No per-read timeout resets.
    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .spawn(move || {
            let _ = tx.send(exchange(socket, path, data));
        })
        .map_err(|_| "service-unreachable")?;
    rx.recv_timeout(timeout).map_err(|_| "service-timeout")?
}

fn outcome(answer: Answer, yes: &'static str) -> (&'static str, String) {
    if answer.decision {
        return (yes, String::new());
    }
    let detail: String = answer.context["reason"]
        .as_str()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{2028}' | '\u{2029}'))
        .take(300)
        .collect();
    ("decision-denied", detail)
}

// A derived struct rejects duplicate decision fields. Deserialize through
// a map-only entry point below (serde structs also accept arrays).
#[derive(Deserialize)]
struct Answer {
    decision: bool,
    #[serde(default)]
    context: Value,
}

fn exchange(socket: String, path: String, data: Vec<u8>) -> Result<Answer> {
    let mut stream = UnixStream::connect(socket).map_err(|_| "service-unreachable")?;
    write!(
        stream,
        "POST {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        data.len()
    )
    .map_err(|_| BAD)?;
    stream.write_all(&data).map_err(|_| BAD)?;
    let body = response(BufReader::new(stream)).ok_or(BAD)?;
    if body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(BAD);
    }
    serde_json::from_slice(&body).map_err(|_| BAD)
}

fn line(reader: &mut impl BufRead, budget: &mut usize) -> Option<String> {
    let mut buf = Vec::new();
    reader
        .take(*budget as u64)
        .read_until(b'\n', &mut buf)
        .ok()?;
    *budget -= buf.len();
    let content = buf.strip_suffix(b"\r\n")?;
    if content.iter().any(|&b| b.is_ascii_control() && b != b'\t') {
        return None;
    }
    String::from_utf8(content.to_vec()).ok()
}
fn parse_header(header: &str) -> Option<(&str, &str)> {
    let (name, value) = header.split_once(':')?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    {
        return None;
    }
    let value = value.trim_matches([' ', '\t']);
    Some((name, value))
}

fn response(mut reader: impl BufRead) -> Option<Vec<u8>> {
    let mut budget = 65536;
    let status = line(&mut reader, &mut budget)?;
    if !status.starts_with("HTTP/1.1 200 ") && !status.starts_with("HTTP/1.0 200 ") {
        return None;
    }
    let mut length = None;
    let mut chunked = false;
    loop {
        let header = line(&mut reader, &mut budget)?;
        if header.is_empty() {
            break;
        }
        let (name, value) = parse_header(&header)?;
        match name.to_ascii_lowercase().as_str() {
            "content-length" if length.is_none() && value.bytes().all(|b| b.is_ascii_digit()) => {
                length = Some(value.parse::<usize>().ok()?)
            }
            "transfer-encoding" if !chunked && value.eq_ignore_ascii_case("chunked") => {
                chunked = true
            }
            "content-length" | "transfer-encoding" => return None,
            _ => {}
        }
    }
    let mut body = Vec::new();
    match (chunked, length) {
        (true, Some(_)) => return None,
        (false, Some(n)) if n <= LIMIT => {
            body.resize(n, 0);
            reader.read_exact(&mut body).ok()?;
        }
        (false, Some(_)) => return None,
        (false, None) => {
            reader
                .take((LIMIT + 1) as u64)
                .read_to_end(&mut body)
                .ok()?;
            if body.len() > LIMIT {
                return None;
            }
        }
        (true, None) => loop {
            let size = line(&mut reader, &mut budget)?;
            let digits = size.as_str();
            if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            let n = usize::from_str_radix(digits, 16).ok()?;
            if n == 0 {
                loop {
                    let trailer = line(&mut reader, &mut budget)?;
                    if trailer.is_empty() {
                        break;
                    }
                    let (name, _) = parse_header(&trailer)?;
                    if name.eq_ignore_ascii_case("content-length")
                        || name.eq_ignore_ascii_case("transfer-encoding")
                    {
                        return None;
                    }
                }
                break;
            }
            let start = body.len();
            if n > LIMIT - start {
                return None;
            }
            body.resize(start + n, 0);
            reader.read_exact(&mut body[start..]).ok()?;
            if !line(&mut reader, &mut budget)?.is_empty() {
                return None;
            }
        },
    }
    Some(body)
}
