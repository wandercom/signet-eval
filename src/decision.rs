//! One-shot decision client. Only the wrapper interprets stdout.
use serde::Deserialize;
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
    let line = evaluate(host, file).unwrap_or_else(String::from);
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

#[derive(Deserialize)]
struct Call {
    hook_event_name: String,
    tool_name: String,
    tool_input: Box<RawValue>,
    #[serde(flatten)]
    metadata: serde_json::Map<String, Value>,
}

fn evaluate(host: String, file: Option<PathBuf>) -> Result<String> {
    let file = file
        .or_else(|| env::var_os("SIGNET_DECISION_SETTINGS").map(PathBuf::from))
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".signet/decision.json")))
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
    let mut bytes = Vec::new();
    io::stdin()
        .take((2 * LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| INPUT)?;
    if bytes.len() > 2 * LIMIT {
        return Err(INPUT);
    }
    let call: Call = serde_json::from_slice(&bytes).map_err(|_| INPUT)?;
    if call.hook_event_name != "PreToolUse"
        || call.tool_name.is_empty()
        || !call.tool_input.get().starts_with('{')
    {
        return Err(INPUT);
    }
    let action = match (host.as_str(), call.tool_name.as_str()) {
        (_, "Bash") => "shell",
        ("claude", "Edit" | "Write" | "MultiEdit" | "NotebookEdit") | ("codex", "apply_patch") => {
            "edit"
        }
        _ => "unknown",
    };
    let meta = |key: &str| call.metadata.get(key).and_then(Value::as_str);
    let body = json!({
 "subject":{"type":"person","id":person},"action":{"name":action},
 "context":{"agent":{"program":host,"model":meta("model").unwrap_or("unknown"),"session_id":meta("session_id").unwrap_or("unknown")},
 "instruction_source":{"kind":kind,"ref":reference},"cwd":meta("cwd").unwrap_or(""),"call_id":meta("tool_use_id").unwrap_or("")}});
    // Serialize the raw object directly to preserve even large numeric literals.
    #[derive(serde::Serialize)]
    struct Request<'a> {
        #[serde(flatten)]
        fields: Value,
        resource: Resource<'a>,
    }
    #[derive(serde::Serialize)]
    struct Resource<'a> {
        r#type: &'static str,
        id: &'a str,
        properties: Properties<'a>,
    }
    #[derive(serde::Serialize)]
    struct Properties<'a> {
        input: &'a RawValue,
    }
    let resource = Resource {
        r#type: "tool",
        id: &call.tool_name,
        properties: Properties {
            input: &call.tool_input,
        },
    };

    let data = serde_json::to_vec(&Request {
        fields: body,
        resource,
    })
    .map_err(|_| INPUT)?;
    // Process exit cancels even a blocked connect. No per-read timeout resets.
    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .spawn(move || {
            let _ = tx.send(exchange(socket, path, data));
        })
        .map_err(|_| "service-unreachable")?;
    let answer = rx
        .recv_timeout(Duration::from_millis(ms))
        .map_err(|_| "service-timeout")??;
    if answer.decision {
        return Ok(yes.into());
    }
    let detail: String = answer.context["reason"]
        .as_str()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{2028}' | '\u{2029}'))
        .take(300)
        .collect();
    Ok(format!("decision-denied:{detail}"))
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
    write!(stream,"POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",data.len()).and_then(|_|stream.write_all(&data)).map_err(|_|BAD)?;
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
    String::from_utf8(buf.strip_suffix(b"\r\n")?.to_vec()).ok()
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
        let (name, value) = header.split_once(':')?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return None;
        }
        let value = value.trim_matches([' ', '\t']);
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
            let digits = size.split(';').next()?;
            if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            let n = usize::from_str_radix(digits, 16).ok()?;
            if n == 0 {
                while !line(&mut reader, &mut budget)?.is_empty() {}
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
