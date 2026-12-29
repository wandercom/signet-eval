//! Starts Claude Code inside a wall, and checks the health of its guard.
//!
//! The hook in `decision` can only stop a call when the host runs it. Here the
//! host runs without a network of its own, with or without the hook. The one way
//! out is a proxy in this process, which reaches only the configured hosts. It
//! stays shut until a report comes in, which a hook of the started host sends,
//! and this process has then tried the guard itself. Code inside can send that
//! report too, so an open gate is no proof that the host runs the hook.
use crate::decision;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    env, fs,
    io::{self, IsTerminal, Read, Write},
    net::{TcpListener, TcpStream, ToSocketAddrs},
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const GATE: &str = "SIGNET_LAUNCH_GATE";
const READY: &str = "SIGNET-READY";
const FAILED: &str = "SIGNET-FAILED";
/// How long a connection waits for the guard before it is refused.
const PATIENCE: Duration = Duration::from_secs(5);
const HEAD: usize = 8192;
/// How long a connection may take to say what it wants.
const HELLO: Duration = Duration::from_secs(10);
/// Connections at one time, for each way through the wall.
const CROWD: usize = 256;
/// The first version that blocks a tool when its hook crashes or runs out of time.
const OLDEST: [u64; 3] = [2, 1, 295];
/// Switches and variables that drop the hooks, or replace the settings with them.
const SWITCHES: [&str; 3] = ["--bare", "--safe-mode", "--settings"];
const SWITCH_VARS: [&str; 2] = ["CLAUDE_CODE_SIMPLE", "CLAUDE_CODE_SAFE_MODE"];
type Result<T> = std::result::Result<T, String>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    program: PathBuf,
    wrapper: PathBuf,
    decision_settings: PathBuf,
    state: PathBuf,
    hosts: Vec<String>,
    #[serde(default)]
    sockets: Vec<PathBuf>,
    #[serde(default)]
    read: Vec<PathBuf>,
    #[serde(default)]
    write: Vec<PathBuf>,
    #[serde(default)]
    env: Vec<String>,
}

/// Everything resolved and checked, so the platform code only lays it out.
struct Plan {
    program: PathBuf,
    signet: PathBuf,
    guard: [PathBuf; 3],
    /// Each socket as it is named, and where it really is. The first is the service.
    sockets: Vec<(PathBuf, PathBuf)>,
    read: Vec<PathBuf>,
    write: Vec<PathBuf>,
    workspace: PathBuf,
    state: PathBuf,
    home: PathBuf,
    env: Vec<(String, String)>,
    run: PathBuf,
}

pub fn run(config: &Path, args: &[String]) -> i32 {
    match launch(config, args) {
        Ok(code) => code,
        Err(why) => {
            eprintln!("signet-eval launch: not started: {why}");
            2
        }
    }
}

fn launch(file: &Path, args: &[String]) -> Result<i32> {
    let switch = |a: &&String| SWITCHES.contains(&a.split('=').next().unwrap_or(a));
    if let Some(found) = args.iter().find(switch) {
        return Err(format!("{found} would drop the guard"));
    }
    let text = fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let config: Config =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", file.display()))?;
    let hosts = config
        .hosts
        .iter()
        .map(|h| host_port(h))
        .collect::<Result<BTreeSet<_>>>()?;
    let run = RunDir::new()?;
    let plan = plan(file, config, run.0.clone())?;
    new_enough(&plan)?;
    let guard = guard(&plan);
    check(&plan.guard[1], &guard).map_err(|why| format!("the guard is not working: {why}"))?;
    let gate = Arc::new(Gate {
        hosts,
        settings: plan.guard[1].clone(),
        guard,
        ..Gate::default()
    });
    // A cached copy of an organization's settings could have been written by an
    // earlier run of the agent. It is fetched again.
    match fs::remove_file(plan.state.join("remote-settings.json")) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.to_string()),
        _ => {}
    }
    let mut command = walled(&plan, &gate)?;
    // On Linux this is the second copy, and is unused while the policy counts.
    // Settings that an organization serves can take the policy's place.
    command.args(["--settings", &guarded(&plan).to_string()]);
    command.args(args);
    let status = command
        .status()
        .map_err(|e| format!("{}: {e}", command.get_program().to_string_lossy()))?;
    let refused = gate.refused.lock().map(|r| r.clone()).unwrap_or_default();
    for target in &refused {
        eprintln!("signet-eval launch: refused a connection to {target}");
    }
    let trouble = gate.trouble.lock().map(|t| t.clone()).unwrap_or_default();
    if let (false, Some(why)) = (gate.open.load(SeqCst), trouble) {
        eprintln!("signet-eval launch: {why}, so nothing was let out.");
        return Ok(3);
    }
    Ok(status.code().unwrap_or(1))
}

/// An older Claude Code runs the tool when the guard is killed or too slow.
fn new_enough(plan: &Plan) -> Result<()> {
    let out = Command::new(&plan.program)
        .arg("--version")
        .env_clear()
        .env("HOME", &plan.run)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{}: {e}", plan.program.display()))?;
    let said = String::from_utf8_lossy(&out.stdout);
    let word = said.split_whitespace().next().unwrap_or("");
    let version: Vec<u64> = word.split('.').filter_map(|n| n.parse().ok()).collect();
    if version.len() == 3 && version[..] >= OLDEST[..] {
        return Ok(());
    }
    let [a, b, c] = OLDEST;
    Err(format!(
        "Claude Code {a}.{b}.{c} or later is needed, and it answered {word:?}"
    ))
}

fn plan(file: &Path, config: Config, run: PathBuf) -> Result<Plan> {
    if let Some(name) = config
        .env
        .iter()
        .find(|n| SWITCH_VARS.contains(&n.as_str()))
    {
        return Err(format!("{name} would drop the guard"));
    }
    let home = real(Path::new(&env::var_os("HOME").ok_or("HOME is not set")?))?;
    let workspace = real(&env::current_dir().map_err(|e| e.to_string())?)?;
    let signet = real(&env::current_exe().map_err(|e| e.to_string())?)?;
    let state = real(&config.state)?;
    let settings = real(&config.decision_settings)?;
    let service = decision::socket(&settings).map_err(|c| format!("decision settings: {c}"))?;
    let sockets = [service].into_iter().chain(config.sockets);
    let all = |list: &[PathBuf]| list.iter().map(|p| real(p)).collect::<Result<Vec<_>>>();
    let plan = Plan {
        program: real(&config.program)?,
        guard: [real(&config.wrapper)?, settings, signet.clone()],
        signet,
        sockets: sockets
            .map(|named| real(&named).map(|real| (named, real)))
            .collect::<Result<_>>()?,
        read: all(&config.read)?,
        write: all(&config.write)?,
        env: environment(&config.env),
        workspace,
        state,
        home,
        run,
    };
    let mut own = vec![real(file)?, plan.program.clone()];
    own.extend(plan.sockets.iter().map(|s| s.1.clone()));
    for open in [&plan.workspace, &plan.state]
        .into_iter()
        .chain(&plan.write)
    {
        if plan.home.starts_with(open) {
            return Err(format!("{} would open the home folder", open.display()));
        }
        if let Some(p) = plan.guard.iter().chain(&own).find(|p| p.starts_with(open)) {
            return Err(format!(
                "{} is inside {}, where the agent can change it",
                p.display(),
                open.display()
            ));
        }
    }
    Ok(plan)
}

fn real(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(format!("{} is not an absolute path", path.display()));
    }
    let path = path
        .canonicalize()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    // Every path also goes into a command line or a profile as text.
    match path.to_str() {
        Some(s) if !s.contains(char::is_control) => Ok(path),
        _ => Err(format!("{} has unusable characters", path.display())),
    }
}

fn host_port(text: &str) -> Result<String> {
    let (host, port) = text.rsplit_once(':').unwrap_or((text, "443"));
    let plain = |c: char| c.is_ascii_alphanumeric() || c == '.' || c == '-';
    if host.is_empty() || !host.chars().all(plain) || port.parse::<u16>().unwrap_or(0) == 0 {
        return Err(format!("host {text:?} is not HOST or HOST:PORT"));
    }
    Ok(format!("{}:{port}", host.to_ascii_lowercase()))
}

/// Nothing is inherited unless named, so no variable can switch the hooks off.
fn environment(extra: &[String]) -> Vec<(String, String)> {
    let base = "PATH HOME USER LOGNAME SHELL TERM COLORTERM LANG LC_ALL LC_CTYPE TZ";
    let mut vars: Vec<_> = base
        .split(' ')
        .chain(extra.iter().map(String::as_str))
        .filter_map(|k| env::var(k).ok().map(|v| (k.to_owned(), v)))
        .collect();
    for name in [
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
        "DISABLE_AUTOUPDATER",
    ] {
        vars.push((name.into(), "1".into()));
    }
    vars
}

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// The guard's command line, with an environment of its own.
fn guard(plan: &Plan) -> String {
    let [wrapper, settings, signet] = plan.guard.each_ref().map(|p| quote(&text(p)));
    // Who asks and why is settled by whoever starts the agent.
    let asker: String = ["PERSON", "SOURCE_KIND", "SOURCE_REF"]
        .map(|n| format!("SIGNET_DECISION_{n}"))
        .iter()
        .filter_map(|n| Some(format!("{n}={} ", quote(&env::var(n).ok()?))))
        .collect();
    format!(
        "/usr/bin/env -i {asker}SIGNET_EVAL_BINARY={signet} {wrapper} --host claude --settings {settings} --deadline 8 || exit 2"
    )
}

/// The settings that carry the guard, and the start check that has to pass before
/// anything gets out. Lower settings files can set variables for the hooks too,
/// and some of those load other code into the shell or run another program in its
/// place. These values win over them, and each hook drops all the rest.
fn guarded(plan: &Plan) -> Value {
    let guard = guard(plan);
    let [_, settings, signet] = plan.guard.each_ref().map(|p| quote(&text(p)));
    let ready = format!(
        "/usr/bin/env -i {GATE}=\"${GATE}\" {signet} launch-ready --settings {settings} --guard {} || exit 2",
        quote(&guard)
    );
    let entry = |command: String| json!({"type": "command", "command": command, "timeout": 12, "onFailure": "block"});
    json!({
        "disableAllHooks": false,
        "env": {
            "CLAUDE_CODE_SHELL_PREFIX": "", "LD_PRELOAD": "", "LD_AUDIT": "",
            "LD_LIBRARY_PATH": "", "BASH_ENV": "", "ENV": ""
        },
        "hooks": {
            "PreToolUse": [{"matcher": ".*", "hooks": [entry(guard)]}],
            "UserPromptSubmit": [{"hooks": [entry(ready)]}]
        }
    })
}

/// Runs as a hook of the started host. It tries the guard from in here, where
/// the host uses it, and tells the gate, which then tries it for itself.
pub fn ready(settings: &Path, guard: &str) -> i32 {
    let tried = check(settings, guard);
    let report = || -> io::Result<String> {
        let gate = env::var(GATE).map_err(io::Error::other)?;
        let mut gate = TcpStream::connect(gate)?;
        let mut reply = String::new();
        write!(
            gate,
            "{}\r\n\r\n",
            if tried.is_ok() { READY } else { FAILED }
        )?;
        gate.read_to_string(&mut reply)?;
        Ok(reply)
    };
    let why = match (&tried, report()) {
        (Ok(()), Ok(reply)) if reply == READY => return 0,
        (Err(why), _) => why.clone(),
        (_, Ok(reply)) => reply,
        (_, Err(e)) => e.to_string(),
    };
    eprintln!("signet-eval launch: the guard is not working: {why}");
    2
}

/// The guard must refuse a call it cannot read, which shows that it starts, reads
/// its settings and can block, and asks nobody anything. Then the service must
/// accept a connection.
fn check(settings: &Path, guard: &str) -> Result<()> {
    let mut child = Command::new("/bin/sh")
        .args(["-c", guard])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        // A guard that is gone closes the pipe early. Its exit status says so.
        let _ = stdin.write_all(b"not a tool call");
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let said = String::from_utf8_lossy(&out.stderr);
    if out.status.code() != Some(2) || said != "signet-decide: block: input-unreadable\n" {
        return Err(format!("it answered {:?} {said:?}", out.status.code()));
    }
    Ok(decision::probe(settings)?)
}

// ---- the way out ----

#[derive(Default)]
struct Gate {
    hosts: BTreeSet<String>,
    settings: PathBuf,
    guard: String,
    open: AtomicBool,
    trouble: Mutex<Option<String>>,
    refused: Mutex<BTreeSet<String>>,
}

impl Gate {
    fn trouble(&self, why: String) {
        if let Ok(mut trouble) = self.trouble.lock() {
            *trouble = Some(why);
        }
    }

    /// The word of a hook is not enough. Whoever sent it, the guard and its
    /// service are tried here, outside the wall.
    fn report(&self, line: &str) -> String {
        let tried = match line {
            READY => check(&self.settings, &self.guard),
            _ => Err("it failed inside the wall".into()),
        };
        match tried {
            Ok(()) => {
                self.open.store(true, SeqCst);
                READY.into()
            }
            Err(why) => {
                self.trouble(format!("the guard is not working: {why}"));
                why
            }
        }
    }

    fn serve(&self, mut agent: Box<dyn Duplex>) -> io::Result<()> {
        let mut head = Vec::new();
        let mut byte = [0];
        let until = Instant::now() + HELLO;
        agent.hurry(Some(HELLO))?;
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() == HEAD || Instant::now() > until || agent.read(&mut byte)? == 0 {
                return Ok(());
            }
            head.push(byte[0]);
        }
        agent.hurry(None)?;
        let line = String::from_utf8_lossy(&head);
        let line = line.lines().next().unwrap_or("");
        if line == READY || line == FAILED {
            return agent.write_all(self.report(line).as_bytes());
        }
        let target = match line.split(' ').collect::<Vec<_>>()[..] {
            ["CONNECT", target, _] => target.to_ascii_lowercase(),
            _ => "something that is not a CONNECT target".into(),
        };
        if !self.hosts.contains(&target) {
            if let Ok(mut refused) = self.refused.lock() {
                if refused.len() < 20 {
                    let plain = |c: &char| c.is_ascii_graphic() || *c == ' ';
                    refused.insert(target.chars().filter(plain).take(100).collect());
                }
            }
            return agent.write_all(b"HTTP/1.1 403 Not an allowed host\r\n\r\n");
        }
        let until = Instant::now() + PATIENCE;
        while !self.open.load(SeqCst) {
            if Instant::now() >= until {
                self.trouble("the guard never reported in".into());
                return agent.write_all(b"HTTP/1.1 403 The guard has not reported in\r\n\r\n");
            }
            thread::sleep(Duration::from_millis(20));
        }
        // Ready once is not ready for good.
        if decision::probe(&self.settings).is_err() {
            return agent.write_all(b"HTTP/1.1 403 The decision service is not answering\r\n\r\n");
        }
        let reached = target
            .to_socket_addrs()?
            .find_map(|a| TcpStream::connect_timeout(&a, Duration::from_secs(10)).ok());
        match reached {
            Some(server) => {
                agent.write_all(b"HTTP/1.1 200 Connected\r\n\r\n")?;
                join(agent, Box::new(server))
            }
            None => agent.write_all(b"HTTP/1.1 502 Not reachable\r\n\r\n"),
        }
    }
}

trait Duplex: Read + Write + Send {
    fn twin(&self) -> io::Result<Box<dyn Duplex>>;
    fn finish(&self);
    fn hurry(&self, limit: Option<Duration>) -> io::Result<()>;
}
macro_rules! duplex {
    ($($stream:ty),*) => {$(impl Duplex for $stream {
        fn twin(&self) -> io::Result<Box<dyn Duplex>> {
            Ok(Box::new(self.try_clone()?))
        }
        fn finish(&self) {
            let _ = self.shutdown(std::net::Shutdown::Write);
        }
        fn hurry(&self, limit: Option<Duration>) -> io::Result<()> {
            self.set_read_timeout(limit)
        }
    })*};
}
duplex!(TcpStream, UnixStream);

fn join(a: Box<dyn Duplex>, b: Box<dyn Duplex>) -> io::Result<()> {
    let (mut a_in, mut b_out) = (a.twin()?, b.twin()?);
    let there = thread::spawn(move || {
        let _ = io::copy(&mut a_in, &mut b_out);
        b_out.finish();
    });
    let (mut a, mut b) = (a, b);
    let _ = io::copy(&mut b, &mut a);
    a.finish();
    let _ = there.join();
    Ok(())
}

/// Hands every connection to `serve` on a thread of its own. Over the limit it
/// is closed, and a guard that can't reach its service blocks.
fn accept<S: Duplex + 'static>(
    mut next: impl FnMut() -> io::Result<S> + Send + 'static,
    serve: impl Fn(Box<dyn Duplex>) -> io::Result<()> + Send + Sync + 'static,
) {
    let serve = Arc::new(serve);
    let busy = Arc::new(AtomicUsize::new(0));
    thread::spawn(move || loop {
        match next() {
            Ok(_) if busy.load(SeqCst) >= CROWD => {}
            Ok(stream) => {
                let (serve, busy) = (serve.clone(), busy.clone());
                busy.fetch_add(1, SeqCst);
                let done = busy.clone();
                let work = move || {
                    let _ = serve(Box::new(stream));
                    busy.fetch_sub(1, SeqCst);
                };
                if thread::Builder::new().spawn(work).is_err() {
                    done.fetch_sub(1, SeqCst);
                }
            }
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    });
}

/// A private folder for this run, removed when the agent ends.
struct RunDir(PathBuf);
impl RunDir {
    fn new() -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        // Short, because a socket path is limited to about 100 bytes.
        let name = format!("signet-{:016x}", rand::random::<u64>());
        let dir = real(Path::new("/tmp"))?.join(name);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Self(dir))
    }
}
impl Drop for RunDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// ---- Linux: bubblewrap ----

/// The other side of the wall on Linux: joins a local port to the gate's
/// socket, then starts the agent. The wall gives it a network with nothing in it.
pub fn inside(gate: &Path, command: &[String]) -> i32 {
    let started = || -> io::Result<i32> {
        let port = TcpListener::bind("127.0.0.1:0")?;
        let at = port.local_addr()?.to_string();
        let gate = gate.to_owned();
        accept(
            move || port.accept().map(|c| c.0),
            move |agent| join(agent, Box::new(UnixStream::connect(&gate)?)),
        );
        let (program, args) = command.split_first().ok_or(io::ErrorKind::InvalidInput)?;
        let status = Command::new(program)
            .args(args)
            .envs(way_out(&at))
            .status()?;
        Ok(status.code().unwrap_or(1))
    };
    started().unwrap_or_else(|e| {
        eprintln!("signet-eval launch: not started: {e}");
        2
    })
}

fn way_out(at: &str) -> Vec<(&'static str, String)> {
    let proxy = format!("http://{at}");
    vec![
        ("HTTPS_PROXY", proxy.clone()),
        ("HTTP_PROXY", proxy),
        (GATE, at.into()),
    ]
}

#[cfg(target_os = "linux")]
fn walled(plan: &Plan, gate: &Arc<Gate>) -> Result<Command> {
    const POLICY: &str = "/etc/claude-code";
    const INSIDE: &str = "/run/signet/gate";
    let fail = |e: io::Error| e.to_string();
    let mut wall: Vec<String> = Vec::new();
    let mut add = |words: &[&str]| wall.extend(words.iter().map(|w| w.to_string()));
    add(&["--unshare-all", "--die-with-parent", "--cap-drop", "ALL"]);
    // A program that shares the terminal could type into it on kernels that allow it.
    let typing = fs::read_to_string("/proc/sys/dev/tty/legacy_tiocsti");
    if io::stdin().is_terminal() && typing.map_or(true, |v| v.trim() != "0") {
        add(&["--new-session"]);
    }
    for dir in ["usr", "bin", "sbin", "lib", "lib32", "lib64", "opt"] {
        let dir = format!("/{dir}");
        add(&["--ro-bind-try", &dir, &dir]);
    }
    // /etc entry by entry, so the policy folder can be put there without
    // touching the machine.
    for entry in fs::read_dir("/etc").map_err(fail)? {
        let path = entry.map_err(fail)?.path();
        let at = text(&path);
        if at == POLICY {
            continue;
        }
        match fs::read_link(&path) {
            Ok(to) => add(&["--symlink", &text(&to), &at]),
            Err(_) => add(&["--ro-bind-try", &at, &at]),
        }
    }
    let policy = plan.run.join("policy");
    write_policy(Path::new(POLICY), &policy, guarded(plan))?;
    add(&["--ro-bind", &text(&policy), POLICY]);
    add(&["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]);
    add(&["--tmpfs", &text(&plan.home)]);
    for path in &plan.read {
        add(&["--ro-bind", &text(path), &text(path)]);
    }
    for path in plan.write.iter().chain([&plan.state, &plan.workspace]) {
        add(&["--bind", &text(path), &text(path)]);
    }
    for path in plan.guard.iter().chain([&plan.program]) {
        add(&["--ro-bind", &text(path), &text(path)]);
    }
    // A mounted folder brings its sockets along, and they work without a network.
    for path in sockets_within(plan)? {
        add(&["--ro-bind", "/dev/null", &text(&path)]);
    }
    // The agent sees a stand-in at each socket's own path. It outlives a
    // restart of the service, and shows nothing else that is in the folder.
    for (n, (named, real)) in plan.sockets.iter().enumerate() {
        let stand_in = plan.run.join(n.to_string());
        let listener = UnixListener::bind(&stand_in).map_err(fail)?;
        let to = real.clone();
        accept(
            move || listener.accept().map(|c| c.0),
            move |agent| join(agent, Box::new(UnixStream::connect(&to)?)),
        );
        add(&["--ro-bind", &text(&stand_in), &text(named)]);
    }
    let door = plan.run.join("gate");
    let listener = UnixListener::bind(&door).map_err(fail)?;
    let gate = gate.clone();
    accept(
        move || listener.accept().map(|c| c.0),
        move |agent| gate.serve(agent),
    );
    add(&["--ro-bind", &text(&door), INSIDE, "--remount-ro", "/"]);
    add(&["--chdir", &text(&plan.workspace), "--clearenv"]);
    for (name, value) in &plan.env {
        add(&["--setenv", name, value]);
    }
    add(&["--setenv", "CLAUDE_CONFIG_DIR", &text(&plan.state)]);
    add(&["--", &text(&plan.signet), "launch-inside", "--gate", INSIDE]);
    add(&["--", &text(&plan.program)]);
    let mut command = Command::new("bwrap");
    command.args(wall);
    Ok(command)
}

/// Every socket in a folder that the agent gets. Folders of the system are too
/// large to search, so for those it is the kernel's list of sockets in use.
#[cfg(target_os = "linux")]
fn sockets_within(plan: &Plan) -> Result<Vec<PathBuf>> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let fail = |p: &Path, e: io::Error| format!("{}: {e}", p.display());
    let owner = |p: &Path| p.symlink_metadata().map(|m| m.uid()).ok();
    let mut found = BTreeSet::new();
    let mut folders = vec![plan.workspace.clone(), plan.state.clone()];
    folders.extend(plan.read.iter().chain(&plan.write).cloned());
    while let Some(dir) = folders.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotADirectory => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            // Someone else's locked folder stays locked for the agent as well.
            Err(_) if owner(&dir) != owner(&plan.run) => continue,
            Err(e) => return Err(fail(&dir, e)),
        };
        for entry in entries {
            let entry = entry.map_err(|e| fail(&dir, e))?;
            match entry.file_type().map_err(|e| fail(&dir, e))? {
                kind if kind.is_dir() => folders.push(entry.path()),
                kind if kind.is_socket() => drop(found.insert(entry.path())),
                _ => {}
            }
        }
    }
    let used = fs::read_to_string("/proc/net/unix").map_err(|e| e.to_string())?;
    let used = used.lines().filter_map(|l| Some(&l[l.find(" /")? + 1..]));
    let system = |p: &&str| ["/usr/", "/opt/", "/etc/"].iter().any(|d| p.starts_with(d));
    found.extend(
        used.filter(system)
            .map(PathBuf::from)
            .filter(|p| p.exists()),
    );
    Ok(found.into_iter().collect())
}

/// The machine's own policy with the guard added as the last of its parts. Claude
/// Code reads this place in every mode, and no lower settings file or switch can
/// turn it off.
#[cfg(target_os = "linux")]
fn write_policy(from: &Path, to: &Path, mut guard: Value) -> Result<()> {
    let fail = |e: io::Error| format!("{}: {e}", from.display());
    let parts = to.join("managed-settings.d");
    fs::create_dir(to).map_err(fail)?;
    if from.exists() {
        let mut copy = Command::new("cp");
        copy.arg("-RL").args([&from.join("."), to]);
        if !copy.status().map_err(fail)?.success() {
            return Err(format!("{} could not be copied", from.display()));
        }
    }
    fs::create_dir_all(&parts).map_err(fail)?;
    guard["allowManagedHooksOnly"] = true.into();
    fs::write(parts.join("~signet.json"), guard.to_string()).map_err(fail)
}

// ---- macOS: Seatbelt ----

/// Seatbelt can't put a file in a place, so the guard goes on the command line
/// and the settings files that could switch it off can't be written.
#[cfg(target_os = "macos")]
fn walled(plan: &Plan, gate: &Arc<Gate>) -> Result<Command> {
    let fail = |e: io::Error| e.to_string();
    let listener = TcpListener::bind("127.0.0.1:0").map_err(fail)?;
    let at = listener.local_addr().map_err(fail)?;
    let gate = gate.clone();
    accept(
        move || listener.accept().map(|c| c.0),
        move |agent| gate.serve(agent),
    );
    let tmp = plan.run.join("tmp");
    fs::create_dir(&tmp).map_err(fail)?;
    let mut command = Command::new("/usr/bin/sandbox-exec");
    command
        .args(["-p", &profile(plan, &tmp, at.port())])
        .arg(&plan.program)
        .env_clear()
        .envs(plan.env.iter().map(|(k, v)| (k, v)))
        .envs(way_out(&at.to_string()))
        .env("CLAUDE_CONFIG_DIR", &plan.state)
        .env("CLAUDE_CODE_TMPDIR", &tmp)
        .env("TMPDIR", &tmp);
    Ok(command)
}

#[cfg(target_os = "macos")]
fn profile(plan: &Plan, tmp: &Path, port: u16) -> String {
    let word = |p: &Path| format!("{:?}", text(p));
    let list = |kind: &str, paths: &[&Path]| {
        let items = paths.iter().map(|p| format!("({kind} {})", word(p)));
        items.collect::<Vec<_>>().join(" ")
    };
    let mut open: Vec<&Path> = vec![&plan.workspace, &plan.state, tmp];
    open.extend(plan.write.iter().map(PathBuf::as_path));
    let mut seen: Vec<&Path> = plan.read.iter().map(PathBuf::as_path).collect();
    seen.extend(plan.guard.iter().map(PathBuf::as_path));
    seen.push(&plan.program);
    let sockets: Vec<&Path> = plan.sockets.iter().map(|s| s.1.as_path()).collect();
    let project = plan.workspace.join(".claude");
    let folders = [plan.state.as_path(), &project];
    let switches: Vec<PathBuf> = folders
        .iter()
        .flat_map(|d| ["settings.json", "settings.local.json"].map(|f| d.join(f)))
        .collect();
    let switches: Vec<&Path> = switches.iter().map(PathBuf::as_path).collect();
    format!(
        r#"(version 1)
(deny default)
(import "system.sb")
(allow process-fork process-exec)
(allow signal process-info* (target same-sandbox))
(allow sysctl-read pseudo-tty file-read-metadata)
(allow file-read* (literal "/") (subpath "/usr") (subpath "/bin") (subpath "/sbin") (subpath "/System")
  (subpath "/Library") (subpath "/opt") (subpath "/private/etc") (subpath "/dev") {seen})
(allow file-read* file-write* {open})
(allow file-read* file-write* file-ioctl (literal "/dev/null") (literal "/dev/tty") (literal "/dev/ptmx")
  (regex #"^/dev/ttys[0-9]+$"))
(allow mach-lookup (global-name "com.apple.system.opendirectoryd.libinfo") (global-name "com.apple.trustd.agent"))
(allow network-outbound (remote ip "localhost:{port}") {sockets})
(deny file-write* {switches})
(deny file-write-unlink {folders})
(deny file-write-create (require-all (vnode-type SYMLINK) (literal {project})))
"#,
        seen = list("subpath", &seen),
        open = list("subpath", &open),
        sockets = list("literal", &sockets),
        switches = list("literal", &switches),
        folders = list("literal", &folders),
        project = word(&project),
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn walled(_: &Plan, _: &Arc<Gate>) -> Result<Command> {
    Err("there is no wall for this system".into())
}
