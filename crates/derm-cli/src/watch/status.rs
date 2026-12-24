//! `derm status`: what covers each agent, and what the daemon sees.
//!
//! Per agent, from its row in the preset table (`crates/derm-cli/src/connect/presets/`, the
//! `coverage` fields integration w1 added, note AQ section 4): its tier
//! (G gate, A rule files only, O outside shape only), whether derm's gate is
//! built or planned and by which wave, whether a crash or a timeout of the
//! gate lets the call through ("fails open", rules case 70), where an `ask`
//! goes (case 71), the version the row was verified at, whether the agent's
//! program is on PATH, and, for the agents whose gate is built, whether it
//! is registered in your user-level config (read from the file, never by
//! running the agent). With `--probe`, `<agent> --version` is run for the
//! agents found on PATH, so the installed version can be set beside the
//! verified one (case 81); without it nothing is run.
//!
//! Then the daemon: whether it answers, which process serves its socket,
//! the feeds seen in the last hour (an OS feed that is off is said, case
//! 64), and the chats `derm run` started that have not stopped.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

use super::conn::{classify, Conn, Incoming};
use super::peer;
use super::register::{self, Registered};
use super::text::{clean, clock, now_ms};
use super::Args;

pub const FLAGS: &[super::Flag] = &[("--json", false), ("--probe", false), ("--socket", true)];

pub const USAGE: &str = "usage: derm status [--json] [--probe] [--socket <path>]

  --probe   also run `<agent> --version` for each agent found on PATH
            (each runs as you; some agents check for updates when they do)";

/// How long `--probe` waits for one `--version`.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

pub fn main(args: &Args) -> u8 {
    let env = Env::real();
    let socket = match args.socket() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("derm status: {e}");
            return 2;
        }
    };
    let rows = agents(&env, args.flag("--probe"));
    let daemon = daemon_state(&socket);
    let signin = signin_state(
        env.home.as_deref(),
        derm_daemon::daemon::default_data_dir()
            .map(|d| d.join("activity"))
            .as_deref(),
    );
    let own_prompt = crate::gate::policy::asks_go_to_the_harness(env.home.as_deref());
    let ask_line = crate::gate::policy::ask_line(env.home.as_deref());
    let out = std::io::stdout();
    let mut out = out.lock();
    if args.flag("--json") {
        let fallback = if own_prompt { "harness" } else { "refuse" };
        let doc = json!({"agents": rows, "daemon": daemon, "signin": signin, "askFallback": fallback, "policy": crate::gate::policy::policy_line(env.home.as_deref())});
        let _ = writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&doc).unwrap_or_default()
        );
    } else {
        let _ = writeln!(out, "{}", render(&rows, &daemon, own_prompt, ask_line));
        let _ = writeln!(out, "{}", render_signin(&signin));
        let policy = crate::gate::policy::policy_line(env.home.as_deref());
        let _ = writeln!(out, "\n{policy}");
    }
    0
}

/// What the modes do not protect against (case 89, review SR-5).
pub const SIGNIN_AS_YOU: &str = "derm signin mode refuses inside a chat and the presets deny it, but sign-in modes do not hold against a program running as you: it can change what derm reads, and reach your sign-ins without derm; with no agent account, a chat under --boundary none runs as you; the default is a convenience, not a boundary (review SR-5)";

/// Step S6: each sign-in's mode as set (or call 25's default), and each
/// agent account's last renewal from derm's own `signin.connect` records.
/// The harness's own status command runs as the account in `derm agents
/// status`, which needs the account's sudo rule; this reads files only.
pub fn signin_state(home: Option<&Path>, activity: Option<&Path>) -> Value {
    let (modes, warn) = match home {
        Some(h) => crate::signin::load(h),
        None => (crate::signin::SignIn::default(), None),
    };
    let services: serde_json::Map<String, Value> = derm_tap::settings::SIGNIN_SERVICES
        .iter()
        .map(|s| {
            (
                s.to_string(),
                json!(modes.service(s).map_or("default", |m| m.as_str())),
            )
        })
        .collect();
    let secrets: serde_json::Map<String, Value> = modes
        .secrets
        .iter()
        .map(|(k, m)| (k.clone(), json!(m.as_str())))
        .collect();
    let read = activity
        .filter(|d| d.is_dir())
        .map(crate::agents::last_renewals);
    let cut = read.as_ref().is_some_and(|r| r.cut);
    let renewals: Vec<Value> = read
        .map(|r| {
            let mut v: Vec<Value> = r
                .by
                .into_iter()
                .map(|((account, harness), at)| json!({"account": account, "harness": harness, "at": at}))
                .collect();
            v.sort_by_key(|x| x.to_string());
            v
        })
        .unwrap_or_default();
    json!({
        "modes": services,
        "secrets": secrets,
        "lastRenewals": renewals,
        "lastRenewalsCut": cut,
        "warning": warn,
        "asYou": SIGNIN_AS_YOU,
    })
}

/// `signin_state` as lines.
pub fn render_signin(v: &Value) -> String {
    let mut lines = vec!["sign-ins (derm signin show; derm agents status runs each harness's own status as its account):".to_string()];
    if let Some(m) = v["modes"].as_object() {
        for (k, mode) in m {
            let mode = mode.as_str().unwrap_or("default");
            lines.push(if mode == "default" {
                format!("  {k}: default (auto at a terminal, ask with no terminal or from inside a chat)")
            } else {
                format!("  {k}: {mode} (set)")
            });
        }
    }
    if let Some(m) = v["secrets"].as_object() {
        for (k, mode) in m {
            lines.push(format!(
                "  secret {k}: {} (set)",
                mode.as_str().unwrap_or("")
            ));
        }
    }
    if let Some(r) = v["lastRenewals"].as_array() {
        for x in r {
            lines.push(format!(
                "  {} {}: last renewal: {}",
                x["account"].as_str().unwrap_or(""),
                x["harness"].as_str().unwrap_or(""),
                crate::agents::renewal_seen(x["at"].as_i64().unwrap_or(0))
            ));
        }
    }
    if v["lastRenewalsCut"] == true {
        lines.push(
            "  last renewals: derm's read was cut at its cap, so an account with no line here may still have renewed".into(),
        );
    }
    if let Some(w) = v["warning"].as_str() {
        lines.push(format!("  settings: {w}"));
    }
    lines.push(format!("  {}", SIGNIN_AS_YOU));
    lines.join("\n")
}

/// What `derm status` reads from the machine. Tests build their own.
#[derive(Clone)]
pub struct Env {
    pub home: Option<PathBuf>,
    pub path: String,
    pub vars: Vec<(String, String)>,
    /// The folder `derm status` runs in: a Claude Code plugin installed at
    /// project or local scope loads only there (Mac test w2, MW3).
    pub cwd: Option<PathBuf>,
}

impl Env {
    pub fn real() -> Env {
        let keep = [
            "XDG_CONFIG_HOME",
            "CLAUDE_CONFIG_DIR",
            "CODEX_HOME",
            "PI_CODING_AGENT_DIR",
            "OPENCODE_CONFIG",
            "OPENCODE_CONFIG_DIR",
            "GEMINI_CLI_HOME",
            "OPENCLAUDE_CONFIG_DIR",
            "OPENCLAUDE_SIMPLE",
            "CLAUDE_CODE_SIMPLE",
            "QWEN_HOME",
            "QWEN_CODE_SYSTEM_SETTINGS_PATH",
            "QWEN_CODE_SYSTEM_DEFAULTS_PATH",
            "QWEN_CODE_SAFE_MODE",
            "QWEN_CODE_SIMPLE",
            "COPILOT_HOME",
            "FACTORY_HOME_OVERRIDE",
            "OMP_PROFILE",
            "PI_PROFILE",
            "PI_CONFIG_DIR",
            "PI_CONFIG_FILES",
            "XDG_DATA_HOME",
            "NODE_ENV",
            "CRUSH_GLOBAL_CONFIG",
            "VIBE_HOME",
        ];
        Env {
            home: derm_core::runtime::home_dir(),
            path: std::env::var("PATH").unwrap_or_default(),
            vars: keep
                .iter()
                .filter_map(|k| std::env::var(k).ok().map(|v| (k.to_string(), v)))
                .collect(),
            cwd: std::env::current_dir().ok(),
        }
    }

    pub fn var(&self, key: &str) -> Option<&str> {
        self.vars
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .filter(|v| !v.is_empty())
    }
}

/// One row per agent: the 14 rows derm connect writes for, then the planned
/// ones, in the table's order.
pub fn agents(env: &Env, probe: bool) -> Vec<Value> {
    let table: Value =
        serde_json::from_str(crate::connect::presets::table_json()).unwrap_or(Value::Null);
    let mut out = Vec::new();
    for (list, planned) in [("harnesses", false), ("planned", true)] {
        for row in table
            .get(list)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
        {
            out.push(agent_row(&row, planned, env, probe));
        }
    }
    out
}

fn agent_row(row: &Value, planned_row: bool, env: &Env, probe: bool) -> Value {
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let id = s(row, "id");
    let cov = row.get("coverage").cloned().unwrap_or(Value::Null);
    let gate = cov.get("gate").cloned().unwrap_or(Value::Null);
    let status = s(&gate, "status");
    let cli = row
        .get("cli")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty() && *c != "TODO" && plain_name(c))
        .map(str::to_string);
    let found = cli.as_deref().and_then(|c| find_on_path(c, &env.path));
    let registered = if status == "built" {
        register::check_here(&id, env)
    } else {
        Registered::NotBuilt
    };
    let installed_version = match (&found, probe) {
        (Some(p), true) => Some(probe_version(p)),
        _ => None,
    };
    // Case 81: the installed version against the row's (`derm doctor` does
    // the same, with the gate run too).
    let verified = s(&cov, "verifiedAt");
    let version_state = match (
        installed_version
            .as_deref()
            .and_then(crate::doctor::version_token),
        crate::doctor::version_token(&verified),
    ) {
        (Some(have), Some(_)) if crate::doctor::verified_matches(&verified, &have) => {
            Value::from("matches")
        }
        (Some(have), Some(_)) => Value::from(format!("unverified at {have}")),
        _ => Value::Null,
    };
    let doctor = env
        .home
        .as_deref()
        .and_then(|h| last_doctor(&crate::doctor::report_path(h, &id)));
    json!({
        "id": id,
        "name": s(row, "name"),
        "tier": cov.get("tier").cloned().unwrap_or(Value::Null),
        "gate": {
            "status": if planned_row && status.is_empty() { "planned".to_string() } else { status },
            "family": s(&gate, "family"),
            "wave": gate.get("wave").cloned().unwrap_or(Value::Null),
            "lane": gate.get("lane").cloned().unwrap_or(Value::Null),
            "where": s(&gate, "where"),
        },
        "registered": registered.word(),
        "registeredDetail": registered.detail(),
        "registeredNote": matches!(registered, Registered::YesNote(_)),
        "failMode": s(&cov, "failMode"),
        "failSwitch": cov.get("failSwitch").cloned().unwrap_or(Value::Null),
        "ask": s(&cov, "ask"),
        "verifiedAt": s(&cov, "verifiedAt"),
        "cli": cli,
        "onPath": found.as_ref().map(|p| p.display().to_string()),
        "installedVersion": installed_version,
        "versionState": version_state,
        "doctor": doctor,
        "note": cov.get("note").cloned().unwrap_or(Value::Null),
    })
}

/// The last `derm doctor` report for an agent, as `derm status` shows it:
/// when, which versions, and how many things it found to look at. Read only
/// from a regular file of yours under 64 KiB; anything else is not shown.
#[cfg(unix)]
fn last_doctor(path: &Path) -> Option<Value> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    // One open that follows no link at the file's place, and the checks on
    // what was opened, so nothing can be swapped in between (security
    // review L19).
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let m = f.metadata().ok()?;
    let uid = derm_core::platform::real_user();
    if !m.file_type().is_file() || m.len() > 64 * 1024 || m.uid() != uid {
        return None;
    }
    let mut text = String::new();
    f.take(64 * 1024).read_to_string(&mut text).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    let problems: Vec<Value> = v
        .get("problems")
        .and_then(Value::as_array)
        .map(|a| a.iter().take(8).cloned().collect())
        .unwrap_or_default();
    Some(json!({
        "at": v.get("at").and_then(Value::as_i64),
        "derm": v.get("derm").and_then(Value::as_str).map(|s| clean(s, 32)),
        "installed": v.pointer("/version/installed").and_then(Value::as_str).map(|s| clean(s, 40)),
        "gateRun": v.pointer("/gateRun/state").and_then(Value::as_str).map(|s| clean(s, 16)),
        "problems": problems.len(),
        "firstProblem": problems.first().and_then(Value::as_str).map(|s| clean(s, 200)),
    }))
}

/// Windows (lane Z): a private file of yours, checked on the open handle.
#[cfg(windows)]
fn last_doctor(path: &Path) -> Option<Value> {
    use std::io::Read;
    let f = derm_core::platform::windows::open_private_file(path).ok()?;
    if f.metadata().ok()?.len() > 64 * 1024 {
        return None;
    }
    let mut text = String::new();
    f.take(64 * 1024).read_to_string(&mut text).ok()?;
    serde_json::from_str(&text).ok()
}

/// A program name with no folder part: what a row's `cli` must be.
fn plain_name(c: &str) -> bool {
    !c.contains('/') && !c.starts_with('-') && c.bytes().all(|b| b.is_ascii_graphic())
}

/// The first `<dir>/<name>` on PATH that is a regular file with an execute
/// bit, in an absolute folder. A relative PATH entry (`.`, empty) is
/// skipped: it names whatever folder `derm status` runs in. So is a shim of
/// derm's own, which only leads to the program.
#[cfg(unix)]
pub fn find_on_path(name: &str, path: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    for dir in path.split(':') {
        if dir.is_empty() || !Path::new(dir).is_absolute() {
            continue;
        }
        let p = Path::new(dir).join(name);
        if let Ok(m) = std::fs::metadata(&p) {
            let runs = m.is_file() && m.permissions().mode() & 0o111 != 0;
            if runs && !crate::setup::shims::is_shim(&p) {
                return Some(p);
            }
        }
    }
    None
}

/// Windows (lane Z): absolute PATH entries split on `;`, the name tried with
/// Windows' program extensions.
#[cfg(windows)]
pub fn find_on_path(name: &str, path: &str) -> Option<PathBuf> {
    let absolute: Vec<&str> = path
        .split(';')
        .filter(|d| !d.is_empty() && Path::new(d).is_absolute())
        .collect();
    crate::platform::windows::shim::find_program(name, Some(&absolute.join(";")), &|p| p.is_file())
}

/// The variables `probe_version` keeps: HOME, PATH, LANG and TERM, and on
/// Windows `SystemRoot` and `USERPROFILE` (`doctor::NODE_WINDOWS_ENV`), with
/// no `SystemRoot` node aborts before any script runs (fix pass 9, note BG
/// section 4: `codex.cmd --version` exited 134 on the box, and printed its
/// version once `SystemRoot` was given).
pub fn probe_env_keys() -> Vec<&'static str> {
    let mut keys = vec!["HOME", "PATH", "LANG", "TERM"];
    keys.extend_from_slice(crate::doctor::NODE_WINDOWS_ENV);
    keys
}

/// `<program> --version`, argv only, stdin closed, a clean environment but
/// [`probe_env_keys`], killed after `PROBE_TIMEOUT`. The first line of output,
/// cleaned and cut, or why there is none. A program that exits with a
/// status other than 0 is said not to be a working install, with its first
/// line (stdout, else stderr): a shim on PATH that only says the real CLI
/// is missing is not the agent (box test w2, BW4).
pub fn probe_version(program: &Path) -> String {
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(program);
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    for k in probe_env_keys() {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return format!("not run: {e}"),
    };
    // Each pipe is read on its own thread, so a process the program left
    // behind holding the pipe open (`sleep 1d & exit 1`) cannot keep
    // `derm status` waiting past the deadline (fix pass 1's review, FP1-S5).
    let read_on_thread = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let into = buf.clone();
        let handle = pipe.map(|mut p| {
            std::thread::spawn(move || {
                let mut chunk = [0u8; 1024];
                loop {
                    match p.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let mut b = into.lock().unwrap_or_else(|e| e.into_inner());
                            b.extend_from_slice(&chunk[..n]);
                            if b.len() >= 4096 {
                                break;
                            }
                        }
                    }
                }
            })
        });
        (buf, handle)
    };
    let (out_buf, out_thread) = read_on_thread(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
    );
    let (err_buf, err_thread) = read_on_thread(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
    );
    let start = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() < PROBE_TIMEOUT => {
                std::thread::sleep(Duration::from_millis(50))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return format!("no answer in {} s", PROBE_TIMEOUT.as_secs());
            }
        }
    };
    // The program has exited, so what it wrote is in the pipes; only
    // something it left running can hold them open. Give the readers half a
    // second to see the end, never past the deadline.
    let grace = std::time::Instant::now() + Duration::from_millis(500);
    for t in [&out_thread, &err_thread].into_iter().flatten() {
        while !t.is_finished()
            && start.elapsed() < PROBE_TIMEOUT
            && std::time::Instant::now() < grace
        {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let first_line = |buf: &std::sync::Arc<std::sync::Mutex<Vec<u8>>>| -> String {
        let b = buf.lock().unwrap_or_else(|e| e.into_inner());
        let n = b.len().min(4096);
        String::from_utf8_lossy(&b[..n])
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("")
            .to_string()
    };
    let out = first_line(&out_buf);
    if status.success() {
        return if out.is_empty() {
            "printed nothing".into()
        } else {
            clean(&out, 80)
        };
    }
    let line = if out.is_empty() {
        first_line(&err_buf)
    } else {
        out
    };
    let code = status
        .code()
        .map(|c| c.to_string())
        .unwrap_or_else(|| "on a signal".into());
    if line.is_empty() {
        format!("exited {code}, not a working install")
    } else {
        format!("exited {code}, not a working install: {}", clean(&line, 80))
    }
}

/// The daemon as `derm status` sees it.
pub fn daemon_state(socket: &Path) -> Value {
    let mut conn = match Conn::open(socket, "derm status") {
        Ok(c) => c,
        Err(e) => {
            return json!({"running": false, "socket": socket.display().to_string(), "error": e});
        }
    };
    let info = conn.hello.get("daemon").cloned().unwrap_or(Value::Null);
    let said_pid = info.get("pid").and_then(Value::as_u64).map(|p| p as u32);
    let served_by = conn.peer().map(|p| {
        let program = p
            .pid
            .and_then(peer::program)
            .map(|x| x.display().to_string());
        json!({
            "pid": p.pid,
            "uid": p.uid,
            "yours": p.uid == peer::me(),
            "program": program,
            "matchesHello": p.pid.is_some() && p.pid == said_pid,
        })
    });
    let now = now_ms();
    let report = conn
        .request(&json!({"op": "report", "since": now - 3_600_000, "until": now}))
        .ok()
        .and_then(|r| r.get("report").cloned());
    // The daemon's own list of running chats (box test w2, BW3), else, from
    // a daemon before it, the tail's backlog.
    let (chats, chats_from) = match report
        .as_ref()
        .and_then(|r| r.get("running"))
        .and_then(Value::as_array)
    {
        Some(rows) => (
            Value::Array(rows.iter().map(running_row).collect()),
            "report",
        ),
        None => (running_chats(socket, now), "tail"),
    };
    json!({
        "running": true,
        "socket": socket.display().to_string(),
        "daemon": info,
        "servedBy": served_by,
        "lastHour": report.as_ref().map(|r| json!({
            "events": r.get("events"),
            "flags": r.get("flags"),
            "bySource": r.get("bySource"),
            "chainOk": r.get("chainOk"),
            "collectorReachable": r.get("check").and_then(|c| c.get("collectorReachable")),
            // Step P (lane PC): the daemon's own flags on agent accounts'
            // chats, by kind (`contracts/events.md` 7.2).
            "projectFlags": {
                "control": r.get("byKind").and_then(|k| k.get("project.control")),
                "signinRead": r.get("byKind").and_then(|k| k.get("signin.read")),
                "netUnix": r.get("byKind").and_then(|k| k.get("net.unix")),
            },
        })),
        "chats": chats,
        // Where the list came from: the daemon's own list, or, when its
        // report did not answer, the tail's backlog (box test w5, BW5-16).
        "chatsFrom": chats_from,
    })
}

/// One running chat from its `run.start` in the tail's backlog, with what
/// the daemon's own list would keep (box test w5, BW5-16).
fn tail_row(e: &Value) -> Value {
    let pid = e.get("pid").and_then(Value::as_u64).map(|p| p as u32);
    let d = e.get("detail").cloned().unwrap_or(Value::Null);
    // What the chat's run.start said, as the daemon's list keeps it
    // (box test w5, BW5-16: a chat as the agents' user read as
    // "runs as you" when this fallback dropped it).
    let user = d
        .get("agentUser")
        .and_then(|u| u.get("user"))
        .and_then(Value::as_str)
        .map(|u| u.chars().take(32).collect::<String>());
    json!({
        "chat": e.get("chatId"),
        "harness": e.get("harness"),
        "boundary": d.get("boundary"),
        "since": e.get("at"),
        "pid": pid,
        "alive": pid.map(alive),
        "fullAccessFlags": d.get("dangerousFlags"),
        "agentUser": user,
        "agentOs": d.pointer("/agentUser/os"),
        "ungated": d.pointer("/agentUser/ungatedByFlag"),
        "driven": d.pointer("/agentUser/drivenByProgram"),
        "boundaryChoice": d.get("boundaryChoice"),
        "ioUring": d.get("ioUring"),
        "sbxKit": d.get("sbxKit"),
        "tap": d.get("tap"),
        "content": d.get("content"),
    })
}

/// One of the daemon's running chats (`report.running`) as `derm status`
/// shows it.
fn running_row(r: &Value) -> Value {
    json!({
        "chat": r.get("chat"),
        "harness": r.get("harness"),
        "boundary": r.get("boundary"),
        "since": r.get("since"),
        "pid": r.get("pid"),
        "alive": r.get("alive"),
        "fullAccessFlags": r.get("fullAccessFlags"),
        // Wave 5 (integration w5's close): what the chat's run.start said.
        "agentUser": r.get("agentUser"),
        "agentOs": r.get("agentOs"),
        "ungated": r.get("ungated"),
        "driven": r.get("driven"),
        "boundaryChoice": r.get("boundaryChoice"),
        "ioUring": r.get("ioUring"),
        "sbxKit": r.get("sbxKit"),
        "tap": r.get("tap"),
        "content": r.get("content"),
    })
}

/// How a running chat runs, in a few words each (integration w5's close:
/// lane T's T-7, lane V's V-4, lane S's request 7, lane T's P4-R4): who it
/// runs as, the sbx VM's gate, io_uring (case 128), the tap (case 127),
/// content capture, and how the boundary was chosen (case 129).
fn chat_marks(c: &Value) -> Vec<String> {
    fn s(v: Option<&Value>) -> &str {
        v.and_then(Value::as_str).unwrap_or("")
    }
    let mut out = Vec::new();
    let boundary = s(c.get("boundary"));
    let user = s(c.get("agentUser"));
    if let Some(slug) = account_slug_of(user) {
        // Step P (lane PC; plan P8): an agent account's chat. The account's
        // nftables table drops packets, not Unix-socket connects (note CC
        // section 5), so the resolver's sockets and other local services
        // stay open to it; derm records them once the account's own audit
        // rules are loaded.
        out.push(format!("as the agent account {}", clean(user, 32)));
        if c.get("ungated").and_then(Value::as_bool) == Some(true) {
            out.push("NO DERM GATE (--ungated)".into());
        }
        if c.get("driven").and_then(Value::as_bool) == Some(true) {
            out.push("driven by a program; derm's gate from root's policy file".into());
        }
        out.push(if s(c.get("agentOs")) == "macos" {
            // None of that on a Mac: the chat's profile admits only its own
            // Unix sockets, no feed gives `net.unix`, and `signin.read` is
            // the collector's (`contracts/macos-accounts.md` C7, C8).
            "sign-in reads recorded as signin.read only while derm's activity collector runs".into()
        } else {
            format!(
                "DNS and other Unix-socket ways out not blocked; recorded as net.unix, sign-in reads as signin.read, once its audit rules are loaded (derm-audit-feed rules --account {slug}, installed as root)"
            )
        });
    } else if !user.is_empty() {
        out.push(format!("as the agents' user {}", clean(user, 32)));
    } else if boundary == "none" {
        out.push("runs as you".into());
        // Fix pass 6 (note BE section 2.3, item 4): with no boundary the
        // agent is the same user as derm's daemon, so it can stop the
        // daemon or edit ~/.derm and the log (Windows test w6 retest 3,
        // WW6R3-1). The gate then denies what taint covers, but taint holds
        // against a mistake there, not against an agent.
        out.push(
            "taint holds against mistakes, not the agent (it can stop derm's daemon or edit ~/.derm)"
                .into(),
        );
    }
    if boundary == "sbx" {
        // Only Claude Code has derm's kit (P4-R3: run.start does not yet say
        // whether the kit went on; the start line does).
        let added = c
            .get("sbxKit")
            .and_then(|k| k.get("added"))
            .and_then(Value::as_bool);
        out.push(match added {
            Some(true) => "derm's gate in the VM through its kit".into(),
            Some(false) => "no derm gate in the VM".into(),
            // A daemon or a derm run from before P4-R3: only Claude Code
            // gets the kit, and the start line said whether it did.
            None if s(c.get("harness")) == "claude-code" => {
                "derm's gate in the VM through its kit, unless the start line said otherwise".into()
            }
            None => "no derm gate in the VM".into(),
        });
    }
    if s(c.get("ioUring")) == "not-audited" {
        out.push("io_uring may not be audited".into());
    }
    if let Some(tap) = c.get("tap").filter(|t| t.is_object()) {
        if tap.get("on").and_then(Value::as_bool) == Some(false) {
            let why = s(tap.get("reason"));
            out.push(if why.is_empty() {
                "untapped".into()
            } else {
                format!("untapped ({})", clean(why, 32))
            });
        }
    }
    if let Some(ct) = c.get("content").filter(|t| t.is_object()) {
        if ct.get("on").and_then(Value::as_bool) == Some(true) {
            let days = ct.get("retentionDays").and_then(Value::as_u64).unwrap_or(0);
            out.push(format!("content kept {days} days"));
        }
    }
    let choice = c.get("boundaryChoice");
    match s(choice.and_then(|b| b.get("answeredBy"))) {
        "terminal" if boundary == "none" => out.push("no boundary, chosen at a terminal".into()),
        "pre-answer" => out.push("started by your pre-answer".into()),
        _ => {}
    }
    out
}

/// The slug of an agent account's user (`derm-<slug>`, the accounts file's
/// form: `[a-z0-9-]{1,15}`, not `agent`, `agents` or `agent-*`), else
/// `None` (wave 5's `derm-agent` is no account).
fn account_slug_of(user: &str) -> Option<&str> {
    let slug = user.strip_prefix("derm-")?;
    let ok = (1..=15).contains(&slug.len())
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && slug != "agent"
        && slug != "agents"
        && !slug.starts_with("agent-");
    ok.then_some(slug)
}

/// For a daemon without `report.running`: chats with a `run.start` in the
/// last 7 days and no `run.stop`, from the daemon's tail backlog. The backlog has no end marker, so it is read
/// until the daemon is quiet for half a second; at most 5,000 events come
/// back (contract section 2), so on a busy daemon an old start can be
/// missing.
pub fn running_chats(socket: &Path, now: i64) -> Value {
    let Ok(mut conn) = Conn::open(socket, "derm status") else {
        return Value::Null;
    };
    let since = now - 7 * 86_400_000;
    if conn.send(&json!({"op": "tail", "since": since})).is_err() || conn.line().is_err() {
        return Value::Null;
    }
    let _ = conn.quiet_timeout(Duration::from_millis(500));
    let mut starts: Vec<Value> = Vec::new();
    let mut stopped: Vec<String> = Vec::new();
    while let Ok(line) = conn.line() {
        if let Incoming::Event(ev) = classify(line) {
            if ev.get("source").and_then(Value::as_str) != Some("run") {
                continue;
            }
            let chat = ev
                .get("chatId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            match ev.get("kind").and_then(Value::as_str) {
                Some("run.start") => starts.push(ev),
                Some("run.stop") => stopped.push(chat),
                _ => {}
            }
        }
    }
    let rows: Vec<Value> = starts
        .into_iter()
        .filter(|e| {
            let c = e.get("chatId").and_then(Value::as_str).unwrap_or("");
            !stopped.iter().any(|s| s == c)
        })
        .map(|e| tail_row(&e))
        .collect();
    Value::Array(rows)
}

/// Whether `pid` still runs. A pid can be reused after an exit, so this
/// is a hint, said as one.
#[cfg(unix)]
fn alive(pid: u32) -> bool {
    // SAFETY: kill with signal 0 only checks that the process exists and
    // that we may signal it.
    let r = unsafe { libc::kill(pid as libc::pid_t, 0) };
    r == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Windows (lane Z): the process can be opened and has not ended.
#[cfg(windows)]
fn alive(pid: u32) -> bool {
    derm_core::platform::peer::start_time(pid).is_some()
}

pub fn render(rows: &[Value], daemon: &Value, own_prompt: bool, ask_line: &str) -> String {
    let mut out = String::new();
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    out.push_str(&format!(
        "{:<14} {:<4} {:<26} {:<12} {:<22} {:<20} {:<22} {}\n",
        "agent",
        "tier",
        "gate",
        "registered",
        "when the gate fails",
        "ask goes to",
        "verified at",
        "installed"
    ));
    for r in rows {
        let gate = r.get("gate").cloned().unwrap_or(Value::Null);
        let gate_text = match s(&gate, "status").as_str() {
            "built" => format!("built ({})", s(&gate, "family")),
            "planned" => match (
                gate.get("wave").and_then(Value::as_u64),
                gate.get("lane").and_then(Value::as_str),
            ) {
                (Some(w), Some(l)) => format!("planned, wave {w} lane {l}"),
                _ => "planned".into(),
            },
            "none" => "no in-harness gate".into(),
            other => clean(other, 26),
        };
        let tier = r.get("tier").and_then(Value::as_str).unwrap_or("-");
        let installed = match (
            r.get("onPath").and_then(Value::as_str),
            r.get("installedVersion").and_then(Value::as_str),
        ) {
            (Some(_), Some(v)) => match r.get("versionState").and_then(Value::as_str) {
                Some(state) if state.starts_with("unverified") => {
                    format!("{} ({})", clean(v, 40), clean(state, 40))
                }
                _ => clean(v, 40),
            },
            (Some(_), None) => "on PATH (not probed)".into(),
            (None, _) if r.get("cli").map(Value::is_null).unwrap_or(true) => "-".into(),
            (None, _) => "not found".into(),
        };
        out.push_str(&format!(
            "{:<14} {:<4} {:<26} {:<12} {:<22} {:<20} {:<22} {}\n",
            clean(&s(r, "id"), 14),
            tier,
            gate_text,
            s(r, "registered"),
            fail_text(
                &s(r, "failMode"),
                r.get("failSwitch").and_then(Value::as_str)
            ),
            ask_text(&s(r, "ask"), own_prompt),
            clean(&s(r, "verifiedAt"), 22),
            installed,
        ));
    }
    let notes: Vec<String> = rows
        .iter()
        .filter(|r| {
            s(r, "registered") == "unknown"
                || s(r, "registered") == "no"
                || r.get("registeredNote").and_then(Value::as_bool) == Some(true)
        })
        .filter_map(|r| {
            // Whole: a note is derm's own text, a path and the version, and
            // ends in the command to run (release recheck 2, RC9). `clean`
            // still escapes every control character; the cap only bounds a
            // path that is absurdly long.
            r.get("registeredDetail")
                .and_then(Value::as_str)
                .map(|d| format!("  {}: {}", s(r, "id"), clean(d, 2000)))
        })
        .collect();
    if !notes.is_empty() {
        out.push_str("\nregistration:\n");
        for n in notes {
            out.push_str(&n);
            out.push('\n');
        }
    }
    let doctors: Vec<String> = rows
        .iter()
        .filter_map(|r| {
            let d = r.get("doctor").filter(|d| !d.is_null())?;
            let when = d
                .get("at")
                .and_then(Value::as_i64)
                .map(clock)
                .unwrap_or_else(|| "?".into());
            let n = d.get("problems").and_then(Value::as_u64).unwrap_or(0);
            let what = match (n, d.get("firstProblem").and_then(Value::as_str)) {
                (0, _) => "nothing to do".to_string(),
                (n, Some(first)) => format!("{n} to look at, first: {first}"),
                (n, None) => format!("{n} to look at"),
            };
            Some(format!(
                "  {}: {when}, derm {}, gate run {}: {what}",
                clean(&s(r, "id"), 14),
                d.get("derm").and_then(Value::as_str).unwrap_or("?"),
                d.get("gateRun").and_then(Value::as_str).unwrap_or("?"),
            ))
        })
        .collect();
    if !doctors.is_empty() {
        out.push_str("\nlast derm doctor reports:\n");
        for d in doctors {
            out.push_str(&d);
            out.push('\n');
        }
    }
    out.push('\n');
    out.push_str(ask_line);
    out.push_str("\n\n");
    out.push_str(&render_daemon(daemon));
    out.trim_end().to_string()
}

fn fail_text(mode: &str, switch: Option<&str>) -> String {
    match mode {
        "blocks" => "blocks".into(),
        "blocks-with-switch" => "blocks, with switch".into(),
        "open" => "FAILS OPEN".into(),
        "open-on-timeout" => "FAILS OPEN on timeout".into(),
        _ => match switch {
            Some(_) => "unknown".into(),
            None => "unknown".into(),
        },
    }
}

/// The row's `own-prompt` says the agent has a prompt derm can send an ask
/// to; it is used only when the policy opts in.
fn ask_text(ask: &str, own_prompt: bool) -> String {
    match ask {
        "own-prompt" if own_prompt => "approver, else prompt".into(),
        "own-prompt" | "approver-or-deny" => "approver, else deny".into(),
        _ => "unknown".into(),
    }
}

fn render_daemon(d: &Value) -> String {
    let mut out = String::new();
    if d.get("running").and_then(Value::as_bool) != Some(true) {
        out.push_str(&format!(
            "daemon: not reachable: {}\n  without it there is no feed, no approver and no chat tokens; `derm run` refuses to start\n",
            clean(d.get("error").and_then(Value::as_str).unwrap_or(""), 200)
        ));
        return out;
    }
    let info = d.get("daemon").cloned().unwrap_or(Value::Null);
    out.push_str(&format!(
        "daemon: running, version {}, protocol {}\n",
        clean(
            info.get("version").and_then(Value::as_str).unwrap_or("?"),
            32
        ),
        info.get("protocol").and_then(Value::as_u64).unwrap_or(0)
    ));
    if let Some(by) = d.get("servedBy").filter(|v| !v.is_null()) {
        let pid = by.get("pid").and_then(Value::as_u64);
        let program = by
            .get("program")
            .and_then(Value::as_str)
            .unwrap_or("unknown program");
        let yours = by.get("yours").and_then(Value::as_bool) == Some(true);
        let matches = by.get("matchesHello").and_then(Value::as_bool) == Some(true);
        out.push_str(&format!(
            "  socket served by pid {} ({}){}{}\n",
            pid.map(|p| p.to_string()).unwrap_or_else(|| "?".into()),
            clean(program, 120),
            if yours { "" } else { ", NOT your user" },
            if matches {
                ""
            } else {
                ", not the pid the daemon gave"
            },
        ));
    }
    if let Some(h) = d.get("lastHour").filter(|v| !v.is_null()) {
        let by = h.get("bySource").and_then(Value::as_object);
        let n = |k: &str| {
            by.and_then(|m| m.get(k))
                .and_then(Value::as_u64)
                .unwrap_or(0)
        };
        out.push_str(&format!(
            "  last hour: {} events, {} flags; otel {}, adapter {}, run {}, approval {}\n",
            h.get("events").and_then(Value::as_u64).unwrap_or(0),
            h.get("flags").and_then(Value::as_u64).unwrap_or(0),
            n("otel"),
            n("adapter"),
            n("run"),
            n("approval"),
        ));
        let os_events = n("auditd") + n("eslogger");
        let reach = h
            .get("collectorReachable")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        if os_events == 0 && reach != "yes" {
            out.push_str("  os feed: off (no auditd or collector events in the last hour); the feed shows the harnesses' own records only\n");
        } else {
            out.push_str(&format!(
                "  os feed: auditd {}, collector {} ({})\n",
                n("auditd"),
                n("eslogger"),
                clean(reach, 12)
            ));
        }
        if h.get("chainOk").and_then(Value::as_bool) == Some(false) {
            out.push_str("  CHAIN BROKEN in the last hour: run `derm watch report --since 1h`\n");
        }
        // Step P (lane PC; plan P4 and P8).
        let pf = h.get("projectFlags");
        let p = |k: &str| {
            pf.and_then(|f| f.get(k))
                .and_then(Value::as_u64)
                .unwrap_or(0)
        };
        if p("control") + p("signinRead") + p("netUnix") > 0 {
            out.push_str(&format!(
                "  agent accounts, last hour: {} run-later writes in a project home (project.control), {} sign-in reads not by the harness (signin.read), {} Unix-socket connects (net.unix); derm watch report --since 1h names each chat\n",
                p("control"),
                p("signinRead"),
                p("netUnix"),
            ));
        }
    }
    match d.get("chats").and_then(Value::as_array) {
        Some(chats) if !chats.is_empty() => {
            out.push_str("  chats started by derm run and not stopped:\n");
            if d.get("chatsFrom").and_then(Value::as_str) == Some("tail") {
                out.push_str("    (read from the event log's tail: the daemon's report did not answer; older chats may be missing)\n");
            }
            for c in chats {
                let s = |k: &str| c.get(k).and_then(Value::as_str).unwrap_or("");
                let alive = match c.get("alive").and_then(Value::as_bool) {
                    Some(true) => "running",
                    // MW5-39: the daemon checks the harness's pid; `derm run`
                    // posts `run.stop` only after it removed an sbx sandbox,
                    // stopped its companion and gave its filter 500 ms.
                    Some(false) => {
                        "harness exited, no run.stop yet (derm run may still be removing its sandbox, or was killed)"
                    }
                    None => "pid unknown",
                };
                // Case 83: the words, so you see which agent's approvals
                // are off; derm's gate turns an ask into a deny there.
                let full_words: Vec<String> = c
                    .get("fullAccessFlags")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .take(4)
                            .map(|w| clean(w, 48))
                            .collect()
                    })
                    .unwrap_or_default();
                let full_text = if full_words.is_empty() {
                    String::new()
                } else {
                    // Security review L6; since integration w4 the hook
                    // core acts on DERM_FULL_ACCESS too (lane R's request 1).
                    format!(
                        ", FULL ACCESS ({}): derm's hook gates deny what they would ask (derm-pi shows its own card)",
                        full_words.join(" ")
                    )
                };
                let full = full_text.as_str();
                let marks = chat_marks(c);
                let marks = if marks.is_empty() {
                    String::new()
                } else {
                    format!("; {}", marks.join(", "))
                };
                out.push_str(&format!(
                    "    {}  {:<12} boundary {:<5} since {}  {}{}{}\n",
                    clean(s("chat"), 24),
                    clean(s("harness"), 12),
                    clean(s("boundary"), 5),
                    clock(c.get("since").and_then(Value::as_i64).unwrap_or(0)),
                    alive,
                    full,
                    marks
                ));
            }
        }
        Some(_) => out.push_str("  no chats started by derm run are open\n"),
        None => out.push_str("  chats: could not read the backlog\n"),
    }
    out
}

#[cfg(test)]
mod tests {
    /// Fix pass 9 (note BG section 4): on Windows the version probe keeps
    /// SystemRoot, which node needs to start; elsewhere nothing new.
    #[test]
    fn fp9_the_version_probe_keeps_what_node_needs_on_windows() {
        let keys = super::probe_env_keys();
        assert!(keys.starts_with(&["HOME", "PATH", "LANG", "TERM"]));
        if cfg!(windows) {
            assert!(keys.contains(&"SystemRoot") && keys.contains(&"USERPROFILE"));
        } else {
            assert_eq!(keys.len(), 4);
        }
    }

    use super::*;

    fn env(home: &Path) -> Env {
        Env {
            home: Some(home.to_path_buf()),
            path: String::new(),
            vars: Vec::new(),
            cwd: None,
        }
    }

    /// Release recheck 2, RC9: the plain output carries the command a
    /// registration note gives, whole, for "no" and for a "yes" that has one;
    /// a plain "yes" adds no note, and a control character is still escaped.
    #[test]
    fn registration_commands_are_not_cut() {
        let cmd = "codex plugin marketplace remove derm, then codex plugin marketplace add aetiusgular/derm --ref v0.1.2, then codex plugin add derm@derm";
        let no = format!("[marketplaces.derm] in /home/someone-with-a-long-name/.codex/config.toml is not aetiusgular/derm's repository or a local folder, so its derm@derm is not derm's: {cmd}");
        let yes = format!("derm@derm installed, on and both hooks trusted in /home/u/.codex/config.toml; its marketplace is pinned to another release than v0.1.2: {cmd}");
        let rows = vec![
            serde_json::json!({"id": "codex", "registered": "no", "registeredDetail": no}),
            serde_json::json!({"id": "codex", "registered": "yes", "registeredDetail": yes, "registeredNote": true}),
            serde_json::json!({"id": "claude-code", "registered": "yes", "registeredDetail": "derm@derm installed (plain yes)"}),
            serde_json::json!({"id": "pi", "registered": "no", "registeredDetail": "no derm-pi in packages of /home/someone/.pi/agent/settings.json: pi install <folder>/packages/derm-pi, from the release's source archive or a clone (docs/install/agents.md)\u{1b}[2J"}),
        ];
        let out = render(
            &rows,
            &serde_json::json!({}),
            false,
            crate::gate::policy::ask_fallback_line(false, false),
        );
        assert_eq!(out.matches(cmd).count(), 2, "{out}");
        assert!(!out.contains("plain yes"), "{out}");
        assert!(out.contains("(docs/install/agents.md)\\u{1B}[2J"), "{out}");
        assert!(!out.contains('\u{1b}'), "{out}");
    }

    /// Integration w5's close (T-7, V-4, request S-7, P4-R4): each running
    /// chat says how it runs: as you with no boundary, as the agents' user,
    /// with no derm gate in an sbx VM, io_uring perhaps not audited, untapped, and
    /// content kept, from the daemon's `report.running` (cases 127 to 129).
    /// Box test w5, BW5-16: from the tail's backlog (the daemon's report
    /// did not answer), a chat as the agents' user read "runs as you". The
    /// row keeps what run.start said, and the list says where it came from.
    #[test]
    fn a_chat_read_from_the_tail_keeps_its_agents_user_and_marks() {
        let ev = serde_json::json!({"chatId": "vb3b", "harness": "pi", "at": 1_700_000_000_000i64,
            "pid": 1, "source": "run", "kind": "run.start",
            "detail": {"boundary": "none", "runsAs": "derm-agent",
                "agentUser": {"how": "sudo", "uid": 997, "user": "derm-agent"},
                "ioUring": "not-audited", "tap": {"on": false, "reason": "no-base-url"}}});
        let row = tail_row(&ev);
        assert_eq!(row["agentUser"], "derm-agent", "{row}");
        let t = render_daemon(&serde_json::json!({"running": true,
            "daemon": {"version": "0.1.3", "protocol": 1}, "chats": [row], "chatsFrom": "tail"}));
        assert!(t.contains("as the agents' user derm-agent"), "{t}");
        assert!(!t.contains("runs as you"), "{t}");
        assert!(t.contains("io_uring may not be audited"), "{t}");
        assert!(t.contains("read from the event log's tail"), "{t}");
    }

    /// The tail's backlog holds `run.start` itself, so a macOS account's chat
    /// gets the Mac's words from there too.
    #[test]
    fn a_macos_account_chat_read_from_the_tail_gets_the_macs_words() {
        let row = tail_row(
            &json!({"chatId": "c1", "harness": "claude-code", "at": 0, "pid": 1,
            "source": "run", "kind": "run.start", "detail": {"boundary": "none",
                "agentUser": {"user": "derm-max", "account": "max", "uid": 601, "os": "macos"}}}),
        );
        let marks = chat_marks(&row).join(", ");
        assert!(marks.contains("as the agent account derm-max"), "{marks}");
        assert!(!marks.contains("audit rules"), "{marks}");
        assert!(marks.contains("activity collector"), "{marks}");
    }

    #[test]
    fn status_marks_each_running_chat_with_its_wave_5_state() {
        let row = |extra: serde_json::Value| {
            let mut r = serde_json::json!({"chat": "c1", "harness": "pi", "boundary": "none",
                "since": 1_700_000_000_000i64, "pid": 1, "alive": true, "fullAccessFlags": []});
            for (k, v) in extra.as_object().unwrap() {
                r[k] = v.clone();
            }
            running_row(&r)
        };
        let render = |c: serde_json::Value| {
            render_daemon(&serde_json::json!({"running": true,
                "daemon": {"version": "0.1.3", "protocol": 1}, "chats": [c]}))
        };
        let t = render(row(serde_json::json!({"ioUring": "not-audited",
            "boundaryChoice": {"chosen": "none", "named": false, "answeredBy": "terminal"},
            "tap": {"on": false, "reason": "no-tap-flag"},
            "content": {"on": true, "retentionDays": 3}})));
        assert!(t.contains("runs as you"), "{t}");
        // Fix pass 6: what taint holds against with no boundary.
        assert!(
            t.contains("taint holds against mistakes, not the agent"),
            "{t}"
        );
        assert!(t.contains("io_uring may not be audited"), "{t}");
        assert!(t.contains("untapped (no-tap-flag)"), "{t}");
        assert!(t.contains("content kept 3 days"), "{t}");
        assert!(t.contains("no boundary, chosen at a terminal"), "{t}");
        let t = render(row(serde_json::json!({"agentUser": "derm-agent"})));
        assert!(t.contains("as the agents' user derm-agent"), "{t}");
        assert!(!t.contains("runs as you"), "{t}");
        assert!(!t.contains("taint holds against mistakes"), "{t}");
        let t = render(row(
            serde_json::json!({"boundary": "sbx", "harness": "codex",
            "ioUring": "own-kernel", "tap": {"on": true}}),
        ));
        assert!(t.contains("no derm gate in the VM"), "{t}");
        assert!(!t.contains("untapped") && !t.contains("io_uring"), "{t}");
        let t = render(row(
            serde_json::json!({"boundary": "sbx", "harness": "claude-code",
            "sbxKit": {"added": true}}),
        ));
        assert!(t.contains("derm's gate in the VM through its kit"), "{t}");
        let t = render(row(
            serde_json::json!({"boundary": "sbx", "harness": "claude-code",
            "sbxKit": {"added": false}}),
        ));
        assert!(t.contains("no derm gate in the VM"), "{t}");
        let t = render(row(serde_json::json!({"boundary": "srt",
            "boundaryChoice": {"chosen": "srt", "named": false, "answeredBy": "pre-answer"}})));
        assert!(t.contains("started by your pre-answer"), "{t}");
    }

    #[cfg(unix)]
    /// Lane R (T2.9): a probed version other than the row's says
    /// "unverified at" (case 81); the last `derm doctor` report is shown; a
    /// running chat in full access names its flags (case 83).
    #[test]
    fn status_shows_unverified_versions_doctor_reports_and_full_access() {
        let dir = std::env::temp_dir().join(format!("derm-status-r-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let claude = bin.join("claude");
        crate::test_exec::write_exec(&claude, b"#!/bin/sh\necho '2.1.318 (Claude Code)'\n", 0o755);
        let home = dir.join("home");
        std::fs::create_dir_all(&home).unwrap();
        crate::doctor::save(
            &home,
            &serde_json::json!({"agent": "codex", "at": 1_700_000_000_000i64, "derm": "0.1.3",
                "gateRun": {"state": "pass"}, "version": {"installed": "0.166.0"},
                "problems": ["codex 0.166.0 is not the version derm's row was verified at (0.163.0): unverified at 0.166.0"]}),
        )
        .unwrap();
        let mut e = env(&home);
        e.path = bin.to_string_lossy().into_owned();
        let rows = agents(&e, true);
        let cc = rows.iter().find(|r| r["id"] == "claude-code").unwrap();
        assert_eq!(cc["versionState"], "unverified at 2.1.318");
        let cx = rows.iter().find(|r| r["id"] == "codex").unwrap();
        assert_eq!(cx["doctor"]["problems"], 1);
        assert_eq!(cx["doctor"]["gateRun"], "pass");
        let daemon = serde_json::json!({
            "running": true,
            "daemon": {"version": "0.1.3", "protocol": 1},
            "chats": [{"chat": "derm-aaaaaaaaaaaa", "harness": "claude-code", "boundary": "none", "alive": true,
                       "fullAccessFlags": ["--dangerously-skip-permissions"]}]
        });
        let out = render(
            &rows,
            &daemon,
            false,
            crate::gate::policy::ask_fallback_line(false, false),
        );
        assert!(
            out.contains("2.1.318 (Claude Code) (unverified at 2.1.318)"),
            "{out}"
        );
        assert!(out.contains("last derm doctor reports:"), "{out}");
        assert!(
            out.contains("codex: ") && out.contains("1 to look at, first: codex 0.166.0"),
            "{out}"
        );
        assert!(
            out.contains(
                "FULL ACCESS (--dangerously-skip-permissions): derm's hook gates deny what they would ask (derm-pi shows its own card)"
            ),
            "{out}"
        );
        assert!(!out.contains("still asks"), "{out}");
        // Without --probe nothing is run and nothing is judged.
        let rows = agents(&e, false);
        let cc = rows.iter().find(|r| r["id"] == "claude-code").unwrap();
        assert!(cc["versionState"].is_null());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_preset_row_has_a_status_row() {
        let table: Value = serde_json::from_str(crate::connect::presets::table_json()).unwrap();
        let n = table["harnesses"].as_array().unwrap().len()
            + table["planned"].as_array().unwrap().len();
        let dir = std::env::temp_dir().join(format!("derm-status-{}", std::process::id()));
        let rows = agents(&env(&dir), false);
        assert_eq!(rows.len(), n);
        let ids: Vec<&str> = rows.iter().map(|r| r["id"].as_str().unwrap()).collect();
        assert!(ids.contains(&"pi") && ids.contains(&"kilo") && ids.contains(&"codebuff"));
    }

    #[test]
    fn codex_and_gemini_say_they_fail_open_and_planned_rows_say_planned() {
        let dir = std::env::temp_dir().join(format!("derm-status2-{}", std::process::id()));
        let rows = agents(&env(&dir), false);
        let text = render(
            &rows,
            &json!({"running": false, "error": "x"}),
            false,
            crate::gate::policy::ask_fallback_line(false, false),
        );
        let line = |id: &str| {
            text.lines()
                .find(|l| l.starts_with(&format!("{id} ")))
                .unwrap()
                .to_string()
        };
        assert!(line("codex").contains("FAILS OPEN"), "{}", line("codex"));
        // Gemini's gate is built since wave 2 and fails open (lane I, run on
        // 0.66.0); its registration is not read yet (integration w2).
        assert!(
            line("gemini").contains("built (command-hook)")
                && line("gemini").contains("FAILS OPEN"),
            "{}",
            line("gemini")
        );
        // Droid's gate is built since wave 4 (lane L) and fails open; Rovo
        // Dev has no gate after wave 4 (lane Q found no hook) and stays the
        // planned example (integration w4, lane L's request 3).
        assert!(
            line("droid").contains("built (command-hook)") && line("droid").contains("FAILS OPEN"),
            "{}",
            line("droid")
        );
        assert!(
            line("rovo-dev").contains("planned, wave 4 lane Q"),
            "{}",
            line("rovo-dev")
        );
        assert!(line("copilot-cli").contains("on timeout"));
        assert!(line("zed").contains("no in-harness gate"));
        assert!(line("pi").contains("built (pi-extension)"));
        assert!(line("gemini").contains("unknown"), "{}", line("gemini"));
    }

    /// C33 (a): an account chat started with `--ungated` says so.
    #[test]
    fn c33_an_ungated_account_chat_is_marked() {
        let mut c = json!({"boundary": "none", "agentUser": "derm-max", "ungated": true});
        let mark = "NO DERM GATE (--ungated)".to_string();
        assert!(chat_marks(&c).contains(&mark));
        for v in [json!(false), Value::Null] {
            c["ungated"] = v;
            assert!(!chat_marks(&c).contains(&mark));
        }
        // A row from the daemon keeps it.
        assert_eq!(running_row(&json!({"ungated": true}))["ungated"], true);
        // C38 (b): a chat a program drives. Changed for G4 v3 (review L-2 of
        // d96c0990): on an account such a chat runs with root's policy file,
        // which the program cannot change; it said the program "can turn
        // derm's gate off", true before G4.
        let c = json!({"boundary": "none", "agentUser": "derm-max", "driven": true});
        let marks = chat_marks(&c).join("; ");
        assert!(
            marks.contains("driven by a program; derm's gate from root's policy file"),
            "{marks}"
        );
        assert!(!marks.contains("can turn derm's gate off"), "{marks}");
        assert_eq!(running_row(&json!({"driven": true}))["driven"], true);
    }

    /// Step P (lane PC): an agent account's chat says what is not blocked
    /// and how its records start; the last hour names the project flags.
    #[test]
    fn pc_an_agent_account_chat_and_its_project_flags_are_named() {
        let d = json!({
            "running": true,
            "daemon": {"version": "0.0.0", "protocol": 1},
            "lastHour": {"events": 9, "flags": 0, "bySource": {"auditd": 4}, "chainOk": true,
                "collectorReachable": "unknown",
                "projectFlags": {"control": 2, "signinRead": 1, "netUnix": 3}},
            "chats": [
                {"chat": "derm-c1", "harness": "codex", "boundary": "none", "since": 0,
                 "alive": true, "agentUser": "derm-max"},
                {"chat": "derm-c2", "harness": "pi", "boundary": "none", "since": 0,
                 "alive": true, "agentUser": "derm-agent"},
            ],
            "chatsFrom": "report",
        });
        let text = render_daemon(&d);
        assert!(text.contains("as the agent account derm-max"), "{text}");
        assert!(
            text.contains("DNS and other Unix-socket ways out not blocked"),
            "{text}"
        );
        assert!(
            text.contains("derm-audit-feed rules --account max"),
            "{text}"
        );
        assert!(text.contains("as the agents' user derm-agent"), "{text}");
        assert_eq!(text.matches("--account").count(), 1, "{text}");
        assert!(
            text.contains("agent accounts, last hour: 2 run-later writes in a project home (project.control), 1 sign-in reads not by the harness (signin.read), 3 Unix-socket connects (net.unix)"),
            "{text}"
        );
        assert_eq!(account_slug_of("derm-agent-x"), None);
        assert_eq!(account_slug_of("derm-Max"), None);
        assert_eq!(account_slug_of("max"), None);
        assert_eq!(account_slug_of("derm-max-2"), Some("max-2"));
    }

    #[test]
    fn a_daemon_that_is_down_is_said_with_what_that_costs() {
        let t = render_daemon(&json!({"running": false, "error": "the daemon is not running (x)"}));
        assert!(
            t.contains("not reachable") && t.contains("no approver"),
            "{t}"
        );
    }

    #[test]
    fn an_os_feed_with_no_events_is_said_off() {
        let t = render_daemon(
            &json!({"running": true, "daemon": {"version": "0.0.0", "protocol": 1},
            "lastHour": {"events": 3, "flags": 0, "bySource": {"adapter": 3}, "chainOk": true, "collectorReachable": "unknown"},
            "chats": []}),
        );
        assert!(t.contains("os feed: off"), "{t}");
        assert!(t.contains("no chats started by derm run are open"), "{t}");
    }

    /// MW5-39 (Mac test w5, retest 12): the daemon's `alive` is the
    /// harness's pid, and `derm run` removes an sbx sandbox, stops its
    /// companion and waits up to 500 ms for its filter after the harness
    /// exits and before it posts `run.stop` (`run/mod.rs`), so a running
    /// sbx chat was shown as "gone, no run.stop" in that window. The line
    /// says what is known: the harness exited and no `run.stop` came yet.
    #[test]
    fn mw5_39_a_harness_gone_before_run_stop_is_not_called_gone() {
        let t = render_daemon(
            &json!({"running": true, "daemon": {"version": "0.0.0", "protocol": 1},
            "lastHour": {"events": 3, "flags": 0, "bySource": {"adapter": 3}, "chainOk": true, "collectorReachable": "unknown"},
            "chats": [{"chat": "r12-sbx2", "harness": "claude-code", "boundary": "sbx", "since": 0, "alive": false}]}),
        );
        assert!(!t.contains("gone, no run.stop"), "{t}");
        assert!(
            t.contains("harness exited, no run.stop yet")
                && t.contains("removing its sandbox")
                && t.contains("killed"),
            "{t}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn path_lookup_skips_relative_entries_and_non_executables() {
        let dir = std::env::temp_dir().join(format!("derm-path-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        let exe = dir.join("bin/pi");
        crate::test_exec::write_exec(&exe, b"#!/bin/sh\necho 'pi 1.4.0'\n", 0o755);
        std::fs::write(dir.join("bin/claude"), "x").unwrap();
        let path = format!(".:{}:", dir.join("bin").display());
        assert_eq!(find_on_path("pi", &path), Some(exe.clone()));
        assert_eq!(find_on_path("claude", &path), None, "not executable");
        assert_eq!(find_on_path("pi", ".:bin"), None, "relative entries only");
        assert_eq!(probe_version(&exe), "pi 1.4.0");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_probe_that_hangs_is_killed() {
        let dir = std::env::temp_dir().join(format!("derm-hang-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("slow");
        crate::test_exec::write_exec(&exe, b"#!/bin/sh\nexec sleep 30\n", 0o755);
        let t = std::time::Instant::now();
        assert!(probe_version(&exe).starts_with("no answer"));
        assert!(t.elapsed() < PROBE_TIMEOUT + Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_probe_that_exits_non_zero_is_not_an_install() {
        // Box test w2, BW4: /usr/bin/copilot is VS Code's shim, which says
        // "GitHub Copilot CLI was not found" and exits 127; `derm status` showed
        // it "on PATH" and the probe as "printed nothing".
        let dir = std::env::temp_dir().join(format!("derm-shim-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let shim = dir.join("copilot");
        crate::test_exec::write_exec(
            &shim,
            b"#!/bin/sh\necho 'GitHub Copilot CLI was not found' >&2\nexit 127\n",
            0o755,
        );
        let v = probe_version(&shim);
        assert_eq!(
            v,
            "exited 127, not a working install: GitHub Copilot CLI was not found"
        );
        let half = dir.join("half");
        crate::test_exec::write_exec(&half, b"#!/bin/sh\necho 'half 2.0'\nexit 1\n", 0o755);
        assert_eq!(
            probe_version(&half),
            "exited 1, not a working install: half 2.0"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_probe_returns_when_the_program_exits_even_if_its_child_holds_the_pipes() {
        // Fix pass 1's review, FP1-S5: `sleep 1d & exit 1` on PATH kept
        // `derm status --probe` waiting for a day, reading to the end of a pipe
        // the left-behind sleep still held.
        let dir = std::env::temp_dir().join(format!("derm-hold-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, body, want) in [
            (
                "holds-err",
                "#!/bin/sh\nsleep 30 &\necho 'held 1.0' >&2\nexit 1\n",
                "exited 1, not a working install: held 1.0",
            ),
            (
                "holds-out",
                "#!/bin/sh\nsleep 30 &\necho 'held 2.0'\nexit 0\n",
                "held 2.0",
            ),
        ] {
            let shim = dir.join(name);
            crate::test_exec::write_exec(&shim, body.as_bytes(), 0o755);
            let t = std::time::Instant::now();
            assert_eq!(probe_version(&shim), want);
            assert!(
                t.elapsed() < Duration::from_secs(3),
                "{name} took {:?}",
                t.elapsed()
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_probe_printing_escapes_is_cleaned() {
        let dir = std::env::temp_dir().join(format!("derm-esc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("loud");
        crate::test_exec::write_exec(
            &exe,
            b"#!/bin/sh\nprintf '\\033]0;owned\\007v1\\n'\n",
            0o755,
        );
        let v = probe_version(&exe);
        assert!(!v.contains('\x1b') && v.ends_with("v1"), "{v:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, unix))]
mod signin_status_tests {
    use super::*;

    /// Step S6: `derm status` names each sign-in's mode (as set, or the
    /// default), the named secrets, and what a chat running as you can still
    /// do to the file (case 89, S-C5); it opens no sign-in file.
    #[test]
    fn s6_status_names_each_mode_and_the_as_you_case() {
        use std::os::unix::fs::PermissionsExt;
        let h = std::env::temp_dir().join(format!("derm-st-signin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&h);
        std::fs::create_dir_all(h.join(".derm")).unwrap();
        let p = h.join(".derm/settings.json");
        std::fs::write(
            &p,
            r#"{"version":1,"signin":{"codex":"ask","secrets":{"gh":"auto"}}}"#,
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let v = signin_state(Some(&h), None);
        assert_eq!(v["modes"]["codex"], "ask");
        assert_eq!(v["modes"]["claude-code"], "default");
        assert_eq!(v["secrets"]["gh"], "auto");
        let t = render_signin(&v);
        assert!(t.contains("codex: ask (set)"), "{t}");
        assert!(
            t.contains("claude-code: default (auto at a terminal"),
            "{t}"
        );
        assert!(t.contains("secret gh: auto (set)"), "{t}");
        assert!(t.contains("--boundary none runs as you"), "{t}");
        // Review SR2-8: a cut read of the renewals is said.
        let mut cut = v.clone();
        cut["lastRenewalsCut"] = serde_json::json!(true);
        assert!(
            render_signin(&cut).contains("read was cut"),
            "{}",
            render_signin(&cut)
        );
        // Review SR-5: call 25's default is said to be no boundary.
        assert!(
            t.contains("the default is a convenience, not a boundary"),
            "{t}"
        );
        // Nor is a mode that is set (Tony's C23).
        assert!(
            t.contains("do not hold against a program running as you"),
            "{t}"
        );
        let _ = std::fs::remove_dir_all(&h);
    }

    /// P2B-9 (P2 box test, low): derm's record of a renewal is a connection
    /// it admitted to the sign-in host; it reads none of the bytes, so it
    /// cannot say the vendor renewed (after Codex's logout, OpenAI refused
    /// the revoked token on an admitted connection, and the line said
    /// "last renewal"). The line says what derm saw.
    #[test]
    fn p2b_9_the_last_renewal_line_says_only_what_derm_saw() {
        let v = serde_json::json!({
            "modes": {},
            "secrets": {},
            "lastRenewals": [{"account": "derm-box", "harness": "codex", "at": 0}],
        });
        let t = render_signin(&v);
        assert!(t.contains("whether the vendor renewed is not read"), "{t}");
        assert!(!t.contains("last renewal through"), "{t}");
    }
}
