//! The daemon as a process: the binary, its files, its lock, a restart.
// The daemon over a Unix socket; its Windows twin is lane Z's
// `tests/windows/` (the named pipe).
#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_derm-daemon");

struct Dirs {
    root: PathBuf,
}

impl Dirs {
    fn new() -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "tkd-svc-{}-{}",
            std::process::id(),
            &derm_core::token::mint().unwrap()[..12]
        ));
        std::fs::create_dir_all(&root).unwrap();
        Dirs { root }
    }
    fn run(&self) -> PathBuf {
        self.root.join("run/derm")
    }
    fn socket(&self) -> PathBuf {
        self.run().join("daemon.sock")
    }
    fn data(&self) -> PathBuf {
        self.root.join("data")
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn start(d: &Dirs) -> Child {
    let child = Command::new(BIN)
        .args(["--foreground", "--socket"])
        .arg(d.socket())
        .arg("--data-dir")
        .arg(d.data())
        .env_remove("DERM_LOG_CONTENT")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while UnixStream::connect(d.socket()).is_err() {
        assert!(Instant::now() < deadline, "the daemon did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    child
}

fn stop(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn mode(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
}

fn session(d: &Dirs) -> (UnixStream, BufReader<UnixStream>) {
    let token = std::fs::read_to_string(d.run().join("daemon.token")).unwrap();
    let s = UnixStream::connect(d.socket()).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut w = s.try_clone().unwrap();
    let mut r = BufReader::new(s);
    writeln!(
        w,
        "{}",
        json!({"op": "hello", "token": token.trim(), "client": "test"})
    )
    .unwrap();
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    let reply: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(reply["scope"], "daemon", "{reply}");
    (w, r)
}

fn ask(w: &mut UnixStream, r: &mut BufReader<UnixStream>, v: Value) -> Value {
    writeln!(w, "{v}").unwrap();
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

#[test]
fn files_are_private_and_a_second_daemon_is_refused() {
    let d = Dirs::new();
    let child = start(&d);
    assert_eq!(mode(&d.run()), 0o700);
    assert_eq!(mode(&d.data()), 0o700);
    for name in ["daemon.sock", "daemon.pid", "daemon.token", "otlp.endpoint"] {
        assert_eq!(mode(&d.run().join(name)), 0o600, "{name}");
    }
    let token = std::fs::read_to_string(d.run().join("daemon.token")).unwrap();
    assert!(derm_core::token::well_formed(token.trim()));
    let endpoint = std::fs::read_to_string(d.run().join("otlp.endpoint")).unwrap();
    assert!(
        derm_daemon::otel_receiver::loopback_endpoint(endpoint.trim()),
        "{endpoint}"
    );
    let pid = std::fs::read_to_string(d.run().join("daemon.pid")).unwrap();
    assert_eq!(pid.trim(), child.id().to_string());
    // A second daemon on the same folder stops before touching a file.
    let out = Command::new(BIN)
        .args(["--foreground", "--socket"])
        .arg(d.socket())
        .arg("--data-dir")
        .arg(d.data())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("already runs"));
    assert_eq!(
        std::fs::read_to_string(d.run().join("daemon.token")).unwrap(),
        token,
        "the running daemon's token is untouched"
    );
    stop(child);
}

#[test]
fn bad_arguments_exit_2() {
    for args in [
        vec![],
        vec!["--background"],
        vec!["--foreground", "--socket"],
        vec!["--foreground", "--socket", "relative/daemon.sock"],
    ] {
        let out = Command::new(BIN).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        // derm's test-home guard ends with 2 too.
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!err.contains("so that a test does not use"), "{err}");
    }
}

#[test]
fn a_restart_keeps_the_log_chained_and_rotates_the_token() {
    let d = Dirs::new();
    let child = start(&d);
    let first_token = std::fs::read_to_string(d.run().join("daemon.token")).unwrap();
    let (mut w, mut r) = session(&d);
    for id in ["e1", "e2"] {
        let reply = ask(
            &mut w,
            &mut r,
            json!({"op": "event", "event": {
                "id": id, "at": 0, "chatId": "c", "harness": "pi", "source": "adapter",
                "kind": "tool.call", "summary": "", "detail": {}
            }}),
        );
        assert_eq!(reply["ok"], true);
    }
    // Let the writer thread reach the disk before the kill.
    std::thread::sleep(Duration::from_millis(300));
    stop(child);
    // A killed daemon leaves its socket and pid file; the next one replaces
    // them.
    assert!(d.socket().exists());
    let child = start(&d);
    let second_token = std::fs::read_to_string(d.run().join("daemon.token")).unwrap();
    assert_ne!(first_token, second_token, "a new token each start");
    let (mut w, mut r) = session(&d);
    ask(
        &mut w,
        &mut r,
        json!({"op": "event", "event": {
            "id": "e3", "at": 0, "chatId": "c", "harness": "pi", "source": "adapter",
            "kind": "tool.call", "summary": "", "detail": {}
        }}),
    );
    let mut report = Value::Null;
    for _ in 0..50 {
        report = ask(
            &mut w,
            &mut r,
            json!({"op": "report", "since": 0, "until": i64::MAX}),
        )["report"]
            .clone();
        if report["events"] == 3 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(report["events"], 3, "{report}");
    assert_eq!(
        report["chainOk"], true,
        "the chain continues across the restart"
    );
    stop(child);
}

fn hello_with(d: &Dirs, token: &str) -> Value {
    let s = UnixStream::connect(d.socket()).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut w = s.try_clone().unwrap();
    let mut r = BufReader::new(s);
    ask(
        &mut w,
        &mut r,
        json!({"op": "hello", "token": token, "client": "test"}),
    )
}

/// Box finding BX8 (integration w2): a daemon restart used to kill every
/// chat token and move the OTLP port, so a running chat's feed ended. Chats
/// whose harness still runs keep their tokens and, when it is free, the
/// port; a chat whose harness has gone does not come back.
#[test]
fn a_restart_keeps_a_running_chat_and_its_otlp_port() {
    let d = Dirs::new();
    let daemon = start(&d);
    let endpoint = std::fs::read_to_string(d.run().join("otlp.endpoint")).unwrap();
    let (mut w, mut r) = session(&d);
    let mut harness = Command::new("sleep").arg("60").spawn().unwrap();
    let mut gone = Command::new("sleep").arg("60").spawn().unwrap();
    let mut chat = |id: &str, pid: u32| -> String {
        let t = ask(
            &mut w,
            &mut r,
            json!({"op": "token.mint", "chat": id, "harness": "pi"}),
        );
        let token = t["token"].as_str().unwrap().to_string();
        let started = ask(
            &mut w,
            &mut r,
            json!({"op": "event", "event": {
                "id": format!("start-{id}"), "at": 0, "chatId": id, "harness": "pi",
                "source": "run", "kind": "run.start", "summary": "", "detail": {"cwd": "/tmp"},
                "pid": pid
            }}),
        );
        assert_eq!(started["ok"], true, "{started}");
        token
    };
    let running = chat("chat-running", harness.id());
    let ended = chat("chat-gone", gone.id());
    drop((w, r));
    gone.kill().unwrap();
    gone.wait().unwrap();
    stop(daemon);
    let daemon = start(&d);
    let again = std::fs::read_to_string(d.run().join("otlp.endpoint")).unwrap();
    assert_eq!(again, endpoint, "the OTLP port came back");
    let back = hello_with(&d, &running);
    assert_eq!(back["scope"], "chat", "{back}");
    assert_eq!(back["chat"], "chat-running");
    assert_eq!(hello_with(&d, &ended)["error"], "bad token");
    // Its run.stop still revokes it.
    let (mut w, mut r) = session(&d);
    let stopped = ask(
        &mut w,
        &mut r,
        json!({"op": "event", "event": {
            "id": "stop-running", "at": 0, "chatId": "chat-running", "harness": "pi",
            "source": "run", "kind": "run.stop", "summary": "", "detail": {}, "pid": harness.id()
        }}),
    );
    assert_eq!(stopped["ok"], true, "{stopped}");
    assert_eq!(hello_with(&d, &running)["error"], "bad token");
    let state = d.run().join("chats.json");
    assert_eq!(mode(&state), 0o600);
    let text = std::fs::read_to_string(&state).unwrap();
    assert!(
        !text.contains(&running) && !text.contains(&ended),
        "no token in the file"
    );
    let _ = harness.kill();
    let _ = harness.wait();
    stop(daemon);
}

/// Integration w5's close (lane T's T-7, lane V's V-4, lane S's request 7):
/// `report.running` carries what a chat's `run.start` said about its
/// boundary choice, io_uring, the tap and content capture, cut to size, and
/// keeps it across a restart, so `derm status` can say "runs as you",
/// "io_uring not audited" and "untapped" per chat (cases 127 to 129).
#[test]
fn report_running_carries_the_wave_5_marks_across_a_restart() {
    let d = Dirs::new();
    let daemon = start(&d);
    let (mut w, mut r) = session(&d);
    let mut harness = Command::new("sleep").arg("60").spawn().unwrap();
    let long = "x".repeat(500);
    let started = ask(
        &mut w,
        &mut r,
        json!({"op": "event", "event": {
            "id": "start-m", "at": 0, "chatId": "chat-m", "harness": "pi",
            "source": "run", "kind": "run.start", "summary": "",
            "detail": {"cwd": "/tmp", "boundary": "none",
                "boundaryChoice": {"chosen": "none", "named": false, "answeredBy": "terminal",
                    "reasons": [{"boundary": "sbx", "why": long}], "preAnswer": null},
                "ioUring": "not-audited", "sbxKit": {"added": false, "why": long},
                "tap": {"on": false, "reason": "no-tap-flag"},
                "content": {"on": true, "retentionDays": 3},
                "runsAs": "derm-agent",
                "agentUser": {"how": "sudo", "uid": 997, "user": "derm-agent", "os": "macos",
                    "ungatedByFlag": true, "drivenByProgram": true}},
            "pid": harness.id()
        }}),
    );
    assert_eq!(started["ok"], true, "{started}");
    let running = |w: &mut _, r: &mut _| -> Vec<Value> {
        let rep = ask(
            w,
            r,
            json!({"op": "report", "since": 0, "until": i64::MAX / 2}),
        );
        rep["report"]["running"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    };
    let want = json!({
        "boundaryChoice": {"chosen": "none", "named": false, "answeredBy": "terminal"},
        "ioUring": "not-audited",
        "sbxKit": {"added": false},
        "tap": {"on": false, "reason": "no-tap-flag"},
        "content": {"on": true, "retentionDays": 3},
    });
    let rows = running(&mut w, &mut r);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["ungated"], true, "{}", rows[0]);
    assert_eq!(rows[0]["driven"], true, "{}", rows[0]);
    for k in ["boundaryChoice", "ioUring", "sbxKit", "tap", "content"] {
        assert_eq!(rows[0][k], want[k], "{k} in {}", rows[0]);
    }
    // Box test w5, BW5-16: the agents' user the chat runs as.
    assert_eq!(rows[0]["agentUser"], "derm-agent", "{}", rows[0]);
    // C33 (a): started with `--ungated`.
    assert_eq!(rows[0]["ungated"], true, "{}", rows[0]);
    assert_eq!(rows[0]["driven"], true, "{}", rows[0]);
    // The account's system, by which `derm status` words a Mac's chat.
    assert_eq!(rows[0]["agentOs"], "macos", "{}", rows[0]);
    // The reasons' text stays in the record, not in the running list.
    assert!(!rows[0].to_string().contains(&long));
    drop((w, r));
    stop(daemon);
    let daemon = start(&d);
    let (mut w, mut r) = session(&d);
    let rows = running(&mut w, &mut r);
    assert_eq!(rows.len(), 1, "{rows:?}");
    for k in ["boundaryChoice", "ioUring", "sbxKit", "tap", "content"] {
        assert_eq!(rows[0][k], want[k], "after a restart: {k} in {}", rows[0]);
    }
    assert_eq!(rows[0]["agentOs"], "macos", "after a restart: {}", rows[0]);
    let _ = harness.kill();
    let _ = harness.wait();
    stop(daemon);
}

/// C38 (b): `driven` counts the running chats a program drives, for derm's
/// Orca panel, without a report's cost; daemon scope only.
#[test]
fn c38_driven_counts_running_chats_a_program_drives() {
    let d = Dirs::new();
    let daemon = start(&d);
    let (mut w, mut r) = session(&d);
    let mut harness = Command::new("sleep").arg("60").spawn().unwrap();
    let count =
        |w: &mut _, r: &mut _| ask(w, r, json!({"op": "driven"}))["report"]["driven"].clone();
    assert_eq!(count(&mut w, &mut r), 0);
    for (chat, driven) in [("chat-d", true), ("chat-p", false)] {
        let started = ask(
            &mut w,
            &mut r,
            json!({"op": "event", "event": {
                "id": format!("start-{chat}"), "at": 0, "chatId": chat, "harness": "codex",
                "source": "run", "kind": "run.start", "summary": "",
                "detail": {"cwd": "/tmp", "boundary": "none",
                    "agentUser": {"user": "derm-max", "drivenByProgram": driven}},
                "pid": harness.id()
            }}),
        );
        assert_eq!(started["ok"], true, "{started}");
    }
    assert_eq!(count(&mut w, &mut r), 1);
    // A harness that has gone counts no more, with or without its run.stop.
    let _ = harness.kill();
    let _ = harness.wait();
    assert_eq!(count(&mut w, &mut r), 0);
    stop(daemon);
}

/// Box test w2, BW3: `derm status` lost a running chat behind newer events
/// because it read run starts from the tail's backlog. `report` now carries
/// the daemon's own list of running chats, and it survives a restart with
/// what the chat's `run.start` said.
#[test]
fn report_lists_running_chats_across_a_restart_and_drops_a_stopped_one() {
    let d = Dirs::new();
    let daemon = start(&d);
    let (mut w, mut r) = session(&d);
    let mut harness = Command::new("sleep").arg("60").spawn().unwrap();
    let started = ask(
        &mut w,
        &mut r,
        json!({"op": "event", "event": {
            "id": "start-r", "at": 0, "chatId": "chat-r", "harness": "opencode",
            "source": "run", "kind": "run.start", "summary": "",
            "detail": {"cwd": "/tmp", "boundary": "none", "dangerousFlags": ["--yolo"]},
            "pid": harness.id()
        }}),
    );
    assert_eq!(started["ok"], true, "{started}");
    let running = |w: &mut _, r: &mut _| -> Vec<Value> {
        let rep = ask(
            w,
            r,
            json!({"op": "report", "since": 0, "until": i64::MAX / 2}),
        );
        rep["report"]["running"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    };
    let rows = running(&mut w, &mut r);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["chat"], "chat-r");
    assert_eq!(rows[0]["harness"], "opencode");
    assert_eq!(rows[0]["boundary"], "none");
    assert_eq!(rows[0]["alive"], true);
    assert_eq!(rows[0]["fullAccessFlags"], json!(["--yolo"]));
    drop((w, r));
    stop(daemon);
    let daemon = start(&d);
    let (mut w, mut r) = session(&d);
    let rows = running(&mut w, &mut r);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(
        (rows[0]["chat"].as_str(), rows[0]["boundary"].as_str()),
        (Some("chat-r"), Some("none"))
    );
    let stopped = ask(
        &mut w,
        &mut r,
        json!({"op": "event", "event": {
            "id": "stop-r", "at": 0, "chatId": "chat-r", "harness": "opencode",
            "source": "run", "kind": "run.stop", "summary": "", "detail": {}, "pid": harness.id()
        }}),
    );
    assert_eq!(stopped["ok"], true, "{stopped}");
    assert!(running(&mut w, &mut r).is_empty());
    let _ = harness.kill();
    let _ = harness.wait();
    stop(daemon);
}

/// Lane S's request 1 (integration w5, phase 2): the daemon publishes its
/// model tap as `tap.endpoint`, private and loopback, beside `otlp.endpoint`,
/// and a restart keeps the tap's port when it is free (case 86).
#[test]
fn the_tap_endpoint_is_published_private_and_kept_across_a_restart() {
    let d = Dirs::new();
    let child = start(&d);
    let file = d.run().join("tap.endpoint");
    assert_eq!(mode(&file), 0o600);
    let first = std::fs::read_to_string(&file).unwrap();
    let url = first.trim();
    let port = url
        .strip_prefix("http://127.0.0.1:")
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("loopback http with a port: {url}"));
    assert!(port > 0);
    stop(child);
    let child = start(&d);
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        first,
        "the tap's port came back"
    );
    stop(child);
}

/// Fix pass 6 (note BE section 2.2 and 2.3, Tony's call of 15 Nov): the
/// daemon's taint lived in memory only, so a restart (a service manager's,
/// within seconds) answered a running chat with an empty state and the
/// default verdict, which lowered its taint. A restarted daemon takes back
/// the state and the verdict of every chat still running, and none of a
/// chat that has gone.
#[test]
fn a_restart_keeps_a_running_chats_taint_and_verdict() {
    let d = Dirs::new();
    let daemon = start(&d);
    let (mut w, mut r) = session(&d);
    let mut harness = Command::new("sleep").arg("60").spawn().unwrap();
    let mut gone = Command::new("sleep").arg("60").spawn().unwrap();
    let mut chat = |id: &str, pid: u32| -> String {
        let t = ask(
            &mut w,
            &mut r,
            json!({"op": "token.mint", "chat": id, "harness": "claude-code"}),
        );
        let token = t["token"].as_str().unwrap().to_string();
        let started = ask(
            &mut w,
            &mut r,
            json!({"op": "event", "event": {
                "id": format!("start-{id}"), "at": 0, "chatId": id, "harness": "claude-code",
                "source": "run", "kind": "run.start", "summary": "",
                "detail": {"cwd": "/tmp", "taint": {"verdict": "deny", "from": "flag"}},
                "pid": pid
            }}),
        );
        assert_eq!(started["ok"], true, "{started}");
        token
    };
    let running = chat("chat-tr", harness.id());
    let ended = chat("chat-tg", gone.id());
    drop((w, r));
    let mark = |token: &str, chat: &str| {
        let s = UnixStream::connect(d.socket()).unwrap();
        let mut w = s.try_clone().unwrap();
        let mut r = BufReader::new(s);
        let hello = ask(
            &mut w,
            &mut r,
            json!({"op": "hello", "token": token, "client": "test"}),
        );
        assert_eq!(hello["scope"], "chat", "{hello}");
        let m = json!({"id": format!("m-{chat}"), "reason": "untrusted-content", "kind": "web", "tool": "webfetch"});
        let added = ask(
            &mut w,
            &mut r,
            json!({"op": "taint", "chat": chat, "hosts": [], "add": {"v": 1, "marks": [m]}}),
        );
        assert_eq!(added["ok"], true, "{added}");
        assert_eq!(added["verdict"], "deny", "{added}");
    };
    mark(&running, "chat-tr");
    mark(&ended, "chat-tg");
    gone.kill().unwrap();
    gone.wait().unwrap();
    stop(daemon);
    let daemon = start(&d);
    let s = UnixStream::connect(d.socket()).unwrap();
    let mut w = s.try_clone().unwrap();
    let mut r = BufReader::new(s);
    let hello = ask(
        &mut w,
        &mut r,
        json!({"op": "hello", "token": running, "client": "test"}),
    );
    assert_eq!(hello["scope"], "chat", "{hello}");
    let back = ask(
        &mut w,
        &mut r,
        json!({"op": "taint", "chat": "chat-tr", "hosts": []}),
    );
    assert_eq!(back["ok"], true, "{back}");
    assert_eq!(back["state"]["marks"][0]["id"], "m-chat-tr", "{back}");
    assert_eq!(back["verdict"], "deny", "{back}");
    assert_eq!(back["from"], "flag", "{back}");
    // The gone chat's taint did not come back (its token neither).
    let state = std::fs::read_to_string(d.run().join("chats.json")).unwrap();
    assert!(!state.contains("m-chat-tg"), "{state}");
    let _ = harness.kill();
    let _ = harness.wait();
    stop(daemon);
}
