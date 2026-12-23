//! The daemon over its socket, as clients use it (`contracts/daemon-protocol.md`).
//! Each test runs its own daemon on a temporary socket and log folder.
// The daemon over a Unix socket; its Windows twin is lane Z's
// `tests/windows/` (the named pipe).
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use derm_daemon::activity::store::ActivityLog;
use derm_daemon::daemon::{Daemon, MAX_PENDING_LINES};
use serde_json::{json, Value};

const DAEMON_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct Fixture {
    root: PathBuf,
    socket: PathBuf,
    daemon: Arc<Daemon>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn fixture() -> Fixture {
    let root = std::env::temp_dir().join(format!(
        "tkd-{}-{}",
        std::process::id(),
        &derm_core::token::mint().unwrap()[..12]
    ));
    std::fs::create_dir_all(&root).unwrap();
    let data = root.join("data");
    let log: &'static ActivityLog = Box::leak(Box::new(ActivityLog::start(data.join("activity"))));
    let daemon = Daemon::new(DAEMON_TOKEN, log, &data, false).unwrap();
    let socket = root.join("run/derm/daemon.sock");
    let listener = derm_daemon::socket::bind(&socket).unwrap();
    let serving = daemon.clone();
    std::thread::spawn(move || derm_daemon::socket::serve(listener, serving));
    Fixture {
        root,
        socket,
        daemon,
    }
}

struct Client {
    w: UnixStream,
    r: BufReader<UnixStream>,
}

impl Client {
    fn connect(f: &Fixture) -> Client {
        let s = UnixStream::connect(&f.socket).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        Client {
            w: s.try_clone().unwrap(),
            r: BufReader::new(s),
        }
    }

    fn hello(f: &Fixture, token: &str) -> (Client, Value) {
        let mut c = Client::connect(f);
        let reply = c.ask(json!({"op": "hello", "token": token, "client": "test"}));
        (c, reply)
    }

    fn daemon(f: &Fixture) -> Client {
        let (c, reply) = Client::hello(f, DAEMON_TOKEN);
        assert_eq!(reply["scope"], "daemon", "{reply}");
        c
    }

    fn send(&mut self, v: Value) {
        writeln!(self.w, "{v}").unwrap();
    }

    fn recv(&mut self) -> Value {
        let mut line = String::new();
        self.r.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}"))
    }

    fn ask(&mut self, v: Value) -> Value {
        self.send(v);
        self.recv()
    }

    /// `ask`, with a longer wait for the reply: a report over thousands of
    /// events took past the 10 s read timeout on CI's macOS runner (run
    /// 43474083257, `WouldBlock` at `recv`; Rust's `set_read_timeout` docs:
    /// "Unix typically returns an error of the kind `WouldBlock`").
    fn ask_slow(&mut self, v: Value, wait: Duration) -> Value {
        self.r.get_ref().set_read_timeout(Some(wait)).unwrap();
        let reply = self.ask(v);
        self.r
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        reply
    }

    fn closed(&mut self) -> bool {
        let mut buf = [0u8; 1];
        matches!(self.r.read(&mut buf), Ok(0))
    }

    fn try_recv(&mut self, wait: Duration) -> Option<Value> {
        self.r.get_ref().set_read_timeout(Some(wait)).unwrap();
        let mut line = String::new();
        let got = self.r.read_line(&mut line);
        self.r
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        match got {
            Ok(n) if n > 0 => Some(serde_json::from_str(&line).unwrap()),
            _ => None,
        }
    }
}

fn mint(c: &mut Client, chat: &str, harness: &str) -> String {
    let r = c.ask(json!({"op": "token.mint", "chat": chat, "harness": harness}));
    assert_eq!(r["ok"], true, "{r}");
    r["token"].as_str().unwrap().to_string()
}

/// Marks `chat` as started by `derm run` under srt (lane V, S2 part b: a `yes`
/// for a chat with no `run.start`, or one that runs as you, needs the
/// person's password). The harness pid is a child that sleeps, so the test
/// process is not taken for a chat's harness. Kill the child when done.
fn started_under_srt(d: &mut Client, chat: &str) -> std::process::Child {
    let child = std::process::Command::new("sleep")
        .arg("120")
        .spawn()
        .unwrap();
    let r = d.ask(json!({"op": "event", "event": {
        "id": format!("run-start-{chat}"), "at": 0, "chatId": chat, "harness": "claude-code",
        "source": "run", "kind": "run.start", "summary": "",
        "detail": {"boundary": "srt", "cwd": "/tmp"}, "pid": child.id()
    }}));
    assert_eq!(r["ok"], true, "{r}");
    child
}

fn event(id: &str, chat: &str, source: &str, kind: &str, detail: Value) -> Value {
    json!({"op": "event", "event": {
        "id": id, "at": 0, "chatId": chat, "harness": "pi", "source": source,
        "kind": kind, "summary": id, "detail": detail
    }})
}

#[test]
fn a_first_line_that_is_not_hello_or_a_bad_token_closes() {
    let f = fixture();
    let mut c = Client::connect(&f);
    assert_eq!(c.ask(json!({"op": "tail"}))["error"], "hello first");
    assert!(c.closed());
    let mut c = Client::connect(&f);
    c.send(json!("not an object"));
    assert_eq!(c.recv()["error"], "hello first");
    assert!(c.closed());
    // Well formed, but no daemon or chat token.
    let (mut c, r) = Client::hello(&f, &"2".repeat(64));
    assert_eq!(r["error"], "bad token");
    assert!(c.closed());
    let (mut c, r) = Client::hello(&f, "short");
    assert_eq!(r["error"], "bad token");
    assert!(c.closed());
    let (mut c, r) = Client::hello(&f, &DAEMON_TOKEN.to_uppercase());
    assert_eq!(r["error"], "bad token", "tokens are lowercase hex");
    assert!(c.closed());
}

#[test]
fn the_daemon_token_gets_daemon_scope_and_a_minted_one_chat_scope() {
    let f = fixture();
    let (mut d, r) = Client::hello(&f, DAEMON_TOKEN);
    assert_eq!(r["ok"], true);
    assert_eq!(r["daemon"]["protocol"], 1);
    assert_eq!(r["daemon"]["pid"], std::process::id());
    assert_eq!(
        d.ask(json!({"op": "hello", "token": DAEMON_TOKEN, "client": "x"}))["error"],
        "hello once"
    );
    let token = mint(&mut d, "chat-b", "pi");
    assert!(derm_core::token::well_formed(&token));
    assert_ne!(mint(&mut d, "chat-b", "pi"), token, "every mint is fresh");
    let (_c, r) = Client::hello(&f, &token);
    assert_eq!(r, json!({"ok": true, "scope": "chat", "chat": "chat-b"}));
    // Mint refuses what it cannot name.
    let r = d.ask(json!({"op": "token.mint", "chat": "chat b", "harness": "pi"}));
    assert_eq!(r["ok"], false);
    let r = d.ask(json!({"op": "token.mint", "chat": "c", "harness": "Pi"}));
    assert_eq!(r["error"], "unknown harness");
}

#[test]
fn a_chat_token_cannot_mint_report_or_approve_as_the_daemon() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let token = mint(&mut d, "chat-b", "codex");
    let (mut c, _) = Client::hello(&f, &token);
    assert_eq!(
        c.ask(json!({"op": "token.mint", "chat": "x", "harness": "pi"}))["error"],
        "token.mint needs daemon scope"
    );
    assert_eq!(
        c.ask(json!({"op": "report", "since": 0, "until": 1}))["error"],
        "report needs daemon scope"
    );
    assert_eq!(
        c.ask(json!({"op": "approver"}))["error"],
        "approver needs daemon scope"
    );
    assert_eq!(
        c.ask(json!({"op": "answer", "id": "a", "answer": "yes"}))["error"],
        "not an approver"
    );
    // The connection stays open after each refusal.
    assert_eq!(
        c.ask(json!({"op": "tail"}))["error"],
        "tail needs daemon scope or a chat filter"
    );
}

#[test]
fn bad_lines_are_answered_and_a_long_line_closes() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let r = d.ask(json!({"op": "shutdown"}));
    assert_eq!(r["ok"], false);
    assert!(r["error"].as_str().unwrap().starts_with("bad line"));
    let r = d.ask(json!({"op": "approver", "force": true}));
    assert_eq!(r["ok"], false, "unknown fields are refused, not ignored");
    writeln!(d.w, "{{not json").unwrap();
    assert_eq!(d.recv()["ok"], false);
    // Still serving.
    assert_eq!(d.ask(json!({"op": "approver"}))["ok"], true);
    let mut d = Client::daemon(&f);
    let long = format!(
        "{{\"op\":\"tail\",\"chat\":\"{}\"}}\n",
        "x".repeat(1024 * 1024)
    );
    d.w.write_all(long.as_bytes()).unwrap();
    assert_eq!(d.recv()["error"], "line too long");
    assert!(d.closed());
}

#[test]
fn a_chat_posts_only_into_its_own_chat_and_only_telemetry() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let token = mint(&mut d, "chat-b", "pi");
    let (mut c, _) = Client::hello(&f, &token);
    let r = c.ask(json!({"op": "event", "event": {
        "id": "pi-7", "at": 42, "chatId": "someone-else", "harness": "claude-code",
        "source": "adapter", "kind": "tool.call", "summary": "exa/search ok",
        "detail": {"trust": "client"}
    }}));
    assert_eq!(r, json!({"ok": true, "id": "pi-7"}));
    for source in ["eslogger", "auditd", "cua", "run", "approval"] {
        let r = c.ask(event("x", "chat-b", source, "exec", json!({})));
        assert_eq!(r["ok"], false, "{source}");
    }
    let r = c.ask(event("", "chat-b", "adapter", "tool.call", json!({})));
    assert_eq!(r["error"], "event id is empty");
    // The daemon scope may post a kernel feed, never an approval record.
    assert_eq!(
        d.ask(event("a1", "chat-b", "auditd", "exec", json!({})))["ok"],
        true
    );
    assert_eq!(
        d.ask(event("a2", "chat-b", "approval", "approval", json!({})))["ok"],
        false
    );
    let (mut t, _) = Client::hello(&f, DAEMON_TOKEN);
    assert_eq!(
        t.ask(json!({"op": "tail", "since": 0, "chat": "chat-b"}))["ok"],
        true
    );
    let first = t.recv();
    let e = &first["event"];
    assert_eq!(e["id"], "pi-7");
    assert_eq!(e["chatId"], "chat-b", "overwritten from the token");
    assert_eq!(e["harness"], "pi", "overwritten from the token");
    assert_eq!(
        e["detail"]["harnessAt"], 42,
        "the client's time is kept apart"
    );
    assert!(
        e["at"].as_i64().unwrap() > 1_700_000_000_000,
        "stamped on receipt"
    );
}

#[test]
fn tail_streams_a_backlog_then_live_events_for_its_filter() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    d.ask(event("old-1", "chat-a", "adapter", "tool.call", json!({})));
    d.ask(event("old-2", "chat-b", "adapter", "tool.call", json!({})));
    let token = mint(&mut d, "chat-a", "pi");
    let (mut c, _) = Client::hello(&f, &token);
    assert_eq!(
        c.ask(json!({"op": "tail", "chat": "chat-b"}))["error"],
        "a chat token tails only its own chat"
    );
    assert_eq!(
        c.ask(json!({"op": "tail", "since": 0, "chat": "chat-a"}))["ok"],
        true
    );
    assert_eq!(c.recv()["event"]["id"], "old-1");
    d.ask(event("live-b", "chat-b", "adapter", "tool.call", json!({})));
    d.ask(event("live-a", "chat-a", "adapter", "tool.call", json!({})));
    assert_eq!(
        c.recv()["event"]["id"],
        "live-a",
        "chat-b's event never reaches chat-a"
    );
    // A daemon tail with no filter and no `since`: live only, every chat.
    let mut all = Client::daemon(&f);
    assert_eq!(all.ask(json!({"op": "tail"}))["ok"], true);
    assert!(
        all.try_recv(Duration::from_millis(200)).is_none(),
        "no backlog"
    );
    d.ask(event("live-c", "chat-c", "adapter", "tool.call", json!({})));
    assert_eq!(all.recv()["event"]["id"], "live-c");
}

#[test]
fn a_tail_backlog_holds_the_last_copy_per_id() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    d.ask(event(
        "call-1",
        "c1",
        "adapter",
        "tool.call",
        json!({"n": 1}),
    ));
    d.ask(event("call-1", "c1", "otel", "tool.call", json!({"n": 2})));
    // Another chat's record under the same id stays its own.
    d.ask(event(
        "call-1",
        "c2",
        "adapter",
        "tool.call",
        json!({"n": 3}),
    ));
    let mut t = Client::daemon(&f);
    t.ask(json!({"op": "tail", "since": 0}));
    let a = t.recv();
    let b = t.recv();
    assert!(t.try_recv(Duration::from_millis(200)).is_none());
    let mut got = vec![
        (
            a["event"]["chatId"].clone(),
            a["event"]["detail"]["n"].clone(),
        ),
        (
            b["event"]["chatId"].clone(),
            b["event"]["detail"]["n"].clone(),
        ),
    ];
    got.sort_by_key(|(c, _)| c.to_string());
    assert_eq!(got, vec![(json!("c1"), json!(2)), (json!("c2"), json!(3))]);
}

#[test]
fn a_chat_token_cannot_replace_a_gate_decision() {
    // Integration w1's security finding S9. The hook posts its decision
    // with the chat token; the agent holds the same token (case 66).
    // Integration w2's review (W2-S3): the agent can also post first, so a
    // second copy is never dropped. It is kept under its own id and the
    // daemon records a `gate.conflict` that names both.
    let f = fixture();
    let mut d = Client::daemon(&f);
    let token = mint(&mut d, "c1", "claude-code");
    let (mut first, _) = Client::hello(&f, &token);
    let r = first.ask(event(
        "claude-code-t1-decision",
        "c1",
        "adapter",
        "approval",
        json!({"decision": "allow"}),
    ));
    assert_eq!(r["ok"], true, "{r}");
    let (mut second, _) = Client::hello(&f, &token);
    for (source, kind, decision) in [
        ("adapter", "approval", "deny"),
        ("otel", "approval", "deny"),
        ("otel", "tool.call", "allow"),
    ] {
        let r = second.ask(event(
            "claude-code-t1-decision",
            "c1",
            source,
            kind,
            json!({"decision": decision}),
        ));
        assert_eq!(r["ok"], true, "{source} {kind}: {r}");
        let kept = r["id"].as_str().unwrap().to_string();
        assert!(
            kept.starts_with("claude-code-t1-decision-conflict-"),
            "{kept}"
        );
    }
    let mut t = Client::daemon(&f);
    t.ask(json!({"op": "tail", "since": 0}));
    let mut seen = Vec::new();
    while let Some(line) = t.try_recv(Duration::from_millis(300)) {
        seen.push(line["event"].clone());
    }
    let original: Vec<_> = seen
        .iter()
        .filter(|e| e["id"] == "claude-code-t1-decision")
        .collect();
    assert_eq!(original.len(), 1, "{seen:?}");
    assert_eq!(original[0]["detail"]["decision"], "allow");
    let copies: Vec<_> = seen
        .iter()
        .filter(|e| {
            e["id"]
                .as_str()
                .is_some_and(|i| i.starts_with("claude-code-t1-decision-conflict-"))
        })
        .collect();
    assert_eq!(copies.len(), 3, "{seen:?}");
    for c in &copies {
        assert_eq!(c["chatId"], "c1");
        assert_eq!(c["detail"]["conflictsWith"], "claude-code-t1-decision");
    }
    let flags: Vec<_> = seen
        .iter()
        .filter(|e| e["kind"] == "gate.conflict")
        .collect();
    assert_eq!(flags.len(), 3, "{seen:?}");
    for g in &flags {
        assert_eq!(g["source"], "approval", "the daemon writes it: {g}");
        assert_eq!(g["chatId"], "c1");
        assert_eq!(g["detail"]["id"], "claude-code-t1-decision");
    }
}

#[test]
fn a_second_decision_for_the_same_call_is_a_conflict_whatever_its_id() {
    // Fix pass 1's review, FP1-S4: with random decision ids (BW2) the agent
    // posts its forged decision under an id of its own, naming the call the
    // hook will decide (`detail.toolUseId`). Both are kept; the second is
    // stored as a conflict copy and the daemon flags it. Another call, or
    // another chat, is not a conflict.
    let f = fixture();
    let mut d = Client::daemon(&f);
    let token = mint(&mut d, "c1", "opencode");
    let other = mint(&mut d, "c2", "opencode");
    let (mut agent, _) = Client::hello(&f, &token);
    let r = agent.ask(event(
        "forged-by-the-agent",
        "c1",
        "adapter",
        "approval",
        json!({"decision": "allow", "toolUseId": "call_18"}),
    ));
    assert_eq!(r["id"], "forged-by-the-agent", "{r}");
    let (mut hook, _) = Client::hello(&f, &token);
    let real = "opencode-call_18-decision-0123456789abcdef0123456789abcdef";
    let r = hook.ask(event(
        real,
        "c1",
        "adapter",
        "approval",
        json!({"decision": "deny", "toolUseId": "call_18"}),
    ));
    let kept = r["id"].as_str().unwrap().to_string();
    assert!(kept.starts_with(&format!("{real}-conflict-")), "{r}");
    let r = hook.ask(event(
        "opencode-call_19-decision-0123456789abcdef0123456789abcdef",
        "c1",
        "adapter",
        "approval",
        json!({"decision": "deny", "toolUseId": "call_19"}),
    ));
    assert_eq!(
        r["id"], "opencode-call_19-decision-0123456789abcdef0123456789abcdef",
        "{r}"
    );
    let (mut elsewhere, _) = Client::hello(&f, &other);
    let r = elsewhere.ask(event(
        "opencode-call_18-decision-ffffffffffffffffffffffffffffffff",
        "c2",
        "adapter",
        "approval",
        json!({"decision": "deny", "toolUseId": "call_18"}),
    ));
    assert_eq!(
        r["id"], "opencode-call_18-decision-ffffffffffffffffffffffffffffffff",
        "{r}"
    );
    let mut t = Client::daemon(&f);
    t.ask(json!({"op": "tail", "since": 0}));
    let mut seen = Vec::new();
    while let Some(line) = t.try_recv(Duration::from_millis(300)) {
        seen.push(line["event"].clone());
    }
    let flags: Vec<_> = seen
        .iter()
        .filter(|e| e["kind"] == "gate.conflict")
        .collect();
    assert_eq!(flags.len(), 1, "{seen:?}");
    assert_eq!(flags[0]["chatId"], "c1");
    assert_eq!(flags[0]["detail"]["id"], "forged-by-the-agent");
    assert_eq!(flags[0]["detail"]["posted"], real);
    let copy = seen.iter().find(|e| e["id"] == kept.as_str()).unwrap();
    assert_eq!(copy["detail"]["conflictsWith"], "forged-by-the-agent");
    assert!(seen.iter().any(|e| e["id"] == "forged-by-the-agent"));
}

#[test]
fn a_conflict_copy_of_a_long_id_keeps_its_own_id() {
    // Re-review W2-R2: a 128-character id's copy was cut back to the id.
    let f = fixture();
    let mut d = Client::daemon(&f);
    let token = mint(&mut d, "c1", "claude-code");
    let (mut c, _) = Client::hello(&f, &token);
    let long = "a".repeat(128);
    let r = c.ask(event(
        &long,
        "c1",
        "adapter",
        "approval",
        json!({"decision": "deny"}),
    ));
    assert_eq!(r["id"], long.as_str(), "{r}");
    let mut ids = Vec::new();
    for _ in 0..2 {
        let r = c.ask(event(
            &long,
            "c1",
            "adapter",
            "approval",
            json!({"decision": "allow"}),
        ));
        let id = r["id"].as_str().unwrap().to_string();
        assert_ne!(id, long, "{r}");
        assert!(id.len() <= 128 && id.contains("-conflict-"), "{id}");
        ids.push(id);
    }
    assert_ne!(ids[0], ids[1]);
}

#[test]
fn a_tail_that_falls_behind_is_dropped_and_ingest_never_waits() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let mut slow = Client::daemon(&f);
    assert_eq!(slow.ask(json!({"op": "tail"}))["ok"], true);
    // Never read `slow` again. Big events fill the socket buffer, then the
    // daemon's queue for it.
    let detail = json!({"pad": "x".repeat(8 * 1024)});
    let started = std::time::Instant::now();
    for i in 0..(MAX_PENDING_LINES + 400) {
        f.daemon.ingest(
            serde_json::from_value(json!({
                "id": format!("e{i}"), "at": 0, "chatId": "c", "harness": "pi",
                "source": "adapter", "kind": "tool.call", "summary": "", "detail": detail
            }))
            .unwrap(),
        );
    }
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "ingest did not wait on the slow tail"
    );
    assert!(
        f.daemon
            .counters
            .tails_dropped
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    );
    // The daemon still answers.
    assert_eq!(d.ask(json!({"op": "approver"}))["ok"], true);
}

#[test]
fn approve_with_no_approver_is_no_at_once() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let token = mint(&mut d, "chat-b", "pi");
    let (mut c, _) = Client::hello(&f, &token);
    let started = std::time::Instant::now();
    let r = c.ask(json!({"op": "approve", "request": {
        "id": "ap-1", "chat": "chat-x", "harness": "pi", "tool": "cu/open_app",
        "summary": "Open Safari", "timeoutSeconds": 30
    }}));
    assert_eq!(
        r,
        json!({"ok": true, "id": "ap-1", "answer": "no", "by": "none"})
    );
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn the_first_approver_answer_wins_and_the_outcome_is_recorded() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let token = mint(&mut d, "chat-b", "claude-code");
    let mut a1 = Client::daemon(&f);
    let mut a2 = Client::daemon(&f);
    assert_eq!(a1.ask(json!({"op": "approver"}))["ok"], true);
    assert_eq!(a2.ask(json!({"op": "approver"}))["ok"], true);
    let mut harness = started_under_srt(&mut d, "chat-b");
    let (mut c, _) = Client::hello(&f, &token);
    let mut t = Client::daemon(&f);
    t.ask(json!({"op": "tail", "chat": "chat-b"}));
    let asker = std::thread::spawn(move || {
        c.ask(json!({"op": "approve", "request": {
            "id": "ap-2", "chat": "ignored", "harness": "ignored",
            "tool": "github/create_issue", "summary": "Create issue", "timeoutSeconds": 30
        }}))
    });
    let p1 = a1.recv();
    let p2 = a2.recv();
    assert_eq!(p1, p2);
    assert_eq!(
        p1["approve"]["chat"], "chat-b",
        "the chat comes from the token"
    );
    assert_eq!(p1["approve"]["harness"], "claude-code");
    assert_eq!(
        a2.ask(json!({"op": "answer", "id": "ap-2", "answer": "yes"}))["ok"],
        true
    );
    let reply = asker.join().unwrap();
    assert_eq!(
        reply,
        json!({"ok": true, "id": "ap-2", "answer": "yes", "by": "approver"})
    );
    // The late answer is told the request is gone.
    assert_eq!(
        a1.ask(json!({"op": "answer", "id": "ap-2", "answer": "no"}))["ok"],
        false
    );
    let asked = t.recv();
    let answered = t.recv();
    assert_eq!(asked["event"]["source"], "approval");
    assert_eq!(
        asked["event"]["id"], answered["event"]["id"],
        "the outcome replaces the request"
    );
    assert_eq!(answered["event"]["detail"]["answer"], "yes");
    assert_eq!(answered["event"]["detail"]["by"], "approver");
    assert_eq!(answered["event"]["approvalId"], "ap-2");
    let _ = harness.kill();
    let _ = harness.wait();
}

#[test]
fn an_unanswered_approve_is_no_at_its_timeout() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let mut a = Client::daemon(&f);
    a.ask(json!({"op": "approver"}));
    let started = std::time::Instant::now();
    let r = d.ask(json!({"op": "approve", "request": {
        "id": "ap-3", "chat": "c", "harness": "pi", "tool": "bash",
        "summary": "rm", "timeoutSeconds": 1
    }}));
    assert_eq!(r["answer"], "no");
    assert_eq!(r["by"], "timeout");
    assert!(started.elapsed() >= Duration::from_millis(900));
    assert_eq!(a.recv()["approve"]["id"], "ap-3");
    // A timeout of 0 is held to 1 second, never "wait forever".
    let r = d.ask(json!({"op": "approve", "request": {
        "id": "ap-4", "chat": "c", "harness": "pi", "tool": "bash",
        "summary": "rm", "timeoutSeconds": 0
    }}));
    assert_eq!(r["by"], "timeout");
}

#[test]
fn an_approver_that_left_is_not_waited_on() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let mut a = Client::daemon(&f);
    a.ask(json!({"op": "approver"}));
    drop(a);
    std::thread::sleep(Duration::from_millis(200));
    let r = d.ask(json!({"op": "approve", "request": {
        "id": "ap-5", "chat": "c", "harness": "pi", "tool": "bash",
        "summary": "x", "timeoutSeconds": 30
    }}));
    assert_eq!(r["by"], "none");
}

#[test]
fn otlp_from_a_minted_pi_token_reaches_tail_as_a_tool_call() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let token = mint(&mut d, "chat-p", "pi");
    let mut t = Client::daemon(&f);
    t.ask(json!({"op": "tail", "chat": "chat-p"}));
    let body = json!({"resourceLogs": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "pi"}}]},
        "scopeLogs": [{"logRecords": [{
            "timeUnixNano": "5000000",
            "body": {"stringValue": "pi.tool_result"},
            "attributes": [
                {"key": "tool_name", "value": {"stringValue": "mcp__exa__search"}},
                {"key": "tool_use_id", "value": {"stringValue": "t1"}},
                {"key": "success", "value": {"stringValue": "true"}}
            ]
        }]}]
    }]})
    .to_string();
    let endpoint = f.daemon.endpoint();
    let port = endpoint.rsplit(':').next().unwrap();
    let mut s = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    write!(
        s,
        "POST /v1/logs HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nx-derm-token: {token}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut reply = String::new();
    s.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let e = &t.recv()["event"];
    assert_eq!(e["source"], "otel");
    assert_eq!(
        e["kind"], "tool.call",
        "`pi.` is stripped like `claude_code.`"
    );
    assert_eq!(e["chatId"], "chat-p");
    assert_eq!(e["harness"], "pi");
    // The old header name is not a token header any more.
    let mut s = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    write!(
        s,
        "POST /v1/logs HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nx-monocode-token: {token}\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{{}}"
    )
    .unwrap();
    let mut reply = String::new();
    let _ = s.read_to_string(&mut reply);
    assert!(reply.starts_with("HTTP/1.1 401"), "{reply}");
}

#[test]
fn report_counts_and_flags_a_linux_write_outside_the_chat_folder() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let r = d.ask(json!({"op": "event", "event": {
        "id": "run-1", "at": 0, "chatId": "chat-r", "harness": "pi", "source": "run",
        "kind": "run.start", "summary": "pi",
        "detail": {"boundary": "none", "argv": ["pi"], "host": "box", "cwd": "/home/t/proj"}
    }}));
    assert_eq!(r["ok"], true);
    for (id, path) in [("w-in", "/home/t/proj/a.txt"), ("w-out", "/home/t/.bashrc")] {
        let r = d.ask(json!({"op": "event", "event": {
            "id": id, "at": 0, "chatId": "chat-r", "harness": "pi", "source": "auditd",
            "kind": "write", "summary": "", "detail": {"path": path, "tier": "child"}, "pid": 77
        }}));
        assert_eq!(r["ok"], true);
    }
    // The writer thread is asynchronous: wait for the log to hold all three.
    let mut report = Value::Null;
    for _ in 0..50 {
        report = d.ask(json!({"op": "report", "chat": "chat-r", "since": 0, "until": i64::MAX}))
            ["report"]
            .clone();
        if report["events"] == 3 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(report["events"], 3, "{report}");
    assert_eq!(report["bySource"], json!({"run": 1, "auditd": 2}));
    assert_eq!(report["flags"], 1, "{report}");
    assert_eq!(report["check"]["flags"][0]["eventId"], "w-out");
    assert_eq!(report["check"]["flags"][0]["reason"], "writeOutsideFolders");
    assert_eq!(report["chainOk"], true);
    assert_eq!(
        d.ask(json!({"op": "report", "since": 5, "until": 1}))["error"],
        "until is before since"
    );
}

#[test]
fn ids_the_daemon_makes_never_repeat_across_daemons() {
    // Case 35: a restarted daemon must not reuse an approval record's id.
    let mut ids = std::collections::HashSet::new();
    for _ in 0..2 {
        let f = fixture();
        let mut d = Client::daemon(&f);
        let mut t = Client::daemon(&f);
        t.ask(json!({"op": "tail"}));
        for n in 0..3 {
            d.ask(json!({"op": "approve", "request": {
                "id": format!("ap-{n}"), "chat": "c", "harness": "pi", "tool": "bash",
                "summary": "", "timeoutSeconds": 1
            }}));
            let id = t.recv()["event"]["id"].as_str().unwrap().to_string();
            t.recv();
            assert!(ids.insert(id), "an id repeated");
        }
    }
    assert_eq!(ids.len(), 6);
}

#[test]
fn retention_removes_logs_past_seven_days() {
    let f = fixture();
    let dir = f.root.join("data/activity");
    std::fs::create_dir_all(&dir).unwrap();
    let now = derm_daemon::activity::store::now_ms();
    let day = |ms: i64| {
        derm_daemon::activity::retention::day_name(derm_daemon::activity::retention::day_of_ms(ms))
    };
    let old = dir.join(format!("app-{}.jsonl", day(now - 9 * 86_400_000)));
    let recent = dir.join(format!("app-{}.jsonl", day(now - 2 * 86_400_000)));
    std::fs::write(&old, "").unwrap();
    std::fs::write(&recent, "").unwrap();
    assert!(f.daemon.retention_pass(now) >= 1);
    assert!(!old.exists());
    assert!(recent.exists());
}

#[test]
fn one_chat_cannot_hold_every_approval_slot_or_reuse_a_waiting_id() {
    use derm_daemon::daemon::MAX_PENDING_PER_CHAT;
    let f = fixture();
    let mut d = Client::daemon(&f);
    let token = mint(&mut d, "chat-z", "pi");
    let mut a = Client::daemon(&f);
    a.ask(json!({"op": "approver"}));
    let mut waiting = Vec::new();
    for n in 0..MAX_PENDING_PER_CHAT {
        let (mut c, _) = Client::hello(&f, &token);
        c.send(json!({"op": "approve", "request": {
            "id": format!("z-{n}"), "chat": "", "harness": "pi", "tool": "bash",
            "summary": "", "timeoutSeconds": 30
        }}));
        a.recv();
        waiting.push(c);
    }
    let (mut c, _) = Client::hello(&f, &token);
    let r = c.ask(json!({"op": "approve", "request": {
        "id": "z-extra", "chat": "", "harness": "pi", "tool": "bash",
        "summary": "", "timeoutSeconds": 30
    }}));
    assert_eq!(r["answer"], "no");
    assert_eq!(r["by"], "none", "refused at once, never a hang");
    // The same id while it waits, in the same chat: refused too.
    let (mut c, _) = Client::hello(&f, &token);
    let r = c.ask(json!({"op": "approve", "request": {
        "id": "z-0", "chat": "", "harness": "pi", "tool": "bash",
        "summary": "", "timeoutSeconds": 30
    }}));
    assert_eq!(r["by"], "none");
    // Another chat still gets through.
    let mut harness = started_under_srt(&mut d, "other");
    let asker = std::thread::spawn(move || {
        d.ask(json!({"op": "approve", "request": {
            "id": "o-1", "chat": "other", "harness": "pi", "tool": "bash",
            "summary": "", "timeoutSeconds": 30
        }}))
    });
    assert_eq!(a.recv()["approve"]["id"], "o-1");
    a.ask(json!({"op": "answer", "id": "o-1", "answer": "yes"}));
    assert_eq!(asker.join().unwrap()["answer"], "yes");
    for n in 0..MAX_PENDING_PER_CHAT {
        a.ask(json!({"op": "answer", "id": format!("z-{n}"), "answer": "no"}));
    }
    for mut c in waiting {
        assert_eq!(c.recv()["answer"], "no");
    }
    let _ = harness.kill();
    let _ = harness.wait();
}

/// Integration w1's security finding S8: pending approvals were keyed by the
/// client's id alone, so chat A waiting on an id made chat B's request under
/// the same id fail at once. They are keyed by (chat, id); an answer names
/// the chat when two chats wait on one id.
#[test]
fn two_chats_may_wait_on_the_same_request_id() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let ta = mint(&mut d, "chat-a", "claude-code");
    let tb = mint(&mut d, "chat-b", "claude-code");
    let mut approver = Client::daemon(&f);
    approver.ask(json!({"op": "approver"}));
    let mut harness = started_under_srt(&mut d, "chat-b");
    let ask = |token: String, f: &Fixture| {
        let (mut c, _) = Client::hello(f, &token);
        c.send(json!({"op": "approve", "request": {
            "id": "toolu_1", "chat": "", "harness": "claude-code", "tool": "bash",
            "summary": "", "timeoutSeconds": 30
        }}));
        c
    };
    let mut a = ask(ta, &f);
    let first = approver.recv();
    assert_eq!(first["approve"]["chat"], "chat-a", "{first}");
    let mut b = ask(tb, &f);
    let second = approver.recv();
    assert_eq!(second["approve"]["chat"], "chat-b", "{second}");
    assert_eq!(second["approve"]["id"], "toolu_1");
    // Without the chat the answer is ambiguous and goes nowhere.
    let r = approver.ask(json!({"op": "answer", "id": "toolu_1", "answer": "yes"}));
    assert_eq!(r["ok"], false, "{r}");
    let r =
        approver.ask(json!({"op": "answer", "id": "toolu_1", "chat": "chat-b", "answer": "yes"}));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(b.recv()["answer"], "yes");
    assert!(
        a.try_recv(Duration::from_millis(200)).is_none(),
        "chat-a still waits"
    );
    // One left: the id alone is enough again.
    let r = approver.ask(json!({"op": "answer", "id": "toolu_1", "answer": "no"}));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(a.recv()["answer"], "no");
    let _ = harness.kill();
    let _ = harness.wait();
}

/// Integration w1's security finding S2, part a (lane J's request 1a): an
/// approver whose process is a running chat's harness, or runs under one,
/// is the agent and is refused. Here the test process itself is named as a
/// chat's harness, so its own approver connection must be refused until the
/// run stops; both outcomes are recorded with the peer, and an answer
/// carries the approver's pid.
#[test]
fn an_approver_inside_a_running_chat_is_refused() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let me = std::process::id();
    let run = |kind: &str| {
        json!({"op": "event", "event": {
            "id": format!("run-{kind}"), "at": 0, "chatId": "chat-s2", "harness": "pi",
            "source": "run", "kind": kind, "summary": kind,
            "detail": {"boundary": "srt", "cwd": "/tmp"}, "pid": me
        }})
    };
    assert_eq!(d.ask(run("run.start"))["ok"], true);
    let mut a = Client::daemon(&f);
    let r = a.ask(json!({"op": "approver"}));
    assert_eq!(r["ok"], false, "{r}");
    let why = r["error"].as_str().unwrap();
    assert!(
        why.starts_with("approver refused: it runs inside chat chat-s2"),
        "{why}"
    );
    // An approve with no approver is no at once: the refused one is not one.
    let r = d.ask(json!({"op": "approve", "request": {
        "id": "s2-1", "chat": "chat-s2", "harness": "pi", "tool": "bash",
        "summary": "", "timeoutSeconds": 5
    }}));
    assert_eq!(
        (r["answer"].as_str(), r["by"].as_str()),
        (Some("no"), Some("none")),
        "{r}"
    );
    assert_eq!(d.ask(run("run.stop"))["ok"], true);
    let mut a = Client::daemon(&f);
    assert_eq!(a.ask(json!({"op": "approver"}))["ok"], true);
    // Started again under srt, after the approver registered, so a yes for
    // it needs no person check (lane V, S2 part b).
    let mut harness = started_under_srt(&mut d, "chat-s2");
    let asker = std::thread::spawn(move || {
        d.ask(json!({"op": "approve", "request": {
            "id": "s2-2", "chat": "chat-s2", "harness": "pi", "tool": "bash",
            "summary": "", "timeoutSeconds": 30
        }}))
    });
    assert_eq!(a.recv()["approve"]["id"], "s2-2");
    a.ask(json!({"op": "answer", "id": "s2-2", "answer": "yes"}));
    assert_eq!(asker.join().unwrap()["answer"], "yes");
    let mut t = Client::daemon(&f);
    t.ask(json!({"op": "tail", "since": 0}));
    let mut approver_events = Vec::new();
    let mut answered = None;
    while let Some(line) = t.try_recv(Duration::from_millis(300)) {
        let e = &line["event"];
        if e["kind"] == "approver" {
            approver_events.push(e.clone());
        }
        if e["kind"] == "approval" && e["detail"]["requestId"] == "s2-2" {
            answered = Some(e.clone());
        }
    }
    let accepted: Vec<bool> = approver_events
        .iter()
        .map(|e| e["detail"]["accepted"].as_bool().unwrap())
        .collect();
    assert_eq!(accepted, vec![false, true], "{approver_events:?}");
    for e in &approver_events {
        assert_eq!(e["detail"]["peer"]["pid"], me);
        assert!(e["detail"]["peer"]["program"].as_str().is_some(), "{e}");
    }
    let answered = answered.expect("the answered request's record");
    assert_eq!(answered["detail"]["approver"]["pid"], me, "{answered}");
    let _ = harness.kill();
    let _ = harness.wait();
}

/// The two processes of the test below, by [`APPROVER`]; without it, nothing.
/// `above` starts `approver`, which asks the daemon to be one and prints the
/// reply. Where both are a plain user's, `above` first keeps its program's
/// path from the daemon: not dumpable, so no process but root's reads its
/// `/proc/<pid>/exe` (Linux v6.18 `kernel/ptrace.c:339-344`).
#[test]
fn helper_an_approver_under_another_program() {
    match std::env::var(APPROVER).as_deref() {
        Ok("above") => {
            #[cfg(target_os = "linux")]
            if std::env::var_os("DERM_SOCKET_REFUSED").is_some() {
                // SAFETY: prctl with integer arguments.
                let r = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
                assert_eq!(r, 0);
            }
            let me = std::env::current_exe().unwrap();
            let st = approver_step(&me, "approver").status().unwrap();
            std::process::exit(st.code().unwrap_or(99));
        }
        Ok("approver") => {
            let s = UnixStream::connect(std::env::var_os("DERM_SOCKET_AT").unwrap()).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
            let mut c = Client {
                w: s.try_clone().unwrap(),
                r: BufReader::new(s),
            };
            let r = c.ask(json!({"op": "hello", "token": DAEMON_TOKEN, "client": "test"}));
            assert_eq!(r["scope"], "daemon", "{r}");
            println!("APPROVER {}", c.ask(json!({"op": "approver"})));
        }
        _ => {}
    }
}

const APPROVER: &str = "DERM_SOCKET_APPROVER";

/// `exe`, a copy of this test binary, as the helper above in `role`.
fn approver_step(exe: &std::path::Path, role: &str) -> std::process::Command {
    let mut c = std::process::Command::new(exe);
    c.args(APPROVER_HELPER).env(APPROVER, role);
    c
}

const APPROVER_HELPER: [&str; 4] = [
    "helper_an_approver_under_another_program",
    "--exact",
    "--nocapture",
    "--test-threads=1",
];

/// S2, part a: an approver under a `derm` is the agent's, also when the
/// daemon lists no such chat (it restarted), and on Linux also when the daemon
/// may not read the path of that `derm`'s program. Under another program it is
/// taken.
#[test]
fn an_approver_under_a_derm_the_daemon_does_not_list_is_refused() {
    let f = fixture();
    // Root's daemon reads every path, so there none is refused.
    let plain = cfg!(target_os = "linux") && derm_core::platform::effective_user() != 0;
    let cases: &[bool] = if plain { &[false, true] } else { &[false] };
    for path_refused in cases {
        for name in ["derm", "other"] {
            let exe = f.root.join(name);
            if !exe.exists() {
                // Copied by a child, so that no thread of this one that forks
                // holds the copy open for writing when it starts (ETXTBSY).
                let st = std::process::Command::new("cp")
                    .arg(std::env::current_exe().unwrap())
                    .arg(&exe)
                    .status()
                    .unwrap();
                assert!(st.success(), "cp: {st}");
            }
            let mut c = approver_step(&exe, "above");
            c.env("DERM_SOCKET_AT", &f.socket)
                .stdout(std::process::Stdio::piped());
            if *path_refused {
                c.env("DERM_SOCKET_REFUSED", "1");
            }
            let child = c.spawn().unwrap();
            let pid = child.id();
            let out = child.wait_with_output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            // libtest prints "test <name> ... " before the test's own output.
            let reply = text.lines().find_map(|l| l.split_once("APPROVER "));
            let reply = reply.unwrap_or_else(|| panic!("{name}: {out:?}")).1;
            let r: Value = serde_json::from_str(reply).unwrap();
            let what = format!("{name}, its path refused: {path_refused}: {r}");
            if name == "derm" {
                assert_eq!(r["ok"], false, "{what}");
                let why = format!(
                    "approver refused: it runs under a derm process (pid {pid}), a chat's shell"
                );
                assert_eq!(r["error"], json!(why), "{what}");
            } else {
                assert_eq!(r["ok"], true, "{what}");
            }
        }
    }
}

/// The words that put a program beneath `n` shells. Each starts the next and
/// waits for it, so the whole line ends when the program does.
fn shells(n: u32) -> Vec<String> {
    const LINE: &str = r#"n=$1; shift; if [ "$n" -gt 1 ]; then sh -c "$0" "$0" $((n - 1)) "$@"; else "$@"; fi; exit $?"#;
    ["sh", "-c", LINE, LINE, &n.to_string()]
        .map(String::from)
        .into()
}

/// S2, part a: an approver beneath a running chat's harness is the agent's,
/// however many programs are between, and whatever they or it are called. Once
/// the chat is over the same approver is taken.
#[test]
fn an_approver_is_refused_beneath_any_line_of_programs_of_a_running_chat() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    // This test process is the chat's harness.
    let me = std::process::id();
    let run = |kind: &str| {
        json!({"op": "event", "event": {
            "id": format!("far-{kind}"), "at": 0, "chatId": "chat-far", "harness": "pi",
            "source": "run", "kind": kind, "summary": kind,
            "detail": {"boundary": "srt", "cwd": "/tmp"}, "pid": me
        }})
    };
    // Linux keeps 15 bytes of a program's name (`TASK_COMM_LEN`): the cut
    // falls inside the `é`, so the name is no text.
    let cut = |to: &std::path::Path, under: &str| {
        let dir = f.root.join(under);
        std::fs::create_dir_all(&dir).unwrap();
        let link = dir.join("fourteen-bytesé");
        std::os::unix::fs::symlink(to, &link).unwrap();
        link.to_str().unwrap().to_string()
    };
    let exe = std::env::current_exe().unwrap();
    let me_too = exe.to_str().unwrap().to_string();
    let mut far = shells(300);
    far.push(me_too.clone());
    let named = vec![
        cut("/bin/sh".as_ref(), "above"),
        "-c".into(),
        r#""$@"; exit $?"#.into(),
        "sh".into(),
        me_too,
    ];
    let lines = [
        ("300 shells between", far),
        ("a name that is no text between", named),
        (
            "a name of its own that is no text",
            vec![cut(&exe, "itself")],
        ),
    ];
    let ask = |words: &[String]| {
        let mut c = std::process::Command::new(&words[0]);
        c.args(&words[1..]).args(APPROVER_HELPER);
        c.env(APPROVER, "approver").env("DERM_SOCKET_AT", &f.socket);
        let out = c.output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        // libtest prints "test <name> ... " before the test's own output.
        let reply = text.lines().find_map(|l| l.split_once("APPROVER "));
        let reply = reply.unwrap_or_else(|| panic!("{out:?}")).1;
        let r: Value = serde_json::from_str(reply).unwrap();
        r["error"].as_str().unwrap_or("taken").to_string()
    };
    assert_eq!(d.ask(run("run.start"))["ok"], true);
    let during: Vec<_> = lines.iter().map(|(w, l)| (*w, ask(l))).collect();
    assert_eq!(d.ask(run("run.stop"))["ok"], true);
    let after: Vec<_> = lines.iter().map(|(w, l)| (*w, ask(l))).collect();
    let all = |s: &str| -> Vec<(&str, String)> {
        lines.iter().map(|(w, _)| (*w, s.to_string())).collect()
    };
    let refused = format!("approver refused: it runs inside chat chat-far (harness pid {me})");
    assert_eq!((during, after), (all(&refused), all("taken")));
}

/// Lane K's request 3 (integration w2): computer use's controls are a
/// daemon-scope op; a chat token, which is the agent's (case 66), may not
/// stop, read or revoke them. In this test no computer use runs, which the
/// daemon says.
#[test]
fn cu_is_daemon_scope_and_says_when_computer_use_is_not_running() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let token = mint(&mut d, "chat-cu", "claude-code");
    let (mut chat, _) = Client::hello(&f, &token);
    for line in [
        json!({"op": "cu", "action": "status"}),
        json!({"op": "cu", "action": "stop", "chat": "chat-cu"}),
        json!({"op": "cu", "action": "stop-all"}),
        json!({"op": "cu", "action": "revoke", "chat": "chat-cu", "app": "com.apple.calculator"}),
    ] {
        assert_eq!(
            chat.ask(line.clone())["error"],
            "cu needs daemon scope",
            "{line}"
        );
        let r = d.ask(line.clone());
        // BW5R3-2: a status query is answered, with the state as the
        // reason; the controls are refused with it.
        let e = if line["action"] == "status" {
            assert_eq!(r["ok"], true, "{line}: {r}");
            assert_eq!(r["report"]["running"], false, "{line}: {r}");
            r["report"]["reason"].as_str().unwrap().to_string()
        } else {
            assert_eq!(r["ok"], false, "{line}: {r}");
            r["error"].as_str().unwrap().to_string()
        };
        // BW5R2-1: the answer names the state (off, not built here, a
        // failed start, or turned on after the daemon started), never
        // "macOS only".
        assert!(
            e.starts_with("computer use is ")
                && ["is off", "not built", "did not start", "was off when"]
                    .iter()
                    .any(|s| e.contains(s))
                && !e.contains("macOS only"),
            "{line}: {r}"
        );
    }
    let r = d.ask(json!({"op": "cu", "action": "launch"}));
    assert_eq!(r["ok"], false, "{r}");
}

/// Integration w1, lane D's request 2: a chat token sits in the harness's
/// environment and, under sbx, in the sandbox's saved config. Once its run
/// stops, the token opens nothing: no new hello, no OTLP post. Only the
/// daemon scope (derm run) can stop a run; another chat's tokens stay valid.
#[test]
fn a_chat_token_is_revoked_when_its_run_stops() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let tok = mint(&mut d, "chat-r", "pi");
    let tok2 = mint(&mut d, "chat-r", "pi");
    let other = mint(&mut d, "chat-o", "pi");
    let r = d.ask(event(
        "run-1",
        "chat-r",
        "run",
        "run.start",
        json!({"cwd": "/w"}),
    ));
    assert_eq!(r["ok"], true, "{r}");
    let (mut c, r) = Client::hello(&f, &tok);
    assert_eq!(r["ok"], true, "{r}");
    let r = c.ask(event("run-2", "chat-r", "run", "run.stop", json!({})));
    assert_eq!(r["ok"], false, "a chat cannot stop its own run: {r}");
    assert_eq!(Client::hello(&f, &tok).1["ok"], true);
    let r = d.ask(event(
        "run-2",
        "chat-r",
        "run",
        "run.stop",
        json!({"exitCode": 0}),
    ));
    assert_eq!(r["ok"], true, "{r}");
    for t in [&tok, &tok2] {
        let (_c, r) = Client::hello(&f, t);
        assert_eq!(r["ok"], false, "revoked: {r}");
    }
    assert_eq!(
        Client::hello(&f, &other).1["ok"],
        true,
        "another chat's token stays"
    );
}

#[test]
fn a_deferred_record_before_the_decision_is_no_conflict() {
    // Mac test w4, MW4-10: Cursor's dialect records `deferred` from
    // preToolUse (an MCP call, which beforeMCPExecution decides) and then the
    // decision from beforeMCPExecution, both naming the call. A `deferred`
    // decides nothing, so the decision after it is not a second decision.
    // A decision after a decision is still a conflict, and so is a
    // `deferred` that comes after a decision (the honest order never does
    // that), and one under a decision's own id (S9).
    let f = fixture();
    let mut d = Client::daemon(&f);
    let token = mint(&mut d, "c1", "cursor");
    let (mut hook, _) = Client::hello(&f, &token);
    let pre = "cursor-call_7-decision-00000000000000000000000000000001";
    let mcp = "cursor-call_7-decision-00000000000000000000000000000002";
    let r = hook.ask(event(
        pre,
        "c1",
        "adapter",
        "approval",
        json!({"decision": "deferred", "tool": "search", "toolUseId": "call_7"}),
    ));
    assert_eq!(r["id"], pre, "{r}");
    let r = hook.ask(event(
        mcp,
        "c1",
        "adapter",
        "approval",
        json!({"decision": "allow", "tool": "exa/search", "toolUseId": "call_7"}),
    ));
    assert_eq!(
        r["id"], mcp,
        "the decision after a deferred is kept as itself: {r}"
    );
    // A forged allow after the real decision: a conflict, as before.
    let r = hook.ask(event(
        "cursor-call_7-decision-00000000000000000000000000000003",
        "c1",
        "adapter",
        "approval",
        json!({"decision": "allow", "toolUseId": "call_7"}),
    ));
    assert!(r["id"].as_str().unwrap().contains("-conflict-"), "{r}");
    // A deferred after a decision for another call: a conflict too.
    let r = hook.ask(event(
        "cursor-call_8-decision-00000000000000000000000000000001",
        "c1",
        "adapter",
        "approval",
        json!({"decision": "deny", "toolUseId": "call_8"}),
    ));
    assert_eq!(
        r["id"],
        "cursor-call_8-decision-00000000000000000000000000000001"
    );
    let r = hook.ask(event(
        "cursor-call_8-decision-00000000000000000000000000000002",
        "c1",
        "adapter",
        "approval",
        json!({"decision": "deferred", "toolUseId": "call_8"}),
    ));
    assert!(r["id"].as_str().unwrap().contains("-conflict-"), "{r}");
    // A second record under a deferred's own id is a conflict (S9).
    let r = hook.ask(event(
        pre,
        "c1",
        "adapter",
        "approval",
        json!({"decision": "allow", "toolUseId": "call_9"}),
    ));
    assert!(r["id"].as_str().unwrap().contains("-conflict-"), "{r}");
    // Fix pass 1's review, FP4-S4: the exemption is Cursor's honest pair
    // only. A second `deferred` for a call is a conflict; so is a decision
    // after a `deferred` that names another tool than `<server>/<the
    // deferred tool>`; and so is the pair in a chat that is not Cursor's.
    let r = hook.ask(event(
        "cursor-call_10-decision-00000000000000000000000000000001",
        "c1",
        "adapter",
        "approval",
        json!({"decision": "deferred", "tool": "search", "toolUseId": "call_10"}),
    ));
    assert_eq!(
        r["id"],
        "cursor-call_10-decision-00000000000000000000000000000001"
    );
    let r = hook.ask(event(
        "cursor-call_10-decision-00000000000000000000000000000002",
        "c1",
        "adapter",
        "approval",
        json!({"decision": "deferred", "tool": "search", "toolUseId": "call_10"}),
    ));
    assert!(
        r["id"].as_str().unwrap().contains("-conflict-"),
        "a second deferred: {r}"
    );
    let r = hook.ask(event(
        "cursor-call_11-decision-00000000000000000000000000000001",
        "c1",
        "adapter",
        "approval",
        json!({"decision": "deferred", "tool": "search", "toolUseId": "call_11"}),
    ));
    assert_eq!(
        r["id"],
        "cursor-call_11-decision-00000000000000000000000000000001"
    );
    let r = hook.ask(event(
        "cursor-call_11-decision-00000000000000000000000000000002",
        "c1",
        "adapter",
        "approval",
        json!({"decision": "allow", "tool": "bash", "toolUseId": "call_11"}),
    ));
    assert!(
        r["id"].as_str().unwrap().contains("-conflict-"),
        "a decision for another tool: {r}"
    );
    let other = mint(&mut d, "c2", "claude-code");
    let (mut other_hook, _) = Client::hello(&f, &other);
    let r = other_hook.ask(event(
        "claude-code-call_12-decision-00000000000000000000000000000001",
        "c2",
        "adapter",
        "approval",
        json!({"decision": "deferred", "tool": "search", "toolUseId": "call_12"}),
    ));
    assert_eq!(
        r["id"],
        "claude-code-call_12-decision-00000000000000000000000000000001"
    );
    let r = other_hook.ask(event(
        "claude-code-call_12-decision-00000000000000000000000000000002",
        "c2",
        "adapter",
        "approval",
        json!({"decision": "allow", "tool": "exa/search", "toolUseId": "call_12"}),
    ));
    assert!(
        r["id"].as_str().unwrap().contains("-conflict-"),
        "the pair in a chat that is not Cursor's: {r}"
    );
    let mut t = Client::daemon(&f);
    t.ask(json!({"op": "tail", "since": 0}));
    let mut flags = 0;
    while let Some(line) = t.try_recv(Duration::from_millis(300)) {
        if line["event"]["kind"] == "gate.conflict" {
            flags += 1;
        }
    }
    assert_eq!(flags, 6, "six conflicts, none for the honest pair");
}

/// The wave 5 base: `tap` and `derm` records are the daemon's own
/// (`contracts/events.md` section 5). No socket client posts one, with a
/// chat token or the daemon's.
#[test]
fn no_socket_client_posts_a_tap_or_derm_record() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let token = mint(&mut d, "chat-w5", "pi");
    let (mut c, _) = Client::hello(&f, &token);
    for source in ["tap", "derm"] {
        let r = c.ask(event("w5-c", "chat-w5", source, "tap.call", json!({})));
        assert_eq!(r["ok"], false, "chat scope, {source}: {r}");
        let r = d.ask(event("w5-d", "chat-w5", source, "tap.call", json!({})));
        assert_eq!(r["ok"], false, "daemon scope, {source}: {r}");
        assert_eq!(r["error"], "tap and derm events are written by the daemon");
    }
}

/// Lane U's request R1: a `cu.action` record is the daemon's own
/// (`trust: daemon`, `contracts/wave5-records.schema.json`). No socket
/// client posts one, under any source, with a chat token or the daemon's:
/// a daemon-scope client may post `source: cua` (the collector's path),
/// and an adapter record with that kind would pass a chat's source check.
#[test]
fn no_socket_client_posts_a_cu_action_record() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let token = mint(&mut d, "chat-cu", "claude-code");
    let (mut c, _) = Client::hello(&f, &token);
    for source in ["cua", "adapter", "otel"] {
        let r = c.ask(event("cu-c", "chat-cu", source, "cu.action", json!({})));
        assert_eq!(r["ok"], false, "chat scope, {source}: {r}");
    }
    for source in ["cua", "adapter", "eslogger"] {
        let r = d.ask(event("cu-d", "chat-cu", source, "cu.action", json!({})));
        assert_eq!(r["ok"], false, "daemon scope, {source}: {r}");
        assert_eq!(r["error"], "cu.action events are written by the daemon");
    }
}

/// S2 part b (wave 5 lane V): a `yes` for a chat that runs as you with no
/// boundary needs your password in `proof`; without one, or with a wrong
/// one, it is refused and the request keeps waiting; a `no` needs nothing.
/// The password is never in a record.
#[test]
fn a_yes_for_a_chat_that_runs_as_you_needs_the_persons_password() {
    // macOS: the wrong password below counts as a failed login for this
    // account (`approver/person.rs`, `MacPam`), so there it runs only in CI
    // or with `DERM_TEST_PAM=1`.
    if cfg!(target_os = "macos")
        && std::env::var_os("CI").is_none()
        && std::env::var_os("DERM_TEST_PAM").is_none()
    {
        eprintln!("a failed login for this account; set DERM_TEST_PAM=1 to run");
        return;
    }
    let f = fixture();
    let mut d = Client::daemon(&f);
    let mut a = Client::daemon(&f);
    assert_eq!(a.ask(json!({"op": "approver"}))["ok"], true);
    let mut sleeper = std::process::Command::new("sleep")
        .arg("120")
        .spawn()
        .unwrap();
    let r = d.ask(json!({"op": "event", "event": {
        "id": "run-start-you", "at": 0, "chatId": "chat-you", "harness": "pi",
        "source": "run", "kind": "run.start", "summary": "",
        "detail": {"boundary": "none", "cwd": "/tmp"}, "pid": sleeper.id()
    }}));
    assert_eq!(r["ok"], true, "{r}");
    let asker = std::thread::spawn(move || {
        d.ask(json!({"op": "approve", "request": {
            "id": "pb-1", "chat": "chat-you", "harness": "pi", "tool": "bash",
            "summary": "", "timeoutSeconds": 30
        }}))
    });
    assert_eq!(a.recv()["approve"]["id"], "pb-1");
    let r = a.ask(json!({"op": "answer", "id": "pb-1", "answer": "yes"}));
    assert_eq!(r["ok"], false, "{r}");
    let why = r["error"].as_str().unwrap_or("");
    assert!(
        // Linux and macOS (fix pass 12 (Mac)) ask for the password; where no check is built the
        // daemon says so and asks for none (MW5-4).
        why.contains(if cfg!(any(target_os = "linux", target_os = "macos")) {
            "your password is needed"
        } else {
            "needs a person check"
        }) && why.contains("runs as you"),
        "{why}"
    );
    let r = a.ask(json!({"op": "answer", "id": "pb-1", "answer": "yes",
        "proof": {"password": "derm-lane-v-wrong-password"}}));
    assert_eq!(r["ok"], false, "{r}");
    let r = a.ask(json!({"op": "answer", "id": "pb-1", "answer": "no"}));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(asker.join().unwrap()["answer"], "no");
    let mut t = Client::daemon(&f);
    t.ask(json!({"op": "tail", "since": 0}));
    let mut lines = Vec::new();
    while let Some(line) = t.try_recv(Duration::from_millis(300)) {
        lines.push(line);
    }
    let all = serde_json::to_string(&lines).unwrap();
    assert!(
        !all.contains("derm-lane-v-wrong-password"),
        "no password in any record"
    );
    let checks = lines
        .iter()
        .filter(|l| l["event"]["kind"] == "person.check")
        .count();
    assert_eq!(checks, 2, "both refused yeses are recorded");
    let _ = sleeper.kill();
    let _ = sleeper.wait();
}

/// One request to the receiver's HTTP port; the status and the body.
fn http(port: &str, path: &str, host: &str, token: Option<&str>, body: &str) -> (u16, String) {
    let mut s = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    let auth = token.map_or(String::new(), |t| format!("x-derm-token: {t}\r\n"));
    write!(
        s,
        "POST {path} HTTP/1.1\r\nhost: {host}\r\n{auth}content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut reply = String::new();
    let _ = s.read_to_string(&mut reply);
    let status = reply.get(9..12).and_then(|c| c.parse().ok()).unwrap_or(0);
    let body = reply.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

/// Lane T's P4-R1 (integration w5, continue): a chat's `event` over the
/// receiver's HTTP port, for a gate inside an sbx VM, under the socket's
/// chat-scope rules (`daemon-protocol.md`, rule 2).
#[test]
fn a_chat_posts_events_over_http_with_the_sockets_chat_rules() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let token = mint(&mut d, "chat-h", "claude-code");
    let mut t = Client::daemon(&f);
    t.ask(json!({"op": "tail", "chat": "chat-h"}));
    let endpoint = f.daemon.endpoint();
    let port = endpoint.rsplit(':').next().unwrap().to_string();
    let local = format!("127.0.0.1:{port}");
    let vm = format!("host.docker.internal:{port}");
    let post = |id: &str, source: &str, kind: &str| {
        json!({"event": event(id, "chat-other", source, kind, json!({"toolUseId": "t1"}))["event"]})
            .to_string()
    };
    // An adapter record, from loopback and with sbx's host name: stored in
    // the token's chat and harness, whatever the record says.
    for (id, host) in [("h-1", &local), ("h-2", &vm)] {
        let (status, body) = http(
            &port,
            "/derm/v1/event",
            host,
            Some(&token),
            &post(id, "adapter", "tool.call"),
        );
        assert_eq!(status, 200, "{body}");
        let reply: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(reply["ok"], true, "{body}");
        let e = &t.recv()["event"];
        assert_eq!(e["id"], id);
        assert_eq!(e["chatId"], "chat-h");
        assert_eq!(e["harness"], "claude-code");
    }
    // What a chat token may not post on the socket, it may not post here.
    for (source, kind) in [
        ("run", "run.start"),
        ("approval", "approval"),
        ("auditd", "write"),
        ("derm", "install.lockdiff"),
    ] {
        let (status, body) = http(
            &port,
            "/derm/v1/event",
            &local,
            Some(&token),
            &post("h-x", source, kind),
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["ok"],
            false,
            "{source}: {body}"
        );
    }
    // No token, the daemon's own token, a stranger's host, the OTLP route
    // with sbx's host name, a second field, a bad body: refused before the
    // daemon sees anything.
    assert_eq!(
        http(
            &port,
            "/derm/v1/event",
            &local,
            None,
            &post("h-3", "adapter", "tool.call")
        )
        .0,
        401
    );
    assert_eq!(
        http(
            &port,
            "/derm/v1/event",
            &local,
            Some(DAEMON_TOKEN),
            &post("h-3", "adapter", "tool.call")
        )
        .0,
        401
    );
    assert_eq!(
        http(
            &port,
            "/derm/v1/event",
            &format!("evil.example:{port}"),
            Some(&token),
            &post("h-3", "adapter", "tool.call")
        )
        .0,
        403
    );
    // Until eval pass 1's E1-12 this was 403: the VM's name was taken on
    // derm's routes alone. Claude Code in an sbx VM now exports its
    // telemetry to `/v1/logs` under that name (contract: daemon-protocol.md,
    // section 4), with the chat's token as on every route.
    assert_eq!(http(&port, "/v1/logs", &vm, Some(&token), "{}").0, 200);
    assert_eq!(http(&port, "/v1/logs", &vm, None, "{}").0, 401);
    let two = json!({"event": event("h-3", "c", "adapter", "tool.call", json!({}))["event"], "request": {}}).to_string();
    assert_eq!(
        http(&port, "/derm/v1/event", &local, Some(&token), &two).0,
        400
    );
    assert_eq!(
        http(&port, "/derm/v1/event", &local, Some(&token), "[1]").0,
        400
    );
    assert_eq!(
        http(&port, "/derm/v1/nothing", &local, Some(&token), "{}").0,
        404
    );
    // An event the socket answers one way is answered the same way here.
    let mut extra = event("h-4", "c", "adapter", "tool.call", json!({}));
    extra["event"]["stranger"] = json!(1);
    let (mut c, _) = Client::hello(&f, &token);
    let on_socket = c.ask(extra.clone())["ok"].clone();
    extra["event"]["id"] = json!("h-4b");
    let (_, body) = http(
        &port,
        "/derm/v1/event",
        &local,
        Some(&token),
        &json!({"event": extra["event"]}).to_string(),
    );
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["ok"],
        on_socket,
        "{body}"
    );
    // After the run stops, the token opens nothing here either.
    assert_eq!(
        d.ask(event("run-stop-h", "chat-h", "run", "run.stop", json!({})))["ok"],
        true
    );
    assert_eq!(
        http(
            &port,
            "/derm/v1/event",
            &local,
            Some(&token),
            &post("h-5", "adapter", "tool.call")
        )
        .0,
        401
    );
}

/// P4-R1's `approve`: the same request path as the socket's, so with no
/// approver it is `no` at once, and an approver's answer comes back in the
/// reply body; the chat and harness come from the token.
#[test]
fn a_chat_asks_over_http_and_gets_the_approvers_answer() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let token = mint(&mut d, "chat-ha", "claude-code");
    let endpoint = f.daemon.endpoint();
    let port = endpoint.rsplit(':').next().unwrap().to_string();
    let local = format!("127.0.0.1:{port}");
    let request = |id: &str| {
        json!({"request": {"id": id, "chat": "ignored", "harness": "ignored", "tool": "bash", "summary": "npm i x", "timeoutSeconds": 30}}).to_string()
    };
    let (status, body) = http(
        &port,
        "/derm/v1/approve",
        &local,
        Some(&token),
        &request("ap-h1"),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        json!({"ok": true, "id": "ap-h1", "answer": "no", "by": "none"})
    );
    let mut a = Client::daemon(&f);
    assert_eq!(a.ask(json!({"op": "approver"}))["ok"], true);
    let mut harness = started_under_srt(&mut d, "chat-ha");
    let (p, t) = (port.clone(), token.clone());
    let asker = std::thread::spawn(move || {
        http(
            &p,
            "/derm/v1/approve",
            &format!("host.docker.internal:{p}"),
            Some(&t),
            &request("ap-h2"),
        )
    });
    let asked = a.recv();
    assert_eq!(asked["approve"]["chat"], "chat-ha");
    assert_eq!(asked["approve"]["harness"], "claude-code");
    assert_eq!(
        a.ask(json!({"op": "answer", "id": "ap-h2", "answer": "no"}))["ok"],
        true
    );
    let (status, body) = asker.join().unwrap();
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        json!({"ok": true, "id": "ap-h2", "answer": "no", "by": "approver"})
    );
    let _ = harness.kill();
    let _ = harness.wait();
}

/// Security finding W5C-S3 (integration w5 continue): an HTTP ask whose
/// client hung up stops waiting soon after, answered `no` by no one, rather
/// than holding its place until its timeout (up to an hour).
#[test]
fn an_http_ask_whose_client_hung_up_stops_waiting() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let token = mint(&mut d, "chat-hu", "claude-code");
    let port = f.daemon.endpoint().rsplit(':').next().unwrap().to_string();
    let mut a = Client::daemon(&f);
    assert_eq!(a.ask(json!({"op": "approver"}))["ok"], true);
    let mut t = Client::daemon(&f);
    t.ask(json!({"op": "tail", "chat": "chat-hu"}));
    let mut harness = started_under_srt(&mut d, "chat-hu");
    let body = json!({"request": {"id": "ap-hu", "chat": "", "harness": "", "tool": "bash", "summary": "s", "timeoutSeconds": 600}}).to_string();
    let mut s = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    write!(
        s,
        "POST /derm/v1/approve HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nx-derm-token: {token}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let asked = a.recv();
    assert_eq!(asked["approve"]["id"], "ap-hu");
    let started = std::time::Instant::now();
    drop(s);
    loop {
        let line = t.recv();
        let e = &line["event"];
        if e["kind"] == "approval"
            && e["detail"]["requestId"] == "ap-hu"
            && !e["detail"]["answer"].is_null()
        {
            assert_eq!(e["detail"]["answer"], "no");
            assert_eq!(e["detail"]["by"], "none");
            break;
        }
    }
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    // The approver's late answer finds nothing waiting.
    assert_eq!(
        a.ask(json!({"op": "answer", "id": "ap-hu", "answer": "yes"}))["ok"],
        false
    );
    let _ = harness.kill();
    let _ = harness.wait();
}

/// Mac test w5 retest 4, MW5-25: after a 3,000-file burst, `derm watch
/// report` failed with "the daemon sent a line over 1 MiB": the report is one
/// line and its check carried every flag, every hidden row and the full
/// event each names. The reply now fits under the client's line limit
/// (`derm_audit_linux::client::MAX_LINE`), keeps its totals, keeps the
/// events its kept rows name, and says how many rows it left out.
#[test]
fn a_report_of_a_busy_window_fits_one_client_line_and_says_what_it_left_out() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let r = d.ask(json!({"op": "event", "event": {
        "id": "run-b", "at": 0, "chatId": "chat-b", "harness": "pi", "source": "run",
        "kind": "run.start", "summary": "pi",
        "detail": {"boundary": "none", "argv": ["pi"], "host": "box", "cwd": "/home/t/proj"}
    }}));
    assert_eq!(r["ok"], true);
    let n = 3_000;
    let long = "x".repeat(180);
    for i in 0..n {
        let r = d.ask(json!({"op": "event", "event": {
            "id": format!("w-{i}"), "at": i, "chatId": "chat-b", "harness": "pi",
            "source": "auditd", "kind": "write", "summary": "",
            "detail": {"path": format!("/home/t/out/{long}-{i}.txt"), "tier": "child"},
            "pid": 77
        }}));
        assert_eq!(r["ok"], true);
    }
    let mut reply = Value::Null;
    for _ in 0..100 {
        reply = d.ask_slow(
            json!({"op": "report", "chat": "chat-b", "since": 0, "until": i64::MAX}),
            Duration::from_secs(60),
        );
        if reply["report"]["events"] == n + 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let report = &reply["report"];
    assert_eq!(report["events"], n + 1, "the log holds every event");
    let line = serde_json::to_vec(&reply).unwrap().len() + 1;
    assert!(
        line < derm_daemon::socket::MAX_LINE_BYTES,
        "the report line is {line} bytes"
    );
    assert_eq!(report["flags"], n, "the total stays whole");
    let kept = report["check"]["flags"].as_array().unwrap();
    assert!(!kept.is_empty() && kept.len() < n as usize);
    assert_eq!(
        report["check"]["flagsOmitted"].as_u64(),
        Some(n as u64 - kept.len() as u64)
    );
    // Of rows of one reason in one chat, the newest and the oldest are kept
    // (fix pass 4's review, FP4-S2, and its re-review's R2), listed in the
    // check's order, and every event they name is there.
    assert_eq!(kept[kept.len() - 1]["eventId"], format!("w-{}", n - 1));
    assert_eq!(kept[0]["eventId"], "w-0");
    let at = |f: &Value| {
        f["eventId"].as_str().unwrap()[2..]
            .parse::<usize>()
            .unwrap()
    };
    assert!(
        kept.windows(2).all(|w| at(&w[0]) < at(&w[1])),
        "in the check's order"
    );
    let ids: std::collections::HashSet<&str> = report["check"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["id"].as_str())
        .collect();
    for flag in kept {
        assert!(ids.contains(flag["eventId"].as_str().unwrap()), "{flag}");
    }
    // A quiet window carries no mark.
    let quiet = d.ask(json!({"op": "report", "chat": "chat-none", "since": 0, "until": i64::MAX}));
    assert!(quiet["report"]["check"].get("flagsOmitted").is_none());
}

/// Lane 6D's request 6D-1 (integration w6, phase 2): `taint` is routed to
/// the daemon's store, the verdict comes from `derm run`'s own `run.start`,
/// a chat token names only its own chat, and what it sends only adds.
#[test]
fn taint_is_routed_and_a_chat_token_names_only_its_own_chat_and_only_adds() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    // The store is the process's one; the chat ids are this test's own.
    let own = format!("taint-a-{}", &derm_core::token::mint().unwrap()[..8]);
    let other = format!("taint-b-{}", &derm_core::token::mint().unwrap()[..8]);
    let token = mint(&mut d, &own, "claude-code");
    let (mut c, _) = Client::hello(&f, &token);
    // Before any run.start: the default verdict.
    let r = c.ask(json!({"op": "taint", "chat": own, "hosts": []}));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["verdict"], "ask", "{r}");
    assert_eq!(r["from"], "default", "{r}");
    // A chat token cannot name the verdict: its run.start is refused, and a
    // run.start it could not post never reaches the store.
    let forged = c.ask(json!({"op": "event", "event": {
        "id": "forged-start", "at": 0, "chatId": own, "harness": "claude-code",
        "source": "run", "kind": "run.start", "summary": "",
        "detail": {"taint": {"verdict": "record", "from": "flag"}}
    }}));
    assert_eq!(forged["ok"], false, "{forged}");
    // derm run's own start names it.
    let r = d.ask(json!({"op": "event", "event": {
        "id": format!("run-start-{own}"), "at": 0, "chatId": own, "harness": "claude-code",
        "source": "run", "kind": "run.start", "summary": "",
        "detail": {"taint": {"verdict": "deny", "from": "flag"}}
    }}));
    assert_eq!(r["ok"], true, "{r}");
    let r = c.ask(json!({"op": "taint", "chat": own}));
    assert_eq!(
        (r["verdict"].clone(), r["from"].clone()),
        (json!("deny"), json!("flag")),
        "{r}"
    );
    // Another chat: refused.
    let r = c.ask(json!({"op": "taint", "chat": other, "hosts": []}));
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["error"], "a chat token names only its own chat", "{r}");
    // A field the op does not have: refused, as every op's.
    let r = c.ask(json!({"op": "taint", "chat": own, "verdict": "record"}));
    assert_eq!(r["ok"], false, "{r}");
    // A mark added by the chat token stays, and an empty add removes nothing.
    let mark = json!({"v": 1, "marks": [{"id": "m-1", "reason": "untrusted-content",
        "kind": "web", "tool": "webfetch"}]});
    let r = c.ask(json!({"op": "taint", "chat": own, "hosts": [], "add": mark}));
    assert_eq!(r["ok"], true, "{r}");
    let r = c.ask(json!({"op": "taint", "chat": own, "add": {"v": 1}}));
    assert_eq!(r["state"]["marks"][0]["id"], "m-1", "{r}");
    // The daemon scope reads it too.
    let r = d.ask(json!({"op": "taint", "chat": own}));
    assert_eq!(r["state"]["marks"].as_array().map(Vec::len), Some(1), "{r}");
}

/// Fix pass 6 (the redo of fix pass 4's part 2, FP4-R1): a gate behind
/// srt's route on Linux, or the VM's, keeps its chat's taint in the daemon
/// through `POST /derm/v1/taint`, under the socket's chat scope: its own
/// chat only, adding only, and answered as the socket answers.
#[test]
fn a_taint_op_over_http_is_the_chat_scoped_socket_op() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let token = mint(&mut d, "chat-ht", "claude-code");
    let endpoint = f.daemon.endpoint();
    let port = endpoint.rsplit(':').next().unwrap().to_string();
    let local = format!("127.0.0.1:{port}");
    let mark =
        json!({"id": "m-ht", "reason": "untrusted-content", "kind": "web", "tool": "webfetch"});
    let add = json!({"taint": {"chat": "chat-ht", "hosts": [], "add": {"v": 1, "marks": [mark]}}});
    let (status, body) = http(
        &port,
        "/derm/v1/taint",
        &local,
        Some(&token),
        &add.to_string(),
    );
    assert_eq!(status, 200, "{body}");
    let r: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(r["ok"], true, "{body}");
    assert_eq!(r["state"]["marks"][0]["id"], "m-ht", "{body}");
    // The socket sees what the route added: one store.
    let (mut c, _) = Client::hello(&f, &token);
    let on_socket = c.ask(json!({"op": "taint", "chat": "chat-ht", "hosts": ["a.test"]}));
    assert_eq!(on_socket["state"]["marks"][0]["id"], "m-ht", "{on_socket}");
    // Another chat's taint is refused, as on the socket.
    let other = json!({"taint": {"chat": "chat-other", "hosts": []}}).to_string();
    let (_, body) = http(&port, "/derm/v1/taint", &local, Some(&token), &other);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["ok"],
        false,
        "{body}"
    );
    // An add cannot remove: an empty state leaves the mark.
    let empty = json!({"taint": {"chat": "chat-ht", "add": {"v": 1}}}).to_string();
    let (_, body) = http(&port, "/derm/v1/taint", &local, Some(&token), &empty);
    let r: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(r["state"]["marks"][0]["id"], "m-ht", "{body}");
    // A body that names its own op, a field the op does not take, the
    // wrong field name, or no token: refused.
    for bad in [
        json!({"taint": {"op": "token.mint", "chat": "chat-ht"}}),
        json!({"taint": {"chat": "chat-ht", "verdict": "record"}}),
        json!({"taint": 1}),
    ] {
        let (status, body) = http(
            &port,
            "/derm/v1/taint",
            &local,
            Some(&token),
            &bad.to_string(),
        );
        assert_eq!(status, 200, "{bad}: {body}");
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["ok"],
            false,
            "{bad}: {body}"
        );
    }
    assert_eq!(
        http(
            &port,
            "/derm/v1/taint",
            &local,
            Some(&token),
            &json!({"request": {}}).to_string()
        )
        .0,
        400
    );
    assert_eq!(
        http(&port, "/derm/v1/taint", &local, None, &add.to_string()).0,
        401
    );
}

/// Chats' connections never take every place: past their part a chat is told
/// `busy`, and the daemon's own token (an approver's) is still greeted.
#[test]
fn log_6_chats_leave_connections_for_the_persons_own_token() {
    let f = fixture();
    let mut d = Client::daemon(&f);
    let token = mint(&mut d, "chat-many", "codex");
    let held: Vec<Client> = (0..derm_daemon::socket::MAX_CHAT_CONNECTIONS)
        .map(|_| {
            let (c, r) = Client::hello(&f, &token);
            assert_eq!(r["ok"], true, "{r}");
            c
        })
        .collect();
    let (mut over, r) = Client::hello(&f, &token);
    assert_eq!(r["error"], "busy", "{r}");
    assert!(over.closed());
    for _ in 0..4 {
        drop(Client::daemon(&f));
    }
    drop(held);
    let t0 = std::time::Instant::now();
    while Client::hello(&f, &token).1["ok"] != true {
        assert!(t0.elapsed() < Duration::from_secs(5), "no place came back");
        std::thread::sleep(Duration::from_millis(20));
    }
}
