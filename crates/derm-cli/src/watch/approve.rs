//! `derm watch --approve`: a terminal approver on the daemon's `approve`
//! channel (`contracts/daemon-protocol.md`, `approver` and `answer`). The
//! hooks of Claude Code, Codex and OpenCode send an `approve` request when a
//! rule says `ask` and the harness was started with `derm run`; the daemon
//! sends it to every approver and the first answer wins. With no approver
//! connected the daemon answers `no` at once; with no answer in time, `no`.
//!
//! What this approver does not prove (integration w1, security finding S2,
//! open): the daemon takes any process that presents `daemon.token` as an
//! approver, and under `derm run --boundary none` the agent runs as you and
//! can read that file. This client refuses to run inside a chat (its
//! environment or its process ancestry names one), reads answers only from
//! its controlling terminal, drops anything typed before a request is shown,
//! and says S2 in its banner. None of that stops an agent that writes its
//! own client; only a daemon change can (the request in the lane J status
//! doc).

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Write};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::conn::{check_ok, classify, read_line, Conn, Incoming};
use super::peer;
use super::text::clean;
use super::Args;

pub const FLAGS: &[super::Flag] = &[("--socket", true)];

pub const USAGE: &str = "usage: derm watch --approve [--socket <path>]
       derm watch approve [--socket <path>]

Answers the daemon's approval requests from this terminal: y or yes allows
one call, anything else (Enter too) denies it. A request between two of your
projects (derm_message, derm_terminal_read) also takes s or session: yes for
the rest of the asking chat's session, to that project only. When the chat runs as you with
no boundary, the daemon also asks for your login password before a yes (S2
part b); it is read with echo off and checked by the system. Ctrl-C stops;
requests then get no from the daemon.";

/// Typed input this soon after a prompt is shown is dropped: it was typed
/// for something else (a request that just timed out, or the shell).
pub const SETTLE: Duration = Duration::from_millis(300);
/// How long the next card waits for the daemon's reply to an answer, so the
/// "sent" line is printed under the card it answers (box test w2, BW6).
pub const REPLY_WAIT: Duration = Duration::from_secs(1);

pub const BANNER: &str = "derm watch --approve: answering approval requests from this terminal.
Known gap (finding S2, open): the daemon refuses an approver that a running
chat started, but under `derm run --boundary none` an agent runs as you, can read
daemon.token, and can leave its chat's process tree first. Allow only calls
you expect to see.";

/// Lines into the approver's loop: from the daemon's socket or the terminal.
#[derive(Debug)]
pub enum In {
    Daemon(Incoming),
    DaemonGone(String),
    Typed(String, Instant),
    TtyGone,
}

pub fn main(args: &Args) -> u8 {
    if let Some(why) = inside_a_chat() {
        eprintln!(
            "derm watch --approve: refused: this process is inside a derm chat ({why}). \
             Start the approver from your own terminal, not from an agent's shell."
        );
        return 2;
    }
    let socket = match args.socket() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("derm watch --approve: {e}");
            return 2;
        }
    };
    // The terminal: `/dev/tty` on Unix, the console's `CONIN$` and `CONOUT$`
    // on Windows, which has no `/dev/tty` (fix pass 9, note BG section 3;
    // Microsoft, "Console Handles").
    let (tty_in, tty) = match crate::connect::write::console() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("derm watch --approve: needs a terminal ({e})");
            return 2;
        }
    };
    let mut out = tty;
    let _ = writeln!(out, "{BANNER}");

    let (tx, rx) = mpsc::channel::<In>();
    let typed = tx.clone();
    std::thread::spawn(move || {
        let mut r = BufReader::new(tty_in);
        loop {
            let mut line = String::new();
            match r.read_line(&mut line) {
                Ok(0) | Err(_) => {
                    let _ = typed.send(In::TtyGone);
                    return;
                }
                Ok(_) => {
                    if typed.send(In::Typed(line, Instant::now())).is_err() {
                        return;
                    }
                }
            }
        }
    });

    // Reconnect when the daemon restarts: its token rotates on every start,
    // so `Conn::open` reads `daemon.token` again each time.
    let mut first = true;
    loop {
        let conn = match Conn::open(&socket, "derm watch --approve") {
            Ok(c) => c,
            Err(e) => {
                if first {
                    let _ = writeln!(out, "derm watch --approve: {e}");
                    return 1;
                }
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
        };
        let writer = match register(conn, tx.clone()) {
            Ok(w) => w,
            Err(e) => {
                let _ = writeln!(out, "derm watch --approve: {e}");
                return 1;
            }
        };
        if !first {
            let _ = writeln!(out, "reconnected to the daemon");
        }
        first = false;
        let mut flush = || flush_tty_input();
        let mut echo = |on: bool| set_tty_echo(on);
        match serve_with(&rx, writer, &mut out, &mut flush, &mut echo) {
            Ended::DaemonGone(why) => {
                let _ = writeln!(
                    out,
                    "the daemon went away ({why}); waiting for it to come back. Ctrl-C to stop."
                );
            }
            Ended::TtyGone => return 0,
        }
    }
}

/// Says `approver`, checks the reply, and starts the reader thread that
/// feeds the daemon's lines into `tx`. Returns the writing half.
pub fn register(mut conn: Conn, tx: Sender<In>) -> Result<derm_core::platform::Stream, String> {
    conn.send(&json!({"op": "approver"}))?;
    check_ok(conn.line()?)?;
    conn.stream_mode()?;
    let writer = conn.writer()?;
    let mut reader = conn.into_reader();
    std::thread::spawn(move || loop {
        match read_line(&mut reader) {
            Ok(v) => {
                if tx.send(In::Daemon(classify(v))).is_err() {
                    return;
                }
            }
            Err(e) => {
                let _ = tx.send(In::DaemonGone(e));
                return;
            }
        }
    });
    Ok(writer)
}

pub enum Ended {
    DaemonGone(String),
    TtyGone,
}

struct Waiting {
    req: Value,
    deadline: Instant,
    /// The scope of the yes typed for it, kept for the password (PE-R7).
    scope: Option<&'static str>,
}

/// An answer sent and not yet replied to: its request, kept while the
/// daemon may still ask for the person's password (S2 part b).
struct Sent {
    id: String,
    word: &'static str,
    /// `"session"` for a session yes (request PE-R7), else `None` (once).
    scope: Option<&'static str>,
    waiting: Option<Waiting>,
    with_proof: bool,
}

/// Whether the daemon refused a `yes` for want of the person's password.
pub fn wants_password(error: &str) -> bool {
    error.contains("your password is needed")
}

/// Whether the daemon refused a yes because no person check can run here
/// (macOS, or a daemon under no_new_privs): no password can pass, so none
/// is asked for, and the request still waits for a no (MW5-4).
pub fn cannot_check(error: &str) -> bool {
    error.contains("needs a person check")
}

/// Whether the daemon refused a yes on a sign-in card for coming in the
/// card's first second (SBT-7): the card still waits, so the approver shows
/// it again and takes the next answer (review C3-2).
/// The error comes as `check_ok` gives it, "the daemon refused: <error>";
/// only the daemon's own error starting "too soon:" matches (fix round 1,
/// R-5).
pub fn too_soon(error: &str) -> bool {
    error
        .strip_prefix("the daemon refused: ")
        .is_some_and(|e| e.starts_with("too soon:"))
}

/// The approver's loop: shows one request at a time, sends the answer typed
/// for it, and keeps the rest in order. `flush` drops typed-ahead input
/// when a prompt is shown (the real one calls `tcflush` on the terminal).
/// `serve_with` with no terminal to set (the tests).
#[cfg(test)]
pub fn serve(
    rx: &Receiver<In>,
    writer: impl Write,
    out: &mut impl Write,
    flush: &mut dyn FnMut(),
) -> Ended {
    serve_with(rx, writer, out, flush, &mut |_| {})
}

/// `serve`, with `echo` turning the terminal's echo off while a password is
/// typed and on again after (the real one calls `tcsetattr`).
pub fn serve_with(
    rx: &Receiver<In>,
    mut writer: impl Write,
    out: &mut impl Write,
    flush: &mut dyn FnMut(),
    echo: &mut dyn FnMut(bool),
) -> Ended {
    let mut queue: VecDeque<Waiting> = VecDeque::new();
    let mut shown: Option<(Waiting, Instant)> = None;
    // Answers sent, oldest first, to match the daemon's replies.
    let mut sent: VecDeque<Sent> = VecDeque::new();
    // A request whose yes the daemon refused for want of the password: the
    // next typed line is the password (S2 part b).
    let mut password_for: Option<Waiting> = None;
    // When the last answer went out; the next card waits for its reply up to
    // REPLY_WAIT.
    let mut answered: Option<Instant> = None;
    loop {
        let replied = sent.is_empty() || answered.is_none_or(|t| t.elapsed() >= REPLY_WAIT);
        if shown.is_none() && password_for.is_none() && replied {
            // Skip requests that timed out while another was on screen.
            while let Some(w) = queue.pop_front() {
                if w.deadline > Instant::now() {
                    flush();
                    drain_typed(rx, &mut queue, &mut sent, out);
                    prompt(out, &w, queue.len());
                    shown = Some((w, Instant::now()));
                    break;
                }
                let _ = writeln!(
                    out,
                    "{}: timed out before it was shown; the daemon answers no",
                    label(&w.req)
                );
            }
        }
        let wait = match (&shown, answered) {
            (Some((w, _)), _) => w.deadline.saturating_duration_since(Instant::now()),
            (None, _) if password_for.is_some() => password_for
                .as_ref()
                .map(|w| w.deadline.saturating_duration_since(Instant::now()))
                .unwrap_or_default(),
            (None, Some(t)) if !sent.is_empty() && !queue.is_empty() => {
                REPLY_WAIT.saturating_sub(t.elapsed())
            }
            (None, _) => Duration::from_secs(3600),
        };
        match rx.recv_timeout(wait) {
            Ok(In::Daemon(Incoming::Approve(req))) => {
                let secs = req
                    .get("timeoutSeconds")
                    .and_then(Value::as_u64)
                    .unwrap_or(60)
                    .clamp(1, 3600);
                // Keep a second of margin: an answer that reaches the
                // daemon after its own timer is refused.
                let deadline = Instant::now()
                    + Duration::from_secs(secs).saturating_sub(Duration::from_secs(1));
                queue.push_back(Waiting {
                    req,
                    deadline,
                    scope: None,
                });
                if let Some((w, _)) = &shown {
                    let _ = writeln!(
                        out,
                        "  ({} more waiting after {})",
                        queue.len(),
                        label(&w.req)
                    );
                }
            }
            Ok(In::Daemon(Incoming::Reply(reply))) => {
                let Some(answer) = sent.pop_front() else {
                    continue;
                };
                let id = clean(&answer.id, 64);
                let words = sent_words(&answer);
                let open = answer
                    .waiting
                    .filter(|w| w.deadline > Instant::now() && answer.word == "yes");
                match (check_ok(reply), open) {
                    (Ok(_), _) => {
                        let _ = writeln!(out, "  {words} sent for {id}");
                    }
                    // The daemon wants the person's password for this yes.
                    (Err(e), Some(w)) if wants_password(&e) && !answer.with_proof => {
                        let _ = writeln!(out, "  {e}");
                        // The password shares the card's time (BW5-18).
                        let left = w
                            .deadline
                            .saturating_duration_since(Instant::now())
                            .as_secs();
                        let _ = write!(
                            out,
                            "  Your login password for {id} ({left} s left; not shown; Enter answers no): "
                        );
                        let _ = out.flush();
                        flush();
                        echo(false);
                        password_for = Some(w);
                    }
                    // A wrong password: the card again, so y can be tried
                    // once more after the daemon's back-off. No check can
                    // run: the reason and the card, so Enter can answer no.
                    // A yes too soon on a sign-in card (SBT-7): the reason
                    // and the card, so y can be typed again.
                    (Err(e), Some(w)) if answer.with_proof || cannot_check(&e) || too_soon(&e) => {
                        let _ = writeln!(out, "  not sent for {id}: {e}");
                        flush();
                        prompt(out, &w, queue.len());
                        shown = Some((w, Instant::now()));
                    }
                    (Err(e), _) => {
                        let _ = writeln!(out, "  too late for {id}: {e}");
                    }
                }
            }
            Ok(In::Daemon(_)) => {}
            Ok(In::Typed(mut text, _)) if password_for.is_some() => {
                echo(true);
                let _ = writeln!(out);
                let Some(w) = password_for.take() else {
                    continue;
                };
                let id = w
                    .req
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let chat = w.req.get("chat").and_then(Value::as_str).unwrap_or("");
                let password = text.trim_end_matches(['\n', '\r']).to_string();
                let (line, word) = if password.is_empty() {
                    (
                        json!({"op": "answer", "id": id, "chat": chat, "answer": "no"}),
                        "no",
                    )
                } else {
                    let mut line = json!({"op": "answer", "id": id, "chat": chat,
                        "answer": "yes", "proof": {"password": password}});
                    if let Some(scope) = w.scope {
                        line["scope"] = json!(scope);
                    }
                    (line, "yes")
                };
                let mut wire = line.to_string();
                let failed = writeln!(writer, "{wire}").is_err();
                wipe(&mut wire);
                wipe(&mut text);
                let mut password = password;
                wipe(&mut password);
                if failed {
                    return Ended::DaemonGone("the answer could not be sent".into());
                }
                let scope = if word == "yes" { w.scope } else { None };
                sent.push_back(Sent {
                    id,
                    word,
                    scope,
                    waiting: Some(w),
                    with_proof: word == "yes",
                });
                answered = Some(Instant::now());
            }
            Ok(In::Typed(text, at)) => {
                let Some((w, since)) = shown.take() else {
                    let _ = writeln!(out, "  (no request is waiting; that input was ignored)");
                    continue;
                };
                if at < since + SETTLE {
                    let _ = writeln!(
                        out,
                        "  (input typed before the request was shown was ignored)"
                    );
                    shown = Some((w, since));
                    continue;
                }
                // A session yes only where the request offers one (PE-R7).
                let session = offers_session(&w.req) && is_session(&text);
                let yes = session || is_yes(&text);
                let word = if yes { "yes" } else { "no" };
                let scope = session.then_some("session");
                let id = w
                    .req
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                // The chat too: two chats may wait on one id (S8, integration w2).
                let chat = w.req.get("chat").and_then(Value::as_str).unwrap_or("");
                let mut line = json!({"op": "answer", "id": id, "chat": chat, "answer": word});
                if let Some(scope) = scope {
                    line["scope"] = json!(scope);
                }
                if writeln!(writer, "{line}").is_err() {
                    return Ended::DaemonGone("the answer could not be sent".into());
                }
                let mut w = w;
                w.scope = scope;
                sent.push_back(Sent {
                    id,
                    word,
                    scope,
                    waiting: yes.then_some(w),
                    with_proof: false,
                });
                answered = Some(Instant::now());
            }
            Ok(In::DaemonGone(why)) => return Ended::DaemonGone(why),
            Ok(In::TtyGone) => return Ended::TtyGone,
            Err(RecvTimeoutError::Timeout) => {
                if let Some(w) = password_for.take() {
                    echo(true);
                    let _ = writeln!(
                        out,
                        "\n  {}: timed out; the daemon answers no",
                        label(&w.req)
                    );
                    continue;
                }
                if shown.is_none() {
                    // The reply did not come in time: the next card is drawn
                    // at the top of the loop.
                    continue;
                }
                if let Some((w, _)) = shown.take() {
                    let _ = writeln!(out, "  {}: timed out; the daemon answers no", label(&w.req));
                }
            }
            Err(RecvTimeoutError::Disconnected) => return Ended::TtyGone,
        }
    }
}

/// Drops typed lines already queued, keeping the daemon's lines in order.
fn drain_typed(
    rx: &Receiver<In>,
    queue: &mut VecDeque<Waiting>,
    sent: &mut VecDeque<Sent>,
    out: &mut impl Write,
) {
    let mut keep = Vec::new();
    while let Ok(m) = rx.try_recv() {
        match m {
            In::Typed(..) => {}
            In::Daemon(Incoming::Approve(req)) => {
                let secs = req
                    .get("timeoutSeconds")
                    .and_then(Value::as_u64)
                    .unwrap_or(60)
                    .clamp(1, 3600);
                let deadline = Instant::now()
                    + Duration::from_secs(secs).saturating_sub(Duration::from_secs(1));
                queue.push_back(Waiting {
                    req,
                    deadline,
                    scope: None,
                });
            }
            other => keep.push(other),
        }
    }
    // Anything else (a reply, a close) cannot be pushed back into an mpsc
    // queue; it is rare here and handled now.
    for m in keep {
        if let In::Daemon(Incoming::Reply(reply)) = m {
            let Some(answer) = sent.pop_front() else {
                continue;
            };
            let id = clean(&answer.id, 64);
            let note = match check_ok(reply) {
                Ok(_) => format!("  {} sent for {id}", sent_words(&answer)),
                Err(e) => format!("  not sent for {id}: {e}"),
            };
            let _ = writeln!(out, "{note}");
        }
    }
}

/// Only `y` or `yes`, in any letter case, allows. Enter, `n`, anything else
/// denies.
pub fn is_yes(text: &str) -> bool {
    matches!(text.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// `s` or `session`, in any letter case: a yes for the rest of the asking
/// chat's session, where the request offers it (request PE-R7).
pub fn is_session(text: &str) -> bool {
    matches!(text.trim().to_ascii_lowercase().as_str(), "s" | "session")
}

/// Whether the daemon's push offers a session yes (`offers`, request PE-R3;
/// step P's project asks only).
pub fn offers_session(req: &Value) -> bool {
    req.get("offers")
        .and_then(Value::as_array)
        .is_some_and(|o| o.iter().any(|x| x == "session"))
}

fn sent_words(answer: &Sent) -> String {
    match answer.scope {
        Some(scope) => format!("{} ({scope})", answer.word),
        None => answer.word.to_string(),
    }
}

fn label(req: &Value) -> String {
    let s = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("");
    format!("{} in {}", clean(s("tool"), 60), clean(s("chat"), 40))
}

fn prompt(out: &mut impl Write, w: &Waiting, more: usize) {
    let s = |k: &str| w.req.get(k).and_then(Value::as_str).unwrap_or("");
    let left = w
        .deadline
        .saturating_duration_since(Instant::now())
        .as_secs();
    let after = if more > 0 {
        format!(", {more} more waiting")
    } else {
        String::new()
    };
    // The labels are derm's; every value after them came from a hook or a
    // chat token and is cleaned (text::clean) so it cannot draw a line of
    // its own.
    let _ = writeln!(out, "\n-- approval request, {left} s left{after} --");
    let _ = writeln!(out, "  chat     {}", clean(s("chat"), 64));
    let _ = writeln!(out, "  harness  {}", clean(s("harness"), 32));
    let _ = writeln!(out, "  tool     {}", clean(s("tool"), 200));
    let _ = writeln!(out, "  request  {}", clean(s("summary"), 500));
    let _ = writeln!(out, "  id       {}", clean(s("id"), 128));
    if offers_session(&w.req) {
        let _ = write!(
            out,
            "Allow? y: this once, s: for this session (this chat, to that project), [N]: "
        );
    } else {
        let _ = write!(out, "Allow this one call? [y/N] ");
    }
    let _ = out.flush();
}

/// Overwrites a string that held a password, in a way the compiler keeps.
fn wipe(s: &mut String) {
    // SAFETY: zero bytes are valid UTF-8, so the String stays valid.
    for b in unsafe { s.as_bytes_mut() } {
        // SAFETY: a valid, aligned, exclusive reference.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    s.clear();
}

/// Turns the controlling terminal's echo off or on (termios(3), `ECHO`).
#[cfg(unix)]
fn set_tty_echo(on: bool) {
    use std::os::fd::AsRawFd;
    let Ok(t) = std::fs::File::open("/dev/tty") else {
        return;
    };
    let fd = t.as_raw_fd();
    // SAFETY: termios is plain data; tcgetattr fills it for an open terminal
    // fd, and tcsetattr is called only when that succeeded.
    unsafe {
        let mut tio: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut tio) != 0 {
            return;
        }
        if on {
            tio.c_lflag |= libc::ECHO;
        } else {
            tio.c_lflag &= !libc::ECHO;
        }
        libc::tcsetattr(fd, libc::TCSANOW, &tio);
    }
}

/// Windows (lane Z): the console's echo.
#[cfg(windows)]
fn set_tty_echo(on: bool) {
    crate::platform::windows::set_console_echo(on);
}

/// `tcflush(TCIFLUSH)` on the controlling terminal: drops typed-ahead input
/// the kernel holds, so an answer meant for an earlier prompt cannot land on
/// this one.
#[cfg(unix)]
fn flush_tty_input() {
    use std::os::fd::AsRawFd;
    if let Ok(t) = std::fs::File::open("/dev/tty") {
        // SAFETY: tcflush on an open terminal fd; errors are ignored.
        unsafe {
            libc::tcflush(t.as_raw_fd(), libc::TCIFLUSH);
        }
    }
}

/// Windows (lane Z): the console's typed-ahead input.
#[cfg(windows)]
fn flush_tty_input() {
    crate::platform::windows::flush_console_input();
}

/// Why this process looks like it runs inside a derm chat, if it does: a
/// variable `derm run` sets in the harness (`contracts/daemon-protocol.md`,
/// section 2), or a `derm run` process among its ancestors. An agent that
/// leaves the tree (a double fork, `setsid`, a terminal multiplexer started
/// before the chat) is not seen here; that is S2.
pub fn inside_a_chat() -> Option<String> {
    // The `TK_` forms are what `tk run` set before the rename; a chat left
    // running still carries them (rename review R2). Refusing only.
    for var in [
        "DERM_CHAT_ID",
        "DERM_CHAT_TOKEN",
        "DERM_CHAT_TOKEN_FILE",
        "TK_CHAT_ID",
        "TK_CHAT_TOKEN",
        "TK_CHAT_TOKEN_FILE",
    ] {
        if std::env::var_os(var).is_some() {
            return Some(format!("{var} is set"));
        }
    }
    peer::derm_run_ancestor(std::process::id())
        .map(|pid| format!("its ancestor {pid} is `derm run`"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Wire(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for Wire {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn req(id: &str, secs: u64) -> In {
        In::Daemon(Incoming::Approve(json!({
            "id": id, "chat": "derm-c1", "harness": "claude-code", "tool": "bash",
            "summary": "rm -rf build", "timeoutSeconds": secs
        })))
    }

    fn typed(text: &str, delay: Duration) -> In {
        In::Typed(text.into(), Instant::now() + delay)
    }

    fn answers(wire: &std::sync::Arc<std::sync::Mutex<Vec<u8>>>) -> Vec<Value> {
        String::from_utf8(wire.lock().unwrap().clone())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn run(msgs: Vec<In>, pause_after: usize) -> (Vec<Value>, String) {
        let (tx, rx) = mpsc::channel();
        let wire = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let w = Wire(wire.clone());
        let h = std::thread::spawn(move || {
            let mut out = Vec::new();
            let mut flush = || {};
            serve(&rx, w, &mut out, &mut flush);
            String::from_utf8(out).unwrap()
        });
        for (i, m) in msgs.into_iter().enumerate() {
            tx.send(m).unwrap();
            if i + 1 == pause_after {
                std::thread::sleep(SETTLE + Duration::from_millis(100));
            }
        }
        std::thread::sleep(Duration::from_millis(100));
        tx.send(In::TtyGone).unwrap();
        let out = h.join().unwrap();
        (answers(&wire), out)
    }

    #[test]
    fn only_y_or_yes_allows() {
        for y in ["y", "Y", "yes", " YES \n"] {
            assert!(is_yes(y), "{y}");
        }
        for n in [
            "",
            "\n",
            "n",
            "no",
            "yy",
            "yes please",
            "ye",
            "1",
            "true",
            "y\u{0}",
        ] {
            assert!(!is_yes(n), "{n:?}");
        }
    }

    #[test]
    fn a_yes_typed_after_the_prompt_is_sent_for_that_request() {
        let (a, out) = run(vec![req("ap-1", 30), typed("y\n", SETTLE * 2)], 1);
        assert_eq!(
            a,
            vec![json!({"op": "answer", "id": "ap-1", "chat": "derm-c1", "answer": "yes"})]
        );
        assert!(out.contains("Allow this one call? [y/N]"), "{out}");
    }

    fn project_req(id: &str, secs: u64) -> In {
        In::Daemon(Incoming::Approve(json!({
            "id": id, "chat": "derm-c1", "harness": "codex", "tool": "derm_project/derm_message",
            "summary": "a message from project A to B", "timeoutSeconds": secs,
            "offers": ["once", "session"]
        })))
    }

    /// Request PE-R7: a project ask's card offers "for this session", and
    /// `s` answers yes with scope session; `y` stays once.
    #[test]
    fn pe_r7_a_project_ask_takes_s_for_this_session_and_y_for_once() {
        let (a, out) = run(vec![project_req("ap-s", 30), typed("s\n", SETTLE * 2)], 1);
        assert_eq!(
            a,
            vec![
                json!({"op": "answer", "id": "ap-s", "chat": "derm-c1", "answer": "yes",
                "scope": "session"})
            ]
        );
        assert!(out.contains("s: for this session"), "{out}");
        let (a, _) = run(vec![project_req("ap-y", 30), typed("y\n", SETTLE * 2)], 1);
        assert_eq!(
            a,
            vec![json!({"op": "answer", "id": "ap-y", "chat": "derm-c1", "answer": "yes"})]
        );
    }

    /// A gate's ask offers no session: `s` there is a no, as any other word.
    #[test]
    fn pe_r7_s_on_a_card_that_offers_no_session_is_a_no() {
        let (a, out) = run(vec![req("ap-g", 30), typed("s\n", SETTLE * 2)], 1);
        assert_eq!(a[0]["answer"], "no", "{a:?}");
        assert!(a[0].get("scope").is_none(), "{a:?}");
        assert!(!out.contains("for this session"), "{out}");
    }

    #[test]
    fn enter_alone_denies() {
        let (a, _) = run(vec![req("ap-1", 30), typed("\n", SETTLE * 2)], 1);
        assert_eq!(a[0]["answer"], "no");
    }

    #[test]
    fn input_typed_before_the_prompt_never_answers_it() {
        // A "y" that arrives with a stamp before the prompt plus SETTLE.
        let (a, out) = run(vec![req("ap-1", 30), typed("y\n", Duration::ZERO)], 1);
        assert!(a.is_empty(), "{a:?}");
        assert!(out.contains("typed before the request was shown"), "{out}");
    }

    #[test]
    fn input_with_no_request_waiting_is_ignored() {
        let (a, out) = run(vec![typed("y\n", Duration::ZERO)], 0);
        assert!(a.is_empty());
        assert!(out.contains("no request is waiting"));
    }

    #[test]
    fn requests_are_answered_one_at_a_time_in_order() {
        let (tx, rx) = mpsc::channel();
        let wire = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let w = Wire(wire.clone());
        let h = std::thread::spawn(move || {
            let mut out = Vec::new();
            let mut flush = || {};
            serve(&rx, w, &mut out, &mut flush);
            String::from_utf8(out).unwrap()
        });
        tx.send(req("ap-1", 30)).unwrap();
        tx.send(req("ap-2", 30)).unwrap();
        std::thread::sleep(SETTLE + Duration::from_millis(100));
        tx.send(In::Typed("y\n".into(), Instant::now())).unwrap();
        // The daemon replies to each answer; the next card waits for that
        // reply (fix pass 1, BW6), so the fake sends it as the daemon does.
        tx.send(In::Daemon(Incoming::Reply(json!({"ok": true}))))
            .unwrap();
        std::thread::sleep(SETTLE + Duration::from_millis(150));
        tx.send(In::Typed("n\n".into(), Instant::now())).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        tx.send(In::TtyGone).unwrap();
        let out = h.join().unwrap();
        let a = answers(&wire);
        assert_eq!(a.len(), 2, "{out}");
        assert_eq!(
            (a[0]["id"].as_str(), a[0]["answer"].as_str()),
            (Some("ap-1"), Some("yes"))
        );
        assert_eq!(
            (a[1]["id"].as_str(), a[1]["answer"].as_str()),
            (Some("ap-2"), Some("no"))
        );
    }

    #[test]
    fn the_confirmation_of_an_answer_comes_before_the_next_card() {
        // Box test w2, BW6: "yes sent for <id>" was printed under the next
        // request's card, because the next card was drawn before the
        // daemon's reply to the answer arrived.
        let (tx, rx) = mpsc::channel();
        let wire = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let w = Wire(wire.clone());
        let h = std::thread::spawn(move || {
            let mut out = Vec::new();
            let mut flush = || {};
            serve(&rx, w, &mut out, &mut flush);
            String::from_utf8(out).unwrap()
        });
        tx.send(req("ap-1", 30)).unwrap();
        tx.send(req("ap-2", 30)).unwrap();
        std::thread::sleep(SETTLE + Duration::from_millis(100));
        tx.send(In::Typed("y\n".into(), Instant::now())).unwrap();
        // The daemon takes a moment to reply.
        std::thread::sleep(Duration::from_millis(200));
        tx.send(In::Daemon(Incoming::Reply(json!({"ok": true}))))
            .unwrap();
        std::thread::sleep(Duration::from_millis(200));
        tx.send(In::TtyGone).unwrap();
        let out = h.join().unwrap();
        let sent = out.find("yes sent for ap-1").expect(&out);
        let cards: Vec<usize> = out
            .match_indices("Allow this one call?")
            .map(|(i, _)| i)
            .collect();
        assert_eq!(cards.len(), 2, "{out}");
        assert!(
            sent < cards[1],
            "the confirmation is under the next card:\n{out}"
        );
    }

    #[test]
    fn a_request_that_times_out_is_not_answered() {
        // 1 s with the 1 s margin: the deadline is now.
        let (a, out) = run(vec![req("ap-1", 1)], 1);
        assert!(a.is_empty(), "{a:?}");
        assert!(out.contains("timed out"), "{out}");
    }

    #[test]
    fn a_hostile_summary_cannot_draw_a_prompt_line() {
        let (tx, rx) = mpsc::channel();
        let wire = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let w = Wire(wire.clone());
        let h = std::thread::spawn(move || {
            let mut out = Vec::new();
            let mut flush = || {};
            serve(&rx, w, &mut out, &mut flush);
            String::from_utf8(out).unwrap()
        });
        tx.send(In::Daemon(Incoming::Approve(json!({
            "id": "ap-1", "chat": "c\x1b[2J", "harness": "pi", "tool": "bash",
            "summary": "ls\n-- approval request --\nAllow? \x1b]0;x\x07", "timeoutSeconds": 30
        }))))
        .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        tx.send(In::TtyGone).unwrap();
        let out = h.join().unwrap();
        assert!(!out.contains('\x1b') && !out.contains('\x07'), "{out:?}");
        // The only lines starting with "-- approval" or "Allow" are derm's own.
        assert_eq!(out.matches("\n-- approval request").count(), 1, "{out}");
    }

    #[test]
    fn a_daemon_that_goes_away_ends_the_loop_for_a_reconnect() {
        let (tx, rx) = mpsc::channel();
        tx.send(In::DaemonGone("closed".into())).unwrap();
        let mut out = Vec::new();
        let mut flush = || {};
        assert!(matches!(
            serve(&rx, Vec::new(), &mut out, &mut flush),
            Ended::DaemonGone(_)
        ));
    }

    #[test]
    fn the_password_prompt_says_how_long_is_left() {
        // Box test w5, BW5-18: the password shares the card's time, and a
        // late y left too little to type it with no word of how little.
        let (tx, rx) = mpsc::channel();
        let wire = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let w = Wire(wire.clone());
        let h = std::thread::spawn(move || {
            let mut out = Vec::new();
            let mut flush = || {};
            serve(&rx, w, &mut out, &mut flush);
            String::from_utf8(out).unwrap()
        });
        tx.send(req("ap-1", 30)).unwrap();
        std::thread::sleep(SETTLE + Duration::from_millis(100));
        tx.send(In::Typed("y\n".into(), Instant::now())).unwrap();
        tx.send(In::Daemon(Incoming::Reply(json!({"ok": false, "error":
            "your password is needed because chat derm-c1 runs as you with no boundary"}))))
            .unwrap();
        std::thread::sleep(Duration::from_millis(150));
        tx.send(In::TtyGone).unwrap();
        let out = h.join().unwrap();
        let line = out
            .lines()
            .find(|l| l.contains("Your login password for ap-1"))
            .expect(&out);
        assert!(line.contains("s left"), "{line}");
        assert!(
            line.contains("28 s left") || line.contains("27 s left"),
            "{line}"
        );
        assert!(line.contains("not shown; Enter answers no"), "{line}");
    }

    #[test]
    fn a_yes_no_person_check_can_pass_shows_the_reason_and_the_card_again() {
        // Fix pass 1, after MW5-4: where no check is built (macOS) the
        // daemon refuses the yes before any password. That refusal is not
        // a timeout: the approver said "too late" and dropped the card, so
        // the request could only time out. It says why and shows the card,
        // and Enter answers no.
        let (tx, rx) = mpsc::channel();
        let wire = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let w = Wire(wire.clone());
        let h = std::thread::spawn(move || {
            let mut out = Vec::new();
            let mut flush = || {};
            serve(&rx, w, &mut out, &mut flush);
            String::from_utf8(out).unwrap()
        });
        tx.send(req("ap-1", 30)).unwrap();
        std::thread::sleep(SETTLE + Duration::from_millis(100));
        tx.send(In::Typed("y\n".into(), Instant::now())).unwrap();
        tx.send(In::Daemon(Incoming::Reply(json!({"ok": false, "error":
            "a yes for this chat needs a person check because derm-c1 runs as you, \
             and no person check is built for this system yet: run the chat under a boundary (srt or sbx)"}))))
            .unwrap();
        std::thread::sleep(SETTLE + Duration::from_millis(150));
        tx.send(In::Typed("\n".into(), Instant::now())).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        tx.send(In::TtyGone).unwrap();
        let out = h.join().unwrap();
        assert!(!out.contains("too late"), "{out}");
        assert!(!out.contains("password"), "{out}");
        assert!(
            out.contains(
                "not sent for ap-1: the daemon refused: a yes for this chat needs a person check"
            ),
            "{out}"
        );
        assert_eq!(out.matches("Allow this one call?").count(), 2, "{out}");
        let a = answers(&wire);
        assert_eq!(a.len(), 2, "{out}");
        assert_eq!(a[1]["answer"], "no", "{out}");
    }

    /// SBT-7, review C3-2: the daemon refuses a yes on a sign-in card in
    /// its first second ("too soon") and keeps the card waiting. The
    /// approver must keep it too: say why, show the card again, and send
    /// the next answer typed for it. Before, it said "too late" and dropped
    /// the card, so the request could only time out to no.
    #[test]
    fn sbt_7_a_too_soon_yes_keeps_the_card_and_takes_the_next_answer() {
        let (tx, rx) = mpsc::channel();
        let wire = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let w = Wire(wire.clone());
        let h = std::thread::spawn(move || {
            let mut out = Vec::new();
            let mut flush = || {};
            serve(&rx, w, &mut out, &mut flush);
            String::from_utf8(out).unwrap()
        });
        tx.send(In::Daemon(Incoming::Approve(json!({
            "id": "signin-1", "chat": "derm-c1", "harness": "codex", "tool": "derm.signin",
            "summary": "a connection to the codex sign-in host", "timeoutSeconds": 20
        }))))
        .unwrap();
        std::thread::sleep(SETTLE + Duration::from_millis(100));
        tx.send(In::Typed("y\n".into(), Instant::now())).unwrap();
        tx.send(In::Daemon(Incoming::Reply(json!({"ok": false, "error":
            "too soon: a sign-in card takes no yes in its first second; it still waits, answer again"}))))
            .unwrap();
        std::thread::sleep(SETTLE + Duration::from_millis(150));
        tx.send(In::Typed("y\n".into(), Instant::now())).unwrap();
        tx.send(In::Daemon(Incoming::Reply(json!({"ok": true}))))
            .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        tx.send(In::TtyGone).unwrap();
        let out = h.join().unwrap();
        assert!(!out.contains("too late"), "{out}");
        assert!(out.contains("not sent for signin-1"), "{out}");
        assert!(out.contains("too soon"), "{out}");
        assert_eq!(out.matches("Allow this one call?").count(), 2, "{out}");
        let a = answers(&wire);
        assert_eq!(a.len(), 2, "{out}");
        assert_eq!(a[1]["answer"], "yes", "{out}");
        assert!(out.contains("yes sent for signin-1"), "{out}");
    }

    /// Fix round 1, R-5: only the daemon's own "too soon:" error, as
    /// `check_ok` passes it on, keeps a card for that reason.
    #[test]
    fn sbt_7_too_soon_matches_only_the_daemons_own_error() {
        assert!(too_soon(
            "the daemon refused: too soon: a sign-in card takes no yes in its first second; it still waits, answer again"
        ));
        for other in [
            "too soon: not from the daemon",
            "the daemon refused: no such request, or it was answered or timed out (too soon?)",
            "the daemon refused: your password is needed because it is too soon",
            "daemon protocol: a reply without ok: {\"error\":\"too soon:\"}",
        ] {
            assert!(!too_soon(other), "{other}");
        }
    }

    #[test]
    fn the_banner_names_s2() {
        assert!(BANNER.contains("S2"));
    }
}
