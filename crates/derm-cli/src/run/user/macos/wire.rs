//! `derm run`'s macOS arm for an agent account's chat (request P3B-R4;
//! contract C1, C2 (5), C5, C7, C11; part 4a). [`chat_account`] decides the
//! account from C1 before the export and the gate; [`wrap`] builds the
//! I-3 start ([`super::chat::prepare`]) and rewrites the launch to the
//! helper's line; [`confirm_started`] runs RCHK4-2 after `run.start` and
//! lets the account's lock go (C2 (5)); [`finish`] removes the plan file
//! and lets the lock go at the chat's end.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{json, Value};

use super::chat::{self, ChatStart, Prepared, RealSeam};
use super::lock::AccountLock;
use super::{launch, LaunchSpec, ProfileArgs};
use crate::run::plan::Plan;
use crate::run::user::accounts::{self, Account};

/// The root helper (C5, C6).
pub(crate) const HELPER: &str = crate::agents::macos::install::apply::HELPER;
/// derm's root copy (C6), which an account chat's Claude Code gate names:
/// the account cannot run the person's own build (box research BR-2).
pub(crate) const ROOT_DERM: &str = "/usr/local/lib/derm/bin/derm";
/// How long [`confirm_started`] waits to see an idle start's helper past
/// its sweep before it keeps the lock for the chat's life (fail safe).
const DROP_WAIT: Duration = Duration::from_secs(15);

/// The account a chat runs as on macOS: `--account`, else `agents.default`,
/// else none when C1 names no account (or is not there), else a refusal.
/// `None` under a boundary and with `DERM_RUN_AS=you`. C1 is read with its
/// trust checks (root's, every folder from `/` root's, no link).
pub(crate) fn chat_account(
    boundary: &str,
    flag: Option<&str>,
    home: &str,
    run_as_you: bool,
) -> Result<Option<Account>, (u8, String)> {
    if boundary != "none" || run_as_you {
        return Ok(None);
    }
    use crate::agents::macos::install::{agents_path, Os};
    let file = Path::new(agents_path(Os::MacOs));
    let found = match std::fs::symlink_metadata(file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        _ => accounts::load_registry(file, Path::new("/"), 0, Os::MacOs)
            .map_err(|why| {
                (
                    1,
                    format!("{why}; not starting the harness (a chat does not run as you because the agent accounts file is unreadable)"),
                )
            })?
            .accounts,
    };
    let settings = Path::new(home).join(".derm").join("settings.json");
    let (default, warn) = accounts::default_from(&settings);
    if let Some(w) = warn {
        eprintln!("derm run: {w}");
    }
    decide(&found, flag, default.as_deref())
}

/// [`chat_account`]'s choice, as Linux's `decide_account` makes it.
pub(crate) fn decide(
    found: &[Account],
    flag: Option<&str>,
    default: Option<&str>,
) -> Result<Option<Account>, (u8, String)> {
    if found.is_empty() && flag.is_none() && default.is_none() {
        return Ok(None);
    }
    accounts::choose(found, flag, default)
        .map(|a| a.cloned())
        .map_err(|e| (1, format!("{e}; not starting the harness")))
}

/// `<home>/chats/<chat>` (C5, C7).
pub(crate) fn chat_dir(home: &str, chat: &str) -> String {
    format!("{home}/chats/{chat}")
}

/// The path `derm run` names in Claude Code's export `--settings` as its
/// `otelHeadersHelper`: the script the helper writes in the chat's own
/// folder (contract C5).
pub(crate) fn otel_helper(home: &str, chat: &str) -> String {
    format!("{}/{}", chat_dir(home, chat), launch::OTEL_HELPER_FILE)
}

/// The loopback ports the plan's values name (`http://127.0.0.1:<p>`,
/// `localhost:<p>`, `[::1]:<p>`): the chat's own derm-egress and tunnel
/// ports and the daemon's tap and OTLP ports, which C7's profile admits
/// one by one (B-C4 (c)). Sorted, once each.
pub(crate) fn loopback_ports(env: &[(String, String)]) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::new();
    for (_, v) in env {
        for host in ["127.0.0.1:", "localhost:", "[::1]:"] {
            let mut rest = v.as_str();
            while let Some(i) = rest.find(host) {
                let after = &rest[i + host.len()..];
                let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
                if let Ok(p) = digits.parse::<u16>() {
                    if p != 0 && !out.contains(&p) {
                        out.push(p);
                    }
                }
                rest = after;
            }
        }
    }
    out.sort_unstable();
    out
}

/// The C6 program and store id of the plan's harness (`DERM_HARNESS`).
fn harness_of(launch: &Plan) -> Result<(&'static str, &'static str), String> {
    let id = launch
        .env_set
        .iter()
        .find(|(k, _)| k == "DERM_HARNESS")
        .map(|(_, v)| v.as_str())
        .unwrap_or("other");
    launch::HARNESSES
        .iter()
        .find(|(_, hid, _)| *hid == id)
        .map(|(p, hid, _)| (*p, *hid))
        .ok_or_else(|| {
            format!(
                "derm run: {id} has no root-owned install for a macOS agent account (contract C6: \
                 claude-code, codex, pi)"
            )
        })
}

/// What `derm run` keeps of a started account chat until its end.
struct Held {
    prepared: Prepared<AccountLock>,
    state: PathBuf,
    socket: PathBuf,
    daemon_token: String,
    account: String,
    uid: u32,
    chat: String,
}

static HELD: Mutex<Option<Held>> = Mutex::new(None);

/// The daemon's `report.running`, with the daemon's token (C2 (5)).
fn read_running(socket: &Path, token: &str) -> Result<Vec<Value>, String> {
    let reply = derm_audit_linux::client::Client::connect(socket, token, "derm run")
        .map_err(|e| e.to_string())
        .and_then(|(mut c, _)| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            c.request(&json!({"op": "report", "since": now.saturating_sub(60_000), "until": now}))
                .map_err(|e| e.to_string())
        });
    chat::running_of(reply)
}

/// What [`wrap`] reads from `run_io`.
pub(crate) struct Wrap<'a> {
    pub account: &'a Account,
    pub chat: &'a str,
    /// The chat's project id (C2 (5)); `None` refuses.
    pub project: Option<&'a str>,
    /// The person's home, for `~/.derm` (locks and plans).
    pub person_home: &'a str,
    pub daemon_socket: Option<&'a str>,
    /// The daemon's own token, for `report` (C2 (5)).
    pub daemon_token: Option<&'a str>,
    /// The chat token, to the helper in the plan file only.
    pub chat_token: Option<&'a str>,
}

/// The macOS arm of `wrap_with` (P3B-R4): the I-3 start, and the launch
/// rewritten to `/usr/bin/sudo -n -- <helper> ...`. Every value of the plan
/// goes to the helper in the plan file (C5), so the launch keeps none.
/// Refuses, naming why, with no daemon (the running list cannot be read:
/// C2 (5)), with no project, and for a harness with no root-owned install.
pub(crate) fn wrap(launch: &mut Plan, w: &Wrap<'_>) -> Result<Value, (u8, String)> {
    let fail = |why: String| (1, format!("{why}; not starting the harness"));
    let (Some(socket), Some(daemon_token), Some(token)) =
        (w.daemon_socket, w.daemon_token, w.chat_token)
    else {
        return Err(fail(format!(
            "derm run: on macOS {} runs one project's chats at a time, which only the daemon's \
             list of running chats can show; start the daemon (derm daemon) and run again",
            w.account.name
        )));
    };
    let project = w.project.ok_or_else(|| {
        fail(
            "derm run: this folder is in no project, and a chat on a macOS agent account needs \
             one; name one with derm project add <folder>"
                .to_string(),
        )
    })?;
    let (harness, store_id) = harness_of(launch).map_err(fail)?;
    let home = w.account.home.as_str();
    let dir = chat_dir(home, w.chat);
    let project_home = format!("{home}/projects/{project}/home");
    let roots = vec![dir.clone(), project_home];
    let ports = loopback_ports(&launch.env_set);
    let store = format!("{home}/signin/{store_id}");
    let spec = LaunchSpec {
        account: &w.account.name,
        home,
        chat: w.chat,
        chat_dir: &dir,
        helper: HELPER,
        harness,
        harness_args: &launch.args,
        profile: ProfileArgs {
            write_roots: &roots,
            deny_read: &[],
            ports: &ports,
        },
    };
    let profile =
        launch::helper_profile(w.chat, &dir, home, &store, harness, &spec.profile).map_err(fail)?;
    let state = PathBuf::from(w.person_home).join(".derm");
    let socket = PathBuf::from(socket);
    let read = || read_running(&socket, daemon_token);
    let mut seam = RealSeam {
        state: state.clone(),
        running: &read,
        wait: chat::LOCK_WAIT,
        dropped: None,
    };
    let start = ChatStart {
        spec,
        project,
        codex: store_id == "codex",
        store: &store,
        plan_env: &launch.env_set,
        token,
    };
    let prepared = chat::prepare(&mut seam, &start).map_err(fail)?;
    let idle = prepared.idle;
    let argv = prepared.argv.clone();
    if let Ok(mut slot) = HELD.lock() {
        *slot = Some(Held {
            prepared,
            state,
            socket: socket.clone(),
            daemon_token: daemon_token.to_string(),
            account: w.account.name.clone(),
            uid: w.account.uid,
            chat: w.chat.to_string(),
        });
    }
    // SAFETY: a plain function, once, at a normal exit.
    unsafe {
        libc::atexit(finish_at_exit);
    }
    // The plan's values went to the helper in the plan file; none rides
    // sudo's environment, and sudo clears the rest (no SETENV, C5).
    launch.env_set.clear();
    launch.program = argv[0].clone();
    launch.args = argv[1..].to_vec();
    Ok(agent_user_record(
        w.account,
        harness,
        &sha256_hex(&profile),
        idle,
    ))
}

/// `run.start`'s `agentUser` for a macOS account chat: Linux's keys
/// (`user`, `uid`, `how`, `account` the slug; `run/user/chat.rs`), which
/// the daemon's join routes on (B3-R6, `auto_A2B_p4b.md` Look out 1), plus
/// C11's ([`super::start::agent_user_fields`]: `os: "macos"`, by which the
/// daemon picks the macOS home) and `harnessExe` and `idle`. `idle`: derm
/// run asked the helper to sweep (`--idle`). Where the sweep's own result
/// is recorded is I-6, Tony's call: until then there is no `sweep` key
/// (absent, not `null`, which would say the account was not idle); the
/// sweep's line is on the terminal.
pub(crate) fn agent_user_record(
    account: &Account,
    harness: &str,
    profile_sha256: &str,
    idle: bool,
) -> Value {
    let mut record = super::start::agent_user_fields(profile_sha256, None);
    record.insert("user".into(), json!(account.name));
    record.insert("uid".into(), json!(account.uid));
    record.insert("how".into(), json!("sudo root helper"));
    record.insert("account".into(), json!(account.slug()));
    record.insert("harnessExe".into(), json!(harness));
    record.insert("idle".into(), json!(idle));
    record.remove("sweep");
    Value::Object(record)
}

fn sha256_hex(text: &str) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Whether, in `procs` (the account's processes, `kinfo::processes_of`),
/// `sudo_pid` itself or a direct child of it runs as the account with all
/// three uids: the helper drops (step 9) only after its sweep (step 8), and
/// the sweep's own children are the helper's, never sudo's.
pub(crate) fn dropped_in(
    procs: &[derm_core::kinfo::Owned],
    parent_of: &dyn Fn(u32) -> Option<u32>,
    _is_sudo: &dyn Fn(u32) -> bool,
    sudo_pid: u32,
    uid: u32,
) -> bool {
    procs.iter().any(|p| {
        !p.zombie
            && p.ruid == uid
            && p.euid == uid
            && p.svuid == uid
            && (p.pid == sudo_pid || parent_of(p.pid) == Some(sudo_pid))
    })
}

/// RED STUB (fix 3a): the image a pid runs.
pub(crate) fn image_of(_pid: u32) -> Option<String> {
    None
}

fn image_is_sudo(pid: u32) -> bool {
    image_of(pid).as_deref() == Some(SUDO)
}

/// sudo's image, the program `derm run` starts (`launch::sudo_argv`).
pub(crate) const SUDO: &str = "/usr/bin/sudo";

/// RED STUB (fix 3a): what `derm run` says after RCHK4-2 refused.
pub(crate) fn stop_refused(
    _pid: u32,
    why: &str,
    _kill: &dyn Fn(u32) -> std::io::Result<()>,
) -> Vec<String> {
    vec![why.to_string()]
}

fn parent_on_system(pid: u32) -> Option<u32> {
    match derm_core::kinfo::read(pid) {
        Ok(derm_core::kinfo::Read::Found(i)) => Some(i.parent),
        _ => None,
    }
}

/// After `run.start` (RCHK4-2, C2 (5)): the daemon must list this chat's
/// own row alive, or `Err` (the caller stops the chat and refuses); then
/// the account's lock goes once an idle start's helper is past its sweep
/// ([`chat::confirm_and_release`]). `Ok(())` when no macOS account chat
/// was started.
pub(crate) fn confirm_started(sudo_pid: u32) -> Result<(), String> {
    let Ok(mut slot) = HELD.lock() else {
        return Err("derm run: the account chat's state is unreadable (RCHK4-2)".into());
    };
    let Some(h) = slot.as_mut() else {
        return Ok(());
    };
    let (socket, token) = (h.socket.clone(), h.daemon_token.clone());
    let read = || read_running(&socket, &token);
    let mut seam = RealSeam {
        state: h.state.clone(),
        running: &read,
        wait: chat::LOCK_WAIT,
        dropped: Some((h.uid, sudo_pid, DROP_WAIT)),
    };
    let (account, chat_id) = (h.account.clone(), h.chat.clone());
    let released = chat::confirm_and_release(&mut seam, &mut h.prepared, &account, &chat_id)?;
    if !released {
        eprintln!(
            "derm run: {account}'s helper was not seen past its sweep within {} s, so the \
             account stays held by this chat until it ends (another chat of the project waits)",
            DROP_WAIT.as_secs()
        );
    }
    Ok(())
}

/// The chat ended (or `derm run` exits): the plan file goes, then the lock.
pub(crate) fn finish() {
    let held = HELD.lock().ok().and_then(|mut s| s.take());
    if let Some(h) = held {
        let read = || Err("not read at the end".to_string());
        let mut seam = RealSeam {
            state: h.state,
            running: &read,
            wait: chat::LOCK_WAIT,
            dropped: None,
        };
        chat::finish(&mut seam, h.prepared);
    }
}

extern "C" fn finish_at_exit() {
    finish();
}

/// `RealSeam::helper_dropped` on the system: polls the account's processes
/// until [`dropped_in`] holds or `wait` passes.
pub(crate) fn wait_dropped(uid: u32, sudo_pid: u32, wait: Duration) -> bool {
    let until = std::time::Instant::now() + wait;
    loop {
        if let Ok(procs) = derm_core::kinfo::processes_of(uid) {
            if dropped_in(&procs, &parent_on_system, &image_is_sudo, sudo_pid, uid) {
                return true;
            }
        }
        if std::time::Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
