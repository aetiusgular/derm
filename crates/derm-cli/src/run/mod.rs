//! `derm run` (lane D, T1.4): start a harness inside a boundary, with the
//! chat's token and endpoints in its environment, and record the run in the
//! daemon.
//!
//! ```text
//! derm run pi --boundary sbx            # Docker Sandboxes, the pi kit
//! derm run pi --boundary srt --model-url http://127.0.0.1:8080/v1
//! derm run claude-code --boundary none -- --continue
//! ```
//!
//! Order: read the daemon's token, mint a chat token (`token.mint`), build
//! the plan (`plan.rs`, pure), write srt's settings (0600), start the child,
//! post `run.start` with its pid (the Linux feed places the process tree
//! from it), poll `sbx policy log` under sbx, wait, post `run.stop`, exit
//! with the child's code. The daemon not running is an error unless
//! `--no-daemon` says to run with no feed (fail closed, rules case 9).
//!
//! Contract: `contracts/daemon-protocol.md` sections 2 and 3. Sources: the
//! lane D status doc, Research.

pub(crate) mod args;
// The harness's process tree (the platform seam's primitive 5, lane Z's
// request 1): `exec.rs` on Unix; on Windows the same functions from lane Z's
// `platform/windows/exec.rs` (`install_handlers`, `forward_sigint`, `spawn`,
// `spawn_companion`, `stop_companion`, `wait`, `code`,
// `output_with_timeout`).
#[cfg(unix)]
mod exec;
#[cfg(windows)]
use crate::platform::windows::exec;
mod codex_store;
// Claude Code's `.claude.json` merge, shared by the Linux chat set-up and
// the macOS account helper (G2a line 5).
#[cfg(unix)]
pub(crate) mod claude_json;
pub(crate) mod harness;
// G2a line 6: the bridge's mutation switches, read only in the test build.
pub(crate) mod mutation;
// Tony's contract changes to G4 (13 Dec 09:54, 15:48): a driven chat of your own.
pub(crate) mod own_driven;
pub(crate) mod plan;
mod policy_log;
mod preflight;
pub(crate) mod project_files;
// Wave 5's seams (the wave 5 base, `plans/parallel_build_tk.md` section 7c):
// each folder is one lane's, and each stub changes nothing. The rest of
// `run/` is integration's in wave 5.
pub(crate) mod boundary; // lane T (pub(crate) for lane W's `derm setup sandbox`, request T-8)
mod tap; // lane S
pub(crate) mod user; // lane V; the accounts build reads root's file from here (one reader, L1-8)
                     // Wave 6's seam (the wave 6 base, `plans/toolkit_wave6_plan.md` section 2.0,
                     // part 3): the Standard tier, lane 6A's. The stub changes nothing.
mod broker;
// Step P's seam (the base, 20 Nov 2026): the terminal reader, lane PD's
// (`contracts/project-tools.md` section 3). The stub changes nothing.
pub(crate) mod claude_gate; // fix pass 6, note BE section 1.5 (e); pub(crate) for `derm kit register`
                            // Wired into `derm run` by P integration (request PD-2), on Unix: Windows
                            // keeps its console path (case 142), so the reader is unused there.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) mod pty;
// The per-chat Seatbelt profile of a macOS account chat (the B base,
// contract C7; lane B1's). Declared only, so its fields are not read yet;
// lane B1 drops the `allow`. Its tests are `contracts_acctb`.
#[allow(dead_code)]
pub(crate) mod seatbelt;
// Lane PG (P9): the chat's mount layer by bubblewrap, for agent account
// chats (Linux only). Moved here from `run/landlock/mod.rs` by P2
// integration (request PG-1).
#[cfg(target_os = "linux")]
pub(crate) mod mount;
mod standard; // lane 6A // lane 6C's R1, hosted per chat (Tony's R2), integration w6's close

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use derm_audit_linux::client::{self, Client};
use derm_core::event::{Event, Source};
use serde_json::json;

use args::Boundary;

const POLL: Duration = Duration::from_secs(2);
/// Lane P's Cline approval responder, found on PATH (`packages/derm-cline`;
/// the name and its `--dir <folder>` argument are lane R's request to lane
/// P, recorded in `plans/parallel/tk_lane_R.md`).
pub const CLINE_RESPONDER: &str = "derm-cline-responder";
const POLICY_LOG_TIMEOUT: Duration = Duration::from_secs(10);

/// What `derm run` reads from its own environment, gathered in one place so
/// the tests can give a fake daemon and fake programs.
/// A path with every link in it followed, as the kernel would on an open,
/// and a missing tail kept as written (`realpath -m`): a link whose target
/// does not exist yet resolves to that target, since a write through it
/// creates the target (fix pass 6, FP5R-6). `None` for a relative path or a
/// chain of more than 40 links.
fn real_path_lenient(path: &Path) -> Option<PathBuf> {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    use std::path::Component;
    if !path.is_absolute() {
        return None;
    }
    let parts = |p: &Path| -> Vec<OsString> {
        p.components()
            .filter_map(|c| match c {
                Component::Normal(n) => Some(n.to_os_string()),
                Component::ParentDir => Some(OsString::from("..")),
                _ => None,
            })
            .collect()
    };
    let mut todo: VecDeque<OsString> = parts(path).into();
    let mut out = PathBuf::from("/");
    let mut hops = 0;
    while let Some(c) = todo.pop_front() {
        if c == ".." {
            out.pop();
            continue;
        }
        let next = out.join(&c);
        match std::fs::symlink_metadata(&next) {
            Ok(m) if m.file_type().is_symlink() => {
                hops += 1;
                if hops > 40 {
                    return None;
                }
                let target = std::fs::read_link(&next).ok()?;
                if target.is_absolute() {
                    out = PathBuf::from("/");
                }
                for x in parts(&target).into_iter().rev() {
                    todo.push_front(x);
                }
            }
            _ => out = next,
        }
    }
    Some(out)
}

struct RunEnv {
    socket: Option<PathBuf>,
    home: Option<String>,
    gateway: Option<String>,
    /// Program name to path, for tests only (`main` passes none).
    programs: Vec<(String, String)>,
    /// `DERM_POLICY`, the policy file the harness's gate will read.
    policy: Option<String>,
    /// `PATH`, searched for srt's own dependencies (BX4).
    path: String,
    /// `/proc/sys/kernel/apparmor_restrict_unprivileged_userns` (BX3), when
    /// it exists.
    userns: Option<String>,
    /// Ubuntu's AppArmor profile for bubblewrap is installed (BW5R-4).
    bwrap_profile: bool,
    /// `GOOSE_MODE` as inherited, when set and not empty (T2.9).
    goose_mode: Option<String>,
    /// Lane P's Cline approval responder, by absolute path, when one is on
    /// PATH (T2.9).
    cline_responder: Option<String>,
}

impl RunEnv {
    fn real() -> RunEnv {
        RunEnv {
            socket: client::socket_path(),
            home: derm_core::runtime::home_dir()
                .and_then(|h| h.into_os_string().into_string().ok()),
            gateway: std::env::var("DERM_GATEWAY_URL").ok(),
            programs: Vec::new(),
            policy: std::env::var("DERM_POLICY").ok(),
            path: std::env::var("PATH").unwrap_or_default(),
            userns: std::fs::read_to_string(
                "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
            )
            .ok(),
            bwrap_profile: std::path::Path::new(boundary::probe::UBUNTU_BWRAP_PROFILE).exists(),
            goose_mode: std::env::var("GOOSE_MODE").ok().filter(|v| !v.is_empty()),
            cline_responder: crate::watch::status::find_on_path(
                CLINE_RESPONDER,
                &std::env::var("PATH").unwrap_or_default(),
            )
            .map(|p| p.to_string_lossy().into_owned()),
        }
    }

    fn program<'a>(&'a self, name: &'a str) -> &'a str {
        self.programs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, p)| p.as_str())
            .unwrap_or(name)
    }
}

/// What `derm acp` is handed once the harness has started with piped stdin
/// and stdout: the pipes, and what it needs to answer and record.
pub(crate) struct Pipes {
    pub stdin: std::process::ChildStdin,
    pub stdout: std::process::ChildStdout,
    pub chat: String,
    pub harness: String,
    /// The chat token `derm run` minted, for the adapter records.
    pub token: Option<String>,
    pub socket: Option<PathBuf>,
    /// The policy file the gate reads.
    pub policy: String,
    /// That file as `derm run` loaded and checked it, once (FPW-S2, FPWR-5):
    /// the empty policy when it is missing, refused or invalid, so every
    /// call asks, and why in `policy_problem`.
    pub policy_file: derm_core::policy::PolicyFile,
    pub policy_problem: Option<String>,
    /// Case 83: the run is in full access, so an `ask` becomes a deny.
    pub full_access: bool,
    /// The boundary is srt or sbx (security review L2).
    pub confined: bool,
}

/// `derm acp`'s part: given the pipes, it starts its threads and returns
/// them; `derm run` joins them after the harness exits.
pub(crate) type StdioFilter<'a> = &'a dyn Fn(Pipes) -> Vec<std::thread::JoinHandle<()>>;

/// `derm landlock -- <program> <args>` (the accounts build, request L1-3):
/// the helper `derm run` starts as the chat's agent account.
#[cfg(target_os = "linux")]
pub(crate) fn landlock_main(args: &[String]) -> u8 {
    user::landlock::enter_main(args)
}

/// F-2: a tool entry's first argument (`mount::ENTRY_FLAG`).
#[cfg(target_os = "linux")]
pub(crate) const ENTRY_FLAG: &str = mount::ENTRY_FLAG;

/// F-2: derm run as a tool entry's interpreter (`mount::entry_main`).
#[cfg(target_os = "linux")]
pub(crate) fn tool_entry_main(args: &[std::ffi::OsString]) -> u8 {
    mount::entry_main(args)
}

pub fn main(argv: &[String]) -> u8 {
    match run(argv, &RunEnv::real()) {
        Ok(code) => code,
        Err((code, msg)) => {
            eprintln!("derm run: {msg}");
            code
        }
    }
}

/// What taint does in a chat under sbx (lane 6D's request 6D-8, its other
/// half; integration w6's close). `None` under any other boundary: under
/// srt on Linux the gate keeps taint in the daemon through srt's route
/// since fix pass 6 (`POST /derm/v1/taint`; the redo of fix pass 4's part
/// 2, FP4-R1), and with no daemon answer the chat counts as tainted with
/// deny (`gate/taint/mod.rs`), which the srt notes in `plan.rs` say.
///
/// Under sbx it turns on the gate derm's kit puts in the VM
/// (`boundary::kit::gate_is_derm`). Where that gate is derm itself (Codex
/// since 17 Nov 2026; Claude Code, Copilot CLI, Droid, Cursor and Kiro
/// since 19 Nov) it keeps the chat's taint in the daemon over the VM route.
/// Seen on the box (sbx 0.51.0): for Codex a `taint.review` with "the
/// chat's verdict is ask, flag"; for Claude Code, in a real turn, a
/// `taint.mark` for a WebFetch and one for the `curl` after it, where the
/// kit that carried derm's TypeScript hook left none. The kit is built
/// after this line and may not be (no policy, the switch, no derm for the
/// VM), so the line says both. For any other agent no gate in the VM keeps
/// taint: Pi's kit gates with Pi's extension, and the rest have no kit.
fn taint_not_reached(harness: &str, boundary: Boundary, verdict: Option<&str>) -> Option<String> {
    if boundary != Boundary::Sbx {
        return None;
    }
    if boundary::kit::gate_is_derm(harness) {
        let named = match verdict {
            Some(v) => format!(" (--taint {v})"),
            None => String::new(),
        };
        let name = boundary::kit::spec(harness).map_or(harness, |s| s.name);
        return Some(format!(
            "derm run: taint under sbx: with derm's kit {name}'s gate in the VM keeps this chat's taint in the daemon{named}; without the kit no gate there does (the line about the VM's gate below says which)"
        ));
    }
    let not_applied = match verdict {
        Some(v) => format!("--taint {v} is not applied: "),
        None => String::new(),
    };
    Some(format!(
        "derm run: taint under sbx: {not_applied}no gate in the VM keeps this chat's taint (an sbx kit's hook for this agent decides with no taint)"
    ))
}

/// Whether macOS hides `pid`'s start environment (MW6R5-1): true when, by
/// `wait`, the process still runs and its environment never showed the
/// chat's token. Before its exec the child is a fork of this derm, whose
/// environment lacks the token, so the read is polled until the exec shows.
#[cfg(target_os = "macos")]
pub(crate) fn start_env_hidden(pid: u32, token: &str, wait: Duration) -> bool {
    use derm_core::platform::peer;
    let until = Instant::now() + wait;
    loop {
        if peer::environ_var(pid, "DERM_CHAT_TOKEN").as_deref() == Some(token) {
            return false;
        }
        if Instant::now() >= until {
            return peer::program(pid).is_some();
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The start line for MW6R5-1.
pub(crate) fn start_env_note(program: &str) -> String {
    format!(
        "derm run: macOS hides the start environment of the program this chat started ({program} runs as a system program that SIP restricts), so derm's hooks take this chat's token from its file in ~/.derm/run/chats with nothing to check it against. Start the harness's own program rather than a shell script that forks it"
    )
}

/// The derm Claude Code's gate runs, for this chat. Box research BR-2
/// (`plans/parallel/acctP_box_research.md`, 22 Nov, V by the start line on
/// the box): an account chat's gate named the person's own build under
/// `/home/<person>`, which the account cannot enter (`test -r /home/opone`
/// false as `derm-box`), so every hook of that chat ran a program it could
/// not reach. An account chat's gate is derm's root copy, the same one its
/// helper runs ([`user::chat::helper_binary`]).
fn claude_gate_derm(
    on_account: bool,
    person: impl FnOnce() -> Option<String>,
    root_copy: impl FnOnce() -> Result<String, String>,
) -> Result<String, String> {
    if on_account {
        return root_copy();
    }
    person().ok_or_else(|| {
        "derm's own path cannot be read, so derm cannot register its gate for Claude Code"
            .to_string()
    })
}

/// Whether the gate of a chat with the agent `id` looks for a derm, so that it can find
/// another one than this. derm's hooks on Codex's `line` name this one, and Codex in an
/// account's chat that is gated gets them there once derm has said its first words.
fn looks_for_a_derm(id: &str, is_gated_account: bool, line: &[String]) -> bool {
    let comes_there = is_gated_account && id == "codex";
    !comes_there && !user::codex_gate::on_line(line)
}

/// derm as the gate derm run registers names it (fix pass 7, FP6-R3): by
/// Homebrew's `opt` link when Homebrew installed it, as `derm connect`
/// names it (`connect::gate::self_path`, MW5B-6: `brew upgrade` removes the
/// keg a chat's gate would name), else its real path ([`derm_exe`]).
fn gate_exe() -> Option<String> {
    #[cfg(not(windows))]
    if let Ok(p) = crate::connect::gate::self_path() {
        return Some(p);
    }
    derm_exe()
}

/// The derm binary running now, by its real path; `None` when it cannot be
/// read (BW6R3-2, FP4-R1).
fn derm_exe() -> Option<String> {
    std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .ok()
        // Windows: `C:\x`, not the `\\?\C:\x` canonicalize gives, as
        // `derm connect` writes it (fix pass 6's review): the hook command
        // and `derm status` read a plain drive path.
        .map(|p| crate::connect::gate::without_verbatim(&p.to_string_lossy()))
}

/// The dry run's `taint:` line. Under srt on Linux with `--no-daemon` the
/// gate keeps no record and denies every call it gates (the no-daemon note
/// in `plan.rs`), so `--taint` decides nothing there either (box test w6
/// retest 3, BW6R3-3). Under srt on Linux with the daemon it holds (fix
/// pass 6).
fn taint_summary(boundary: Boundary, linux: bool, no_daemon: bool, verdict: &str) -> String {
    match boundary {
        Boundary::Sbx => {
            format!("taint: {verdict} (--taint; not applied under sbx, see the note above)")
        }
        Boundary::Srt if linux && no_daemon => format!(
            "taint: {verdict} (--taint; not applied under srt on Linux with no daemon: the gate denies every call it gates, see the note above)"
        ),
        _ => format!("taint: {verdict} (--taint)"),
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn hostname() -> String {
    derm_core::platform::host_name()
}

fn new_chat_id() -> String {
    format!("derm-{}", &uuid::Uuid::new_v4().simple().to_string()[..12])
}

fn event(
    chat: &str,
    harness: &str,
    kind: &str,
    summary: String,
    detail: serde_json::Value,
    pid: Option<u32>,
) -> Event {
    Event {
        project: String::new(),
        id: format!("run-{chat}-{}", uuid::Uuid::new_v4().simple()),
        at: now_ms(),
        chat_id: chat.to_string(),
        harness: harness.to_string(),
        source: Source::Run,
        kind: kind.to_string(),
        summary: summary.chars().take(200).collect(),
        detail,
        pid,
        approval_id: None,
    }
}

/// Writes srt's settings as a new 0600 file in a 0700 folder, refusing a
/// symlink at the file's place.
/// R7, option 1 (case 270): where the gate's route out of srt goes and what
/// it says, on Linux under srt for a chat with a token: the daemon's HTTP
/// port (its `otlp.endpoint`, `http://127.0.0.1:<port>`) and srt's proxy
/// port inside the sandbox, under `home`'s `.derm`, which srt hides and
/// re-opens this one file of.
fn srt_route_path(
    boundary: Boundary,
    with_token: bool,
    otlp: Option<&str>,
    home: &str,
    chat: &str,
) -> Option<(PathBuf, String)> {
    if !cfg!(target_os = "linux") || boundary != Boundary::Srt || !with_token {
        return None;
    }
    let port: u16 = otlp?
        .strip_prefix("http://127.0.0.1:")?
        .trim_end_matches('/')
        .parse()
        .ok()
        .filter(|p| *p > 0)?;
    if !home.starts_with('/') {
        return None;
    }
    let text = serde_json::json!({
        "daemonPort": port,
        "proxyPort": crate::gate::daemon::SRT_PROXY_PORT,
    })
    .to_string();
    Some((
        crate::gate::daemon::srt_route_file(Path::new(home), chat),
        text,
    ))
}

pub(crate) fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
        derm_core::platform::set_private_dir(dir)?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_file() => {
            return Err(std::io::Error::other(format!(
                "{} is not a regular file",
                path.display()
            )))
        }
        Ok(_) => std::fs::remove_file(path)?,
        Err(_) => {}
    }
    let mut f = derm_core::platform::private_no_follow(
        std::fs::OpenOptions::new().write(true).create_new(true),
    )
    .open(path)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()
}

/// C39 (b): "no policy file" gives the harness's own prompt only to a chat
/// that runs as the person on this machine, with no boundary or under srt;
/// `elsewhere` (an agents' user, an agent account, sbx) an unanswered ask is
/// refused.
fn no_prompt_elsewhere(
    policy: &mut derm_core::policy::PolicyFile,
    no_policy: bool,
    elsewhere: bool,
) {
    if no_policy && elsewhere {
        policy.ask_fallback = derm_core::policy::AskFallback::Refuse;
    }
}

struct Daemon {
    socket: PathBuf,
    token: String,
}

impl Daemon {
    fn post(&self, e: &Event) -> Result<(), String> {
        let (mut c, _) =
            Client::connect(&self.socket, &self.token, "derm run").map_err(|e| e.to_string())?;
        c.post(e).map(|_| ()).map_err(|e| e.to_string())
    }

    /// One post with the token file read again, for a daemon that restarted
    /// since `derm run` started. The new token must still give daemon scope,
    /// as at the start.
    fn post_after_restart(&self, e: &Event) -> Result<(), String> {
        self.post_with_new_token(e).map(|_| ())
    }

    /// [`Daemon::post_after_restart`], returning the token it posted with.
    fn post_with_new_token(&self, e: &Event) -> Result<String, String> {
        let dir = self.socket.parent().ok_or("the socket has no folder")?;
        let token = client::read_daemon_token(dir).map_err(|e| e.to_string())?;
        if token == self.token {
            return Err("the token file has not changed".into());
        }
        let (mut c, hello) =
            Client::connect(&self.socket, &token, "derm run").map_err(|e| e.to_string())?;
        if hello.scope != "daemon" {
            return Err("the daemon's token file gave chat scope, not daemon scope".into());
        }
        c.post(e).map(|_| token).map_err(|e| e.to_string())
    }
}

/// The poster of derm-egress's records (box test w6 retest 2, BW6R2-4): its
/// daemon token, read again when the daemon restarted during the chat, as
/// `run.stop` already does (box test w1, BX8). The record that met the new
/// token is marked `daemonRestarted`, as `run.stop` is, and later records go
/// with the new token.
struct RunPoster {
    socket: PathBuf,
    token: std::sync::Mutex<String>,
}

impl RunPoster {
    fn new(d: &Daemon) -> RunPoster {
        RunPoster {
            socket: d.socket.clone(),
            token: std::sync::Mutex::new(d.token.clone()),
        }
    }

    /// The token, from a lock a panic never leaves unusable (FP3-R5).
    fn token(&self) -> std::sync::MutexGuard<'_, String> {
        self.token.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// One record. The lock is held only to read or change the token, not
    /// across a post (fix pass 3's review, FP3-R5); a refusal with a token
    /// another thread has replaced since is tried once with the new one, and
    /// a token file the daemon has not rewritten yet is read again once,
    /// 250 ms later.
    fn post(&self, e: &Event) -> Result<(), String> {
        self.post_waiting(e, || std::thread::sleep(Duration::from_millis(250)))
    }

    /// [`RunPoster::post`], with the wait before the second read.
    fn post_waiting(&self, e: &Event, wait: impl FnOnce()) -> Result<(), String> {
        let used = self.token().clone();
        let d = Daemon {
            socket: self.socket.clone(),
            token: used.clone(),
        };
        let err = match d.post(e) {
            Err(err) if err.contains("bad token") => err,
            other => return other,
        };
        let now = self.token().clone();
        if now != used {
            return Daemon {
                socket: self.socket.clone(),
                token: now,
            }
            .post(e);
        }
        let mut again = e.clone();
        if let Some(o) = again.detail.as_object_mut() {
            o.insert("daemonRestarted".into(), json!(true));
        }
        let new = match d.post_with_new_token(&again) {
            Err(e2) if e2.contains("has not changed") => {
                wait();
                d.post_with_new_token(&again)
            }
            other => other,
        }
        .map_err(|e2| format!("{err}; after reading the token again: {e2}"))?;
        let mut held = self.token();
        if *held == used {
            *held = new;
        }
        Ok(())
    }
}

/// `lstat`, not `stat`: a regular file (no link followed), owned by this
/// user, one hard link, no group or other write bit (fix pass review R1).
#[cfg(unix)]
fn regular_private_file(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).is_ok_and(|m| {
        let uid = derm_core::platform::real_user();
        m.file_type().is_file() && m.uid() == uid && m.nlink() == 1 && m.mode() & 0o022 == 0
    })
}

/// The daemon's `cu.endpoint` (MW5-22): a regular private file of yours in
/// its folder, a loopback address and port and nothing else; `None` while
/// computer use is off (the daemon removes the file then, MW5-2).
fn read_cu_endpoint(dir: &Path) -> Option<String> {
    use std::io::Read;
    let file = dir.join("cu.endpoint");
    if !regular_private_file(&file) {
        return None;
    }
    let mut text = String::new();
    std::fs::File::open(&file)
        .ok()?
        .take(256)
        .read_to_string(&mut text)
        .ok()?;
    let text = text.trim();
    plan::cu_endpoint_ok(text).then(|| text.to_string())
}

/// The git files in the chat's folder srt's own denies leave out (FP8-S2,
/// re-review FP8R-5): each submodule's `config` and `hooks`, every
/// `config.worktree` git reads with `extensions.worktreeConfig` (the folder's
/// own, a submodule's, and each `.git/worktrees/<name>/`'s), by absolute path.
fn git_controls(cwd: &Path) -> Vec<String> {
    let git = cwd.join(".git");
    let mut out = Vec::new();
    let is_dir = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    if !is_dir(&git) {
        return out;
    }
    let mut push = |p: PathBuf| {
        if let Some(s) = p.to_str() {
            out.push(s.to_string());
        }
    };
    push(git.join("config.worktree"));
    for m in git_module_dirs(cwd) {
        let m = PathBuf::from(m);
        push(m.join("config"));
        push(m.join("config.worktree"));
        push(m.join("hooks"));
    }
    if let Ok(rd) = std::fs::read_dir(git.join("worktrees")) {
        for e in rd.flatten().take(256) {
            if is_dir(&e.path()) {
                push(e.path().join("config.worktree"));
            }
        }
    }
    out.sort();
    out
}

/// How many paths `derm run` asks sbx to mount read-only in the chat's
/// folder; the rest are looked at again when the chat ends. sbx's page
/// names no limit, so this one is derm's own, well above a plain project's
/// (two git paths and a handful of the harness's).
const SBX_READONLY_MAX: usize = 32;

/// E1-8: the control paths in the chat's folder for an sbx chat, split into
/// those sbx can hold read-only (a real file or folder that exists, with no
/// `:` in its name, which sbx reads as the mode's mark) and those it cannot.
fn sbx_controls(harness: &harness::Harness, cwd: &str, home: &str) -> (Vec<String>, Vec<String>) {
    let mut all = plan::project_controls(harness.id, harness.control, cwd, home);
    all.extend(git_controls(Path::new(cwd)));
    // `.git/commondir` names another folder whose `config` and `hooks` git
    // then uses (gitrepository-layout(5); the review's E1R-4: with `.git/
    // hooks` and `.git/config` read-only, one new file `.git/commondir`
    // pointing at a folder of the chat's made `git status` run its
    // fsmonitor). It does not exist in a plain clone, so sbx cannot hold it:
    // it is looked at again when the chat ends. Only when `.git` is a folder.
    if std::fs::symlink_metadata(Path::new(cwd).join(".git")).is_ok_and(|m| m.is_dir()) {
        all.push(format!("{}/.git/commondir", cwd.trim_end_matches('/')));
    }
    all.sort();
    all.dedup();
    let mut held = Vec::new();
    let mut unheld = Vec::new();
    for p in all {
        let real = std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir() || m.is_file());
        if real && !p.contains(':') && held.len() < SBX_READONLY_MAX {
            held.push(p);
        } else {
            unheld.push(p);
        }
    }
    (held, unheld)
}

/// What a control path holds now, to tell after the chat whether the
/// sandbox made or changed it (E1-8): absent, a link and where it points, a
/// file's hash, or a folder's entries (names, sizes, hashes of files up to
/// 1 MiB) down 4 levels and 512 entries. Nothing here follows a link.
fn control_print(path: &Path) -> String {
    use sha2::{Digest, Sha256};
    fn walk(p: &Path, depth: usize, left: &mut usize, h: &mut sha2::Sha256) {
        use sha2::Digest;
        let Ok(m) = std::fs::symlink_metadata(p) else {
            h.update(b"absent");
            return;
        };
        if m.file_type().is_symlink() {
            h.update(b"link");
            if let Ok(t) = std::fs::read_link(p) {
                h.update(t.to_string_lossy().as_bytes());
            }
            // What the link names, when it is a file: the sandbox can edit
            // it through the mount without touching the link (E1R-17).
            if let Ok(t) = std::fs::metadata(p) {
                if t.is_file() && t.len() <= 1 << 20 {
                    if let Ok(b) = std::fs::read(p) {
                        h.update(&b);
                    }
                } else {
                    h.update(t.len().to_le_bytes());
                    if let Ok(when) = t.modified() {
                        h.update(format!("{when:?}").as_bytes());
                    }
                }
            }
        } else if m.is_file() {
            h.update(b"file");
            h.update(m.len().to_le_bytes());
            if m.len() <= 1 << 20 {
                if let Ok(b) = std::fs::read(p) {
                    h.update(&b);
                }
            } else if let Ok(t) = m.modified() {
                h.update(format!("{t:?}").as_bytes());
            }
        } else if m.is_dir() {
            h.update(b"dir");
            if depth >= 4 {
                return;
            }
            let mut names: Vec<PathBuf> = std::fs::read_dir(p)
                .map(|rd| rd.flatten().map(|e| e.path()).collect())
                .unwrap_or_default();
            names.sort();
            for n in names {
                if *left == 0 {
                    return;
                }
                *left -= 1;
                h.update(n.to_string_lossy().as_bytes());
                walk(&n, depth + 1, left, h);
            }
        } else {
            h.update(b"other");
        }
    }
    let mut h = Sha256::new();
    let mut left = 512usize;
    walk(path, 0, &mut left, &mut h);
    format!("{:x}", h.finalize())
}

/// Each submodule's git folder under the chat's `.git/modules` (FP8-S2),
/// nested ones too (`modules/a/modules/b`), by absolute path: a folder there
/// holding a `config` or a `HEAD` is one. No link is followed, at most 8
/// levels and 256 folders; a `.git` that is a file (a worktree) has none here.
fn git_module_dirs(cwd: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut todo = vec![(cwd.join(".git").join("modules"), 0usize)];
    let is_dir = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    while let Some((dir, depth)) = todo.pop() {
        if depth > 8 || out.len() >= 256 || !is_dir(&dir) {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let d = e.path();
            if out.len() >= 256 || !is_dir(&d) {
                continue;
            }
            let module = ["config", "HEAD"]
                .iter()
                .any(|f| std::fs::symlink_metadata(d.join(f)).is_ok());
            if module {
                if let Some(s) = d.to_str() {
                    out.push(s.to_string());
                }
                todo.push((d.join("modules"), depth + 1));
            } else {
                // A submodule named `a/b` sits at `modules/a/b`.
                todo.push((d, depth + 1));
            }
        }
    }
    out.sort();
    out
}

/// MW5-32's Linux half (fix pass 8): Codex 0.163.0 reads its config at start
/// and treats any error but "not found" as fatal
/// (`config/src/loader/mod.rs:560-575`), and srt 0.0.81 holds a missing
/// `denyWrite` file by binding `/dev/null` over it, which reads as
/// "Permission denied" inside srt (run in the cloud: Codex stopped with
/// "Failed to read config file ~/.codex/config.toml: Permission denied"). So
/// before a Codex chat under srt on Linux, derm makes what is missing: the
/// folder `~/.codex` (0700, which Codex makes on its first run anyway) and an
/// empty `~/.codex/config.toml` (0600: an empty file is read as no settings,
/// the same as none). Nothing that exists is touched, a link included.
/// Returns what was made, for the start line.
#[cfg(unix)]
fn codex_home_for_srt(home: &Path) -> Result<Vec<String>, String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let mut made = Vec::new();
    let dir = home.join(".codex");
    match std::fs::symlink_metadata(&dir) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(|e| format!("{}: {e}", dir.display()))?;
            made.push(dir.display().to_string());
        }
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    }
    if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.file_type().is_dir()) {
        return Ok(made);
    }
    let config = dir.join("config.toml");
    match std::fs::symlink_metadata(&config) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&config)
                .map_err(|e| format!("{}: {e}", config.display()))?;
            made.push(config.display().to_string());
        }
        Err(e) => return Err(format!("{}: {e}", config.display())),
    }
    Ok(made)
}

/// The checked policy load moved to `crate::gate::policy` (the wave 5b base),
/// unchanged; `derm run`, `derm acp` and `derm hook` share it.
pub(crate) use crate::gate::policy::load_policy_checked;

/// Windows (lane Z): a regular file of this user's, one link, that no one
/// else may write.
#[cfg(windows)]
fn regular_private_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
        && derm_core::platform::windows::only_owner_writes(path)
}

/// The argv a run record keeps. derm's own part (the wrapper and its flags,
/// the harness program) is kept; the harness's own arguments, which every
/// plan appends last, keep their flag names and lose every other word to its
/// length, unless `content` (Mac test w1, finding M8: a `-p "<prompt>"` sat
/// in the activity log). Both go through the secret redactor (S13).
///
/// `export` is where the OTel export's words sit in `args`: derm's, but its
/// `--settings` value copies the user's own `--settings`, so the record keeps
/// only its length, whatever `content` says (security review L5).
/// The daemon's data folder for `home`, by the daemon's own rule
/// (`derm_daemon::daemon::default_data_dir`), so a content file `derm run`
/// writes is where the daemon's purge looks. A daemon started with
/// `--data-dir` (tests) does not purge it.
/// Makes `path` 0700 if it is missing, its parents as `create_dir_all`
/// makes them (only the last part is private, as the daemon's own folder).
#[cfg(all(unix, not(target_os = "macos")))]
fn make_private_folder(path: &Path) {
    use std::os::unix::fs::DirBuilderExt;
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::DirBuilder::new().mode(0o700).create(path);
}

pub(crate) fn content_root(home: &str) -> PathBuf {
    if cfg!(target_os = "macos") {
        return Path::new(home).join("Library/Application Support/derm");
    }
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| Path::new(home).join(".local/share"))
        .join("derm")
}

/// With the content switch on, `run.start`'s argument words, unmasked but
/// through the secret redactor (`recorded_argv`), go to a content file
/// (`<data>/content/<chat>/<ms>-r<days>-run_<id>.argv`, 0600 in a 0700
/// folder) for the retention chosen; the record keeps the masked form and
/// the file's name. Returns the name, or why it was not written.
fn keep_argv(home: &str, chat: &str, days: u8, words: &[String]) -> Option<Result<String, String>> {
    let target = derm_tap::content::Target {
        root: content_root(home),
        retention_days: days,
    };
    // The daemon makes its data folder at its first start; a chat may come
    // first. Made private, as the daemon's own folders are.
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        if let Err(e) = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&target.root)
        {
            return Some(Err(e.to_string()));
        }
    }
    #[cfg(not(unix))]
    if let Err(e) = std::fs::create_dir_all(&target.root) {
        return Some(Err(e.to_string()));
    }
    let id = format!("run_{}", uuid::Uuid::new_v4().simple());
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    Some(
        derm_tap::content::open(&target, chat, at, &id, "argv")
            .map_err(|e| e.to_string())
            .and_then(|mut f| {
                f.append(json!(words).to_string().as_bytes());
                if f.failed {
                    return Err("the write failed".into());
                }
                f.path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .ok_or_else(|| "no file name".into())
            }),
    )
}

/// Where the harness's own words (`rest`, from after `--`) start in `args`.
/// `plan.rs` appends them last; the tap may then splice its block inside
/// them, after a session subcommand (Codex's `exec`, `app-server`), so they
/// are a prefix of `rest`, one block of derm's words, then the rest of
/// `rest` (Mac test w5, MW5-6). `None` when `args` holds no such split.
fn words_at(args: &[String], rest: &[String]) -> Option<usize> {
    if args.ends_with(rest) {
        return Some(args.len() - rest.len());
    }
    // A prefix of `rest` (at least its first word), a block, then the
    // remaining words at the end. The latest start that fits wins: derm's
    // own words (srt's settings, `--`, the command) come before the user's.
    for k in (1..=rest.len()).rev() {
        let (head, tail) = rest.split_at(k);
        if !args.ends_with(tail) {
            continue;
        }
        let tail_at = args.len() - tail.len();
        if let Some(i) = (0..=tail_at.saturating_sub(k))
            .rev()
            .find(|&i| i + k < tail_at && args[i..i + k] == *head)
        {
            return Some(i);
        }
    }
    None
}

/// The `PATH` an agent account's chat runs with (`run/user/project.rs`
/// `PATH`), where its harness's `#!/usr/bin/env node` finds `node`
/// (BT-14, P box test: with no `PATH` an npm harness's `harnessExe` was
/// null on an account). The one `PATH` where accounts exist (R3-12).
#[cfg(target_os = "linux")]
const ACCOUNT_PATH: &str = user::project::PATH;
#[cfg(not(target_os = "linux"))]
const ACCOUNT_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// An agent account's harness by its checked absolute path, read on the
/// account's `PATH` (BT-14).
fn account_harness_exe(exe: &str) -> Option<String> {
    harness_exe(exe, Some(ACCOUNT_PATH))
}

/// What the OS feeds will name as the harness's executable, by its real
/// path: the program as given or the first match on PATH, with every link
/// resolved, or, for a script, the interpreter its `#!` line names (through
/// `env`, looked up on PATH), since the kernel records the interpreter, not
/// the script (re-review R1: Codex, Gemini CLI and Pi from npm are
/// `#!/usr/bin/env node` scripts). None when it cannot be found.
fn harness_exe(program: &str, path: Option<&str>) -> Option<String> {
    harness_exe_with(program, path, pi_agent_dir().as_deref())
}

/// Pi's agent folder as Pi finds it: `PI_CODING_AGENT_DIR` (a leading `~`
/// read as the home), else `~/.pi/agent` (Pi 1.4.0 `packages/coding-agent/
/// src/config.ts:584-611`, `getAgentDir`).
fn pi_agent_dir() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    match std::env::var("PI_CODING_AGENT_DIR") {
        Ok(d) if !d.is_empty() => {
            if d == "~" {
                home
            } else if let Some(rest) = d.strip_prefix("~/") {
                home.map(|h| h.join(rest))
            } else {
                Some(std::path::PathBuf::from(d))
            }
        }
        _ => home.map(|h| h.join(".pi").join("agent")),
    }
}

fn harness_exe_with(
    program: &str,
    path: Option<&str>,
    pi_agent: Option<&std::path::Path>,
) -> Option<String> {
    fn resolve(program: &str, path: Option<&str>) -> Option<std::path::PathBuf> {
        let found = if program.contains('/') {
            std::path::PathBuf::from(program)
        } else {
            crate::watch::status::find_on_path(program, path?)?
        };
        let real = std::fs::canonicalize(found).ok()?;
        real.is_absolute().then_some(real)
    }
    let mut real = resolve(program, path)?;
    // Pi's own installer puts a `/bin/sh` launcher in front of the release
    // it execs (box test w5 retest, BW5R-5): name what that release runs.
    // Only Pi's own launcher, in Pi's own agent folder (review FP9-S5: a
    // `bin/pi` elsewhere with an `install` folder an agent made beside it
    // could name any program as the harness).
    let own = pi_agent
        .and_then(|a| std::fs::canonicalize(a.join("bin").join("pi")).ok())
        .is_some_and(|l| l == real);
    if let Some(release) = own.then(|| pi_managed_release(&real)).flatten() {
        real = release;
    }
    // At most two `#!` hops (a script run by another script), as the
    // kernel's own limit is a few; each line read capped at 256 bytes.
    for _ in 0..2 {
        let mut head = [0u8; 256];
        let n = std::fs::File::open(&real)
            .and_then(|mut f| std::io::Read::read(&mut f, &mut head))
            .unwrap_or(0);
        let Some(line) = head[..n].strip_prefix(b"#!") else {
            break;
        };
        let line =
            String::from_utf8_lossy(line.split(|b| *b == b'\n').next().unwrap_or(&[])).into_owned();
        let mut words = line.split_whitespace();
        let interp = words.next()?;
        let interp = if std::path::Path::new(interp)
            .file_name()
            .is_some_and(|n| n == "env")
        {
            // `env [-S] name ...`: the first word that is not an option.
            words
                .find(|w| !w.starts_with('-') && !w.contains('='))?
                .to_string()
        } else {
            interp.to_string()
        };
        real = resolve(&interp, path)?;
    }
    Some(real.to_string_lossy().into_owned())
}

/// The release a Pi managed-install launcher execs, by its real path (box
/// test w5 retest, BW5R-5). Pi's installer writes the launcher at
/// `<agent dir>/bin/pi` and the managed root at `<agent dir>/install`, whose
/// `managed-install.json` says `{"kind": "pi-managed-install",
/// "schemaVersion": 1, "layout": "releases-v1"}`, whose `current-version`
/// names the active release, and whose `releases/<version>/node_modules/
/// .bin/pi` is that release's program (Pi 1.4.0 `packages/coding-agent/src/
/// package-manager-cli.ts:50-80, 123-133, 192-220`; the launcher's place and
/// its exec, the PiDeck project's install notes and puppyone's Pi locator,
/// which find `bin` beside the managed root). The launcher's own text is not
/// read: derm takes the release only when the launcher is a `#!` shell
/// script named `pi` in a folder `bin`, the marker is Pi's, the version is
/// a plain version, and the program's real path stays under the root's
/// `releases`. Whether the launcher puts a Node of its own first on `PATH`
/// was not found; derm resolves the release's `#!/usr/bin/env node` on the
/// `PATH` it runs with, as for an npm install (inferred).
fn pi_managed_release(launcher: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::io::Read;
    if launcher.file_name()? != "pi" {
        return None;
    }
    let bin = launcher.parent()?;
    if bin.file_name()? != "bin" {
        return None;
    }
    let mut head = [0u8; 64];
    let n = std::fs::File::open(launcher)
        .and_then(|mut f| f.read(&mut head))
        .ok()?;
    let line = head[..n].strip_prefix(b"#!")?;
    let interp = String::from_utf8_lossy(line.split(|b| *b == b'\n').next()?).into_owned();
    let mut words = interp.split_whitespace();
    let first = words.next()?;
    let shell = match std::path::Path::new(first).file_name()?.to_str()? {
        "env" => words.next().unwrap_or(""),
        other => other,
    }
    .to_string();
    if !matches!(shell.as_str(), "sh" | "bash" | "dash") {
        return None;
    }
    let root = bin.parent()?.join("install");
    let small = |name: &str| -> Option<String> {
        let mut text = String::new();
        std::fs::File::open(root.join(name))
            .ok()?
            .take(4096)
            .read_to_string(&mut text)
            .ok()?;
        Some(text)
    };
    let marker: serde_json::Value = serde_json::from_str(&small("managed-install.json")?).ok()?;
    if marker.get("kind").and_then(serde_json::Value::as_str) != Some("pi-managed-install")
        || marker
            .get("schemaVersion")
            .and_then(serde_json::Value::as_u64)
            != Some(1)
        || marker.get("layout").and_then(serde_json::Value::as_str) != Some("releases-v1")
    {
        return None;
    }
    let version = small("current-version")?.trim().to_string();
    // Pi's own check (`MANAGED_RELEASE_VERSION_RE`): digits and dots, then
    // an optional `-` or `+` tag of letters, digits, dots and dashes.
    let core: Vec<&str> = version.split(['-', '+']).next()?.split('.').collect();
    let plain = core.len() == 3
        && core
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'));
    if !plain {
        return None;
    }
    let releases = std::fs::canonicalize(root.join("releases")).ok()?;
    let program = std::fs::canonicalize(
        releases
            .join(&version)
            .join("node_modules")
            .join(".bin")
            .join("pi"),
    )
    .ok()?;
    program.starts_with(&releases).then_some(program)
}

/// Codex's target triple and platform package name for this machine, as its
/// npm launcher maps Node's `process.platform` and `process.arch`
/// (`@openai/codex` `bin/codex.js:16-68` at 0.163.0 and 0.167.0). Read from
/// derm's own build, which matches Node's on the machines derm ships for
/// (an x64 Node under Rosetta on an arm64 Mac would not: not handled).
pub(crate) fn codex_platform() -> Option<(&'static str, &'static str)> {
    Some(match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux" | "android", "x86_64") => ("x86_64-unknown-linux-musl", "codex-linux-x64"),
        ("linux" | "android", "aarch64") => ("aarch64-unknown-linux-musl", "codex-linux-arm64"),
        ("macos", "x86_64") => ("x86_64-apple-darwin", "codex-darwin-x64"),
        ("macos", "aarch64") => ("aarch64-apple-darwin", "codex-darwin-arm64"),
        ("windows", "x86_64") => ("x86_64-pc-windows-msvc", "codex-win32-x64"),
        ("windows", "aarch64") => ("aarch64-pc-windows-msvc", "codex-win32-arm64"),
        _ => return None,
    })
}

/// The binary a launcher script starts as the harness, by its real path
/// (Mac test w5 retest 6, MW5-28; `harnessChildExe` in `run.start`). Known
/// for one launcher: Codex's npm package, whose `bin/codex.js` spawns its
/// native binary as a child at 0.163.0 (`bin/codex.js:241`) and replaces
/// itself with it where Node has `process.execve` at 0.167.0
/// (`bin/codex.js:236-243`). Found as the launcher finds it
/// (`findCodexExecutable`, `bin/codex.js:79-110`): `require.resolve` of the
/// platform package from the script's folder (Node's `node_modules` walk up
/// the real path, skipping a folder itself named `node_modules`), else the
/// package's own `vendor` folder. None for any other program, and when that
/// binary is not there (the launcher then starts nothing). `NODE_PATH` and
/// Node's global folders are not read.
fn harness_child_exe(program: &str, path: Option<&str>) -> Option<String> {
    let found = if program.contains('/') {
        std::path::PathBuf::from(program)
    } else {
        crate::watch::status::find_on_path(program, path?)?
    };
    let script = std::fs::canonicalize(found).ok()?;
    if script.file_name()? != "codex.js" {
        return None;
    }
    let bin = script.parent()?;
    if bin.file_name()? != "bin" {
        return None;
    }
    let root = bin.parent()?;
    // The package's own manifest names it, read whole up to 1 MiB.
    let file = std::fs::File::open(root.join("package.json")).ok()?;
    let mut text = String::new();
    std::io::Read::read_to_string(&mut std::io::Read::take(file, 1 << 20), &mut text).ok()?;
    let manifest = serde_json::from_str::<serde_json::Value>(&text).ok()?;
    if manifest.get("name").and_then(serde_json::Value::as_str) != Some("@openai/codex") {
        return None;
    }
    let (triple, plat) = codex_platform()?;
    let vendor = bin
        .ancestors()
        .filter(|d| d.file_name().is_none_or(|n| n != "node_modules"))
        .map(|d| d.join("node_modules").join("@openai").join(plat))
        .find(|p| p.join("package.json").is_file())
        .unwrap_or_else(|| root.to_path_buf())
        .join("vendor");
    let exe =
        vendor
            .join(triple)
            .join("bin")
            .join(if cfg!(windows) { "codex.exe" } else { "codex" });
    let real = std::fs::canonicalize(exe).ok()?;
    real.is_file().then(|| real.to_string_lossy().into_owned())
}

/// `range` (words in `before`) as it sits in `after`, where words were
/// put in right after `before`'s first `--` (`srt_loopback_through_proxy`);
/// a range after that point moves by as many words (FP4-S8).
fn shift_after_wrap(
    range: Option<std::ops::Range<usize>>,
    before: &[String],
    after: &[String],
) -> Option<std::ops::Range<usize>> {
    let range = range?;
    let grown = after.len().saturating_sub(before.len());
    match before.iter().position(|w| w == "--") {
        Some(dd) if grown > 0 && range.start > dd => Some(range.start + grown..range.end + grown),
        _ => Some(range),
    }
}

fn recorded_argv(
    program: &str,
    args: &[String],
    rest: &[String],
    content: bool,
    export: Option<std::ops::Range<usize>>,
) -> Vec<String> {
    let mask = |w: &String| -> String {
        if content {
            return w.clone();
        }
        let n = |v: &str| format!("[{} chars]", v.chars().count());
        // A flag is `-x` or `--name`, letters, digits and `-` after the first
        // letter, at most 40 (review R6: `-pPROMPT`, or a prompt that starts
        // with `-`, was kept whole).
        let flag = |f: &str| {
            let name = f
                .strip_prefix("--")
                .or_else(|| f.strip_prefix('-'))
                .unwrap_or("");
            let short = !f.starts_with("--");
            name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && if short {
                    name.len() == 1
                } else {
                    name.len() <= 41
                }
        };
        if w == "--" {
            return w.clone();
        }
        match w.split_once('=') {
            Some((f, value)) if flag(f) => format!("{f}={}", n(value)),
            None if flag(w) => w.clone(),
            _ => n(w),
        }
    };
    // Where the user's words start; with none found, mask everything.
    let split = words_at(args, rest).unwrap_or(0);
    let mut out = vec![program.to_string()];
    for (i, w) in args.iter().enumerate() {
        let exported = export.as_ref().is_some_and(|r| r.contains(&i));
        // derm's own words: everything before the user's, and the export,
        // which for Codex follows a session subcommand (MW5-15).
        if i < split || exported {
            let settings = i > 0 && args[i - 1] == "--settings";
            if exported && settings {
                out.push(format!("[derm otel settings, {} chars]", w.chars().count()));
            } else {
                out.push(w.clone());
            }
        } else {
            out.push(mask(w));
        }
    }
    derm_audit_linux::redact::argv(&out)
}

/// `derm acp`'s entry: `derm run` with the harness's stdin and stdout
/// handed to `filter` (T2.9).
pub(crate) fn main_with(argv: &[String], filter: StdioFilter) -> u8 {
    match run_io(argv, &RunEnv::real(), Some(filter)) {
        Ok(code) => code,
        Err((code, msg)) => {
            eprintln!("derm acp: {msg}");
            code
        }
    }
}

fn run(argv: &[String], env: &RunEnv) -> Result<u8, (u8, String)> {
    run_io(argv, env, None)
}

/// A folder this user owns (Unix: its uid).
#[cfg(unix)]
fn folder_of_mine(_at: &Path, m: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    m.uid() == derm_core::platform::real_user()
}

/// Windows (lane Z): owned by this user, and no reparse point.
#[cfg(windows)]
fn folder_of_mine(at: &Path, _m: &std::fs::Metadata) -> bool {
    derm_core::platform::windows::owned_plain_dir(at)
}

/// A folder of the chat's alone: made 0700 with no link at its place, its
/// parents made 0700 when new. Removed after the run.
/// Every folder between `home` (left out) and `path` (left out) that exists
/// is a real folder of this user's: no link, so nothing derm does to `path`
/// lands in another folder (security review L11). A path outside `home` has
/// its parent checked alone.
fn no_link_above(path: &Path, home: &Path) -> std::io::Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    let (mut at, rest) = match parent.strip_prefix(home) {
        Ok(rel) => (home.to_path_buf(), rel.to_path_buf()),
        Err(_) => (PathBuf::new(), parent.to_path_buf()),
    };
    let parts: Vec<_> = rest.components().collect();
    let skip = if at.as_os_str().is_empty() {
        parts.len().saturating_sub(1)
    } else {
        0
    };
    for (n, c) in parts.iter().enumerate() {
        at.push(c);
        if n < skip {
            continue;
        }
        match std::fs::symlink_metadata(&at) {
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() || !folder_of_mine(&at, &m) => {
                return Err(std::io::Error::other(format!(
                    "{} is a link, not a folder, or not yours; derm will not make the chat's folder under it",
                    at.display()
                )))
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Removes the chat's folder made by `make_private_dir`, unless a link has
/// appeared above it or at its place since. `true` when it was removed.
fn remove_private_dir(path: &Path, home: &Path) -> bool {
    if no_link_above(path, home).is_err() {
        return false;
    }
    match std::fs::symlink_metadata(path) {
        // `remove_dir_all` removes a link put inside, never its target.
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => std::fs::remove_dir_all(path).is_ok(),
        _ => false,
    }
}

/// A folder of the chat's alone: made 0700 with no link at its place or
/// above it, its parents made 0700 when new. Removed after the run.
fn make_private_dir(path: &Path, home: &Path) -> std::io::Result<()> {
    no_link_above(path, home)?;
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            std::fs::create_dir_all(parent)?;
            derm_core::platform::set_private_dir(parent)?;
        }
    }
    no_link_above(path, home)?;
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            return Err(std::io::Error::other(format!(
                "{} is in the way (not a folder)",
                path.display()
            )))
        }
        Ok(_) => {}
        Err(_) => std::fs::create_dir(path)?,
    }
    derm_core::platform::set_private_dir(path)
}

/// What a run leaves to undo, on every way out of `run_io` (security review
/// L12): the companion and its group stopped, the files and folders made
/// for the chat removed.
#[derive(Default)]
struct Cleanup {
    companion: Option<std::process::Child>,
    files: Vec<PathBuf>,
    /// Folders `make_private_dir` made, with the HOME they are checked from.
    private_dirs: Vec<(PathBuf, PathBuf)>,
    dirs: Vec<PathBuf>,
    /// The OTel export wrote a helper script (it prints the chat token):
    /// `remove_helpers` removes it and the receiver's memory of it.
    otel_helpers: bool,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(c) = self.companion.as_mut() {
            exec::stop_companion(c, Duration::from_secs(2));
        }
        for f in &self.files {
            let _ = std::fs::remove_file(f);
        }
        for (d, home) in &self.private_dirs {
            remove_private_dir(d, home);
        }
        for d in &self.dirs {
            let _ = std::fs::remove_dir_all(d);
        }
        if self.otel_helpers {
            derm_daemon::otel_receiver::remove_helpers();
        }
    }
}

/// A line from `derm run` on stderr. While derm holds the chat's terminal
/// on its own pty the person's terminal is raw (`cfmakeraw` turns `OPOST`
/// off, as `script` does), so the line ends in `\r\n` (lane PD's Look out
/// for 3).
fn say(holding: bool, line: &str) {
    if holding {
        let mut e = std::io::stderr().lock();
        let _ = write!(e, "{line}\r\n");
        let _ = e.flush();
    } else {
        eprintln!("{line}");
    }
}

/// The chat's project id and folder (`project::find`), or `None` outside
/// every project, on a system with no registry, or when the registry is
/// refused (said once on stderr).
fn chat_project(home: &Path, cwd: &Path) -> Option<(String, String)> {
    #[cfg(unix)]
    {
        match crate::project::load(&crate::project::path_in(home)) {
            Ok(reg) => crate::project::find(&reg, cwd).project().map(|p| {
                (
                    p.id.as_str().to_string(),
                    p.folder.to_string_lossy().into_owned(),
                )
            }),
            Err(why) => {
                eprintln!("derm run: the project registry is not used: {why}");
                None
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (home, cwd);
        None
    }
}

/// Where Claude Code's OTel headers helper goes: the daemon's folder under
/// `--boundary none` as the person; nowhere (the token in the header
/// variable instead, as under srt) for an agent account's chat, which runs
/// as another uid that cannot enter the person's runtime folder (BT-10, P
/// box test: "otelHeadersHelper failed ... exited 126 ... Permission
/// denied", so an account chat exported no OTel). The chat token is the
/// agent's anyway (case 66), and the header variable stays off argv (the
/// account's `--preserve-env`; `claude_gate::NOT_ON_ARGV`).
fn export_helper_dir(none: bool, on_account: bool, dir: &Path) -> Option<&Path> {
    (none && !on_account).then_some(dir)
}

/// Points Claude Code or Codex at the daemon's OTLP receiver for this chat
/// (`derm_daemon::otel_receiver::apply_export`, which lane B built and lane D
/// deferred; integration w1's request for lane R). The export's arguments go
/// right after the harness's command, before the user's own; its variables
/// join the plan's. Nothing changes when the user already exports OTel, the
/// endpoint is not the receiver's, or the harness has no export. Under sbx
/// (E1-12) the endpoint is the receiver's port as the VM names it, and each
/// variable the export sets is named to sbx (`-e`), which copies it into
/// the VM from its own environment: no value is an argument. Returns what
/// was done, for the run record.
/// Tests call it; `run_io` calls [`wire_export_in`], which takes the macOS
/// account chat's headers script too (P3B-R4).
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(crate) fn wire_export(
    p: &mut plan::Plan,
    rest: &[String],
    harness: &str,
    otlp: Option<&str>,
    token: Option<&str>,
    helper_dir: Option<&Path>,
    log_prompts: bool,
    sbx: bool,
) -> (serde_json::Value, Option<std::ops::Range<usize>>) {
    wire_export_in(
        p,
        rest,
        harness,
        otlp,
        token,
        helper_dir,
        log_prompts,
        sbx,
        None,
    )
}

/// Why Codex's export stands down in a macOS agent account's chat
/// (contract C5, RCHK4-3; lane B1's request I-4): Codex takes the chat
/// token only in its header variable (`harness_env::codex_env`), and the
/// account's other chats read a chat's environment under any profile (B0
/// steps 6, 8, 8b), so the helper's `chat_env` drops that variable and an
/// export without it is refused by the receiver. The start line says so
/// (`run::user::macos::start::start_line`).
/// Why Claude Code's export stands down in a macOS account chat whose own
/// last `--settings` is a file path: the headers script cannot be added to
/// it, and the header variable never reaches the chat (C5).
pub(crate) const MAC_CLAUDE_SETTINGS: &str =
    "Claude Code's last --settings is not JSON, so the chat folder's headers script cannot be named, and a macOS account chat never takes the token in its environment";

pub(crate) const CODEX_ON_MAC_ACCOUNT: &str =
    "Codex's export would carry the chat token in the environment, which a macOS agent account's other chats can read";

/// [`wire_export`] for a chat that runs as a macOS agent account when
/// `mac_account` names the chat's headers script (I-4; P3B-R4): Codex's
/// export stands down through `Applied::StoodDown`, so `run.start` records
/// it as every other stand-down; Claude Code's takes the token by
/// `otelHeadersHelper` naming that script, which the root helper writes in
/// the chat's own folder as the account (contract C5), never by
/// `OTEL_EXPORTER_OTLP_HEADERS`, which the helper's `chat_env` drops.
#[allow(clippy::too_many_arguments)]
pub(crate) fn wire_export_in(
    p: &mut plan::Plan,
    rest: &[String],
    harness: &str,
    otlp: Option<&str>,
    token: Option<&str>,
    helper_dir: Option<&Path>,
    log_prompts: bool,
    sbx: bool,
    mac_account: Option<&str>,
) -> (serde_json::Value, Option<std::ops::Range<usize>>) {
    use derm_daemon::otel_receiver::{apply_export, Applied, Export};
    let (Some(endpoint), Some(token)) = (otlp, token) else {
        return (json!("no endpoint or no token"), None);
    };
    // The endpoint as the plan gives it to the harness (sbx rewrites it).
    let endpoint = p
        .env_set
        .iter()
        .find(|(k, _)| k == "DERM_OTLP_ENDPOINT")
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| endpoint.to_string());
    let mut cmd = std::process::Command::new("harness");
    for name in &p.env_remove {
        cmd.env_remove(name);
    }
    for (k, v) in &p.env_set {
        cmd.env(k, v);
    }
    let applied = if mac_account.is_some() && harness == "codex" {
        Applied::StoodDown(CODEX_ON_MAC_ACCOUNT)
    } else {
        apply_export(
            &Export {
                harness,
                endpoint: &endpoint,
                token,
                log_prompts,
                // An account chat's helper is never in the person's folder.
                helper_dir: if mac_account.is_some() {
                    None
                } else {
                    helper_dir
                },
                sbx,
            },
            rest,
            &mut cmd,
        )
    };
    if let Applied::StoodDown(why) = applied {
        return (json!(format!("stood down: {why}")), None);
    }
    // P3B-R4: Claude Code in a macOS account chat. `apply_export` with no
    // helper folder put the token in the header variable; it goes, and the
    // last `--settings` names the chat folder's script instead.
    let mut mac_claude = false;
    if let (Some(script), Applied::Claude { .. }) = (mac_account, &applied) {
        let Some(settings) =
            derm_daemon::otel_receiver::harness_env::settings_with_helper(rest, script)
        else {
            return (json!(format!("stood down: {MAC_CLAUDE_SETTINGS}")), None);
        };
        cmd.env_remove("OTEL_EXPORTER_OTLP_HEADERS");
        cmd.args(["--settings", &settings]);
        mac_claude = true;
    }
    let added: Vec<String> = cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    // E1-12: under sbx the variables the export set are named to sbx, right
    // after the sandbox's name and before the agent.
    if sbx {
        // Only derm's own words count as naming a variable: the user's,
        // after `--`, are the agent's arguments (review 6-7).
        let named = |args: &[String], k: &str| {
            let end = args.len().saturating_sub(rest.len());
            args[..end].windows(2).any(|w| w[0] == "-e" && w[1] == k)
        };
        let at = if p.args.first().map(String::as_str) == Some("run")
            && p.args.get(1).map(String::as_str) == Some("--name")
            && p.args.len() >= 3
        {
            3
        } else {
            return (json!("stood down: not an sbx run"), None);
        };
        let mut names: Vec<String> = Vec::new();
        for (k, v) in cmd.get_envs() {
            let k = k.to_string_lossy().into_owned();
            let ours = v.is_some() && !p.env_set.iter().any(|(n, _)| *n == k);
            if ours && !named(&p.args, &k) {
                names.extend(["-e".to_string(), k]);
            }
        }
        p.args.splice(at..at, names);
    }
    // Before the user's first word, wherever the tap spliced its own block
    // (MW5-6). For Codex, every `-c` sits on one side of a session
    // subcommand: its `-c` is a clap global argument, and clap 4.5.58 keeps
    // the subcommand's occurrences and drops the root's when both are given
    // (`clap_builder` `parser/arg_matcher.rs:53-78`; run against Codex
    // 0.163.0, retest 4's MW5-15). The tap's pairs follow a session
    // subcommand, so the export follows it too.
    let mut at = words_at(&p.args, rest).unwrap_or(p.args.len().saturating_sub(rest.len()));
    if matches!(applied, Applied::Codex)
        && p.args
            .get(at)
            .is_some_and(|w| tap::CODEX_SESSION_SUBCOMMANDS.contains(&w.as_str()))
    {
        at += 1;
    }
    let range = at..at + added.len();
    p.args.splice(at..at, added);
    for (k, v) in cmd.get_envs() {
        let k = k.to_string_lossy().into_owned();
        let already = p.env_set.iter().any(|(n, _)| *n == k);
        match v {
            Some(v) if !already => p.env_set.push((k, v.to_string_lossy().into_owned())),
            None if !p.env_remove.contains(&k) => p.env_remove.push(k),
            _ => {}
        }
    }
    let what = json!(match applied {
        Applied::Claude { .. } if mac_claude => {
            "claude-code, token through otelHeadersHelper in the chat's own folder"
        }
        Applied::Claude { helper: Some(_) } => "claude-code, token through otelHeadersHelper",
        Applied::Claude { helper: None } => "claude-code, token in OTEL_EXPORTER_OTLP_HEADERS",
        Applied::Codex => "codex",
        Applied::StoodDown(_) => "stood down",
    });
    (what, Some(range))
}

/// `--help` (usage on stdout, exit 0) or an argument error (exit 2),
/// checked with a stand-in boundary when none is named, so nothing is probed
/// for either (MW5-1). `None` when the arguments read.
fn before_the_probes(argv: &[String]) -> Option<Result<u8, (u8, String)>> {
    let own = argv.iter().take_while(|a| *a != "--");
    if own.clone().any(|a| a == "--help" || a == "-h") {
        println!("{}", args::USAGE);
        return Some(Ok(0));
    }
    let mut trial = argv.to_vec();
    if !own
        .clone()
        .any(|a| a == "--boundary" || a.starts_with("--boundary="))
    {
        let at = trial.iter().position(|a| a == "--").unwrap_or(trial.len());
        trial.splice(at..at, ["--boundary".to_string(), "none".to_string()]);
    }
    match args::parse(&trial) {
        Ok(_) => None,
        Err(e) => Some(Err((2, e))),
    }
}

/// C33 (a): `--ungated` is one person's word for one chat. A chat cannot give
/// it, and `derm acp`'s line is an editor's setting, which would give it to
/// every chat.
fn ungated_from_here(acp: bool, inside: Option<String>) -> Result<(), (u8, String)> {
    if let Some(why) = inside {
        return Err((
            2,
            format!("--ungated is refused inside a chat ({why}); start it from your own terminal"),
        ));
    }
    if acp {
        return Err((
            2,
            "--ungated is for one derm run chat you start yourself; derm acp's line is your editor's setting, so it is refused there".into(),
        ));
    }
    Ok(())
}

/// `a` with the program that a shim of derm's hides on `path`: a link to one
/// or a copy of one in any folder, and for a command with no preset, whose
/// chat keeps the shims' folder on `PATH`, one in that folder.
#[cfg(unix)]
fn past_own_shims(mut a: args::Args, path: &str, cwd: &str) -> Result<args::Args, (u8, String)> {
    let name = a.program.as_deref().unwrap_or(a.harness.command);
    // `path` is empty where PATH is unset too, which means the system's own
    // folders and not the current one.
    if name.contains('/') || path.is_empty() {
        return Ok(a);
    }
    match crate::setup::shims::past(name, path.as_ref(), Path::new(cwd)) {
        Ok(None) => {}
        Ok(Some(p)) => {
            let p = p.into_os_string().into_string();
            a.program = Some(p.map_err(|p| (2, format!("{p:?}: not a UTF-8 path")))?);
        }
        Err(shim) => {
            let shim = shim.display();
            return Err((
                127,
                format!("{name} is not on PATH, only derm's own shim for it ({shim})"),
            ));
        }
    }
    Ok(a)
}

fn run_io(argv: &[String], env: &RunEnv, filter: Option<StdioFilter>) -> Result<u8, (u8, String)> {
    // Help and argument errors before any probe (Mac test w5, MW5-1: `derm
    // run --help` ran `sbx version` and `sbx ls`, which can start sbx's
    // daemon, and then said no boundary was available).
    // C18 (b): before anything else but help, whatever else the words say.
    #[cfg(target_os = "macos")]
    {
        use crate::agents::macos::off;
        let help = argv
            .iter()
            .take_while(|a| *a != "--")
            .any(|a| a == "--help" || a == "-h");
        if !help {
            if let Some(why) = off::run_refusal(&off::THIS, argv) {
                return Err((1, why));
            }
        }
    }
    if let Some(early) = before_the_probes(argv) {
        return early;
    }
    // The boundary choice reads the raw argv first (lane T's seam).
    let choice = boundary::choose(argv)?;
    let a = args::parse(&choice.argv).map_err(|e| (2, e))?;
    if a.ungated {
        ungated_from_here(filter.is_some(), crate::signin::inside_a_chat())?;
    }
    let cwd_raw = match &a.cwd {
        Some(c) => PathBuf::from(c),
        None => std::env::current_dir().map_err(|e| (1, format!("current folder: {e}")))?,
    };
    let cwd = std::fs::canonicalize(&cwd_raw)
        .map_err(|e| (2, format!("--cwd {}: {e}", cwd_raw.display())))?;
    if !cwd.is_dir() {
        return Err((2, format!("{} is not a folder", cwd.display())));
    }
    let cwd = cwd
        .to_str()
        .ok_or((2, "the working folder's path is not UTF-8".to_string()))?
        .to_string();
    let home = env.home.clone().filter(|h| args::absolute(h)).ok_or((
        2,
        "your user record names no home folder (an absolute path)".to_string(),
    ))?;
    let chat = a.chat.clone().unwrap_or_else(new_chat_id);
    // The agent account, decided once (the accounts build; lane L4's R4),
    // before Claude Code's gate, which names derm's root copy for an
    // account chat (box research BR-2).
    #[cfg(target_os = "linux")]
    let account = user::chat_account(a.boundary.name(), a.account.as_deref(), &home)?;
    // P3B-R4: on macOS the account comes from C1 the same way, before the
    // gate and the export, which both change for an account chat.
    // G2b PA-13: a chat that names an account, for a harness this build
    // does not open (in a build that opens some).
    #[cfg(target_os = "macos")]
    if let Some(why) = crate::agents::macos::off::harness_refusal(
        &crate::agents::macos::off::THIS,
        a.harness.id,
        crate::agents::macos::off::named(argv),
    ) {
        return Err((1, why));
    }
    #[cfg(target_os = "macos")]
    let mac_account = user::macos::wire::chat_account(
        a.boundary.name(),
        a.account.as_deref(),
        &home,
        user::run_as_you(),
    )?;
    #[cfg(target_os = "linux")]
    let on_account = account.is_some();
    #[cfg(target_os = "macos")]
    let on_account = mac_account.is_some();
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let on_account = false;
    // An account's program is its own install, and sbx's is in its VM.
    #[cfg(unix)]
    let a = if on_account || a.boundary == Boundary::Sbx {
        a
    } else {
        past_own_shims(a, &env.path, &cwd)?
    };
    // Fix pass 6 (note BE section 1.5, option (e)): Claude Code's gate is
    // derm's own `--settings` registration, by the path of this derm. Both
    // are checked before anything starts.
    let claude_gate_by = if a.harness.id == "claude-code" && a.boundary != Boundary::Sbx {
        claude_gate::check_user_settings(&a.rest).map_err(|e| (2, e))?;
        claude_gate::check_settings_files(
            Path::new(&home),
            std::env::var("CLAUDE_CONFIG_DIR").ok().as_deref(),
            Path::new(&cwd),
            if on_account {
                claude_gate::ChatOf::Account
            } else {
                claude_gate::ChatOf::You
            },
        )
        .map_err(|e| (2, e))?;
        Some(
            claude_gate_derm(on_account, gate_exe, || {
                #[cfg(target_os = "linux")]
                return user::chat::helper_binary();
                // C6: the account runs derm's root copy, never the person's.
                #[cfg(target_os = "macos")]
                return Ok(user::macos::wire::ROOT_DERM.to_string());
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                return Err("no agent accounts here".to_string());
            })
            .map_err(|e| (1, e))?,
        )
    } else {
        None
    };

    #[cfg(target_os = "linux")]
    let on_account = account.is_some();
    #[cfg(target_os = "macos")]
    let on_account = mac_account.is_some();
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let on_account = false;
    // The gate that your own settings have on, which a project's files can switch
    // off. An agent account's chat goes by the line that derm gives it.
    let gate_is_yours = !on_account && a.boundary != Boundary::Sbx;
    let acp = filter.is_some();
    if gate_is_yours {
        project_files::refusal(&a, Path::new(&cwd), acp).map_err(|e| (2, e))?;
    }

    // Step P (request PA-6 and the base's; contracts/projects.md 1.4,
    // events.md 7.1): the chat's project, by the registry's nearest-folder
    // and worktree rules, for `token.mint` and `run.start`. A registry that
    // is refused names the fix; a person's chat still starts (an agent
    // account's chat is refused in the account route, which reads it again).
    let chat_project = chat_project(Path::new(&home), Path::new(&cwd));
    // The daemon, unless the user said to run without it.
    let socket = env.socket.clone();
    let dir = socket
        .as_ref()
        .and_then(|s| s.parent().map(Path::to_path_buf));
    let mut daemon = None;
    let mut token = None;
    let mut otlp = None;
    if !a.no_daemon {
        let (Some(socket), Some(dir)) = (socket.clone(), dir.clone()) else {
            return Err((
                1,
                "no daemon socket path (HOME and XDG_RUNTIME_DIR are unset)".into(),
            ));
        };
        otlp = client::read_otlp_endpoint(&dir);
        if !a.dry_run {
            let hint = "start derm-daemon, or pass --no-daemon to run with no token and no feed";
            let dtoken =
                client::read_daemon_token(&dir).map_err(|e| (1, format!("{e}; {hint}")))?;
            let (mut c, hello) = Client::connect(&socket, &dtoken, "derm run")
                .map_err(|e| (1, format!("{e}; {hint}")))?;
            if hello.scope != "daemon" {
                return Err((
                    1,
                    "the daemon's token file gave chat scope, not daemon scope".into(),
                ));
            }
            token = Some(
                c.mint_in(
                    &chat,
                    a.harness.id,
                    chat_project.as_ref().map(|(id, _)| id.as_str()),
                )
                .map_err(|e| (1, e.to_string()))?,
            );
            daemon = Some(Daemon {
                socket,
                token: dtoken,
            });
        }
        if otlp.is_none() {
            eprintln!("derm run: the daemon published no loopback OTLP endpoint; the harness's emitter stays off");
        }
    } else {
        eprintln!("derm run: --no-daemon: no chat token, no feed, nothing recorded");
    }
    // Tony's contract changes to G4 (13 Dec 09:54, 15:48): a Codex or
    // Claude Code chat of your own that a program drives is said, not
    // refused, under sbx too, and so is a `.env` in your Codex home outside
    // sbx, by its last-changed time only (`own_driven`).
    {
        #[cfg(target_os = "linux")]
        let on_account = account.is_some();
        #[cfg(target_os = "macos")]
        let on_account = mac_account.is_some();
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let on_account = false;
        let codex_home = own_driven::codex_home(
            std::env::var("CODEX_HOME").ok().as_deref(),
            Path::new(&home),
        );
        for line in own_driven::lines_for(
            a.harness.id,
            on_account,
            a.boundary == Boundary::Sbx,
            &a.rest,
            &codex_home,
        ) {
            eprintln!("{line}");
        }
    }
    let gateway = a
        .gateway_url
        .clone()
        .or_else(|| env.gateway.clone().filter(|v| !v.is_empty()));
    let state_root = dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(&home).join(".derm/run/derm"));
    let settings_path = state_root.join("srt").join(format!("{chat}.json"));
    let token_path = state_root.join("chats").join(format!("{chat}.token"));
    // The policy the gate will read, loaded only to know whether it can ask
    // (goose's mode, T2.9). A missing or bad file asks for everything.
    // The chat's gate gets a named one's path in its file. One that cannot
    // be used stops the start: the default may be looser (FPWR2-5).
    let named_policy = crate::gate::given::run_policy(env.policy.as_deref(), Path::new(&home))
        .map_err(|why| (2, why))?
        .map(|p| p.to_string_lossy().into_owned());
    let policy_path = named_policy
        .clone()
        .unwrap_or_else(|| format!("{}/.derm/policy.json", home.trim_end_matches('/')));
    // Loaded once, by the hook core's rules, for goose's ask mode here and
    // for `derm acp`'s answers (FPW-S2, FPWR-4, FPWR-5).
    let (mut policy_file, policy_problem) = load_policy_checked(&policy_path, false, &cwd);
    crate::gate::policy::ask_inside(&mut policy_file, Path::new(&home), Path::new(&cwd));
    {
        #[cfg(unix)]
        let mine = |uid: u32| uid == derm_core::platform::real_user();
        #[cfg(not(unix))]
        let mine = |_uid: u32| true;
        policy_file.ask_fallback = crate::gate::policy::unanswered(
            policy_problem.as_deref(),
            named_policy.is_some(),
            Path::new(&home),
            false,
            &mine,
        );
        policy_file.own_paths =
            crate::gate::policy::own_paths(Path::new(&policy_path), Path::new(&home));
    }
    let no_policy = policy_problem.is_some()
        && policy_file.ask_fallback == derm_core::policy::AskFallback::Harness;
    let missing = derm_core::policy::LoadProblem::Missing.to_string();
    if let Some(why) = policy_problem.as_ref().filter(|w| **w != missing) {
        eprintln!("derm run: {policy_path}: {why}");
    }
    let policy_asks = plan::policy_asks(policy_problem.is_none().then_some(&policy_file));
    // Cline's approval folder sits in its own state, which it can write
    // under srt as under none (T2.9).
    let cline_dir = format!("{}/.cline/derm-approval/{chat}", home.trim_end_matches('/'));
    // R7, option 1: the daemon's port for the gate's route out of srt.
    let otlp_endpoint = otlp.clone();
    // E1-8: under sbx, what git and the harness read and run later in the
    // chat's folder is mounted read-only where it exists; the rest is
    // looked at again when the chat ends.
    let (sbx_held, sbx_unheld) = if a.boundary == Boundary::Sbx {
        sbx_controls(a.harness, &cwd, &home)
    } else {
        (Vec::new(), Vec::new())
    };
    let inputs = plan::Inputs {
        args: &a,
        chat: chat.clone(),
        cwd: cwd.clone(),
        home: home.clone(),
        token: token.clone(),
        otlp,
        gateway,
        daemon_dir: dir.as_ref().and_then(|d| d.to_str()).map(str::to_string),
        daemon_socket: daemon
            .as_ref()
            .and_then(|d| d.socket.to_str())
            .map(str::to_string),
        settings_path: settings_path.to_string_lossy().into_owned(),
        token_file: token_path.to_string_lossy().into_owned(),
        policy: policy_path.clone(),
        policy_regular: false,
        asks_regular: false,
        policy_asks,
        goose_mode: env.goose_mode.clone(),
        cline_dir,
        cline_responder: env.cline_responder.clone(),
        // Re-review FP5-R2: what derm's registered Cursor gate runs stays
        // read-only under srt.
        gate_paths: if a.harness.id == "cursor" && a.boundary == Boundary::Srt {
            crate::watch::register::derm_cursor_gate_paths(Path::new(&home))
        } else {
            Vec::new()
        },
        // FP4-R1: derm's own binary stays read-only under srt.
        derm_exe: derm_exe(),
        // FP8-S2, FP8R-5: the git files srt's own denies leave out.
        git_controls: if a.boundary == Boundary::Srt {
            git_controls(Path::new(&cwd))
        } else {
            Vec::new()
        },
        // E1-8: the control paths in the chat's folder sbx holds read-only.
        sbx_readonly: sbx_held.clone(),
        sbx_unheld: sbx_unheld.clone(),
        // MW5-22: the computer-use bridge's address, when the daemon
        // publishes one (computer use on), for srt's settings.
        cu_endpoint: dir.as_deref().and_then(read_cu_endpoint),
        macos: cfg!(target_os = "macos"),
        terminal: std::io::IsTerminal::is_terminal(&std::io::stdin()),
        // R7, option 1 (case 270): the gate's route out of srt on Linux.
        srt_route: srt_route_path(
            a.boundary,
            token.is_some() || (a.dry_run && !a.no_daemon),
            otlp_endpoint.as_deref(),
            &home,
            &chat,
        )
        .map(|(path, _)| path.to_string_lossy().into_owned()),
        chat_file: crate::gate::given::chat_file(Path::new(&home), &chat)
            .to_string_lossy()
            .into_owned(),
        // FP5R-5: read only for Codex under srt, where it decides.
        codex_store: if a.harness.id == "codex" && a.boundary == Boundary::Srt {
            codex_store::read(
                &home,
                &cwd,
                std::env::var("CODEX_HOME").ok().as_deref(),
                &codex_store::Roots::real(cfg!(target_os = "macos")),
            )
        } else {
            plan::CodexStoreFiles::default()
        },
    };
    let inputs = plan::Inputs {
        policy_regular: regular_private_file(Path::new(&inputs.policy)),
        asks_regular: regular_private_file(&Path::new(&inputs.home).join(".derm/asks.json")),
        ..inputs
    };
    let mut p = plan::build(&inputs).map_err(|e| (2, e))?;
    // Settings of the chat's own, for an agent that takes derm's gate from them.
    let mut own_settings = None;
    if gate_is_yours {
        // As in Claude Code's block, below.
        let held = token.is_some() || (a.dry_run && !a.no_daemon);
        let chat = project_files::Chat {
            home: Path::new(&home),
            cwd: Path::new(&cwd),
            id: &chat,
            flag: if held { "--run-chat" } else { "--chat" },
        };
        own_settings = project_files::hold(&mut p, &a, &chat).map_err(|e| (1, e))?;
    }
    // The re-review's FP13RR-5: srt 0.0.81 holds a missing `denyWrite` path by
    // mounting over its first missing part on the host for the chat's life
    // (`linux-sandbox-utils.js:178-190, 2314-2331`), which would leave an
    // empty file where the daemon's data folder belongs. The folder is made
    // first, private, as the daemon makes it.
    // A dry run writes nothing and says what a run would make (fp13's second
    // re-review, FP13RR2-5); a run makes the folder 0700 and its missing
    // parents as `create_dir_all` makes them. The deny names the folder
    // `derm run` finds, which is the daemon's only when both read the same
    // `XDG_DATA_HOME` (FP13RR2-4, open).
    #[cfg(all(unix, not(target_os = "macos")))]
    if p.program == "srt" {
        let root = content_root(&inputs.home);
        if a.dry_run {
            if !root.exists() {
                p.notes.push(format!(
                    "derm run: before srt starts, derm makes {} (0700), since srt on Linux would hold a missing denied folder with an empty one",
                    root.display()
                ));
            }
        } else {
            make_private_folder(&root);
        }
    }
    // MW5-32's Linux half: a missing control folder is held as an empty one,
    // not a device (srt mounts over a missing denied path).
    plan::keep_absent_control_folders(&mut p, a.harness.id, inputs.macos, &|s: &str| {
        std::fs::symlink_metadata(s).is_ok()
    });
    // And Codex's config file, which it reads at start, is made empty if it
    // is missing (a missing one would be held by `/dev/null`).
    #[cfg(unix)]
    if a.harness.id == "codex" && a.boundary == Boundary::Srt && !inputs.macos {
        if a.dry_run {
            if !Path::new(&home).join(".codex/config.toml").exists() {
                p.notes.push("derm run: before Codex starts under srt on Linux, derm makes an empty ~/.codex/config.toml (0600) where none is, since srt would hold a missing one with /dev/null, which Codex cannot read".into());
            }
        } else {
            let made = codex_home_for_srt(Path::new(&home)).map_err(|e| (1, e))?;
            if !made.is_empty() {
                p.notes.push(format!(
                    "derm run: made {} (empty; Codex reads it at start, and srt on Linux would hold a missing one with /dev/null, which Codex cannot read)",
                    made.join(" and ")
                ));
            }
        }
    }
    // FP5R-6: srt's denies by their real paths too, where a link leads.
    plan::deny_real_paths(&mut p, &|s: &str| {
        real_path_lenient(Path::new(s)).and_then(|r| r.to_str().map(str::to_string))
    });
    // G2b L-F, decision 48: in a test build only, a macOS account chat may
    // take its model from a loopback stand-in in place of the tap
    // (`user::macos::model_seam`, compiled out of a default build).
    #[cfg(all(target_os = "macos", feature = "macos-accounts-test"))]
    let seam_tap = if mac_account.is_some() {
        user::macos::model_seam::apply(&mut p.env_set, &|k| std::env::var(k).ok())
            .map_err(|e| (1, e))?
    } else {
        None
    };
    #[cfg(not(all(target_os = "macos", feature = "macos-accounts-test")))]
    let seam_tap: Option<serde_json::Value> = None;
    // The model tap's launch environment (lane S's seam), unless `--no-tap`
    // (lane S's request 2, case 127): then the chat says it runs untapped.
    let tap_record = if seam_tap.is_some() {
        seam_tap
    } else if a.no_tap {
        eprintln!(
            "derm run: --no-tap: this chat runs untapped; its gate and the OS feed still record it"
        );
        Some(json!({"on": false, "via": "none", "reason": "no-tap-flag"}))
    } else {
        // A dry run that would mint a token shows the tapped plan (MW6R-1).
        #[cfg(target_os = "linux")]
        let tap_account = account.is_some();
        #[cfg(not(target_os = "linux"))]
        let tap_account = false;
        tap::environment(a.harness.id, &mut p, a.dry_run && !a.no_daemon, tap_account)?
    };
    // BW6-11: under srt, the tap off and no `--model-url`: srt admits the
    // harness's own model host, or the chat cannot reach its model.
    let tapped = tap_record
        .as_ref()
        .and_then(|t| t.get("on"))
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    if a.boundary == Boundary::Srt && !tapped && a.model_url.is_none() {
        plan::srt_admit_model_hosts(&mut p, a.harness.id).map_err(|e| (1, e))?;
    }
    // R7, option 1 (case 270): whether derm's gate is registered here and
    // blocks when it fails (`probe::gate_holds`, the boundary choice's own
    // reading), for the daemon's check of calls the tap saw that no gate
    // record names (`gate.expected` in `run.start`).
    // Claude Code's gate is derm run's own registration outside sbx since
    // fix pass 6, so it holds wherever derm run registers it.
    let gate_expected = a.harness.id != "other" && {
        let mut e = crate::watch::status::Env::real();
        e.cwd = Some(PathBuf::from(&cwd));
        claude_gate_by.is_some() || boundary::probe::gate_holds(a.harness.id, &e)
    };
    if cfg!(target_os = "linux") && a.boundary == Boundary::Srt && gate_expected && !a.no_daemon {
        p.notes.push(if tapped {
            "derm run: the daemon flags any call the model tap saw come back that no gate record names (a gate that did not run, or a record that was lost)".to_string()
        } else {
            "derm run: the model tap is off, so nothing beside the gate sees the chat's calls: a call whose gate record never reached the daemon shows nowhere".to_string()
        });
    }
    let mut gate_record = Some(json!({"expected": gate_expected}));
    // The Standard tier (lane 6A's seam; `contracts/sandbox.md`): the agent's
    // own sandbox from derm's policy, as `detail.tier`. The base's stub
    // returns none.
    let tier_record = standard::environment(a.harness.id, a.boundary, a.tier, &mut p)?;
    // The chat's taint verdict when the person named one (`--taint`;
    // `contracts/events.md` section 6.2): the gate (lane 6D) reads it from
    // the daemon's record of this chat, never from the harness's
    // environment, which a project's settings can set (case 227).
    let taint_record: Option<serde_json::Value> = a
        .taint
        .map(|v| serde_json::json!({"verdict": v.as_str(), "from": "flag"}));
    if let Some(n) = taint_not_reached(a.harness.id, a.boundary, a.taint.map(|v| v.as_str())) {
        p.notes.push(n);
    }
    // Content capture's switch as the chat starts (lane S's request 3). It
    // replaced DERM_LOG_CONTENT (request 3's rest, integration w5): with it
    // on, the harness's own argument words and its OTel prompts go to
    // content files, never to a record.
    let content_record = Some(tap::content_record(Some(&home)));
    let content_days = content_record
        .as_ref()
        .and_then(|c| c.get("retentionDays"))
        .and_then(serde_json::Value::as_u64)
        .and_then(|d| u8::try_from(d).ok());
    // Claude Code's and Codex's own OTel into the daemon (T2.9). The helper
    // script sits in the daemon's folder under `none`; srt hides that folder,
    // so there the token goes in the header variable, as the chat token
    // already sits in the harness's environment (case 66).
    let helper_dir = state_root.join("otel-helper").join(&chat);
    let mut cleanup = Cleanup::default();
    if !a.dry_run {
        // The helper script prints the chat token: it goes on every way out.
        cleanup.dirs.push(helper_dir.clone());
    }
    // Box test w6, BW6-2: Codex's Standard tier with `/tmp` read-only; its
    // commands' temporary files go to a folder of this chat's own, removed
    // on every way out.
    if standard::wants_chat_tmp(a.harness.id, a.boundary, tier_record.as_ref()) {
        let dir =
            standard::chat_tmp_dir(&std::env::temp_dir(), &chat, a.dry_run).map_err(|e| (1, e))?;
        if !a.dry_run {
            cleanup.dirs.push(dir.clone());
        }
        p.env_set.retain(|(k, _)| k != "TMPDIR");
        p.env_set
            .push(("TMPDIR".into(), dir.to_string_lossy().into_owned()));
    }
    // BT-10: an agent account (Linux only) gets no helper in the person's
    // runtime folder.
    #[cfg(target_os = "linux")]
    let export_on_account = account.is_some();
    #[cfg(target_os = "macos")]
    let export_on_account = mac_account.is_some();
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let export_on_account = false;
    // I-4 and the headers script (P3B-R4): in a macOS account chat Codex's
    // export stands down and Claude Code's helper is the helper-written
    // script in the chat's own folder.
    #[cfg(target_os = "macos")]
    let mac_helper = mac_account
        .as_ref()
        .map(|m| user::macos::wire::otel_helper(&m.home, &chat));
    #[cfg(not(target_os = "macos"))]
    let mac_helper: Option<String> = None;
    let (export, export_at) = if a.dry_run {
        (json!("dry run"), None)
    } else {
        wire_export_in(
            &mut p,
            &a.rest,
            a.harness.id,
            inputs.otlp.as_deref(),
            token.as_deref(),
            export_helper_dir(a.boundary == Boundary::None, export_on_account, &helper_dir),
            content_days.is_some(),
            a.boundary == Boundary::Sbx,
            mac_helper.as_deref(),
        )
    };
    // Claude Code's gate, as the last `--settings`: after the Standard
    // tier's block and the export's, which it holds (fix pass 6).
    if let Some(derm) = &claude_gate_by {
        // The chat in the hook's own words, as `--run-chat` only when a
        // daemon holds its taint (fix pass 6's review): with `--no-daemon` the light tier is
        // the store, as derm run's start line says.
        let held = token.is_some() || (a.dry_run && !a.no_daemon);
        let flag = if held { "--run-chat" } else { "--chat" };
        #[cfg(target_os = "linux")]
        let on_account = account.is_some();
        #[cfg(target_os = "macos")]
        let on_account = mac_account.is_some();
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let on_account = false;
        claude_gate::register(&mut p, derm, Some([flag, &chat]), on_account).map_err(|e| (1, e))?;
    }
    // Only a run that wrote a helper clears the receiver's helpers: one
    // `derm run` is one chat, so they are this run's.
    cleanup.otel_helpers = export == json!("claude-code, token through otelHeadersHelper");
    plan::no_token_in_args(&p, token.as_deref()).map_err(|e| (1, e))?;
    // Under srt, derm's loopback ports through srt's proxy (MW5-5). Last of
    // the argv edits: the tap and the export read the command's position.
    let before = p.args.clone();
    plan::srt_loopback_through_proxy(&mut p);
    // The wrap goes in after srt's `--`, before the export: the export's
    // range moves with it (fix pass 4's review, FP4-S8).
    let export_at = shift_after_wrap(export_at, &before, &p.args);
    // And Claude Code's OTel export, which takes no proxy for a loopback
    // name (MW5-15).
    plan::srt_otlp_through_proxy(&mut p);
    // srt's dependencies and the userns sysctl, before srt fails on them with
    // its own errors (box test w1, BX3 and BX4); the copies srt would run
    // outside the sandbox, never from a folder the sandbox can write, and
    // handed to srt by absolute path (fix pass review R3).
    if a.boundary == Boundary::Srt {
        let mut writable: Vec<String> = p.folders.clone();
        writable.extend(p.state_dirs.iter().cloned());
        writable.push(plan::srt_temp_root(cfg!(target_os = "macos")).into());
        match preflight::srt_with(
            &env.path,
            cfg!(target_os = "linux"),
            env.userns.as_deref(),
            env.bwrap_profile,
            &writable,
            &cwd,
        ) {
            Ok((notes, tools)) => {
                notes.iter().for_each(|n| eprintln!("{n}"));
                if let (Some(t), Some(text)) = (tools, p.srt_settings.as_deref()) {
                    let mut v: serde_json::Value =
                        serde_json::from_str(text).map_err(|e| (1, e.to_string()))?;
                    v["bwrapPath"] = json!(t.bwrap);
                    v["socatPath"] = json!(t.socat);
                    v["ripgrep"] = json!({ "command": t.rg });
                    p.srt_settings =
                        Some(serde_json::to_string_pretty(&v).map_err(|e| (1, e.to_string()))?);
                }
            }
            Err(e) if a.dry_run => eprintln!("derm run: {e}"),
            Err(e) => return Err((1, e)),
        }
    }
    // Wave 5b lane 5bD (request 5bD-1): on Windows srt runs `derm enter`
    // with the chat's handoff, written here as you; the session frees the
    // machine's srt lock and removes the chat's files when this run returns
    // (`run/boundary/windows_srt/`, `contracts/srt-windows.md`).
    let _srt_windows = if cfg!(windows) && a.boundary == Boundary::Srt {
        boundary::windows_srt::wire(
            &mut p,
            &chat,
            a.harness,
            &cwd,
            &home,
            token.as_deref(),
            &policy_file,
            policy_problem.as_deref(),
            a.dry_run,
        )?
    } else {
        None
    };
    // The secrets broker (lane 6C's R1; Tony's R2, 12 Nov 23:53 PST: one per
    // chat, inside `derm run`): read the values, start derm-egress, and chain
    // the harness to it. Its records go to the daemon over this run's own
    // daemon-scope connection as source `run`; a dry run reads no value.
    let tier_name = tier_record
        .as_ref()
        .and_then(|r| r.get("tier"))
        .and_then(|t| t.as_str())
        .unwrap_or("whole")
        .to_string();
    let broker_sink: Option<derm_egress::Sink> = daemon.as_ref().map(|d| {
        let d = RunPoster::new(d);
        let sink: derm_egress::Sink = Arc::new(move |events: Vec<Event>| {
            for mut e in events {
                e.source = Source::Run;
                if let Err(err) = d.post(&e) {
                    eprintln!("derm run: an egress record was not recorded: {err}");
                }
            }
        });
        sink
    });
    // The agent account was decided before Claude Code's gate (box research
    // BR-2): the broker brokers an account's chat and puts its trust files in
    // /tmp, which the chat's Landlock domain reads; the launch below runs it.
    #[cfg(target_os = "linux")]
    let (account_name, account_slug) = (
        account.as_ref().map(|x| x.name.clone()),
        account.as_ref().map(|x| x.slug().to_string()),
    );
    #[cfg(not(target_os = "linux"))]
    let (account_name, account_slug): (Option<String>, Option<String>) = (None, None);
    let broker_temp = if account_name.is_some() {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    // Step S (sign-in modes; plans/toolkit_agent_accounts_plan.md 3.5, Tony's
    // calls 22 to 35): the chat's sign-in and its secrets in ask or auto
    // mode, call 25's default from how the chat starts.
    let signin_in_chat = crate::signin::inside_a_chat();
    let (signin_modes, _) = crate::signin::load(Path::new(&home));
    let signin_service = crate::signin::service_of(a.harness.id);
    let signin_mode = signin_service.map(|svc| {
        crate::signin::resolve(
            signin_modes.service(svc),
            inputs.terminal,
            signin_in_chat.is_some(),
        )
    });
    // G2b PA-12 (L-D): the sign-in asks name the account the chat runs as:
    // Linux's, or the macOS account decided above (`derm-<slug>`), so the
    // daemon's one card and quiet window are that account's (S-C3, call
    // 30). `account_name` stays Linux's: it also decides the broker.
    #[cfg(target_os = "macos")]
    let (mac_account_name, mac_slug) = (
        mac_account.as_ref().map(|x| x.name.clone()),
        mac_account.as_ref().map(|x| x.slug().to_string()),
    );
    #[cfg(not(target_os = "macos"))]
    let (mac_account_name, mac_slug): (Option<String>, Option<String>) = (None, None);
    let ask_account = sign_in_ask_account(account_name.as_deref(), mac_account_name.as_deref());
    // G2b PA-12f: where PR-10 showed a harness's renewal lost inside a
    // macOS account chat, the chat's tunnel refuses each renewal, in either
    // mode, with no card, and says to renew with `derm agents login`.
    let renewal_refused =
        signin_service.and_then(|svc| crate::signin::pa_12f(svc, mac_slug.as_deref()));
    // Step S3: a renewal in ask mode waits for the approver on derm's own
    // routes (the account chat's tunnel, derm-egress's pass-through), only
    // for a harness shown to keep its store through a refused renewal.
    let renewal_gate: Option<derm_egress::PassGate> = match (signin_service, signin_mode, &daemon) {
        (Some(svc), Some(m), Some(d))
            if renewal_refused.is_none()
                && m.mode == crate::signin::Mode::Ask
                && crate::signin::renewal_ask_built(svc).is_ok() =>
        {
            crate::signin::answer_by(svc).map(|by| {
                renewal_gate(
                    d.socket.clone(),
                    d.token.clone(),
                    chat.clone(),
                    a.harness.id.to_string(),
                    ask_account.clone(),
                    by,
                )
            })
        }
        _ => None,
    };
    // What the chat's own sign-in tunnel holds a CONNECT for: PA-12f's
    // refusal, else step S3's ask.
    let tunnel_gate: Option<derm_egress::PassGate> = renewal_refused
        .as_ref()
        .map(|why| refused_renewal_gate(a.harness.id.to_string(), why.clone()))
        .or_else(|| renewal_gate.clone());
    let broker_chat = |approved: bool| broker::Chat {
        chat: &chat,
        harness: a.harness.id,
        tier: &tier_name,
        boundary: a.boundary.name(),
        home: Path::new(&home),
        dry_run: a.dry_run,
        temp: &broker_temp,
        account: account_name.as_deref(),
        project: chat_project.as_ref().map_or("", |(id, _)| id.as_str()),
        terminal: inputs.terminal,
        in_chat: signin_in_chat.is_some(),
        approved,
        renewal: renewal_gate.clone(),
    };
    let notes_mark = p.notes.len();
    let mut chat_broker = broker::wire(
        &broker_chat(false),
        &mut p,
        &|k| std::env::var(k).ok(),
        broker_sink.clone(),
    )
    .map_err(|e| (1, e))?;
    // Step S2 and S4: what the chat's start asks the approver about.
    let start_ask = crate::signin::StartAsk {
        service: signin_service
            .filter(|_| signin_mode.is_some_and(|m| m.mode == crate::signin::Mode::Ask))
            .map(str::to_string),
        account: ask_account.clone(),
        secrets: chat_broker
            .record
            .as_ref()
            .filter(|r| r.get("approved") == Some(&json!(false)))
            .and_then(|r| r.get("ask"))
            .and_then(serde_json::Value::as_array)
            .map(|v| {
                v.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
    };
    let start_asked = !start_ask.is_empty();
    if start_asked && a.dry_run {
        p.notes.push(format!(
            "derm run: a run would ask the approver about {} before the harness starts (ask mode; no answer in {} s is a no)",
            start_ask.what(),
            crate::signin::START_TIMEOUT.as_secs()
        ));
    } else if start_asked {
        let Some(d) = daemon.as_ref() else {
            let line = crate::signin::refused_line(
                &start_ask,
                "nothing can answer it here (--no-daemon: no daemon, so no approver)",
            );
            return Err((1, line.trim_start_matches("derm run: ").to_string()));
        };
        eprintln!(
            "derm run: asking the approver about {} before the harness starts (ask mode; answer with `derm watch approve` or Orca's derm panel; no answer in {} s is a no)",
            start_ask.what(),
            crate::signin::START_TIMEOUT.as_secs()
        );
        let line = crate::signin::ask_line(
            &chat,
            a.harness.id,
            &start_ask,
            crate::signin::At::Start,
            crate::signin::START_TIMEOUT,
        );
        let got =
            crate::signin::ask_daemon(&d.socket, &d.token, &line, crate::signin::START_TIMEOUT);
        match got {
            Ok(ans) if ans.yes => {
                eprintln!("derm run: the approver said yes to {}", start_ask.what());
                if !start_ask.secrets.is_empty() {
                    chat_broker = broker::wire_after_yes(
                        &broker_chat(true),
                        &mut p,
                        &|k| std::env::var(k).ok(),
                        broker_sink,
                        notes_mark,
                    )
                    .map_err(|e| (1, e))?;
                }
            }
            Ok(ans) => {
                let why = match ans.by.as_str() {
                    "timeout" => format!(
                        "no one answered in {} s",
                        crate::signin::START_TIMEOUT.as_secs()
                    ),
                    "approver" => "the approver said no".to_string(),
                    _ => "no approver is connected (`derm watch approve`, or Orca's derm panel)"
                        .to_string(),
                };
                let line = crate::signin::refused_line(&start_ask, &why);
                return Err((1, line.trim_start_matches("derm run: ").to_string()));
            }
            Err(e) => {
                let line = crate::signin::refused_line(
                    &start_ask,
                    &format!("the ask did not reach the approver ({e})"),
                );
                return Err((1, line.trim_start_matches("derm run: ").to_string()));
            }
        }
    }
    // G2b PA-10: a macOS account chat has derm's route too, its own tunnel.
    #[cfg(target_os = "macos")]
    let mac_on_route = mac_account.is_some();
    #[cfg(not(target_os = "macos"))]
    let mac_on_route = false;
    let on_route = account_on_sign_in_route(account_name.is_some(), mac_on_route, a.harness.id)
        || chat_broker
            .record
            .as_ref()
            .and_then(|r| r.get("passThrough"))
            .and_then(serde_json::Value::as_array)
            .is_some_and(|v| !v.is_empty());
    let asked_about = start_asked.then(|| start_ask.what());
    if let (Some(svc), Some(m)) = (signin_service, signin_mode) {
        // A dry run connects to no daemon, so it names the ask a run would
        // hold.
        let renewal_asks = renewal_gate.is_some()
            || (a.dry_run
                && !a.no_daemon
                && renewal_refused.is_none()
                && m.mode == crate::signin::Mode::Ask
                && crate::signin::renewal_ask_built(svc).is_ok());
        p.notes.push(signin_start_line(
            svc,
            m,
            on_route,
            renewal_asks,
            a.boundary.name(),
            a.dry_run,
            asked_about.as_deref(),
            renewal_refused.as_deref(),
        ));
    }
    let signin_record = signin_service
        .zip(signin_mode)
        .map(|(svc, m)| signin_run_record(svc, m, start_asked, renewal_gate.is_some(), on_route));
    if let Some(dir) = chat_broker.trust_dir.take() {
        cleanup.dirs.push(dir);
    }
    if a.dry_run {
        print!("{}", plan::describe(&p));
        // The wave 6 base: the two per-chat choices, as `run.start` will
        // record them (`contracts/events.md` sections 6.1 and 6.2).
        if let Some(t) = tier_record
            .as_ref()
            .and_then(|r| r.get("tier"))
            .and_then(|t| t.as_str())
        {
            println!("tier: {t}");
        }
        if let Some(v) = &a.taint {
            println!(
                "{}",
                taint_summary(
                    a.boundary,
                    cfg!(target_os = "linux"),
                    a.no_daemon,
                    v.as_str()
                )
            );
        }
        // BW5-5's rest: under sbx the plan's one-step argv is not what runs.
        if a.boundary == Boundary::Sbx {
            if let Some(steps) = boundary::sbx::describe_steps(&p.args, &p.env_set) {
                print!("{steps}");
            }
        }
        if !a.no_daemon {
            println!("(dry run: no token minted, nothing started, nothing recorded)");
        }
        return Ok(0);
    }
    for n in &p.notes {
        eprintln!("{n}");
    }
    if let Some(text) = &p.srt_settings {
        write_private(&settings_path, text)
            .map_err(|e| (1, format!("{}: {e}", settings_path.display())))?;
        cleanup.files.push(settings_path.clone());
    }
    if let Some((file, text)) = own_settings {
        write_private(&file, &text).map_err(|e| (1, format!("{}: {e}", file.display())))?;
        cleanup.files.push(file);
    }
    // R7, option 1 (case 270): the gate's route out of srt on Linux, which
    // the plan re-opened read-only inside the hidden `~/.derm`.
    if let Some((route, text)) = srt_route_path(
        a.boundary,
        token.is_some(),
        otlp_endpoint.as_deref(),
        &home,
        &chat,
    ) {
        write_private(&route, &format!("{text}\n"))
            .map_err(|e| (1, format!("{}: {e}", route.display())))?;
        cleanup.files.push(route);
    }
    let looks = looks_for_a_derm(a.harness.id, on_account && !a.ungated, &p.args);
    if a.boundary != Boundary::Sbx && looks {
        if let Some(why) = crate::connect::gate::another_derm(a.harness.id, Path::new(&home)) {
            eprintln!("derm run: {why}");
        }
    }
    // What this chat's gate takes from `derm run` (`gate::given`). In derm's
    // VM the host's files do not exist.
    if a.boundary != Boundary::Sbx {
        // What the agent starts with, before a project can have a say.
        let settings = crate::gate::own_entry::settings_var(a.harness.id).map(|var| {
            let set = p.env_set.iter().rev().find(|(k, _)| k == var);
            let set = set.map(|(_, v)| v.clone());
            set.or_else(|| std::env::var(var).ok()).unwrap_or_default()
        });
        let given = p
            .env_set
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .chain(named_policy.as_deref().map(|p| ("DERM_POLICY", p)))
            .chain(no_policy.then_some((crate::gate::given::NO_POLICY, "1")))
            .chain(
                settings
                    .iter()
                    .map(|s| (crate::gate::given::STARTED_SETTINGS, s.as_str())),
            )
            .chain([(crate::gate::given::STARTED_IN, cwd.as_str())]);
        let chat_file = crate::gate::given::ChatFile::mine(&chat, given)
            .ok_or((1, "this process's start time cannot be read".to_string()))?;
        let file = crate::gate::given::write_chat(Path::new(&home), &chat_file)
            .map_err(|e| (1, format!("the chat's file in ~/.derm/run/chats: {e}")))?;
        cleanup.files.push(file);
    }
    // On Windows the in-process plugins find derm by this file alone
    // (`packages/derm-pi/src/serve/client.ts`, `runPathFile`).
    #[cfg(windows)]
    if let Some(exe) = derm_exe() {
        let file = Path::new(&home).join(".derm").join("run").join("derm-path");
        let exe = exe.trim_start_matches(r"\\?\");
        write_private(&file, &format!("{exe}\n"))
            .map_err(|e| (1, format!("{}: {e}", file.display())))?;
    }
    let token_file_named = p.env_set.iter().any(|(k, _)| k == "DERM_CHAT_TOKEN_FILE");
    if let (true, Some(t)) = (token_file_named, &token) {
        write_private(&token_path, &format!("{t}\n"))
            .map_err(|e| (1, format!("{}: {e}", token_path.display())))?;
        cleanup.files.push(token_path.clone());
    }
    if let Some(dir) = &p.scratch_dir {
        make_private_dir(Path::new(dir), Path::new(&home))
            .map_err(|e| (1, format!("{dir}: {e}")))?;
        cleanup
            .private_dirs
            .push((PathBuf::from(dir), PathBuf::from(&home)));
    }
    // The companion runs as the user, outside any sandbox, with the chat
    // token: never one the sandbox could have put on PATH (security review
    // L8), and named before it starts.
    let companion_path = match &p.companion {
        Some((prog, _)) => {
            let mut writable: Vec<String> = Vec::new();
            if a.boundary != Boundary::None {
                writable.extend(p.folders.iter().cloned());
            }
            if a.boundary == Boundary::Srt {
                writable.extend(p.state_dirs.iter().cloned());
                writable.push(plan::srt_temp_root(cfg!(target_os = "macos")).into());
            }
            let argv = preflight::companion(env.program(prog), &env.path, &writable, &cwd)
                .map_err(|e| (1, e))?;
            let path = preflight::companion_path(&env.path, &writable);
            eprintln!(
                "derm run: starting {} beside {} (outside any sandbox, with the chat token)",
                argv.join(" "),
                a.harness.id
            );
            Some((argv, path))
        }
        None => None,
    };

    // Review 6-1: sbx's client, found once, by its real path, never from a
    // relative PATH entry or the chat's own folders; every step starts it by
    // that path and `run.start` names it.
    let sbx_exe = if a.boundary == Boundary::Sbx {
        Some(
            preflight::boundary_client(env.program("sbx"), &env.path, &p.folders, &cwd)
                .map_err(|e| (1, e))?,
        )
    } else {
        None
    };
    let sbx_program = sbx_exe.as_deref().unwrap_or("sbx").to_string();

    // sbx: what the log holds before the start is not this run's.
    let mut differ = policy_log::Differ::default();
    let log_args = p.sandbox_name.as_ref().map(|n| {
        vec![
            "policy".to_string(),
            "log".into(),
            n.clone(),
            "--json".into(),
        ]
    });
    if let Some(la) = &log_args {
        if let Some(out) = exec::output_with_timeout(&sbx_program, la, POLICY_LOG_TIMEOUT) {
            differ.baseline(&policy_log::parse(&out));
        }
    }

    exec::install_handlers();
    let started = Instant::now();
    let mut launch = p.clone_for_start();
    launch.program = if a.boundary == Boundary::Sbx && p.program == "sbx" {
        // Review 6-13: sbx's own telemetry is off on the attach too.
        if !launch.env_set.iter().any(|(k, _)| k == "SBX_NO_TELEMETRY") {
            launch.env_set.push(("SBX_NO_TELEMETRY".into(), "1".into()));
        }
        sbx_program.clone()
    } else {
        env.program(&p.program).to_string()
    };
    // The companion first, so it is there when the harness writes its first
    // request (lane P's responder).
    if let (Some((prog, cargs)), Some((argv, path))) = (&p.companion, &companion_path) {
        let args: Vec<String> = argv[1..].iter().chain(cargs.iter()).cloned().collect();
        match exec::spawn_companion(&argv[0], &args, &launch, &cwd, path) {
            Ok(c) => cleanup.companion = Some(c),
            Err(e) => {
                eprintln!("derm run: {prog} did not start ({e}); the harness's gated calls will wait and be denied");
            }
        }
    }
    // sbx (lane T's request T-2): create the sandbox, let it reach derm's
    // ports on the host with a rule for it alone (case 117), then attach;
    // it is removed when the harness ends, or on any way out from here (SB3).
    // E1-8: what the paths sbx cannot hold read-only are now.
    let unheld_before: Vec<(String, String)> = sbx_unheld
        .iter()
        .map(|p| (p.clone(), control_print(Path::new(p))))
        .collect();
    let mut sandbox = if p.sandbox_name.is_some() {
        match boundary::sbx::start(
            &sbx_program,
            &mut launch,
            filter.is_none() && boundary::sbx::interactive(),
        ) {
            Ok(s) => Some(s),
            Err((code, why)) => {
                // An attempt the feed can see (box test w5, BW5-7): the
                // chat's start and stop, marked as never started, with the
                // reason, so `derm watch` and the daemon's running list
                // close it at once.
                if let Some(d) = &daemon {
                    let detail = json!({
                        "boundary": a.boundary.name(),
                        "cwd": cwd,
                        "sandboxName": p.sandbox_name,
                        "notStarted": true,
                        "reason": why,
                    });
                    for (kind, summary) in [
                        (
                            "run.start",
                            format!("{} under sbx: not started", a.harness.id),
                        ),
                        (
                            "run.stop",
                            format!("{} under sbx: not started", a.harness.id),
                        ),
                    ] {
                        if let Err(e) = d.post(&event(
                            &chat,
                            a.harness.id,
                            kind,
                            summary,
                            detail.clone(),
                            None,
                        )) {
                            eprintln!("derm run: {kind} was not recorded: {e}");
                        }
                    }
                }
                return Err((code, why));
            }
        }
    } else {
        None
    };
    // The agents' user (lane V's seam), after the companion, which runs as
    // you whatever the harness runs as.
    let daemon_dir_text = dir.as_ref().map(|d| d.to_string_lossy().into_owned());
    let daemon_socket_text = daemon
        .as_ref()
        .map(|d| d.socket.to_string_lossy().into_owned());
    let harness_args_at = words_at(&launch.args, &a.rest);
    let agent_user = user::wrap_with(
        &mut launch,
        &user::Context {
            boundary: a.boundary.name(),
            chat: &chat,
            cwd: &cwd,
            folders: &p.folders,
            home: &home,
            daemon_dir: daemon_dir_text.as_deref(),
            daemon_socket: daemon_socket_text.as_deref(),
            token: token.as_deref(),
            policy: &policy_path,
            // The person's own opt-in, not "no policy file" (C39 (b)).
            own_prompt: !no_policy
                && policy_file.ask_fallback == derm_core::policy::AskFallback::Harness,
            account: account_slug.as_deref(),
            harness_args_at,
            words: &a.rest,
            ungated: a.ungated,
            #[cfg(target_os = "macos")]
            mac_account: mac_account.as_ref(),
            #[cfg(all(unix, not(target_os = "macos")))]
            mac_account: None,
            project: chat_project.as_ref().map(|(id, _)| id.as_str()),
            daemon_token: daemon.as_ref().map(|d| d.token.as_str()),
            renewal: tunnel_gate.clone(),
            sign_in_sink: daemon.as_ref().map(|d| {
                let d = RunPoster::new(d);
                let sink: derm_egress::Sink = Arc::new(move |events: Vec<Event>| {
                    for mut e in events {
                        e.source = Source::Run;
                        if let Err(err) = d.post(&e) {
                            eprintln!("derm run: a sign-in tunnel record was not recorded: {err}");
                        }
                    }
                });
                sink
            }),
        },
    )?;
    let account_exe: Option<String> = agent_user
        .as_ref()
        .and_then(|au| au.get("harnessExe"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    // Request PA-2: an agent account's chat runs with HOME in its project
    // home, so whether derm's gate runs there is the account route's answer
    // (`user::project::harness_gate`), not the person's home's.
    if let Some(au) = &agent_user {
        gate_record = Some(account_gate_record(au, claude_gate_by.is_some()));
    }
    // `derm acp` settles asks with this policy, as the hooks there do.
    let elsewhere = agent_user.is_some() || a.boundary == Boundary::Sbx;
    no_prompt_elsewhere(&mut policy_file, no_policy, elsewhere);
    // Who it runs as, once lane V's seam has decided (box test w5, BW5-16:
    // the lines before said "as you" for a chat that then ran as the
    // agents' user).
    if agent_user.is_none() && a.boundary == Boundary::None {
        eprintln!("derm run: {} runs as you", a.harness.id);
    }
    // Step P5 (lane PD, request PD-2): the harness on derm's own pty when
    // derm holds a terminal, so its screen can be read with no control
    // bytes (`derm_terminal_read`); otherwise today's path, and the start
    // line says why there is no screen.
    #[cfg(unix)]
    let pty_why: Option<&'static str> = pty::session::usable(filter.is_some()).err();
    #[cfg(not(unix))]
    let pty_why: Option<&'static str> = Some("no terminal reader on this system");
    #[cfg(unix)]
    let mut pty_session: Option<pty::session::Session> = None;
    #[cfg(unix)]
    let mut child: Option<std::process::Child> = if pty_why.is_none() {
        pty_session = Some(
            pty::session::spawn(&launch, &cwd, pty::session::Terminal::person())
                .map_err(|e| (127, format!("{}: {e}", p.program)))?,
        );
        None
    } else {
        Some(
            exec::spawn(&launch, &cwd, filter.is_some())
                .map_err(|e| (127, format!("{}: {e}", p.program)))?,
        )
    };
    #[cfg(not(unix))]
    let mut child: Option<std::process::Child> = Some(
        exec::spawn(&launch, &cwd, filter.is_some())
            .map_err(|e| (127, format!("{}: {e}", p.program)))?,
    );
    #[cfg(unix)]
    let holding = pty_session.is_some();
    #[cfg(not(unix))]
    let holding = false;
    let pid = match (&child, {
        #[cfg(unix)]
        {
            pty_session.as_ref().map(|s| s.child.id())
        }
        #[cfg(not(unix))]
        {
            None::<u32>
        }
    }) {
        (Some(c), _) => c.id(),
        (None, Some(id)) => id,
        (None, None) => return Err((1, "the harness did not start".into())),
    };
    if let Some(why) = pty_why {
        if !a.dry_run {
            say(
                holding,
                &format!(
                    "derm run: no screen for this chat ({why}): derm_terminal_read cannot show it"
                ),
            );
        }
    }
    // Fix pass 11 (Mac), MW6R5-1: a hook holds its chat's file to the token
    // in the start environment of the process this `derm run` started
    // (`gate::given`). macOS hides another program's environment when that
    // program is code-signing restricted (`CS_RESTRICT`), which every
    // platform binary is under SIP (xnu `bsd/kern/kern_sysctl.c`,
    // `sysctl_procargsx`'s `omit_env_vars`, at `f6217f8`; run on the Mac:
    // `/bin/sh` and `/usr/bin/env` 28 bytes, Claude Code's binary and node in
    // full). A harness started as a shell script that forks its program
    // leaves `/bin/sh` there, and its hooks have the file alone. This says so.
    let start_env_hidden = {
        #[cfg(target_os = "macos")]
        {
            a.boundary == Boundary::None
                && agent_user.is_none()
                && token
                    .as_deref()
                    .is_some_and(|t| start_env_hidden(pid, t, Duration::from_millis(300)))
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    };
    if start_env_hidden {
        say(holding, &start_env_note(&p.program));
    }
    // The filter starts after `run.start` is posted (below), so no record
    // of the chat reaches the daemon before the run's own start; what the
    // agent writes meanwhile waits in its pipe.
    let pipes = match child.as_mut() {
        Some(c) => (c.stdin.take(), c.stdout.take()),
        None => (None, None),
    };
    // The record keeps the shape of the command, not a key passed on it
    // (integration w1, security finding S13; the audit feed's own redactor),
    // and never the harness's own words (finding M8): with the content
    // switch on they go to a content file (case 85 as changed).
    let full_argv = recorded_argv(&p.program, &p.args, &a.rest, false, export_at.clone());
    let argv_file = match (content_days, a.dry_run) {
        (Some(days), false) => keep_argv(
            &home,
            &chat,
            days,
            &recorded_argv(&p.program, &p.args, &a.rest, true, export_at),
        ),
        _ => None,
    };
    // `dangerousFlags` is the name the daemon's `report.running` reads
    // (`run_info_of`): the words that put the agent in full access (case 83).
    let dangerous = &p.full_access;
    let mut base = json!({
        // Request PD-4: true when derm holds the chat's terminal on its own
        // pty (a screen for `derm_terminal_read`), else why not.
        "pty": match pty_why {
            None => json!(true),
            Some(why) => json!(why),
        },
        "boundary": a.boundary.name(),
        // Step P (contracts/events.md 7.1): `{id, folder}`, both "" outside
        // every project; `run.stop` repeats it with the rest of `base`.
        "project": match &chat_project {
            Some((id, folder)) => json!({"id": id, "folder": folder}),
            None => json!({"id": "", "folder": ""}),
        },
        "argv": full_argv,
        "kit": p.kit,
        "host": hostname(),
        "cwd": cwd,
        "folders": p.folders,
        "stateDirs": p.state_dirs,
        "sandboxName": p.sandbox_name,
        // The agents' user when lane V's seam started the harness as one.
        "runsAs": match (&agent_user, a.boundary == Boundary::None) {
            (Some(u), _) => u.get("user").and_then(|v| v.as_str()).map(str::to_string),
            (None, true) => Some("you".to_string()),
            (None, false) => None,
        },
        "dangerousFlags": dangerous,
        "fullAccess": !dangerous.is_empty(),
        // E1-14: the daemon answers this chat's full-access asks from here.
        "asks": p.asks_allow.then_some("allow"),
        "outsideShapeOnly": a.harness.id == "other",
        // MW6R5-1: macOS hid the started process's environment, so the
        // chat's hooks keep the light tier's rules.
        "startEnvHidden": start_env_hidden,
        // The harness's executable by its real path, so the daemon's join
        // can find the harness under a boundary's wrappers by what it execs
        // (MW5-16, review FP3-S2); null when it cannot be resolved here.
        // An agent account's chat runs the root-owned install the account
        // route checked, not what the person's PATH names (request PA-4).
        "harnessExe": match account_exe.as_deref() {
            // The same reading (a `#!` script names its interpreter, case
            // 177), from the account's checked absolute path.
            Some(exe) => account_harness_exe(exe),
            None => harness_exe(
                a.program.as_deref().unwrap_or(a.harness.command),
                std::env::var("PATH").ok().as_deref(),
            ),
        },
        // The binary a launcher starts as the harness (Codex's npm package),
        // so the join finds the harness under the launcher (MW5-28).
        "harnessChildExe": match account_exe.as_deref() {
            Some(exe) => harness_child_exe(exe, Some(ACCOUNT_PATH)),
            None => harness_child_exe(
                a.program.as_deref().unwrap_or(a.harness.command),
                std::env::var("PATH").ok().as_deref(),
            ),
        },
        // The derm that started the chat, by its real path, so the daemon
        // knows the gate's own state writes in a sandbox's tmpfs (box test
        // w6 retest 3, BW6R3-2); null when it cannot be read.
        "dermExe": derm_exe(),
        // Review 6-1, 6-6: the sbx client this run started, by its real
        // path, and the home its state is under; null outside sbx.
        "sbxExe": sbx_exe,
        "home": env.home,
        "otelExport": export,
        "acp": filter.is_some(),
        "trust": "client",
    });
    if a.boundary == Boundary::Sbx {
        // E1-8: what sbx holds read-only in the chat's folder, and what it
        // could not.
        base["sbxReadOnly"] = json!(sbx_held);
        base["sbxUnheld"] = json!(sbx_unheld);
    }
    match argv_file {
        Some(Ok(name)) => {
            base["contentKept"] = json!(true);
            base["contentFiles"] = json!([name]);
        }
        Some(Err(e)) => {
            say(
                holding,
                &format!("derm run: the argument words were not kept as content ({e})"),
            );
            base["contentFailed"] = json!(true);
        }
        None => {}
    }
    // Where the audit feed may not see io_uring operations (lane T's request
    // T-3, case 128): no boundary on Linux; srt blocks them where its
    // seccomp helper runs; sbx runs the agent on the VM's own kernel.
    let io_uring = boundary::io_uring_mark(
        a.boundary.name(),
        p.srt_settings.as_deref(),
        cfg!(target_os = "linux"),
        std::env::consts::ARCH,
    );
    if let Some(line) = io_uring.and_then(boundary::io_uring_start_line) {
        say(holding, line);
    }
    let io_uring = io_uring.map(|m| json!(m));
    // Lane T's P4-R3: whether derm's kit went on the sbx create, and why
    // not, so the record and `derm status` say whether the gate is in the VM.
    let sbx_kit = sandbox.as_ref().map(|s| s.kit_record());
    // Wave 5's records, only where a seam made one (`contracts/events.md`
    // section 5); the base's stubs make none.
    for (key, record) in [
        ("boundaryChoice", &choice.record),
        ("ioUring", &io_uring),
        ("tap", &tap_record),
        ("content", &content_record),
        ("agentUser", &agent_user),
        ("sbxKit", &sbx_kit),
        // Wave 6 (`contracts/events.md` section 6.1).
        ("tier", &tier_record),
        ("taint", &taint_record),
        // Integration w6's close (lane 6C's R1; `contracts/events.md` 6.3).
        ("broker", &chat_broker.record),
        // R7, option 1 (case 270).
        ("gate", &gate_record),
        // Step S (`contracts/events.md` 7.6): the sign-in's mode.
        ("signin", &signin_record),
    ] {
        if let Some(v) = record {
            base[key] = v.clone();
        }
    }
    if let Some(d) = &daemon {
        let summary = format!("{} under {}", a.harness.id, a.boundary.name());
        if let Err(e) = d.post(&event(
            &chat,
            a.harness.id,
            "run.start",
            summary,
            base.clone(),
            Some(pid),
        )) {
            say(
                holding,
                &format!("derm run: run.start was not recorded: {e}"),
            );
        }
    }
    // RCHK4-2 (contract C2 (5), request P3B-R4): a macOS account chat runs
    // on only once the daemon lists its own row alive; else it is stopped
    // (SIGTERM to sudo, which passes it to the helper's harness) and
    // refused after its `run.stop`. The account's lock goes here once the
    // row is listed (and an idle start's helper is past its sweep). A chat
    // that already ended (its pid is still this run's unreaped child, G2b-F3)
    // is not refused: it is waited on below and reports its own exit.
    #[cfg(target_os = "macos")]
    let refused_after_start: Option<String> = match user::macos::wire::confirm_started(pid) {
        Ok(()) => None,
        Err(why) => {
            // Review 2 L1: kill's result is read; a chat that could not be
            // stopped is said, and the lock stays until it ends (fail safe).
            let kill = |p: u32| {
                // SAFETY: kill(2) on the pid this run started and still waits on.
                if unsafe { libc::kill(p as libc::pid_t, libc::SIGTERM) } == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            };
            for line in user::macos::wire::stop_refused(pid, &why, &kill) {
                say(holding, &line);
            }
            Some(why)
        }
    };
    #[cfg(not(target_os = "macos"))]
    let refused_after_start: Option<String> = None;

    let filter_threads = match (filter, pipes.0, pipes.1) {
        (Some(f), Some(stdin), Some(stdout)) => f(Pipes {
            stdin,
            stdout,
            chat: chat.clone(),
            harness: a.harness.id.to_string(),
            token: token.clone(),
            socket: daemon.as_ref().map(|d| d.socket.clone()),
            policy: policy_path.clone(),
            policy_file: policy_file.clone(),
            policy_problem: policy_problem.clone(),
            full_access: !p.full_access.is_empty(),
            confined: a.boundary != Boundary::None,
        }),
        _ => Vec::new(),
    };

    // sbx: poll the policy log while the harness runs.
    let stop = Arc::new(AtomicBool::new(false));
    let poller = match (&daemon, &log_args) {
        (Some(d), Some(la)) => {
            let sbx_path = sbx_program.clone();
            let (socket, dtoken, la, chat, harness, stop) = (
                d.socket.clone(),
                d.token.clone(),
                la.clone(),
                chat.clone(),
                a.harness.id.to_string(),
                stop.clone(),
            );
            Some(std::thread::spawn(move || {
                let d = Daemon {
                    socket,
                    token: dtoken,
                };
                let mut last = false;
                loop {
                    if let Some(out) = exec::output_with_timeout(&sbx_path, &la, POLICY_LOG_TIMEOUT)
                    {
                        for e in differ.new_entries(&policy_log::parse(&out)) {
                            let _ = d.post(&policy_log::to_event(&e, &chat, &harness, now_ms()));
                        }
                    }
                    if last {
                        return;
                    }
                    let t = Instant::now();
                    while t.elapsed() < POLL && !stop.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    // One more poll after the stop, for what the last
                    // seconds blocked.
                    last = stop.load(Ordering::SeqCst);
                }
            }))
        }
        _ => None,
    };

    // The screen's publisher (lane PD's `put`), on the daemon's socket in
    // daemon scope, only while derm holds the terminal.
    #[cfg(unix)]
    let publisher = match (&pty_session, &daemon) {
        (Some(_), Some(d)) => Some(pty::put::Publisher::start(
            d.socket.clone(),
            d.token.clone(),
            chat.clone(),
        )),
        _ => None,
    };
    let watch = match gate_is_yours {
        true => project_files::watch::Watch::start(&a, Path::new(&cwd), acp, pid),
        false => None,
    };
    #[cfg(unix)]
    let waited = match (pty_session.as_mut(), child.as_mut()) {
        (Some(s), _) => s.wait(publisher.as_ref()),
        (None, Some(c)) => exec::wait(c),
        (None, None) => Err(std::io::Error::other("no harness")),
    };
    #[cfg(not(unix))]
    let waited = match child.as_mut() {
        Some(c) => exec::wait(c),
        None => Err(std::io::Error::other("no harness")),
    };
    let ended = watch.and_then(project_files::watch::Watch::end);
    if let Some((why, fix)) = &ended {
        // The agent may have left the cursor in a line of its own.
        eprintln!("\nderm run: ended this chat, since {why}: {fix}");
    }
    let status = waited.map_err(|e| (1, format!("waiting for {}: {e}", p.program)))?;
    #[cfg(unix)]
    let screens = publisher.map(|pb| {
        let st = pb.finish(Duration::from_secs(2));
        json!({"sent": st.sent, "refused": st.refused, "failed": st.failed, "replaced": st.replaced})
    });
    #[cfg(not(unix))]
    let screens: Option<serde_json::Value> = None;
    let (code, signal) = exec::code(&status);
    // The chat's broker ends with its harness, before `run.stop`: its values
    // leave memory with it, and its last records are posted first.
    if let Some(e) = chat_broker.egress.take() {
        e.stop();
    }
    // The agents' user's bridge (lane V) ends with the harness.
    // LOG-1: read before the bridge goes.
    let bridge_refused = user::bridge_refused();
    // G2a line 6 (R3-L1): how the bridge placed and dropped connections.
    let bridge_counts = user::bridge_counts();
    user::finish();
    // The sandbox goes before `run.stop`, so no VM writes into the project
    // after its chat has stopped (SB3).
    let sandbox_removed = sandbox.take().map(|s| match s.remove() {
        Ok(()) => true,
        Err(e) => {
            eprintln!("derm run: {e}");
            false
        }
    });
    // E1-8: the sandbox is gone, so nothing in it writes any more; which of
    // the paths it could write did it make or change.
    let control_changed: Vec<String> = unheld_before
        .iter()
        .filter(|(p, before)| control_print(Path::new(p)) != *before)
        .map(|(p, _)| p.clone())
        .collect();
    if !control_changed.is_empty() {
        eprintln!(
            "derm run: this chat made or changed, from inside the sandbox, what git or an agent reads and runs later in your project: {}. Read it before you run git or an agent there.",
            control_changed.join(", ")
        );
    }
    if let Some(c) = cleanup.companion.as_mut() {
        exec::stop_companion(c, Duration::from_secs(2));
    }
    // The filter's threads end when the harness's stdout closes; the one
    // reading derm's own stdin may wait for the client, so it is not joined
    // past a short grace.
    let grace = Instant::now() + Duration::from_millis(500);
    for t in filter_threads {
        while !t.is_finished() && Instant::now() < grace {
            std::thread::sleep(Duration::from_millis(10));
        }
        if t.is_finished() {
            let _ = t.join();
        }
    }
    stop.store(true, Ordering::SeqCst);
    if let Some(t) = poller {
        let _ = t.join();
    }
    if let Some(d) = &daemon {
        let mut detail = base;
        detail["exitCode"] = json!(status.code());
        // Request PD-4 (contracts/events.md 7.3): the screens `put` sent.
        if let Some(sc) = &screens {
            detail["screens"] = sc.clone();
        }
        detail["signal"] = json!(signal);
        // MS-6 (S Mac test, M5): under srt the process waited on is srt's
        // own node, which exits 0 for a child killed by SIGINT or SIGTERM and
        // 1 for any other signal, printing "Process killed by signal" (srt
        // 0.0.81 `dist/cli.js:483-499`), so the code and signal above are
        // srt's, not the harness's.
        if a.boundary.name() == "srt" {
            detail["exitOf"] = json!("srt");
        }
        if let Some((why, _)) = &ended {
            detail["endedByDerm"] = json!(why);
        }
        // LOG-1: hooks the chat's bridge turned away, whose records are not
        // in this log.
        if bridge_refused > 0 {
            detail["bridgeRefused"] = json!(bridge_refused);
            eprintln!("derm run: this chat's bridge turned away {bridge_refused} connections (too many at once), so some of its gate records may be missing from the log");
        }
        if let Some(c) = &bridge_counts {
            detail["bridge"] = c.clone();
        }
        detail["durationMs"] = json!(started.elapsed().as_millis() as u64);
        if let Some(removed) = sandbox_removed {
            detail["sandboxRemoved"] = json!(removed);
        }
        if !control_changed.is_empty() {
            detail["sbxControlChanged"] = json!(control_changed);
        }
        let summary = format!(
            "{} under {} ended, code {code}",
            a.harness.id,
            a.boundary.name()
        );
        let stop_event = event(&chat, a.harness.id, "run.stop", summary, detail, Some(pid));
        let posted = match d.post(&stop_event) {
            // The daemon restarted during the run and its token rotated
            // (box test w1, BX8): read the token file again, and post once
            // more under daemon scope, marked so the log says why.
            Err(e) if e.contains("bad token") => {
                let mut again = stop_event.clone();
                again.detail["daemonRestarted"] = json!(true);
                d.post_after_restart(&again)
                    .map_err(|e2| format!("{e}; after reading the token again: {e2}"))
            }
            other => other,
        };
        if let Err(e) = posted {
            eprintln!("derm run: run.stop was not recorded: {e}");
        }
    }
    drop(cleanup);
    if let Some(why) = refused_after_start {
        return Err((1, why));
    }
    // An agent may say that all went well when it is told to end.
    if ended.is_some() && code == 0 {
        return Ok(1);
    }
    Ok(code)
}

/// Step S3: the renewal ask a sign-in route holds a CONNECT for. It asks
/// the daemon's approver only for the harness's own sign-in host (not for
/// another host the route passes, such as Codex's ChatGPT backend), and
/// answers within `by`, the harness's own wait less a margin (note CF
/// section 4).
fn renewal_gate(
    socket: PathBuf,
    token: String,
    chat: String,
    harness_id: String,
    account: Option<String>,
    by: Duration,
) -> derm_egress::PassGate {
    Arc::new(move |host: &str, port: u16| {
        let target = format!("{host}:{port}");
        if !harness::sign_in_hosts(&harness_id).contains(&target.as_str()) {
            return Ok(false);
        }
        let t0 = Instant::now();
        let ask = crate::signin::StartAsk {
            service: crate::signin::service_of(&harness_id).map(str::to_string),
            account: account.clone(),
            secrets: Vec::new(),
        };
        let line =
            crate::signin::ask_line(&chat, &harness_id, &ask, crate::signin::At::Renewal, by);
        let got = crate::signin::ask_daemon(&socket, &token, &line, by);
        let shown = renewal_card_shown(&got);
        decide_renewal(t0.elapsed(), by, got)
            .map(|()| true)
            .map_err(|why| derm_egress::Refused { why, asked: shown })
    })
}

/// G2b PA-12 (L-D): the agent account a chat's sign-in asks name (the start
/// ask and step S3's renewal ask): Linux's (`linux`), or the macOS account
/// `run_io` decided (`mac`), both `derm-<slug>`. The daemon keys a
/// renewal's one card and its quiet window by service and account
/// (`derm-daemon/src/approver/signin.rs`), and its card names the account.
pub(crate) fn sign_in_ask_account(linux: Option<&str>, mac: Option<&str>) -> Option<String> {
    linux.or(mac).map(str::to_string)
}

/// G2b PA-12f: the gate a macOS account chat's tunnel holds when PR-10
/// showed its harness's renewal lost there. Every CONNECT to the harness's
/// own sign-in host is refused before any dial, with no card (no one is
/// asked), for `why` (PA-12f's line); any other host the route passes
/// (Codex's ChatGPT backend, BT-13) goes by, as with step S3's ask.
pub(crate) fn refused_renewal_gate(harness_id: String, why: String) -> derm_egress::PassGate {
    Arc::new(move |host: &str, port: u16| {
        let target = format!("{host}:{port}");
        if !harness::sign_in_hosts(&harness_id).contains(&target.as_str()) {
            return Ok(false);
        }
        Err(derm_egress::Refused {
            why: format!("derm: {why}"),
            asked: false,
        })
    })
}

/// P2B-7 (P2 box test): whether a renewal's ask put a card to anyone. The
/// quiet window refuses with no card, no approver means no one saw one, and
/// an ask that did not reach the daemon showed nothing; the approver's no, a
/// timeout and a late yes followed a card (the daemon's `signin.ask` `by`,
/// `contracts/events.md` 7.6).
pub(crate) fn renewal_card_shown(got: &Result<crate::signin::Answer, String>) -> bool {
    match got {
        Ok(a) => !a.quiet && a.by != "none",
        Err(_) => false,
    }
}

/// `run.start`'s `signin` (contracts/events.md 7.6).
pub(crate) fn signin_run_record(
    service: &str,
    m: crate::signin::Resolved,
    asked: bool,
    gate: bool,
    on_route: bool,
) -> serde_json::Value {
    json!({
        "service": service,
        "mode": m.mode.as_str(),
        "why": m.why.as_str(),
        "asked": asked,
        // Review SR-6: only where derm is on the renewal's route.
        "renewalAsk": gate && on_route,
    })
}

/// Step S3's verdict on a renewal ask: a yes that came after `by` refuses
/// this attempt, never forwards it (S-C8: the harness may already have given
/// up, and a request it abandoned loses the rotated token, BT-8's class); a
/// no, a timeout, the quiet window and a failed ask refuse it too, and say
/// why. A refusal is a refused CONNECT and nothing else.
pub(crate) fn decide_renewal(
    took: Duration,
    by: Duration,
    got: Result<crate::signin::Answer, String>,
) -> Result<(), String> {
    match got {
        Ok(a) if a.yes && took <= by => Ok(()),
        Ok(a) if a.yes => Err(format!(
            "derm: the yes came after {} s, past this renewal's {} s; this attempt is refused and the harness tries again",
            took.as_secs(),
            by.as_secs()
        )),
        Ok(a) if a.quiet => Err(
            "derm: renewals of this sign-in are refused with no card for 10 minutes after one was refused or unanswered (ask mode)".into(),
        ),
        Ok(a) => Err(match a.by.as_str() {
            // S box test Look out for 17: the card's own time (review
            // SR2-7), the answer-by less the margin, not derm run's.
            "timeout" => format!(
                "derm: no one answered this renewal in {} s (ask mode)",
                by.saturating_sub(crate::signin::RENEWAL_MARGIN).as_secs()
            ),
            "approver" => "derm: the approver said no to this renewal (ask mode)".into(),
            _ => "derm: no approver is connected to answer this renewal (ask mode)".into(),
        }),
        Err(e) => Err(format!("derm: the renewal ask did not reach the approver ({e})")),
    }
}

/// Whether an agent account's chat renews its sign-in on derm's own route,
/// its tunnel (case 283): a Linux account chat, and since G2b's PA-10 a
/// macOS one (`user::macos::wire::sign_in_into`), for a harness with a
/// sign-in host.
pub(crate) fn account_on_sign_in_route(
    linux_account: bool,
    mac_account: bool,
    harness_id: &str,
) -> bool {
    (linux_account || mac_account) && !harness::sign_in_hosts(harness_id).is_empty()
}

/// Step S's start line for a chat that uses a sign-in: its mode and why,
/// and what derm can gate. Where derm is not on the renewal's route (a
/// person's own unbrokered chat, srt's proxy, sbx), it says derm gates only
/// the start (S-C7); where a harness is not shown to keep its store through
/// a refused renewal, it says its renewals run in auto mode, and why (call
/// 31). `renewal_refused`: G2b PA-12f's line, where the route refuses each
/// renewal.
#[allow(clippy::too_many_arguments)]
pub(crate) fn signin_start_line(
    service: &str,
    m: crate::signin::Resolved,
    on_route: bool,
    renewal_asks: bool,
    boundary: &str,
    dry_run: bool,
    start_asked: Option<&str>,
    renewal_refused: Option<&str>,
) -> String {
    use crate::signin::Mode;
    let head = format!(
        "derm run: sign-in: {service} in {} mode ({})",
        m.mode.as_str(),
        m.why.as_str()
    );
    // Review SR-9: a secret in ask mode asks at the start of a chat whose
    // sign-in is in auto mode.
    let start = match (m.mode, start_asked) {
        (_, Some(w)) if dry_run => format!("a run asks the approver about {w} before it starts"),
        (_, Some(w)) => format!("the approver said yes to {w} at its start"),
        (Mode::Auto, None) => "derm asks nothing at its start".to_string(),
        (Mode::Ask, None) if dry_run => "a run asks the approver before it starts".to_string(),
        (Mode::Ask, None) => "the approver said yes to its start".to_string(),
    };
    let route = match boundary {
        "srt" => "through srt's proxy",
        "sbx" => "inside sbx",
        _ => "straight to the vendor",
    };
    let tail = if !on_route {
        format!("; derm could gate only its start here: this chat renews its sign-in {route}, a route derm is not on")
    } else if let Some(line) = renewal_refused {
        // G2b PA-12f: in either mode.
        format!("; each renewal through derm's route is refused: {line}")
    } else if m.mode == Mode::Auto {
        "; its renewals pass derm's route with no ask".to_string()
    } else if renewal_asks {
        // Review SR2-7: the card's own time, the answer-by less the margin.
        format!(
            "; each renewal through derm's route asks too, answered within {} s, and one refused or unanswered leaves the sign-in as it was",
            crate::signin::answer_by(service)
                .map_or(0, |d| d.saturating_sub(crate::signin::RENEWAL_MARGIN).as_secs())
        )
    } else {
        format!(
            "; {}",
            crate::signin::renewal_ask_built(service)
                .err()
                .unwrap_or("its renewals run in auto mode")
        )
    };
    format!("{head}; {start}{tail}")
}

/// `run.start`'s `gate` for an agent account's chat (request PA-2):
/// `expected` when derm's gate runs there and blocks (Claude Code's
/// `--settings` registration, or the account route's own answer), and
/// `route`, the route's `agentUser.gate.how` (`user::project::Gate`). The
/// daemon's `noGateRecord` check reads `route` (review F6R-1).
pub(crate) fn account_gate_record(
    agent_user: &serde_json::Value,
    claude_gate: bool,
) -> serde_json::Value {
    let route = agent_user
        .pointer("/gate/expected")
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    json!({
        "expected": claude_gate || route,
        "route": agent_user.pointer("/gate/how").cloned().unwrap_or(serde_json::Value::Null),
    })
}

#[cfg(test)]
mod tests {
    /// derm's hooks name this derm on the line of a gated account's Codex, and stand there
    /// only after derm's first words.
    #[test]
    fn no_other_derm_is_named_for_an_accounts_codex() {
        assert!(!super::looks_for_a_derm("codex", true, &[]));
        assert!(super::looks_for_a_derm("codex", false, &[]));
        assert!(super::looks_for_a_derm("pi", true, &[]));
    }

    /// I-4 (RCHK4-3, contract C5): in a macOS agent account's chat Codex's
    /// export stands down through `Applied::StoodDown`, so `run.start`
    /// records why and the plan carries no export (no header variable with
    /// the chat token); Claude Code's export is still wired. Built on every
    /// system: the decision is not the platform's.
    #[test]
    fn i4_codex_export_stands_down_in_a_macos_account_chat_and_says_why() {
        let token = "ab".repeat(32);
        let rest = vec!["exec".to_string(), "hi".to_string()];
        let mut p = plan::Plan {
            program: "codex".into(),
            args: rest.clone(),
            ..Default::default()
        };
        let before = p.clone();
        let (what, range) = wire_export_in(
            &mut p,
            &rest,
            "codex",
            Some("http://127.0.0.1:4318"),
            Some(&token),
            None,
            false,
            false,
            Some(MAC_SCRIPT),
        );
        assert_eq!(what, json!(format!("stood down: {CODEX_ON_MAC_ACCOUNT}")));
        assert!(range.is_none());
        assert_eq!(p, before, "nothing of the export reaches the plan");
        // Claude Code in the same chat: wired, not stood down.
        let mut c = plan::Plan {
            program: "claude".into(),
            args: vec!["-p".into(), "hi".into()],
            ..Default::default()
        };
        let crest = c.args.clone();
        let (what, _) = wire_export_in(
            &mut c,
            &crest,
            "claude-code",
            Some("http://127.0.0.1:4318"),
            Some(&token),
            None,
            false,
            false,
            Some(MAC_SCRIPT),
        );
        assert!(
            !what.as_str().unwrap_or("").starts_with("stood down"),
            "{what}"
        );
    }

    const MAC_SCRIPT: &str = "/private/var/lib/derm/agents/max/chats/c1/otel-headers.sh";

    /// P3B-R4 (part 4a, red first; p3b Look out 4): Claude Code's export in
    /// a macOS account chat put the chat token in
    /// `OTEL_EXPORTER_OTLP_HEADERS`, which the helper's `chat_env` drops
    /// (C5), so the receiver refused the export. Contract C5: "Claude
    /// Code's export takes it by `otelHeadersHelper`, its script in the
    /// chat's own folder". The plan names that script in the last
    /// `--settings` (with the user's own block kept), and carries the token
    /// nowhere: not in the header variable, not on argv.
    #[test]
    fn p3b_r4_claude_codes_export_in_a_macos_account_chat_names_the_chat_folders_script() {
        let token = "cd".repeat(32);
        let mut c = plan::Plan {
            program: "claude".into(),
            args: vec!["--settings".into(), r#"{"model":"x"}"#.into(), "-p".into()],
            ..Default::default()
        };
        let rest = c.args.clone();
        let (what, _) = wire_export_in(
            &mut c,
            &rest,
            "claude-code",
            Some("http://127.0.0.1:4318"),
            Some(&token),
            None,
            false,
            false,
            Some(MAC_SCRIPT),
        );
        assert_eq!(
            what,
            json!("claude-code, token through otelHeadersHelper in the chat's own folder")
        );
        assert!(
            c.env_set
                .iter()
                .all(|(k, v)| !k.contains("HEADERS") && !v.contains(&token)),
            "{:?}",
            c.env_set
        );
        assert!(c.args.iter().all(|a| !a.contains(&token)), "{:?}", c.args);
        // The export's block, a copy of the user's with the helper added
        // (`settings_with_helper`, as for a chat as the person).
        let ours: Vec<serde_json::Value> = c
            .args
            .windows(2)
            .filter(|w| w[0] == "--settings")
            .filter_map(|w| serde_json::from_str::<serde_json::Value>(&w[1]).ok())
            .filter(|v| v.get("otelHeadersHelper").is_some())
            .collect();
        assert_eq!(ours.len(), 1, "{:?}", c.args);
        assert_eq!(ours[0]["otelHeadersHelper"], MAC_SCRIPT);
        assert_eq!(ours[0]["model"], "x", "the user's own block is kept");
        // A last `--settings` that is a file path: the export stands down
        // rather than put the token in the environment.
        let mut f = plan::Plan {
            program: "claude".into(),
            args: vec!["--settings".into(), "/x/s.json".into()],
            ..Default::default()
        };
        let frest = f.args.clone();
        let (what, _) = wire_export_in(
            &mut f,
            &frest,
            "claude-code",
            Some("http://127.0.0.1:4318"),
            Some(&token),
            None,
            false,
            false,
            Some(MAC_SCRIPT),
        );
        assert_eq!(what, json!(format!("stood down: {MAC_CLAUDE_SETTINGS}")));
        assert!(f.env_set.iter().all(|(_, v)| !v.contains(&token)));
    }

    /// Review F6R-1: the daemon's `noGateRecord` check finds an account
    /// Codex chat by `gate.route`; this is the record `derm run` writes from
    /// the route's own `Gate`, as `user/chat.rs` puts it in `agentUser`.
    /// Agent accounts are Linux only, as `user::project` is.
    #[cfg(target_os = "linux")]
    #[test]
    fn f6r_1_an_account_codex_chats_gate_route_is_session_flags() {
        let g = super::user::project::harness_gate("codex", "/usr/local/bin/derm", None, None);
        let au = serde_json::json!({"gate": {"expected": g.expected, "how": g.how}});
        let rec = super::account_gate_record(&au, false);
        assert_eq!(
            rec["route"],
            serde_json::json!(derm_core::policy::GATE_ROUTE_SESSION_FLAGS)
        );
        assert_eq!(rec["expected"], serde_json::json!(false));
        // Claude Code's `--settings` gate makes it expected.
        assert_eq!(
            super::account_gate_record(&au, true)["expected"],
            serde_json::json!(true)
        );
    }

    #[test]
    fn br_2_an_account_chats_claude_code_gate_is_derms_root_copy_not_the_persons() {
        let person = || Some("/home/opone/derm/target/release/derm".to_string());
        let root = || Ok::<_, String>("/usr/local/bin/derm".to_string());
        assert_eq!(
            super::claude_gate_derm(true, person, root).unwrap(),
            "/usr/local/bin/derm"
        );
        assert_eq!(
            super::claude_gate_derm(false, person, root).unwrap(),
            "/home/opone/derm/target/release/derm"
        );
        // No root copy: the account chat does not start, and the person's
        // path is never the fallback.
        let none = || Err::<String, _>("no root copy".to_string());
        assert_eq!(
            super::claude_gate_derm(true, person, none).unwrap_err(),
            "no root copy"
        );
        assert!(super::claude_gate_derm(false, || None, root).is_err());
    }

    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    /// Fix pass 7 (FP6-R3): a derm Homebrew installed registers its chat
    /// gate by the `opt` link, which `brew upgrade` keeps, not the keg it
    /// removes.
    #[cfg(unix)]
    #[test]
    fn fp7_derm_runs_gate_names_a_homebrew_derm_by_its_opt_link() {
        let root = std::env::temp_dir().join(format!("derm-fp7-opt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let prefix = std::fs::canonicalize(&root).unwrap();
        let bin = prefix.join("Cellar/derm/1.2.3/bin");
        std::fs::create_dir_all(&bin).unwrap();
        for d in [
            prefix.clone(),
            prefix.join("Cellar"),
            prefix.join("Cellar/derm"),
            prefix.join("Cellar/derm/1.2.3"),
            bin.clone(),
        ] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let real = bin.join("derm");
        std::fs::write(&real, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();
        let opt = prefix.join("opt");
        std::fs::create_dir_all(&opt).unwrap();
        std::fs::set_permissions(&opt, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("../Cellar/derm/1.2.3", opt.join("derm")).unwrap();
        crate::connect::gate::TEST_SELF.with(|t| *t.borrow_mut() = Some(real.clone()));
        let got = gate_exe();
        crate::connect::gate::TEST_SELF.with(|t| *t.borrow_mut() = None);
        assert_eq!(got, Some(opt.join("derm/bin/derm").display().to_string()));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// MW5-32's Linux half: a missing `~/.codex` and `config.toml` are made
    /// (0700 and 0600, empty); nothing that exists is changed, a link to a
    /// file elsewhere included.
    #[cfg(unix)]
    #[test]
    fn mw5_32_codexs_missing_config_is_made_empty_before_srt() {
        use std::os::unix::fs::symlink;
        let d = std::env::temp_dir().join(format!("derm-mw532-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let made = codex_home_for_srt(&d).unwrap();
        assert_eq!(made.len(), 2, "{made:?}");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&d.join(".codex")), 0o700);
        assert_eq!(mode(&d.join(".codex/config.toml")), 0o600);
        assert_eq!(
            std::fs::read(d.join(".codex/config.toml")).unwrap().len(),
            0
        );
        // Again: nothing more to make, and a config with content is kept.
        std::fs::write(d.join(".codex/config.toml"), "model = \"x\"\n").unwrap();
        assert!(codex_home_for_srt(&d).unwrap().is_empty());
        assert_eq!(
            std::fs::read_to_string(d.join(".codex/config.toml")).unwrap(),
            "model = \"x\"\n"
        );
        // A link in its place, even a dangling one, is left alone.
        std::fs::remove_file(d.join(".codex/config.toml")).unwrap();
        symlink(d.join("elsewhere.toml"), d.join(".codex/config.toml")).unwrap();
        assert!(codex_home_for_srt(&d).unwrap().is_empty());
        assert!(!d.join("elsewhere.toml").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// FP8-S2: each submodule's git folder is found, nested and with a
    /// slashed name, never through a link.
    #[cfg(unix)]
    #[test]
    fn fp8_s2_submodule_git_folders_are_found() {
        let d = std::env::temp_dir().join(format!("derm-fp8-mods-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let m = d.join(".git/modules");
        for (dir, file) in [
            ("sub", "config"),
            ("sub/modules/inner", "HEAD"),
            ("a/b", "config"),
        ] {
            std::fs::create_dir_all(m.join(dir)).unwrap();
            std::fs::write(m.join(dir).join(file), "").unwrap();
        }
        let elsewhere = d.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("config"), "").unwrap();
        std::os::unix::fs::symlink(&elsewhere, m.join("linked")).unwrap();
        let got = git_module_dirs(&d);
        let want: Vec<String> = ["a/b", "sub", "sub/modules/inner"]
            .iter()
            .map(|x| m.join(x).to_string_lossy().into_owned())
            .collect();
        assert_eq!(got, want);
        assert!(git_module_dirs(&elsewhere).is_empty());
        // FP8R-5: the worktree configs too, and each module's three files.
        std::fs::create_dir_all(d.join(".git/worktrees/w1")).unwrap();
        let c = git_controls(&d);
        for want in [
            d.join(".git/config.worktree"),
            d.join(".git/worktrees/w1/config.worktree"),
            m.join("sub/config"),
            m.join("sub/hooks"),
            m.join("sub/config.worktree"),
            m.join("a/b/hooks"),
        ] {
            assert!(
                c.contains(&want.to_string_lossy().into_owned()),
                "{want:?} {c:?}"
            );
        }
        assert!(git_controls(&elsewhere).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// FP5R-6: the resolver follows a linked folder, a link at the leaf
    /// whose target does not exist yet, `..` after a link, and stops on a
    /// loop.
    #[cfg(unix)]
    #[test]
    fn fp5r_6_a_path_is_resolved_through_every_link() {
        use std::os::unix::fs::symlink;
        let d = std::env::temp_dir().join(format!("derm-fp6-real-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("real/claude")).unwrap();
        std::fs::create_dir_all(d.join("home")).unwrap();
        let d = std::fs::canonicalize(&d).unwrap();
        symlink(d.join("real/claude"), d.join("home/.claude")).unwrap();
        // A file not there yet, under a linked folder.
        assert_eq!(
            real_path_lenient(&d.join("home/.claude/.credentials.json")),
            Some(d.join("real/claude/.credentials.json"))
        );
        // A dangling link at the leaf: a write through it makes its target.
        symlink("../elsewhere/creds", d.join("real/claude/creds")).unwrap();
        assert_eq!(
            real_path_lenient(&d.join("home/.claude/creds")),
            Some(d.join("real/elsewhere/creds"))
        );
        // `..` after a link climbs from where the link led.
        assert_eq!(
            real_path_lenient(&d.join("home/.claude/../x")),
            Some(d.join("real/x"))
        );
        // No link: itself.
        assert_eq!(
            real_path_lenient(&d.join("home/plain")),
            Some(d.join("home/plain"))
        );
        // A loop, and a relative path.
        symlink(d.join("loop"), d.join("loop")).unwrap();
        assert_eq!(real_path_lenient(&d.join("loop/x")), None);
        assert_eq!(real_path_lenient(Path::new("rel/x")), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn chat_ids_are_valid_and_distinct() {
        let a = new_chat_id();
        assert!(args::valid_chat(&a), "{a}");
        assert_ne!(a, new_chat_id());
    }

    #[cfg(unix)]
    #[test]
    fn the_settings_file_is_private_and_never_follows_a_link() {
        let dir = std::env::temp_dir().join(format!("derm-run-w-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let f = dir.join("srt/c.json");
        write_private(&f, "{}").unwrap();
        assert_eq!(
            std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(f.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        write_private(&f, "{\"a\":1}").unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "{\"a\":1}");
        // A link planted at the file's place is refused, its target untouched.
        let target = dir.join("target");
        std::fs::write(&target, "keep").unwrap();
        std::fs::remove_file(&f).unwrap();
        std::os::unix::fs::symlink(&target, &f).unwrap();
        assert!(write_private(&f, "x").is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn usage_errors_exit_2() {
        assert_eq!(main(&[]), 2);
        // Since case 129, `derm run pi` with no `--boundary` depends on the
        // machine (lane T's request T-4); a flag with no value is a usage
        // error everywhere. The no-boundary paths are tested with a fake
        // machine in `boundary/tests.rs`.
        assert_eq!(main(&["pi".into(), "--boundary".into()]), 2);
        assert_eq!(
            main(&[
                "pi".into(),
                "--boundary".into(),
                "none".into(),
                "--cwd".into(),
                "/nonexistent/x".into()
            ]),
            2
        );
    }
}

/// `derm run` end to end against the scripted fake daemon
/// (`derm_audit_linux::client::fake`) and fake `pi` and `srt` scripts.
#[cfg(test)]
mod end_to_end {
    use super::*;
    #[cfg(unix)]
    use derm_audit_linux::client::fake;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    /// Writes an executable script from a child process, so this test
    /// process never holds the file open for write. A thread of another test
    /// that forks keeps a copy of every open descriptor until it execs, and
    /// exec of a file open for write fails with ETXTBSY ("Text file busy",
    /// os error 26): the flake lane Z saw in `boundary/probe.rs` on `f90d0ab`, reproduced outside
    /// derm (3 of 3,000 execs with a direct write, 0 of 3,000 written from a
    /// child). The same cause as W-F1's lock test.
    #[cfg(unix)]
    fn script(dir: &Path, name: &str, body: &str) -> String {
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let p = bin.join(name);
        let mut w = std::process::Command::new("/bin/sh")
            .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
            .arg(&p)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(
            &mut w.stdin.take().unwrap(),
            format!("#!/bin/sh\n{body}\n").as_bytes(),
        )
        .unwrap();
        assert!(w.wait().unwrap().success());
        p.to_string_lossy().into_owned()
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[cfg(unix)]
    struct Setup {
        fake: fake::Fake,
        work: PathBuf,
        env: RunEnv,
    }

    #[cfg(unix)]
    fn setup(name: &str) -> Setup {
        let fake = fake::start(&format!("run-{name}"), fake::Mode::Normal);
        let work = fake.dir.join("work dir");
        std::fs::create_dir_all(&work).unwrap();
        let out = fake.dir.join("seen");
        // The fake pi writes what it was given and exits 3.
        let pi = script(
            &fake.dir,
            "pi",
            &format!(
                "{{ echo \"token=$DERM_CHAT_TOKEN\"; echo \"chat=$DERM_CHAT_ID\"; echo \"otlp=$DERM_OTLP_ENDPOINT\"; \
                 echo \"boundary=$DERM_BOUNDARY\"; echo \"proxy=$NODE_USE_ENV_PROXY\"; echo \"pwd=$(pwd)\"; \
                 for a in \"$@\"; do echo \"arg=$a\"; done; }} > '{}'; exit 3",
                out.display()
            ),
        );
        // The fake srt checks its settings file is private, keeps a copy,
        // and runs what follows `--` with `pi` pointed at the fake.
        let srt = script(
            &fake.dir,
            "srt",
            &format!(
                "[ \"$1\" = --settings ] || exit 90; f=\"$2\"; [ \"$3\" = -- ] || exit 91; \
                 m=$(stat -c %a \"$f\" 2>/dev/null || stat -f %Lp \"$f\"); [ \"$m\" = 600 ] || exit 92; cp \"$f\" '{}/settings.copy'; \
                 shift 4; exec '{pi}' \"$@\"",
                fake.dir.display()
            ),
        );
        // srt's own dependencies, for the preflight (BX4), outside /tmp:
        // srt can write /tmp, so a copy there is refused (review R3).
        let deps = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/derm-test-deps")
            .join(format!("{name}-{}", std::process::id()));
        std::fs::create_dir_all(&deps).unwrap();
        for b in ["bwrap", "socat", "rg"] {
            script(&deps, b, "exit 0");
        }
        // Step S (call 25): a chat started with no terminal asks the approver
        // for its sign-in by default. These tests start harnesses as a script
        // would, so their person has set the three sign-ins to auto, as `derm
        // signin mode <service> auto` writes it; the ask has its own tests.
        signin_auto(&fake.dir, "");
        let env = RunEnv {
            socket: Some(fake.socket.clone()),
            home: Some(fake.dir.to_string_lossy().into_owned()),
            gateway: None,
            programs: vec![("pi".into(), pi), ("srt".into(), srt)],
            policy: None,
            path: deps.join("bin").to_string_lossy().into_owned(),
            userns: None,
            bwrap_profile: false,
            goose_mode: None,
            cline_responder: None,
        };
        Setup { fake, work, env }
    }

    /// The person's settings with the three sign-ins in auto mode, and
    /// `more` (comma-led keys) beside them.
    #[cfg(unix)]
    fn signin_auto(home: &Path, more: &str) {
        use std::os::unix::fs::PermissionsExt;
        let d = home.join(".derm");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        let p = d.join("settings.json");
        std::fs::write(
            &p,
            format!(
                r#"{{"version":1,"signin":{{"claude-code":"auto","codex":"auto","pi":"auto"}}{more}}}"#
            ),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[cfg(unix)]
    fn seen(st: &Setup) -> String {
        std::fs::read_to_string(st.fake.dir.join("seen")).unwrap_or_default()
    }

    #[cfg(unix)]
    fn events(st: &Setup) -> Vec<serde_json::Value> {
        st.fake
            .lines()
            .into_iter()
            .filter(|l| l["op"] == "event")
            .map(|l| l["event"].clone())
            .collect()
    }

    #[cfg(unix)]
    #[test]
    fn run_records_never_hold_a_secret_from_the_harness_argv() {
        // Integration w1, security finding S13: a key passed to the harness
        // on its command line would sit in the activity log for 7 days.
        // Its own fake folder: `setup` names the folder after this label and
        // the process id, so two tests sharing a label race.
        let st = setup("none-redact");
        let cwd = st.work.to_string_lossy().into_owned();
        let secret = format!("sk-ant-{}", "x".repeat(24));
        run(
            &s(&[
                "pi",
                "--boundary",
                "none",
                "--chat",
                "chat-r",
                "--cwd",
                &cwd,
                "--",
                "--api-key",
                &secret,
                "--model=sk-ant-inline-secret-value-0001",
            ]),
            &st.env,
        )
        .unwrap();
        let ev = events(&st);
        assert_eq!(ev[0]["kind"], "run.start");
        let all = serde_json::to_string(&ev).unwrap();
        assert!(!all.contains(&secret), "{all}");
        assert!(!all.contains("sk-ant-inline"), "{all}");
        assert!(all.contains("--api-key"), "{all}");
    }

    #[cfg(unix)]
    #[test]
    fn the_harness_exe_is_the_programs_real_path() {
        let dir = std::env::temp_dir().join(format!("derm-hexe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::create_dir_all(dir.join("versions")).unwrap();
        let real = dir.join("versions/claude-9.9.9");
        std::fs::write(&real, [0x7f, b'E', b'L', b'F']).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&real, dir.join("bin/claude")).unwrap();
        let path = format!("relative:{}", dir.join("bin").display());
        let want = std::fs::canonicalize(&real)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(harness_exe("claude", Some(&path)), Some(want.clone()));
        let linked = dir.join("bin/claude").to_string_lossy().into_owned();
        assert_eq!(harness_exe(&linked, None), Some(want));
        assert_eq!(harness_exe("claude", None), None);
        assert_eq!(harness_exe("not-there-derm", Some(&path)), None);
        // A `#!/usr/bin/env node` script is named by the interpreter the
        // kernel runs, as the OS feeds record it.
        let node = dir.join("bin/node-9");
        std::fs::write(&node, [0x7f, b'E', b'L', b'F']).unwrap();
        std::fs::set_permissions(&node, std::fs::Permissions::from_mode(0o755)).unwrap();
        let script = dir.join("versions/cli.js");
        std::fs::write(
            &script,
            "#!/usr/bin/env -S node-9 --no-warnings\nconsole.log(1)\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&script, dir.join("bin/codex")).unwrap();
        let want_node = std::fs::canonicalize(&node)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(harness_exe("codex", Some(&path)), Some(want_node.clone()));
        let direct = dir.join("versions/direct.sh");
        std::fs::write(&direct, format!("#!{}\n", node.display())).unwrap();
        assert_eq!(
            harness_exe(&direct.to_string_lossy(), Some(&path)),
            Some(want_node)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// BT-10 (P box test, medium; red first): an account chat's OTel
    /// headers helper sat in the person's runtime folder, which the account
    /// cannot enter, so Claude Code exported nothing.
    #[test]
    fn bt_10_an_account_chat_gets_no_helper_in_the_persons_folder() {
        let d = Path::new("/home/p/.derm/run/derm/otel-helper/derm-x");
        assert_eq!(export_helper_dir(true, false, d), Some(d));
        assert_eq!(export_helper_dir(true, true, d), None);
        assert_eq!(export_helper_dir(false, false, d), None);
    }

    /// BT-14 (P box test, low; red first): `run.start`'s `harnessExe` was
    /// null for an npm harness on an agent account: `#!/usr/bin/env node`
    /// was resolved with no `PATH`. The account's own `PATH` is the one.
    #[cfg(unix)]
    #[test]
    fn bt_14_an_account_harness_script_names_its_interpreter_on_the_accounts_path() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("dbt14-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let script = d.join("launcher.js");
        std::fs::write(&script, "#!/usr/bin/env sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let want = ACCOUNT_PATH
            .split(':')
            .map(|p| std::path::Path::new(p).join("sh"))
            .find(|p| p.exists())
            .and_then(|p| std::fs::canonicalize(p).ok())
            .map(|p| p.to_string_lossy().into_owned());
        assert!(want.is_some());
        assert_eq!(account_harness_exe(script.to_str().unwrap()), want);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Box test w5 retest, BW5R-5: Pi from its own installer runs as a
    /// `/bin/sh` launcher, `<agent dir>/bin/pi`, which reads
    /// `<agent dir>/install/current-version` and execs that release's
    /// `node_modules/.bin/pi`, a `#!/usr/bin/env node` script (Pi 1.4.0
    /// `package-manager-cli.ts:50-80, 123-133, 192-220`: the managed root's
    /// `managed-install.json`, `current-version` and `releases/<version>`;
    /// the launcher's path and its exec, PiDeck's notes). `harnessExe` was
    /// `/usr/bin/dash`, a shell, so under a boundary the join never found Pi.
    #[cfg(unix)]
    #[test]
    fn bw5r_5_pis_managed_launcher_is_named_by_the_node_it_runs() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("derm-pilaunch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let agent = dir.join(".pi/agent");
        let rel = agent.join("install/releases/1.4.0/node_modules");
        let cli = rel.join("@earendil-works/pi-coding-agent/dist/cli.js");
        std::fs::create_dir_all(cli.parent().unwrap()).unwrap();
        std::fs::create_dir_all(rel.join(".bin")).unwrap();
        std::fs::create_dir_all(agent.join("bin")).unwrap();
        std::fs::create_dir_all(dir.join("sys")).unwrap();
        let node = dir.join("sys/node");
        std::fs::write(&node, [0x7f, b'E', b'L', b'F']).unwrap();
        std::fs::set_permissions(&node, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&cli, "#!/usr/bin/env node\n").unwrap();
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(
            "../@earendil-works/pi-coding-agent/dist/cli.js",
            rel.join(".bin/pi"),
        )
        .unwrap();
        let launcher = agent.join("bin/pi");
        std::fs::write(
            &launcher,
            "#!/bin/sh\nexec \"$root/releases/$v/node_modules/.bin/pi\" \"$@\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(
            agent.join("install/managed-install.json"),
            r#"{"kind": "pi-managed-install", "schemaVersion": 1, "layout": "releases-v1"}"#,
        )
        .unwrap();
        std::fs::write(agent.join("install/current-version"), "1.4.0\n").unwrap();
        let path = format!(
            "{}:{}",
            agent.join("bin").display(),
            dir.join("sys").display()
        );
        let want = std::fs::canonicalize(&node)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let exe = |p: &str| harness_exe_with("pi", Some(p), Some(&agent));
        assert_eq!(exe(&path), Some(want.clone()));
        // Review FP9-S5: the same layout outside Pi's agent folder (a
        // `~/.local/bin/pi` with an `install` beside it) names no release.
        assert_ne!(
            harness_exe_with("pi", Some(&path), Some(&dir.join("elsewhere"))),
            Some(want.clone())
        );
        assert_ne!(
            harness_exe_with("pi", Some(&path), None),
            Some(want.clone())
        );
        // No marker, or a version that is not one: the launcher's own shell,
        // as before (which the join takes as naming no harness).
        std::fs::write(agent.join("install/current-version"), "../../x\n").unwrap();
        assert_ne!(exe(&path), Some(want.clone()));
        std::fs::write(agent.join("install/current-version"), "1.4.0\n").unwrap();
        std::fs::write(agent.join("install/managed-install.json"), "{}").unwrap();
        assert_ne!(exe(&path), Some(want));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Mac test w5 retest 6, MW5-28: Codex's npm launcher starts its native
    /// binary as a child (0.163.0) or in its own place (0.167.0); `derm run`
    /// names that binary as the launcher finds it (`bin/codex.js:79-110` at
    /// 0.163.0 and 0.167.0): the platform package by Node's resolution from
    /// the script's folder up, nested or hoisted, else the package's own
    /// `vendor` folder.
    #[cfg(unix)]
    #[test]
    fn mw5_28_the_native_binary_codexs_npm_launcher_starts_is_named() {
        use std::os::unix::fs::PermissionsExt;
        let (triple, plat) = codex_platform().expect("a platform Codex ships for");
        let dir = std::env::temp_dir().join(format!("derm-cxlaunch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pkg = dir.join("lib/node_modules/@openai/codex");
        std::fs::create_dir_all(pkg.join("bin")).unwrap();
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        let node = dir.join("bin/node");
        std::fs::write(&node, [0x7f, b'E', b'L', b'F']).unwrap();
        std::fs::set_permissions(&node, std::fs::Permissions::from_mode(0o755)).unwrap();
        let script = pkg.join("bin/codex.js");
        std::fs::write(&script, "#!/usr/bin/env node\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(
            pkg.join("package.json"),
            r#"{"name": "@openai/codex", "version": "0.163.0", "bin": {"codex": "bin/codex.js"}}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "../lib/node_modules/@openai/codex/bin/codex.js",
            dir.join("bin/codex"),
        )
        .unwrap();
        let path = dir.join("bin").to_string_lossy().into_owned();
        let native_in = |vendor: &std::path::Path| {
            let exe = vendor.join(triple).join("bin").join("codex");
            std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
            std::fs::write(&exe, [0x7f, b'E', b'L', b'F']).unwrap();
            std::fs::canonicalize(&exe)
                .unwrap()
                .to_string_lossy()
                .into_owned()
        };
        // No native binary anywhere: nothing named.
        assert_eq!(harness_child_exe("codex", Some(&path)), None);
        // The package's own vendor folder (the launcher's fallback).
        let own = native_in(&pkg.join("vendor"));
        assert_eq!(harness_child_exe("codex", Some(&path)), Some(own.clone()));
        // Hoisted beside it: Node's resolution finds it first from `bin`'s
        // ancestors, so it wins over the fallback.
        let hoisted = dir.join("lib/node_modules/@openai").join(plat);
        std::fs::create_dir_all(&hoisted).unwrap();
        std::fs::write(hoisted.join("package.json"), "{}").unwrap();
        let hoisted_exe = native_in(&hoisted.join("vendor"));
        assert_eq!(harness_child_exe("codex", Some(&path)), Some(hoisted_exe));
        // Nested in the package (npm's global layout): nearer, so it wins.
        let nested = pkg.join("node_modules/@openai").join(plat);
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("package.json"), "{}").unwrap();
        // The platform package found but its binary missing: the launcher
        // throws and starts nothing, so nothing is named.
        assert_eq!(harness_child_exe("codex", Some(&path)), None);
        let nested_exe = native_in(&nested.join("vendor"));
        assert_eq!(harness_child_exe("codex", Some(&path)), Some(nested_exe));
        // Another package's `bin/codex.js` is not Codex's launcher.
        std::fs::write(pkg.join("package.json"), r#"{"name": "codex-lookalike"}"#).unwrap();
        assert_eq!(harness_child_exe("codex", Some(&path)), None);
        // A native install (no script) names no child: the harness is it.
        std::fs::write(pkg.join("package.json"), r#"{"name": "@openai/codex"}"#).unwrap();
        assert_eq!(harness_child_exe(&own, Some(&path)), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_export_range_moves_with_srts_wrap() {
        // srt, Codex with a session subcommand: derm's export sits after
        // `exec`; srt's wrap then goes in right after `--` (FP4-S8).
        let rest = s(&["exec", "do the thing"]);
        let before = s(&[
            "--settings",
            "/x/s.json",
            "--",
            "codex",
            "exec",
            "-c",
            "otel.a=1",
            "do the thing",
        ]);
        let mut after = before.clone();
        after.splice(3..3, s(&["/usr/bin/env", "NO_PROXY=x", "no_proxy=x"]));
        let range = shift_after_wrap(Some(5..7), &before, &after).unwrap();
        assert_eq!(&after[range.clone()], &s(&["-c", "otel.a=1"])[..]);
        let rec = recorded_argv("srt", &after, &rest, false, Some(range));
        assert!(
            rec.contains(&"otel.a=1".to_string()),
            "derm's export kept: {rec:?}"
        );
        assert!(
            rec.contains(&"[12 chars]".to_string()),
            "the prompt masked: {rec:?}"
        );
        assert!(!rec.contains(&"do the thing".to_string()), "{rec:?}");
        // Nothing added, or a range before `--`: unchanged.
        assert_eq!(shift_after_wrap(Some(5..7), &before, &before), Some(5..7));
        assert_eq!(shift_after_wrap(Some(0..2), &before, &after), Some(0..2));
        assert_eq!(shift_after_wrap(None, &before, &after), None);
    }

    #[test]
    fn recorded_argv_keeps_derm_s_part_and_the_words_with_content_on() {
        let args = s(&["--settings", "/x/s.json", "--", "pi", "-p", "hello there"]);
        let rest = s(&["-p", "hello there"]);
        assert_eq!(
            recorded_argv("srt", &args, &rest, false, None),
            s(&[
                "srt",
                "--settings",
                "/x/s.json",
                "--",
                "pi",
                "-p",
                "[11 chars]"
            ])
        );
        assert_eq!(
            recorded_argv("srt", &args, &rest, true, None),
            s(&[
                "srt",
                "--settings",
                "/x/s.json",
                "--",
                "pi",
                "-p",
                "hello there"
            ])
        );
        // A run-together short flag or a word that only starts with `-` is
        // not a flag (review R6).
        let rest = s(&["-pSUMMARISE", "-- my plan", "--", "-v", "--model=x"]);
        assert_eq!(
            recorded_argv("pi", &rest, &rest, false, None),
            s(&[
                "pi",
                "[11 chars]",
                "[10 chars]",
                "--",
                "-v",
                "--model=[1 chars]"
            ])
        );
        // With content on, a key is still redacted.
        let rest = s(&["--api-key", "sk-ant-aaaaaaaaaaaaaaaaaaaaaaaa"]);
        assert_eq!(
            recorded_argv("pi", &rest, &rest, true, None),
            s(&["pi", "--api-key", "[redacted]"])
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_records_hold_no_prompt_text_from_the_harness_argv() {
        // Mac test w1, finding M8: `claude -p "<prompt>"` put the prompt in
        // the activity log. A record never keeps the harness's own words
        // (since integration w5's continue, content on or off): flags stay,
        // other words become lengths.
        let st = setup("none-prompt");
        let cwd = st.work.to_string_lossy().into_owned();
        run(
            &s(&[
                "pi",
                "--boundary",
                "none",
                "--chat",
                "chat-p",
                "--cwd",
                &cwd,
                "--",
                "--model=qwen27b",
                "-p",
                "summarise my private plan",
            ]),
            &st.env,
        )
        .unwrap();
        let ev = events(&st);
        let argv = ev[0]["detail"]["argv"].clone();
        let all = serde_json::to_string(&ev).unwrap();
        assert!(!all.contains("private plan"), "{all}");
        assert!(!all.contains("qwen27b"), "{all}");
        assert_eq!(
            argv,
            serde_json::json!(["pi", "--model=[7 chars]", "-p", "[25 chars]"]),
            "{argv}"
        );
        // The harness itself still got them.
        assert!(seen(&st).contains("arg=summarise my private plan"));
    }

    /// Lane S's request 3's rest (integration w5, continue): the content
    /// switch replaces `DERM_LOG_CONTENT`. With it on, the record still
    /// keeps the masked argv and says `contentKept`, and the words go to a
    /// 0600 content file under the daemon's data folder for the chat, with
    /// the retention chosen (case 85 as changed).
    #[cfg(unix)]
    #[test]
    fn the_content_switch_keeps_argv_words_in_a_file_never_the_record() {
        use std::os::unix::fs::PermissionsExt;
        let st = setup("content-argv");
        let home = st.env.home.clone().unwrap();
        let cwd = st.work.to_string_lossy().into_owned();
        let argv = |chat: &str| {
            s(&[
                "pi",
                "--boundary",
                "none",
                "--chat",
                chat,
                "--cwd",
                &cwd,
                "--",
                "-p",
                "summarise my private plan",
            ])
        };
        let dir = |chat: &str| content_root(&home).join("content").join(chat);
        // Off (no settings file). `DERM_LOG_CONTENT` is read nowhere now; it
        // is not set here, since setting a variable races other test threads.
        run(&argv("chat-c0"), &st.env).unwrap();
        assert!(!dir("chat-c0").exists());
        let all = serde_json::to_string(&events(&st)).unwrap();
        assert!(!all.contains("private plan"), "{all}");
        // On, two days.
        let settings = Path::new(&home).join(".derm/settings.json");
        std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
        std::fs::write(
            &settings,
            r#"{"version":1,"signin":{"claude-code":"auto","codex":"auto","pi":"auto"},"content":{"on":true,"retentionDays":2}}"#,
        )
        .unwrap();
        std::fs::set_permissions(&settings, std::fs::Permissions::from_mode(0o600)).unwrap();
        run(&argv("chat-c1"), &st.env).unwrap();
        let ev = events(&st);
        let start = ev
            .iter()
            .find(|e| e["kind"] == "run.start" && e["chatId"] == "chat-c1")
            .unwrap();
        let all = serde_json::to_string(&ev).unwrap();
        assert!(!all.contains("private plan"), "{all}");
        assert_eq!(start["detail"]["contentKept"], true);
        assert_eq!(start["detail"]["content"]["on"], true);
        let name = start["detail"]["contentFiles"][0]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            name.contains("-r2-run_") && name.ends_with(".argv"),
            "{name}"
        );
        let file = dir("chat-c1").join(&name);
        assert!(std::fs::read_to_string(&file)
            .unwrap()
            .contains("summarise my private plan"));
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(dir("chat-c1"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    /// Step P (requests PA-6, the base's; contracts/projects.md 1.4,
    /// events.md 7.1): a chat inside a named folder mints its token with the
    /// project and records it on `run.start` and `run.stop`; outside every
    /// project both are "".
    #[cfg(unix)]
    #[test]
    fn a_chat_in_a_named_folder_mints_with_its_project_and_records_it() {
        use std::os::unix::fs::PermissionsExt;
        let mut st = setup("project");
        let cwd = st.work.to_string_lossy().into_owned();
        let real = std::fs::canonicalize(&st.work)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let id = derm_core::project::ProjectId::of_real_path(&real);
        // The registry's reader refuses a link on the way to it (contract
        // projects.md 1.1), and macOS's temporary folder is under /var, a
        // link to /private/var (case 111): the home by its real path, as a
        // real home (/Users/<you>) is.
        let home = std::fs::canonicalize(st.env.home.clone().unwrap()).unwrap();
        st.env.home = Some(home.to_string_lossy().into_owned());
        let derm_dir = home.join(".derm");
        std::fs::create_dir_all(&derm_dir).unwrap();
        std::fs::set_permissions(&derm_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let reg = derm_dir.join("projects.json");
        std::fs::write(
            &reg,
            serde_json::json!({"version": 1, "projects": [
                {"id": id.as_str(), "folder": real, "name": "work", "added": 1}
            ]})
            .to_string(),
        )
        .unwrap();
        std::fs::set_permissions(&reg, std::fs::Permissions::from_mode(0o600)).unwrap();
        let code = run(
            &s(&[
                "pi",
                "--boundary",
                "none",
                "--chat",
                "chat-p",
                "--cwd",
                &cwd,
                "--",
                "x",
            ]),
            &st.env,
        )
        .unwrap();
        assert_eq!(code, 3);
        let mint = st
            .fake
            .lines()
            .into_iter()
            .find(|l| l["op"] == "token.mint")
            .unwrap();
        assert_eq!(mint["project"], id.as_str(), "{mint}");
        let ev = events(&st);
        assert_eq!(ev[0]["kind"], "run.start");
        assert_eq!(ev[0]["detail"]["project"]["id"], id.as_str(), "{}", ev[0]);
        assert_eq!(ev[0]["detail"]["project"]["folder"], real);
        assert_eq!(ev[1]["detail"]["project"]["id"], id.as_str());
        // Outside every project: no `project` on the mint, "" on the records.
        std::fs::remove_file(&reg).unwrap();
        let code = run(
            &s(&[
                "pi",
                "--boundary",
                "none",
                "--chat",
                "chat-q",
                "--cwd",
                &cwd,
                "--",
                "x",
            ]),
            &st.env,
        )
        .unwrap();
        assert_eq!(code, 3);
        let mint = st
            .fake
            .lines()
            .into_iter()
            .rfind(|l| l["op"] == "token.mint")
            .unwrap();
        assert!(mint.get("project").is_none(), "{mint}");
        let ev = events(&st);
        let start = ev.iter().rev().find(|e| e["kind"] == "run.start").unwrap();
        assert_eq!(
            start["detail"]["project"],
            serde_json::json!({"id": "", "folder": ""})
        );
    }

    /// Step S2 through the daemon's socket (S-C1): a pi chat in ask mode,
    /// started with no terminal, asks before the harness starts; the daemon
    /// (here with no approver, as the real one answers then) says no, and
    /// the harness never starts, no run.start is posted, the mode and the
    /// settings stay as they were. The ask names the chat, the sign-in and
    /// 120 s.
    #[cfg(unix)]
    #[test]
    fn s2_an_ask_the_daemon_refuses_starts_nothing_and_posts_no_run_start() {
        let st = setup("s2-ask");
        let home = PathBuf::from(st.env.home.clone().unwrap());
        let settings = home.join(".derm/settings.json");
        std::fs::write(&settings, r#"{"version":1,"signin":{"pi":"ask"}}"#).unwrap();
        let before = std::fs::read(&settings).unwrap();
        let cwd = st.work.to_string_lossy().into_owned();
        let r = run(
            &s(&[
                "pi",
                "--boundary",
                "none",
                "--chat",
                "chat-s2",
                "--cwd",
                &cwd,
            ]),
            &st.env,
        );
        let (code, msg) = r.unwrap_err();
        assert_eq!(code, 1);
        assert!(msg.contains("the pi sign-in is in ask mode"), "{msg}");
        assert!(msg.contains("no approver is connected"), "{msg}");
        assert!(seen(&st).is_empty(), "the harness started: {}", seen(&st));
        assert!(events(&st).iter().all(|e| e["kind"] != "run.start"));
        let asks: Vec<_> = st
            .fake
            .lines()
            .into_iter()
            .filter(|l| l["op"] == "signin.ask")
            .collect();
        assert_eq!(asks.len(), 1, "{asks:?}");
        assert_eq!(asks[0]["chat"], "chat-s2");
        assert_eq!(asks[0]["service"], "pi");
        assert_eq!(asks[0]["at"], "start");
        assert_eq!(asks[0]["timeoutSeconds"], 120);
        assert_eq!(std::fs::read(&settings).unwrap(), before);
    }

    /// Review SR-14: the renewal gate asks only for the harness's own
    /// sign-in host; another host it passes (Codex's ChatGPT backend) goes
    /// by with no ask, and an ask that cannot reach the daemon is a no.
    #[cfg(unix)]
    #[test]
    fn sr_14_the_renewal_gate_asks_only_for_the_sign_in_host() {
        let gate = super::renewal_gate(
            std::path::PathBuf::from("/nonexistent/derm/daemon.sock"),
            "0".repeat(64),
            "derm-c1".into(),
            "claude-code".into(),
            Some("derm-box".into()),
            std::time::Duration::from_secs(20),
        );
        assert_eq!(gate("chatgpt.com", 443), Ok(false));
        assert_eq!(gate("platform.claude.com", 8443), Ok(false));
        let t = std::time::Instant::now();
        let e = gate("platform.claude.com", 443).unwrap_err();
        assert!(e.why.contains("did not reach"), "{e:?}");
        // P2B-7: an ask that never reached the daemon showed no card.
        assert!(!e.asked, "{e:?}");
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
    }

    /// G2b L-D (PA-12; acceptance line 4): a renewal inside a macOS account
    /// chat in ask mode is held at the chat's own tunnel for the daemon's
    /// card, and the ask names the account, as a Linux account chat's does
    /// (`sign_in_ask_account`). The fake daemon gives the real reply's shape
    /// (`derm-daemon/src/approver/signin.rs:395-403`), holds its answer
    /// 1.5 s as a card would, then says the approver's no.
    #[cfg(unix)]
    #[test]
    fn g2b_d_a_renewal_in_ask_mode_waits_for_the_card_on_macos() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::sync::{Arc, Mutex};
        use std::time::{Duration, Instant};
        let mac = crate::run::user::accounts::Account {
            name: "derm-cim15".into(),
            uid: 501,
            subscription: "CI".into(),
            home: "/private/var/lib/derm/agents/cim15".into(),
        };
        assert_eq!(
            super::sign_in_ask_account(Some("derm-box"), None).as_deref(),
            Some("derm-box"),
            "Linux's account, as before"
        );
        assert_eq!(super::sign_in_ask_account(None, None), None);
        let account = super::sign_in_ask_account(None, Some(&mac.name));
        // The fake daemon.
        let dir = std::env::temp_dir().join(format!("derm-g2bd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("d.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let got: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let g = got.clone();
        std::thread::spawn(move || {
            let Ok((s, _)) = listener.accept() else {
                return;
            };
            let mut w = s.try_clone().unwrap();
            for line in BufReader::new(s).lines() {
                let Ok(line) = line else { return };
                let v: serde_json::Value = serde_json::from_str(&line).unwrap();
                g.lock().unwrap().push(v.clone());
                let reply = if v["op"] == "hello" {
                    serde_json::json!({"ok": true, "scope": "daemon", "daemon": {"version": "0.0.0", "pid": 1, "protocol": 1}})
                } else {
                    std::thread::sleep(Duration::from_millis(1500));
                    serde_json::json!({"ok": true, "id": "signin-d", "answer": "no", "by": "approver", "result": {"quiet": false, "joined": false}})
                };
                if writeln!(w, "{reply}").is_err() {
                    return;
                }
            }
        });
        let gate = super::renewal_gate(
            sock.clone(),
            "0".repeat(64),
            "chat-d1".into(),
            "claude-code".into(),
            account,
            Duration::from_secs(20),
        );
        let records: Arc<Mutex<Vec<derm_core::event::Event>>> = Arc::new(Mutex::new(Vec::new()));
        let r = records.clone();
        let sink: derm_egress::Sink = Arc::new(move |ev| r.lock().unwrap().extend(ev));
        // The chat's own tunnel, as `run::user::sign_in` opens it on macOS.
        let t = crate::agents::tunnel::Tunnel::start_with(
            &["platform.claude.com"],
            None,
            Some(crate::agents::tunnel::Recorder {
                sink,
                chat: "chat-d1".into(),
                harness: "claude-code".into(),
            }),
            Some(gate),
        )
        .unwrap();
        let mut c = std::net::TcpStream::connect(("127.0.0.1", t.port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let t0 = Instant::now();
        c.write_all(
            format!(
                "CONNECT platform.claude.com:443 HTTP/1.1\r\nHost: platform.claude.com:443\r\nProxy-Authorization: {}\r\n\r\n",
                t.authorization()
            )
            .as_bytes(),
        )
        .unwrap();
        let mut reply = String::new();
        let _ = c.read_to_string(&mut reply);
        let took = t0.elapsed();
        assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
        assert!(
            took >= Duration::from_millis(1400),
            "the CONNECT was answered before the card's answer: {took:?}"
        );
        let asks: Vec<serde_json::Value> = got
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l["op"] == "signin.ask")
            .cloned()
            .collect();
        assert_eq!(asks.len(), 1, "{asks:?}");
        assert_eq!(asks[0]["at"], "renewal");
        assert_eq!(asks[0]["service"], "claude-code");
        assert_eq!(asks[0]["chat"], "chat-d1");
        assert_eq!(asks[0]["timeoutSeconds"], 18);
        assert_eq!(
            asks[0]["account"], "derm-cim15",
            "the renewal's card names the macOS account: {}",
            asks[0]
        );
        // The tunnel's record of the held CONNECT.
        let until = Instant::now() + Duration::from_secs(3);
        let rec = loop {
            if let Some(e) = records.lock().unwrap().first().cloned() {
                break e;
            }
            assert!(Instant::now() < until, "no signin.connect record");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(rec.kind, "signin.connect");
        assert_eq!(rec.detail["connectHost"], "platform.claude.com");
        assert_eq!(rec.detail["verdict"], "refused");
        assert_eq!(rec.detail["asked"], true, "{}", rec.detail);
        assert_eq!(rec.detail["answer"], "no");
        assert!(
            rec.detail["reason"]
                .as_str()
                .unwrap_or("")
                .contains("the approver said no"),
            "{}",
            rec.detail
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// G2b L-D (PA-12f; acceptance lines 4 and 6): where PR-10 showed a
    /// harness's renewal lost inside a macOS account chat, the chat's
    /// tunnel refuses each renewal before any dial, with no card, and the
    /// reason and the start line say to renew with `derm agents login`.
    /// PR-10 has not run, so no harness has PA-12f in force today.
    #[cfg(unix)]
    #[test]
    fn g2b_d_pa_12f_refuses_a_renewal_with_the_login_line() {
        use crate::signin::{
            mac_chat_renewal, pa_12f, pa_12f_with, MacChatRenewal, Mode, Resolved, Why,
        };
        use std::io::{Read, Write};
        const LOGIN: &str = "renew with `derm agents login`";
        // The gate, through the tunnel's own serve: refused, no dial, no card.
        let why = "renewals of the claude-code sign-in inside a macOS account chat are refused: renew with `derm agents login`".to_string();
        let gate = super::refused_renewal_gate("claude-code".into(), why.clone());
        let allow = vec!["platform.claude.com:443".to_string()];
        let cred = derm_egress::auth::ProxyCredential::mint().unwrap();
        let refused = std::sync::Mutex::new(Vec::new());
        let front = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = front.local_addr().unwrap();
        let dialed = std::sync::atomic::AtomicBool::new(false);
        let (out, reply) = std::thread::scope(|sc| {
            let srv = sc.spawn(|| {
                let (c, _) = front.accept().unwrap();
                crate::agents::tunnel::serve_gated(
                    c,
                    &allow,
                    &refused,
                    Some(&cred),
                    &|_: &str| -> Result<std::net::TcpStream, String> {
                        dialed.store(true, std::sync::atomic::Ordering::SeqCst);
                        Err("dialed".into())
                    },
                    Some(&gate),
                )
            });
            let mut c = std::net::TcpStream::connect(addr).unwrap();
            c.write_all(
                format!(
                    "CONNECT platform.claude.com:443 HTTP/1.1\r\nHost: platform.claude.com:443\r\nProxy-Authorization: {}\r\n\r\n",
                    cred.header_value()
                )
                .as_bytes(),
            )
            .unwrap();
            let mut r = String::new();
            let _ = c.read_to_string(&mut r);
            (srv.join().unwrap(), r)
        });
        assert!(
            !dialed.load(std::sync::atomic::Ordering::SeqCst),
            "dialed on PA-12f"
        );
        assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
        assert_eq!(out.verdict, "refused", "{out:?}");
        assert_eq!(out.asked, Some(false), "{out:?}");
        assert!(!out.shown, "no card is put to anyone: {out:?}");
        assert!(
            out.reason.as_deref().unwrap_or("").contains(LOGIN),
            "{out:?}"
        );
        // Codex's ChatGPT backend (BT-13) passes; its sign-in host does not.
        let cg = super::refused_renewal_gate("codex".into(), why.clone());
        assert_eq!(cg("chatgpt.com", 443), Ok(false));
        assert!(cg("auth.openai.com", 443).is_err());
        // The start line, in either mode, says the refusal and never "auto
        // mode" or "no ask".
        for m in [
            Resolved {
                mode: Mode::Ask,
                why: Why::NoTerminal,
            },
            Resolved {
                mode: Mode::Auto,
                why: Why::AtTerminal,
            },
        ] {
            let l = super::signin_start_line(
                "claude-code",
                m,
                true,
                false,
                "none",
                false,
                None,
                Some(&why),
            );
            assert!(
                l.contains("each renewal through derm's route is refused"),
                "{l}"
            );
            assert!(l.contains(LOGIN), "{l}");
            // The head names the mode; the tail never says the renewals run
            // in auto mode or pass with no ask.
            assert!(
                !l.contains("renewals run in auto mode") && !l.contains("with no ask"),
                "{l}"
            );
        }
        // Without PA-12f the line is as before.
        let ask = Resolved {
            mode: Mode::Ask,
            why: Why::Set,
        };
        let l = super::signin_start_line("claude-code", ask, true, true, "none", false, None, None);
        assert!(
            l.contains("each renewal through derm's route asks too"),
            "{l}"
        );
        // PA-12f's line: a macOS account chat whose harness's renewal PR-10
        // showed lost, and no other.
        let line = pa_12f_with(MacChatRenewal::Lost, "claude-code", Some("cim15"))
            .expect("PA-12f's line for a macOS account chat");
        assert!(line.contains(LOGIN), "{line}");
        assert!(
            line.contains("derm agents login claude-code --account cim15"),
            "{line}"
        );
        assert!(pa_12f_with(MacChatRenewal::Lost, "codex", Some("cim15")).is_some());
        assert_eq!(
            pa_12f_with(MacChatRenewal::Lost, "claude-code", None),
            None,
            "not on Linux"
        );
        assert_eq!(pa_12f_with(MacChatRenewal::Lost, "pi", Some("cim15")), None);
        assert_eq!(
            pa_12f_with(MacChatRenewal::Kept, "claude-code", Some("cim15")),
            None
        );
        assert_eq!(
            pa_12f_with(MacChatRenewal::NotRun, "claude-code", Some("cim15")),
            None
        );
        // PR-10 has not run (D-2): nothing is in force.
        for svc in ["claude-code", "codex"] {
            assert_eq!(mac_chat_renewal(svc), MacChatRenewal::NotRun);
            assert_eq!(pa_12f(svc, Some("cim15")), None);
        }
    }

    /// The gate reads the agent's settings folder and its project from here.
    #[cfg(unix)]
    #[test]
    fn the_chats_file_names_the_settings_and_the_folder_that_it_began_with() {
        let mut st = setup("began");
        let kept = st.fake.dir.join("kept.json");
        let body = format!(
            "cp '{}/.derm/run/chats/chat-e.json' '{}'",
            st.fake.dir.display(),
            kept.display()
        );
        let pi = script(&st.fake.dir, "pi-keeps", &body);
        st.env.programs[0].1 = pi;
        let cwd = st.work.to_string_lossy().into_owned();
        let line = [
            "pi",
            "--boundary",
            "none",
            "--chat",
            "chat-e",
            "--cwd",
            &cwd,
        ];
        assert_eq!(run(&s(&line), &st.env), Ok(0));
        let file = std::fs::read_to_string(&kept).unwrap();
        let file: serde_json::Value = serde_json::from_str(&file).unwrap();
        let real = std::fs::canonicalize(&st.work).unwrap();
        assert_eq!(file["vars"]["DERM_STARTED_IN"], real.to_str().unwrap());
        let settings = std::env::var("PI_CODING_AGENT_DIR").unwrap_or_default();
        assert_eq!(file["vars"]["DERM_STARTED_SETTINGS"], settings);
    }

    #[cfg(unix)]
    #[test]
    fn none_mints_a_token_records_start_and_stop_and_returns_the_code() {
        let st = setup("none");
        let cwd = st.work.to_string_lossy().into_owned();
        // `derm run` records the folder canonicalized (macOS: /var is a link to
        // /private/var), so the expected values are too (Mac test M2).
        let real = std::fs::canonicalize(&st.work)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let code = run(
            &s(&[
                "pi",
                "--boundary",
                "none",
                "--chat",
                "chat-e",
                "--cwd",
                &cwd,
                "--",
                "-c",
                "a b",
            ]),
            &st.env,
        )
        .unwrap();
        assert_eq!(code, 3);
        let out = seen(&st);
        assert!(
            out.contains(&format!("token={}", fake::CHAT_TOKEN)),
            "{out}"
        );
        assert!(out.contains("chat=chat-e"));
        assert!(out.contains("otlp=http://127.0.0.1:4318"));
        assert!(out.contains("boundary=none"));
        assert!(out.contains(&format!("pwd={real}")), "{out}");
        assert!(out.contains("arg=-c\narg=a b\n"));
        let ops: Vec<String> = st
            .fake
            .lines()
            .iter()
            .map(|l| l["op"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            ops,
            vec!["hello", "token.mint", "hello", "event", "hello", "event"]
        );
        let ev = events(&st);
        assert_eq!(ev[0]["kind"], "run.start");
        assert_eq!(ev[0]["source"], "run");
        assert_eq!(ev[0]["detail"]["runsAs"], "you");
        assert_eq!(ev[0]["detail"]["folders"], serde_json::json!([real]));
        assert!(ev[0]["pid"].as_u64().unwrap() > 0);
        assert_eq!(ev[1]["kind"], "run.stop");
        assert_eq!(ev[1]["detail"]["exitCode"], 3);
        assert_eq!(ev[0]["pid"], ev[1]["pid"]);
        // Lane T: the boundary as the command line named it, and where the
        // audit feed may not see io_uring (case 128).
        assert_eq!(
            ev[0]["detail"]["boundaryChoice"],
            serde_json::json!({"chosen": "none", "named": true, "reasons": [], "answeredBy": "flag", "preAnswer": null})
        );
        assert_eq!(
            ev[0]["detail"]["ioUring"],
            if cfg!(target_os = "linux") {
                serde_json::json!("not-audited")
            } else {
                serde_json::Value::Null
            }
        );
        // The token is in no line the daemon got but the mint reply's.
        for l in st.fake.lines() {
            assert!(!l.to_string().contains(fake::CHAT_TOKEN), "{l}");
        }
    }

    #[cfg(unix)]
    /// Lane S's requests 2 and 3 (integration w5, phase 2): `--no-tap` makes
    /// the chat say it runs untapped and why (case 127), and every
    /// `run.start` carries content capture's switch as the chat starts.
    #[test]
    fn no_tap_and_content_are_recorded_in_run_start() {
        // Each setup name is this test's own: the fake daemon's folder is
        // named after it, and a second test using a name wipes the first's.
        for (flag, reason, name) in [
            (true, "no-tap-flag", "notap-flag"),
            (false, "no-base-url", "notap-none"),
        ] {
            let st = setup(name);
            let cwd = st.work.to_string_lossy().into_owned();
            let mut argv = vec![
                "pi",
                "--boundary",
                "none",
                "--chat",
                "chat-t",
                "--cwd",
                &cwd,
            ];
            if flag {
                argv.push("--no-tap");
            }
            argv.extend(["--", "-c", "true"]);
            run(&s(&argv), &st.env).unwrap();
            let ev = events(&st);
            assert_eq!(ev[0]["kind"], "run.start");
            assert_eq!(
                ev[0]["detail"]["tap"],
                serde_json::json!({"on": false, "via": "none", "reason": reason}),
                "--no-tap {flag}"
            );
            assert_eq!(
                ev[0]["detail"]["content"],
                serde_json::json!({"on": false, "retentionDays": null})
            );
        }
        let a = args::parse(&s(&["pi", "--boundary", "none", "--no-tap"])).unwrap();
        assert!(a.no_tap);
        assert!(
            !args::parse(&s(&["pi", "--boundary", "none"]))
                .unwrap()
                .no_tap
        );
    }

    #[cfg(unix)]
    #[test]
    fn srt_writes_private_settings_and_removes_them_after() {
        let st = setup("srt");
        let cwd = st.work.to_string_lossy().into_owned();
        let code = run(
            &s(&[
                "pi",
                "--boundary",
                "srt",
                "--chat",
                "chat-s",
                "--cwd",
                &cwd,
                "--model-url",
                "http://127.0.0.1:8080",
                "--",
                "-p",
                "x",
            ]),
            &st.env,
        )
        .unwrap();
        assert_eq!(code, 3, "{}", seen(&st));
        let out = seen(&st);
        assert!(out.contains("proxy=1"));
        assert!(out.contains("arg=-p\narg=x\n"));
        let copy: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(st.fake.dir.join("settings.copy")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            copy["network"]["allowedDomains"],
            serde_json::json!(["127.0.0.1:4318", "127.0.0.1:8080"])
        );
        assert!(copy["filesystem"]["denyRead"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d == &serde_json::json!(st.fake.dir.to_string_lossy())));
        // srt gets the copies derm checked, by absolute path (review R3). The
        // three settings are Linux only (srt 0.0.81 sandbox-config.js).
        if cfg!(target_os = "linux") {
            let deps = std::fs::canonicalize(Path::new(&st.env.path)).unwrap();
            assert_eq!(
                copy["ripgrep"]["command"],
                serde_json::json!(deps.join("rg"))
            );
            assert_eq!(copy["bwrapPath"], serde_json::json!(deps.join("bwrap")));
            assert_eq!(copy["socatPath"], serde_json::json!(deps.join("socat")));
        } else {
            assert!(copy.get("ripgrep").is_none());
        }
        assert!(
            !st.fake.dir.join("srt/chat-s.json").exists(),
            "removed after the run"
        );
        // Lane T's request T-3: srt's seccomp helper refuses io_uring on
        // x86_64 and aarch64 Linux (case 128).
        let ev = events(&st);
        let want = match (cfg!(target_os = "linux"), std::env::consts::ARCH) {
            (true, "x86_64" | "aarch64") => serde_json::json!("blocked"),
            (true, _) => serde_json::json!("not-audited"),
            _ => serde_json::Value::Null,
        };
        assert_eq!(ev[0]["detail"]["ioUring"], want);
    }

    #[cfg(unix)]
    /// MS-6 (S Mac test, M5): under srt the process `derm run` waits on is
    /// srt's own node, which exits 0 for a child killed by SIGINT or SIGTERM
    /// and 1 for any other signal (srt 0.0.81 `dist/cli.js:483-499`), so
    /// `run.stop`'s `exitCode` and `signal` are srt's. The record says so
    /// (`exitOf: "srt"`); with no boundary it carries no such field.
    #[test]
    fn ms_6_under_srt_run_stop_says_its_exit_is_srts() {
        let st = setup("ms6");
        let cwd = st.work.to_string_lossy().into_owned();
        let args = |b: &str| {
            s(&[
                "pi",
                "--boundary",
                b,
                "--chat",
                &format!("chat-ms6-{b}"),
                "--cwd",
                &cwd,
                "--model-url",
                "http://127.0.0.1:8080",
                "--",
                "-p",
                "x",
            ])
        };
        run(&args("srt"), &st.env).unwrap();
        let ev = events(&st);
        let stop = ev.iter().rev().find(|e| e["kind"] == "run.stop").unwrap();
        assert_eq!(stop["detail"]["exitOf"], "srt", "{stop}");
        assert_eq!(stop["detail"]["exitCode"], 3, "{stop}");
    }

    #[cfg(unix)]
    /// Box test w6, BW6-11: under srt with the tap off (`--no-tap`, the
    /// setting, or no daemon), srt's allow list held derm's own ports and
    /// the sign-in host only, so Claude Code's requests to its own model
    /// host got srt's 403 ("Couldn't connect through your proxy" after ten
    /// retries). The tap's route reaches exactly that host (`derm_tap::
    /// upstream::builtin`); with the tap off, srt admits it instead, says
    /// so, and admits nothing more. A `--model-url` names the route itself.
    #[test]
    fn bw6_11_under_srt_with_the_tap_off_the_harness_reaches_its_model_host() {
        let st = setup("bw611");
        let claude = script(&st.fake.dir, "claude", "exit 0");
        let mut env = RunEnv {
            programs: st.env.programs.clone(),
            ..clone_env(&st.env)
        };
        env.programs.push(("claude".into(), claude));
        let cwd = st.work.to_string_lossy().into_owned();
        let copy = || -> serde_json::Value {
            serde_json::from_str(
                &std::fs::read_to_string(st.fake.dir.join("settings.copy")).unwrap(),
            )
            .unwrap()
        };
        let argv = |extra: &[&str]| {
            let mut v = vec![
                "claude-code",
                "--boundary",
                "srt",
                "--chat",
                "chat-bw611",
                "--cwd",
                &cwd,
            ];
            v.extend_from_slice(extra);
            v.extend(["--", "-p", "x"]);
            s(&v)
        };
        run(&argv(&["--no-tap"]), &env).unwrap();
        let allowed = copy()["network"]["allowedDomains"].clone();
        let list: Vec<&str> = allowed
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(list.contains(&"api.anthropic.com:443"), "{allowed}");
        assert!(!list.contains(&"api.openai.com:443"), "{allowed}");
        // With a model URL of the person's own, the provider is not opened.
        run(
            &argv(&["--no-tap", "--model-url", "http://127.0.0.1:8080"]),
            &env,
        )
        .unwrap();
        let allowed = copy()["network"]["allowedDomains"].clone();
        assert!(
            !allowed
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "api.anthropic.com:443"),
            "{allowed}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_stop_is_recorded_after_the_daemon_restarted() {
        // Box test w1, BX8: `systemctl --user restart derm-daemon` during a
        // chat rotated the daemon's token, and the chat's `run.stop` was
        // refused ("bad token"), leaving an unpaired `run.start`. derm run
        // reads the token file again and posts once more.
        let mut st = setup("restart");
        let pi = script(
            &st.fake.dir,
            "pi-restart",
            &format!(
                // After derm run has posted run.start (it posts after the start).
                "sleep 1; printf '%s\\n' {new} > '{dir}/daemon.token'; : > '{dir}/restarted'; exit 4",
                new = fake::RESTARTED_TOKEN,
                dir = st.fake.dir.display()
            ),
        );
        st.env.programs.retain(|(n, _)| n != "pi");
        st.env.programs.push(("pi".into(), pi));
        let cwd = st.work.to_string_lossy().into_owned();
        let code = run(
            &s(&[
                "pi",
                "--boundary",
                "none",
                "--chat",
                "chat-r2",
                "--cwd",
                &cwd,
            ]),
            &st.env,
        )
        .unwrap();
        assert_eq!(code, 4);
        let ev = events(&st);
        let kinds: Vec<&str> = ev.iter().map(|e| e["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds, vec!["run.start", "run.stop"], "{ev:?}");
        assert_eq!(ev[1]["detail"]["daemonRestarted"], true);
        let hellos: Vec<String> = st
            .fake
            .lines()
            .iter()
            .filter(|l| l["op"] == "hello")
            .map(|l| l["token"].as_str().unwrap_or("").to_string())
            .collect();
        assert_eq!(
            hellos.last().map(String::as_str),
            Some(fake::RESTARTED_TOKEN)
        );
    }

    /// Box test w6 retest 2, BW6R2-4: after a daemon restart during a chat,
    /// derm-egress's records were refused ("bad token", three lost) while
    /// the gate's chat token was restored (BX8). They are posted again with
    /// the token file read again, and later ones go with the new token.
    #[cfg(unix)]
    #[test]
    fn bw6r2_4_egress_records_are_kept_after_the_daemon_restarted() {
        let fake = fake::start("bw6r2-4", fake::Mode::Normal);
        let d = Daemon {
            socket: fake.socket.clone(),
            token: fake::DAEMON_TOKEN.into(),
        };
        let poster = RunPoster::new(&d);
        let rec = |n: u32| {
            event(
                "chat-e",
                "claude-code",
                "egress.request",
                format!("record {n}"),
                json!({"n": n}),
                None,
            )
        };
        poster.post(&rec(1)).unwrap();
        // The daemon restarts: its token file and its token change.
        std::fs::write(
            fake.dir.join("daemon.token"),
            format!("{}\n", fake::RESTARTED_TOKEN),
        )
        .unwrap();
        std::fs::write(fake.dir.join("restarted"), "").unwrap();
        poster.post(&rec(2)).unwrap();
        poster.post(&rec(3)).unwrap();
        let got = fake.got.lock().unwrap().clone();
        let posted: Vec<(u64, bool)> = got
            .iter()
            .filter(|l| l["op"] == "event")
            .map(|l| {
                (
                    l["event"]["detail"]["n"].as_u64().unwrap(),
                    l["event"]["detail"]["daemonRestarted"] == true,
                )
            })
            .collect();
        assert_eq!(posted, vec![(1, false), (2, true), (3, false)], "{got:?}");
        let hellos: Vec<&str> = got
            .iter()
            .filter(|l| l["op"] == "hello")
            .filter_map(|l| l["token"].as_str())
            .collect();
        assert_eq!(hellos.last(), Some(&fake::RESTARTED_TOKEN));
        // A token file that gives no daemon scope is not taken.
        std::fs::write(
            fake.dir.join("daemon.token"),
            format!("{}\n", fake::CHAT_TOKEN),
        )
        .unwrap();
        let p2 = RunPoster::new(&d);
        let _ = std::fs::remove_file(fake.dir.join("restarted"));
        std::fs::write(fake.dir.join("restarted"), "").unwrap();
        assert!(p2.post(&rec(4)).is_err());
        // FP3-R5: a daemon that refuses before it has rewritten its token
        // file. The file is read again once, after a wait; here the daemon
        // rewrites it in that wait, so the first read always finds the old
        // token and the second the new one. Whole at once, as the daemon
        // does (`service::write_private`).
        let token_file = fake.dir.join("daemon.token");
        let rewrite = |token: &str| {
            let new = fake.dir.join("daemon.token.new");
            write_private(&new, &format!("{token}\n")).unwrap();
            std::fs::rename(new, &token_file).unwrap();
        };
        rewrite(fake::DAEMON_TOKEN);
        let p3 = RunPoster::new(&d);
        let mut waits = 0;
        let still_old = p3.post_waiting(&rec(5), || waits += 1).unwrap_err();
        assert!(still_old.contains("has not changed"), "{still_old}");
        assert_eq!(waits, 1);
        assert_eq!(*p3.token(), fake::DAEMON_TOKEN);
        p3.post_waiting(&rec(5), || {
            waits += 1;
            rewrite(fake::RESTARTED_TOKEN);
        })
        .unwrap();
        assert_eq!(waits, 2);
        assert_eq!(*p3.token(), fake::RESTARTED_TOKEN);
    }

    #[cfg(unix)]
    #[test]
    fn srt_re_opens_the_policy_only_when_it_is_a_plain_file() {
        // Fix pass review R1: a link at ~/.derm/policy.json to ~/.derm/backups
        // was bound read-only into the sandbox, backups and all.
        let st = setup("srt-link");
        let derm = st.fake.dir.join(".derm");
        std::fs::create_dir_all(derm.join("backups")).unwrap();
        let cwd = st.work.to_string_lossy().into_owned();
        let allow = |chat: &str| -> serde_json::Value {
            run(
                &s(&[
                    "pi",
                    "--boundary",
                    "srt",
                    "--chat",
                    chat,
                    "--cwd",
                    &cwd,
                    "--model-url",
                    "http://127.0.0.1:8080",
                ]),
                &st.env,
            )
            .unwrap();
            let c: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(st.fake.dir.join("settings.copy")).unwrap(),
            )
            .unwrap();
            // The policy's entry only: on macOS the daemon socket is
            // re-opened beside it (MW5-5's gate half), and on Linux the
            // gate's route file (R7, option 1), and the chat's own file
            // (C31), whatever the policy.
            let read: Vec<serde_json::Value> = c["filesystem"]["allowRead"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| {
                    let p = e["path"].as_str().unwrap_or("");
                    !p.ends_with("/daemon.sock")
                        && !p.contains("/.derm/run/routes/")
                        && !p.contains("/.derm/run/chats/")
                })
                .cloned()
                .collect();
            serde_json::Value::Array(read)
        };
        std::os::unix::fs::symlink(derm.join("backups"), derm.join("policy.json")).unwrap();
        assert_eq!(allow("chat-l1"), serde_json::json!([]), "a link");
        std::fs::remove_file(derm.join("policy.json")).unwrap();
        std::fs::write(derm.join("backups/a.json"), "{}").unwrap();
        std::fs::hard_link(derm.join("backups/a.json"), derm.join("policy.json")).unwrap();
        assert_eq!(
            allow("chat-l2"),
            serde_json::json!([]),
            "a second hard link"
        );
        std::fs::remove_file(derm.join("policy.json")).unwrap();
        std::fs::write(derm.join("policy.json"), "{}").unwrap();
        std::fs::set_permissions(
            derm.join("policy.json"),
            std::fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        assert_eq!(
            allow("chat-l3"),
            serde_json::json!([]),
            "writable by others"
        );
        std::fs::set_permissions(
            derm.join("policy.json"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let path = derm.join("policy.json").to_string_lossy().into_owned();
        // Fix pass 6 (FP5R-6): where the folder sits under a link (macOS's
        // temp folder under `/var`, a link to `/private/var`), the entry is
        // written again by its real path, since Seatbelt matches that one.
        let real = std::fs::canonicalize(derm.join("policy.json"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let mut want = vec![serde_json::json!({"path": path, "literal": true})];
        if real != path {
            want.push(serde_json::json!({"path": real, "literal": true}));
        }
        assert_eq!(
            allow("chat-l4"),
            serde_json::Value::Array(want),
            "a plain private file"
        );
    }

    #[cfg(unix)]
    #[test]
    fn srt_without_its_dependencies_starts_nothing() {
        // Box test w1, BX4: srt's own "ripgrep (rg) not found" came after
        // the token was minted; now derm refuses first and starts nothing.
        let mut st = setup("srt-deps");
        st.env.path = String::new();
        let cwd = st.work.to_string_lossy().into_owned();
        let err = run(
            &s(&["pi", "--boundary", "srt", "--chat", "chat-d", "--cwd", &cwd]),
            &st.env,
        )
        .unwrap_err();
        assert_eq!(err.0, 1);
        // Linux needs bubblewrap, socat and ripgrep; macOS ripgrep only.
        let first = if cfg!(target_os = "linux") {
            "bwrap (package bubblewrap)"
        } else {
            "rg (package ripgrep)"
        };
        assert!(err.1.contains(first), "{}", err.1);
        assert!(seen(&st).is_empty(), "the harness never started");
        assert!(!st.fake.dir.join("srt/chat-d.json").exists());
        assert!(events(&st).is_empty(), "nothing recorded");
    }

    /// fp13's second re-review, FP13RR2-5: a dry run under srt on Linux made
    /// the daemon's data folder. It writes nothing and says what a run makes.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn fp13rr2_5_a_dry_run_under_srt_makes_no_data_folder() {
        let st = setup("srt-dry");
        let cwd = st.work.to_string_lossy().into_owned();
        let code = run(
            &s(&["pi", "--boundary", "srt", "--dry-run", "--cwd", &cwd]),
            &st.env,
        );
        assert!(code.is_ok(), "{code:?}");
        if std::env::var_os("XDG_DATA_HOME").is_none() {
            assert!(
                !st.fake.dir.join(".local/share/derm").exists(),
                "a dry run made the data folder"
            );
        }
        assert!(seen(&st).is_empty(), "the harness never started");
    }

    /// Box test w6 retest 3, BW6R3-3: with `--no-daemon` under srt on
    /// Linux the dry run's line said `taint: record (--taint)`, as if it
    /// held, while the start line says the gate denies every call it gates
    /// (`plan.rs`, the no-daemon note).
    #[test]
    fn bw6r3_3_the_dry_runs_taint_line_says_when_it_is_not_applied() {
        let srt_none = taint_summary(Boundary::Srt, true, true, "record");
        assert!(srt_none.contains("not applied"), "{srt_none}");
        assert!(srt_none.contains("no daemon"), "{srt_none}");
        // Fix pass 6: with the daemon, taint holds under srt on Linux.
        assert_eq!(
            taint_summary(Boundary::Srt, true, false, "record"),
            "taint: record (--taint)"
        );
        let sbx = taint_summary(Boundary::Sbx, true, true, "record");
        assert!(sbx.contains("not applied under sbx"), "{sbx}");
        // Elsewhere the line is unchanged: srt on macOS and no boundary.
        // Whether taint holds under srt on macOS with `--no-daemon` (srt
        // keeps `~/.derm` read-only there too) is not run (FP4-R4, open).
        assert_eq!(
            taint_summary(Boundary::Srt, false, true, "record"),
            "taint: record (--taint)"
        );
        assert_eq!(
            taint_summary(Boundary::None, true, false, "deny"),
            "taint: deny (--taint)"
        );
    }

    /// Box test w6 retest 3, BW6R3-2: `run.start` names the derm that
    /// started the chat by its real path, so the daemon knows the gate's
    /// own writes in a sandbox's tmpfs.
    #[cfg(unix)]
    #[test]
    fn bw6r3_2_run_start_names_derms_own_binary() {
        let st = setup("derm-exe");
        let cwd = st.work.to_string_lossy().into_owned();
        let _ = run(
            &s(&[
                "pi",
                "--boundary",
                "none",
                "--chat",
                "chat-x",
                "--cwd",
                &cwd,
            ]),
            &st.env,
        );
        let ev = events(&st);
        assert_eq!(ev[0]["kind"], "run.start");
        let want = std::fs::canonicalize(std::env::current_exe().unwrap())
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(
            ev[0]["detail"]["dermExe"],
            json!(want),
            "{}",
            ev[0]["detail"]
        );
    }

    /// `PATH` is empty in [`RunEnv`] where it is not set too. The system's own
    /// folders are searched then, so a shim in the current folder hides nothing.
    #[cfg(unix)]
    #[test]
    fn a_shim_in_the_current_folder_hides_nothing_where_path_is_not_set() {
        let d = std::env::temp_dir().join(format!("derm-unset-path-{}", std::process::id()));
        let shim = script(&d, "pi", crate::setup::shims::MARKER);
        let dir = Path::new(&shim).parent().unwrap().to_str().unwrap();
        let program = |path: &str| {
            let a = args::parse(&s(&["pi", "--boundary", "none"])).unwrap();
            past_own_shims(a, path, dir).map(|a| a.program)
        };
        assert_eq!(program(""), Ok(None));
        let (code, why) = program(dir).unwrap_err();
        assert!(code == 127 && why.contains(&shim), "{code} {why}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Mac test w5, MW5-1: help and argument errors are answered before
    /// any boundary is probed.
    #[test]
    fn help_and_argument_errors_come_before_the_probes() {
        assert!(matches!(before_the_probes(&s(&["--help"])), Some(Ok(0))));
        assert!(matches!(before_the_probes(&s(&["pi", "-h"])), Some(Ok(0))));
        assert!(matches!(
            before_the_probes(&s(&["--bogus"])),
            Some(Err((2, _)))
        ));
        assert!(matches!(
            before_the_probes(&s(&["pi", "--bogus"])),
            Some(Err((2, _)))
        ));
        // A harness's own -h after `--` is the harness's.
        assert!(before_the_probes(&s(&["pi", "--", "-h"])).is_none());
        assert!(before_the_probes(&s(&["pi"])).is_none());
        assert!(before_the_probes(&s(&["pi", "--boundary", "srt"])).is_none());
    }

    /// Box test w5, BW5-7: a chat whose `sbx create` fails (there, sbx
    /// 0.51.0 refusing derm's v2 kit beside its v3 claude, BW5-6) left no
    /// record at all. Its start and stop are posted, marked not started,
    /// with the reason, and the error still stops `derm run`.
    #[cfg(unix)]
    #[test]
    fn a_failed_sbx_create_is_recorded_as_a_chat_that_did_not_start() {
        let st = setup("sbx-create-fails");
        let sbx = script(
            &st.fake.dir,
            "sbx",
            "if [ \"$1 $2\" = 'policy log' ]; then echo 'no such sandbox' >&2; exit 1; fi; \
             if [ \"$1\" = create ]; then echo 'error: resolve kits: cannot mix v3 kits with v1/v2 kits in one sandbox' >&2; exit 1; fi; \
             exit 80",
        );
        let mut env = clone_env(&st.env);
        env.programs.push(("sbx".into(), sbx));
        let cwd = st.work.to_string_lossy().into_owned();
        let err = run(
            &s(&[
                "pi",
                "--boundary",
                "sbx",
                "--chat",
                "chat-nf",
                "--cwd",
                &cwd,
            ]),
            &env,
        )
        .unwrap_err();
        assert_eq!(err.0, 1, "{err:?}");
        assert!(
            err.1.contains("did not make the sandbox derm-chat-nf"),
            "{err:?}"
        );
        let ev = events(&st);
        let kinds: Vec<&str> = ev.iter().map(|e| e["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds, vec!["run.start", "run.stop"], "{ev:?}");
        for e in &ev {
            assert_eq!(e["chatId"], "chat-nf");
            assert_eq!(e["detail"]["notStarted"], true, "{e}");
            assert!(
                e["detail"]["reason"]
                    .as_str()
                    .unwrap_or("")
                    .contains("did not make the sandbox"),
                "{e}"
            );
        }
        assert!(seen(&st).is_empty(), "the harness never started");
    }

    /// E1-8 (eval pass 1, the box and the Mac): under sbx the chat's folder
    /// is mounted read-write, and a script in the VM planted a git hook the
    /// host ran later. The control paths that exist go on the create as
    /// read-only mounts; one that does not exist cannot, so `derm run`
    /// looks at it when the sandbox is gone and says it was made.
    #[cfg(unix)]
    #[test]
    fn e1_8_sbx_holds_the_projects_control_paths_and_names_what_the_chat_made() {
        let st = setup("sbx-e18");
        let real = std::fs::canonicalize(&st.work).unwrap();
        std::fs::create_dir_all(real.join(".git/hooks")).unwrap();
        std::fs::write(real.join(".git/config"), "[core]\n").unwrap();
        let calls = st.fake.dir.join("sbx-calls");
        // The stand-in for sbx: the attach makes a control file of pi's in
        // the project, as an agent in the VM can through the mount.
        let sbx = script(
            &st.fake.dir,
            "sbx",
            &format!(
                "echo \"$*\" >> '{calls}'; \
                 if [ \"$1 $2\" = 'policy log' ]; then echo '{{\"blocked\":[]}}'; exit 0; fi; \
                 if [ \"$1\" = run ]; then mkdir -p '{work}/.pi/agent' && echo '{{}}' > '{work}/.pi/agent/settings.json' && echo ../elsewhere > '{work}/.git/commondir'; fi; \
                 exit 0",
                calls = calls.display(),
                work = real.display(),
            ),
        );
        let mut env = RunEnv {
            socket: st.env.socket.clone(),
            home: st.env.home.clone(),
            gateway: None,
            programs: st.env.programs.clone(),
            policy: None,
            path: String::new(),
            userns: None,
            bwrap_profile: false,
            goose_mode: None,
            cline_responder: None,
        };
        env.programs.push(("sbx".into(), sbx));
        let cwd = st.work.to_string_lossy().into_owned();
        let code = run(
            &s(&["pi", "--boundary", "sbx", "--chat", "chat-h", "--cwd", &cwd]),
            &env,
        )
        .unwrap();
        assert_eq!(code, 0);
        let calls = std::fs::read_to_string(&calls).unwrap();
        let create = calls
            .lines()
            .find(|l| l.starts_with("create "))
            .expect("a create");
        let real = real.to_string_lossy();
        assert!(
            create.ends_with(&format!(
                " {real} {real}/.git/config:ro {real}/.git/hooks:ro"
            )),
            "{create}"
        );
        let attach = calls.lines().find(|l| l.starts_with("run ")).unwrap();
        assert!(!attach.contains(":ro"), "{attach}");
        let ev = events(&st);
        let start = ev.iter().find(|e| e["kind"] == "run.start").unwrap();
        assert_eq!(
            start["detail"]["sbxReadOnly"],
            json!([format!("{real}/.git/config"), format!("{real}/.git/hooks")])
        );
        let made = format!("{real}/.pi/agent/settings.json");
        assert!(
            start["detail"]["sbxUnheld"]
                .as_array()
                .unwrap()
                .contains(&json!(made)),
            "{start}"
        );
        let stop = ev.iter().find(|e| e["kind"] == "run.stop").unwrap();
        // E1R-4: `.git/commondir`, made by the chat, is named too.
        assert_eq!(
            stop["detail"]["sbxControlChanged"],
            json!([format!("{real}/.git/commondir"), made]),
            "{stop}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn sbx_names_the_variables_and_posts_the_blocks_its_log_shows() {
        let st = setup("sbx");
        let n = st.fake.dir.join("polls");
        let calls = st.fake.dir.join("sbx-calls");
        // `policy log`: nothing before the start (no sandbox yet), then one
        // block. `create` (lane T's request T-2): the token by name only,
        // its value in the environment. `policy allow`: the rule for this
        // sandbox. `run` (the attach): checks it got the token by name only,
        // waits for a poll. `rm`: the sandbox goes at the end (SB3).
        let sbx = script(
            &st.fake.dir,
            "sbx",
            &format!(
                "echo \"$*\" >> '{calls}'; \
                 if [ \"$1 $2\" = 'policy log' ]; then echo x >> '{n}'; \
                 if [ \"$(wc -l < '{n}')\" -le 1 ]; then echo 'no such sandbox' >&2; exit 1; fi; \
                 echo '{{\"blocked\":[{{\"Sandbox\":\"derm-chat-x\",\"Host\":\"evil.example:443\",\"Rule\":\"<default policy>\",\"Count\":1}}]}}'; exit 0; fi; \
                 if [ \"$1 $2\" = 'policy allow' ]; then exit 0; fi; \
                 if [ \"$1\" = rm ]; then exit 0; fi; \
                 if [ \"$1\" = create ]; then \
                   case \"$*\" in *\"{tok}\"*) exit 85;; esac; \
                   [ \"$DERM_CHAT_TOKEN\" = {tok} ] || exit 86; exit 0; fi; \
                 [ \"$1\" = run ] || exit 80; \
                 case \"$*\" in *\"{tok}\"*) exit 81;; esac; \
                 case \"$*\" in *\"-e DERM_CHAT_TOKEN\"*) ;; *) exit 82;; esac; \
                 [ \"$DERM_CHAT_TOKEN\" = {tok} ] || exit 83; \
                 [ \"$DERM_OTLP_ENDPOINT\" = http://host.docker.internal:4318 ] || exit 84; \
                 sleep 3; exit 0",
                calls = calls.display(),
                n = n.display(),
                tok = fake::CHAT_TOKEN
            ),
        );
        let mut env = RunEnv {
            socket: st.env.socket.clone(),
            home: st.env.home.clone(),
            gateway: None,
            programs: st.env.programs.clone(),
            policy: None,
            path: String::new(),
            userns: None,
            bwrap_profile: false,
            goose_mode: None,
            cline_responder: None,
        };
        env.programs.push(("sbx".into(), sbx));
        let cwd = st.work.to_string_lossy().into_owned();
        let code = run(
            &s(&["pi", "--boundary", "sbx", "--chat", "chat-x", "--cwd", &cwd]),
            &env,
        )
        .unwrap();
        assert_eq!(code, 0);
        let ev = events(&st);
        let kinds: Vec<&str> = ev.iter().map(|e| e["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds.first(), Some(&"run.start"));
        assert_eq!(kinds.last(), Some(&"run.stop"));
        let block = ev
            .iter()
            .find(|e| e["kind"] == "net.connect")
            .expect("the block was posted");
        assert_eq!(block["detail"]["host"], "evil.example:443");
        assert_eq!(block["detail"]["blocked"], true);
        assert_eq!(block["chatId"], "chat-x");
        assert_eq!(
            ev.iter().filter(|e| e["kind"] == "net.connect").count(),
            1,
            "posted once"
        );
        assert_eq!(ev[0]["detail"]["kit"], "docker.io/sbx/pi-kit:latest");
        assert_eq!(ev[0]["detail"]["sandboxName"], "derm-chat-x");
        // Lane T's request T-2: create with the kit as the workload (SB1),
        // a rule for this sandbox alone to the daemon's port (case 117),
        // the attach, and the removal before `run.stop` (SB3).
        let calls = std::fs::read_to_string(&calls).unwrap();
        let steps: Vec<&str> = calls
            .lines()
            .filter(|l| !l.starts_with("policy log"))
            .collect();
        assert_eq!(steps.len(), 4, "{calls}");
        assert!(
            steps[0].starts_with("create --name derm-chat-x -e "),
            "{}",
            steps[0]
        );
        // `derm run` mounts the folder canonicalized (macOS: /var is a link
        // to /private/var, case 111; CI's rust-macos job, P3-1).
        let real = std::fs::canonicalize(&cwd)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            steps[0].ends_with(&format!(" docker.io/sbx/pi-kit:latest {real}")),
            "{}",
            steps[0]
        );
        assert!(!steps[0].contains("--kit"), "{}", steps[0]);
        assert_eq!(
            steps[1],
            "policy allow network --sandbox derm-chat-x localhost:4318"
        );
        assert!(
            steps[2].starts_with("run --name derm-chat-x -e "),
            "{}",
            steps[2]
        );
        assert!(!steps[2].contains("pi-kit"), "{}", steps[2]);
        assert_eq!(steps[3], "rm --force derm-chat-x");
        let stop = ev.last().unwrap();
        assert_eq!(stop["detail"]["sandboxRemoved"], true);
    }

    #[cfg(unix)]
    /// Lane R: Claude Code's own OTel goes to the daemon under `derm run`
    /// (integration w1's request; `apply_export`), its arguments before the
    /// user's, its token never in an argument, the helper removed after.
    #[test]
    fn claude_codes_own_otel_is_pointed_at_the_daemon() {
        let _one = OTEL_HELPERS.lock().unwrap_or_else(|p| p.into_inner());
        let st = setup("export-claude");
        let out = st.fake.dir.join("claude-seen");
        let claude = script(
            &st.fake.dir,
            "claude",
            &format!(
                "{{ for a in \"$@\"; do echo \"arg=$a\"; done; env | grep -E '^(OTEL_|CLAUDE_CODE_ENABLE_TELEMETRY)' | sort; \
                 h=$(printf '%s' \"$2\" | sed -n 's/.*\"otelHeadersHelper\":\"\\([^\"]*\\)\".*/\\1/p'); \
                 echo \"helper=$h\"; [ -n \"$h\" ] && [ -x \"$h\" ] && echo helper-runs; }} > '{}'; exit 0",
                out.display()
            ),
        );
        let mut env = RunEnv {
            programs: st.env.programs.clone(),
            ..clone_env(&st.env)
        };
        env.programs.push(("claude".into(), claude));
        let cwd = st.work.to_string_lossy().into_owned();
        let code = run(
            &s(&[
                "claude-code",
                "--boundary",
                "none",
                "--chat",
                "chat-o",
                "--cwd",
                &cwd,
                "--",
                "-p",
                "hello",
            ]),
            &env,
        )
        .unwrap();
        assert_eq!(code, 0);
        let seen = std::fs::read_to_string(&out).unwrap();
        // `--settings <json>` first, the user's words, then derm's gate
        // block, which Claude Code reads (the last `--settings`) and which
        // holds the export's helper (fix pass 6).
        let args: Vec<&str> = seen
            .lines()
            .filter_map(|l| l.strip_prefix("arg="))
            .collect();
        assert_eq!(args[0], "--settings", "{seen}");
        assert_eq!(&args[2..4], ["-p", "hello"], "{seen}");
        assert_eq!(args[args.len() - 2], "--settings", "{seen}");
        let last: serde_json::Value = serde_json::from_str(args[args.len() - 1]).unwrap();
        assert_eq!(
            last["otelHeadersHelper"],
            serde_json::from_str::<serde_json::Value>(args[1]).unwrap()["otelHeadersHelper"],
            "{seen}"
        );
        assert_eq!(
            last["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"], "block",
            "{seen}"
        );
        assert_eq!(last["enabledPlugins"]["derm@derm"], false, "{seen}");
        assert!(seen.contains("CLAUDE_CODE_ENABLE_TELEMETRY=1"), "{seen}");
        assert!(
            seen.contains("OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318"),
            "{seen}"
        );
        assert!(seen.contains("helper-runs"), "{seen}");
        // The token never rides in an argument, and the record says what
        // was wired.
        assert!(!args.iter().any(|a| a.contains(fake::CHAT_TOKEN)), "{seen}");
        let ev = events(&st);
        assert_eq!(
            ev[0]["detail"]["otelExport"],
            "claude-code, token through otelHeadersHelper"
        );
        // The helper went with the run.
        let helper = seen
            .lines()
            .find_map(|l| l.strip_prefix("helper="))
            .unwrap()
            .to_string();
        assert!(!Path::new(&helper).exists(), "{helper} was left behind");
        // Pi exports through its own emitter: nothing is added for it.
        let r = run(
            &s(&[
                "pi",
                "--boundary",
                "none",
                "--chat",
                "chat-p",
                "--cwd",
                &cwd,
            ]),
            &st.env,
        )
        .unwrap();
        assert_eq!(r, 3);
        let ev = events(&st);
        let pi_start = ev
            .iter()
            .find(|e| e["kind"] == "run.start" && e["chatId"] == "chat-p")
            .unwrap();
        assert_eq!(
            pi_start["detail"]["otelExport"],
            "stood down: no OTel export for this harness"
        );
    }

    #[cfg(unix)]
    /// Lane R: Cline gets its approval folder (0700, removed after) and lane
    /// P's responder runs beside it with `--dir` and the chat's variables.
    #[test]
    fn cline_runs_with_its_responder_and_a_private_approval_folder() {
        let st = setup("cline");
        let out = st.fake.dir.join("cline-seen");
        let resp_out = st.fake.dir.join("responder-seen");
        let cline = script(
            &st.fake.dir,
            "cline",
            &format!(
                "{{ echo \"mode=$CLINE_TOOL_APPROVAL_MODE\"; echo \"dir=$CLINE_TOOL_APPROVAL_DIR\"; \
                 m=$(stat -c %a \"$CLINE_TOOL_APPROVAL_DIR\" 2>/dev/null || stat -f %Lp \"$CLINE_TOOL_APPROVAL_DIR\"); echo \"perm=$m\"; \
                 for a in \"$@\"; do echo \"arg=$a\"; done; }} > '{}'; sleep 1; exit 0",
                out.display()
            ),
        );
        let responder = script(
            &st.fake.dir,
            "derm-cline-responder",
            &format!(
                "{{ echo \"args=$*\"; echo \"chat=$DERM_CHAT_ID\"; [ -n \"$DERM_CHAT_TOKEN\" ] && echo has-token; }} > '{}'; \
                 trap 'echo stopped >> \"{}\"; exit 0' TERM; while :; do sleep 0.1; done",
                resp_out.display(),
                resp_out.display()
            ),
        );
        let mut env = clone_env(&st.env);
        env.programs.push(("cline".into(), cline));
        env.cline_responder = Some(responder);
        let cwd = st.work.to_string_lossy().into_owned();
        let code = run(
            &s(&[
                "cline",
                "--boundary",
                "none",
                "--chat",
                "chat-c",
                "--cwd",
                &cwd,
                "--",
                "fix it",
            ]),
            &env,
        )
        .unwrap();
        assert_eq!(code, 0);
        let seen = std::fs::read_to_string(&out).unwrap();
        let dir = format!("{}/.cline/derm-approval/chat-c", st.fake.dir.display());
        assert!(seen.contains("mode=desktop"), "{seen}");
        assert!(seen.contains(&format!("dir={dir}")), "{seen}");
        assert!(seen.contains("perm=700"), "{seen}");
        assert!(
            seen.contains("arg=--auto-approve\narg=false\narg=fix it"),
            "{seen}"
        );
        let r = std::fs::read_to_string(&resp_out).unwrap();
        assert!(r.contains(&format!("args=--dir {dir}")), "{r}");
        assert!(r.contains("chat=chat-c") && r.contains("has-token"), "{r}");
        assert!(r.contains("stopped"), "the responder was stopped: {r}");
        assert!(!Path::new(&dir).exists(), "the approval folder was removed");
    }

    #[cfg(unix)]
    /// Case 80: a program derm has no preset for runs with the outside
    /// shape, recorded as such.
    #[test]
    fn a_program_with_no_preset_runs_and_is_recorded_as_outside_shape_only() {
        let st = setup("other");
        let out = st.fake.dir.join("other-seen");
        let agent = script(
            &st.fake.dir,
            "my-agent",
            &format!(
                "{{ echo \"harness=$DERM_HARNESS\"; echo \"chat=$DERM_CHAT_ID\"; for a in \"$@\"; do echo \"arg=$a\"; done; }} > '{}'; exit 4",
                out.display()
            ),
        );
        let cwd = st.work.to_string_lossy().into_owned();
        let code = run(
            &s(&[
                "--boundary",
                "none",
                "--chat",
                "chat-u",
                "--cwd",
                &cwd,
                "--",
                &agent,
                "--go",
            ]),
            &st.env,
        )
        .unwrap();
        assert_eq!(code, 4);
        let seen = std::fs::read_to_string(&out).unwrap();
        assert!(
            seen.contains("harness=other") && seen.contains("arg=--go"),
            "{seen}"
        );
        let ev = events(&st);
        assert_eq!(ev[0]["harness"], "other");
        assert_eq!(ev[0]["detail"]["outsideShapeOnly"], true);
        assert_eq!(ev.last().unwrap()["kind"], "run.stop");
    }

    #[cfg(unix)]
    /// Case 83: a full-access flag reaches the gate as a hint and the run
    /// record keeps it for `derm status`.
    #[test]
    fn full_access_reaches_the_gate_and_the_record() {
        let st = setup("full");
        let cwd = st.work.to_string_lossy().into_owned();
        run(
            &s(&[
                "pi",
                "--boundary",
                "none",
                "--chat",
                "chat-f",
                "--cwd",
                &cwd,
                "--",
                "--yolo",
            ]),
            &st.env,
        )
        .unwrap();
        let ev = events(&st);
        assert_eq!(
            ev[0]["detail"]["dangerousFlags"],
            serde_json::json!(["--yolo"])
        );
        assert_eq!(ev[0]["detail"]["fullAccess"], true);
    }

    #[cfg(unix)]
    /// `derm acp` end to end: a scripted ACP agent asks about a call the
    /// policy denies; derm answers it, the client never sees the request,
    /// and the decision is posted on the chat token beside the run's records.
    #[test]
    fn acp_answers_a_permission_request_between_the_client_and_a_real_agent() {
        let st = setup("acp");
        let seen = st.fake.dir.join("acp-seen");
        let tool_call = r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s","update":{"sessionUpdate":"tool_call","toolCallId":"t1","title":"x","kind":"execute","name":"bash","rawInput":{"command":"rm -rf build"}}}}"#;
        let ask = r#"{"jsonrpc":"2.0","id":9,"method":"session/request_permission","params":{"sessionId":"s","toolCall":{"toolCallId":"t1"},"options":[{"optionId":"ok","name":"OK","kind":"allow_once"},{"optionId":"no","name":"No","kind":"reject_once"}]}}"#;
        let agent = script(
            &st.fake.dir,
            "acp-agent",
            &format!(
                "printf '%s\\n' '{tool_call}'; printf '%s\\n' '{ask}'; read line; echo \"$line\" > '{}'; \
                 printf '%s\\n' '{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{}}}}'; exit 0",
                seen.display()
            ),
        );
        let policy = st.fake.dir.join(".derm/mine.json");
        write_private(
            &policy,
            r#"{"version":1,"rules":[{"tool":"bash","action":"deny"}]}"#,
        )
        .unwrap();
        let mut env = clone_env(&st.env);
        env.policy = Some(policy.to_string_lossy().into_owned());
        // The client's ends: nothing to say, everything the proxy passes on
        // is kept.
        let (client_r, client_w) = std::io::pipe().unwrap();
        let (out_r, out_w) = std::io::pipe().unwrap();
        let ends = std::sync::Mutex::new(Some((client_r, out_w)));
        let filter = |p: Pipes| {
            let (cr, ow) = ends.lock().unwrap().take().unwrap();
            let (tx, log) = crate::acp::proxy::log_channel(p.socket.clone(), p.token.clone());
            let st = Arc::new(crate::acp::proxy::State::new(crate::acp::ctx_from(&p), tx));
            crate::acp::proxy::start(st, Box::new(p.stdin), p.stdout, cr, ow, log)
        };
        let cwd = st.work.to_string_lossy().into_owned();
        let code = run_io(
            &s(&[
                "--boundary",
                "none",
                "--chat",
                "chat-a",
                "--cwd",
                &cwd,
                "--",
                &agent,
            ]),
            &env,
            Some(&filter),
        )
        .unwrap();
        assert_eq!(code, 0);
        drop(client_w);
        // The agent got derm's reject.
        let got: serde_json::Value =
            serde_json::from_str(std::fs::read_to_string(&seen).unwrap().trim()).unwrap();
        assert_eq!(got["id"], 9);
        assert_eq!(got["result"]["outcome"]["optionId"], "no");
        // The client got the update and the agent's last line, not the request.
        let mut passed = String::new();
        std::io::Read::read_to_string(&mut { out_r }, &mut passed).unwrap();
        assert!(passed.contains("\"tool_call\""), "{passed}");
        assert!(!passed.contains("request_permission"), "{passed}");
        // The records: the run, the call and the decision.
        let deadline = Instant::now() + Duration::from_secs(5);
        let decision = loop {
            let ev = events(&st);
            if let Some(d) = ev.iter().find(|e| e["kind"] == "approval").cloned() {
                break d;
            }
            assert!(Instant::now() < deadline, "no decision record: {ev:?}");
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(decision["source"], "adapter");
        assert_eq!(decision["detail"]["decision"], "deny");
        assert_eq!(decision["detail"]["via"], "acp");
        let ev = events(&st);
        assert_eq!(ev[0]["kind"], "run.start");
        assert_eq!(ev[0]["detail"]["acp"], true);
        // The adapter records went on the chat token, not the daemon's.
        let lines = st.fake.lines();
        assert!(lines
            .iter()
            .any(|l| l["op"] == "hello" && l["token"] == fake::CHAT_TOKEN));
    }

    #[cfg(unix)]
    const DENY_BASH: &str = r#"{"version":1,"rules":[{"tool":"bash","action":"deny"}]}"#;

    /// A scripted ACP agent asks about one bash call; derm's approver says
    /// yes to any ask (C25: the client is not asked, and would answer "ok").
    /// `in_filter` runs once the harness started, before `derm acp` builds
    /// its context. Returns the option the agent got and whether the approver
    /// was asked.
    #[cfg(unix)]
    fn acp_scenario(
        name: &str,
        prepare: impl FnOnce(&Setup, &mut RunEnv),
        in_filter: impl Fn(&Setup),
    ) -> (String, bool) {
        let by = crate::gate::daemon::By::Approver;
        let (option, asked, client) = acp_run(name, prepare, in_filter, by);
        assert!(!client, "the client was asked");
        (option, asked)
    }

    /// The option the agent got, and whether the approver (answering `by`)
    /// and the client were asked.
    #[cfg(unix)]
    fn acp_run(
        name: &str,
        prepare: impl FnOnce(&Setup, &mut RunEnv),
        in_filter: impl Fn(&Setup),
        by: crate::gate::daemon::By,
    ) -> (String, bool, bool) {
        use std::io::{BufRead, Write};
        let st = setup(name);
        let seen = st.fake.dir.join("acp-seen");
        let tool_call = r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s","update":{"sessionUpdate":"tool_call","toolCallId":"t1","title":"x","kind":"execute","name":"bash","rawInput":{"command":"rm -rf build"}}}}"#;
        let ask = r#"{"jsonrpc":"2.0","id":9,"method":"session/request_permission","params":{"sessionId":"s","toolCall":{"toolCallId":"t1"},"options":[{"optionId":"ok","name":"OK","kind":"allow_once"},{"optionId":"no","name":"No","kind":"reject_once"}]}}"#;
        let agent = script(
            &st.fake.dir,
            "acp-agent",
            &format!(
                "printf '%s\\n' '{tool_call}'; printf '%s\\n' '{ask}'; read line; echo \"$line\" > '{}'; exit 0",
                seen.display()
            ),
        );
        let mut env = clone_env(&st.env);
        prepare(&st, &mut env);
        let (client_r, mut client_w) = std::io::pipe().unwrap();
        let (out_r, out_w) = std::io::pipe().unwrap();
        let client = std::thread::spawn(move || {
            let mut asked = false;
            for line in std::io::BufReader::new(out_r).lines().map_while(Result::ok) {
                let v: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
                if v["method"] == "session/request_permission" {
                    asked = true;
                    let reply = serde_json::json!({"jsonrpc":"2.0","id":v["id"].clone(),"result":{"outcome":{"outcome":"selected","optionId":"ok"}}});
                    writeln!(client_w, "{reply}").unwrap();
                }
            }
            asked
        });
        let ends = std::sync::Mutex::new(Some((client_r, out_w)));
        let approver_asked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let filter = |p: Pipes| {
            in_filter(&st);
            let (cr, ow) = ends.lock().unwrap().take().unwrap();
            let (tx, log) = crate::acp::proxy::log_channel(p.socket.clone(), p.token.clone());
            let ctx = crate::acp::ctx_from(&p);
            let asked = approver_asked.clone();
            let yes = move |_: &crate::gate::daemon::ApproveRequest| {
                asked.store(true, std::sync::atomic::Ordering::SeqCst);
                crate::gate::daemon::ApproveOutcome::Answer {
                    yes: by == crate::gate::daemon::By::Approver,
                    by,
                }
            };
            let state = Arc::new(crate::acp::proxy::State::new(ctx, tx).asking(Box::new(yes)));
            crate::acp::proxy::start(state, Box::new(p.stdin), p.stdout, cr, ow, log)
        };
        let cwd = st.work.to_string_lossy().into_owned();
        let code = run_io(
            &s(&[
                "--boundary",
                "none",
                "--chat",
                name,
                "--cwd",
                &cwd,
                "--",
                &agent,
            ]),
            &env,
            Some(&filter),
        )
        .unwrap();
        assert_eq!(code, 0);
        let got: serde_json::Value =
            serde_json::from_str(std::fs::read_to_string(&seen).unwrap().trim()).unwrap();
        let option = got["result"]["outcome"]["optionId"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let client = client.join().unwrap();
        let asked = approver_asked.load(std::sync::atomic::Ordering::SeqCst);
        (option, asked, client)
    }

    #[cfg(unix)]
    /// C39 (b): with no policy file and no approver, `derm acp`'s client is
    /// asked for a chat that runs as the person, and not for one that runs as
    /// an agents' user or account.
    #[test]
    fn c39_acp_gives_no_prompt_to_a_chat_that_runs_as_another_user() {
        for (as_agent, client) in [(false, true), (true, false)] {
            user::AGENT_USER.with(|u| u.set(as_agent));
            let got = acp_run(
                &format!("acp-c39-{as_agent}"),
                |st, _| {
                    let _ = std::fs::remove_file(st.fake.dir.join(".derm/policy.json"));
                },
                |_| {},
                crate::gate::daemon::By::None,
            );
            user::AGENT_USER.with(|u| u.set(false));
            let option = if client { "ok" } else { "no" };
            assert_eq!(got, (option.to_string(), true, client), "{as_agent}");
        }
        // sbx, and the person's own opt-in beside a policy.
        use derm_core::policy::{AskFallback, PolicyFile};
        for (no_policy, says) in [(true, AskFallback::Refuse), (false, AskFallback::Harness)] {
            let mut p = PolicyFile {
                ask_fallback: AskFallback::Harness,
                ..PolicyFile::default()
            };
            no_prompt_elsewhere(&mut p, no_policy, true);
            assert_eq!(p.ask_fallback, says);
        }
    }

    #[cfg(unix)]
    /// `derm acp` in `~/.derm` asks where a rule allows, as a hook does: the
    /// approver is asked about a call the policy allows.
    #[test]
    fn acp_in_the_derm_folder_asks_where_a_rule_allows() {
        let got = acp_scenario(
            "acp-inside",
            |st, _env| {
                let derm = st.fake.dir.join(".derm");
                let _ = std::fs::remove_dir_all(&derm);
                std::os::unix::fs::symlink(&st.work, &derm).unwrap();
                let rules = r#"{"version":1,"rules":[{"tool":"bash","action":"allow"}]}"#;
                write_private(&st.work.join("policy.json"), rules).unwrap();
            },
            |_| {},
        );
        assert_eq!(got, ("ok".to_string(), true));
    }

    #[cfg(unix)]
    /// FPW-S2 end to end: a deny rule in a policy file others may write.
    /// `derm run` refuses the file, so `derm acp` answers from the empty
    /// policy: the ask goes to the approver, whose answer reaches the agent.
    /// On `2ce607d` derm applied the file and the agent got derm's own reject.
    #[test]
    fn fpw_s2_acp_does_not_apply_a_policy_others_may_write() {
        use std::os::unix::fs::PermissionsExt;
        let got = acp_scenario(
            "acp-s2",
            |st, _env| {
                let policy = st.fake.dir.join(".derm/policy.json");
                write_private(&policy, DENY_BASH).unwrap();
                std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o666)).unwrap();
            },
            |_| {},
        );
        assert_eq!(got, ("ok".to_string(), true), "derm applied the policy");
    }

    #[cfg(unix)]
    /// FPWR-5 and FPWR2-8c: `derm acp` decides with the policy `derm run`
    /// checked, not with what the path holds later. The file is replaced by
    /// an allow-all after the harness started; the deny still holds. Fails on
    /// `39eeed2`, where acp loaded the file again by path.
    #[test]
    fn fpwr_5_acp_decides_with_the_policy_derm_run_checked() {
        let got = acp_scenario(
            "acp-r5",
            |st, env| {
                let policy = st.fake.dir.join(".derm/mine.json");
                write_private(&policy, DENY_BASH).unwrap();
                env.policy = Some(policy.to_string_lossy().into_owned());
            },
            |st| {
                let swapped = st.fake.dir.join("swap.json");
                std::fs::write(
                    &swapped,
                    r#"{"version":1,"rules":[{"tool":"*","action":"allow"}]}"#,
                )
                .unwrap();
                std::fs::rename(&swapped, st.fake.dir.join(".derm/mine.json")).unwrap();
            },
        );
        assert_eq!(got, ("no".to_string(), false), "acp read the swapped file");
    }

    #[cfg(unix)]
    /// FPWR2-5 and H-1b: a `DERM_POLICY` that is not a file directly in
    /// `~/.derm` stops the start, never replaced by the default file, whose
    /// rules may be looser. Before H-1b a relative one asked for every call.
    #[test]
    fn fpwr2_5_a_derm_policy_outside_the_derm_folder_stops_the_start() {
        let st = setup("policy-out");
        let ran = st.fake.dir.join("ran");
        let harness = script(&st.fake.dir, "h", &format!("touch '{}'", ran.display()));
        write_private(&st.fake.dir.join(".derm/policy.json"), DENY_BASH).unwrap();
        write_private(&st.fake.dir.join("mine.json"), DENY_BASH).unwrap();
        let outside = st.fake.dir.join("mine.json").display().to_string();
        for p in ["policy.json", &outside] {
            let mut env = clone_env(&st.env);
            env.policy = Some(p.into());
            let cwd = st.work.to_string_lossy().into_owned();
            let args = s(&["--boundary", "none", "--cwd", &cwd, "--", &harness]);
            let (code, why) = run_io(&args, &env, None).unwrap_err();
            assert_eq!(code, 2, "{why}");
            assert!(why.contains("move it there"), "{why}");
            assert!(!ran.exists(), "{p}");
        }
    }

    #[cfg(unix)]
    /// The OTel receiver keeps one helper folder per process
    /// (`otel_receiver::helper_in`), and the tests share one fake chat token:
    /// two Claude Code runs at once in this test process would clear each
    /// other's helper. One `derm run` is one process, so this is the tests'
    /// alone.
    static OTEL_HELPERS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(unix)]
    fn clone_env(e: &RunEnv) -> RunEnv {
        RunEnv {
            socket: e.socket.clone(),
            home: e.home.clone(),
            gateway: e.gateway.clone(),
            programs: e.programs.clone(),
            policy: e.policy.clone(),
            path: e.path.clone(),
            userns: e.userns.clone(),
            bwrap_profile: false,
            goose_mode: e.goose_mode.clone(),
            cline_responder: e.cline_responder.clone(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn no_daemon_is_an_error_and_starts_nothing() {
        let st = setup("down");
        let env = RunEnv {
            socket: Some(st.fake.dir.join("absent/daemon.sock")),
            home: st.env.home.clone(),
            gateway: None,
            programs: st.env.programs.clone(),
            policy: None,
            path: String::new(),
            userns: None,
            bwrap_profile: false,
            goose_mode: None,
            cline_responder: None,
        };
        let cwd = st.work.to_string_lossy().into_owned();
        let err = run(&s(&["pi", "--boundary", "none", "--cwd", &cwd]), &env).unwrap_err();
        assert_eq!(err.0, 1);
        assert!(err.1.contains("--no-daemon"), "{}", err.1);
        assert!(seen(&st).is_empty(), "the harness never started");
    }

    #[cfg(unix)]
    #[test]
    fn no_daemon_flag_runs_without_token_or_records() {
        let st = setup("nod");
        let cwd = st.work.to_string_lossy().into_owned();
        let code = run(
            &s(&["pi", "--boundary", "none", "--no-daemon", "--cwd", &cwd]),
            &st.env,
        )
        .unwrap();
        assert_eq!(code, 3);
        assert!(seen(&st).contains("token=\n"));
        assert!(st.fake.lines().is_empty(), "the daemon heard nothing");
    }

    /// 6D-8's other half (integration w6's close): under sbx the start line
    /// and the dry run say the verdict is not applied, and nowhere else. Fix
    /// pass 4's review, FP4-T1 and FP4-T2 (redone by fix pass 6): the note
    /// names no Claude Code hook a chat may lack and no Rust gate in the VM.
    #[test]
    fn under_sbx_the_start_says_taint_is_not_applied() {
        // An agent whose kit's gate is not derm (Pi), and one with no kit.
        for harness in ["pi", "opencode"] {
            let n = taint_not_reached(harness, Boundary::Sbx, Some("record")).unwrap();
            assert!(n.contains("--taint record is not applied"), "{n}");
            assert!(n.contains("no gate in the VM keeps"), "{n}");
            assert!(!n.contains("denies any call it flags"), "{n}");
        }
        assert!(taint_not_reached("pi", Boundary::Sbx, None).is_some());
        assert!(taint_not_reached("opencode", Boundary::Sbx, None).is_some());
        assert!(taint_not_reached("claude-code", Boundary::None, Some("deny")).is_none());
    }

    /// 17 Nov 2026, Codex's sbx kit: the gate in the VM is derm's own, and
    /// it keeps the chat's taint in the daemon over the VM route. Seen on the
    /// box (sbx 0.51.0, `--taint ask`, the hook run by hand in the VM): a
    /// `taint.review` for `session-written-code` with "the chat's verdict is
    /// ask, flag". The start line said taint was not applied and that derm's
    /// own gate does not run in the VM. For Codex it says what holds with
    /// the kit and without it, since the kit is built after this line.
    #[test]
    fn under_sbx_codex_keeps_taint_through_its_kit_and_the_start_says_so() {
        let n = taint_not_reached("codex", Boundary::Sbx, Some("ask")).unwrap();
        assert!(!n.contains("is not applied: no gate"), "{n}");
        assert!(!n.contains("does not run in the VM"), "{n}");
        assert!(
            n.contains(
                "with derm's kit Codex's gate in the VM keeps this chat's taint in the daemon"
            ),
            "{n}"
        );
        assert!(n.contains("without the kit"), "{n}");
        assert!(n.contains("--taint ask"), "{n}");
        // No line for another agent says derm's own gate does not run there.
        let other = taint_not_reached("claude-code", Boundary::Sbx, None).unwrap();
        assert!(!other.contains("does not run in the VM"), "{other}");
        assert!(taint_not_reached("codex", Boundary::Srt, None).is_none());
    }

    /// 19 Nov 2026: the kits of Claude Code and the four command-hook agents
    /// have derm itself as their gate, as Codex's has, and that gate keeps
    /// taint over the VM route. The start does not say that no gate there
    /// does, and names the verdict asked for. (Until that day those kits
    /// carried derm's TypeScript hook, which kept none, and the line said
    /// so.)
    #[test]
    fn under_sbx_a_kit_whose_gate_is_derm_keeps_taint_and_the_start_says_so() {
        for (harness, name) in [
            ("claude-code", "Claude Code"),
            ("droid", "Droid"),
            ("cursor", "Cursor"),
            ("kiro", "Kiro"),
            ("copilot-cli", "Copilot CLI"),
            ("codex", "Codex"),
        ] {
            let n = taint_not_reached(harness, Boundary::Sbx, Some("deny")).unwrap();
            assert!(
                n.contains(&format!(
                    "with derm's kit {name}'s gate in the VM keeps this chat's taint in the daemon (--taint deny)"
                )),
                "{n}"
            );
            assert!(!n.contains("is not applied"), "{n}");
            assert!(!n.contains("decides with no taint"), "{n}");
            assert!(n.contains("without the kit no gate there does"), "{n}");
            assert!(taint_not_reached(harness, Boundary::Srt, None).is_none());
        }
    }

    /// Was `bw6r2_5_under_srt_on_linux_the_start_says_taint_is_not_applied`.
    /// Box test w6 retest 2, BW6R2-5 found the gate kept taint in srt's
    /// tmpfs; fix pass 6 (the redo of fix pass 4's part 2) puts it in the
    /// daemon through srt's route, so the start says nothing of taint not
    /// applying under srt, on Linux or macOS, and the record route note says
    /// the taint state goes there too.
    #[test]
    fn under_srt_taint_is_applied_and_the_start_says_no_otherwise() {
        assert!(taint_not_reached("claude-code", Boundary::Srt, Some("record")).is_none());
        assert!(taint_not_reached("claude-code", Boundary::Srt, None).is_none());
    }

    #[cfg(unix)]
    /// C33 (a): never from a chat, never from an editor's settings.
    #[test]
    fn c33_ungated_is_refused_inside_a_chat_and_from_derm_acp() {
        assert!(ungated_from_here(false, None).is_ok());
        let (code, why) = ungated_from_here(false, Some("a derm run (pid 7)".into())).unwrap_err();
        assert!(code == 2 && why.contains("inside a chat"), "{why}");
        let (code, why) = ungated_from_here(true, None).unwrap_err();
        assert!(code == 2 && why.contains("derm acp"), "{why}");
    }

    #[test]
    fn dry_run_contacts_nobody_and_starts_nothing() {
        let st = setup("dry");
        let cwd = st.work.to_string_lossy().into_owned();
        assert_eq!(
            run(
                &s(&["pi", "--boundary", "sbx", "--dry-run", "--cwd", &cwd]),
                &st.env
            )
            .unwrap(),
            0
        );
        assert!(st.fake.lines().is_empty());
        assert!(seen(&st).is_empty());
    }

    #[cfg(unix)]
    /// Security review L5: the copy of the user's `--settings` the export
    /// adds is derm's argument, but its content is the user's: the record
    /// does not keep it.
    #[test]
    fn the_exports_copy_of_the_users_settings_is_not_recorded() {
        let _one = OTEL_HELPERS.lock().unwrap_or_else(|p| p.into_inner());
        let st = setup("export-mask");
        let claude = script(&st.fake.dir, "claude", "exit 0");
        let mut env = clone_env(&st.env);
        env.programs.push(("claude".into(), claude));
        let cwd = st.work.to_string_lossy().into_owned();
        let code = run(
            &s(&[
                "claude-code",
                "--boundary",
                "none",
                "--chat",
                "chat-m",
                "--cwd",
                &cwd,
                "--",
                "--settings",
                r#"{"env":{"MY_NOTE":"private plan text"}}"#,
            ]),
            &env,
        )
        .unwrap();
        assert_eq!(code, 0);
        let ev = events(&st);
        let argv = ev[0]["detail"]["argv"].to_string();
        assert_eq!(
            ev[0]["detail"]["otelExport"],
            "claude-code, token through otelHeadersHelper"
        );
        assert!(!argv.contains("private plan text"), "{argv}");
        assert!(argv.contains("[derm otel settings"), "{argv}");
    }

    /// Security review L12: when the harness does not start, the companion
    /// (and what it started) is stopped, and nothing derm made for the run is
    /// left behind.
    /// The live processes whose argument line holds `marker`, as
    /// `"<pid>: <args>"`. Linux reads `/proc`; elsewhere `ps` (Mac test w4,
    /// MW4-2: this test read `/proc` alone and failed on macOS).
    fn running_with(marker: &str) -> Vec<String> {
        if std::path::Path::new("/proc/self/stat").exists() {
            proc_running_with(marker)
        } else {
            ps_running_with(marker)
        }
    }

    fn proc_running_with(marker: &str) -> Vec<String> {
        let mut out = Vec::new();
        for e in std::fs::read_dir("/proc").unwrap().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let zombie = std::fs::read_to_string(e.path().join("stat"))
                .map(|s| {
                    s.rsplit(')')
                        .next()
                        .unwrap_or("")
                        .trim_start()
                        .starts_with('Z')
                })
                .unwrap_or(true);
            let cmd = std::fs::read(e.path().join("cmdline")).unwrap_or_default();
            if !zombie && String::from_utf8_lossy(&cmd).contains(marker) {
                out.push(format!(
                    "{name}: {}",
                    String::from_utf8_lossy(&cmd).replace('\0', " ")
                ));
            }
        }
        out
    }

    /// Windows has no `ps` of its own (Git's `ps` takes no `-axww`): every
    /// process's command line from CIM's `Win32_Process`, whose
    /// `CommandLine` is the line the process was started with (Microsoft
    /// Learn, "Win32_Process class"). The reader itself is left out.
    #[cfg(windows)]
    fn ps_running_with(marker: &str) -> Vec<String> {
        // `Stop`: a refusal ends the script with a non-zero exit; progress
        // off, which Windows PowerShell 5.1 can write to a redirected stderr
        // (review FP5-R3).
        let script = "$ProgressPreference = 'SilentlyContinue'; $ErrorActionPreference = 'Stop'; Get-CimInstance Win32_Process | ForEach-Object { \"$($_.ProcessId): $($_.CommandLine)\" }";
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
            .expect("powershell runs");
        // WW6R2-1 (3): under the SAFER token WMI refuses Win32_Process
        // ("Access denied", HRESULT 0x80041003, run on the box), and an empty
        // answer read as "nothing running", which every no-process-left check
        // here would pass. A reader that cannot read says so.
        assert!(
            out.status.success(),
            "Win32_Process could not be read: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        let me = format!("{}:", std::process::id());
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| l.contains(marker) && !l.starts_with(&me) && !l.contains("Get-CimInstance"))
            .map(str::to_string)
            .collect()
    }

    /// `ps -axww -o pid=,stat=,args=`: every process, its state, its whole
    /// argument line (procps-ng and BSD ps). `ps` itself is left out.
    #[cfg(not(windows))]
    fn ps_running_with(marker: &str) -> Vec<String> {
        let out = std::process::Command::new("ps")
            .args(["-axww", "-o", "pid=,stat=,args="])
            .output()
            .expect("ps runs");
        let me = std::process::id().to_string();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let mut it = l.split_whitespace();
                let pid = it.next()?;
                let stat = it.next()?;
                let args = it.collect::<Vec<_>>().join(" ");
                (!stat.starts_with('Z')
                    && args.contains(marker)
                    && !args.starts_with("ps ")
                    && pid != me)
                    .then(|| format!("{pid}: {args}"))
            })
            .collect()
    }

    /// Both readers see a live process by its marker and stop seeing it once
    /// it is gone, so the check below means the same on Linux and macOS.
    #[test]
    fn both_process_readers_find_a_marked_process_and_lose_it_when_it_ends() {
        let marker = format!("derm-mark-{}", uuid::Uuid::new_v4().simple());
        #[cfg(not(windows))]
        let mut child = std::process::Command::new("sh")
            // `; :` keeps the shell itself running: macOS's sh execs a
            // lone last command in place, which drops the marker (CI's
            // rust-macos job on abe7e46).
            .args(["-c", "sleep 30; :", &marker])
            .spawn()
            .unwrap();
        // Windows: cmd.exe holds the marker in its own command line and
        // waits on `ping`, whose line does not hold it (Git's `sh` emulates
        // fork with a second sh.exe, which would show the marker twice).
        #[cfg(windows)]
        let mut child = std::process::Command::new("cmd")
            .args([
                "/d",
                "/c",
                &format!("ping -n 31 127.0.0.1 >nul & rem {marker}"),
            ])
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while ps_running_with(&marker).is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            ps_running_with(&marker).len(),
            1,
            "{:?}",
            ps_running_with(&marker)
        );
        if std::path::Path::new("/proc/self/stat").exists() {
            assert_eq!(proc_running_with(&marker).len(), 1);
        }
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(running_with(&marker).is_empty());
        assert!(ps_running_with(&marker).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_harness_that_does_not_start_leaves_nothing_running_or_behind() {
        let _one = OTEL_HELPERS.lock().unwrap_or_else(|p| p.into_inner());
        let st = setup("nostart");
        // Every process the responder starts names the test's folder, so
        // /proc shows whether any is left, whenever the stop came.
        let marker = st.fake.dir.to_string_lossy().into_owned();
        let responder = script(
            &st.fake.dir,
            "derm-cline-responder",
            &format!(
                "sh -c 'while :; do sleep 0.1; done' '{marker}' & while :; do sleep 0.1; done"
            ),
        );
        let mut env = clone_env(&st.env);
        env.programs.push((
            "cline".into(),
            st.fake
                .dir
                .join("no-such-cline")
                .to_string_lossy()
                .into_owned(),
        ));
        env.cline_responder = Some(responder);
        let cwd = st.work.to_string_lossy().into_owned();
        let err = run(
            &s(&[
                "cline",
                "--boundary",
                "none",
                "--chat",
                "chat-n",
                "--cwd",
                &cwd,
            ]),
            &env,
        )
        .unwrap_err();
        assert_eq!(err.0, 127, "{err:?}");
        let left = || running_with(&marker);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !left().is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(left().is_empty(), "still running: {:?}", left());
        let dir = format!("{}/.cline/derm-approval/chat-n", st.fake.dir.display());
        assert!(!Path::new(&dir).exists(), "{dir} was left behind");
        // Claude Code's helper script, which prints the chat token, too.
        let mut env = clone_env(&st.env);
        env.programs.push((
            "claude".into(),
            st.fake
                .dir
                .join("no-such-claude")
                .to_string_lossy()
                .into_owned(),
        ));
        let err = run(
            &s(&[
                "claude-code",
                "--boundary",
                "none",
                "--chat",
                "chat-h",
                "--cwd",
                &cwd,
            ]),
            &env,
        )
        .unwrap_err();
        assert_eq!(err.0, 127, "{err:?}");
        let helper = st
            .env
            .socket
            .as_ref()
            .unwrap()
            .parent()
            .unwrap()
            .join("otel-helper/chat-h");
        assert!(!helper.exists(), "{} was left behind", helper.display());
    }

    #[cfg(unix)]
    /// Security review L11: a link anywhere between HOME and the chat's
    /// folder is refused, so derm never chmods or removes another folder.
    #[test]
    fn a_private_folder_under_a_link_is_refused() {
        let root = std::env::temp_dir().join(format!(
            "derm-priv-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let home = root.join("home");
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(elsewhere.join("derm-approval/chat-l")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, home.join(".cline")).unwrap();
        let path = home.join(".cline/derm-approval/chat-l");
        assert!(make_private_dir(&path, &home).is_err());
        assert!(!remove_private_dir(&path, &home));
        assert!(elsewhere.join("derm-approval/chat-l").exists());
        // A real folder is made and removed.
        let real = root.join("home2");
        std::fs::create_dir_all(&real).unwrap();
        let path = real.join(".cline/derm-approval/chat-l");
        make_private_dir(&path, &real).unwrap();
        assert!(remove_private_dir(&path, &real));
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod policy_load_tests {
    use super::load_policy_checked;

    const RULES: &str = r#"{"version":1,"rules":[{"tool":"bash","action":"deny"}]}"#;

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("derm-fpw-s2-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("chat")).unwrap();
        std::fs::create_dir_all(d.join("home")).unwrap();
        d
    }

    fn s(p: &std::path::Path) -> String {
        p.to_str().unwrap().to_string()
    }

    /// The problem, or "applied" when the policy's one rule came through.
    fn verdict(path: &std::path::Path, from_env: bool, chat: &std::path::Path) -> String {
        match load_policy_checked(&s(path), from_env, &s(chat)) {
            (p, None) => {
                assert_eq!(p.rules.len(), 1);
                "applied".into()
            }
            (p, Some(why)) => {
                assert!(p.rules.is_empty(), "a refused policy kept its rules: {why}");
                why
            }
        }
    }

    /// FPW-S2, FPWR-4 (the fix pass's reviews): `derm acp` applied a policy
    /// file anyone could write, a `DERM_POLICY` inside the chat's folder, and
    /// a private file in a folder others can write (`/tmp`, which srt lets a
    /// chat write). The same rules as the hook core's `loadPolicy`.
    #[cfg(unix)]
    #[test]
    fn fpw_s2_a_policy_others_may_write_or_swap_or_the_chat_set_is_not_applied() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &std::path::Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
        };
        let d = scratch("unix");
        let (chat, home) = (d.join("chat"), d.join("home"));
        mode(&home, 0o755);
        let file = home.join("policy.json");
        std::fs::write(&file, RULES).unwrap();
        mode(&file, 0o600);
        assert_eq!(verdict(&file, false, &chat), "applied");
        assert_eq!(verdict(&file, true, &chat), "applied");
        // A link to a private file of yours is judged by its target, as the hook core does.
        let link = home.join("link.json");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(verdict(&link, false, &chat), "applied");
        for m in [0o620, 0o602, 0o666] {
            mode(&file, m);
            assert!(
                verdict(&file, false, &chat).contains("may write this policy file"),
                "{m:o}"
            );
        }
        mode(&file, 0o600);
        // FPWR-4: a private file in a folder others can write, sticky or
        // not, and a private link to a file in one.
        let open = d.join("open");
        std::fs::create_dir_all(&open).unwrap();
        let planted = open.join("p.json");
        std::fs::write(&planted, RULES).unwrap();
        mode(&planted, 0o600);
        for m in [0o777, 0o1777, 0o775] {
            mode(&open, m);
            assert!(
                verdict(&planted, true, &chat).contains("the policy file's folder"),
                "{m:o}"
            );
        }
        let to_open = home.join("to-open.json");
        std::os::unix::fs::symlink(&planted, &to_open).unwrap();
        assert!(verdict(&to_open, false, &chat).contains("the policy file's folder"));
        mode(&open, 0o755);
        // DERM_POLICY inside the chat's folder, even private, even not there
        // yet, also through a link to the chat's folder (macOS's `/var`).
        let inside = chat.join(".derm-policy.json");
        std::fs::write(&inside, RULES).unwrap();
        mode(&inside, 0o600);
        let alias = d.join("alias");
        std::os::unix::fs::symlink(&chat, &alias).unwrap();
        for p in [
            inside.clone(),
            chat.join("sub").join("missing.json"),
            alias.join("sub").join("deeper").join("missing.json"),
        ] {
            assert!(
                verdict(&p, true, &chat).contains("inside the chat's folder"),
                "{}",
                p.display()
            );
        }
        // The default path is never refused for being in the folder (a chat may start in HOME).
        mode(&chat, 0o755);
        assert_eq!(verdict(&inside, false, &chat), "applied");
        // FPWR2-2: a FIFO at the path returns at once, refused.
        let fifo = home.join("fifo.json");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: a path we own, mode 0600.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let (f, ch) = (s(&fifo), s(&chat));
        std::thread::spawn(move || tx.send(load_policy_checked(&f, false, &ch)).unwrap());
        let (p, why) = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the load blocked on a FIFO");
        assert!(p.rules.is_empty() && why.unwrap().contains("not a regular file"));
        // Missing, or not JSON: the empty policy, the problem named.
        assert!(verdict(&home.join("none.json"), false, &chat).contains("no policy file"));
        std::fs::write(&file, "not json").unwrap();
        assert_ne!(verdict(&file, false, &chat), "applied");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// FPW-S2 and FPWR-4 on Windows: a policy file, or its folder, that
    /// Everyone may write is not applied.
    #[cfg(windows)]
    #[test]
    fn fpw_s2_a_policy_everyone_may_write_or_swap_is_not_applied_on_windows() {
        let d = scratch("win");
        let (chat, home) = (d.join("chat"), d.join("home"));
        let file = home.join("policy.json");
        std::fs::write(&file, RULES).unwrap();
        assert_eq!(verdict(&file, false, &chat), "applied");
        let grant = |p: &std::path::Path, what: &str| {
            assert!(std::process::Command::new("icacls")
                .arg(p)
                .args(["/grant", what])
                .output()
                .unwrap()
                .status
                .success());
        };
        grant(&file, "*S-1-1-0:(W)");
        assert!(verdict(&file, false, &chat).contains("may write this policy file"));
        let open = d.join("open");
        std::fs::create_dir_all(&open).unwrap();
        let planted = open.join("p.json");
        std::fs::write(&planted, RULES).unwrap();
        assert_eq!(verdict(&planted, true, &chat), "applied");
        // FPWR2-8b: a grant on the folder alone, not inherited by the file.
        grant(&open, "*S-1-1-0:(M)");
        assert!(verdict(&planted, true, &chat).contains("the policy file's folder"));
        // FPWR2-1: a file another account owns, whose write right is that
        // owner's alone, is not applied. Setting another owner needs
        // SeRestorePrivilege (an administrator's token over SSH and on
        // GitHub's runner); where `icacls /setowner` is refused the case is
        // skipped and says so. Not gated on `is_superuser`, which reads false
        // over the box's SSH route although the owner can be set there.
        let theirs = home.join("theirs.json");
        std::fs::write(&theirs, RULES).unwrap();
        let icacls = |args: &[&str]| {
            std::process::Command::new("icacls")
                .arg(&theirs)
                .args(args)
                .output()
                .unwrap()
                .status
                .success()
        };
        assert!(icacls(&["/grant", "*S-1-5-19:(W)"]));
        if icacls(&["/setowner", "*S-1-5-19"]) {
            assert!(verdict(&theirs, false, &chat).contains("may write this policy file"));
        } else {
            eprintln!("FPWR2-1's owner case skipped: icacls could not set another owner here");
        }
        let inside = chat.join("p.json");
        std::fs::write(&inside, RULES).unwrap();
        assert!(verdict(&inside, true, &chat).contains("inside the chat's folder"));
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// Fix pass 11 (Mac), MW6R5-1: what `derm run` sees of the process it
/// started, on macOS.
#[cfg(all(test, target_os = "macos"))]
mod mw6r5_1 {
    use super::{start_env_hidden, start_env_note};
    use std::time::Duration;

    fn sip_on() -> bool {
        std::process::Command::new("/usr/bin/csrutil")
            .arg("status")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("enabled."))
            .unwrap_or(false)
    }

    fn hidden(program: &std::path::Path, args: &[&str]) -> bool {
        let mut child = std::process::Command::new(program)
            .args(args)
            .env("DERM_CHAT_TOKEN", "t".repeat(64))
            .spawn()
            .unwrap();
        let h = start_env_hidden(child.id(), &"t".repeat(64), Duration::from_millis(300));
        let _ = child.kill();
        let _ = child.wait();
        h
    }

    #[test]
    fn a_shell_script_harness_on_a_sip_mac_is_said_and_a_real_one_is_not() {
        let dir = std::env::temp_dir().join(format!("derm-mw6r51-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let copy = dir.join("sleep");
        // Copied from a child (case 154: ETXTBSY on Linux; kept the same here).
        crate::test_exec::copy_exec(std::path::Path::new("/bin/sleep"), &copy, 0o755);
        assert!(std::process::Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-"])
            .arg(&copy)
            .status()
            .unwrap()
            .success());
        assert!(!hidden(&copy, &["3"]));
        if sip_on() {
            assert!(hidden(
                std::path::Path::new("/bin/sh"),
                &["-c", "sleep 3; true"]
            ));
        }
        // A process that is gone is not reported.
        let mut quick = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let _ = quick.wait();
        assert!(!start_env_hidden(
            quick.id(),
            "x",
            Duration::from_millis(50)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(start_env_note("/bin/sh").contains("from its file"));
    }
}
