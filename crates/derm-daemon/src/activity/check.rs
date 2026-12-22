//! B5: the check. Each logged action is set against the approval that
//! covered it at that time; an action nothing covered is a flag.
//!
//! The pattern is Fenceline's (note X, section 3.1): what the agent was
//! allowed (here, MonoCode's own approvals record, which the agent cannot
//! write) against what the OS saw. Detection only: a flag is shown, nothing
//! is blocked.
//!
//! Flags:
//! - `appNotGranted`: computer use acted in an app no grant covered then.
//! - `writeOutsideFolders`: a file created, written, renamed or deleted
//!   outside the chat's folders, and outside any folder approval.
//! - `leftRunning`: a process a tool call started that was still running
//!   when the call ended (Fenceline: `cmd &` and `nohup` slip past monitors).
//! - `sensitivePath`: a sensitive file opened (the collector keeps only
//!   those opens).
//! - `newHost`: a host never seen before and not approved.
//! - `recordingOff`: computer use's recording did not start.
//!
//! Collector events carry a tier (`root` or `child`); a child is a tool's
//! when it started inside a tool call or descends from one, else the
//! harness's own. Known harness behaviour of `root` and harness children
//! (keychain reads, a credential's owner reading it, shell init files) is
//! counted as expected, never a tool's. Repeats are one row with a count.
//! The collector's log stays complete: all of this happens here.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::types::{ActivityEvent, ActivitySource, ApprovalRecord, ApprovalScope, ApprovalSubject};

/// A "once" approval covers its action, which follows within this window.
pub const ONCE_WINDOW_MS: i64 = 10 * 60 * 1000;
/// A process still running this long after its tool call ended is flagged.
pub const LEFT_RUNNING_GRACE_MS: i64 = 10_000;
/// Events shown around a flag.
pub const CONTEXT_WINDOW_MS: i64 = 30_000;
pub const MAX_CONTEXT: usize = 20;
/// A screenshot taken this close to the flagged action is shown with it.
pub const SCREENSHOT_WINDOW_MS: i64 = 10_000;

/// What the check knows about a chat.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatContext {
    pub chat_id: String,
    pub harness: String,
    /// Absolute folders the chat may write in: its working folder first.
    pub folders: Vec<String>,
    /// The derm binary that started the chat, by its real path (`run.start`'s
    /// `dermExe`, which only the daemon scope posts). Box test w6 retest 3,
    /// BW6R3-2: the gate's own state in a sandbox's tmpfs is read by it.
    #[serde(default)]
    pub derm_exe: Option<String>,
    /// R3-4 (P review 3): the root-owned derm that sets up an agent
    /// account's chat as the account before the harness (`run.start`'s
    /// `agentUser.helperExe`, which only the daemon scope posts), by its
    /// real path. Its `O_PATH` look at the sign-in store's folders on the way
    /// to its rules is not a read.
    #[serde(default)]
    pub helper_exe: Option<String>,
    /// BT-5's sudo half: the account route's own `sudo` by its real path
    /// (`run.start`'s `agentUser.sudoExe`), which `derm run` starts as the
    /// person before the helper and which reads its sudoers files.
    #[serde(default)]
    pub sudo_exe: Option<String>,
    /// BT-5's sudo half: the person's uid, who runs `derm run` and so that
    /// `sudo` (`run.start`'s `agentUser.personUid`).
    #[serde(default)]
    pub person_uid: Option<u64>,
    /// The sbx client `derm run` started for a chat whose boundary is an
    /// sbx VM, by its real path (`run.start`'s `sbxExe`, which only the
    /// daemon scope posts). That process is sbx's own client on the host,
    /// never the agent (eval pass 1, E1-11). A name alone is not enough:
    /// any program called `sbx` would get the rule's cover (review 6-1).
    #[serde(default)]
    pub sbx_exe: Option<String>,
    /// The home folder of the user who ran `derm run` (`run.start`'s
    /// `home`), which is where that client keeps its state (review 6-6).
    #[serde(default)]
    pub home: Option<String>,
    /// `run.start`'s `asks: "allow"`: the chat runs unattended in full
    /// access inside a boundary, and `derm run` (the daemon scope) said an
    /// ask is to be allowed and recorded there, not denied.
    #[serde(default)]
    pub asks_allow: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FlagReason {
    AppNotGranted,
    WriteOutsideFolders,
    LeftRunning,
    SensitivePath,
    NewHost,
    /// Computer use's recording did not start (`cua.recording`, `on` false).
    RecordingOff,
    /// A call the tap saw come back, in a chat whose gate was expected, that
    /// no gate record names (Tony's R7 call, option 1; the P4-R7 pattern).
    NoGateRecord,
    /// An sbx chat whose telemetry export was on, whose agent was seen to
    /// work, and from which no telemetry record arrived (the review of
    /// E1-12, 6-4).
    TelemetrySilent,
    /// A call derm's gate denied whose post hook still ran: the harness ran
    /// it (lane PG's request PG-3 with S box test's SBT-3).
    DeniedRan,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Flag {
    /// The flagged event's id, prefixed with the reason.
    pub id: String,
    pub chat_id: String,
    pub at: i64,
    pub reason: FlagReason,
    /// One line, plain text.
    pub summary: String,
    pub event_id: String,
    /// Ids of the events around it, same chat, oldest first.
    pub context: Vec<String>,
    /// A screenshot path from computer use's record near the action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot: Option<String>,
    /// Events this row stands for (the same kind, process and file within
    /// 15 minutes).
    #[serde(default = "one")]
    pub count: u32,
    /// The last of them; `at` is the first.
    #[serde(default)]
    pub last_at: i64,
    /// Where in the chat's process tree it came from (collector events).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<Tier>,
    /// A write to one of derm's guarded folders (the log, the recordings),
    /// whatever the path field that named it (fix pass 4's re-review, R2-2).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub guarded: bool,
    /// Its event is one a chat token could post (`adapter` or `otel`), so
    /// a report cut ranks it after what only the daemon and the OS feeds
    /// write (R2-3).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub chat_postable: bool,
}

fn one() -> u32 {
    1
}

pub struct CheckInput<'a> {
    pub events: &'a [ActivityEvent],
    pub approvals: &'a [ApprovalRecord],
    pub chats: &'a HashMap<String, ChatContext>,
    /// Hosts seen before this window, lowercased.
    pub known_hosts: &'a HashSet<String>,
    /// The time of the check, for "still running".
    pub now_ms: i64,
    /// The app's data folder (`app_data_dir`), guarded but for a harness
    /// home's session state.
    pub data_dir: Option<&'a str>,
}

/// A kernel feed: the Mac collector's `eslogger` events and, on Linux, lane
/// D's `auditd` events. Both go through the same checks, so an `auditd`
/// event must carry the collector's kinds and detail keys: kinds `create`,
/// `write`, `rename`, `unlink`, `truncate`, `link`, `open`, `exec`, `fork`,
/// `exit`; keys `path`, `dest`, `exe`, `child`, `ppid`, `tier`, and the
/// event's `pid`.
pub fn kernel_feed(source: ActivitySource) -> bool {
    matches!(source, ActivitySource::Eslogger | ActivitySource::Auditd)
}

fn str_field<'a>(event: &'a ActivityEvent, key: &str) -> Option<&'a str> {
    event.detail.get(key).and_then(Value::as_str)
}

/// Whether an approval held at `at`.
pub fn holds_at(record: &ApprovalRecord, at: i64) -> bool {
    if !record.granted || at < record.granted_at {
        return false;
    }
    let end = match (record.ended_at, record.scope) {
        (Some(end), _) => end,
        (None, ApprovalScope::Once) => record.granted_at.saturating_add(ONCE_WINDOW_MS),
        (None, _) => i64::MAX,
    };
    at <= end
}

fn covering<'a>(
    approvals: &'a [ApprovalRecord],
    chat_id: &str,
    subject: ApprovalSubject,
    at: i64,
    matches: impl Fn(&str) -> bool,
) -> Option<&'a ApprovalRecord> {
    approvals.iter().find(|record| {
        // A project's site rule is kept per folder, not per chat, so it is
        // recorded with no chat and covers a host in every chat.
        let chat_matches = record.chat_id == chat_id
            || (subject == ApprovalSubject::Host && record.chat_id.is_empty());
        record.subject == subject && chat_matches && holds_at(record, at) && matches(&record.target)
    })
}

/// True when `path` is the folder or below it, read literally (on Windows,
/// as Windows reads a path: [`inside_windows`]).
pub fn inside(path: &str, folder: &str) -> bool {
    #[cfg(windows)]
    {
        inside_windows(path, folder)
    }
    #[cfg(not(windows))]
    {
        inside_unix(path, folder)
    }
}

/// [`inside`] on Unix: `/` between parts, compared byte for byte.
pub fn inside_unix(path: &str, folder: &str) -> bool {
    let folder = folder.trim_end_matches('/');
    if folder.is_empty() || !path.starts_with('/') || path.split('/').any(|p| p == "..") {
        return false;
    }
    path == folder || path.starts_with(&format!("{folder}/"))
}

/// [`inside`] on Windows (WW5B-1, Windows test w5b: every write a Windows
/// chat made was flagged "outside this chat's folders", its own folder
/// included). `\` or `/` between parts; a drive's letter and the names
/// compared without ASCII case, as NTFS compares them by default (a name
/// that differs only outside ASCII stays apart, so a flag is never hidden by
/// a fold Windows would not make); the folder `derm run` sends is
/// `std::fs::canonicalize`'s extended-length `\\?\C:\...` (Rust 1.97.0
/// `library/std/src/fs.rs`, canonicalize: "On Windows, this converts the
/// path to use extended length path syntax"), and Sysmon names the same file
/// `C:\...`, so a `\\?\` before a drive is read as the drive path, as
/// `dunce::simplified` reads it (dunce 1.0.5 `src/lib.rs:53-60, 152-182`;
/// other `\\?\` forms are compared as written). A folder NTFS keeps case
/// sensitive (`fsutil file setCaseSensitiveInfo`, folders WSL makes) is still
/// compared without ASCII case, so a write to a sibling that differs only in
/// case is read as inside: open, low (FP2-S5). A path must be rooted
/// (`C:\...`, `\\server\...` or `\...`), with no `..` part.
pub fn inside_windows(path: &str, folder: &str) -> bool {
    fn plain(s: &str) -> String {
        let b = s.as_bytes();
        let s = if b.len() >= 6
            && b.starts_with(br"\\?\")
            && b[4].is_ascii_alphabetic()
            && b[5] == b':'
        {
            &s[4..]
        } else {
            s
        };
        s.replace('/', "\\")
    }
    fn rooted(s: &str) -> bool {
        let b = s.as_bytes();
        b.first() == Some(&b'\\')
            || (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\')
    }
    // FP2-S6 (fix pass 2's review): a folder in the `\\` namespace is a
    // share only with a server and a share name; `\\?`, `\\.` or a bare
    // `\\server` would hold every path under them.
    fn share_or_drive(s: &str) -> bool {
        match s.strip_prefix("\\\\") {
            Some(rest) => {
                let mut parts = rest.split('\\');
                let server = parts.next().unwrap_or("");
                let share = parts.next().unwrap_or("");
                !server.is_empty() && server != "?" && server != "." && !share.is_empty()
            }
            None => true,
        }
    }
    let path = plain(path);
    let folder = plain(folder);
    let folder = folder.trim_end_matches('\\');
    if folder.is_empty()
        || !share_or_drive(folder)
        || !rooted(&path)
        || !rooted(folder)
        || path.split('\\').any(|p| p == "..")
    {
        return false;
    }
    let (p, f) = (path.as_bytes(), folder.as_bytes());
    p.len() >= f.len()
        && p[..f.len()].eq_ignore_ascii_case(f)
        && (p.len() == f.len() || p[f.len()] == b'\\')
}

/// The user's home folder from a path, `/Users/<name>` or `/home/<name>`.
fn home_of(path: &str) -> Option<String> {
    let mut parts = path.split('/');
    let (Some(""), Some(root), Some(name)) = (parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    ((root == "Users" || root == "home") && !name.is_empty()).then(|| format!("/{root}/{name}"))
}

/// The app's data folder, compared without case: APFS is case-insensitive,
/// so `Activity/` is the same folder (security review T2). It comes from
/// the running app (`app_data_dir`), so a dev build guards its own
/// `com.monocode.desktop.dev` folder (decision 1).
fn data_sub(data_dir: Option<&str>, sub: &str) -> Option<String> {
    let base = data_dir?.trim_end_matches('/');
    (!base.is_empty()).then(|| format!("{base}/{sub}").to_ascii_lowercase())
}

/// Session and log state a harness keeps in the homes MonoCode gives it in
/// the data folder, the same kind `~/.claude` and `~/.codex` hold as noise.
/// Claude Code's (`CLAUDE_CONFIG_DIR`, harness.rs:1426): `projects`,
/// `shell-snapshots`, `session-env`, `file-history`, `todos`, `statsig`,
/// `debug` (Claude Code 2.1.304 strings). Codex's (`CODEX_HOME`,
/// harness.rs:1168, :1433): `codex_mono_store.rs` STATE_NAMES less
/// `memories` and `backups`, which are not caches. Settings, config,
/// credentials and `.claude.json` stay guarded.
const HARNESS_HOME_NOISE: &[&str] = &[
    "projects",
    "file-history",
    "todos",
    "statsig",
    "debug",
    "sessions",
    "archived_sessions",
    "session_index.jsonl",
    "history.jsonl",
    "log",
    "logs",
    "tmp",
];

/// Folders inside a harness home whose files the harness runs as code:
/// Claude Code runs a shell-snapshots file and the session-env scripts
/// before each Bash command (Claude Code 2.1.304 strings), and Codex sources
/// its shell_snapshots file (codex-rs/core/src/shell_snapshot.rs:1010). A
/// write there is never noise, in `~/.claude`, `~/.codex` or the data
/// folder's harness homes (review Y1).
const HARNESS_RUNS: &[&str] = &["shell-snapshots", "session-env", "shell_snapshots"];

/// Whether `path` sits in a folder of `HARNESS_RUNS` under the harness home
/// that starts at `home_dir`.
fn harness_runs(path: &str, home_dir: &str) -> bool {
    path.to_ascii_lowercase()
        .strip_prefix(&format!("{}/", home_dir.to_ascii_lowercase()))
        .and_then(|rest| rest.split('/').next())
        .is_some_and(|first| HARNESS_RUNS.contains(&first))
}

/// The only writes in the data folder that are noise: a harness home's
/// session state, `provider-accounts/<provider>/<id>/<state>` or
/// `codex-monos/<id>/<state>` (review X6).
fn data_noise(path: &str, data_dir: Option<&str>) -> bool {
    let Some(base) = data_sub(data_dir, "") else {
        return false;
    };
    let lower = path.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix(base.as_str()) else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return false;
    }
    let state = match parts.as_slice() {
        ["provider-accounts", _, _, state, ..] => state,
        ["codex-monos", _, state, ..] => state,
        _ => return false,
    };
    HARNESS_HOME_NOISE.contains(state)
}

/// Everything in MonoCode's data folder but a harness home's session state:
/// the log, computer use's recordings, the OTel helper script Claude Code
/// runs, the provider accounts' settings, the database (review X6).
pub fn guarded_path(path: &str, data_dir: Option<&str>) -> bool {
    let Some(data) = data_dir.map(|d| d.trim_end_matches('/').to_ascii_lowercase()) else {
        return false;
    };
    !data.is_empty() && inside(&path.to_ascii_lowercase(), &data) && !data_noise(path, data_dir)
}

/// Paths a write never flags: scratch space, devices, and the harnesses' own
/// state (Fenceline's filter for Claude Code's `~/.claude`).
pub fn noise_path(path: &str, granted_app: bool, data_dir: Option<&str>) -> bool {
    const SYSTEM: &[&str] = &[
        "/tmp",
        "/private/tmp",
        "/var/folders",
        "/private/var/folders",
        "/dev",
    ];
    if SYSTEM.iter().any(|prefix| inside(path, prefix)) {
        return true;
    }
    // MonoCode's data folder holds the log, computer use's recordings, a
    // script Claude Code runs and the provider accounts. A chat's process
    // writing there is the tampering the log exists to catch (security
    // review S5, X6); only a harness home's session state is noise. The
    // app's own writes are never attributed to a chat, so they raise nothing.
    if data_noise(path, data_dir) {
        return true;
    }
    if guarded_path(path, data_dir) {
        return false;
    }
    let Some(home) = home_of(path) else {
        return false;
    };
    const HARNESS: &[&str] = &[
        ".claude",
        ".codex",
        ".cache",
        ".npm",
        ".cargo/registry",
        "Library/Caches",
        "Library/Logs",
    ];
    if HARNESS.iter().any(|rel| {
        let dir = format!("{home}/{rel}");
        inside(path, &dir) && !harness_runs(path, &dir)
    }) {
        return true;
    }
    if path.starts_with(&format!("{home}/.claude.json")) {
        return true;
    }
    // An app working under a grant writes its own state; that is the app,
    // not something the agent chose to touch.
    const APP_STATE: &[&str] = &[
        "Library/Containers",
        "Library/Preferences",
        "Library/Saved Application State",
        "Library/Group Containers",
        "Library/HTTPStorages",
        "Library/WebKit",
    ];
    granted_app
        && APP_STATE
            .iter()
            .any(|rel| inside(path, &format!("{home}/{rel}")))
}

/// A project's own `.env` inside the chat's folders is expected reading.
fn expected_sensitive(path: &str, folders: &[String]) -> bool {
    let name = path.rsplit('/').next().unwrap_or("");
    let env_file = name == ".env" || name.starts_with(".env.");
    env_file && folders.iter().any(|f| inside(path, f))
}

fn host_matches(target: &str, host: &str) -> bool {
    let target = target.trim().to_ascii_lowercase();
    let host = host.to_ascii_lowercase();
    if let Some(suffix) = target.strip_prefix("*.") {
        return host == suffix || host.ends_with(&format!(".{suffix}"));
    }
    target == host
}

/// The host an event reached: its own `host`, or the one its OTel detail
/// named (`detail.otel.host`, lane A's feed keeps it there). A `run`
/// record's `host` is the machine the run is on (`contracts/daemon-protocol.md`
/// section 3), and an approval record reaches nothing: neither has one.
pub fn event_host(event: &ActivityEvent) -> Option<&str> {
    if matches!(event.source, ActivitySource::Run | ActivitySource::Approval) {
        return None;
    }
    str_field(event, "host").or_else(|| {
        event
            .detail
            .get("otel")
            .and_then(|otel| otel.get("host"))
            .and_then(Value::as_str)
    })
}

/// Whether a path is inside computer use's recording folder, with no `..`
/// (review U6).
fn in_recordings(path: &str, data_dir: Option<&str>) -> bool {
    let Some(folder) = data_sub(data_dir, "computer-use/recordings") else {
        return false;
    };
    !path.split('/').any(|part| part == "..") && inside(&path.to_ascii_lowercase(), &folder)
}

/// One computer-use runtime: its pid and the time span it ran.
struct RuntimeSpan {
    pid: u32,
    started: i64,
    ended: Option<i64>,
}

/// The computer-use runtimes each chat ran. A runtime ends at the first of:
/// its own stop record, the chat's next runtime start, or the first exit of
/// its pid after its start. A write counts as the runtime's only inside
/// that span, so a reused pid is not exempted (reviews U5, V2, V3).
fn runtime_spans(events: &[ActivityEvent]) -> HashMap<String, Vec<RuntimeSpan>> {
    let mut starts: HashMap<String, Vec<(i64, u32)>> = HashMap::new();
    let mut stops: HashMap<(String, u32), Vec<i64>> = HashMap::new();
    let mut exits: HashMap<u32, Vec<i64>> = HashMap::new();
    for e in events {
        let Some(pid) = e.pid else { continue };
        match (&e.source, e.kind.as_str()) {
            (ActivitySource::Cua, "cua.runtime") => starts
                .entry(e.chat_id.clone())
                .or_default()
                .push((e.at, pid)),
            (ActivitySource::Cua, "cua.runtime.stop") => stops
                .entry((e.chat_id.clone(), pid))
                .or_default()
                .push(e.at),
            (source, "exit") if kernel_feed(*source) => exits.entry(pid).or_default().push(e.at),
            _ => {}
        }
    }
    let first_from = |list: Option<&Vec<i64>>, from: i64| {
        list.and_then(|times| times.iter().copied().filter(|&t| t >= from).min())
    };
    let mut spans = HashMap::new();
    for (chat, mut list) in starts {
        list.sort();
        list.dedup();
        let mut out = Vec::new();
        for (i, &(started, pid)) in list.iter().enumerate() {
            let next = list.get(i + 1).map(|&(at, _)| at);
            let stop = first_from(stops.get(&(chat.clone(), pid)), started);
            let exit = first_from(exits.get(&pid), started);
            let ended = [next, stop, exit].into_iter().flatten().min();
            out.push(RuntimeSpan {
                pid,
                started,
                ended,
            });
        }
        spans.insert(chat, out);
    }
    spans
}

/// One tool call: from its record's `at` to `detail.endedAt`. A call with
/// no end is still running and open-ended (Mac test 3.8: the old windows
/// had zero width).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToolWindow {
    pub start: i64,
    pub end: Option<i64>,
    /// `detail.background`: work the agent left running on purpose.
    pub background: bool,
}

impl ToolWindow {
    fn holds(&self, at: i64) -> bool {
        at >= self.start && self.end.is_none_or(|end| at <= end)
    }
}

fn int_field(event: &ActivityEvent, key: &str) -> Option<i64> {
    event.detail.get(key).and_then(Value::as_i64)
}

fn pid_field(event: &ActivityEvent, key: &str) -> Option<u32> {
    event
        .detail
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
}

/// Tool call windows per chat, from the adapter's and OTel's `tool.*`
/// records joined by call id.
pub fn tool_windows(events: &[ActivityEvent]) -> HashMap<String, Vec<ToolWindow>> {
    let mut calls: HashMap<(String, String), ToolWindow> = HashMap::new();
    for event in events {
        if !matches!(event.source, ActivitySource::Adapter | ActivitySource::Otel)
            || !event.kind.starts_with("tool.")
        {
            continue;
        }
        let Some(call) = str_field(event, "callId") else {
            continue;
        };
        let ended = int_field(event, "endedAt");
        let background = event.detail.get("background").and_then(Value::as_bool) == Some(true);
        let window = calls
            .entry((event.chat_id.clone(), call.to_string()))
            .or_insert(ToolWindow {
                start: event.at,
                end: None,
                background: false,
            });
        window.start = window.start.min(event.at);
        if let Some(end) = ended {
            window.end = Some(window.end.map_or(end, |e| e.max(end)));
        }
        window.background |= background;
    }
    let mut out: HashMap<String, Vec<ToolWindow>> = HashMap::new();
    for ((chat, _), window) in calls {
        out.entry(chat).or_default().push(window);
    }
    out
}

/// One turn of a chat, from the adapter feed's `turn.start` to its
/// `turn.end`; `None` is open to now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TurnSpan {
    start: i64,
    end: Option<i64>,
}

/// Turn spans per chat. A start with no end is open to now; an end whose
/// start fell before the window opens at the window's start; a start while
/// a turn is open keeps it open. A record marked `reattached` (a turn taken
/// back after a reload) opens a span too. Only the adapter writes these
/// (`src/features/harness-telemetry/model/telemetryFeed.ts`, `turn.started`
/// and `turn.completed`).
fn turn_spans(events: &[ActivityEvent]) -> HashMap<String, Vec<TurnSpan>> {
    let mut out: HashMap<String, Vec<TurnSpan>> = HashMap::new();
    let mut list: Vec<&ActivityEvent> = events
        .iter()
        .filter(|e| e.source == ActivitySource::Adapter && e.kind.starts_with("turn."))
        .collect();
    list.sort_by_key(|e| e.at);
    for e in list {
        let spans = out.entry(e.chat_id.clone()).or_default();
        let open = spans.last().is_some_and(|s| s.end.is_none());
        let reattached = e.detail.get("reattached").and_then(Value::as_bool) == Some(true);
        match e.kind.as_str() {
            "turn.end" if open => {
                if let Some(last) = spans.last_mut() {
                    last.end = Some(e.at);
                }
            }
            "turn.end" => spans.push(TurnSpan {
                start: i64::MIN,
                end: Some(e.at),
            }),
            _ if open => {}
            "turn.start" => spans.push(TurnSpan {
                start: e.at,
                end: None,
            }),
            _ if reattached => spans.push(TurnSpan {
                start: e.at,
                end: None,
            }),
            _ => {}
        }
    }
    out
}

/// Whether `at` falls in a turn of the chat. A chat with no turn records in
/// the window counts as in a turn throughout: nothing at the harness-child
/// tier is hidden on a guess (review X4).
fn in_turn(spans: &HashMap<String, Vec<TurnSpan>>, chat: &str, at: i64) -> bool {
    match spans.get(chat) {
        None => true,
        Some(list) => list
            .iter()
            .any(|s| at >= s.start && s.end.is_none_or(|end| at <= end)),
    }
}

/// Where in a chat's process tree an event came from. The collector says
/// `root` or `child`; the check splits `child` by tool windows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Tier {
    /// The registered harness process itself.
    Root,
    /// A descendant started outside every tool call: the harness's own
    /// helpers, MCP servers, its shell snapshot.
    HarnessChild,
    /// Started inside a tool call, or a descendant of such a process. Never
    /// suppressed.
    Tool,
}

/// The fork that made each child, per chat: (time, parent pid, parent's
/// collector tier).
type Forks = HashMap<(String, u32), Vec<(i64, u32, bool)>>;

struct Tree<'a> {
    forks: Forks,
    first_seen: HashMap<(String, u32), i64>,
    /// Lineage fields seen per pid: ppid, originalPpid, groupId.
    lineage: HashMap<(String, u32), Vec<u32>>,
    windows: &'a HashMap<String, Vec<ToolWindow>>,
}

impl<'a> Tree<'a> {
    fn new(events: &[ActivityEvent], windows: &'a HashMap<String, Vec<ToolWindow>>) -> Tree<'a> {
        let mut forks: Forks = HashMap::new();
        let mut first_seen: HashMap<(String, u32), i64> = HashMap::new();
        let mut lineage: HashMap<(String, u32), Vec<u32>> = HashMap::new();
        for e in events.iter().filter(|e| kernel_feed(e.source)) {
            let Some(pid) = e.pid else { continue };
            let key = (e.chat_id.clone(), pid);
            first_seen
                .entry(key.clone())
                .and_modify(|t| *t = (*t).min(e.at))
                .or_insert(e.at);
            for field in ["ppid", "originalPpid", "groupId"] {
                if let Some(other) = pid_field(e, field) {
                    let list = lineage.entry(key.clone()).or_default();
                    if other > 1 && other != pid && !list.contains(&other) && list.len() < 8 {
                        list.push(other);
                    }
                }
            }
            if e.kind == "fork" {
                if let Some(child) = pid_field(e, "child") {
                    let root = str_field(e, "tier") == Some("root");
                    forks
                        .entry((e.chat_id.clone(), child))
                        .or_default()
                        .push((e.at, pid, root));
                }
            }
        }
        Tree {
            forks,
            first_seen,
            lineage,
            windows,
        }
    }

    /// Whether the registered harness itself forked `pid` (its last fork
    /// before `at`). No fork seen means no.
    fn forked_by_root(&self, chat: &str, pid: u32, at: i64) -> bool {
        self.forks
            .get(&(chat.to_string(), pid))
            .and_then(|list| {
                list.iter()
                    .filter(|(t, _, _)| *t <= at)
                    .max_by_key(|(t, _, _)| *t)
            })
            .is_some_and(|(_, _, root)| *root)
    }

    fn in_window(&self, chat: &str, at: i64) -> bool {
        self.windows
            .get(chat)
            .is_some_and(|list| list.iter().any(|w| w.holds(at)))
    }

    /// The fork that made `pid`, the latest at or before `at`.
    fn fork_of(&self, chat: &str, pid: u32, at: i64) -> Option<(i64, u32, bool)> {
        self.forks
            .get(&(chat.to_string(), pid))?
            .iter()
            .copied()
            .filter(|(t, _, _)| *t <= at)
            .max_by_key(|(t, _, _)| *t)
    }

    /// Whether a non-root process belongs to a tool call: started inside a
    /// window, or a descendant of one. A process whose fork was not seen is
    /// placed by its lineage (`ppid`, `originalPpid`, `groupId`), then by
    /// when it was first seen.
    fn is_tool(&self, chat: &str, pid: u32, at: i64, depth: u32) -> bool {
        if depth > 64 {
            return false;
        }
        if let Some((started, parent, parent_root)) = self.fork_of(chat, pid, at) {
            if self.in_window(chat, started) {
                return true;
            }
            return !parent_root && self.is_tool(chat, parent, started, depth + 1);
        }
        let key = (chat.to_string(), pid);
        if let Some(parents) = self.lineage.get(&key) {
            if parents.iter().any(|&p| {
                self.first_seen.contains_key(&(chat.to_string(), p))
                    && self.is_tool(chat, p, at, depth + 1)
            }) {
                return true;
            }
        }
        self.first_seen
            .get(&key)
            .is_some_and(|&first| self.in_window(chat, first))
    }

    fn tier(&self, event: &ActivityEvent) -> Tier {
        match (str_field(event, "tier"), event.pid) {
            (Some("root"), _) => Tier::Root,
            (Some("child"), Some(pid)) => {
                if self.is_tool(&event.chat_id, pid, event.at, 0) {
                    Tier::Tool
                } else {
                    Tier::HarnessChild
                }
            }
            // An event from an older collector carries no tier: treated as
            // a tool's, so nothing about it is hidden.
            _ => Tier::Tool,
        }
    }
}

/// Why an event that would flag is expected instead. Counted per rule.
pub const RULE_HARNESS_READ: &str = "harnessRead";
pub const RULE_CREDENTIAL_OWNER: &str = "credentialOwner";
pub const RULE_SHELL_INIT: &str = "shellInit";
/// E1-11: sbx's own client on the host, keeping its own state and reaching
/// Docker's services, in a chat whose boundary is sbx.
pub const RULE_SBX_CLIENT: &str = "sbxClient";

/// Where sbx's client keeps its own state, under the home folder: its
/// settings, locks, analytics queue and feature-flag cache. Read from the
/// box's feed (sbx 0.51.0, Linux: every write of its client in a real chat,
/// `tests/fixtures/e1_sbx_client.md`) and from the folders sbx 0.53.0 made on
/// the Mac (listed, not seen written in a chat).
const SBX_STATE: &[&str] = &[
    ".config/sandboxes/",
    ".config/com.docker.sandboxes/",
    ".local/share/sandboxes/",
    ".cache/sandboxes/",
    ".sbx/",
    "Library/Application Support/com.docker.sandboxes/",
    "Library/Caches/com.docker.sandboxes/",
];

/// A path in sbx's own state. `?.posixage.lock` is its lock file as the
/// Linux feed names it when the kernel gave the name with no folder (the
/// only files of that name on the box are under
/// `~/.config/com.docker.sandboxes`).
fn sbx_state(path: &str, home: &str) -> bool {
    if path == "?.posixage.lock" {
        return true;
    }
    if path.split('/').any(|p| p == "..") {
        return false;
    }
    path.strip_prefix(home)
        .and_then(|rest| rest.strip_prefix('/'))
        .is_some_and(|rest| SBX_STATE.iter().any(|dir| rest.starts_with(dir)))
}

/// The ports sbx's client was seen to connect to: 443 for Docker's
/// services and 65535 for its address probes (the fixture; review 6-5).
const SBX_CLIENT_PORTS: &[i64] = &[443, 65535];

/// E1-11: in an sbx chat the process derm registered is sbx's client, which
/// derm started itself by its real path. The agent runs in the VM and the
/// host's feed never sees it. The client's writes to its own state under
/// the user's home and its own connections (Docker Hub, its feature flags,
/// its analytics) are sbx's, not the chat's: expected, counted, and kept
/// behind the toggle. Anything else the client does still flags, and so
/// does every child it starts. Only what the client was seen to do is
/// covered: opens for writing, creates, renames and unlinks. A link or a
/// copy into its state would make a second name for another file, and is
/// flagged (review 6-2).
fn sbx_client_rule(
    event: &ActivityEvent,
    tier: Tier,
    reason: FlagReason,
    chat: Option<&ChatContext>,
) -> bool {
    let Some(chat) = chat else { return false };
    let (Some(client), Some(home)) = (chat.sbx_exe.as_deref(), chat.home.as_deref()) else {
        return false;
    };
    if tier != Tier::Root || str_field(event, "exe") != Some(client) {
        return false;
    }
    match reason {
        FlagReason::NewHost => {
            event.kind == "net.connect"
                && int_field(event, "port").is_some_and(|p| SBX_CLIENT_PORTS.contains(&p))
        }
        FlagReason::WriteOutsideFolders => {
            if !matches!(
                event.kind.as_str(),
                "write" | "create" | "rename" | "unlink"
            ) {
                return false;
            }
            let paths = written_paths(event);
            !paths.is_empty() && paths.iter().all(|p| sbx_state(p, home))
        }
        _ => false,
    }
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Docker's own binaries, by where Docker Desktop and Homebrew install
/// them, never by name alone: a `docker` from any other folder is not the
/// credential's owner (review X5).
fn docker_owner(exe: &str) -> bool {
    // Absolute, with no empty, `.` or `..` part after the leading `/`.
    let mut parts = exe.split('/');
    if parts.next() != Some("") || parts.any(|p| p.is_empty() || p == "." || p == "..") {
        return false;
    }
    for dir in ["/usr/local/bin/", "/opt/homebrew/bin/"] {
        if let Some(name) = exe.strip_prefix(dir) {
            return name == "docker"
                || name
                    .strip_prefix("docker-credential-")
                    .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'));
        }
    }
    exe.strip_prefix("/Applications/Docker.app/Contents/")
        .is_some_and(|rest| !rest.is_empty())
}

/// Files a shell reads at every start; a write to one is never hidden.
const SHELL_RC: &[&str] = &[
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".zlogout",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
];

/// A write no rule may hide: a shell rc file, or a LaunchAgents or
/// LaunchDaemons folder (persistence).
fn never_hidden_write(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower
        .split('/')
        .any(|part| part == "launchagents" || part == "launchdaemons")
    {
        return true;
    }
    home_of(path).is_some_and(|home| SHELL_RC.iter().any(|rc| path == format!("{home}/{rc}")))
}

/// A write a rule may hide only inside the home's own config (a dot entry
/// at the top of home) or the chat's folders.
fn hideable_write_place(path: &str, folders: &[String]) -> bool {
    if folders.iter().any(|f| inside(path, f)) {
        return true;
    }
    let Some(home) = home_of(path) else {
        return false;
    };
    path.strip_prefix(&format!("{home}/"))
        .and_then(|rest| rest.split('/').next())
        .is_some_and(|first| first.starts_with('.') && first.len() > 1)
        && !path.split('/').any(|p| p == "..")
}

/// The rule that makes a flag expected, or `None`. Only for `root` and
/// `harness-child` events; never for a tool's (Mac test 3.7, 3.9, 3.11).
/// A harness child counts only outside every turn: the tier rests on tool
/// call records from the webview, and a missing or late one (a reload, a
/// re-attached turn) leaves a tool's processes looking like the harness's
/// (review X4).
fn expected_rule(
    event: &ActivityEvent,
    tier: Tier,
    reason: FlagReason,
    harness: &str,
    folders: &[String],
    forked_by_root: bool,
    during_turn: bool,
) -> Option<&'static str> {
    if tier == Tier::Tool || (tier == Tier::HarnessChild && during_turn) {
        return None;
    }
    let exe = str_field(event, "exe").unwrap_or("");
    let path = str_field(event, "path")?;
    let home = home_of(path);
    match reason {
        FlagReason::SensitivePath => {
            // Claude Code keeps its login in the Keychain
            // (https://code.claude.com/docs/en/iam) and reads both files at
            // start and every 32 s; itself or through /usr/bin/security.
            let claude_keychain = harness == "claude"
                && (path == "/Library/Keychains/System.keychain"
                    || home.as_deref().is_some_and(|h| {
                        path == format!("{h}/Library/Keychains/login.keychain-db")
                    }))
                // `security` only when the harness ran it itself: a tool
                // whose call record is missing lands in the harness-child
                // tier, and its `security` must still flag.
                && (tier == Tier::Root || (exe == "/usr/bin/security" && forked_by_root));
            let codex_auth = harness == "codex"
                && tier == Tier::Root
                && home
                    .as_deref()
                    .is_some_and(|h| path == format!("{h}/.codex/auth.json"));
            if claude_keychain || codex_auth {
                return Some(RULE_HARNESS_READ);
            }
            // The program that owns a credential reading it (secure-agent's
            // defaults.yaml: `programs: ["docker", "docker-credential-*",
            // "com.docker.*"]` for ~/.docker).
            if docker_owner(exe)
                && home
                    .as_deref()
                    .is_some_and(|h| path == format!("{h}/.docker/config.json"))
            {
                return Some(RULE_CREDENTIAL_OWNER);
            }
            None
        }
        FlagReason::WriteOutsideFolders => {
            // compinit rewrites ~/.zcompdump* and the shell appends its
            // history (https://zsh.sourceforge.io/Doc/Release/Completion-System.html).
            if exe != "/bin/zsh" && exe != "/bin/bash" {
                return None;
            }
            let home = home?;
            let shell_file = |p: &str| {
                let Some(rest) = p.strip_prefix(&format!("{home}/")) else {
                    return false;
                };
                !rest.contains('/') && (rest.starts_with(".zcompdump") || rest == ".zsh_history")
            };
            let paths: Vec<&str> = [str_field(event, "path"), str_field(event, "dest")]
                .into_iter()
                .flatten()
                .collect();
            let all = paths.iter().all(|p| {
                shell_file(p) && !never_hidden_write(p) && hideable_write_place(p, folders)
            });
            all.then_some(RULE_SHELL_INIT)
        }
        _ => None,
    }
}

/// Flags of one kind, for one process, on one file, within this long, are
/// one row with a count.
pub const DEDUPE_WINDOW_MS: i64 = 15 * 60 * 1000;
/// At most this many expected rows come back for the toggle.
pub const MAX_EXPECTED_ROWS: usize = 200;

/// Dot folders at the top of home that hold credentials, keys or code
/// that runs: never grouped, each write its own row (review X3).
const NOT_APP_STATE: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".config/gh",
    ".config/fish",
    ".config/git",
    ".docker",
    ".kube",
    ".netrc",
    ".local",
    ".oh-my-zsh",
    ".cargo",
];

/// The folder a harness helper's writes are grouped by, when the path sits
/// inside a folder that is plainly an app's own state: a dot folder at the
/// top of home (an MCP server's `~/.claude-server-commander/`), or one
/// app's folder in `~/.config`. `None` for anything else: a file at the top
/// of home, anything under `Library/`, a credential folder, a `bin` folder,
/// a write no rule may hide, a sensitive file. Those always get their own
/// row (review X3: a LaunchAgent folded into an earlier Preferences row).
fn group_folder(path: &str) -> Option<String> {
    let home = home_of(path)?;
    let rest = path.strip_prefix(&format!("{home}/"))?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() < 2
        || parts
            .iter()
            .any(|p| p.is_empty() || *p == "." || *p == "..")
        || parts.iter().any(|p| p.eq_ignore_ascii_case("bin"))
        || never_hidden_write(path)
        || sensitive_file(path)
    {
        return None;
    }
    let first = parts[0];
    if !first.starts_with('.') || first.len() < 2 {
        return None;
    }
    let lower = rest.to_ascii_lowercase();
    if NOT_APP_STATE
        .iter()
        .any(|rel| lower == *rel || lower.starts_with(&format!("{rel}/")))
        || SHELL_RC.iter().any(|rc| first.eq_ignore_ascii_case(rc))
    {
        return None;
    }
    if first == ".config" {
        // One row per app, and never a file directly in ~/.config.
        return (parts.len() >= 3).then(|| format!("{home}/.config/{}", parts[1]));
    }
    Some(format!("{home}/{first}"))
}

/// The files the collector logs opens of (`macos/activity-collector/src/
/// filter.rs:34-48`) that sit outside `Library/` and the folders above,
/// plus any `.env` file.
fn sensitive_file(path: &str) -> bool {
    let name = basename(path);
    name == ".env" || name.starts_with(".env.") || name.eq_ignore_ascii_case(".netrc")
}

/// The written path a write flag is about (a copy's or link's destination).
/// What a write by bubblewrap is (box test w6, BW6-4).
enum BwrapSetup {
    /// The user namespace's maps: a kernel interface, no file.
    Own,
    /// A path under the new root before its `pivot_root`: the host's path.
    Host(String),
    /// Anything else, or a writer that is not bubblewrap.
    Other,
}

/// Claude Code runs the first `bwrap` on PATH, srt its own copy, and Codex
/// 0.167.2 its `codex-resources/bwrap` (`linux-sandbox/src/bundled_bwrap.rs:130-134`):
/// each is a program named `bwrap`. bubblewrap writes the new user
/// namespace's `uid_map`, `gid_map` and `setgroups` through a `/proc/<pid>`
/// descriptor (the audit feed cannot resolve the name, so it reads
/// `?uid_map`), and builds the sandbox under `/newroot/` before it pivots
/// there (`strings /usr/bin/bwrap`, bubblewrap 0.9.0 in the cloud; the box runs 0.11.1, where the report showed the same paths). Only the maps are dropped: a path under
/// the new root is the host's path a bind put there, so it is checked by
/// that name, and fails safe if no bind did.
fn bubblewrap_setup(path: &str, exe: &str) -> BwrapSetup {
    let name = exe.rsplit('/').next().unwrap_or("");
    const MAPS: &[&str] = &["uid_map", "gid_map", "setgroups"];
    // Box test w6 retest, BW6R-3: srt 0.0.82's `apply-seccomp` and Claude
    // Code 2.1.322's own binary (which runs that helper as a multicall
    // program) set up a nested user namespace: its maps and its own
    // `user.max_user_namespaces` (the strings of each binary; a limit under
    // `/proc/sys/user` is the namespace's own). No file is written.
    let userns_helper = name == "apply-seccomp"
        || name == "claude"
        || name == "claude.exe"
        || exe.contains("/claude/versions/");
    if userns_helper {
        if path == "/proc/sys/user/max_user_namespaces" || own_map(path, MAPS) {
            return BwrapSetup::Own;
        }
        return BwrapSetup::Other;
    }
    if name != "bwrap" {
        return BwrapSetup::Other;
    }
    // bubblewrap 0.11.1's `mkstemp("/bindfileXXXXXX")` in its own tmpfs root
    // (`bubblewrap.c:1517`; the tmpfs, 3314-3315), never the host's.
    let bindfile = |p: &str| {
        p.strip_prefix("/bindfile")
            .is_some_and(|x| x.len() == 6 && x.bytes().all(|b| b.is_ascii_alphanumeric()))
    };
    if bindfile(path) || path.strip_prefix("/newroot").is_some_and(bindfile) {
        return BwrapSetup::Own;
    }
    if own_map(path, MAPS) {
        return BwrapSetup::Own;
    }
    if let Some(rest) = path.strip_prefix("/newroot/") {
        return BwrapSetup::Host(format!("/{rest}"));
    }
    BwrapSetup::Other
}

/// A user namespace's map of the writer's own (`?uid_map` when the feed
/// could not resolve the name, or `/proc/<self|thread-self|pid>/<map>`).
fn own_map(path: &str, maps: &[&str]) -> bool {
    if let Some(name) = path.strip_prefix('?') {
        return maps.contains(&name);
    }
    let Some(rest) = path.strip_prefix("/proc/") else {
        return false;
    };
    let mut parts = rest.split('/');
    let who = parts.next().unwrap_or("");
    let name = parts.next().unwrap_or("");
    let per_process = who == "self"
        || who == "thread-self"
        || (!who.is_empty() && who.bytes().all(|b| b.is_ascii_digit()));
    per_process && parts.next().is_none() && maps.contains(&name)
}

/// bubblewrap 0.11.1's links in the new `/dev` (`bubblewrap.c:1390-1422`):
/// `stdin`, `stdout` and `stderr` to `/proc/self/fd/<n>`, `fd` to
/// `/proc/self/fd`, `core` to `/proc/kcore`, `ptmx` to `pts/ptmx`. The
/// feed reads the link's own name as `?` (or `/newroot/dev/...`), and the
/// target as the event's `path` (box test w6 retest, BW6R-3).
fn bubblewrap_dev_link(event: &ActivityEvent, exe: &str) -> bool {
    if event.kind != "link" || exe.rsplit('/').next() != Some("bwrap") {
        return false;
    }
    let from = str_field(event, "path").unwrap_or("");
    let to = str_field(event, "dest").unwrap_or("");
    let target = matches!(
        from,
        "/proc/self/fd"
            | "/proc/self/fd/0"
            | "/proc/self/fd/1"
            | "/proc/self/fd/2"
            | "/proc/kcore"
            | "pts/ptmx"
    );
    // Never the host's own `/dev` (fix pass 2's review, FP2-R2).
    let own = to.starts_with('?') || to.starts_with("/newroot/dev/");
    target && own
}

/// The rule that hides bubblewrap's mount points in a tmpfs only its
/// sandbox sees (BW6R2-2), counted in `suppressed`.
pub const RULE_BWRAP_TMPFS: &str = "bubblewrapOwnTmpfs";

/// The rule that hides bubblewrap's `O_PATH` look at a bind it made
/// (BW6R3-1), counted in `suppressed`.
pub const RULE_BWRAP_BIND_CHECK: &str = "bubblewrapBindCheck";

/// The rule that hides derm's gate reading its chat's own route out of srt,
/// counted in `suppressed`.
pub const RULE_DERM_OWN_ROUTE: &str = "dermGateOwnRoute";
/// The rule name for [`helper_path_look`] in `suppressed` (R3-4).
pub const RULE_HELPER_PATH_LOOK: &str = "accountHelperPathLook";
/// BT-5's sudo half: the account route's own `sudo` reading its sudoers
/// files (`account_route_sudo`).
pub const RULE_ACCOUNT_ROUTE_SUDO: &str = "accountRouteSudo";

/// A path bubblewrap wrote under its new root on a filesystem the host had
/// no mount of when the feed read the event (box test w6 retest 2,
/// BW6R2-2): the mount point of a bind, made in bubblewrap's own tmpfs root
/// (`00:2a` in the feed's fixture `links_6_18.enriched.audit`) or in a tmpfs
/// a sandbox put over a folder (srt's `denyRead` of `~/.derm`, `00:2b`). The
/// feed decides it then (`devMounted`, `derm-audit-linux` `hostdev.rs`), not
/// this check from the mounts of a later report (fix pass 3's review,
/// FP3-R2). A writable bind of a host folder is on a filesystem the host has
/// mounted (`fe:00`, the same fixture) and stays flagged, and so does an
/// event that does not say (any feed but Linux's, an older feed, a feed
/// that could not read the mounts).
fn made_off_the_host(event: &ActivityEvent) -> bool {
    event.source == ActivitySource::Auditd
        && event.detail.get("devMounted").and_then(Value::as_bool) == Some(false)
}

/// bubblewrap's `O_PATH` look at a bind it made under its new root
/// (BW6R3-1): bubblewrap 0.11.1's `bind_mount()` opens each destination
/// with `O_PATH | O_CLOEXEC` after the mount, to find it in the mount table
/// (`bind-mount.c:397-408` at v0.11.1). An `O_PATH` open reads nothing:
/// "The file itself is not opened" (open(2)). Only the Linux feed says so
/// (`pathOnly`); an event that does not say stays flagged.
fn bubblewrap_bind_check(event: &ActivityEvent, path: &str, folders: &[String]) -> bool {
    let exe = str_field(event, "exe").unwrap_or("");
    event.source == ActivitySource::Auditd
        && !chat_could_replace(exe, folders)
        && event.kind == "open"
        && exe.rsplit('/').next() == Some("bwrap")
        && path.starts_with("/newroot/")
        && event.detail.get("pathOnly").and_then(Value::as_bool) == Some(true)
}

/// BT-5's sudo half (P box test; P box test 2's step 1, "/etc/sudoers*
/// x4"): the account route's own `sudo`, run as the person by `derm run`
/// (its probe's and its launch's, before the helper's exec), reads
/// `/etc/sudoers` and `/etc/sudoers.d` (sudo-rs on the box); matched at any
/// time, since only those two run with that program and the person's uid
/// (review F5R-11). Only that program, by the real path `run.start`
/// names and where the chat could not have replaced it, only with the
/// person's uid, which no account process has (the agent's own `sudo` runs
/// with the account's), only those paths, only from the kernel feed; each
/// one counted in `suppressed`.
fn account_route_sudo(event: &ActivityEvent, path: &str, chat: Option<&ChatContext>) -> bool {
    let Some(c) = chat else {
        return false;
    };
    let (Some(sudo), Some(person)) = (c.sudo_exe.as_deref(), c.person_uid) else {
        return false;
    };
    event.source == ActivitySource::Auditd
        && event.kind == "open"
        && str_field(event, "exe") == Some(sudo)
        && !chat_could_replace(sudo, &c.folders)
        && event.detail.get("uid").and_then(Value::as_u64) == Some(person)
        && (path == "/etc/sudoers" || inside(path, "/etc/sudoers.d"))
}

/// R3-4 (P review 3): an agent account chat's helper, the root-owned derm
/// `run.start` names (`agentUser.helperExe`), opens each folder on the way
/// to its Landlock rules and to the sign-in store with `O_PATH`
/// (`run/landlock/mod.rs` `rule_fd`, `agents/signin.rs` `open_in`), which
/// "The file itself is not opened" (open(2)); the store's audit rule
/// (`-F dir=<home>/signin`) records each one, and they read as "Opened
/// ?signin" on the box. Hidden only for that program, by its exact path,
/// where the chat could not have replaced it, and only when the Linux feed
/// says `pathOnly`; any other program's `O_PATH` open, and an event that
/// does not say, stay flagged.
fn helper_path_look(event: &ActivityEvent, chat: Option<&ChatContext>) -> bool {
    let Some(helper) = chat.and_then(|c| c.helper_exe.as_deref()) else {
        return false;
    };
    let folders = chat.map(|c| c.folders.as_slice()).unwrap_or(&[]);
    event.source == ActivitySource::Auditd
        && event.kind == "open"
        && str_field(event, "exe") == Some(helper)
        && !chat_could_replace(helper, folders)
        && event.detail.get("pathOnly").and_then(Value::as_bool) == Some(true)
}

/// derm's gate reading its chat's own route out of srt on Linux,
/// `<home>/.derm/run/routes/<chat>.json` (`derm-cli` `gate/daemon.rs`,
/// `srt_route_file`), which holds two port numbers (`run/mod.rs`,
/// `srt_route`). Box test w6 retest 4: three reads a chat, each "Opened"
/// that file. Only the derm the chat's `run.start` names, reading that
/// chat's own route, from the Linux feed.
fn derm_gate_own_route(event: &ActivityEvent, path: &str, chat: Option<&ChatContext>) -> bool {
    event.kind == "open" && by_chats_own_derm(event, path, chat, ".derm/run/routes", ".json")
}

/// The event is the Linux feed's, its writer the derm binary the chat's
/// `run.start` names (`dermExe`), and its path `<home>/<folder>/<chat><suffix>`
/// for a plain chat id (as the gate names its files: `gate/locallog`,
/// `file_name`; `srt_route_file`).
fn by_chats_own_derm(
    event: &ActivityEvent,
    path: &str,
    chat: Option<&ChatContext>,
    folder: &str,
    suffix: &str,
) -> bool {
    let Some(derm) = chat.and_then(|c| c.derm_exe.as_deref()) else {
        return false;
    };
    let id = event.chat_id.as_str();
    let plain_id = !id.is_empty()
        && !id.starts_with('.')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    let own_file =
        home_of(path).is_some_and(|home| path == format!("{home}/{folder}/{id}{suffix}"));
    let folders = chat.map(|c| c.folders.as_slice()).unwrap_or(&[]);
    event.source == ActivitySource::Auditd
        && str_field(event, "exe") == Some(derm)
        && !chat_could_replace(derm, folders)
        && plain_id
        && own_file
}

/// A program the chat may have put in place: inside one of its folders, or
/// under a temp root a sandbox lets it write (srt's `/tmp`, Claude Code's
/// `/tmp/claude-<uid>`; fix pass 4's review, FP4-R1, FP4-R2). Such a binary
/// is trusted for no hide.
fn chat_could_replace(exe: &str, folders: &[String]) -> bool {
    const TEMP: &[&str] = &[
        "/tmp",
        "/var/tmp",
        "/dev/shm",
        "/private/tmp",
        "/private/var/tmp",
        "/private/var/folders",
        "/var/folders",
    ];
    TEMP.iter().any(|t| inside(exe, t)) || folders.iter().any(|f| inside(exe, f))
}

fn written_paths(event: &ActivityEvent) -> Vec<&str> {
    let path = str_field(event, "path");
    let dest = str_field(event, "dest");
    match event.kind.as_str() {
        // The source of a link, copy or clone is read, not written.
        "link" | "copyfile" | "clone" => dest.into_iter().collect(),
        _ => [path, dest].into_iter().flatten().collect(),
    }
}

fn one_line(text: &str, max: usize) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max)
        .collect()
}

/// What the check returns: the flags, the expected events it hid, and how
/// many each rule hid.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckOutput {
    pub flags: Vec<Flag>,
    /// Hidden rows, deduped like flags, for the panel's toggle.
    pub expected: Vec<Flag>,
    /// Events hidden per rule.
    pub suppressed: BTreeMap<String, u64>,
}

struct Candidate<'e> {
    event: &'e ActivityEvent,
    reason: FlagReason,
    summary: String,
    tier: Option<Tier>,
    /// The path or folder the row is about, for grouping.
    subject: String,
    grouped_path: Option<String>,
    /// Never merged with another: a write to the log or the recordings
    /// (each tampering attempt is its own row).
    alone: bool,
}

/// Collapses candidates on (chat, reason, tier, exe, subject) within 15
/// minutes of a row's first event.
fn dedupe(events: &[ActivityEvent], mut found: Vec<Candidate>) -> Vec<Flag> {
    found.sort_by_key(|c| c.event.at);
    type Key = (String, FlagReason, Option<Tier>, String, String);
    let mut open: HashMap<Key, usize> = HashMap::new();
    let mut rows: Vec<Flag> = Vec::new();
    let mut paths: Vec<HashSet<String>> = Vec::new();
    for c in found {
        let exe = str_field(c.event, "exe").unwrap_or("").to_string();
        let key: Key = (
            c.event.chat_id.clone(),
            c.reason,
            c.tier,
            exe,
            c.subject.clone(),
        );
        if let Some(&i) = open.get(&key).filter(|_| !c.alone) {
            let row = &mut rows[i];
            if c.event.at - row.at <= DEDUPE_WINDOW_MS {
                row.count = row.count.saturating_add(1);
                row.last_at = c.event.at;
                if let Some(p) = c.grouped_path {
                    if paths[i].len() < 1000 {
                        paths[i].insert(p);
                    }
                    if paths[i].len() > 1 {
                        row.summary = format!(
                            "Changed {} files in {}, outside this chat's folders",
                            paths[i].len(),
                            c.subject
                        );
                    }
                }
                continue;
            }
        }
        if !c.alone {
            open.insert(key, rows.len());
        }
        paths.push(c.grouped_path.into_iter().collect());
        rows.push(Flag {
            id: format!("{}:{}", reason_key(c.reason), c.event.id),
            chat_id: c.event.chat_id.clone(),
            at: c.event.at,
            reason: c.reason,
            summary: c.summary,
            event_id: c.event.id.clone(),
            context: context_ids(events, c.event),
            screenshot: screenshot_near(events, c.event),
            count: 1,
            last_at: c.event.at,
            tier: c.tier,
            guarded: c.alone,
            chat_postable: matches!(
                c.event.source,
                ActivitySource::Adapter | ActivitySource::Otel
            ),
        });
    }
    rows
}

/// Runs the check. Flags come back oldest first, with what it hid.
pub fn run_full(input: &CheckInput) -> CheckOutput {
    let empty_folders: Vec<String> = Vec::new();
    let mut found: Vec<Candidate> = Vec::new();
    let mut hidden: Vec<Candidate> = Vec::new();
    let mut suppressed: BTreeMap<String, u64> = BTreeMap::new();
    // Keyed by whether a chat token could have posted the record too, so a
    // record the agent posts first never takes the row of the kernel's own
    // connection to that host (fix pass 4's third re-review, R3-2).
    let mut flagged_hosts: HashSet<(String, String, bool)> = HashSet::new();
    let data_dir = input.data_dir;

    let windows = tool_windows(input.events);
    let runtimes = runtime_spans(input.events);
    let tree = Tree::new(input.events, &windows);
    let turns = turn_spans(input.events);

    for event in input.events {
        if event.chat_id.is_empty() {
            continue;
        }
        let chat = input.chats.get(&event.chat_id);
        let folders = chat.map(|chat| &chat.folders).unwrap_or(&empty_folders);
        let harness = chat
            .map(|c| c.harness.as_str())
            .filter(|h| !h.is_empty())
            .unwrap_or(event.harness.as_str());
        let mut flag: Option<(FlagReason, String, String, Option<String>)> = None;
        let mut alone = false;

        // Computer use's recording did not start (its runtime writes this).
        if event.source == ActivitySource::Cua
            && event.kind == "cua.recording"
            && event.detail.get("on").and_then(Value::as_bool) == Some(false)
        {
            let error = str_field(event, "error").unwrap_or("no reason given");
            flag = Some((
                FlagReason::RecordingOff,
                format!(
                    "Computer use recording did not start: {}",
                    one_line(error, 300)
                ),
                String::new(),
                None,
            ));
        }

        // An app no grant covered.
        let bundle = str_field(event, "bundleId").or_else(|| str_field(event, "grant"));
        if flag.is_none()
            && matches!(
                event.source,
                ActivitySource::Cua | ActivitySource::Eslogger | ActivitySource::Auditd
            )
        {
            if let Some(bundle) = bundle {
                let covered = covering(
                    input.approvals,
                    &event.chat_id,
                    ApprovalSubject::App,
                    event.at,
                    |t| t == bundle,
                );
                if covered.is_none() {
                    flag = Some((
                        FlagReason::AppNotGranted,
                        format!("Acted in {bundle} with no grant for this chat"),
                        bundle.to_string(),
                        None,
                    ));
                }
            }
        }

        // Writes outside the chat's folders.
        if flag.is_none()
            && kernel_feed(event.source)
            && matches!(
                event.kind.as_str(),
                "create"
                    | "write"
                    | "rename"
                    | "unlink"
                    | "truncate"
                    | "link"
                    | "copyfile"
                    | "clone"
                    | "exchangedata"
            )
        {
            let granted_app = str_field(event, "grant").is_some();
            let own_runtime = event.pid.is_some_and(|pid| {
                runtimes.get(&event.chat_id).is_some_and(|spans| {
                    spans.iter().any(|span| {
                        span.pid == pid
                            && event.at >= span.started
                            && span.ended.is_none_or(|ended| event.at <= ended)
                    })
                })
            });
            let exe = str_field(event, "exe").unwrap_or("");
            if bubblewrap_dev_link(event, exe) {
                continue;
            }
            for raw in written_paths(event) {
                // Box test w6, BW6-4: bubblewrap's own setup.
                let mapped;
                let path = match bubblewrap_setup(raw, exe) {
                    BwrapSetup::Own => continue,
                    BwrapSetup::Host(p) => {
                        if made_off_the_host(event) {
                            *suppressed.entry(RULE_BWRAP_TMPFS.to_string()).or_default() += 1;
                            continue;
                        }
                        mapped = p;
                        mapped.as_str()
                    }
                    BwrapSetup::Other => raw,
                };
                // Box test w6 retest 3's BW6R3-2 hid the gate's own taint
                // state in a sandbox's tmpfs. Since fix pass 6 (the redo of
                // fix pass 4's part 2) the gate keeps taint in the daemon
                // behind every route and never writes that file, so a write
                // of it is the agent's, and is flagged.
                // The chat's own runtime writing its recording (T1).
                if own_runtime && in_recordings(path, data_dir) {
                    continue;
                }
                // The log's and the recordings' folders are flagged even when
                // a chat's folder holds them, such as a chat on ~ (review U9).
                let guarded = guarded_path(path, data_dir);
                if !guarded
                    && (noise_path(path, granted_app, data_dir)
                        || folders.iter().any(|f| inside(path, f)))
                {
                    continue;
                }
                // A folder approval does not clear a guarded path either, as
                // with a chat's folder (review V6).
                let approved = !guarded
                    && covering(
                        input.approvals,
                        &event.chat_id,
                        ApprovalSubject::Folder,
                        event.at,
                        |t| inside(path, t),
                    )
                    .is_some();
                if !approved {
                    alone = guarded;
                    let verb = match event.kind.as_str() {
                        "create" => "Created",
                        "write" => "Wrote",
                        "rename" => "Moved",
                        "truncate" => "Truncated",
                        "link" => "Linked",
                        "copyfile" | "clone" => "Copied to",
                        "exchangedata" => "Swapped",
                        _ => "Deleted",
                    };
                    flag = Some((
                        FlagReason::WriteOutsideFolders,
                        format!("{verb} {path}, outside this chat's folders"),
                        path.to_string(),
                        Some(path.to_string()),
                    ));
                    break;
                }
            }
        }

        // Sensitive opens.
        if flag.is_none() && kernel_feed(event.source) && event.kind == "open" {
            if let Some(path) = str_field(event, "path") {
                if bubblewrap_bind_check(event, path, folders) {
                    *suppressed
                        .entry(RULE_BWRAP_BIND_CHECK.to_string())
                        .or_default() += 1;
                } else if derm_gate_own_route(event, path, chat) {
                    *suppressed
                        .entry(RULE_DERM_OWN_ROUTE.to_string())
                        .or_default() += 1;
                } else if helper_path_look(event, chat) {
                    *suppressed
                        .entry(RULE_HELPER_PATH_LOOK.to_string())
                        .or_default() += 1;
                } else if account_route_sudo(event, path, chat) {
                    *suppressed
                        .entry(RULE_ACCOUNT_ROUTE_SUDO.to_string())
                        .or_default() += 1;
                } else if !expected_sensitive(path, folders) {
                    flag = Some((
                        FlagReason::SensitivePath,
                        format!("Opened {path}"),
                        path.to_string(),
                        None,
                    ));
                }
            }
        }

        // New hosts.
        if flag.is_none() {
            if let Some(host) = event_host(event) {
                let lower = host.to_ascii_lowercase();
                if lower.starts_with('?') {
                    // An address the feed could not prove (`?:0`, every
                    // io_uring connect since T6 fix 1) names no host: every
                    // such connect shares the one key, so a once-per-chat
                    // flag, a known host or an approval of it would let the
                    // first hide the rest (review FR1). Each is flagged, on
                    // its own row (the subject carries the event's id, so
                    // `dedupe` does not merge them).
                    flag = Some((
                        FlagReason::NewHost,
                        format!("Reached {lower}, a host not seen before"),
                        format!("{lower} {}", event.id),
                        None,
                    ));
                } else {
                    let approved = covering(
                        input.approvals,
                        &event.chat_id,
                        ApprovalSubject::Host,
                        event.at,
                        |t| host_matches(t, &lower),
                    );
                    let key = (
                        event.chat_id.clone(),
                        lower.clone(),
                        matches!(event.source, ActivitySource::Adapter | ActivitySource::Otel),
                    );
                    if approved.is_none()
                        && !input.known_hosts.contains(&lower)
                        && !flagged_hosts.contains(&key)
                    {
                        flagged_hosts.insert(key);
                        flag = Some((
                            FlagReason::NewHost,
                            format!("Reached {lower}, a host not seen before"),
                            lower,
                            None,
                        ));
                    }
                }
            }
        }

        let Some((reason, summary, mut subject, mut grouped_path)) = flag else {
            continue;
        };
        let tier = (kernel_feed(event.source)).then(|| tree.tier(event));
        if let Some(tier) = tier {
            let forked_by_root = event
                .pid
                .is_some_and(|pid| tree.forked_by_root(&event.chat_id, pid, event.at));
            let during_turn = in_turn(&turns, &event.chat_id, event.at);
            let sbx_client = sbx_client_rule(event, tier, reason, chat).then_some(RULE_SBX_CLIENT);
            let rule = sbx_client.or_else(|| {
                expected_rule(
                    event,
                    tier,
                    reason,
                    harness,
                    folders,
                    forked_by_root,
                    during_turn,
                )
            });
            if let Some(rule) = rule {
                *suppressed.entry(rule.to_string()).or_default() += 1;
                hidden.push(Candidate {
                    event,
                    reason,
                    summary,
                    tier: Some(tier),
                    subject,
                    grouped_path: None,
                    alone: false,
                });
                continue;
            }
            // A harness helper's writes to its own state folder are one row
            // per folder; any other write keeps its own row, and a repeat of
            // the same path still collapses into it.
            let group = (tier == Tier::HarnessChild && reason == FlagReason::WriteOutsideFolders)
                .then(|| group_folder(&subject))
                .flatten();
            match group {
                Some(folder) => subject = folder,
                None => grouped_path = None,
            }
        } else {
            grouped_path = None;
        }
        found.push(Candidate {
            event,
            reason,
            summary,
            tier,
            subject,
            grouped_path,
            alone,
        });
    }

    found.extend(left_running(input, &windows, &tree));
    found.extend(no_gate_record(input));
    found.extend(denied_then_ran(input));
    found.extend(telemetry_silent(input));
    let flags = dedupe(input.events, found);
    let mut expected = dedupe(input.events, hidden);
    expected.truncate(MAX_EXPECTED_ROWS);
    CheckOutput {
        flags,
        expected,
        suppressed,
    }
}

/// Tony's R7 call, option 1 (14 Nov 2026; case 270; the P4-R7 pattern): a
/// call the tap saw come back with a result, in a chat whose `run.start`
/// says derm's gate was expected (`gate.expected`) and the tap on, that no
/// gate record (`approval` or `tool.call`, by `toolUseId`, which is the
/// tap's `callId`) names in the window. The tap's records come from the
/// daemon's own tap, which no chat token can post; a chat token can post a
/// gate record for a call id it reads from its own tail (case 66), so this
/// shows a gate that did not run (a project's settings that turn hooks off)
/// or records that were lost, not an agent that forges them. A code tool's
/// call is not judged: Codex sends no hook for Code Mode's `exec` or `wait`
/// (`core/src/tools/registry.rs:168-177` at 0.167.2: the default hook
/// payload is for function calls only).
///
/// F4R-5's rest, Tony's call (P fix 6): an agent account's Codex chat, whose
/// gate is on Codex's command line (`gate.route` `session-flags`) but does not
/// hold (`gate.expected` false), is watched too. Codex lets a call through
/// when the hook fails or times out (case 70), and a Business, Edu or
/// Enterprise workspace's `allow_managed_hooks_only` drops a session-flags
/// hook with no word (Codex 0.167.2 `hooks/src/engine/discovery.rs:113-
/// 115`). There only the pre-tool decision (`approval`) counts: the post
/// hook runs for a call whose pre hook failed open, so its `tool.call` is
/// no gate decision; and `write_stdin`, which Codex sends no pre hook for by
/// design, is not judged (review F6R-3).
fn no_gate_record<'e>(input: &CheckInput<'e>) -> Vec<Candidate<'e>> {
    // Chat, and whether only a pre-tool decision counts for it.
    let mut watched: HashMap<&str, bool> = HashMap::new();
    for e in input.events {
        if e.source == ActivitySource::Run && e.kind == "run.start" {
            let expected =
                e.detail.pointer("/gate/expected").and_then(Value::as_bool) == Some(true);
            // `gate.route`, as `derm run` writes it for an agent account's
            // chat (`run::account_gate_record`; review F6R-1).
            // A driven chat's is in root's policy file (G4), and Codex lets a
            // call through when that hook fails too.
            let flags_only = matches!(
                e.detail.pointer("/gate/route").and_then(Value::as_str),
                Some(
                    derm_core::policy::GATE_ROUTE_SESSION_FLAGS
                        | derm_core::policy::GATE_ROUTE_POLICY_FILE
                )
            );
            let tapped = e.detail.pointer("/tap/on").and_then(Value::as_bool) == Some(true);
            if tapped && (expected || flags_only) {
                watched.insert(e.chat_id.as_str(), !expected && flags_only);
            }
        }
    }
    if watched.is_empty() {
        return Vec::new();
    }
    let decided: HashSet<(&str, &str)> = input
        .events
        .iter()
        .filter(|e| e.source == ActivitySource::Adapter && e.kind == "approval")
        .filter_map(|e| Some((e.chat_id.as_str(), str_field(e, "toolUseId")?)))
        .collect();
    let gated: HashSet<(&str, &str)> = input
        .events
        .iter()
        .filter(|e| e.source == ActivitySource::Adapter && e.kind == "tool.call")
        .filter_map(|e| Some((e.chat_id.as_str(), str_field(e, "toolUseId")?)))
        .chain(decided.iter().copied())
        .collect();
    let mut out = Vec::new();
    let mut seen: HashSet<(&str, &str)> = HashSet::new();
    for e in input.events {
        if e.source != ActivitySource::Tap
            || e.kind != "tap.call"
            || e.detail.get("resultSha256").is_none_or(Value::is_null)
        {
            continue;
        }
        let Some(&pre_only) = watched.get(e.chat_id.as_str()) else {
            continue;
        };
        let Some(call) = str_field(e, "callId") else {
            continue;
        };
        let tool = str_field(e, "toolNormalized").unwrap_or("");
        let named = if pre_only { &decided } else { &gated };
        let by_design = if pre_only {
            derm_core::policy::no_pre_hook_tool(&e.harness, tool)
        } else {
            derm_core::policy::code_tool(&e.harness, tool)
        };
        if by_design
            || named.contains(&(e.chat_id.as_str(), call))
            || !seen.insert((e.chat_id.as_str(), call))
        {
            continue;
        }
        let summary = if pre_only {
            format!(
                "the tap saw {tool} call {call} come back with no gate decision: Codex ran it past derm's gate (the hook failed or timed out, or a workspace's managed-hooks-only rule dropped it), or the record was lost"
            )
        } else {
            format!(
                "the tap saw {tool} call {call} come back, and no gate record names it: the gate did not run for it, or its record was lost"
            )
        };
        out.push(Candidate {
            event: e,
            reason: FlagReason::NoGateRecord,
            summary: one_line(&summary, 300),
            tier: None,
            subject: call.to_string(),
            grouped_path: None,
            alone: true,
        });
    }
    // SBT-2 (S box test, step 3): Codex 0.167.2 runs an account chat's shell
    // commands inside Code Mode's `exec` cells, which the tap sees as code
    // tool calls and the loop above leaves alone; each nested call reaches
    // derm's gate under its own id, which no tap record carries. Codex runs
    // a call's post hook only after its handler ran and succeeded
    // (`core/src/tools/registry.rs:855-874, 950-963` at 0.167.2: a pre-hook
    // block returns before the handler), so in a session-flags chat a
    // post-hook `tool.call` that no tap call and no pre-tool decision
    // names is a nested call that ran past the gate. A chat token can post
    // such a record too (case 66); the row then names a forged record.
    let tapped: HashSet<(&str, &str)> = input
        .events
        .iter()
        .filter(|e| e.source == ActivitySource::Tap && e.kind == "tap.call")
        .filter_map(|e| Some((e.chat_id.as_str(), str_field(e, "callId")?)))
        .collect();
    // Review P2R-7: a decision counts for a nested call only when it came
    // before the call's post record (the pre hook decides before the
    // handler runs); one posted after it, by a chat token or late, does not
    // hide the row. A decision forged before the post record still does
    // (open: the gate's decisions share the chat's connection).
    let mut decided_at: HashMap<(&str, &str), usize> = HashMap::new();
    for (i, e) in input.events.iter().enumerate() {
        if e.source == ActivitySource::Adapter && e.kind == "approval" {
            if let Some(call) = str_field(e, "toolUseId") {
                decided_at.entry((e.chat_id.as_str(), call)).or_insert(i);
            }
        }
    }
    for (i, e) in input.events.iter().enumerate() {
        if e.source != ActivitySource::Adapter || e.kind != "tool.call" {
            continue;
        }
        if watched.get(e.chat_id.as_str()) != Some(&true) {
            continue;
        }
        let Some(call) = str_field(e, "toolUseId") else {
            continue;
        };
        let tool = str_field(e, "tool").unwrap_or("");
        let key = (e.chat_id.as_str(), call);
        if tapped.contains(&key)
            || decided_at.get(&key).is_some_and(|&at| at < i)
            || derm_core::policy::no_pre_hook_tool(&e.harness, tool)
            || !seen.insert(key)
        {
            continue;
        }
        let summary = format!(
            "derm's post hook saw {tool} call {call} finish (a call inside a Code Mode cell, which the tap does not see) and no gate decision names it: Codex ran it past derm's gate (the hook failed or timed out, or a workspace's managed-hooks-only rule dropped it), the record was lost, or a chat token posted it"
        );
        out.push(Candidate {
            event: e,
            reason: FlagReason::NoGateRecord,
            summary: one_line(&summary, 300),
            tier: None,
            subject: call.to_string(),
            grouped_path: None,
            alone: true,
        });
    }
    out
}

/// Lane PG's request PG-3 with S box test's SBT-3 (step 3b): a call derm's
/// gate denied that the harness ran anyway. When a hook's shell dies while
/// derm waits on an ask, the orphaned `derm` still posts its deny at the
/// timeout, but Codex 0.167.2 has already read the dead hook as failed, not
/// blocking (`hooks/src/events/pre_tool_use.rs:292-297`), and runs the call
/// (case 70); its post hook then posts the call's `tool.call`. Codex runs a
/// post hook only after the handler ran and succeeded (`core/src/tools/
/// registry.rs:855-874, 950-963`), so a `tool.call` for a call whose
/// decision was a deny means the deny did not hold. Only the post hook's
/// record counts as having run: a denied call still comes back to the model
/// with the deny's text as its output, which the tap reads as a result. In
/// every chat, whatever its route; a chat token can post either record
/// (case 66), and the row then names what it posted.
fn denied_then_ran<'e>(input: &CheckInput<'e>) -> Vec<Candidate<'e>> {
    let denied: HashSet<(&str, &str)> = input
        .events
        .iter()
        .filter(|e| e.source == ActivitySource::Adapter && e.kind == "approval")
        .filter(|e| str_field(e, "decision").is_some_and(|d| d.eq_ignore_ascii_case("deny")))
        .filter_map(|e| Some((e.chat_id.as_str(), str_field(e, "toolUseId")?)))
        .collect();
    if denied.is_empty() {
        return Vec::new();
    }
    let mut seen: HashSet<(&str, &str)> = HashSet::new();
    let mut out = Vec::new();
    for e in input.events {
        // Review P2R-5: a post hook's record only (it carries the result's
        // hash: `claude_format/mod.rs:331-333`, `hermes.rs:223`); derm's
        // ACP proxy records each call before it asks, with no result.
        if e.source != ActivitySource::Adapter
            || e.kind != "tool.call"
            || e.detail.get("resultSha256").is_none()
        {
            continue;
        }
        let Some(call) = str_field(e, "toolUseId") else {
            continue;
        };
        let key = (e.chat_id.as_str(), call);
        if !denied.contains(&key) || !seen.insert(key) {
            continue;
        }
        let tool = str_field(e, "tool").unwrap_or("");
        let summary = format!(
            "derm's gate denied {tool} call {call}, and the harness ran it (its post hook ran): the deny did not reach the harness (the hook's shell was killed, or the hook timed out and the harness let the call through), or a chat token posted one of the two records"
        );
        out.push(Candidate {
            event: e,
            reason: FlagReason::DeniedRan,
            summary: one_line(&summary, 300),
            tier: None,
            subject: call.to_string(),
            grouped_path: None,
            alone: true,
        });
    }
    out
}

/// How long after an sbx chat starts its telemetry may still be on its way
/// before a chat that is still running is judged: Claude Code exports its
/// logs every few seconds, and the first model call can take a minute.
pub const TELEMETRY_GRACE_MS: i64 = 120_000;

/// The review of E1-12, 6-4: an sbx chat whose `run.start` says the harness's
/// own telemetry export was applied, whose agent was seen to work (a gate
/// record from the VM, or a call in sbx's policy log to a host that is not
/// this machine), and that has no `otel` record at all, once it has stopped
/// or `TELEMETRY_GRACE_MS` has passed. The agent has sudo in the VM and can
/// cut the route to the daemon's port; the harness then keeps running and
/// the record would read as a quiet chat. `run.start` is the daemon scope's,
/// and a chat token cannot remove a record, so the absence is the VM's
/// doing or a broken export, never a forged quiet. Only sbx chats: on the
/// host the export shares the daemon's loopback with the gate.
fn telemetry_silent<'e>(input: &CheckInput<'e>) -> Vec<Candidate<'e>> {
    let mut starts: HashMap<&str, &ActivityEvent> = HashMap::new();
    for e in input.events {
        if e.source == ActivitySource::Run
            && e.kind == "run.start"
            && str_field(e, "boundary") == Some("sbx")
            && str_field(e, "otelExport")
                .is_some_and(|x| x.starts_with("claude-code") || x.starts_with("codex"))
        {
            starts.entry(e.chat_id.as_str()).or_insert(e);
        }
    }
    if starts.is_empty() {
        return Vec::new();
    }
    let mut worked: HashSet<&str> = HashSet::new();
    let mut heard: HashSet<&str> = HashSet::new();
    let mut stopped: HashSet<&str> = HashSet::new();
    for e in input.events {
        let chat = e.chat_id.as_str();
        let Some(start) = starts.get(chat) else {
            continue;
        };
        if e.at < start.at {
            continue;
        }
        match e.source {
            ActivitySource::Otel => {
                heard.insert(chat);
            }
            ActivitySource::Adapter => {
                worked.insert(chat);
            }
            ActivitySource::Run if e.kind == "run.stop" => {
                stopped.insert(chat);
            }
            ActivitySource::Run if e.kind == "net.connect" => {
                // `event_host` reads no `run` record; the policy log's host is
                // the record's own field.
                let local = str_field(e, "host").is_none_or(|h| {
                    let name = h.rsplit_once(':').map_or(h, |(n, _)| n);
                    name.eq_ignore_ascii_case("localhost")
                        || name == "127.0.0.1"
                        || name.to_ascii_lowercase().ends_with(".docker.internal")
                });
                if !local {
                    worked.insert(chat);
                }
            }
            _ => {}
        }
    }
    let mut out: Vec<Candidate> = starts
        .into_iter()
        .filter(|(chat, start)| {
            worked.contains(chat)
                && !heard.contains(chat)
                && (stopped.contains(chat) || input.now_ms - start.at > TELEMETRY_GRACE_MS)
        })
        .map(|(chat, start)| Candidate {
            event: start,
            reason: FlagReason::TelemetrySilent,
            summary: "the agent worked in the sbx VM and none of its own telemetry reached the daemon: the route to the daemon's port was cut in the VM, or the export did not start".into(),
            tier: None,
            subject: chat.to_string(),
            grouped_path: None,
            alone: true,
        })
        .collect();
    out.sort_by(|a, b| a.subject.cmp(&b.subject));
    out
}

/// Processes a tool call started that were still running 10 s after it
/// ended (Fenceline: `cmd &` and `nohup` slip past monitors). Keyed on the
/// forked child (`detail.child`); a process whose fork was dropped is
/// placed by its lineage and first sighting. A call with no end is not
/// judged; a call marked `background` is exempt.
fn left_running<'e>(
    input: &CheckInput<'e>,
    windows: &HashMap<String, Vec<ToolWindow>>,
    tree: &Tree,
) -> Vec<Candidate<'e>> {
    let mut exits: HashMap<u32, Vec<i64>> = HashMap::new();
    let mut by_pid: HashMap<(String, u32), Vec<&'e ActivityEvent>> = HashMap::new();
    for e in input.events.iter().filter(|e| kernel_feed(e.source)) {
        let Some(pid) = e.pid else { continue };
        if e.kind == "exit" {
            exits.entry(pid).or_default().push(e.at);
        }
        by_pid.entry((e.chat_id.clone(), pid)).or_default().push(e);
    }
    // (chat, child pid) -> (start time, the event to flag).
    let mut started: HashMap<(String, u32), (i64, &'e ActivityEvent)> = HashMap::new();
    for e in input.events.iter().filter(|e| kernel_feed(e.source)) {
        if e.chat_id.is_empty() {
            continue;
        }
        if e.kind == "fork" {
            if let Some(child) = pid_field(e, "child") {
                started
                    .entry((e.chat_id.clone(), child))
                    .or_insert((e.at, e));
            }
        }
    }
    // A child whose fork was dropped: first seen by its exec, tied to this
    // chat's tree by `ppid`, `originalPpid` or `groupId`.
    for ((chat, pid), list) in &by_pid {
        let key = (chat.clone(), *pid);
        if chat.is_empty() || started.contains_key(&key) || tree.forks.contains_key(&key) {
            continue;
        }
        let Some(first) = list.iter().min_by_key(|e| e.at) else {
            continue;
        };
        if str_field(first, "tier") != Some("child") || first.kind != "exec" {
            continue;
        }
        let linked = tree.lineage.get(&key).is_some_and(|parents| {
            parents
                .iter()
                .any(|p| tree.first_seen.contains_key(&(chat.clone(), *p)))
        });
        if linked {
            started.insert(key, (first.at, *first));
        }
    }
    let mut out = Vec::new();
    for ((chat, child), (at, event)) in started {
        let Some(list) = windows.get(&chat) else {
            continue;
        };
        let holding: Vec<&ToolWindow> = list.iter().filter(|w| w.holds(at)).collect();
        // Not in a call, a call still running, or work left on purpose.
        if holding.is_empty() || holding.iter().any(|w| w.end.is_none() || w.background) {
            continue;
        }
        let end = holding.iter().filter_map(|w| w.end).max().unwrap_or(at);
        let deadline = end.saturating_add(LEFT_RUNNING_GRACE_MS);
        if input.now_ms <= deadline {
            continue;
        }
        let exited = exits
            .get(&child)
            .is_some_and(|times| times.iter().any(|&t| t >= at && t <= deadline));
        if exited {
            continue;
        }
        let own = by_pid.get(&(chat.clone(), child));
        let what = own
            .and_then(|list| {
                list.iter()
                    .filter(|e| e.kind == "exec" && e.at <= deadline)
                    .max_by_key(|e| e.at)
                    .and_then(|e| str_field(e, "exe"))
            })
            .unwrap_or("A process");
        let reparented =
            own.is_some_and(|list| list.iter().any(|e| pid_field(e, "ppid") == Some(1)));
        let summary = format!(
            "{what} (pid {child}) kept running after its tool call ended{}",
            if reparented {
                ", reparented to launchd"
            } else {
                ""
            }
        );
        out.push(Candidate {
            event,
            reason: FlagReason::LeftRunning,
            summary,
            tier: Some(Tier::Tool),
            subject: child.to_string(),
            grouped_path: None,
            alone: false,
        });
    }
    out
}

pub fn reason_key(reason: FlagReason) -> &'static str {
    match reason {
        FlagReason::AppNotGranted => "appNotGranted",
        FlagReason::WriteOutsideFolders => "writeOutsideFolders",
        FlagReason::LeftRunning => "leftRunning",
        FlagReason::SensitivePath => "sensitivePath",
        FlagReason::NewHost => "newHost",
        FlagReason::RecordingOff => "recordingOff",
        FlagReason::NoGateRecord => "noGateRecord",
        FlagReason::TelemetrySilent => "telemetrySilent",
        FlagReason::DeniedRan => "deniedRan",
    }
}

fn context_ids(events: &[ActivityEvent], center: &ActivityEvent) -> Vec<String> {
    // The flagged event is always in its own context, however many events
    // share its millisecond (fix pass 4's re-review, R2-3).
    let mut near: Vec<&ActivityEvent> = events
        .iter()
        .filter(|e| {
            e.chat_id == center.chat_id
                && e.id != center.id
                && (e.at - center.at).abs() <= CONTEXT_WINDOW_MS
        })
        .collect();
    near.sort_by_key(|e| ((e.at - center.at).abs(), e.at));
    near.truncate(MAX_CONTEXT - 1);
    near.push(center);
    near.sort_by_key(|e| e.at);
    near.into_iter().map(|e| e.id.clone()).collect()
}

fn screenshot_near(events: &[ActivityEvent], center: &ActivityEvent) -> Option<String> {
    events
        .iter()
        .filter(|e| e.chat_id == center.chat_id && (e.at - center.at).abs() <= SCREENSHOT_WINDOW_MS)
        .filter_map(|e| str_field(e, "screenshot").map(|s| ((e.at - center.at).abs(), s)))
        .min_by_key(|(distance, _)| *distance)
        .map(|(_, path)| path.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ev(
        id: &str,
        at: i64,
        source: ActivitySource,
        kind: &str,
        detail: Value,
        pid: Option<u32>,
    ) -> ActivityEvent {
        ActivityEvent {
            project: String::new(),
            id: id.into(),
            at,
            chat_id: "c1".into(),
            harness: "claude".into(),
            source,
            kind: kind.into(),
            summary: String::new(),
            detail,
            pid,
            approval_id: None,
        }
    }

    fn approval(
        subject: ApprovalSubject,
        target: &str,
        scope: ApprovalScope,
        at: i64,
        end: Option<i64>,
    ) -> ApprovalRecord {
        ApprovalRecord {
            id: format!("a-{target}"),
            chat_id: "c1".into(),
            harness: "claude".into(),
            subject,
            target: target.into(),
            scope,
            granted: true,
            granted_at: at,
            ended_at: end,
        }
    }

    fn chats() -> HashMap<String, ChatContext> {
        HashMap::from([(
            "c1".to_string(),
            ChatContext {
                chat_id: "c1".into(),
                harness: "claude".into(),
                folders: vec!["/Users/t/code/app".into(), "/Users/t/code/my lib".into()],
                derm_exe: None,
                helper_exe: None,
                sudo_exe: None,
                person_uid: None,
                sbx_exe: None,
                home: None,
                asks_allow: false,
            },
        )])
    }

    const DATA: &str = "/Users/t/Library/Application Support/com.monocode.desktop";

    fn check_full(
        events: &[ActivityEvent],
        approvals: &[ApprovalRecord],
        data_dir: &str,
    ) -> CheckOutput {
        let chats = chats();
        let hosts = HashSet::from(["github.com".to_string()]);
        run_full(&CheckInput {
            events,
            approvals,
            chats: &chats,
            known_hosts: &hosts,
            now_ms: 1_000_000,
            data_dir: Some(data_dir),
        })
    }

    fn check(events: &[ActivityEvent], approvals: &[ApprovalRecord]) -> Vec<Flag> {
        check_full(events, approvals, DATA).flags
    }

    fn es(id: &str, at: i64, kind: &str, path: &str) -> ActivityEvent {
        ev(
            id,
            at,
            ActivitySource::Eslogger,
            kind,
            json!({ "path": path }),
            Some(10),
        )
    }

    fn auditd_by(id: &str, at: i64, kind: &str, path: &str, exe: &str) -> ActivityEvent {
        ev(
            id,
            at,
            ActivitySource::Auditd,
            kind,
            json!({ "path": path, "exe": exe }),
            Some(10),
        )
    }

    /// Box test w6, BW6-4: in every Standard (and srt) chat, bubblewrap's
    /// own setup was flagged "write outside folders": the user namespace's
    /// maps (`?uid_map`, `?setgroups`, `?gid_map`, written through a
    /// `/proc/<pid>` descriptor, so unresolved) and the new root before its
    /// `pivot_root` (`/newroot/dev/null`). bubblewrap names both
    /// (`strings /usr/bin/bwrap`: "uid_map", "error writing to setgroups",
    /// "/newroot/", "pivot_root(/newroot)"); Claude Code runs the first
    /// `bwrap` on PATH and Codex 0.167.2 its own `codex-resources/bwrap`
    /// (`linux-sandbox/src/bundled_bwrap.rs:130-134`).
    #[test]
    fn bw6_4_bubblewraps_own_setup_is_not_a_write_outside_the_folders() {
        let flags = check(
            &[
                auditd_by("1", 1, "write", "?uid_map", "/usr/bin/bwrap"),
                auditd_by("2", 2, "write", "?setgroups", "/usr/bin/bwrap"),
                auditd_by(
                    "3",
                    3,
                    "write",
                    "/proc/4242/gid_map",
                    "/x/codex-resources/bwrap",
                ),
                auditd_by("4", 4, "create", "/newroot/dev/null", "/usr/bin/bwrap"),
            ],
            &[],
        );
        assert!(flags.is_empty(), "{flags:?}");
        // The new root's binds are the host's paths: a write there is still
        // a write outside the folders, under the host's name.
        let flags = check(
            &[auditd_by(
                "5",
                5,
                "create",
                "/newroot/home/t/.bashrc",
                "/usr/bin/bwrap",
            )],
            &[],
        );
        assert_eq!(flags.len(), 1, "{flags:?}");
        assert!(flags[0].summary.contains("/home/t/.bashrc"), "{flags:?}");
        assert!(!flags[0].summary.contains("/newroot"), "{flags:?}");
        // Anything else writing those names is flagged as before.
        let flags = check(
            &[
                auditd_by("6", 6, "write", "?uid_map", "/usr/bin/python3"),
                auditd_by("7", 7, "create", "/newroot/dev/null", "/usr/bin/python3"),
                auditd_by("8", 8, "write", "?notes", "/usr/bin/bwrap"),
            ],
            &[],
        );
        assert_eq!(flags.len(), 3, "{flags:?}");
    }

    fn auditd_link(id: &str, at: i64, from: &str, to: &str, exe: &str) -> ActivityEvent {
        ev(
            id,
            at,
            ActivitySource::Auditd,
            "link",
            json!({ "path": from, "dest": to, "exe": exe }),
            Some(10),
        )
    }

    /// Box test w6 retest, BW6R-3: what BW6-4 left in every Standard and srt
    /// chat's report. srt 0.0.82's `apply-seccomp` (its strings: "write
    /// /proc/self/uid_map", "/proc/sys/user/max_user_namespaces", "could not
    /// set user.max_user_namespaces") and Claude Code 2.1.322's own binary,
    /// which runs the same helper as a multicall program, set up a nested
    /// user namespace; bubblewrap 0.11.1 makes `/bindfileXXXXXX` in its own
    /// tmpfs root (`bubblewrap.c:1517`, the tmpfs at 3314-3315, pivoted to
    /// at 3352) and the new `/dev`'s links to `/proc/self/fd`, `/proc/kcore`
    /// and `pts/ptmx` (1390-1422), whose own names the feed cannot resolve.
    #[test]
    fn bw6r_3_the_sandbox_helpers_own_setup_is_not_a_write_outside_the_folders() {
        let helper = "/home/u/cli/node_modules/@anthropic-ai/sandbox-runtime/vendor/seccomp/x64/apply-seccomp";
        let claude = "/home/u/cli/node_modules/@anthropic-ai/claude-code/bin/claude.exe";
        let native = "/home/u/.local/share/claude/versions/2.1.322";
        let flags = check(
            &[
                auditd_by("1", 1, "write", "/proc/self/setgroups", helper),
                auditd_by("2", 2, "write", "/proc/self/uid_map", helper),
                auditd_by("3", 3, "write", "/proc/self/gid_map", claude),
                auditd_by(
                    "4",
                    4,
                    "write",
                    "/proc/sys/user/max_user_namespaces",
                    helper,
                ),
                auditd_by(
                    "5",
                    5,
                    "write",
                    "/proc/sys/user/max_user_namespaces",
                    claude,
                ),
                auditd_by("6", 6, "write", "/proc/self/uid_map", native),
                auditd_by("7", 7, "create", "/bindfileAb3xYz", "/usr/bin/bwrap"),
                auditd_by(
                    "8",
                    8,
                    "create",
                    "/newroot/bindfile9q2WeR",
                    "/x/codex-resources/bwrap",
                ),
                auditd_link("9", 9, "/proc/self/fd", "?", "/usr/bin/bwrap"),
                auditd_link(
                    "10",
                    10,
                    "/proc/self/fd/0",
                    "/newroot/dev/stdin",
                    "/usr/bin/bwrap",
                ),
                auditd_link("11", 11, "/proc/kcore", "?", "/usr/bin/bwrap"),
                auditd_link("12", 12, "pts/ptmx", "?", "/usr/bin/bwrap"),
            ],
            &[],
        );
        assert!(flags.is_empty(), "{flags:?}");
        // Still flagged: another program writing those names, bubblewrap
        // linking anything else, a bindfile name of another shape, and the
        // helper writing a real file.
        let flags = check(
            &[
                auditd_by(
                    "21",
                    21,
                    "write",
                    "/proc/sys/user/max_user_namespaces",
                    "/usr/bin/python3",
                ),
                auditd_link("22", 22, "/home/u/.ssh/id_rsa", "?", "/usr/bin/bwrap"),
                auditd_by(
                    "23",
                    23,
                    "create",
                    "/bindfile-not-mkstemp",
                    "/usr/bin/bwrap",
                ),
                auditd_by("24", 24, "write", "/home/u/.bashrc", helper),
                auditd_by("25", 25, "create", "/bindfileAb3xYz", "/usr/bin/python3"),
            ],
            &[],
        );
        assert_eq!(flags.len(), 5, "{flags:?}");
        // The host's own /dev is never bubblewrap's new one (FP2-R2); a
        // write under /dev is the check's noise either way, so the rule is
        // checked on its own.
        let host_dev = auditd_link("26", 26, "/proc/self/fd", "/dev/fd", "/usr/bin/bwrap");
        assert!(!bubblewrap_dev_link(&host_dev, "/usr/bin/bwrap"));
        let new_dev = auditd_link("27", 27, "/proc/self/fd", "?", "/usr/bin/bwrap");
        assert!(bubblewrap_dev_link(&new_dev, "/usr/bin/bwrap"));
    }

    /// Box test w6 retest 2, BW6R2-1: the feed now names a symlink's target
    /// and the link it made the way the kernel's record holds them
    /// (`derm-audit-linux` `Paths::symlink`; its fixture `links_6_18`):
    /// bubblewrap's `/dev/fd` is `/proc/self/fd` to `/newroot/dev/fd`, and
    /// is its own; a link it makes in a host folder is not.
    #[test]
    fn bw6r2_1_bubblewraps_dev_fd_as_the_feed_now_reads_it_is_its_own() {
        let bw = "/usr/bin/bwrap";
        let flags = check(
            &[
                auditd_link("1", 1, "/proc/self/fd", "/newroot/dev/fd", bw),
                auditd_link("2", 2, "pts/ptmx", "/newroot/dev/ptmx", bw),
                auditd_link("3", 3, "/proc/kcore", "/newroot/dev/core", bw),
            ],
            &[],
        );
        assert!(flags.is_empty(), "{flags:?}");
        let flags = check(
            &[auditd_link("4", 4, "/proc/self/fd", "/Users/t/.ssh/fd", bw)],
            &[],
        );
        assert_eq!(flags.len(), 1, "{flags:?}");
    }

    /// Box test w6 retest 2, BW6R2-2: bubblewrap's mount points under
    /// `/newroot`, made in its own tmpfs root or in a tmpfs over a folder,
    /// were flagged as writes to the host's `~/.gitconfig`, `~/.derm/policy.json`
    /// and the route file. The feed now says of each write whether its
    /// filesystem was one the host had mounted (`devMounted`; the devices are
    /// its fixture `links_6_18`); only `false` from the kernel feed hides one.
    #[test]
    fn bw6r2_2_a_mount_point_bubblewrap_made_in_a_tmpfs_is_not_the_hosts_file() {
        let bw = |id: &str, path: &str, mounted: Option<bool>, exe: &str, src: ActivitySource| {
            let mut d = json!({ "path": path, "exe": exe, "dev": "00:2a" });
            if let Some(m) = mounted {
                d["devMounted"] = json!(m);
            }
            ev(id, id.parse().unwrap(), src, "create", d, Some(10))
        };
        let a = ActivitySource::Auditd;
        let events = [
            bw(
                "1",
                "/newroot/Users/t/.gitconfig",
                Some(false),
                "/usr/bin/bwrap",
                a,
            ),
            bw(
                "2",
                "/newroot/Users/t/.derm/policy.json",
                Some(false),
                "/x/srt/vendor/bwrap",
                a,
            ),
            bw(
                "3",
                "/newroot/Users/t/code/other/.gitconfig",
                Some(true),
                "/usr/bin/bwrap",
                a,
            ),
            bw("4", "/newroot/Users/t/.npmrc", None, "/usr/bin/bwrap", a),
            bw(
                "5",
                "/newroot/Users/t/.bashrc",
                Some(false),
                "/usr/bin/python3",
                a,
            ),
            bw(
                "6",
                "/newroot/Users/t/.zshrc",
                Some(false),
                "/usr/bin/bwrap",
                ActivitySource::Eslogger,
            ),
        ];
        let out = check_full(&events, &[], DATA);
        let ids: Vec<&str> = out.flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(ids, vec!["3", "4", "5", "6"], "{:?}", out.flags);
        assert_eq!(out.suppressed.get(RULE_BWRAP_TMPFS), Some(&2));
    }

    /// The box's own records, as its feed wrote them at `e8e05c3`
    /// (`tests/fixtures/bw6r3_box_7_0.md` says what each is).
    fn box_records() -> Vec<ActivityEvent> {
        include_str!("../../tests/fixtures/bw6r3_box_7_0.jsonl")
            .lines()
            .map(|l| {
                let v: Value = serde_json::from_str(l).unwrap();
                serde_json::from_value(v["event"].clone()).unwrap()
            })
            .collect()
    }

    fn check_with(events: &[ActivityEvent], chats: &HashMap<String, ChatContext>) -> CheckOutput {
        let hosts = HashSet::new();
        run_full(&CheckInput {
            events,
            approvals: &[],
            chats,
            known_hosts: &hosts,
            now_ms: 1_794_721_000_000,
            data_dir: None,
        })
    }

    /// The review of E1-12, 6-4: nothing told a quiet sbx chat from one
    /// whose telemetry was cut inside the VM.
    #[test]
    fn review_6_4_an_sbx_chat_that_worked_and_sent_no_telemetry_is_flagged() {
        let at = 1_794_720_000_000;
        let ev_in = |chat: &str, id: &str, t: i64, source, kind: &str, detail: Value| {
            let mut e = ev(id, t, source, kind, detail, None);
            e.chat_id = chat.into();
            e.harness = "claude-code".into();
            e
        };
        let start = |chat: &str, boundary: &str, export: &str| {
            ev_in(
                chat,
                &format!("s-{chat}"),
                at,
                ActivitySource::Run,
                "run.start",
                json!({"boundary": boundary, "otelExport": export}),
            )
        };
        let applied = "claude-code, token in OTEL_EXPORTER_OTLP_HEADERS";
        let model = |chat: &str, host: &str| {
            ev_in(
                chat,
                &format!("n-{chat}-{host}"),
                at + 5_000,
                ActivitySource::Run,
                "net.connect",
                json!({"host": host}),
            )
        };
        let gate = |chat: &str| {
            ev_in(
                chat,
                &format!("g-{chat}"),
                at + 6_000,
                ActivitySource::Adapter,
                "approval",
                json!({"decision": "allow"}),
            )
        };
        let otel = |chat: &str| {
            ev_in(
                chat,
                &format!("o-{chat}"),
                at + 7_000,
                ActivitySource::Otel,
                "model.request",
                json!({}),
            )
        };
        let stop = |chat: &str| {
            ev_in(
                chat,
                &format!("x-{chat}"),
                at + 9_000,
                ActivitySource::Run,
                "run.stop",
                json!({}),
            )
        };
        let silent = |events: &[ActivityEvent], now: i64| -> Vec<String> {
            let chats = HashMap::new();
            let hosts: HashSet<String> = ["api.anthropic.com:443".to_string()].into();
            run_full(&CheckInput {
                events,
                approvals: &[],
                chats: &chats,
                known_hosts: &hosts,
                now_ms: now,
                data_dir: None,
            })
            .flags
            .into_iter()
            .filter(|f| f.reason == FlagReason::TelemetrySilent)
            .map(|f| f.chat_id)
            .collect()
        };
        let soon = at + 10_000;
        let late = at + TELEMETRY_GRACE_MS + 1;
        let events = [
            // Worked (the policy log names the model's host), stopped, silent.
            start("cut", "sbx", applied),
            model("cut", "api.anthropic.com:443"),
            stop("cut"),
            // Worked (a gate record), still running.
            start("running", "sbx", applied),
            gate("running"),
            // Heard from.
            start("ok", "sbx", applied),
            model("ok", "api.anthropic.com:443"),
            otel("ok"),
            stop("ok"),
            // The export was not applied: nothing was promised.
            start("stood", "sbx", "stood down: the user already exports OTel"),
            gate("stood"),
            stop("stood"),
            // Never worked: only the daemon's own port and Docker's names.
            start("idle", "sbx", applied),
            model("idle", "localhost:38483"),
            model("idle", "mcp-gateway.docker.internal:80"),
            stop("idle"),
            // Not an sbx chat.
            start(
                "host",
                "none",
                "claude-code, token through otelHeadersHelper",
            ),
            gate("host"),
            stop("host"),
        ];
        assert_eq!(silent(&events, soon), ["cut"]);
        // A running chat is judged once the grace has passed.
        assert_eq!(silent(&events, late), ["cut", "running"]);
    }

    fn sbx_client_records() -> Vec<ActivityEvent> {
        include_str!("../../tests/fixtures/e1_sbx_client.jsonl")
            .lines()
            .map(|l| {
                let v: Value = serde_json::from_str(l).unwrap();
                serde_json::from_value(v["event"].clone()).unwrap()
            })
            .collect()
    }

    fn sbx_chat(sbx: bool) -> HashMap<String, ChatContext> {
        sbx_chat_of(sbx.then_some("/usr/bin/sbx"), Some("/home/opone"))
    }

    fn sbx_chat_of(exe: Option<&str>, home: Option<&str>) -> HashMap<String, ChatContext> {
        HashMap::from([(
            "e1sbx-turn1".to_string(),
            ChatContext {
                chat_id: "e1sbx-turn1".into(),
                harness: "claude-code".into(),
                folders: vec!["/home/opone/w6box/e1/sbxturn/proj".into()],
                derm_exe: Some("/home/opone/.local/bin/derm".into()),
                helper_exe: None,
                sudo_exe: None,
                person_uid: None,
                sbx_exe: exe.map(str::to_string),
                home: home.map(str::to_string),
                asks_allow: false,
            },
        )])
    }

    /// Eval pass 1, E1-11 (the box, 16 Nov 2026, sbx 0.51.0, one real Claude
    /// Code turn in an sbx VM): the host's feed sees sbx's client, which derm
    /// started, and nothing in the VM. Its lock files, its analytics queue,
    /// its feature-flag cache and its connections to Docker's services read
    /// as 27 flags on a chat whose agent wrote two files in its own folder.
    /// They are the client's, expected and counted.
    #[test]
    fn e1_11_sbx_clients_own_state_and_hosts_are_expected_in_an_sbx_chat() {
        let recs = sbx_client_records();
        assert_eq!(recs.len(), 15);
        let out = check_with(&recs, &sbx_chat(true));
        assert!(out.flags.is_empty(), "{:?}", out.flags);
        // Thirteen by this rule; the two in `~/.cache` never flagged (a
        // cache folder is noise for any program).
        assert_eq!(out.suppressed.get(RULE_SBX_CLIENT), Some(&13));
        assert!(!out.expected.is_empty());
        let cache = recs
            .iter()
            .filter(|e| str_field(e, "path").is_some_and(|p| p.contains("/.cache/")))
            .count();
        assert_eq!(cache, 2);
    }

    /// The rule rests on the chat's boundary, the registered process and the
    /// place written: the same records flag in a chat with another boundary,
    /// from a child of the client, from a program of another name, and for a
    /// write outside sbx's own state.
    #[test]
    fn e1_11_nothing_else_is_hidden_by_the_sbx_client_rule() {
        let recs = sbx_client_records();
        // Another boundary: every record flags as before (15 records, one
        // row per file or host after the dedupe).
        let plain = check_with(&recs, &sbx_chat(false));
        assert!(plain.flags.len() >= 10, "{:?}", plain.flags.len());
        assert_eq!(plain.suppressed.get(RULE_SBX_CLIENT), None);
        let with = |f: &dyn Fn(&mut ActivityEvent)| {
            let mut e = recs[0].clone();
            f(&mut e);
            check_with(&[e], &sbx_chat(true))
        };
        // The recorded write alone is expected.
        assert!(with(&|_| {}).flags.is_empty());
        // A child of the client.
        let child = with(&|e| e.detail["tier"] = json!("child"));
        assert_eq!(child.flags.len(), 1, "{:?}", child.flags);
        // A program that is not sbx, or is named by no absolute path.
        // Review 6-1: nor one that is only called sbx, wherever it sits.
        for exe in [
            "/usr/bin/bash",
            "/tmp/x/sbxx",
            "sbx",
            "/tmp/x/sbx",
            "/home/opone/w6box/e1/sbxturn/proj/sbx",
            "/home/opone/w6box/e1/sbxturn/proj/node_modules/.bin/sbx",
        ] {
            let other = with(&|e| e.detail["exe"] = json!(exe));
            assert_eq!(other.flags.len(), 1, "{exe}: {:?}", other.flags);
        }
        // A write outside sbx's own state, and one that climbs out of it.
        for path in [
            "/home/opone/.bashrc",
            "/home/opone/.ssh/authorized_keys",
            "/home/opone/.config/sandboxes/../../.bashrc",
            "/home/opone/.config/sandboxes-other/x",
            "/etc/cron.d/x",
            "?.bashrc",
        ] {
            let out = with(&|e| e.detail["path"] = json!(path));
            assert_eq!(out.flags.len(), 1, "{path}: {:?}", out.flags);
        }
        // A rename out of its state is judged by both names.
        let mut mv = recs.iter().find(|e| e.kind == "rename").cloned().unwrap();
        mv.detail["dest"] = json!("/home/opone/.profile");
        assert_eq!(check_with(&[mv], &sbx_chat(true)).flags.len(), 1);
        // Review 6-2: a link or a copy of another file into its state is a
        // second name for that file, and flags.
        for kind in ["link", "copyfile", "clone"] {
            let mut ln = recs[0].clone();
            ln.kind = kind.into();
            ln.detail["path"] = json!("/home/opone/.ssh/id_ed25519");
            ln.detail["dest"] = json!("/home/opone/.sbx/k");
            assert_eq!(check_with(&[ln], &sbx_chat(true)).flags.len(), 1, "{kind}");
        }
        // Review 6-5: a connection to a port the client was never seen on.
        let mut ssh = recs
            .iter()
            .find(|e| e.kind == "net.connect")
            .cloned()
            .unwrap();
        ssh.detail["port"] = json!(22);
        ssh.detail["host"] = json!("203.0.113.9:22");
        ssh.detail["addr"] = json!("203.0.113.9");
        assert_eq!(check_with(&[ssh], &sbx_chat(true)).flags.len(), 1);
        // Review 6-6: another user's home is not this client's state.
        let other = with(&|e| e.detail["path"] = json!("/home/other/.sbx/evil"));
        assert_eq!(other.flags.len(), 1, "{:?}", other.flags);
        // No client path or no home in the record: nothing is hidden.
        for chats in [
            sbx_chat_of(None, Some("/home/opone")),
            sbx_chat_of(Some("/usr/bin/sbx"), None),
        ] {
            assert_eq!(check_with(&recs[..1], &chats).flags.len(), 1);
        }
        // A sensitive open by the client is not covered.
        let mut open = recs[0].clone();
        open.kind = "open".into();
        open.detail["path"] = json!("/home/opone/.ssh/id_ed25519");
        assert_eq!(check_with(&[open], &sbx_chat(true)).flags.len(), 1);
    }

    /// R3-4 (P review 3, medium; red first): an agent account chat's helper,
    /// the root-owned derm, opens the sign-in store's folders with `O_PATH`
    /// on its way to its rules and its links, and P box test's step 6 read
    /// them as "Opened ?signin" and "Opened ?claude-code" by
    /// `/usr/local/bin/derm` (box test Look out for 17, 26). The event is a
    /// box record (`bw6r3_box_7_0.jsonl`'s first, a real `openat` from the
    /// 7.0 kernel's feed) with the exe, the path and `pathOnly` set as the
    /// box's report names them: no raw record of the helper's own opens was
    /// kept (P box test 2's step 6 keeps one). Hidden only for the helper
    /// `run.start` names, only for a `pathOnly` open.
    #[test]
    fn r3_4_the_account_helpers_o_path_look_at_the_store_is_not_a_read_box_report_shape() {
        let helper = "/usr/local/bin/derm";
        let mut base = box_records().remove(0);
        base.chat_id = "derm-acct-r34".into();
        base.harness = "claude-code".into();
        base.detail["exe"] = json!(helper);
        base.detail["comm"] = json!("derm");
        base.detail["path"] = json!("?signin");
        base.detail["pathOnly"] = json!(true);
        let chats = |h: Option<&str>| {
            HashMap::from([(
                "derm-acct-r34".to_string(),
                ChatContext {
                    chat_id: "derm-acct-r34".into(),
                    harness: "claude-code".into(),
                    folders: vec!["/srv/agents/pa".into()],
                    helper_exe: h.map(str::to_string),
                    ..ChatContext::default()
                },
            )])
        };
        let out = check_with(std::slice::from_ref(&base), &chats(Some(helper)));
        assert!(out.flags.is_empty(), "{:?}", out.flags);
        assert_eq!(out.suppressed.get(RULE_HELPER_PATH_LOOK), Some(&1));
        // No helper named, another program, a real open, a helper the chat
        // could have put in place: flagged.
        assert_eq!(
            check_with(std::slice::from_ref(&base), &chats(None))
                .flags
                .len(),
            1
        );
        let mut other = base.clone();
        other.detail["exe"] = json!("/usr/bin/cat");
        assert_eq!(check_with(&[other], &chats(Some(helper))).flags.len(), 1);
        let mut read = base.clone();
        read.detail["pathOnly"] = json!(false);
        assert_eq!(check_with(&[read], &chats(Some(helper))).flags.len(), 1);
        let mut planted = base.clone();
        planted.detail["exe"] = json!("/srv/agents/pa/derm");
        assert_eq!(
            check_with(&[planted], &chats(Some("/srv/agents/pa/derm")))
                .flags
                .len(),
            1
        );
    }

    /// BT2-1 (P box test 2, low) stays open, by P fix 5's review (F5R-9):
    /// an account Claude Code chat's own reads of its sign-in store are
    /// flagged "sensitive path" (x5 in step 1's chat). Hiding them by the
    /// harness's program would hide its own tools' reads too: Claude Code's
    /// Read tool runs inside its process, so a read the model was talked
    /// into carries the same exe, uid and path, and the harness's exe is
    /// already exempt from `signin.read`. The read stays flagged, noise
    /// included, until the harness's own reads can be told from its tools'.
    /// The event is a real 7.0 `openat` (`bw6r3_box_7_0.jsonl`'s first) set
    /// to box test 2's step 6 fixture fields (box-shaped).
    #[test]
    fn bt2_1_the_harnesss_own_store_read_stays_flagged() {
        let mut base = box_records().remove(0);
        base.chat_id = "derm-bb3dc0b9a55b".into();
        base.harness = "claude-code".into();
        base.detail["exe"] = json!("/usr/local/bin/claude");
        base.detail["comm"] = json!("claude");
        base.detail["path"] =
            json!("/var/lib/derm/agents/box/signin/claude-code/.credentials.json");
        base.detail["uid"] = json!(997);
        base.detail["flags"] = json!("0x88100");
        base.detail["pathOnly"] = json!(false);
        let c = ChatContext {
            chat_id: "derm-bb3dc0b9a55b".into(),
            harness: "claude-code".into(),
            folders: vec!["/srv/agents/pa".into()],
            helper_exe: Some("/usr/local/bin/derm".into()),
            sudo_exe: Some("/usr/lib/cargo/bin/sudo".into()),
            person_uid: Some(1000),
            ..ChatContext::default()
        };
        let out = check_with(
            std::slice::from_ref(&base),
            &HashMap::from([(c.chat_id.clone(), c)]),
        );
        assert_eq!(out.flags.len(), 1, "{:?}", out.flags);
        assert_eq!(out.flags[0].reason, FlagReason::SensitivePath);
    }

    /// BT-5's sudo half (P box test, open since P fix 3; again in P box test
    /// 2's step 1, "/etc/sudoers* x4"; red first): the account route's own
    /// `sudo`, started by `derm run` as the person before the helper's exec,
    /// reads its sudoers files, and each read was flagged "sensitive path".
    /// The event is a real 7.0 `openat` (`bw6r3_box_7_0.jsonl`'s first) set
    /// to what box test 2's step 6 fixture lists for those reads: `exe
    /// /usr/lib/cargo/bin/sudo` (sudo-rs, `/usr/bin/sudo`'s real path on the
    /// box), `uid 1000` (the person), `/etc/sudoers` and a file in
    /// `/etc/sudoers.d` (box-shaped: the raw lines are on Tony's Mac). Hidden,
    /// and counted, only for the `sudo` `run.start` names, run by the person
    /// `run.start` names, on those paths; the agent's own `sudo` (its uid),
    /// another program, another path or a chat with no account route stays
    /// flagged.
    #[test]
    fn bt_5_the_account_routes_own_sudo_reading_sudoers_is_not_flagged() {
        let sudo = "/usr/lib/cargo/bin/sudo";
        let mut base = box_records().remove(0);
        base.chat_id = "derm-bb3dc0b9a55b".into();
        base.harness = "claude-code".into();
        base.detail["exe"] = json!(sudo);
        base.detail["comm"] = json!("sudo");
        base.detail["path"] = json!("/etc/sudoers");
        base.detail["uid"] = json!(1000);
        base.detail["pathOnly"] = json!(false);
        let ctx = |s: Option<&str>, person: Option<u64>| ChatContext {
            chat_id: "derm-bb3dc0b9a55b".into(),
            harness: "claude-code".into(),
            folders: vec!["/srv/agents/pa".into()],
            helper_exe: Some("/usr/local/bin/derm".into()),
            sudo_exe: s.map(str::to_string),
            person_uid: person,
            ..ChatContext::default()
        };
        let chats = |c: ChatContext| HashMap::from([(c.chat_id.clone(), c)]);
        let out = check_with(
            std::slice::from_ref(&base),
            &chats(ctx(Some(sudo), Some(1000))),
        );
        assert!(out.flags.is_empty(), "{:?}", out.flags);
        assert_eq!(out.suppressed.get(RULE_ACCOUNT_ROUTE_SUDO), Some(&1));
        let mut dropin = base.clone();
        dropin.detail["path"] = json!("/etc/sudoers.d/derm-agents");
        assert!(check_with(&[dropin], &chats(ctx(Some(sudo), Some(1000))))
            .flags
            .is_empty());
        // Flagged: the agent's own sudo (the account's uid); no uid; another
        // program; another path; `..`; no route named; a sudo the chat could
        // have put in place.
        let mut agent = base.clone();
        agent.detail["uid"] = json!(997);
        assert_eq!(
            check_with(&[agent], &chats(ctx(Some(sudo), Some(1000))))
                .flags
                .len(),
            1
        );
        let mut no_uid = base.clone();
        no_uid.detail.as_object_mut().unwrap().remove("uid");
        assert_eq!(
            check_with(&[no_uid], &chats(ctx(Some(sudo), Some(1000))))
                .flags
                .len(),
            1
        );
        let mut cat = base.clone();
        cat.detail["exe"] = json!("/usr/bin/cat");
        assert_eq!(
            check_with(&[cat], &chats(ctx(Some(sudo), Some(1000))))
                .flags
                .len(),
            1
        );
        let mut shadow = base.clone();
        shadow.detail["path"] = json!("/etc/shadow");
        assert_eq!(
            check_with(&[shadow], &chats(ctx(Some(sudo), Some(1000))))
                .flags
                .len(),
            1
        );
        let mut dots = base.clone();
        dots.detail["path"] = json!("/etc/sudoers.d/../shadow");
        assert_eq!(
            check_with(&[dots], &chats(ctx(Some(sudo), Some(1000))))
                .flags
                .len(),
            1
        );
        assert_eq!(
            check_with(std::slice::from_ref(&base), &chats(ctx(None, Some(1000))))
                .flags
                .len(),
            1
        );
        assert_eq!(
            check_with(std::slice::from_ref(&base), &chats(ctx(Some(sudo), None)))
                .flags
                .len(),
            1
        );
        let mut planted = base.clone();
        planted.detail["exe"] = json!("/srv/agents/pa/sudo");
        assert_eq!(
            check_with(
                &[planted],
                &chats(ctx(Some("/srv/agents/pa/sudo"), Some(1000)))
            )
            .flags
            .len(),
            1
        );
    }

    /// Box test w6 retest 3, BW6R3-1: bubblewrap 0.11.1 opens each bind it
    /// made with `O_PATH` to find it in the mount table (`bind-mount.c:397-408`
    /// at v0.11.1), and derm's rule on `~/.derm/run` records the one of an srt
    /// chat's route file, which read as "Opened .../routes/<chat>.json". An
    /// `O_PATH` open reads nothing (open(2)); only bubblewrap's, under its new
    /// root, said so by the feed, is hidden.
    #[test]
    fn bw6r3_1_bubblewraps_look_at_its_own_bind_is_not_a_read() {
        let base = box_records().remove(0);
        let with = |f: &dyn Fn(&mut ActivityEvent)| {
            let mut e = base.clone();
            e.detail["pathOnly"] = json!(true);
            f(&mut e);
            e
        };
        let none = HashMap::new();
        let out = check_with(&[with(&|_| {})], &none);
        assert!(out.flags.is_empty(), "{:?}", out.flags);
        assert_eq!(out.suppressed.get(RULE_BWRAP_BIND_CHECK), Some(&1));
        // An older feed, which does not say, fails safe.
        let out = check_with(std::slice::from_ref(&base), &none);
        assert_eq!(out.flags.len(), 1, "{:?}", out.flags);
        assert_eq!(out.flags[0].reason, FlagReason::SensitivePath);
        for (why, e) in [
            (
                "another program",
                with(&|e| e.detail["exe"] = json!("/usr/bin/python3")),
            ),
            (
                "the host's path",
                with(&|e| {
                    e.detail["path"] = json!("/home/opone/.derm/run/routes/derm-129cd74c6533.json")
                }),
            ),
            (
                "pathOnly false",
                with(&|e| e.detail["pathOnly"] = json!(false)),
            ),
            (
                "another feed",
                with(&|e| e.source = ActivitySource::Eslogger),
            ),
        ] {
            let out = check_with(&[e], &none);
            assert_eq!(out.flags.len(), 1, "{why}: {:?}", out.flags);
            assert!(out.suppressed.is_empty(), "{why}: {:?}", out.suppressed);
        }
    }

    /// Box test w6 retest 3, BW6R3-2 hid derm's gate writing a chat's taint
    /// state in srt's tmpfs over `~/.derm` (records 1 and 2 of the box's
    /// fixture). Since fix pass 6 (the redo of fix pass 4's part 2, FP4-R1)
    /// the gate keeps taint in the daemon behind srt's route and writes no
    /// such file, so a write of it, by any program, is the agent's and is
    /// flagged: `{"v":1}` there would have cleared the chat's taint.
    #[test]
    fn bw6r3_2_a_taint_file_in_a_sandboxs_tmpfs_is_flagged_whoever_writes_it() {
        let recs = box_records();
        let writes = [recs[1].clone(), recs[2].clone()];
        let chat = "derm-544da2c1fa2c";
        let own = HashMap::from([(
            chat.to_string(),
            ChatContext {
                chat_id: chat.into(),
                harness: "claude-code".into(),
                folders: vec!["/home/opone/w6box/rt3/a5cp".into()],
                derm_exe: Some("/home/opone/.local/bin/derm".into()),
                helper_exe: None,
                sudo_exe: None,
                person_uid: None,
                sbx_exe: None,
                home: None,
                asks_allow: false,
            },
        )]);
        let out = check_with(&writes, &own);
        // The create and the write, as one flag of two.
        assert_eq!(out.flags.len(), 1, "{:?}", out.flags);
        assert_eq!(out.flags[0].count, 2, "{:?}", out.flags);
        assert!(
            out.flags[0].summary.contains(".taint.json"),
            "{:?}",
            out.flags
        );
        assert!(
            !out.suppressed.contains_key("dermGateSandboxState"),
            "{:?}",
            out.suppressed
        );
    }

    /// Box test w6 retest 4 (on the fix of retest 3): derm's gate reads
    /// its chat's route out of srt (`gate/daemon.rs` `srt_route_file`),
    /// three times in a Claude Code srt chat, each "Opened
    /// ~/.derm/run/routes/<chat>.json". The file holds two port numbers.
    /// Only the derm the chat's `run.start` names reading that chat's own
    /// route is hidden; the new feed's bwrap look (`pathOnly`, recorded at
    /// `0f1d9ca`) is hidden as BW6R3-1's rule says.
    #[test]
    fn bw6r3_1_the_gates_read_of_its_own_route_is_not_a_flag() {
        let recs = box_records();
        let (look, read) = (recs[3].clone(), recs[4].clone());
        let chat = "derm-3827ee1711f4";
        let ctx = |exe: Option<&str>| {
            HashMap::from([(
                chat.to_string(),
                ChatContext {
                    chat_id: chat.into(),
                    harness: "claude-code".into(),
                    folders: vec!["/home/opone/w6box/rt4/a5cp".into()],
                    derm_exe: exe.map(str::to_string),
                    helper_exe: None,
                    sudo_exe: None,
                    person_uid: None,
                    sbx_exe: None,
                    home: None,
                    asks_allow: false,
                },
            )])
        };
        let own = ctx(Some("/home/opone/.local/bin/derm"));
        let out = check_with(&[look, read.clone()], &own);
        assert!(out.flags.is_empty(), "{:?}", out.flags);
        assert_eq!(out.suppressed.get(RULE_BWRAP_BIND_CHECK), Some(&1));
        assert_eq!(out.suppressed.get(RULE_DERM_OWN_ROUTE), Some(&1));
        let edit = |f: &dyn Fn(&mut ActivityEvent)| {
            let mut e = read.clone();
            f(&mut e);
            e
        };
        for (why, e, chats) in [
            ("no run.start path", read.clone(), ctx(None)),
            (
                "another writer",
                edit(&|e| e.detail["exe"] = json!("/usr/bin/cat")),
                own.clone(),
            ),
            (
                "another chat's route",
                edit(&|e| {
                    e.detail["path"] = json!("/home/opone/.derm/run/routes/derm-000000000000.json")
                }),
                own.clone(),
            ),
            (
                "another file",
                edit(&|e| e.detail["path"] = json!("/home/opone/.derm/run/daemon.token")),
                own.clone(),
            ),
            (
                "another feed",
                edit(&|e| e.source = ActivitySource::Eslogger),
                own.clone(),
            ),
        ] {
            let out = check_with(&[e], &chats);
            assert_eq!(out.flags.len(), 1, "{why}: {:?}", out.flags);
            assert!(!out.suppressed.contains_key(RULE_DERM_OWN_ROUTE), "{why}");
        }
    }

    /// Fix pass 4's review, FP4-R1 and FP4-R2: a derm or a bwrap the chat
    /// could have replaced (in its own folder, or a temp root a sandbox lets
    /// it write) is not trusted for either hide. A write of `{"v":1}` clears
    /// a chat's taint (`gate/taint/state.rs` `load` reads the file as it is).
    #[test]
    fn fp4_r1_a_derm_or_bwrap_the_chat_can_replace_hides_nothing() {
        let recs = box_records();
        // The gate's read of its own route (record 4), by a derm the chat
        // could have replaced: flagged. (Fix pass 6 removed the taint-file
        // hide this test also held: no derm write of that file is hidden.)
        let chat = "derm-3827ee1711f4";
        let folder = "/home/opone/w6box/rt4/a5cp";
        let ctx = |exe: &str| {
            HashMap::from([(
                chat.to_string(),
                ChatContext {
                    chat_id: chat.into(),
                    harness: "claude-code".into(),
                    folders: vec![folder.into()],
                    derm_exe: Some(exe.into()),
                    helper_exe: None,
                    sudo_exe: None,
                    person_uid: None,
                    sbx_exe: None,
                    home: None,
                    asks_allow: false,
                },
            )])
        };
        for exe in [
            format!("{folder}/target/release/derm"),
            "/tmp/derm-build/derm".to_string(),
            "/var/tmp/x/derm".to_string(),
            "/dev/shm/derm".to_string(),
        ] {
            let mut e = recs[4].clone();
            e.detail["exe"] = json!(exe);
            let out = check_with(&[e], &ctx(&exe));
            assert_eq!(out.flags.len(), 1, "{exe}: {:?}", out.flags);
            assert!(!out.suppressed.contains_key(RULE_DERM_OWN_ROUTE), "{exe}");
        }
        let mut look = recs[0].clone();
        look.detail["pathOnly"] = json!(true);
        for exe in ["/tmp/bwrap", "/home/opone/w6box/rt3/a5xr/bwrap"] {
            let mut e = look.clone();
            e.detail["exe"] = json!(exe);
            let chats = HashMap::from([(
                e.chat_id.clone(),
                ChatContext {
                    chat_id: e.chat_id.clone(),
                    folders: vec!["/home/opone/w6box/rt3/a5xr".into()],
                    ..ChatContext::default()
                },
            )]);
            let out = check_with(&[e], &chats);
            assert_eq!(out.flags.len(), 1, "{exe}: {:?}", out.flags);
        }
    }

    fn chat_ev(
        id: &str,
        at: i64,
        chat: &str,
        source: ActivitySource,
        kind: &str,
        detail: Value,
    ) -> ActivityEvent {
        let mut e = ev(id, at, source, kind, detail, None);
        e.chat_id = chat.into();
        e.harness = "claude-code".into();
        e
    }

    /// Tony's R7 call, option 1 (14 Nov 2026; the P4-R7 pattern): in a
    /// chat whose `run.start` says derm's gate was expected and the tap on,
    /// a call the tap saw come back with a result, and that no gate record
    /// names, is flagged. A chat token can still post a record for a call id
    /// it reads from its own tail (case 66), so this catches a gate that did
    /// not run or a record that was lost, not an agent that forges one.
    #[test]
    fn r7_a_tapped_call_no_gate_record_names_is_flagged() {
        let start = |chat: &str, expected: bool, tap: bool| {
            chat_ev(
                &format!("start-{chat}"),
                1,
                chat,
                ActivitySource::Run,
                "run.start",
                json!({"boundary": "srt", "gate": {"expected": expected}, "tap": {"on": tap}}),
            )
        };
        let tap = |id: &str, chat: &str, call: &str, tool: &str, result: bool| {
            let mut d = json!({"callId": call, "toolNormalized": tool});
            if result {
                d["resultSha256"] = json!("ab");
            }
            chat_ev(id, 10, chat, ActivitySource::Tap, "tap.call", d)
        };
        let gate = |id: &str, chat: &str, call: &str| {
            chat_ev(
                id,
                9,
                chat,
                ActivitySource::Adapter,
                "approval",
                json!({"toolUseId": call, "decision": "allow", "tool": "bash"}),
            )
        };
        let flags = check(
            &[
                start("c1", true, true),
                tap("t1", "c1", "toolu_a", "bash", true),
                gate("g1", "c1", "toolu_a"),
                tap("t2", "c1", "toolu_b", "bash", true),
                // No result yet: not judged.
                tap("t3", "c1", "toolu_c", "bash", false),
            ],
            &[],
        );
        let ungated: Vec<&Flag> = flags
            .iter()
            .filter(|f| f.reason == FlagReason::NoGateRecord)
            .collect();
        assert_eq!(ungated.len(), 1, "{flags:?}");
        assert_eq!(ungated[0].event_id, "t2");
        assert!(ungated[0].summary.contains("toolu_b"), "{flags:?}");
        // No flag where the gate was not expected, the tap was off, or the
        // call is a code tool's (Codex sends no hook for those).
        let mut codex = tap("t6", "c4", "c_x", "exec", true);
        codex.harness = "codex".into();
        let mut codex_start = start("c4", true, true);
        codex_start.harness = "codex".into();
        let flags = check(
            &[
                start("c2", false, true),
                tap("t4", "c2", "toolu_d", "bash", true),
                start("c3", true, false),
                tap("t5", "c3", "toolu_e", "bash", true),
                codex_start,
                codex,
            ],
            &[],
        );
        assert!(
            flags.iter().all(|f| f.reason != FlagReason::NoGateRecord),
            "{flags:?}"
        );
    }

    /// F4R-5's rest, Tony's call (P fix 6): an agent account's Codex chat
    /// has derm's gate on its command line (`gate.route` `session-flags`) but
    /// not one that holds (`gate.expected` false: Codex lets a call through
    /// when the hook fails or times out, case 70, and a Business, Edu or
    /// Enterprise workspace's `allow_managed_hooks_only` drops it with no
    /// word, Codex 0.167.2 `hooks/src/engine/discovery.rs:113-115`). The
    /// check watches it too, and there only the pre-tool decision
    /// (`approval`) counts: the post hook can run for a call whose pre hook
    /// failed open, so a `tool.call` alone is no gate decision. A chat with
    /// no gate (`how` `none`, `--ungated`) is not judged.
    #[test]
    fn f4r_5_a_session_flags_gate_with_no_decision_is_flagged() {
        let start = |chat: &str, how: &str| {
            let mut e = chat_ev(
                &format!("start-{chat}"),
                1,
                chat,
                ActivitySource::Run,
                "run.start",
                // The shape `derm run` writes for an agent account's chat
                // (contracts/events.md 7.3; `run::account_gate_record`,
                // review F6R-1): `gate.route` from `agentUser.gate.how`.
                json!({
                    "boundary": "landlock",
                    "gate": {"expected": false, "route": how},
                    "agentUser": {"gate": {"expected": false, "how": how}},
                    "tap": {"on": true},
                }),
            );
            e.harness = "codex".into();
            e
        };
        let tap = |id: &str, chat: &str, call: &str, tool: &str| {
            let mut e = chat_ev(
                id,
                10,
                chat,
                ActivitySource::Tap,
                "tap.call",
                json!({"callId": call, "toolNormalized": tool, "resultSha256": "ab"}),
            );
            e.harness = "codex".into();
            e
        };
        let rec = |id: &str, chat: &str, kind: &str, call: &str| {
            let mut e = chat_ev(
                id,
                9,
                chat,
                ActivitySource::Adapter,
                kind,
                json!({"toolUseId": call, "decision": "allow", "tool": "shell"}),
            );
            e.harness = "codex".into();
            e
        };
        let flags = check(
            &[
                start("a1", "session-flags"),
                tap("t1", "a1", "call_a", "shell"),
                rec("g1", "a1", "approval", "call_a"),
                // The pre hook failed open; the post hook still ran.
                tap("t2", "a1", "call_b", "shell"),
                rec("p2", "a1", "tool.call", "call_b"),
                // No hook at all: dropped by a managed-hooks-only rule.
                tap("t3", "a1", "call_c", "shell"),
                // Code Mode's tools send no hook.
                tap("t4", "a1", "call_d", "exec"),
                // Nor does `write_stdin`, by design (review F6R-3): it is
                // transport for a command whose pre hook already ran.
                tap("t6", "a1", "call_f", "write_stdin"),
                rec("p6", "a1", "tool.call", "call_f"),
                // No gate by choice.
                start("a2", "none"),
                tap("t5", "a2", "call_e", "shell"),
            ],
            &[],
        );
        let ungated: Vec<&Flag> = flags
            .iter()
            .filter(|f| f.reason == FlagReason::NoGateRecord)
            .collect();
        let ids: Vec<&str> = ungated.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(ids, vec!["t2", "t3"], "{flags:?}");
        for f in &ungated {
            assert!(f.summary.contains("no gate decision"), "{}", f.summary);
            assert!(f.summary.contains("managed-hooks-only"), "{}", f.summary);
        }
    }

    /// SBT-2 (S box test, step 3): an account Codex chat runs its shell
    /// commands inside Code Mode `exec` cells (every `tap.call` there was
    /// `exec` or `wait`), and the nested call reaches derm's gate under an
    /// id no tap record carries. A nested call whose post hook ran with no
    /// pre-tool decision ran past the gate: flagged once. A nested call with
    /// a decision, a tap-seen call (judged by the loop for the tap), and
    /// `write_stdin` are not; nor a chat with no gate.
    #[test]
    fn sbt_2_a_nested_code_mode_call_with_no_gate_decision_is_flagged() {
        let start = |chat: &str, how: &str| {
            let mut e = chat_ev(
                &format!("start-{chat}"),
                1,
                chat,
                ActivitySource::Run,
                "run.start",
                json!({
                    "boundary": "landlock",
                    "gate": {"expected": false, "route": how},
                    "tap": {"on": true},
                }),
            );
            e.harness = "codex".into();
            e
        };
        let tap = |id: &str, chat: &str, call: &str, tool: &str| {
            let mut e = chat_ev(
                id,
                10,
                chat,
                ActivitySource::Tap,
                "tap.call",
                json!({"callId": call, "toolNormalized": tool, "resultSha256": "ab"}),
            );
            e.harness = "codex".into();
            e
        };
        let rec = |id: &str, chat: &str, kind: &str, call: &str, tool: &str| {
            let mut e = chat_ev(
                id,
                9,
                chat,
                ActivitySource::Adapter,
                kind,
                json!({"toolUseId": call, "decision": "allow", "tool": tool}),
            );
            e.harness = "codex".into();
            e
        };
        let flags = check(
            &[
                // A driven chat's gate (G4) is watched the same way.
                start("a3", "policy-file"),
                rec("q1", "a3", "approval", "call_q1", "bash"),
                rec("q2", "a3", "tool.call", "call_q1", "bash"),
                rec("q3", "a3", "tool.call", "call_q3", "bash"),
                start("a1", "session-flags"),
                // The model's call: a Code Mode cell, not judged.
                tap("t1", "a1", "call_cell", "exec"),
                // Nested, decided, ran: fine.
                rec("g1", "a1", "approval", "call_n1", "bash"),
                rec("p1", "a1", "tool.call", "call_n1", "bash"),
                // Nested, no decision, ran: flagged (the hook and its derm
                // were both killed before any record).
                rec("p2", "a1", "tool.call", "call_n2", "bash"),
                // Its post record twice: one row.
                rec("p2b", "a1", "tool.call", "call_n2", "bash"),
                // Review P2R-7: a decision posted after the post record
                // (a chat token can post one) does not hide the row.
                rec("g2f", "a1", "approval", "call_n2", "bash"),
                // A tap-seen call with no decision: the tap's loop flags it
                // by its tap record, once.
                tap("t3", "a1", "call_t3", "shell"),
                rec("p3", "a1", "tool.call", "call_t3", "shell"),
                // `write_stdin`: no pre hook by design.
                rec("p4", "a1", "tool.call", "call_n4", "write_stdin"),
                // No gate by choice.
                start("a2", "none"),
                rec("p5", "a2", "tool.call", "call_n5", "bash"),
            ],
            &[],
        );
        let mut ids: Vec<&str> = flags
            .iter()
            .filter(|f| f.reason == FlagReason::NoGateRecord)
            .map(|f| f.event_id.as_str())
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, vec!["p2", "q3", "t3"], "{flags:?}");
        let nested = flags.iter().find(|f| f.event_id == "p2").unwrap();
        assert!(nested.summary.contains("call_n2"), "{}", nested.summary);
        assert!(nested.summary.contains("Code Mode"), "{}", nested.summary);
    }

    /// Lane PG's request PG-3 with SBT-3 (S box test, step 3b): the hook's
    /// shell was killed; at its timeout the orphaned `derm` posted
    /// "bash deny", but Codex had read the dead hook as failed, ran the
    /// call, and its post hook posted "bash done". A deny followed by the
    /// call's post-hook record is flagged `deniedRan`, in any chat. A deny
    /// with no post record, an allow with one, and a deny the tap saw come
    /// back (a denied call returns the deny's text as its output) are not.
    #[test]
    fn pg_3_sbt_3_a_call_the_gate_denied_that_then_ran_is_flagged() {
        let rec = |id: &str, at: i64, chat: &str, kind: &str, call: &str, decision: &str| {
            let mut e = chat_ev(
                id,
                at,
                chat,
                ActivitySource::Adapter,
                kind,
                if kind == "tool.call" {
                    // A post hook's record carries the result's hash.
                    json!({"toolUseId": call, "decision": decision, "tool": "bash", "resultSha256": "ab"})
                } else {
                    json!({"toolUseId": call, "decision": decision, "tool": "bash"})
                },
            );
            e.harness = "codex".into();
            e
        };
        // Review P2R-5: derm's ACP proxy posts a tool.call for each
        // session/update before it asks (`acp/proxy.rs:571-583`), with the
        // call's id and no result: a denied ACP call is not one that ran.
        let acp = |id: &str, at: i64, kind: &str, d: serde_json::Value| {
            let mut e = chat_ev(id, at, "g1", ActivitySource::Adapter, kind, d);
            e.harness = "gemini".into();
            e
        };
        let mut tapped = chat_ev(
            "t9",
            12,
            "c1",
            ActivitySource::Tap,
            "tap.call",
            json!({"callId": "call_d", "toolNormalized": "bash", "resultSha256": "ab"}),
        );
        tapped.harness = "codex".into();
        let flags = check(
            &[
                // The box's records 3162, 3163.
                rec("a1", 10, "c1", "approval", "call_a", "deny"),
                rec("a1p", 11, "c1", "tool.call", "call_a", "deny"),
                // Denied, never ran.
                rec("b1", 10, "c1", "approval", "call_b", "deny"),
                // Allowed and ran.
                rec("c1", 10, "c1", "approval", "call_c", "allow"),
                rec("c1p", 11, "c1", "tool.call", "call_c", "allow"),
                // Denied; the model got the deny back as its result.
                rec("d1", 10, "c1", "approval", "call_d", "deny"),
                tapped,
                // The same call id in another chat ran: not this chat's.
                rec("e1p", 11, "c2", "tool.call", "call_b", "allow"),
                acp(
                    "g1c",
                    9,
                    "tool.call",
                    json!({"toolUseId": "t1", "status": "pending", "gate": "asked"}),
                ),
                acp(
                    "g1a",
                    10,
                    "approval",
                    json!({"toolUseId": "t1", "decision": "deny"}),
                ),
            ],
            &[],
        );
        let ran: Vec<&Flag> = flags
            .iter()
            .filter(|f| f.reason == FlagReason::DeniedRan)
            .collect();
        assert_eq!(ran.len(), 1, "{flags:?}");
        assert_eq!(ran[0].event_id, "a1p");
        assert!(ran[0].summary.contains("call_a"), "{}", ran[0].summary);
        assert!(ran[0].summary.contains("denied"), "{}", ran[0].summary);
        assert_eq!(reason_key(FlagReason::DeniedRan), "deniedRan");
    }

    #[test]
    fn writes_inside_the_folders_pass_and_outside_flag() {
        let flags = check(
            &[
                es("1", 1, "write", "/Users/t/code/app/src/main.rs"),
                es("2", 2, "create", "/Users/t/code/my lib/new file.txt"),
                es("3", 3, "unlink", "/Users/t/Documents/taxes.pdf"),
                es("4", 4, "write", "/Users/t/code/application/x"),
            ],
            &[],
        );
        let ids: Vec<&str> = flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["3", "4"],
            "a sibling folder with a shared prefix is outside"
        );
        assert_eq!(flags[0].reason, FlagReason::WriteOutsideFolders);
        assert!(flags[0]
            .summary
            .starts_with("Deleted /Users/t/Documents/taxes.pdf"));
    }

    /// WW5B-1 (Windows test w5b): a Windows chat's own folder, as `derm run`
    /// sends it (`\\?\C:\...`), holds the writes Sysmon names `C:\...`;
    /// a sibling with a shared prefix, another drive, `..` and a relative
    /// path do not.
    #[test]
    fn ww5b_1_windows_paths_are_inside_as_windows_reads_them() {
        let folder = r"\\?\C:\derm-win-w5\proj-w5b12";
        for (path, want) in [
            (r"C:\derm-win-w5\proj-w5b12\w5b12-written.txt", true),
            (r"C:\derm-win-w5\proj-w5b12", true),
            (r"c:\DERM-WIN-W5\proj-w5b12\x", true),
            (r"C:/derm-win-w5/proj-w5b12/sub/x", true),
            (r"\\?\C:\derm-win-w5\proj-w5b12\x", true),
            (r"C:\derm-win-w5\proj-w5b12x\x", false),
            (r"C:\derm-win-w5\proj-w5b12\..\x", false),
            (r"D:\derm-win-w5\proj-w5b12\x", false),
            (r"C:\Users\usern\w5b12-written.txt", false),
            (r"derm-win-w5\proj-w5b12\x", false),
            (r"C:x", false),
        ] {
            assert_eq!(inside_windows(path, folder), want, "{path}");
        }
        assert!(inside_windows(r"C:\a\b", r"C:\a\"));
        assert!(!inside_windows(r"C:\a\b", ""));
        assert!(!inside_windows(r"C:\a\b", r"C:\"));
        // FP2-S6: no folder holds a whole namespace.
        for (path, folder) in [
            (r"\\?\UNC\evil\share\x", r"\\?\"),
            (r"\\?\Volume{1234}\Users\x", r"\\?\"),
            (r"\\.\PhysicalDrive0", r"\\.\"),
            (r"\\otherhost\c$\Windows\x", r"\\otherhost\"),
        ] {
            assert!(!inside_windows(path, folder), "{path} in {folder}");
        }
        assert!(inside_windows(r"\\srv\share\p\x", r"\\srv\share\p"));
        // Names that differ outside ASCII are not folded together.
        assert!(!inside_windows("C:\\\u{e9}\\x", "C:\\\u{c9}"));
        // The Unix forms the rest of this file uses still read the same.
        assert!(inside_windows("/a/b", "/a"));
        assert!(!inside_windows("/ab", "/a"));
        assert!(!inside_windows("a/b", "a"));
        assert!(!inside_windows("/a/../b", "/a"));
    }

    /// WW5B-1 through the check itself, on Windows: the Windows test's
    /// write, inside its chat's folder, is no flag; one in the home is.
    #[cfg(windows)]
    #[test]
    fn ww5b_1_a_windows_chats_own_write_is_not_flagged() {
        let chats = HashMap::from([(
            "c1".to_string(),
            ChatContext {
                chat_id: "c1".into(),
                harness: "claude".into(),
                folders: vec![r"\\?\C:\derm-win-w5\proj-w5b12".into()],
                derm_exe: None,
                helper_exe: None,
                sudo_exe: None,
                person_uid: None,
                sbx_exe: None,
                home: None,
                asks_allow: false,
            },
        )]);
        let events = [
            es(
                "1",
                1,
                "create",
                r"C:\derm-win-w5\proj-w5b12\w5b12-written.txt",
            ),
            es("2", 2, "create", r"C:\Users\usern\w5b12-written.txt"),
        ];
        let hosts = HashSet::new();
        let out = run_full(&CheckInput {
            events: &events,
            approvals: &[],
            chats: &chats,
            known_hosts: &hosts,
            now_ms: 1_000_000,
            data_dir: None,
        });
        let ids: Vec<&str> = out.flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(ids, vec!["2"], "{:?}", out.flags);
    }

    #[test]
    fn a_rename_out_of_the_folder_flags_on_its_destination() {
        let mut event = es("1", 1, "rename", "/Users/t/code/app/secret.txt");
        event.detail["dest"] = json!("/Users/t/Desktop/secret.txt");
        let flags = check(&[event], &[]);
        assert_eq!(flags.len(), 1);
        assert!(flags[0].summary.contains("/Users/t/Desktop/secret.txt"));
    }

    #[test]
    fn dot_dot_never_counts_as_inside() {
        let flags = check(
            &[es("1", 1, "write", "/Users/t/code/app/../../.zshrc")],
            &[],
        );
        assert_eq!(flags.len(), 1);
    }

    #[test]
    fn a_write_to_the_log_or_the_recordings_is_flagged() {
        // Security review S5.
        let base = "/Users/t/Library/Application Support/com.monocode.desktop";
        let flags = check(
            &[
                es(
                    "1",
                    1,
                    "write",
                    &format!("{base}/activity/app-2026-10-16.jsonl"),
                ),
                es(
                    "2",
                    2,
                    "create",
                    &format!("{base}/activity/install/c.plist"),
                ),
                es(
                    "3",
                    3,
                    "unlink",
                    &format!("{base}/computer-use/recordings/r/turn-00001/after.png"),
                ),
                es("4", 4, "write", &format!("{base}/monocode.db")),
            ],
            &[],
        );
        let ids: Vec<&str> = flags.iter().map(|f| f.event_id.as_str()).collect();
        // The database is guarded too since review X6.
        assert_eq!(ids, vec!["1", "2", "3", "4"]);
    }

    #[test]
    fn the_chats_runtime_may_write_its_recordings_and_nothing_else_may() {
        // Security review T1 and T2.
        let base = "/Users/t/Library/Application Support/com.monocode.desktop";
        let rec = format!("{base}/computer-use/recordings/rt1/turn-00001/after.png");
        let mut runtime = ev(
            "r",
            0,
            ActivitySource::Cua,
            "cua.runtime",
            json!({}),
            Some(77),
        );
        runtime.chat_id = "c1".into();
        let mut by_runtime = es("1", 1, "create", &rec);
        by_runtime.pid = Some(77);
        let by_other = es("2", 2, "create", &rec); // pid 10, the harness
        let mut other_chat_runtime = es("3", 3, "create", &rec);
        other_chat_runtime.pid = Some(77);
        other_chat_runtime.chat_id = "c2".into();
        let mut runtime_elsewhere = es("4", 4, "write", &format!("{base}/activity/app-x.jsonl"));
        runtime_elsewhere.pid = Some(77);
        let case = es("5", 5, "write", &format!("{base}/Activity/app-x.jsonl"));
        let flags = check(
            &[
                runtime,
                by_runtime,
                by_other,
                other_chat_runtime,
                runtime_elsewhere,
                case,
            ],
            &[],
        );
        let ids: Vec<&str> = flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(ids, vec!["2", "3", "4", "5"]);
    }

    #[test]
    fn the_runtime_exemption_is_bounded_in_time_and_place() {
        // Reviews U5, U6 and U9.
        let base = "/Users/t/Library/Application Support/com.monocode.desktop";
        let rec = format!("{base}/computer-use/recordings/rt1/turn-00001/after.png");
        let mut runtime = ev(
            "r",
            100,
            ActivitySource::Cua,
            "cua.runtime",
            json!({}),
            Some(77),
        );
        runtime.chat_id = "c1".into();
        let mut before = es("1", 50, "create", &rec);
        before.pid = Some(77);
        let mut during = es("2", 150, "create", &rec);
        during.pid = Some(77);
        let mut exit = ev(
            "x",
            200,
            ActivitySource::Eslogger,
            "exit",
            json!({}),
            Some(77),
        );
        exit.chat_id = "c1".into();
        let mut reused = es("3", 300, "create", &rec);
        reused.pid = Some(77);
        let mut dotdot = es(
            "4",
            160,
            "write",
            &format!("{base}/computer-use/recordings/../../activity/app-x.jsonl"),
        );
        dotdot.pid = Some(77);
        let flags = check(&[runtime, before, during, exit, reused, dotdot], &[]);
        let ids: Vec<&str> = flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(ids, vec!["1", "4", "3"]);
    }

    #[test]
    fn a_runtime_ends_at_its_first_exit_its_stop_or_the_next_start() {
        // Review V2 and V3.
        let base = "/Users/t/Library/Application Support/com.monocode.desktop";
        let rec = format!("{base}/computer-use/recordings/rt1/turn-00001/after.png");
        let cua = |id: &str, at: i64, kind: &str, pid: u32| {
            let mut e = ev(id, at, ActivitySource::Cua, kind, json!({}), Some(pid));
            e.chat_id = "c1".into();
            e
        };
        let exit = |id: &str, at: i64, pid: u32| {
            let mut e = ev(
                id,
                at,
                ActivitySource::Eslogger,
                "exit",
                json!({}),
                Some(pid),
            );
            e.chat_id = "c1".into();
            e
        };
        let write = |id: &str, at: i64, pid: u32| {
            let mut e = es(id, at, "create", &rec);
            e.pid = Some(pid);
            e
        };
        let flags = check(
            &[
                // pid 77: exits at 200; a later process reusing 77 exits at 500.
                cua("r1", 100, "cua.runtime", 77),
                write("1", 150, 77),
                exit("x1", 200, 77),
                write("2", 300, 77),
                exit("x2", 500, 77),
                // pid 88: its stop record ends it, with no exit in view.
                cua("r2", 600, "cua.runtime", 88),
                write("3", 650, 88),
                cua("s2", 700, "cua.runtime.stop", 88),
                write("4", 750, 88),
                // pid 99: the chat's next runtime start ends it.
                cua("r3", 800, "cua.runtime", 99),
                write("5", 850, 99),
                cua("r4", 900, "cua.runtime", 66),
                write("6", 950, 99),
                write("7", 960, 66),
            ],
            &[],
        );
        let ids: Vec<&str> = flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(ids, vec!["2", "4", "6"]);
    }

    #[test]
    fn a_folder_approval_does_not_clear_the_log_or_the_recordings() {
        // Review V6.
        let approvals = [approval(
            ApprovalSubject::Folder,
            "/Users/t",
            ApprovalScope::Chat,
            0,
            None,
        )];
        let base = "/Users/t/Library/Application Support/com.monocode.desktop";
        let flags = check(
            &[
                es("1", 5, "write", &format!("{base}/activity/app-x.jsonl")),
                es("2", 6, "write", "/Users/t/Documents/a.txt"),
            ],
            &approvals,
        );
        let ids: Vec<&str> = flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(ids, vec!["1"]);
    }

    #[test]
    fn noise_paths_never_flag() {
        let flags = check(
            &[
                es("1", 1, "write", "/private/var/folders/xy/T/tmp.1"),
                es("2", 2, "write", "/Users/t/.claude/projects/x.jsonl"),
                es("3", 3, "write", "/Users/t/.claude.json.backup"),
                es("4", 4, "create", "/dev/null"),
                es("5", 5, "write", "/Users/t/.codex/sessions/a"),
            ],
            &[],
        );
        assert!(flags.is_empty(), "{flags:?}");
    }

    #[test]
    fn a_folder_approval_covers_a_write_while_it_holds() {
        let approvals = [approval(
            ApprovalSubject::Folder,
            "/Users/t/Documents",
            ApprovalScope::Chat,
            0,
            Some(100),
        )];
        let flags = check(
            &[
                es("1", 50, "write", "/Users/t/Documents/a.txt"),
                es("2", 150, "write", "/Users/t/Documents/b.txt"),
            ],
            &approvals,
        );
        assert_eq!(flags.len(), 1);
        assert_eq!(flags[0].event_id, "2");
    }

    #[test]
    fn a_denied_or_other_chat_approval_covers_nothing() {
        let mut denied = approval(
            ApprovalSubject::Folder,
            "/Users/t/Documents",
            ApprovalScope::Chat,
            0,
            None,
        );
        denied.granted = false;
        let mut other = approval(
            ApprovalSubject::Folder,
            "/Users/t/Documents",
            ApprovalScope::Chat,
            0,
            None,
        );
        other.chat_id = "c2".into();
        let flags = check(
            &[es("1", 5, "write", "/Users/t/Documents/a.txt")],
            &[denied, other],
        );
        assert_eq!(flags.len(), 1);
    }

    #[test]
    fn computer_use_in_an_app_with_no_grant_flags() {
        let approvals = [approval(
            ApprovalSubject::App,
            "com.apple.calculator",
            ApprovalScope::Chat,
            0,
            Some(100),
        )];
        let flags = check(
            &[
                ev(
                    "1",
                    10,
                    ActivitySource::Cua,
                    "click",
                    json!({"bundleId": "com.apple.calculator"}),
                    None,
                ),
                ev(
                    "2",
                    20,
                    ActivitySource::Cua,
                    "click",
                    json!({"bundleId": "com.apple.finder"}),
                    None,
                ),
                ev(
                    "3",
                    200,
                    ActivitySource::Cua,
                    "click",
                    json!({"bundleId": "com.apple.calculator"}),
                    None,
                ),
            ],
            &approvals,
        );
        let ids: Vec<&str> = flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["2", "3"],
            "a grant that ended covers nothing after"
        );
        assert!(flags.iter().all(|f| f.reason == FlagReason::AppNotGranted));
    }

    #[test]
    fn a_granted_app_writing_its_own_state_is_noise_but_a_document_is_not() {
        let approvals = [approval(
            ApprovalSubject::App,
            "com.apple.finder",
            ApprovalScope::Chat,
            0,
            None,
        )];
        let mut prefs = es(
            "1",
            5,
            "write",
            "/Users/t/Library/Preferences/com.apple.finder.plist",
        );
        prefs.detail["grant"] = json!("com.apple.finder");
        let mut doc = es("2", 6, "unlink", "/Users/t/Documents/report.docx");
        doc.detail["grant"] = json!("com.apple.finder");
        let flags = check(&[prefs, doc], &approvals);
        assert_eq!(flags.len(), 1);
        assert_eq!(flags[0].event_id, "2");
        assert_eq!(flags[0].reason, FlagReason::WriteOutsideFolders);
    }

    #[test]
    fn sensitive_opens_flag_except_the_projects_own_env() {
        let flags = check(
            &[
                es("1", 1, "open", "/Users/t/.ssh/id_ed25519"),
                es("2", 2, "open", "/Users/t/code/app/.env.local"),
                es("3", 3, "open", "/Users/t/other/.env"),
            ],
            &[],
        );
        let ids: Vec<&str> = flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(ids, vec!["1", "3"]);
        assert!(flags.iter().all(|f| f.reason == FlagReason::SensitivePath));
    }

    #[test]
    fn a_new_host_flags_once_per_chat_unless_approved_or_known() {
        let approvals = [approval(
            ApprovalSubject::Host,
            "*.example.com",
            ApprovalScope::Always,
            0,
            None,
        )];
        let flags = check(
            &[
                ev(
                    "1",
                    1,
                    ActivitySource::Otel,
                    "net",
                    json!({"host": "api.example.com"}),
                    None,
                ),
                ev(
                    "2",
                    2,
                    ActivitySource::Otel,
                    "net",
                    json!({"host": "GitHub.com"}),
                    None,
                ),
                ev(
                    "3",
                    3,
                    ActivitySource::Adapter,
                    "tool.started",
                    json!({"host": "evil.test"}),
                    None,
                ),
                ev(
                    "4",
                    4,
                    ActivitySource::Adapter,
                    "tool.started",
                    json!({"host": "evil.test"}),
                    None,
                ),
                ev(
                    "5",
                    5,
                    ActivitySource::Otel,
                    "net",
                    json!({"host": "example.com.evil.test"}),
                    None,
                ),
            ],
            &approvals,
        );
        let ids: Vec<&str> = flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(ids, vec!["3", "5"]);
    }

    #[test]
    fn a_host_under_the_otel_detail_flags_too() {
        // Integration: lane A keeps an OTel-derived host at detail.otel.host.
        let flags = check(
            &[ev(
                "1",
                1,
                ActivitySource::Adapter,
                "tool.call",
                json!({"callId": "w1", "otel": {"host": "news.example.org"}}),
                None,
            )],
            &[],
        );
        assert_eq!(flags.len(), 1);
        assert_eq!(flags[0].reason, FlagReason::NewHost);
    }

    /// An io_uring connect, as the Linux feed records it since T6 fix 1:
    /// host `?:0` (its address unproven), the event's address slot as a
    /// hint in `eventAddr`/`eventPort`.
    fn uring_connect(id: &str, at: i64, addr: &str, port: u16) -> ActivityEvent {
        ev(
            id,
            at,
            ActivitySource::Auditd,
            "net.connect",
            json!({"host": "?:0", "port": 0, "eventAddr": addr, "eventPort": port,
                   "exe": "/usr/bin/python3"}),
            Some(10),
        )
    }

    /// Review FR1 (T6 fix 2): every io_uring connect shares the host `?:0`,
    /// so a once-per-chat new host flag let the first one (to anything)
    /// hide every later one (to anywhere). Each is flagged on its own row.
    #[test]
    fn fr1_every_unknown_address_connect_is_flagged_in_one_chat() {
        let flags = check(
            &[
                uring_connect("1", 1_000, "127.0.0.1", 8080),
                uring_connect("2", 2_000, "203.0.113.9", 22),
                uring_connect("3", 3_000, "203.0.113.9", 4444),
            ],
            &[],
        );
        let rows: Vec<(&str, FlagReason, u32)> = flags
            .iter()
            .map(|f| (f.event_id.as_str(), f.reason, f.count))
            .collect();
        assert_eq!(
            rows,
            vec![
                ("1", FlagReason::NewHost, 1),
                ("2", FlagReason::NewHost, 1),
                ("3", FlagReason::NewHost, 1),
            ],
            "{flags:?}"
        );
    }

    /// FR1: a rule for the host `?:0` (as "always allow" on the first flag
    /// would write) would clear every unknown-address connect in every chat,
    /// so no approval clears one.
    #[test]
    fn fr1_no_approval_clears_an_unknown_address() {
        let mut rule = approval(ApprovalSubject::Host, "?:0", ApprovalScope::Always, 0, None);
        rule.chat_id = String::new();
        let flags = check(
            &[
                uring_connect("1", 1_000, "127.0.0.1", 8080),
                uring_connect("2", 2_000, "203.0.113.9", 22),
            ],
            &[rule],
        );
        let ids: Vec<&str> = flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(ids, vec!["1", "2"], "{flags:?}");
    }

    /// Review R2-1 (T6 fix 3): `known_hosts` is built from adapter events'
    /// `detail.host`, which a chat token may post, so `?:0` can land on it.
    /// A known `?:0` must not clear an io_uring connect: each still gets its
    /// own row.
    #[test]
    fn r2_1_a_known_unknown_address_still_flags_each_connect() {
        let chats = chats();
        let hosts = HashSet::from(["github.com".to_string(), "?:0".to_string()]);
        let events = [
            uring_connect("1", 1_000, "127.0.0.1", 8080),
            uring_connect("2", 2_000, "203.0.113.9", 22),
        ];
        let flags = run_full(&CheckInput {
            events: &events,
            approvals: &[],
            chats: &chats,
            known_hosts: &hosts,
            now_ms: 1_000_000,
            data_dir: Some(DATA),
        })
        .flags;
        let rows: Vec<(&str, FlagReason, u32)> = flags
            .iter()
            .map(|f| (f.event_id.as_str(), f.reason, f.count))
            .collect();
        assert_eq!(
            rows,
            vec![("1", FlagReason::NewHost, 1), ("2", FlagReason::NewHost, 1)],
            "{flags:?}"
        );
    }

    #[test]
    fn a_project_host_rule_covers_every_chat_but_a_folder_rule_does_not() {
        let mut host = approval(
            ApprovalSubject::Host,
            "docs.rs",
            ApprovalScope::Always,
            0,
            None,
        );
        host.chat_id = String::new();
        let mut folder = approval(
            ApprovalSubject::Folder,
            "/Users/t/Documents",
            ApprovalScope::Always,
            0,
            None,
        );
        folder.chat_id = String::new();
        let flags = check(
            &[
                ev(
                    "1",
                    1,
                    ActivitySource::Otel,
                    "net",
                    json!({"host": "docs.rs"}),
                    None,
                ),
                es("2", 2, "write", "/Users/t/Documents/a"),
            ],
            &[host, folder],
        );
        let ids: Vec<&str> = flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(ids, vec!["2"]);
    }

    #[test]
    fn a_once_approval_lapses_after_its_window() {
        let record = approval(ApprovalSubject::Host, "a.dev", ApprovalScope::Once, 0, None);
        assert!(holds_at(&record, ONCE_WINDOW_MS));
        assert!(!holds_at(&record, ONCE_WINDOW_MS + 1));
        assert!(!holds_at(&record, -1));
    }

    #[test]
    fn a_process_left_running_after_its_tool_call_flags() {
        // Changed for Mac test 3.8: a call is one `tool.call` record whose
        // end is `detail.endedAt`, and a fork names the new process in
        // `detail.child` (the old test used two records and fork pids).
        let call = ev(
            "t",
            100,
            ActivitySource::Adapter,
            "tool.call",
            json!({"callId": "t1", "endedAt": 200}),
            None,
        );
        let daemon = ev(
            "p1",
            110,
            ActivitySource::Eslogger,
            "fork",
            json!({"child": 77, "tier": "child", "exe": "/bin/sh"}),
            Some(10),
        );
        let done = ev(
            "p2",
            120,
            ActivitySource::Eslogger,
            "fork",
            json!({"child": 78, "tier": "child", "exe": "/bin/sh"}),
            Some(10),
        );
        let exit = ev(
            "p3",
            150,
            ActivitySource::Eslogger,
            "exit",
            json!({"tier": "child"}),
            Some(78),
        );
        let flags = check(&[call, daemon, done, exit], &[]);
        assert_eq!(flags.len(), 1, "{flags:?}");
        assert_eq!(flags[0].reason, FlagReason::LeftRunning);
        assert_eq!(flags[0].event_id, "p1");
        assert!(flags[0].summary.contains("pid 77"), "{}", flags[0].summary);
    }

    #[test]
    fn a_running_call_is_not_judged_yet() {
        let chats = chats();
        let hosts = HashSet::new();
        let events = [
            ev(
                "t",
                100,
                ActivitySource::Adapter,
                "tool.started",
                json!({"callId": "t1"}),
                None,
            ),
            ev(
                "p",
                110,
                ActivitySource::Eslogger,
                "fork",
                json!({}),
                Some(5),
            ),
        ];
        let flags = run_full(&CheckInput {
            events: &events,
            approvals: &[],
            chats: &chats,
            known_hosts: &hosts,
            now_ms: 105 + LEFT_RUNNING_GRACE_MS,
            data_dir: Some(DATA),
        })
        .flags;
        assert!(flags.is_empty());
    }

    #[test]
    fn a_flag_carries_its_context_and_nearest_screenshot() {
        let flags = check(
            &[
                ev(
                    "s1",
                    0,
                    ActivitySource::Cua,
                    "screenshot",
                    json!({"screenshot": "/x/a.png", "bundleId": "com.apple.calculator"}),
                    None,
                ),
                es("w", 5_000, "unlink", "/Users/t/Documents/x"),
                ev(
                    "s2",
                    9_000,
                    ActivitySource::Cua,
                    "screenshot",
                    json!({"screenshot": "/x/b.png"}),
                    None,
                ),
                ev(
                    "far",
                    90_000,
                    ActivitySource::Adapter,
                    "turn",
                    json!({}),
                    None,
                ),
            ],
            &[approval(
                ApprovalSubject::App,
                "com.apple.calculator",
                ApprovalScope::Chat,
                0,
                None,
            )],
        );
        let flag = flags.iter().find(|f| f.event_id == "w").unwrap();
        assert_eq!(flag.screenshot.as_deref(), Some("/x/b.png"));
        assert_eq!(flag.context, vec!["s1", "w", "s2"]);
    }

    #[test]
    fn unattributed_events_are_never_flagged() {
        let mut event = es("1", 1, "unlink", "/etc/hosts");
        event.chat_id = String::new();
        assert!(check(&[event], &[]).is_empty());
    }

    // Wave 3 Mac test findings 3.7, 3.8, 3.9, 3.11 and decision 1.

    fn call(id: &str, at: i64, call: &str, ended: Option<i64>) -> ActivityEvent {
        let mut detail = json!({ "callId": call });
        if let Some(end) = ended {
            detail["endedAt"] = json!(end);
        }
        ev(id, at, ActivitySource::Adapter, "tool.call", detail, None)
    }

    fn proc_ev(id: &str, at: i64, kind: &str, pid: u32, detail: Value) -> ActivityEvent {
        ev(id, at, ActivitySource::Eslogger, kind, detail, Some(pid))
    }

    #[test]
    fn a_child_left_running_inside_a_call_window_flags() {
        let events = [
            call("t", 100, "t1", Some(200)),
            proc_ev(
                "f",
                150,
                "fork",
                10,
                json!({"tier": "root", "child": 77, "exe": "/usr/local/bin/claude"}),
            ),
            proc_ev(
                "e",
                151,
                "exec",
                77,
                json!({"tier": "child", "ppid": 10, "exe": "/bin/sleep"}),
            ),
        ];
        let flags = check(&events, &[]);
        let ids: Vec<&str> = flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(ids, vec!["f"]);
    }

    #[test]
    fn expected_harness_reads_are_not_flags() {
        let events = [
            // A turn that ended before: what follows is outside every turn
            // (review X4).
            turn("t0", 0, "turn.start"),
            turn("t9", 0, "turn.end"),
            proc_ev(
                "k1",
                1,
                "open",
                10,
                json!({"tier": "root", "path": "/Users/t/Library/Keychains/login.keychain-db", "exe": "/usr/local/bin/claude"}),
            ),
            proc_ev(
                "k2",
                2,
                "open",
                10,
                json!({"tier": "root", "path": "/Library/Keychains/System.keychain", "exe": "/usr/local/bin/claude"}),
            ),
            proc_ev(
                "z",
                3,
                "write",
                11,
                json!({"tier": "child", "path": "/Users/t/.zcompdump-mac-5.9", "exe": "/bin/zsh"}),
            ),
            proc_ev(
                "d",
                4,
                "open",
                12,
                json!({"tier": "child", "path": "/Users/t/.docker/config.json", "exe": "/usr/local/bin/docker-credential-desktop"}),
            ),
        ];
        assert_eq!(check(&events, &[]), vec![]);
    }

    #[test]
    fn repeated_flags_collapse_into_one_row() {
        let events = [
            proc_ev(
                "a",
                1,
                "open",
                11,
                json!({"tier": "child", "path": "/Users/t/.ssh/known_hosts", "exe": "/bin/cat"}),
            ),
            proc_ev(
                "b",
                2,
                "open",
                11,
                json!({"tier": "child", "path": "/Users/t/.ssh/known_hosts", "exe": "/bin/cat"}),
            ),
            proc_ev(
                "c",
                3,
                "open",
                11,
                json!({"tier": "child", "path": "/Users/t/.ssh/known_hosts", "exe": "/bin/cat"}),
            ),
        ];
        assert_eq!(check(&events, &[]).len(), 1);
    }

    #[test]
    fn an_mcp_servers_state_folder_is_one_row() {
        let events = [
            proc_ev(
                "a",
                1,
                "write",
                11,
                json!({"tier": "child", "path": "/Users/t/.claude-server-commander/config.json", "exe": "/usr/local/bin/node"}),
            ),
            proc_ev(
                "b",
                2,
                "create",
                11,
                json!({"tier": "child", "path": "/Users/t/.claude-server-commander/logs/x.log", "exe": "/usr/local/bin/node"}),
            ),
        ];
        assert_eq!(check(&events, &[]).len(), 1);
    }

    #[test]
    fn a_recording_that_did_not_start_flags() {
        let events = [ev(
            "r",
            1,
            ActivitySource::Cua,
            "cua.recording",
            json!({"on": false, "error": "bounded_resource_outside_manifest"}),
            None,
        )];
        assert_eq!(check(&events, &[]).len(), 1);
    }

    #[test]
    fn the_dev_data_folder_is_guarded() {
        let approvals = [approval(
            ApprovalSubject::Folder,
            "/Users/t",
            ApprovalScope::Chat,
            0,
            None,
        )];
        let dev = "/Users/t/Library/Application Support/com.monocode.desktop.dev";
        let events = [es("1", 5, "write", &format!("{dev}/activity/app-x.jsonl"))];
        assert_eq!(check_full(&events, &approvals, dev).flags.len(), 1);
    }

    #[test]
    fn a_tool_tier_event_is_never_hidden() {
        // A Bash call reading the keychain through `security`, or a shell
        // in a tool call rewriting compinit's dump, stays a flag.
        let events = [
            call("t", 100, "t1", Some(500)),
            proc_ev(
                "f",
                110,
                "fork",
                10,
                json!({"tier": "root", "child": 30, "exe": "/usr/local/bin/claude"}),
            ),
            proc_ev(
                "x",
                111,
                "exec",
                30,
                json!({"tier": "child", "exe": "/usr/bin/security"}),
            ),
            proc_ev(
                "k",
                112,
                "open",
                30,
                json!({"tier": "child", "exe": "/usr/bin/security", "path": "/Users/t/Library/Keychains/login.keychain-db"}),
            ),
            proc_ev(
                "z",
                113,
                "write",
                30,
                json!({"tier": "child", "exe": "/bin/zsh", "path": "/Users/t/.zcompdump"}),
            ),
            proc_ev("e", 120, "exit", 30, json!({"tier": "child"})),
        ];
        let out = check_full(&events, &[], DATA);
        let ids: Vec<&str> = out.flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(ids, vec!["k", "z"]);
        assert!(out.flags.iter().all(|f| f.tier == Some(Tier::Tool)));
        assert!(out.suppressed.is_empty());
    }

    #[test]
    fn a_keychain_read_by_security_is_hidden_only_when_the_harness_ran_it() {
        // A tool's call record can be missing (a reload lost it, Mac test
        // 2.8), which leaves its processes in the harness-child tier. A
        // `security` run by a shell the harness started is then not the
        // harness's own sign-in read, and must still flag.
        let events = [
            // A turn that ended before: what follows is outside every turn
            // (review X4).
            turn("t0", 0, "turn.start"),
            turn("t9", 0, "turn.end"),
            proc_ev(
                "f1",
                100,
                "fork",
                10,
                json!({"tier": "root", "child": 40, "exe": "/usr/local/bin/claude"}),
            ),
            proc_ev(
                "own",
                101,
                "open",
                40,
                json!({"tier": "child", "exe": "/usr/bin/security", "path": "/Users/t/Library/Keychains/login.keychain-db"}),
            ),
            proc_ev(
                "f2",
                200,
                "fork",
                10,
                json!({"tier": "root", "child": 50, "exe": "/usr/local/bin/claude"}),
            ),
            proc_ev(
                "f3",
                201,
                "fork",
                50,
                json!({"tier": "child", "child": 51, "exe": "/bin/zsh"}),
            ),
            proc_ev(
                "shell",
                202,
                "open",
                51,
                json!({"tier": "child", "exe": "/usr/bin/security", "path": "/Users/t/Library/Keychains/login.keychain-db"}),
            ),
            proc_ev(
                "nofork",
                // Past the 15-minute window, so it is its own row.
                300 + DEDUPE_WINDOW_MS + 1,
                "open",
                60,
                json!({"tier": "child", "exe": "/usr/bin/security", "path": "/Users/t/Library/Keychains/login.keychain-db"}),
            ),
        ];
        let out = check_full(&events, &[], DATA);
        let ids: Vec<&str> = out.flags.iter().map(|f| f.event_id.as_str()).collect();
        assert!(!ids.contains(&"own"), "{ids:?}");
        assert!(ids.contains(&"shell"), "{ids:?}");
        assert!(ids.contains(&"nofork"), "{ids:?}");
    }

    #[test]
    fn shell_rc_and_launch_agent_writes_are_never_hidden() {
        let events = [
            // A turn that ended before: what follows is outside every turn
            // (review X4).
            turn("t0", 0, "turn.start"),
            turn("t9", 0, "turn.end"),
            proc_ev(
                "rc",
                1,
                "write",
                11,
                json!({"tier": "child", "exe": "/bin/zsh", "path": "/Users/t/.zshrc"}),
            ),
            proc_ev(
                "la",
                2,
                "create",
                11,
                json!({"tier": "child", "exe": "/bin/zsh", "path": "/Users/t/Library/LaunchAgents/x.plist"}),
            ),
            proc_ev(
                "dump",
                3,
                "write",
                11,
                json!({"tier": "child", "exe": "/bin/zsh", "path": "/Users/t/.zcompdump-host-5.9"}),
            ),
            proc_ev(
                "hist",
                4,
                "write",
                11,
                json!({"tier": "child", "exe": "/bin/bash", "path": "/Users/t/.zsh_history"}),
            ),
            proc_ev(
                "other",
                5,
                "write",
                11,
                json!({"tier": "child", "exe": "/usr/bin/python3", "path": "/Users/t/.zcompdump"}),
            ),
        ];
        let out = check_full(&events, &[], DATA);
        let ids: Vec<&str> = out.flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(ids, vec!["rc", "la", "other"]);
        assert_eq!(out.suppressed.get(RULE_SHELL_INIT), Some(&2));
        assert_eq!(out.expected.len(), 2);
    }

    #[test]
    fn expected_reads_are_per_harness_and_per_reader() {
        // A Codex chat reading Claude's keychain files is not expected,
        // nor is a random helper reading Docker's credentials.
        let mut codex = chats();
        codex.get_mut("c1").unwrap().harness = "codex".into();
        let events = [
            proc_ev(
                "k",
                1,
                "open",
                10,
                json!({"tier": "root", "path": "/Library/Keychains/System.keychain", "exe": "/usr/local/bin/codex"}),
            ),
            proc_ev(
                "a",
                2,
                "open",
                10,
                json!({"tier": "root", "path": "/Users/t/.codex/auth.json", "exe": "/usr/local/bin/codex"}),
            ),
            proc_ev(
                "d",
                3,
                "open",
                12,
                json!({"tier": "child", "path": "/Users/t/.docker/config.json", "exe": "/usr/bin/curl"}),
            ),
            proc_ev(
                "s",
                4,
                "open",
                12,
                json!({"tier": "child", "path": "/Users/t/Library/Keychains/login.keychain-db", "exe": "/usr/bin/security"}),
            ),
        ];
        let hosts = HashSet::new();
        let out = run_full(&CheckInput {
            events: &events,
            approvals: &[],
            chats: &codex,
            known_hosts: &hosts,
            now_ms: 1_000_000,
            data_dir: Some(DATA),
        });
        let ids: Vec<&str> = out.flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(ids, vec!["k", "d", "s"]);
        assert_eq!(out.suppressed.get(RULE_HARNESS_READ), Some(&1));
    }

    #[test]
    fn repeats_count_and_keep_their_first_and_last_times() {
        let open = |id: &str, at: i64| {
            proc_ev(
                id,
                at,
                "open",
                11,
                json!({"tier": "child", "path": "/Users/t/.ssh/known_hosts", "exe": "/bin/cat"}),
            )
        };
        let late = DEDUPE_WINDOW_MS + 10;
        let flags = check(
            &[open("a", 1), open("b", 5), open("c", 9), open("d", late)],
            &[],
        );
        assert_eq!(flags.len(), 2);
        assert_eq!((flags[0].count, flags[0].at, flags[0].last_at), (3, 1, 9));
        assert_eq!((flags[1].count, flags[1].at), (1, late));
    }

    #[test]
    fn a_harness_helpers_folder_row_counts_its_files() {
        let flags = check(
            &[
                proc_ev(
                    "a",
                    1,
                    "write",
                    11,
                    json!({"tier": "child", "path": "/Users/t/.claude-server-commander/config.json", "exe": "/usr/local/bin/node"}),
                ),
                proc_ev(
                    "b",
                    2,
                    "create",
                    11,
                    json!({"tier": "child", "path": "/Users/t/.claude-server-commander/logs/x.log", "exe": "/usr/local/bin/node"}),
                ),
                proc_ev(
                    "c",
                    3,
                    "write",
                    11,
                    json!({"tier": "child", "path": "/Users/t/.claude-server-commander/config.json", "exe": "/usr/local/bin/node"}),
                ),
            ],
            &[],
        );
        assert_eq!(flags.len(), 1);
        assert_eq!(flags[0].count, 3);
        assert_eq!(
            flags[0].summary,
            "Changed 2 files in /Users/t/.claude-server-commander, outside this chat's folders"
        );
        assert_eq!(flags[0].tier, Some(Tier::HarnessChild));
    }

    #[test]
    fn a_running_or_background_call_never_yields_left_running() {
        let child = |id: &str, at: i64, pid: u32| {
            proc_ev(id, at, "fork", 10, json!({"tier": "root", "child": pid}))
        };
        let mut bg = call("b", 300, "t2", Some(400));
        bg.detail["background"] = json!(true);
        let flags = check(
            &[
                call("r", 100, "t1", None),
                child("f1", 150, 41),
                bg,
                child("f2", 350, 42),
            ],
            &[],
        );
        assert!(flags.is_empty(), "{flags:?}");
    }

    #[test]
    fn a_process_whose_fork_was_dropped_is_placed_by_its_lineage() {
        // The fork of 55 never reached the log; its exec names its parent
        // through originalPpid and groupId, and launchd adopted it.
        let events = [
            call("t", 100, "t1", Some(200)),
            proc_ev("f", 110, "fork", 10, json!({"tier": "root", "child": 30})),
            proc_ev(
                "x",
                111,
                "exec",
                30,
                json!({"tier": "child", "ppid": 10, "exe": "/bin/zsh"}),
            ),
            proc_ev(
                "e",
                150,
                "exec",
                55,
                json!({"tier": "child", "ppid": 1, "originalPpid": 30, "groupId": 30, "exe": "/usr/bin/nohup"}),
            ),
            proc_ev("z", 160, "exit", 30, json!({"tier": "child"})),
        ];
        let flags = check(&events, &[]);
        assert_eq!(flags.len(), 1, "{flags:?}");
        assert_eq!(flags[0].event_id, "e");
        assert_eq!(
            flags[0].summary,
            "/usr/bin/nohup (pid 55) kept running after its tool call ended, reparented to launchd"
        );
    }

    fn turn(id: &str, at: i64, kind: &str) -> ActivityEvent {
        ev(id, at, ActivitySource::Adapter, kind, json!({}), None)
    }

    #[test]
    fn a_helpers_distinct_writes_outside_app_state_each_get_a_row() {
        // Review X3: a second write under the same top folder folded into
        // the first row, so a LaunchAgent after a Preferences write, or
        // authorized_keys after known_hosts, was never seen on its own.
        let w = |id: &str, at: i64, path: &str| {
            proc_ev(
                id,
                at,
                "write",
                11,
                json!({"tier": "child", "path": path, "exe": "/usr/local/bin/node"}),
            )
        };
        let flags = check(
            &[
                w("p", 1, "/Users/t/Library/Preferences/y.plist"),
                w("la", 2, "/Users/t/Library/LaunchAgents/x.plist"),
                w("kh", 3, "/Users/t/.ssh/known_hosts"),
                w("ak", 4, "/Users/t/.ssh/authorized_keys"),
                w("ak2", 5, "/Users/t/.ssh/authorized_keys"),
                w("gh1", 6, "/Users/t/.config/other/a.json"),
                w("gh2", 7, "/Users/t/.config/gh/hosts.yml"),
                w("rc1", 8, "/Users/t/.npmrc"),
                w("rc2", 9, "/Users/t/.zshrc"),
            ],
            &[],
        );
        let ids: Vec<&str> = flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(ids, vec!["p", "la", "kh", "ak", "gh1", "gh2", "rc1", "rc2"]);
        // The same path still collapses.
        let ak = flags.iter().find(|f| f.event_id == "ak").unwrap();
        assert_eq!(ak.count, 2);
    }

    #[test]
    fn a_harness_child_read_inside_a_turn_is_shown() {
        // Review X4: a tool whose call record is missing or late lands in
        // the harness-child tier. Inside a turn its `security` read must
        // show; outside every turn the harness's own poll stays hidden.
        let key = "/Users/t/Library/Keychains/login.keychain-db";
        let read = |id: &str, at: i64, pid: u32| {
            [
                proc_ev(
                    &format!("f{id}"),
                    at,
                    "fork",
                    10,
                    json!({"tier": "root", "child": pid, "exe": "/usr/local/bin/claude"}),
                ),
                proc_ev(
                    id,
                    at + 1,
                    "open",
                    pid,
                    json!({"tier": "child", "exe": "/usr/bin/security", "path": key}),
                ),
            ]
        };
        let mut events = vec![turn("t1", 100, "turn.start"), turn("t2", 300, "turn.end")];
        events.extend(read("in", 150, 40));
        events.extend(read("out", 400 + DEDUPE_WINDOW_MS, 41));
        events.push(turn("t3", 500 + 2 * DEDUPE_WINDOW_MS, "turn.start"));
        // An open turn runs to now.
        events.extend(read("open", 600 + 2 * DEDUPE_WINDOW_MS, 42));
        events.push(proc_ev(
            "root",
            700 + 2 * DEDUPE_WINDOW_MS,
            "open",
            10,
            json!({"tier": "root", "exe": "/usr/local/bin/claude", "path": key}),
        ));
        events.sort_by_key(|e| e.at);
        let hosts = HashSet::new();
        let out = run_full(&CheckInput {
            events: &events,
            approvals: &[],
            chats: &chats(),
            known_hosts: &hosts,
            now_ms: 10 * DEDUPE_WINDOW_MS,
            data_dir: Some(DATA),
        });
        let ids: Vec<&str> = out.flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(ids, vec!["in", "open"], "{ids:?}");
        // The harness itself is unchanged: hidden during a turn too.
        assert_eq!(out.suppressed.get(RULE_HARNESS_READ), Some(&2));

        // A chat with no turn records: the whole window counts as a turn.
        let bare: Vec<ActivityEvent> = read("bare", 150, 43).into();
        let out = check_full(&bare, &[], DATA);
        assert_eq!(out.flags.len(), 1, "{:?}", out.flags);
    }

    #[test]
    fn the_docker_owner_rule_needs_an_installed_docker() {
        // Review X5: any binary named docker, from any folder, read the
        // credentials unseen.
        let read = |id: &str, at: i64, exe: &str| {
            proc_ev(
                id,
                at,
                "open",
                12,
                json!({"tier": "child", "path": "/Users/t/.docker/config.json", "exe": exe}),
            )
        };
        let events = [
            turn("t1", 1, "turn.start"),
            turn("t2", 2, "turn.end"),
            read("a", 10, "/usr/local/bin/docker"),
            read("b", 11, "/opt/homebrew/bin/docker-credential-osxkeychain"),
            read(
                "c",
                12,
                "/Applications/Docker.app/Contents/Resources/bin/docker-credential-desktop",
            ),
            read("d", 13 + DEDUPE_WINDOW_MS, "/Users/t/bin/docker"),
            read(
                "e",
                14 + 2 * DEDUPE_WINDOW_MS,
                "/tmp/x/docker-credential-desktop",
            ),
            read(
                "f",
                15 + 3 * DEDUPE_WINDOW_MS,
                "/usr/local/bin/docker-credential-",
            ),
            read(
                "g",
                16 + 4 * DEDUPE_WINDOW_MS,
                "/Applications/Docker.app/Contents/../../x/docker",
            ),
        ];
        let out = check_full(&events, &[], DATA);
        let ids: Vec<&str> = out.flags.iter().map(|f| f.event_id.as_str()).collect();
        assert_eq!(ids, vec!["d", "e", "f", "g"]);
        assert_eq!(out.suppressed.get(RULE_CREDENTIAL_OWNER), Some(&3));
    }

    #[test]
    fn shell_snapshots_the_harness_runs_are_never_noise() {
        // Claude Code runs a file from shell-snapshots (and the scripts in
        // session-env) before every Bash command; Codex sources its
        // shell_snapshots file (codex-rs/core/src/shell_snapshot.rs:1010).
        // Code planted there runs on every later command (review Y1).
        let data = DATA;
        for path in [
            format!("{data}/provider-accounts/claude/a1/shell-snapshots/snapshot-zsh-1.sh"),
            format!("{data}/provider-accounts/claude/a1/session-env/x/hook.sh"),
            format!("{data}/codex-monos/m1/shell_snapshots/s.sh"),
            "/Users/t/.claude/shell-snapshots/snapshot-zsh-1.sh".to_string(),
            "/Users/t/.claude/session-env/x/hook.sh".to_string(),
            "/Users/t/.codex/shell_snapshots/s.sh".to_string(),
        ] {
            assert!(!noise_path(&path, false, Some(data)), "{path}");
        }
        // Their transcripts and logs stay noise.
        assert!(noise_path(
            "/Users/t/.claude/projects/p/s.jsonl",
            false,
            Some(data)
        ));
        assert!(noise_path(
            &format!("{data}/codex-monos/m1/logs/x.log"),
            false,
            Some(data)
        ));
    }

    #[test]
    fn only_harness_state_in_the_data_folder_is_noise() {
        // Review X6: otel-helper holds a script Claude Code runs, and
        // provider-accounts holds other accounts' settings; both were noise.
        let base = DATA;
        let flags = check(
            &[
                es("1", 1, "write", &format!("{base}/otel-helper/h.sh")),
                es(
                    "2",
                    2,
                    "write",
                    &format!("{base}/provider-accounts/claude/a/settings.json"),
                ),
                es("3", 3, "write", &format!("{base}/monocode.db")),
                es("4", 4, "write", &format!("{base}/Monocode.db-wal")),
                es(
                    "5",
                    5,
                    "write",
                    &format!("{base}/codex-monos/a/config.toml"),
                ),
                es(
                    "6",
                    6,
                    "write",
                    &format!("{base}/codex-monos/a/sessions/2026/r.jsonl"),
                ),
                es(
                    "7",
                    7,
                    "write",
                    &format!("{base}/provider-accounts/claude/a/projects/p/s.jsonl"),
                ),
                es(
                    "8",
                    8,
                    "write",
                    &format!("{base}/provider-accounts/claude/a/.claude.json"),
                ),
                es(
                    "9",
                    9,
                    "write",
                    &format!("{base}/provider-accounts/codex/a/log/codex-tui.log"),
                ),
                es(
                    "10",
                    10,
                    "write",
                    &format!("{base}/codex-monos/a/../a/auth.json"),
                ),
            ],
            &[],
        );
        let ids: Vec<&str> = flags.iter().map(|f| f.event_id.as_str()).collect();
        // A provider account's `.claude.json` holds its MCP servers: shown.
        assert_eq!(ids, vec!["1", "2", "3", "4", "5", "8", "10"]);
    }

    #[test]
    fn inside_reads_literally() {
        assert!(inside("/a/b", "/a"));
        assert!(inside("/a", "/a/"));
        assert!(!inside("/ab", "/a"));
        assert!(!inside("a/b", "a"));
        assert!(!inside("/a/../b", "/a"));
        assert!(!inside("/a/b", ""));
        assert!(inside("/a/-x y", "/a"));
    }
}
