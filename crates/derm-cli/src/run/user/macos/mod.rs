//! The launch of a macOS agent-account chat (contract C5; note CH 9.6,
//! CHK-4, and section 12). Declared by the B base, built by lane B1.
//!
//! B0's R4, R4c and R5 (`plans/parallel/acctB0.md`) showed the start needs
//! a new security session made by root (`SessionCreate(0,0)` is
//! `setaudit_addr` with `AU_ASSIGN_ASID`, and XNU 12377.121.6's
//! `setaudit_addr` calls `suser()`, `bsd/security/audit/audit_syscalls.c:1126`),
//! and step 15c that it is a security rule too: a plain `sudo -u` start ran
//! a `launchctl submit` job as the person. So the argv is
//! `/usr/bin/sudo -n -- <root helper> <checked arguments>`, from a
//! `sudoers.d` rule `NOPASSWD:` without `SETENV` (step 14), with no `-E` and
//! no `--preserve-env`; the helper discards its inherited environment,
//! makes the session, drops to the account, builds the chat's environment
//! from constants ([`chat_env`]) and execs the harness under contract C7.
//!
//! Nothing secret on argv: a same-account sibling reads argv and the
//! environment under any Seatbelt profile (B0 steps 6, 8, 8b). The chat
//! token is a file (or a socket) in the chat's own folder, which the other
//! chats' profiles deny. Tony's call B-C4 (5 Dec: "(d) with (a)'s start line
//! and (c) at M1"): the values a harness reads only from its environment
//! (derm-egress's or the sign-in tunnel's proxy credential, the tap's route)
//! ride there; (d) keeps every other running chat of the account in the
//! same project ([`account_project_verdict`]) and, when the account is
//! idle, ends every process of the account before a start and refuses it if
//! one is still live (RCHK5-1: a process a chat left behind would read the
//! next chat's environment; [`account_idle`], [`end_processes_of`],
//! [`leftover_verdict`]; Revise 7, RCHK6-1: the check that decides reads
//! the account's pids under the kernel's process-list lock,
//! [`uid_list_verdict`], [`sweep_and_check`]), (a)'s start line names what
//! a sibling of that project can still do, and (c)'s per-chat ports in the
//! profile are a second wall that M1 settles (`run::seatbelt`).

/// `derm run`'s side of an account chat (I-3): `chat::prepare`, `chat::finish`.
pub(crate) mod chat;
pub(crate) mod helper;
/// G2a line 5: the project home made ready as the chat's `HOME`.
pub(crate) mod home;
/// The per-account lock (C2 (5)): `lock::lock_account`.
/// The plan's values to the helper (the design), the line, the
/// environment: `launch.rs`.
pub(crate) mod launch;
pub(crate) mod lock;
/// G2b PA-3: managed preferences that refuse an account chat.
pub(crate) mod managed;
/// G2b L-F, decision 48: the test build's model seam (compiled out of a
/// default build whole, by its own inner `cfg`).
pub(crate) mod model_seam;
/// L-F fix round 6: the seam's logic without its variable's name, compiled
/// into a test build and a feature build only (its own inner `cfg`), so its
/// unit test runs in every `cargo test`.
pub(crate) mod model_seam_core;
/// The root-only `derm agents macos-run-as` entry and `FreshDrop`, lane
/// B2's `SessionDrop` (design p3c (a), part 3 slice d).
pub(crate) mod run_as;
/// The session, drop and exec stages, shared by the helper and run-as.
pub(crate) mod stage;
pub(crate) mod start;
mod sweep;
/// The sweep's line in the system log (I-6).
pub(crate) mod sweep_log;
/// `derm run`'s macOS arm (P3B-R4): the account, the I-3 start, RCHK4-2
/// and the lock span after `run.start`.
pub(crate) mod wire;

pub(crate) use launch::ProfileArgs;

/// G2b lane L-A's root tests, run as root by `root-macos.sh` only.
#[cfg(all(test, target_os = "macos"))]
#[path = "g2b_root_tests.rs"]
mod g2b_root_tests;

/// G2b lane L-E's tests (the lift's machinery; design `lane_3_g2b_design.md`
/// sections 3.5 and 6), on every system.
#[cfg(test)]
#[path = "le_tests.rs"]
mod le_tests;
/// G2b lane L-F's red tests (the settings port; design
/// `g2b_settings_port_design.md` section 4), on every system.
#[cfg(test)]
#[path = "lf_tests.rs"]
mod lf_tests;
/// G2b stage 3 lane P-A's tests (Pi's refusals; Pi design sections 2.2,
/// 2.3 and 3.3 (a)), on every system.
#[cfg(test)]
#[path = "pa_tests.rs"]
mod pa_tests;

/// What a chat's launch is built from. Every program is a root-owned copy
/// named by its absolute path (contract C6; rules cases 37 and 227).
pub(crate) struct LaunchSpec<'a> {
    /// `derm-<slug>`.
    pub account: &'a str,
    /// The account's home, by its real path (contract C3:
    /// `/private/var/lib/derm/agents/<slug>`); the helper checks it against
    /// the registry (C1).
    pub home: &'a str,
    /// The chat's id.
    pub chat: &'a str,
    /// The chat's own folder, by its real path: its credential file and
    /// socket live there.
    pub chat_dir: &'a str,
    /// The root-owned macOS helper.
    pub helper: &'a str,
    /// The root-owned harness program.
    pub harness: &'a str,
    pub harness_args: &'a [String],
    /// What contract C7's profile is built from (C-1 (c): always one). The
    /// helper builds the profile itself from these, checked
    /// ([`launch::helper_profile`]); no profile text is ever on the line
    /// (finding F1, `plans/parallel/auto_A2B_p3c_review.md`).
    pub profile: ProfileArgs<'a>,
}

/// The argv `derm run` starts: `/usr/bin/sudo -n -- <helper> --account
/// <a> --home <h> --chat <id> --chat-dir <d> [--write-root <p>]...
/// [--deny-read <p>]... [--port <n>]... -- <harness> <args>` (contract C5;
/// the helper builds C7's profile from the three repeated flags, F1). Every program by its root-owned path
/// under `/usr/local/lib/derm/` (C6), every path plain and absolute, the
/// chat's folder inside the account's home; anything else refuses. No
/// sudo option but `-n`; no per-chat secret (the plan's values go by
/// [`launch_argv_with_plan`]'s file, `launch.rs`).
pub(crate) fn launch_argv(spec: &LaunchSpec<'_>) -> Result<Vec<String>, String> {
    launch::launch_argv(spec, None)
}

/// [`launch_argv`] with `--plan <path>` among the helper's arguments: the
/// 0600 file of the person's that holds the plan's values (the design in
/// `launch.rs`; the helper checks it with `launch::plan_file_verdict`).
/// The line [`helper::main`] takes (part 3): [`launch_argv_with_plan`]
/// plus `--store <home>/signin/<harness>` (contract C10) and, when
/// [`account_idle`] read the daemon's list as idle under the per-account
/// lock, `--idle` (the helper then runs [`sweep_and_check`]).
pub(crate) fn helper_argv(
    spec: &LaunchSpec<'_>,
    plan: &str,
    store: &str,
    idle: bool,
) -> Result<Vec<String>, String> {
    launch::helper_argv(spec, plan, store, idle)
}

/// The line `derm run` starts at the end of an account's last chat
/// (P3B-R1, C2 (6)'s end-of-chat hygiene): `/usr/bin/sudo -n -- <helper>
/// --sweep-only --account <a> --home <h>`, the helper's existing mode
/// (contract C5), nothing else on it: the helper C6's root copy by a
/// plain path, the account `derm-<slug>`, the home plain and absolute
/// (the helper checks both against C1 again); anything else refuses.
pub(crate) fn sweep_only_argv(
    helper: &str,
    account: &str,
    home: &str,
) -> Result<Vec<String>, String> {
    if !launch::plain_abs(helper) || !helper.starts_with("/usr/local/lib/derm/") {
        return Err(format!(
            "derm run: the end-of-chat sweep is refused: the helper {helper:?} is not under \
             /usr/local/lib/derm/"
        ));
    }
    if !launch::account_name_ok(account) {
        return Err(format!(
            "derm run: the end-of-chat sweep is refused: {account:?} is not an agent account"
        ));
    }
    if !launch::plain_abs(home) {
        return Err(format!(
            "derm run: the end-of-chat sweep is refused: the home {home:?} is not a plain \
             absolute path"
        ));
    }
    Ok([
        "/usr/bin/sudo",
        "-n",
        "--",
        helper,
        helper::SWEEP_ONLY,
        "--account",
        account,
        "--home",
        home,
    ]
    .map(String::from)
    .to_vec())
}

// Declared by the base (contract section 2); only tests call it.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn launch_argv_with_plan(
    spec: &LaunchSpec<'_>,
    plan: &str,
) -> Result<Vec<String>, String> {
    launch::launch_argv(spec, Some(plan))
}

/// What the helper builds the chat's environment from (contract C5, B-C4).
pub(crate) struct ChatEnvSpec<'a> {
    /// `derm-<slug>`.
    pub account: &'a str,
    /// The account's home, by its real path.
    pub home: &'a str,
    /// The chat's id.
    pub chat: &'a str,
    /// The chat's own folder, by its real path.
    pub chat_dir: &'a str,
    /// G2a line 5: the project's home `<home>/projects/<id>/home`, the
    /// chat's `HOME` when there is one (a chat `derm run` starts always has
    /// one); `None` keeps the account home, as the helper's own transport
    /// tests start it.
    pub project_home: Option<&'a str>,
    /// G2b PA-6: a Codex chat's own Codex home `<home>/projects/<id>/codex`,
    /// its `CODEX_HOME`; `None` for any other harness.
    pub codex_home: Option<&'a str>,
    /// The harness's sign-in store folder (contract C10); Claude Code reads
    /// it from `CLAUDE_SECURESTORAGE_CONFIG_DIR` (B0 R5, V by run).
    pub store: &'a str,
    /// The chat token. The helper writes it to `DERM_CHAT_TOKEN_FILE` in the
    /// chat's own folder and never puts it in the environment, in no
    /// variable and inside no value (B-C4 (ii); rules case 156).
    pub token: &'a str,
    /// What `derm run`'s plan sets for the chat (the tap's, derm-egress's or
    /// the tunnel's, the trust files', project tools' and the OTLP export's
    /// variables, and anything else the plan carried), handed to the helper
    /// off argv. Only the names of Revise 3's table, as Revise 4 settles it
    /// (`acctB_base.md`, contract C5), are kept; `CLAUDE_CODE_OAUTH_TOKEN`
    /// (case 286) or a value holding the chat token refuses the chat.
    pub plan_env: &'a [(String, String)],
}

/// The environment the helper gives the harness, built from constants,
/// `spec` and the kept names of `spec.plan_env` alone (the helper reads none
/// of its own). The constants (`HOME`, `USER`, `LOGNAME` the account's;
/// `PATH` of root-owned folders; `SHELL`, `TMPDIR` in the chat's folder
/// and, since L-F fix round 6, `xcrun_db` in that TMPDIR,
/// `LANG`, `TERM`, `DERM_CHAT_ID`, `DERM_CHAT_TOKEN_FILE`,
/// `CLAUDE_SECURESTORAGE_CONFIG_DIR`; since G2b decision 40 (b),
/// `LESSHISTFILE=-`, git's identity, the account's, by `GIT_AUTHOR_*` and
/// `GIT_COMMITTER_*`, and for a chat of a project its caches and tool
/// homes in its cache folder, `launch::CACHE_REDIRECTS`) win; of the plan
/// only Revise 4's other 28 names are kept, every other name dropped.
/// Refuses, naming it:
/// `CLAUDE_CODE_OAUTH_TOKEN` in the plan (case 286), a kept value holding
/// the chat token, a NUL or a newline, a name set twice to two values, a
/// chat token too short to check for, a folder or store outside the home.
pub(crate) fn chat_env(spec: &ChatEnvSpec<'_>) -> Result<Vec<(String, String)>, String> {
    launch::chat_env(spec)
}

/// Call B-C4 (d), the start check (contract C2): `Ok` only when no running
/// chat of `account` (`derm-<slug>`) is of a project other than `project`.
/// `running` is the daemon's own list of running chats, `report.running`
/// (`derm-daemon` `Daemon::running`, kept across a restart in `chats.json`;
/// rules cases 104 and 211), read by `derm run` with the daemon's token
/// before the root step; never a tail of recent events. `Err(why)` when
/// that list could not be read: the chat is refused, naming why (fail
/// safe). A row of the account whose project is missing or empty, or that
/// is no longer seen alive with no `run.stop` yet, counts as another
/// project's. Each refusal names the chat that holds the account and its
/// project.
pub(crate) fn account_project_verdict(
    running: Result<&[serde_json::Value], &str>,
    account: &str,
    project: &str,
) -> Result<(), String> {
    let rows = running.map_err(|why| {
        format!(
            "derm run: cannot read the daemon's list of running chats ({why}); on macOS \
             {account} runs one project's chats at a time, so this chat starts only once \
             that list can be read (see derm status)"
        )
    })?;
    for row in rows.iter().filter(|r| row_account(r) == Some(account)) {
        let chat = row_str(row, "chat").unwrap_or("(a chat with no id)");
        let theirs = row_str(row, "project").filter(|p| !p.is_empty());
        let alive = row.get("alive").and_then(serde_json::Value::as_bool) == Some(true);
        let why = match theirs {
            None => "has no project in the daemon's list".to_string(),
            Some(_) if !alive => "is no longer seen alive and has not stopped yet".to_string(),
            Some(p) if p != project => format!("runs project {p}"),
            Some(_) => continue,
        };
        return Err(format!(
            "derm run: {account} is held by chat {chat}, which {why} (project {}); on macOS \
             an account runs one project's chats at a time, so this chat of project \
             {project} is refused until that chat stops (see derm status)",
            theirs.unwrap_or("unknown")
        ));
    }
    Ok(())
}

/// The account a row of `report.running` runs as: its `agentUser`, a name,
/// or an object's `user` (fail safe: a row that names it either way counts).
fn row_account(row: &serde_json::Value) -> Option<&str> {
    match row.get("agentUser")? {
        serde_json::Value::String(s) => Some(s),
        other => other.get("user")?.as_str(),
    }
}

/// [`row_account`] for `chat.rs` (RCHK4-2).
pub(super) fn row_account_of(row: &serde_json::Value) -> Option<&str> {
    row_account(row)
}

fn row_str<'a>(row: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    row.get(key)?.as_str()
}

/// RCHK5-1 (contract C2 (6), Revise 6): whether the account is idle, so
/// that its processes are ended ([`end_processes_of`]) before this start, or
/// after this chat's end. `Ok(true)` when `running` (the daemon's
/// `report.running`, as for [`account_project_verdict`]) holds no row of
/// `account`, alive or not, of any project, other than `except_chat` (the
/// chat that is ending, at its end; `None` at a start). `Ok(false)` when a
/// chat of the account is listed: the start joins it (same project, by
/// [`account_project_verdict`]) and ends nothing. `Err(why)` when the list
/// could not be read: at a start the chat is refused (as
/// [`account_project_verdict`] refuses it); at an end nothing is ended and
/// the next start sweeps.
pub(crate) fn account_idle(
    running: Result<&[serde_json::Value], &str>,
    account: &str,
    except_chat: Option<&str>,
) -> Result<bool, String> {
    let rows = running.map_err(|why| {
        format!("cannot read the daemon's list of running chats ({why}): {account} is not known to be idle")
    })?;
    Ok(!rows.iter().any(|r| {
        row_account(r) == Some(account)
            && (except_chat.is_none() || row_str(r, "chat") != except_chat)
    }))
}

/// RCHK5-1 (contract C2 (6)): after [`end_processes_of`], `Ok` only when no
/// process whose real, effective or saved uid is `uid` is still live
/// (`derm_core::kinfo::processes_of`; a zombie runs no code and does not
/// count). `Err(why)` naming the account, how many remain and their pids,
/// or why the list could not be read: the chat is refused (fail safe; a
/// process the sweep missed would read the next chat's environment, and
/// with it that project's proxy credential).
pub(crate) fn leftover_verdict(
    procs: Result<&[derm_core::kinfo::Owned], &str>,
    account: &str,
    uid: u32,
) -> Result<(), String> {
    let procs = procs.map_err(|why| {
        format!(
            "derm run: cannot list the processes of {account} (uid {uid}): {why}; the chat is \
             refused, since a process left behind would read its environment"
        )
    })?;
    let live: Vec<String> = procs
        .iter()
        .filter(|p| !p.zombie && (p.ruid == uid || p.euid == uid || p.svuid == uid))
        .map(|p| p.pid.to_string())
        .collect();
    if live.is_empty() {
        return Ok(());
    }
    Err(format!(
        "derm run: {} process(es) of {account} (uid {uid}) still run after the sweep (pids \
         {}); the chat is refused, since they would read its environment",
        live.len(),
        live.join(", ")
    ))
}

/// RCHK5-1 (contract C2 (6)): the root helper ends every process of the
/// account `uid` (primary group `gid`). On macOS first `launchctl bootout
/// user/<uid>` (the uninstaller's first step too, C2 (3)), so launchd
/// restarts none of the account's jobs. Then, in rounds: a child of the
/// helper drops to the account for good (`setgroups`, `setgid`, `setuid`:
/// real, effective and saved uid all `uid`) and sends `kill(-1, SIGKILL)`,
/// which reaches every process whose real or saved uid is `uid` (XNU
/// 12377.121.6 `bsd/kern/kern_sig.c` `cansignal_nomac` `:301-361`,
/// `killpg1` `:1676-1723`; Linux v6.18 `kernel/signal.c`
/// `kill_ok_by_cred` `:783-793`), never by pid, so no reused pid is hit;
/// the helper reaps that child and reads
/// [`derm_core::kinfo::processes_of`]. XNU snapshots the pids before it
/// signals (`proc_iterate`, `bsd/kern/kern_proc.c:4201-4325`), so a process
/// forked meanwhile is missed: the rounds go on until no live process
/// remains or a bound is reached (systemd v257 `cg_kill_items`: "repeated
/// until no further processes are added ... to properly handle forking
/// processes"); the caller then applies the checks of [`sweep_and_check`]
/// (Revise 7, RCHK6-1: a process that keeps forking and exiting is missed
/// by every round and by `kern.proc.all`, so the check that decides reads
/// [`derm_core::kinfo::pids_by_uid`], under the process-list lock). `Err` for
/// uid 0 and for the caller's own real uid (never as root, never the
/// person; derm's Linux `run/landlock/reprobe.rs` `sweep_allowed`), and
/// when the drop or the list fails.
// Declared by the base (contract section 2); the sweep calls
// `sweep::end_rounds` itself, tests call this.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn end_processes_of(uid: u32, gid: u32) -> Result<(), String> {
    sweep::end_rounds(uid, gid).map(|_| ())
}

/// RCHK6-1 (contract C2 (6) step (3), Revise 7): the check after the
/// sweep, on [`derm_core::kinfo::pids_by_uid`] (`proc_listpids` by real and
/// by effective uid, read under the kernel's process-list lock). `Ok` only
/// when it lists no pid; **any** pid refuses, zombies included (the list
/// does not say which are zombies, and a hopper's listed entry may be one:
/// a parent that has just exited while its child is being made), naming the
/// account, the uid and the pids; `Err(why)` when the list could not be read
/// (an error, a full buffer). The caller reads again for a short bound
/// before it refuses ([`sweep_and_check`]): launchd reaps an orphan's
/// zombie.
pub(crate) fn uid_list_verdict(
    pids: Result<&[u32], &str>,
    account: &str,
    uid: u32,
) -> Result<(), String> {
    let pids = pids.map_err(|why| {
        format!(
            "derm run: cannot list the pids of {account} (uid {uid}): {why}; the chat is refused"
        )
    })?;
    if pids.is_empty() {
        return Ok(());
    }
    let named: Vec<String> = pids.iter().map(u32::to_string).collect();
    Err(format!(
        "derm run: {account} (uid {uid}) still has {} process(es) after the sweep (pids {}); \
         the chat is refused",
        pids.len(),
        named.join(", ")
    ))
}

/// What [`sweep_and_check`] did before it let a start go on: for the
/// terminal's line and the system log's ([`sweep_log`]; contract C11, I-6).
#[derive(Debug)]
pub(crate) struct Swept {
    /// `launchctl bootout user/<uid>`'s failure, recorded (exit and what it
    /// printed, naming `user/<uid>`), or `None` when it ran clean or on
    /// Linux. A failure does not refuse by itself: the check decides
    /// (RCHK6-4; what `bootout` does for a domain that does not exist is NF,
    /// an M1 line).
    pub bootout: Option<String>,
    /// How many `kill(-1)` rounds [`end_processes_of`] sent.
    pub rounds: u32,
    /// RCHK7-2 (part 3): after a failed `bootout`, what `launchctl print
    /// user/<uid>` showed, when [`loaded_jobs_verdict`] let the start go on
    /// ("no job listed"); `None` when `bootout` ran clean or on Linux.
    pub jobs: Option<String>,
}

/// RCHK7-2 (`acctB_base.md`, Recheck of Revise 7; part 3): after any
/// non-zero `launchctl bootout user/<uid>`, `launchctl print user/<uid>`
/// (run as root, empty environment) must show the domain with **no job**
/// listed, or the start is refused: a job a failed `bootout` left loaded
/// (a timer, a `KeepAlive`) could start after the process check and read
/// the next chat's environment. `printed` is `Ok(stdout)` when `print`
/// exited 0, else `Err(what failed)`. `launchctl print`'s output is "NOT
/// API" (its man page) and launchctl is closed source, so the parse is
/// fail safe: `Ok` only when the output holds a `services = {` block and
/// that block lists nothing; a listed line, no block, an unclosed block or
/// a failed `print` refuses, naming the account, the uid and up to five
/// labels. Whether a failed `bootout` can leave a job listed, and the
/// shape of `print`'s reply, are I (M1 step 8 (c)).
// Declared by the base (RCHK7-2); the sweep calls `sweep::loaded_jobs_verdict`
// itself, so nothing calls this wrapper.
#[allow(dead_code)]
pub(crate) fn loaded_jobs_verdict(
    printed: Result<&str, &str>,
    account: &str,
    uid: u32,
) -> Result<(), String> {
    sweep::loaded_jobs_verdict(printed, account, uid)
}

/// RCHK6-1 (contract C2 (6), as Revise 7 amends step (3)): the root
/// helper's whole sweep of an idle account, run under the per-account lock
/// at a start (and, RCHK6-3, at the end of the account's last chat, under
/// the same lock with the daemon's list read again under it). (1) macOS:
/// `launchctl bootout user/<uid>`; its failure is recorded in
/// [`Swept::bootout`] and the sweep goes on (RCHK6-4). (2)
/// [`end_processes_of`]. (3) [`derm_core::kinfo::pids_by_uid`] read again
/// until it lists no pid or a short bound passes (about a second), then
/// [`uid_list_verdict`] on the last read; then
/// [`derm_core::kinfo::processes_of`] (`kern.proc.all`, for the saved uid,
/// and to name each pid) with [`leftover_verdict`]. `Ok` only when both
/// pass; every miss of the sweep (a process that keeps forking, one forked
/// during a round, one launchd started) ends in `Err`, naming the account
/// and the pids. `Err` for uid 0 and for the caller's own real uid, as
/// [`end_processes_of`].
// Declared by the base (contract section 2); the helper calls `sweep::run`
// itself, whose refusal also carries what the log entry needs (I-6).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn sweep_and_check(account: &str, uid: u32, gid: u32) -> Result<Swept, String> {
    sweep::run(account, uid, gid).map_err(|r| r.why)
}

/// What the start check read about the account's keychain, inside the
/// helper's new session, before the harness runs (contracts C2 and C10;
/// `acctB0.md` "What B base, go must take", step 5 and step 2c).
pub(crate) struct KeychainProbe<'a> {
    /// The helper made this session with `SessionCreate` (its attributes
    /// read back as B0 R4's `0x0`).
    pub in_new_session: bool,
    /// `security default-keychain -d user`'s path, as the account.
    pub default_keychain: &'a str,
    /// The locked keychain the installer made for the account.
    pub expected: &'a str,
    /// `security show-keychain-info <expected>`'s exit, as the account.
    pub show_info_exit: i32,
}

/// `Ok` only when the account's default keychain is the installer's locked
/// one (exit 36, interaction not allowed, B0 R4c) inside a new session; any
/// other reading refuses the start, naming it.
pub(crate) fn keychain_verdict(p: &KeychainProbe<'_>) -> Result<(), String> {
    /// `errSecInteractionNotAllowed`'s exit from `security show-keychain-info`
    /// on a locked keychain with no user interaction (B0 R4c, V by run).
    const LOCKED: i32 = 36;
    if !p.in_new_session {
        return Err(
            "derm run: the chat did not start in a new security session (SessionCreate); \
             refused, since the account's keychain could ask on the person's screen"
                .into(),
        );
    }
    if p.default_keychain != p.expected {
        return Err(format!(
            "derm run: the account's default keychain is {:?}, not derm's locked keychain {:?}; \
             refused",
            p.default_keychain, p.expected
        ));
    }
    match p.show_info_exit {
        LOCKED => Ok(()),
        0 => Err(format!(
            "derm run: the account's keychain {:?} is unlocked (security show-keychain-info \
             exited 0); refused",
            p.expected
        )),
        n => Err(format!(
            "derm run: security show-keychain-info {:?} exited {n}, not {LOCKED} (locked); \
             refused",
            p.expected
        )),
    }
}
