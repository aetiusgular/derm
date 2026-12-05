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
    /// Contract C7's profile text (C-1 (c): always one).
    pub profile: &'a str,
}

/// The argv `derm run` starts. Not built: lane B1.
pub(crate) fn launch_argv(_spec: &LaunchSpec<'_>) -> Result<Vec<String>, String> {
    Err("not built: lane B1 (contract C5)".into())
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
/// of its own). Not built: lane B1.
pub(crate) fn chat_env(_spec: &ChatEnvSpec<'_>) -> Result<Vec<(String, String)>, String> {
    Err("not built: lane B1 (contract C5)".into())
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
/// project. Not built: lane B1.
pub(crate) fn account_project_verdict(
    _running: Result<&[serde_json::Value], &str>,
    _account: &str,
    _project: &str,
) -> Result<(), String> {
    Err("not built: lane B1 (contract C2, call B-C4 (d))".into())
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
/// the next start sweeps. Not built: lane B1.
pub(crate) fn account_idle(
    _running: Result<&[serde_json::Value], &str>,
    _account: &str,
    _except_chat: Option<&str>,
) -> Result<bool, String> {
    Err("not built: lane B1 (contract C2 (6), RCHK5-1)".into())
}

/// RCHK5-1 (contract C2 (6)): after [`end_processes_of`], `Ok` only when no
/// process whose real, effective or saved uid is `uid` is still live
/// (`derm_core::kinfo::processes_of`; a zombie runs no code and does not
/// count). `Err(why)` naming the account, how many remain and their pids,
/// or why the list could not be read: the chat is refused (fail safe; a
/// process the sweep missed would read the next chat's environment, and
/// with it that project's proxy credential). Not built: lane B1.
pub(crate) fn leftover_verdict(
    _procs: Result<&[derm_core::kinfo::Owned], &str>,
    _account: &str,
    _uid: u32,
) -> Result<(), String> {
    Err("not built: lane B1 (contract C2 (6), RCHK5-1)".into())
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
/// when the drop or the list fails. Not built: lane B1.
pub(crate) fn end_processes_of(_uid: u32, _gid: u32) -> Result<(), String> {
    Err("not built: lane B1 (contract C2 (6), RCHK5-1)".into())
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
/// zombie. Not built: lane B1.
pub(crate) fn uid_list_verdict(
    _pids: Result<&[u32], &str>,
    _account: &str,
    _uid: u32,
) -> Result<(), String> {
    Err("not built: lane B1 (contract C2 (6) step (3), RCHK6-1)".into())
}

/// What [`sweep_and_check`] did before it let a start go on: for the start
/// line and `run.start`'s `agentUser` (contract C11).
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
/// [`end_processes_of`]. Not built: lane B1.
pub(crate) fn sweep_and_check(_account: &str, _uid: u32, _gid: u32) -> Result<Swept, String> {
    Err("not built: lane B1 (contract C2 (6) step (3), RCHK6-1)".into())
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
/// other reading refuses the start, naming it. Not built: lane B1.
pub(crate) fn keychain_verdict(_p: &KeychainProbe<'_>) -> Result<(), String> {
    Err("not built: lane B1 (contracts C2, C10)".into())
}
