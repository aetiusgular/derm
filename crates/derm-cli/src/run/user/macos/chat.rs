//! `derm run`'s side of a macOS agent account's chat (lane B1's request
//! I-3, contract C2 (5) and (6), C5, C11; integration A2 part 3b).
//!
//! In this order, as the person: take the account's lock
//! ([`super::lock::lock_account`] in the person's `~/.derm/locks`); read the
//! daemon's own list of running chats (`report.running`, never a tail;
//! rules cases 104, 211); [`super::account_project_verdict`]; `idle =`
//! [`super::account_idle`]`(running, account, None)`; refuse a plan that
//! holds a name the helper refuses (case 286); remove stale `run-*` plan
//! files of chats the list does not hold ([`PLAN_STALE`]); write the plan file
//! (0600, `~/.derm/plans/run-<chat>-<uuid>`) with
//! [`super::launch::encode_plan_with_token`]; say
//! [`super::start::start_line`]; build [`super::helper_argv`], which
//! `derm run` starts in place of the harness. When the chat ends,
//! [`finish`] removes the plan file and lets the lock go. After
//! `run.start`, [`confirm_live_row`] (RCHK4-2) must pass, or the wiring
//! stops the chat and refuses.
//!
//! The lock is held from the read of the daemon's list until the daemon
//! lists the chat's own row alive ([`confirm_and_release`]; contract C2
//! (5)'s words, part 4a): from then on that row holds the account for the
//! project, so another chat of the same project starts beside it and a
//! chat of another project is refused (C11). I-3 first held it for the
//! chat's life, which kept a second chat of the project out (p3ab review
//! 2, low 2).
//!
//! At the chat's end [`finish`] runs C2 (6)'s end-of-last-chat hygiene
//! (RCHK6-3, request P3B-R1): under the account's lock, `report.running`
//! read again, and the helper's `--sweep-only` when no other chat of the
//! account is listed. The sweep's result goes to the terminal and, by the
//! root helper, to the system log; no record holds it (I-6, call (b)).
//!
//! Every step is behind [`Seam`], so the order and each refusal are tested
//! on Linux; [`RealSeam`] is the person's files and the daemon.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

use super::LaunchSpec;

/// How long a start waits for another start or chat of the account to let
/// its lock go.
pub(crate) const LOCK_WAIT: Duration = Duration::from_secs(10);

/// What `derm run` starts a macOS account chat from.
pub(crate) struct ChatStart<'a> {
    pub spec: LaunchSpec<'a>,
    /// The chat's project id (contract C2 (5)); a chat with none is refused
    /// by the start line's check.
    pub project: &'a str,
    pub codex: bool,
    /// `<home>/signin/<harness>` (contract C10).
    pub store: &'a str,
    /// The plan's variables (`Plan::env_set`), for the helper's `chat_env`.
    pub plan_env: &'a [(String, String)],
    /// The chat token: in the plan file on its own line, never on argv.
    pub token: &'a str,
}

/// The system steps of a start, one method each.
pub(crate) trait Seam {
    type Lock;
    fn lock(&mut self, account: &str) -> Result<Self::Lock, String>;
    /// The daemon's `report.running`, or why it could not be read.
    fn running(&mut self) -> Result<Vec<Value>, String>;
    /// Writes the plan file, 0600, and gives its path.
    fn write_plan(&mut self, chat: &str, text: &str) -> Result<String, String>;
    fn remove_plan(&mut self, path: &str);
    /// Removes the plan files a killed `derm run` left behind: older than
    /// [`PLAN_STALE`], of a chat not in `live` (p3ab review 1, L3). A seam
    /// with no files of its own does nothing.
    fn prune_plans(&mut self, _live: &[&str]) {}
    fn say(&mut self, line: &str);
    /// Whether this start's helper has dropped to the account, waiting a
    /// short bound for it: the helper drops (step 9) only after its sweep
    /// (step 8), so from then on no sweep of this start can end a joining
    /// chat's processes, and no leftover the sweep ends can read a joining
    /// chat's environment (C2 (6)'s sweep runs under (5)'s lock). `false`
    /// when it cannot be seen (fail safe: the lock is kept).
    fn helper_dropped(&mut self) -> bool {
        false
    }
    /// G2b-F3: whether `pid` is the process `derm run` started for this
    /// chat (sudo) and it has already exited, not yet reaped: `derm run`
    /// waits on it only after RCHK4-2, so until then the pid is held by
    /// that exited child and names no other process. `false` when it runs,
    /// is not that child, or cannot be seen (fail safe: RCHK4-2 refuses).
    fn ended_unreaped(&mut self, _pid: u32) -> bool {
        false
    }
    /// P3B-R1 (C2 (6)'s end-of-chat hygiene): starts
    /// [`super::sweep_only_argv`]'s line and waits for it, bounded; `Ok`
    /// when the helper exited 0, else how it ended (the helper's own lines
    /// went to the terminal).
    fn sweep_only(&mut self, account: &str, home: &str) -> Result<(), SweepFail>;
    /// The end-of-chat sweep may still be running past its bound (p5e,
    /// review 1 L4 / review 2 L1): the account's lock is held until this
    /// `derm run` exits (its descriptor is closed by the kernel then), so
    /// no chat of the account starts while the helper may still sweep.
    fn keep_until_exit(&mut self, lock: Self::Lock) {
        std::mem::forget(lock);
    }
}

/// How an end-of-chat sweep did not end clean (P3B-R1; p5e).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SweepFail {
    /// The helper swept the account but left entries of its ended chats
    /// in `<home>/chats`, each named on the terminal (exit
    /// [`super::helper::SWEPT_LEFT`]).
    Left(String),
    /// It did not finish: why.
    Failed(String),
    /// Past its bound and still running after SIGTERM (or SIGTERM could
    /// not be sent): why.
    Running(String),
}

impl std::fmt::Display for SweepFail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SweepFail::Left(why) | SweepFail::Failed(why) | SweepFail::Running(why) => {
                f.write_str(why)
            }
        }
    }
}

/// A plan file is read by the helper within seconds of its start; one older
/// than this whose chat the daemon does not list is left by a killed start.
pub(crate) const PLAN_STALE: Duration = Duration::from_secs(600);

/// A start that passed every check: what to run, and what to undo at the
/// chat's end ([`finish`]).
#[derive(Debug)]
pub(crate) struct Prepared<L> {
    /// `/usr/bin/sudo -n -- <helper> ...`: the line `derm run` starts.
    pub argv: Vec<String>,
    pub plan: String,
    /// The account ran no chat: the helper sweeps it (`--idle`).
    pub idle: bool,
    /// The account's lock, held from the read of the daemon's list until
    /// that list shows this chat's own row alive ([`confirm_and_release`],
    /// contract C2 (5)); `None` once let go.
    pub lock: Option<L>,
    /// The account, its home and the chat, for [`finish`]'s end-of-chat
    /// sweep (P3B-R1).
    pub account: String,
    pub home: String,
    pub chat: String,
}

/// I-3's steps up to the start (module text). Any refusal leaves no plan
/// file behind and lets the lock go.
pub(crate) fn prepare<S: Seam>(
    seam: &mut S,
    s: &ChatStart<'_>,
) -> Result<Prepared<S::Lock>, String> {
    let account = s.spec.account;
    // Re-review N3: the line's own checks (the helper's chat folder and
    // write-root rule among them) before the lock and the plan file.
    super::launch_argv(&s.spec)?;
    let lock = seam.lock(account)?;
    let running = seam.running();
    let rows = running.as_deref().map_err(String::as_str);
    super::account_project_verdict(rows, account, s.project)?;
    let idle = super::account_idle(rows, account, None)?;
    let line = super::start::start_line(account, s.project, s.codex)?;
    // Case 286 (p3ab review 2, low 3): a name the helper refuses never
    // reaches a plan file, so the person's OAuth token is not written.
    if let Some((n, _)) = s
        .plan_env
        .iter()
        .find(|(n, _)| super::launch::REFUSED_NAMES.contains(&n.as_str()))
    {
        return Err(format!(
            "derm run: the chat's plan holds {n} (case 286): an account chat never takes the \
             person's sign-in token; the chat is refused and no plan file is written"
        ));
    }
    let live: Vec<&str> = rows
        .map(|r| {
            r.iter()
                .filter_map(|row| row.get("chat").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    seam.prune_plans(&live);
    // M1-4: `derm run`'s plan names the chat token for a harness that runs
    // as the person. Here it goes to the helper as `s.token` alone, on the
    // plan file's own line, and never into the chat's environment (C5). A
    // line with any other token is left in, and refuses below.
    let plan_env: Vec<(String, String)> = s
        .plan_env
        .iter()
        .filter(|(n, v)| n != super::launch::PLAN_TOKEN || v != s.token)
        .cloned()
        .collect();
    let text = super::launch::encode_plan_with_token(&plan_env, s.token)?;
    let plan = seam.write_plan(s.spec.chat, &text)?;
    let argv = match super::helper_argv(&s.spec, &plan, s.store, idle) {
        Ok(a) => a,
        Err(why) => {
            seam.remove_plan(&plan);
            return Err(why);
        }
    };
    seam.say(&line);
    Ok(Prepared {
        argv,
        plan,
        idle,
        lock: Some(lock),
        account: account.to_string(),
        home: s.spec.home.to_string(),
        chat: s.spec.chat.to_string(),
    })
}

/// The chat ended: its plan file goes; then C2 (6)'s end-of-chat hygiene
/// (RCHK6-3, request P3B-R1), under the account's lock (the start's, when
/// it was kept for the chat's life, else taken again with [`LOCK_WAIT`]):
/// `report.running` is read again under it and, only when
/// [`super::account_idle`]`(running, account, Some(chat))` holds (no other
/// chat of the account listed, alive or not; this chat's own row never
/// counts), the helper's `--sweep-only` runs ([`Seam::sweep_only`]); then
/// the lock goes. A lock that cannot be taken, an unread list or a sweep
/// that does not finish is said on the terminal and nothing more is done:
/// the chat's own exit is not touched, and the account's next idle start
/// sweeps it (C2 (6)). The helper's lines go to the terminal and its
/// result to the system log, as at the start (I-6, call (b)). A
/// sweep the helper finished but that left entries in `<home>/chats` is
/// said as such ([`SweepFail::Left`]), not as one that did not finish; a
/// sweep still running past its bound ([`SweepFail::Running`]) keeps the
/// account's lock until `derm run` exits ([`Seam::keep_until_exit`]; p5e).
pub(crate) fn finish<S: Seam>(seam: &mut S, p: Prepared<S::Lock>) {
    seam.remove_plan(&p.plan);
    let Prepared {
        lock,
        account,
        home,
        chat,
        ..
    } = p;
    let not_run = |why: &str| {
        format!(
            "derm run: {account}'s end-of-chat sweep did not run ({why}); what chat {chat} left \
             running as {account} is ended at the account's next idle start, and its chat \
             folders stay until a later chat's end sweeps them"
        )
    };
    let lock = match lock {
        Some(l) => l,
        None => match seam.lock(&account) {
            Ok(l) => l,
            Err(why) => {
                seam.say(&not_run(&why));
                return;
            }
        },
    };
    let running = seam.running();
    let rows = running.as_deref().map_err(String::as_str);
    match super::account_idle(rows, &account, Some(&chat)) {
        Ok(true) => match seam.sweep_only(&account, &home) {
            Ok(()) => {}
            Err(SweepFail::Left(why)) => seam.say(&format!(
                "derm run: {account} is swept; entries of its ended chats were left in \
                 {home}/chats ({why}): the helper named them above, and a later chat's end \
                 tries them again"
            )),
            Err(SweepFail::Failed(why)) => seam.say(&format!(
                "derm run: {account}'s end-of-chat sweep did not finish ({why}); what chat \
                 {chat} left running as {account} is ended at the account's next idle \
                 start, and its chat folders stay until a later chat's end sweeps them"
            )),
            Err(SweepFail::Running(why)) => {
                seam.say(&format!(
                    "derm run: {account}'s end-of-chat sweep did not finish ({why}); the \
                     account's lock is kept until this derm run exits, so no chat of \
                     {account} starts while the sweep may still run"
                ));
                seam.keep_until_exit(lock);
                return;
            }
        },
        // Another chat of the account runs: its end sweeps.
        Ok(false) => {}
        Err(why) => seam.say(&not_run(&why)),
    }
    drop(lock);
}

/// `derm run` exits on an error path (`atexit`): the plan file goes, then
/// the lock; no sweep is started from an exit handler (P3B-R1).
pub(crate) fn release<S: Seam>(seam: &mut S, p: Prepared<S::Lock>) {
    seam.remove_plan(&p.plan);
    drop(p.lock);
}

/// Contract C2 (5)'s lock span (p3ab review 2, low 2): after `run.start`,
/// [`confirm_live_row`]; when the daemon lists the chat's own row alive the
/// account's lock goes, so another chat of the same project can start
/// while this one runs (C2 (5), C11: "Its other chats of <project> ..."),
/// and a chat of another project is still refused by
/// [`super::account_project_verdict`], which reads this chat's row. `Err`
/// keeps the lock: the caller stops the chat and refuses, and [`finish`]
/// lets it go.
///
/// An idle start's helper sweeps the account (C2 (6)) after `run.start`,
/// and that sweep runs under (5)'s lock: the lock goes only once
/// [`Seam::helper_dropped`] shows the helper past it. Otherwise it is kept
/// for the chat's life (`Ok(false)`, fail safe, I-3's first span): a chat
/// joining before the sweep would have its processes ended, or start
/// beside a leftover of another project the sweep had not ended yet.
pub(crate) fn confirm_and_release<S: Seam>(
    seam: &mut S,
    p: &mut Prepared<S::Lock>,
    account: &str,
    chat: &str,
) -> Result<bool, String> {
    if confirm_live_row(seam, account, chat)? == Live::Ended {
        // G2b-F3: the chat already ended; nothing runs to stop, and the
        // lock stays until `finish` (the chat's end takes it as it would).
        return Ok(false);
    }
    if p.idle && !seam.helper_dropped() {
        return Ok(false);
    }
    drop(p.lock.take());
    Ok(true)
}

/// RCHK4-2 (contract C2 (5); p3ab review 2, low 1): after `derm run`'s
/// `run.start` for this chat, the daemon's `report.running` read again must
/// hold the chat's own row (`chat`, `agentUser` this account) with `alive`
/// true (`daemon.rs:1344, 1354`). A `run.start` the daemon took without a
/// row (its 2,048-run cap) or a row not alive gives `Err`: the wiring
/// (request P3B-R4, a required item) stops the chat and refuses, naming
/// why, before the lock goes. One read, no retry (fail safe).
///
/// G2b-F3: a harness that ends at once (a `codex exec` that fails at
/// start, a `--version`) can be over before this read. `derm run` has not
/// waited on its child yet, so the pid is a zombie, which the macOS daemon
/// reads as gone (`peer::start_time` is `None` for `p_stat == SZOMB`) and
/// lists `alive: false`. Such a row is [`Live::Ended`], not a refusal,
/// only when the row is this chat's, names a pid, and that pid is
/// [`Seam::ended_unreaped`]: the very process `derm run` started, exited
/// and still unreaped, so it cannot be a reused pid or another process.
/// A row not alive whose pid runs, is another, or was reaped stays
/// refused, as does a missing row.
pub(crate) fn confirm_live_row<S: Seam>(
    seam: &mut S,
    account: &str,
    chat: &str,
) -> Result<Live, String> {
    let rows = seam.running().map_err(|why| {
        format!(
            "derm run: cannot read the daemon's list of running chats ({why}) after chat {chat} \
             started; it is stopped and refused (RCHK4-2)"
        )
    })?;
    let own = rows.iter().find(|r| {
        r.get("chat").and_then(Value::as_str) == Some(chat)
            && super::row_account_of(r) == Some(account)
    });
    let ended = |seam: &mut S, r: &Value| {
        r.get("pid")
            .and_then(Value::as_u64)
            .and_then(|p| u32::try_from(p).ok())
            .is_some_and(|p| seam.ended_unreaped(p))
    };
    match own.map(|r| (r.get("alive").and_then(Value::as_bool) == Some(true), r)) {
        Some((true, _)) => Ok(Live::Alive),
        Some((false, r)) if ended(seam, r) => Ok(Live::Ended),
        Some((false, _)) => Err(format!(
            "derm run: the daemon lists chat {chat} of {account} as not alive; it is stopped and \
             refused (RCHK4-2)"
        )),
        None => Err(format!(
            "derm run: the daemon took chat {chat}'s start but lists no row for it on {account} \
             (its run cap, or the start was lost); without the row the one-project rule cannot \
             hold, so it is stopped and refused (RCHK4-2)"
        )),
    }
}

/// What RCHK4-2 read of the chat's own row ([`confirm_live_row`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Live {
    /// Listed alive: the chat runs on.
    Alive,
    /// Listed not alive because the chat already ended: the pid is the
    /// process `derm run` started, exited and not yet reaped (G2b-F3).
    Ended,
}

/// The person's files and the daemon.
pub(crate) struct RealSeam<'a> {
    /// The person's `~/.derm`: `locks/` and `plans/` (each 0700, theirs).
    pub state: PathBuf,
    /// Reads `report.running` with the daemon's token (`run::Daemon`).
    pub running: &'a dyn Fn() -> Result<Vec<Value>, String>,
    pub wait: Duration,
    /// For [`Seam::helper_dropped`]: the account's uid, the pid `derm run`
    /// started (sudo) and how long to look; `None` answers `false`.
    pub dropped: Option<(u32, u32, Duration)>,
    /// [`Seam::sweep_only`] (P3B-R1): `wire::sweep_on_system` in `derm
    /// run`; tests pass their own.
    pub sweep: &'a dyn Fn(&str, &str) -> Result<(), SweepFail>,
}

/// `PLAN_PREFIX<chat>-<uuid>`: the plan files [`RealSeam`] writes and alone
/// removes.
const PLAN_PREFIX: &str = "run-";

impl RealSeam<'_> {
    /// `<state>/<name>`, made 0700 when missing; refused when it is a link,
    /// not the caller's, or open to group or others.
    fn private_dir(&self, name: &str) -> Result<PathBuf, String> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        let d = self.state.join(name);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&d)
            .map_err(|e| format!("derm run: {}: {e}", d.display()))?;
        let m =
            std::fs::symlink_metadata(&d).map_err(|e| format!("derm run: {}: {e}", d.display()))?;
        if !m.file_type().is_dir()
            || m.uid() != derm_core::platform::effective_user()
            || m.permissions().mode() & 0o077 != 0
        {
            return Err(format!(
                "derm run: {} must be a folder of yours at 0700; the chat is refused",
                d.display()
            ));
        }
        Ok(d)
    }
}

impl Seam for RealSeam<'_> {
    type Lock = super::lock::AccountLock;

    fn lock(&mut self, account: &str) -> Result<Self::Lock, String> {
        let d = self.private_dir("locks")?;
        super::lock::lock_account(&d, account, self.wait)
    }

    fn running(&mut self) -> Result<Vec<Value>, String> {
        (self.running)()
    }

    fn write_plan(&mut self, chat: &str, text: &str) -> Result<String, String> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        if chat.is_empty()
            || !chat
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(format!("derm run: {chat:?} is not a chat id"));
        }
        let d = self.private_dir("plans")?;
        let f = d.join(format!(
            "{PLAN_PREFIX}{chat}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&f)
            .map_err(|e| format!("derm run: {}: {e}", f.display()))?;
        if let Err(e) = file
            .write_all(text.as_bytes())
            .and_then(|_| file.sync_all())
        {
            let _ = std::fs::remove_file(&f);
            return Err(format!("derm run: {}: {e}", f.display()));
        }
        Ok(f.display().to_string())
    }

    fn remove_plan(&mut self, path: &str) {
        let p = Path::new(path);
        let plans = self.state.join("plans");
        if p.parent() == Some(plans.as_path())
            && p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(PLAN_PREFIX))
        {
            let _ = std::fs::remove_file(p);
        }
    }

    fn prune_plans(&mut self, live: &[&str]) {
        let Ok(plans) = self.private_dir("plans") else {
            return;
        };
        let Ok(dir) = std::fs::read_dir(&plans) else {
            return;
        };
        let now = std::time::SystemTime::now();
        for e in dir.flatten() {
            let name = e.file_name();
            let Some(name) = name.to_str() else { continue };
            // `run-<chat>-<32 hex>`, as write_plan names it.
            let Some(chat) = name
                .strip_prefix(PLAN_PREFIX)
                .and_then(|r| r.rsplit_once('-'))
                .filter(|(_, u)| u.len() == 32 && u.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(|(c, _)| c)
            else {
                continue;
            };
            if live.contains(&chat) {
                continue;
            }
            let Ok(m) = std::fs::symlink_metadata(e.path()) else {
                continue;
            };
            let old = m
                .modified()
                .ok()
                .and_then(|t| now.duration_since(t).ok())
                .is_some_and(|age| age > PLAN_STALE);
            if m.file_type().is_file() && old {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }

    fn say(&mut self, line: &str) {
        eprintln!("{line}");
    }

    fn helper_dropped(&mut self) -> bool {
        self.dropped
            .is_some_and(|(uid, pid, wait)| super::wire::wait_dropped(uid, pid, wait))
    }

    fn ended_unreaped(&mut self, pid: u32) -> bool {
        self.dropped
            .is_some_and(|(_, sudo, _)| sudo == pid && super::wire::exited_unreaped(pid))
    }

    fn sweep_only(&mut self, account: &str, home: &str) -> Result<(), SweepFail> {
        (self.sweep)(account, home)
    }
}

/// `report.running` out of the daemon's reply to `{"op": "report"}`: the
/// rows, or why there are none (a daemon before the list has no
/// `report.running`, and the chat is then refused: contract C2 (5)).
pub(crate) fn running_of(reply: Result<Value, String>) -> Result<Vec<Value>, String> {
    let reply = reply?;
    reply
        .pointer("/report/running")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| "the daemon's reply has no report.running".to_string())
}

#[cfg(test)]
#[path = "chat_tests.rs"]
mod tests;
