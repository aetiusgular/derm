//! The root helper (contract C5; lane B1, part 3): what
//! `/usr/local/lib/derm/bin/derm-macos-account` runs as root under
//! `sudo -n` before the harness. Its one entry is [`main`]; the dispatch
//! to it from `main.rs` is integration's (R-4; the wiring is in
//! `plans/parallel/acctB_B1.md`, "Requests for integration").
//!
//! [`run`] does the steps in this order behind the [`Host`] seam, so the
//! cloud tests the order and every refusal ([`RealHost`] is the system):
//!
//! 1. clear the inherited environment (C5: it reads no variable);
//! 2. parse and check the arguments [`super::helper_argv`] writes;
//! 3. read the caller's audit user id from the kernel (`getauid`, before
//!    `SessionCreate`; part 2's Research: only root changes it and sudo
//!    only reads it, V by read); refuse root, unset and the account;
//! 4. the account against the registry (C1) and its home;
//! 5. the chat folder's and the store's real paths inside that home;
//! 6. the plan file: `O_NOFOLLOW`, `fstat`, [`launch::plan_file_verdict`]
//!    before a byte is read, [`launch::decode_plan`], the chat token out
//!    ([`launch::split_token`]);
//! 7. `SessionCreate` (C5, B0 R4), and a new session read back;
//! 8. when the daemon's list showed the account idle (`--idle`),
//!    [`super::sweep_and_check`] (C2 (6), with RCHK7-2's job check), its
//!    result, passed or refused, in the system log ([`sweep_log`], I-6)
//!    and the sweep's line (C11). It runs here, as root and before the drop: its
//!    rounds fork children that drop to the account, which the helper
//!    cannot do once it is the account;
//!
//!    8b. still as root, right before the drop, and for a sign-in too: pf
//!    is up and holds the account, and the account is closed
//!    (`agents::macos::install::walls`; C4, C2's start check). Here and not
//!    in step 4, so a wall that is down never keeps the sweep from running;
//! 9. drop to the account for good (groups, gid, uid; ids read back;
//!    `setuid(0)` must fail);
//! 10. C2 (1): the locked default keychain in the new session, as the
//!     account ([`super::keychain_verdict`]);
//! 11. the chat token to `<chat dir>/token`, 0600, written **as the
//!     account** after the sweep (no leftover can read it, and root never
//!     writes into a folder the account controls);
//! 12. [`super::chat_env`];
//! 13. exec `/usr/bin/sandbox-exec -p <C7's profile> <harness> <args>` with
//!     exactly that environment.
//!
//! Any refusal ends the helper with exit 1 and one line on stderr; nothing
//! after the refusing step runs. Part 2 named the order "token file,
//! SessionCreate, drop, keychain, sweep"; steps 8 and 11 move for the
//! reasons above (Look out in the status doc).

use super::launch::{self, account_name_ok, chat_id_ok, inside, plain_abs, store_ok, PlanFile};
use super::sweep::Refused;
use super::sweep_log::{self, SweepLog};
use super::{ChatEnvSpec, KeychainProbe, Swept};

/// Seatbelt's command-line front end (C7).
pub(crate) const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// The helper's checked arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Args {
    pub account: String,
    pub home: String,
    pub chat: String,
    pub chat_dir: String,
    pub store: String,
    pub plan: String,
    pub idle: bool,
    /// The write roots besides the chat folder (each inside the home).
    pub write_roots: Vec<String>,
    /// C7's profile text, built by the helper itself from the checked
    /// parts ([`launch::helper_profile`]; finding F1).
    pub profile: String,
    pub harness: String,
    pub harness_args: Vec<String>,
    /// G2a line 6: the chat's daemon bridge folder (`--bridge`, at most
    /// once), whose socket alone the profile admits; checked against the
    /// caller and on disk by [`check_bridge`].
    pub bridge: Option<String>,
}

/// The account as the registry (C1) and the user database name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Account {
    pub uid: u32,
    pub gid: u32,
    /// Its home, by real path (C3).
    pub home: String,
}

/// What `lstat` read of a path (no link followed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileStat {
    pub regular: bool,
    pub dir: bool,
    pub owner: u32,
    pub mode: u32,
}

/// The system calls the helper makes, in [`run`]'s order.
pub(crate) trait Host {
    /// `lstat(path)`: `Ok(None)` when nothing is there.
    fn lstat(&mut self, path: &str) -> Result<Option<FileStat>, String>;
    /// One line on stdout (`--sweep-only`'s `Swept`).
    fn out(&mut self, line: &str);
    fn clear_env(&mut self);
    /// The caller's audit user id (`getauid`).
    fn audit_uid(&mut self) -> Result<u32, String>;
    /// The account from the registry (C1), checked there.
    fn account(&mut self, name: &str) -> Result<Account, String>;
    fn real_path(&mut self, p: &str) -> Result<String, String>;
    /// Opens `path` with `O_NOFOLLOW | O_NONBLOCK`, `fstat`s it, calls
    /// `check` on what it read and reads the text only when it passes.
    fn read_plan(
        &mut self,
        path: &str,
        check: &dyn Fn(PlanFile) -> Result<(), String>,
    ) -> Result<String, String>;
    /// `SessionCreate(0, 0)`; `Ok(true)` when a new session was read back.
    fn session_create(&mut self) -> Result<bool, String>;
    fn sweep(&mut self, account: &str, uid: u32, gid: u32) -> Result<Swept, Refused>;
    /// One sweep's result to the system log, as root (I-6). Returns
    /// nothing: no log failure passes or refuses a sweep.
    fn log(&mut self, entry: &SweepLog);
    fn drop_to(&mut self, uid: u32, gid: u32) -> Result<(), String>;
    /// `security default-keychain -d user`'s path and `security
    /// show-keychain-info <expected>`'s exit, as the account.
    fn keychain(&mut self, home: &str, expected: &str) -> Result<(String, i32), String>;
    /// G2a line 5, as the account after the drop: the project home made
    /// ready as the chat's `HOME` (`home::prepare_home_at`): its `Library`
    /// folders, the keychain preference file pinning the account's own
    /// keychain, and for Claude Code (`claude`) `.claude.json`'s merge.
    /// Returns the notes to say.
    fn prepare_home(
        &mut self,
        account_home: &str,
        project_home: &str,
        uid: u32,
        claude: bool,
    ) -> Result<Vec<String>, String>;
    fn write_token(&mut self, path: &str, token: &str, uid: u32) -> Result<(), String>;
    /// P3B-R2, as root before the drop: makes `<home>/<rel>`'s last part
    /// a folder of the account's (`uid`, `gid`), 0700, reaching it from
    /// `home` one part at a time with no link followed, each part before
    /// it a folder of the account's at 0700; refuses anything already at
    /// the last part.
    fn make_folder(&mut self, home: &str, rel: &str, uid: u32, gid: u32) -> Result<(), String>;
    /// P3B-R1, as root after a clean sweep (`--sweep-only`): removes every
    /// entry of `<home>/chats` (the chat folders, with their token files
    /// and headers scripts), never `chats` itself; the number of entries
    /// removed, or why not all went ([`remove_chats_at`]).
    fn remove_chats(&mut self, home: &str, uid: u32) -> Result<usize, ChatsErr>;
    /// Claude Code's `otelHeadersHelper` script (contract C5: "its script
    /// in the chat's own folder"), 0700, written as the account as the
    /// token file is.
    fn write_script(&mut self, path: &str, text: &str, uid: u32) -> Result<(), String>;
    /// M15R-3, as the account before the token is written: Claude Code's
    /// settings files in `start`, the folder it starts in, which the
    /// account's chats write, are a note and not a stop (G2b decision 44);
    /// its config folder `<home>/.claude`'s files still refuse
    /// ([`claude_settings_at`]). `Ok` holds the note to say, if any.
    fn claude_settings(&mut self, home: &str, start: &str) -> Result<Option<String>, String>;
    /// `chdir`, as the account, to the folder the harness starts in.
    fn chdir(&mut self, dir: &str) -> Result<(), String>;
    /// One line to the person's terminal (stderr).
    fn say(&mut self, line: &str);
    /// `execve`; returns only on failure, with why.
    fn exec(&mut self, argv: &[String], env: &[(String, String)]) -> String;
    /// As root, right before the drop, for a chat and a sign-in: pf is up
    /// and holds the account (C4), and the account is closed as the
    /// installer left it (C2). `Err` says what is not and what mends it.
    fn walls(&mut self, account: &str, acct: &Account) -> Result<(), String>;
    /// [`super::stage::leave_folder`], as the account, right after the drop.
    fn leave_folder(&mut self) -> Result<(), String>;
    /// G2a line 4, as root, before anything is made or read for the
    /// account: the harness program (one of [`launch::HARNESSES`]) is a
    /// root copy with this derm's pinned bytes, or in a test build its own
    /// stand-in; no pin refuses (`agents::macos::harness_pins`).
    fn harness(&mut self, program: &str) -> Result<(), String>;
    /// G2b PA-13: the build whose readiness table the helper holds a chat
    /// start and a sign-in to (`off::THIS`; a test's host makes its own).
    fn build(&self) -> crate::agents::macos::off::Build<'static>;
    /// G2b PA-3, as root before anything is made for the chat: whether
    /// anything is at `path` (`lstat`, no link followed, never opened).
    fn managed_plist(&mut self, path: &str) -> Result<bool, String>;
    /// G2b PA-3, as root: Codex's forced preferences, read in a fresh
    /// process as the account `uid` (`derm agents macos-codex-prefs`
    /// through derm's run-as): its exit and what it printed.
    fn codex_prefs(&mut self, uid: u32) -> Result<(i32, String), String>;
    /// G2b PA-6 and PA-6b, as the account after the drop, for a Codex chat:
    /// its own Codex home made ready (`run::user::codex_home::ready`): no
    /// `.env` there, no project layer Codex would read for `start` or the
    /// line's `-C` (`cds`) that `codex_project` refuses, and the two links
    /// into the store.
    fn codex_home(
        &mut self,
        account_home: &str,
        codex_home: &str,
        start: &str,
        cds: &[String],
    ) -> Result<(), String>;
}

/// `name`'s entry in the macOS registry (C1): its uid, the file's `gid`
/// and its home, or a refusal naming why (integration I-2).
pub(crate) fn registry_account(
    reg: &crate::run::user::accounts::Registry,
    name: &str,
) -> Result<Account, String> {
    let gid = reg.gid.ok_or_else(|| {
        format!("derm-macos-account: refused: {name}: the registry names no gid (C1)")
    })?;
    let a = reg
        .accounts
        .iter()
        .find(|a| a.name == name)
        .ok_or_else(|| {
            format!("derm-macos-account: refused: {name} is not one of the registry's accounts")
        })?;
    Ok(Account {
        uid: a.uid,
        gid,
        home: a.home.clone(),
    })
}

/// The account's locked keychain (contract C10; lane B2's
/// `agents::macos::install::apply` names it `derm.keychain-db`).
pub(crate) fn expected_keychain(home: &str) -> String {
    crate::agents::macos::install::apply::keychain_path(home)
}

/// The helper's mode words: the first word picks one; anything else is the
/// chat start. A mode word anywhere else is an unknown argument.
pub(crate) const LOGIN: &str = "--login";
pub(crate) const PRESENT: &str = "--present";
pub(crate) const SWEEP_ONLY: &str = "--sweep-only";
/// `--sweep-only`'s exit when the sweep ran clean and the removal of the
/// ended chats' entries left some, each named (p5e, review 2 L2): not "did
/// not finish", since the sweep did.
pub(crate) const SWEPT_LEFT: u8 = 2;

/// Why [`Host::remove_chats`] did not remove every entry of `<home>/chats`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChatsErr {
    /// Nothing was walked: the home, `chats` or its listing refused.
    Refused(String),
    /// The walk ran: `removed` entries went; these were left, each named.
    Left { removed: usize, left: Vec<String> },
}

impl std::fmt::Display for ChatsErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChatsErr::Refused(why) => f.write_str(why),
            ChatsErr::Left { removed, left } => {
                write!(f, "{removed} removed; left: {}", left.join("; "))
            }
        }
    }
}

/// The root-only run-as's words (`run_as.rs`): never the helper's, in
/// any position before `--` (review C1).
const RUN_AS_WORDS: [&str; 3] = ["agents", "macos-run-as", "--run-as"];

/// What [`parse_flags`] read.
struct Parsed {
    single: Vec<String>,
    repeated: Vec<Vec<String>>,
    idle: bool,
    /// The words after `--`, when the mode takes them.
    rest: Vec<String>,
}

fn bad<T>(why: String) -> Result<T, String> {
    Err(format!("derm-macos-account: refused: {why}"))
}

/// Each of `singles` exactly once, each of `repeats` any number of times
/// (at most 64), `--idle` at most once when `idle_ok`; then, when
/// `with_rest`, `--` and at least one word, else the end of the line.
fn parse_flags(
    argv: &[String],
    singles: &[&str],
    repeats: &[&str],
    idle_ok: bool,
    with_rest: bool,
) -> Result<Parsed, String> {
    let mut single: Vec<Option<String>> = vec![None; singles.len()];
    let mut repeated: Vec<Vec<String>> = vec![Vec::new(); repeats.len()];
    let mut idle = false;
    let mut i = 0;
    let rest = loop {
        let Some(a) = argv.get(i) else {
            if with_rest {
                return bad("no `--` before the program".into());
            }
            break Vec::new();
        };
        if RUN_AS_WORDS.contains(&a.as_str()) {
            return bad(format!(
                "{a:?}: the root-only run-as is not the helper's (contract C5)"
            ));
        }
        if a == "--" && with_rest {
            let rest = argv[i + 1..].to_vec();
            if rest.is_empty() {
                return bad("nothing after `--`".into());
            }
            break rest;
        }
        if a == "--idle" && idle_ok {
            if idle {
                return bad("--idle given twice".into());
            }
            idle = true;
            i += 1;
            continue;
        }
        let k = singles.iter().position(|n| n == a);
        let r = repeats.iter().position(|n| n == a);
        if k.is_none() && r.is_none() {
            return bad(format!("unknown argument {a:?}"));
        }
        let Some(v) = argv.get(i + 1) else {
            return bad(format!("{a} has no value"));
        };
        if let Some(k) = k {
            if single[k].is_some() {
                return bad(format!("{a} given twice"));
            }
            single[k] = Some(v.clone());
        } else if let Some(r) = r {
            if repeated[r].len() >= 64 {
                return bad(format!("{a} given more than 64 times"));
            }
            repeated[r].push(v.clone());
        }
        i += 2;
    };
    let mut got = Vec::with_capacity(singles.len());
    for (k, v) in single.into_iter().enumerate() {
        match v {
            Some(v) => got.push(v),
            None => return bad(format!("{} is missing", singles[k])),
        }
    }
    Ok(Parsed {
        single: got,
        repeated,
        idle,
        rest,
    })
}

/// The account name and home every mode takes, checked as text.
fn check_account_home(account: &str, home: &str) -> Result<(), String> {
    if !account_name_ok(account) {
        return bad(format!("{account:?} is not an agent account"));
    }
    if !plain_abs(home) {
        return bad(format!("the home {home:?} is not a plain absolute path"));
    }
    Ok(())
}

/// Parses the chat start's argv (after the program's name): each of
/// `--account --home --chat --chat-dir --store --plan` exactly once,
/// `--write-root`, `--deny-read` and `--port` any number of times,
/// `--idle` at most once, then `--` and the harness with its arguments.
/// The harness is one of C6's harness programs and the profile is built
/// here from the checked parts ([`launch::helper_profile`], finding F1);
/// a `--profile` is an unknown argument. Anything else refuses, naming it.
pub(crate) fn parse_args(argv: &[String]) -> Result<Args, String> {
    const NAMES: [&str; 6] = [
        "--account",
        "--home",
        "--chat",
        "--chat-dir",
        "--store",
        "--plan",
    ];
    let p = parse_flags(
        argv,
        &NAMES,
        &["--write-root", "--deny-read", "--port", "--bridge"],
        true,
        true,
    )?;
    if p.repeated[3].len() > 1 {
        return bad("--bridge given twice".into());
    }
    let bridge = p.repeated[3].first().cloned();
    let [account, home, chat, chat_dir, store, plan]: [String; 6] = p
        .single
        .try_into()
        .map_err(|_| "derm-macos-account: refused".to_string())?;
    let harness = p.rest[0].clone();
    let harness_args = p.rest[1..].to_vec();
    check_account_home(&account, &home)?;
    if !chat_id_ok(&chat) {
        return bad(format!("{chat:?} is not a chat id"));
    }
    for (what, p) in [
        ("chat folder", &chat_dir),
        ("plan file", &plan),
        ("harness", &harness),
    ] {
        if !plain_abs(p) {
            return bad(format!("the {what} {p:?} is not a plain absolute path"));
        }
    }
    if !inside(&chat_dir, &home) {
        return bad(format!("the chat folder {chat_dir:?} is not inside {home}"));
    }
    if !store_ok(&store, &home) {
        return bad(format!(
            "the store {store:?} is not {home}/signin/<harness>"
        ));
    }
    let mut ports = Vec::new();
    for v in &p.repeated[2] {
        match v.parse::<u16>() {
            Ok(n) if v.bytes().all(|b| b.is_ascii_digit()) => ports.push(n),
            _ => return bad(format!("the port {v:?} is not a port number")),
        }
    }
    if harness_args.iter().any(|a| a.contains('\0')) {
        return bad("a harness argument holds a NUL".into());
    }
    let write_roots = p.repeated[0].clone();
    let deny_read = p.repeated[1].clone();
    let profile = launch::helper_profile(
        &chat,
        &chat_dir,
        &home,
        &store,
        &harness,
        &launch::ProfileArgs {
            write_roots: &write_roots,
            deny_read: &deny_read,
            ports: &ports,
            bridge: bridge.as_deref(),
        },
    )?;
    Ok(Args {
        account,
        home,
        chat,
        chat_dir,
        store,
        plan,
        idle: p.idle,
        write_roots,
        profile,
        harness,
        harness_args,
        bridge,
    })
}

/// G2a line 6 (the bridge note section 5 (A), L-5), as root before the
/// drop, by `lstat` (no link followed): the chat's bridge folder is in the
/// caller's own folder under the bridge base (the caller the kernel names,
/// never a uid from the arguments), and the base, that folder, the chat's
/// folder and its socket are what `derm run` and root's install made:
/// the base root's and closed to others' writes; the person's folder and
/// the chat's folder the caller's, 0711; `daemon.sock` a socket of the
/// caller's. Anything else refuses, naming it, so the profile never admits
/// a socket nothing guards.
fn check_bridge(host: &mut dyn Host, a: &Args, caller: u32) -> Result<(), String> {
    let Some(b) = a.bridge.as_deref() else {
        return Ok(());
    };
    let base = crate::run::seatbelt::MAC_BRIDGES;
    let mine = format!("{base}/{caller}");
    if b.rsplit_once('/').map(|(p, _)| p) != Some(mine.as_str()) {
        return bad(format!(
            "the bridge folder {b:?} is not in {mine}, the caller's"
        ));
    }
    let sock = format!("{b}/daemon.sock");
    type Check<'a> = (&'a str, &'a dyn Fn(&FileStat) -> bool, &'a str);
    let checks: [Check<'_>; 4] = [
        (
            base,
            &|st| st.dir && st.owner == 0 && st.mode & 0o022 == 0,
            "a folder of root's that no one else can write",
        ),
        (
            &mine,
            &|st| st.dir && st.owner == caller && st.mode & 0o7777 == 0o711,
            "a folder of the caller's at 0711",
        ),
        (
            b,
            &|st| st.dir && st.owner == caller && st.mode & 0o7777 == 0o711,
            "a folder of the caller's at 0711",
        ),
        (
            &sock,
            &|st| st.owner == caller && st.mode & 0o170000 == 0o140000,
            "a socket of the caller's",
        ),
    ];
    for (path, ok, what) in checks {
        match host.lstat(path)? {
            Some(st) if ok(&st) => {}
            other => return bad(format!("{path} is not {what} ({other:?})")),
        }
    }
    Ok(())
}

/// `--login`'s checked arguments (B3-R3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoginArgs {
    pub account: String,
    pub home: String,
    pub store: String,
    pub store_id: &'static str,
    pub plan: String,
    pub harness: String,
    pub words: Vec<String>,
}

/// `--login --account <a> --home <h> --store <s> --plan <f> -- <harness>
/// <words>` (lane B3's `signin::login_argv`): the harness from C6's list
/// (review C2, the same check as a chat's), the store its own id's.
fn parse_login(argv: &[String]) -> Result<LoginArgs, String> {
    let p = parse_flags(
        argv,
        &["--account", "--home", "--store", "--plan"],
        &[],
        false,
        true,
    )?;
    let [account, home, store, plan]: [String; 4] = p
        .single
        .try_into()
        .map_err(|_| "derm-macos-account: refused".to_string())?;
    check_account_home(&account, &home)?;
    if !plain_abs(&plan) {
        return bad(format!(
            "the plan file {plan:?} is not a plain absolute path"
        ));
    }
    let harness = p.rest[0].clone();
    let (store_id, _) = launch::harness_entry(&harness)?;
    if store != format!("{home}/signin/{store_id}") {
        return bad(format!("the store {store:?} is not {store_id}'s in {home}"));
    }
    let words = p.rest[1..].to_vec();
    if words.iter().any(|w| w.contains('\0')) {
        return bad("a sign-in word holds a NUL".into());
    }
    if !b3_login_line(&account, &home, &harness, &plan, store_id, argv) {
        return bad(format!(
            "the line is not lane B3's sign-in line for {store_id} (its sign-in or sign-out, word \
             for word): the helper runs no other words as {account} without a profile"
        ));
    }
    Ok(LoginArgs {
        account,
        home,
        store,
        store_id,
        plan,
        harness,
        words,
    })
}

/// p3d review 1, R1: whether `argv` (after `--login`) is word for word one
/// of lane B3's own lines for this harness ([`crate::agents::macos::signin::
/// login_argv`], built here again from the same table: the sign-in words
/// of `agents::harness::ALL` or its logout, and for Claude Code its whole
/// `--settings` block). The registry's uid is not on that line, so the
/// account is given a placeholder uid (not 0) to build it; the real one
/// is checked against C1 after the parse.
fn b3_login_line(
    account: &str,
    home: &str,
    harness: &str,
    plan: &str,
    store_id: &str,
    argv: &[String],
) -> bool {
    use crate::agents::macos::signin;
    let Some(slug) = account.strip_prefix("derm-") else {
        return false;
    };
    let Some(h) = crate::agents::harness::ALL
        .iter()
        .find(|h| h.id == store_id)
    else {
        return false;
    };
    let a = crate::agents::registry::Account {
        slug: slug.to_string(),
        name: account.to_string(),
        uid: u32::MAX,
        subscription: String::new(),
        home: home.to_string(),
    };
    let sign_in: Vec<&str> = h.argv.iter().skip(1).copied().collect();
    [sign_in.as_slice(), h.logout].iter().any(|words| {
        signin::login_argv(&signin::LoginSpec {
            account: &a,
            harness: h,
            program: harness,
            words,
            plan,
        })
        .is_ok_and(|line| {
            line.get(4).map(String::as_str) == Some(LOGIN) && line.get(5..) == Some(argv)
        })
    })
}

/// `--present --account <a> --home <h> -- <rel>`: `rel` one of
/// `signin::store_file`'s names (review C3).
fn parse_present(argv: &[String]) -> Result<(String, String, String), String> {
    let p = parse_flags(argv, &["--account", "--home"], &[], false, true)?;
    let [account, home]: [String; 2] = p
        .single
        .try_into()
        .map_err(|_| "derm-macos-account: refused".to_string())?;
    check_account_home(&account, &home)?;
    let known = derm_core::project::layout::SIGNIN_HARNESSES
        .iter()
        .filter_map(|h| crate::agents::macos::signin::store_file(h))
        .any(|f| p.rest.len() == 1 && f == p.rest[0]);
    if !known {
        return bad(format!(
            "{:?} is not a sign-in store file derm asks about",
            p.rest.join(" ")
        ));
    }
    Ok((account, home, p.rest[0].clone()))
}

/// `--sweep-only --account <a> --home <h>`, nothing after.
fn parse_sweep(argv: &[String]) -> Result<(String, String), String> {
    let p = parse_flags(argv, &["--account", "--home"], &[], false, false)?;
    let [account, home]: [String; 2] = p
        .single
        .try_into()
        .map_err(|_| "derm-macos-account: refused".to_string())?;
    check_account_home(&account, &home)?;
    Ok((account, home))
}

/// The chat start (module doc), as before; the line to print.
// The chat start alone, for tests; `main` calls `run_mode`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn run(host: &mut dyn Host, argv: &[String]) -> String {
    run_mode(host, argv).1
}

/// Every mode: the environment cleared first, then the mode the first word
/// names (`--login`, `--present`, `--sweep-only`; anything else the chat
/// start). The exit code and the line for stderr (empty when none).
pub(crate) fn run_mode(host: &mut dyn Host, argv: &[String]) -> (u8, String) {
    host.clear_env();
    let first = argv.first().map(String::as_str);
    let rest = argv.get(1..).unwrap_or(&[]);
    let done = match first {
        Some(LOGIN) => run_login(host, rest),
        Some(PRESENT) => return run_present(host, rest),
        Some(SWEEP_ONLY) => return run_sweep_only(host, rest),
        _ => run_steps(host, argv),
    };
    match done {
        Ok(never) => match never {},
        Err(e) => (1, e),
    }
}

enum Never {}

/// Steps 3 and 4 (module doc), shared by every mode: the caller the
/// kernel names, and the account against the registry with `home`.
fn caller_and_account(
    host: &mut dyn Host,
    account: &str,
    home: &str,
) -> Result<(u32, Account), String> {
    let caller = host.audit_uid()?;
    if caller == 0 || caller == u32::MAX {
        return Err(format!(
            "derm-macos-account: refused: the caller the kernel names (audit uid {caller}) is \
             root or unset"
        ));
    }
    let acct = host.account(account)?;
    if acct.uid == 0 || acct.gid == 0 {
        return Err(format!(
            "derm-macos-account: refused: {account} has uid or group 0"
        ));
    }
    if caller == acct.uid {
        return Err(format!(
            "derm-macos-account: refused: the caller the kernel names (audit uid {caller}) is \
             {account} itself"
        ));
    }
    if acct.home != home {
        return Err(format!(
            "derm-macos-account: refused: {account}'s home is {:?}, not {home:?}",
            acct.home
        ));
    }
    Ok((caller, acct))
}

/// The sweep, as root, and its result, passed or refused, in the system log
/// before anything is printed (I-6). `what` is the entry's mode.
fn swept(host: &mut dyn Host, what: &str, account: &str, acct: &Account) -> Result<Swept, String> {
    let result = host.sweep(account, acct.uid, acct.gid);
    host.log(&sweep_log::entry(what, account, acct.uid, &result));
    result.map_err(|r| r.why)
}

fn same_real_path(host: &mut dyn Host, what: &str, p: &str) -> Result<(), String> {
    let real = host.real_path(p)?;
    if real != p {
        return Err(format!(
            "derm-macos-account: refused: the {what} {p:?} is {real:?} by its real path"
        ));
    }
    Ok(())
}

fn run_steps(host: &mut dyn Host, argv: &[String]) -> Result<Never, String> {
    // 1. (in run_mode) 2.
    let a = parse_args(argv)?;
    // 3, 4. Before SessionCreate.
    let (caller, acct) = caller_and_account(host, &a.account, &a.home)?;
    // G2a line 4: the harness's pin, as root, before anything is made or
    // read for the account.
    host.harness(&a.harness)?;
    // G2b PA-13: then the build's readiness table.
    if let Some(why) = table_refusal(&host.build(), launch::harness_entry(&a.harness)?.0) {
        return Err(why);
    }
    // G2a line 6: the bridge the profile admits is the caller's own.
    check_bridge(host, &a, caller)?;
    // G2b PA-3, as root before anything is made for the chat: managed
    // preferences the harness puts above derm's gate.
    super::managed::refusal(
        host,
        launch::harness_entry(&a.harness)?.0,
        &a.account,
        acct.uid,
    )?;
    // 5. Real paths, as named: the home first; then P3B-R2's folders, made
    // the account's as root before the drop (the person cannot write the
    // account's 0700 home, and the real-path checks need them there); then
    // the rest.
    same_real_path(host, "home", &a.home)?;
    make_chat_folders(host, &a, &acct)?;
    for (what, p) in [("chat folder", &a.chat_dir), ("store", &a.store)] {
        same_real_path(host, what, p)?;
    }
    for w in &a.write_roots {
        same_real_path(host, "write root", w)?;
    }
    // 6.
    let account_uid = acct.uid;
    let check = move |f: PlanFile| launch::plan_file_verdict(f, caller, account_uid);
    let text = host.read_plan(&a.plan, &check)?;
    let (token, plan_env) = launch::split_token(launch::decode_plan(&text)?)?;
    // 7.
    let in_new_session = host.session_create()?;
    if !in_new_session {
        return Err(
            "derm-macos-account: refused: SessionCreate did not give a new security session".into(),
        );
    }
    // 8. As root, before the drop.
    if a.idle {
        let swept = swept(host, &format!("start {}", a.chat), &a.account, &acct)?;
        if let Some(line) = super::start::sweep_line(&a.account, acct.uid, Some(&swept)) {
            host.say(&line);
        }
    }
    // 8b. As root, as late as it can be: pf (C4) and the account (C2).
    host.walls(&a.account, &acct)?;
    // 9. And out of the person's folder (M1-3).
    host.drop_to(acct.uid, acct.gid)?;
    host.leave_folder()?;
    // 10. As the account, in the new session. G2a line 5: the project home
    // is the chat's `HOME`, made ready first (its keychain view, Claude
    // Code's `.claude.json`), so the keychain check sees what the chat sees.
    let claude = launch::harness_entry(&a.harness)?.0 == "claude-code";
    let project_home = project_home(&a);
    let project_home = project_home.as_deref();
    let home = project_home.unwrap_or(&a.home);
    // G2b L-F (design 2.2): a Claude Code chat of a project has its own
    // config folder among its write roots, where its `.claude.json` is
    // merged; with none it refuses (fail safe: Claude Code would have no
    // state folder of its own).
    if claude && project_home.is_some() && claude_config(&a).is_none() {
        return Err(format!(
            "derm-macos-account: refused: a Claude Code chat needs its own config folder, \
             {}/projects/<id>/.claude, among its write roots",
            a.home
        ));
    }
    if let Some(ph) = project_home {
        for note in host.prepare_home(&a.home, ph, acct.uid, claude)? {
            host.say(&note);
        }
    }
    let expected = expected_keychain(&a.home);
    let (default_keychain, show_info_exit) = host.keychain(home, &expected)?;
    super::keychain_verdict(&KeychainProbe {
        in_new_session,
        default_keychain: &default_keychain,
        expected: &expected,
        show_info_exit,
    })?;
    // G2b PA-6 and PA-6b: a Codex chat's own Codex home, as the account,
    // before anything is written for the chat; a Codex chat with none
    // refuses (fail safe: Codex would take a home the chat can write).
    let codex = launch::harness_entry(&a.harness)?.0 == "codex";
    let codex_home = codex_home(&a);
    if codex {
        let Some(ch) = codex_home else {
            return Err(format!(
                "derm-macos-account: refused: a Codex chat needs its own Codex home, \
                 {}/projects/<id>/codex, among its write roots",
                a.home
            ));
        };
        let cds: Vec<String> = crate::run::user::codex_gate::codex_cd(&a.harness_args)
            .into_iter()
            .collect();
        host.codex_home(&a.home, ch, start_folder(&a), &cds)?;
    }
    // G2b decision 40 (b) (design 3.2; L-F fix round 3): a chat of a
    // project has its cache folder among its write roots, made above with
    // the chat's other folders, where `chat_env` points its caches and tool
    // homes; with none it refuses (fail safe: they would name a folder the
    // chat cannot write).
    if let Some(ph) = project_home {
        let want = launch::cache_of(ph);
        if want.is_none() || cache_folder(&a) != want.as_deref() {
            return Err(format!(
                "derm-macos-account: refused: a chat of a project needs its own cache folder, \
                 {}/projects/<id>/cache, among its write roots",
                a.home
            ));
        }
    }
    // 12 before 11: the environment's checks (the token's length, a kept
    // value holding it) refuse before the token is written anywhere.
    let env = super::chat_env(&ChatEnvSpec {
        account: &a.account,
        home: &a.home,
        chat: &a.chat,
        chat_dir: &a.chat_dir,
        project_home,
        codex_home: codex_home.filter(|_| codex),
        store: &a.store,
        token: &token,
        plan_env: &plan_env,
    })?;
    // G2b L-F (decision 44; design 2.3): Claude Code's config folder is
    // `<project>/.claude`, so the folder whose `.claude` the check reads is
    // the project folder; with no project, the account home, as before.
    if claude {
        let cfg_parent = project_home.map_or(a.home.as_str(), launch::project_dir_of);
        if let Some(note) = host.claude_settings(cfg_parent, start_folder(&a))? {
            host.say(&note);
        }
    }
    // 11.
    let token_path = format!("{}/{}", a.chat_dir, launch::TOKEN_FILE);
    host.write_token(&token_path, &token, acct.uid)?;
    // Claude Code's export takes the chat token by `otelHeadersHelper`, a
    // script in the chat's own folder (contract C5), which the person
    // cannot write: the helper writes it here, as the account, beside the
    // token file and under the same wall (every other chat's profile
    // denies the folder). `derm run` names it in the export's `--settings`
    // (`run::wire_export_in`).
    if claude {
        let script = format!("{}/{}", a.chat_dir, launch::OTEL_HELPER_FILE);
        host.write_script(
            &script,
            &derm_daemon::otel_receiver::harness_env::headers_helper_script(&token),
            acct.uid,
        )?;
    }
    // The harness starts in the project's home (else its own folder): the
    // person's folder `derm run` ran in is not the account's to read.
    host.chdir(start_folder(&a))?;
    // 13. The helper's own profile (F1).
    let mut argv = vec![
        SANDBOX_EXEC.to_string(),
        "-p".to_string(),
        a.profile.clone(),
        a.harness.clone(),
    ];
    argv.extend(a.harness_args.iter().cloned());
    Err(format!(
        "derm-macos-account: could not start {}: {}",
        a.harness,
        host.exec(&argv, &env)
    ))
}

/// P3B-R2: the folders a chat start needs inside the account's home, by
/// their parts under it, parents first: `chats`, `chats/<chat>`, its `tmp`
/// (the chat's `TMPDIR`, `launch::chat_env`), and for a project's write
/// roots `projects`, `projects/<id>`, then `projects/<id>/home` (the chat's
/// `HOME`, no write root since G2b decision 40 (b), made here all the same)
/// and each write root: `projects/<id>/work`, Codex's home or Claude
/// Code's config folder with its `shell-snapshots` (design 2.2: each tool
/// command reads its snapshot there, and only Claude Code writes it), and
/// the project's cache folder `projects/<id>/cache` (decision 40 (b),
/// design 3.2; its tools make their own subfolders in it). The
/// parse already held the chat folder and write roots to these shapes
/// ([`launch::chat_folder_and_write_roots`]).
pub(crate) fn chat_folder_parts(a: &Args) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |rel: &str| {
        let mut acc = String::new();
        for part in rel.split('/') {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(part);
            if !out.contains(&acc) {
                out.push(acc.clone());
            }
        }
    };
    let under = |p: &str| p.strip_prefix(&format!("{}/", a.home)).map(str::to_string);
    if let Some(r) = under(&a.chat_dir) {
        add(&format!("{r}/tmp"));
    }
    for w in a.write_roots.iter().filter(|w| **w != a.chat_dir) {
        if let Some(r) = under(w) {
            if let Some((p, _)) = r
                .rsplit_once('/')
                .filter(|(p, _)| p.starts_with("projects/"))
            {
                add(&format!("{p}/home"));
            }
            add(&r);
            if launch::is_claude_config(&a.home, w) {
                add(&format!("{r}/shell-snapshots"));
            }
        }
    }
    out
}

/// P3B-R2 (step 5, as root before the drop): each of
/// [`chat_folder_parts`] is a folder of the account's at 0700, read with
/// `lstat` (no link followed); one not there is made so
/// ([`Host::make_folder`]) and read again. Anything else there (a link, a
/// file, another owner, another mode) refuses, naming it.
fn make_chat_folders(host: &mut dyn Host, a: &Args, acct: &Account) -> Result<(), String> {
    let own = |st: &FileStat| st.dir && st.owner == acct.uid && st.mode & 0o7777 == 0o700;
    for rel in chat_folder_parts(a) {
        let path = format!("{}/{rel}", a.home);
        match host.lstat(&path)? {
            Some(st) if own(&st) => continue,
            Some(st) => {
                return Err(format!(
                    "derm-macos-account: refused: {path} is there and is not a folder of {}'s at \
                     0700 ({st:?})",
                    a.account
                ))
            }
            None => {}
        }
        host.make_folder(&a.home, &rel, acct.uid, acct.gid)?;
        match host.lstat(&path)? {
            Some(st) if own(&st) => {}
            other => {
                return Err(format!(
                    "derm-macos-account: refused: {path} is not a folder of {}'s at 0700 after \
                     it was made ({other:?})",
                    a.account
                ))
            }
        }
    }
    Ok(())
}

/// What a settings file in the chats' own folder may hold. Anything else
/// (`disableAllHooks`, `hooks`, `env`, which could point derm's hook
/// elsewhere) was written by an earlier chat of the project, not by the
/// person, who cannot write there.
const CLAUDE_KEYS: [&str; 2] = ["$schema", "permissions"];
/// The largest settings file [`claude_settings_at`] reads.
const CLAUDE_SETTINGS_MAX: u64 = 1024 * 1024;

/// The plain file at `path`, no link followed at its end and nothing waited
/// on, or `None` where there is none.
fn plain_text(path: &str) -> Result<Option<String>, String> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path);
    let file = match file {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    match file.metadata() {
        Ok(m) if m.is_file() && m.len() <= CLAUDE_SETTINGS_MAX => {}
        _ => return Err("not a plain file of at most 1 MiB".into()),
    }
    let mut text = String::new();
    file.take(CLAUDE_SETTINGS_MAX + 1)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    Ok(Some(text))
}

/// The account's slug in a path under its home, for the refusal's undo
/// line. Since G2a line 5 `home` here is the project home
/// (`<home>/projects/<id>/home`), whose last part is `home`: red run
/// 49490888825 printed `sudo -u derm-home`. Else the last part.
fn account_slug_of(home: &str) -> &str {
    match home.strip_prefix("/private/var/lib/derm/agents/") {
        Some(rest) => rest.split('/').next().unwrap_or_default(),
        None => home.rsplit('/').next().unwrap_or_default(),
    }
}

/// M15R-3: `derm run`'s own check reads the person's folder, but the harness
/// starts in `start`. G2b decision 44 (PA-5, design 2.3; 0.2.1's L-3):
/// Claude Code reads none of `start`'s settings files any more
/// (`--setting-sources=`, `wire::claude_words`), and a stop over one would
/// only let a chat block every later start, so a file there is a note and
/// not a stop, as Linux 0.2.1 notes the chat folder's
/// (`claude_gate::old_settings_note`). Each of `start`'s two Claude Code
/// settings files must be missing, or a plain file holding only
/// [`CLAUDE_KEYS`], else the note names it and why. Then derm's own check
/// on Claude Code's config folder, `home`'s `.claude` (`home` is the
/// project folder, `<home>/projects/<id>`, whose `.claude` is the chat's
/// `CLAUDE_CONFIG_DIR`; design 2.2), which only Claude Code writes, still
/// refuses (`ChatOf::AccountHome`): its user file, and its copy of an
/// organization's settings, which must be missing or empty (C41 review,
/// A-1; design 2.3 (c)). A file written after this, during the chat, is
/// not seen (as on Linux). `Ok` holds the note, if any.
pub(crate) fn claude_settings_at(home: &str, start: &str) -> Result<Option<String>, String> {
    // As the account, never as root: `.claude` may be a link a chat made.
    let slug = account_slug_of(home);
    let mut noted: Vec<(String, String)> = Vec::new();
    for name in ["settings.json", "settings.local.json"] {
        let path = format!("{start}/.claude/{name}");
        let why = match plain_text(&path) {
            Ok(Some(text)) => match serde_json::from_str::<serde_json::Value>(&text) {
                Ok(serde_json::Value::Object(o)) => o
                    .keys()
                    .find(|k| !CLAUDE_KEYS.contains(&k.as_str()))
                    .map(|k| format!("sets {:?}", super::sweep_log::clean(k, 60))),
                _ => Some("is not a JSON object".to_string()),
            },
            Ok(None) => None,
            Err(why) => Some(format!("cannot be read ({why})")),
        };
        if let Some(why) = why {
            noted.push((path, why));
        }
    }
    use crate::run::claude_gate::{check_settings_files, org_settings_refusal, ChatOf};
    let org = format!("{home}/.claude/{}", crate::run::claude_gate::ORG_SETTINGS);
    org_settings_refusal(&org, "", plain_text(&org))
        .map_err(|e| format!("derm-macos-account: refused: {e}"))?;
    check_settings_files(home.as_ref(), None, start.as_ref(), ChatOf::AccountHome)
        .map_err(|e| format!("derm-macos-account: refused: {e}"))?;
    if noted.is_empty() {
        return Ok(None);
    }
    let what: Vec<String> = noted.iter().map(|(p, why)| format!("{p} {why}")).collect();
    let paths: Vec<&str> = noted.iter().map(|(p, _)| p.as_str()).collect();
    Ok(Some(format!(
        "derm-macos-account: a note, not a stop: {}. Claude Code does not read a project's \
         settings files in a macOS account chat (--setting-sources=, G2b decision 44), so the \
         chat starts; an earlier chat of this project may have written it; to remove it: sudo \
         -u derm-{slug} rm -f {}",
        what.join("; "),
        paths.join(" ")
    )))
}

/// G2b decision 40 (b): the chat's working folder, its write root
/// `<home>/projects/<id>/work` (the parse held it to that form), if any.
fn work_folder(a: &Args) -> Option<&str> {
    a.write_roots
        .iter()
        .find(|w| **w != a.chat_dir && launch::is_work(&a.home, w))
        .map(String::as_str)
}

/// G2a line 5: the chat's project home, its `HOME`, `<home>/projects/<id>/
/// home` beside its working folder (G2b decision 40 (b): write-denied, and
/// no write root), if it has one.
fn project_home(a: &Args) -> Option<String> {
    work_folder(a).map(|w| format!("{}/home", launch::project_dir_of(w)))
}

/// G2b L-F (design 2.2): a Claude Code chat's config folder write root,
/// `<home>/projects/<id>/.claude`, if any.
fn claude_config(a: &Args) -> Option<&str> {
    a.write_roots
        .iter()
        .find(|w| launch::is_claude_config(&a.home, w))
        .map(String::as_str)
}

/// G2b decision 40 (b): the chat's cache folder write root,
/// `<home>/projects/<id>/cache`, if any (the parse held it beside its own
/// project's working folder, at most one).
fn cache_folder(a: &Args) -> Option<&str> {
    a.write_roots
        .iter()
        .find(|w| launch::is_cache(&a.home, w))
        .map(String::as_str)
}

/// G2b PA-6: a Codex chat's own Codex home write root, if any.
fn codex_home(a: &Args) -> Option<&str> {
    a.write_roots
        .iter()
        .find(|w| launch::is_codex_home(&a.home, w))
        .map(String::as_str)
}

/// The folder the harness starts in: the project's working folder (G2b
/// decision 40 (b)), else the chat's own folder.
fn start_folder(a: &Args) -> &str {
    work_folder(a).unwrap_or(&a.chat_dir)
}

/// `--login` (B3-R3; review C2): every check a chat start makes that a
/// sign-in has (the caller, the account and its home against C1, real
/// paths, the store a 0700 folder of the account's, the plan file by
/// [`launch::plan_file_verdict`]), then S, D, the keychain check, and the
/// harness exec'd with [`launch::login_env`] of the plan. No chat, no
/// sweep, no token, no profile (B3 Look out 0d).
fn run_login(host: &mut dyn Host, argv: &[String]) -> Result<Never, String> {
    let a = parse_login(argv)?;
    let (caller, acct) = caller_and_account(host, &a.account, &a.home)?;
    // G2a line 4: as a chat's.
    host.harness(&a.harness)?;
    // G2b PA-13: a sign-in, as a chat's; a sign-out stays on in every
    // build (C18 (b)).
    let signs_out = crate::agents::harness::find(a.store_id)
        .is_some_and(|h| !h.logout.is_empty() && ends_with(&a.words, h.logout));
    if !signs_out {
        if let Some(why) = table_refusal(&host.build(), a.store_id) {
            return Err(why);
        }
    }
    same_real_path(host, "home", &a.home)?;
    same_real_path(host, "store", &a.store)?;
    match host.lstat(&a.store)? {
        Some(st) if st.dir && st.owner == acct.uid && st.mode & 0o7777 == 0o700 => {}
        other => {
            return Err(format!(
            "derm-macos-account: refused: the store {} is not a 0700 folder of {}'s ({other:?})",
            a.store, a.account
        ))
        }
    }
    let account_uid = acct.uid;
    let check = move |f: PlanFile| launch::plan_file_verdict(f, caller, account_uid);
    let text = host.read_plan(&a.plan, &check)?;
    let env = launch::login_env(
        &a.account,
        &a.home,
        &a.store,
        a.store_id,
        &launch::decode_plan(&text)?,
    )?;
    let in_new_session = host.session_create()?;
    if !in_new_session {
        return Err(
            "derm-macos-account: refused: SessionCreate did not give a new security session".into(),
        );
    }
    // As a chat's 8b: a sign-in has no profile, so pf alone holds it.
    host.walls(&a.account, &acct)?;
    host.drop_to(acct.uid, acct.gid)?;
    // M1-3: the harness signs in there (`stage::EMPTY_FOLDER` says why not
    // in the account's home or store).
    host.leave_folder()?;
    let expected = expected_keychain(&a.home);
    let (default_keychain, show_info_exit) = host.keychain(&a.home, &expected)?;
    super::keychain_verdict(&KeychainProbe {
        in_new_session,
        default_keychain: &default_keychain,
        expected: &expected,
        show_info_exit,
    })?;
    let mut x = vec![a.harness.clone()];
    x.extend(a.words.iter().cloned());
    Err(format!(
        "derm-macos-account: could not start {}: {}",
        a.harness,
        host.exec(&x, &env)
    ))
}

/// `--present` (B3-R3; review C3): the caller and the account checked,
/// the drop (no session: no account code runs), then `lstat` of
/// `<home>/<rel>` as the account. Exit 0 for a regular file, 3 for
/// nothing there, 1 otherwise. Never an open, never an exec.
fn run_present(host: &mut dyn Host, argv: &[String]) -> (u8, String) {
    let mut go = || -> Result<u8, String> {
        let (account, home, rel) = parse_present(argv)?;
        let (_, acct) = caller_and_account(host, &account, &home)?;
        same_real_path(host, "home", &home)?;
        host.drop_to(acct.uid, acct.gid)?;
        host.leave_folder()?;
        // p3d review 1, R6: `signin` and `signin/<h>` are the account's own
        // 0700 folders, not links, before the file's `lstat` (which follows
        // the folders on the way). A folder not there: no file (3).
        let mut folder = home.clone();
        for part in rel.split('/').take(2) {
            folder = format!("{folder}/{part}");
            match host.lstat(&folder)? {
                None => return Ok(3),
                Some(st) if st.dir && st.owner == acct.uid && st.mode & 0o7777 == 0o700 => {}
                Some(_) => return Ok(1),
            }
        }
        Ok(match host.lstat(&format!("{home}/{rel}"))? {
            Some(st) if st.regular => 0,
            None => 3,
            Some(_) => 1,
        })
    };
    match go() {
        Ok(code) => (code, String::new()),
        Err(e) => (1, e),
    }
}

/// `--sweep-only` (I-3, C2 (6)'s hygiene at the end of the account's last
/// chat; review C4): the caller and the account checked, then
/// [`super::sweep_and_check`] as root with **no** `SessionCreate` (the
/// sweep needs no session: `launchctl bootout user/<uid>` names its
/// domain, `kill` and the process lists go by uid; so no fork follows a
/// `SessionCreate` here). Its `Swept` is one JSON line on stdout, the
/// sweep's line on stderr; exit 0, or 1 with the refusal. The result is in
/// the system log too, passed or refused (I-6). The caller holds the
/// per-account lock (`lock.rs`) and read the daemon's list again under it.
///
/// P3B-R1 (C7's open chat folders; p4a review 2 L5): after a clean sweep,
/// and only then, every entry of `<home>/chats` goes
/// ([`Host::remove_chats`]): the chat folders with their token files and
/// `otel-headers.sh`. The sweep's check has just read no process of the
/// account left (C2 (6) step 3), so none is reading them; the mode takes no
/// new argument (the account is idle, so every chat folder is an ended
/// chat's). A removal that does not finish exits 1, naming it, after the
/// sweep's lines (the sweep ran). Entries the walk left (a folder deeper
/// than its bound, another owner's, a link it will not follow) exit
/// [`SWEPT_LEFT`] with "swept; N entries left: ..." (p5e): the sweep and
/// the rest of the removal did finish.
fn run_sweep_only(host: &mut dyn Host, argv: &[String]) -> (u8, String) {
    let mut go = || -> Result<(String, String, u32), String> {
        let (account, home) = parse_sweep(argv)?;
        let (_, acct) = caller_and_account(host, &account, &home)?;
        same_real_path(host, "home", &home)?;
        let swept = swept(host, "sweep-only", &account, &acct)?;
        let line = serde_json::json!({
            "account": account,
            "uid": acct.uid,
            "rounds": swept.rounds,
            "bootout": swept.bootout,
            "jobs": swept.jobs,
        })
        .to_string();
        host.out(&line);
        if let Some(l) = super::start::sweep_line(&account, acct.uid, Some(&swept)) {
            host.say(&l);
        }
        Ok((account, home, acct.uid))
    };
    let (account, home, uid) = match go() {
        Ok(a) => a,
        Err(e) => return (1, e),
    };
    match host.remove_chats(&home, uid) {
        Ok(n) => {
            host.say(&format!(
                "derm-macos-account: {account}: removed {n} entries of ended chats from \
                 {home}/chats (their folders, token files and headers scripts)"
            ));
            (0, String::new())
        }
        Err(ChatsErr::Refused(why)) => (
            1,
            format!(
                "derm-macos-account: {account} is swept, but its ended chats' folders were not \
                 removed from {home}/chats: {why}"
            ),
        ),
        Err(ChatsErr::Left { removed, left }) => (
            SWEPT_LEFT,
            format!(
                "derm-macos-account: {account}: swept; {} entries left in {home}/chats \
                 ({removed} removed): {}",
                left.len(),
                left.join("; ")
            ),
        ),
    }
}

/// The macOS registry (C1), as root: root's file at its real path, every
/// folder from `/` root's and none a link (integration I-2 / R-4).
pub(crate) fn load_macos_registry() -> Result<crate::run::user::accounts::Registry, String> {
    use crate::agents::macos::install::{agents_path, Os};
    crate::run::user::accounts::load_registry(
        std::path::Path::new(agents_path(Os::MacOs)),
        std::path::Path::new("/"),
        0,
        Os::MacOs,
    )
    .map_err(|why| format!("derm-macos-account: refused: the registry: {why}"))
}

/// The helper's entry (`main.rs` dispatches to it when the program runs
/// as `derm-macos-account`; R-4): `args` are the arguments after the
/// program's name. Exit 1 with one line on stderr on any refusal;
/// `--present` and `--sweep-only` exit as their docs say.
pub(crate) fn main(args: &[String]) -> std::process::ExitCode {
    use crate::agents::macos::off;
    if !off::THIS.any() {
        if let Some(why) = off_refusal(&off::THIS, args) {
            eprintln!("{why}");
            return std::process::ExitCode::from(1);
        }
    }
    let mut host = RealHost;
    let (code, why) = run_mode(&mut host, args);
    if !why.is_empty() {
        eprintln!("{why}");
    }
    std::process::ExitCode::from(code)
}

/// G2b PA-13: the helper's refusal of a line build `b` does not open. In a
/// build that opens no account, every line but [`stays_on`]'s, before any
/// step ([`main`]); else a chat start or a sign-in of a harness `b` does
/// not open ([`table_refusal`], which the chat start and the sign-in run
/// right after the harness's pin check; a sign-out stays on). A line that
/// does not parse is left to the mode's own parse, which refuses it.
pub(crate) fn off_refusal(
    b: &crate::agents::macos::off::Build<'_>,
    args: &[String],
) -> Option<String> {
    if stays_on(args) {
        return None;
    }
    if !b.any() {
        return Some(format!(
            "derm-macos-account: refused: {}",
            crate::agents::macos::off::NOT_READY
        ));
    }
    let id = match args.first().map(String::as_str) {
        Some(LOGIN) => parse_login(&args[1..]).ok().map(|a| a.store_id),
        _ => parse_args(args)
            .ok()
            .and_then(|a| launch::harness_entry(&a.harness).ok().map(|(id, _)| id)),
    };
    id.and_then(|id| table_refusal(b, id))
}

/// G2b PA-13: a chat start or a sign-in of harness `id` that build `b`
/// does not open.
pub(crate) fn table_refusal(b: &crate::agents::macos::off::Build<'_>, id: &str) -> Option<String> {
    (!b.opens(id)).then(|| format!("derm-macos-account: refused: {}", b.not_ready(id)))
}

/// What the helper still does while macOS accounts are off (C18 (b)): the
/// two modes that start no harness, and a sign-out. A chat start, a sign-in
/// and a line that does not parse are refused.
pub(crate) fn stays_on(args: &[String]) -> bool {
    match args.first().map(String::as_str) {
        Some(PRESENT | SWEEP_ONLY) => true,
        // `parse_login` takes only lane B3's lines, word for word.
        Some(LOGIN) => parse_login(&args[1..]).is_ok_and(|a| {
            crate::agents::harness::ALL.iter().any(|h| {
                h.id == a.store_id && !h.logout.is_empty() && ends_with(&a.words, h.logout)
            })
        }),
        _ => false,
    }
}

fn ends_with(words: &[String], tail: &[&str]) -> bool {
    words.len() >= tail.len() && words[words.len() - tail.len()..].iter().eq(tail.iter())
}

/// `S_ISREG` (`mode_t` is a `u16` on macOS, a `u32` on Linux).
fn is_regular(mode: libc::mode_t) -> bool {
    mode & libc::S_IFMT == libc::S_IFREG
}

/// `mode_t` widened to `u32` (a no-op on Linux, where it is one).
#[allow(clippy::useless_conversion)]
fn mode_bits(mode: libc::mode_t) -> u32 {
    u32::from(mode)
}

/// The system, as root under `sudo -n` on macOS. On any other system
/// every macOS-only step refuses.
pub(crate) struct RealHost;

impl Host for RealHost {
    fn build(&self) -> crate::agents::macos::off::Build<'static> {
        crate::agents::macos::off::THIS
    }

    fn lstat(&mut self, path: &str) -> Result<Option<FileStat>, String> {
        use std::os::unix::fs::MetadataExt as _;
        match std::fs::symlink_metadata(path) {
            Ok(m) => Ok(Some(FileStat {
                regular: m.file_type().is_file(),
                dir: m.file_type().is_dir(),
                owner: m.uid(),
                mode: m.mode(),
            })),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("derm-macos-account: refused: lstat {path:?}: {e}")),
        }
    }
    fn out(&mut self, line: &str) {
        println!("{line}");
    }
    fn clear_env(&mut self) {
        super::stage::clear_env();
    }

    fn audit_uid(&mut self) -> Result<u32, String> {
        super::stage::audit_uid()
    }

    fn account(&mut self, name: &str) -> Result<Account, String> {
        registry_account(&load_macos_registry()?, name)
    }

    fn real_path(&mut self, p: &str) -> Result<String, String> {
        std::fs::canonicalize(p)
            .map_err(|e| format!("derm-macos-account: refused: {p:?}: {e}"))
            .and_then(|r| {
                r.into_os_string()
                    .into_string()
                    .map_err(|_| format!("derm-macos-account: refused: {p:?} is not UTF-8"))
            })
    }

    fn read_plan(
        &mut self,
        path: &str,
        check: &dyn Fn(PlanFile) -> Result<(), String>,
    ) -> Result<String, String> {
        use std::io::Read as _;
        use std::os::fd::FromRawFd as _;
        let c = std::ffi::CString::new(path)
            .map_err(|_| "derm-macos-account: refused: the plan path holds a NUL".to_string())?;
        // SAFETY: a NUL-terminated path; the descriptor is owned below.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(format!(
                "derm: the plan file is refused: {path}: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: fd is ours and open.
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        // SAFETY: an all-zero stat is a valid out-parameter.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fd is open; st is a valid out-parameter.
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return Err(format!(
                "derm: the plan file is refused: fstat: {}",
                std::io::Error::last_os_error()
            ));
        }
        check(PlanFile {
            regular: is_regular(st.st_mode),
            owner: st.st_uid,
            mode: mode_bits(st.st_mode),
            size: st.st_size as u64,
        })?;
        let mut text = String::new();
        (&mut file)
            .take(launch::PLAN_MAX + 1)
            .read_to_string(&mut text)
            .map_err(|e| format!("derm: the plan file is refused: {e}"))?;
        if text.len() as u64 > launch::PLAN_MAX {
            return Err("derm: the plan file is refused: it grew past its limit".into());
        }
        Ok(text)
    }

    fn session_create(&mut self) -> Result<bool, String> {
        super::stage::fresh_session()
    }

    fn sweep(&mut self, account: &str, uid: u32, gid: u32) -> Result<Swept, Refused> {
        super::sweep::run(account, uid, gid)
    }

    fn log(&mut self, entry: &SweepLog) {
        sweep_log::send(entry);
    }

    fn drop_to(&mut self, uid: u32, gid: u32) -> Result<(), String> {
        super::stage::drop_to(uid, gid)
    }

    fn keychain(&mut self, home: &str, expected: &str) -> Result<(String, i32), String> {
        let run = |args: &[&str]| {
            std::process::Command::new("/usr/bin/security")
                .args(args)
                .env_clear()
                .env("HOME", home)
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .stdin(std::process::Stdio::null())
                .output()
                .map_err(|e| format!("derm-macos-account: refused: security not run: {e}"))
        };
        let d = run(&["default-keychain", "-d", "user"])?;
        if !d.status.success() {
            return Err(format!(
                "derm-macos-account: refused: security default-keychain -d user: {}",
                d.status
            ));
        }
        let path = String::from_utf8_lossy(&d.stdout)
            .trim()
            .trim_matches('"')
            .to_string();
        let i = run(&["show-keychain-info", expected])?;
        Ok((path, i.status.code().unwrap_or(-1)))
    }

    fn prepare_home(
        &mut self,
        account_home: &str,
        project_home: &str,
        uid: u32,
        claude: bool,
    ) -> Result<Vec<String>, String> {
        super::home::prepare_home_at(
            account_home,
            project_home,
            uid,
            &expected_keychain(account_home),
            claude,
            &mut super::home::run_security,
        )
    }

    fn write_token(&mut self, path: &str, token: &str, uid: u32) -> Result<(), String> {
        write_own(path, token, uid, 0o600)
    }

    fn write_script(&mut self, path: &str, text: &str, uid: u32) -> Result<(), String> {
        write_own(path, text, uid, 0o700)
    }

    fn make_folder(&mut self, home: &str, rel: &str, uid: u32, gid: u32) -> Result<(), String> {
        make_folder_at(home, rel, uid, gid)
    }

    fn remove_chats(&mut self, home: &str, uid: u32) -> Result<usize, ChatsErr> {
        remove_chats_at(home, uid)
    }

    fn claude_settings(&mut self, home: &str, start: &str) -> Result<Option<String>, String> {
        claude_settings_at(home, start)
    }

    fn chdir(&mut self, dir: &str) -> Result<(), String> {
        std::env::set_current_dir(dir)
            .map_err(|e| format!("derm-macos-account: refused: chdir {dir:?}: {e}"))
    }

    fn say(&mut self, line: &str) {
        eprintln!("{line}");
    }

    fn exec(&mut self, argv: &[String], env: &[(String, String)]) -> String {
        super::stage::exec_clean(argv, env)
    }

    fn walls(&mut self, account: &str, acct: &Account) -> Result<(), String> {
        crate::agents::macos::install::walls::both_up(account, acct.uid, acct.gid)
            .map_err(|e| format!("derm-macos-account: refused: {e}"))
    }

    fn leave_folder(&mut self) -> Result<(), String> {
        super::stage::leave_folder()
    }

    fn harness(&mut self, program: &str) -> Result<(), String> {
        use crate::agents::macos::harness_pins::{check_installed, Trust};
        check_installed(std::path::Path::new(program), &Trust::real())
            .map_err(|e| format!("derm-macos-account: refused: {e}"))
    }
    fn managed_plist(&mut self, path: &str) -> Result<bool, String> {
        self.lstat(path).map(|st| st.is_some())
    }
    fn codex_prefs(&mut self, uid: u32) -> Result<(i32, String), String> {
        use crate::agents::macos::install::apply::SessionDrop as _;
        let argv = super::managed::codex_prefs_argv();
        let ran = super::run_as::FreshDrop.run_as(uid, &argv, None);
        Ok((ran.code, ran.out))
    }
    fn codex_home(
        &mut self,
        account_home: &str,
        codex_home: &str,
        start: &str,
        cds: &[String],
    ) -> Result<(), String> {
        crate::run::user::codex_home::ready(account_home, codex_home, start, cds)
            .map_err(|e| format!("derm-macos-account: refused: {e}"))
    }
}

/// `open(at, name, O_DIRECTORY | O_NOFOLLOW)` and its `fstat`: `Ok(None)`
/// when nothing is there.
fn open_dir_at(at: libc::c_int, name: &str) -> Result<Option<(libc::c_int, libc::stat)>, String> {
    let c = std::ffi::CString::new(name)
        .map_err(|_| "derm-macos-account: refused: a folder name holds a NUL".to_string())?;
    // SAFETY: a NUL-terminated name; `at` is an open folder or AT_FDCWD.
    let fd = unsafe {
        libc::openat(
            at,
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(format!(
            "derm-macos-account: refused: {name:?} is not a folder reached without a link: {e}"
        ));
    }
    // SAFETY: an all-zero stat is a valid out-parameter; fd is open.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        let e = std::io::Error::last_os_error();
        // SAFETY: fd is ours.
        unsafe { libc::close(fd) };
        return Err(format!("derm-macos-account: refused: fstat {name:?}: {e}"));
    }
    Ok(Some((fd, st)))
}

/// Whether an `fstat` is a folder this process just made: a folder of its
/// effective uid (root's, in the helper) with no folder inside (`st_nlink`
/// 2: itself and `.`).
fn just_made(st: &libc::stat) -> bool {
    // SAFETY: geteuid cannot fail.
    let maker = unsafe { libc::geteuid() };
    mode_bits(st.st_mode) & mode_bits(libc::S_IFMT) == mode_bits(libc::S_IFDIR)
        && st.st_uid == maker
        && st.st_nlink == 2
}

/// Whether an `fstat` is a folder of `uid`'s at exactly 0700.
fn own_private_dir(st: &libc::stat, uid: u32) -> bool {
    mode_bits(st.st_mode) & mode_bits(libc::S_IFMT) == mode_bits(libc::S_IFDIR)
        && st.st_uid == uid
        && mode_bits(st.st_mode) & 0o7777 == 0o700
}

/// [`Host::make_folder`] on the system (P3B-R2): `home` opened with no
/// link followed and checked the account's; each part of `rel` before the
/// last opened from its parent's descriptor (`openat`, `O_NOFOLLOW`) and
/// checked the account's at 0700; the last made with `mkdirat` (an entry
/// already there refuses), opened the same way, given to the account
/// (`fchown`, `fchmod 0700` on the descriptor) and read back. Root never
/// follows a path the account could swap: every step goes by descriptor.
fn make_folder_at(home: &str, rel: &str, uid: u32, gid: u32) -> Result<(), String> {
    make_folder_at_with(home, rel, uid, gid, &mut || {})
}

/// [`make_folder_at`] with `between` run after `mkdirat` and before the
/// new entry is opened: the window an account process could swap it in
/// (tests only pass one that does).
fn make_folder_at_with(
    home: &str,
    rel: &str,
    uid: u32,
    gid: u32,
    between: &mut dyn FnMut(),
) -> Result<(), String> {
    struct Fd(libc::c_int);
    impl Drop for Fd {
        fn drop(&mut self) {
            // SAFETY: the descriptor is ours and open.
            unsafe { libc::close(self.0) };
        }
    }
    let refuse = |what: &str| {
        Err(format!(
            "derm-macos-account: refused: {home}/{rel}: {what} is not a folder of the account's \
             at 0700"
        ))
    };
    let parts: Vec<&str> = rel.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == ".." || p.contains('\0'))
    {
        return refuse("a part of the path");
    }
    let Some((top, top_st)) = open_dir_at(libc::AT_FDCWD, home)? else {
        return refuse("the home");
    };
    let mut at = Fd(top);
    if top_st.st_uid != uid {
        return refuse("the home");
    }
    let (last, before) = parts.split_last().expect("one part at least");
    for p in before {
        let Some((fd, st)) = open_dir_at(at.0, p)? else {
            return refuse(p);
        };
        at = Fd(fd);
        if !own_private_dir(&st, uid) {
            return refuse(p);
        }
    }
    let c = std::ffi::CString::new(*last)
        .map_err(|_| "derm-macos-account: refused: a folder name holds a NUL".to_string())?;
    // SAFETY: a NUL-terminated name; `at` is an open folder.
    if unsafe { libc::mkdirat(at.0, c.as_ptr(), 0o700) } != 0 {
        return Err(format!(
            "derm-macos-account: refused: mkdir {home}/{rel}: {}",
            std::io::Error::last_os_error()
        ));
    }
    between();
    let Some((fd, fresh)) = open_dir_at(at.0, last)? else {
        return refuse(last);
    };
    let made = Fd(fd);
    // Review 1 I1, review 2 L2: the entry opened is the one just made, or
    // root gives nothing away: a folder of the maker's (root, in the
    // helper) with no folder inside (`st_nlink` 2), else refuse.
    if !just_made(&fresh) {
        return refuse(last);
    }
    // SAFETY: `made` is an open folder of ours (root's, just made).
    if unsafe { libc::fchown(made.0, uid, gid) } != 0 || unsafe { libc::fchmod(made.0, 0o700) } != 0
    {
        return Err(format!(
            "derm-macos-account: refused: {home}/{rel}: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: an all-zero stat is a valid out-parameter; `made` is open.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(made.0, &mut st) } != 0 || !own_private_dir(&st, uid) {
        return refuse(last);
    }
    Ok(())
}

/// How many folders below `<home>/chats` the removal goes (P3B-R1). A
/// safety bound on root's recursion and open descriptors: a folder deeper
/// than this is named and left ([`ChatsErr::Left`], exit [`SWEPT_LEFT`]).
const CHATS_DEPTH: usize = 32;

/// A descriptor this module opened, closed on drop.
struct OwnedDirFd(libc::c_int);
impl Drop for OwnedDirFd {
    fn drop(&mut self) {
        // SAFETY: the descriptor is ours and open.
        unsafe { libc::close(self.0) };
    }
}

/// Whether an `fstat` is a folder.
fn is_dir_stat(st: &libc::stat) -> bool {
    mode_bits(st.st_mode) & mode_bits(libc::S_IFMT) == mode_bits(libc::S_IFDIR)
}

/// `errno = 0`, so that a `NULL` from `readdir` tells its end from its
/// error (POSIX `readdir`; Rust std 1.97.0 `library/std/src/sys/fs/unix.rs:
/// 876-888` does the same).
fn clear_errno() {
    // SAFETY: errno is this thread's own int.
    #[cfg(target_vendor = "apple")]
    unsafe {
        *libc::__error() = 0
    };
    // SAFETY: errno is this thread's own int.
    #[cfg(not(target_vendor = "apple"))]
    unsafe {
        *libc::__errno_location() = 0
    };
}

/// The user flags that stop even root from removing an entry or a name in
/// a folder (XNU 12377.121.6 `bsd/vfs/vfs_subr.c:9033-9061`
/// `vnode_immutable`, `:10149-10162`: a folder's flags veto the delete of
/// its entries); the owner may clear them (`bsd/man/man2/chflags.2:89-95`).
#[cfg(target_vendor = "apple")]
const USER_LOCKS: u32 = libc::UF_IMMUTABLE | libc::UF_APPEND;

/// Clears [`USER_LOCKS`] on the open entry `fd`, whose `fstat` is `st`
/// (macOS; p5e, review 2 L2). The caller has checked `st` is the
/// account's. Root may (`chflags.2:89-95`); `fchflags` goes by the
/// descriptor, so no path is followed. As Apple's `rm` does as root
/// (file_cmds `rm/rm.c:269-274, 296-300` at `659a8a3`), an entry with a
/// system flag (`schg`/`sappnd`, root's own) is left as it is: its
/// removal then fails and names it.
#[cfg(target_vendor = "apple")]
fn clear_user_flags(fd: libc::c_int, st: &libc::stat) -> Result<(), String> {
    let set = st.st_flags & USER_LOCKS;
    if set == 0 || st.st_flags & (libc::SF_IMMUTABLE | libc::SF_APPEND) != 0 {
        return Ok(());
    }
    // SAFETY: fd is open.
    if unsafe { libc::fchflags(fd, st.st_flags & !set) } != 0 {
        return Err(format!(
            "its uchg/uappnd flags could not be cleared: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// No user flags off macOS.
#[cfg(not(target_vendor = "apple"))]
fn clear_user_flags(_fd: libc::c_int, _st: &libc::stat) -> Result<(), String> {
    Ok(())
}

/// A file entry of `at` with [`USER_LOCKS`] set (macOS): only a regular
/// file of the account's, opened from `at` with `O_NOFOLLOW` (a link is
/// never opened; `O_NONBLOCK`, so nothing swapped in blocks), checked the
/// same file (`st_dev`, `st_ino`) and still the account's, then its flags
/// cleared by descriptor. Anything else is left as it is; its `unlinkat`
/// then fails and names it.
#[cfg(target_vendor = "apple")]
fn clear_file_flags(
    at: libc::c_int,
    name: &std::ffi::CStr,
    st: &libc::stat,
    uid: u32,
) -> Result<(), String> {
    if st.st_flags & USER_LOCKS == 0 || st.st_uid != uid || !is_regular(st.st_mode) {
        return Ok(());
    }
    // SAFETY: at is open; name is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            at,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "not opened to clear its flags: {}",
            std::io::Error::last_os_error()
        ));
    }
    let file = OwnedDirFd(fd);
    // SAFETY: an all-zero stat is a valid out-parameter; file is open.
    let mut now: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(file.0, &mut now) } != 0 {
        return Err(format!("fstat: {}", std::io::Error::last_os_error()));
    }
    if now.st_dev != st.st_dev
        || now.st_ino != st.st_ino
        || now.st_uid != uid
        || !is_regular(now.st_mode)
    {
        return Err("changed since it was read, left".to_string());
    }
    clear_user_flags(file.0, &now)
}

/// No user flags off macOS.
#[cfg(not(target_vendor = "apple"))]
fn clear_file_flags(
    _at: libc::c_int,
    _name: &std::ffi::CStr,
    _st: &libc::stat,
    _uid: u32,
) -> Result<(), String> {
    Ok(())
}

/// `readdir`, or a test's stand-in for it.
type ReadDir<'a> = &'a mut dyn FnMut(*mut libc::DIR) -> *mut libc::dirent;

/// The names in the open folder `fd` (not `.` and `..`), read through a
/// `dup` of it (`fdopendir` takes the descriptor it is given). A `readdir`
/// error is an error, never the folder's end (p5e, review 1 L2): `errno`
/// is cleared before each call and read when it gives `NULL`.
fn names_in(fd: libc::c_int, readdir: ReadDir<'_>) -> Result<Vec<std::ffi::CString>, String> {
    // SAFETY: fd is an open folder; the dup is handed to fdopendir, which
    // owns it from then on (closedir closes it).
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(format!("dup: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: dup is an open folder descriptor of ours.
    let dir = unsafe { libc::fdopendir(dup) };
    if dir.is_null() {
        let e = std::io::Error::last_os_error();
        // SAFETY: fdopendir failed, so dup is still ours.
        unsafe { libc::close(dup) };
        return Err(format!("fdopendir: {e}"));
    }
    let mut out = Vec::new();
    let done = loop {
        clear_errno();
        let ent = readdir(dir);
        if ent.is_null() {
            let e = std::io::Error::last_os_error();
            break match e.raw_os_error() {
                Some(0) | None => Ok(()),
                Some(_) => Err(format!("readdir: {e}")),
            };
        }
        // SAFETY: a non-NULL entry from readdir; d_name is NUL-terminated
        // inside it, and it is read before the next call.
        let name = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
        let b = name.to_bytes();
        if b != b"." && b != b".." {
            out.push(name.to_owned());
        }
    };
    // SAFETY: dir is open; closedir closes dup with it.
    unsafe { libc::closedir(dir) };
    done.map(|()| out)
}

/// One removal of `<home>/chats`'s entries (P3B-R1): the account, the
/// home's device, what was left, and two test seams.
struct Walk<'a> {
    uid: u32,
    dev: libc::dev_t,
    errs: Vec<String>,
    /// Runs after an entry's `fstatat` and before it is opened or unlinked,
    /// with its shown path: the window an account process could swap it in
    /// (fix 3a's `between`, review 1 L1).
    between: &'a mut dyn FnMut(&str),
    readdir: ReadDir<'a>,
}

impl Walk<'_> {
    /// Removes the entry `name` of the open folder `at`: anything but a
    /// folder is unlinked as itself (`unlinkat(.., 0)` removes the link
    /// named, never what it points to: XNU `unlink.2`); a folder is opened
    /// from `at` with `O_NOFOLLOW | O_DIRECTORY`, must be the account's, on
    /// the home's device and no deeper than `depth`, is emptied the same
    /// way and then removed (`AT_REMOVEDIR`). On macOS the account's
    /// `uchg`/`uappnd` flags are cleared by descriptor first (p5e). Every
    /// refusal or failure is pushed to `errs` with its path and the walk
    /// goes on with the next entry. `true` when `name` went.
    fn remove(&mut self, at: libc::c_int, name: &std::ffi::CStr, path: &str, depth: usize) -> bool {
        let shown = format!("{path}/{}", name.to_string_lossy());
        // SAFETY: an all-zero stat is a valid out-parameter; at is open.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(at, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::NotFound {
                return true;
            }
            self.errs.push(format!("{shown}: {e}"));
            return false;
        }
        (self.between)(&shown);
        if !is_dir_stat(&st) {
            if let Err(e) = clear_file_flags(at, name, &st, self.uid) {
                self.errs.push(format!("{shown}: {e}"));
                return false;
            }
            // SAFETY: at is open; name is NUL-terminated.
            if unsafe { libc::unlinkat(at, name.as_ptr(), 0) } != 0 {
                self.errs
                    .push(format!("{shown}: {}", std::io::Error::last_os_error()));
                return false;
            }
            return true;
        }
        if depth == 0 {
            self.errs.push(format!(
                "{shown}: deeper than {CHATS_DEPTH} folders below chats, left"
            ));
            return false;
        }
        // SAFETY: at is open; name is NUL-terminated. O_NONBLOCK: an entry
        // swapped for a FIFO since the fstatat never blocks the open.
        let fd = unsafe {
            libc::openat(
                at,
                name.as_ptr(),
                libc::O_RDONLY
                    | libc::O_DIRECTORY
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            self.errs.push(format!(
                "{shown}: not a folder reached without a link: {}",
                std::io::Error::last_os_error()
            ));
            return false;
        }
        let dir = OwnedDirFd(fd);
        // SAFETY: an all-zero stat is a valid out-parameter; dir is open.
        let mut opened: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(dir.0, &mut opened) } != 0 {
            self.errs.push(format!(
                "{shown}: fstat: {}",
                std::io::Error::last_os_error()
            ));
            return false;
        }
        if !is_dir_stat(&opened) || opened.st_uid != self.uid {
            self.errs
                .push(format!("{shown}: not a folder of the account's, left"));
            return false;
        }
        if opened.st_dev != self.dev {
            self.errs
                .push(format!("{shown}: on another device than the home, left"));
            return false;
        }
        if let Err(e) = clear_user_flags(dir.0, &opened) {
            self.errs.push(format!("{shown}: {e}"));
            return false;
        }
        let names = match names_in(dir.0, &mut *self.readdir) {
            Ok(n) => n,
            Err(e) => {
                self.errs.push(format!("{shown}: {e}"));
                return false;
            }
        };
        let mut all = true;
        for n in &names {
            all &= self.remove(dir.0, n, &shown, depth - 1);
        }
        drop(dir);
        if !all {
            return false;
        }
        // SAFETY: at is open; name is NUL-terminated.
        if unsafe { libc::unlinkat(at, name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
            self.errs
                .push(format!("{shown}: {}", std::io::Error::last_os_error()));
            return false;
        }
        true
    }
}

/// [`Host::remove_chats`] on the system (P3B-R1), as root after a clean
/// sweep: `home` opened with no link followed and checked the account's
/// (as [`make_folder_at`] does), `chats` opened from it the same way and
/// checked a folder of the account's on the home's device, then every
/// entry in it removed by [`Walk::remove`], going only by descriptor: root
/// follows no link, enters only folders of the account's on the home's
/// device, and removes only names inside them (what the account could
/// remove itself, its own `uchg`/`uappnd` flags included). `chats` itself
/// stays (the next start's `make_chat_folders` takes it as it is).
/// `Ok(0)` when there is no `chats`; [`ChatsErr::Refused`] when nothing
/// was walked; [`ChatsErr::Left`] naming every entry left.
fn remove_chats_at(home: &str, uid: u32) -> Result<usize, ChatsErr> {
    // SAFETY: readdir on the DIR* names_in opened.
    remove_chats_at_with(home, uid, &mut |_| {}, &mut |d| unsafe { libc::readdir(d) })
}

/// [`remove_chats_at`] with [`Walk`]'s two seams.
fn remove_chats_at_with(
    home: &str,
    uid: u32,
    between: &mut dyn FnMut(&str),
    readdir: ReadDir<'_>,
) -> Result<usize, ChatsErr> {
    let Some((top, top_st)) = open_dir_at(libc::AT_FDCWD, home).map_err(ChatsErr::Refused)? else {
        return Err(ChatsErr::Refused(format!("the home {home} is not there")));
    };
    let top = OwnedDirFd(top);
    if top_st.st_uid != uid {
        return Err(ChatsErr::Refused(format!(
            "the home {home} is not the account's"
        )));
    }
    let Some((chats, chats_st)) = open_dir_at(top.0, "chats").map_err(ChatsErr::Refused)? else {
        return Ok(0);
    };
    let chats = OwnedDirFd(chats);
    let path = format!("{home}/chats");
    if !is_dir_stat(&chats_st) || chats_st.st_uid != uid {
        return Err(ChatsErr::Refused(format!(
            "{path} is not a folder of the account's"
        )));
    }
    if chats_st.st_dev != top_st.st_dev {
        return Err(ChatsErr::Refused(format!(
            "{path} is on another device than the home"
        )));
    }
    clear_user_flags(chats.0, &chats_st).map_err(|e| ChatsErr::Refused(format!("{path}: {e}")))?;
    let names =
        names_in(chats.0, &mut *readdir).map_err(|e| ChatsErr::Refused(format!("{path}: {e}")))?;
    let mut walk = Walk {
        uid,
        dev: top_st.st_dev,
        errs: Vec::new(),
        between,
        readdir,
    };
    let mut removed = 0;
    for n in &names {
        if walk.remove(chats.0, n, &path, CHATS_DEPTH) {
            removed += 1;
        }
    }
    if walk.errs.is_empty() {
        Ok(removed)
    } else {
        Err(ChatsErr::Left {
            removed,
            left: walk.errs,
        })
    }
}

/// The token file or the headers script: `path` made (or truncated) with
/// no link followed, given `mode`, checked the account's regular file,
/// then written; as the account, after the drop.
fn write_own(path: &str, token: &str, uid: u32, mode: u32) -> Result<(), String> {
    {
        use std::io::Write as _;
        use std::os::fd::FromRawFd as _;
        let c = std::ffi::CString::new(path)
            .map_err(|_| "derm-macos-account: refused: the token path holds a NUL".to_string())?;
        // As the account (after the drop). A link refuses at open.
        // SAFETY: a NUL-terminated path; the descriptor is owned below.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(format!(
                "derm-macos-account: refused: the token file {path}: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: fd is ours and open.
        let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
        // SAFETY: an all-zero stat is a valid out-parameter; fd is open.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fchmod(fd, mode as libc::mode_t) } != 0
            || unsafe { libc::fstat(fd, &mut st) } != 0
        {
            return Err(format!(
                "derm-macos-account: refused: the token file {path}: {}",
                std::io::Error::last_os_error()
            ));
        }
        if st.st_uid != uid || !is_regular(st.st_mode) {
            return Err(format!(
                "derm-macos-account: refused: the token file {path} is not the account's own \
                 regular file"
            ));
        }
        f.write_all(token.as_bytes())
            .map_err(|e| format!("derm-macos-account: refused: the token file {path}: {e}"))
    }
}

#[cfg(test)]
#[path = "helper_tests.rs"]
mod tests;
