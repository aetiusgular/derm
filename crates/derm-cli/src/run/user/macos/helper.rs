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
//!    [`super::sweep_and_check`] (C2 (6), with RCHK7-2's job check) and the
//!    sweep's line (C11). It runs here, as root and before the drop: its
//!    rounds fork children that drop to the account, which the helper
//!    cannot do once it is the account;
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
use super::{ChatEnvSpec, KeychainProbe, Swept};

/// Where every root-owned program lives (contract C6).
const ROOT_PREFIX: &str = "/usr/local/lib/derm/";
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
    pub profile: String,
    pub plan: String,
    pub idle: bool,
    pub harness: String,
    pub harness_args: Vec<String>,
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
    fn sweep(&mut self, account: &str, uid: u32, gid: u32) -> Result<Swept, String>;
    fn drop_to(&mut self, uid: u32, gid: u32) -> Result<(), String>;
    /// `security default-keychain -d user`'s path and `security
    /// show-keychain-info <expected>`'s exit, as the account.
    fn keychain(&mut self, home: &str, expected: &str) -> Result<(String, i32), String>;
    fn write_token(&mut self, path: &str, token: &str, uid: u32) -> Result<(), String>;
    /// One line to the person's terminal (stderr).
    fn say(&mut self, line: &str);
    /// `execve`; returns only on failure, with why.
    fn exec(&mut self, argv: &[String], env: &[(String, String)]) -> String;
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

/// Parses the helper's argv (after the program's name): each of
/// `--account --home --chat --chat-dir --store --profile --plan` exactly
/// once, `--idle` at most once, then `--` and the harness with its
/// arguments. Anything else refuses, naming it.
pub(crate) fn parse_args(argv: &[String]) -> Result<Args, String> {
    let bad = |why: String| Err(format!("derm-macos-account: refused: {why}"));
    let mut vals: [Option<String>; 7] = Default::default();
    const NAMES: [&str; 7] = [
        "--account",
        "--home",
        "--chat",
        "--chat-dir",
        "--store",
        "--profile",
        "--plan",
    ];
    let mut idle = false;
    let mut i = 0;
    let end = loop {
        let Some(a) = argv.get(i) else {
            return bad("no `--` before the harness".into());
        };
        if a == "--" {
            break i;
        }
        if a == "--idle" {
            if idle {
                return bad("--idle given twice".into());
            }
            idle = true;
            i += 1;
            continue;
        }
        let Some(k) = NAMES.iter().position(|n| n == a) else {
            return bad(format!("unknown argument {a:?}"));
        };
        let Some(v) = argv.get(i + 1) else {
            return bad(format!("{a} has no value"));
        };
        if vals[k].is_some() {
            return bad(format!("{a} given twice"));
        }
        vals[k] = Some(v.clone());
        i += 2;
    };
    let mut got = Vec::with_capacity(7);
    for (k, v) in vals.into_iter().enumerate() {
        match v {
            Some(v) => got.push(v),
            None => return bad(format!("{} is missing", NAMES[k])),
        }
    }
    let [account, home, chat, chat_dir, store, profile, plan]: [String; 7] = got
        .try_into()
        .map_err(|_| "derm-macos-account: refused".to_string())?;
    let Some(harness) = argv.get(end + 1).cloned() else {
        return bad("no harness after `--`".into());
    };
    let harness_args = argv[end + 2..].to_vec();
    if !account_name_ok(&account) {
        return bad(format!("{account:?} is not an agent account"));
    }
    if !chat_id_ok(&chat) {
        return bad(format!("{chat:?} is not a chat id"));
    }
    for (what, p) in [
        ("home", &home),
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
    if !harness.starts_with(ROOT_PREFIX) {
        return bad(format!(
            "the harness {harness:?} is not under {ROOT_PREFIX}"
        ));
    }
    if profile.trim().is_empty() || profile.contains('\0') {
        return bad("the profile is empty or holds a NUL".into());
    }
    if harness_args.iter().any(|a| a.contains('\0')) {
        return bad("a harness argument holds a NUL".into());
    }
    Ok(Args {
        account,
        home,
        chat,
        chat_dir,
        store,
        profile,
        plan,
        idle,
        harness,
        harness_args,
    })
}

/// The helper's steps (module doc), in order. Returns only on a refusal
/// or a failed exec, with the line to print.
pub(crate) fn run(host: &mut dyn Host, argv: &[String]) -> String {
    match run_steps(host, argv) {
        Ok(never) => match never {},
        Err(e) => e,
    }
}

/// Every mode (stub).
pub(crate) fn run_mode(host: &mut dyn Host, argv: &[String]) -> (u8, String) {
    (1, run(host, argv))
}

enum Never {}

fn run_steps(host: &mut dyn Host, argv: &[String]) -> Result<Never, String> {
    // 1.
    host.clear_env();
    // 2.
    let a = parse_args(argv)?;
    // 3. Before SessionCreate.
    let caller = host.audit_uid()?;
    if caller == 0 || caller == u32::MAX {
        return Err(format!(
            "derm-macos-account: refused: the caller the kernel names (audit uid {caller}) is \
             root or unset"
        ));
    }
    // 4.
    let acct = host.account(&a.account)?;
    if acct.uid == 0 || acct.gid == 0 {
        return Err(format!(
            "derm-macos-account: refused: {} has uid or group 0",
            a.account
        ));
    }
    if caller == acct.uid {
        return Err(format!(
            "derm-macos-account: refused: the caller the kernel names (audit uid {caller}) is \
             {} itself",
            a.account
        ));
    }
    if acct.home != a.home {
        return Err(format!(
            "derm-macos-account: refused: {}'s home is {:?}, not {:?}",
            a.account, acct.home, a.home
        ));
    }
    // 5. Real paths, as named.
    for (what, p) in [
        ("home", &a.home),
        ("chat folder", &a.chat_dir),
        ("store", &a.store),
    ] {
        let real = host.real_path(p)?;
        if &real != p {
            return Err(format!(
                "derm-macos-account: refused: the {what} {p:?} is {real:?} by its real path"
            ));
        }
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
        let swept = host.sweep(&a.account, acct.uid, acct.gid)?;
        if let Some(line) = super::start::sweep_line(&a.account, acct.uid, Some(&swept)) {
            host.say(&line);
        }
    }
    // 9.
    host.drop_to(acct.uid, acct.gid)?;
    // 10. As the account, in the new session.
    let expected = expected_keychain(&a.home);
    let (default_keychain, show_info_exit) = host.keychain(&a.home, &expected)?;
    super::keychain_verdict(&KeychainProbe {
        in_new_session,
        default_keychain: &default_keychain,
        expected: &expected,
        show_info_exit,
    })?;
    // 12 before 11: the environment's checks (the token's length, a kept
    // value holding it) refuse before the token is written anywhere.
    let env = super::chat_env(&ChatEnvSpec {
        account: &a.account,
        home: &a.home,
        chat: &a.chat,
        chat_dir: &a.chat_dir,
        store: &a.store,
        token: &token,
        plan_env: &plan_env,
    })?;
    // 11.
    let token_path = format!("{}/{}", a.chat_dir, launch::TOKEN_FILE);
    host.write_token(&token_path, &token, acct.uid)?;
    // 13.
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

/// The helper's entry (integration dispatches to it when the program runs
/// as `derm-macos-account`; R-4): `args` are the arguments after the
/// program's name. Exit 1 with one line on stderr on any refusal.
pub(crate) fn main(args: &[String]) -> std::process::ExitCode {
    let mut host = RealHost;
    let why = run(&mut host, args);
    eprintln!("{why}");
    std::process::ExitCode::from(1)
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

#[cfg(target_os = "macos")]
mod sys {
    use std::os::raw::c_int;

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        // Security/AuthSession.h: OSStatus SessionCreate(SessionCreationFlags,
        // SessionAttributeBits); OSStatus SessionGetInfo(SecuritySessionId,
        // SecuritySessionId *, SessionAttributeBits *). Each type a UInt32.
        pub fn SessionCreate(flags: u32, attributes: u32) -> i32;
        pub fn SessionGetInfo(session: u32, id: *mut u32, attributes: *mut u32) -> i32;
    }
    extern "C" {
        // bsm/audit.h: int getauid(au_id_t *); au_id_t is a uid_t.
        pub fn getauid(auid: *mut u32) -> c_int;
    }
    /// `callerSecuritySession`: `(SecuritySessionId)-1`.
    pub const CALLER: u32 = u32::MAX;
}

impl Host for RealHost {
    fn lstat(&mut self, _path: &str) -> Result<Option<FileStat>, String> {
        Err("not built".into())
    }
    fn out(&mut self, line: &str) {
        println!("{line}");
    }
    fn clear_env(&mut self) {
        let names: Vec<std::ffi::OsString> = std::env::vars_os().map(|(k, _)| k).collect();
        for k in names {
            std::env::remove_var(k);
        }
    }

    fn audit_uid(&mut self) -> Result<u32, String> {
        #[cfg(target_os = "macos")]
        {
            let mut auid: u32 = u32::MAX;
            // SAFETY: getauid writes one au_id_t into auid.
            if unsafe { sys::getauid(&mut auid) } != 0 {
                return Err(format!(
                    "derm-macos-account: refused: getauid: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(auid)
        }
        #[cfg(not(target_os = "macos"))]
        Err("derm-macos-account: refused: the audit user id is read on macOS only".into())
    }

    fn account(&mut self, name: &str) -> Result<Account, String> {
        // C1's macOS registry (integration I-2 / R-4): root's file at its
        // real path, every folder from `/` root's and none a link.
        use crate::agents::macos::install::{agents_path, Os};
        let file = agents_path(Os::MacOs);
        let reg = crate::run::user::accounts::load_registry(
            std::path::Path::new(file),
            std::path::Path::new("/"),
            0,
            Os::MacOs,
        )
        .map_err(|why| format!("derm-macos-account: refused: {name}: {why}"))?;
        registry_account(&reg, name)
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
        #[cfg(target_os = "macos")]
        {
            let (mut before, mut after, mut attrs) = (0u32, 0u32, u32::MAX);
            // SAFETY: out-parameters are valid u32s.
            let got_before =
                unsafe { sys::SessionGetInfo(sys::CALLER, &mut before, &mut attrs) } == 0;
            // SAFETY: plain call; B0 R4 ran SessionCreate(0, 0) as root.
            let rc = unsafe { sys::SessionCreate(0, 0) };
            if rc != 0 {
                return Err(format!(
                    "derm-macos-account: refused: SessionCreate failed (OSStatus {rc})"
                ));
            }
            attrs = u32::MAX;
            // SAFETY: as above.
            let rc = unsafe { sys::SessionGetInfo(sys::CALLER, &mut after, &mut attrs) };
            if rc != 0 {
                return Err(format!(
                    "derm-macos-account: refused: SessionGetInfo failed (OSStatus {rc})"
                ));
            }
            // B0 R4: the new session's attributes read back as 0x0.
            Ok(attrs == 0 && (!got_before || before != after))
        }
        #[cfg(not(target_os = "macos"))]
        Err("derm-macos-account: refused: SessionCreate is macOS only".into())
    }

    fn sweep(&mut self, account: &str, uid: u32, gid: u32) -> Result<Swept, String> {
        super::sweep_and_check(account, uid, gid)
    }

    fn drop_to(&mut self, uid: u32, gid: u32) -> Result<(), String> {
        // SAFETY: plain id calls; their results are checked.
        unsafe {
            let g = gid as libc::gid_t;
            if libc::setgroups(1, &g) != 0
                || libc::setgid(g) != 0
                || libc::setuid(uid as libc::uid_t) != 0
            {
                return Err(format!(
                    "derm-macos-account: refused: the drop to uid {uid} failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if libc::getuid() != uid
                || libc::geteuid() != uid
                || libc::getgid() != g
                || libc::getegid() != g
            {
                return Err(format!(
                    "derm-macos-account: refused: the ids after the drop are not uid {uid}"
                ));
            }
            if libc::setuid(0) == 0 {
                return Err("derm-macos-account: refused: root could be regained".into());
            }
        }
        Ok(())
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

    fn write_token(&mut self, path: &str, token: &str, uid: u32) -> Result<(), String> {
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
                0o600 as libc::c_uint,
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
        if unsafe { libc::fchmod(fd, 0o600) } != 0 || unsafe { libc::fstat(fd, &mut st) } != 0 {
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

    fn say(&mut self, line: &str) {
        eprintln!("{line}");
    }

    fn exec(&mut self, argv: &[String], env: &[(String, String)]) -> String {
        use std::os::unix::process::CommandExt as _;
        let e = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .env_clear()
            .envs(env.iter().map(|(k, v)| (k, v)))
            .exec();
        e.to_string()
    }
}

#[cfg(test)]
#[path = "helper_tests.rs"]
mod tests;
