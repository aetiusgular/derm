//! The installer's run-as (design `plans/parallel/auto_A2B_p3c.md` option
//! (a) (1); review condition C1): `derm agents macos-run-as --uid <U> --
//! <argv>`, an entry of derm's root copy that only root can reach, and
//! [`FreshDrop`], lane B2's `SessionDrop`, which starts it.

use crate::agents::macos::install::apply::{Ran, SessionDrop};

/// derm's root copy (contract C6), the only program this entry runs as.
pub(crate) const ROOT_DERM: &str = "/usr/local/lib/derm/bin/derm";

/// The account the run-as drops to, from the registry (C1).
pub(crate) use super::helper::Account;

/// The calls the entry makes, in [`run`]'s order.
pub(crate) trait Host {
    /// `(getuid(), geteuid())`.
    fn ids(&mut self) -> (u32, u32);
    /// This program's path, resolved (`current_exe`, then its real path).
    fn current_exe(&mut self) -> Result<String, String>;
    fn clear_env(&mut self);
    /// The registry's (C1) account with this uid.
    fn account_by_uid(&mut self, uid: u32) -> Result<Account, String>;
    fn session_create(&mut self) -> Result<bool, String>;
    fn drop_to(&mut self, uid: u32, gid: u32) -> Result<(), String>;
    /// [`super::stage::leave_folder`], as the account, right after the drop.
    fn leave_folder(&mut self) -> Result<(), String>;
    fn exec(&mut self, argv: &[String], env: &[(String, String)]) -> String;
}

/// The `PATH` the account's command gets (as lane B2's root commands).
const PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// The argvs the installer runs as the account (lane B2's `make_keychain`
/// and `agents_check`, `apply.rs`; note p3c R19), each fixed in full for
/// `home` (review C1): `security -i` (the recipe on stdin), `chmod 0600`
/// of the account's keychain, `security default-keychain -d user`,
/// `security show-keychain-info` of the keychain, and derm's root copy's
/// `agents macos-probe`.
pub(crate) fn allowed_argvs(home: &str) -> Vec<Vec<String>> {
    let kc = crate::agents::macos::install::apply::keychain_path(home);
    let v = |a: &[&str]| a.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    vec![
        v(&["/usr/bin/security", "-i"]),
        v(&["/bin/chmod", "0600", &kc]),
        v(&["/usr/bin/security", "default-keychain", "-d", "user"]),
        v(&["/usr/bin/security", "show-keychain-info", &kc]),
        v(&[ROOT_DERM, "agents", "macos-probe"]),
        // G2b PA-3: Codex's forced preferences, read as the account.
        v(&[ROOT_DERM, "agents", "macos-codex-prefs"]),
    ]
}

/// The entry's steps, in order; returns only on a refusal or a failed
/// exec, with the line to print:
///
/// 1. the real and effective uid are both 0 (before anything else);
/// 2. this program is derm's root copy [`ROOT_DERM`] by its real path;
/// 3. the environment cleared;
/// 4. `--uid <U> -- <argv>` parsed (nothing else);
/// 5. the registry's (C1) account with uid `U`: uid and group not 0, its
///    home C3's shape;
/// 6. `argv` one of [`allowed_argvs`] for that home, word for word;
/// 7. S, D and X (`stage.rs`) with `HOME` and `PATH` only.
///
/// Sudo cannot reach it: C5's rule names only `derm-macos-account`, and
/// `main.rs` sends that name to the helper before this entry (note p3c
/// R13, R14, V by read; review C1).
pub(crate) fn run(host: &mut dyn Host, args: &[String]) -> String {
    match steps(host, args) {
        Ok(never) => match never {},
        Err(e) => e,
    }
}

enum Never {}

fn steps(host: &mut dyn Host, args: &[String]) -> Result<Never, String> {
    let refuse = |why: String| Err(format!("derm agents macos-run-as: refused: {why}"));
    // 1.
    let (uid, euid) = host.ids();
    if uid != 0 || euid != 0 {
        return refuse(format!(
            "only root runs this (real uid {uid}, effective uid {euid})"
        ));
    }
    // 2.
    let exe = host.current_exe()?;
    if exe != ROOT_DERM {
        return refuse(format!("{exe:?} is not derm's root copy {ROOT_DERM}"));
    }
    // 3.
    host.clear_env();
    // 4.
    let (target, argv) = match args {
        [flag, u, sep, rest @ ..] if flag == "--uid" && sep == "--" && !rest.is_empty() => {
            match u.parse::<u32>() {
                Ok(n) if n != 0 && u.bytes().all(|b| b.is_ascii_digit()) => (n, rest),
                _ => return refuse(format!("{u:?} is not an account's uid")),
            }
        }
        _ => return refuse("the words are not `--uid <uid> -- <program> ...`".into()),
    };
    // 5.
    let acct = host.account_by_uid(target)?;
    if acct.uid != target || acct.uid == 0 || acct.gid == 0 {
        return refuse(format!("uid {target}'s registry entry has uid or group 0"));
    }
    let home_ok = acct
        .home
        .strip_prefix("/private/var/lib/derm/agents/")
        .is_some_and(|slug| super::launch::account_name_ok(&format!("derm-{slug}")));
    if !home_ok {
        return refuse(format!(
            "uid {target}'s home {:?} is not an agent account's home (C3)",
            acct.home
        ));
    }
    // 6.
    if !allowed_argvs(&acct.home).iter().any(|a| a == argv) {
        return refuse(format!(
            "{argv:?} is not one of the installer's commands for uid {target}"
        ));
    }
    // 7.
    if !host.session_create()? {
        return refuse("SessionCreate did not give a new security session".into());
    }
    host.drop_to(acct.uid, acct.gid)?;
    host.leave_folder()?;
    let env = vec![
        ("HOME".to_string(), acct.home.clone()),
        ("PATH".to_string(), PATH.to_string()),
    ];
    let why = host.exec(argv, &env);
    refuse(format!("could not start {}: {why}", argv[0]))
}

/// The entry `main.rs` dispatches `derm agents macos-run-as` to (after the
/// helper's own arm), with the words after those two.
pub(crate) fn main(args: &[String]) -> std::process::ExitCode {
    let why = run(&mut RealHost, args);
    eprintln!("{why}");
    std::process::ExitCode::from(1)
}

/// The system, as root.
struct RealHost;

impl Host for RealHost {
    fn ids(&mut self) -> (u32, u32) {
        // SAFETY: getuid and geteuid cannot fail.
        unsafe { (libc::getuid(), libc::geteuid()) }
    }
    fn current_exe(&mut self) -> Result<String, String> {
        std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map_err(|e| format!("derm agents macos-run-as: refused: this program's path: {e}"))
            .and_then(|p| {
                p.into_os_string().into_string().map_err(|_| {
                    "derm agents macos-run-as: refused: this program's path is not UTF-8"
                        .to_string()
                })
            })
    }
    fn clear_env(&mut self) {
        super::stage::clear_env();
    }
    fn account_by_uid(&mut self, uid: u32) -> Result<Account, String> {
        let reg = super::helper::load_macos_registry()?;
        let a = reg.accounts.iter().find(|a| a.uid == uid).ok_or_else(|| {
            format!("derm agents macos-run-as: refused: uid {uid} is not one of the registry's accounts")
        })?;
        let name = a.name.clone();
        super::helper::registry_account(&reg, &name)
    }
    fn session_create(&mut self) -> Result<bool, String> {
        super::stage::fresh_session()
    }
    fn drop_to(&mut self, uid: u32, gid: u32) -> Result<(), String> {
        super::stage::drop_to(uid, gid)
    }
    fn leave_folder(&mut self) -> Result<(), String> {
        super::stage::leave_folder()
    }
    fn exec(&mut self, argv: &[String], env: &[(String, String)]) -> String {
        super::stage::exec_clean(argv, env)
    }
}

/// What [`FreshDrop`] starts for `uid` and `argv`: derm's root copy with
/// `agents macos-run-as --uid <uid> -- <argv>`.
pub(crate) fn fresh_drop_argv(uid: u32, argv: &[String]) -> Vec<String> {
    let mut v: Vec<String> = [ROOT_DERM, "agents", "macos-run-as", "--uid"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    v.push(uid.to_string());
    v.push("--".into());
    v.extend(argv.iter().cloned());
    v
}

/// Lane B2's `SessionDrop` (its trait unchanged; B2 Look out 1): each
/// command is a fresh exec of derm's root copy through [`run`], so the
/// session, the drop and the exec happen in a new single-threaded process
/// (note p3c R6), never after a fork of the installer. `stdin` is piped
/// (the keychain recipe's password, never on argv, C10), stdout and stderr
/// are captured together into `Ran::out`, the environment is empty.
pub(crate) struct FreshDrop;

impl SessionDrop for FreshDrop {
    fn run_as(&mut self, uid: u32, argv: &[String], stdin: Option<&str>) -> Ran {
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        let line = fresh_drop_argv(uid, argv);
        let child = Command::new(&line[0])
            .args(&line[1..])
            .env_clear()
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        let mut child = match child {
            Ok(c) => c,
            Err(e) => {
                return Ran {
                    code: -1,
                    out: format!("{ROOT_DERM} agents macos-run-as not started: {e}"),
                }
            }
        };
        // The input goes from a thread, so a child that fills its output
        // pipe first never blocks against us.
        let writer = match (stdin, child.stdin.take()) {
            (Some(text), Some(mut pipe)) => {
                let text = text.to_string();
                Some(std::thread::spawn(move || {
                    let _ = pipe.write_all(text.as_bytes());
                }))
            }
            _ => None,
        };
        let out = child.wait_with_output();
        if let Some(w) = writer {
            let _ = w.join();
        }
        match out {
            Ok(o) => {
                let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
                text.push_str(&String::from_utf8_lossy(&o.stderr));
                Ran {
                    code: o.status.code().unwrap_or(-1),
                    out: text,
                }
            }
            Err(e) => Ran {
                code: -1,
                out: format!("{ROOT_DERM} agents macos-run-as: {e}"),
            },
        }
    }
}

#[cfg(test)]
#[path = "run_as_tests.rs"]
mod tests;
