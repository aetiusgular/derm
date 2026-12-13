//! Where the daemon's socket folder lives.
//!
//! On Linux it is `~/.derm/run/derm`, always (eval pass 1, E1-10; Tony's
//! call of 16 Nov 2026). Until then it was `$XDG_RUNTIME_DIR/derm`, else a
//! private `/run/user/<uid>/derm`, else the home folder. `/run/user/<uid>`
//! is made at login, after auditd has loaded its rules at boot, and a
//! `-F dir=` rule for a folder that does not exist does not load: the one
//! folder whose read gives full daemon scope (`daemon.token`) was the one
//! the OS feed did not watch after a reboot (seen on the box: `/run/user/
//! 1000` born 2 hours after the rules loaded). `~/.derm/run` is there at
//! boot on a local home and is already in the sensitive list
//! (`derm-audit-linux/src/sensitive.rs`). It also ends the split where a
//! shell with no `XDG_RUNTIME_DIR` and a systemd unit with it looked in two
//! places. The folder is on disk, not tmpfs, as on macOS: the daemon makes
//! a new token and a new socket at every start.
//!
//! `runtime_dir` still names the old folder: the OS feed keeps it in its
//! sensitive list, and a token left there by an older daemon stays watched
//! where it can be.
//!
//! One function for the daemon's bind path and every Rust client, so a
//! daemon started from one shell and a CLI run from another agree.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// The parent of `/run/user/<uid>` on Linux.
pub const RUN_USER: &str = "/run/user";

/// The daemon's socket per OS (`contracts/daemon-protocol.md` section 1):
/// macOS `~/Library/Application Support/derm/daemon.sock`; elsewhere
/// `~/.derm/run/derm/daemon.sock` (E1-10). Computes the path only.
pub fn socket_path() -> Option<PathBuf> {
    let home = home_dir();
    socket_path_with(home.as_deref(), cfg!(target_os = "macos"))
}

/// The person's home folder, where derm's policy, settings, tokens and socket
/// are: from the system's record of this user (the password database; on
/// Windows the profile folder of this process's token), never from `HOME` or
/// `USERPROFILE`, which may not be the person's own home. `None` for a
/// user with no record. On Windows the socket path is `<profile>\.derm\run\
/// derm\daemon.sock`, the pointer file to the daemon's pipe.
pub fn home_dir() -> Option<PathBuf> {
    if home_from_env() {
        return env_home();
    }
    record_home().filter(|h| h.is_absolute())
}

/// `HOME`, or `USERPROFILE` on Windows, as this process was given it: where a
/// harness it starts keeps its files.
pub fn env_home() -> Option<PathBuf> {
    std::env::var_os(HOME_VAR).map(PathBuf::from)
}

/// The variable that names the home.
pub const HOME_VAR: &str = if cfg!(windows) { "USERPROFILE" } else { "HOME" };

/// For tests, whose homes are scratch folders: a debug build started with
/// `DERM_TEST_HOME=env` takes the home from the environment. A release build
/// holds no such code.
///
/// It also ends a test that would use the person's real files ([`guard`]).
#[cfg(debug_assertions)]
pub fn home_from_env() -> bool {
    guard::check();
    std::env::var_os("DERM_TEST_HOME").is_some_and(|v| v == "env")
}

/// No test of derm's uses the person's own files (Tony, 8 Dec 2026, after a
/// test binary run by hand wrote to a real `~/.derm`). Debug builds only.
/// The process ends, with exit code 2, before derm knows a home:
///
/// - `DERM_TEST_HOME=env`, and `HOME` is the home in the user record, or
///   `XDG_DATA_HOME`, where the daemon keeps its log, is in that home and not
///   in `HOME`, a Cargo build folder or the temp folder.
/// - No `DERM_TEST_HOME`, and this program, or one that started it, is in a
///   Cargo build folder: a test binary run by hand, or `target/debug/derm`.
///
/// `DERM_TEST_HOME=record` says that the record's home is meant: a test that
/// makes its own user record, or a person trying a debug build on their own
/// files. A debug build installed elsewhere and started by no test runs as
/// before (the test VM's suite installs one).
///
/// Not looked at: `XDG_CONFIG_HOME`, `CODEX_HOME`, `CLAUDE_CONFIG_DIR` and
/// `PI_CODING_AGENT_DIR`. `derm connect --write` writes to harness files under
/// them, after a yes at a terminal. The live checks (`tests/cli-contract`)
/// keep theirs beside their HOME in `~/.cache`, and an agent account's chats
/// have theirs in the account's home.
#[cfg(debug_assertions)]
mod guard {
    use super::{env_home, record_home, HOME_VAR};
    use std::io::Write;
    use std::path::{Component, Path, PathBuf};
    use std::sync::OnceLock;

    pub fn check() {
        let why = match std::env::var_os("DERM_TEST_HOME") {
            Some(v) if v == "record" => return,
            Some(v) if v == "env" => {
                let Some(own) = record_home().filter(|h| h.is_absolute()) else {
                    return;
                };
                let home = env_home();
                if home.as_deref().is_some_and(|h| full(h) == full(&own)) {
                    Some(format!("{HOME_VAR} is your own home"))
                } else {
                    std::env::var_os("XDG_DATA_HOME")
                        .filter(|at| {
                            let temp = std::env::temp_dir();
                            persons(&own, home.as_deref(), &temp, Path::new(at))
                        })
                        .map(|_| "XDG_DATA_HOME is a folder of your own".to_string())
                }
            }
            _ => built_here().then(|| "DERM_TEST_HOME is not set".to_string()),
        };
        let Some(why) = why else { return };
        // For a caller that reads no stderr (tests/cli-contract/run.mjs): a
        // mark in the build folder that this program was stopped.
        if let Some(dir) = std::env::current_exe().ok().and_then(build_folder) {
            let _ = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join(".derm-guard-stopped"))
                .and_then(|mut f| f.write_all(b"x"));
        }
        // Past libtest's capture, and no panic that a caller could catch.
        let _ = writeln!(std::io::stderr(), "{}", message(&why));
        std::process::exit(2);
    }

    /// What a stopped program says.
    pub fn message(why: &str) -> String {
        format!("derm (debug build): stopped, so that a test does not use your own ~/.derm: {why}. Use `cargo test`. By hand: env -i PATH=\"$PATH\" DERM_TEST_HOME=env {HOME_VAR}=\"$(mktemp -d)\" <the program>. To use your own files on purpose, start it with DERM_TEST_HOME=record")
    }

    /// `p` with its links followed as far as it exists.
    pub fn full(p: &Path) -> PathBuf {
        let mut out = PathBuf::new();
        for c in p.components() {
            match c {
                Component::ParentDir => {
                    out.pop();
                }
                c => out.push(c),
            }
            if let Ok(real) = std::fs::canonicalize(&out) {
                out = real;
            }
        }
        out
    }

    /// Whether `at` is in the person's home `own`, and in none of the places
    /// a test keeps its scratch folders in.
    pub fn persons(own: &Path, home: Option<&Path>, temp: &Path, at: &Path) -> bool {
        let (own, at) = (full(own), full(at));
        let scratch =
            |p: &Path| full(p) != own && !own.starts_with(full(p)) && at.starts_with(full(p));
        at.is_absolute()
            && own.parent().is_some()
            && at.starts_with(&own)
            && !home.is_some_and(scratch)
            && !scratch(temp)
            && !at
                .ancestors()
                .take_while(|d| *d != own)
                .any(|d| d.join(".rustc_info.json").is_file())
    }

    /// Whether this program, or one that started it, is in a Cargo build
    /// folder. Asked once: a program does not move.
    fn built_here() -> bool {
        static IS: OnceLock<bool> = OnceLock::new();
        *IS.get_or_init(|| {
            let me = std::process::id();
            std::env::current_exe().is_ok_and(|p| build_folder(p).is_some())
                || crate::peer::ancestors(me)
                    .into_iter()
                    .filter_map(crate::peer::program)
                    .any(|p| build_folder(p).is_some())
        })
    }

    /// The profile's folder of `<target>/debug/derm`, or of a test binary in
    /// `deps` or an example beside it: Cargo keeps `.cargo-lock` there. macOS
    /// names a program by the link it was started through.
    pub fn build_folder(exe: PathBuf) -> Option<PathBuf> {
        std::fs::canonicalize(&exe)
            .unwrap_or(exe)
            .ancestors()
            .skip(1)
            .take(2)
            .find(|d| d.join(".cargo-lock").is_file())
            .map(Path::to_path_buf)
    }
}

/// `DERM_TEST_HOME` as this process has it, for a derm it starts with an
/// environment of its own. None in a release build.
pub fn test_home() -> Option<(&'static str, std::ffi::OsString)> {
    if cfg!(debug_assertions) {
        return std::env::var_os("DERM_TEST_HOME").map(|v| ("DERM_TEST_HOME", v));
    }
    None
}

#[cfg(not(debug_assertions))]
pub const fn home_from_env() -> bool {
    false
}

/// The home in the system's record of this user.
#[cfg(unix)]
pub fn record_home() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut buf = vec![0u8; 16 * 1024];
    // SAFETY: an all-zero passwd is a valid value for getpwuid_r to fill.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: the buffer and the struct outlive the call; `out` is null or
    // points at `pw`.
    let rc = unsafe {
        libc::getpwuid_r(
            libc::getuid(),
            &mut pw,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut out,
        )
    };
    if rc != 0 || out.is_null() || pw.pw_dir.is_null() {
        return None;
    }
    // SAFETY: pw_dir is a NUL-terminated string inside `buf`.
    let dir = unsafe { std::ffi::CStr::from_ptr(pw.pw_dir) };
    Some(PathBuf::from(OsStr::from_bytes(dir.to_bytes())))
}

#[cfg(windows)]
pub fn record_home() -> Option<PathBuf> {
    crate::platform::windows::profile_dir()
}

#[cfg(not(any(unix, windows)))]
pub fn record_home() -> Option<PathBuf> {
    None
}

/// Both homes when `HOME` names another folder than the person's record:
/// (`HOME`'s, the record's).
pub fn moved_home() -> Option<(PathBuf, PathBuf)> {
    let (env, own) = (env_home()?, home_dir()?);
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    (real(&env) != real(&own)).then_some((env, own))
}

/// `socket_path` from its inputs.
pub fn socket_path_with(home: Option<&Path>, macos: bool) -> Option<PathBuf> {
    if macos {
        return Some(home?.join("Library/Application Support/derm/daemon.sock"));
    }
    Some(home?.join(".derm/run/derm/daemon.sock"))
}

/// The runtime folder from this process's environment and uid.
pub fn runtime_dir() -> Option<PathBuf> {
    runtime_dir_with(
        std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
        current_uid(),
        Path::new(RUN_USER),
    )
}

/// The runtime folder for `uid`, given the variable's value and the parent
/// of the per-user folders (`/run/user`; a temp folder in tests).
pub fn runtime_dir_with(xdg: Option<&OsStr>, uid: u32, run_user: &Path) -> Option<PathBuf> {
    if let Some(dir) = xdg.map(Path::new).filter(|p| p.is_absolute()) {
        return Some(dir.to_path_buf());
    }
    let dir = run_user.join(uid.to_string());
    owned_private_dir(&dir, uid).then_some(dir)
}

/// Whether `dir` is a folder, not a link, owned by `uid`, with no group or
/// other bits (the platform seam's `owned_private_dir`).
#[cfg(unix)]
pub fn owned_private_dir(dir: &Path, uid: u32) -> bool {
    crate::platform::owned_private_dir(dir, &uid)
}

#[cfg(not(unix))]
pub fn owned_private_dir(_dir: &Path, _uid: u32) -> bool {
    false
}

#[cfg(unix)]
pub fn current_uid() -> u32 {
    crate::platform::real_user()
}

#[cfg(not(unix))]
pub fn current_uid() -> u32 {
    u32::MAX
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("derm-rt-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_socket_follows_the_contract() {
        let h = Path::new("/home/u");
        assert_eq!(
            socket_path_with(Some(h), true),
            Some(h.join("Library/Application Support/derm/daemon.sock"))
        );
        // E1-10: under the home folder on Linux, whatever the runtime
        // folder is. (Until then: `/run/user/1/derm/daemon.sock` when a
        // runtime folder was known.)
        assert_eq!(
            socket_path_with(Some(h), false),
            Some(h.join(".derm/run/derm/daemon.sock"))
        );
        assert_eq!(socket_path_with(None, false), None);
    }

    #[test]
    fn the_variable_wins_when_it_is_absolute() {
        let root = temp("var");
        let uid = current_uid();
        assert_eq!(
            runtime_dir_with(Some(OsStr::new("/run/user/7")), uid, &root),
            Some(PathBuf::from("/run/user/7"))
        );
    }

    #[test]
    fn an_unset_variable_takes_the_users_own_run_folder() {
        let root = temp("unset");
        let uid = current_uid();
        let mine = root.join(uid.to_string());
        std::fs::create_dir(&mine).unwrap();
        std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(runtime_dir_with(None, uid, &root), Some(mine.clone()));
        // An empty or relative value counts as unset: `derm/daemon.sock`
        // relative to wherever the shell stands is no one's folder.
        assert_eq!(
            runtime_dir_with(Some(OsStr::new("")), uid, &root),
            Some(mine.clone())
        );
        assert_eq!(
            runtime_dir_with(Some(OsStr::new("run")), uid, &root),
            Some(mine)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_run_folder_that_is_not_private_and_ours_is_refused() {
        let uid = current_uid();
        // Absent.
        let root = temp("absent");
        assert_eq!(runtime_dir_with(None, uid, &root), None);
        // Group or other bits.
        for mode in [0o750, 0o705, 0o777, 0o711] {
            let root = temp(&format!("mode{mode:o}"));
            let dir = root.join(uid.to_string());
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(runtime_dir_with(None, uid, &root), None, "mode {mode:o}");
            let _ = std::fs::remove_dir_all(&root);
        }
        // A link to a private folder of ours.
        let root = temp("link");
        let real = root.join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&real, root.join(uid.to_string())).unwrap();
        assert_eq!(runtime_dir_with(None, uid, &root), None);
        // A file.
        let root2 = temp("file");
        std::fs::write(root2.join(uid.to_string()), b"x").unwrap();
        assert_eq!(runtime_dir_with(None, uid, &root2), None);
        // Another uid's folder: ours is private but under another uid's name.
        let other = uid.wrapping_add(1);
        let root3 = temp("other");
        let dir = root3.join(other.to_string());
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(runtime_dir_with(None, other, &root3), None);
        for r in [root, root2, root3] {
            let _ = std::fs::remove_dir_all(&r);
        }
    }

    /// V-2: a stopped program also says how to mean the person's own files.
    #[cfg(debug_assertions)]
    #[test]
    fn the_guards_message_names_both_ways_on() {
        let m = guard::message("DERM_TEST_HOME is not set");
        assert!(m.contains("DERM_TEST_HOME=env"), "{m}");
        assert!(m.contains("DERM_TEST_HOME=record"), "{m}");
    }

    #[cfg(debug_assertions)]
    #[test]
    fn a_tests_home_is_never_the_persons_own() {
        let root = temp("guard");
        let (own, scratch) = (root.join("own"), root.join("own/derm/target/test-home"));
        std::fs::create_dir_all(own.join(".local/share")).unwrap();
        std::fs::create_dir_all(&scratch).unwrap();
        std::os::unix::fs::symlink(&own, root.join("link")).unwrap();
        for home in ["own", "own/", "link", "own/../own", "own/none/.."] {
            assert_eq!(guard::full(&root.join(home)), guard::full(&own));
        }
        let temp = own.join("tmp");
        let persons =
            |home: &Path, at: &str| guard::persons(&own, Some(home), &temp, &root.join(at));
        for at in ["own/.local/share", "own/.data", "link/.data", "own"] {
            assert!(persons(&scratch, at), "{at}");
            // A HOME or a temp folder that holds the home excuses nothing.
            assert!(persons(&root, at), "{at}");
        }
        for at in ["own/derm/target/test-home/x", "own/tmp/x", "elsewhere"] {
            assert!(!persons(&scratch, at), "{at}");
        }
        std::fs::write(own.join("derm/target/.rustc_info.json"), "{}").unwrap();
        assert!(!persons(&temp, "own/derm/target/tmp/x"));
        // This test binary is in a build folder; an installed derm is not.
        assert!(guard::build_folder(std::env::current_exe().unwrap()).is_some());
        assert_eq!(guard::build_folder(root.join("bin/derm")), None);
        let link = root.join("linked-derm");
        std::os::unix::fs::symlink(std::env::current_exe().unwrap(), &link).unwrap();
        assert!(guard::build_folder(link).is_some());
        let _ = std::fs::remove_dir_all(&root);
    }
}
