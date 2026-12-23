//! The verbs that only a person may run refuse under a `derm run`, by its
//! process, when the chat's token variables are taken away (M1 step 11,
//! B-C16). macOS CI of `d924a31a` showed `derm secret remove` going on to its
//! terminal check there: six copies of the rule walked up from this process's
//! uid, not its pid. A terminal is no wall: a chat can open one of its own.
//!
//! In an agent account's chat on Linux derm may not read the path of the
//! program above it (another user's process, outside the chat's Landlock
//! domain), so there each case runs beneath such a program too. On macOS a
//! chat reads that path (contracts/macos-accounts.md, C12).
#![cfg(unix)]

#[path = "support/exec.rs"]
mod test_exec;

use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(name: &str) -> Dir {
    let d = std::env::temp_dir().join(format!("derm-inside-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("home")).unwrap();
    // `nobody` runs derm from here when the tests run as root.
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    Dir(d)
}

/// Started as a copy of this test binary named `derm` (in `derm run`'s place;
/// a copy of `/bin/sh` does not do on macOS, `derm_core::peer`'s tests): runs
/// the real derm with the words it is given and ends with its code.
#[test]
fn helper_a_derm_that_runs_derm() {
    let Ok(words) = std::env::var("DERM_INSIDE_HELPER") else {
        return;
    };
    let program = std::env::var("DERM_INSIDE_PROGRAM").unwrap();
    // The programs between this one and derm, if any.
    let between = std::env::var("DERM_INSIDE_BETWEEN").unwrap_or_default();
    let mut line: Vec<&str> = between.split('\u{1f}').collect();
    line.retain(|w| !w.is_empty());
    line.push(&program);
    let mut c = Command::new(line[0]);
    c.args(&line[1..])
        .args(words.split(' '))
        .env_remove("DERM_INSIDE_HELPER")
        .env_remove("DERM_INSIDE_BETWEEN")
        .env_remove("DERM_INSIDE_PROGRAM");
    #[cfg(target_os = "linux")]
    if std::env::var_os("DERM_INSIDE_REFUSED").is_some() {
        c.env_remove("DERM_INSIDE_REFUSED");
        keep_my_path_from(&mut c);
    }
    let st = c.status().unwrap();
    std::process::exit(st.code().unwrap_or(99));
}

/// Keeps the path of this process's program from the one `c` starts, as an
/// agent account's chat on Linux is kept from `derm run`'s. Not dumpable: no
/// process but root's reads its `/proc/<pid>/exe` (Linux v6.18
/// `kernel/ptrace.c:339-344`). Root's child is another, plain user, as the
/// account is (`nobody`).
#[cfg(target_os = "linux")]
fn keep_my_path_from(c: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: prctl with integer arguments.
    let r = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    assert_eq!(r, 0);
    if root() {
        c.uid(65534).gid(65534);
    }
}

fn root() -> bool {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// The path of the program above derm: derm may read it, or Linux refuses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Above {
    Read,
    Refused,
}
const BOTH: &[Above] = if cfg!(target_os = "linux") {
    &[Above::Read, Above::Refused]
} else {
    &[Above::Read]
};

/// The real derm; a link to it (or a copy) in `d` where `nobody` runs it, whom
/// a 0700 home would keep from the build folder.
fn derm(d: &Path, above: Above) -> PathBuf {
    let built = PathBuf::from(env!("CARGO_BIN_EXE_derm"));
    if above == Above::Read || !root() {
        return built;
    }
    let to = d.join("the-real").join("derm");
    if !to.exists() {
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        if std::fs::hard_link(&built, &to).is_err() {
            test_exec::copy_exec(&built, &to, 0o755);
        }
    }
    to
}

/// `derm <words>` under a program named `parent`; on a terminal of its own
/// when `tty`. Its exit code and what it said on stderr or that terminal.
fn under(d: &Path, parent: &str, above: Above, words: &str, tty: bool) -> (Option<i32>, String) {
    far_under(d, parent, above, &[], words, tty)
}

/// The same with the words of `between` before derm's, which put other
/// programs between it and `parent`.
fn far_under(
    d: &Path,
    parent: &str,
    above: Above,
    between: &[String],
    words: &str,
    tty: bool,
) -> (Option<i32>, String) {
    let copy = d.join(parent);
    if !copy.exists() {
        std::fs::copy(std::env::current_exe().unwrap(), &copy).unwrap();
    }
    let mut c = Command::new(&copy);
    c.args([
        "helper_a_derm_that_runs_derm",
        "--exact",
        "--nocapture",
        "--test-threads=1",
    ])
    .env_clear()
    .env("DERM_INSIDE_HELPER", words)
    .env("DERM_INSIDE_PROGRAM", derm(d, above))
    .env("DERM_INSIDE_BETWEEN", between.join("\u{1f}"))
    .env("DERM_TEST_HOME", "env")
    // First what a test puts there itself, in `bin`.
    .env("PATH", {
        let path = std::env::var("PATH").unwrap_or_default();
        format!("{}:{path}", d.join("bin").display())
    })
    .env("HOME", d.join("home"))
    .current_dir(d.join("home"))
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
    if above == Above::Refused {
        c.env("DERM_INSIDE_REFUSED", "1");
    }
    let mut screen = None;
    if tty {
        let (mut m, mut s) = (0, 0);
        // SAFETY: openpty writes two descriptors; the rest may be null.
        let r = unsafe {
            libc::openpty(
                &mut m,
                &mut s,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(r, 0, "openpty");
        // SAFETY: both are open and owned by nothing else.
        let (m, s) = unsafe { (OwnedFd::from_raw_fd(m), OwnedFd::from_raw_fd(s)) };
        c.stdin(Stdio::from(s.try_clone().unwrap()))
            .stdout(Stdio::from(s.try_clone().unwrap()))
            .stderr(Stdio::from(s));
        screen = Some(std::fs::File::from(m));
    }
    let mut tries = 0;
    let mut child = loop {
        match c.spawn() {
            Ok(x) => break x,
            // A forking test thread may hold the copy open for writing.
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 100 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => panic!("{e}"),
        }
    };
    // Its own ends of the terminal go, so that reading it comes to an end.
    drop(c);
    use std::io::Read;
    let mut said = Vec::new();
    let mut buf = [0u8; 4096];
    let mut from: Box<dyn Read> = match screen {
        Some(f) => Box::new(f),
        None => Box::new(child.stderr.take().unwrap()),
    };
    // Linux ends a terminal nobody holds with EIO.
    while let Ok(n) = from.read(&mut buf) {
        if n == 0 {
            break;
        }
        said.extend_from_slice(&buf[..n]);
    }
    let code = child.wait().unwrap().code();
    (code, String::from_utf8_lossy(&said).into_owned())
}

const VERBS: [&str; 9] = [
    "secret remove derm-m1-none",
    "agents logout claude-code --account none",
    "audit anchor --file /nonexistent/anchor",
    "init",
    "signin mode claude-code auto",
    "setup",
    "setup sandbox",
    "run --boundary none --ungated --dry-run -- true",
    "project add /nonexistent/derm-m1-none",
];

#[test]
fn every_verb_of_the_persons_is_refused_under_a_derm_run_with_no_token_names() {
    let d = dir("verbs");
    let mut went_on = Vec::new();
    for above in BOTH {
        for v in VERBS {
            let (code, said) = under(&d.0, "derm", *above, v, false);
            let refused = said.contains("a derm run (pid ")
                && said.contains("started this")
                && code != Some(0);
            if !refused {
                went_on.push(format!("{v} ({above:?}): {code:?} {said}"));
            }
        }
    }
    assert!(went_on.is_empty(), "{went_on:#?}");
    // Only by that name: the same words under another program are not a chat.
    // (`init` and `setup` would go on to do their work.)
    for above in BOTH {
        for v in VERBS.iter().filter(|v| v.contains(' ')) {
            let (_, said) = under(&d.0, "other", *above, v, false);
            assert!(
                !said.contains("a derm run (pid "),
                "{v} ({above:?}): {said}"
            );
        }
    }
}

/// `derm watch --approve` answers the gate's asks, so it is never an agent's
/// to start (S2).
#[test]
fn the_approver_does_not_start_under_a_derm_run_with_no_token_names() {
    let d = dir("approve");
    for above in BOTH {
        let (code, said) = under(&d.0, "derm", *above, "watch --approve", false);
        assert!(
            code == Some(2)
                && said.contains("refused: this process is inside a derm chat (its ancestor ")
                && said.contains(" is `derm run`)"),
            "{above:?}: {code:?} {said}"
        );
    }
}

#[test]
fn a_terminal_the_chat_opened_itself_does_not_let_it_remove_a_secret() {
    let d = dir("tty");
    for above in BOTH {
        // The person's own, on a terminal: past the rule, to the name it has
        // not.
        let (_, said) = under(&d.0, "other", *above, "secret remove derm-m1-none", true);
        assert!(
            said.contains("derm-m1-none") && !said.contains("only from a terminal"),
            "control ({above:?}): {said}"
        );
        let (code, said) = under(&d.0, "derm", *above, "secret remove derm-m1-none", true);
        assert_eq!(code, Some(2), "{above:?}: {said}");
        assert!(
            said.contains("refused inside a chat (a derm run (pid "),
            "{above:?}: {said}"
        );
    }
}

/// With no mode in the person's settings, a chat started at their terminal
/// takes its sign-in unasked, and one started inside a chat asks first. The
/// default goes by the same rule. A dry run says which, and starts nothing.
#[test]
fn a_chat_started_inside_a_chat_asks_about_its_sign_in_by_default() {
    let d = dir("signin");
    let bin = d.0.join("bin");
    std::fs::create_dir(&bin).unwrap();
    // A dry run looks for the program.
    test_exec::write_exec(&bin.join("codex"), b"#!/bin/sh\nexit 1\n", 0o755);
    let words = "run codex --boundary none --no-daemon --dry-run";
    let mut wrong = Vec::new();
    for above in BOTH {
        for (parent, mode) in [
            (
                "derm",
                "ask mode (default for a chat started from inside a chat)",
            ),
            ("other", "auto mode (default at a terminal)"),
        ] {
            let (code, said) = under(&d.0, parent, *above, words, true);
            if code != Some(0) || !said.contains(&format!("sign-in: codex in {mode}")) {
                wrong.push(format!("under {parent} ({above:?}): {code:?} {said}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A `derm run` is seen however many programs are between it and derm, and
/// whatever they are called.
#[test]
fn a_derm_run_is_seen_above_any_line_of_programs() {
    let d = dir("line");
    let words = "secret remove derm-m1-none";
    let mut went_on = Vec::new();
    for (what, between) in [
        ("300 shells", test_exec::shells(300)),
        ("a name that is no text", test_exec::a_cut_name(&d.0)),
    ] {
        let run = |parent| far_under(&d.0, parent, Above::Read, &between, words, true);
        // The person's own, as in the test above.
        let (_, said) = run("other");
        assert!(
            said.contains("derm-m1-none") && !said.contains("only from a terminal"),
            "control ({what}): {said}"
        );
        let (code, said) = run("derm");
        if code != Some(2) || !said.contains("refused inside a chat (a derm run (pid ") {
            went_on.push(format!("{what}: {code:?} {said}"));
        }
    }
    assert!(went_on.is_empty(), "{went_on:#?}");
}
