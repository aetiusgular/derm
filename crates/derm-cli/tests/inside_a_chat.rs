//! The verbs that only a person may run refuse under a `derm run`, by its
//! process, when the chat's token variables are taken away (M1 step 11,
//! B-C16). macOS CI of `d924a31a` showed `derm secret remove` going on to its
//! terminal check there: six copies of the rule walked up from this process's
//! uid, not its pid. A terminal is no wall: a chat can open one of its own.
#![cfg(unix)]

use std::os::fd::{FromRawFd, OwnedFd};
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
    let st = Command::new(env!("CARGO_BIN_EXE_derm"))
        .args(words.split(' '))
        .env_remove("DERM_INSIDE_HELPER")
        .status()
        .unwrap();
    std::process::exit(st.code().unwrap_or(99));
}

/// `derm <words>` under a program named `parent`; on a terminal of its own
/// when `tty`. Its exit code and what it said on stderr or that terminal.
fn under(d: &Path, parent: &str, words: &str, tty: bool) -> (Option<i32>, String) {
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
    .env("DERM_TEST_HOME", "env")
    .env("PATH", std::env::var_os("PATH").unwrap_or_default())
    .env("HOME", d.join("home"))
    .current_dir(d.join("home"))
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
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

const VERBS: [&str; 6] = [
    "secret remove derm-m1-none",
    "agents logout claude-code --account none",
    "audit anchor --file /nonexistent/anchor",
    "init",
    "signin mode claude-code auto",
    "setup",
];

#[test]
fn every_verb_of_the_persons_is_refused_under_a_derm_run_with_no_token_names() {
    let d = dir("verbs");
    let went_on: Vec<String> = VERBS
        .iter()
        .filter_map(|v| {
            let (code, said) = under(&d.0, "derm", v, false);
            let refused = said.contains("a derm run (pid ")
                && said.contains("started this")
                && code != Some(0);
            (!refused).then(|| format!("{v}: {code:?} {said}"))
        })
        .collect();
    assert!(went_on.is_empty(), "{went_on:#?}");
    // Only by that name: the same words under another program are not a chat.
    // (`init` and `setup` would go on to do their work.)
    for v in VERBS.iter().filter(|v| v.contains(' ')) {
        let (_, said) = under(&d.0, "other", v, false);
        assert!(!said.contains("a derm run (pid "), "{v}: {said}");
    }
}

#[test]
fn a_terminal_the_chat_opened_itself_does_not_let_it_remove_a_secret() {
    let d = dir("tty");
    // The person's own, on a terminal: past the rule, to the name it has not.
    let (_, said) = under(&d.0, "other", "secret remove derm-m1-none", true);
    assert!(
        said.contains("derm-m1-none") && !said.contains("only from a terminal"),
        "control: {said}"
    );
    let (code, said) = under(&d.0, "derm", "secret remove derm-m1-none", true);
    assert_eq!(code, Some(2), "{said}");
    assert!(
        said.contains("refused inside a chat (a derm run (pid "),
        "{said}"
    );
}
