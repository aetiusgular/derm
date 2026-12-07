//! C34 (a): only an agent account's chat needs Landlock. A chat as the person
//! starts the same, word for word, on a kernel without it. The kernel's
//! answer is made by a seccomp filter: `landlock_create_ruleset` (444 on
//! x86_64 and aarch64) returns ENOSYS.
#![cfg(target_os = "linux")]

use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

fn hide_landlock() -> std::io::Result<()> {
    let op = |code: u32, jt: u8, jf: u8, k: u32| libc::sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    };
    let mut f = [
        op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 0),
        op(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 1, 444),
        op(
            libc::BPF_RET | libc::BPF_K,
            0,
            0,
            libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32,
        ),
        op(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ALLOW),
    ];
    let prog = libc::sock_fprog {
        len: f.len() as u16,
        filter: f.as_mut_ptr(),
    };
    // SAFETY: two prctl calls; `prog` and `f` live across the second, which
    // copies them.
    let r = unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
            | libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &prog)
    };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn run(dir: &Path, landlock: bool, as_you: bool) -> (Option<i32>, String, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_derm"));
    c.args(["run", "--boundary", "none", "--no-daemon", "--chat", "c34"])
        .args(["--", "echo", "started"])
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("DERM_TEST_HOME", "env")
        .env("HOME", dir)
        .env("XDG_RUNTIME_DIR", dir);
    if as_you {
        c.env("DERM_RUN_AS", "you");
    }
    if !landlock {
        // SAFETY: the closure makes two system calls and takes no lock.
        unsafe { c.pre_exec(hide_landlock) };
    }
    let o = c.output().expect("derm runs");
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn c34_a_chat_as_the_person_starts_the_same_without_landlock() {
    let dir = std::env::temp_dir().join(format!("derm-c34-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // A machine with agent accounts or the agents' user runs a plain
    // `--boundary none` chat as one of them; the variable keeps it the
    // person's there.
    let accounts = ["/etc/derm/agents.json", "/etc/derm/agent-users.json"]
        .iter()
        .any(|p| Path::new(p).exists());
    for as_you in [true, false] {
        if accounts && !as_you {
            continue;
        }
        let with = run(&dir, true, as_you);
        let without = run(&dir, false, as_you);
        assert_eq!(with.0, Some(0), "{with:?}");
        assert!(with.1.contains("started"), "{with:?}");
        assert_eq!(with, without, "DERM_RUN_AS=you: {as_you}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `--account` names an agent account; `DERM_RUN_AS=you` would run that chat
/// as the person instead, with no domain: refused, not swapped.
#[test]
fn c34_derm_run_as_does_not_take_a_named_accounts_chat_away_from_it() {
    let dir = std::env::temp_dir().join(format!("derm-c34a-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_derm"))
        .args(["run", "--boundary", "none", "--no-daemon"])
        .args(["--account", "max", "--", "echo", "started"])
        .current_dir(&dir)
        .env("DERM_TEST_HOME", "env")
        .env("HOME", &dir)
        .env("DERM_RUN_AS", "you")
        .output()
        .expect("derm runs");
    let err = String::from_utf8_lossy(&o.stderr);
    assert_ne!(o.status.code(), Some(0), "{err}");
    assert!(
        err.contains("DERM_RUN_AS=you") && err.contains("--account max"),
        "{err}"
    );
    assert!(!String::from_utf8_lossy(&o.stdout).contains("started"));
    let _ = std::fs::remove_dir_all(&dir);
}
