//! Executables written for tests, from a child process (rules case 154).
//!
//! A test thread that forks keeps a copy of every descriptor this process
//! holds until its child execs (`O_CLOEXEC` closes it only there), and
//! Linux refuses to exec a file that any process holds open for write:
//! ETXTBSY, "Text file busy", os error 26 (execve(2); Linux v7.0
//! `fs/exec.c:796` `exe_file_deny_write_access`, which fails while
//! `i_writecount` is positive, `include/linux/fs.h:2794-2798`). A file this test process writes and then runs can hit
//! that window while another test forks (rust-lang/rust#114554, open). So
//! the file is written by `/bin/sh` in a child, and this process never
//! opens it for write: the same fix as `run/mod.rs` `script`,
//! `agents/tests.rs` `script` and `run/mount/tests.rs` `write_exec`
//! (`5a3b9ad`). Reproduced outside derm (3 of 3,000 execs failed with a
//! direct write, 0 of 3,000 written from a child) and in
//! `run::boundary::sbx::tests` (2 of 200 runs, A2 code lane).
//!
//! Used by `derm-cli`'s unit tests (`#[path]` in `main.rs`) and by the
//! integration tests that run a stand-in (`#[path]` in each).
#![allow(dead_code)]

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

/// Writes `bytes` to `path` with `mode`, from a child process.
pub fn write_exec(path: &Path, bytes: &[u8], mode: u32) {
    let mut c = Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod \"$2\" \"$1\"", "sh"])
        .arg(path)
        .arg(format!("{mode:o}"))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    // Dropped at the end of the statement: the child sees EOF.
    c.stdin.take().unwrap().write_all(bytes).unwrap();
    let status = c.wait().unwrap();
    assert!(status.success(), "writing {}: {status}", path.display());
}

/// Copies `from` to `to` with `mode`, from a child process (`cp`).
pub fn copy_exec(from: &Path, to: &Path, mode: u32) {
    let status = Command::new("/bin/sh")
        .args(["-c", "cp \"$1\" \"$2\" && chmod \"$3\" \"$2\"", "sh"])
        .arg(from)
        .arg(to)
        .arg(format!("{mode:o}"))
        .status()
        .unwrap();
    assert!(
        status.success(),
        "copying {} to {}: {status}",
        from.display(),
        to.display()
    );
}

/// For a test whose own code under test writes an executable in this
/// process before the test runs it (so [`write_exec`] cannot help): runs
/// the test `name` (its full path, `setup::tests::x`) by itself in a new
/// test process with one thread, where no other test forks, and returns
/// false; in that process it returns true and the test goes on. As
/// `derm-core`'s `platform::unix` tests' `alone()`.
pub fn alone(name: &str) -> bool {
    if std::env::var_os("DERM_TEST_ALONE").is_some_and(|v| v == name) {
        return true;
    }
    let out = Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--test-threads=1"])
        .env("DERM_TEST_ALONE", name)
        .output()
        .unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{name} alone:\n{said}");
    assert!(
        said.contains("1 passed"),
        "{name} did not run alone:\n{said}"
    );
    false
}
