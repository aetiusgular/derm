//! The per-account lock (contract C2 (5), Revise 4; RCHK4-2, RCHK6-3,
//! RCHK6-5). Lane B1's design (I), part 2.
//!
//! Two starts of one account at once race the daemon's list: the second
//! `derm run` reads `report.running` before the first's `run.start` is
//! posted. So `derm run` takes this lock before it reads the list and holds
//! it until the daemon lists the chat's own row alive (RCHK4-2), and the
//! end-of-chat sweep takes it and reads the list again under it (RCHK6-3).
//!
//! The lock is the person's (RCHK6-5: the helper's `sudoers.d` rule names
//! one person, whose list and lock these are): an exclusive `flock(2)` on
//! `<dir>/<account>.lock`, `dir` the person's own state folder. `flock`
//! belongs to the open file, so a `derm run` that dies releases it; the
//! descriptor is close-on-exec, so neither `sudo` nor the helper nor the
//! harness inherits it and outlives the holder. Fail safe: a folder or file
//! not the caller's, writable by others, or a link refuses; a lock not
//! taken within `wait` refuses, naming the account.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// Held while it lives; dropping it releases the lock.
#[derive(Debug)]
pub(crate) struct AccountLock {
    _fd: OwnedFd,
    #[cfg_attr(not(test), allow(dead_code))]
    account: String,
}

impl AccountLock {
    /// The account this lock holds (tests read it).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn account(&self) -> &str {
        &self.account
    }
}

/// Takes the lock of `account` in `dir`, waiting up to `wait` for another
/// holder. `Err(why)` names the account and why: the chat is refused.
pub(crate) fn lock_account(
    dir: &Path,
    account: &str,
    wait: Duration,
) -> Result<AccountLock, String> {
    if !super::launch::account_name_ok(account) {
        return Err(format!(
            "derm run: {account:?} is not an agent account's name"
        ));
    }
    // SAFETY: geteuid cannot fail.
    let me = unsafe { libc::geteuid() };
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("derm run: the lock folder {}: {e}", dir.display()))?;
    if !meta.is_dir() || meta.uid() != me || meta.mode() & 0o022 != 0 {
        return Err(format!(
            "derm run: the lock folder {} is not a folder of uid {me} that only it can write; \
             {account}'s lock is not taken and the chat is refused",
            dir.display()
        ));
    }
    let path = dir.join(format!("{account}.lock"));
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("derm run: {} holds a NUL", path.display()))?;
    // SAFETY: a NUL-terminated path; the result is checked.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(format!(
            "derm run: cannot open {account}'s lock {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: fd is ours and open.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: fstat into a zeroed struct on our open descriptor.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(format!(
            "derm run: cannot read {account}'s lock {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    if st.st_mode & libc::S_IFMT != libc::S_IFREG || st.st_uid != me || st.st_mode & 0o077 != 0 {
        return Err(format!(
            "derm run: {account}'s lock {} is not a 0600 file of uid {me}; the chat is refused",
            path.display()
        ));
    }
    let until = Instant::now() + wait;
    loop {
        // SAFETY: integer syscall on our open descriptor.
        if unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(AccountLock {
                _fd: fd,
                account: account.to_string(),
            });
        }
        let e = std::io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::EWOULDBLOCK) | Some(libc::EINTR) => {}
            _ => {
                return Err(format!(
                    "derm run: cannot lock {account} ({}): {e}; the chat is refused",
                    path.display()
                ))
            }
        }
        if Instant::now() >= until {
            return Err(format!(
                "derm run: another start or end of {account} holds its lock ({}) after {} s; \
                 the chat is refused, try again once it is done (see derm status)",
                path.display(),
                wait.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct Dir(std::path::PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn dir(name: &str) -> Dir {
        let p = std::env::temp_dir().join(format!("dlock-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        Dir(p)
    }
    const NOW: Duration = Duration::ZERO;
    /// For taking a lock right after its holder dropped it. `flock` belongs
    /// to the open file description, and a program another thread of the
    /// test binary is starting holds a copy of every descriptor from its
    /// `fork` until its `exec` closes the close-on-exec ones; a lock dropped
    /// in that window stays held until the `exec` (V by run: about 1 in 16
    /// zero-wait retakes failed with a thread starting `/bin/true` in a
    /// loop). So a retake waits, as `derm run`'s does; far less than
    /// [`CHILD_SECS`], so a descriptor a started program kept would still
    /// fail it.
    const RETAKE: Duration = Duration::from_secs(1);
    /// How long the started program of the inheritance test runs.
    const CHILD_SECS: &str = "5";

    #[test]
    fn one_holder_per_account_and_a_drop_releases_it() {
        let d = dir("one");
        let first = lock_account(&d.0, "derm-max", NOW).unwrap();
        assert_eq!(first.account(), "derm-max");
        let e = lock_account(&d.0, "derm-max", Duration::from_millis(100)).unwrap_err();
        assert!(
            e.contains("derm-max") && e.contains("holds its lock"),
            "{e}"
        );
        // Another account is not held.
        let other = lock_account(&d.0, "derm-ann", NOW).unwrap();
        drop(first);
        let again = lock_account(&d.0, "derm-max", RETAKE).unwrap();
        drop((other, again));
        let mode = std::fs::metadata(d.0.join("derm-max.lock")).unwrap().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_waiting_start_takes_the_lock_once_the_holder_lets_go() {
        let d = dir("wait");
        let first = lock_account(&d.0, "derm-max", NOW).unwrap();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            drop(first);
        });
        lock_account(&d.0, "derm-max", Duration::from_secs(5)).unwrap();
        t.join().unwrap();
    }

    #[test]
    fn the_lock_is_not_inherited_by_a_started_program() {
        let d = dir("exec");
        let held = lock_account(&d.0, "derm-max", NOW).unwrap();
        // A program started while the lock is held, still running after
        // the holder lets go (as sudo and the helper are).
        let mut child = std::process::Command::new("/bin/sleep")
            .arg(CHILD_SECS)
            .spawn()
            .unwrap();
        drop(held);
        // Were the descriptor inherited, the sleeping child would still
        // hold the lock for longer than the retake waits.
        let r = lock_account(&d.0, "derm-max", RETAKE);
        let _ = child.kill();
        let _ = child.wait();
        r.unwrap();
    }

    #[test]
    fn a_lock_dropped_while_another_thread_starts_programs_is_retaken_within_the_wait() {
        // The cause of the inheritance test's flake (part 1's review): a
        // program being started by another thread holds the dropped lock's
        // descriptor until its exec. A retake that waits gets it.
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let d = dir("fork");
        let stop = Arc::new(AtomicBool::new(false));
        let starting = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let _ = std::process::Command::new("/bin/true").status();
                }
            })
        };
        let mut missed = Vec::new();
        for i in 0..300 {
            match lock_account(&d.0, "derm-max", RETAKE) {
                Ok(held) => drop(held),
                Err(e) => missed.push(format!("{i}: {e}")),
            }
        }
        stop.store(true, Ordering::Relaxed);
        starting.join().unwrap();
        assert!(missed.is_empty(), "{missed:?}");
    }

    #[test]
    fn a_bad_name_a_link_or_a_folder_others_can_write_refuses() {
        let d = dir("bad");
        for bad in ["max", "derm-", "derm-../x", "derm-Max", "derm-a/b"] {
            assert!(lock_account(&d.0, bad, NOW).is_err(), "{bad}");
        }
        std::os::unix::fs::symlink("/dev/null", d.0.join("derm-lnk.lock")).unwrap();
        assert!(lock_account(&d.0, "derm-lnk", NOW).is_err());
        std::fs::write(d.0.join("derm-open.lock"), "").unwrap();
        std::fs::set_permissions(
            d.0.join("derm-open.lock"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(lock_account(&d.0, "derm-open", NOW).is_err());
        std::fs::set_permissions(&d.0, std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = lock_account(&d.0, "derm-max", NOW).unwrap_err();
        assert!(e.contains("only it can write"), "{e}");
    }
}
