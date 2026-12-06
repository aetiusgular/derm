//! The root helper's sweep of an idle account (contract C2 (6); RCHK5-1,
//! RCHK6-1, RCHK6-4). Lane B1, part 2. The doc of each step is on its
//! public wrapper in `super` ([`super::end_processes_of`],
//! [`super::sweep_and_check`]).

use std::time::{Duration, Instant};

/// At most this many `kill(-1, SIGKILL)` rounds per sweep. One round ends
/// everything on Linux (`kernel/signal.c:1582-1600`); XNU snapshots the
/// pids first (`kern_proc.c:4201-4325`), so a hopper can need more, and a
/// hopper no round catches is the check's to refuse (RCHK6-1).
const MAX_ROUNDS: u32 = 20;
/// The whole round loop's bound.
const ROUNDS_FOR: Duration = Duration::from_secs(2);
/// A signalled process is a zombie a moment after `kill` returns; the list
/// is read after this pause.
const SETTLE: Duration = Duration::from_millis(20);
/// How long the locked uid list is read again before it refuses (C2 (6)
/// step (3): "about a second"; launchd reaps an orphan's zombie meanwhile).
const LIST_FOR: Duration = Duration::from_secs(1);
const LIST_EVERY: Duration = Duration::from_millis(50);

/// `Err` for uid 0, gid 0 and the caller's own real uid: never as root,
/// never the person (derm's Linux `run/landlock/reprobe.rs`
/// `sweep_allowed`). Fail safe: an account's uid and group are never 0.
pub(super) fn sweep_target_allowed(uid: u32, gid: u32) -> Result<(), String> {
    if uid == 0 {
        return Err("derm: refusing to end the processes of uid 0 (root)".into());
    }
    if gid == 0 {
        return Err(format!(
            "derm: refusing to end the processes of uid {uid} as group 0: an account's group \
             is its own"
        ));
    }
    // SAFETY: getuid cannot fail.
    let me = unsafe { libc::getuid() };
    if uid == me {
        return Err(format!(
            "derm: refusing to end the processes of uid {uid}: that is the caller's own uid"
        ));
    }
    Ok(())
}

/// One round: a child that drops to `uid`/`gid` for good and sends
/// `kill(-1, SIGKILL)`. The child writes one byte on a pipe once the drop
/// held (its uids read back as `uid`), before the signal: XNU's POSIX
/// `kill(-1)` may end the sender itself (`killpg1_allfilt`), so its exit
/// status does not say whether the drop held; the byte does. Only
/// async-signal-safe calls after `fork`.
fn one_round(uid: u32, gid: u32) -> Result<(), String> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: a two-element array for pipe; fcntl on its descriptors.
    unsafe {
        if libc::pipe(fds.as_mut_ptr()) != 0 {
            return Err(format!("pipe: {}", std::io::Error::last_os_error()));
        }
        for fd in fds {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
    }
    // SAFETY: fork; the child runs only async-signal-safe calls and _exit.
    let child = unsafe { libc::fork() };
    if child < 0 {
        let e = std::io::Error::last_os_error();
        // SAFETY: closing our own descriptors.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        return Err(format!("fork: {e}"));
    }
    if child == 0 {
        // SAFETY: async-signal-safe calls only, then _exit.
        unsafe {
            libc::close(fds[0]);
            if libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(gid as libc::gid_t) != 0
                || libc::setuid(uid as libc::uid_t) != 0
                || libc::getuid() != uid as libc::uid_t
                || libc::geteuid() != uid as libc::uid_t
                || libc::getgid() != gid as libc::gid_t
            {
                libc::_exit(126);
            }
            // Root cannot be regained: the drop is for good.
            if libc::setuid(0) == 0 {
                libc::_exit(125);
            }
            let ok = b'k';
            libc::write(fds[1], (&ok as *const u8).cast(), 1);
            libc::kill(-1, libc::SIGKILL);
            libc::_exit(0);
        }
    }
    // SAFETY: our own descriptors and child.
    unsafe {
        libc::close(fds[1]);
        let mut byte = 0u8;
        let n = loop {
            let n = libc::read(fds[0], (&mut byte as *mut u8).cast(), 1);
            if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break n;
        };
        libc::close(fds[0]);
        let mut st = 0;
        while libc::waitpid(child, &mut st, 0) < 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
        {}
        if n != 1 || byte != b'k' {
            let how = if libc::WIFEXITED(st) {
                format!("exit {}", libc::WEXITSTATUS(st))
            } else {
                format!("status {st}")
            };
            return Err(format!(
                "the drop to uid {uid} (group {gid}) failed ({how}); the helper must run as root"
            ));
        }
    }
    Ok(())
}

fn live_of(uid: u32) -> Result<usize, String> {
    Ok(derm_core::kinfo::processes_of(uid)?
        .iter()
        .filter(|p| !p.zombie && (p.ruid == uid || p.euid == uid || p.svuid == uid))
        .count())
}

/// The rounds of [`super::end_processes_of`]: how many were sent.
pub(super) fn end_rounds(uid: u32, gid: u32) -> Result<u32, String> {
    sweep_target_allowed(uid, gid)?;
    let until = Instant::now() + ROUNDS_FOR;
    let mut rounds = 0;
    loop {
        one_round(uid, gid)
            .map_err(|e| format!("derm: cannot end the processes of uid {uid}: {e}"))?;
        rounds += 1;
        std::thread::sleep(SETTLE);
        let live = live_of(uid)
            .map_err(|e| format!("derm: cannot list the processes of uid {uid}: {e}"))?;
        if live == 0 || rounds >= MAX_ROUNDS || Instant::now() >= until {
            return Ok(rounds);
        }
    }
}

/// `launchctl bootout user/<uid>` with an empty environment; `Some(what
/// failed)` naming `user/<uid>`, or `None` when it exited 0 (RCHK6-4).
#[cfg(target_os = "macos")]
fn bootout(uid: u32) -> Option<String> {
    let domain = format!("user/{uid}");
    match std::process::Command::new("/bin/launchctl")
        .args(["bootout", &domain])
        .env_clear()
        .stdin(std::process::Stdio::null())
        .output()
    {
        Ok(o) if o.status.success() => None,
        Ok(o) => {
            let said = String::from_utf8_lossy(&o.stderr);
            let said = super::sweep_log::clean(said.trim(), 300);
            Some(format!("launchctl bootout {domain}: {}: {said}", o.status))
        }
        Err(e) => Some(format!("launchctl bootout {domain}: not run: {e}")),
    }
}

/// A sweep that did not pass: the refusal, and what had run before it, for
/// the system log ([`super::sweep_log`], I-6).
#[derive(Debug)]
pub(crate) struct Refused {
    pub why: String,
    /// The `kill(-1)` rounds sent, 0 when they did not end.
    pub rounds: u32,
    /// `launchctl bootout`'s result, `None` when it did not run.
    pub bootout: Option<Result<(), String>>,
}

/// The whole of [`super::sweep_and_check`].
pub(super) fn run(account: &str, uid: u32, gid: u32) -> Result<super::Swept, Refused> {
    sweep_target_allowed(uid, gid).map_err(|e| Refused {
        why: format!("{e} ({account})"),
        rounds: 0,
        bootout: None,
    })?;
    #[cfg(target_os = "macos")]
    let (bootout, booted) = {
        let failed = bootout(uid);
        (failed.clone(), Some(failed.map_or(Ok(()), Err)))
    };
    #[cfg(not(target_os = "macos"))]
    let (bootout, booted) = (None, None);
    let mut rounds = 0;
    after_bootout(account, uid, gid, bootout, &mut rounds).map_err(|why| Refused {
        why,
        rounds,
        bootout: booted,
    })
}

/// Steps (2) and (3) and RCHK7-2's job check; `sent` is the rounds sent.
fn after_bootout(
    account: &str,
    uid: u32,
    gid: u32,
    bootout: Option<String>,
    sent: &mut u32,
) -> Result<super::Swept, String> {
    let rounds =
        end_rounds(uid, gid).map_err(|e| format!("{e} ({account}); the chat is refused"))?;
    *sent = rounds;
    // Step (3): the locked list, read again until empty or the bound.
    let until = Instant::now() + LIST_FOR;
    let pids = loop {
        let read = derm_core::kinfo::pids_by_uid(uid);
        match &read {
            Ok(p) if !p.is_empty() && Instant::now() < until => {
                std::thread::sleep(LIST_EVERY);
            }
            _ => break read,
        }
    };
    super::uid_list_verdict(pids.as_deref().map_err(String::as_str), account, uid)?;
    let procs = derm_core::kinfo::processes_of(uid);
    super::leftover_verdict(procs.as_deref().map_err(String::as_str), account, uid)?;
    // RCHK7-2: a failed bootout may have left a job loaded; refuse if
    // `launchctl print` lists one (or cannot be read).
    #[cfg(target_os = "macos")]
    let jobs = match &bootout {
        None => None,
        Some(_) => {
            let printed = print_domain(uid);
            loaded_jobs_verdict(printed.as_deref().map_err(String::as_str), account, uid)?;
            Some(format!("launchctl print user/{uid}: no job listed"))
        }
    };
    #[cfg(not(target_os = "macos"))]
    let jobs = None;
    Ok(super::Swept {
        bootout,
        rounds,
        jobs,
    })
}

/// `launchctl print user/<uid>` as root with an empty environment:
/// `Ok(stdout)` when it exited 0.
#[cfg(target_os = "macos")]
fn print_domain(uid: u32) -> Result<String, String> {
    let domain = format!("user/{uid}");
    match std::process::Command::new("/bin/launchctl")
        .args(["print", &domain])
        .env_clear()
        .stdin(std::process::Stdio::null())
        .output()
    {
        Ok(o) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout).into_owned()),
        Ok(o) => {
            let said = String::from_utf8_lossy(&o.stderr);
            let said = super::sweep_log::clean(said.trim(), 300);
            Err(format!("launchctl print {domain}: {}: {said}", o.status))
        }
        Err(e) => Err(format!("launchctl print {domain}: not run: {e}")),
    }
}

/// [`super::loaded_jobs_verdict`].
pub(super) fn loaded_jobs_verdict(
    printed: Result<&str, &str>,
    account: &str,
    uid: u32,
) -> Result<(), String> {
    let refuse = |why: String| {
        Err(format!(
            "derm run: {account} (uid {uid}): launchctl bootout failed and {why}; the chat is \
             refused (RCHK7-2)"
        ))
    };
    let text = match printed {
        Ok(t) => t,
        Err(e) => {
            return refuse(format!(
                "whether a job is still loaded cannot be read ({e})"
            ))
        }
    };
    let mut lines = text.lines();
    if !lines.by_ref().any(|l| l.trim() == "services = {") {
        return refuse("launchctl print shows no services block to read".into());
    }
    let mut listed: Vec<String> = Vec::new();
    let mut closed = false;
    for l in lines {
        let t = l.trim();
        if t == "}" {
            closed = true;
            break;
        }
        if !t.is_empty() {
            // A label is the account's own text: cleaned before it is said.
            let label = t.split_whitespace().last().unwrap_or(t);
            listed.push(super::sweep_log::clean(label, 100));
        }
    }
    if !closed {
        return refuse("launchctl print's services block does not close".into());
    }
    if listed.is_empty() {
        return Ok(());
    }
    let n = listed.len();
    listed.truncate(5);
    refuse(format!(
        "launchctl print user/{uid} still lists {n} job(s) ({})",
        listed.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_group_0_and_the_callers_own_uid_are_never_swept() {
        assert!(sweep_target_allowed(0, 0).is_err());
        assert!(sweep_target_allowed(0, 47_611).is_err());
        assert!(sweep_target_allowed(47_611, 0).is_err());
        // SAFETY: getuid cannot fail.
        let me = unsafe { libc::getuid() };
        if me != 0 {
            let e = sweep_target_allowed(me, 47_611).unwrap_err();
            assert!(e.contains("caller's own uid"), "{e}");
        }
        assert!(sweep_target_allowed(47_611, 47_611).is_ok());
        // The public entries refuse before they do anything.
        assert!(super::super::end_processes_of(0, 0).is_err());
        let e = super::super::sweep_and_check("derm-root", 0, 0).unwrap_err();
        assert!(e.contains("derm-root"), "{e}");
    }

    #[test]
    fn a_sweep_without_root_fails_on_the_drop_and_ends_nothing() {
        // SAFETY: getuid cannot fail.
        if unsafe { libc::getuid() } == 0 {
            return; // As root the drop holds; the root red tests cover it.
        }
        let e = end_rounds(47_619, 47_619).unwrap_err();
        assert!(e.contains("drop to uid 47619"), "{e}");
        let e = run("derm-x", 47_619, 47_619).unwrap_err();
        assert!(e.why.contains("refused") && e.rounds == 0, "{e:?}");
    }

    /// RCHK7-2: after a failed bootout, a listed job, a failed print, no
    /// services block or an unclosed one refuses; an empty block passes.
    #[test]
    fn a_failed_bootout_that_leaves_a_job_listed_refuses_the_start() {
        let empty = "user/47611 = {\n\ttype = user\n\tservices = {\n\t}\n\tactive count = 0\n}\n";
        assert!(loaded_jobs_verdict(Ok(empty), "derm-max", 47_611).is_ok());
        let one = "user/47611 = {\n\tservices = {\n\t\t       0      -  \tcom.evil.timer\n\t}\n}\n";
        let e = loaded_jobs_verdict(Ok(one), "derm-max", 47_611).unwrap_err();
        assert!(
            e.contains("derm-max") && e.contains("1 job(s)") && e.contains("com.evil.timer"),
            "{e}"
        );
        let e = loaded_jobs_verdict(Err("exit status: 113"), "derm-max", 47_611).unwrap_err();
        assert!(e.contains("cannot be read") && e.contains("113"), "{e}");
        let e = loaded_jobs_verdict(Ok("user/47611 = {\n}\n"), "derm-max", 47_611).unwrap_err();
        assert!(e.contains("no services block"), "{e}");
        let e =
            loaded_jobs_verdict(Ok("\tservices = {\n\t\t0 - a\n"), "derm-max", 47_611).unwrap_err();
        assert!(e.contains("does not close"), "{e}");
        // I-6: a label sends the terminal and the log no control character.
        let esc = "\tservices = {\n\t\t0 - a\u{1b}]0;t\u{7}\"b\n\t}\n";
        let e = loaded_jobs_verdict(Ok(esc), "derm-max", 47_611).unwrap_err();
        assert!(e.contains("(a?]0;t?'b)"), "{e:?}");
        let many: String = (0..7)
            .map(|i| format!("\t\t0 - job.{i}\n"))
            .collect::<String>();
        let many = format!("\tservices = {{\n{many}\t}}\n");
        let e = loaded_jobs_verdict(Ok(&many), "derm-max", 47_611).unwrap_err();
        assert!(
            e.contains("7 job(s)") && e.contains("job.4") && !e.contains("job.5"),
            "{e}"
        );
    }
}
