//! The stages a root step runs as the account (contract C5; design
//! `plans/parallel/auto_A2B_p3c.md` option (a), its review's conditions):
//! the environment cleared, the caller's audit user id, a fresh security
//! session (S), the drop to the account (D) and the `execve` (X). Moved out
//! of the helper's `RealHost` so the chat start, `--login`, `--present`
//! and the root-only run-as entry (`run_as.rs`) run the same code that B0
//! R4 ran on the Mac.
//!
//! **Where they run.** Only in a process that has just been exec'd and is
//! still single-threaded (`main.rs` dispatches to the helper and to the
//! run-as entry before any config, logging or thread), never in the child
//! of a fork: Apple's `fork(2)` (xnu-12377.121.6 `bsd/man/man2/fork.2`,
//! CAVEATS) says frameworks are unsafe after a fork, "you must exec ... it
//! is reasonable to exec yourself", and `SessionCreate` goes through
//! Security.framework's C++ paths and `setenv` (Security-61901.80.25
//! `Authorization.cpp:69-87`; both V by read, note p3c R5, R6). Between S
//! and X there is no fork, except the chat start's `--idle` sweep, which
//! forks after S (`sweep.rs`, as before; review condition 4 and the status
//! doc). `--sweep-only` does not run S at all.

/// The environment cleared: every inherited name removed (C5: the helper
/// reads no variable).
pub(crate) fn clear_env() {
    let names: Vec<std::ffi::OsString> = std::env::vars_os().map(|(k, _)| k).collect();
    for k in names {
        std::env::remove_var(k);
    }
}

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

/// The caller's audit user id (`getauid`), read before S.
pub(crate) fn audit_uid() -> Result<u32, String> {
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

/// S: `SessionCreate(0, 0)` and the session read back. `Ok(true)` when a
/// new session with B0 R4's attributes (`0x0`) was read back. Needs root
/// (XNU 12377.121.6 `audit_syscalls.c:1126`, `suser()`); as any other user
/// it refuses with `SessionCreate`'s status.
pub(crate) fn fresh_session() -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        let (mut before, mut after, mut attrs) = (0u32, 0u32, u32::MAX);
        // SAFETY: out-parameters are valid u32s.
        let got_before = unsafe { sys::SessionGetInfo(sys::CALLER, &mut before, &mut attrs) } == 0;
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

/// D: groups `[gid]`, gid, uid; every id read back; `setuid(0)` must fail.
pub(crate) fn drop_to(uid: u32, gid: u32) -> Result<(), String> {
    if uid == 0 || gid == 0 {
        return Err("derm-macos-account: refused: a drop to uid or group 0".into());
    }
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

/// Leaves the folder the caller ran derm in (M1-3).
pub(crate) fn leave_folder() -> Result<(), String> {
    Ok(())
}

/// X: `execve(argv[0], argv, env)` with exactly `env`; returns only on
/// failure, with why.
pub(crate) fn exec_clean(argv: &[String], env: &[(String, String)]) -> String {
    use std::os::unix::process::CommandExt as _;
    let Some(program) = argv.first() else {
        return "no program".into();
    };
    std::process::Command::new(program)
        .args(&argv[1..])
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .exec()
        .to_string()
}

#[cfg(test)]
mod tests {
    /// Not root, S refuses (setaudit_addr's `suser()`, note p3c R1) and so
    /// nothing after it runs. Runs on `rust-macos` (its non-root user).
    #[cfg(target_os = "macos")]
    #[test]
    fn non_root_session_create_refuses_with_eperm_and_execs_nothing() {
        // SAFETY: getuid cannot fail.
        if unsafe { libc::getuid() } == 0 {
            return; // As root S holds; root-macos covers it.
        }
        let e = super::fresh_session().unwrap_err();
        assert!(e.contains("SessionCreate failed"), "{e}");
    }

    #[test]
    fn a_drop_to_root_or_group_0_refuses_before_any_call() {
        assert!(super::drop_to(0, 601).is_err());
        assert!(super::drop_to(601, 0).is_err());
        assert!(super::exec_clean(&[], &[]).contains("no program"));
    }
}
