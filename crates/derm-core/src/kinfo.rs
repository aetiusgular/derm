//! A process's start time, parent and state from `sysctl` `kern.proc.pid.<pid>`
//! (`CTL_KERN`, `KERN_PROC`, `KERN_PROC_PID`), on macOS. Declared by the B
//! base, Revise 5 (`plans/parallel/acctB_base.md`, contract C12; call C9 (a),
//! `plans/parallel/auto_C9.md`); lane B1 builds it.
//!
//! Why: `proc_pidinfo(PROC_PIDTBSDINFO)`, which `peer::start_time` and
//! `peer::parent` read on macOS today, refuses another user's process with
//! `EPERM` unless the caller holds `PRIV_GLOBAL_PROC_INFO` (XNU 12377.121.6
//! `bsd/kern/proc_info.c:2228-2244`, `proc_security_policy` `:3193-3235`), so
//! the person's daemon reads a macOS account chat's pid (`/usr/bin/sudo`,
//! root's) as not alive (RCHK4-1). `kern.proc.pid` filters by pid only and
//! has no uid check (`bsd/kern/kern_sysctl.c:727-733`, `sysdoproc_callback`
//! `:812-843`, `sysctl_prochandle` `:847-947`); its `p_starttime.tv_sec` is
//! the same `p->p_start.tv_sec` as `pbi_start_tvsec` (`kern_sysctl.c:1200`,
//! `proc_info.c:703`), so start times recorded before the switch still match.
//!
//! The contract (lane B1's; the switch of `peer::start_time` and
//! `peer::parent`'s macOS arm to `read` is a request for integration):
//!
//! - `libc` 0.2.189 defines no `kinfo_proc` for Apple targets; derm copies
//!   `struct kinfo_proc` (XNU `bsd/sys/sysctl.h:1047-1074`, `struct
//!   extern_proc` `bsd/sys/proc.h:98-151`, `struct vmspace`
//!   `bsd/sys/vm.h:88-101`) as a `#[repr(C)]` struct of fixed-width fields,
//!   so the same layout compiles on every 64-bit target: 648 bytes,
//!   `kp_proc.p_starttime` at 0 (`tv_usec` at 8), `kp_proc.p_stat` at 36,
//!   `kp_eproc.e_ppid` at 560 (`layout`; golang.org/x/sys v0.30.0's
//!   `SizeofKinfoProc = 0x288` on darwin arm64 and amd64 agrees).
//! - The size is checked against the kernel's own answer: the length one
//!   reply for a live pid fills, which is `sizeof_kproc` exactly
//!   (`kern_sysctl.c:936`, `req->oldlen = dp - where`). Not the length a
//!   query with no buffer returns: that adds `KERN_PROCSLOP`, five more
//!   structs (`:796`, `:941`).
//! - A reply of length 0 is a process that has gone (psutil 7.0.0
//!   `psutil/arch/osx/proc.c`: "sysctl succeeds but len is zero, happens
//!   when process has gone away").
//! - The walk takes zombies too (`proc_iterate(PROC_ALLPROCLIST |
//!   PROC_ZOMBPROCLIST, ...)`, `kern_sysctl.c:925`); `p_stat == SZOMB` (5, `bsd/sys/proc.h:159`)
//!   is a zombie, which `peer::start_time` and `peer::parent` read as gone,
//!   as `proc_pidinfo` with no zombie flag did.

/// `SZOMB`, XNU `bsd/sys/proc.h:159` (libc 0.2.189: `SZOMB: u32 = 5`).
pub const SZOMB: u8 = 5;

/// derm's copy of `struct kinfo_proc`: its size and the offsets of the
/// fields `read` takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub size: usize,
    /// `kp_proc.p_starttime.tv_sec` (an `i64`).
    pub start_sec: usize,
    /// `kp_proc.p_starttime.tv_usec` (an `i32`).
    pub start_usec: usize,
    /// `kp_proc.p_stat` (a `char`).
    pub stat: usize,
    /// `kp_eproc.e_ppid` (a `pid_t`).
    pub ppid: usize,
}

/// What one `kern.proc.pid.<pid>` read gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcInfo {
    /// `p_starttime.tv_sec`: seconds since the epoch, as `pbi_start_tvsec`.
    pub start_time: u64,
    /// `e_ppid`.
    pub parent: u32,
    /// `p_stat == SZOMB`.
    pub zombie: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Read {
    Found(ProcInfo),
    /// The reply was empty: no process has that pid.
    Gone,
}

/// The layout of derm's `kinfo_proc` copy, by `size_of` and `offset_of!`.
pub fn layout() -> Result<Layout, String> {
    use std::mem::{offset_of, size_of};
    Ok(Layout {
        size: size_of::<KinfoProc>(),
        start_sec: offset_of!(KinfoProc, kp_proc.p_starttime.tv_sec),
        start_usec: offset_of!(KinfoProc, kp_proc.p_starttime.tv_usec),
        stat: offset_of!(KinfoProc, kp_proc.p_stat),
        ppid: offset_of!(KinfoProc, kp_eproc.e_ppid),
    })
}

/// One `sysctl` `CTL_KERN.KERN_PROC.KERN_PROC_PID.<pid>` read into derm's
/// copy; any other length than `layout().size` or 0 is an error. macOS only:
/// elsewhere an error saying so.
pub fn read(pid: u32) -> Result<Read, String> {
    #[cfg(target_os = "macos")]
    {
        macos::read(pid)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
        Err("kinfo::read: kern.proc.pid is macOS only".into())
    }
}

/// The length the kernel fills for one live process (this one), by a read
/// into a buffer larger than derm's copy. macOS only.
pub fn kernel_size() -> Result<usize, String> {
    #[cfg(target_os = "macos")]
    {
        macos::kernel_size()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err("kinfo::kernel_size: kern.proc.pid is macOS only".into())
    }
}

// ---- Revise 6 (RCHK5-1, contract C2 (6)): every process of an account ----
//
// A macOS account chat's start (and the end of the account's last chat)
// ends every process of the account, then refuses if one is still live
// (`plans/parallel/acctB_base.md`, "Revise 6"). The list is read here.
// `kern.proc.all` (`KERN_PROC_ALL`, no name element) takes every process,
// zombies included, with no uid or privilege check (`kern_sysctl.c:847-947`:
// `namelen == 0 && cmd == KERN_PROC_ALL` is allowed at `:869`, no filter
// function, `proc_iterate(PROC_ALLPROCLIST | PROC_ZOMBPROCLIST, ...)` at
// `:925`). Not `KERN_PROC_UID` alone: it matches the effective uid only
// (`:761-775`,
// `kauth_cred_getuid`), and a process the account started from a set-uid
// program keeps the account as its real uid with another effective one;
// the kernel fills all three into every entry (`fill_user64_eproc`,
// `:1099-1107`: `e_pcred.p_ruid`, `e_pcred.p_svuid`, `e_ucred.cr_uid`).

/// Where the three uids sit in derm's `kinfo_proc` copy (LP64): `kp_eproc`
/// at 296, `e_pcred` at 16 in it (`struct user64_pcred`: `pc_lock[72]`, a
/// pointer, then `p_ruid`, `p_svuid`; XNU `bsd/sys/sysctl.h:1095-1103`),
/// `e_ucred` at 120 (`struct _ucred`: `cr_ref`, then `cr_uid`;
/// `:1040-1045`). Revise 6's C copy of the headers gives 392, 396 and 420;
/// golang.org/x/sys v0.30.0's `Pcred` and `Ucred`
/// (`unix/ztypes_darwin_arm64.go:826-842`) have the same fields in that order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredLayout {
    /// `kp_eproc.e_pcred.p_ruid`.
    pub ruid: usize,
    /// `kp_eproc.e_pcred.p_svuid`.
    pub svuid: usize,
    /// `kp_eproc.e_ucred.cr_uid`: the effective uid.
    pub euid: usize,
}

/// One process whose real, effective or saved uid is the one asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owned {
    pub pid: u32,
    pub ruid: u32,
    pub euid: u32,
    pub svuid: u32,
    /// `p_stat == SZOMB` (macOS), state `Z` (Linux): it runs no code (XNU
    /// `bsd/kern/kern_exit.c`: `proc_exit` terminates the task, `:2325`,
    /// before it sets `SZOMB`, `:2773`).
    pub zombie: bool,
}

/// The offsets of the three uids in derm's copy, by `offset_of!`.
pub fn cred_layout() -> Result<CredLayout, String> {
    use std::mem::offset_of;
    Ok(CredLayout {
        ruid: offset_of!(KinfoProc, kp_eproc.e_pcred.p_ruid),
        svuid: offset_of!(KinfoProc, kp_eproc.e_pcred.p_svuid),
        euid: offset_of!(KinfoProc, kp_eproc.e_ucred.cr_uid),
    })
}

/// Every process whose real, effective or saved uid is `uid`, zombies
/// marked. macOS: one `sysctl` `CTL_KERN.KERN_PROC.KERN_PROC_ALL` read
/// into derm's copies (sized by a query with no buffer, which adds
/// `KERN_PROCSLOP`, and read again on `ENOMEM`; a length that is not a
/// whole number of copies is an error). Linux: `/proc/<pid>/status`'s
/// `Uid:` (real, effective, saved) and `State:` lines, so the sweep's test
/// runs in the cloud and on Linux CI as root. An error if the list cannot
/// be read: the caller refuses.
pub fn processes_of(uid: u32) -> Result<Vec<Owned>, String> {
    #[cfg(target_os = "macos")]
    {
        macos::processes_of(uid)
    }
    #[cfg(target_os = "linux")]
    {
        Ok(linux::all()?
            .into_iter()
            .filter(|o| o.ruid == uid || o.euid == uid || o.svuid == uid)
            .collect())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = uid;
        Err("kinfo::processes_of: macOS and Linux only".into())
    }
}

// ---- Revise 7 (RCHK6-1, contract C2 (6) step (3)): the account's pids ----
// ---- read under the kernel's process-list lock ----------------------------
//
// `kern.proc.all` (above) and the sweep's `kill(-1)` both walk
// `proc_iterate`, which copies the pids under `proc_list_lock`, skips a
// process still being forked (`p_stat == SIDL`), drops the lock and only
// then reads or signals each pid (XNU 12377.121.6 `bsd/kern/kern_proc.c`
// `:4214-4300`, the skip at `:4234`). A process that keeps forking a child
// and exiting (a "hopper") is then missed by both: the child made after
// the copy is not on it, and the listed parent is a zombie by its turn.
// `proc_listpids(PROC_RUID_ONLY | PROC_UID_ONLY, uid)` filters by uid
// **inside** `proc_list_lock`, over `allproc` then `zombproc`
// (`bsd/kern/proc_info.c:401-475`, the filters `:436-449`, no `SIDL` skip),
// with no same-user check (`:375`, `NO_CHECK_SAME_USER`). A fork puts the
// child on `allproc` under that lock (`kern_fork.c:741` `pinsertchild`,
// `kern_proc.c:2912-2934`) after its credential is set (`forkproc`,
// `kern_fork.c:1061`, called at `:683`), and an exit moves the parent to
// `zombproc` under the same lock (`kern_exit.c:2261-2271`), its credential
// kept until the reap (`:2963`). So at any locked instant a hopper of the
// account has at least one entry, and one read always holds it.

/// `PROC_UID_ONLY` (the effective uid), XNU `bsd/sys/proc_info.h:54`. Not in
/// `libc` 0.2.189, which has `proc_listpids` (`src/unix/bsd/apple/mod.rs:4987`).
pub const PROC_UID_ONLY: u32 = 4;
/// `PROC_RUID_ONLY` (the real uid), XNU `bsd/sys/proc_info.h:55`.
pub const PROC_RUID_ONLY: u32 = 5;

/// The number of pids one `proc_listpids` call gave, from its return `ret`
/// (bytes), the `errno` read right after it (set to 0 right before it), and
/// the buffer's size in bytes. An error for: a negative return; a return of
/// 0 with `errno` set (libSystem's wrapper turns the syscall's `-1` into 0,
/// XNU `libsyscall/wrappers/libproc/libproc.c:46-59`, so 0 alone is not "no
/// process"); a return that is not a whole number of `int`s or exceeds the
/// buffer; and **a full buffer**, which the kernel gives when it stopped
/// copying (`proc_info.c:465`, `if (n >= numprocs) break`: no error, the
/// list cut short). The kernel never lists more than `nprocs + 20` (`:389-
/// 393`), and every listed process is counted in `nprocs` (`kern_fork.c:977`,
/// `kern_exit.c:2986`, both under the lock), so a buffer the size the
/// no-buffer query answers (`(nprocs + 20) * sizeof(int)`, `:381`) is full
/// only when it was too small.
pub fn listpids_count(ret: i32, errno: i32, buffer_bytes: usize) -> Result<usize, String> {
    const INT: usize = std::mem::size_of::<i32>();
    let Ok(bytes) = usize::try_from(ret) else {
        return Err(format!(
            "proc_listpids returned {ret} (errno {errno}): no list of pids"
        ));
    };
    if bytes == 0 && errno != 0 {
        // libSystem's wrapper turns the syscall's -1 into 0 and leaves errno.
        return Err(format!(
            "proc_listpids failed: {} (errno {errno}; its 0 is not an empty list)",
            std::io::Error::from_raw_os_error(errno)
        ));
    }
    if !bytes.is_multiple_of(INT) {
        return Err(format!(
            "proc_listpids returned {bytes} bytes, not a whole number of pids"
        ));
    }
    if bytes > buffer_bytes {
        return Err(format!(
            "proc_listpids returned {bytes} bytes into a buffer of {buffer_bytes}"
        ));
    }
    if bytes == buffer_bytes {
        // `proc_info.c:465`: the kernel stops copying when the buffer is
        // full and says nothing, so the list may be cut short.
        return Err(format!(
            "proc_listpids returned a full buffer ({buffer_bytes} bytes): the list may be cut short"
        ));
    }
    Ok(bytes / INT)
}

/// Every pid whose real or effective uid is `uid`, zombies included, each
/// read under the process-list lock. macOS: `proc_listpids(PROC_RUID_ONLY,
/// uid)` and `proc_listpids(PROC_UID_ONLY, uid)`, each into a buffer sized
/// by the no-buffer query, each checked by [`listpids_count`], the union
/// sorted. Linux: `/proc/<pid>/status`'s `Uid:` (real, effective) for every
/// pid, zombies included; not atomic, which Linux's sweep does not need
/// (`kill(-1)` signals under `tasklist_lock` and a fork with a fatal signal
/// pending fails, v6.18 `kernel/signal.c:1582-1600`, `kernel/fork.c:2327,
/// 2359-2363`). The saved uid alone is not read here (no `proc_listpids`
/// filter for it): [`processes_of`] covers it, not under the lock (I).
pub fn pids_by_uid(uid: u32) -> Result<Vec<u32>, String> {
    #[cfg(target_os = "macos")]
    let mut pids = {
        let mut p = macos::listpids(PROC_RUID_ONLY, uid)?;
        p.extend(macos::listpids(PROC_UID_ONLY, uid)?);
        p
    };
    #[cfg(target_os = "linux")]
    let mut pids: Vec<u32> = linux::all()?
        .into_iter()
        .filter(|o| o.ruid == uid || o.euid == uid)
        .map(|o| o.pid)
        .collect();
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let mut pids: Vec<u32> = {
        let _ = uid;
        return Err("kinfo::pids_by_uid: macOS and Linux only".into());
    };
    pids.sort_unstable();
    pids.dedup();
    Ok(pids)
}

// ---- derm's copy of XNU's LP64 `struct kinfo_proc` --------------------------
//
// XNU 12377.121.6 `bsd/sys/sysctl.h` (`struct kinfo_proc`, `struct _pcred`,
// `struct _ucred`), `bsd/sys/proc.h` (`struct extern_proc`) and
// `bsd/sys/vm.h` (`struct vmspace`), with every pointer, `caddr_t` and
// `long` as a 64-bit integer, `struct timeval` as `tv_sec: i64` and
// `tv_usec: i32` (`__darwin_suseconds_t`), `segsz_t`, `fixpt_t`,
// `sigset_t`, `dev_t`, `uid_t`, `gid_t` and `pid_t` 32-bit, `boolean_t` an
// `int`, `NGROUPS` 16, `MAXCOMLEN` 16, `WMESGLEN` 7 and
// `COMAPT_MAXLOGNAME` 12. Field names follow XNU's; only the ones `read`
// and `processes_of` take are read.

#[repr(C)]
#[derive(Clone, Copy)]
struct TimeVal {
    tv_sec: i64,
    tv_usec: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ITimerVal {
    it_interval: TimeVal,
    it_value: TimeVal,
}

/// `struct extern_proc`. `p_un` is a union of two pointers and
/// `p_starttime`, both 16 bytes: derm reads it as `p_starttime`.
#[repr(C)]
#[derive(Clone, Copy)]
struct ExternProc {
    p_starttime: TimeVal,
    p_vmspace: u64,
    p_sigacts: u64,
    p_flag: i32,
    p_stat: u8,
    p_pid: i32,
    p_oppid: i32,
    p_dupfd: i32,
    user_stack: u64,
    exit_thread: u64,
    p_debugger: i32,
    sigwait: i32,
    p_estcpu: u32,
    p_cpticks: i32,
    p_pctcpu: u32,
    p_wchan: u64,
    p_wmesg: u64,
    p_swtime: u32,
    p_slptime: u32,
    p_realtimer: ITimerVal,
    p_rtime: TimeVal,
    p_uticks: u64,
    p_sticks: u64,
    p_iticks: u64,
    p_traceflag: i32,
    p_tracep: u64,
    p_siglist: i32,
    p_textvp: u64,
    p_holdcnt: i32,
    p_sigmask: u32,
    p_sigignore: u32,
    p_sigcatch: u32,
    p_priority: u8,
    p_usrpri: u8,
    p_nice: i8,
    p_comm: [u8; 17],
    p_pgrp: u64,
    p_addr: u64,
    p_xstat: u16,
    p_acflag: u16,
    p_ru: u64,
}

/// `struct _pcred` (the kernel fills `struct user64_pcred`, the same
/// shape on LP64).
#[repr(C)]
#[derive(Clone, Copy)]
struct Pcred {
    pc_lock: [u8; 72],
    pc_ucred: u64,
    p_ruid: u32,
    p_svuid: u32,
    p_rgid: u32,
    p_svgid: u32,
    p_refcnt: i32,
}

/// `struct _ucred`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Ucred {
    cr_ref: i32,
    cr_uid: u32,
    cr_ngroups: i16,
    cr_groups: [u32; 16],
}

/// `struct vmspace`.
#[repr(C)]
#[derive(Clone, Copy)]
struct VmSpace {
    vm_refcnt: i32,
    vm_shm: u64,
    vm_rssize: i32,
    vm_swrss: i32,
    vm_tsize: i32,
    vm_dsize: i32,
    vm_ssize: i32,
    vm_taddr: u64,
    vm_daddr: u64,
    vm_maxsaddr: u64,
}

/// `struct eproc`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Eproc {
    e_paddr: u64,
    e_sess: u64,
    e_pcred: Pcred,
    e_ucred: Ucred,
    e_vm: VmSpace,
    e_ppid: i32,
    e_pgid: i32,
    e_jobc: i16,
    e_tdev: i32,
    e_tpgid: i32,
    e_tsess: u64,
    e_wmesg: [u8; 8],
    e_xsize: i32,
    e_xrssize: i16,
    e_xccount: i16,
    e_xswrss: i16,
    e_flag: i32,
    e_login: [u8; 12],
    e_spare: [i32; 4],
}

/// `struct kinfo_proc`.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)] // most fields are only there for the layout
struct KinfoProc {
    kp_proc: ExternProc,
    kp_eproc: Eproc,
}

// The layout is checked when derm builds, on every 64-bit target (the red
// test `b1_derms_kinfo_proc_copy_has_xnus_layout` checks it at run time,
// and the macOS one against the kernel's own length).
#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<KinfoProc>() == 648);

#[cfg(target_os = "macos")]
mod macos {
    use super::{KinfoProc, Owned, ProcInfo, Read, SZOMB};
    use std::mem::size_of;

    fn all_zero() -> KinfoProc {
        // SAFETY: every field is an integer or an array of integers, for
        // which all-zero bytes are a valid value.
        unsafe { std::mem::zeroed() }
    }

    fn errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    fn set_errno_zero() {
        // SAFETY: `__error` returns this thread's errno slot.
        unsafe { *libc::__error() = 0 };
    }

    /// One `kern.proc.pid.<pid>` read into `buf`; the length the kernel
    /// filled.
    fn read_into(pid: u32, buf: &mut [KinfoProc]) -> Result<usize, String> {
        let p = i32::try_from(pid).map_err(|_| format!("kern.proc.pid: pid {pid} out of range"))?;
        let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, p];
        let mut len = std::mem::size_of_val(buf);
        // SAFETY: `mib` has 4 elements; `buf` is writable for `len` bytes
        // and the kernel writes at most `len`.
        let r = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if r != 0 {
            return Err(format!(
                "sysctl kern.proc.pid.{pid}: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(len)
    }

    pub(super) fn read(pid: u32) -> Result<Read, String> {
        let mut buf = [all_zero()];
        let len = read_into(pid, &mut buf)?;
        if len == 0 {
            return Ok(Read::Gone);
        }
        if len != size_of::<KinfoProc>() {
            return Err(format!(
                "sysctl kern.proc.pid.{pid}: {len} bytes, not one kinfo_proc of {}",
                size_of::<KinfoProc>()
            ));
        }
        let k = &buf[0];
        if u32::try_from(k.kp_proc.p_pid).ok() != Some(pid) {
            return Err(format!(
                "sysctl kern.proc.pid.{pid}: the reply is pid {}",
                k.kp_proc.p_pid
            ));
        }
        let start_time = u64::try_from(k.kp_proc.p_starttime.tv_sec).map_err(|_| {
            format!(
                "sysctl kern.proc.pid.{pid}: start time {} before the epoch",
                k.kp_proc.p_starttime.tv_sec
            )
        })?;
        let parent = u32::try_from(k.kp_eproc.e_ppid)
            .map_err(|_| format!("sysctl kern.proc.pid.{pid}: parent {}", k.kp_eproc.e_ppid))?;
        Ok(Read::Found(ProcInfo {
            start_time,
            parent,
            zombie: k.kp_proc.p_stat == SZOMB,
        }))
    }

    pub(super) fn kernel_size() -> Result<usize, String> {
        let mut buf = [all_zero(), all_zero()];
        read_into(std::process::id(), &mut buf)
    }

    pub(super) fn processes_of(uid: u32) -> Result<Vec<Owned>, String> {
        let one = size_of::<KinfoProc>();
        let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_ALL];
        let mut last = String::new();
        for _ in 0..4 {
            let mut need = 0usize;
            // SAFETY: a size query: no buffer, `need` written.
            let r = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    mib.len() as libc::c_uint,
                    std::ptr::null_mut(),
                    &mut need,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if r != 0 {
                return Err(format!(
                    "sysctl kern.proc.all (size): {}",
                    std::io::Error::last_os_error()
                ));
            }
            // The answer adds KERN_PROCSLOP (`kern_sysctl.c:796, 941`);
            // one more struct for safety.
            let mut buf = vec![all_zero(); need / one + 1];
            let mut len = buf.len() * one;
            // SAFETY: `buf` is writable for `len` bytes.
            let r = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    mib.len() as libc::c_uint,
                    buf.as_mut_ptr().cast(),
                    &mut len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if r != 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::ENOMEM) {
                    // More processes than the size query saw: read again.
                    last = format!("sysctl kern.proc.all: {e}");
                    continue;
                }
                return Err(format!("sysctl kern.proc.all: {e}"));
            }
            if !len.is_multiple_of(one) || len > buf.len() * one {
                return Err(format!(
                    "sysctl kern.proc.all: {len} bytes, not a whole number of kinfo_proc of {one}"
                ));
            }
            buf.truncate(len / one);
            let mut out = Vec::new();
            for k in &buf {
                let ruid = k.kp_eproc.e_pcred.p_ruid;
                let svuid = k.kp_eproc.e_pcred.p_svuid;
                let euid = k.kp_eproc.e_ucred.cr_uid;
                if ruid != uid && euid != uid && svuid != uid {
                    continue;
                }
                let pid = u32::try_from(k.kp_proc.p_pid)
                    .map_err(|_| format!("sysctl kern.proc.all: pid {}", k.kp_proc.p_pid))?;
                out.push(Owned {
                    pid,
                    ruid,
                    euid,
                    svuid,
                    zombie: k.kp_proc.p_stat == SZOMB,
                });
            }
            return Ok(out);
        }
        Err(format!("{last}, four times"))
    }

    /// `proc_listpids(kind, uid)` into a buffer the no-buffer query sized,
    /// checked by `listpids_count`.
    pub(super) fn listpids(kind: u32, uid: u32) -> Result<Vec<u32>, String> {
        set_errno_zero();
        // SAFETY: a size query: no buffer.
        let need = unsafe { libc::proc_listpids(kind, uid, std::ptr::null_mut(), 0) };
        let e = errno();
        if need <= 0 {
            return Err(format!(
                "proc_listpids({kind}, {uid}) size query returned {need}: {}",
                std::io::Error::from_raw_os_error(e)
            ));
        }
        let ints = usize::try_from(need).unwrap_or(0) / size_of::<i32>();
        let mut buf = vec![0i32; ints.max(1)];
        let bytes = buf.len() * size_of::<i32>();
        let size = libc::c_int::try_from(bytes)
            .map_err(|_| format!("proc_listpids: a buffer of {bytes} bytes"))?;
        set_errno_zero();
        // SAFETY: `buf` is writable for `size` bytes and the kernel copies
        // at most that many.
        let ret = unsafe { libc::proc_listpids(kind, uid, buf.as_mut_ptr().cast(), size) };
        let e = errno();
        let n = super::listpids_count(ret, e, bytes)
            .map_err(|why| format!("proc_listpids({kind}, {uid}): {why}"))?;
        buf.truncate(n);
        buf.into_iter()
            .map(|p| u32::try_from(p).map_err(|_| format!("proc_listpids: pid {p}")))
            .collect()
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::Owned;

    /// Every process in `/proc`, by its `status` file's `Uid:` (real,
    /// effective, saved) and `State:` lines (zombies included). A process
    /// that ended while the folder was read is left out; any other error
    /// fails the whole read.
    pub(super) fn all() -> Result<Vec<Owned>, String> {
        let dir = std::fs::read_dir("/proc").map_err(|e| format!("/proc: {e}"))?;
        let mut out = Vec::new();
        for entry in dir {
            let entry = entry.map_err(|e| format!("/proc: {e}"))?;
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<u32>().ok())
            else {
                continue;
            };
            let text = match std::fs::read_to_string(format!("/proc/{pid}/status")) {
                Ok(t) => t,
                Err(e)
                    if e.kind() == std::io::ErrorKind::NotFound
                        || e.raw_os_error() == Some(libc::ESRCH) =>
                {
                    continue;
                }
                Err(e) => return Err(format!("/proc/{pid}/status: {e}")),
            };
            out.push(parse_status(pid, &text)?);
        }
        Ok(out)
    }

    pub(super) fn parse_status(pid: u32, text: &str) -> Result<Owned, String> {
        let field = |name: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(name))
                .map(str::trim)
                .ok_or_else(|| format!("/proc/{pid}/status: no {name} line"))
        };
        let uids: Vec<u32> = field("Uid:")?
            .split_whitespace()
            .map(|u| u.parse::<u32>())
            .collect::<Result<_, _>>()
            .map_err(|e| format!("/proc/{pid}/status: Uid: {e}"))?;
        let [ruid, euid, svuid, ..] = uids[..] else {
            return Err(format!(
                "/proc/{pid}/status: Uid: has {} fields",
                uids.len()
            ));
        };
        let zombie = field("State:")?.starts_with('Z');
        Ok(Owned {
            pid,
            ruid,
            euid,
            svuid,
            zombie,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_copy_has_xnus_size_and_offsets() {
        let l = layout().unwrap();
        assert_eq!(
            (l.size, l.start_sec, l.start_usec, l.stat, l.ppid),
            (648, 0, 8, 36, 560)
        );
        let c = cred_layout().unwrap();
        assert_eq!((c.ruid, c.svuid, c.euid), (392, 396, 420));
    }

    #[test]
    fn listpids_count_takes_only_a_whole_partly_filled_buffer() {
        assert_eq!(listpids_count(8, 0, 64), Ok(2));
        // errno left from an earlier call does not spoil a non-zero return.
        assert_eq!(listpids_count(8, libc::EINTR, 64), Ok(2));
        assert!(listpids_count(0, libc::ESRCH, 64).is_err());
        assert!(listpids_count(i32::MIN, 0, 64).is_err());
        assert!(listpids_count(3, 0, 64).is_err());
        assert!(listpids_count(68, 0, 64).is_err());
        assert!(listpids_count(64, 0, 64).unwrap_err().contains("full"));
        // A zero-sized buffer holds nothing: never "no process".
        assert!(listpids_count(0, 0, 0).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_status_file_gives_the_three_uids_and_the_zombie_state() {
        let t = "Name:\tsleep\nState:\tZ (zombie)\nUid:\t601\t0\t47611\t0\nGid:\t1\t1\t1\t1\n";
        assert_eq!(
            linux::parse_status(7, t),
            Ok(Owned {
                pid: 7,
                ruid: 601,
                euid: 0,
                svuid: 47611,
                zombie: true
            })
        );
        assert!(linux::parse_status(7, "State:\tS\nUid:\t1\t2\n").is_err());
        assert!(linux::parse_status(7, "Uid:\t1\t2\t3\t4\n").is_err());
    }

    // macOS: lane B1's own checks against the kernel, not ignored, so CI's
    // `rust-macos` runs them on every push (the red tests in
    // `derm-cli/src/contracts_acctb.rs` are no lane's to un-ignore).

    /// `pbi_start_tvsec` and `pbi_ppid` by `proc_pidinfo(PROC_PIDTBSDINFO)`,
    /// the oracle for a process of this user (`proc_info.c:691, 703`).
    #[cfg(target_os = "macos")]
    fn bsdinfo(pid: u32) -> Option<(u64, u32)> {
        // SAFETY: a zeroed proc_bsdinfo is valid; proc_pidinfo writes at
        // most `size` bytes.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let n = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        (n == size).then_some((info.pbi_start_tvsec, info.pbi_ppid))
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_the_kernel_fills_one_copy_and_read_matches_proc_pidinfo() {
        assert_eq!(kernel_size(), Ok(layout().unwrap().size));
        let me = std::process::id();
        let (start, ppid) = bsdinfo(me).expect("proc_pidinfo of this process");
        assert_eq!(
            read(me),
            Ok(Read::Found(ProcInfo {
                start_time: start,
                parent: ppid,
                zombie: false
            }))
        );
        // launchd: another user's process, read with no privilege.
        match read(1) {
            Ok(Read::Found(i)) => assert!(!i.zombie && i.start_time > 0, "{i:?}"),
            other => panic!("read(1): {other:?}"),
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_a_zombie_reads_as_one_and_a_reaped_child_as_gone() {
        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let pid = child.id();
        // SAFETY: a zeroed siginfo_t is valid; waitid writes into it.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let r = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        assert_eq!(r, 0, "waitid: {}", std::io::Error::last_os_error());
        let zombie = read(pid);
        // SAFETY: getuid cannot fail.
        let by_uid = pids_by_uid(unsafe { libc::getuid() });
        child.wait().unwrap();
        match zombie {
            Ok(Read::Found(i)) => {
                assert!(i.zombie, "{i:?}");
                assert_eq!(i.parent, std::process::id());
            }
            other => panic!("read({pid}) of a zombie: {other:?}"),
        }
        // proc_listpids walks zombproc too (`proc_info.c:470-473`).
        assert!(
            by_uid.unwrap().contains(&pid),
            "the zombie {pid} not listed"
        );
        assert_eq!(read(pid), Ok(Read::Gone));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_this_users_processes_are_listed_by_all_three_uids_and_by_pid() {
        // SAFETY: getuid cannot fail.
        let uid = unsafe { libc::getuid() };
        let me = std::process::id();
        let mine = processes_of(uid).unwrap();
        let o = mine.iter().find(|o| o.pid == me).expect("this process");
        assert_eq!((o.ruid, o.euid, o.svuid, o.zombie), (uid, uid, uid, false));
        assert!(pids_by_uid(uid).unwrap().contains(&me));
        assert!(processes_of(0).unwrap().iter().any(|o| o.pid == 1));
        assert!(pids_by_uid(0).unwrap().contains(&1));
        assert!(!pids_by_uid(47_699).unwrap().contains(&me));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_process_is_listed_by_its_uids_and_not_by_another() {
        let me = std::process::id();
        // SAFETY: getuid cannot fail.
        let uid = unsafe { libc::getuid() };
        let mine = processes_of(uid).unwrap();
        assert!(mine.iter().any(|o| o.pid == me && !o.zombie), "{mine:?}");
        assert!(pids_by_uid(uid).unwrap().contains(&me));
        let free = 47_699;
        assert!(!pids_by_uid(free).unwrap().contains(&me));
    }
}
