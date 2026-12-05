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
    Err("not built: lane B1 (contract C12, call C9 (a))".into())
}

/// One `sysctl` `CTL_KERN.KERN_PROC.KERN_PROC_PID.<pid>` read into derm's
/// copy; any other length than `layout().size` or 0 is an error. macOS only:
/// elsewhere an error saying so.
pub fn read(pid: u32) -> Result<Read, String> {
    let _ = pid;
    Err("not built: lane B1 (contract C12, call C9 (a))".into())
}

/// The length the kernel fills for one live process (this one), by a read
/// into a buffer larger than derm's copy. macOS only.
pub fn kernel_size() -> Result<usize, String> {
    Err("not built: lane B1 (contract C12, call C9 (a))".into())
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
    Err("not built: lane B1 (contract C2 (6), RCHK5-1)".into())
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
    let _ = uid;
    Err("not built: lane B1 (contract C2 (6), RCHK5-1)".into())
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
    let _ = (ret, errno, buffer_bytes);
    Err("not built: lane B1 (contract C2 (6) step (3), RCHK6-1)".into())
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
    let _ = uid;
    Err("not built: lane B1 (contract C2 (6) step (3), RCHK6-1)".into())
}
