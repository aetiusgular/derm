//! io_uring operations through the audit rules (telemetry T6,
//! `plans/telemetry_gaps_plan.md` section 4, T6; launch contract L1, must
//! line 2). Sources, all read at the tag named (V):
//!
//! - The filter: `-a always,io_uring -S <op>,...`, no arch field
//!   (audit.rules(7) and auditctl(8), audit 3.1.2 and 4.1.2); the kernel's
//!   `AUDIT_FILTER_URING_EXIT` takes every field but `perm`
//!   (`kernel/auditfilter.c:339-342` at v7.0), so `-F uid=` loads. Ubuntu's
//!   auditctl 3.1.2 and 4.2.1 are built with io_uring support (their
//!   binaries hold the string "io_uring op unknown", which only the
//!   `WITH_IO_URING` build has, `src/auditctl.c:888-904`).
//! - The op numbers: `enum io_uring_op` (`include/uapi/linux/io_uring.h` at
//!   v7.0) and audit's `lib/uringop_table.h` (3.1.2 and 4.1.2 agree on the
//!   ones here).
//! - Which ops are audited: every op without `.audit_skip`
//!   (`io_uring/opdef.c`, `io_issue_sqe` in `io_uring/io_uring.c:1381-1387`
//!   at v7.0). READ, WRITE, SEND, RECV, SOCKET and the rest are skipped:
//!   io_uring's reads and writes themselves are never audited.
//! - The record: `URINGOP` (1336), `uring_op=%d success= exit= items= ppid=
//!   pid= uid= gid= euid= suid= fsuid= egid= sgid= fsgid=`, then the
//!   subject and `key=`; no auid, comm or exe (`audit_log_uring`,
//!   `kernel/auditsc.c:1618-1650`). An op issued inside `io_uring_enter`
//!   writes its URINGOP into that syscall's event, whose SYSCALL record
//!   (syscall 426) follows with the comm and exe; an op issued by an io-wq
//!   worker or the SQPOLL thread (threads of the process, `CLONE_THREAD`,
//!   `kernel/fork.c:2589-2602`, so `pid` is the process's) is an event of
//!   its own with no SYSCALL and no PROCTITLE (`__audit_uring_exit`,
//!   `kernel/auditsc.c:1912-1953`). Both shapes are in
//!   `tests/fixtures/uring_6_18.raw.audit`, recorded.
//! - `exit` is what the op's issue function returned, not its result: an
//!   open that fails with ENOENT says `success=yes exit=0`, and a connect
//!   that will be retried says `exit=-11` (EAGAIN) first (recorded). So an
//!   io_uring effect is the attempt, and a denial cannot be told apart.
//!
//! What derm reads (the same actions as the syscall rules, credited by the
//! same join): an open (OPENAT, OPENAT2) is a write whose flags are not
//! known, as `openat2`'s already is (a read through io_uring is recorded as
//! a write: the filter cannot see the flags; T8 is where reads are
//! classified); RENAMEAT, UNLINKAT, LINKAT, SYMLINKAT as their syscalls;
//! CONNECT as a connect to an unknown host, flagged as new, with the address
//! its event held as a hint (the event's one address slot can be another
//! op's, fix round 1's T6A-2; `action::read_uring`).

use crate::syscalls::Call;

/// `IORING_OP_CONNECT`.
pub const CONNECT: u32 = 16;
/// `IORING_OP_OPENAT`.
pub const OPENAT: u32 = 18;
/// `IORING_OP_OPENAT2`.
pub const OPENAT2: u32 = 28;
/// `IORING_OP_RENAMEAT`.
pub const RENAMEAT: u32 = 35;
/// `IORING_OP_UNLINKAT`.
pub const UNLINKAT: u32 = 36;
/// `IORING_OP_SYMLINKAT`.
pub const SYMLINKAT: u32 = 38;
/// `IORING_OP_LINKAT`.
pub const LINKAT: u32 = 39;

/// The ops the rules file keys `derm_write`, in its order, by audit's names.
pub const WRITE_OPS: &[(u32, &str)] = &[
    (OPENAT, "openat"),
    (OPENAT2, "openat2"),
    (RENAMEAT, "renameat"),
    (UNLINKAT, "unlinkat"),
    (SYMLINKAT, "symlinkat"),
    (LINKAT, "linkat"),
];

/// The ops the rules file keys `derm_net`.
pub const NET_OPS: &[(u32, &str)] = &[(CONNECT, "connect")];

/// `EAGAIN` as URINGOP's `exit` prints it: the op was queued again (a
/// connect in progress), and the same op will be issued, and audited, again.
pub const EAGAIN: i64 = -11;

/// What an io_uring op means for the feed, and the name an event carries in
/// its `syscall` detail (`io_uring:<op>`, so a reader can tell it from the
/// syscall of the same name).
pub fn lookup(op: u32) -> Option<(Call, &'static str)> {
    Some(match op {
        OPENAT => (Call::OpenAt2, "io_uring:openat"),
        OPENAT2 => (Call::OpenAt2, "io_uring:openat2"),
        RENAMEAT => (Call::Rename, "io_uring:renameat"),
        UNLINKAT => (Call::Unlink, "io_uring:unlinkat"),
        SYMLINKAT => (Call::Symlink, "io_uring:symlinkat"),
        LINKAT => (Call::Link, "io_uring:linkat"),
        CONNECT => (Call::Connect, "io_uring:connect"),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_ruled_op_is_read_and_the_numbers_are_the_kernels() {
        // include/uapi/linux/io_uring.h at v7.0: IORING_OP_NOP is 0 and the
        // enum counts on; these are the positions of the names.
        let header = [
            (16, "CONNECT"),
            (18, "OPENAT"),
            (28, "OPENAT2"),
            (35, "RENAMEAT"),
            (36, "UNLINKAT"),
            (38, "SYMLINKAT"),
            (39, "LINKAT"),
        ];
        for (n, name) in header {
            let (_, ours) = lookup(n).unwrap();
            assert_eq!(ours, format!("io_uring:{}", name.to_lowercase()));
        }
        for (op, name) in WRITE_OPS.iter().chain(NET_OPS) {
            assert_eq!(lookup(*op).unwrap().1, format!("io_uring:{name}"));
        }
        // READ 22, WRITE 23, SEND 26, CLOSE 19: never ruled, never read.
        for op in [19, 22, 23, 26] {
            assert!(lookup(op).is_none());
        }
    }
}
