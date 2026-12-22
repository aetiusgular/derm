//! An assembled event, read as one action: who did what to which path or
//! address. Field meanings are from the auditctl man page for auditd 3.1.2
//! and the records in `tests/fixtures/scenario1.raw.audit`.

use crate::assemble::AuditEvent;
use crate::record::{decode_hex, Record};
use crate::syscalls::{lookup, Call};
use crate::uring;

/// `AT_FDCWD` as the kernel prints a0 for `*at` calls: -100 as an unsigned
/// 32-bit or 64-bit value, in lower-case hex.
const AT_FDCWD: [&str; 2] = ["ffffff9c", "ffffffffffffff9c"];

/// errno values whose failure is worth showing: the boundary said no.
/// EPERM 1, EACCES 13, EROFS 30.
const DENIED: [i64; 3] = [-1, -13, -30];
/// EINPROGRESS: a non-blocking connect that has started (seen in the fixture).
const EINPROGRESS: i64 = -115;
/// `O_PATH`, `010000000` in `include/uapi/asm-generic/fcntl.h:83-84` at
/// Linux v7.0. Both arches the feed reads (`syscalls.rs`: x86_64 and i386)
/// take the generic header; alpha, sparc and parisc define their own.
const O_PATH: u64 = 0o10000000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
    pub ts_ms: i64,
    pub serial: u64,
    pub pid: u32,
    pub ppid: u32,
    pub uid: Option<u32>,
    pub comm: String,
    pub exe: String,
    pub key: String,
    pub syscall: &'static str,
    /// The syscall failed with EPERM, EACCES or EROFS.
    pub denied: bool,
    pub cwd: Option<String>,
    /// The device of the file written, as the PATH record prints it
    /// (`dev=fe:00`: the inode's `i_sb->s_dev`, `MAJOR:MINOR` in hex,
    /// kernel `audit_log_name`): for a write, create or truncate the item
    /// written, for a link the one made. `None` where the record has none.
    pub dev: Option<String>,
    pub what: What,
    /// Which of its event's actions this is: 0 for the first (and for every
    /// syscall event, which is one action). An io_uring event can hold more
    /// than one op (telemetry T6); each gets its own id (`map::event_id`).
    pub part: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    Exec {
        argv: Vec<String>,
    },
    Fork {
        child: u32,
    },
    /// A file opened for writing (or created). `flags_known` is false for
    /// `openat2`, whose flags the record does not carry.
    Write {
        path: String,
        created: bool,
        flags_known: bool,
    },
    /// A read the rules watch (the `derm_sens` key). `path_only`: the call
    /// asked for `O_PATH`, which opens no file: "The file itself is not
    /// opened, and other file operations (e.g., read(2), write(2), ...) fail"
    /// (open(2)). Known only for `open` (flags in a1) and `openat` (a2);
    /// `openat2`'s flags are in a struct the record does not show, and the
    /// rules key `openat2` as `derm_write` only (`rules.rs`), so it never
    /// reaches here as a read (fix pass 4's review, FP4-R5).
    Open {
        path: String,
        path_only: bool,
    },
    Truncate {
        path: String,
    },
    Rename {
        from: String,
        to: String,
    },
    Unlink {
        path: String,
    },
    Link {
        from: String,
        to: String,
    },
    Connect {
        family: Family,
        addr: String,
        port: u16,
        /// For an io_uring connect ([`Family::Unknown`]): the address its
        /// event's one SOCKADDR record held, which may be this op's or
        /// another's (see [`read_uring`]). Never the connect's own address:
        /// a hint for a reader, never a host. `None` for a syscall's connect.
        slot: Option<Slot>,
    },
    /// A `connect` to a Unix socket (step P8's first part, lane PC):
    /// `path` is the socket's absolute path, `@<name>` for an abstract
    /// socket ([`unix_sockaddr`]), or `?<name>` for a relative path the
    /// record gives no absolute working folder for.
    UnixConnect {
        path: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Inet,
    Inet6,
    /// An io_uring connect: no record proves its address (telemetry T6, fix
    /// round 1's T6A-2). `addr` is `?` and `port` 0; a check flags every one
    /// as a new host and never counts it as a host reached (T6A-3).
    Unknown,
}

/// What an event's SOCKADDR record held, for an io_uring connect whose
/// address it may or may not be ([`What::Connect`]'s `slot`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Slot {
    Inet { addr: String, port: u16 },
    Unix { path: String },
}

/// `io_uring_enter`'s number on both arches the feed reads: 426 in
/// `asm/unistd_64.h` and `asm/unistd_32.h` (and the generic table),
/// linux-libc-dev's headers.
const IO_URING_ENTER: &str = "426";

/// Reads one event into the actions it holds: a syscall event's one action
/// ([`read`]), and the io_uring ops its URINGOP records hold
/// ([`read_uring`]).
///
/// A URINGOP can sit in the event of a syscall that is not
/// `io_uring_enter`: `__audit_uring_exit`, in a syscall's context, filters
/// on that syscall's own rules and writes the URINGOP into its event
/// (`kernel/auditsc.c:1923-1952` at v7.0), and syscalls run io_uring's
/// task work (`execve`: `begin_new_exec` calls `io_uring_task_cancel`,
/// `fs/exec.c:1123`, which issues queued requests). The syscall's own
/// action (the exec and its argv) is read first and keeps the event's id;
/// the ops come after it and take none of its PATH or SOCKADDR records,
/// which are the syscall's (fix round 1, T6A-1).
pub fn read_all(event: &AuditEvent) -> Vec<Action> {
    if event.first("URINGOP").is_none() {
        return read(event).into_iter().collect();
    }
    let sys = event.first("SYSCALL");
    if sys.is_some_and(|r| r.get("syscall") != Some(IO_URING_ENTER)) {
        let mut out: Vec<Action> = read(event).into_iter().collect();
        let after = u16::try_from(out.len()).unwrap_or(u16::MAX);
        out.extend(read_uring(event, false, after));
        return out;
    }
    read_uring(event, true, 0)
}

/// The io_uring ops of an event with URINGOP records (telemetry T6;
/// `uring.rs` has the sources). Two shapes, both recorded
/// (`tests/fixtures/uring_6_18.raw.audit`): an op issued inside
/// `io_uring_enter` puts its URINGOP in that syscall's event, with the
/// SYSCALL record (426) after it, its comm and exe, the PATH items of the
/// ops it issued and the SOCKADDR of the last address a prep copied; an op
/// a worker issued is an event of its own: URINGOP, CWD, PATH, no SYSCALL.
/// The ids come from URINGOP (pid, ppid, uid, key). The dirfd is in no
/// record, so a relative name is never joined to the working folder: it
/// stays `?<name>`, which no folder contains. The result is not in the
/// record either (`exit` is the issue function's), so each action is the
/// attempt and is never `denied`.
///
/// `own_items`: the event's PATH and SOCKADDR records may be the ops' (an
/// `io_uring_enter` event or a worker's). When they are another syscall's
/// ([`read_all`]) every op is read with no path (`?`) and no address. The
/// actions are numbered from `first_part`.
///
/// An op whose URINGOP says `exit=-11` (EAGAIN) is queued again and issued,
/// and audited, again (a connect in progress, `io_connect`,
/// `io_uring/net.c:1792-1822`; an open whose cached lookup failed,
/// `io_openat2`, `io_uring/openclose.c:159-167`, at v7.0): the attempts are
/// the others. A connect is the exception below.
pub fn read_uring(event: &AuditEvent, own_items: bool, first_part: u16) -> Vec<Action> {
    let ops: Vec<(&Record, u32)> = event
        .all("URINGOP")
        .filter_map(|r| Some((r, r.get("uring_op")?.parse().ok()?)))
        .collect();
    let Some(&(first, _)) = ops.first() else {
        return Vec::new();
    };
    let sys = event.first("SYSCALL");
    let cwd = event.first("CWD").and_then(|r| r.text("cwd"));
    let paths = Paths::with(event, cwd.as_deref(), false);
    let mut out: Vec<Action> = Vec::new();
    let mut push = |name: &'static str, what: What, dev: Option<String>| {
        let n = u16::try_from(out.len()).unwrap_or(u16::MAX);
        out.push(Action {
            ts_ms: event.ts_ms,
            serial: event.serial,
            pid: first.get_u32("pid").unwrap_or(0),
            ppid: first.get_u32("ppid").unwrap_or(0),
            uid: first.get_u32("uid"),
            comm: sys.and_then(|r| r.text("comm")).unwrap_or_default(),
            exe: sys.and_then(|r| r.text("exe")).unwrap_or_default(),
            key: first.text("key").unwrap_or_default(),
            syscall: name,
            denied: false,
            cwd: cwd.clone(),
            dev,
            what,
            part: first_part.saturating_add(n),
        });
    };
    let named = |op: u32| uring::lookup(op).map(|(_, n)| n);
    // The ops of these numbers that were not queued again.
    let issued = |want: &[u32]| -> Vec<u32> {
        ops.iter()
            .filter(|(r, op)| want.contains(op) && r.get_i64("exit") != Some(uring::EAGAIN))
            .map(|(_, op)| *op)
            .collect()
    };
    let unknown_connect = |slot: Option<Slot>| What::Connect {
        family: Family::Unknown,
        addr: "?".into(),
        port: 0,
        slot,
    };
    if !own_items {
        // Another syscall's event: one action per op, named by nothing.
        let q = || "?".to_string();
        for (r, op) in &ops {
            if r.get_i64("exit") == Some(uring::EAGAIN) {
                continue;
            }
            let Some((call, name)) = uring::lookup(*op) else {
                continue;
            };
            let what = match call {
                Call::OpenAt2 => What::Write {
                    path: q(),
                    created: false,
                    flags_known: false,
                },
                Call::Rename => What::Rename { from: q(), to: q() },
                Call::Unlink => What::Unlink { path: q() },
                Call::Link | Call::Symlink => What::Link { from: q(), to: q() },
                Call::Connect => unknown_connect(None),
                _ => continue,
            };
            push(name, what, None);
        }
        return out;
    }
    // Opens: one op, its target; several in one io_uring_enter (only an
    // open with no O_CREAT, O_TRUNC or O_TMPFILE is issued there,
    // `io_openat_force_async`, io_uring/openclose.c:43-51 at v7.0), each
    // file named once.
    let opens = issued(&[uring::OPENAT, uring::OPENAT2]);
    if let Some(&op) = opens.first() {
        let name = named(op).unwrap_or("io_uring:openat");
        if opens.len() == 1 {
            if let Some((path, created)) = paths.target() {
                let dev = paths.first_dev(if created { "CREATE" } else { "NORMAL" });
                push(
                    name,
                    What::Write {
                        path,
                        created,
                        flags_known: false,
                    },
                    dev,
                );
            }
        } else {
            let mut seen: Vec<String> = Vec::new();
            for idx in 0..paths.items.len() {
                let kind = paths.items[idx].0.as_str();
                if kind != "CREATE" && kind != "NORMAL" {
                    continue;
                }
                let path = paths.resolve(idx);
                if seen.contains(&path) {
                    continue;
                }
                seen.push(path.clone());
                push(
                    name,
                    What::Write {
                        path,
                        created: kind == "CREATE",
                        flags_known: false,
                    },
                    paths.devs.get(idx).cloned().flatten(),
                );
            }
        }
    }
    if let Some(&op) = issued(&[uring::RENAMEAT]).first() {
        if let Some(from) = paths.of("DELETE") {
            let to = paths.of("CREATE").unwrap_or_else(|| "?".into());
            push(named(op).unwrap_or(""), What::Rename { from, to }, None);
        }
    }
    if let Some(&op) = issued(&[uring::UNLINKAT]).first() {
        if let Some(path) = paths.of("DELETE") {
            push(named(op).unwrap_or(""), What::Unlink { path }, None);
        }
    }
    if let Some(&op) = issued(&[uring::LINKAT]).first() {
        if let Some(to) = paths.of("CREATE") {
            let from = paths.of("NORMAL").unwrap_or_else(|| "?".into());
            push(
                named(op).unwrap_or(""),
                What::Link { from, to },
                paths.first_dev("CREATE"),
            );
        }
    }
    if let Some(&op) = issued(&[uring::SYMLINKAT]).first() {
        if let Some((from, to)) = paths.symlink() {
            push(
                named(op).unwrap_or(""),
                What::Link { from, to },
                paths.first_dev("CREATE"),
            );
        }
    }
    // Connects. The address is never the connect's own as far as the record
    // shows: the audit context keeps one address slot, which each prep that
    // copies an address overwrites (`__audit_sockaddr`, kernel/auditsc.c:
    // 2648-2663; CONNECT, SEND and SEND_ZC with an address, SENDMSG and
    // BIND preps, io_uring/net.c:321, 371, 1789, 1859 at v7.0), SEND is
    // `audit_skip` and leaves no URINGOP, and a connect queued in an
    // earlier call can end in this one (fix round 1, T6A-2). So every
    // io_uring connect is a connect to an unknown host, flagged as new,
    // and the first one carries what the slot held as a hint. A connect
    // whose URINGOP says EAGAIN ends later, in this event or another; an
    // event that holds only its EAGAIN and an address still records it (its
    // end, in another event, is then recorded too, as unknown).
    let connects: Vec<&Record> = ops
        .iter()
        .filter(|(_, op)| *op == uring::CONNECT)
        .map(|(r, _)| *r)
        .collect();
    if !connects.is_empty() {
        let name = named(uring::CONNECT).unwrap_or("io_uring:connect");
        let ends = connects
            .iter()
            .filter(|r| r.get_i64("exit") != Some(uring::EAGAIN))
            .count();
        let slot = event
            .first("SOCKADDR")
            .and_then(|r| r.get("saddr"))
            .and_then(|hex| {
                if let Some((_, addr, port)) = sockaddr(hex) {
                    Some(Slot::Inet { addr, port })
                } else {
                    unix_addr(hex).map(|a| Slot::Unix {
                        path: unix_path(a, cwd.as_deref()),
                    })
                }
            });
        let count = if slot.is_some() { ends.max(1) } else { ends };
        let mut slot = slot;
        for _ in 0..count {
            push(name, unknown_connect(slot.take()), None);
        }
    }
    out
}

/// Reads one event. `None` when it is not a syscall the feed keeps, or it
/// failed for a reason other than a denial (a PATH search's ENOENT, a
/// socketcall that is not connect). Since step P an AF_UNIX connect is kept
/// as [`What::UnixConnect`] (lane PC; it was dropped before).
pub fn read(event: &AuditEvent) -> Option<Action> {
    let sys = event.first("SYSCALL")?;
    let arch = sys.get("arch")?;
    let number: u32 = sys.get("syscall")?.parse().ok()?;
    let (call, name) = lookup(arch, number)?;
    let exit: i64 = sys.get_i64("exit").unwrap_or(0);
    let success = sys.get("success") == Some("yes");
    let denied = !success && DENIED.contains(&exit);
    let cwd = event.first("CWD").and_then(|r| r.text("cwd"));
    let base = |what: What| Action {
        ts_ms: event.ts_ms,
        serial: event.serial,
        pid: sys.get_u32("pid").unwrap_or(0),
        ppid: sys.get_u32("ppid").unwrap_or(0),
        uid: sys.get_u32("uid"),
        comm: sys.text("comm").unwrap_or_default(),
        exe: sys.text("exe").unwrap_or_default(),
        key: sys.text("key").unwrap_or_default(),
        syscall: name,
        denied,
        cwd: cwd.clone(),
        dev: None,
        what,
        part: 0,
    };
    let kept = success || denied;
    let paths = Paths::new(event, sys, cwd.as_deref());
    let mut dev: Option<String> = None;
    let what = match call {
        Call::Exec => {
            if !success {
                return None;
            }
            What::Exec {
                argv: argv(event.first("EXECVE")?),
            }
        }
        Call::Fork => {
            if !success || exit <= 0 {
                return None;
            }
            What::Fork {
                child: u32::try_from(exit).ok()?,
            }
        }
        Call::Open | Call::OpenAt | Call::OpenAt2 | Call::Creat => {
            if !kept {
                return None;
            }
            let (path, created) = paths.target()?;
            if sys.get("key") == Some("derm_sens") && !created && call != Call::Creat {
                let flags = match call {
                    Call::Open => sys.get("a1"),
                    Call::OpenAt => sys.get("a2"),
                    _ => None,
                };
                // Box test w6 retest 3, BW6R3-1: bubblewrap 0.11.1's look at
                // each bind it made (`bind-mount.c:397-408`).
                let path_only = flags
                    .and_then(|f| u64::from_str_radix(f, 16).ok())
                    .is_some_and(|f| f & O_PATH != 0);
                What::Open { path, path_only }
            } else {
                dev = paths.target_dev();
                What::Write {
                    path,
                    created,
                    flags_known: call != Call::OpenAt2,
                }
            }
        }
        Call::Truncate => {
            if !kept {
                return None;
            }
            dev = paths.target_dev();
            What::Truncate {
                path: paths.target()?.0,
            }
        }
        Call::Rename => {
            if !kept {
                return None;
            }
            What::Rename {
                from: paths.of("DELETE")?,
                to: paths.of("CREATE").unwrap_or_else(|| "?".into()),
            }
        }
        Call::Unlink => {
            if !kept {
                return None;
            }
            What::Unlink {
                path: paths.of("DELETE")?,
            }
        }
        Call::Link => {
            if !kept {
                return None;
            }
            dev = paths.dev_of("CREATE");
            let to = paths.of("CREATE")?;
            let from = paths.of("NORMAL").unwrap_or_else(|| "?".into());
            What::Link { from, to }
        }
        Call::Symlink => {
            if !kept {
                return None;
            }
            dev = paths.dev_of("CREATE");
            let (from, to) = paths.symlink()?;
            What::Link { from, to }
        }
        Call::Connect | Call::SocketCall => {
            if call == Call::SocketCall && sys.get("a0") != Some("3") {
                return None;
            }
            if !(success || exit == EINPROGRESS || denied) {
                return None;
            }
            let saddr = event.first("SOCKADDR")?.get("saddr")?;
            if let Some((family, addr, port)) = sockaddr(saddr) {
                What::Connect {
                    family,
                    addr,
                    port,
                    slot: None,
                }
            } else {
                let addr = unix_addr(saddr)?;
                What::UnixConnect {
                    path: unix_path(addr, cwd.as_deref()),
                }
            }
        }
    };
    let mut action = base(what);
    action.dev = dev;
    Some(action)
}

/// EXECVE `argc` and `a0`..: each quoted, or hex when it holds a space or a
/// byte the kernel will not print. Long arguments come split as
/// `aN_len=` with `aN[0]=`, `aN[1]=` (kernel `audit_log_execve_info`); those
/// pieces are joined.
fn argv(rec: &Record) -> Vec<String> {
    let argc: usize = rec.get("argc").and_then(|v| v.parse().ok()).unwrap_or(0);
    let mut out = Vec::new();
    for n in 0..argc.min(4096) {
        let key = format!("a{n}");
        if let Some(text) = rec.text(&key) {
            out.push(text);
            continue;
        }
        let mut joined = Vec::new();
        let mut part = 0;
        while let Some(f) = rec.field(&format!("{key}[{part}]")) {
            if f.quoted {
                joined.extend_from_slice(f.value.as_bytes());
            } else {
                joined.extend(decode_hex(&f.value).unwrap_or_else(|| f.value.as_bytes().to_vec()));
            }
            part += 1;
        }
        if part == 0 {
            break; // the record was cut short
        }
        out.push(String::from_utf8_lossy(&joined).into_owned());
    }
    out
}

/// `saddr` hex: `sa_family` (2 bytes, little-endian), then for AF_INET the
/// port (big-endian) and 4 address bytes, for AF_INET6 the port, 4 bytes of
/// flow info and 16 address bytes. AF_UNIX and others: `None`.
pub fn sockaddr(hex: &str) -> Option<(Family, String, u16)> {
    let b = decode_hex(hex)?;
    if b.len() < 4 {
        return None;
    }
    let family = u16::from_le_bytes([b[0], b[1]]);
    let port = u16::from_be_bytes([b[2], b[3]]);
    match family {
        2 if b.len() >= 8 => Some((
            Family::Inet,
            format!("{}.{}.{}.{}", b[4], b[5], b[6], b[7]),
            port,
        )),
        10 if b.len() >= 24 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&b[8..24]);
            Some((Family::Inet6, std::net::Ipv6Addr::from(a).to_string(), port))
        }
        _ => None,
    }
}

/// `sizeof(struct sockaddr_un)`: `sun_family` (2) and `sun_path[108]`
/// (`include/uapi/linux/un.h` at Linux v7.0).
const SOCKADDR_UN_LEN: usize = 110;

/// Step P8's first part (lane PC; `contracts/events.md` 7.2, `net.unix`):
/// an AF_UNIX `saddr` as the socket's path, or `@<name>` for an abstract
/// socket. `None` for any other family, or an address the kernel refuses.
///
/// Read the way Linux v7.0 reads it (V, `net/unix/af_unix.c`):
/// `unix_validate_addr` (lines 335-345) refuses a length of 2 or less or
/// over `sizeof(struct sockaddr_un)`, and a family that is not AF_UNIX; a
/// first `sun_path` byte that is not 0 names a path, which ends at the
/// first NUL (`unix_mkname_bsd`, 347-370, terminates at the length and
/// takes `strlen`), so bytes a program passed after it (glibc's nscd
/// lookup passes 110 bytes with stack bytes after the NUL, seen in
/// `tests/fixtures/scenario1.enriched.audit`, auditd 3.1.2) are not the
/// path; a first byte of 0 names an abstract socket whose name is every
/// byte after it up to the length, NULs included (`unix_find_other`,
/// 1270-1282), shown as `/proc/net/unix` shows it, `@` and then each NUL
/// as `@` (`unix_seq_show`, 3557-3568). The audit record holds exactly the
/// length the program passed (`move_addr_to_kernel` in `net/socket.c`
/// 248-257, `__audit_sockaddr` and `audit_log_n_hex` in `kernel/auditsc.c`
/// 2648-2663, 1739-1747 and `kernel/audit.c` 2074-2101). Bytes that are not
/// UTF-8 become U+FFFD, as every other path the feed reads.
///
/// A relative path that starts with `@` is given as `./@...`, so it is
/// never read as an abstract name.
pub fn unix_sockaddr(hex: &str) -> Option<String> {
    Some(match unix_addr(hex)? {
        UnixAddr::Path(p) if p.starts_with('@') => format!("./{p}"),
        UnixAddr::Path(p) => p,
        UnixAddr::Abstract(name) => format!("@{name}"),
    })
}

/// An AF_UNIX address, read as [`unix_sockaddr`] says.
#[derive(Clone, Debug, PartialEq, Eq)]
enum UnixAddr {
    Path(String),
    /// The name after the first NUL, each further NUL as `@`.
    Abstract(String),
}

fn unix_addr(hex: &str) -> Option<UnixAddr> {
    let b = decode_hex(hex)?;
    if b.len() <= 2 || b.len() > SOCKADDR_UN_LEN {
        return None;
    }
    if u16::from_le_bytes([b[0], b[1]]) != 1 {
        return None;
    }
    let sun = &b[2..];
    if sun[0] != 0 {
        let end = sun.iter().position(|c| *c == 0).unwrap_or(sun.len());
        return Some(UnixAddr::Path(
            String::from_utf8_lossy(&sun[..end]).into_owned(),
        ));
    }
    let name: Vec<u8> = sun[1..]
        .iter()
        .map(|c| if *c == 0 { b'@' } else { *c })
        .collect();
    Some(UnixAddr::Abstract(
        String::from_utf8_lossy(&name).into_owned(),
    ))
}

/// A Unix socket's path as a connect names it: an abstract name (`@...`)
/// and an absolute path stand; a relative path is the caller's working
/// folder's (connect(2) takes no dirfd), else `?<name>`, which no folder
/// contains.
fn unix_path(addr: UnixAddr, cwd: Option<&str>) -> String {
    match addr {
        UnixAddr::Abstract(name) => format!("@{name}"),
        UnixAddr::Path(p) if p.starts_with('/') => p,
        UnixAddr::Path(p) => match cwd.filter(|c| c.starts_with('/')) {
            Some(cwd) => join(cwd, &p),
            None => format!("?{p}"),
        },
    }
}

/// The PATH items of one event, resolved to absolute paths where the record
/// allows it.
struct Paths {
    /// (nametype, name) in item order.
    items: Vec<(String, String)>,
    /// Each item's `dev=`, in the same order (an item the kernel never
    /// looked up, nametype `UNKNOWN`, has none).
    devs: Vec<Option<String>>,
    parents: Vec<String>,
    cwd: Option<String>,
    /// The call named its paths relative to the working folder (a0 is
    /// AT_FDCWD, or the call has no dirfd).
    from_cwd: bool,
}

impl Paths {
    fn new(event: &AuditEvent, sys: &Record, cwd: Option<&str>) -> Paths {
        let syscall_name = sys
            .get("arch")
            .zip(sys.get("syscall").and_then(|s| s.parse().ok()))
            .and_then(|(a, n)| lookup(a, n))
            .map(|(_, name)| name)
            .unwrap_or("");
        // The dirfd arguments of the `*at` calls (man 2 openat, renameat2,
        // linkat, symlinkat, unlinkat, execveat). Every one must be AT_FDCWD.
        let dirfds: &[&str] = match syscall_name {
            "openat" | "openat2" | "unlinkat" | "execveat" => &["a0"],
            "renameat" | "renameat2" | "linkat" => &["a0", "a2"],
            "symlinkat" => &["a1"],
            _ => &[],
        };
        let from_cwd = dirfds
            .iter()
            .all(|a| sys.get(a).is_some_and(|v| AT_FDCWD.contains(&v)));
        Paths::with(event, cwd, from_cwd)
    }

    /// The items of `event`; `from_cwd` says a relative name is the
    /// working folder's.
    fn with(event: &AuditEvent, cwd: Option<&str>, from_cwd: bool) -> Paths {
        let mut items: Vec<(usize, String, String, Option<String>)> = event
            .all("PATH")
            .filter_map(|r| {
                let item: usize = r.get("item")?.parse().ok()?;
                Some((
                    item,
                    r.get("nametype")?.to_string(),
                    r.text("name")?,
                    r.get("dev").map(str::to_string),
                ))
            })
            .collect();
        items.sort_by_key(|(i, _, _, _)| *i);
        let parents = items
            .iter()
            .filter(|(_, t, _, _)| t == "PARENT")
            .map(|(_, _, n, _)| n.clone())
            .collect();
        Paths {
            devs: items.iter().map(|(_, _, _, d)| d.clone()).collect(),
            items: items.into_iter().map(|(_, t, n, _)| (t, n)).collect(),
            parents,
            cwd: cwd.map(str::to_string),
            from_cwd,
        }
    }

    /// The file an open, creat or truncate touched, and whether it was made.
    fn target(&self) -> Option<(String, bool)> {
        if let Some(p) = self.of("CREATE") {
            return Some((p, true));
        }
        let (idx, _) = self
            .items
            .iter()
            .enumerate()
            .find(|(_, (t, _))| t == "NORMAL")?;
        Some((self.resolve(idx), false))
    }

    /// The device of the item [`Paths::target`] names.
    fn target_dev(&self) -> Option<String> {
        self.dev_of("CREATE").or_else(|| self.dev_of("NORMAL"))
    }

    /// The device of the first item of a nametype that has one: a worker's
    /// open lists its file twice, first with no inode (recorded, telemetry
    /// T6).
    fn first_dev(&self, nametype: &str) -> Option<String> {
        self.items
            .iter()
            .zip(&self.devs)
            .find(|((t, _), d)| t == nametype && d.is_some())
            .and_then(|(_, d)| d.clone())
    }

    /// The device of the first item of a nametype.
    fn dev_of(&self, nametype: &str) -> Option<String> {
        let idx = self.items.iter().position(|(t, _)| t == nametype)?;
        self.devs.get(idx).cloned().flatten()
    }

    /// A symlink's target text and the link it made (box test w6 retest 2,
    /// BW6R2-1). `symlink(2)` takes the target as a name the kernel never
    /// looks up: it is an item of its own (nametype `UNKNOWN`), and the link
    /// is the `CREATE` item. But when the kernel files the new entry
    /// (`__audit_inode_child`, kernel/auditsc.c:2413-2426 at v7.0) it takes an
    /// `UNKNOWN` name that ends in the entry's name as the child, so the
    /// `CREATE` item then prints the target (`audit_log_name`, 1511-1515) and
    /// no `UNKNOWN` item is left. Where the cut falls depends on the order the
    /// names were read. On Linux 7.0 the target is read first
    /// (`CLASS(filename, old)`, fs/namei.c:5664-5665), no parent has been
    /// found when it is compared, and the cut is the target's own last part
    /// (`parent_len`, kernel/auditfilter.c:1277-1301): any target with the
    /// link's name matches (`/proc/self/fd` for bubblewrap's `/dev/fd`,
    /// `~/x/pre-commit` for `.git/hooks/pre-commit`). Where the link's name is
    /// read first (the 6.18 record, its `PARENT` item 0), the cut is at the
    /// length of the link's folder (`found_parent->name_len`, auditsc.c:
    /// 2417-2421), whatever character is there (fix pass 3's review,
    /// FP3-R1). The link is then that folder and the entry's name.
    fn symlink(&self) -> Option<(String, String)> {
        let create = self.items.iter().position(|(t, _)| t == "CREATE")?;
        if let Some(u) = self.items.iter().position(|(t, _)| t == "UNKNOWN") {
            return Some((self.items[u].1.clone(), self.resolve(create)));
        }
        let parent = self.items.iter().position(|(t, _)| t == "PARENT");
        let name = self.items[create].1.clone();
        let Some(p) = parent else {
            // No folder to place it in: the name as it stands.
            return Some(("?".into(), self.resolve(create)));
        };
        let dir = self.items[p].1.as_str();
        // An anonymous parent the kernel made (`name=(null)`, auditsc.c
        // 2429-2435, 1533) names no folder.
        if dir == "(null)" {
            return Some((name.clone(), format!("?{name}")));
        }
        // The kernel matched no target at all (its names list was full):
        // the `CREATE` item is the link itself, in the parent's folder
        // (fix pass 3's review, FP3-R4).
        let in_dir = |n: &str| {
            n.strip_prefix(dir)
                .is_some_and(|rest| !rest.is_empty() && !rest.trim_end_matches('/').contains('/'))
        };
        if dir.ends_with('/') && in_dir(&name) {
            return Some(("?".into(), self.resolve(create)));
        }
        let trimmed = name.trim_end_matches('/');
        let leaf = if p < create {
            // The cut at the folder's length (`audit_compare_dname_path`
            // with the parent's length, auditfilter.c:1311-1334). A folder
            // printed with no `/` at its end is the working folder the
            // kernel printed for a length of 0 (auditsc.c:1518-1525), so the
            // cut is at 0.
            if dir.ends_with('/') {
                trimmed.get(dir.len()..).filter(|l| !l.is_empty())
            } else {
                Some(trimmed).filter(|l| !l.is_empty() && !l.contains('/'))
            }
        } else {
            None
        }
        .or_else(|| trimmed.rsplit('/').next().filter(|l| !l.is_empty()))?;
        let to = if dir.starts_with('/') {
            join(dir, leaf)
        } else {
            let rel = join(dir, leaf);
            match self.cwd.as_deref().filter(|c| c.starts_with('/')) {
                Some(cwd) if self.from_cwd => join(cwd, &rel),
                _ => format!("?{rel}"),
            }
        };
        Some((name, to))
    }

    /// The first item of a nametype, resolved.
    fn of(&self, nametype: &str) -> Option<String> {
        let idx = self.items.iter().position(|(t, _)| t == nametype)?;
        Some(self.resolve(idx))
    }

    /// An absolute name stays. A relative one is joined to its PARENT item
    /// (the k-th non-parent item to the k-th parent: a rename has two
    /// parents, then the old and the new name), else to the working folder
    /// when the call named it from there. Anything else becomes `?<name>`,
    /// which no folder contains, so a check treats it as outside.
    fn resolve(&self, idx: usize) -> String {
        let name = &self.items[idx].1;
        if name.starts_with('/') {
            return name.clone();
        }
        let k = self.items[..idx]
            .iter()
            .filter(|(t, _)| t != "PARENT")
            .count();
        let base_name = name.rsplit('/').next().unwrap_or(name);
        if let Some(parent) = self.parents.get(k).filter(|p| p.starts_with('/')) {
            return join(parent, base_name);
        }
        if self.from_cwd {
            if let Some(cwd) = self.cwd.as_deref().filter(|c| c.starts_with('/')) {
                return join(cwd, name);
            }
        }
        format!("?{name}")
    }
}

fn join(dir: &str, name: &str) -> String {
    format!("{}/{}", dir.trim_end_matches('/'), name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assemble::Assembler;
    use crate::record::parse_line;

    /// One event from audit lines (synthesised in the kernel's format; the
    /// recorded ones are `tests/fixtures/uring_6_18.raw.audit`).
    fn one_event(lines: &str) -> AuditEvent {
        let mut a = Assembler::new();
        let mut done = Vec::new();
        for l in lines.lines() {
            done.extend(a.push(parse_line(l).unwrap()));
        }
        done.extend(a.flush());
        assert_eq!(done.len(), 1);
        done.remove(0)
    }

    const IDS: &str = "ppid=1 pid=2 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000";

    /// T6: the dirfd is in no io_uring record, so a relative name is never
    /// placed in the working folder, even with a CWD record (synthesised).
    #[test]
    fn t6_a_relative_io_uring_name_is_never_the_working_folders() {
        let e = one_event(&format!(
            "type=URINGOP msg=audit(1.000:5): uring_op=18 success=yes exit=0 items=2 {IDS} key=\"derm_write\"
type=CWD msg=audit(1.000:5): cwd=\"/w\"
type=PATH msg=audit(1.000:5): item=0 name=\"rel.txt\" inode=2 dev=fe:00 mode=040755 nametype=PARENT
type=PATH msg=audit(1.000:5): item=1 name=\"rel.txt\" inode=3 dev=fe:00 mode=0100644 nametype=CREATE"
        ));
        let a = read_all(&e);
        assert_eq!(a.len(), 1);
        assert_eq!(
            a[0].what,
            What::Write {
                path: "?rel.txt".into(),
                created: true,
                flags_known: false
            }
        );
        assert_eq!((a[0].pid, a[0].ppid, a[0].uid), (2, 1, Some(1000)));
        assert!(!a[0].denied);
        assert!(read(&e).is_none(), "the syscall reader never reads it");
    }

    /// T6: two opens issued in one io_uring_enter share one event; each file
    /// is its own action with its own part (synthesised).
    #[test]
    fn t6_two_inline_opens_in_one_event_are_two_writes() {
        let e = one_event(&format!(
            "type=URINGOP msg=audit(1.000:6): uring_op=18 success=yes exit=0 items=1 {IDS} key=\"derm_write\"
type=URINGOP msg=audit(1.000:6): uring_op=28 success=yes exit=0 items=2 {IDS} key=\"derm_write\"
type=SYSCALL msg=audit(1.000:6): arch=c000003e syscall=426 success=yes exit=2 a0=3 a1=2 a2=2 a3=1 items=2 {IDS} auid=1000 comm=\"node\" exe=\"/usr/bin/node\" key=\"derm_write\"
type=PATH msg=audit(1.000:6): item=0 name=\"/w/a\" inode=3 dev=fe:00 mode=0100644 nametype=NORMAL
type=PATH msg=audit(1.000:6): item=1 name=\"/w/b\" inode=4 dev=fe:01 mode=0100644 nametype=NORMAL
type=PROCTITLE msg=audit(1.000:6): proctitle=6E6F6465"
        ));
        let a = read_all(&e);
        let got: Vec<(u16, &What, Option<&str>, &str)> = a
            .iter()
            .map(|x| (x.part, &x.what, x.dev.as_deref(), x.comm.as_str()))
            .collect();
        let w = |p: &str| What::Write {
            path: p.into(),
            created: false,
            flags_known: false,
        };
        assert_eq!(
            got,
            vec![
                (0, &w("/w/a"), Some("fe:00"), "node"),
                (1, &w("/w/b"), Some("fe:01"), "node")
            ]
        );
    }

    /// T6: an io_uring connect whose event holds a Unix address is a
    /// connect to an unknown host with that address as its event's hint,
    /// never a Unix connect to it (fix round 1, T6A-2: the slot may hold
    /// another op's address; before the fix this asserted `UnixConnect`);
    /// ops the rules never name (READ 22, WRITE 23, CLOSE 19) give nothing.
    #[test]
    fn t6_a_unix_io_uring_connect_and_ops_never_ruled() {
        let e = one_event(&format!(
            "type=URINGOP msg=audit(1.000:7): uring_op=16 success=yes exit=0 items=0 {IDS} key=\"derm_net\"
type=SYSCALL msg=audit(1.000:7): arch=c000003e syscall=426 success=yes exit=1 a0=3 a1=1 a2=1 a3=1 items=0 {IDS} auid=1000 comm=\"x\" exe=\"/x\" key=\"derm_net\"
type=SOCKADDR msg=audit(1.000:7): saddr=01002F746D702F64736B00
type=PROCTITLE msg=audit(1.000:7): proctitle=78"
        ));
        let a = read_all(&e);
        assert_eq!(a.len(), 1);
        assert_eq!(
            a[0].what,
            What::Connect {
                family: Family::Unknown,
                addr: "?".into(),
                port: 0,
                slot: Some(Slot::Unix {
                    path: "/tmp/dsk".into()
                }),
            }
        );
        for op in [19, 22, 23] {
            let e = one_event(&format!(
                "type=URINGOP msg=audit(1.000:8): uring_op={op} success=yes exit=0 items=0 {IDS} key=\"x\""
            ));
            assert!(read_all(&e).is_empty(), "{op}");
        }
    }

    #[test]
    fn sockaddr_inet_from_the_fixture() {
        assert_eq!(
            sockaddr("020001BB5DB8D70E0000000000000000"),
            Some((Family::Inet, "93.184.215.14".into(), 443))
        );
        assert_eq!(
            sockaddr("020000097F0000010000000000000000"),
            Some((Family::Inet, "127.0.0.1".into(), 9))
        );
    }

    #[test]
    fn sockaddr_inet6_and_unix() {
        // Synthetic (the workspace has no IPv6): AF_INET6 = 10, port 9, ::1.
        let v6 = "0A000009000000000000000000000000000000000000000100000000";
        assert_eq!(sockaddr(v6), Some((Family::Inet6, "::1".into(), 9)));
        // `sockaddr` reads AF_INET and AF_INET6 only; AF_UNIX is
        // `unix_sockaddr`'s since step P (lane PC).
        assert_eq!(
            sockaddr("01002F746D70"),
            None,
            "AF_UNIX is not an inet address"
        );
        assert_eq!(sockaddr("02"), None);
    }

    /// Step P8 (lane PC): AF_UNIX addresses as the kernel reads them. The
    /// first three are the `saddr` values Linux 6.18.44 logged for real
    /// connects in lane PC's cloud workspace (21 Nov 2026, read from the
    /// audit netlink socket; `tests/fixtures/unix_connect_6_18.raw.audit`);
    /// the nscd one is auditd 3.1.2's record in `scenario1.enriched.audit`
    /// (glibc passed 110 bytes, stack bytes after the NUL; auditd's own
    /// reading of it is `path=/var/run/nscd/socket`).
    #[test]
    fn pc_unix_addresses_as_the_kernel_reads_them() {
        assert_eq!(
            unix_sockaddr("01002F746D702F64736B00").as_deref(),
            Some("/tmp/dsk")
        );
        assert_eq!(unix_sockaddr("01000064616273").as_deref(), Some("@dabs"));
        let padded = format!("01002F746D702F64736B{}", "00".repeat(100));
        assert_eq!(padded.len(), 220);
        assert_eq!(unix_sockaddr(&padded).as_deref(), Some("/tmp/dsk"));
        let nscd = "01002F7661722F72756E2F6E7363642F736F636B657400000800000000000000703F222C685500000000000000000000E0911E61FE7F000013000000000000001300000000000000E0542D2C68550000C0921E61FE7F00005807303F68550000B0911E61FE7F0000099944F5B67F";
        assert_eq!(nscd.len(), 220);
        assert_eq!(unix_sockaddr(nscd).as_deref(), Some("/var/run/nscd/socket"));
        // No NUL at all within the length: the path is the whole of it.
        assert_eq!(unix_sockaddr("0100616263").as_deref(), Some("abc"));
        // An abstract name keeps a later NUL, shown as `@`; an empty one is `@`.
        assert_eq!(unix_sockaddr("010000610062").as_deref(), Some("@a@b"));
        assert_eq!(unix_sockaddr("010000").as_deref(), Some("@"));
        // A relative path that starts with `@` is not an abstract name.
        assert_eq!(unix_sockaddr("0100407800").as_deref(), Some("./@x"));
        // What the kernel refuses (unix_validate_addr): length 2 or less,
        // over 110, another family.
        assert_eq!(unix_sockaddr("0100"), None);
        assert_eq!(unix_sockaddr(&format!("01002F{}", "61".repeat(108))), None);
        assert_eq!(
            unix_sockaddr(&format!("01002F{}", "61".repeat(107))).map(|p| p.len()),
            Some(108)
        );
        assert_eq!(unix_sockaddr("0200005000000000"), None);
        assert_eq!(unix_sockaddr("0A00"), None);
        assert_eq!(unix_sockaddr("zz"), None);
    }

    #[test]
    fn pc_a_relative_socket_path_is_the_working_folders() {
        let rel = unix_addr("01007300").unwrap();
        assert_eq!(unix_path(rel.clone(), Some("/w/p")), "/w/p/s");
        assert_eq!(unix_path(rel.clone(), None), "?s");
        assert_eq!(unix_path(rel, Some("relative")), "?s");
        let at = unix_addr("0100407800").unwrap();
        assert_eq!(unix_path(at, Some("/w")), "/w/@x");
        let abs = unix_addr("010000616263").unwrap();
        assert_eq!(unix_path(abs, Some("/w")), "@abc");
    }

    #[test]
    fn long_arguments_split_by_the_kernel_are_joined() {
        let rec = crate::record::parse_line(
            "type=EXECVE msg=audit(1.000:1): argc=2 a0=\"echo\" a1_len=6 a1[0]=616263 a1[1]=\"def\"",
        )
        .unwrap();
        assert_eq!(argv(&rec), vec!["echo".to_string(), "abcdef".to_string()]);
    }
}
