//! Who is on the other end of a Unix socket, and who our ancestors are.
//!
//! Written by wave 2 lane J in `derm-cli/src/watch/peer.rs`; moved here by
//! integration w2 so the daemon's approver check (security finding S2) and
//! the CLI use one copy. Uses: `derm status` names the process that serves the
//! daemon's socket; `derm watch --approve` refuses to run under a `derm` process
//! (a chat's shell); the daemon reads an approver's peer, refuses one that a
//! running chat started, and records who it was.
//!
//! Linux: `SO_PEERCRED` gives the peer's pid and effective uid and gid as
//! they were at `connect(2)` (unix(7); `net/unix/af_unix.c`
//! `prepare_peercred`); ancestry is read from `/proc/<pid>/stat` (proc(5)).
//! macOS: `LOCAL_PEERCRED` gives the effective uid copied at `connect()`;
//! `LOCAL_PEERPID` gives the pid of the process that last used the peer's
//! socket (`so->last_pid`, rewritten on listen, connect, send, receive and
//! poll: XNU `bsd/kern/uipc_usrreq.c`, `uipc_socket.c`), not the one that
//! connected. Ancestry and start time from `kern.proc.pid` (`kinfo::read`,
//! contract C12: no uid check, unlike `proc_pidinfo(PROC_PIDTBSDINFO)`),
//! the program from `proc_pidpath`. A pid can be reused once its process exits, so a pid
//! read here names a process only while it runs; the daemon's check should
//! use `SO_PEERPIDFD` (Linux 6.5) or the audit token's pid version instead.
//!
//! On Linux an agent account's chat may read the parent of a process outside
//! it and not the path of its program, so there `derm_run_ancestor` goes by the
//! command name the kernel keeps. On macOS it reads the path too (seen on
//! 26.7.3 and 27.0.1, contract C12).

use std::collections::HashSet;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub pid: Option<u32>,
    pub uid: u32,
}

/// The peer's credentials, or `None` where the OS call failed.
pub fn of(stream: &UnixStream) -> Option<Peer> {
    os::peer(stream.as_raw_fd())
}

/// A handle on the exact process that connected, where the OS gives one:
/// Linux 6.5 and later answer `SO_PEERPIDFD` with a pidfd for the process
/// stored at `connect(2)` (`net/core/sock.c`, `asm-generic/socket.h` from
/// v6.5; lane J's research). `None` on older kernels and on macOS.
pub fn pidfd_of(stream: &UnixStream) -> Option<std::os::fd::OwnedFd> {
    os::pidfd(stream.as_raw_fd())
}

/// The audit token's pid and pid version of the process that **now**
/// holds the peer socket's `last_pid` (macOS `LOCAL_PEERTOKEN`: XNU
/// `xnu-12377.121.6` `bsd/kern/uipc_usrreq.c:902-935` takes
/// `proc_find(last_pid)`, then `task_info(TASK_AUDIT_TOKEN)`; `EINVAL`, so
/// `None` here, when no process holds that pid). Read it twice around a
/// walk of the pid's ancestry and require the same pair, so the process did
/// not change under the walk (G2a line 6, bridge note section 5 (A)). It
/// cannot tell a pid reused before the first read. `None` off macOS.
pub fn token_of(stream: &UnixStream) -> Option<(u32, u32)> {
    os::token(stream.as_raw_fd())
}

/// Whether the process a pidfd names still exists. A pid read with
/// `SO_PEERCRED` names that process only while it runs; once it has exited
/// and been waited on, `pidfd_send_signal` fails with `ESRCH`
/// (pidfd_send_signal(2), ERRORS and NOTES), and the pid may belong to
/// another process. Signal 0 sends nothing (tested here by a run). `EPERM`
/// is a process that exists and is another user's (LOG-1).
pub fn pidfd_alive(fd: &std::os::fd::OwnedFd) -> bool {
    os::pidfd_alive(fd.as_raw_fd())
}

/// When a process started, as the OS counts it (Linux: field 22 of
/// `/proc/<pid>/stat`, clock ticks since boot; macOS: `pbi_start_tvsec`,
/// seconds since the epoch). With the pid, it names one process: a reused
/// pid has another start time.
pub fn start_time(pid: u32) -> Option<u64> {
    os::start_time(pid)
}

/// This process's effective uid.
pub fn me() -> u32 {
    crate::platform::effective_user()
}

/// The program a process runs, when the OS says.
pub fn program(pid: u32) -> Option<PathBuf> {
    os::program(pid)
}

/// A process's parent, when it still runs.
pub fn parent(pid: u32) -> Option<u32> {
    os::parent(pid)
}

/// The value of `name` in the environment a process was started with (its
/// exec-time block, not what it set later), when the OS lets this process
/// read it. Linux: `/proc/<pid>/environ` (proc(5): "the initial environment
/// that was set when the currently executing program was started via
/// execve(2)"). macOS: `sysctl` `KERN_PROCARGS2` (libc 0.2.189: 49), whose
/// buffer is the argument count, the exec path, NUL padding, the arguments
/// and then the environment, as `ps -E` and psutil read it. Readable for a
/// process of the same user (integration w6's re-review, W6C-R6).
pub fn environ_var(pid: u32, name: &str) -> Option<String> {
    let block = os::environ(pid)?;
    environ_lookup(&block, name)
}

/// `name`'s value in a NUL-separated `KEY=value` block; the first wins, as
/// getenv(3) reads it.
pub fn environ_lookup(block: &[u8], name: &str) -> Option<String> {
    block
        .split(|b| *b == 0)
        .filter_map(|kv| std::str::from_utf8(kv).ok())
        .find_map(|kv| {
            kv.split_once('=')
                .filter(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        })
}

/// Ancestors of `pid`, nearest first, without `pid` itself, up to the first
/// process (pid 1, or one with no parent in this PID namespace).
///
/// However many there are: a line cut at some number reads as a process that
/// no `derm run` started. Each costs one small read, 2 to 10 microseconds on
/// Linux 6.18, where a line of 3,000 took 17 to 41 ms.
///
/// The line ends before the top where a parent cannot be read: the process has
/// ended, or the system hides it (`/proc` mounted `hidepid`). Who finds no
/// `derm run` then goes on as outside a chat, since a person on such a system
/// would otherwise be refused every command of their own.
pub fn ancestors(pid: u32) -> Vec<u32> {
    line_above(pid, &parent)
}

/// [`ancestors`], by any reader of a process's parent. Each pid is passed
/// once: one that is reused during the walk could lead back to where it was.
fn line_above(pid: u32, parent: &dyn Fn(u32) -> Option<u32>) -> Vec<u32> {
    let mut passed = HashSet::from([pid]);
    let mut out = Vec::new();
    let mut cur = pid;
    while cur != 1 {
        match parent(cur) {
            Some(p) if p != 0 && passed.insert(p) => {
                out.push(p);
                cur = p;
            }
            _ => break,
        }
    }
    out
}

/// The nearest ancestor of `pid` whose program is named `derm`, or `tk`, the
/// old name of the same binary. Only `derm run` (and `tk run` before the
/// rename) starts other programs that last (a harness and its shells), so
/// such an ancestor means `pid` runs inside a chat. A `tk run` chat left
/// running counts: its agent must not answer derm's asks (rename review R2).
///
/// Every caller refuses or asks where there is one, and allows nothing more
/// for it, so a name read where none was read before can only refuse more.
pub fn derm_run_ancestor(pid: u32) -> Option<u32> {
    nearest_derm(ancestors(pid), &program, &command)
}

/// The command name the kernel keeps of a process, on Linux: the last part of
/// the path it was started by. Only an exec or the process itself sets it, so
/// nothing beneath a `derm run` renames it. None is read on macOS, where a chat
/// reads the path (contract C12).
fn command(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        os::command(pid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

/// The first of `line` that is a `derm`: by the path of its program where
/// `program` gives one, and by its `command` name only where it gives none.
/// The path decides alone because the command name can be another's: a script
/// has its own there, and its interpreter's path.
fn nearest_derm(
    line: Vec<u32>,
    program: &dyn Fn(u32) -> Option<PathBuf>,
    command: &dyn Fn(u32) -> Option<String>,
) -> Option<u32> {
    let derm = |name: &str| matches!(name, "derm" | "tk");
    line.into_iter().find(|p| match program(*p) {
        Some(path) => path
            .file_name()
            .is_some_and(|n| derm(n.to_string_lossy().trim_end_matches(" (deleted)"))),
        None => command(*p).is_some_and(|n| derm(&n)),
    })
}

#[cfg(target_os = "linux")]
mod os {
    use super::Peer;
    use std::path::PathBuf;

    pub fn peer(fd: i32) -> Option<Peer> {
        // SAFETY: an all-zero ucred is valid; getsockopt writes at most `len`
        // bytes into it and sets `len`.
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let r = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        (r == 0 && len as usize == std::mem::size_of::<libc::ucred>()).then(|| Peer {
            pid: u32::try_from(cred.pid).ok().filter(|p| *p > 0),
            uid: cred.uid,
        })
    }

    pub fn program(pid: u32) -> Option<PathBuf> {
        std::fs::read_link(format!("/proc/{pid}/exe")).ok()
    }

    /// `/proc/<pid>/comm` without its newline, read wherever `stat` is: the
    /// file is 0644 with no check of its own (v6.18 `fs/proc/base.c:1750-1765,
    /// 3337`). `exe` asks for ptrace's read access (`:1846-1854`), which is
    /// refused on another user's process and on one outside the reader's
    /// Landlock domain (`security/landlock/task.c:85-121`).
    pub fn command(pid: u32) -> Option<String> {
        let name = std::fs::read(format!("/proc/{pid}/comm")).ok()?;
        let name = name.strip_suffix(b"\n").unwrap_or(&name);
        Some(String::from_utf8_lossy(name).into_owned())
    }

    pub fn environ(pid: u32) -> Option<Vec<u8>> {
        std::fs::read(format!("/proc/{pid}/environ")).ok()
    }

    /// `/proc/<pid>/stat`. The program name in it may be any bytes: a name is
    /// cut at 15, inside a character too (`TASK_COMM_LEN`). What is no text is
    /// replaced; the fields after the name are ASCII.
    fn stat(pid: u32) -> Option<String> {
        let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
        Some(String::from_utf8_lossy(&stat).into_owned())
    }

    /// Field 4 of `/proc/<pid>/stat`. The second field is the program name
    /// in parentheses and may itself hold spaces and parentheses, so the
    /// fields are read after the last `)` (proc(5)).
    pub fn parent(pid: u32) -> Option<u32> {
        parse_ppid(&stat(pid)?)
    }

    pub fn parse_ppid(stat: &str) -> Option<u32> {
        let rest = &stat[stat.rfind(')')? + 1..];
        let mut fields = rest.split_ascii_whitespace();
        let _state = fields.next()?;
        fields.next()?.parse().ok()
    }

    /// Field 22 (starttime) is the 20th field after the program name.
    pub fn parse_start_time(stat: &str) -> Option<u64> {
        let rest = &stat[stat.rfind(')')? + 1..];
        rest.split_ascii_whitespace().nth(19)?.parse().ok()
    }

    pub fn start_time(pid: u32) -> Option<u64> {
        parse_start_time(&stat(pid)?)
    }

    pub fn token(_fd: i32) -> Option<(u32, u32)> {
        None
    }

    pub fn pidfd(fd: i32) -> Option<std::os::fd::OwnedFd> {
        use std::os::fd::FromRawFd;
        let mut pidfd: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: getsockopt writes at most `len` bytes into the c_int.
        let r = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERPIDFD,
                (&mut pidfd as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        // SAFETY: on success the kernel returned a new descriptor we own.
        (r == 0 && pidfd >= 0).then(|| unsafe { std::os::fd::OwnedFd::from_raw_fd(pidfd) })
    }

    pub fn pidfd_alive(pidfd: i32) -> bool {
        // SAFETY: pidfd_send_signal with signal 0 and no siginfo only checks
        // the target; the descriptor is valid while the OwnedFd lives.
        let r = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd,
                0,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        r == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

/// The environment part of a `KERN_PROCARGS2` buffer: an `int` argument
/// count, the exec path, NUL padding, the arguments, then `KEY=value`
/// strings up to an empty one. Written for every target so its tests run on
/// Linux as well.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn procargs2_environ(buf: &[u8]) -> Option<&[u8]> {
    let n = std::mem::size_of::<i32>();
    let argc = i32::from_ne_bytes(buf.get(..n)?.try_into().ok()?);
    let mut i = n;
    // The exec path, then its padding.
    i += buf.get(i..)?.iter().position(|b| *b == 0)?;
    while buf.get(i) == Some(&0) {
        i += 1;
    }
    for _ in 0..argc.max(0) {
        i += buf.get(i..)?.iter().position(|b| *b == 0)? + 1;
    }
    let start = i;
    // The block ends at the first empty string.
    let mut end = start;
    while end < buf.len() && buf[end] != 0 {
        end += buf[end..]
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(buf.len() - end)
            + 1;
    }
    buf.get(start..end.min(buf.len()))
}

#[cfg(target_os = "macos")]
mod os {
    use super::Peer;
    use std::path::PathBuf;

    // XNU bsd/sys/un.h: `#define SOL_LOCAL 0`, `#define LOCAL_PEERCRED
    // 0x001`, `#define LOCAL_PEERPID 0x002`. Written here so the build does
    // not depend on which of them the libc crate exports for Apple targets.
    const SOL_LOCAL: libc::c_int = 0;
    const LOCAL_PEERCRED: libc::c_int = 0x001;
    const LOCAL_PEERPID: libc::c_int = 0x002;

    pub fn peer(fd: i32) -> Option<Peer> {
        // SAFETY: zeroed xucred and pid_t are valid; getsockopt writes at
        // most `len` bytes into each.
        let mut cred: libc::xucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::xucred>() as libc::socklen_t;
        let r = unsafe {
            libc::getsockopt(
                fd,
                SOL_LOCAL,
                LOCAL_PEERCRED,
                (&mut cred as *mut libc::xucred).cast(),
                &mut len,
            )
        };
        if r != 0 {
            return None;
        }
        let mut pid: libc::pid_t = 0;
        let mut plen = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let rp = unsafe {
            libc::getsockopt(
                fd,
                SOL_LOCAL,
                LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast(),
                &mut plen,
            )
        };
        Some(Peer {
            pid: (rp == 0)
                .then(|| u32::try_from(pid).ok())
                .flatten()
                .filter(|p| *p > 0),
            uid: cred.cr_uid,
        })
    }

    pub fn program(pid: u32) -> Option<PathBuf> {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: the buffer is PROC_PIDPATHINFO_MAXSIZE bytes, as
        // proc_pidpath requires.
        let n = unsafe {
            libc::proc_pidpath(
                pid as libc::c_int,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
            )
        };
        if n <= 0 {
            return None;
        }
        buf.truncate(n as usize);
        Some(PathBuf::from(String::from_utf8_lossy(&buf).into_owned()))
    }

    /// The environment block of `KERN_PROCARGS2`'s buffer: after the
    /// argument count (an `int`), the exec path and its NUL padding, and
    /// `argc` arguments.
    pub fn environ(pid: u32) -> Option<Vec<u8>> {
        let mut mib = [libc::CTL_KERN, libc::KERN_ARGMAX];
        let mut argmax: libc::c_int = 0;
        let mut size = std::mem::size_of::<libc::c_int>();
        // SAFETY: `argmax` is a c_int and `size` its length.
        let r = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                2,
                (&mut argmax as *mut libc::c_int).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if r != 0 || argmax <= 0 {
            return None;
        }
        let mut buf = vec![0u8; argmax as usize];
        let mut len = buf.len();
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid as libc::c_int];
        // SAFETY: the buffer is `len` bytes; sysctl writes at most that.
        let r = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                3,
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if r != 0 {
            return None;
        }
        buf.truncate(len);
        super::procargs2_environ(&buf).map(<[u8]>::to_vec)
    }

    /// The parent of a live `pid`, by `kern.proc.pid` (contract C12,
    /// request R-2): no uid or privilege check, so another user's process
    /// reads as it does on Linux. A zombie, a gone pid or a read error is
    /// `None`.
    pub fn parent(pid: u32) -> Option<u32> {
        live(pid).map(|i| i.parent)
    }

    /// `p_starttime.tv_sec` of a live `pid` (the same seconds
    /// `pbi_start_tvsec` gave), by `kern.proc.pid`; `None` as in `parent`.
    pub fn start_time(pid: u32) -> Option<u64> {
        live(pid).map(|i| i.start_time)
    }

    fn live(pid: u32) -> Option<crate::kinfo::ProcInfo> {
        match crate::kinfo::read(pid) {
            Ok(crate::kinfo::Read::Found(i)) if !i.zombie => Some(i),
            _ => None,
        }
    }

    pub fn pidfd(_fd: i32) -> Option<std::os::fd::OwnedFd> {
        None
    }

    /// `LOCAL_PEERTOKEN` (XNU `bsd/sys/un.h`: 0x006): an `audit_token_t`,
    /// eight `u32`s, the pid at 5 and the pid version at 7
    /// (`audit_token_to_pid`, `audit_token_to_pidversion`; V by run on
    /// macOS 26.7.3 and 27.0.1, probe 3).
    pub fn token(fd: i32) -> Option<(u32, u32)> {
        const LOCAL_PEERTOKEN: libc::c_int = 0x006;
        let mut t = [0u32; 8];
        let mut len = std::mem::size_of_val(&t) as libc::socklen_t;
        // SAFETY: `t` is 32 bytes and `len` says so; getsockopt writes at
        // most that many.
        let r = unsafe {
            libc::getsockopt(
                fd,
                SOL_LOCAL,
                LOCAL_PEERTOKEN,
                t.as_mut_ptr().cast(),
                &mut len,
            )
        };
        (r == 0 && len as usize == std::mem::size_of_val(&t) && t[5] != 0).then_some((t[5], t[7]))
    }

    pub fn pidfd_alive(_pidfd: i32) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_peer_of_a_socket_pair_is_this_process() {
        let (a, _b) = UnixStream::pair().unwrap();
        let p = of(&a).expect("peer credentials");
        assert_eq!(p.uid, me());
        assert_eq!(p.pid, Some(std::process::id()));
    }

    #[test]
    fn a_childs_start_environment_is_read_by_name() {
        // W6C-R6: read the exec-time environment of another process of this
        // user; run here on Linux and on CI's macOS job. macOS hides the
        // environment of a code-signing restricted process, which every
        // platform binary such as `/bin/sleep` is under SIP (xnu
        // `sysctl_procargsx`, `omit_env_vars`; fix pass 11 (Mac), MW6R5-1),
        // so there the child is an ad hoc signed copy, as a harness is not
        // a platform binary.
        let program = unrestricted_sleep();
        let mut child = std::process::Command::new(&program)
            .arg("5")
            .env("DERM_PEER_ENV_TEST", "fake-secret-value-not-a-token-0000")
            .spawn()
            .unwrap();
        // Give exec a moment to replace the forked image.
        let mut got = None;
        for _ in 0..50 {
            got = environ_var(child.id(), "DERM_PEER_ENV_TEST");
            if got.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let none = environ_var(child.id(), "DERM_PEER_ENV_NOT_SET");
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(got.as_deref(), Some("fake-secret-value-not-a-token-0000"));
        assert_eq!(none, None);
    }

    /// `sleep`, or on macOS an ad hoc signed copy of it that SIP does not
    /// restrict.
    fn unrestricted_sleep() -> std::path::PathBuf {
        if !cfg!(target_os = "macos") {
            return "sleep".into();
        }
        let dir = std::env::temp_dir().join(format!("derm-peer-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // One copy per call: two tests signing one path at once fail.
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let copy = dir.join(format!("sleep-{n}"));
        std::fs::copy("/bin/sleep", &copy).unwrap();
        let signed = std::process::Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-"])
            .arg(&copy)
            .output()
            .unwrap();
        assert!(signed.status.success(), "{signed:?}");
        copy
    }

    /// MW6R5-1: on macOS a platform binary's start environment is hidden
    /// from this process when SIP restricts it, and an unrestricted copy's
    /// is not. Where nothing is hidden (SIP off) both read.
    #[cfg(target_os = "macos")]
    #[test]
    fn mw6r5_1_a_restricted_programs_environment_reads_as_none() {
        let read = |program: &std::path::Path| {
            let mut child = std::process::Command::new(program)
                .arg("5")
                .env("DERM_PEER_ENV_TEST", "v")
                .spawn()
                .unwrap();
            let mut got = None;
            for _ in 0..50 {
                got = environ_var(child.id(), "DERM_PEER_ENV_TEST");
                if got.is_some() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            let _ = child.kill();
            let _ = child.wait();
            got
        };
        assert_eq!(read(&unrestricted_sleep()).as_deref(), Some("v"));
        let sip = std::process::Command::new("/usr/bin/csrutil")
            .arg("status")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("enabled."))
            .unwrap_or(false);
        let platform = read(std::path::Path::new("/bin/sleep"));
        if sip {
            assert_eq!(platform, None);
        }
    }

    #[test]
    fn an_environment_block_is_read_as_getenv_reads_it() {
        let b = b"A=1\0DERM_X=two=2\0DERM_X=3\0B\0";
        assert_eq!(environ_lookup(b, "DERM_X").as_deref(), Some("two=2"));
        assert_eq!(environ_lookup(b, "A").as_deref(), Some("1"));
        assert_eq!(environ_lookup(b, "B"), None);
        assert_eq!(environ_lookup(b, "DERM"), None);
    }

    #[test]
    fn a_procargs2_buffer_gives_its_environment() {
        let mut b = 2i32.to_ne_bytes().to_vec();
        b.extend_from_slice(b"/bin/sleep\0\0\0\0sleep\x005\0K=v\0L=w\0\0\0junk");
        assert_eq!(procargs2_environ(&b), Some(&b"K=v\0L=w\0"[..]));
        assert_eq!(
            environ_lookup(procargs2_environ(&b).unwrap(), "L").as_deref(),
            Some("w")
        );
        assert_eq!(procargs2_environ(&b[..2]), None);
    }

    #[test]
    fn this_process_has_a_parent_and_a_program() {
        let me = std::process::id();
        assert!(parent(me).is_some_and(|p| p > 0));
        assert!(program(me).is_some());
        let up = ancestors(me);
        assert!(!up.is_empty() && !up.contains(&me), "{up:?}");
    }

    /// Starts a copy of `sh` named `name` with a sleep under it, and returns
    /// what `derm_run_ancestor` says of the sleep, and the copy's pid.
    #[cfg(target_os = "linux")]
    fn ancestor_seen_under(name: &str) -> (Option<u32>, u32) {
        // A copy of `sleep` named `derm` stands in for `derm run`; its child
        // asks for its own derm ancestor through a shell that prints its pid.
        let dir = std::env::temp_dir().join(format!("derm-peer-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sh = which("sh");
        let fake_derm = dir.join(name);
        std::fs::copy(&sh, &fake_derm).unwrap();
        // `derm -c 'sleep 5 & wait'`: the copy of sh, named derm, is the parent
        // of a sleep.
        // A thread of this test binary that forks while the copy is still
        // open for writing hands the child that descriptor until it execs,
        // and exec of the copy then fails with ETXTBSY (moved here from
        // derm-cli by integration w2, where it shared a binary with no other
        // forking test). Try again for a moment.
        let mut child = None;
        for _ in 0..100 {
            match std::process::Command::new(&fake_derm)
                .args(["-c", "sleep 5 & wait"])
                .spawn()
            {
                Ok(c) => {
                    child = Some(c);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) => panic!("{e}"),
            }
        }
        let mut child = child.expect("the copy of sh could be started");
        let derm_pid = child.id();
        let mut sleep_pid = None;
        for _ in 0..50 {
            std::thread::sleep(std::time::Duration::from_millis(40));
            sleep_pid = children(derm_pid).into_iter().next();
            if sleep_pid.is_some() {
                break;
            }
        }
        let found = sleep_pid.and_then(derm_run_ancestor);
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
        (found, derm_pid)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_child_under_a_program_named_derm_is_seen_inside_a_chat() {
        let (found, pid) = ancestor_seen_under("derm");
        assert_eq!(found, Some(pid));
        // And this test process itself is not under a `derm`.
        assert_eq!(derm_run_ancestor(std::process::id()), None);
    }

    /// A `tk run` chat left running from before the rename: its agent must
    /// not become derm's approver (rename review R2).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_child_under_the_old_name_tk_is_seen_inside_a_chat() {
        let (found, pid) = ancestor_seen_under("tk");
        assert_eq!(found, Some(pid));
    }

    /// Mac test w2, MW1: the macOS halves of `start_time` and
    /// `derm_run_ancestor` had no test (Mac test 3.2 ran them first). These two
    /// run on both systems; CI's `rust-macos` job runs them on macOS.
    /// Started as a copy of this test binary named `derm` by the test below:
    /// it starts a sleep, prints its pid and waits. Without the variable it
    /// does nothing.
    #[test]
    fn helper_a_derm_that_starts_a_child() {
        if std::env::var_os("DERM_PEER_HELPER").is_none() {
            return;
        }
        let mut c = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .unwrap();
        println!("CHILD {}", c.id());
        use std::io::Write;
        let _ = std::io::stdout().flush();
        let _ = c.wait();
    }

    #[test]
    fn a_child_under_a_program_named_derm_is_found_on_either_system() {
        // A copy of this test binary named `derm` starts a sleep and prints its
        // pid; no /proc. (A copy of /bin/sh does not do on macOS: there sh
        // execs bash, so the process is named bash; CI's rust-macos run,
        // fix pass 1.)
        use std::io::BufRead;
        let dir = std::env::temp_dir().join(format!("derm-peer-any-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake_derm = dir.join("derm");
        std::fs::copy(std::env::current_exe().unwrap(), &fake_derm).unwrap();
        let mut child = None;
        for _ in 0..100 {
            match std::process::Command::new(&fake_derm)
                .args([
                    "peer::tests::helper_a_derm_that_starts_a_child",
                    "--exact",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("DERM_PEER_HELPER", "1")
                .stdout(std::process::Stdio::piped())
                .spawn()
            {
                Ok(c) => {
                    child = Some(c);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) => panic!("{e}"),
            }
        }
        let mut child = child.expect("the copy could be started");
        let derm_pid = child.id();
        let mut reader = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut sleep_pid: Option<u32> = None;
        for _ in 0..50 {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            // The harness prints "test <name> ... " before the output.
            if let Some(at) = line.find("CHILD ") {
                sleep_pid = line[at + 6..].trim().parse().ok();
                break;
            }
        }
        let sleep_pid = sleep_pid.expect("the helper printed its child");
        // The sleep's parent is the copy's test thread's process.
        let found = derm_run_ancestor(sleep_pid);
        let named = program(derm_pid);
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::process::Command::new("kill")
            .arg(sleep_pid.to_string())
            .status();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(found, Some(derm_pid), "program of the parent: {named:?}");
        assert_eq!(derm_run_ancestor(std::process::id()), None);
    }

    // ---- An ancestor whose program's path is refused, as Linux refuses it in
    // an agent account's chat ----

    /// What `nearest_derm` answers for a line of processes, each with the
    /// path and the command name the OS gives of it.
    fn named(line: &[(u32, Option<&str>, Option<&str>)]) -> Option<u32> {
        let of = |p: u32| line.iter().find(|(q, _, _)| *q == p).unwrap();
        nearest_derm(
            line.iter().map(|(p, _, _)| *p).collect(),
            &|p| of(p).1.map(PathBuf::from),
            &|p| of(p).2.map(String::from),
        )
    }

    /// In an agent account's chat on Linux only the chat's own programs have a
    /// path: `sudo` and `derm run` above it are other users', outside its
    /// Landlock domain.
    #[test]
    fn an_ancestor_whose_path_is_refused_goes_by_its_command_name() {
        let above_a_chat = |name| {
            named(&[
                (50, Some("/usr/bin/bash"), Some("bash")),
                (40, Some("/usr/local/bin/claude"), Some("claude")),
                (30, None, Some("sudo")),
                (20, None, Some(name)),
                (10, None, Some("bash")),
                (1, None, Some("systemd")),
            ])
        };
        assert_eq!(above_a_chat("derm"), Some(20));
        assert_eq!(above_a_chat("tk"), Some(20));
        // The whole name, as with a path.
        for other in [
            "derm-daemon",
            "derm-audit-linu",
            "Derm",
            "derm ",
            "tkinter",
            "",
        ] {
            assert_eq!(above_a_chat(other), None, "{other:?}");
        }
        // Neither is given: no name.
        assert_eq!(named(&[(20, None, None)]), None);
        // The nearest one, by whichever name it has.
        let two = [
            (30, None, Some("derm")),
            (20, Some("/usr/local/bin/derm"), Some("derm")),
        ];
        assert_eq!(named(&two), Some(30));
        assert_eq!(named(&[two[1], two[0]]), Some(20));
    }

    /// A person's own shell may sit beneath a script named `derm` or `tk`:
    /// its command name is the script's, its path the interpreter's.
    #[test]
    fn a_path_that_can_be_read_decides_alone() {
        for (path, name) in [
            ("/usr/bin/bash", "derm"),
            ("/usr/bin/python3.13", "tk"),
            ("/", "derm"),
        ] {
            assert_eq!(named(&[(20, Some(path), Some(name))]), None, "{path}");
        }
        // What was found by its path is found still, whatever its command
        // name: the new reading adds refusals and takes none away.
        for path in [
            "/usr/local/bin/derm",
            "/usr/local/bin/derm (deleted)",
            "/opt/old/tk",
        ] {
            for name in [None, Some("d"), Some("derm"), Some("bash")] {
                assert_eq!(
                    named(&[(20, Some(path), name)]),
                    Some(20),
                    "{path} {name:?}"
                );
            }
        }
    }

    /// The same by a run: the kernel names a script by its own file, and what
    /// runs beneath a script of the person's named `derm` is no chat.
    #[cfg(target_os = "linux")]
    #[test]
    fn beneath_a_script_named_derm_is_not_a_chat() {
        use std::io::BufRead;
        let dir = std::env::temp_dir().join(format!("derm-peer-script-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("derm");
        // Written by a child, so that no thread of this one that forks holds
        // it open for writing when it is started (ETXTBSY).
        let write = r#"printf '#!/bin/sh\nsleep 5 &\necho $!\nwait\n' > "$1" && chmod 755 "$1""#;
        let st = std::process::Command::new("sh")
            .args(["-c", write, "sh"])
            .arg(&script)
            .status()
            .unwrap();
        assert!(st.success(), "{st}");
        let mut child = std::process::Command::new(&script)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let below: u32 = line.trim().parse().unwrap();
        let (name, path) = (command(child.id()), program(child.id()));
        let found = derm_run_ancestor(below);
        // SAFETY: SIGTERM to the sleep the script started.
        unsafe { libc::kill(below as libc::pid_t, libc::SIGTERM) };
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(name.as_deref(), Some("derm"));
        assert_ne!(path.unwrap().file_name().unwrap(), "derm");
        assert_eq!(found, None);
    }

    /// The two processes of the test below, by [`LINE`]; without it, nothing.
    /// `above` keeps its program's path from its child, as an agent account's
    /// chat is kept from `derm run`'s, and starts the child: `below`, which
    /// says what it may read of the process above it and what the walk finds.
    #[cfg(target_os = "linux")]
    #[test]
    fn helper_a_process_that_keeps_its_path_from_its_child() {
        use std::os::unix::process::CommandExt;
        let me = std::process::id();
        match std::env::var(LINE).as_deref() {
            Ok("above") => {
                // Not dumpable: no process but root's reads `/proc/<pid>/exe`
                // (Linux v6.18 `kernel/ptrace.c:339-344`). Root's child is
                // another, plain user, as an account is (`nobody`).
                // SAFETY: prctl with integer arguments.
                let r = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
                assert_eq!(r, 0);
                let mut c = line_of_two(&std::env::current_exe().unwrap(), "below");
                if super::me() == 0 {
                    c.uid(65534).gid(65534);
                }
                let st = c.status().unwrap();
                std::process::exit(st.code().unwrap_or(99));
            }
            Ok("below") => {
                let above = parent(me).unwrap();
                println!(
                    "BELOW {above} path={} found={:?}",
                    program(above).is_some(),
                    derm_run_ancestor(me)
                );
            }
            _ => {}
        }
    }

    #[cfg(target_os = "linux")]
    const LINE: &str = "DERM_PEER_LINE";

    /// `exe`, a copy of this test binary, as the helper above in `role`.
    #[cfg(target_os = "linux")]
    fn line_of_two(exe: &std::path::Path, role: &str) -> std::process::Command {
        let mut c = std::process::Command::new(exe);
        c.args([
            "peer::tests::helper_a_process_that_keeps_its_path_from_its_child",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(LINE, role);
        c
    }

    /// By a run: the child may read the parent of the process above it and not
    /// its path. The same for the old name; not for another one.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_child_that_may_not_read_the_path_of_the_derm_above_it_finds_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("derm-peer-line-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let everyone = || std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(&dir, everyone()).unwrap();
        let mut said = Vec::new();
        for name in ["derm", "tk", "other"] {
            let exe = dir.join(name);
            // Copied by a child, so that no thread of this one that forks
            // holds the copy open for writing when it is started (ETXTBSY).
            let st = std::process::Command::new("cp")
                .arg(std::env::current_exe().unwrap())
                .arg(&exe)
                .status()
                .unwrap();
            assert!(st.success(), "cp: {st}");
            std::fs::set_permissions(&exe, everyone()).unwrap();
            let child = line_of_two(&exe, "above")
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let pid = child.id();
            let out = child.wait_with_output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            // libtest prints "test <name> ... " before the test's own output.
            let line = text
                .lines()
                .find_map(|l| l.split_once("BELOW "))
                .map(|l| l.1);
            let line = line.unwrap_or_else(|| panic!("{name}: {out:?}"));
            said.push((name, line.replace(&pid.to_string(), "ABOVE")));
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            said,
            [
                ("derm", "ABOVE path=false found=Some(ABOVE)".to_string()),
                ("tk", "ABOVE path=false found=Some(ABOVE)".to_string()),
                ("other", "ABOVE path=false found=None".to_string()),
            ]
        );
    }

    // ---- The walk up goes to the top, whatever is on the way ----

    /// A walk that stopped on the way would read as a process that no chat
    /// started.
    #[test]
    fn the_walk_up_reaches_the_top_of_a_line_of_any_depth() {
        let mut read = Vec::new();
        let depths = [1, 255, 256, 257, 5_000];
        for depth in depths {
            // The parent of process n is n - 1.
            let line = line_above(depth + 1, &|p| Some(p - 1));
            read.push((line.len() as u32, line.last().copied()));
        }
        assert_eq!(read, depths.map(|d| (d, Some(1))));
    }

    /// The line ends, with what was read so far, where a parent cannot be read
    /// (the process has ended, or the system hides it), at a process with no
    /// parent here, and at a pid it has passed (one that was reused meanwhile).
    #[test]
    fn the_walk_up_ends_where_there_is_no_more_to_read() {
        let above = |line: &[(u32, u32)]| {
            line_above(30, &|p| {
                line.iter().find(|(q, _)| *q == p).map(|(_, up)| *up)
            })
        };
        assert!(above(&[]).is_empty());
        assert_eq!(above(&[(30, 20)]), [20]);
        assert_eq!(above(&[(30, 20), (20, 0)]), [20]);
        assert_eq!(above(&[(30, 20), (20, 10), (10, 20)]), [20, 10]);
        assert!(above(&[(30, 30)]).is_empty());
    }

    /// The words that put a program beneath `n` shells. Each starts the next
    /// and waits for it, so the whole line ends when the program does.
    fn shells(n: u32) -> Vec<String> {
        const LINE: &str = r#"n=$1; shift; if [ "$n" -gt 1 ]; then sh -c "$0" "$0" $((n - 1)) "$@"; else "$@"; fi; exit $?"#;
        ["sh", "-c", LINE, LINE, &n.to_string()]
            .map(String::from)
            .into()
    }

    /// The words that put a program beneath one whose name is no text: Linux
    /// keeps 15 bytes of a program's name (`TASK_COMM_LEN`), and here the cut
    /// falls inside the `é`. `dir` takes the link to `sh` that has the name.
    fn a_cut_name(dir: &std::path::Path) -> Vec<String> {
        let sh = dir.join("fourteen-bytesé");
        std::os::unix::fs::symlink("/bin/sh", &sh).unwrap();
        [sh.to_str().unwrap(), "-c", r#""$@"; exit $?"#, "sh"]
            .map(String::from)
            .into()
    }

    const FAR: &str = "DERM_PEER_FAR";

    /// For the test below, by [`FAR`]: in `derm run`'s place it starts the
    /// words given there, and they this helper once more with none, which says
    /// what the walk finds above it. Without the variable it does nothing.
    #[test]
    fn helper_a_derm_far_above_the_process_that_asks() {
        let Ok(words) = std::env::var(FAR) else {
            return;
        };
        if words.is_empty() {
            println!("FOUND {:?}", derm_run_ancestor(std::process::id()));
            return;
        }
        let words: Vec<&str> = words.split('\u{1f}').collect();
        let st = std::process::Command::new(words[0])
            .args(&words[1..])
            .arg(std::env::current_exe().unwrap())
            .args(FAR_HELPER)
            .env(FAR, "")
            .status()
            .unwrap();
        std::process::exit(st.code().unwrap_or(99));
    }

    const FAR_HELPER: [&str; 4] = [
        "peer::tests::helper_a_derm_far_above_the_process_that_asks",
        "--exact",
        "--nocapture",
        "--test-threads=1",
    ];

    /// A `derm run` is found however many programs are between, and whatever
    /// they are called. On either system (macOS: CI's `rust-macos` job).
    #[test]
    fn a_derm_is_found_above_any_line_of_programs() {
        let dir = std::env::temp_dir().join(format!("derm-peer-far-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let derm = dir.join("derm");
        // Copied by a child, so that no thread of this one that forks holds
        // the copy open for writing when it is started (ETXTBSY).
        let st = std::process::Command::new("cp")
            .arg(std::env::current_exe().unwrap())
            .arg(&derm)
            .status()
            .unwrap();
        assert!(st.success(), "cp: {st}");
        let mut said = Vec::new();
        for (what, words) in [
            ("300 shells", shells(300)),
            ("a name that is no text", a_cut_name(&dir)),
        ] {
            let child = std::process::Command::new(&derm)
                .args(FAR_HELPER)
                .env(FAR, words.join("\u{1f}"))
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let pid = child.id();
            let out = child.wait_with_output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            // libtest prints "test <name> ... " before the test's own output.
            let found = text.lines().find_map(|l| l.split_once("FOUND "));
            let found = found.unwrap_or_else(|| panic!("{what}: {out:?}")).1;
            said.push((what, found.replace(&pid.to_string(), "ABOVE")));
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            said,
            [
                ("300 shells", "Some(ABOVE)".to_string()),
                ("a name that is no text", "Some(ABOVE)".to_string()),
            ]
        );
    }

    /// Whatever a process is called, it has a parent and a start time.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_whose_name_is_no_text_has_a_parent_and_a_start_time() {
        let dir = std::env::temp_dir().join(format!("derm-peer-cut-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // It ends when its input does.
        let mut child = std::process::Command::new(&a_cut_name(&dir)[0])
            .args(["-c", "read line"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // `spawn` may return a moment before the kernel sets the name.
        let since = std::time::Instant::now();
        let name = loop {
            let name = std::fs::read(format!("/proc/{}/comm", child.id())).unwrap();
            if std::str::from_utf8(&name).is_err() || since.elapsed().as_secs() >= 10 {
                break name;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        };
        let read = (parent(child.id()), start_time(child.id()));
        drop(child.stdin.take());
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::str::from_utf8(&name).is_err(), "{name:?}");
        assert_eq!(read.0, Some(std::process::id()));
        assert!(read.1.is_some(), "no start time");
    }

    #[test]
    fn a_start_time_is_steady_while_a_process_runs_and_gone_once_it_was_reaped() {
        let mut child = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let first = start_time(child.id());
        assert!(first.is_some());
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(start_time(child.id()), first);
        let mine = start_time(std::process::id()).unwrap();
        assert!(first.unwrap() >= mine, "a child starts after its parent");
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(start_time(child.id()), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_pidfd_answers_while_its_process_lives_and_not_once_it_was_reaped() {
        let (a, _b) = UnixStream::pair().unwrap();
        // A socket pair's peer is this process; on a kernel before 6.5
        // there is no SO_PEERPIDFD and the check falls back to the pid.
        if let Some(fd) = pidfd_of(&a) {
            assert!(pidfd_alive(&fd));
        }
        let mut child = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let pid = child.id() as libc::pid_t;
        // SAFETY: pidfd_open takes a pid and flags and returns a new fd.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        assert!(raw >= 0, "pidfd_open");
        use std::os::fd::FromRawFd;
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw as i32) };
        assert!(pidfd_alive(&fd), "a live child answers signal 0");
        assert!(start_time(child.id()).is_some());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!pidfd_alive(&fd), "a reaped child gives ESRCH");
    }

    /// LOG-1: a live process of another user is alive. Signal 0 to it gives
    /// EPERM, which read as "gone" put every hook of an account chat on the
    /// bridge's share for peers it cannot place. As a user who may not
    /// signal pid 1 (as root, on a thread that gives its rights up).
    #[cfg(target_os = "linux")]
    #[test]
    fn log_1_a_live_process_of_another_user_is_alive() {
        use std::os::fd::FromRawFd;
        std::thread::spawn(|| {
            if me() == 0 {
                // SAFETY: three integers; the raw call changes this thread only.
                let r = unsafe { libc::syscall(libc::SYS_setresuid, 4321, 4321, 4321) };
                assert_eq!(r, 0);
            }
            // SAFETY: a pid and no flags; a new descriptor on success.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, 1, 0) };
            assert!(fd >= 0);
            // SAFETY: the descriptor just opened, owned here alone.
            let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) };
            assert!(pidfd_alive(&fd));
        })
        .join()
        .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_start_time_is_field_twenty_two() {
        let stat =
            "4242 (a b) c)) S 77 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1 2";
        assert_eq!(os::parse_start_time(stat), Some(987_654));
        assert_eq!(os::parse_start_time("garbage"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stat_with_spaces_and_parens_in_the_name_parses() {
        assert_eq!(
            os::parse_ppid("4242 (a) b (c)) S 77 4242 4242 0 -1"),
            Some(77)
        );
        assert_eq!(os::parse_ppid("garbage"), None);
    }

    #[cfg(target_os = "linux")]
    fn which(name: &str) -> PathBuf {
        for dir in ["/bin", "/usr/bin"] {
            let p = PathBuf::from(dir).join(name);
            if p.exists() {
                return p;
            }
        }
        panic!("no {name}");
    }

    #[cfg(target_os = "linux")]
    fn children(pid: u32) -> Vec<u32> {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir("/proc") {
            for e in rd.flatten() {
                if let Ok(p) = e.file_name().to_string_lossy().parse::<u32>() {
                    if parent(p) == Some(pid) {
                        out.push(p);
                    }
                }
            }
        }
        out
    }
}
