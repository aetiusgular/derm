//! A registration adopts the root's live descendants (P4A-R1-T, option g).
//!
//! The tracker follows a chat through the `fork` events it **ingests**, and
//! eslogger delivers those tens to hundreds of milliseconds late (job
//! 145921537418, macOS 26.7.2). sudo forks its pty monitor and the command
//! 14-30 ms after its own exec, so when a registration is applied after the
//! collector ingested those forks, the chat's tree is lost. Here, under the
//! same hold of the tracker as the root's insertion, the kernel's live
//! process table is read for the root's descendants (breadth first, at most
//! [`MAX_DEPTH`] levels and [`MAX_PIDS`] pids, at most [`MAX_LIST_CALLS`]
//! listings), and each is tracked for the root's chat.
//!
//! What it does not do (review P5CR-1): an event ingested before the
//! registration was applied was dropped then and stays dropped, the root's
//! included; a child that forked and exited before the walk is missed.
//!
//! Limits on what a registration reaches: the walk runs only when the
//! root's real uid is the registering peer's uid (review P5CR-4), never
//! moves a pid another chat tracks (P5CR-6), and skips zombies (P5CR-2).
//! The kernel calls sit behind [`ChildLister`], so the logic is tested on
//! any host; [`kernel`] is the macOS one.
//!
//! Prior art: psutil 7.1.3 `Process.children(recursive=True)` builds the
//! same walk on macOS from a pid to ppid map of the live table
//! (`psutil/__init__.py:950-1022, 245-260`). It skips a pid it can no
//! longer read and guards pid reuse by create time (`:1014-1019`); on macOS
//! a zombie still answers its reads (`_psosx.py:388-392, 426-428,
//! 489-492`, sysctl kinfo), so its real guard is the create-time check, not
//! a zombie skip (inference, not run). Skipping zombies here is stricter
//! than psutil.

use std::collections::{HashSet, VecDeque};

use crate::tree::{Adopt, ProcessKind, TrackError, Tracker};

/// Levels below the root the walk descends.
pub const MAX_DEPTH: usize = 8;
/// Descendants a walk examines (adopted or skipped), and the pids one
/// listing holds.
pub const MAX_PIDS: usize = 256;
/// Listings per registration (a pid at [`MAX_DEPTH`] is listed only to see
/// whether it has children): each one scans the kernel's whole process
/// list (xnu `bsd/kern/proc_info.c:407-473`), so they are budgeted.
pub const MAX_LIST_CALLS: usize = MAX_PIDS;

/// What `proc_pidinfo(PROC_PIDTBSDINFO)` says about a pid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcStatus {
    /// `pbi_ruid`.
    pub ruid: u32,
    /// `pbi_status == SZOMB`.
    pub zombie: bool,
}

/// The two kernel reads the walk needs.
pub trait ChildLister: Send + Sync + std::fmt::Debug {
    /// `proc_listchildpids(pid, buf, ...)`: fills `buf` with `pid`'s
    /// children and returns how many, as the C wrapper does (≤ 0: none or
    /// an error; `buf.len()`: maybe more).
    fn list_children(&self, pid: u32, buf: &mut [u32]) -> i32;
    /// `None` when the read fails (gone, or not allowed).
    fn status(&self, pid: u32) -> Option<ProcStatus>;
}

/// Lists nothing: the walk adopts nothing (hosts other than macOS).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoChildren;

impl ChildLister for NoChildren {
    fn list_children(&self, _pid: u32, _buf: &mut [u32]) -> i32 {
        0
    }
    fn status(&self, _pid: u32) -> Option<ProcStatus> {
        None
    }
}

/// The lister the daemon uses on this host.
pub fn system_lister() -> Box<dyn ChildLister> {
    #[cfg(target_os = "macos")]
    {
        Box::new(kernel::Kernel)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Box::new(NoChildren)
    }
}

/// What one registration's walk did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Walk {
    /// The root's real uid was the peer's and the walk ran.
    pub walked: bool,
    /// Descendants newly tracked for the chat, in walk order.
    pub adopted: Vec<u32>,
    /// Descendants skipped as gone or zombies (not walked below).
    pub skipped: usize,
    /// Descendants another chat tracks (left there, not walked below).
    pub other_chat: usize,
    /// A listing filled its buffer: there may have been more children.
    pub truncated: bool,
    /// The pid or listing bound stopped the walk, or a pid at the depth
    /// bound had children that were not walked.
    pub bounded: bool,
    /// Kernel calls made.
    pub list_calls: usize,
    pub status_calls: usize,
}

impl Walk {
    /// The walk may have missed live descendants.
    pub fn cut(&self) -> bool {
        self.truncated || self.bounded
    }
}

/// Registers `pid` as `chat_id`'s root, then, when `peer_uid` is the root's
/// real uid, tracks its live descendants for the same chat. Call it with
/// the tracker held, so no event is ingested between the root's insertion
/// and its children's (review P5CR-5).
pub fn register_walking(
    tracker: &mut Tracker,
    lister: &dyn ChildLister,
    pid: u32,
    chat_id: &str,
    kind: ProcessKind,
    at: i64,
    peer_uid: Option<u32>,
) -> Result<Walk, TrackError> {
    tracker.register(pid, chat_id, kind, at)?;
    let mut walk = Walk::default();
    // A root peer never starts a walk (review L1): derm-daemon runs as the
    // person, so a peer uid of 0 is not the shipped shape; the root alone.
    let Some(peer_uid) = peer_uid.filter(|&u| u != 0) else {
        return Ok(walk);
    };
    if pid <= 1 {
        return Ok(walk);
    }
    walk.status_calls += 1;
    match lister.status(pid) {
        Some(s) if !s.zombie && s.ruid == peer_uid => {}
        _ => return Ok(walk),
    }
    walk.walked = true;
    let mut seen: HashSet<u32> = HashSet::from([pid]);
    let mut queue: VecDeque<(u32, usize)> = VecDeque::from([(pid, 0)]);
    let mut buf = vec![0u32; MAX_PIDS];
    let mut examined = 0usize;
    'walk: while let Some((parent, depth)) = queue.pop_front() {
        if walk.list_calls >= MAX_LIST_CALLS {
            walk.bounded = true;
            break;
        }
        walk.list_calls += 1;
        let n = lister.list_children(parent, &mut buf);
        // The wrapper answers 0 on error (xnu `libproc.c:46-58, 88-97`); ≤ 0 is
        // read as none, which fails toward fewer records (review P5CR-3).
        let Ok(n) = usize::try_from(n) else {
            continue;
        };
        let n = n.min(buf.len());
        if depth >= MAX_DEPTH {
            // The last level: listed only to learn whether the depth bound
            // left anything out (review I2).
            if buf[..n].iter().any(|&c| c > 1 && !seen.contains(&c)) {
                walk.bounded = true;
            }
            continue;
        }
        if n == buf.len() {
            walk.truncated = true;
        }
        for &child in &buf[..n] {
            if child <= 1 || !seen.insert(child) {
                continue;
            }
            if examined >= MAX_PIDS {
                walk.bounded = true;
                break 'walk;
            }
            examined += 1;
            walk.status_calls += 1;
            // The kernel lists zombies too (`proc_info.c:470-473`); one
            // adopted after its exit was ingested would stay tracked and
            // pass the chat to whatever reuses its pid (review P5CR-2).
            match lister.status(child) {
                Some(s) if !s.zombie => {}
                _ => {
                    walk.skipped += 1;
                    continue;
                }
            }
            match tracker.adopt(child, chat_id) {
                Adopt::New => {
                    walk.adopted.push(child);
                    queue.push_back((child, depth + 1));
                }
                Adopt::Same => queue.push_back((child, depth + 1)),
                Adopt::OtherChat => walk.other_chat += 1,
            }
        }
    }
    Ok(walk)
}

#[cfg(target_os = "macos")]
pub mod kernel {
    //! The macOS lister: `libproc` through the `libc` crate (0.2.189
    //! declares both calls, `src/unix/bsd/apple/mod.rs:4991-4998`).

    use super::{ChildLister, ProcStatus};
    use std::ffi::{c_int, c_void};
    use std::mem;

    /// `proc_listchildpids` and `proc_pidinfo(PROC_PIDTBSDINFO)`.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Kernel;

    impl ChildLister for Kernel {
        fn list_children(&self, pid: u32, buf: &mut [u32]) -> i32 {
            let (Ok(ppid), Ok(bytes)) = (
                libc::pid_t::try_from(pid),
                c_int::try_from(mem::size_of_val(buf)),
            ) else {
                return 0;
            };
            // SAFETY: the kernel writes at most `bytes` bytes of pids into
            // `buf` (xnu `proc_info.c:388-394, 478`); u32 and pid_t share a
            // size, and pids are positive.
            unsafe { libc::proc_listchildpids(ppid, buf.as_mut_ptr().cast::<c_void>(), bytes) }
        }

        fn status(&self, pid: u32) -> Option<ProcStatus> {
            let pid = c_int::try_from(pid).ok()?;
            // SAFETY: proc_bsdinfo is plain data; all zeros is valid.
            let mut info: libc::proc_bsdinfo = unsafe { mem::zeroed() };
            let size = c_int::try_from(mem::size_of::<libc::proc_bsdinfo>()).ok()?;
            // SAFETY: the kernel writes at most `size` bytes into `info`.
            // `arg` 0: a zombie is not looked up on purpose
            // (`proc_info.c:2198-2216`); either way it is skipped.
            let got = unsafe {
                libc::proc_pidinfo(
                    pid,
                    libc::PROC_PIDTBSDINFO,
                    0,
                    (&mut info as *mut libc::proc_bsdinfo).cast::<c_void>(),
                    size,
                )
            };
            (got == size).then_some(ProcStatus {
                ruid: info.pbi_ruid,
                zombie: info.pbi_status == libc::SZOMB,
            })
        }
    }

    /// The registering peer's effective uid, as the kernel copied it at
    /// `connect` (`getpeereid`, Libc `gen/FreeBSD/getpeereid.c:38-56`;
    /// xnu `uipc_usrreq.c:1428-1436`, `kern_prot.c:1737-1746`).
    pub fn peer_uid(fd: c_int) -> Option<u32> {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        // SAFETY: both out-pointers are valid for the call.
        let r = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
        (r == 0).then_some(uid)
    }
}

/// The registering peer's effective uid; `None` off macOS (no walk).
pub fn peer_uid(stream: &std::os::unix::net::UnixStream) -> Option<u32> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        kernel::peer_uid(stream.as_raw_fd())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = stream;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{RawEvent, RawKind};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const PERSON: u32 = 501;

    /// A process table: children by parent, real uid, zombies; `answer`
    /// overrides what a listing returns. Counts its calls.
    #[derive(Debug, Default)]
    struct Table {
        children: HashMap<u32, Vec<u32>>,
        ruid: HashMap<u32, u32>,
        zombies: HashSet<u32>,
        answer: Option<i32>,
        lists: AtomicUsize,
        statuses: AtomicUsize,
    }

    impl Table {
        fn with(edges: &[(u32, &[u32])]) -> Table {
            let mut t = Table::default();
            for (parent, kids) in edges {
                t.children.insert(*parent, kids.to_vec());
            }
            t
        }
    }

    impl ChildLister for Table {
        fn list_children(&self, pid: u32, buf: &mut [u32]) -> i32 {
            self.lists.fetch_add(1, Ordering::Relaxed);
            let kids = self.children.get(&pid).map_or(&[][..], Vec::as_slice);
            let n = kids.len().min(buf.len());
            buf[..n].copy_from_slice(&kids[..n]);
            self.answer.unwrap_or(n as i32)
        }
        fn status(&self, pid: u32) -> Option<ProcStatus> {
            self.statuses.fetch_add(1, Ordering::Relaxed);
            Some(ProcStatus {
                ruid: self.ruid.get(&pid).copied().unwrap_or(PERSON),
                zombie: self.zombies.contains(&pid),
            })
        }
    }

    fn walk(t: &mut Tracker, table: &Table, root: u32, chat: &str, peer: Option<u32>) -> Walk {
        register_walking(t, table, root, chat, ProcessKind::Harness, 0, peer).unwrap()
    }

    fn ev(kind: RawKind, pid: u32) -> RawEvent {
        RawEvent {
            kind: Some(kind),
            pid,
            ..RawEvent::default()
        }
    }

    fn fork(pid: u32, child: u32) -> RawEvent {
        RawEvent {
            child_pid: Some(child),
            ..ev(RawKind::Fork, pid)
        }
    }

    fn chat_of(t: &mut Tracker, pid: u32) -> Option<String> {
        t.observe(&ev(RawKind::Unlink, pid)).map(|a| a.chat_id)
    }

    #[test]
    fn p5d_r3_a_zombie_child_is_not_adopted_nor_walked_below_and_its_reused_pid_is_not_the_chats() {
        let mut table = Table::with(&[(100, &[101, 102]), (101, &[103])]);
        table.zombies.insert(101);
        let mut t = Tracker::new();
        let w = walk(&mut t, &table, 100, "c1", Some(PERSON));
        assert_eq!(w.adopted, vec![102]);
        assert_eq!(w.skipped, 1);
        // 103 hangs below the zombie: not walked.
        assert_eq!(chat_of(&mut t, 103), None);
        // A later process that reuses 101, forked by an untracked parent,
        // is not the chat's.
        assert_eq!(t.observe(&fork(900, 101)), None);
        assert_eq!(chat_of(&mut t, 101), None);
        assert_eq!(chat_of(&mut t, 102), Some("c1".into()));
    }

    #[test]
    fn p5d_r3_a_child_whose_status_cannot_be_read_is_skipped() {
        #[derive(Debug)]
        struct Gone;
        impl ChildLister for Gone {
            fn list_children(&self, pid: u32, buf: &mut [u32]) -> i32 {
                if pid == 100 {
                    buf[0] = 101;
                    1
                } else {
                    0
                }
            }
            fn status(&self, pid: u32) -> Option<ProcStatus> {
                (pid == 100).then_some(ProcStatus {
                    ruid: PERSON,
                    zombie: false,
                })
            }
        }
        let mut t = Tracker::new();
        let w = register_walking(
            &mut t,
            &Gone,
            100,
            "c1",
            ProcessKind::Harness,
            0,
            Some(PERSON),
        )
        .unwrap();
        assert!(w.walked);
        assert_eq!((w.adopted.len(), w.skipped), (0, 1));
        assert_eq!(chat_of(&mut t, 101), None);
    }

    #[test]
    fn p5d_r4_only_a_root_whose_real_uid_is_the_peers_is_walked() {
        let mut table = Table::with(&[(100, &[101])]);
        table.ruid.insert(100, 0);
        let mut t = Tracker::new();
        // Another user's process (here root's), registered by the person:
        // the root alone, as before (g).
        let w = walk(&mut t, &table, 100, "c1", Some(PERSON));
        assert!(!w.walked);
        assert_eq!(w.list_calls, 0);
        assert_eq!(chat_of(&mut t, 101), None);
        assert_eq!(chat_of(&mut t, 100), Some("c1".into()));
        // No peer uid known: no walk either.
        table.ruid.insert(100, PERSON);
        let w = walk(&mut t, &table, 100, "c1", None);
        assert!(!w.walked);
        assert_eq!(chat_of(&mut t, 101), None);
        // The person's own process is walked (the control).
        let w = walk(&mut t, &table, 100, "c1", Some(PERSON));
        assert!(w.walked);
        assert_eq!(w.adopted, vec![101]);
        assert_eq!(chat_of(&mut t, 101), Some("c1".into()));
        // A zombie root is not walked; pid 1 never is.
        let mut zombie_root = Table::with(&[(300, &[301])]);
        zombie_root.zombies.insert(300);
        assert!(!walk(&mut t, &zombie_root, 300, "c1", Some(PERSON)).walked);
        let init = Table::with(&[(1, &[400])]);
        assert!(!walk(&mut t, &init, 1, "c1", Some(PERSON)).walked);
        assert_eq!(init.statuses.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn p5f_r4_a_root_peer_registers_the_root_alone() {
        // Review L1: a peer whose uid is 0 never starts a walk, even of a
        // root whose real uid is also 0.
        let mut table = Table::with(&[(100, &[101])]);
        table.ruid.insert(100, 0);
        table.ruid.insert(101, 0);
        let mut t = Tracker::new();
        let w = walk(&mut t, &table, 100, "c1", Some(0));
        assert!(!w.walked);
        assert_eq!((w.list_calls, w.status_calls), (0, 0));
        assert_eq!(table.lists.load(Ordering::Relaxed), 0);
        assert_eq!(chat_of(&mut t, 101), None);
        assert_eq!(chat_of(&mut t, 100), Some("c1".into()));
    }

    #[test]
    fn p5f_i2_a_chain_that_ends_at_the_depth_bound_is_not_marked_bounded() {
        // Review I2: the last level the walk reaches has no children, so
        // nothing was missed and the walk is not counted as cut.
        let chain: Vec<(u32, Vec<u32>)> = (100..100 + MAX_DEPTH as u32)
            .map(|p| (p, vec![p + 1]))
            .collect();
        let edges: Vec<(u32, &[u32])> = chain.iter().map(|(p, k)| (*p, k.as_slice())).collect();
        let table = Table::with(&edges);
        let mut t = Tracker::new();
        let w = walk(&mut t, &table, 100, "c1", Some(PERSON));
        assert_eq!(
            w.adopted,
            (101..=100 + MAX_DEPTH as u32).collect::<Vec<_>>()
        );
        assert!(!w.bounded);
        assert!(!w.cut());
    }

    #[test]
    fn p5d_r5_a_deep_chain_stops_at_the_depth_bound() {
        let chain: Vec<(u32, Vec<u32>)> = (100..130).map(|p| (p, vec![p + 1])).collect();
        let edges: Vec<(u32, &[u32])> = chain.iter().map(|(p, k)| (*p, k.as_slice())).collect();
        let table = Table::with(&edges);
        let mut t = Tracker::new();
        let w = walk(&mut t, &table, 100, "c1", Some(PERSON));
        assert_eq!(
            w.adopted,
            (101..=100 + MAX_DEPTH as u32).collect::<Vec<_>>()
        );
        assert!(w.bounded);
        assert_eq!(chat_of(&mut t, 100 + MAX_DEPTH as u32 + 1), None);
    }

    #[test]
    fn p5d_r5_a_wide_fan_stops_at_the_pid_bound_and_the_listing_is_marked_truncated() {
        let fan: Vec<u32> = (1000..1400).collect();
        let table = Table::with(&[(100, &fan)]);
        let mut t = Tracker::new();
        let w = walk(&mut t, &table, 100, "c1", Some(PERSON));
        assert_eq!(w.adopted.len(), MAX_PIDS);
        assert!(w.truncated);
        assert!(w.cut());
        assert_eq!(chat_of(&mut t, 1000 + MAX_PIDS as u32), None);
        // One level down, a second fan: the examined count is bounded too.
        let fan2: Vec<u32> = (2000..2400).collect();
        let table = Table::with(&[(100, &[101]), (101, &fan2)]);
        let mut t = Tracker::new();
        let w = walk(&mut t, &table, 100, "c1", Some(PERSON));
        assert_eq!(w.adopted.len(), MAX_PIDS);
        assert!(w.bounded);
    }

    #[test]
    fn p5d_r5_the_kernel_calls_are_budgeted() {
        // 256 children with no children of their own: 257 listings would
        // be needed; the budget allows MAX_LIST_CALLS.
        let fan: Vec<u32> = (1000..1000 + MAX_PIDS as u32).collect();
        let table = Table::with(&[(100, &fan)]);
        let mut t = Tracker::new();
        let w = walk(&mut t, &table, 100, "c1", Some(PERSON));
        assert_eq!(w.adopted.len(), MAX_PIDS);
        let lists = table.lists.load(Ordering::Relaxed);
        let statuses = table.statuses.load(Ordering::Relaxed);
        assert_eq!(lists, MAX_LIST_CALLS);
        assert!(statuses <= MAX_PIDS + 1, "{statuses}");
        assert_eq!((w.list_calls, w.status_calls), (lists, statuses));
        assert!(w.bounded);
    }

    #[test]
    fn p5d_r5_a_listing_of_zero_or_less_adopts_nothing() {
        for answer in [-1, 0] {
            let mut table = Table::with(&[(100, &[101, 102])]);
            table.answer = Some(answer);
            let mut t = Tracker::new();
            let w = walk(&mut t, &table, 100, "c1", Some(PERSON));
            assert!(w.walked);
            assert!(w.adopted.is_empty(), "{answer}");
            assert_eq!(chat_of(&mut t, 101), None);
        }
    }

    #[test]
    fn p5d_r6_a_pid_another_chat_tracks_is_never_moved() {
        let mut t = Tracker::new();
        t.register(100, "a", ProcessKind::Harness, 0).unwrap();
        t.observe(&fork(100, 101));
        // Chat b's root lists 101 (and its child 102) and its own 201.
        let table = Table::with(&[(200, &[101, 201]), (101, &[102])]);
        let w = walk(&mut t, &table, 200, "b", Some(PERSON));
        assert_eq!(w.other_chat, 1);
        assert_eq!(w.adopted, vec![201]);
        assert_eq!(chat_of(&mut t, 101), Some("a".into()));
        // Not walked below another chat's pid.
        assert_eq!(chat_of(&mut t, 102), None);
    }

    #[test]
    fn p5d_r7_registering_again_after_a_collector_restart_readopts_the_live_children() {
        let table = Table::with(&[(100, &[101]), (101, &[102])]);
        let mut before = Tracker::new();
        walk(&mut before, &table, 100, "c1", Some(PERSON));
        // The collector restarts with an empty tracker; derm-daemon's
        // registry replays the registration (`registry.rs:262-279`).
        let mut t = Tracker::new();
        let w = walk(&mut t, &table, 100, "c1", Some(PERSON));
        assert_eq!(w.adopted, vec![101, 102]);
        assert_eq!(chat_of(&mut t, 102), Some("c1".into()));
        // The same chat registered again on a tracker that already follows
        // 101 (by its fork): 101 is left as it is, and walked below.
        let mut t = Tracker::new();
        t.register(100, "c1", ProcessKind::Harness, 0).unwrap();
        t.observe(&fork(100, 101));
        let w = walk(&mut t, &table, 100, "c1", Some(PERSON));
        assert_eq!(w.adopted, vec![102]);
        assert_eq!(chat_of(&mut t, 101), Some("c1".into()));
    }

    /// The real `proc_listchildpids` and `proc_pidinfo` on macOS (CI's
    /// `rust-macos` job; no root needed: `proc_info.c:375` lists with
    /// `NO_CHECK_SAME_USER`, and the children are this user's own).
    #[cfg(target_os = "macos")]
    #[test]
    fn p5d_macos_the_real_lister_finds_a_child_and_a_grandchild_and_skips_a_zombie() {
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        let me = std::process::id();
        // SAFETY: getuid has no failure mode.
        let uid = unsafe { libc::getuid() };
        let k = kernel::Kernel;
        let listed = |pid: u32| {
            let mut buf = vec![0u32; 4096];
            let n = usize::try_from(k.list_children(pid, &mut buf)).unwrap_or(0);
            buf[..n.min(buf.len())].to_vec()
        };

        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let mut shell = Command::new("/bin/sh")
            .args(["-c", "/bin/sleep 30 & wait"])
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let (child_pid, shell_pid) = (child.id(), shell.id());
        let deadline = Instant::now() + Duration::from_secs(10);
        let grandchild = loop {
            if let Some(g) = listed(shell_pid).first().copied() {
                break g;
            }
            assert!(Instant::now() < deadline, "sh never forked its sleep");
            std::thread::sleep(Duration::from_millis(20));
        };
        let mine = listed(me);
        assert!(mine.contains(&child_pid), "{mine:?} lacks {child_pid}");
        assert!(mine.contains(&shell_pid), "{mine:?} lacks {shell_pid}");
        assert_eq!(
            k.status(child_pid),
            Some(ProcStatus {
                ruid: uid,
                zombie: false
            })
        );

        // An exited child not yet reaped: the kernel still lists it (review
        // P5CR-2), and the walk does not adopt it.
        let mut exited = Command::new("/usr/bin/true")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let exited_pid = exited.id();
        // Wait until it is a zombie, and leave it unreaped: xnu's waitid
        // returns for WEXITED only once `p_stat == SZOMB`, and with WNOWAIT
        // does not reap it (`bsd/kern/kern_exit.c:3373-3410` at
        // xnu-12377.121.6). So what is listed below is a true zombie
        // (review P5CR-2), not a process still on its way out.
        // SAFETY: siginfo_t is plain data; all zeros is valid.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        loop {
            // SAFETY: `info` is valid for the call; WNOWAIT leaves the
            // child unreaped, so `exited.wait()` below still reaps it.
            let r = unsafe {
                libc::waitid(
                    libc::P_PID,
                    exited_pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT,
                )
            };
            if r == 0 {
                break;
            }
            let e = std::io::Error::last_os_error();
            assert_eq!(e.kind(), std::io::ErrorKind::Interrupted, "waitid: {e}");
        }
        assert_eq!(info.si_pid, exited_pid as libc::pid_t);
        assert!(listed(me).contains(&exited_pid), "the zombie is listed");
        assert!(k.status(exited_pid).is_none_or(|s| s.zombie));

        let mut t = Tracker::new();
        let w = register_walking(&mut t, &k, me, "c1", ProcessKind::Harness, 0, Some(uid)).unwrap();
        assert!(w.walked);
        for pid in [child_pid, shell_pid, grandchild] {
            assert!(w.adopted.contains(&pid), "{pid} not in {:?}", w.adopted);
        }
        assert!(!w.adopted.contains(&exited_pid));
        assert!(w.skipped >= 1);

        // Reaped, it is no longer listed.
        exited.wait().unwrap();
        assert!(!listed(me).contains(&exited_pid));

        for c in [&mut child, &mut shell] {
            let _ = c.kill();
            let _ = c.wait();
        }
        // SAFETY: the grandchild is ours (same user); a failed kill is fine.
        unsafe { libc::kill(grandchild as libc::pid_t, libc::SIGKILL) };
    }
}
