//! The daemon's moving parts: the eslogger pipeline, the two socket
//! servers, eslogger supervision and log maintenance. Everything here is
//! plain code that builds and is tested on any Unix; the macOS-only caller
//! check is passed in as a closure (see `main.rs`).

use crate::seq::SeqWatch;
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::agents;
use crate::event::{self, ActivityEvent, RawKind};
use crate::filter;
use crate::lines::{self, Line};
use crate::log::{self, LogWriter};
use crate::look;
use crate::protocol::{self, EsloggerState, ReadRequest, RegisterRequest, Status};
use crate::recent::Answer;
use crate::retention;
use crate::timefmt;
use crate::tree::{Attribution, TrackError, Tracker};
use crate::walk::{self, ChildLister, Walk};

/// The fixed eslogger binary.
pub const ESLOGGER: &str = "/usr/bin/eslogger";
/// Default socket folder.
pub const SOCKET_DIR: &str = "/var/run/derm-activity";
/// Default log folder.
pub const LOG_DIR: &str = "/Library/Application Support/derm/activity";
/// An eslogger line longer than this is skipped.
pub const MAX_ESLOGGER_LINE: usize = 1 << 20;
/// Lines queued between the eslogger reader and the processor.
pub const CHANNEL_CAP: usize = 4096;
/// Concurrent socket connections, both sockets together.
pub const MAX_CONNECTIONS: usize = 8;
/// Socket read and write timeout.
pub const SOCKET_TIMEOUT: Duration = Duration::from_secs(5);
/// At most this many characters of eslogger's last stderr line.
pub const MAX_STDERR_CHARS: usize = 300;

/// How often retention runs.
pub const MAINTENANCE_EVERY: Duration = Duration::from_secs(3600);
/// C1's identity is checked at most this often (P4A-R1, option e), and
/// C1 read again when it changed.
pub const REGISTRY_CHECK_EVERY: Duration = Duration::from_secs(1);

/// Locks a mutex, recovering from poisoning instead of panicking.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One eslogger line through the tracker and the filter: the event to log,
/// or `None`. The tracker sees every parsed event, kept or not, so forks
/// and exits keep it current.
pub fn process_line(tracker: &mut Tracker, line: &str) -> Option<ActivityEvent> {
    process_line_with_agent_uids(tracker, line, &[])
}

/// `process_line` with the uids of root's agent accounts (contract C8,
/// lane B3): an event whose acting process's audit token has one of them as
/// its `euid` or `ruid` (or, for `exec`, whose new image runs as one) is
/// kept whether or not a tree registered it, with `uid` in its detail. An
/// event a tree attributes keeps its chat; one only the uid keeps has an
/// empty chat and `tier` `account`. With no agent uids this is
/// `process_line` exactly.
///
/// eslogger prints every open and close of the whole Mac, so a line that
/// names nothing followed is dropped before it is parsed.
pub fn process_line_with_agent_uids(
    tracker: &mut Tracker,
    line: &str,
    agent_uids: &[u32],
) -> Option<ActivityEvent> {
    if !look::may_be_kept(line, tracker, agent_uids) {
        return None;
    }
    process_parsed(tracker, line, agent_uids)
}

/// [`process_line_with_agent_uids`] without the first look: every line is
/// parsed.
pub(crate) fn process_parsed(
    tracker: &mut Tracker,
    line: &str,
    agent_uids: &[u32],
) -> Option<ActivityEvent> {
    let raw = event::parse_eslogger_line(line)?;
    let attribution = tracker.observe(&raw);
    let uid = filter::agent_uid(&raw, agent_uids);
    match (attribution, uid) {
        (Some(attribution), uid) => {
            let mut ev = filter::to_activity(&raw, &attribution)?;
            if let Some(uid) = uid {
                filter::put_uid(&mut ev, uid, false);
            }
            Some(ev)
        }
        (None, Some(uid)) => {
            let attribution = Attribution {
                chat_id: String::new(),
                grant: None,
                root: false,
            };
            let mut ev = filter::to_activity(&raw, &attribution)?;
            filter::put_uid(&mut ev, uid, true);
            Some(ev)
        }
        (None, None) => None,
    }
}

/// Applies one registration request to the tracker. A `register` also
/// adopts the root's live descendants through `lister` when the root's
/// real uid is `peer_uid`, the registering connection's (`walk.rs`); the
/// walk is returned. Call it with the tracker held for the whole call.
pub fn apply_register(
    tracker: &mut Tracker,
    req: &RegisterRequest,
    lister: &dyn ChildLister,
    peer_uid: Option<u32>,
) -> Result<Option<Walk>, &'static str> {
    let result = match req {
        RegisterRequest::Register {
            pid,
            chat_id,
            kind,
            at,
        } => walk::register_walking(tracker, lister, *pid, chat_id, *kind, *at, peer_uid).map(Some),
        RegisterRequest::Grant {
            chat_id,
            bundle_id,
            app_path,
            at,
        } => tracker
            .grant(chat_id, bundle_id, app_path.as_deref(), *at)
            .map(|()| None),
        RegisterRequest::GrantEnded {
            chat_id,
            bundle_id,
            at,
        } => {
            tracker.grant_ended(chat_id, bundle_id, *at);
            Ok(None)
        }
    };
    result.map_err(|TrackError::Full| "full")
}

/// The event names eslogger offers (`--list-events` output, one a line)
/// split into the protocol's events that are offered and those missing.
pub fn split_events(list_output: &str) -> (Vec<String>, Vec<String>) {
    let offered: BTreeSet<&str> = list_output.lines().map(str::trim).collect();
    let mut kept = Vec::new();
    let mut missing = Vec::new();
    for kind in RawKind::ALL {
        let name = kind.es_name().to_owned();
        if offered.contains(name.as_str()) {
            kept.push(name);
        } else {
            missing.push(name);
        }
    }
    (kept, missing)
}

/// The restart delay after `current`: doubling, at most 60 s.
pub fn next_backoff(current: Duration) -> Duration {
    current
        .checked_mul(2)
        .unwrap_or(Duration::from_secs(60))
        .min(Duration::from_secs(60))
}

/// Reads eslogger's output into the channel. A full channel or an
/// over-long line counts as a drop. Every line is first shown to `seq`,
/// which counts what the kernel dropped before eslogger printed it (MW5-23),
/// so the channel's own drops are not taken for the kernel's. Returns at end
/// of input.
pub fn pump<R: BufRead>(
    mut reader: R,
    tx: &SyncSender<String>,
    dropped: &AtomicU64,
    seq: &Mutex<SeqWatch>,
) {
    let mut buf = Vec::new();
    loop {
        match lines::read_capped(&mut reader, &mut buf, MAX_ESLOGGER_LINE) {
            Ok(Line::Eof) | Err(_) => return,
            Ok(Line::TooLong) => {
                lock(seq).unreadable();
                dropped.fetch_add(1, Ordering::Relaxed);
            }
            Ok(Line::Complete | Line::Cut) => {
                lock(seq).line(&buf);
                let Ok(text) = std::str::from_utf8(&buf) else {
                    dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                match tx.try_send(text.to_owned()) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        dropped.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(TrySendError::Disconnected(_)) => return,
                }
            }
        }
    }
}

/// eslogger's state, for `status`.
#[derive(Debug)]
struct EsInfo {
    state: EsloggerState,
    events: Vec<String>,
    missing: Vec<String>,
}

/// One stderr line made safe to show: control characters dropped, at most
/// 300 characters.
fn printable_line(line: &str) -> String {
    line.chars()
        .filter(|c| !c.is_control())
        .take(MAX_STDERR_CHARS)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Reads eslogger's stderr to its end, keeping the last non-empty line in
/// `slot`. Lines are read capped, so a flood cannot grow memory.
pub fn keep_last_line<R: BufRead>(mut reader: R, slot: &Mutex<Option<String>>) {
    let mut buf = Vec::new();
    loop {
        match lines::read_capped(&mut reader, &mut buf, 4096) {
            Ok(Line::Eof) | Err(_) => return,
            Ok(_) => {
                let line = printable_line(&String::from_utf8_lossy(&buf));
                if !line.is_empty() {
                    *lock(slot) = Some(line);
                }
            }
        }
    }
}

/// State shared by the daemon's threads.
#[derive(Debug)]
pub struct Shared {
    pub tracker: Mutex<Tracker>,
    pub writer: Mutex<LogWriter>,
    pub log_dir: PathBuf,
    pub dropped: AtomicU64,
    /// What the kernel dropped before eslogger printed it (MW5-23).
    pub seq: Mutex<SeqWatch>,
    connections: AtomicUsize,
    es: Mutex<EsInfo>,
    /// eslogger's last stderr line, shown while it is not running.
    es_error: Mutex<Option<String>>,
    /// The agent accounts' uids from C1 (contract C8), read by
    /// [`Shared::reload_agent_uids`]; empty until then and when refused.
    pub agent_uids: Mutex<Vec<u32>>,
    /// Why C1 was last refused, so the reason prints once per change.
    agent_uids_error: Mutex<Option<String>>,
    /// Where C1 is read from ([`agents::Registry::system`] in the daemon).
    registry: agents::Registry,
    /// C1's identity as last read, and when it was last checked. Held for
    /// a whole reload, so two reloads never interleave.
    registry_watch: Mutex<RegistryWatch>,
    /// Reads the live process table for a registration's walk.
    lister: Box<dyn ChildLister>,
    /// Registrations whose walk stopped at a bound or a full listing.
    pub walks_cut: AtomicU64,
}

/// What [`Shared::check_agent_registry`] compares against.
#[derive(Debug, Default)]
struct RegistryWatch {
    /// C1's identity taken just **before** the last read (`None` inside:
    /// missing); `None`: never read.
    seen: Option<Option<agents::RegistryId>>,
    /// When the identity was last checked.
    checked: Option<Instant>,
}

impl Shared {
    /// Opens the log (resuming its chain) with an empty tracker; C1 is
    /// the system's.
    pub fn open(log_dir: &Path) -> io::Result<Shared> {
        Shared::open_with_registry(log_dir, agents::Registry::system())
    }

    /// [`Shared::open`] with C1 read from `registry` (tests).
    pub fn open_with_registry(log_dir: &Path, registry: agents::Registry) -> io::Result<Shared> {
        Ok(Shared {
            tracker: Mutex::new(Tracker::new()),
            writer: Mutex::new(LogWriter::open(log_dir)?),
            log_dir: log_dir.to_path_buf(),
            dropped: AtomicU64::new(0),
            seq: Mutex::new(SeqWatch::new()),
            connections: AtomicUsize::new(0),
            es: Mutex::new(EsInfo {
                state: EsloggerState::Stopped,
                events: Vec::new(),
                missing: Vec::new(),
            }),
            es_error: Mutex::new(None),
            agent_uids: Mutex::new(Vec::new()),
            agent_uids_error: Mutex::new(None),
            registry,
            registry_watch: Mutex::new(RegistryWatch::default()),
            lister: walk::system_lister(),
            walks_cut: AtomicU64::new(0),
        })
    }

    /// The same collector reading the process table through `lister`
    /// (tests).
    pub fn with_lister(mut self, lister: Box<dyn ChildLister>) -> Shared {
        self.lister = lister;
        self
    }

    /// Reads C1's agent uids again (at start, each maintenance round,
    /// after each registration: a chat of a new account registers its
    /// harness first; and when [`Shared::check_agent_registry`] sees C1
    /// changed). A refused file keeps no uids and its reason is printed
    /// once per change.
    pub fn reload_agent_uids(&self) {
        let mut watch = lock(&self.registry_watch);
        let before = self.registry.identity();
        self.reload_as(&mut watch, before);
    }

    /// Checks C1's identity, at most once per [`REGISTRY_CHECK_EVERY`] of
    /// `now`, and reads C1 again (through every trust check) when it
    /// differs from the one last read: missing to present and back count.
    /// True when it read C1.
    pub fn check_agent_registry(&self, now: Instant) -> bool {
        let mut watch = lock(&self.registry_watch);
        if let Some(last) = watch.checked {
            // `checked_duration_since`: a clock behind the last check waits.
            match now.checked_duration_since(last) {
                Some(gap) if gap >= REGISTRY_CHECK_EVERY => {}
                _ => return false,
            }
        }
        watch.checked = Some(now);
        let before = self.registry.identity();
        if watch.seen == Some(before) {
            return false;
        }
        self.reload_as(&mut watch, before);
        true
    }

    /// The reload, with C1's identity as taken before the read: a swap
    /// after it (or a read refused as "changed while it was read") leaves
    /// the stored identity behind the file's, so the next check reads again.
    fn reload_as(&self, watch: &mut RegistryWatch, before: Option<agents::RegistryId>) {
        watch.seen = Some(before);
        let (uids, why) = self.registry.load();
        *lock(&self.agent_uids) = uids;
        let mut last = lock(&self.agent_uids_error);
        if why != *last {
            if let Some(why) = &why {
                eprintln!("activity-collector: agent accounts not read: {why}");
            }
            *last = why;
        }
    }

    fn set_es(&self, state: EsloggerState, kept: Option<(Vec<String>, Vec<String>)>) {
        let mut es = lock(&self.es);
        es.state = state;
        if let Some((events, missing)) = kept {
            es.events = events;
            es.missing = missing;
        }
    }

    /// The `status` answer.
    pub fn status(&self) -> Status {
        let (tracked, grants) = {
            let t = lock(&self.tracker);
            (t.tracked_count(), t.grant_count())
        };
        let es = lock(&self.es);
        // The last complaint matters only while eslogger is not running.
        let eslogger_error = match es.state {
            EsloggerState::Running => None,
            _ => lock(&self.es_error).clone(),
        };
        // One lock for both: a guard in the struct below would live to the
        // end of the statement and the second would wait on it.
        let (kernel_dropped, kernel_drops) = {
            let seq = lock(&self.seq);
            (seq.total, seq.gaps())
        };
        let log_bytes = log::list_logs(&self.log_dir)
            .map(|files| files.iter().fold(0u64, |a, f| a.saturating_add(f.bytes)))
            .unwrap_or(0);
        Status {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            eslogger: es.state,
            eslogger_error,
            events: es.events.clone(),
            missing_events: es.missing.clone(),
            tracked: tracked as u64,
            grants: grants as u64,
            dropped: self.dropped.load(Ordering::Relaxed),
            kernel_dropped,
            kernel_drops,
            log_bytes,
        }
    }

    /// Processes and logs one eslogger line; compresses a day that just
    /// rolled over. Returns the logged event.
    pub fn ingest(&self, line: &str) -> Option<ActivityEvent> {
        let uids = lock(&self.agent_uids).clone();
        let ev = process_line_with_agent_uids(&mut lock(&self.tracker), line, &uids)?;
        let (logged, finished) = {
            let mut w = lock(&self.writer);
            let logged = w.append(ev);
            (logged, w.take_finished())
        };
        for day in finished {
            let _ = retention::compress(&self.log_dir, day);
        }
        match logged {
            Ok(ev) => Some(ev),
            Err(_) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// Compresses finished plain days and applies retention. The day the
    /// writer is on is never compressed or deleted.
    pub fn maintain(&self, now_ms: i64) {
        self.reload_agent_uids();
        let current = lock(&self.writer).current_day();
        if let (Some(current), Ok(files)) = (current, log::list_logs(&self.log_dir)) {
            for f in files.iter().filter(|f| !f.compressed && f.day < current) {
                let _ = retention::compress(&self.log_dir, f.day);
            }
        }
        let _ = retention::apply(
            &self.log_dir,
            timefmt::day_of_ms(now_ms),
            current,
            retention::KEEP_DAYS,
            retention::CAP_BYTES,
        );
        let oldest = log::list_logs(&self.log_dir)
            .ok()
            .and_then(|files| files.first().map(|f| f.day));
        if let Some(oldest) = oldest {
            lock(&self.writer).deleted_before(oldest);
        }
    }
}

/// Which socket a connection came in on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketKind {
    Register,
    Read,
}

/// Handles one registration connection: up to 64 request lines.
/// `peer_uid` is the connection's peer's effective uid (`None`: unknown,
/// and no registration walks).
pub fn handle_register<R: BufRead, W: Write>(
    shared: &Shared,
    mut reader: R,
    mut writer: W,
    peer_uid: Option<u32>,
) {
    let mut buf = Vec::new();
    for _ in 0..protocol::MAX_REQUESTS_PER_CONNECTION {
        let req = match lines::read_capped(&mut reader, &mut buf, protocol::MAX_REQUEST_BYTES) {
            Ok(Line::Complete) => protocol::parse_register(&buf),
            Ok(Line::Eof) | Err(_) => return,
            Ok(Line::TooLong) => Err("too long"),
            Ok(Line::Cut) => Err("no newline"),
        };
        let (reply, close) = match req {
            Ok(req) => {
                // Bound first, so the tracker is released before C1 is
                // read again (ingest takes the tracker; review r1e L2).
                // The root and its live descendants go in under this one
                // hold (P4A-R1-T, review P5CR-5).
                let applied =
                    apply_register(&mut lock(&shared.tracker), &req, &*shared.lister, peer_uid);
                match applied {
                    Ok(walked) => {
                        if walked.is_some_and(|w| w.cut()) {
                            shared.walks_cut.fetch_add(1, Ordering::Relaxed);
                            eprintln!(
                                "activity-collector: a registration's walk of live descendants stopped at a bound"
                            );
                        }
                        shared.reload_agent_uids();
                        (protocol::reply_ok(), false)
                    }
                    Err(e) => (protocol::reply_error(e), false),
                }
            }
            Err(e) => (protocol::reply_error(e), true),
        };
        if writer.write_all(reply.as_bytes()).is_err() || close {
            return;
        }
    }
}

/// The events of an answer, then its closing line.
fn write_answer<W: Write>(
    writer: &mut W,
    events: impl Iterator<Item = impl AsRef<str>>,
    end: &str,
) -> io::Result<()> {
    let mut out = io::BufWriter::new(writer);
    for ev in events {
        out.write_all(ev.as_ref().as_bytes())?;
    }
    out.write_all(end.as_bytes())?;
    out.flush()
}

/// Handles one read connection: one request.
pub fn handle_read<R: BufRead, W: Write>(shared: &Shared, mut reader: R, mut writer: W) {
    let mut buf = Vec::new();
    let req = match lines::read_capped(&mut reader, &mut buf, protocol::MAX_REQUEST_BYTES) {
        Ok(Line::Complete) => protocol::parse_read(&buf),
        Ok(Line::Eof) | Err(_) => return,
        Ok(Line::TooLong) => Err("too long"),
        Ok(Line::Cut) => Err("no newline"),
    };
    let result = match req {
        Err(e) => writer.write_all(protocol::reply_error(e).as_bytes()),
        Ok(ReadRequest::Status) => {
            writer.write_all(protocol::reply_status(&shared.status()).as_bytes())
        }
        Ok(ReadRequest::Events {
            since,
            until,
            chat_id,
            limit,
            check,
            logged,
        }) => {
            // Taken together, before any file is read: an event logged during
            // that is asked for again.
            let (now, kept) = if check {
                (None, None)
            } else {
                let w = lock(&shared.writer);
                let now = w.recent().logged(until);
                let same = now.is_some() && now == logged;
                let kept = if same {
                    Some(Answer::nothing())
                } else {
                    w.recent().answer(since, until, &chat_id, limit)
                };
                (now, kept)
            };
            if let Some(kept) = kept {
                write_answer(
                    &mut writer,
                    kept.lines.iter().map(|l| &**l),
                    &protocol::reply_end_unchecked(kept.truncated, None, now.as_deref()),
                )
            } else {
                match log::read_events(&shared.log_dir, since, until, &chat_id, limit) {
                    Err(_) => writer.write_all(protocol::reply_error("log unreadable").as_bytes()),
                    Ok(res) => write_answer(
                        &mut writer,
                        res.events.iter().map(protocol::reply_event),
                        &if check {
                            protocol::reply_end(res.truncated, res.chain_ok)
                        } else {
                            protocol::reply_end_unchecked(
                                res.truncated,
                                Some(res.chain_ok),
                                now.as_deref(),
                            )
                        },
                    ),
                }
            }
        }
    };
    let _ = result.and_then(|()| writer.flush());
}

/// The caller check: true when the peer on this stream may talk.
pub type Allow = dyn Fn(&UnixStream) -> bool + Send + Sync;

struct ConnGuard<'a>(&'a AtomicUsize);

impl Drop for ConnGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Takes one connection slot; the caller releases it with a [`ConnGuard`].
fn try_acquire(counter: &AtomicUsize) -> bool {
    counter
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < MAX_CONNECTIONS).then_some(n + 1)
        })
        .is_ok()
}

/// Serves one connection: timeouts, the caller check, then the handler.
pub fn handle_connection(shared: &Shared, allow: &Allow, kind: SocketKind, stream: UnixStream) {
    if stream.set_read_timeout(Some(SOCKET_TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(SOCKET_TIMEOUT)).is_err()
    {
        return;
    }
    let mut writer = &stream;
    if !allow(&stream) {
        let _ = writer.write_all(protocol::reply_error("refused").as_bytes());
        return;
    }
    let reader = BufReader::new(&stream);
    match kind {
        SocketKind::Register => handle_register(shared, reader, writer, walk::peer_uid(&stream)),
        SocketKind::Read => handle_read(shared, reader, writer),
    }
}

/// Accepts connections forever, one thread each, at most 8 at a time.
pub fn serve(listener: UnixListener, shared: Arc<Shared>, allow: Arc<Allow>, kind: SocketKind) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            continue;
        };
        if !try_acquire(&shared.connections) {
            continue; // Dropping the stream closes it.
        }
        let shared2 = Arc::clone(&shared);
        let allow2 = Arc::clone(&allow);
        let spawned = thread::Builder::new()
            .name("collector-conn".into())
            .spawn(move || {
                let _guard = ConnGuard(&shared2.connections);
                handle_connection(&shared2, &*allow2, kind, stream);
            });
        if spawned.is_err() {
            shared.connections.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Creates a folder (or checks an existing one) that is a real directory,
/// not a symlink, and sets its mode.
pub fn ensure_plain_dir(dir: &Path, mode: u32) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            return Err(io::Error::other("not a plain directory"));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir_all(dir)?,
        Err(e) => return Err(e),
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(mode))
}

/// `sun_path` holds 104 bytes on macOS (xnu `bsd/sys/un.h`) and 108 on
/// Linux (unix(7)), the NUL included. The smaller one holds everywhere.
pub const MAX_SOCKET_PATH: usize = 104;

/// A socket path that fits `sun_path` on macOS, with its NUL.
pub fn check_socket_path(path: &Path) -> io::Result<()> {
    let len = path.as_os_str().len();
    if len >= MAX_SOCKET_PATH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "socket path is {len} bytes; it must be under {MAX_SOCKET_PATH} (sun_path on macOS): {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Binds a socket at `path` (mode 0666; every caller is checked),
/// replacing only a stale socket, never another kind of file, and never a
/// socket another process still listens on (case 40: a second collector,
/// a dev install beside the signed app or the terminal route left behind,
/// must not take the first one's clients while it keeps running).
pub fn bind_socket(path: &Path) -> io::Result<UnixListener> {
    check_socket_path(path)?;
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => {
            stale_socket(path)?;
            fs::remove_file(path)?;
        }
        Ok(_) => return Err(io::Error::other("socket path is taken")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

/// `Ok` when nothing listens on the socket at `path`: a connect is refused
/// (`ECONNREFUSED`, a socket file whose listener is gone) or finds nothing.
/// A connect that succeeds is a live collector, and any other answer cannot
/// be read as stale, so both keep the file (fail safe).
fn stale_socket(path: &Path) -> io::Result<()> {
    match UnixStream::connect(path) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!(
                "another collector answers on {}; stop it first (sudo launchctl bootout system/<its label>)",
                path.display()
            ),
        )),
        Err(e) if matches!(
            e.kind(),
            io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
        ) =>
        {
            Ok(())
        }
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!("cannot tell whether {} is in use: {e}", path.display()),
        )),
    }
}

/// Runs eslogger forever, restarting it with backoff when it exits.
pub fn supervise(shared: &Shared, program: &Path, tx: &SyncSender<String>) {
    let mut backoff = Duration::from_secs(1);
    loop {
        let listed = Command::new(program)
            .arg("--list-events")
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .output();
        let split = match listed {
            Ok(out) if out.status.success() => {
                Some(split_events(&String::from_utf8_lossy(&out.stdout)))
            }
            Ok(out) => {
                keep_last_line(&out.stderr[..], &shared.es_error);
                None
            }
            Err(_) => None,
        };
        let Some((kept, missing)) = split.filter(|(kept, _)| !kept.is_empty()) else {
            shared.set_es(EsloggerState::Missing, None);
            thread::sleep(backoff);
            backoff = next_backoff(backoff);
            continue;
        };
        let started = Instant::now();
        let child = Command::new(program)
            .args(&kept)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        match child {
            Ok(mut child) => {
                shared.set_es(EsloggerState::Running, Some((kept, missing)));
                // eslogger says why it stopped on stderr, such as "Caller
                // lacks TCC authorization for Full Disk Access" (Mac test 3.4).
                // Scoped threads join at the end of the scope.
                thread::scope(|scope| {
                    if let Some(err) = child.stderr.take() {
                        let slot = &shared.es_error;
                        scope.spawn(move || keep_last_line(BufReader::new(err), slot));
                    }
                    if let Some(stdout) = child.stdout.take() {
                        // A new eslogger numbers its messages from the start.
                        lock(&shared.seq).restart();
                        pump(BufReader::new(stdout), tx, &shared.dropped, &shared.seq);
                    }
                    let _ = child.kill();
                });
                let _ = child.wait();
                shared.set_es(EsloggerState::Stopped, None);
            }
            Err(_) => shared.set_es(EsloggerState::Missing, Some((kept, missing))),
        }
        if started.elapsed() > Duration::from_secs(60) {
            backoff = Duration::from_secs(1);
        }
        thread::sleep(backoff);
        backoff = next_backoff(backoff);
    }
}

/// Logs every line the channel delivers.
pub fn process_all(shared: &Shared, rx: Receiver<String>) {
    for line in rx {
        shared.ingest(&line);
    }
}

/// Where the daemon keeps things.
#[derive(Clone, Debug)]
pub struct Config {
    pub log_dir: PathBuf,
    pub socket_dir: PathBuf,
    pub eslogger: PathBuf,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            log_dir: PathBuf::from(LOG_DIR),
            socket_dir: PathBuf::from(SOCKET_DIR),
            eslogger: PathBuf::from(ESLOGGER),
        }
    }
}

/// Runs the daemon. Returns only on a setup error.
pub fn run(config: &Config, allow: Arc<Allow>) -> io::Result<()> {
    ensure_plain_dir(&config.socket_dir, 0o755)?;
    let shared = Arc::new(Shared::open(&config.log_dir)?);
    shared.maintain(timefmt::now_ms());
    let register = bind_socket(&config.socket_dir.join("register.sock"))?;
    let read = bind_socket(&config.socket_dir.join("read.sock"))?;

    let (tx, rx) = mpsc::sync_channel::<String>(CHANNEL_CAP);
    let s = Arc::clone(&shared);
    thread::Builder::new()
        .name("collector-process".into())
        .spawn(move || process_all(&s, rx))?;
    let s = Arc::clone(&shared);
    thread::Builder::new()
        .name("collector-maintain".into())
        .spawn(move || loop {
            thread::sleep(MAINTENANCE_EVERY);
            s.maintain(timefmt::now_ms());
        })?;
    // P4A-R1 (option e): C1 read again within a second of a change, off
    // the ingest path; the start read, maintenance and registrations still
    // read it too.
    let s = Arc::clone(&shared);
    thread::Builder::new()
        .name("collector-registry".into())
        .spawn(move || loop {
            thread::sleep(REGISTRY_CHECK_EVERY);
            s.check_agent_registry(Instant::now());
        })?;
    for (listener, kind) in [(register, SocketKind::Register), (read, SocketKind::Read)] {
        let s = Arc::clone(&shared);
        let a = Arc::clone(&allow);
        thread::Builder::new()
            .name("collector-listen".into())
            .spawn(move || serve(listener, s, a, kind))?;
    }
    supervise(&shared, &config.eslogger, &tx);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::tests::temp_dir;
    use std::io::{Cursor, Read};

    /// A short folder for sockets: `temp_dir()` on macOS is too long for
    /// `sun_path` (Mac test 0.6).
    fn socket_dir() -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = crate::test_tmp::dir().join(format!(
            "mc-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    /// Lane B3 (C8), on a record hand-written in this collector's fixture
    /// shape (not a capture: eslogger's token keys are NF until M1).
    #[test]
    fn handwritten_ingest_keeps_an_agent_uids_event_only_once_its_uid_is_held() {
        let dir = temp_dir("b3-ingest");
        let shared = Shared::open(&dir).unwrap();
        let line = r#"{"time":"2025-10-09T12:00:01.000000000Z","process":{"audit_token":{"pid":4100,"euid":601,"ruid":601},"ppid":1,"executable":{"path":"/bin/zsh"}},"event":{"exec":{"target":{"audit_token":{"pid":4100,"euid":601,"ruid":601},"executable":{"path":"/usr/bin/true"}},"args":["true"]}}}"#;
        assert!(shared.ingest(line).is_none());
        *lock(&shared.agent_uids) = vec![601];
        let ev = shared.ingest(line).expect("kept for uid 601");
        assert_eq!(ev.detail["uid"], 601);
        assert_eq!(ev.detail["tier"], "account");
        assert!(ev.id.starts_with("es-"), "{}", ev.id);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// An exec by a process of `uid` that no tree holds (pid 4100 + uid).
    fn uid_exec(uid: u32) -> String {
        let pid = 4100 + uid;
        format!(
            r#"{{"time":"2025-10-09T12:00:01.000000000Z","process":{{"audit_token":{{"pid":{pid},"euid":{uid},"ruid":{uid}}},"ppid":1,"executable":{{"path":"/bin/zsh"}}}},"event":{{"exec":{{"target":{{"audit_token":{{"pid":{pid},"euid":{uid},"ruid":{uid}}},"executable":{{"path":"/usr/bin/true"}}}},"args":["true"]}}}}}}"#
        )
    }

    /// C1 replaced the installer's way (`apply.rs` `write_registry`): a
    /// temp file in the same folder, then `rename` (a new inode).
    fn replace_registry(file: &Path, uids: &[u32], mode: u32) {
        let accounts: Vec<String> = uids
            .iter()
            .map(|u| format!(r#"{{"name":"derm-{u}","uid":{u}}}"#))
            .collect();
        let tmp = file.with_extension("derm-tmp");
        fs::write(
            &tmp,
            format!(
                r#"{{"version":1,"group":"derm-agents","accounts":[{}]}}"#,
                accounts.join(",")
            ),
        )
        .unwrap();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).unwrap();
        fs::rename(&tmp, file).unwrap();
    }

    /// A collector on a scratch C1 (uids 601, 602) that has done its start
    /// read, and the scratch root.
    fn collector_on_registry(name: &str) -> (Shared, PathBuf, PathBuf, PathBuf) {
        let (root, file) = agents::tests::tree(name);
        let owner = std::os::unix::fs::MetadataExt::uid(&fs::metadata(&root).unwrap());
        let logs = temp_dir(&format!("{name}-log"));
        let registry = agents::Registry {
            file: file.clone(),
            root: root.clone(),
            owner,
        };
        let shared = Shared::open_with_registry(&logs, registry).unwrap();
        shared.reload_agent_uids();
        (shared, root, file, logs)
    }

    /// P4A-R1 (option e), the red test of `auto_A2B_p4ar1.md`: a uid added
    /// to C1 by rename after the collector started is kept for an event
    /// that arrives after the next check, with no registration in between.
    #[test]
    fn r1e_a_uid_added_to_c1_by_rename_is_kept_after_the_next_check_with_no_registration() {
        let (shared, root, file, logs) = collector_on_registry("r1e-added");
        let t0 = Instant::now();
        assert!(shared.ingest(&uid_exec(601)).is_some());
        assert!(shared.ingest(&uid_exec(603)).is_none());
        replace_registry(&file, &[601, 602, 603], 0o644);
        // Not before a check.
        assert!(shared.ingest(&uid_exec(603)).is_none());
        assert!(shared.check_agent_registry(t0), "C1 changed: read again");
        let ev = shared.ingest(&uid_exec(603)).expect("kept for uid 603");
        assert_eq!(ev.detail["uid"], 603);
        assert_eq!(ev.detail["tier"], "account");
        // Unchanged: no read.
        assert!(!shared.check_agent_registry(t0 + REGISTRY_CHECK_EVERY));
        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&logs).unwrap();
    }

    /// At most one check a second: a change within the second waits for it.
    #[test]
    fn r1e_c1_is_checked_at_most_once_a_second() {
        let (shared, root, file, logs) = collector_on_registry("r1e-gate");
        let t0 = Instant::now();
        assert!(!shared.check_agent_registry(t0));
        replace_registry(&file, &[601, 604], 0o644);
        assert!(!shared.check_agent_registry(t0 + Duration::from_millis(999)));
        assert!(shared.ingest(&uid_exec(604)).is_none());
        assert!(shared.check_agent_registry(t0 + REGISTRY_CHECK_EVERY));
        assert!(shared.ingest(&uid_exec(604)).is_some());
        // A clock that went back never reads early either.
        replace_registry(&file, &[601, 605], 0o644);
        assert!(!shared.check_agent_registry(t0));
        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&logs).unwrap();
    }

    /// Review condition 1: missing to present (first install, before
    /// `/private/etc/derm` exists) and present to missing are changes.
    #[test]
    fn r1e_c1_appearing_and_disappearing_are_changes() {
        let (shared, root, file, logs) = collector_on_registry("r1e-missing");
        let dir = file.parent().unwrap().to_path_buf();
        fs::remove_dir_all(&dir).unwrap();
        shared.reload_agent_uids();
        assert!(lock(&shared.agent_uids).is_empty());
        let t0 = Instant::now();
        assert!(!shared.check_agent_registry(t0), "still missing");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        replace_registry(&file, &[606], 0o644);
        assert!(shared.check_agent_registry(t0 + REGISTRY_CHECK_EVERY));
        assert!(shared.ingest(&uid_exec(606)).is_some());
        fs::remove_file(&file).unwrap();
        assert!(shared.check_agent_registry(t0 + 2 * REGISTRY_CHECK_EVERY));
        assert!(lock(&shared.agent_uids).is_empty());
        assert!(shared.ingest(&uid_exec(606)).is_none());
        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&logs).unwrap();
    }

    /// Review condition 4: a changed but untrusted C1 still gives no uids
    /// (every reload goes through `read_agent_uids`); a link in C1's place
    /// is read as a link (lstat), never followed.
    #[test]
    fn r1e_a_changed_but_untrusted_c1_gives_no_uids() {
        let (shared, root, file, logs) = collector_on_registry("r1e-untrusted");
        let t0 = Instant::now();
        replace_registry(&file, &[601, 607], 0o664);
        assert!(shared.check_agent_registry(t0), "changed: read again");
        assert!(lock(&shared.agent_uids).is_empty(), "group-writable C1");
        assert!(shared.ingest(&uid_exec(607)).is_none());
        assert!(shared.ingest(&uid_exec(601)).is_none());
        assert!(lock(&shared.agent_uids_error)
            .as_deref()
            .unwrap()
            .contains("writable"));
        // A trusted file elsewhere, linked into C1's place.
        let elsewhere = root.join("private/etc/other.json");
        replace_registry(&elsewhere, &[608], 0o644);
        fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &file).unwrap();
        assert!(shared.check_agent_registry(t0 + REGISTRY_CHECK_EVERY));
        assert!(lock(&shared.agent_uids).is_empty(), "a link is refused");
        assert!(shared.ingest(&uid_exec(608)).is_none());
        // The mode fixed in place (same inode): its change time differs.
        fs::remove_file(&file).unwrap();
        replace_registry(&file, &[601, 607], 0o664);
        assert!(shared.check_agent_registry(t0 + 2 * REGISTRY_CHECK_EVERY));
        assert!(lock(&shared.agent_uids).is_empty());
        std::thread::sleep(Duration::from_millis(20));
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(shared.check_agent_registry(t0 + 3 * REGISTRY_CHECK_EVERY));
        assert!(shared.ingest(&uid_exec(607)).is_some());
        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&logs).unwrap();
    }

    /// Review condition 2: the identity stored is the one taken before the
    /// read, so a rename that lands between it and the read (or a read
    /// refused as "changed while it was read") is read again at the next
    /// check.
    #[test]
    fn r1e_a_c1_swapped_during_a_reload_is_read_again_at_the_next_check() {
        let (shared, root, file, logs) = collector_on_registry("r1e-swap");
        let t0 = Instant::now();
        let before = agents::registry_identity(&file);
        assert!(before.is_some());
        replace_registry(&file, &[601, 609], 0o644);
        // The reload's read sees the new file; its identity was the old one.
        shared.reload_as(&mut lock(&shared.registry_watch), before);
        assert!(
            shared.check_agent_registry(t0),
            "the stored identity is the pre-read one"
        );
        assert!(shared.ingest(&uid_exec(609)).is_some());
        assert!(!shared.check_agent_registry(t0 + REGISTRY_CHECK_EVERY));
        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&logs).unwrap();
    }

    /// Review r1e L1 (condition 2 through the real callers): C1 renamed
    /// inside a real `check_agent_registry` and inside a real
    /// `reload_agent_uids`, after each took C1's identity and before its
    /// read (the `before_next_load` seam). Each stores the pre-read
    /// identity, so the next check reads again; one taken after the read
    /// would match the new file and the next check would not.
    #[test]
    fn p5a_a_c1_renamed_inside_a_real_check_or_reload_is_read_again_at_the_next_check() {
        let (shared, root, file, logs) = collector_on_registry("p5a-swap");
        let t0 = Instant::now();
        let ran = std::rc::Rc::new(std::cell::Cell::new(0u32));

        // Inside a real check: C1 changed (610), then renamed again (611)
        // between the check's identity and its read.
        replace_registry(&file, &[601, 610], 0o644);
        let (f, r) = (file.clone(), ran.clone());
        agents::tests::before_next_load(move || {
            replace_registry(&f, &[601, 611], 0o644);
            r.set(r.get() + 1);
        });
        assert!(shared.check_agent_registry(t0), "C1 changed: read");
        assert_eq!(ran.get(), 1, "the rename ran inside the check's read");
        assert!(shared.ingest(&uid_exec(611)).is_some(), "the read saw 611");
        assert!(
            shared.check_agent_registry(t0 + REGISTRY_CHECK_EVERY),
            "renamed during the check's read: read again at the next check"
        );
        assert!(!shared.check_agent_registry(t0 + 2 * REGISTRY_CHECK_EVERY));

        // Inside a real reload (the start, maintenance and registration
        // path): C1 renamed (612) between its identity and its read.
        let (f, r) = (file.clone(), ran.clone());
        agents::tests::before_next_load(move || {
            replace_registry(&f, &[601, 612], 0o644);
            r.set(r.get() + 1);
        });
        shared.reload_agent_uids();
        assert_eq!(ran.get(), 2, "the rename ran inside the reload's read");
        assert!(shared.ingest(&uid_exec(612)).is_some(), "the read saw 612");
        assert!(
            shared.check_agent_registry(t0 + 3 * REGISTRY_CHECK_EVERY),
            "renamed during the reload's read: read again at the next check"
        );
        assert!(!shared.check_agent_registry(t0 + 4 * REGISTRY_CHECK_EVERY));
        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&logs).unwrap();
    }

    /// Review r1e L2: a registration releases the tracker before it reads
    /// C1 again, so ingest (which takes the tracker) never waits on that
    /// read. The seam looks at the tracker from inside the reload's read.
    #[test]
    fn p5a_a_registration_reads_c1_with_the_tracker_released() {
        let (shared, root, _file, logs) = collector_on_registry("p5a-reg");
        let shared = Arc::new(shared);
        let free = std::rc::Rc::new(std::cell::Cell::new(None));
        let (s, f) = (shared.clone(), free.clone());
        agents::tests::before_next_load(move || f.set(Some(s.tracker.try_lock().is_ok())));
        let out = register_session(
            &shared,
            "{\"v\":1,\"op\":\"register\",\"pid\":7,\"chatId\":\"c\",\"kind\":\"harness\",\"at\":1}\n",
        );
        assert_eq!(out, "{\"ok\":true}\n");
        assert_eq!(free.get(), Some(true), "C1 read with the tracker free");
        assert_eq!(lock(&shared.tracker).root_count(), 1);
        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&logs).unwrap();
    }

    /// The identity is taken by lstat: a link is not its target, and a
    /// missing file has none.
    #[test]
    fn r1e_the_registry_identity_is_the_link_not_its_target() {
        let (root, file) = agents::tests::tree("r1e-identity");
        let id = agents::registry_identity(&file).expect("present");
        let link = root.join("private/etc/derm/link.json");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let lid = agents::registry_identity(&link).expect("the link itself");
        assert_ne!(id.ino, lid.ino);
        assert_eq!(agents::registry_identity(&root.join("none.json")), None);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_socket_path_too_long_for_macos_is_refused_with_a_clear_error() {
        let dir = socket_dir();
        ensure_plain_dir(&dir, 0o755).unwrap();
        let name = "s".repeat(MAX_SOCKET_PATH - 1 - dir.as_os_str().len());
        let long = dir.join(name);
        assert_eq!(long.as_os_str().len(), MAX_SOCKET_PATH);
        let err = bind_socket(&long).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("must be under 104"), "{err}");
        let fits = dir.join("s".repeat(MAX_SOCKET_PATH - 2 - dir.as_os_str().len()));
        assert!(bind_socket(&fits).is_ok());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn splits_offered_events() {
        let (kept, missing) = split_events(
            "exec\nfork\n exit \ncreate\nrename\nunlink\nclose\nopen\nmmap\ntruncate\nlink\ncopyfile\nclone\nexchangedata\nwrite\n",
        );
        assert_eq!(kept.len(), 13);
        assert_eq!(missing, vec!["tcc_modify"]);
        // `write` is offered but never asked for (note AA, appendix A).
        assert!(!kept.contains(&"write".to_owned()));
        let (kept, missing) = split_events("");
        assert!(kept.is_empty());
        assert_eq!(missing.len(), RawKind::ALL.len());
    }

    #[test]
    fn backoff_doubles_to_sixty() {
        let mut d = Duration::from_secs(1);
        let mut seen = Vec::new();
        for _ in 0..8 {
            seen.push(d.as_secs());
            d = next_backoff(d);
        }
        assert_eq!(seen, vec![1, 2, 4, 8, 16, 32, 60, 60]);
    }

    #[test]
    fn pump_counts_drops() {
        let (tx, rx) = mpsc::sync_channel(2);
        let dropped = AtomicU64::new(0);
        let mut input = String::from("a\nb\nc\n");
        input.push_str(&"x".repeat(MAX_ESLOGGER_LINE + 1));
        input.push('\n');
        let seq = Mutex::new(SeqWatch::new());
        pump(Cursor::new(input.into_bytes()), &tx, &dropped, &seq);
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), vec!["a", "b"]);
        assert_eq!(dropped.load(Ordering::Relaxed), 2);
        assert_eq!(
            lock(&seq).total,
            0,
            "the channel's drops are not the kernel's"
        );
    }

    /// Mac test w5 retest 4, MW5-23: a 1 s chat started during the
    /// collector's backlog after a burst had no OS record at all, and
    /// nothing said so: `dropped` counts only this collector's own channel.
    /// A gap in eslogger's `global_seq_num` is what the kernel dropped for
    /// it (Apple, es_message_t `global_seq_num`), and the status says so,
    /// apart from the channel's drops.
    #[test]
    fn the_status_counts_what_the_kernel_dropped_apart_from_the_channel() {
        let dir = temp_dir("daemon-seq");
        let shared = Shared::open(&dir).unwrap();
        let (tx, rx) = mpsc::sync_channel(3);
        let mut input = String::new();
        for (seq, s) in [(1, 0), (2, 1), (40, 9), (41, 9), (42, 9)] {
            input.push_str(&format!(
                "{{\"version\":7,\"event\":{{\"exit\":{{}}}},\"time\":\"2026-11-06T10:00:{s:02}.000Z\",\"global_seq_num\":{seq}}}\n"
            ));
        }
        pump(
            Cursor::new(input.into_bytes()),
            &tx,
            &shared.dropped,
            &shared.seq,
        );
        drop(rx);
        let status = shared.status();
        assert_eq!(status.kernel_dropped, 37);
        assert_eq!(status.dropped, 2, "the channel of three kept three lines");
        assert_eq!(status.kernel_drops.len(), 1);
        assert_eq!(status.kernel_drops[0].count, 37);
        let line = protocol::reply_status(&status);
        assert!(line.contains("\"kernelDropped\":37"), "{line}");
        assert!(line.contains("\"kernelDrops\":[{"), "{line}");
    }

    fn register_session(shared: &Shared, input: &str) -> String {
        let mut out = Vec::new();
        handle_register(
            shared,
            Cursor::new(input.as_bytes().to_vec()),
            &mut out,
            None,
        );
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn registration_connection() {
        let dir = temp_dir("daemon-reg");
        let shared = Shared::open(&dir).unwrap();
        let out = register_session(
            &shared,
            "{\"v\":1,\"op\":\"register\",\"pid\":7,\"chatId\":\"c\",\"kind\":\"harness\",\"at\":1}\n\
             {\"v\":1,\"op\":\"grant\",\"chatId\":\"c\",\"bundleId\":\"x\",\"at\":1}\n\
             bad\n\
             {\"v\":1,\"op\":\"grantEnded\",\"chatId\":\"c\",\"bundleId\":\"x\",\"at\":1}\n",
        );
        assert_eq!(
            out,
            "{\"ok\":true}\n{\"ok\":true}\n{\"ok\":false,\"error\":\"bad json\"}\n"
        );
        assert_eq!(lock(&shared.tracker).root_count(), 1);
        assert_eq!(lock(&shared.tracker).grant_count(), 1);
        // 64 lines at most; the 65th is not read.
        let line = "{\"v\":1,\"op\":\"grantEnded\",\"chatId\":\"c\",\"bundleId\":\"x\",\"at\":1}\n";
        let out = register_session(&shared, &line.repeat(70));
        assert_eq!(out.lines().count(), 64);
        let out = register_session(&shared, "{\"v\":1,\"op\":\"grantEnded\"");
        assert_eq!(out, "{\"ok\":false,\"error\":\"no newline\"}\n");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The process table at the registration in the recorded pty case
    /// (`tests/fixtures/sudo_pty_account_26.7.2.jsonl`): sudo 2306, its
    /// monitor 2307, the command 2308.
    #[derive(Debug)]
    struct SudoTable;

    impl walk::ChildLister for SudoTable {
        fn list_children(&self, pid: u32, buf: &mut [u32]) -> i32 {
            let kid = match pid {
                2306 => 2307,
                2307 => 2308,
                _ => return 0,
            };
            buf[0] = kid;
            1
        }
        fn status(&self, pid: u32) -> Option<walk::ProcStatus> {
            Some(walk::ProcStatus {
                ruid: if pid == 2308 { 621 } else { 501 },
                zombie: false,
            })
        }
    }

    /// P4A-R1-T (g) through the registration socket: the walk runs with
    /// the connection's peer uid and the collector's lister, under the
    /// registration's hold of the tracker; with no peer uid it does not.
    #[test]
    fn p5d_a_registration_on_the_socket_adopts_the_live_descendants_for_its_peer() {
        let fixture = include_str!("../tests/fixtures/sudo_pty_account_26.7.2.jsonl");
        let seq = |l: &str| {
            serde_json::from_str::<serde_json::Value>(l)
                .ok()
                .and_then(|v| v.get("global_seq_num")?.as_u64())
        };
        let lines: Vec<&str> = fixture.lines().filter(|l| seq(l).is_some()).collect();
        let (before, after): (Vec<&str>, Vec<&str>) =
            lines.into_iter().partition(|l| seq(l).unwrap() <= 981);
        let register = "{\"v\":1,\"op\":\"register\",\"pid\":2306,\"chatId\":\"c\",\"kind\":\"harness\",\"at\":1}\n";
        for (peer, kept) in [(Some(501), vec![2308, 2307, 2306]), (None, vec![2306])] {
            let dir = temp_dir("daemon-p5d-walk");
            let shared = Shared::open(&dir).unwrap().with_lister(Box::new(SudoTable));
            for l in &before {
                assert!(shared.ingest(l).is_none());
            }
            let mut out = Vec::new();
            handle_register(
                &shared,
                Cursor::new(register.as_bytes().to_vec()),
                &mut out,
                peer,
            );
            assert_eq!(String::from_utf8(out).unwrap(), "{\"ok\":true}\n");
            let logged: Vec<u32> = after
                .iter()
                .filter_map(|l| shared.ingest(l))
                .map(|e| {
                    assert_eq!(e.chat_id, "c");
                    e.pid.unwrap()
                })
                .collect();
            assert_eq!(logged, kept, "peer {peer:?}");
            assert_eq!(shared.walks_cut.load(Ordering::Relaxed), 0);
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn ingest_then_read_and_status() {
        let dir = temp_dir("daemon-read");
        let shared = Shared::open(&dir).unwrap();
        register_session(
            &shared,
            "{\"v\":1,\"op\":\"register\",\"pid\":7,\"chatId\":\"c\",\"kind\":\"harness\",\"at\":1}\n",
        );
        let line = r#"{"event_type":9,"time":"2025-10-09T12:00:00Z","process":{"audit_token":{"pid":7},"ppid":1,"executable":{"path":"/bin/zsh"}},"event":{"exec":{"target":{"executable":{"path":"/bin/ls"}},"args":["ls"]}}}"#;
        let ev = shared.ingest(line).unwrap();
        assert_eq!(ev.id, "es-2025-10-09-1");
        assert!(shared
            .ingest(&line.replace("\"pid\":7", "\"pid\":8"))
            .is_none());

        let mut out = Vec::new();
        let req =
            "{\"v\":1,\"op\":\"events\",\"since\":0,\"until\":9999999999999,\"chatId\":\"c\"}\n";
        handle_read(&shared, Cursor::new(req.as_bytes().to_vec()), &mut out);
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let back: ActivityEvent = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(back, ev);
        assert_eq!(
            lines[1],
            "{\"end\":true,\"truncated\":false,\"chainOk\":true}"
        );

        let mut out = Vec::new();
        handle_read(
            &shared,
            Cursor::new(b"{\"v\":1,\"op\":\"status\"}\n".to_vec()),
            &mut out,
        );
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["tracked"], 1);
        assert_eq!(v["eslogger"], "stopped");
        assert!(v["logBytes"].as_u64().unwrap() > 0);

        let mut out = Vec::new();
        handle_read(
            &shared,
            Cursor::new(b"{\"v\":1,\"op\":\"register\"}\n".to_vec()),
            &mut out,
        );
        assert_eq!(out, b"{\"ok\":false,\"error\":\"unknown op\"}\n");
        fs::remove_dir_all(&dir).unwrap();
    }

    fn ask(shared: &Shared, request: &str) -> Vec<String> {
        let mut out = Vec::new();
        let request = format!("{request}\n").into_bytes();
        handle_read(shared, Cursor::new(request), &mut out);
        let text = String::from_utf8(out).unwrap();
        text.lines().map(str::to_owned).collect()
    }

    /// derm-daemon's pump as its asks look from here: `Pump` and `pump_once`
    /// in `crates/derm-daemon/src/collector/mod.rs`.
    struct Taker {
        check: bool,
        cursor: i64,
        seen: BTreeSet<String>,
        got: Vec<String>,
        logged: Option<String>,
        bare: u32,
    }

    impl Taker {
        fn new(check: bool, cursor: i64) -> Taker {
            Taker {
                check,
                cursor,
                seen: BTreeSet::new(),
                got: Vec::new(),
                logged: None,
                bare: 0,
            }
        }

        fn round(&mut self, shared: &Shared, now: i64) {
            let since = self.cursor - 5_000;
            let mut until = now;
            let knows = self.logged.take();
            let (mut first, mut one_whole) = (None, false);
            let had = self.got.len();
            for page in 0..20 {
                let mut request = serde_json::json!(
                    {"v": 1, "op": "events", "since": since, "until": until, "limit": 8});
                if !self.check {
                    request["check"] = false.into();
                    request["logged"] = serde_json::json!(knows);
                }
                let mut lines = ask(shared, &request.to_string());
                let end = end_line(&lines.pop().unwrap());
                if page == 0 {
                    first = end["logged"].as_str().map(str::to_owned);
                    one_whole = end["truncated"] == false;
                }
                self.bare += u32::from(lines.is_empty());
                let mut oldest = i64::MAX;
                for line in lines {
                    let ev: ActivityEvent = serde_json::from_str(&line).unwrap();
                    oldest = oldest.min(ev.at);
                    if self.seen.insert(ev.id) {
                        self.cursor = self.cursor.max(ev.at);
                        self.got.push(line);
                    }
                }
                if end["truncated"] == false || oldest <= since || oldest >= until {
                    break;
                }
                until = oldest;
            }
            if one_whole || self.got.len() == had {
                self.logged = first;
            }
        }
    }

    /// The daemon's feed is the same from memory as it was from the files:
    /// over many rounds with bursts, late events, midnights, a small memory,
    /// and either side started again.
    #[test]
    fn the_daemon_gets_the_same_events_from_memory_as_from_the_files() {
        for (round, max_bytes) in [3_000, 30_000, 16 << 20].into_iter().enumerate() {
            let dir = temp_dir(&format!("daemon-same-{round}"));
            let shared = Shared::open(&dir).unwrap();
            let mut n = log::tests::Numbers(0xfeed + round as u64);
            let mut now = 20_000 * timefmt::DAY_MS - 60_000;
            let mut files = Taker::new(true, now);
            let mut memory = Taker::new(false, now);
            let mut logged = 0;
            *lock(&shared.writer) = LogWriter::open_keeping(&dir, max_bytes).unwrap();
            for _ in 0..120 {
                now += 2_000;
                match n.below(50) {
                    0 => now += timefmt::DAY_MS / 2,
                    1 => {
                        *lock(&shared.writer) = LogWriter::open_keeping(&dir, max_bytes).unwrap();
                    }
                    2 => {
                        let got = std::mem::take(&mut files.got);
                        assert_eq!(std::mem::take(&mut memory.got), got);
                        files = Taker::new(true, now);
                        memory = Taker {
                            bare: memory.bare,
                            ..Taker::new(false, now)
                        };
                    }
                    3 => shared.maintain(now),
                    _ => {}
                }
                let count = [0, 0, 1, 3, 30][n.below(5) as usize];
                for i in 0..count {
                    let late = [0, 0, 1_500, 4_000, 9_000][n.below(5) as usize];
                    let at = now - 2_000 + i * 60 - late;
                    lock(&shared.writer)
                        .append(log::tests::event(at, "c"))
                        .unwrap();
                    logged += 1;
                }
                files.round(&shared, now);
                memory.round(&shared, now);
                assert_eq!(memory.got.len(), files.got.len());
                assert_eq!(memory.cursor, files.cursor);
            }
            assert_eq!(memory.got, files.got);
            assert!(logged > 400 && memory.bare > 5, "{logged} {}", memory.bare);
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    fn followed_exec(second: u32) -> String {
        format!(
            r#"{{"time":"2025-10-09T12:00:{second:02}Z","process":{{"audit_token":{{"pid":7}},"ppid":1,"executable":{{"path":"/bin/zsh"}}}},"event":{{"exec":{{"target":{{"executable":{{"path":"/bin/ls"}}}},"args":["ls"]}}}}}}"#
        )
    }

    fn end_line(line: &str) -> serde_json::Value {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(v["end"], true, "{line}");
        v
    }

    /// Red first: the daemon's ask every 2 seconds read and checked the
    /// whole log of two days. With `"check":false` what was just logged
    /// comes from memory, so the file is not read: it is gone here. An ask
    /// that wants the chain checked reads it, and finds that out.
    #[test]
    fn an_ask_with_no_check_is_answered_from_memory() {
        let dir = temp_dir("daemon-memory");
        let shared = Shared::open(&dir).unwrap();
        lock(&shared.tracker)
            .register(7, "c", crate::tree::ProcessKind::Harness, 1)
            .unwrap();
        for s in 0..3 {
            shared.ingest(&followed_exec(s)).unwrap();
        }
        let checked = r#"{"v":1,"op":"events","since":1760011200000,"until":1760011202000}"#;
        let unchecked = checked.replace("\"since\"", "\"check\":false,\"since\"");
        let from_file = ask(&shared, checked);
        assert_eq!(from_file.len(), 4);
        assert_eq!(end_line(&from_file[3])["chainOk"], true);
        let day = dir.join("es-2025-10-09.jsonl");
        let whole = fs::read_to_string(&day).unwrap();
        fs::remove_file(&day).unwrap();
        let from_memory = ask(&shared, &unchecked);
        assert_eq!(from_memory.len(), 4, "{from_memory:?}");
        assert_eq!(from_memory[..3], from_file[..3]);
        let end = end_line(&from_memory[3]);
        assert!(
            end["chainOk"].is_null() && end["truncated"] == false,
            "{end}"
        );
        // An edited line: the ask that checks says so, as before.
        fs::write(&day, whole.replacen("exec ls", "exec rm", 1)).unwrap();
        assert_eq!(
            end_line(ask(&shared, checked).last().unwrap())["chainOk"],
            false
        );
        assert_eq!(ask(&shared, &unchecked)[..3], from_file[..3]);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Red first: an ask that names what the last one was told is answered
    /// with nothing while nothing was logged since, so a quiet hour after a
    /// burst costs nothing; and in full again as soon as something is.
    #[test]
    fn an_ask_that_knows_the_newest_event_gets_nothing_twice() {
        let dir = temp_dir("daemon-same");
        let shared = Shared::open(&dir).unwrap();
        lock(&shared.tracker)
            .register(7, "c", crate::tree::ProcessKind::Harness, 1)
            .unwrap();
        shared.ingest(&followed_exec(0)).unwrap();
        let with = |until: i64, more: &str| {
            format!(
                r#"{{"v":1,"op":"events","check":false,"since":1760011200000,"until":{until}{more}}}"#
            )
        };
        let first = ask(&shared, &with(1_760_011_205_000, ""));
        assert_eq!(first.len(), 2);
        let logged = end_line(&first[1])["logged"]
            .as_str()
            .expect("logged")
            .to_owned();
        let knows = format!(r#","logged":"{logged}""#);
        let again = ask(&shared, &with(1_760_011_207_000, &knows));
        assert_eq!(again.len(), 1, "{again:?}");
        assert_eq!(end_line(&again[0])["logged"], logged.as_str());
        shared.ingest(&followed_exec(6)).unwrap();
        let more = ask(&shared, &with(1_760_011_207_000, &knows));
        assert_eq!(more.len(), 3, "{more:?}");
        // An ask that ends before the newest event is told no such word: the
        // event it did not get would never be asked for.
        let early = ask(&shared, &with(1_760_011_205_000, ""));
        assert_eq!(early.len(), 2);
        assert!(end_line(&early[1])["logged"].is_null(), "{early:?}");
        // Another collector's word is not this one's.
        drop(shared);
        let shared = Shared::open(&dir).unwrap();
        assert_eq!(ask(&shared, &with(1_760_011_207_000, &knows)).len(), 3);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_socket_another_collector_still_answers_on_is_never_taken_over() {
        use std::os::unix::fs::MetadataExt;
        // Case 40, two builds on one Mac: a second collector (a dev install
        // beside the signed app, or the terminal route left behind when the
        // app's SMAppService copy starts) bound the same paths by removing
        // the first one's live socket. The first kept running eslogger and
        // logging, and every client silently moved to the second.
        let dir = socket_dir();
        ensure_plain_dir(&dir, 0o755).unwrap();
        let path = dir.join("read.sock");
        let live = bind_socket(&path).unwrap();
        let err = bind_socket(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{err}");
        assert!(err.to_string().contains("another collector"), "{err}");
        // The first collector's socket is still the one at the path.
        let ino = fs::symlink_metadata(&path).unwrap().ino();
        assert!(UnixStream::connect(&path).is_ok());
        assert_eq!(fs::symlink_metadata(&path).unwrap().ino(), ino);
        // Once it is gone, its socket file is stale and is replaced.
        drop(live);
        assert!(bind_socket(&path).is_ok());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sockets_check_callers_and_cap_connections() {
        let dir = socket_dir();
        let shared = Arc::new(Shared::open(&dir.join("log")).unwrap());
        ensure_plain_dir(&dir.join("run"), 0o755).unwrap();
        let path = dir.join("run").join("read.sock");
        let listener = bind_socket(&path).unwrap();
        let mode = fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o666);
        // A stale socket is replaced; a regular file is not.
        drop(listener);
        let listener = bind_socket(&path).unwrap();
        fs::write(dir.join("run").join("file"), "x").unwrap();
        assert!(bind_socket(&dir.join("run").join("file")).is_err());

        let refuse_all: Arc<Allow> = Arc::new(|_: &UnixStream| false);
        let s = Arc::clone(&shared);
        thread::spawn(move || serve(listener, s, refuse_all, SocketKind::Read));
        // The refusal is sent before any request is read.
        let mut c = UnixStream::connect(&path).unwrap();
        let mut reply = String::new();
        c.read_to_string(&mut reply).unwrap();
        assert_eq!(reply, "{\"ok\":false,\"error\":\"refused\"}\n");

        let path2 = dir.join("run").join("register.sock");
        let listener = bind_socket(&path2).unwrap();
        let allow_all: Arc<Allow> = Arc::new(|_: &UnixStream| true);
        let s = Arc::clone(&shared);
        thread::spawn(move || serve(listener, s, allow_all, SocketKind::Register));
        // Fill the 8 slots with idle connections; the 9th is closed at once.
        let wait_for = |n: usize| {
            for _ in 0..500 {
                if shared.connections.load(Ordering::Acquire) == n {
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
            panic!("connections never reached {n}");
        };
        // The refused connection releases its slot just after closing.
        wait_for(0);
        let idle: Vec<UnixStream> = (0..MAX_CONNECTIONS)
            .map(|_| UnixStream::connect(&path2).unwrap())
            .collect();
        wait_for(MAX_CONNECTIONS);
        let mut extra = UnixStream::connect(&path2).unwrap();
        extra
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut sink = Vec::new();
        assert_eq!(extra.read_to_end(&mut sink).unwrap(), 0);
        drop(idle);
        thread::sleep(Duration::from_millis(200));
        let mut ok = UnixStream::connect(&path2).unwrap();
        ok.write_all(b"{\"v\":1,\"op\":\"register\",\"pid\":3,\"chatId\":\"c\",\"kind\":\"harness\",\"at\":1}\n")
            .unwrap();
        ok.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = String::new();
        ok.read_to_string(&mut reply).unwrap();
        assert_eq!(reply, "{\"ok\":true}\n");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn status_reports_esloggers_last_stderr_line() {
        // Mac test 3.4: the page said only "eslogger is stopped" when the
        // reason was Full Disk Access.
        let dir = temp_dir("daemon-stderr");
        fs::create_dir_all(&dir).unwrap();
        let script = dir.join("fake-eslogger");
        fs::write(
            &script,
            "#!/bin/sh\nif [ \"$1\" = --list-events ]; then echo exec; exit 0; fi\necho 'starting' >&2\necho 'Caller lacks TCC authorization for Full Disk Access' >&2\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let shared = Arc::new(Shared::open(&dir.join("log")).unwrap());
        let (tx, _rx) = mpsc::sync_channel(4);
        let s = Arc::clone(&shared);
        let program = script.clone();
        thread::spawn(move || supervise(&s, &program, &tx));
        let mut seen = serde_json::Value::Null;
        for _ in 0..300 {
            let v: serde_json::Value =
                serde_json::from_str(&protocol::reply_status(&shared.status())).unwrap();
            if !v["esloggerError"].is_null() {
                seen = v;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            seen["esloggerError"],
            "Caller lacks TCC authorization for Full Disk Access"
        );
        assert_eq!(seen["eslogger"], "stopped");
    }

    #[test]
    fn a_stderr_line_is_capped_and_printable() {
        let slot = Mutex::new(None);
        let long = format!("a\u{7}b{}\n", "x".repeat(2000));
        keep_last_line(Cursor::new(format!("first\n{long}\n").into_bytes()), &slot);
        let kept = lock(&slot).clone().unwrap();
        assert!(kept.starts_with("ab"));
        assert_eq!(kept.chars().count(), MAX_STDERR_CHARS);
    }

    #[test]
    fn maintain_compresses_finished_days_only() {
        let dir = temp_dir("daemon-maint");
        let shared = Shared::open(&dir).unwrap();
        register_session(
            &shared,
            "{\"v\":1,\"op\":\"register\",\"pid\":7,\"chatId\":\"c\",\"kind\":\"harness\",\"at\":1}\n",
        );
        let line = |t: &str| {
            format!(
                r#"{{"time":"{t}","process":{{"audit_token":{{"pid":7}}}},"event":{{"unlink":{{"target":{{"path":"/tmp/a"}}}}}}}}"#
            )
        };
        shared.ingest(&line("2025-10-08T23:59:59Z")).unwrap();
        // Rolling over compresses the finished day at once.
        shared.ingest(&line("2025-10-09T00:00:01Z")).unwrap();
        let files = log::list_logs(&dir).unwrap();
        assert_eq!(files.len(), 2);
        assert!(files[0].compressed && !files[1].compressed);
        // Days later, maintenance keeps the writer's current day.
        shared.maintain(timefmt::parse_rfc3339_ms("2025-10-30T00:00:00Z").unwrap());
        let files = log::list_logs(&dir).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(timefmt::day_name(files[0].day), "2025-10-09");
        fs::remove_dir_all(&dir).unwrap();
    }
}
