//! The bridge between a harness that runs as the agents' user and the
//! person's daemon (wave 5 lane V; S2 part c).
//!
//! The daemon's socket sits in a folder only its owner can enter (0700,
//! `crates/derm-daemon/src/socket.rs`), so a hook running as another user
//! cannot reach it. That is the point of part c: the agent never sees
//! `daemon.token` or the socket that takes it. The chat still needs its own
//! scope: the hook posts its decisions and asks for approvals with the chat
//! token (case 66). So `derm run`, which runs as the person, keeps a
//! per-chat folder the agents' user can enter but not list or write, and in
//! it:
//!
//! - `daemon.sock`, a relay: it accepts only the agents' user (checked with
//!   `SO_PEERCRED`, unix(7)), reads the first line, passes it on only when it
//!   is `hello` with this chat's token, then copies bytes both ways to the
//!   daemon's socket. Another user, another chat's token, or the daemon's own
//!   token never reach the daemon through it;
//! - `policy.json`, a read-only copy of the person's policy, made at start
//!   (the gate inside reads its rules from it; a change to the person's file
//!   reaches the next chat, not this one);
//! - `chat.token`, the chat token, for harnesses that strip token variables
//!   from a hook's environment (case 76).
//!
//! The folder is `<base>/<chat>-<random>`, where `<base>` is
//! `/run/derm-agent/<owner uid>`, made by root's tmpfiles line at install
//! (`packaging/linux/agent-user/`): 0711, the person's. Others can pass
//! through a 0711 folder but cannot list it, so the random part keeps the
//! chat's folder from being found by any user but one told its path. Its
//! files are readable by everyone who has that path: the agent has it
//! anyway (it is the chat's own token and policy), and no one else does.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// Where the bridges of all owners sit, made by root at install. On macOS
/// the base `packaging/macos/agent-user/install.sh` makes (G2a line 6).
#[cfg(not(target_os = "macos"))]
pub const BASE_ROOT: &str = "/run/derm-agent";
#[cfg(target_os = "macos")]
pub const BASE_ROOT: &str = crate::run::seatbelt::MAC_BRIDGES;
/// The longest socket path `bind()` takes: 103 bytes, `sun_path`'s 104
/// with its NUL (V in Python and in Rust std's `UnixListener::bind` on
/// macOS 26.7.3 and 27.0.1, probe 3; Linux's is 107).
const MAX_SOCKET_PATH: usize = 103;
/// The first line must arrive this fast, and be no longer than this.
const HELLO_DEADLINE: Duration = Duration::from_secs(5);
const MAX_HELLO_BYTES: u64 = 64 * 1024;
/// Hooks are short-lived; this many at once is far past what one chat makes.
const MAX_CONNECTIONS: usize = 64;
/// Peers whose process tree cannot be read (`/proc` mounted `hidepid`, a
/// process gone before it was read): a share of their own, with a shorter
/// first-line deadline, so they can delay this chat but never hold it out
/// (I-2; the shape of case 167's fix in the daemon).
const MAX_UNPLACED: usize = 8;
const UNPLACED_DEADLINE: Duration = Duration::from_secs(2);
/// LOG-1: connections of one chat passed on to the daemon at once. The
/// daemon serves 64 for everyone (`derm_daemon::socket::MAX_CONNECTIONS`),
/// so one chat may not hold them all. A hook past it waits its turn this
/// long, inside its own 2 s for the hello (`gate::daemon::HELLO_TIMEOUT`),
/// and is then told `busy`.
const MAX_TO_DAEMON: usize = 8;
const TURN_WAIT: Duration = Duration::from_millis(1500);
/// Requests that wait for the person ([`WAITS`]) hold places of their own,
/// so open asks never keep the chat's records out.
const MAX_ASKS: usize = 8;
/// The ops the daemon may put to the approver before it replies: the gate's
/// ask, and a message to or a screen of another project
/// (`contracts/project-tools.md`).
const WAITS: [&str; 3] = ["approve", "msg.send", "screen.read"];
/// A connection that sends no request for this long gives its place back; in
/// an ask's place, only once the daemon has replied.
const IDLE: Duration = Duration::from_secs(5);
const TICK: Duration = Duration::from_millis(250);
/// The policy copy is read only up to this size (the gate's own limit is
/// smaller; this one only stops a runaway file).
const MAX_POLICY_BYTES: u64 = 4 * 1024 * 1024;

/// One chat's bridge. Dropping it stops the relay and removes the folder.
pub struct Bridge {
    dir: PathBuf,
    socket: PathBuf,
    policy: PathBuf,
    asks: PathBuf,
    token_file: PathBuf,
    stop: Arc<AtomicBool>,
    refused: Arc<AtomicUsize>,
    counts: Arc<Counts>,
}

/// How the relay placed each connection (G2a line 6, the bridge note
/// section 9; review R3-L1): `run.stop` carries them, so a test can say
/// which wall fired.
#[derive(Default, Debug)]
pub struct Counts {
    /// Connections placed as this chat's own (after the hello on macOS).
    pub ours: AtomicUsize,
    /// Dropped: a process outside this `derm run`'s tree.
    pub other: AtomicUsize,
    /// Dropped: a peer of another uid than the account's.
    pub uid: AtomicUsize,
    /// Dropped on macOS: a peer that could not be placed (no token, or a
    /// token that changed under the walk).
    pub unplaced: AtomicUsize,
}

impl Bridge {
    #[cfg(any(test, target_os = "linux", target_os = "macos"))]
    pub fn dir(&self) -> &Path {
        &self.dir
    }
    pub fn socket(&self) -> &Path {
        &self.socket
    }
    pub fn policy(&self) -> &Path {
        &self.policy
    }
    pub fn token_file(&self) -> &Path {
        &self.token_file
    }
    /// What the chat's hooks read beside the folder's own files
    /// (`gate::given::VARS_FILE`), written before the harness starts.
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    pub fn give<'a>(&self, vars: impl Iterator<Item = (&'a str, &'a str)>) -> Result<(), String> {
        let vars: std::collections::BTreeMap<_, _> = vars
            .filter(|(k, _)| crate::gate::given::in_the_vars_file(k))
            .collect();
        let text = serde_json::to_vec(&vars).map_err(|e| e.to_string())?;
        write_new(&self.dir.join(crate::gate::given::VARS_FILE), &text, 0o644)
    }
    /// LOG-1: connections closed unserved because a cap was full. The hook
    /// behind one could not ask, or could not leave its record, so `run.stop`
    /// carries the count, where the chat cannot write it.
    pub fn refused(&self) -> usize {
        self.refused.load(Ordering::SeqCst)
    }
    /// G2a line 6: how the relay placed and dropped connections.
    pub fn counts(&self) -> serde_json::Value {
        let c = &self.counts;
        serde_json::json!({
            "ours": c.ours.load(Ordering::SeqCst),
            "other": c.other.load(Ordering::SeqCst),
            "uid": c.uid.load(Ordering::SeqCst),
            "unplaced": c.unplaced.load(Ordering::SeqCst),
            "refused": self.refused(),
        })
    }
}

/// What a bridge needs.
pub struct Spec<'a> {
    /// `/run/derm-agent/<owner uid>`, or a test's folder.
    pub base: &'a Path,
    /// The uid that owns `base`'s parent: root outside tests.
    pub base_parent_owner: u32,
    pub chat: &'a str,
    /// The only uid the relay serves.
    pub agent_uid: u32,
    pub daemon_socket: &'a Path,
    pub token: &'a str,
    /// The person's policy file; `None` or unreadable leaves no copy, so the
    /// gate finds no policy and asks for every call.
    pub policy: Option<&'a Path>,
    /// `askFallback: "harness"` counts for the person: the folder then holds
    /// an `asks.json` that says so (`gate/policy.rs` `bridge_fallback`).
    pub own_prompt: bool,
}

/// Makes the folder, its files and the relay.
pub fn open(spec: &Spec) -> Result<Bridge, String> {
    open_placed(spec, real_place, Rules::here())
}

/// Where and how the relay places a peer, and which walls a test build's
/// switch file turned off (`run::mutation`; G2a line 6).
#[derive(Clone, Copy, Debug, Default)]
struct Rules {
    /// macOS (the bridge note section 5 (A)): the peer is placed after its
    /// hello, by its audit token read before and after the walk, and again
    /// before each later line; a peer that cannot be placed is refused.
    /// Linux places once at accept and lets an unplaced peer share 8.
    after_hello: bool,
    uid_off: bool,
    place_off: bool,
    token_off: bool,
    /// macOS, at accept (item 4 review R2-L1): where the connector sits by
    /// `LOCAL_PEERPID`, a provisional place before the binding one after
    /// the hello. `None`: the real rule (`pre_place_by_pid`); tests give
    /// their own.
    pre_place: Option<fn(&UnixStream, u32) -> Place>,
}

impl Rules {
    fn here() -> Rules {
        use crate::run::mutation::{on, PLACE_OFF, TOKEN_OFF, UID_OFF};
        Rules {
            after_hello: cfg!(target_os = "macos"),
            uid_off: on(UID_OFF),
            place_off: on(PLACE_OFF),
            token_off: on(TOKEN_OFF),
            pre_place: None,
        }
    }
}

/// [`open`] with the rule that places a peer (tests give their own).
fn open_placed(
    spec: &Spec,
    place: fn(&UnixStream, u32) -> Place,
    rules: Rules,
) -> Result<Bridge, String> {
    let me = euid();
    check_base(spec.base, spec.base_parent_owner, me)?;
    if !super::anchor::plain_name(&chat_part(spec.chat)) {
        return Err(format!("chat id {:?} cannot name a folder", spec.chat));
    }
    // macOS: 16 hex (64 bits), so the longest socket path stays inside
    // `bind()`'s 103 bytes (the bridge note section 5 (A)); the name is not
    // a secret there (`netstat` lists bound paths, P-5).
    let random = uuid::Uuid::new_v4().simple().to_string();
    let random = if cfg!(target_os = "macos") {
        &random[..16]
    } else {
        &random[..]
    };
    let dir = spec.base.join(format!("{}-{random}", chat_part(spec.chat)));
    let sock_len = dir.join("daemon.sock").as_os_str().len();
    if sock_len > MAX_SOCKET_PATH {
        return Err(format!(
            "{}/daemon.sock is {sock_len} bytes, past the {MAX_SOCKET_PATH} a socket path may have",
            dir.display()
        ));
    }
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let bridge = Bridge {
        socket: dir.join("daemon.sock"),
        policy: dir.join("policy.json"),
        asks: dir.join("asks.json"),
        token_file: dir.join("chat.token"),
        dir,
        stop: Arc::new(AtomicBool::new(false)),
        refused: Arc::new(AtomicUsize::new(0)),
        counts: Arc::new(Counts::default()),
    };
    // Files first, then the folder opens to others, then the socket.
    if let Some(src) = spec.policy {
        if let Some(text) = read_policy(src, me) {
            write_new(&bridge.policy, &text, 0o644)?;
        }
    }
    if spec.own_prompt {
        let text = br#"{"version":1,"askFallback":"harness"}"#;
        write_new(&bridge.asks, text, 0o644)?;
    }
    write_new(
        &bridge.token_file,
        format!("{}\n", spec.token).as_bytes(),
        0o644,
    )?;
    let listener = UnixListener::bind(&bridge.socket)
        .map_err(|e| format!("{}: {e}", bridge.socket.display()))?;
    std::fs::set_permissions(&bridge.socket, std::fs::Permissions::from_mode(0o666))
        .map_err(|e| format!("{}: {e}", bridge.socket.display()))?;
    std::fs::set_permissions(&bridge.dir, std::fs::Permissions::from_mode(0o711))
        .map_err(|e| format!("{}: {e}", bridge.dir.display()))?;
    let relay = Relay {
        agent_uid: spec.agent_uid,
        daemon_socket: spec.daemon_socket.to_path_buf(),
        token: spec.token.to_string(),
        stop: bridge.stop.clone(),
        refused: bridge.refused.clone(),
        open: Arc::new(AtomicUsize::new(0)),
        unplaced: Arc::new(AtomicUsize::new(0)),
        turns: Turns::new(MAX_TO_DAEMON),
        asks: Turns::new(MAX_ASKS),
        root: std::process::id(),
        place,
        rules,
        counts: bridge.counts.clone(),
    };
    std::thread::Builder::new()
        .name("derm-agent-bridge".into())
        .spawn(move || relay.serve(listener))
        .map_err(|e| format!("the bridge's relay did not start: {e}"))?;
    Ok(bridge)
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the accept loop so it sees `stop`.
        let _ = UnixStream::connect(&self.socket);
        // The vars file too (`give`): with it left, the folder's rmdir
        // failed and every chat's folder stayed (G2a line 6, test 12).
        let vars = self.dir.join(crate::gate::given::VARS_FILE);
        for f in [
            &self.socket,
            &self.policy,
            &self.asks,
            &self.token_file,
            &vars,
        ] {
            let _ = std::fs::remove_file(f);
        }
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// `base` is a folder of ours, 0711 or tighter for others (no write, no
/// list), not a link, in a parent root keeps (no one else can write it, so
/// no one can swap `base`).
fn check_base(base: &Path, parent_owner: u32, me: u32) -> Result<(), String> {
    let parent = base
        .parent()
        .ok_or_else(|| format!("{} has no parent", base.display()))?;
    let pm = std::fs::symlink_metadata(parent).map_err(|e| {
        format!(
            "{}: {e} (the agents' user is not set up: packaging/linux/agent-user/install.sh)",
            parent.display()
        )
    })?;
    if pm.file_type().is_symlink()
        || !pm.is_dir()
        || pm.uid() != parent_owner
        || pm.mode() & 0o022 != 0
    {
        return Err(format!(
            "{} must be a folder of uid {parent_owner} that no one else can write",
            parent.display()
        ));
    }
    let m = std::fs::symlink_metadata(base).map_err(|e| {
        format!(
            "{}: {e} (the agents' user is set up for another person, or its tmpfiles line did not run: `systemd-tmpfiles --create`)",
            base.display()
        )
    })?;
    if m.file_type().is_symlink() || !m.is_dir() || m.uid() != me {
        return Err(format!(
            "{} must be a folder of yours, not a link",
            base.display()
        ));
    }
    if m.mode() & 0o066 != 0 {
        return Err(format!(
            "{} lets others list or write it; it must be 0711 or tighter",
            base.display()
        ));
    }
    Ok(())
}

/// The chat id as a folder name: what `plain_name` accepts, at most 32.
pub(crate) fn chat_part(chat: &str) -> String {
    let mut s: String = chat
        .chars()
        .map(|c| match c {
            'a'..='z' | '0'..='9' | '_' | '-' => c,
            'A'..='Z' => c.to_ascii_lowercase(),
            _ => '-',
        })
        .take(24)
        .collect();
    if !s.starts_with(|c: char| c.is_ascii_lowercase() || c == '_') {
        s.insert(0, '_');
    }
    s
}

/// The person's policy, when it is a regular file of theirs, not a link.
/// Anything else leaves the copy out (the gate then asks for every call).
fn read_policy(src: &Path, me: u32) -> Option<Vec<u8>> {
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(src)
        .ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() || m.uid() != me || m.len() > MAX_POLICY_BYTES {
        return None;
    }
    let mut buf = Vec::new();
    Read::by_ref(&mut f)
        .take(MAX_POLICY_BYTES)
        .read_to_end(&mut buf)
        .ok()?;
    Some(buf)
}

/// A new file (never an existing one or a link) with `mode`.
fn write_new(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(data)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn euid() -> u32 {
    derm_core::platform::effective_user()
}

/// The chat's places at the daemon, `max` of them.
struct Turns {
    max: usize,
    taken: Mutex<usize>,
    freed: Condvar,
}

/// One place, given back when dropped.
struct Turn<'a>(&'a Turns);

impl Turns {
    fn new(max: usize) -> Turns {
        Turns {
            max,
            taken: Mutex::new(0),
            freed: Condvar::new(),
        }
    }

    /// A place, waited for up to [`TURN_WAIT`].
    fn take(&self) -> Option<Turn<'_>> {
        let taken = self.taken.lock().ok()?;
        let (mut taken, _) = self
            .freed
            .wait_timeout_while(taken, TURN_WAIT, |n| *n >= self.max)
            .ok()?;
        if *taken >= self.max {
            return None;
        }
        *taken += 1;
        Some(Turn(self))
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        if let Ok(mut n) = self.0.taken.lock() {
            *n -= 1;
        }
        self.0.freed.notify_one();
    }
}

struct Relay {
    agent_uid: u32,
    daemon_socket: PathBuf,
    token: String,
    stop: Arc<AtomicBool>,
    refused: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
    /// Open connections whose peer could not be placed.
    unplaced: Arc<AtomicUsize>,
    turns: Turns,
    asks: Turns,
    /// This `derm run`'s pid: every process of the chat is below it.
    root: u32,
    place: fn(&UnixStream, u32) -> Place,
    rules: Rules,
    counts: Arc<Counts>,
}

/// Where a connecting process sits relative to this chat (I-2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// This `derm run` or a process below it: the chat's own.
    Ours,
    /// Placed, and not below this `derm run`: another chat of the account
    /// that found the socket's path (`/proc/net/unix` lists every bound
    /// path to every user, run on Linux 6.18; Landlock below ABI 9 does not
    /// restrict a pathname connect). Dropped at once, before any read.
    Other,
    /// Its tree could not be read.
    Unplaced,
}

/// The peer by `SO_PEERCRED`'s pid, its ancestry from `/proc`, and the
/// process pinned by `SO_PEERPIDFD` where the kernel gives one (Linux 6.5),
/// so a pid that was reused while the ancestry was read places nothing
/// (`derm_core::peer`, case 97's reads).
#[cfg(not(target_os = "macos"))]
fn real_place(stream: &UnixStream, root: u32) -> Place {
    let Some(pid) = derm_core::peer::of(stream).and_then(|p| p.pid) else {
        return Place::Unplaced;
    };
    let pidfd = derm_core::peer::pidfd_of(stream);
    let ancestors = derm_core::peer::ancestors(pid);
    if pidfd
        .as_ref()
        .is_some_and(|fd| !derm_core::peer::pidfd_alive(fd))
    {
        return Place::Unplaced;
    }
    place_by_line(pid, &ancestors, root)
}

/// Where `pid` is, by the line of its ancestors as far as it was read: the
/// chat's own only when that line reaches `root`. One that ended before is a
/// process outside, or unplaced when nothing of it was read.
fn place_by_line(pid: u32, ancestors: &[u32], root: u32) -> Place {
    if pid == root || ancestors.contains(&root) {
        Place::Ours
    } else if ancestors.is_empty() {
        Place::Unplaced
    } else {
        Place::Other
    }
}

/// macOS (G2a line 6, the bridge note section 5 (A)): the process that
/// now holds the peer socket's `last_pid`, by the audit token's pid and pid
/// version, read before and after a walk of its ancestry by
/// `kern.proc.pid`. There is no connect-time pid on macOS (XNU
/// `xnu-12377.121.6` `uipc_usrreq.c:841-935`), so the relay calls this after
/// the hello and before each later line, when the sender waits for its
/// reply.
#[cfg(target_os = "macos")]
fn real_place(stream: &UnixStream, root: u32) -> Place {
    let Some(first) = derm_core::peer::token_of(stream) else {
        return Place::Unplaced;
    };
    let ancestors = derm_core::peer::ancestors(first.0);
    let again = derm_core::peer::token_of(stream);
    place_by_tokens(first, &ancestors, again, root)
}

/// The macOS rule on its parts: the same pid and pid version before and
/// after the walk, then the walk reaching `root` (`derm run`), else a
/// process outside it, else unplaced (the walk read nothing).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn place_by_tokens(
    first: (u32, u32),
    ancestors: &[u32],
    again: Option<(u32, u32)>,
    root: u32,
) -> Place {
    if again != Some(first) {
        Place::Unplaced
    } else {
        place_by_line(first.0, ancestors, root)
    }
}

impl Relay {
    fn serve(self, listener: UnixListener) {
        let me = Arc::new(self);
        for stream in listener.incoming() {
            if me.stop.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = stream else { continue };
            if me.open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                me.open.fetch_sub(1, Ordering::SeqCst);
                me.busy(&stream);
                continue;
            }
            let relay = me.clone();
            let spawned = std::thread::Builder::new()
                .name("derm-agent-bridge-conn".into())
                .spawn(move || {
                    let _ = relay.one(stream);
                    relay.open.fetch_sub(1, Ordering::SeqCst);
                });
            if spawned.is_err() {
                me.open.fetch_sub(1, Ordering::SeqCst);
                me.refused.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    /// Turns `client` away: counted, and told so, which is how a hook tells
    /// a full bridge from a daemon that is down.
    fn busy(&self, mut client: &UnixStream) {
        self.refused.fetch_add(1, Ordering::SeqCst);
        let no = serde_json::json!({"ok": false, "error": derm_daemon::socket::BUSY});
        let _ = client.write_all(format!("{no}\n").as_bytes());
    }

    /// One hook connection: who it is, its first line, then the copy.
    fn one(&self, client: UnixStream) -> std::io::Result<()> {
        let Some(peer) = derm_core::platform::peer::of(&client) else {
            return Ok(());
        };
        if peer.uid != self.agent_uid && !self.rules.uid_off {
            self.counts.uid.fetch_add(1, Ordering::SeqCst);
            return Ok(());
        }
        // macOS places the peer after its hello (`serve_one`). At accept
        // it takes a provisional place by `LOCAL_PEERPID` (review R2-L1): a
        // peer that walks to this `derm run` keeps the normal pool; any
        // other shares MAX_UNPLACED places with the short deadline, as an
        // unplaced peer does on Linux, so silent peers of the account's
        // cannot hold every place (review L3) nor the chat's own hooks out.
        if self.rules.after_hello || self.rules.place_off {
            let pre_place = self.rules.pre_place.unwrap_or(pre_place_by_pid);
            if !self.rules.place_off && pre_place(&client, self.root) == Place::Ours {
                return self.serve_one(client, HELLO_DEADLINE, None);
            }
            if self.unplaced.fetch_add(1, Ordering::SeqCst) >= MAX_UNPLACED {
                self.unplaced.fetch_sub(1, Ordering::SeqCst);
                self.busy(&client);
                return Ok(());
            }
            let pre = PreHello(&self.unplaced);
            return self.serve_one(client, UNPLACED_DEADLINE, Some(pre));
        }
        let deadline = match (self.place)(&client, self.root) {
            Place::Ours => {
                self.counts.ours.fetch_add(1, Ordering::SeqCst);
                HELLO_DEADLINE
            }
            Place::Other => {
                self.counts.other.fetch_add(1, Ordering::SeqCst);
                return Ok(());
            }
            Place::Unplaced => {
                if self.unplaced.fetch_add(1, Ordering::SeqCst) >= MAX_UNPLACED {
                    self.unplaced.fetch_sub(1, Ordering::SeqCst);
                    self.busy(&client);
                    return Ok(());
                }
                let r = self.serve_one(client, UNPLACED_DEADLINE, None);
                self.unplaced.fetch_sub(1, Ordering::SeqCst);
                return r;
            }
        };
        self.serve_one(client, deadline, None)
    }

    /// The first line within `deadline`, then the copy. `pre`, a place
    /// among the peers whose hello is not in yet, is given back once the
    /// first line is read.
    fn serve_one(
        &self,
        client: UnixStream,
        deadline: Duration,
        pre: Option<PreHello<'_>>,
    ) -> std::io::Result<()> {
        client.set_read_timeout(Some(deadline))?;
        let mut reader = BufReader::new(client.try_clone()?);
        let mut line = Vec::new();
        reader
            .by_ref()
            .take(MAX_HELLO_BYTES)
            .read_until(b'\n', &mut line)?;
        drop(pre);
        let hello_ok = if self.rules.token_off {
            hello_like(&line)
        } else {
            hello_for(&line, &self.token)
        };
        if !hello_ok {
            return Ok(());
        }
        // macOS: placed now, while the hello's sender waits for its reply.
        if self.rules.after_hello && !self.rules.place_off {
            if !self.placed(&client) {
                return Ok(());
            }
            self.counts.ours.fetch_add(1, Ordering::SeqCst);
        }
        let Some(turn) = self.turns.take() else {
            self.busy(&client);
            return Ok(());
        };
        let mut daemon = UnixStream::connect(&self.daemon_socket)?;
        // A side that stops reading ends the connection.
        client.set_write_timeout(Some(IDLE))?;
        daemon.set_write_timeout(Some(IDLE))?;
        if line.last() != Some(&b'\n') {
            line.push(b'\n');
        }
        // A daemon with no room may close before it reads: its line still
        // goes back.
        let _ = daemon.write_all(&line);
        let back = Arc::new(Back::default());
        let copy = {
            let (back, mut from, mut to) = (back.clone(), daemon.try_clone()?, client.try_clone()?);
            std::thread::spawn(move || {
                back.copy(&mut from, &mut to);
                let _ = to.shutdown(std::net::Shutdown::Write);
            })
        };
        let mut turn = turn;
        let open = self.requests(reader, &client, &mut daemon, &back, &mut turn);
        let _ = daemon.shutdown(if open {
            std::net::Shutdown::Write
        } else {
            std::net::Shutdown::Both
        });
        let _ = copy.join();
        // Only now is the place free.
        drop(turn);
        Ok(())
    }

    /// Passes the client's requests on, one line each, until it closes
    /// (true) or loses its place (false).
    fn requests<'a>(
        &'a self,
        mut reader: BufReader<UnixStream>,
        client: &UnixStream,
        daemon: &mut UnixStream,
        back: &Back,
        turn: &mut Turn<'a>,
    ) -> bool {
        let mut asking = false;
        // Lines passed on, the hello included; the daemon replies to each.
        let mut sent = 1;
        if client.set_read_timeout(Some(TICK)).is_err() {
            return false;
        }
        // The last request, or the wait for its reply.
        let mut since = std::time::Instant::now();
        loop {
            let mut line = Vec::new();
            // When this line's first byte came: a line is whole within IDLE.
            let mut begun = None;
            loop {
                match reader.fill_buf() {
                    Ok([]) => break,
                    Ok(got) => {
                        let room = derm_daemon::socket::MAX_LINE_BYTES + 2 - line.len();
                        let got = &got[..got.len().min(room)];
                        let end = got.iter().position(|b| *b == b'\n');
                        let n = end.map_or(got.len(), |e| e + 1);
                        line.extend_from_slice(&got[..n]);
                        reader.consume(n);
                        if end.is_some() || n == room {
                            break;
                        }
                        if begun.get_or_insert_with(std::time::Instant::now).elapsed() >= IDLE {
                            return false;
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        if back.ended.load(Ordering::SeqCst) {
                            return false;
                        }
                        if asking && back.replies.load(Ordering::SeqCst) < sent {
                            since = std::time::Instant::now();
                        } else if since.elapsed() >= IDLE {
                            return false;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => return true,
                }
            }
            let last = line.last() != Some(&b'\n');
            // The daemon replies to no blank line, by this same test.
            let blank = std::str::from_utf8(&line).is_ok_and(|t| t.trim().is_empty());
            if !blank {
                if !asking && waits(&line) {
                    let Some(place) = self.asks.take() else {
                        self.busy(client);
                        return false;
                    };
                    *turn = place;
                    asking = true;
                }
                // macOS: each line is placed again: any write sets the
                // socket's `last_pid` to the writer.
                if self.rules.after_hello && !self.rules.place_off && !self.placed(client) {
                    return false;
                }
                if daemon.write_all(&line).is_err() {
                    return true;
                }
                sent += 1;
                since = std::time::Instant::now();
            } else if since.elapsed() >= IDLE && back.replies.load(Ordering::SeqCst) >= sent {
                return false;
            }
            if last {
                return true;
            }
        }
    }
}

/// macOS, at accept (review R2-L1): the connector by `LOCAL_PEERPID`
/// (the connecting process until a write moves the socket's `last_pid`; V
/// in the bridge note's probe 3), and whether its ancestry reaches `root`.
/// Provisional only: the binding place comes after the hello, by the audit
/// token. A peer it cannot read is a stranger.
fn pre_place_by_pid(stream: &UnixStream, root: u32) -> Place {
    let Some(pid) = derm_core::peer::of(stream).and_then(|p| p.pid) else {
        return Place::Unplaced;
    };
    if pid == root || derm_core::peer::ancestors(pid).contains(&root) {
        Place::Ours
    } else {
        Place::Other
    }
}

/// A place among the peers whose hello is not in yet (macOS; review L3),
/// given back when dropped, on every way out.
struct PreHello<'a>(&'a AtomicUsize);

impl Drop for PreHello<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Relay {
    /// macOS: whether the peer is this chat's own now, counting a drop.
    fn placed(&self, client: &UnixStream) -> bool {
        match (self.place)(client, self.root) {
            Place::Ours => true,
            Place::Other => {
                self.counts.other.fetch_add(1, Ordering::SeqCst);
                false
            }
            Place::Unplaced => {
                self.counts.unplaced.fetch_add(1, Ordering::SeqCst);
                false
            }
        }
    }
}

/// A test build with the token check off (`run::mutation`): any
/// `{"op":"hello","token":<well-formed>}` passes.
fn hello_like(line: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(line).is_ok_and(|v| {
        v.get("op").and_then(|o| o.as_str()) == Some("hello")
            && v.get("token")
                .and_then(|t| t.as_str())
                .is_some_and(derm_core::token::well_formed)
    })
}

/// Whether `line` is a request that may wait for the person ([`WAITS`]).
fn waits(line: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(line)
        .ok()
        .and_then(|v| Some(WAITS.contains(&v.get("op")?.as_str()?)))
        .unwrap_or(false)
}

/// What came back from the daemon: its lines, and whether it has closed.
#[derive(Default)]
struct Back {
    replies: AtomicUsize,
    ended: AtomicBool,
}

impl Back {
    fn copy(&self, from: &mut UnixStream, to: &mut UnixStream) {
        let mut buf = [0u8; 8192];
        while let Ok(n @ 1..) = from.read(&mut buf) {
            if to.write_all(&buf[..n]).is_err() {
                break;
            }
            let lines = buf[..n].iter().filter(|b| **b == b'\n').count();
            self.replies.fetch_add(lines, Ordering::SeqCst);
        }
        self.ended.store(true, Ordering::SeqCst);
    }
}

/// Whether `line` is `{"op":"hello","token":<token>, ...}` with exactly
/// this chat's token. The comparison takes the same time for any token of
/// the right length.
pub fn hello_for(line: &[u8], token: &str) -> bool {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(line) else {
        return false;
    };
    if v.get("op").and_then(|o| o.as_str()) != Some("hello") {
        return false;
    }
    let Some(given) = v.get("token").and_then(|t| t.as_str()) else {
        return false;
    };
    let (a, b) = (given.as_bytes(), token.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAT: &str = "derm-0123abcd";
    const TOKEN: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";

    struct Tmp(PathBuf);
    impl Tmp {
        fn new() -> Self {
            // Short: a Unix socket path holds 108 bytes (case 111).
            let p = crate::gate::fake_daemon::tmp::dir().join(format!(
                "dv-{}",
                &uuid::Uuid::new_v4().simple().to_string()[..10]
            ));
            std::fs::create_dir_all(&p).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            Tmp(p)
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// `<tmp>/base` (0711, ours) in `<tmp>` (0755, ours), a fake daemon that
    /// echoes every line it reads, and a policy file.
    fn setup() -> (
        Tmp,
        PathBuf,
        PathBuf,
        PathBuf,
        std::sync::mpsc::Receiver<String>,
    ) {
        let t = Tmp::new();
        let base = t.0.join("base");
        std::fs::DirBuilder::new()
            .mode(0o711)
            .create(&base)
            .unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o711)).unwrap();
        let sock = t.0.join("d.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for s in listener.incoming() {
                let Ok(s) = s else { continue };
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let mut w = s.try_clone().unwrap();
                    for l in BufReader::new(s).lines() {
                        let Ok(l) = l else { break };
                        let _ = tx.send(l.clone());
                        let _ = writeln!(w, "echo {l}");
                    }
                });
            }
        });
        let policy = t.0.join("policy.json");
        std::fs::write(&policy, br#"{"version":1,"rules":[]}"#).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        (t, base, sock, policy, rx)
    }

    fn spec<'a>(base: &'a Path, sock: &'a Path, policy: &'a Path, agent_uid: u32) -> Spec<'a> {
        Spec {
            base,
            base_parent_owner: euid(),
            chat: CHAT,
            agent_uid,
            daemon_socket: sock,
            token: TOKEN,
            policy: Some(policy),
            own_prompt: false,
        }
    }

    fn talk(sock: &Path, lines: &[&str]) -> Vec<String> {
        let s = UnixStream::connect(sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut w = s.try_clone().unwrap();
        // A bridge that drops the peer (another uid) may close before the
        // write lands; the write then fails with a broken pipe, and what the
        // test checks is what came back (lane Z's request 11: macOS CI,
        // run 42077664795). A test that expects lines still fails on none.
        for l in lines {
            if writeln!(w, "{l}").is_err() {
                break;
            }
        }
        let _ = w.shutdown(std::net::Shutdown::Write);
        BufReader::new(s).lines().map_while(Result::ok).collect()
    }

    /// Whether all the bridge sends on `s` before it closes is `busy`.
    fn told_busy(mut s: &UnixStream) -> bool {
        let mut got = String::new();
        let _ = s.read_to_string(&mut got);
        got == "{\"error\":\"busy\",\"ok\":false}\n"
    }

    fn hello(token: &str) -> String {
        format!(r#"{{"op":"hello","token":"{token}","client":"t"}}"#)
    }

    #[test]
    fn the_folder_its_files_and_their_modes() {
        let (_t, base, sock, policy, _rx) = setup();
        let b = open(&spec(&base, &sock, &policy, euid())).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o7777;
        assert_eq!(mode(b.dir()), 0o711, "others pass through, never list");
        assert_eq!(mode(b.policy()), 0o644);
        assert_eq!(mode(b.token_file()), 0o644);
        assert_eq!(
            std::fs::read(b.policy()).unwrap(),
            std::fs::read(&policy).unwrap()
        );
        assert_eq!(
            std::fs::read_to_string(b.token_file()).unwrap(),
            format!("{TOKEN}\n")
        );
        let name = b.dir().file_name().unwrap().to_string_lossy().into_owned();
        // G2a line 6 (changed assertion, recorded): 16 hex on macOS, so a
        // socket path stays inside 103 bytes; 32 elsewhere, as before.
        let random = if cfg!(target_os = "macos") { 16 } else { 32 };
        assert!(
            name.starts_with("derm-0123abcd-") && name.len() == "derm-0123abcd-".len() + random,
            "{name}"
        );
        let dir = b.dir().to_path_buf();
        drop(b);
        assert!(!dir.exists(), "dropping the bridge removes its folder");
    }

    /// Run by the test below in a process of its own: a `derm run` that ends
    /// with its bridge kept and no `finish`, as a refused start does.
    #[test]
    fn helper_a_refused_start_with_an_open_bridge() {
        if std::env::var_os("DERM_BRIDGE_HELPER").is_none() {
            return;
        }
        let (t, base, sock, policy, _rx) = setup();
        let b = open(&spec(&base, &sock, &policy, euid())).unwrap();
        println!("BRIDGE {}", b.dir().display());
        // Only the bridge's own end may remove the folder.
        std::mem::forget(t);
        crate::run::user::keep_bridge(b);
        std::process::exit(1);
    }

    #[test]
    fn a_start_refused_after_its_bridge_opened_leaves_no_folder() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "run::user::bridge::tests::helper_a_refused_start_with_an_open_bridge",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("DERM_BRIDGE_HELPER", "1")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        let said = String::from_utf8_lossy(&out.stdout).into_owned();
        let dir = said
            .lines()
            .find_map(|l| l.split_once("BRIDGE "))
            .map(|(_, d)| PathBuf::from(d))
            .expect("the helper opened a bridge");
        let left = dir.exists();
        // The helper's folder: <tmp>/base/<bridge>.
        let _ = std::fs::remove_dir_all(dir.parent().and_then(Path::parent).unwrap());
        assert!(!left, "{} is left", dir.display());
    }

    /// Every start keeps its bridge by the one function that also has it
    /// removed at an exit.
    #[test]
    fn every_open_bridge_is_kept_by_keep_bridge() {
        for (name, text) in [
            ("mod.rs", include_str!("mod.rs")),
            ("chat.rs", include_str!("chat.rs")),
            ("macos/wire.rs", include_str!("macos/wire.rs")),
        ] {
            assert!(text.contains("keep_bridge(b);"), "{name}");
            let slots = text.matches("*slot = Some(b);").count();
            assert_eq!(slots, usize::from(name == "mod.rs"), "{name}");
        }
    }

    /// G2a line 6, test 12 (red run 49240316717: every chat's folder was
    /// left on macOS): dropping a bridge that was given its vars file
    /// removes that file too, and so the folder.
    #[test]
    fn g2a_6_a_given_bridge_leaves_no_folder() {
        let (_t, base, sock, policy, _rx) = setup();
        let b = open(&spec(&base, &sock, &policy, euid())).unwrap();
        b.give([(crate::gate::given::STARTED_HOME, "/x")].into_iter())
            .unwrap();
        let vars = b.dir().join(crate::gate::given::VARS_FILE);
        assert!(vars.exists(), "give writes the vars file");
        let dir = b.dir().to_path_buf();
        drop(b);
        assert!(!vars.exists(), "dropping the bridge removes its vars file");
        assert!(!dir.exists(), "and its folder");
    }

    /// G2a line 6, U4: a socket path past 103 bytes is refused, naming it,
    /// before anything is made.
    #[test]
    fn g2a_6_u4_a_socket_path_past_103_bytes_is_refused() {
        let (t, _base, sock, policy, _rx) = setup();
        let long = t.0.join("b".repeat(60));
        std::fs::DirBuilder::new()
            .mode(0o711)
            .create(&long)
            .unwrap();
        std::fs::set_permissions(&long, std::fs::Permissions::from_mode(0o711)).unwrap();
        let why = match open(&spec(&long, &sock, &policy, euid())) {
            Err(e) => e,
            Ok(_) => panic!("a bridge was opened at a path past 103 bytes"),
        };
        assert!(why.contains("past the 103"), "{why}");
        assert_eq!(std::fs::read_dir(&long).unwrap().count(), 0, "nothing made");
    }

    /// G2a line 6, U5: the macOS rule on its parts.
    #[test]
    fn g2a_6_u5_the_macos_place_rule() {
        let root = 500;
        let walk = [400, root, 1];
        assert_eq!(
            place_by_tokens((700, 9), &walk, Some((700, 9)), root),
            Place::Ours
        );
        assert_eq!(
            place_by_tokens((root, 9), &[1], Some((root, 9)), root),
            Place::Ours
        );
        assert_eq!(
            place_by_tokens((700, 9), &[400, 1], Some((700, 9)), root),
            Place::Other
        );
        // The pid changed hands, or no process holds it: unplaced.
        assert_eq!(
            place_by_tokens((700, 9), &walk, Some((700, 10)), root),
            Place::Unplaced
        );
        assert_eq!(
            place_by_tokens((700, 9), &walk, Some((701, 9)), root),
            Place::Unplaced
        );
        assert_eq!(
            place_by_tokens((700, 9), &walk, None, root),
            Place::Unplaced
        );
        assert_eq!(
            place_by_tokens((700, 9), &[], Some((700, 9)), root),
            Place::Unplaced
        );
    }

    fn macos_rules() -> Rules {
        Rules {
            after_hello: true,
            ..Rules::default()
        }
    }

    /// G2a line 6, U5 and R3-L1: under the macOS rule the peer is placed
    /// after its hello; another process is dropped before the hello goes
    /// on, an unplaced one is refused, and each is counted.
    #[test]
    fn g2a_6_u5_after_the_hello_other_and_unplaced_are_dropped_and_counted() {
        let (_t, base, sock, policy, rx) = setup();
        type PlaceFn = fn(&UnixStream, u32) -> Place;
        let cases: [(PlaceFn, &str); 2] = [
            (|_, _| Place::Other, "other"),
            (|_, _| Place::Unplaced, "unplaced"),
        ];
        for (place, key) in cases {
            let b =
                open_placed(&spec(&base, &sock, &policy, euid()), place, macos_rules()).unwrap();
            let got = talk(b.socket(), &[&hello(TOKEN), r#"{"op":"event"}"#]);
            assert!(got.is_empty(), "{key}: {got:?}");
            assert_eq!(b.counts()[key], 1, "{key}: {}", b.counts());
            assert_eq!(b.counts()["ours"], 0, "{key}");
        }
        assert!(
            rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "nothing reached the daemon"
        );
        let b = open_placed(
            &spec(&base, &sock, &policy, euid()),
            |_, _| Place::Ours,
            macos_rules(),
        )
        .unwrap();
        let got = talk(b.socket(), &[&hello(TOKEN), r#"{"op":"event"}"#]);
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(b.counts()["ours"], 1, "{}", b.counts());
    }

    /// G2a line 6, U5: each later line is placed again; a line from outside
    /// the tree ends the connection there.
    #[test]
    fn g2a_6_u5_each_later_line_is_placed_again() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        fn first_ours(_: &UnixStream, _: u32) -> Place {
            if CALLS.fetch_add(1, Ordering::SeqCst) == 0 {
                Place::Ours
            } else {
                Place::Other
            }
        }
        let (_t, base, sock, policy, rx) = setup();
        let b = open_placed(
            &spec(&base, &sock, &policy, euid()),
            first_ours,
            macos_rules(),
        )
        .unwrap();
        // The hello, its reply, then a second line.
        let c = UnixStream::connect(b.socket()).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut w = c.try_clone().unwrap();
        let mut r = BufReader::new(c);
        writeln!(w, "{}", hello(TOKEN)).unwrap();
        let mut first = String::new();
        r.read_line(&mut first).unwrap();
        assert!(first.starts_with("echo {\"op\":\"hello\""), "{first}");
        let _ = writeln!(w, r#"{{"op":"event"}}"#);
        let _ = w.shutdown(std::net::Shutdown::Write);
        let rest: Vec<String> = r.lines().map_while(Result::ok).collect();
        assert!(rest.is_empty(), "nothing after the hello's reply: {rest:?}");
        assert!(rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .contains("hello"));
        assert!(
            rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "the event never went on"
        );
        assert_eq!(b.counts()["other"], 1, "{}", b.counts());
    }

    /// G2a line 6, R3-L1: a uid drop is counted, and the test build's
    /// switches turn the uid check, the Place check and the token check off.
    #[test]
    fn g2a_6_uid_drops_are_counted_and_the_switches_turn_walls_off() {
        let (_t, base, sock, policy, _rx) = setup();
        let b = open_placed(
            &spec(&base, &sock, &policy, euid() + 1),
            |_, _| Place::Ours,
            macos_rules(),
        )
        .unwrap();
        assert!(talk(b.socket(), &[&hello(TOKEN)]).is_empty());
        assert_eq!(b.counts()["uid"], 1, "{}", b.counts());
        let off = Rules {
            uid_off: true,
            ..macos_rules()
        };
        let b = open_placed(
            &spec(&base, &sock, &policy, euid() + 1),
            |_, _| Place::Ours,
            off,
        )
        .unwrap();
        assert_eq!(
            talk(b.socket(), &[&hello(TOKEN)]).len(),
            1,
            "uid off: through"
        );
        let off = Rules {
            place_off: true,
            ..macos_rules()
        };
        let b = open_placed(
            &spec(&base, &sock, &policy, euid()),
            |_, _| Place::Other,
            off,
        )
        .unwrap();
        assert_eq!(
            talk(b.socket(), &[&hello(TOKEN)]).len(),
            1,
            "place off: through"
        );
        let other = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
        let b = open_placed(
            &spec(&base, &sock, &policy, euid()),
            |_, _| Place::Ours,
            macos_rules(),
        )
        .unwrap();
        assert!(
            talk(b.socket(), &[&hello(other)]).is_empty(),
            "another token: closed"
        );
        let off = Rules {
            token_off: true,
            ..macos_rules()
        };
        let b = open_placed(
            &spec(&base, &sock, &policy, euid()),
            |_, _| Place::Ours,
            off,
        )
        .unwrap();
        assert_eq!(
            talk(b.socket(), &[&hello(other)]).len(),
            1,
            "token off: through"
        );
    }

    #[test]
    fn the_relay_passes_this_chats_hello_and_what_follows() {
        let (_t, base, sock, policy, rx) = setup();
        let b = open(&spec(&base, &sock, &policy, euid())).unwrap();
        let got = talk(b.socket(), &[&hello(TOKEN), r#"{"op":"event"}"#]);
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got[0].starts_with("echo {\"op\":\"hello\""), "{got:?}");
        assert_eq!(got[1], r#"echo {"op":"event"}"#);
        assert!(rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .contains(TOKEN));
    }

    #[test]
    fn another_token_or_a_first_line_that_is_not_hello_never_reaches_the_daemon() {
        let (_t, base, sock, policy, rx) = setup();
        let b = open(&spec(&base, &sock, &policy, euid())).unwrap();
        let other = "b".repeat(64);
        for first in [
            hello(&other),
            hello(&TOKEN[..63]),
            r#"{"op":"event","token":"x"}"#.to_string(),
            r#"{"op":"approver"}"#.to_string(),
            "not json".to_string(),
        ] {
            let got = talk(b.socket(), &[&first, r#"{"op":"approver"}"#]);
            assert!(got.is_empty(), "{first}: {got:?}");
        }
        assert!(
            rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "nothing reached the daemon"
        );
    }

    #[test]
    fn a_peer_of_another_uid_is_dropped() {
        let (_t, base, sock, policy, rx) = setup();
        let b = open(&spec(&base, &sock, &policy, euid().wrapping_add(1))).unwrap();
        let got = talk(b.socket(), &[&hello(TOKEN)]);
        assert!(got.is_empty(), "{got:?}");
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    }

    /// I-2: another chat of the account that found this bridge's path is
    /// dropped before any read, so it holds no slot; peers that cannot be
    /// placed share 8 slots and a 2 s deadline, so the chat's own still
    /// reach the daemon.
    #[test]
    fn i_2_a_peer_from_another_chat_holds_no_slot_and_unplaced_ones_share_eight() {
        let (_t, base, sock, policy, rx) = setup();
        let b = open_placed(
            &spec(&base, &sock, &policy, euid()),
            |_, _| Place::Other,
            Rules::default(),
        )
        .unwrap();
        let t0 = std::time::Instant::now();
        let got = talk(b.socket(), &[&hello(TOKEN)]);
        assert!(got.is_empty(), "{got:?}");
        assert!(t0.elapsed() < Duration::from_secs(1), "dropped at once");
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        drop(b);

        let b = open_placed(
            &spec(&base, &sock, &policy, euid()),
            |_, _| Place::Unplaced,
            Rules::default(),
        )
        .unwrap();
        // Nine silent peers: eight wait, the ninth is dropped at once.
        let mut held = Vec::new();
        for _ in 0..MAX_UNPLACED {
            held.push(UnixStream::connect(b.socket()).unwrap());
        }
        std::thread::sleep(Duration::from_millis(200));
        let ninth = UnixStream::connect(b.socket()).unwrap();
        ninth
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut buf = [0u8; 1];
        let t0 = std::time::Instant::now();
        assert!(told_busy(&ninth), "told, then closed");
        assert!(
            t0.elapsed() < Duration::from_millis(900),
            "the ninth is not held"
        );
        assert_eq!(b.refused(), 1, "and it is counted (LOG-1)");
        // The eight end at their 2 s deadline, not 5 s.
        let t0 = std::time::Instant::now();
        held[0]
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        assert_eq!((&held[0]).read(&mut buf).unwrap_or(0), 0);
        assert!(t0.elapsed() < Duration::from_secs(3), "{:?}", t0.elapsed());
        drop(held);
        std::thread::sleep(Duration::from_millis(300));
        // Once they are gone, an unplaced peer with this chat's hello passes.
        let got = talk(b.socket(), &[&hello(TOKEN)]);
        assert_eq!(got.len(), 1, "{got:?}");
    }

    /// G2a line 6, review L3: with the macOS rule (placed after the hello),
    /// peers whose hello is not in yet share eight places as unplaced Linux
    /// peers do: a ninth silent peer is told busy at once and counted, and
    /// once the eight are gone the chat's own hello passes.
    #[test]
    fn g2a_6_l3_silent_peers_before_their_hello_share_eight_places() {
        let (_t, base, sock, policy, _rx) = setup();
        // Changed for review R2-L1, recorded: the silent peers are strangers
        // at accept; the chat's own tree has its own pool (the next test).
        let rules = Rules {
            after_hello: true,
            pre_place: Some(|_, _| Place::Other),
            ..Rules::default()
        };
        let b = open_placed(
            &spec(&base, &sock, &policy, euid()),
            |_, _| Place::Ours,
            rules,
        )
        .unwrap();
        let mut held = Vec::new();
        for _ in 0..MAX_UNPLACED {
            held.push(UnixStream::connect(b.socket()).unwrap());
        }
        std::thread::sleep(Duration::from_millis(200));
        let ninth = UnixStream::connect(b.socket()).unwrap();
        ninth
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let t0 = std::time::Instant::now();
        assert!(told_busy(&ninth), "the ninth is told busy, then closed");
        assert!(
            t0.elapsed() < Duration::from_millis(900),
            "the ninth is not held: {:?}",
            t0.elapsed()
        );
        assert_eq!(b.refused(), 1, "and it is counted (LOG-1)");
        drop(held);
        std::thread::sleep(Duration::from_millis(300));
        let got = talk(b.socket(), &[&hello(TOKEN)]);
        assert_eq!(got.len(), 1, "the chat's own hello passes: {got:?}");
    }

    /// Item 4 review R2-L1: on macOS the eight pre-hello places are the
    /// strangers' only. With eight silent strangers holding them, a peer
    /// that walks to this `derm run` at accept keeps the normal pool, and
    /// its hello passes at once.
    #[test]
    fn r2_l1_the_chats_own_hello_passes_while_eight_strangers_hold() {
        static SEEN: AtomicUsize = AtomicUsize::new(0);
        let (_t, base, sock, policy, _rx) = setup();
        let rules = Rules {
            after_hello: true,
            // The first eight to connect are strangers, the rest the chat's.
            pre_place: Some(|_, _| {
                if SEEN.fetch_add(1, Ordering::SeqCst) < MAX_UNPLACED {
                    Place::Other
                } else {
                    Place::Ours
                }
            }),
            ..Rules::default()
        };
        let b = open_placed(
            &spec(&base, &sock, &policy, euid()),
            |_, _| Place::Ours,
            rules,
        )
        .unwrap();
        let mut held = Vec::new();
        for _ in 0..MAX_UNPLACED {
            held.push(UnixStream::connect(b.socket()).unwrap());
        }
        std::thread::sleep(Duration::from_millis(200));
        let t0 = std::time::Instant::now();
        let got = talk(b.socket(), &[&hello(TOKEN)]);
        assert_eq!(got.len(), 1, "the chat's own hello passes: {got:?}");
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "at once: {:?}",
            t0.elapsed()
        );
        assert_eq!(b.refused(), 0, "nothing was turned away");
        // The strangers end at the 2 s deadline, not 5 s.
        let t0 = std::time::Instant::now();
        held[0]
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let mut buf = [0u8; 1];
        assert_eq!((&held[0]).read(&mut buf).unwrap_or(0), 0);
        assert!(t0.elapsed() < Duration::from_secs(3), "{:?}", t0.elapsed());
    }

    /// I-2, with the real rule: a process this test started is ours; one
    /// that left the tree (its parent exited, so init took it) is another
    /// chat's and is dropped at once, not after the 5 s deadline.
    #[cfg(target_os = "linux")]
    #[test]
    fn i_2_a_process_outside_this_derm_runs_tree_is_dropped_at_once() {
        let (t, base, sock, policy, _rx) = setup();
        let b = open(&spec(&base, &sock, &policy, euid())).unwrap();
        let out = t.0.join("took");
        let script = format!(
            "import socket,time\ns=socket.socket(socket.AF_UNIX)\ns.connect({:?})\nt=time.time()\ns.settimeout(8)\ntry:\n  s.recv(1)\nexcept Exception:\n  pass\nopen({:?},'w').write(str(time.time()-t))\n",
            b.socket().to_string_lossy(),
            out.to_string_lossy()
        );
        let Ok(st) = std::process::Command::new("/bin/sh")
            .args(["-c", "(python3 -I -c \"$1\" &) ; exit 0", "sh", &script])
            .status()
        else {
            return;
        };
        assert!(st.success());
        let t0 = std::time::Instant::now();
        while !out.exists() && t0.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(50));
        }
        let Ok(took) = std::fs::read_to_string(&out) else {
            eprintln!("python3 is not here; not run");
            return;
        };
        let took: f64 = took.trim().parse().unwrap();
        assert!(took < 1.0, "a process outside the tree waited {took}s");
    }

    /// I-2: however far the walk got, a peer is the chat's own only when it
    /// reached this `derm run`. The same on Linux and on macOS.
    #[test]
    fn i_2_a_line_that_ends_before_this_derm_run_is_never_the_chats_own() {
        let (peer, root) = (700, 500);
        let line = [650, 600, root, 400, 1];
        for read in 0..=line.len() {
            let want = match read {
                0 => Place::Unplaced,
                1 | 2 => Place::Other,
                _ => Place::Ours,
            };
            let line = &line[..read];
            assert_eq!(place_by_line(peer, line, root), want, "{line:?}");
            let same = (peer, 9);
            assert_eq!(
                place_by_tokens(same, line, Some(same), root),
                want,
                "macOS: {line:?}"
            );
        }
    }

    const PEER: &str = "DERM_BRIDGE_PEER";

    /// The peer of the test below, by [`PEER`], the socket's path: it connects
    /// and stays until the other end closes. Without the variable, nothing.
    #[test]
    fn helper_a_peer_that_stays() {
        let Some(sock) = std::env::var_os(PEER) else {
            return;
        };
        let mut s = UnixStream::connect(sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let _ = s.read(&mut [0u8]);
    }

    /// I-2, with the real rule: a peer is placed by the processes above it,
    /// however many they are and whatever they are called. It is this chat's
    /// own beneath this `derm run`, and not beneath another process of the
    /// same user, as another chat's `derm run` is.
    #[test]
    fn i_2_a_peer_beneath_any_line_of_programs_is_placed_by_what_is_above_it() {
        let _one = crate::test_exec::hundreds();
        let t = Tmp::new();
        let sock = t.0.join("p.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        listener.set_nonblocking(true).unwrap();
        // It ends when its input does.
        let mut another = std::process::Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut placed = Vec::new();
        for (what, mut words) in [
            ("nothing between", Vec::new()),
            ("300 shells", crate::test_exec::shells(300)),
            ("a name that is no text", crate::test_exec::a_cut_name(&t.0)),
        ] {
            let exe = std::env::current_exe().unwrap();
            words.push(exe.to_str().unwrap().into());
            let mut peer = std::process::Command::new(&words[0])
                .args(&words[1..])
                .args([
                    "run::user::bridge::tests::helper_a_peer_that_stays",
                    "--exact",
                    "--test-threads=1",
                ])
                .env(PEER, &sock)
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let t0 = std::time::Instant::now();
            let stream = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(_) if t0.elapsed() < Duration::from_secs(60) => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => panic!("{what}: no peer: {e}"),
                }
            };
            let own = real_place(&stream, std::process::id());
            let of_another = real_place(&stream, another.id());
            drop(stream);
            let _ = peer.wait();
            placed.push((what, own, of_another));
        }
        drop(another.stdin.take());
        let _ = another.wait();
        assert_eq!(
            placed,
            [
                ("nothing between", Place::Ours, Place::Other),
                ("300 shells", Place::Ours, Place::Other),
                ("a name that is no text", Place::Ours, Place::Other),
            ]
        );
    }

    /// LOG-1, with the real rule and two users, as in an account chat: the
    /// relay runs as the person (4321), the hooks as the account (4322). A
    /// chat's hooks are its own, so twelve at once all reach the daemon. Red
    /// on `ff625dbc`: eight did, since signal 0 to another user's process
    /// (EPERM) read as "gone". Root only: a thread takes the person's uid.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root: CI's root-linux job runs it"]
    fn log_1_twelve_hooks_of_the_accounts_at_once_all_reach_the_daemon() {
        use std::os::unix::process::CommandExt;
        assert_eq!(euid(), 0, "needs root for a second user");
        let (t, base, sock, policy, _rx) = setup();
        for p in [&t.0, &base, &sock, &policy] {
            std::os::unix::fs::chown(p, Some(4321), Some(4321)).unwrap();
        }
        let b = std::thread::scope(|s| {
            s.spawn(|| {
                // SAFETY: three integers; this thread, and the relay's
                // threads it starts, run as 4321.
                let r = unsafe { libc::syscall(libc::SYS_setresuid, 4321, 4321, 4321) };
                assert_eq!(r, 0);
                let own_prompt = true;
                open(&Spec {
                    own_prompt,
                    ..spec(&base, &sock, &policy, 4322)
                })
                .unwrap()
            })
            .join()
            .unwrap()
        });
        let script = "import socket,sys\nc=[]\nfor i in range(12):\n  s=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(sys.argv[1]); c.append(s)\nn=0\nfor s in c:\n  try:\n    s.sendall(sys.argv[2].encode()+b'\\n'); n+=s.recv(4)==b'echo'; s.close()\n  except OSError: pass\nprint(n)";
        let out = std::process::Command::new("python3")
            .args(["-I", "-c", script])
            .arg(b.socket())
            .arg(hello(TOKEN))
            .uid(4322)
            .gid(4322)
            .output()
            .expect("python3");
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "12", "{err}");
        assert_eq!(b.refused(), 0);
        // C25: the account reads the person's policy and their choice, and
        // cannot change, replace or remove either.
        let script = "import os,sys\np=sys.argv[1]; d=os.path.dirname(p)\nopen(p).read()\nn=0\nfor f in (lambda: open(p,'a'), lambda: os.chmod(p,0o666), lambda: os.remove(p), lambda: os.rename(p,p+'x'), lambda: open(d+'/new','w'), lambda: os.mkdir(os.path.dirname(d)+'/mine')):\n  try: f()\n  except PermissionError: n+=1\nprint(n)";
        for f in ["policy.json", "asks.json"] {
            let out = std::process::Command::new("python3")
                .args(["-I", "-c", script])
                .arg(b.dir().join(f))
                .uid(4322)
                .gid(4322)
                .output()
                .expect("python3");
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "6", "{err}");
        }
    }

    /// LOG-1: one chat holds at most eight of the daemon's connections. The
    /// ninth waits; it is served when a place frees, and else refused and
    /// counted.
    #[test]
    fn log_1_a_chat_holds_eight_places_at_the_daemon_and_the_ninth_waits() {
        let (_t, base, sock, policy, rx) = setup();
        let b = open_placed(
            &spec(&base, &sock, &policy, euid()),
            |_, _| Place::Ours,
            Rules::default(),
        )
        .unwrap();
        let start = || {
            let s = UnixStream::connect(b.socket()).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
            writeln!(&s, "{}", hello(TOKEN)).unwrap();
            s
        };
        let mut held: Vec<_> = (0..MAX_TO_DAEMON).map(|_| start()).collect();
        for _ in 0..MAX_TO_DAEMON {
            rx.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        let mut buf = [0u8; 4];
        let ninth = start();
        assert!(told_busy(&ninth), "no place freed");
        assert_eq!(b.refused(), 1);
        assert!(rx.try_recv().is_err(), "it never reached the daemon");
        let tenth = start();
        std::thread::sleep(Duration::from_millis(200));
        held.pop();
        assert_eq!((&tenth).read(&mut buf).unwrap(), 4);
        assert_eq!(b.refused(), 1);
    }

    /// Open asks hold places of their own: with all of those taken, a ninth
    /// ask is told `busy` and a record still reaches the daemon. A
    /// connection that sends nothing more gives its place back, an ask's
    /// only once it has its reply.
    #[test]
    fn log_1_open_asks_keep_no_record_out_and_an_idle_connection_ends() {
        let t = Tmp::new();
        let base = t.0.join("base");
        std::fs::DirBuilder::new()
            .mode(0o711)
            .create(&base)
            .unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o711)).unwrap();
        // A daemon that replies to every line but an ask, as one that waits
        // for the person does.
        let sock = t.0.join("d.sock");
        let l = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut w = s.try_clone().unwrap();
                    for l in BufReader::new(s).lines().map_while(Result::ok) {
                        if !l.contains("approve") {
                            let _ = writeln!(w, "ok");
                        }
                    }
                });
            }
        });
        let b = open_placed(
            &spec(&base, &sock, &sock, euid()),
            |_, _| Place::Ours,
            Rules::default(),
        )
        .unwrap();
        let start = |request: &str| {
            let s = UnixStream::connect(b.socket()).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(9))).unwrap();
            writeln!(&s, "{}", hello(TOKEN)).unwrap();
            (&s).read_exact(&mut [0u8; 3]).unwrap();
            if !request.is_empty() {
                writeln!(&s, "{request}").unwrap();
            }
            s
        };
        let t0 = std::time::Instant::now();
        let asks: Vec<_> = (0..MAX_ASKS)
            .map(|_| start(r#"{"op":"approve"}"#))
            .collect();
        std::thread::sleep(Duration::from_millis(300));
        assert!(told_busy(&start(r#"{"op":"approve"}"#)));
        for _ in 0..2 * MAX_TO_DAEMON {
            let s = start(r#"{"op":"event"}"#);
            (&s).read_exact(&mut [0u8; 3]).unwrap();
        }
        assert_eq!(b.refused(), 1);
        // Silent, or sending blank lines, after its hello.
        let idle = start("");
        let blank = start("");
        let t1 = std::time::Instant::now();
        while t1.elapsed() < IDLE + Duration::from_secs(1) {
            let _ = writeln!(&blank);
            std::thread::sleep(Duration::from_millis(200));
        }
        assert_eq!((&idle).read(&mut [0u8; 1]).unwrap_or(0), 0);
        assert!(writeln!(&idle, "x").is_err(), "closed");
        assert!(writeln!(&blank, "x").is_err(), "closed");
        // The asks outlive the idle limit: no reply came.
        assert!(t0.elapsed() > IDLE);
        for mut a in &asks {
            writeln!(a, r#"{{"op":"event"}}"#).unwrap();
            a.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            a.read_exact(&mut [0u8; 3]).unwrap();
        }
    }

    /// Claude Code's decision for one command, with derm's real hook client
    /// on the bridge at `sock`, in an agent account's chat.
    fn decision(t: &Tmp, sock: &Path, action: &str) -> String {
        use crate::gate::daemon::{Env, ACCOUNT_CHAT, UNDER_DERM_RUN};
        use crate::hook::claude_format::{answer_with, Deps};
        let policy =
            serde_json::json!({"version": 1, "rules": [{"tool": "bash", "action": action}]});
        let env = Env::of(&[
            ("DERM_CHAT_ID", CHAT),
            ("DERM_CHAT_TOKEN", TOKEN),
            ("DERM_DAEMON_SOCKET", &sock.to_string_lossy()),
            ("HOME", &t.0.to_string_lossy()),
        ]);
        let deps = Deps {
            load_policy: Box::new(move |_, _| crate::gate::core::LoadedPolicy {
                policy: serde_json::from_value(policy.clone()).unwrap(),
                problem: None,
            }),
            ..Deps::real(env, t.0.join("w"))
        };
        let input = serde_json::json!({"hook_event_name": "PreToolUse", "session_id": "s",
            "permission_mode": "default", "tool_name": "Bash", "tool_use_id": "t1",
            "tool_input": {"command": "make x"}});
        ACCOUNT_CHAT.with(|c| c.set(Some(true)));
        UNDER_DERM_RUN.with(|c| c.set(Some(true)));
        let r = answer_with("claude-code", "pre", input.to_string().as_bytes(), deps);
        ACCOUNT_CHAT.with(|c| c.set(None));
        UNDER_DERM_RUN.with(|c| c.set(None));
        r.stdout + &r.stderr
    }

    /// The daemon's answer to an ask in an account's chat that is no answer:
    /// not JSON, not an object, no `ok`, a yes from no approver. Each is a
    /// deny. The real hook client, through a real bridge.
    #[test]
    fn ask_2_a_malformed_reply_to_an_accounts_ask_is_a_deny() {
        let (t, base, _sock, policy, _rx) = setup();
        for (i, reply) in [
            "not json",
            "[1]",
            "{}",
            r#"{"ok":"true","answer":"yes","by":"approver"}"#,
            r#"{"ok":true}"#,
            r#"{"ok":true,"answer":true,"by":"approver"}"#,
            r#"{"ok":true,"answer":"yes","by":"none"}"#,
            r#"{"ok":true,"answer":"yes","by":"timeout"}"#,
        ]
        .into_iter()
        .enumerate()
        {
            let sock = t.0.join(format!("bad{i}.sock"));
            let l = UnixListener::bind(&sock).unwrap();
            std::thread::spawn(move || {
                for s in l.incoming().flatten() {
                    let mut r = BufReader::new(s.try_clone().unwrap());
                    let (mut line, mut n) = (String::new(), 0);
                    while r.read_line(&mut line).unwrap_or(0) > 0 {
                        let hello = r#"{"ok":true,"scope":"chat"}"#;
                        let _ = writeln!(&s, "{}", if n == 0 { hello } else { reply });
                        n += 1;
                        line.clear();
                    }
                }
            });
            let b = open_placed(
                &spec(&base, &sock, &policy, euid()),
                |_, _| Place::Ours,
                Rules::default(),
            )
            .unwrap();
            let got = decision(&t, b.socket(), "ask");
            assert!(
                got.contains("\"permissionDecision\":\"deny\""),
                "{reply}: {got}"
            );
        }
    }

    /// Pi's call, decided by `derm gate serve` with its real daemon client on
    /// a full bridge, in an agent account's chat: refused, and allowed again
    /// when a place frees.
    #[test]
    fn log_3_pis_allowed_call_on_a_full_bridge_is_refused() {
        use crate::gate::daemon::{self, Env, ACCOUNT_CHAT, UNDER_DERM_RUN};
        let (t, base, _sock, policy, _rx) = setup();
        let sock = t.0.join("ok.sock");
        let l = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                std::thread::spawn(move || {
                    for _ in BufReader::new(s.try_clone().unwrap()).lines() {
                        let _ = writeln!(&s, r#"{{"ok":true,"scope":"chat"}}"#);
                    }
                });
            }
        });
        std::fs::write(
            &policy,
            r#"{"version":1,"rules":[{"tool":"bash","action":"allow"}]}"#,
        )
        .unwrap();
        let b = open_placed(
            &spec(&base, &sock, &policy, euid()),
            |_, _| Place::Ours,
            Rules::default(),
        )
        .unwrap();
        let env = Env::of(&[
            ("DERM_CHAT_ID", CHAT),
            ("DERM_CHAT_TOKEN", TOKEN),
            ("DERM_DAEMON_SOCKET", &b.socket().to_string_lossy()),
            ("DERM_POLICY", &policy.to_string_lossy()),
            ("HOME", &t.0.to_string_lossy()),
        ]);
        let cwd = t.0.join("w");
        let decide = || {
            let ctx = crate::gate::serve::Ctx {
                agent: "pi".into(),
                memory_state: None,
                env: env.clone(),
                cwd: cwd.clone(),
                post: &|e| daemon::post_event_kept(e, &env, &cwd),
                post_later: &|_| true,
                approve: &|r| daemon::approve(r, &env, &cwd),
                daemon_up: &|| true,
                decisions: Default::default(),
                send_decision_id: false,
            };
            let lines = concat!(
                r#"{"id":0,"op":"hello","agent":"pi","protocol":1}"#,
                "\n",
                r#"{"id":1,"op":"decide","record":false,"call":{"tool":"bash","input":{"command":"ls"}}}"#,
                "\n"
            );
            let mut out = Vec::new();
            ACCOUNT_CHAT.with(|c| c.set(Some(true)));
            UNDER_DERM_RUN.with(|c| c.set(Some(true)));
            crate::gate::serve::run(&ctx, &mut std::io::Cursor::new(lines), &mut out);
            ACCOUNT_CHAT.with(|c| c.set(None));
            UNDER_DERM_RUN.with(|c| c.set(None));
            String::from_utf8(out).unwrap()
        };
        let held: Vec<_> = (0..MAX_TO_DAEMON)
            .map(|_| {
                let s = UnixStream::connect(b.socket()).unwrap();
                writeln!(&s, "{}", hello(TOKEN)).unwrap();
                (&s).read_exact(&mut [0u8; 4]).unwrap();
                s
            })
            .collect();
        let got = decide();
        assert!(
            got.contains(r#""action":"deny""#) && got.contains("busy"),
            "{got}"
        );
        drop(held);
        std::thread::sleep(Duration::from_millis(400));
        let got = decide();
        assert!(got.contains(r#""action":"allow""#), "{got}");
    }

    /// With the chat's places taken, an ask is a deny and so is an allowed
    /// call, whose record was not taken. With no daemon behind the bridge an
    /// ask is a deny and an allowed call runs (case 86).
    #[test]
    fn ask_1_a_full_bridge_denies_and_a_daemon_that_is_down_lets_allowed_calls_run() {
        let (t, base, sock, policy, _rx) = setup();
        let deny = |got: &str| got.contains("\"permissionDecision\":\"deny\"");
        let b = open_placed(
            &spec(&base, &sock, &policy, euid()),
            |_, _| Place::Ours,
            Rules::default(),
        )
        .unwrap();
        for action in ["ask", "allow"] {
            let held: Vec<_> = (0..MAX_TO_DAEMON)
                .map(|_| {
                    let s = UnixStream::connect(b.socket()).unwrap();
                    writeln!(&s, "{}", hello(TOKEN)).unwrap();
                    (&s).read_exact(&mut [0u8; 4]).unwrap();
                    s
                })
                .collect();
            let got = decision(&t, b.socket(), action);
            assert!(deny(&got) && got.contains("busy"), "{action}: {got}");
            drop(held);
            std::thread::sleep(Duration::from_millis(400));
        }
        drop(b);
        let gone = t.0.join("no-daemon.sock");
        let b = open_placed(
            &spec(&base, &gone, &policy, euid()),
            |_, _| Place::Ours,
            Rules::default(),
        )
        .unwrap();
        let got = decision(&t, b.socket(), "ask");
        assert!(deny(&got) && got.contains("derm watch approve"), "{got}");
        let got = decision(&t, b.socket(), "allow");
        assert!(got.contains("\"permissionDecision\":\"allow\""), "{got}");
    }

    /// C25: the chat's folder says `askFallback` only where it counts for the
    /// person, and the folder goes with the chat either way.
    #[test]
    fn c25_the_bridge_carries_the_opt_in_only_where_it_counts_for_the_person() {
        let (_t, base, sock, policy, _rx) = setup();
        for own_prompt in [true, false] {
            let b = open(&Spec {
                own_prompt,
                ..spec(&base, &sock, &policy, euid())
            })
            .unwrap();
            let got = std::fs::read_to_string(b.dir().join("asks.json")).ok();
            let harness = got
                .and_then(|t| derm_core::policy::AsksFile::parse(&t))
                .is_some_and(|f| f.ask_fallback == derm_core::policy::AskFallback::Harness);
            assert_eq!(harness, own_prompt);
            let dir = b.dir().to_path_buf();
            drop(b);
            assert!(!dir.exists());
        }
    }

    /// A line the daemon answers nothing to, and one that comes a byte at a
    /// time, hold a place no longer than silence does.
    #[test]
    fn log_4_blank_and_dripping_lines_do_not_hold_a_place() {
        let (_t, base, sock, policy, _rx) = setup();
        let b = open_placed(
            &spec(&base, &sock, &policy, euid()),
            |_, _| Place::Ours,
            Rules::default(),
        )
        .unwrap();
        for drip in [&b"\x0b\n"[..], &b"x"[..]] {
            let mut s = UnixStream::connect(b.socket()).unwrap();
            writeln!(s, "{}", hello(TOKEN)).unwrap();
            if drip[0] == 0x0b {
                // An ask, answered; then lines with no reply of their own.
                writeln!(s, r#"{{"op":"approve"}}"#).unwrap();
            }
            let t0 = std::time::Instant::now();
            while s.write_all(drip).is_ok() && t0.elapsed() < 3 * IDLE {
                std::thread::sleep(Duration::from_millis(60));
            }
            assert!(t0.elapsed() < 2 * IDLE, "{drip:?}: {:?}", t0.elapsed());
        }
    }

    #[test]
    fn a_policy_that_is_a_link_or_missing_is_not_copied() {
        let (t, base, sock, policy, _rx) = setup();
        let link = t.0.join("link.json");
        std::os::unix::fs::symlink(&policy, &link).unwrap();
        let b = open(&spec(&base, &sock, &link, euid())).unwrap();
        assert!(!b.policy().exists(), "a link is not followed");
        drop(b);
        let missing = t.0.join("none.json");
        let b = open(&spec(&base, &sock, &missing, euid())).unwrap();
        assert!(!b.policy().exists());
    }

    #[test]
    fn a_base_others_can_list_or_write_or_a_link_is_refused() {
        let (t, base, sock, policy, _rx) = setup();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = open(&spec(&base, &sock, &policy, euid())).err().unwrap();
        assert!(err.contains("0711 or tighter"), "{err}");
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o711)).unwrap();
        std::fs::set_permissions(&t.0, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = open(&spec(&base, &sock, &policy, euid())).err().unwrap();
        assert!(err.contains("no one else can write"), "{err}");
        std::fs::set_permissions(&t.0, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = t.0.join("lbase");
        std::os::unix::fs::symlink(&base, &link).unwrap();
        let err = open(&spec(&link, &sock, &policy, euid())).err().unwrap();
        assert!(err.contains("not a link"), "{err}");
        let err = open(&spec(&t.0.join("absent"), &sock, &policy, euid()))
            .err()
            .unwrap();
        assert!(err.contains("tmpfiles"), "{err}");
    }

    #[test]
    fn hello_matching() {
        assert!(hello_for(hello(TOKEN).as_bytes(), TOKEN));
        assert!(hello_for(format!("{}\n", hello(TOKEN)).as_bytes(), TOKEN));
        assert!(!hello_for(hello(&TOKEN.to_uppercase()).as_bytes(), TOKEN));
        assert!(!hello_for(br#"{"op":"hello"}"#, TOKEN));
        assert!(!hello_for(
            format!(r#"{{"op":"Hello","token":"{TOKEN}"}}"#).as_bytes(),
            TOKEN
        ));
        assert!(!hello_for(
            format!(r#"{{"op":"hello","token":["{TOKEN}"]}}"#).as_bytes(),
            TOKEN
        ));
    }

    #[test]
    fn chat_ids_become_plain_folder_names() {
        assert_eq!(chat_part("derm-0123abcd"), "derm-0123abcd");
        assert_eq!(chat_part("Chat/../x"), "chat----x");
        assert_eq!(chat_part("9lives"), "_9lives");
        assert!(super::super::anchor::plain_name(&chat_part(
            &"x".repeat(80)
        )));
    }
}
