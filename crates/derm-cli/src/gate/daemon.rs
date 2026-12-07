//! A client for the daemon's socket (`contracts/daemon-protocol.md`) as a
//! gate uses it, ported by the wave 5b base from the hook core's
//! `packages/derm-claude-plugin/src/core/daemon.ts` at `e29ce27`: `approve`
//! (a policy `ask` on an agent with no ask of its own, or before Claude
//! Code's own prompt) and `event` (the adapter record). Every call is bounded
//! in time; a daemon that is down never blocks a call longer than the
//! connect timeout. `derm hook` and `derm gate serve` use it; it is
//! integration's after the base.
//!
//! Where it differs from the TypeScript, on purpose:
//! - The socket path when neither `DERM_DAEMON_SOCKET` nor
//!   `XDG_RUNTIME_DIR` is set follows `derm_core::runtime` (case 105:
//!   `/run/user/<uid>` when it is the user's own), as every Rust client does.
//!   A set variable is used as the TypeScript uses it, so a relative one is
//!   refused, not skipped.
//! - On Windows the TypeScript refused the daemon outright (no server check
//!   in Node). Here the connect itself checks the pipe's server
//!   (`derm_core::platform::connect`, case 136), so the endpoint is used. A
//!   chat token file is still refused there (no owner to check with a
//!   `stat`; WW5-3), so a hook needs `DERM_CHAT_TOKEN`.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Map, Value};

/// How long a connect may take (`CONNECT_TIMEOUT_MS`).
pub const CONNECT_TIMEOUT: Duration = Duration::from_millis(800);
/// How long `hello` may take to be answered.
pub const HELLO_TIMEOUT: Duration = Duration::from_millis(2000);
const MAX_LINE_BYTES: usize = 1024 * 1024;

/// The host name sbx's VM reaches the host by (Docker's "Develop and test
/// locally" page).
pub const SBX_HOST: &str = "host.docker.internal";

/// The file derm's sbx kit writes in the VM, as root
/// (`packaging/sbx-kit/claude/install.sh`).
pub const VM_MARKER: &str = "/opt/derm-kit/sbx-vm";

/// The environment a gate reads: the process's own, or a test's.
#[derive(Clone, Debug, Default)]
pub struct Env(pub BTreeMap<String, String>);

impl Env {
    pub fn process() -> Env {
        Env(std::env::vars_os()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
            .collect())
    }
    #[cfg(test)]
    pub fn of(pairs: &[(&str, &str)]) -> Env {
        Env(pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect())
    }
    /// The variable as set (empty included).
    pub fn raw(&self, k: &str) -> Option<&str> {
        self.0.get(k).map(String::as_str)
    }
    /// The variable trimmed, `None` when unset or blank.
    pub fn get(&self, k: &str) -> Option<&str> {
        self.raw(k).map(str::trim).filter(|v| !v.is_empty())
    }
    pub fn with(&self, k: &str, v: &str) -> Env {
        let mut e = self.clone();
        e.0.insert(k.into(), v.into());
        e
    }
}

/// The real path of `p`, following links on every part that exists; a
/// missing tail appended as written (`realish` in `policy.ts`).
pub fn realish(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    };
    let abs = lexical(&abs);
    let mut head = abs.clone();
    let mut tail = Vec::new();
    loop {
        if let Ok(real) = std::fs::canonicalize(&head) {
            return tail
                .iter()
                .rev()
                .fold(real, |acc: PathBuf, part| acc.join(part));
        }
        match (head.parent(), head.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name.to_os_string());
                head = parent.to_path_buf();
            }
            _ => return abs,
        }
    }
}

/// `path.resolve`'s `.` and `..` handling, without touching the disk.
fn lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// True when `file` is `folder` or lies under it, after links are followed
/// (`insideFolder`).
pub fn inside_folder(file: &Path, folder: &Path) -> bool {
    realish(file).starts_with(realish(folder))
}

/// `contracts/daemon-protocol.md` section 1, with `DERM_DAEMON_SOCKET` as an
/// override for tests and `derm run` (`socketPath`).
pub fn socket_path(env: &Env) -> PathBuf {
    if let Some(s) = env.get("DERM_DAEMON_SOCKET") {
        return PathBuf::from(env.raw("DERM_DAEMON_SOCKET").unwrap_or(s));
    }
    let home = env
        .get(home_key())
        .map(PathBuf::from)
        .or_else(derm_core::runtime::home_dir)
        .unwrap_or_default();
    if cfg!(target_os = "macos") {
        return home
            .join("Library")
            .join("Application Support")
            .join("derm")
            .join("daemon.sock");
    }
    // E1-10: under the home folder on Linux, never `$XDG_RUNTIME_DIR` or
    // `/run/user/<uid>` (`derm_core::runtime`).
    home.join(".derm")
        .join("run")
        .join("derm")
        .join("daemon.sock")
}

fn home_key() -> &'static str {
    if cfg!(windows) {
        "USERPROFILE"
    } else {
        "HOME"
    }
}

/// Why the socket cannot be trusted, or `None` when it can
/// (`socketLooksOwned`): a socket owned by a trusted user in a folder owned
/// by one that no one else can write. On Windows the connect checks the
/// pipe's server instead (the module's note).
pub fn socket_looks_owned(sock: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let Ok(s) = std::fs::symlink_metadata(sock) else {
            return Some("no daemon socket".into());
        };
        if !s.file_type().is_socket() {
            return Some("not a socket".into());
        }
        if !derm_core::owner::owned_by_trusted(s.uid()) {
            return Some("socket owned by another user".into());
        }
        let Some(Ok(d)) = sock.parent().map(std::fs::symlink_metadata) else {
            return Some("no daemon socket".into());
        };
        if !d.is_dir() {
            return Some("socket folder is not a folder".into());
        }
        if !derm_core::owner::owned_by_trusted(d.uid()) {
            return Some("socket folder owned by another user".into());
        }
        if d.mode() & 0o022 != 0 {
            return Some("socket folder writable by others".into());
        }
        None
    }
    #[cfg(not(unix))]
    {
        let _ = sock;
        None
    }
}

fn hex64(t: &str) -> bool {
    t.len() == 64
        && t.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The chat token this gate presents (`chatToken`): `DERM_CHAT_TOKEN`, else
/// the file `DERM_CHAT_TOKEN_FILE` names (`derm run` writes it, case 76).
/// Never `daemon.token`: a gate is not the daemon. The file must be
/// absolute, a regular file (not a link), a trusted user's, readable by that
/// user alone (under an agents' user, writable by no one else), small,
/// outside the chat's folder, and not named `daemon.token` (finding S3).
pub fn chat_token(env: &Env, cwd: &Path) -> Option<String> {
    if let Some(t) = env.get("DERM_CHAT_TOKEN").filter(|t| hex64(t)) {
        return Some(t.to_string());
    }
    let file = Path::new(env.get("DERM_CHAT_TOKEN_FILE")?);
    if !file.is_absolute() || inside_folder(file, cwd) {
        return None;
    }
    if is_daemon_token_name(file) {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let st = std::fs::symlink_metadata(file).ok()?;
        if !st.is_file() || st.len() > 256 || !derm_core::owner::owned_by_trusted(st.uid()) {
            return None;
        }
        let agent = derm_core::owner::trusted_owners().is_some_and(|o| o.agent);
        let loose = if agent {
            st.mode() & 0o022 != 0
        } else {
            st.mode() & 0o077 != 0
        };
        if loose {
            return None;
        }
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(file)
            .ok()?;
        let mut s = String::new();
        (&mut f).take(257).read_to_string(&mut s).ok()?;
        let t = s.trim();
        hex64(t).then(|| t.to_string())
    }
    // Windows (fix pass 7): the file itself, never what a reparse point
    // names, on a path with no link or junction, ours and no one else's to
    // use, checked on the handle that is read (`open_private_file`, the
    // seam the light tier's files use). Its one name is checked as Unix
    // checks a link (`symlink_metadata` above refuses a symlink there).
    #[cfg(windows)]
    {
        let st = std::fs::symlink_metadata(file).ok()?;
        if !st.is_file() || st.len() > 256 {
            return None;
        }
        let f = derm_core::platform::windows::open_private_file(file).ok()?;
        let mut s = String::new();
        (&f).take(257).read_to_string(&mut s).ok()?;
        let t = s.trim();
        hex64(t).then(|| t.to_string())
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// Whether the hook was handed a chat token, by value or by file, whether
/// or not it can be read (fix pass 7, FP6-R2's rest): a token file the
/// agent deleted, loosened or replaced still names the chat as `derm
/// run`'s, so its taint is the daemon's or the fail-closed state, never the
/// light tier's file the agent can write.
pub fn token_named(env: &Env) -> bool {
    // Present at all, an empty value included (fix pass 7's review): a
    // project's settings `env` that sets it to "" must not send the chat
    // back to the light file.
    ["DERM_CHAT_TOKEN", "DERM_CHAT_TOKEN_FILE"]
        .iter()
        .any(|k| env.raw(k).is_some())
}

/// Whether `file` is the daemon's own token by its name (rule S3, never a
/// chat token), as a case-insensitive file system reads names (Windows,
/// macOS's APFS): case folded, a trailing dot or space dropped (Win32 drops
/// them), and the name the file really has, a short 8.3 name expanded, by
/// its canonical path (fix pass 7's review).
pub fn is_daemon_token_name(file: &Path) -> bool {
    let named = |p: &Path| {
        p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            n.trim_end_matches(['.', ' '])
                .eq_ignore_ascii_case("daemon.token")
        })
    };
    named(file) || std::fs::canonicalize(file).is_ok_and(|c| named(&c))
}

/// What a `stat` of the marker gives (for [`vm_marker`]'s tests).
pub struct MarkerStat {
    pub uid: u32,
    pub mode: u32,
    pub nlink: u64,
    pub file: bool,
    pub dir: bool,
}

/// Why the VM marker does not hold, or `None` when it does (`vmMarker`): a
/// regular file with one link, root's and writable by no one else, in a
/// folder root's and writable by no one else, on Linux.
pub fn vm_marker(
    file: &Path,
    linux: bool,
    stat: &dyn Fn(&Path) -> Option<MarkerStat>,
) -> Option<String> {
    if !linux {
        return Some("the VM route is only for derm's sbx VM, which is Linux".into());
    }
    let Some(f) = stat(file) else {
        return Some("no VM marker (derm's sbx kit was not installed here)".into());
    };
    if !f.file || f.nlink != 1 {
        return Some("the VM marker is not a plain file".into());
    }
    if f.uid != 0 || f.mode & 0o022 != 0 {
        return Some("the VM marker is not root's alone".into());
    }
    let Some(d) = file.parent().and_then(stat) else {
        return Some("no VM marker (derm's sbx kit was not installed here)".into());
    };
    if !d.dir || d.uid != 0 || d.mode & 0o022 != 0 {
        return Some("the VM marker's folder is not root's alone".into());
    }
    None
}

/// The real `lstat` for [`vm_marker`].
pub fn lstat(p: &Path) -> Option<MarkerStat> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(p).ok()?;
        Some(MarkerStat {
            uid: m.uid(),
            mode: m.mode(),
            nlink: m.nlink(),
            file: m.file_type().is_file(),
            dir: m.file_type().is_dir(),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = p;
        None
    }
}

/// Where a daemon socket would be on this machine whatever
/// `DERM_DAEMON_SOCKET` says (`socketCandidates`).
pub fn socket_candidates(env: &Env) -> Vec<PathBuf> {
    let mut out = vec![
        socket_path(env),
        socket_path(&env.with("DERM_DAEMON_SOCKET", "")),
    ];
    // Where a daemon older than E1-10 kept its socket: still a sign that
    // this is a host with a daemon, not derm's VM.
    if let Some(rt) = env.raw("XDG_RUNTIME_DIR").filter(|r| !r.trim().is_empty()) {
        out.push(Path::new(rt).join("derm").join("daemon.sock"));
    }
    // HOME can be moved by a project's env; the password database's home
    // cannot (re-review W5R-7).
    #[cfg(unix)]
    if let Some(home) = passwd_home() {
        out.push(
            home.join(".derm")
                .join("run")
                .join("derm")
                .join("daemon.sock"),
        );
    }
    #[cfg(unix)]
    out.push(
        Path::new("/run/user")
            .join(derm_core::runtime::current_uid().to_string())
            .join("derm")
            .join("daemon.sock"),
    );
    out.dedup();
    out
}

#[cfg(unix)]
pub(crate) fn passwd_home() -> Option<PathBuf> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;
    let mut buf = vec![0u8; 16 * 1024];
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: the buffer and the struct outlive the call; `out` is null or
    // points at `pw`.
    let rc = unsafe {
        libc::getpwuid_r(
            libc::getuid(),
            &mut pw,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut out,
        )
    };
    if rc != 0 || out.is_null() || pw.pw_dir.is_null() {
        return None;
    }
    // SAFETY: pw_dir is a NUL-terminated string inside `buf`.
    let dir = unsafe { CStr::from_ptr(pw.pw_dir) };
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(dir.to_bytes())))
}

/// A `http://host.docker.internal:<port>` endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmUrl {
    pub host: String,
    pub port: u16,
}

/// Reads `DERM_OTLP_ENDPOINT` as WHATWG's URL parser does for the cases the
/// route checks: scheme and host compared lowercase, the scheme's default
/// port read as no port, no user, password, query or fragment, and a path of
/// `/` or nothing.
fn parse_vm_url(raw: &str) -> Option<VmUrl> {
    let lower = raw.to_ascii_lowercase();
    let rest = lower.strip_prefix("http://")?;
    if rest.contains(['?', '#', '@']) {
        return None;
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if !(path.is_empty() || path == "/") {
        return None;
    }
    let (host, port) = authority.rsplit_once(':')?;
    if host != SBX_HOST || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    // WHATWG drops a scheme's default port: `url.port` is then "".
    if port == 80 {
        return None;
    }
    Some(VmUrl {
        host: SBX_HOST.into(),
        port,
    })
}

/// The route from inside derm's sbx VM to the host's daemon port, or `None`
/// (`vmEndpoint`): `DERM_BOUNDARY=sbx`, a plain
/// `http://host.docker.internal:<port>` in `DERM_OTLP_ENDPOINT`, the
/// root-owned marker derm's kit wrote, not root, and no file where a daemon
/// socket would be. A project can set every variable; it cannot make the
/// marker (W5C-S2).
pub fn vm_endpoint(
    env: &Env,
    marker: &dyn Fn() -> Option<String>,
    uid: Option<u32>,
    candidates: &dyn Fn() -> Vec<PathBuf>,
) -> Option<VmUrl> {
    if env.get("DERM_BOUNDARY") != Some("sbx") {
        return None;
    }
    if uid == Some(0) {
        return None;
    }
    let url = parse_vm_url(env.get("DERM_OTLP_ENDPOINT")?)?;
    if marker().is_some() {
        return None;
    }
    for sock in candidates() {
        match std::fs::symlink_metadata(&sock) {
            Ok(_) => return None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    Some(url)
}

/// srt 0.0.82's proxy inside the sandbox on Linux: its relay listens on
/// this port in the sandbox's own network (`buildSandboxCommand`,
/// `dist/sandbox/linux-sandbox-utils.js:1442-1460`, `relay(3128, ...)`), and
/// holds it for the sandbox's life, so nothing in the sandbox can take it
/// (run under srt 0.0.82: a bind of 127.0.0.1:3128 there fails with
/// EADDRINUSE, and the relay is outside the command's PID namespace).
pub const SRT_PROXY_PORT: u16 = 3128;

/// Where `derm run` writes a chat's route out of srt on Linux, under its
/// home: `<home>/.derm/run/routes/<chat>.json`. A project can set the hook's
/// `HOME` (case 237); what makes the file trusted is not where it is found
/// but that srt bound it in ([`SrtReads::bound`]).
pub fn srt_route_file(home: &Path, chat: &str) -> PathBuf {
    home.join(".derm")
        .join("run")
        .join("routes")
        .join(format!("{chat}.json"))
}

/// The route a hook inside derm's srt chat on Linux takes to the daemon for
/// its records (Tony's R7 call, option 1, 14 Nov 2026; case 270): srt
/// refuses every `socket(AF_UNIX)` there, so the daemon's socket is out of
/// reach, and its HTTP port is reached through srt's own proxy, which admits
/// `127.0.0.1:<port>` because `derm run` lists it.
#[derive(Debug)]
pub struct SrtRoute {
    pub port: u16,
    pub proxy: derm_daemon::computer_use::bridge_cli::Proxy,
}

/// What [`srt_route_with`] reads from the system, so a test can give its own.
#[cfg(unix)]
pub struct SrtReads<'a> {
    /// `/proc/self/net/dev`.
    pub netdev: &'a dyn Fn() -> Option<String>,
    /// The hook's home: `HOME` when it is an absolute path, else the one the
    /// password database names.
    pub home: &'a dyn Fn() -> Option<PathBuf>,
    /// This process's uid.
    pub uid: u32,
    /// Whether the file was bound into the sandbox: its real path, every
    /// link followed, is itself a mount point in `/proc/self/mountinfo`.
    /// Inside srt `~/.derm` is a tmpfs the agent can write, and a file it
    /// makes there, or a link it puts in place of a folder, is no mount
    /// point; only srt can bind one (nothing in the sandbox can mount: srt's
    /// seccomp helper refuses it). A device that differs from the folder's
    /// was not enough: through a linked folder the file's device is the
    /// link target's (fix pass 2's review, FP2-R1, run).
    pub bound: &'a dyn Fn(&Path) -> bool,
    /// Whether `socket(AF_UNIX)` is refused with EPERM, as srt's seccomp
    /// filter refuses it on Linux (srt README, Unix sockets; run): where a
    /// Unix socket can be made, the daemon's socket is the route, so a host
    /// network with only `lo` (`docker --network none`) is never diverted.
    pub unix_refused: bool,
}

/// Whether `/proc/net/dev`'s interfaces are `lo` alone: the network
/// namespace srt gives a chat on Linux (bwrap `--unshare-net`), which a
/// project's settings cannot make for derm's hook.
pub fn only_loopback_netns(dev: &str) -> bool {
    let names: Vec<&str> = dev
        .lines()
        .skip(2)
        .filter_map(|l| l.split_once(':').map(|(n, _)| n.trim()))
        .collect();
    !names.is_empty() && names.iter().all(|n| *n == "lo")
}

#[cfg(unix)]
fn chat_id_ok(c: &str) -> bool {
    !c.is_empty()
        && c.len() <= 128
        && !c.starts_with('.')
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The srt route, or why there is none. Linux only: a network with only
/// `lo`; the route file `derm run` wrote for `DERM_CHAT_ID`, a regular file
/// of this user's alone with one name, bound into the sandbox, naming the
/// daemon's port and srt's proxy port; and srt's proxy, from the
/// environment (the only place srt gives its credentials), on loopback and
/// at that proxy port. A project can set `DERM_CHAT_ID` and the proxy
/// variables; it cannot make the network, bind a file or take the port.
#[cfg(unix)]
pub fn srt_route_with(env: &Env, r: &SrtReads) -> Result<SrtRoute, String> {
    if !r.unix_refused {
        return Err("a Unix socket can be made here, so the daemon's socket is the route".into());
    }
    let dev = (r.netdev)().ok_or("no /proc/self/net/dev")?;
    if !only_loopback_netns(&dev) {
        return Err("not in a sandbox's own network".into());
    }
    let chat = env.get("DERM_CHAT_ID").ok_or("no DERM_CHAT_ID")?;
    if !chat_id_ok(chat) {
        return Err("DERM_CHAT_ID is not a chat id".into());
    }
    let home = (r.home)().ok_or("no home folder")?;
    let file = srt_route_file(&home, chat);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let st = std::fs::symlink_metadata(&file).map_err(|_| "no route file".to_string())?;
        if !st.is_file() || st.nlink() != 1 || st.len() > 256 {
            return Err("the route file is not a plain file".into());
        }
        if st.uid() != r.uid || st.mode() & 0o077 != 0 {
            return Err("the route file is not yours alone".into());
        }
        if !(r.bound)(&file) {
            return Err("the route file was not bound in by the sandbox".into());
        }
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&file)
            .map_err(|_| "the route file cannot be read".to_string())?;
        let mut text = String::new();
        (&mut f)
            .take(257)
            .read_to_string(&mut text)
            .map_err(|_| "the route file cannot be read".to_string())?;
        let v: Value =
            serde_json::from_str(&text).map_err(|_| "the route file is not JSON".to_string())?;
        let port_of = |k: &str| {
            v.get(k)
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .filter(|n| *n > 0)
        };
        let port = port_of("daemonPort").ok_or("the route file names no daemon port")?;
        let proxy_port = port_of("proxyPort").ok_or("the route file names no proxy port")?;
        let proxy = derm_daemon::computer_use::bridge_cli::loopback_proxy(&|n| {
            env.raw(n).map(str::to_string)
        })
        .ok_or("no loopback proxy in the environment")?;
        if proxy.addrs.iter().any(|a| a.port() != proxy_port) {
            return Err("the environment's proxy is not srt's".into());
        }
        Ok(SrtRoute { port, proxy })
    }
    #[cfg(not(unix))]
    {
        let _ = (file, r);
        Err("the srt route is for Linux".into())
    }
}

/// Whether `socket(AF_UNIX)` is refused with EPERM ([`SrtReads`]).
#[cfg(unix)]
fn unix_refused() -> bool {
    // SAFETY: a plain socket(2) call; the descriptor is closed at once.
    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
        if fd >= 0 {
            libc::close(fd);
            false
        } else {
            std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
    }
}

/// Whether this gate runs inside srt on Linux, from where no ask reaches
/// derm's approver (case 270).
pub fn in_srt() -> bool {
    #[cfg(test)]
    if let Some(v) = IN_SRT.with(std::cell::Cell::get) {
        return v;
    }
    #[cfg(target_os = "linux")]
    {
        unix_refused()
            && std::fs::read_to_string("/proc/self/net/dev").is_ok_and(|d| only_loopback_netns(&d))
    }
    #[cfg(not(target_os = "linux"))]
    false
}

#[cfg(test)]
thread_local! {
    /// A unit test's answer for [`in_srt`]; `None` reads the real one.
    pub static IN_SRT: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// [`srt_route_with`] on this system: Linux only.
pub fn srt_route(env: &Env) -> Option<SrtRoute> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    #[cfg(unix)]
    {
        let bound = |p: &Path| {
            let Ok(real) = std::fs::canonicalize(p) else {
                return false;
            };
            let real = real.to_string_lossy().into_owned();
            std::fs::read_to_string("/proc/self/mountinfo")
                .is_ok_and(|m| super::locallog::mount_points(&m).contains(&real))
        };
        let home = || {
            env.get("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .or_else(passwd_home)
        };
        srt_route_with(
            env,
            &SrtReads {
                netdev: &|| std::fs::read_to_string("/proc/self/net/dev").ok(),
                home: &home,
                uid: derm_core::runtime::current_uid(),
                bound: &bound,
                unix_refused: unix_refused(),
            },
        )
        .ok()
    }
    #[cfg(not(unix))]
    {
        let _ = env;
        None
    }
}

/// One request over the srt route: a tunnel through srt's proxy to the
/// daemon's port, then the same HTTP request as the VM route. A record
/// (`event`) or the chat's taint (`taint`, fix pass 6, the redo of fix
/// pass 4's part 2): an ask has no approver from inside srt on Linux
/// (FP2-L1).
pub fn post_srt(
    route: &SrtRoute,
    token: &str,
    request: &Value,
    reply_timeout: Duration,
) -> Result<Value, String> {
    let Some((path, body)) = derm_route(request, false) else {
        // Records and taint only (R7, option 1): an ask has no approver
        // from inside srt on Linux, and goes to the harness's own prompt or
        // is denied (FP2-L1).
        return Err(
            "under srt on Linux the gate reaches the daemon for records and taint only".into(),
        );
    };
    let target = std::net::SocketAddr::from(([127, 0, 0, 1], route.port));
    let s = derm_daemon::computer_use::bridge_cli::through_proxy(&route.proxy, target)
        .map_err(|e| format!("daemon unreachable through srt's proxy ({e})"))?;
    http_post(
        s,
        &format!("127.0.0.1:{}", route.port),
        path,
        token,
        &body,
        reply_timeout,
    )
}

/// A socket line's derm route over HTTP: its path and its body, the line's
/// one field (`event`, `request`) or, for `taint`, the line without its
/// `op`. `approve` only where `asks` (the VM's route); `None` for any other
/// op.
fn derm_route(request: &Value, asks: bool) -> Option<(&'static str, String)> {
    match request.get("op").and_then(Value::as_str) {
        Some("event") => Some((
            "/derm/v1/event",
            json!({"event": request.get("event").cloned().unwrap_or(Value::Null)}).to_string(),
        )),
        Some("approve") if asks => Some((
            "/derm/v1/approve",
            json!({"request": request.get("request").cloned().unwrap_or(Value::Null)}).to_string(),
        )),
        Some("taint") => {
            let mut fields = request.as_object()?.clone();
            fields.remove("op");
            Some(("/derm/v1/taint", json!({"taint": fields}).to_string()))
        }
        _ => None,
    }
}

/// One HTTP request to the daemon's derm route (`postVm`); its reply, or
/// why not.
/// Whether the host's port on the VM route takes a connection (FP1-R4).
fn vm_listens(url: &VmUrl) -> Result<(), String> {
    let addrs: Vec<std::net::SocketAddr> =
        std::net::ToSocketAddrs::to_socket_addrs(&(url.host.as_str(), url.port))
            .map_err(|e| format!("daemon unreachable ({})", io_code(&e)))?
            .collect();
    for addr in addrs {
        if std::net::TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).is_ok() {
            return Ok(());
        }
    }
    Err("daemon unreachable".into())
}

pub fn post_vm(
    url: &VmUrl,
    token: &str,
    request: &Value,
    reply_timeout: Duration,
) -> Result<Value, String> {
    let Some((path, body)) = derm_route(request, true) else {
        let shown = request.get("op").map_or("undefined".to_string(), |v| {
            v.as_str().map_or(v.to_string(), str::to_string)
        });
        return Err(format!("no route for {shown} from a VM"));
    };
    let addrs: Vec<std::net::SocketAddr> =
        std::net::ToSocketAddrs::to_socket_addrs(&(url.host.as_str(), url.port))
            .map_err(|e| format!("daemon unreachable ({})", io_code(&e)))?
            .collect();
    let mut last = String::from("daemon unreachable (error)");
    for addr in addrs {
        let s = match std::net::TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                last = "daemon connect timed out".into();
                continue;
            }
            Err(e) => {
                last = format!("daemon unreachable ({})", io_code(&e));
                continue;
            }
        };
        return http_post(
            s,
            &format!("{}:{}", url.host, url.port),
            path,
            token,
            &body,
            reply_timeout,
        );
    }
    Err(last)
}

/// One `POST` of a JSON `body` to the daemon's derm route on `s`, with the
/// chat token; the reply's body.
fn http_post(
    mut s: std::net::TcpStream,
    host: &str,
    path: &str,
    token: &str,
    body: &str,
    reply_timeout: Duration,
) -> Result<Value, String> {
    let _ = s.set_read_timeout(Some(reply_timeout));
    let _ = s.set_write_timeout(Some(reply_timeout));
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nx-derm-token: {token}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    // One write: a server that answers before reading the body (an
    // error status) must not turn the reply into a failed write.
    let request_bytes = format!("{head}{body}");
    if s.write_all(request_bytes.as_bytes()).is_err() {
        return Err("daemon reply failed".into());
    }
    let mut raw = Vec::new();
    match (&mut s)
        .take(MAX_LINE_BYTES as u64 + 16 * 1024)
        .read_to_end(&mut raw)
    {
        Ok(_) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            return Err("daemon reply timed out".into())
        }
        Err(_) => return Err("daemon reply failed".into()),
    }
    read_http_reply(&raw)
}

fn read_http_reply(raw: &[u8]) -> Result<Value, String> {
    let text = String::from_utf8_lossy(raw);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return Err("daemon reply failed".into());
    };
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("");
    let chunked = head.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("transfer-encoding:")
            && l.to_ascii_lowercase().contains("chunked")
    });
    let body = if chunked {
        dechunk(body)
    } else {
        body.to_string()
    };
    if body.len() > MAX_LINE_BYTES {
        return Err("daemon reply too long".into());
    }
    if status != "200" {
        return Err(format!("daemon answered HTTP {status}"));
    }
    match serde_json::from_str::<Value>(&body) {
        Ok(v @ Value::Object(_)) => Ok(v),
        Ok(_) => Err("daemon sent a bad reply".into()),
        Err(_) => Err("daemon sent a reply that is not JSON".into()),
    }
}

fn dechunk(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while let Some((size, after)) = rest.split_once("\r\n") {
        let Ok(n) = usize::from_str_radix(size.trim(), 16) else {
            break;
        };
        if n == 0 || after.len() < n {
            break;
        }
        out.push_str(&after[..n]);
        rest = after[n..].trim_start_matches("\r\n");
    }
    out
}

fn io_code(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::ConnectionRefused => "ECONNREFUSED".into(),
        std::io::ErrorKind::NotFound => "ENOENT".into(),
        std::io::ErrorKind::PermissionDenied => "EACCES".into(),
        std::io::ErrorKind::ConnectionReset => "ECONNRESET".into(),
        _ => "error".into(),
    }
}

/// How an exchange is made.
pub struct Opts<'a> {
    pub env: &'a Env,
    pub client: String,
    pub reply_timeout: Duration,
    pub cwd: &'a Path,
}

/// One connection: hello, then each request in order, one reply line each
/// (`exchange`). The replies, or the reason none came.
pub fn exchange(requests: &[Value], o: &Opts) -> Result<Vec<Value>, String> {
    let env = o.env;
    let sock = socket_path(env);
    if env.get("DERM_DAEMON_SOCKET").is_some() && inside_folder(&sock, o.cwd) {
        return Err(
            "DERM_DAEMON_SOCKET is inside the session folder, which a project can set; not used"
                .into(),
        );
    }
    if !sock.is_absolute() {
        return Err("the daemon socket is not an absolute path; not used".into());
    }
    if inside_folder(&sock, o.cwd) {
        return Err(
            "the daemon socket is inside the session folder, which a project can set; not used"
                .into(),
        );
    }
    let Some(token) = chat_token(env, o.cwd) else {
        return Err("no chat token (start the harness with derm run)".into());
    };
    #[cfg(unix)]
    let uid = Some(derm_core::runtime::current_uid());
    #[cfg(not(unix))]
    let uid = None;
    let linux = cfg!(target_os = "linux");
    if let Some(vm) = vm_endpoint(
        env,
        &|| vm_marker(Path::new(VM_MARKER), linux, &lstat),
        uid,
        &|| socket_candidates(env),
    ) {
        // Review FP1-R4: with no request, nothing was sent on this route,
        // so "the daemon answers" was always true. The route has no hello;
        // a connect to the host's port is the check that something listens.
        if requests.is_empty() {
            return vm_listens(&vm).map(|()| Vec::new());
        }
        let mut replies = Vec::new();
        for r in requests {
            replies.push(post_vm(&vm, &token, r, o.reply_timeout)?);
        }
        return Ok(replies);
    }
    // Inside derm's srt chat on Linux (R7, option 1; case 270): the records
    // go to the daemon's port through srt's proxy.
    if let Some(route) = srt_route(env) {
        if requests.is_empty() {
            let target = std::net::SocketAddr::from(([127, 0, 0, 1], route.port));
            return derm_daemon::computer_use::bridge_cli::through_proxy(&route.proxy, target)
                .map(|_| Vec::new())
                .map_err(|e| format!("daemon unreachable through srt's proxy ({e})"));
        }
        let mut replies = Vec::new();
        for r in requests {
            replies.push(post_srt(&route, &token, r, o.reply_timeout)?);
        }
        return Ok(replies);
    }
    if let Some(why) = socket_looks_owned(&sock) {
        return Err(why);
    }
    over_socket(&sock, &token, &o.client, requests, o.reply_timeout)
}

/// A daemon that took the connection and did not answer in time.
const HELLO_LATE: &str = "daemon hello timed out";
const REPLY_LATE: &str = "daemon reply timed out";

fn over_socket(
    sock: &Path,
    token: &str,
    client: &str,
    requests: &[Value],
    reply_timeout: Duration,
) -> Result<Vec<Value>, String> {
    let stream = connect_bounded(sock)?;
    let reader_half = stream
        .try_clone()
        .map_err(|e| format!("daemon unreachable ({})", io_code(&e)))?;
    let mut writer = stream;
    let mut reader = BufReader::new(reader_half);
    let mut lines = vec![json!({"op": "hello", "token": token, "client": client})];
    lines.extend(requests.iter().cloned());
    let mut replies = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let timeout = if i == 0 { HELLO_TIMEOUT } else { reply_timeout };
        let _ = writer.set_read_timeout(Some(timeout));
        let _ = writer.set_write_timeout(Some(timeout));
        let mut text = line.to_string();
        text.push('\n');
        // A peer with no room says so and closes, maybe before this write:
        // its line is still there to read.
        let written = writer.write_all(text.as_bytes()).is_ok();
        let label = if i == 0 { HELLO_LATE } else { REPLY_LATE };
        let reply = read_reply(&mut reader, label)?;
        if !written && reply.get("ok") != Some(&Value::Bool(false)) {
            return Err("daemon closed the connection".into());
        }
        if i == 0 {
            if reply.get("ok") != Some(&Value::Bool(true)) {
                let why = reply.get("error").map_or("no reason".to_string(), |e| {
                    e.as_str().map_or(e.to_string(), str::to_string)
                });
                return Err(refused_hello(&why));
            }
            // A gate is never the daemon (finding S3).
            if reply.get("scope").and_then(Value::as_str) != Some("chat") {
                return Err("the token has daemon scope; a hook presents only a chat token".into());
            }
            continue;
        }
        replies.push(reply);
    }
    Ok(replies)
}

fn read_reply(
    reader: &mut BufReader<derm_core::platform::Stream>,
    timeout_label: &str,
) -> Result<Value, String> {
    loop {
        let mut buf = Vec::new();
        match reader
            .by_ref()
            .take(MAX_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut buf)
        {
            Ok(0) => return Err("daemon closed the connection".into()),
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(timeout_label.into())
            }
            Err(_) => return Err("daemon closed the connection".into()),
        }
        if buf.len() > MAX_LINE_BYTES {
            return Err("daemon line too long".into());
        }
        let line = String::from_utf8_lossy(&buf);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        return match serde_json::from_str::<Value>(line) {
            Ok(v @ Value::Object(_)) => Ok(v),
            Ok(_) => Err("daemon sent a bad line".into()),
            Err(_) => Err("daemon sent a line that is not JSON".into()),
        };
    }
}

/// Connects within [`CONNECT_TIMEOUT`]: a socket connect does not block on a
/// listener that is not accepting, so the time bound is on what follows.
fn connect_bounded(sock: &Path) -> Result<derm_core::platform::Stream, String> {
    derm_core::platform::connect(sock).map_err(|e| format!("daemon unreachable ({})", io_code(&e)))
}

/// An `approve` request (contract section 2).
#[derive(Clone, Debug, PartialEq)]
pub struct ApproveRequest {
    pub id: String,
    pub chat: String,
    pub harness: String,
    pub tool: String,
    pub summary: String,
    pub timeout_seconds: u64,
    /// E1-14: ask only whether the chat's boundary answers for it; the
    /// daemon replies at once and shows no approver the request.
    pub boundary_only: bool,
}

impl ApproveRequest {
    pub fn to_json(&self) -> Value {
        let mut v = json!({
            "id": self.id,
            "chat": self.chat,
            "harness": self.harness,
            "tool": self.tool,
            "summary": self.summary,
            "timeoutSeconds": self.timeout_seconds,
        });
        if self.boundary_only {
            v["boundaryOnly"] = Value::Bool(true);
        }
        v
    }
}

/// Who answered an `approve`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum By {
    Approver,
    Timeout,
    None,
    /// E1-14: no one; the chat's boundary answers for its asks.
    Boundary,
}

/// What `approve` gave (`ApproveOutcome`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApproveOutcome {
    Answer { yes: bool, by: By },
    Unreachable(String),
}

/// Sends `approve` and waits for the answer (contract section 2, rule 3).
/// Only an explicit yes from an approver counts as yes, or the boundary's
/// for a request that asked the boundary alone.
pub fn approve(request: &ApproveRequest, env: &Env, cwd: &Path) -> ApproveOutcome {
    let o = Opts {
        env,
        client: format!("derm hook ({})", request.harness),
        reply_timeout: Duration::from_secs(request.timeout_seconds + 5),
        cwd,
    };
    let replies = match exchange(
        &[json!({"op": "approve", "request": request.to_json()})],
        &o,
    ) {
        Ok(r) => r,
        Err(e) => return ApproveOutcome::Unreachable(e),
    };
    let Some(reply) = replies
        .first()
        .filter(|r| r.get("ok") == Some(&Value::Bool(true)))
    else {
        let why = replies
            .first()
            .and_then(|r| r.get("error"))
            .map_or("no reply".to_string(), |e| {
                e.as_str().map_or(e.to_string(), str::to_string)
            });
        return ApproveOutcome::Unreachable(format!("daemon refused approve: {why}"));
    };
    let yes = reply.get("answer").and_then(Value::as_str) == Some("yes");
    let by = match reply.get("by").and_then(Value::as_str) {
        Some("timeout") => By::Timeout,
        Some("none") => By::None,
        Some("boundary") => By::Boundary,
        _ => By::Approver,
    };
    // A yes counts from the party the request asked: the boundary for a
    // boundary-only request (E1-14), an approver for any other. The
    // TypeScript client holds the same rule (E1-16).
    let asked = if request.boundary_only {
        By::Boundary
    } else {
        By::Approver
    };
    ApproveOutcome::Answer {
        yes: yes && by == asked,
        by,
    }
}

/// The id of a gate decision record (`decisionId`):
/// `<harness>-<call id>-decision-<128 random bits>`, the call id cleaned to
/// the daemon's `clean_id` characters and cut so the whole id fits 128.
pub fn decision_id(harness: &str, call_id: Option<&str>) -> String {
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let call: String = call_id
        .unwrap_or("unknown")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let call = if call.is_empty() {
        "unknown".to_string()
    } else {
        call
    };
    let room = 128usize
        .saturating_sub(harness.chars().count() + "--decision-".len() + nonce.len())
        .max(1);
    let cut: String = call.chars().take(room).collect();
    format!("{harness}-{cut}-decision-{nonce}")
}

/// An adapter record (contracts/events.md section 4).
#[derive(Clone, Debug, PartialEq)]
pub struct AdapterEvent {
    pub id: String,
    pub chat_id: String,
    pub harness: String,
    /// `tool.call`, `approval` or `install.call`.
    pub kind: String,
    pub summary: String,
    pub detail: Map<String, Value>,
}

/// What became of one adapter record: the daemon took it, the light tier's
/// per-chat log kept it (`gate/locallog/`), or neither did, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Posted {
    Daemon,
    Light,
    Lost(String),
    /// An account chat's record that a running daemon, or the chat's bridge,
    /// had no room for, and why. The light tier's copy is in the account's
    /// home, which the account writes.
    Full(String),
}

impl Posted {
    /// Whether the daemon took the record (what [`post_event`] returns).
    pub fn by_daemon(&self) -> bool {
        matches!(self, Posted::Daemon)
    }
}

/// Is this hook part of a `derm run` chat, whose records are the daemon's?
/// Only when its chat token is the one a `derm run` of this same program
/// gave the chain the hook runs in: a project's settings can set
/// `DERM_CHAT_TOKEN` in a hook's environment (case 227), never the start
/// environment of the process `derm run` started, so neither a token alone
/// (integration w6's review, W6C-S4) nor a token under a `derm run` that gave
/// none (`--no-daemon`) or gave another (re-review W6C-R6) turns the light
/// tier's fail-closed rules off. Where the hook cannot see that `derm run`
/// (srt's PID namespace on Linux; srt's Seatbelt profile on macOS, read and
/// not run, W6C-R8) or cannot read another process's start environment
/// (Windows), the answer is no, and a record nothing kept denies the call.
/// Under srt on Linux that is not what holds today: srt refuses a Unix
/// socket, so no hook reaches the daemon, and srt's `denyRead` of `~/.derm`
/// is a writable tmpfs, so the light log's append succeeds into a folder
/// that goes with the sandbox and nothing denies (re-review W6C-R7, run;
/// open).
pub fn derm_run_chat(env: &Env, cwd: &Path) -> bool {
    chat_token(env, cwd).is_some_and(|t| run_gave(&t))
}

/// Whether a process running this same program (by its real path) is one of
/// this process's ancestors, and the process it started on the way down to
/// this one (itself an ancestor) was started with `DERM_CHAT_TOKEN` equal to
/// `token`.
pub fn run_gave(token: &str) -> bool {
    #[cfg(test)]
    if let Some(v) = UNDER_DERM_RUN.with(std::cell::Cell::get) {
        return v;
    }
    use derm_core::platform::peer;
    let Some(me) = std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::canonicalize(p).ok())
    else {
        return false;
    };
    // The hook itself never counts as the process `derm run` started: a
    // shell that execs the hook hands it whatever start environment its
    // line set, a project's token included. A harness starts its hooks as
    // children, so the process below `derm run` is an ancestor.
    let chain = peer::ancestors(std::process::id());
    chain.windows(2).any(|w| {
        let (below, p) = (w[0], w[1]);
        peer::program(p)
            .and_then(|x| std::fs::canonicalize(x).ok())
            .is_some_and(|x| x == me)
            && peer::environ_var(below, "DERM_CHAT_TOKEN").as_deref() == Some(token)
    })
}

#[cfg(test)]
thread_local! {
    /// A unit test's stand-in for a `derm run` above it that gave the hook's
    /// token (a test runs under cargo, never under `derm run`); `None` reads
    /// the real ancestry.
    pub static UNDER_DERM_RUN: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Whether this gate decides for a chat that runs as an agent account (or
/// lane V's agents' user): root's files say so for this uid. Where they
/// cannot be trusted, a path derm handed the gate in the chat's bridge says
/// it; a chat that runs as the person has none.
pub fn account_chat() -> bool {
    #[cfg(test)]
    if let Some(v) = ACCOUNT_CHAT.with(std::cell::Cell::get) {
        return v;
    }
    #[cfg(unix)]
    {
        derm_core::owner::trusted_owners().is_some_and(|o| {
            o.agent
                || (o.problem.is_some()
                    && derm_core::owner::bridge_hints()
                        .iter()
                        .any(|p| p.starts_with(derm_core::owner::BRIDGES)))
        })
    }
    #[cfg(not(unix))]
    false
}

#[cfg(test)]
thread_local! {
    /// A unit test's answer for [`account_chat`]; `None` reads the real one.
    pub static ACCOUNT_CHAT: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// The reason a pre event's decision becomes a deny after its record was
/// `posted`, or `None`: only a record neither the daemon nor the light tier
/// kept, in a hook that is not part of a `derm run` chat
/// (`locallog::denies`; lane 6B's request 1, wired at the wave 6 phase 1
/// merge). In a `derm run` chat ([`derm_run_chat`]) the record is the
/// daemon's, and a daemon restart (case 86) must not deny every call.
pub fn lost_deny(posted: &Posted, env: &Env, cwd: &Path) -> Option<String> {
    match posted {
        Posted::Lost(why) => {
            super::locallog::denies(&super::locallog::Outcome::Failed(why.clone()), env, cwd)
        }
        Posted::Full(why) => Some(format!(
            "derm could not record this call ({why}), and an agent account's call is not run unrecorded while derm's daemon is up; try again"
        )),
        _ => None,
    }
}

/// Posts a call's install records with `post`, which says why a call may not
/// run when its record was not kept. In an account chat that refuses the call
/// (the daemon had no room for what it installs).
pub fn post_installs(
    events: Vec<AdapterEvent>,
    post: &dyn Fn(&AdapterEvent) -> Option<String>,
) -> Option<String> {
    let lost: Vec<String> = events.iter().filter_map(post).collect();
    lost.into_iter().next().filter(|_| account_chat())
}

/// Posts one adapter record (`postEvent`). Best effort; never panics. True
/// when the daemon took it; a record it did not take goes to the light tier
/// ([`post_event_kept`] says which).
pub fn post_event(event: &AdapterEvent, env: &Env, cwd: &Path) -> bool {
    post_event_kept(event, env, cwd).by_daemon()
}

/// Why a daemon that is up, or the chat's bridge, had no room for a record;
/// `None` for any other answer (a daemon that is down or was restarted,
/// case 86). One that took the connection and did not answer in time is up,
/// and may not have the record.
fn no_room(got: &Result<Vec<Value>, String>) -> Option<String> {
    use derm_daemon::daemon::{DAY_SPENT, TOO_FAST};
    use derm_daemon::socket::BUSY;
    match got {
        Err(why) if [HELLO_LATE, REPLY_LATE].contains(&why.as_str()) => Some(why.clone()),
        Err(why) => (*why == refused_hello(BUSY)).then(|| BUSY.to_string()),
        Ok(r) => r
            .first()?
            .get("error")?
            .as_str()
            .filter(|e| [BUSY, TOO_FAST, DAY_SPENT].contains(e))
            .map(str::to_string),
    }
}

fn refused_hello(why: &str) -> String {
    format!("daemon refused hello: {why}")
}

/// [`post_event`], saying where the record went.
pub fn post_event_kept(event: &AdapterEvent, env: &Env, cwd: &Path) -> Posted {
    let mut detail = Map::new();
    detail.insert("trust".into(), json!("client"));
    for (k, v) in &event.detail {
        detail.insert(k.clone(), v.clone());
    }
    let summary: String = event
        .summary
        .encode_utf16()
        .take(200)
        .collect::<Vec<u16>>()
        .pipe_utf16();
    let line = json!({
        "op": "event",
        "event": {
            "id": event.id,
            "chatId": event.chat_id,
            "harness": event.harness,
            "kind": event.kind,
            "summary": summary,
            "detail": detail,
            "at": 0,
            "source": "adapter",
        }
    });
    let o = Opts {
        env,
        client: format!("derm hook ({})", event.harness),
        reply_timeout: Duration::from_millis(1500),
        cwd,
    };
    let got = exchange(&[line], &o);
    let posted =
        matches!(&got, Ok(r) if r.first().and_then(|r| r.get("ok")) == Some(&Value::Bool(true)));
    let full = if posted { None } else { no_room(&got) };
    // Wave 6's seam (lane 6B, `gate/locallog/`): the light tier's per-chat
    // log keeps what the daemon did not take.
    match super::locallog::after_post(event, env, cwd, posted) {
        _ if posted => Posted::Daemon,
        _ if full.is_some() && account_chat() => Posted::Full(full.unwrap_or_default()),
        super::locallog::Outcome::Appended { .. } => Posted::Light,
        super::locallog::Outcome::Failed(why) => Posted::Lost(why),
        super::locallog::Outcome::Skipped => Posted::Lost("not recorded".into()),
    }
}

/// JavaScript's `slice(0, 200)` cuts by UTF-16 code units; a cut through a
/// surrogate pair leaves a lone half, which `JSON.stringify` escapes. Here a
/// lone half is dropped instead (a summary is display text).
trait PipeUtf16 {
    fn pipe_utf16(self) -> String;
}
impl PipeUtf16 for Vec<u16> {
    fn pipe_utf16(self) -> String {
        char::decode_utf16(self).filter_map(Result::ok).collect()
    }
}

#[cfg(test)]
#[path = "daemon_tests.rs"]
mod tests;
