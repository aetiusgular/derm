//! Whose files the gate trusts, ported by the wave 5b base from the hook
//! core's `packages/derm-claude-plugin/src/core/owner.ts` at `e29ce27` (wave 5
//! lane V, S2 part c; rules cases 53 and 125).
//!
//! A gate trusts its policy, the daemon's socket and its chat token only
//! when they are owned by the right user. Run as the person, that is the
//! person's own uid. Run as an agents' user (`derm run` starts the harness as
//! a second local user, `packaging/linux/agent-user/`), it is the person that
//! user works for, and never the agents' user itself: anything the agent
//! owns, the agent could have written. Which uid is an agents' user, and for
//! whom, comes from `/etc/derm/agent-users.json`, trusted only when root owns
//! every part of its path and no one else can write it (the rule
//! `crates/derm-cli/src/run/user/anchor.rs` applies). A file there that
//! cannot be trusted or read makes the gate trust no one, so every call
//! asks: a broken root file is never read as "no agents' user".
//!
//! Windows has no uid; there [`trusted_owners`] is `None` and every owner
//! check is made by the file's access list instead (`platform::windows`).

use serde_json::Value;

/// The anchor file (`ANCHOR` in `owner.ts`). On macOS, by the path with
/// no link in it: `/etc` is a link to `private/etc` there, and
/// [`read_anchor`] refuses a link anywhere on the path (G2a line 6, bridge
/// note section 3, L-3).
#[cfg(not(target_os = "macos"))]
pub const ANCHOR: &str = "/etc/derm/agent-users.json";
#[cfg(target_os = "macos")]
pub const ANCHOR: &str = "/private/etc/derm/agent-users.json";
/// The agent accounts' file (`plans/parallel_build_accounts.md` section 2;
/// `derm-cli`'s `run/user/accounts.rs` reads it whole for `derm run`). On
/// macOS the registry the installer writes (`agents::macos::install`).
#[cfg(not(target_os = "macos"))]
pub const ACCOUNTS: &str = "/etc/derm/agents.json";
#[cfg(target_os = "macos")]
pub const ACCOUNTS: &str = "/private/etc/derm/agents.json";
/// Where root's install makes one bridge base per person,
/// `/run/derm-agent/<the person's uid>`, 0711 and the person's
/// (`packaging/linux/agent-user/install-account.sh`, its tmpfiles line). On
/// macOS `/private/var/lib/derm/bridges/<uid>`, made by
/// `packaging/macos/agent-user/install.sh` (G2a line 6).
#[cfg(not(target_os = "macos"))]
pub const BRIDGES: &str = "/run/derm-agent";
#[cfg(target_os = "macos")]
pub const BRIDGES: &str = "/private/var/lib/derm/bridges";
/// The anchor's size cap, read only by [`read_anchor`] (Unix).
#[cfg(unix)]
const MAX_BYTES: u64 = 64 * 1024;

/// Whose files this process trusts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owners {
    /// The uids whose files this gate trusts; empty trusts no one.
    pub uids: Vec<u32>,
    /// True when this process is an agents' user.
    pub agent: bool,
    pub problem: Option<String>,
}

fn none(agent: bool, problem: String) -> Owners {
    Owners {
        uids: Vec::new(),
        agent,
        problem: Some(problem),
    }
}

/// Lane PG's request PG-2: how a file owned by `uid` shows to this process.
/// In the user namespace of derm's mount layer (bubblewrap, run as an agent
/// account, maps that account's uid alone: `write_uid_gid_map`,
/// `bubblewrap.c:956-997` at v0.11.1) every owner the namespace does not
/// map, root and the person included, shows the overflow uid
/// (`/proc/sys/kernel/overflowuid`; user_namespaces(7), "Unmapped user and
/// group IDs"). Everywhere else the map is the identity and this is `uid`.
/// No process in the namespace can make a file show the overflow uid (it
/// can chown only to mapped ids), so a file that shows it is owned by
/// someone other than the account: the gate's checks compare with what
/// root and the person show as, and still refuse every file of the
/// account's.
#[cfg(unix)]
pub fn seen_uid(uid: u32) -> u32 {
    let map = std::fs::read_to_string("/proc/self/uid_map").ok();
    let overflow = std::fs::read_to_string("/proc/sys/kernel/overflowuid")
        .ok()
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(65534);
    // SAFETY: geteuid takes nothing and cannot fail.
    let me = unsafe { libc::geteuid() };
    seen_uid_in(uid, me, map.as_deref(), overflow)
}

/// What a file owned by `uid` (another user than this process) shows as,
/// or `None` when this process's own uid shows the same, so the two cannot
/// be told apart (an account whose uid is the overflow uid): every check
/// that asks for `uid` then refuses.
#[cfg(unix)]
pub fn seen_other(uid: u32) -> Option<u32> {
    // SAFETY: geteuid takes nothing and cannot fail.
    let me = unsafe { libc::geteuid() };
    seen_other_with(uid, me, seen_uid(uid))
}

/// [`seen_other`] with this process's uid and `uid`'s shown owner given.
pub fn seen_other_with(uid: u32, me: u32, shown: u32) -> Option<u32> {
    (uid == me || shown != me).then_some(shown)
}

/// [`seen_uid`] with this process's uid `me` given. Review P2R-1: with
/// `--dev`, unprivileged bubblewrap nests a second user namespace
/// (`bubblewrap.c:3285-3297, 3450-3489` at v0.11.1), so the inner
/// `uid_map` reads "<uid> 0 1": its outside column is the middle
/// namespace's, not the initial one's, and reading it as the initial
/// namespace's mapped root onto the account. A map of one line that maps
/// `me` alone is that shape, nested or not: only `me` shows as itself and
/// every other owner shows the overflow uid. Second review F1: any other
/// map (a container's ranged map: LXD, Docker's userns-remap, rootless
/// podman) is not derm's layer, and the uids derm compares (from the
/// registry and the passwd file) are already that namespace's own, so they
/// are read as they are.
pub fn seen_uid_in(uid: u32, me: u32, map: Option<&str>, overflow: u32) -> u32 {
    if let Some(m) = map {
        let lines: Vec<Vec<u64>> = m
            .lines()
            .map(|l| {
                l.split_whitespace()
                    .filter_map(|w| w.parse().ok())
                    .collect()
            })
            .filter(|f: &Vec<u64>| !f.is_empty())
            .collect();
        if let [f] = &lines[..] {
            if let [inside, _, 1] = f[..] {
                if inside == u64::from(me) {
                    return if uid == me { me } else { overflow };
                }
            }
        }
    }
    uid
}

/// [`seen_uid`] for a given `uid_map` text (`None`: no map, the identity)
/// and overflow uid, read as one level of namespace. Not used for derm's
/// checks since the second review's F1 (kept for its tests).
pub fn seen_uid_with(uid: u32, map: Option<&str>, overflow: u32) -> u32 {
    let Some(map) = map else { return uid };
    for line in map.lines() {
        let f: Vec<u64> = line
            .split_whitespace()
            .filter_map(|w| w.parse().ok())
            .collect();
        if let [inside, outside, count] = f[..] {
            let u = u64::from(uid);
            if u >= outside && u - outside < count {
                return u32::try_from(inside + (u - outside)).unwrap_or(overflow);
            }
        }
    }
    overflow
}

/// What an anchor's text says about `uid` (`ownersFor`). `text` `None`: no
/// file.
pub fn owners_for(uid: u32, text: Option<&str>) -> Owners {
    let Some(text) = text else {
        return Owners {
            uids: vec![uid],
            agent: false,
            problem: None,
        };
    };
    let Ok(parsed) = serde_json::from_str::<Value>(text) else {
        return none(false, format!("{ANCHOR} is not JSON"));
    };
    let agents = match (&parsed, parsed.get("version"), parsed.get("agents")) {
        (Value::Object(_), Some(v), Some(Value::Array(a))) if v.as_f64() == Some(1.0) => a,
        _ => return none(false, format!("{ANCHOR} is not version 1")),
    };
    // JavaScript's Number.isInteger: an integer value, written as a JSON
    // number (1.0 counts, "1" does not).
    let int = |v: Option<&Value>| -> Option<i64> {
        let f = v?.as_f64()?;
        (f.fract() == 0.0 && f.is_finite()).then_some(f as i64)
    };
    let mut mine = Vec::new();
    for e in agents {
        if !e.is_object() {
            return none(false, format!("{ANCHOR} has an entry without numeric uids"));
        }
        let (Some(a), Some(o)) = (int(e.get("uid")), int(e.get("ownerUid"))) else {
            return none(false, format!("{ANCHOR} has an entry without numeric uids"));
        };
        if a == i64::from(uid) {
            mine.push(o);
        }
    }
    match mine.as_slice() {
        [] => Owners {
            uids: vec![uid],
            agent: false,
            problem: None,
        },
        [owner] => {
            if *owner == i64::from(uid) || *owner == 0 || u32::try_from(*owner).is_err() {
                none(
                    true,
                    format!("{ANCHOR} names an owner that separates nothing"),
                )
            } else {
                Owners {
                    uids: vec![*owner as u32],
                    agent: true,
                    problem: None,
                }
            }
        }
        _ => none(
            true,
            format!("{ANCHOR} names uid {uid} for more than one owner"),
        ),
    }
}

/// Review R2 (P fix 2): whose files the gate trusts when this process is an
/// agent account (`/etc/derm/agents.json`, the accounts build), or `None`
/// when it is not one. An account's chats write its own files, the project
/// home's settings included, so the account never trusts its own uid (nor
/// any account's): before this it did, since the accounts are not in
/// `agent-users.json`, and a project home's `~/.claude/settings.json` could
/// name a policy the chat wrote (`DERM_POLICY`) and have the next chat's gate
/// apply it. An account trusts the people whose bridge bases root's install
/// made (`bridges`: the owners of `/run/derm-agent/<uid>`, [`bridge_owners`]):
/// the bridge's policy copy, socket and token file are theirs
/// (`run/user/bridge.rs`), and an account cannot write as a person. A file
/// it cannot read whole trusts no one, so every call asks. `text` is the
/// accounts file's text, `None` when there is none.
pub fn owners_for_account(uid: u32, text: Option<&str>, bridges: &[u32]) -> Option<Owners> {
    let text = text?;
    let parsed: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(_) => return Some(none(true, format!("{ACCOUNTS} is not JSON"))),
    };
    let list = match (parsed.get("version"), parsed.get("accounts")) {
        (Some(v), Some(Value::Array(a))) if v.as_u64() == Some(1) => a,
        _ => return Some(none(true, format!("{ACCOUNTS} is not version 1"))),
    };
    let mut uids = Vec::new();
    for a in list {
        match a
            .get("uid")
            .and_then(Value::as_u64)
            .and_then(|u| u32::try_from(u).ok())
        {
            Some(u) => uids.push(u),
            None => {
                return Some(none(
                    true,
                    format!("{ACCOUNTS} has an account without a uid"),
                ))
            }
        }
    }
    if !uids.contains(&uid) {
        return None;
    }
    let people: Vec<u32> = bridges
        .iter()
        .copied()
        .filter(|b| *b != 0 && !uids.contains(b))
        .collect();
    if people.is_empty() {
        return Some(none(
            true,
            format!("no bridge folder under {BRIDGES} names the person this account works for"),
        ));
    }
    Some(Owners {
        uids: people,
        agent: true,
        problem: None,
    })
}

/// The owners of `<root>/<uid>` folders that name their own owner, are not
/// links and are closed to group and other writes, with `root` itself a
/// folder of `trusted`'s that no one else can write (tests pass their own
/// root and owner; outside them `/run/derm-agent` and 0). Accounts are
/// dropped by the caller.
#[cfg(unix)]
pub fn bridge_owners(root: &std::path::Path, trusted: u32) -> Vec<u32> {
    use std::os::unix::fs::MetadataExt;
    let ok_root = std::fs::symlink_metadata(root)
        .is_ok_and(|m| m.is_dir() && Some(m.uid()) == seen_other(trusted) && m.mode() & 0o022 == 0);
    if !ok_root {
        return Vec::new();
    }
    let Ok(rd) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut out: Vec<u32> = rd
        .flatten()
        .filter_map(|e| {
            let n: u32 = e.file_name().to_str()?.parse().ok()?;
            let m = std::fs::symlink_metadata(e.path()).ok()?;
            (m.is_dir() && Some(m.uid()) == seen_other(n) && m.mode() & 0o022 == 0).then_some(n)
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// BT-11 (P box test, high): [`bridge_owners`], with the bridge folders the
/// gate was handed (`hints`: the paths in `DERM_POLICY`,
/// `DERM_DAEMON_SOCKET` and `DERM_CHAT_TOKEN_FILE`) as candidates too. Inside
/// an account chat's Landlock domain `root` cannot be listed (the domain
/// grants `READ_DIR` only on the chat's own bridge folder; run on the box,
/// step 11), but a path's metadata can still be read (the Warning under the
/// filesystem access rights, `include/uapi/linux/landlock.h:493-500` at
/// torvalds/linux `f93eb7c`: "It is currently not possible to restrict ...
/// stat(2)"; R3-11), so a hint's
/// first part under `root` names a candidate, checked as a listed one is:
/// `root` a folder of `trusted`'s no one else can write, the candidate a
/// folder, not a link, named by its own owner's uid, closed to group and
/// other writes. A hint can only name a base that root's install made for
/// its owner, which listing would have found too, so it widens nothing; one
/// that is not under `root`, or whose first part is not a plain number,
/// names no one.
#[cfg(unix)]
pub fn bridge_owners_for(
    root: &std::path::Path,
    trusted: u32,
    hints: &[&std::path::Path],
) -> Vec<u32> {
    use std::os::unix::fs::MetadataExt;
    let ok_root = std::fs::symlink_metadata(root)
        .is_ok_and(|m| m.is_dir() && Some(m.uid()) == seen_other(trusted) && m.mode() & 0o022 == 0);
    if !ok_root {
        return Vec::new();
    }
    let mut out = bridge_owners(root, trusted);
    for h in hints {
        let Ok(rel) = h.strip_prefix(root) else {
            continue;
        };
        let Some(std::path::Component::Normal(first)) = rel.components().next() else {
            continue;
        };
        let Some(n) = first
            .to_str()
            .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|t| t.parse::<u32>().ok())
        else {
            continue;
        };
        let ok = std::fs::symlink_metadata(root.join(first))
            .is_ok_and(|m| m.is_dir() && Some(m.uid()) == seen_other(n) && m.mode() & 0o022 == 0);
        if ok {
            out.push(n);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The variables whose paths name the chat's bridge folder.
pub const HINTS: [&str; 3] = ["DERM_POLICY", "DERM_DAEMON_SOCKET", "DERM_CHAT_TOKEN_FILE"];

#[cfg(unix)]
static STARTED_WITH: std::sync::OnceLock<Vec<std::path::PathBuf>> = std::sync::OnceLock::new();

/// What [`bridge_hints`] gives from now on: a gate sets the [`HINTS`] its
/// harness was started with, before it asks for [`trusted_owners`].
#[cfg(unix)]
pub fn set_bridge_hints(paths: Vec<std::path::PathBuf>) {
    let _ = STARTED_WITH.set(paths);
}

/// The paths a gate was handed that sit in a bridge folder (BT-11).
#[cfg(unix)]
pub fn bridge_hints() -> Vec<std::path::PathBuf> {
    if let Some(p) = STARTED_WITH.get() {
        return p.clone();
    }
    HINTS
        .iter()
        .filter_map(std::env::var_os)
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .collect()
}

/// What reading the anchor gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Anchor {
    /// No file: no agents' user on this machine.
    Absent,
    Text(String),
    /// The file is there and cannot be trusted or read.
    Problem(String),
}

/// The anchor's text, `Absent`, or why it cannot be trusted (`readAnchor`).
/// `from` and `trusted` are for tests: outside them every part of the path
/// from `/` must be root's.
#[cfg(unix)]
pub fn read_anchor(file: &std::path::Path, from: &std::path::Path, trusted: u32) -> Anchor {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let shown = file.display();
    match std::fs::symlink_metadata(file) {
        Ok(_) => {}
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                || e.raw_os_error() == Some(libc::ENOTDIR) =>
        {
            return Anchor::Absent
        }
        Err(_) => return Anchor::Problem(format!("{shown} cannot be read")),
    }
    let Ok(rel) = file.strip_prefix(from) else {
        return Anchor::Problem(format!("{shown} is not under {}", from.display()));
    };
    let mut parts = vec![from.to_path_buf()];
    let mut at = from.to_path_buf();
    for c in rel.components() {
        at.push(c);
        parts.push(at.clone());
    }
    for p in &parts {
        let Ok(m) = std::fs::symlink_metadata(p) else {
            return Anchor::Problem(format!("{} cannot be read", p.display()));
        };
        if m.file_type().is_symlink() {
            return Anchor::Problem(format!("{} is a link", p.display()));
        }
        if Some(m.uid()) != seen_other(trusted) {
            return Anchor::Problem(format!("{} is not owned by uid {trusted}", p.display()));
        }
        if m.mode() & 0o022 != 0 {
            return Anchor::Problem(format!("{} can be written by group or others", p.display()));
        }
    }
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(file);
    let Ok(f) = opened else {
        return Anchor::Problem(format!("{shown} cannot be read"));
    };
    let Ok(m) = f.metadata() else {
        return Anchor::Problem(format!("{shown} cannot be read"));
    };
    if !m.is_file() || m.len() > MAX_BYTES {
        return Anchor::Problem(format!("{shown} is not a small regular file"));
    }
    let mut buf = Vec::new();
    if (&f).take(MAX_BYTES).read_to_end(&mut buf).is_err() {
        return Anchor::Problem(format!("{shown} cannot be read"));
    }
    Anchor::Text(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(unix)]
static OWNERS: std::sync::Mutex<Option<Owners>> = std::sync::Mutex::new(None);

#[cfg(unix)]
thread_local! {
    /// What [`set_owners_for_test`] set, for this thread alone.
    static OWNERS_FOR_TEST: std::cell::RefCell<Option<Owners>> =
        const { std::cell::RefCell::new(None) };
}

/// This process's trusted owners, read once (`trustedOwners`). `None` where
/// the system keeps no uids (Windows).
#[cfg(unix)]
pub fn trusted_owners() -> Option<Owners> {
    if let Some(o) = OWNERS_FOR_TEST.with(|o| o.borrow().clone()) {
        return Some(o);
    }
    let mut cached = OWNERS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(o) = cached.as_ref() {
        return Some(o.clone());
    }
    // SAFETY: getuid has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    let o = match read_anchor(std::path::Path::new(ANCHOR), std::path::Path::new("/"), 0) {
        Anchor::Absent => owners_for(uid, None),
        Anchor::Text(t) => owners_for(uid, Some(&t)),
        Anchor::Problem(p) => none(false, p),
    };
    // Review R2: an agent account, unless lane V's file already placed this
    // uid (as an agents' user) or refused.
    let o = if o.agent || o.problem.is_some() {
        o
    } else {
        match read_anchor(std::path::Path::new(ACCOUNTS), std::path::Path::new("/"), 0) {
            Anchor::Absent => o,
            Anchor::Text(t) => owners_for_account(
                uid,
                Some(&t),
                &bridge_owners_for(
                    std::path::Path::new(BRIDGES),
                    0,
                    &bridge_hints()
                        .iter()
                        .map(|p| p.as_path())
                        .collect::<Vec<_>>(),
                ),
            )
            .unwrap_or(o),
            Anchor::Problem(p) => none(false, p),
        }
    };
    *cached = Some(o.clone());
    Some(o)
}

#[cfg(not(unix))]
pub fn trusted_owners() -> Option<Owners> {
    None
}

/// Whether this process runs as an agent account ([`ACCOUNTS`]) and not as
/// lane V's agents' user ([`ANCHOR`]).
#[cfg(unix)]
pub fn is_account() -> bool {
    // SAFETY: getuid has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    let agents_user = match read_anchor(std::path::Path::new(ANCHOR), std::path::Path::new("/"), 0)
    {
        Anchor::Text(t) => owners_for(uid, Some(&t)).agent,
        _ => false,
    };
    !agents_user && trusted_owners().is_some_and(|o| o.agent)
}

/// For tests only: what [`trusted_owners`] returns on this thread
/// (`None`: the process's own again). Per thread, since a test that runs
/// beside this one must not see another user's owners. A thread the test
/// starts does not see them either.
#[doc(hidden)]
#[cfg(unix)]
pub fn set_owners_for_test(o: Option<Owners>) {
    OWNERS_FOR_TEST.with(|t| *t.borrow_mut() = o);
}

/// Whether a file owned by `uid` is trusted (true where uids are not kept).
pub fn owned_by_trusted(uid: u32) -> bool {
    match trusted_owners() {
        None => true,
        #[cfg(unix)]
        Some(o) => o.uids.iter().any(|t| seen_other(*t) == Some(uid)),
        #[cfg(not(unix))]
        Some(o) => o.uids.contains(&uid),
    }
}

#[cfg(test)]
#[path = "owner_tests.rs"]
mod tests;
