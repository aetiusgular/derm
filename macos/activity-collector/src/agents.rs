//! The agent accounts' uids, read by the collector itself as root from the
//! registry (contract C8: "the collector reads C1 itself as root"; C1:
//! `/private/etc/derm/agents.json`, root's, 0644, every folder from `/`
//! root's and none a link). Lane B3's.
//!
//! derm-cli's reader (`run/user/accounts.rs`) is the one full parser; this
//! crate is its own workspace and cannot use it, so it reads only what C8
//! needs: `version` 1 and each account's `uid`, refusing the whole file on
//! anything it does not expect (a uid of 0, a duplicate, a missing field).
//! C1's top-level `gid` (I) and the other fields are allowed and ignored.
//! A refused or missing file gives no uids: the feed then keeps only
//! registered trees and grants, as before C8.

use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde_json::Value;

/// C1's path on macOS (the real path: `/etc` links to `/private/etc`).
pub const REGISTRY: &str = "/private/etc/derm/agents.json";
/// The registry is small; a bigger file is refused unread.
pub const MAX_REGISTRY_BYTES: u64 = 1 << 20;

/// The uids of the registry's text, or why it was refused.
pub fn parse_agent_uids(text: &str) -> Result<Vec<u32>, String> {
    let root: Value = serde_json::from_str(text).map_err(|e| format!("not JSON ({e})"))?;
    if root.get("version").and_then(Value::as_u64) != Some(1) {
        return Err("version is not 1".into());
    }
    let accounts = root
        .get("accounts")
        .and_then(Value::as_array)
        .ok_or("no accounts list")?;
    let mut uids = Vec::with_capacity(accounts.len());
    for a in accounts {
        let uid = a
            .get("uid")
            .and_then(Value::as_u64)
            .and_then(|u| u32::try_from(u).ok())
            .ok_or("an account has no uid that fits 32 bits")?;
        if uid == 0 {
            return Err("an account has uid 0".into());
        }
        if uids.contains(&uid) {
            return Err(format!("uid {uid} is listed twice"));
        }
        uids.push(uid);
    }
    Ok(uids)
}

/// Every folder from `root` down to `file` and the file itself: no link,
/// owned by `owner`, not group or world writable.
fn trusted(file: &Path, root: &Path, owner: u32) -> Result<(), String> {
    let rel = file
        .strip_prefix(root)
        .map_err(|_| format!("{} is not under {}", file.display(), root.display()))?;
    let mut at = root.to_path_buf();
    let check = |p: &Path| -> Result<(), String> {
        let m = fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if m.file_type().is_symlink() {
            return Err(format!("{} is a link", p.display()));
        }
        if m.uid() != owner {
            return Err(format!("{} is owned by uid {}", p.display(), m.uid()));
        }
        if m.mode() & 0o022 != 0 {
            return Err(format!("{} is group or world writable", p.display()));
        }
        Ok(())
    };
    check(&at)?;
    for part in rel.components() {
        at.push(part);
        check(&at)?;
    }
    Ok(())
}

/// The uids of the registry at `file`, checked from `root` with `owner`
/// (root and `/` in the daemon, [`load_agent_uids`]). `Ok(vec![])` when the
/// file is missing.
pub fn read_agent_uids(file: &Path, root: &Path, owner: u32) -> Result<Vec<u32>, String> {
    let before = match fs::symlink_metadata(file) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", file.display())),
        Ok(m) if !m.file_type().is_file() => {
            return Err(format!("{} is not a regular file", file.display()))
        }
        Ok(m) => m,
    };
    trusted(file, root, owner)?;
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(file)
        .map_err(|e| format!("{}: {e}", file.display()))?;
    // The file opened is the one checked (a swap between the two is refused).
    let opened = f
        .metadata()
        .map_err(|e| format!("{}: {e}", file.display()))?;
    if (opened.dev(), opened.ino()) != (before.dev(), before.ino()) {
        return Err(format!("{} changed while it was read", file.display()));
    }
    let mut text = String::new();
    f.take(MAX_REGISTRY_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("{}: {e}", file.display()))?;
    if text.len() as u64 > MAX_REGISTRY_BYTES {
        return Err(format!("{} is over 1 MiB", file.display()));
    }
    parse_agent_uids(&text).map_err(|why| format!("{}: {why}", file.display()))
}

/// The daemon's read: C1 from `/` as root; a refusal gives no uids and the
/// reason, which the daemon prints.
pub fn load_agent_uids() -> (Vec<u32>, Option<String>) {
    Registry::system().load()
}

/// Where the collector reads C1 from and whom it trusts: [`Registry::system`]
/// in the daemon (C1 from `/`, root's); a scratch tree in tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registry {
    pub file: PathBuf,
    pub root: PathBuf,
    pub owner: u32,
}

impl Registry {
    /// C1 at [`REGISTRY`], every folder from `/` root's.
    pub fn system() -> Registry {
        Registry {
            file: PathBuf::from(REGISTRY),
            root: PathBuf::from("/"),
            owner: 0,
        }
    }

    /// The uids through [`read_agent_uids`] (every trust check); a refusal
    /// gives no uids and the reason.
    pub fn load(&self) -> (Vec<u32>, Option<String>) {
        #[cfg(test)]
        tests::run_before_load();
        match read_agent_uids(&self.file, &self.root, self.owner) {
            Ok(uids) => (uids, None),
            Err(why) => (Vec::new(), Some(why)),
        }
    }

    /// The file's identity now, by `lstat` (never following a link).
    pub fn identity(&self) -> Option<RegistryId> {
        registry_identity(&self.file)
    }
}

/// What tells one version of C1 from another without reading it (P4A-R1,
/// option e): device, inode, size, modification time and change time (the
/// last so a mode or owner fix is seen too). The installer replaces C1 by
/// `rename` (a new inode each write).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryId {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime: (i64, i64),
    pub ctime: (i64, i64),
}

/// C1's identity by `lstat` (`symlink_metadata`: a link is its own
/// identity, never its target's); `None` when it cannot be read (missing,
/// or a folder on the way refused), so missing and present differ.
pub fn registry_identity(file: &Path) -> Option<RegistryId> {
    let m = fs::symlink_metadata(file).ok()?;
    Some(RegistryId {
        dev: m.dev(),
        ino: m.ino(),
        size: m.size(),
        mtime: (m.mtime(), m.mtime_nsec()),
        ctime: (m.ctime(), m.ctime_nsec()),
    })
}

/// `O_NOFOLLOW` where the daemon runs (`libc` is a macOS-only dependency
/// here); elsewhere (tests) the device and inode check stands alone.
#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = libc::O_NOFOLLOW;
#[cfg(not(target_os = "macos"))]
const O_NOFOLLOW: i32 = 0;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::log::tests::temp_dir;
    use std::os::unix::fs::PermissionsExt;

    thread_local! {
        /// Runs once, just before this thread's next [`Registry::load`]
        /// reads C1: a swap that lands during a real reload.
        static BEFORE_LOAD: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Sets the closure the next [`Registry::load`] on this thread runs
    /// just before its read (after the caller took C1's identity).
    pub(crate) fn before_next_load(f: impl FnOnce() + 'static) {
        BEFORE_LOAD.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn run_before_load() {
        let hook = BEFORE_LOAD.with(|h| h.borrow_mut().take());
        if let Some(f) = hook {
            f();
        }
    }

    pub(crate) const ONE: &str = r#"{"version":1,"group":"derm-agents","gid":610,"accounts":[{"name":"derm-max","uid":601,"subscription":"Max","home":"/private/var/lib/derm/agents/max"},{"name":"derm-pro","uid":602,"subscription":"Pro","home":"/private/var/lib/derm/agents/pro"}]}"#;

    #[test]
    fn the_uids_of_a_registry_are_read_in_order() {
        assert_eq!(parse_agent_uids(ONE).unwrap(), vec![601, 602]);
        assert_eq!(
            parse_agent_uids(r#"{"version":1,"group":"derm-agents","accounts":[]}"#).unwrap(),
            Vec::<u32>::new()
        );
    }

    #[test]
    fn a_registry_with_anything_unexpected_is_refused_whole() {
        for bad in [
            "",
            "[]",
            r#"{"version":2,"accounts":[]}"#,
            r#"{"version":1}"#,
            r#"{"version":1,"accounts":[{"uid":0}]}"#,
            r#"{"version":1,"accounts":[{"uid":601},{"uid":601}]}"#,
            r#"{"version":1,"accounts":[{"uid":601},{"name":"x"}]}"#,
            r#"{"version":1,"accounts":[{"uid":"601"}]}"#,
            r#"{"version":1,"accounts":[{"uid":4294967296}]}"#,
            r#"{"version":1,"accounts":[{"uid":-1}]}"#,
        ] {
            assert!(parse_agent_uids(bad).is_err(), "{bad:?} was taken");
        }
    }

    /// A scratch `/` with C1 (uids 601 and 602) at its real path, every
    /// folder 0755 and the file 0644, owned by whoever runs the tests.
    pub(crate) fn tree(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let root = temp_dir(name);
        let dir = root.join("private/etc/derm");
        fs::create_dir_all(&dir).unwrap();
        for p in [root.join("private"), root.join("private/etc"), dir.clone()] {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        let file = dir.join("agents.json");
        fs::write(&file, ONE).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        (root, file)
    }

    #[test]
    fn the_registry_file_is_read_when_every_folder_is_trusted() {
        let (root, file) = tree("agents-ok");
        let owner = fs::metadata(&root).unwrap().uid();
        assert_eq!(
            read_agent_uids(&file, &root, owner).unwrap(),
            vec![601, 602]
        );
        // Missing: no uids, no error.
        assert_eq!(
            read_agent_uids(&root.join("private/etc/derm/none.json"), &root, owner).unwrap(),
            Vec::<u32>::new()
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_writable_folder_a_link_or_another_owner_refuses_the_registry() {
        let (root, file) = tree("agents-bad");
        let owner = fs::metadata(&root).unwrap().uid();
        // Another owner than the one trusted.
        assert!(read_agent_uids(&file, &root, owner.wrapping_add(1)).is_err());
        // A world-writable folder on the way.
        let etc = root.join("private/etc");
        fs::set_permissions(&etc, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(read_agent_uids(&file, &root, owner)
            .unwrap_err()
            .contains("writable"));
        fs::set_permissions(&etc, fs::Permissions::from_mode(0o755)).unwrap();
        // A group-writable file.
        fs::set_permissions(&file, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(read_agent_uids(&file, &root, owner).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        // The file a link (case 111's `/etc` is one on macOS).
        let link = root.join("private/etc/derm/link.json");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(read_agent_uids(&link, &root, owner).is_err());
        // A folder a link.
        std::os::unix::fs::symlink(root.join("private/etc"), root.join("etc")).unwrap();
        assert!(
            read_agent_uids(&root.join("etc/derm/agents.json"), &root, owner)
                .unwrap_err()
                .contains("link")
        );
        // A file over 1 MiB.
        fs::write(&file, " ".repeat((MAX_REGISTRY_BYTES + 1) as usize)).unwrap();
        assert!(read_agent_uids(&file, &root, owner)
            .unwrap_err()
            .contains("1 MiB"));
        fs::remove_dir_all(&root).unwrap();
    }
}
