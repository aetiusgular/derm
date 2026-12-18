//! G2a line 5: a chat's `HOME` is its project's home, made ready by the
//! helper as the account, after the drop and before the exec, outside the
//! chat's profile (`lane_2_home_research.md` section 7 (a)). Every write
//! here starts from a descriptor and follows no link a chat could have
//! planted: the project home is opened part by part from the account home,
//! its `Library`, `Library/Preferences` and `Library/Keychains` are made
//! and opened part by part, the keychain preference file is written to a
//! new name and renamed over the old one, and Claude Code's `.claude.json`
//! is merged by Linux's code (`run::claude_json`).

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use crate::run::claude_json;

/// The keychain preference file `security` reads under `~/Library/Preferences`
/// (`DLDBListCFPref.cpp`, research note section 5).
pub(crate) const PLIST: &str = "com.apple.security.plist";
/// The fresh `HOME` `security` writes the file in: a folder of this name and
/// a random tail, directly under the account home, where no chat's profile
/// writes (P1), removed after use.
pub(crate) const FRESH: &str = ".derm-kc-";
/// The largest preference file read back from `security`.
const PLIST_MAX: i64 = 1024 * 1024;

fn refused(why: String) -> String {
    format!("derm-macos-account: refused: {why}")
}

fn cname(name: &str) -> Result<CString, String> {
    CString::new(name).map_err(|_| refused(format!("{name:?}: a NUL in the name")))
}

fn fstat(fd: &OwnedFd, shown: &str) -> Result<libc::stat, String> {
    // SAFETY: `st` is written by the kernel; `fd` is open.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(refused(format!(
            "{shown}: fstat: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(st)
}

/// The folder `name` in `parent`, opened with `O_NOFOLLOW | O_DIRECTORY`,
/// made 0700 first when `make` is set; it must be a folder of `uid`'s, and
/// its mode is set to 0700 by its descriptor when it is not. A link, or
/// anything but a folder, refuses, naming `shown`.
fn own_dir(
    parent: &OwnedFd,
    name: &str,
    uid: u32,
    shown: &str,
    make: bool,
) -> Result<OwnedFd, String> {
    let c = cname(name)?;
    if make {
        // SAFETY: `c` lives across the call; `parent` is an open folder.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), c.as_ptr(), 0o700) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EEXIST) {
                return Err(refused(format!("{shown}: {e}")));
            }
        }
    }
    // SAFETY: as above.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return Err(refused(match e.raw_os_error() {
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                format!("{shown} is a link or not a folder; derm follows no link in a chat's HOME")
            }
            _ => format!("{shown}: {e}"),
        }));
    }
    // SAFETY: a new descriptor that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let st = fstat(&fd, shown)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFDIR || st.st_uid != uid {
        return Err(refused(format!(
            "{shown} is not a folder of uid {uid}'s (uid {})",
            st.st_uid
        )));
    }
    if st.st_mode & 0o7777 != 0o700 {
        // SAFETY: `fd` is open; the mode is a constant.
        if unsafe { libc::fchmod(fd.as_raw_fd(), 0o700) } != 0 {
            return Err(refused(format!(
                "{shown}: chmod 700: {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(fd)
}

/// The folder at the absolute `path`, its last part opened with no link
/// followed; the caller checked the rest as root.
fn open_top(path: &str, uid: u32) -> Result<OwnedFd, String> {
    let c = cname(path)?;
    // SAFETY: `c` lives across the call.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(refused(format!(
            "{path}: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: a new descriptor that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    if fstat(&fd, path)?.st_uid != uid {
        return Err(refused(format!("{path} is not uid {uid}'s")));
    }
    Ok(fd)
}

/// `bytes` as `name` in `dir`: written to a new name (`O_CREAT | O_EXCL |
/// O_NOFOLLOW`, 0600) and renamed over `name`, which replaces the name and
/// never a link's target.
fn replace_file(dir: &OwnedFd, name: &str, bytes: &[u8], shown: &str) -> Result<(), String> {
    let tmp = format!("{name}.derm-{}", uuid::Uuid::new_v4().simple());
    claude_json::create_new(dir, &tmp, bytes).map_err(|e| refused(format!("{shown}: {e}")))?;
    let (a, b) = (cname(&tmp)?, cname(name)?);
    // SAFETY: both names live across the call; `dir` is an open folder.
    if unsafe { libc::renameat(dir.as_raw_fd(), a.as_ptr(), dir.as_raw_fd(), b.as_ptr()) } != 0 {
        let e = std::io::Error::last_os_error();
        // SAFETY: as above; removes only the name this call made.
        unsafe { libc::unlinkat(dir.as_raw_fd(), a.as_ptr(), 0) };
        return Err(refused(format!("{shown}: {e}")));
    }
    Ok(())
}

/// The plain file `name` in `dir`, no link followed and nothing waited on,
/// of at most [`PLIST_MAX`] bytes.
fn read_plain(dir: &OwnedFd, name: &str, shown: &str) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let c = cname(name)?;
    // SAFETY: `c` lives across the call; `dir` is an open folder.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(refused(format!(
            "{shown}: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: a new descriptor that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let st = fstat(&fd, shown)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFREG || st.st_size > PLIST_MAX {
        return Err(refused(format!(
            "{shown} is not a plain file of at most 1 MiB"
        )));
    }
    let mut out = Vec::new();
    std::fs::File::from(fd)
        .take(PLIST_MAX as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| refused(format!("{shown}: {e}")))?;
    Ok(out)
}

/// The fresh folder `path` and what is in it, removed, no link followed
/// (a link is removed as itself), at most `depth` levels down.
fn remove_fresh(path: &std::path::Path, depth: usize) -> std::io::Result<()> {
    let m = std::fs::symlink_metadata(path)?;
    if m.is_dir() && depth > 0 {
        for e in std::fs::read_dir(path)? {
            remove_fresh(&e?.path(), depth - 1)?;
        }
        std::fs::remove_dir(path)
    } else if m.is_dir() {
        std::fs::remove_dir(path)
    } else {
        std::fs::remove_file(path)
    }
}

/// The keychain preference file's bytes, as `security default-keychain -d
/// user -s <keychain>` writes them with `HOME` a fresh folder (P1): made by
/// `mkdirat` directly under the account home with a random name, outside
/// `chats` and `projects`, so no chat could have planted anything in it, its
/// `Library/Preferences` made first (`security` makes no folder), read back
/// with no link followed, and removed after use. The keychain is not under
/// that `HOME`, so the file names it in full (research note section 5); a
/// file that does not is refused.
fn plist_bytes(
    top: &OwnedFd,
    account_home: &str,
    uid: u32,
    keychain: &str,
    security: &mut dyn FnMut(&str, &str) -> Result<(), String>,
) -> Result<Vec<u8>, String> {
    let name = format!(
        "{FRESH}{}",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    );
    let fresh = format!("{account_home}/{name}");
    let c = cname(&name)?;
    // SAFETY: `c` lives across the call; `top` is an open folder.
    if unsafe { libc::mkdirat(top.as_raw_fd(), c.as_ptr(), 0o700) } != 0 {
        return Err(refused(format!(
            "{fresh}: {}",
            std::io::Error::last_os_error()
        )));
    }
    let read = (|| {
        let root = own_dir(top, &name, uid, &fresh, false)?;
        let lib = own_dir(&root, "Library", uid, &format!("{fresh}/Library"), true)?;
        let prefs = own_dir(
            &lib,
            "Preferences",
            uid,
            &format!("{fresh}/Library/Preferences"),
            true,
        )?;
        security(&fresh, keychain)?;
        read_plain(
            &prefs,
            PLIST,
            &format!("{fresh}/Library/Preferences/{PLIST}"),
        )
    })();
    let gone = remove_fresh(std::path::Path::new(&fresh), 3);
    let bytes = read?;
    gone.map_err(|e| refused(format!("{fresh} was not removed: {e}")))?;
    // macOS 26.7's `security` stores the keychain without the `-db` its
    // file has (red CI run 49214204428, `plutil -p` of the installer's
    // file), so the name is matched without it; still absolute, never `~`.
    let k = keychain.strip_suffix("-db").unwrap_or(keychain).as_bytes();
    if !bytes.windows(k.len()).any(|w| w == k) {
        return Err(refused(format!(
            "the keychain preference file security wrote does not name {keychain} in full"
        )));
    }
    Ok(bytes)
}

/// G2a line 5, as the account after the drop: the project home
/// `project_home` (`<account_home>/projects/<id>/home`, already checked)
/// made ready as the chat's `HOME`. Its `Library`, `Library/Preferences`
/// and `Library/Keychains` are the account's 0700 folders, the keychain
/// preference file pins the account's own keychain `keychain`
/// ([`plist_bytes`]), and for Claude Code (`claude`) `.claude.json` is
/// merged as on Linux (R3-2a, R3-2b, F4R-11), in its config folder
/// `<project>/.claude` beside the project home (G2b L-F, design 2.2). `security` runs `security
/// default-keychain -d user -s <keychain>` with `HOME` its first argument.
/// `Ok` holds the notes to say; `Err` refuses the start, naming why.
pub(crate) fn prepare_home_at(
    account_home: &str,
    project_home: &str,
    uid: u32,
    keychain: &str,
    claude: bool,
    security: &mut dyn FnMut(&str, &str) -> Result<(), String>,
) -> Result<Vec<String>, String> {
    let rel = project_home
        .strip_prefix(&format!("{account_home}/"))
        .filter(|r| !r.is_empty() && r.split('/').all(|p| !p.is_empty() && p != "." && p != ".."))
        .ok_or_else(|| refused(format!("{project_home} is not inside {account_home}")))?;
    let top = open_top(account_home, uid)?;
    let mut home: Option<OwnedFd> = None;
    let mut project: Option<OwnedFd> = None;
    let mut shown = account_home.to_string();
    for part in rel.split('/') {
        shown = format!("{shown}/{part}");
        let parent = home.as_ref().unwrap_or(&top);
        let next = own_dir(parent, part, uid, &shown, false)?;
        project = home.replace(next);
    }
    let home = home.ok_or_else(|| refused(format!("{project_home}: no folder")))?;
    let lib_shown = format!("{project_home}/Library");
    let lib = own_dir(&home, "Library", uid, &lib_shown, true)?;
    let prefs_shown = format!("{lib_shown}/Preferences");
    let prefs = own_dir(&lib, "Preferences", uid, &prefs_shown, true)?;
    own_dir(
        &lib,
        "Keychains",
        uid,
        &format!("{lib_shown}/Keychains"),
        true,
    )?;
    let bytes = plist_bytes(&top, account_home, uid, keychain, security)?;
    replace_file(&prefs, PLIST, &bytes, &format!("{prefs_shown}/{PLIST}"))?;
    let mut notes = Vec::new();
    // G2b L-F (design 2.2; decision 46): Claude Code reads `.claude.json`
    // and `.config.json` from its config folder when `CLAUDE_CONFIG_DIR`
    // names it, so the seed, the merge and the move aside are done there,
    // in `<project>/.claude` beside HOME, as Linux 0.2.1 does them
    // (`landlock::setup::make`). The folder was made the account's, 0700,
    // by root before the drop (`helper::chat_folder_parts`); it is opened
    // here from the project folder with no link followed. HOME's own
    // `.claude.json` and `.claude/` are no longer read or moved: a chat
    // could have written them before G2b decision 40.
    if claude {
        let cfg_shown = format!(
            "{}/.claude",
            project_home.rsplit_once('/').map_or("", |(a, _)| a)
        );
        let project =
            project.ok_or_else(|| refused(format!("{project_home}: no project folder")))?;
        let cfg = own_dir(&project, ".claude", uid, &cfg_shown, true)?;
        if let Some(n) = claude_json::legacy_config_aside_in(&cfg)
            .map_err(|why| refused(format!("{cfg_shown}/{}: {why}", claude_json::LEGACY_CONFIG)))?
        {
            // The note names `.claude/<name>`; here `.claude` is the folder.
            let n = n.replace(".claude/", "");
            notes.push(format!("derm-macos-account: {cfg_shown}/{n}"));
        }
        if let Some(n) = claude_json::claude_json(&cfg, None, uid, claude_json::LOCK_WAIT)
            .map_err(|stop| refused(stop.words(&cfg_shown)))?
        {
            notes.push(format!(
                "derm-macos-account: {cfg_shown}/{}: {n}",
                claude_json::CLAUDE_JSON
            ));
        }
    }
    Ok(notes)
}

/// `security default-keychain -d user -s <keychain>` as the caller, with
/// `HOME` `fresh` and nothing else of the helper's environment, its input
/// closed, bounded at ten seconds (a `security` call that waits on a
/// keychain hangs rather than fails, research note section 5).
pub(crate) fn run_security(fresh: &str, keychain: &str) -> Result<(), String> {
    let mut child = std::process::Command::new("/usr/bin/security")
        .args(["default-keychain", "-d", "user", "-s", keychain])
        .env_clear()
        .env("HOME", fresh)
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| refused(format!("security not run: {e}")))?;
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        match child.try_wait() {
            Ok(Some(s)) if s.success() => return Ok(()),
            Ok(Some(s)) => {
                return Err(refused(format!(
                    "security default-keychain -d user -s {keychain}: {s}"
                )))
            }
            Ok(None) if std::time::Instant::now() >= until => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(refused(format!(
                    "security default-keychain -d user -s {keychain} did not end in 10 s"
                )));
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
            Err(e) => return Err(refused(format!("security: {e}"))),
        }
    }
}

#[cfg(test)]
#[path = "home_tests.rs"]
mod tests;
