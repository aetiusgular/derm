//! Claude Code's `.claude.json` in a chat's `HOME`, merged by derm before
//! the harness starts, under Claude Code's own lock and with no link
//! followed (lane PA's merge, `run/landlock/setup.rs`; moved here so the
//! macOS account chat's helper runs the same code, G2a line 5,
//! `lane_2_home_research.md` section 7 (a) 1). Linux's behaviour is
//! unchanged: `setup.rs` calls these as before.

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

fn cname(name: &str) -> Result<CString, String> {
    CString::new(name).map_err(|_| format!("{name:?}: a NUL in the name"))
}

fn fstat(fd: RawFd) -> Result<libc::stat, String> {
    // SAFETY: `st` is written by the kernel; `fd` is open.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(format!("fstat: {}", std::io::Error::last_os_error()));
    }
    Ok(st)
}

/// `name` in the folder `dir`, opened without following a link; `None` when
/// it is not there.
fn open_no_follow(dir: RawFd, name: &str, extra: i32) -> Result<Option<OwnedFd>, String> {
    let c = cname(name)?;
    // SAFETY: `c` lives across the call; `dir` is an open folder.
    let fd = unsafe {
        libc::openat(
            dir,
            c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | extra,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::ENOENT) => Ok(None),
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => Err(format!(
                "{name} in the project home is a link or not what it should be; derm follows no link there"
            )),
            _ => Err(format!("{name}: {e}")),
        };
    }
    // SAFETY: a new descriptor that nothing else owns.
    Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// A new file `name` in the folder `dir` (`O_CREAT | O_EXCL | O_NOFOLLOW`,
/// 0600) holding `bytes`, written and synced; never an existing name or a
/// link's target.
pub(crate) fn create_new(dir: &OwnedFd, name: &str, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let c = cname(name)?;
    // SAFETY: `c` lives across the call; `dir` is an open folder.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(format!("{name}: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: a new descriptor that nothing else owns.
    let mut f = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let wrote = f.write_all(bytes).and_then(|()| f.sync_all());
    if let Err(e) = wrote {
        drop(f);
        // SAFETY: as above; removes only the name this call made.
        unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), 0) };
        return Err(format!("{name}: {e}"));
    }
    Ok(())
}

/// Claude Code's user state file under the project home (`~/.claude.json`).
pub(crate) const CLAUDE_JSON: &str = ".claude.json";
/// Past this a `.claude.json` is not read (Claude Code's grows with its
/// project list; this only stops a runaway file).
pub(crate) const CLAUDE_JSON_MAX: i64 = 8 * 1024 * 1024;

/// The file Claude Code 2.1.322 reads in place of `.claude.json`, under
/// the config folder (`~/.claude`).
pub(crate) const LEGACY_CONFIG: &str = ".config.json";
/// How long the merge waits for Claude Code's own lock on `.claude.json`.
pub(crate) const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(3);
/// proper-lockfile's `stale` as Claude Code 2.1.322 calls it for its global
/// config (no `stale` given, so the library's 10,000 ms; `Gi()` and the
/// bundled `lock()`, read in the binary).
pub(crate) const LOCK_STALE_MS: i64 = 10_000;

/// R3-2a (P review 3): Claude Code 2.1.322 reads `<config>/.config.json` in
/// place of `<home>/.claude.json` whenever the first is a non-empty file
/// (its `Q_()`, read in the binary; run here: `claude mcp list` with both
/// files listed only the first's server; also an empty writable one when
/// `.claude.json` is missing, which derm never leaves). derm never writes
/// that file and Claude Code 2.1.322 never makes one from nothing (it writes
/// into one only after it picked it; F4R-9), so one in a project home was
/// left by a chat; with no `hasCompletedOnboarding` in it
/// the next chat runs onboarding, whose preflight the tunnel refuses, and
/// exits (BT-2). It is moved aside, by rename in the same folder (a link is
/// moved as itself), so `.claude.json` is what Claude Code reads; a
/// `.claude` that is a link, or not this account's folder, stops the start,
/// since derm cannot tell what Claude Code would read through it.
///
/// The macOS helper's form (G2a line 5): `.claude` under `home`, opened here.
pub(crate) fn legacy_config_aside(home: &OwnedFd, me: u32) -> Result<Option<String>, String> {
    let Some(dir) = open_no_follow(home.as_raw_fd(), ".claude", libc::O_DIRECTORY)? else {
        return Ok(None);
    };
    let st = fstat(dir.as_raw_fd())?;
    if st.st_uid != me {
        return Err(format!(
            "its folder .claude is uid {}'s, not this account's",
            st.st_uid
        ));
    }
    legacy_config_aside_in(&dir)
}

/// [`legacy_config_aside`] in a folder already opened as the account's own.
///
/// 0.2.1: on Linux the folder is Claude Code's config folder itself, the
/// project's own `.claude`, which `landlock::setup::make` has opened as the
/// account's own, with no link followed (its `private_dir`).
pub(crate) fn legacy_config_aside_in(dir: &OwnedFd) -> Result<Option<String>, String> {
    let name = cname(LEGACY_CONFIG)?;
    // SAFETY: an all-zero stat is a valid out-buffer; `dir` is open.
    let mut lst: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `name` lives across the call; the flag reads the name itself.
    if unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            &mut lst,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let e = std::io::Error::last_os_error();
        return if e.raw_os_error() == Some(libc::ENOENT) {
            Ok(None)
        } else {
            Err(e.to_string())
        };
    }
    let aside = format!(
        "{LEGACY_CONFIG}.derm-aside-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    );
    let to = cname(&aside)?;
    // SAFETY: both names live across the call; `dir` is an open folder.
    // renameat moves the name, a link as itself.
    if unsafe { libc::renameat(dir.as_raw_fd(), name.as_ptr(), dir.as_raw_fd(), to.as_ptr()) } != 0
    {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(Some(format!(
        ".claude/{LEGACY_CONFIG} moved aside to .claude/{aside}: Claude Code reads it in place of .claude.json, where derm keeps the onboarding seed and its entry"
    )))
}

/// Claude Code's own lock on its global config, taken as it takes it
/// (R3-7, P review 3): proper-lockfile's `mkdir` of `<file>.lock`, a lock
/// older than its `stale` time taken over by `rmdir`; Claude Code 2.1.322
/// takes it before its own read, write and rename of `.claude.json` (V by
/// `strace` of `claude mcp add` in the review; `Gi()` in the binary), so a
/// save of a Claude Code running beside this start is never lost under
/// derm's rename. Released on drop.
pub(crate) struct ConfigLock<'a> {
    home: &'a OwnedFd,
    name: CString,
}

impl Drop for ConfigLock<'_> {
    fn drop(&mut self) {
        // SAFETY: `name` lives; `home` is an open folder.
        unsafe {
            libc::unlinkat(
                self.home.as_raw_fd(),
                self.name.as_ptr(),
                libc::AT_REMOVEDIR,
            )
        };
    }
}

pub(crate) fn config_lock(
    home: &OwnedFd,
    wait: std::time::Duration,
) -> Result<ConfigLock<'_>, String> {
    let name = cname(&format!("{CLAUDE_JSON}.lock"))?;
    let until = std::time::Instant::now() + wait;
    // F4R-1 (P fix 4's review): every way round the loop meets the deadline;
    // a stale lock that cannot be removed, or a look that fails but for
    // ENOENT, stops instead of spinning.
    loop {
        // SAFETY: `name` lives across the call; `home` is an open folder.
        if unsafe { libc::mkdirat(home.as_raw_fd(), name.as_ptr(), 0o700) } == 0 {
            return Ok(ConfigLock { home, name });
        }
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EEXIST) {
            return Err(format!("{CLAUDE_JSON}.lock: {e}"));
        }
        if std::time::Instant::now() >= until {
            return Err(format!(
                "a Claude Code of this project holds {CLAUDE_JSON}.lock (newer than {}s)",
                LOCK_STALE_MS / 1000
            ));
        }
        // SAFETY: as in `legacy_config_aside_in`.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        let r = unsafe {
            libc::fstatat(
                home.as_raw_fd(),
                name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if r != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOENT) {
                // Released between the two calls: try again.
                continue;
            }
            return Err(format!("{CLAUDE_JSON}.lock: {e}"));
        }
        if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(format!(
                "{CLAUDE_JSON}.lock is not a folder, so neither Claude Code nor derm can take its lock"
            ));
        }
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let mtime_ms = st.st_mtime * 1000 + st.st_mtime_nsec / 1_000_000;
        if mtime_ms < now_ms - LOCK_STALE_MS {
            // A stale lock is removed as proper-lockfile removes one
            // (`rmdir`), then taken.
            // SAFETY: as above.
            if unsafe { libc::unlinkat(home.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::ENOENT) {
                    return Err(format!(
                        "{CLAUDE_JSON}.lock is stale and cannot be removed ({e}); remove it and start the chat again"
                    ));
                }
            }
            continue;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Why the merge stopped, worded for the person: a lock or the file.
#[derive(Debug)]
pub(crate) enum MergeStop {
    Lock(String),
    File(String),
}

impl MergeStop {
    /// The refusal as Linux words it, for `.claude.json` in `project_home`
    /// (since 0.2.1, Claude Code's config folder, `landlock::setup::make`).
    pub(crate) fn words(self, project_home: &str) -> String {
        match self {
            // F4R-11: a lock is not the file; moving the file would not help.
            MergeStop::Lock(why) => format!(
                "{project_home}/{CLAUDE_JSON}: {why}; derm merges its keys only under Claude Code's own lock, so the chat does not start: start it again once that Claude Code has saved"
            ),
            MergeStop::File(why) => format!(
                "{project_home}/{CLAUDE_JSON}: {why}; Claude Code would run its onboarding and exit (BT-2), so the chat does not start: move the file out of the way and start the chat again"
            ),
        }
    }
}

/// BT-2 and BT-17 (P box test): `.claude.json` in the project home with
/// `hasCompletedOnboarding: true` and, when `entry` is given (derm's gateway
/// entry, `{"mcpServers": {"derm_project": ...}}`), derm's server merged in;
/// every other key the harness or the person wrote stays. A new file is
/// seeded as Claude Code 2.1.322's own sandbox seeds a fresh config folder
/// (`{hasCompletedOnboarding: true, autoUpdates: false}`, its `Oa()`, read in
/// the binary): its onboarding's preflight fetches `api.anthropic.com`
/// outside the tap, which the chat's sign-in tunnel refuses, and Claude Code
/// then exits (`process.exit(1)`, BT-2).
///
/// P review 3: the merge runs under Claude Code's own lock (R3-7,
/// [`config_lock`]). A link or a second hard link at the name is replaced by
/// a fresh seed renamed over the name (which replaces the name, never the
/// link's target, R3-2b); a file that is not a plain file of this account's,
/// is over [`CLAUDE_JSON_MAX`], or is not a JSON object stops the start
/// (`Err`), since Claude Code would run its onboarding on it and exit. A
/// `derm_project` at local scope (`projects.<folder>.mcpServers`), which
/// Claude Code takes over the user-scope one, is removed (R3-6; run in the
/// review: `claude mcp get derm_project` named "Scope: Local config").
/// Nothing is written when nothing changes. `Ok(Some(note))` says what was
/// replaced.
pub(crate) fn claude_json(
    home: &OwnedFd,
    entry: Option<&str>,
    me: u32,
    wait: std::time::Duration,
) -> Result<Option<String>, MergeStop> {
    let _lock = config_lock(home, wait).map_err(MergeStop::Lock)?;
    claude_json_locked(home, entry, me).map_err(MergeStop::File)
}

/// [`claude_json`] under the lock.
pub(crate) fn claude_json_locked(
    home: &OwnedFd,
    entry: Option<&str>,
    me: u32,
) -> Result<Option<String>, String> {
    use serde_json::{Map, Value};
    let seed = || {
        let mut m = Map::new();
        m.insert("autoUpdates".into(), Value::Bool(false));
        m
    };
    let mut note = None;
    let name = cname(CLAUDE_JSON)?;
    // SAFETY: `name` lives across the call; `home` is an open folder.
    let raw = unsafe {
        libc::openat(
            home.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    let found = if raw >= 0 {
        // SAFETY: a new descriptor that nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    } else {
        Err(std::io::Error::last_os_error())
    };
    let (mut obj, fresh) = match found {
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => (seed(), true),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            // A link: replaced by a seed, never followed.
            note = Some("a link there was replaced by derm's seed; its target is untouched".into());
            (seed(), true)
        }
        Err(e) => return Err(e.to_string()),
        Ok(fd) => {
            let st = fstat(fd.as_raw_fd())?;
            if st.st_mode & libc::S_IFMT != libc::S_IFREG || st.st_uid != me {
                return Err("not a plain file of this account's".into());
            }
            if st.st_nlink != 1 {
                note = Some(format!(
                    "a file with {} links was replaced by derm's seed; the other names keep their content",
                    st.st_nlink
                ));
                (seed(), true)
            } else if st.st_size > CLAUDE_JSON_MAX {
                return Err(format!("over {} MiB", CLAUDE_JSON_MAX >> 20));
            } else {
                let mut text = String::new();
                use std::io::Read;
                std::fs::File::from(fd)
                    .read_to_string(&mut text)
                    .map_err(|e| e.to_string())?;
                match serde_json::from_str::<Value>(&text) {
                    Ok(Value::Object(m)) => (m, false),
                    _ => return Err("not a JSON object derm can read".into()),
                }
            }
        }
    };
    let mut changed = fresh;
    if obj.get("hasCompletedOnboarding") != Some(&Value::Bool(true)) {
        obj.insert("hasCompletedOnboarding".into(), Value::Bool(true));
        changed = true;
    }
    if let Some(e) = entry {
        let v: Value = serde_json::from_str(e).map_err(|e| e.to_string())?;
        let servers = v
            .get("mcpServers")
            .and_then(Value::as_object)
            .ok_or("derm's entry has no mcpServers")?;
        // R3-6: a server of derm's name at local scope wins over derm's.
        if let Some(projects) = obj.get_mut("projects").and_then(Value::as_object_mut) {
            for p in projects.values_mut() {
                if let Some(list) = p.get_mut("mcpServers").and_then(Value::as_object_mut) {
                    for k in servers.keys() {
                        if list.remove(k).is_some() {
                            changed = true;
                        }
                    }
                }
            }
        }
        let list = obj
            .entry("mcpServers")
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .ok_or("its mcpServers is not an object")?;
        for (k, x) in servers {
            if list.get(k) != Some(x) {
                list.insert(k.clone(), x.clone());
                changed = true;
            }
        }
    }
    if !changed {
        return Ok(note);
    }
    let text = serde_json::to_string_pretty(&Value::Object(obj)).map_err(|e| e.to_string())?;
    let tmp = format!("{CLAUDE_JSON}.derm-{}", uuid::Uuid::new_v4().simple());
    create_new(home, &tmp, text.as_bytes())?;
    let (a, b) = (cname(&tmp)?, cname(CLAUDE_JSON)?);
    // SAFETY: both names live across the call; `home` is an open folder.
    // renameat replaces the name, never a link's target.
    let r = unsafe { libc::renameat(home.as_raw_fd(), a.as_ptr(), home.as_raw_fd(), b.as_ptr()) };
    if r != 0 {
        let e = std::io::Error::last_os_error();
        // SAFETY: as above.
        unsafe { libc::unlinkat(home.as_raw_fd(), a.as_ptr(), 0) };
        return Err(e.to_string());
    }
    Ok(note)
}
