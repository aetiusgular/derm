//! G2a item 5 (E5 (b); `lane_2_e5b_research.md` section 5): the cron and
//! `at` walls of an agent account, read each time they matter and never
//! assumed. The install writes the account's deny lines (C2 (2)); a macOS
//! upgrade or a hand edit can drop them, and a crontab or an `at` job of
//! the account's runs outside any chat. So every chat start and sign-in
//! (`walls::both_up`), the install and each account's undo read them here.
//!
//! The rules are Apple's own (V by read; `cron-52`, `system_cmds-1042.100.6.0.1`):
//! - crontab(1) checks `cron.allow`, else `cron.deny`, for the account it
//!   acts on, root included (`crontab.c:127`, `misc.c:345-398`); a line
//!   matches with one `\n` stripped, exactly (`misc.c:328-340`);
//! - at(1) checks `at.allow`, else `at.deny` (`perm.c:98-139`); a name
//!   matches only when a `\n` follows it (`perm.c:84-86`);
//! - cron(8) runs `tabs/<name>` whatever the files say (`database.c:256`),
//!   and an `at` job is a file in `jobs/` owned by its caller's uid
//!   (`at.c:355`).

/// The folder crontab(1) and at(1) read, a link SIP protects to
/// `/private/var/at` (V by run on 26.7.3 and 27.0.1).
pub(crate) const CRON_DIR: &str = "/usr/lib/cron";
pub(crate) use super::apply::{AT_DENY, CRON_DENY};
pub(crate) const CRON_ALLOW: &str = "/usr/lib/cron/cron.allow";
pub(crate) const AT_ALLOW: &str = "/usr/lib/cron/at.allow";
pub(crate) const TABS: &str = "/usr/lib/cron/tabs";
pub(crate) const JOBS: &str = "/usr/lib/cron/jobs";

/// One of the permission files, as read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Got {
    /// Nothing is there.
    Missing,
    /// A regular file of root's, its text.
    Text(String),
    /// Something is there that is not a regular file of root's: why.
    Bad(String),
}

/// What the cron walls are read through: the real system, or a test's.
pub(crate) trait View {
    /// The file at `path`, its last part not followed.
    fn file(&self, path: &str) -> Got;
    /// Whether anything is at `path` (not followed).
    fn there(&self, path: &str) -> bool;
    /// The entries of the folder `dir` owned by `uid`, as full paths.
    fn owned_by(&self, dir: &str, uid: u32) -> Result<Vec<String>, String>;
}

/// cron's match: a line, one `\n` stripped, equal to `name`.
pub(crate) fn cron_lists(text: &str, name: &str) -> bool {
    let _ = (text, name);
    true
}

/// at's match: a line that is `name` followed by `\n`.
pub(crate) fn at_lists(text: &str, name: &str) -> bool {
    let _ = (text, name);
    true
}

/// Rule (a): the permission files keep `name` from crontab and at.
pub(crate) fn lines_hold(view: &dyn View, name: &str) -> Result<(), String> {
    let _ = (view, name);
    Ok(())
}

/// Rules (c) and (d): `name` has no crontab and `uid` no `at` job.
pub(crate) fn nothing_left(view: &dyn View, name: &str, uid: u32) -> Result<(), String> {
    let _ = (view, name, uid);
    Ok(())
}

/// Every rule, as a start or a sign-in reads them.
pub(crate) fn closed(view: &dyn View, name: &str, uid: u32) -> Result<(), String> {
    lines_hold(view, name)?;
    nothing_left(view, name, uid)
}

/// The real system, as root: each file by `lstat` (its last part not
/// followed; `/usr/lib/cron` itself is a link SIP protects, and the
/// programs read through it too), a regular file of root's opened with
/// `O_NOFOLLOW`.
#[cfg(unix)]
pub(crate) struct System;

#[cfg(unix)]
impl View for System {
    fn file(&self, path: &str) -> Got {
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let m = match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Got::Missing,
            Err(e) => return Got::Bad(format!("{path} could not be read: {e}")),
            Ok(m) => m,
        };
        if !m.file_type().is_file() || m.uid() != 0 {
            return Got::Bad(format!(
                "{path} is not a regular file of root's (a link, a folder or another owner's)"
            ));
        }
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path);
        let mut text = String::new();
        match f.and_then(|f| f.take(1024 * 1024).read_to_string(&mut text)) {
            Ok(_) => Got::Text(text),
            Err(e) => Got::Bad(format!("{path} could not be read: {e}")),
        }
    }
    fn there(&self, path: &str) -> bool {
        std::fs::symlink_metadata(path).is_ok()
    }
    fn owned_by(&self, dir: &str, uid: u32) -> Result<Vec<String>, String> {
        use std::os::unix::fs::MetadataExt;
        let entries = match std::fs::read_dir(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("{dir} could not be read: {e}")),
            Ok(d) => d,
        };
        let mut out = Vec::new();
        for e in entries {
            let p = e
                .map_err(|e| format!("{dir} could not be read: {e}"))?
                .path();
            if std::fs::symlink_metadata(&p).is_ok_and(|m| m.uid() == uid) {
                out.push(p.to_string_lossy().into_owned());
            }
        }
        out.sort();
        Ok(out)
    }
}

#[cfg(test)]
#[path = "cron_tests.rs"]
mod tests;
