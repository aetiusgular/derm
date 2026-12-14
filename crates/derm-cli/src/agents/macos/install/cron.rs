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

// Every path is under `/usr/lib/cron`, the folder crontab(1) and at(1)
// read: a link SIP protects to `/private/var/at` (V by run on 26.7.3 and
// 27.0.1).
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
    /// Whether anything is at `path` (not followed). Only "not found" is
    /// `Ok(false)`; any other error is `Err`, naming the path and the error
    /// (review M1: an unreadable folder is not an empty one).
    fn there(&self, path: &str) -> Result<bool, String>;
    /// The entries of the folder `dir` owned by `uid`, as full paths. An
    /// entry whose owner cannot be read is `Err`, not skipped (review M1).
    fn owned_by(&self, dir: &str, uid: u32) -> Result<Vec<String>, String>;
}

/// An `lstat`'s answer read one way (review M1): "not found" is
/// `Ok(None)`, nothing there; any other error, such as `EPERM` from a
/// folder behind Full Disk Access, is `Err`, naming `path` and the error.
pub(crate) fn found<T>(path: &str, r: std::io::Result<T>) -> Result<Option<T>, String> {
    // Red: the old reading, every error taken as "not there".
    let _ = path;
    Ok(r.ok())
}

/// cron's match (`misc.c:328-340`): a line as `fgets` reads it, one `\n`
/// stripped, equal to `name`. A last line with no newline counts; a `\r`
/// does not go.
pub(crate) fn cron_lists(text: &str, name: &str) -> bool {
    text.split_inclusive('\n')
        .any(|l| l.strip_suffix('\n').unwrap_or(l) == name)
}

/// at's match (`perm.c:84-86`): `name` followed by `\n`. derm counts only a
/// whole line, so a line at reads otherwise is never taken as a deny.
pub(crate) fn at_lists(text: &str, name: &str) -> bool {
    text.split_inclusive('\n')
        .any(|l| l.strip_suffix('\n') == Some(name))
}

/// One program's rule (a): its allow file decides when it is there; else
/// its deny file must name the account.
fn one_program(
    view: &dyn View,
    name: &str,
    (allow, deny, program): (&str, &str, &str),
    lists: fn(&str, &str) -> bool,
) -> Result<(), String> {
    match view.file(allow) {
        Got::Bad(why) => return Err(why),
        Got::Text(t) if lists(&t, name) => {
            return Err(format!(
                "{allow} names {name}, which lets it use {program} outside any chat; take that line out (as root)"
            ))
        }
        Got::Text(_) => return Ok(()),
        Got::Missing => {}
    }
    let add = format!("add it back: echo {name} | sudo tee -a {deny}");
    match view.file(deny) {
        Got::Bad(why) => Err(why),
        Got::Missing => Err(format!(
            "{deny} is not there, so nothing keeps {name} from {program}; {add}"
        )),
        Got::Text(t) if lists(&t, name) => Ok(()),
        Got::Text(_) => Err(format!(
            "{deny} has no line {name} (a macOS upgrade or a hand edit may have taken it), so {name} can use {program}; {add}"
        )),
    }
}

/// Rule (a), with (b) for the files: the permission files keep `name`
/// from crontab and at, each by the program's own order and match.
pub(crate) fn lines_hold(view: &dyn View, name: &str) -> Result<(), String> {
    one_program(view, name, (CRON_ALLOW, CRON_DENY, "crontab"), cron_lists)?;
    one_program(view, name, (AT_ALLOW, AT_DENY, "at"), at_lists)
}

/// Rules (c) and (d): `name` has no crontab and `uid` no `at` job. Either
/// runs outside any chat; derm removes neither here, since one is evidence
/// that something ran as the account outside a chat, or that root put it
/// there (the note, section 5, item 6).
pub(crate) fn nothing_left(view: &dyn View, name: &str, uid: u32) -> Result<(), String> {
    let tab = format!("{TABS}/{name}");
    if view.there(&tab).unwrap_or(false) {
        return Err(format!(
            "{name} has a crontab, {tab}, which cron runs outside any chat whatever the deny files say; look at it, then remove it: sudo rm {tab} (crontab -r -u is refused while the deny line is there)"
        ));
    }
    let jobs = view.owned_by(JOBS, uid)?;
    if let Some(job) = jobs.first() {
        return Err(format!(
            "uid {uid} ({name}) has an at job, {job}; look at it, then remove it: sudo rm {job}"
        ));
    }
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
    fn there(&self, path: &str) -> Result<bool, String> {
        // Red: the old reading, any error taken as "not there".
        Ok(found(path, std::fs::symlink_metadata(path))
            .ok()
            .flatten()
            .is_some())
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
