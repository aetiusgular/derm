//! Tony's contract change to G4 (14 Dec 09:54): a Codex chat of your own,
//! with no agent account, that another program drives. It is not refused.
//! derm says at its start what such a program can do there, and says when
//! your Codex home holds a `.env`, with that file's last-changed time only.
//!
//! What the program can do, V by read at Codex `rust-v0.167.2`
//! (`/home/claude/codex-src/c`):
//! - turn derm's gate off: the `config` map of `thread/start` is chained
//!   after the command line's `-c` pairs (`codex-rs/app-server/src/
//!   config_manager.rs:704-711`), and a later pair replaces an earlier one;
//! - save a sign-in that later chats use: `account/login/start` with an API
//!   key writes it to the Codex home (`app-server/src/request_processors/
//!   account_processor.rs:487-498`, `login/src/auth/manager.rs:1090-1102`);
//! - plant `.env`: `fs/writeFile` runs in Codex's own process with no
//!   sandbox (`app-server/src/request_processors/fs_processor.rs:79-90`), and
//!   every Codex start loads `<Codex home>/.env` before anything else, all
//!   but its `CODEX_` names (`arg0/src/lib.rs:134, 270-284`).

use std::path::{Path, PathBuf};

/// Codex's words that let another program drive it (C47). `mcp-server` is not
/// in 0.167.2; a release that has it is read the same.
pub(crate) const CODEX_DRIVER_WORDS: &[&str] =
    &["app-server", "exec-server", "remote-control", "mcp-server"];

/// The first of [`CODEX_DRIVER_WORDS`] in `words` (the person's own) before a
/// `--`, as a word of its own. Wherever it stands: derm does not tell a
/// subcommand from a prompt or an option's value here.
pub(crate) fn driver_word(words: &[String]) -> Option<&str> {
    words
        .iter()
        .take_while(|w| *w != "--")
        .map(String::as_str)
        .find(|w| CODEX_DRIVER_WORDS.contains(w))
}

/// The one line for a Codex chat of your own that a program drives, worded
/// like the account chat's `DRIVEN` (`run/user/chat.rs`).
pub(crate) const DRIVEN_OWN: &str = "derm run: a program drives this chat: in a Codex chat of your own, with no agent account, that program can turn derm's gate off, save a sign-in that later Codex chats use, and write .env in your Codex home, which every later Codex start reads; derm does not stop it.";

/// The Codex home as Codex finds it (`utils/home-dir/src/lib.rs:13-60`):
/// `CODEX_HOME` when set and not empty, else `~/.codex`.
pub(crate) fn codex_home(codex_home_var: Option<&str>, home: &Path) -> PathBuf {
    match codex_home_var.filter(|v| !v.is_empty()) {
        Some(v) => PathBuf::from(v),
        None => home.join(".codex"),
    }
}

/// The line that says `.env` is in `codex_home`, with its last-changed time,
/// or `None`. By `lstat` only: the file is never opened.
pub(crate) fn env_line(codex_home: &Path) -> Option<String> {
    let at = codex_home.join(".env");
    let meta = std::fs::symlink_metadata(&at).ok()?;
    let when = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or_else(|| "unknown".to_string(), |d| utc(d.as_secs()));
    Some(format!(
        "derm run: {} is there (last changed {when}); Codex reads it at every start, and a program that drove Codex may have written it. derm did not open it.",
        at.display()
    ))
}

/// `2026-12-13 08:05 UTC` for seconds since the epoch.
fn utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let (h, m) = ((secs % 86_400) / 3600, (secs % 3600) / 60);
    // Howard Hinnant's days_from_civil, inverted (as derm-daemon's
    // activity/retention.rs does).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(mo <= 2);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02} UTC")
}

/// What a Codex chat of your own says at its start, in order.
pub(crate) fn start_lines(words: &[String], codex_home: &Path) -> Vec<String> {
    driver_word(words)
        .map(|_| DRIVEN_OWN.to_string())
        .into_iter()
        .chain(env_line(codex_home))
        .collect()
}

/// [`start_lines`] where they apply: a Codex chat as you on this machine,
/// with no agent account (where C47 refuses a driven chat and Codex's home is
/// the account's) and not in sbx's VM (whose Codex home is the VM's).
pub(crate) fn lines_for(
    harness: &str,
    on_account: bool,
    sbx: bool,
    words: &[String],
    codex_home: &Path,
) -> Vec<String> {
    if harness != "codex" || on_account || sbx {
        return Vec::new();
    }
    start_lines(words, codex_home)
}

#[cfg(test)]
#[path = "own_driven_tests.rs"]
mod tests;
