//! Tony's contract changes to G4 (13 Dec 09:54 and 15:48): a Codex or
//! Claude Code chat of your own, with no agent account, that another program
//! drives. It is not refused. derm says at its start what such a program can
//! do there, under sbx too, and says when your Codex home holds a `.env`,
//! with that file's last-changed time only (outside sbx).
//!
//! Claude Code, where derm's gate is its own `--settings` (the flag layer):
//! - turn derm's gate off: an `apply_flag_settings` control request merges
//!   settings into that layer (Agent SDK 0.3.337, which goes with Claude Code
//!   2.1.337, `sdk.d.ts:4318-4326`), and `{"disableAllHooks": true}` sent so
//!   turned derm's command-line gate off, at the start and mid-session (V by
//!   run at Claude Code 2.1.339: C41 `claude-1-control`, `claude-5b`);
//! - answer the permission asks: Claude Code asks the driving program by a
//!   `can_use_tool` request (`sdk.d.ts:5486-5492`), and `set_permission_mode`
//!   takes `bypassPermissions` (`:5862-5867`, `:2732`). So with the gate off
//!   the chat can write the settings files, hooks included, that later chats
//!   read (I, from the two).
//! - No control request signs in (the list at `sdk.d.ts:5751`, V by read), so
//!   the line claims no sign-in. `update_settings` writes only `outputStyle`
//!   and `effortLevel` (`:5892`).
//! - Under sbx the gate is in the VM's managed settings (`packaging/sbx-kit/
//!   claude/install.sh`), which held against the same message in C41
//!   (`claude-2-file`); derm already says the agent has sudo in the VM and
//!   could remove it (`run/boundary/sbx.rs`). The sbx line says that.
//!   Codex's gate in the VM is derm's plugin in the agent's own
//!   `config.toml` (`run/boundary/sbx.rs:659`), which the program can turn
//!   off, so Codex gets its own VM line (V-1 of the v6 review).
//!
//! Codex:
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

/// The first of [`CODEX_DRIVER_WORDS`] in `words` (the person's own), as a
/// word of its own. Wherever it stands, past a `--` too: derm does not tell a
/// subcommand from a prompt or an option's value here, and whether Codex's
/// clap ever takes `--` as an option's value is not settled (the lane 4
/// review's second high finding).
pub(crate) fn driver_word(words: &[String]) -> Option<&str> {
    words
        .iter()
        .map(String::as_str)
        .find(|w| CODEX_DRIVER_WORDS.contains(w))
}

/// The one line for a Codex chat of your own that a program drives, worded
/// like the account chat's `DRIVEN` (`run/user/chat.rs`).
pub(crate) const DRIVEN_OWN: &str = "derm run: a program drives this chat: in a Codex chat of your own, with no agent account, that program can turn derm's gate off, save a sign-in that later Codex chats use, and write .env in your Codex home, which every later Codex start reads; derm does not stop it.";

/// Whether a program drives the Claude Code chat `words` (the person's own)
/// start, by its stream input (C38 (b)). Every word is read: Claude Code
/// 2.1.322's commander checks for `--` only at the top of its loop, so a
/// value option (`--append-system-prompt`, `--model`, `--settings`) takes
/// `--` as its value and the words after it are still options (the lane 4
/// review's second high finding, by read of the bundled parser).
pub(crate) fn claude_driven(words: &[String]) -> bool {
    words.iter().any(|w| w == "--input-format=stream-json")
        || words
            .windows(2)
            .any(|w| w[0] == "--input-format" && w[1] == "stream-json")
}

/// The first of Claude Code's Remote Control words in `words` (the
/// person's own), wherever it stands, past a `--` too, as [`claude_driven`]
/// reads.
/// 2.1.322 (by strings of the linux-x64 binary): `--remote-control [name]`
/// and `--rc [name]` (commander options, so `=` forms too), and the
/// `remote-control` subcommand with its alias `rc`.
/// `--remote-control-session-name-prefix` only names sessions.
/// Only an agent account's chat refuses these (`run/user/chat.rs` on Linux,
/// `run/user/macos/wire.rs` on macOS: G2b PA-1), so the function is Unix's.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn claude_rc_word(words: &[String]) -> Option<&str> {
    words.iter().map(String::as_str).find(|w| {
        let flag = w.split('=').next().unwrap_or(w);
        matches!(flag, "--remote-control" | "--rc") || matches!(*w, "remote-control" | "rc")
    })
}

/// The one line for a Claude Code chat of your own that a program drives.
pub(crate) const DRIVEN_OWN_CLAUDE: &str = "derm run: a program drives this chat: in a Claude Code chat of your own, with no agent account, that program can turn derm's gate off and answer Claude Code's permission asks itself, so the chat can change settings and hooks that later Claude Code chats read; derm does not stop it.";

/// The one line for a driven Codex chat under sbx (V-1 of the v6 review).
/// In the VM Codex's gate is derm's plugin in the agent's own `config.toml`
/// (`run/boundary/sbx.rs:659`), which `thread/start`'s `config` map can turn
/// off as it can outside.
pub(crate) const DRIVEN_SBX_CODEX: &str = "derm run: a program drives this chat: in sbx's VM that program can turn derm's gate off, save a sign-in there and write .env in the VM's Codex home, which later Codex starts in that VM read; derm does not stop it; the VM stays the boundary.";

/// The one line for a driven Claude Code chat under sbx.
pub(crate) const DRIVEN_SBX: &str = "derm run: a program drives this chat: in sbx's VM the agent has sudo and could remove derm's gate, and that program, not you, tells the agent what to do; what the program does by itself, derm does not gate; the VM stays the boundary.";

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

/// What a chat of your own says at its start. Nothing on an agent account,
/// where C47 and C48 refuse a driven chat. A driven Codex or Claude Code chat
/// gets its line, and under sbx the sbx line (Tony, 13 Dec 15:48). The
/// `.env` notice is for Codex outside sbx only: in sbx's VM the Codex home is
/// the VM's.
pub(crate) fn lines_for(
    harness: &str,
    on_account: bool,
    sbx: bool,
    words: &[String],
    codex_home: &Path,
) -> Vec<String> {
    if on_account {
        return Vec::new();
    }
    let driven = match harness {
        "codex" if !sbx => return start_lines(words, codex_home),
        "codex" => driver_word(words).is_some(),
        "claude-code" => claude_driven(words),
        _ => false,
    };
    match (driven, sbx) {
        (false, _) => Vec::new(),
        (true, true) if harness == "codex" => vec![DRIVEN_SBX_CODEX.to_string()],
        (true, true) => vec![DRIVEN_SBX.to_string()],
        (true, false) => vec![DRIVEN_OWN_CLAUDE.to_string()],
    }
}

#[cfg(test)]
#[path = "own_driven_tests.rs"]
mod tests;
