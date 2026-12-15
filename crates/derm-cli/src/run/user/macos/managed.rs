//! G2b PA-3 (design `lane_3_g2b_design.md` section 3.1; Look out for 4):
//! managed preferences derm does not see in a macOS account chat.
//!
//! - Claude Code reads the `com.anthropic.claudecode` managed preferences
//!   domain above every other settings level (Deploy managed settings,
//!   <https://code.claude.com/docs/en/managed-settings.md>, "macOS
//!   configuration profile" and the precedence list), by `plutil` (the same
//!   page, "MDM plist: macOS's `plutil` reports the plist malformed"). PR-6c
//!   and PR-6e (runs 49189225682, 49192106951): Claude Code 2.1.322 obeyed a
//!   root-written plist at the device path for every user and at the
//!   per-user path for that user only.
//! - Codex 0.167.2 reads forced `com.openai.codex` values of
//!   `config_toml_base64` and `requirements_toml_base64` through
//!   `CFPreferences` (`codex-rs/config/src/loader/macos.rs:27-35, 140-189`
//!   at `rust-v0.167.2`).
//!
//! (Red commit: the verdict below is a stub that refuses nothing.)

/// What `derm agents macos-codex-prefs` printed, and its exit: `Ok` only
/// for a clean reading.
#[cfg_attr(target_os = "macos", allow(dead_code))] // red commit only: read in the green
pub(crate) fn codex_prefs_verdict(_code: i32, _out: &str) -> Result<(), String> {
    Ok(())
}
