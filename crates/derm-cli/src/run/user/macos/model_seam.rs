//! G2b L-F, decision 48 (contract `G2-macos-accounts.md` v4; design
//! `g2b_settings_port_design.md` section 4, "Seam", and R2-L2): the test
//! build's model route for a macOS account chat, so root-macos CI can run a
//! real Claude Code turn against a loopback stand-in model with no sign-in
//! (M10 (ii), M11's `.zshrc` and M14). `--model-url` needs `--boundary srt`
//! and a macOS account chat runs only under `none` (design 0.10, R16), so
//! there was no route.
//!
//! In a build with `macos-accounts-test` only, `derm run` reads
//! `DERM_CI_MODEL_URL` from its own environment for a macOS account chat. A
//! loopback URL (`http://127.0.0.1:<port>`, `http://localhost:<port>` or
//! `http://[::1]:<port>`) goes into the plan as `ANTHROPIC_BASE_URL` in
//! place of the tap, whose port the chat's profile then admits
//! (`wire::loopback_ports`), and the chat says it runs untapped, as
//! `--no-tap` does (case 127). Any other value refuses the chat, naming the
//! variable, before anything is made.
//!
//! The guard against a release build: this whole file is compiled out of a
//! build without the feature (the inner `cfg` below), so a default build
//! holds no read of the variable (`lf_tests`: a source check and a check of
//! the test program's own bytes), and `agents/macos/off.rs` refuses to
//! compile the feature without debug assertions; no release profile in the
//! workspace turns them on (`lf_tests`).
#![cfg(feature = "macos-accounts-test")]
//!
//! L-F fix round 6: the logic and its unit test are in `model_seam_core`,
//! which takes the variable's name from here, so the test runs in every
//! `cargo test` while only CI's root-macos job builds this feature
//! (`packaging/macos-accounts-off.test.ts`). This file keeps the name, and
//! is still compiled out of a build without the feature whole.

use serde_json::Value;

/// The variable the seam reads, in `derm run`'s own environment.
pub(crate) const VAR: &str = "DERM_CI_MODEL_URL";

/// The seam for a macOS account chat's plan `env_set`
/// (`model_seam_core::apply_named` with [`VAR`]): `None` when `get` gives
/// no [`VAR`] (the chat is tapped as before); `Some(tap record)` after
/// `ANTHROPIC_BASE_URL` is set to its loopback URL (and the tap's route
/// left out); `Err` naming the variable when its value is not a loopback
/// URL. The value is never printed: only that it was refused.
pub(crate) fn apply(
    env_set: &mut Vec<(String, String)>,
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<Value>, String> {
    super::model_seam_core::apply_named(VAR, env_set, get)
}
