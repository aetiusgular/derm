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
//!   per-user path for that user only. So the check is by presence, by
//!   `lstat`, never by opening the file.
//! - Codex 0.167.2 reads forced `com.openai.codex` values of
//!   `config_toml_base64` and `requirements_toml_base64` through
//!   `CFPreferences` (`codex-rs/config/src/loader/macos.rs:27-35, 140-189`
//!   at `rust-v0.167.2`). derm reads the same way, in a fresh process as
//!   the account (`derm agents macos-codex-prefs` through derm's run-as;
//!   CoreFoundation keeps the user it first read, so never in the helper's
//!   own process after its drop: I), and refuses on any forced key, value
//!   or not (stricter than Codex, which takes a forced key only with a
//!   value), and on a failed synchronize.

use super::helper::Host;

/// Where macOS keeps managed preferences.
pub(crate) const MANAGED: &str = "/Library/Managed Preferences";
/// Claude Code's managed preferences file name.
const CLAUDE_PLIST: &str = "com.anthropic.claudecode.plist";
/// Codex's managed preferences domain and the keys it reads.
pub(crate) const CODEX_DOMAIN: &str = "com.openai.codex";
pub(crate) const CODEX_KEYS: [&str; 2] = ["config_toml_base64", "requirements_toml_base64"];

/// The two plists Claude Code would read for `account`: the device's, and
/// the account's own (PR-6c).
pub(crate) fn claude_plists(account: &str) -> [String; 2] {
    [
        format!("{MANAGED}/{CLAUDE_PLIST}"),
        format!("{MANAGED}/{account}/{CLAUDE_PLIST}"),
    ]
}

/// The words the root helper runs as the account through the run-as.
pub(crate) fn codex_prefs_argv() -> Vec<String> {
    [super::run_as::ROOT_DERM, "agents", "macos-codex-prefs"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

/// What Team and Enterprise sign-ins and managed devices get here.
const NOT_FOR_ACCOUNTS: &str =
    "Team and Enterprise sign-ins and managed devices are not supported for agent accounts";

/// G2b PA-3: `Err` when the harness `id` (C6's store id) would read managed
/// preferences above derm's gate. Claude Code: either plist present.
/// Codex: anything but a clean reading of its forced preferences.
pub(crate) fn refusal(
    host: &mut dyn Host,
    id: &str,
    account: &str,
    uid: u32,
) -> Result<(), String> {
    match id {
        "claude-code" => {
            for p in claude_plists(account) {
                if host.managed_plist(&p)? {
                    return Err(format!(
                        "derm-macos-account: refused: {p} is there: Claude Code puts managed preferences above every other setting, derm's gate included, and derm does not read them; {NOT_FOR_ACCOUNTS}. Remove it, or run Claude Code in a terminal"
                    ));
                }
            }
            Ok(())
        }
        "codex" => {
            let (code, out) = host.codex_prefs(uid)?;
            codex_prefs_verdict(code, &out)
        }
        _ => Ok(()),
    }
}

/// What `derm agents macos-codex-prefs` printed, and its exit: `Ok` only
/// for one line `codex-prefs sync=ok forced=none`. The refusal names the
/// domain and any forced key, never a value (the command prints none).
pub(crate) fn codex_prefs_verdict(code: i32, out: &str) -> Result<(), String> {
    let refuse = |why: String| {
        Err(format!(
            "derm-macos-account: refused: {CODEX_DOMAIN}, Codex's managed preferences: {why}; {NOT_FOR_ACCOUNTS}"
        ))
    };
    let said = || super::sweep_log::clean(out.trim(), 200);
    if code != 0 {
        return refuse(format!(
            "they could not be read as the account (exit {code}: {})",
            said()
        ));
    }
    let lines: Vec<&str> = out.lines().collect();
    let parsed = match lines[..] {
        [l] => l
            .strip_prefix("codex-prefs sync=")
            .and_then(|r| r.split_once(" forced=")),
        _ => None,
    };
    let Some((sync, forced)) = parsed else {
        return refuse(format!("derm cannot read what it got ({})", said()));
    };
    let keys: Vec<&str> = if forced == "none" {
        vec![]
    } else {
        forced.split(',').collect()
    };
    if keys.iter().any(|k| !CODEX_KEYS.contains(k)) {
        return refuse(format!("derm cannot read what it got ({})", said()));
    }
    match sync {
        "ok" => {}
        "failed" => {
            return refuse(
                "they could not be synchronized (CFPreferencesAppSynchronize failed), so derm cannot tell whether a value is forced"
                    .into(),
            )
        }
        _ => return refuse(format!("derm cannot read what it got ({})", said())),
    }
    if !keys.is_empty() {
        return refuse(format!(
            "{} forced for this account, which Codex puts above derm's gate",
            keys.join(" and ")
        ));
    }
    Ok(())
}

/// `derm agents macos-codex-prefs`: synchronize Codex's domain, then which of
/// its keys are forced for whoever runs this, as one line.
#[cfg(target_os = "macos")]
pub(crate) fn codex_prefs_line() -> String {
    let (synced, forced) = cf::read(CODEX_DOMAIN, &CODEX_KEYS);
    let forced: Vec<&str> = CODEX_KEYS
        .iter()
        .zip(forced)
        .filter(|(_, f)| *f)
        .map(|(k, _)| *k)
        .collect();
    format!(
        "codex-prefs sync={} forced={}",
        if synced { "ok" } else { "failed" },
        if forced.is_empty() {
            "none".to_string()
        } else {
            forced.join(",")
        }
    )
}

/// CoreFoundation's preferences calls Codex 0.167.2 makes
/// (`config/src/loader/macos.rs:31-35, 131-142`), by hand: derm has no
/// CoreFoundation crate.
#[cfg(target_os = "macos")]
mod cf {
    use std::ffi::{c_char, c_void, CString};

    type CFStringRef = *const c_void;
    /// `kCFStringEncodingUTF8`.
    const UTF8: u32 = 0x0800_0100;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithCString(
            alloc: *const c_void,
            s: *const c_char,
            encoding: u32,
        ) -> CFStringRef;
        fn CFPreferencesAppSynchronize(application_id: CFStringRef) -> u8;
        fn CFPreferencesAppValueIsForced(key: CFStringRef, application_id: CFStringRef) -> u8;
        fn CFRelease(cf: *const c_void);
    }

    struct Str(CFStringRef);
    impl Str {
        fn new(s: &str) -> Option<Str> {
            let c = CString::new(s).ok()?;
            // SAFETY: a NUL-terminated string; the default allocator.
            let r = unsafe { CFStringCreateWithCString(std::ptr::null(), c.as_ptr(), UTF8) };
            (!r.is_null()).then_some(Str(r))
        }
    }
    impl Drop for Str {
        fn drop(&mut self) {
            // SAFETY: made by a Create call, released once.
            unsafe { CFRelease(self.0) }
        }
    }

    /// Whether `domain` synchronized, and for each key whether it is
    /// forced. A string that cannot be made reads as not synchronized and
    /// forced (fail closed).
    pub(super) fn read(domain: &str, keys: &[&str]) -> (bool, Vec<bool>) {
        let Some(app) = Str::new(domain) else {
            return (false, vec![true; keys.len()]);
        };
        // SAFETY: a live CFString.
        let synced = unsafe { CFPreferencesAppSynchronize(app.0) } != 0;
        let forced = keys
            .iter()
            .map(|k| match Str::new(k) {
                Some(key) => {
                    // SAFETY: two live CFStrings.
                    let f = unsafe { CFPreferencesAppValueIsForced(key.0, app.0) };
                    f != 0
                }
                None => true,
            })
            .collect();
        (synced, forced)
    }
}
