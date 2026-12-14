//! G2a line 5: a chat's `HOME` is its project's home, made ready by the
//! helper as the account (`lane_2_home_research.md` section 7 (a)). Red
//! stubs: nothing is made yet.

/// The keychain preference file `security` reads under `~/Library/Preferences`.
pub(crate) const PLIST: &str = "com.apple.security.plist";
/// The fresh `HOME` `security` writes the file in (P1).
pub(crate) const FRESH: &str = ".derm-kc-";

/// Red stub.
pub(crate) fn prepare_home_at(
    _account_home: &str,
    _project_home: &str,
    _uid: u32,
    _keychain: &str,
    _claude: bool,
    _security: &mut dyn FnMut(&str, &str) -> Result<(), String>,
) -> Result<Vec<String>, String> {
    Ok(Vec::new())
}

/// Red stub.
pub(crate) fn run_security(_fresh: &str, _keychain: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
#[path = "home_tests.rs"]
mod tests;
