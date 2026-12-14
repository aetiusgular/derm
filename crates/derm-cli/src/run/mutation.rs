//! G2a line 6's mutation switches (the bridge note section 9): in the test
//! build only, a root-owned file can turn one of the bridge's walls off, so
//! CI shows that each wall is what keeps its test green. A default build
//! has no code that reads the file (`#[cfg(feature = "macos-accounts-test")]`;
//! the feature cannot reach a release, `agents/macos/off.rs:9-10`), and no
//! Mac-runner step writes the file.

/// The switch file: words, one or more, each the name of a wall to turn
/// off. Trusted only when root owns every part of its path and no one else
/// can write it (`derm_core::owner::read_anchor`).
/// Only in the test build, so a default build holds not even its path
/// (CI's `macos-accounts-off.sh` checks the two builds for it).
#[cfg(all(unix, feature = "macos-accounts-test"))]
pub(crate) const SWITCH_FILE: &str = "/private/etc/derm/test-bridge-walls-off";

/// The relay's uid check (`LOCAL_PEERCRED`).
pub(crate) const UID_OFF: &str = "uid";
/// The relay's Place check (the process tree).
pub(crate) const PLACE_OFF: &str = "place";
/// The relay's token check: any well-formed `hello` passes.
pub(crate) const TOKEN_OFF: &str = "token";
/// The profile's bridge line, widened to the whole bridge base.
pub(crate) const LITERAL_WIDE: &str = "literal";
/// The profile's deny of reads of other chats' bridge folders.
pub(crate) const READ_DENY_OFF: &str = "read";

/// Whether the switch file turns `wall` off. Always false in a default build.
pub(crate) fn on(wall: &str) -> bool {
    #[cfg(all(unix, feature = "macos-accounts-test"))]
    {
        use derm_core::owner::{read_anchor, Anchor};
        match read_anchor(
            std::path::Path::new(SWITCH_FILE),
            std::path::Path::new("/"),
            0,
        ) {
            Anchor::Text(t) => t.split_whitespace().any(|w| w == wall),
            _ => false,
        }
    }
    #[cfg(not(all(unix, feature = "macos-accounts-test")))]
    {
        let _ = wall;
        false
    }
}
