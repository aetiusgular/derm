//! The folder that a test with a socket makes its own folder in. A socket's path holds at
//! most 103 bytes on macOS and its `$TMPDIR` takes about half, so it is `/tmp`. Where a test
//! may not write there, `DERM_TEST_TMP` names another short one (a person's own Mac, under
//! a sandbox).

use std::path::PathBuf;

pub fn dir() -> PathBuf {
    named().unwrap_or_else(|| "/tmp".into())
}

/// The one that `DERM_TEST_TMP` names.
pub fn named() -> Option<PathBuf> {
    let dir = PathBuf::from(std::env::var_os("DERM_TEST_TMP")?);
    assert!(
        dir.is_absolute(),
        "DERM_TEST_TMP: {dir:?} is no absolute path"
    );
    Some(dir)
}
