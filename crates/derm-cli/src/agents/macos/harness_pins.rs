//! G2a line 4: the harnesses' pinned root copies (red-test stub; the
//! checks come in the next commit).

use std::path::Path;

/// One pinned root copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pin {
    pub program: &'static str,
    pub arch: &'static str,
    pub url: &'static str,
    pub tgz_bytes: u64,
    pub tgz_sha256: &'static str,
    pub member: &'static str,
    pub bin_bytes: u64,
    pub bin_sha256: &'static str,
    pub version: &'static str,
}

pub(crate) const PINS: &[Pin] = &[];
pub(crate) const STANDINS: &[(&str, &[u8])] = &[];

pub(crate) fn pins_for(arch: &str) -> Vec<&'static Pin> {
    PINS.iter().filter(|p| p.arch == arch).collect()
}

pub(crate) fn pins_text(_pins: &[&Pin]) -> String {
    String::new()
}

pub(crate) struct Trust<'a> {
    pub from: &'a Path,
    pub owner: u32,
    pub pins: Vec<&'a Pin>,
    pub standins: &'a [(&'a str, &'a [u8])],
}

impl Trust<'static> {
    pub(crate) fn real() -> Trust<'static> {
        Trust {
            from: Path::new("/"),
            owner: 0,
            pins: pins_for(std::env::consts::ARCH),
            standins: STANDINS,
        }
    }
}

pub(crate) fn check_installed(_path: &Path, _t: &Trust<'_>) -> Result<(), String> {
    Ok(())
}

pub(crate) enum Kind {
    Tarball,
    Binary,
}

pub(crate) fn take(
    _program: &str,
    _kind: Kind,
    _source: &Path,
    _dest: &Path,
    _lib: &Path,
    _t: &Trust<'_>,
) -> Result<(), String> {
    Ok(())
}

pub(crate) fn root_guard(_ids: (u32, u32), _exe: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(all(test, unix))]
#[path = "harness_pins_tests.rs"]
mod tests;
