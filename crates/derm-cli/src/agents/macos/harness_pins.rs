//! G2a line 4: the harnesses' pinned root copies on macOS
//! (`lane_2_rootcopies_research.md` revision 2, review PASS in round 3).
//!
//! - [`PINS`]: Claude Code 2.1.322 and Codex 0.167.2 for macOS arm64, the
//!   versions derm's Linux side pins (`scripts/auto/rig-setup.sh:81-82` on
//!   the rig line), each from the vendor's npm tarball by URL, size and
//!   sha256, and the program inside it by member, size and sha256 (V: the
//!   note's section 2, matched by the separate review). x86_64 has none
//!   (D1): there the installer stops and the helper refuses.
//! - [`STANDINS`]: in the test-feature build only (D3, Tony 13 Dec 16:18;
//!   conditions S1, S3, S5), CI's checked-in stand-in harnesses, each bound
//!   to its program. A default build has no table, no bytes and no branch.
//! - [`check_installed`]: what the root helper (as root, before the drop)
//!   and `derm agents login` (before sudo) ask of `bin/<program>`: no pin
//!   refuses (R4); one no-follow open; a regular file of the owner's, not
//!   group or world writable, with no ACL entry but a deny, every folder
//!   above the same; the pinned size, then the pinned sha256.
//! - [`take`]: the installer's only way to put bytes into root's folders
//!   (C1, E2): one no-follow, non-blocking open of the source; the pinned
//!   size by `fstat` before any byte is written; at most that size plus one
//!   byte copied through a no-follow descriptor of the destination's
//!   folder; the size and sha256 after; and only two destinations, each
//!   tied to the program. A mismatch prints no digest.

use std::path::Path;

#[cfg(unix)]
use super::acl;

/// One pinned root copy (note section 2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pin {
    /// The program's name in `/usr/local/lib/derm/bin` (`HARNESSES`).
    pub program: &'static str,
    /// `std::env::consts::ARCH` of the build it is for.
    pub arch: &'static str,
    /// The vendor's npm registry tarball.
    pub url: &'static str,
    pub tgz_bytes: u64,
    pub tgz_sha256: &'static str,
    /// The program's path inside the tarball.
    pub member: &'static str,
    pub bin_bytes: u64,
    pub bin_sha256: &'static str,
    pub version: &'static str,
}

/// The real pins. Nothing else is ever printed for the installer (S4).
pub(crate) const PINS: &[Pin] = &[
    Pin {
        program: "claude",
        arch: "aarch64",
        url: "https://registry.npmjs.org/@anthropic-ai/claude-code-darwin-arm64/-/claude-code-darwin-arm64-2.1.322.tgz",
        tgz_bytes: 147_737_862,
        tgz_sha256: "906bde9402dfe0d2a38e931f582b7c831addef31b02b4dfa5bf05047075f4768",
        member: "package/claude",
        bin_bytes: 323_702_464,
        bin_sha256: "a9d237949db816a0b7afd88a9a8e1df36b3a597a30f5a41d1c0539eb180a3450",
        version: "2.1.322",
    },
    Pin {
        program: "codex",
        arch: "aarch64",
        url: "https://registry.npmjs.org/@openai/codex/-/codex-0.167.2-darwin-arm64.tgz",
        tgz_bytes: 148_633_178,
        tgz_sha256: "7dd03256d9c38110e8b5d26bb8f177cc938fa9603ee2f509a2c9fdb877fb363e",
        member: "package/vendor/aarch64-apple-darwin/bin/codex",
        bin_bytes: 271_027_872,
        bin_sha256: "97bc82fd46f117cf10efb95e6ff0c81dc4784f5797bcdc2cb75093ba09e4def0",
        version: "0.167.2",
    },
];

/// CI's stand-in harnesses (D3; S1: only under the feature; S3: each bound
/// to its program; S5: checked-in files, hashed from their bytes).
#[cfg(feature = "macos-accounts-test")]
pub(crate) const STANDINS: &[(&str, &[u8])] = &[
    (
        "claude",
        include_bytes!("../../../../../scripts/auto/ci/standin/claude-probe.sh"),
    ),
    (
        "codex",
        include_bytes!("../../../../../scripts/auto/ci/standin/codex-where.sh"),
    ),
    (
        "codex",
        include_bytes!("../../../../../scripts/auto/ci/standin/codex-echo.sh"),
    ),
    // G2b lane L-B: PR-4b's steps on Codex's own home.
    (
        "codex",
        include_bytes!("../../../../../scripts/auto/ci/standin/codex-probe.sh"),
    ),
];
/// A default build accepts no stand-in.
#[cfg(not(feature = "macos-accounts-test"))]
pub(crate) const STANDINS: &[(&str, &[u8])] = &[];

/// The pins for `arch`.
pub(crate) fn pins_for(arch: &str) -> Vec<&'static Pin> {
    PINS.iter().filter(|p| p.arch == arch).collect()
}

/// Review F5: the pins for a build of `os` and `arch`: macOS's only, so a
/// Linux build of any arch has none to print or check against.
pub(crate) fn pins_for_target(os: &str, arch: &str) -> Vec<&'static Pin> {
    if os == "macos" {
        pins_for(arch)
    } else {
        Vec::new()
    }
}

/// The pins for this build.
pub(crate) fn pins_here() -> Vec<&'static Pin> {
    pins_for_target(std::env::consts::OS, std::env::consts::ARCH)
}

/// `derm agents macos-harness-pins`: one line per pin, nine fields split by
/// one space (`install.sh` checks each field's shape again, N4).
pub(crate) fn pins_text(pins: &[&Pin]) -> String {
    pins.iter()
        .map(|p| {
            format!(
                "{} {} {} {} {} {} {} {} {}\n",
                p.program,
                p.arch,
                p.url,
                p.tgz_bytes,
                p.tgz_sha256,
                p.member,
                p.bin_bytes,
                p.bin_sha256,
                p.version
            )
        })
        .collect()
}

/// Where trust starts and whose it is: `/` and root outside tests.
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
            pins: pins_here(),
            standins: STANDINS,
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The (size, sha256) pairs `program`'s bytes may be.
fn wanted(program: &str, t: &Trust<'_>) -> Vec<(u64, String)> {
    use sha2::{Digest, Sha256};
    let mut v: Vec<(u64, String)> = t
        .pins
        .iter()
        .filter(|p| p.program == program)
        .map(|p| (p.bin_bytes, p.bin_sha256.to_string()))
        .collect();
    v.extend(
        t.standins
            .iter()
            .filter(|(name, _)| *name == program)
            .map(|(_, b)| (b.len() as u64, hex(&Sha256::digest(b)))),
    );
    v
}

fn no_pin(program: &str) -> String {
    format!(
        "no pinned copy of {program} for {} in this derm (G2a line 4)",
        std::env::consts::ARCH
    )
}

/// Every folder from `t.from` down to `folder`: not a link, the owner's,
/// not group or world writable (`trusted_path`), and no ACL entry but a
/// deny (R2).
#[cfg(unix)]
pub(super) fn walk(folder: &Path, t: &Trust<'_>) -> Result<(), String> {
    crate::run::user::anchor::trusted_path(folder, t.from, t.owner)?;
    let rest = folder.strip_prefix(t.from).map_err(|e| e.to_string())?;
    let mut at = t.from.to_path_buf();
    acl::link_only_denies(&at)?;
    for c in rest.components() {
        at.push(c);
        acl::link_only_denies(&at)?;
    }
    Ok(())
}

/// One open, no link followed, never waiting on a FIFO (C1).
#[cfg(unix)]
pub(super) fn open_source(p: &Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(p)
        .map_err(|e| format!("{}: {e}", p.display()))
}

/// `fstat` of an open file: a regular file of `owner`'s that group and
/// others cannot write.
#[cfg(unix)]
pub(super) fn owned_file(f: &std::fs::File, p: &Path, owner: u32) -> Result<u64, String> {
    use std::os::unix::fs::MetadataExt;
    let m = f.metadata().map_err(|e| format!("{}: {e}", p.display()))?;
    if !m.file_type().is_file() {
        return Err(format!("{} is not a regular file", p.display()));
    }
    if m.uid() != owner {
        return Err(format!("{} is not owned by uid {owner}", p.display()));
    }
    if m.mode() & 0o022 != 0 {
        return Err(format!("{} can be written by group or others", p.display()));
    }
    Ok(m.len())
}

/// Reads at most `limit` bytes of `f`, writing each to `out` when given;
/// the count and the sha256.
#[cfg(unix)]
pub(super) fn stream(
    f: &std::fs::File,
    limit: u64,
    mut out: Option<&mut std::fs::File>,
) -> std::io::Result<(u64, String)> {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};
    let mut h = Sha256::new();
    let mut r = Read::take(f, limit);
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    loop {
        let k = r.read(&mut buf)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        if let Some(o) = out.as_deref_mut() {
            o.write_all(&buf[..k])?;
        }
        n += k as u64;
    }
    Ok((n, hex(&h.finalize())))
}

/// Whether `path` (`<lib>/bin/<program>`) holds `program`'s pinned bytes
/// (or, in a test build, its own stand-in). `Err` names why not.
#[cfg(unix)]
pub(crate) fn check_installed(path: &Path, t: &Trust<'_>) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    let program = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{} names no program", path.display()))?;
    // G2b stage 3, lane P-C: Pi is four parts (the wrapper, its own
    // re-signed node, its package and derm-pi), pinned and checked
    // together; with none installed it is refused as before. Always: no
    // stand-in sends Pi to the one-file check below (review L2).
    if program == "pi" {
        let lib = path
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| format!("{} has no folder", path.display()))?;
        return super::pi_copies::check(lib, t);
    }
    let want = wanted(program, t);
    if want.is_empty() {
        return Err(no_pin(program));
    }
    let folder = path
        .parent()
        .ok_or_else(|| format!("{} has no folder", path.display()))?;
    walk(folder, t)?;
    let f = open_source(path)?;
    let size = owned_file(&f, path, t.owner)?;
    acl::fd_only_denies(f.as_raw_fd(), path)?;
    let not_pinned = |what: String| {
        format!(
            "{} is not the pinned copy of {program} ({what}); derm's installer puts it there \
             (packaging/macos/agent-user/install.sh)",
            path.display()
        )
    };
    if !want.iter().any(|(n, _)| *n == size) {
        return Err(not_pinned(format!("{size} bytes")));
    }
    let (n, h) = stream(&f, size + 1, None).map_err(|e| format!("{}: {e}", path.display()))?;
    if want.iter().any(|(wn, wh)| *wn == n && *wh == h) {
        Ok(())
    } else {
        Err(not_pinned(format!("sha256 {h}")))
    }
}

#[cfg(not(unix))]
pub(crate) fn check_installed(_path: &Path, _t: &Trust<'_>) -> Result<(), String> {
    Err("the harnesses' root copies are macOS's".into())
}

/// What [`take`] copies: the pinned tarball or the pinned program.
pub(crate) enum Kind {
    Tarball,
    Binary,
}

impl Kind {
    pub(crate) fn parse(s: &str) -> Option<Kind> {
        match s {
            "tarball" => Some(Kind::Tarball),
            "binary" => Some(Kind::Binary),
            _ => None,
        }
    }
}

/// E2: the only two destinations, each tied to `program`: a tarball to
/// `<lib>/.harness.<digits>/<program>.tgz`, a program to
/// `<lib>/bin/.<program>.new`. The folder and the file's name.
fn destination<'p>(
    program: &str,
    kind: &Kind,
    dest: &'p Path,
    lib: &Path,
) -> Result<(&'p Path, String), String> {
    let refuse = || {
        format!(
            "{} is not a destination take writes for {program}",
            dest.display()
        )
    };
    let dir = dest.parent().ok_or_else(refuse)?;
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(refuse)?;
    let ok = match kind {
        Kind::Tarball => {
            let harness = dir
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix(".harness."))
                .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
            harness && dir.parent() == Some(lib) && name.strip_suffix(".tgz") == Some(program)
        }
        Kind::Binary => {
            dir == lib.join("bin")
                && name.strip_prefix('.').and_then(|n| n.strip_suffix(".new")) == Some(program)
        }
    };
    if ok {
        Ok((dir, name.to_string()))
    } else {
        Err(refuse())
    }
}

fn mismatch(source: &Path, program: &str) -> String {
    format!(
        "{} does not match the pin for {program}; nothing was installed from it",
        source.display()
    )
}

/// The installer's bounded copy (note section 4 step 3.0; review C1, E2).
#[cfg(unix)]
pub(crate) fn take(
    program: &str,
    kind: Kind,
    source: &Path,
    dest: &Path,
    lib: &Path,
    t: &Trust<'_>,
) -> Result<(), String> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let pin = t
        .pins
        .iter()
        .find(|p| p.program == program)
        .ok_or_else(|| no_pin(program))?;
    let (size, sha) = match kind {
        Kind::Tarball => (pin.tgz_bytes, pin.tgz_sha256),
        Kind::Binary => (pin.bin_bytes, pin.bin_sha256),
    };
    let (dir, name) = destination(program, &kind, dest, lib)?;
    // The source: one open; its size before any byte is written.
    let src = open_source(source)?;
    if owned_file(&src, source, t.owner)? != size {
        return Err(mismatch(source, program));
    }
    let src_folder = source
        .parent()
        .ok_or_else(|| format!("{} has no folder", source.display()))?;
    walk(src_folder, t)?;
    // The destination: its folder by a no-follow descriptor, then openat.
    walk(dir, t)?;
    let d = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let dm = d
        .metadata()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    if !dm.is_dir() || dm.uid() != t.owner || dm.mode() & 0o022 != 0 {
        return Err(format!(
            "{} is not a folder of uid {}'s that only it can write",
            dir.display(),
            t.owner
        ));
    }
    let cname = std::ffi::CString::new(std::ffi::OsStr::new(&name).as_bytes())
        .map_err(|e| e.to_string())?;
    // SAFETY: `d` is an open folder and `cname` a NUL-terminated name with
    // no `/` (checked by `destination`); the new descriptor is owned below.
    let fd = unsafe {
        libc::openat(
            d.as_raw_fd(),
            cname.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(format!(
            "{}: {}",
            dest.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `fd` was just opened and nothing else owns it.
    let mut out = unsafe { std::fs::File::from_raw_fd(fd) };
    let copied = stream(&src, size + 1, Some(&mut out)).and_then(|r| out.sync_all().map(|()| r));
    let good = matches!(&copied, Ok((n, h)) if *n == size && h == sha);
    if !good {
        drop(out);
        // SAFETY: as above; removes only the name this call made.
        unsafe { libc::unlinkat(d.as_raw_fd(), cname.as_ptr(), 0) };
        return Err(match copied {
            Err(e) => format!("{}: {e}", source.display()),
            Ok(_) => mismatch(source, program),
        });
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn take(
    _program: &str,
    _kind: Kind,
    _source: &Path,
    _dest: &Path,
    _lib: &Path,
    _t: &Trust<'_>,
) -> Result<(), String> {
    Err("take is macOS's".into())
}

/// E2: `macos-run-as`'s guard (`run_as.rs`): the real and effective uid are
/// both 0, and this is derm's root copy by its real path.
pub(crate) fn root_guard(ids: (u32, u32), exe: &str) -> Result<(), String> {
    let root = crate::run::user::macos::run_as::ROOT_DERM;
    if ids != (0, 0) {
        return Err(format!(
            "derm agents macos-harness-take: refused: run it as root (uid {}, euid {})",
            ids.0, ids.1
        ));
    }
    if exe != root {
        return Err(format!(
            "derm agents macos-harness-take: refused: {exe:?} is not derm's root copy {root}"
        ));
    }
    Ok(())
}

/// `derm agents macos-harness-take <program> <tarball|binary> <source>
/// <dest>`: root only, from derm's root copy, a test build only while
/// macOS accounts are off (`off::verb` refuses it first in a default build).
pub(crate) fn take_main(args: &[String], err: &mut dyn std::io::Write) -> u8 {
    if !cfg!(target_os = "macos") {
        let _ = writeln!(err, "derm agents: macos-harness-take is for macOS");
        return 2;
    }
    if !super::off::THIS.any() {
        let _ = writeln!(err, "derm agents: {}", super::off::NOT_READY);
        return 1;
    }
    #[cfg(unix)]
    {
        // SAFETY: getuid and geteuid cannot fail.
        let ids = unsafe { (libc::getuid(), libc::geteuid()) };
        let exe = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        if let Err(why) = root_guard(ids, &exe) {
            let _ = writeln!(err, "{why}");
            return 1;
        }
        let [program, kind, source, dest] = args else {
            let _ = writeln!(
                err,
                "usage: derm agents macos-harness-take <program> <tarball|binary> <source> <dest>"
            );
            return 2;
        };
        let Some(kind) = Kind::parse(kind) else {
            let _ = writeln!(
                err,
                "derm agents macos-harness-take: {kind:?} is not tarball or binary"
            );
            return 2;
        };
        if !source.starts_with('/') || !dest.starts_with('/') {
            let _ = writeln!(
                err,
                "derm agents macos-harness-take: paths must be absolute"
            );
            return 2;
        }
        let lib = Path::new(super::install::apply::ROOT_LIB);
        match take(
            program,
            kind,
            Path::new(source),
            Path::new(dest),
            lib,
            &Trust::real(),
        ) {
            Ok(()) => 0,
            Err(why) => {
                let _ = writeln!(err, "derm agents macos-harness-take: {why}");
                1
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = args;
        2
    }
}

#[cfg(all(test, unix))]
#[path = "harness_pins_tests.rs"]
mod tests;
