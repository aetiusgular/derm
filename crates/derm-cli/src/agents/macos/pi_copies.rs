//! G2b stage 3, lane P-C: Pi's root copies on macOS (the Pi design,
//! `lane_3_g2b_pi_design.md` revision 4, sections 3.3 (a), 3.4 and 7 line
//! 11; G2b decisions 23 to 26, 37, 39 and 49).
//!
//! - Pi 1.6.0's npm package, as a tree in [`PI_PKG`], pinned by its
//!   tarball (URL, size, sha256) and by a tree digest of what is installed
//!   ([`tree_digest`]).
//! - Pi's own node, [`PI_NODE`]: nodejs.org's node 22.23.5 for darwin-arm64,
//!   pinned by its tarball and the official binary, then re-signed ad hoc
//!   with the hardened runtime and the official entitlements less
//!   `com.apple.security.get-task-allow` ([`entitlements_plist`]; PI-4t
//!   part 2), and the re-signed bytes pinned too ([`NODE_PIN`]'s
//!   `resigned`, from T5's runs).
//! - derm-pi, [`DERM_PI`], from the bytes this derm carries
//!   ([`DERM_PI_FILES`]), so the copy and the derm that checks it agree.
//! - The wrapper, [`PI_WRAPPER`]: `#!` names Pi's node with
//!   `--disable-sigusr1` (PI-4t part 3) and imports Pi's bundle.
//! - [`signature`] and [`signature_ok`]: the node's embedded code
//!   signature, read from the same open file the pin hashes: the hardened
//!   runtime on every CodeDirectory and no `get-task-allow` in either
//!   entitlement blob, or the start refuses (line 11, T8).
//! - [`check`]: what the root helper asks before a Pi chat or sign-in, as
//!   root, before the drop (G2a's `check_installed`, for Pi's four parts).
//! - [`place`]: the installer's step for Pi (root only, from derm's root
//!   copy): every byte from a pinned tarball in a root-only cache or from
//!   derm itself, checked before it goes in.
//!
//! PI-4t part 1, the task-port deny, is L-F's shared one
//! (`run::seatbelt::profile::TASK_PORT_DENIES`, decisions 39 and 49): it is
//! in every macOS account chat's profile, Pi's included, and is not
//! repeated here.

// G2b P-C red: the stubs below leave the readers' constants unused until
// green; the allow goes with them.
#![cfg_attr(target_os = "macos", allow(dead_code))]
#![allow(unused_imports)]

use std::path::Path;

use super::harness_pins::Trust;

/// Pi's folder under derm's root folder (contract C6).
pub(crate) const PI_DIR: &str = "/usr/local/lib/derm/pi";
/// Pi's own node (the Pi design 3.3 (a): READER for Pi's store once P-B
/// sets it; tool commands keep `bin/node`).
pub(crate) const PI_NODE: &str = "/usr/local/lib/derm/pi/node";
/// Pi 1.6.0's package, the tarball's `package/` folder.
pub(crate) const PI_PKG: &str = "/usr/local/lib/derm/pi/pkg";
/// The program the helper runs for Pi (`launch::HARNESSES`).
pub(crate) const PI_WRAPPER: &str = "/usr/local/lib/derm/bin/pi";
/// derm-pi's root copy: Linux's path (`run::user::project::PI_PACKAGE`).
pub(crate) const DERM_PI: &str = "/usr/local/lib/derm/derm-pi";

/// Pi's node: the vendor's tarball, the binary in it, and the re-signed
/// bytes derm installs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NodePin {
    pub url: &'static str,
    pub tgz_bytes: u64,
    pub tgz_sha256: &'static str,
    pub member: &'static str,
    pub bin_bytes: u64,
    pub bin_sha256: &'static str,
    pub version: &'static str,
    /// The re-signed binary's size and sha256 (T5), when one re-sign gives
    /// the same bytes on both CI images; `None` refuses every Pi start.
    pub resigned: Option<(u64, &'static str)>,
}

/// nodejs.org's node 22.23.5, darwin-arm64 (V: `SHASUMS256.txt` of
/// v22.23.5 names the tarball's sha256; the binary's size and sha256 read
/// from the tarball's bytes; the Pi design section 0 pins 22.23.5).
pub(crate) const NODE_PIN: NodePin = NodePin {
    url: "https://nodejs.org/dist/v22.23.5/node-v22.23.5-darwin-arm64.tar.gz",
    tgz_bytes: 50_004_868,
    tgz_sha256: "e7131995759b61a0170b646010d2ad35a5d37b4cb0d471f3e8317eac6f742f3d",
    member: "node-v22.23.5-darwin-arm64/bin/node",
    bin_bytes: 113_024_160,
    bin_sha256: "ff9365ccf73e95b7ac69867418124973addde63043650c0db96bd6a722c53cd8",
    version: "22.23.5",
    resigned: None,
};

/// A package installed as a tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TreePin {
    pub url: &'static str,
    pub tgz_bytes: u64,
    pub tgz_sha256: &'static str,
    /// The tarball's one top folder.
    pub top: &'static str,
    /// [`tree_digest`] of the installed tree.
    pub tree_sha256: &'static str,
    pub files: usize,
    pub version: &'static str,
}

/// `@earendil-works/pi-coding-agent` 1.6.0 (V: the registry's tarball,
/// whose sha512 is its `dist.integrity` `zX1BVEss…t0fQ==`; 1,328 regular
/// files, no link, no other member, all under `package/`; the tree digest
/// computed from the tarball's members as [`tree_digest`] reads them).
pub(crate) const PI_PIN: TreePin = TreePin {
    url: "https://registry.npmjs.org/@earendil-works/pi-coding-agent/-/pi-coding-agent-1.6.0.tgz",
    tgz_bytes: 7_965_591,
    tgz_sha256: "85d5de404e019e850c90ee9ac6dc6c16240da122fdce0314895608164030336b",
    top: "package",
    tree_sha256: "6f4a926e73550ae0dad8392e0cbd19720475f3ec7371b2d7335b91fc494aa303",
    files: 1328,
    version: "1.6.0",
};

/// The official node's entitlements, in its blob's order (V: read from
/// node 22.23.5 darwin-arm64's embedded entitlements, `pi_fixtures`; the
/// Pi design 5.2 read the same set with `codesign` on CI).
pub(crate) const OFFICIAL_ENTITLEMENTS: [&str; 6] = [
    "com.apple.security.cs.allow-jit",
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.cs.disable-executable-page-protection",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.get-task-allow",
];
/// The one entitlement Pi's node is re-signed without (PI-4t part 2).
pub(crate) const GET_TASK_ALLOW: &str = "com.apple.security.get-task-allow";

/// The entitlements file `codesign --entitlements` takes for Pi's node:
/// the official set less [`GET_TASK_ALLOW`], each `true`, in the official
/// file's layout.
pub(crate) fn entitlements_plist() -> String {
    // G2b P-C red: no re-sign yet.
    String::new()
}

/// `bin/pi`: XNU passes the `#!` line's words to the interpreter one by
/// one (`bsd/kern/kern_exec.c:6754-6795` at xnu-12377.121.6, V by read),
/// so node gets `--disable-sigusr1` before the script. The script is
/// CommonJS (no package.json above `bin/`) and imports Pi's bundle by its
/// absolute path; Pi reads `process.argv.slice(2)` (`dist/bundle/
/// cli-runtime.js`), which this leaves as the chat's words.
pub(crate) fn wrapper_text() -> String {
    // G2b P-C red: no wrapper yet.
    String::new()
}

/// derm-pi's files, as this derm carries them (relative path, bytes): what
/// Pi loads (`package.json`'s `pi.extensions` and what they import), its
/// notice and readme; no test.
pub(crate) const DERM_PI_FILES: &[(&str, &[u8])] = &[
    (
        "NOTICE",
        include_bytes!("../../../../../packages/derm-pi/NOTICE"),
    ),
    (
        "README.md",
        include_bytes!("../../../../../packages/derm-pi/README.md"),
    ),
    (
        "extensions/emitter.ts",
        include_bytes!("../../../../../packages/derm-pi/extensions/emitter.ts"),
    ),
    (
        "extensions/gate.ts",
        include_bytes!("../../../../../packages/derm-pi/extensions/gate.ts"),
    ),
    (
        "extensions/memory.ts",
        include_bytes!("../../../../../packages/derm-pi/extensions/memory.ts"),
    ),
    (
        "package.json",
        include_bytes!("../../../../../packages/derm-pi/package.json"),
    ),
    (
        "src/ask.ts",
        include_bytes!("../../../../../packages/derm-pi/src/ask.ts"),
    ),
    (
        "src/content-switch.ts",
        include_bytes!("../../../../../packages/derm-pi/src/content-switch.ts"),
    ),
    (
        "src/freeze.ts",
        include_bytes!("../../../../../packages/derm-pi/src/freeze.ts"),
    ),
    (
        "src/harness.ts",
        include_bytes!("../../../../../packages/derm-pi/src/harness.ts"),
    ),
    (
        "src/input-text.ts",
        include_bytes!("../../../../../packages/derm-pi/src/input-text.ts"),
    ),
    (
        "src/otlp.ts",
        include_bytes!("../../../../../packages/derm-pi/src/otlp.ts"),
    ),
    (
        "src/owner.ts",
        include_bytes!("../../../../../packages/derm-pi/src/owner.ts"),
    ),
    (
        "src/pi-api.ts",
        include_bytes!("../../../../../packages/derm-pi/src/pi-api.ts"),
    ),
    (
        "src/redact.ts",
        include_bytes!("../../../../../packages/derm-pi/src/redact.ts"),
    ),
    (
        "src/serve/client.ts",
        include_bytes!("../../../../../packages/derm-pi/src/serve/client.ts"),
    ),
    (
        "src/vm.ts",
        include_bytes!("../../../../../packages/derm-pi/src/vm.ts"),
    ),
];

fn sha256_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// One entry of a tree: a folder, or a file with its exec bit and sha256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Entry {
    Dir(String),
    File(String, bool, String),
}

impl Entry {
    fn path(&self) -> &str {
        match self {
            Entry::Dir(p) | Entry::File(p, _, _) => p,
        }
    }
}

/// The digest of a tree's entries: each a line, `D <path>` or `F <path>
/// <755|644> <sha256>`, sorted by path's bytes, then sha256 of the lines.
pub(crate) fn digest_of(entries: &[Entry]) -> String {
    let _ = entries;
    String::new()
}

/// The entries derm-pi's carried files make: every file 0644, and every
/// folder above one.
pub(crate) fn derm_pi_entries() -> Vec<Entry> {
    let mut dirs: Vec<String> = Vec::new();
    let mut v = Vec::new();
    for (p, b) in DERM_PI_FILES {
        let parts: Vec<&str> = p.split('/').collect();
        for i in 1..parts.len() {
            let d = parts[..i].join("/");
            if !dirs.contains(&d) {
                dirs.push(d);
            }
        }
        v.push(Entry::File((*p).to_string(), false, sha256_hex(b)));
    }
    v.extend(dirs.into_iter().map(Entry::Dir));
    v
}

/// At most this many entries, and bytes, in a tree derm checks.
const MAX_ENTRIES: usize = 4096;
const MAX_TREE_BYTES: u64 = 64 << 20;

/// [`digest_of`] the tree at `root`, read with no link followed: every
/// folder 0755 and every file 0644 or 0755, each `t.owner`'s, with no ACL
/// entry but a deny, `root`'s folders above it as G2a's walk; nothing else
/// (no link, no FIFO, no device). `Err` names the first entry that is not
/// so.
#[cfg(unix)]
pub(crate) fn tree_digest(root: &Path, t: &Trust<'_>) -> Result<String, String> {
    let _ = (root, t);
    Err("not built yet (G2b P-C red)".into())
}

#[cfg(unix)]
pub(crate) fn tree_entries(root: &Path, t: &Trust<'_>) -> Result<Vec<Entry>, String> {
    let _ = (root, t);
    Err("not built yet (G2b P-C red)".into())
}

#[cfg(not(unix))]
pub(crate) fn tree_digest(_root: &Path, _t: &Trust<'_>) -> Result<String, String> {
    Err("Pi's root copies are macOS's".into())
}

/// What a node's embedded code signature says (`osfmk/kern/cs_blobs.h` at
/// xnu-12377.121.6, V by read).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Signature {
    /// Every CodeDirectory's flags.
    pub cd_flags: Vec<u32>,
    /// The XML entitlements blob (`CSMAGIC_EMBEDDED_ENTITLEMENTS`), if any.
    pub xml: Option<String>,
    /// The DER entitlements blob (`CSMAGIC_EMBEDDED_DER_ENTITLEMENTS`).
    pub der: Option<Vec<u8>>,
}

/// `CS_RUNTIME`, "Apply hardened runtime policies" (`cs_blobs.h:54`).
pub(crate) const CS_RUNTIME: u32 = 0x0001_0000;
/// `CS_ADHOC` (`cs_blobs.h:37`).
pub(crate) const CS_ADHOC: u32 = 0x0000_0002;
const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;
const CSMAGIC_EMBEDDED_DER_ENTITLEMENTS: u32 = 0xfade_7172;
/// `MH_MAGIC_64` and `LC_CODE_SIGNATURE` (`mach-o/loader.h`).
const MH_MAGIC_64: u32 = 0xfeed_facf;
const LC_CODE_SIGNATURE: u32 = 0x1d;
/// `CPU_TYPE_ARM64` (`mach/machine.h`: `CPU_TYPE_ARM | CPU_ARCH_ABI64`).
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
/// The largest embedded signature derm reads (node's is 0.9 MB).
const MAX_SIG: u64 = 16 << 20;

fn be32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}
fn le32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// `(header bytes the load commands need, (dataoff, datasize))`: from a
/// thin 64-bit arm64 Mach-O's header and load commands, its
/// `LC_CODE_SIGNATURE`'s range. `Ok(None)` while `head` is too short (the
/// size it needs first).
pub(crate) fn code_signature_range(head: &[u8]) -> Result<(usize, Option<(u64, u64)>), String> {
    let _ = head;
    Err("not built yet (G2b P-C red)".into())
}

/// The parts of an embedded signature (a `CS_SuperBlob`) [`signature_ok`]
/// reads; every offset and length bounded by the blob.
pub(crate) fn parse_superblob(sb: &[u8]) -> Result<Signature, String> {
    let _ = sb;
    Err("not built yet (G2b P-C red)".into())
}

/// The start's rule for Pi's node (line 11, T8): the hardened runtime on
/// every CodeDirectory, and `get-task-allow` named in neither entitlement
/// blob (by name, whatever its value: a `false` refuses too, which only
/// fails closed). `Err` names what is wrong.
pub(crate) fn signature_ok(s: &Signature) -> Result<(), String> {
    // G2b P-C red: the base has no signature check.
    let _ = s;
    Ok(())
}

/// The embedded signature of the open Mach-O `f` (`len` bytes).
#[cfg(unix)]
pub(crate) fn signature(f: &std::fs::File, len: u64) -> Result<Signature, String> {
    let _ = (f, len);
    Err("not built yet (G2b P-C red)".into())
}

/// The installed wrapper, node, package and derm-pi under `lib`
/// (`/usr/local/lib/derm` outside tests), each its pin; `Err` names the
/// first that is not.
#[cfg(unix)]
pub(crate) fn check(lib: &Path, t: &Trust<'_>) -> Result<(), String> {
    // G2b P-C red: the base's answer for Pi (G2a's `check_installed`):
    // no pin.
    let _ = (lib, t);
    Err(format!(
        "no pinned copy of pi for {} in this derm (G2a line 4)",
        std::env::consts::ARCH
    ))
}

#[cfg(not(unix))]
pub(crate) fn check(_lib: &Path, _t: &Trust<'_>) -> Result<(), String> {
    Err("Pi's root copies are macOS's".into())
}

#[cfg(all(test, unix))]
#[path = "pi_copies_tests.rs"]
mod tests;
