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
//! - derm-pi, `DERM_PI`, from the bytes this derm carries
//!   ([`DERM_PI_FILES`]), so the copy and the derm that checks it agree.
//! - The wrapper, `PI_WRAPPER`: `#!` names Pi's node with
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

use std::path::Path;

use super::harness_pins::Trust;

/// Pi's folder under derm's root folder (contract C6). Test-only: no
/// code path reads it (fix round 4; macOS clippy's dead_code).
#[cfg(test)]
pub(crate) const PI_DIR: &str = "/usr/local/lib/derm/pi";
/// Pi's own node (the Pi design 3.3 (a): READER for Pi's store once P-B
/// sets it; tool commands keep `bin/node`).
pub(crate) const PI_NODE: &str = "/usr/local/lib/derm/pi/node";
/// Pi 1.6.0's package, the tarball's `package/` folder.
pub(crate) const PI_PKG: &str = "/usr/local/lib/derm/pi/pkg";
/// The program the helper runs for Pi (`launch::HARNESSES`); test-only,
/// where it is checked against that table.
#[cfg(test)]
pub(crate) const PI_WRAPPER: &str = "/usr/local/lib/derm/bin/pi";
/// derm-pi's root copy: Linux's path (`run::user::project::PI_PACKAGE`);
/// test-only.
#[cfg(test)]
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

/// `jiti` 2.7.0, the version Pi 1.6.0's `package.json` pins exactly (V: the
/// registry's `dependencies.jiti` = "2.7.0" for
/// `@earendil-works/pi-coding-agent@1.6.0`). Pi's bundle marks itself
/// `isBundledNode` (`dist/bundle/chunks/chunk-36QC74V4.js`), so every
/// extension, derm-pi's gate among them, loads through
/// `chunks/jiti-static-loader-2RCDI6B4.js`, which is
/// `createRequire(import.meta.url)("jiti")`, and the tarball carries no
/// `jiti` (review H1). Installed at `<pkg>/node_modules/jiti`, the first
/// folder node's lookup reaches from `dist/bundle/chunks` that holds it
/// (V: the registry's tarball, sha512 = its `dist.integrity`
/// `AC/7JofJ…bKbNgQ==`; 16 regular files under `package/`, no dependency).
pub(crate) const JITI_PIN: TreePin = TreePin {
    url: "https://registry.npmjs.org/jiti/-/jiti-2.7.0.tgz",
    tgz_bytes: 427_320,
    tgz_sha256: "8dd0d365fb49c0e7cc42d6a00df6fb2da9056fc24492094346fc34ecdbcf28ca",
    top: "package",
    tree_sha256: "ae4c07d13db318ea1094f6a7be83dcea7c362847379cd088e345cb857bff24fd",
    files: 16,
    version: "2.7.0",
};

/// The other packages Pi 1.6.0's bundle names by a bare specifier and does
/// not carry (V: every `require`/`import()` of a non-built-in name in
/// `dist/bundle`, read; review H1), each loaded in a `try` that carries on
/// without it: `@silvia-odwyer/photon-node` (image resizing, `import()`),
/// `kerberos` (Negotiate proxy auth, `import()`), `bufferutil` and
/// `utf-8-validate` (ws's speed-ups, `require` unless `WS_NO_*`). derm puts
/// a stub of each at `<pkg>/node_modules/<name>` that throws, so node's
/// lookup stops in derm's pinned tree and never reaches a copy elsewhere on
/// the Mac (`/usr/local/lib/node_modules`, `/node_modules`, …): the feature
/// is off, as with the bare package. `@aws-sdk/signature-v4-crt` is only
/// named in an error's text (nothing loads it) and `typebox/*` only in the
/// text of generated code, so neither needs one.
pub(crate) const MODULE_STUBS: [&str; 4] = [
    "@silvia-odwyer/photon-node",
    "bufferutil",
    "kerberos",
    "utf-8-validate",
];

/// A stub's two files (relative to its folder, text): a CommonJS
/// `package.json` and an `index.js` that throws, for `require` and
/// `import()` alike.
pub(crate) fn stub_files(name: &str) -> [(&'static str, String); 2] {
    [
        (
            "index.js",
            format!(
                "\"use strict\";\n\
                 // derm's Pi (G2b stage 3): Pi 1.6.0 loads {name} if it can; derm does\n\
                 // not install it, and this file ends node's lookup in derm's tree.\n\
                 throw new Error({:?});\n",
                format!("{name} is not installed in derm's Pi")
            ),
        ),
        (
            "package.json",
            format!("{{\"name\":{name:?},\"version\":\"0.0.0\",\"private\":true,\"main\":\"index.js\"}}\n"),
        ),
    ]
}

/// The entries the stubs make under `node_modules` (with `node_modules`
/// itself and every folder above a stub), as [`tree_entries`] reads them.
pub(crate) fn stub_entries() -> Vec<Entry> {
    let mut v = vec![Entry::Dir("node_modules".into())];
    for name in MODULE_STUBS {
        let base = format!("node_modules/{name}");
        if let Some((scope, _)) = name.split_once('/') {
            let d = Entry::Dir(format!("node_modules/{scope}"));
            if !v.contains(&d) {
                v.push(d);
            }
        }
        v.push(Entry::Dir(base.clone()));
        for (f, text) in stub_files(name) {
            v.push(Entry::File(
                format!("{base}/{f}"),
                false,
                sha256_hex(text.as_bytes()),
            ));
        }
    }
    v
}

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
    let mut t = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n",
    );
    for k in OFFICIAL_ENTITLEMENTS
        .iter()
        .filter(|k| **k != GET_TASK_ALLOW)
    {
        t.push_str(&format!("    <key>{k}</key>\n    <true/>\n"));
    }
    t.push_str("</dict>\n</plist>\n");
    t
}

/// `bin/pi`: XNU passes the `#!` line's words to the interpreter one by
/// one (`bsd/kern/kern_exec.c:6754-6795` at xnu-12377.121.6, V by read),
/// so node gets `--disable-sigusr1` before the script. The script is
/// CommonJS (no package.json above `bin/`) and imports Pi's bundle by its
/// absolute path; Pi reads `process.argv.slice(2)` (`dist/bundle/
/// cli-runtime.js`), which this leaves as the chat's words.
///
/// Before the import it turns off two caches a tool command could plant
/// code in (review M2), whatever the environment says: node's compile
/// cache, which Pi's `dist/bundle/cli.js:4` turns on with
/// `enableCompileCache()` (V: node 22.23.5's `src/env.cc`
/// `Environment::EnableCompileCache` returns "Disabled by
/// NODE_DISABLE_COMPILE_CACHE" when the variable is set at the call; run
/// here), and jiti's file cache for Pi's extensions (V: Pi 1.6.0's
/// `dist/bundle/chunks/jiti-loader-GL4HJFAD.js` reads `JITI_FS_CACHE` as
/// JSON at `createJiti`, which Pi calls with no `fsCache` of its own). A
/// `NODE_COMPILE_CACHE` already in the environment is read by node before
/// this script runs, so the helper's environment list must still drop it
/// (P-B's).
///
/// `--no-global-search-paths` (review H1; V: node 22.23.5
/// `src/node_options.cc:632`, `lib/internal/modules/cjs/loader.js:461-463`
/// skips `Module._initPaths`, so neither `$NODE_PATH` nor
/// `$HOME/.node_modules`, `$HOME/.node_libraries` or `<prefix>/lib/node`
/// is searched; run here: `Module.globalPaths` is `[]`, and the command
/// line wins over `NODE_OPTIONS=--global-search-paths`). The script checks
/// `globalPaths` is empty before anything else and exits 78 if not, so a
/// `#!` line read differently fails closed.
pub(crate) fn wrapper_text() -> String {
    format!(
        "#!{PI_NODE} --disable-sigusr1 --no-global-search-paths\n\
         // derm's Pi (G2b stage 3): Pi 1.6.0 on its own node, which no other\n\
         // program of a chat runs. Written by derm's installer; do not edit.\n\
         \"use strict\";\n\
         if (require(\"node:module\").globalPaths.length !== 0) {{\n\
         \x20 process.stderr.write(\"derm's Pi: node's global module folders are on; Pi does not start\\n\");\n\
         \x20 process.exit(78);\n\
         }}\n\
         process.env.NODE_DISABLE_COMPILE_CACHE = \"1\";\n\
         process.env.JITI_FS_CACHE = \"false\";\n\
         import({:?});\n",
        format!("{PI_PKG}/dist/bundle/cli.js")
    )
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
    let mut v: Vec<&Entry> = entries.iter().collect();
    v.sort_by(|a, b| a.path().as_bytes().cmp(b.path().as_bytes()));
    let mut text = String::new();
    for e in v {
        match e {
            Entry::Dir(p) => text.push_str(&format!("D {p}\n")),
            Entry::File(p, x, h) => {
                text.push_str(&format!("F {p} {} {h}\n", if *x { "755" } else { "644" }))
            }
        }
    }
    sha256_hex(text.as_bytes())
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
    Ok(digest_of(&tree_entries(root, t)?))
}

#[cfg(unix)]
pub(crate) fn tree_entries(root: &Path, t: &Trust<'_>) -> Result<Vec<Entry>, String> {
    use super::harness_pins::{open_source, owned_file, stream, walk};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    let parent = root
        .parent()
        .ok_or_else(|| format!("{} has no folder", root.display()))?;
    walk(parent, t)?;
    let mut out = Vec::new();
    let mut bytes = 0u64;
    let mut todo = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, rel)) = todo.pop() {
        let m = std::fs::symlink_metadata(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        if !m.file_type().is_dir() || m.uid() != t.owner || m.mode() & 0o7777 != 0o755 {
            return Err(format!(
                "{} is not a folder of uid {}'s at 0755",
                dir.display(),
                t.owner
            ));
        }
        super::acl::link_only_denies(&dir)?;
        if !rel.is_empty() {
            out.push(Entry::Dir(rel.clone()));
        }
        let rd = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for d in rd {
            let d = d.map_err(|e| format!("{}: {e}", dir.display()))?;
            let name = d
                .file_name()
                .into_string()
                .map_err(|n| format!("{}: a name that is not UTF-8: {n:?}", dir.display()))?;
            if name.contains('\n') || name.contains(' ') && name.trim() != name {
                return Err(format!(
                    "{}: a name derm does not take: {name:?}",
                    dir.display()
                ));
            }
            let p = d.path();
            let r = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            if out.len() + todo.len() > MAX_ENTRIES {
                return Err(format!(
                    "{} holds more than {MAX_ENTRIES} entries",
                    root.display()
                ));
            }
            let lm = std::fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            if lm.file_type().is_dir() {
                todo.push((p, r));
                continue;
            }
            if !lm.file_type().is_file() {
                return Err(format!("{} is not a regular file or a folder", p.display()));
            }
            let f = open_source(&p)?;
            let size = owned_file(&f, &p, t.owner)?;
            let mode = f
                .metadata()
                .map_err(|e| format!("{}: {e}", p.display()))?
                .mode()
                & 0o7777;
            if mode != 0o644 && mode != 0o755 {
                return Err(format!("{} is at {mode:o}, not 0644 or 0755", p.display()));
            }
            super::acl::fd_only_denies(f.as_raw_fd(), &p)?;
            bytes += size;
            if bytes > MAX_TREE_BYTES {
                return Err(format!(
                    "{} holds more than {MAX_TREE_BYTES} bytes",
                    root.display()
                ));
            }
            let (n, h) = stream(&f, size + 1, None).map_err(|e| format!("{}: {e}", p.display()))?;
            if n != size {
                return Err(format!("{} changed while it was read", p.display()));
            }
            out.push(Entry::File(r, mode == 0o755, h));
        }
    }
    Ok(out)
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
/// `CS_ADHOC` (`cs_blobs.h:37`); test-only, for the tests' signatures.
#[cfg(test)]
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
    let bad = |w: &str| Err(format!("not a signed thin arm64 Mach-O: {w}"));
    if head.len() < 32 {
        return Ok((32, None));
    }
    if le32(head, 0) != Some(MH_MAGIC_64) {
        return bad("no MH_MAGIC_64");
    }
    if le32(head, 4) != Some(CPU_TYPE_ARM64) {
        return bad("not arm64");
    }
    let ncmds = le32(head, 16).unwrap_or(0) as usize;
    let sizeofcmds = le32(head, 20).unwrap_or(0) as usize;
    if sizeofcmds > 1 << 20 || ncmds > 1 << 14 {
        return bad("load commands too large");
    }
    let need = 32 + sizeofcmds;
    if head.len() < need {
        return Ok((need, None));
    }
    let mut off = 32;
    let mut found = None;
    for _ in 0..ncmds {
        let (Some(cmd), Some(size)) = (le32(head, off), le32(head, off + 4)) else {
            return bad("a load command past the header");
        };
        let size = size as usize;
        if size < 8 || off + size > need {
            return bad("a load command's size");
        }
        if cmd == LC_CODE_SIGNATURE {
            if found.is_some() || size < 16 {
                return bad("LC_CODE_SIGNATURE twice or short");
            }
            let o = u64::from(le32(head, off + 8).unwrap_or(0));
            let s = u64::from(le32(head, off + 12).unwrap_or(0));
            found = Some((o, s));
        }
        off += size;
    }
    match found {
        Some((_, s)) if s == 0 || s > MAX_SIG => bad("its signature's size"),
        Some(r) => Ok((need, Some(r))),
        None => bad("no LC_CODE_SIGNATURE"),
    }
}

/// The parts of an embedded signature (a `CS_SuperBlob`) [`signature_ok`]
/// reads; every offset and length bounded by the blob.
pub(crate) fn parse_superblob(sb: &[u8]) -> Result<Signature, String> {
    let bad = |w: &str| Err(format!("the code signature is not one derm reads: {w}"));
    if be32(sb, 0) != Some(CSMAGIC_EMBEDDED_SIGNATURE) {
        return bad("no CSMAGIC_EMBEDDED_SIGNATURE");
    }
    let length = be32(sb, 4).unwrap_or(0) as usize;
    let count = be32(sb, 8).unwrap_or(0) as usize;
    if length > sb.len() || length < 12 || count > 64 || 12 + 8 * count > length {
        return bad("its length or count");
    }
    let sb = &sb[..length];
    let mut s = Signature::default();
    for i in 0..count {
        let off = be32(sb, 12 + 8 * i + 4).unwrap_or(0) as usize;
        let (Some(magic), Some(blen)) = (be32(sb, off), be32(sb, off + 4)) else {
            return bad("a blob past the end");
        };
        let blen = blen as usize;
        if blen < 8 || off.checked_add(blen).is_none_or(|e| e > sb.len()) {
            return bad("a blob's length");
        }
        let blob = &sb[off..off + blen];
        match magic {
            CSMAGIC_CODEDIRECTORY => {
                let Some(flags) = be32(blob, 12) else {
                    return bad("a short CodeDirectory");
                };
                s.cd_flags.push(flags);
            }
            CSMAGIC_EMBEDDED_ENTITLEMENTS => {
                if s.xml.is_some() {
                    return bad("two XML entitlement blobs");
                }
                s.xml = Some(String::from_utf8_lossy(&blob[8..]).into_owned());
            }
            CSMAGIC_EMBEDDED_DER_ENTITLEMENTS => {
                if s.der.is_some() {
                    return bad("two DER entitlement blobs");
                }
                s.der = Some(blob[8..].to_vec());
            }
            _ => {}
        }
    }
    if s.cd_flags.is_empty() {
        return bad("no CodeDirectory");
    }
    Ok(s)
}

/// The start's rule for Pi's node (line 11, T8): the hardened runtime on
/// every CodeDirectory, and `get-task-allow` named in neither entitlement
/// blob (by name, whatever its value: a `false` refuses too, which only
/// fails closed). `Err` names what is wrong.
pub(crate) fn signature_ok(s: &Signature) -> Result<(), String> {
    if s.cd_flags.is_empty() || s.cd_flags.iter().any(|f| f & CS_RUNTIME == 0) {
        return Err(format!(
            "Pi's node at {PI_NODE} is not signed with the hardened runtime (CodeDirectory flags {:?})",
            s.cd_flags
        ));
    }
    let named = s.xml.as_deref().is_some_and(|x| x.contains(GET_TASK_ALLOW))
        || s.der.as_deref().is_some_and(|d| {
            d.windows(GET_TASK_ALLOW.len())
                .any(|w| w == GET_TASK_ALLOW.as_bytes())
        });
    if named {
        return Err(format!(
            "Pi's node at {PI_NODE} carries the entitlement {GET_TASK_ALLOW}, which lets a \
             process of its user take its task port; derm's installer re-signs node without it \
             (packaging/macos/agent-user/install.sh)"
        ));
    }
    Ok(())
}

/// The embedded signature of the open Mach-O `f` (`len` bytes).
#[cfg(unix)]
pub(crate) fn signature(f: &std::fs::File, len: u64) -> Result<Signature, String> {
    use std::os::unix::fs::FileExt;
    let read = |at: u64, n: usize| -> Result<Vec<u8>, String> {
        let mut b = vec![0u8; n];
        f.read_exact_at(&mut b, at)
            .map_err(|e| format!("Pi's node: {e}"))?;
        Ok(b)
    };
    let mut head = read(0, 32.min(len as usize))?;
    let (need, range) = code_signature_range(&head)?;
    let range = match range {
        Some(r) => r,
        None => {
            if need as u64 > len {
                return Err("Pi's node: its load commands run past its end".into());
            }
            head = read(0, need)?;
            code_signature_range(&head)?
                .1
                .ok_or("Pi's node: no load commands")?
        }
    };
    let (off, size) = range;
    if off.checked_add(size).is_none_or(|e| e > len) {
        return Err("Pi's node: its signature runs past its end".into());
    }
    parse_superblob(&read(off, size as usize)?)
}

/// P-C-1 (d): the DER entitlements blob's payload for `keys`, each `true`.
/// Red: not built yet (G2b P-C-1 (d) red).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn der_of(_keys: &[&str]) -> Vec<u8> {
    Vec::new()
}

/// P-C-1 (d): [`der_of`] the official set less [`GET_TASK_ALLOW`].
/// Red: not built yet.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn entitlements_der() -> Vec<u8> {
    Vec::new()
}

/// P-C-1 (d): derm's own ad hoc signature of the Mach-O at `path`, in
/// place. Red: not built yet.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn adhoc_sign(_path: &Path) -> Result<(), String> {
    Err("derm's ad hoc signer is not built yet (G2b P-C-1 (d) red)".into())
}

/// The installed wrapper, node, package and derm-pi under `lib`
/// (`/usr/local/lib/derm` outside tests), each its pin; `Err` names the
/// first that is not, after "no pinned copy of pi" (G2a's words for Pi
/// with no pin, which its test 7 reads).
pub(crate) fn check(lib: &Path, t: &Trust<'_>) -> Result<(), String> {
    check_with(lib, t, &PiPins::real())
}

/// The pins [`check`] reads for the parts derm cannot rebuild from its own
/// bytes: the re-signed node's size and sha256 ([`NODE_PIN`]'s `resigned`)
/// and Pi's package's tree digest ([`PI_PIN`]'s `tree_sha256`). A parameter
/// so the tests can reach every part of the check (review M1); outside the
/// tests it is always [`PiPins::real`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PiPins<'a> {
    pub node: Option<(u64, &'a str)>,
    /// Pi's own files: the package less `node_modules`.
    pub pkg_tree: &'a str,
    /// `node_modules/jiti`'s tree (review H1).
    pub jiti_tree: &'a str,
}

impl PiPins<'static> {
    pub(crate) const fn real() -> Self {
        PiPins {
            node: NODE_PIN.resigned,
            pkg_tree: PI_PIN.tree_sha256,
            jiti_tree: JITI_PIN.tree_sha256,
        }
    }
}

/// [`check`] against `pins`.
pub(crate) fn check_with(lib: &Path, t: &Trust<'_>, pins: &PiPins<'_>) -> Result<(), String> {
    check_parts(lib, t, pins)
        .map_err(|why| format!("no pinned copy of pi in {}: {why}", lib.display()))
}

#[cfg(unix)]
fn check_parts(lib: &Path, t: &Trust<'_>, pins: &PiPins<'_>) -> Result<(), String> {
    use super::harness_pins::{open_source, owned_file, stream, walk};
    use std::os::fd::AsRawFd;
    let reinstall = "derm's installer puts it there (packaging/macos/agent-user/install.sh)";
    // The wrapper: exactly this derm's text.
    let w = lib.join("bin/pi");
    walk(w.parent().unwrap_or(lib), t)?;
    let f = open_source(&w)?;
    let size = owned_file(&f, &w, t.owner)?;
    super::acl::fd_only_denies(f.as_raw_fd(), &w)?;
    let want = wrapper_text();
    let mut got = Vec::new();
    {
        use std::io::Read;
        Read::take(&f, want.len() as u64 + 1)
            .read_to_end(&mut got)
            .map_err(|e| format!("{}: {e}", w.display()))?;
    }
    if size != want.len() as u64 || got != want.as_bytes() {
        return Err(format!(
            "{} is not derm's Pi wrapper; {reinstall}",
            w.display()
        ));
    }
    // Pi's node: the re-signed pin, then its signature from the same file.
    let n = lib.join("pi/node");
    walk(n.parent().unwrap_or(lib), t)?;
    let f = open_source(&n)?;
    let size = owned_file(&f, &n, t.owner)?;
    super::acl::fd_only_denies(f.as_raw_fd(), &n)?;
    signature_ok(&signature(&f, size)?)?;
    let Some((rbytes, rsha)) = pins.node else {
        return Err(
            "no pinned re-signed node for Pi in this derm (G2b stage 3, PI-4t: T5 not settled)"
                .into(),
        );
    };
    if size != rbytes {
        return Err(format!(
            "{} is not Pi's pinned node ({size} bytes); {reinstall}",
            n.display()
        ));
    }
    let (got_n, h) = stream(&f, size + 1, None).map_err(|e| format!("{}: {e}", n.display()))?;
    if got_n != size || h != rsha {
        return Err(format!(
            "{} is not Pi's pinned node (sha256 {h}); {reinstall}",
            n.display()
        ));
    }
    // Pi's package (its own files, jiti, derm's stubs) and derm-pi: their
    // tree digests.
    pkg_ok(&lib.join("pi/pkg"), t, pins).map_err(|why| format!("{why}; {reinstall}"))?;
    let dp = lib.join("derm-pi");
    let d = tree_digest(&dp, t)?;
    if d != digest_of(&derm_pi_entries()) {
        return Err(format!(
            "{} is not this derm's derm-pi (tree {d}); {reinstall}",
            dp.display()
        ));
    }
    Ok(())
}

/// Pi's installed package at `pkg`: Pi's own files (all but
/// `node_modules`) are `pins.pkg_tree`; `node_modules/jiti` is
/// `pins.jiti_tree`; the rest of `node_modules` is exactly derm's stubs
/// ([`stub_entries`]). `Err` names the first that is not (review H1).
#[cfg(unix)]
pub(crate) fn pkg_ok(pkg: &Path, t: &Trust<'_>, pins: &PiPins<'_>) -> Result<(), String> {
    let (mut own, mut jiti, mut rest) = (Vec::new(), Vec::new(), Vec::new());
    let mut has_jiti = false;
    for e in tree_entries(pkg, t)? {
        let p = e.path().to_string();
        if p == "node_modules/jiti" {
            has_jiti = true;
        } else if let Some(r) = p.strip_prefix("node_modules/jiti/") {
            jiti.push(match e {
                Entry::Dir(_) => Entry::Dir(r.into()),
                Entry::File(_, x, h) => Entry::File(r.into(), x, h),
            });
        } else if p == "node_modules" || p.starts_with("node_modules/") {
            rest.push(e);
        } else {
            own.push(e);
        }
    }
    let d = digest_of(&own);
    if d != pins.pkg_tree {
        return Err(format!(
            "{} is not Pi {}'s pinned package (tree {d})",
            pkg.display(),
            PI_PIN.version
        ));
    }
    let j = pkg.join("node_modules/jiti");
    if !has_jiti {
        return Err(format!(
            "{} is missing: Pi loads every extension through it (review H1)",
            j.display()
        ));
    }
    let d = digest_of(&jiti);
    if d != pins.jiti_tree {
        return Err(format!(
            "{} is not jiti {}'s pinned tree (tree {d})",
            j.display(),
            JITI_PIN.version
        ));
    }
    let d = digest_of(&rest);
    if d != digest_of(&stub_entries()) {
        return Err(format!(
            "{} holds what derm did not put there (tree {d})",
            pkg.join("node_modules").display()
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_parts(_lib: &Path, _t: &Trust<'_>, _pins: &PiPins<'_>) -> Result<(), String> {
    Err("Pi's root copies are macOS's".into())
}

/// `derm agents macos-pi-pins`: the three tarballs the installer fetches
/// for Pi (node, Pi, jiti), a line each: `<part> <url> <bytes> <sha256>`.
pub(crate) fn pins_text() -> String {
    format!(
        "node {} {} {}\npi {} {} {}\njiti {} {} {}\n",
        NODE_PIN.url,
        NODE_PIN.tgz_bytes,
        NODE_PIN.tgz_sha256,
        PI_PIN.url,
        PI_PIN.tgz_bytes,
        PI_PIN.tgz_sha256,
        JITI_PIN.url,
        JITI_PIN.tgz_bytes,
        JITI_PIN.tgz_sha256
    )
}

/// The re-sign, by absolute path with every word fixed: ad hoc, the
/// hardened runtime, the identifier `node` (so the bytes do not depend on
/// the work file's name, T5) and [`entitlements_plist`]. codesign(1).
pub(crate) const CODESIGN: &str = "/usr/bin/codesign";
pub(crate) fn resign_argv(ents: &str, file: &str) -> Vec<String> {
    [
        CODESIGN,
        "--sign",
        "-",
        "--force",
        "--options",
        "runtime",
        "--identifier",
        "node",
        "--entitlements",
        ents,
        file,
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect()
}
/// bsdtar as G2a's installer runs it (`install.sh` step 1b): no owner, ACL,
/// xattr, flag or Mac metadata from the tarball; `member` only.
pub(crate) const TAR: &str = "/usr/bin/tar";
pub(crate) fn tar_argv(tgz: &str, into: &str, member: &str) -> Vec<String> {
    [
        TAR,
        "-xzf",
        tgz,
        "-C",
        into,
        "--no-same-owner",
        "--no-acls",
        "--no-xattrs",
        "--no-fflags",
        "--no-mac-metadata",
        member,
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect()
}

/// Runs `argv` with an empty environment and no input; `Err` names it.
#[cfg(unix)]
fn run_tool(argv: &[String]) -> Result<(), String> {
    let out = std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .env_clear()
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("{}: {e}", argv[0]))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{} exited {}: {}",
            argv.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Copies `src` (a file of `t.owner`'s in a folder G2a's walk passes) to
/// the new file `dst` (0600), bounded by `size`, and checks the size and
/// sha256 while copying; a mismatch removes `dst` and prints no digest.
#[cfg(unix)]
fn copy_pinned(src: &Path, dst: &Path, size: u64, sha: &str, t: &Trust<'_>) -> Result<(), String> {
    use super::harness_pins::{open_source, owned_file, stream, walk};
    use std::os::unix::fs::OpenOptionsExt;
    let f = open_source(src)?;
    let mismatch = || {
        format!(
            "{} does not match its pin; nothing of Pi was installed",
            src.display()
        )
    };
    if owned_file(&f, src, t.owner)? != size {
        return Err(mismatch());
    }
    walk(src.parent().ok_or("no folder")?, t)?;
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dst)
        .map_err(|e| format!("{}: {e}", dst.display()))?;
    let r = stream(&f, size + 1, Some(&mut out)).and_then(|r| out.sync_all().map(|()| r));
    if !matches!(&r, Ok((n, h)) if *n == size && h == sha) {
        drop(out);
        let _ = std::fs::remove_file(dst);
        return Err(match r {
            Err(e) => format!("{}: {e}", src.display()),
            Ok(_) => mismatch(),
        });
    }
    Ok(())
}

/// Every folder under `root` to 0755 and every file to 0755 (any exec bit)
/// or 0644, root's; anything else refuses (the tree check reads the same).
#[cfg(unix)]
fn normalize(root: &Path) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mut todo = vec![root.to_path_buf()];
    while let Some(d) = todo.pop() {
        std::os::unix::fs::lchown(&d, Some(0), Some(0))
            .map_err(|e| format!("{}: {e}", d.display()))?;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("{}: {e}", d.display()))?;
        for e in std::fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))? {
            let p = e.map_err(|e| e.to_string())?.path();
            let m = std::fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            if m.is_dir() {
                todo.push(p);
            } else if m.file_type().is_file() {
                std::os::unix::fs::lchown(&p, Some(0), Some(0))
                    .map_err(|e| format!("{}: {e}", p.display()))?;
                let mode = if m.mode() & 0o111 != 0 { 0o755 } else { 0o644 };
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode))
                    .map_err(|e| format!("{}: {e}", p.display()))?;
            } else {
                return Err(format!(
                    "{} in Pi's tarball is not a file or a folder",
                    p.display()
                ));
            }
        }
    }
    Ok(())
}

/// The work folder, removed on every way out.
#[cfg(unix)]
struct Work(std::path::PathBuf);
#[cfg(unix)]
impl Drop for Work {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The installer's step for Pi (`install.sh` step 1c), as root from derm's
/// root copy: from `cache` (a root-only folder holding the three tarballs
/// [`pins_text`] names, by their file names), each checked by size and
/// sha256 before tar reads it; node's binary checked against the official
/// pin, re-signed ([`resign_argv`]), its signature checked and its bytes
/// against [`NODE_PIN`]'s `resigned`; Pi's package normalized and checked
/// against its tree digest; derm-pi and the wrapper from this derm's
/// bytes. Everything is built in `<lib>/.pi.<pid>` (0700) and renamed into
/// place only when every part passed, then [`check`] reads the result.
/// Returns what it did, a line a part.
#[cfg(unix)]
pub(crate) fn place(cache: &Path, lib: &Path, t: &Trust<'_>) -> Result<String, String> {
    use super::harness_pins::walk;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    walk(cache, t)?;
    walk(lib, t)?;
    let work = Work(lib.join(format!(".pi.{}", std::process::id())));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&work.0)
        .map_err(|e| format!("{}: {e}", work.0.display()))?;
    let w = |n: &str| work.0.join(n);
    let s = |p: &Path| p.display().to_string();
    let name = |url: &str| url.rsplit('/').next().unwrap_or_default().to_string();
    let mut said = String::new();
    // The tarballs.
    copy_pinned(
        &cache.join(name(NODE_PIN.url)),
        &w("node.tgz"),
        NODE_PIN.tgz_bytes,
        NODE_PIN.tgz_sha256,
        t,
    )?;
    copy_pinned(
        &cache.join(name(PI_PIN.url)),
        &w("pi.tgz"),
        PI_PIN.tgz_bytes,
        PI_PIN.tgz_sha256,
        t,
    )?;
    copy_pinned(
        &cache.join(name(JITI_PIN.url)),
        &w("jiti.tgz"),
        JITI_PIN.tgz_bytes,
        JITI_PIN.tgz_sha256,
        t,
    )?;
    // node: the official binary, then the re-sign.
    run_tool(&tar_argv(&s(&w("node.tgz")), &s(&work.0), NODE_PIN.member))?;
    copy_pinned(
        &w(NODE_PIN.member),
        &w("node"),
        NODE_PIN.bin_bytes,
        NODE_PIN.bin_sha256,
        t,
    )?;
    std::fs::write(w("ents.plist"), entitlements_plist()).map_err(|e| e.to_string())?;
    run_tool(&resign_argv(&s(&w("ents.plist")), &s(&w("node"))))?;
    let f = std::fs::File::open(w("node")).map_err(|e| e.to_string())?;
    let size = f.metadata().map_err(|e| e.to_string())?.len();
    signature_ok(&signature(&f, size)?)?;
    let (_, h) = super::harness_pins::stream(&f, size + 1, None).map_err(|e| e.to_string())?;
    said.push_str(&format!(
        "Pi's node {} re-signed: {size} bytes, sha256 {h}\n",
        NODE_PIN.version
    ));
    match NODE_PIN.resigned {
        Some((b, p)) if b == size && p == h => {}
        Some(_) => return Err(format!("the re-signed node is not its pin (this codesign gave {size} bytes, sha256 {h}); nothing of Pi was installed")),
        None => return Err(format!("no pinned re-signed node for Pi in this derm (T5 not settled; this codesign gave {size} bytes, sha256 {h}); nothing of Pi was installed")),
    }
    std::fs::set_permissions(w("node"), std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    // Pi's package.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(w("pi-x"))
        .map_err(|e| e.to_string())?;
    run_tool(&tar_argv(&s(&w("pi.tgz")), &s(&w("pi-x")), PI_PIN.top))?;
    let pkg = w("pi-x").join(PI_PIN.top);
    // Pi's tarball has no node_modules (V: its listing); one here would mix
    // with jiti's and the stubs.
    if std::fs::symlink_metadata(pkg.join("node_modules")).is_ok() {
        return Err(format!(
            "Pi {}'s package holds a node_modules; nothing of Pi was installed",
            PI_PIN.version
        ));
    }
    // jiti, Pi's own pinned version (review H1), at node_modules/jiti.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(w("jiti-x"))
        .map_err(|e| e.to_string())?;
    run_tool(&tar_argv(
        &s(&w("jiti.tgz")),
        &s(&w("jiti-x")),
        JITI_PIN.top,
    ))?;
    std::fs::DirBuilder::new()
        .mode(0o755)
        .create(pkg.join("node_modules"))
        .map_err(|e| e.to_string())?;
    std::fs::rename(
        w("jiti-x").join(JITI_PIN.top),
        pkg.join("node_modules/jiti"),
    )
    .map_err(|e| e.to_string())?;
    // derm's stubs for the bundle's other bare packages.
    for name in MODULE_STUBS {
        let to = pkg.join("node_modules").join(name);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&to)
            .map_err(|e| format!("{}: {e}", to.display()))?;
        for (f, text) in stub_files(name) {
            std::fs::write(to.join(f), text).map_err(|e| format!("{}: {e}", to.display()))?;
        }
    }
    normalize(&pkg)?;
    std::fs::set_permissions(w("pi-x"), std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    pkg_ok(&pkg, t, &PiPins::real()).map_err(|why| {
        format!("Pi's package as built is not its pins ({why}); nothing of Pi was installed")
    })?;
    // derm-pi, from this derm.
    let dp = w("derm-pi");
    std::fs::DirBuilder::new()
        .mode(0o755)
        .create(&dp)
        .map_err(|e| e.to_string())?;
    for (p, b) in DERM_PI_FILES {
        let to = dp.join(p);
        if let Some(parent) = to.parent() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(parent)
                .map_err(|e| e.to_string())?;
        }
        std::fs::write(&to, b).map_err(|e| format!("{}: {e}", to.display()))?;
    }
    normalize(&dp)?;
    if tree_digest(&dp, t)? != digest_of(&derm_pi_entries()) {
        return Err("derm-pi as written is not this derm's; nothing of Pi was installed".into());
    }
    // The wrapper.
    std::fs::write(w("pi.wrapper"), wrapper_text()).map_err(|e| e.to_string())?;
    std::fs::set_permissions(w("pi.wrapper"), std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    into_place(&work.0, &pkg, lib, t, &|| check(lib, t))?;
    let pi = lib.join("pi");
    said.push_str(&format!(
        "Pi {} at {}, derm-pi at {}, bin/pi: checked\n",
        PI_PIN.version,
        s(&pi.join("pkg")),
        s(&lib.join("derm-pi"))
    ));
    Ok(said)
}

/// Puts the parts [`place`] built in `work` (`node`, `pkg`, `derm-pi`,
/// `pi.wrapper`) into `lib` by rename; an old tree moves into `work`, which
/// goes with it. Then `check` reads the result; what does not read back as
/// its pins is taken out again.
#[cfg(unix)]
fn into_place(
    work: &Path,
    pkg: &Path,
    lib: &Path,
    t: &Trust<'_>,
    check: &dyn Fn() -> Result<(), String>,
) -> Result<(), String> {
    use super::harness_pins::walk;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    // `lib/pi`: a folder, made here or found; never a link (one open, no
    // link followed, and the mode set on that descriptor; review L3).
    let pi = lib.join("pi");
    if std::fs::symlink_metadata(&pi).is_err() {
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&pi)
            .map_err(|e| format!("{}: {e}", pi.display()))?;
    }
    let not_folder = || {
        format!(
            "{} is not a folder; nothing of Pi was installed",
            pi.display()
        )
    };
    let fd = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&pi)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => not_folder(),
            _ => format!("{}: {e}", pi.display()),
        })?;
    if !fd.metadata().map_err(|e| e.to_string())?.is_dir() {
        return Err(not_folder());
    }
    fd.set_permissions(std::fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("{}: {e}", pi.display()))?;
    drop(fd);
    walk(&pi, t)?;
    // Into place: each by rename; an old tree moves into the work folder,
    // which goes with it. From the first rename on, every way out that is
    // not a pass takes all of Pi's copies out again (review L3): a mix of
    // new and old parts never stays.
    let rename = |from: &Path, to: &Path| {
        std::fs::rename(from, to).map_err(|e| format!("{}: {e}", to.display()))
    };
    let swap = |from: &Path, to: &Path, old: &str| -> Result<(), String> {
        if std::fs::symlink_metadata(to).is_ok() {
            rename(to, &work.join(old))?;
        }
        rename(from, to)
    };
    let went_in = (|| {
        rename(&work.join("node"), &pi.join("node"))?;
        swap(pkg, &pi.join("pkg"), "old-pkg")?;
        swap(&work.join("derm-pi"), &lib.join("derm-pi"), "old-derm-pi")?;
        rename(&work.join("pi.wrapper"), &lib.join("bin/pi"))?;
        check()
    })();
    if let Err(why) = went_in {
        // What went in did not all go in, or does not read back as its
        // pins: none of it stays (std's remove_dir_all does not follow
        // links; `pi` was a folder above).
        let _ = std::fs::remove_file(lib.join("bin/pi"));
        let _ = std::fs::remove_dir_all(&pi);
        let _ = std::fs::remove_dir_all(lib.join("derm-pi"));
        return Err(format!("{why}; Pi's copies were taken out again"));
    }
    Ok(())
}

/// `derm agents macos-pi-place <cache>`: [`place`] as root from derm's root
/// copy (G2a's `root_guard`), in a build that opens macOS accounts (a
/// default build refuses it first, `off::verb`).
pub(crate) fn place_main(
    args: &[String],
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> u8 {
    if !cfg!(target_os = "macos") {
        let _ = writeln!(err, "derm agents: macos-pi-place is for macOS");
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
        if let Err(why) = super::harness_pins::root_guard(ids, &exe) {
            let _ = writeln!(
                err,
                "{}",
                why.replace("macos-harness-take", "macos-pi-place")
            );
            return 1;
        }
        let [cache] = args else {
            let _ = writeln!(
                err,
                "usage: derm agents macos-pi-place <root-only folder of the three tarballs for Pi>"
            );
            return 2;
        };
        if !cache.starts_with('/') {
            let _ = writeln!(
                err,
                "derm agents macos-pi-place: the folder must be an absolute path"
            );
            return 2;
        }
        let lib = Path::new(super::install::apply::ROOT_LIB);
        match place(Path::new(cache), lib, &Trust::real()) {
            Ok(said) => {
                let _ = write!(out, "{said}");
                0
            }
            Err(why) => {
                let _ = writeln!(err, "derm agents macos-pi-place: {why}");
                1
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (args, out);
        2
    }
}

/// `derm agents macos-pi-check`: [`check`] of derm's root folder, as the
/// helper makes it before a Pi chat; exit 0 when every part is its pin.
pub(crate) fn check_main(out: &mut dyn std::io::Write, err: &mut dyn std::io::Write) -> u8 {
    let lib = Path::new(super::install::apply::ROOT_LIB);
    match check(lib, &Trust::real()) {
        Ok(()) => {
            let _ = writeln!(out, "Pi's root copies in {} are their pins", lib.display());
            0
        }
        Err(why) => {
            let _ = writeln!(err, "derm agents macos-pi-check: {why}");
            1
        }
    }
}

#[cfg(all(test, unix))]
#[path = "pi_copies_tests.rs"]
mod tests;
