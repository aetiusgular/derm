//! G2b stage 3, lane P-C: the portable halves of Pi's root copies (the Pi
//! design 3.4 and 7 line 11): the pins, the re-sign's entitlements, the
//! wrapper, the signature check on the real node's signature, the tree
//! digest and the start's check on temp folders. Root, `codesign` and the
//! sandbox are root-macos's (`scripts/auto/ci/root-macos-pi.sh`, T1 to T8).
//!
//! Fixtures (`pi_fixtures/`, rules section 9 item 12): `node-22.23.5.head`
//! and `node-22.23.5.sig`, derived from nodejs.org's node 22.23.5
//! darwin-arm64 binary (sha256 ff9365cc…c53cd8) by
//! `scripts/auto/ci/g2b/pc_sig_fixture.py`: the header verbatim, and the
//! embedded signature with the CodeDirectory's page hashes cut. A signature
//! with no `get-task-allow` is built here from the real CodeDirectory and
//! this derm's own entitlements file; the real re-signed node is T8's, on
//! CI.

use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const HEAD: &[u8] = include_bytes!("pi_fixtures/node-22.23.5.head");
const SIG: &[u8] = include_bytes!("pi_fixtures/node-22.23.5.sig");

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn dir() -> Dir {
    let d = std::env::temp_dir().join(format!("derm-pc-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    Dir(d)
}
fn me() -> u32 {
    derm_core::platform::effective_user()
}
fn trust(d: &Dir) -> Trust<'_> {
    Trust {
        from: &d.0,
        owner: me(),
        pins: Vec::new(),
        standins: &[],
    }
}
fn put(p: &Path, b: &[u8], mode: u32) {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(p, b).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}
fn mode(p: &Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}
/// Every folder under `root` (and `root`) to 0755.
fn dirs_755(root: &Path) {
    mode(root, 0o755);
    for e in std::fs::read_dir(root).unwrap() {
        let p = e.unwrap().path();
        if std::fs::symlink_metadata(&p).unwrap().is_dir() {
            dirs_755(&p);
        }
    }
}

/// The real signature's blobs, by index type.
fn blobs(sb: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let be = |at: usize| u32::from_be_bytes(sb[at..at + 4].try_into().unwrap());
    (0..be(8) as usize)
        .map(|i| {
            let (ty, off) = (be(12 + 8 * i), be(12 + 8 * i + 4) as usize);
            let len = u32::from_be_bytes(sb[off + 4..off + 8].try_into().unwrap()) as usize;
            (ty, sb[off..off + len].to_vec())
        })
        .collect()
}
/// A SuperBlob of `parts`, in order (`CS_SuperBlob`, `cs_blobs.h`).
fn superblob(parts: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut v = vec![0u8; 12 + 8 * parts.len()];
    let mut at = v.len();
    for (i, (ty, b)) in parts.iter().enumerate() {
        v[12 + 8 * i..16 + 8 * i].copy_from_slice(&ty.to_be_bytes());
        v[16 + 8 * i..20 + 8 * i].copy_from_slice(&(at as u32).to_be_bytes());
        at += b.len();
    }
    for (_, b) in parts {
        v.extend_from_slice(b);
    }
    let n = v.len() as u32;
    v[0..4].copy_from_slice(&0xfade_0cc0u32.to_be_bytes());
    v[4..8].copy_from_slice(&n.to_be_bytes());
    v[8..12].copy_from_slice(&(parts.len() as u32).to_be_bytes());
    v
}
/// An XML entitlements blob of `xml`.
fn xml_blob(xml: &str) -> Vec<u8> {
    let mut v = 0xfade_7171u32.to_be_bytes().to_vec();
    v.extend_from_slice(&((xml.len() + 8) as u32).to_be_bytes());
    v.extend_from_slice(xml.as_bytes());
    v
}
/// The real CodeDirectory with `flags`.
fn cd(flags: u32) -> Vec<u8> {
    let mut c = blobs(SIG).into_iter().find(|(t, _)| *t == 0).unwrap().1;
    c[12..16].copy_from_slice(&flags.to_be_bytes());
    c
}
/// The real header with its LC_CODE_SIGNATURE pointing at `sig`, put
/// right after it: a small Mach-O whose signature is `sig`.
fn macho(sig: &[u8]) -> Vec<u8> {
    let mut h = HEAD.to_vec();
    let le = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let (ncmds, mut off) = (le(&h, 16), 32usize);
    for _ in 0..ncmds {
        if le(&h, off) == 0x1d {
            let at = h.len() as u32;
            h[off + 8..off + 12].copy_from_slice(&at.to_le_bytes());
            h[off + 12..off + 16].copy_from_slice(&(sig.len() as u32).to_le_bytes());
        }
        off += le(&h, off + 4) as usize;
    }
    h.extend_from_slice(sig);
    h
}

#[test]
fn pins_are_the_researched_ones() {
    // V by read (status doc, Research): nodejs.org's SHASUMS256.txt of
    // v22.23.5, the tarball's own bytes; the npm registry's dist of
    // @earendil-works/pi-coding-agent@1.6.0.
    assert_eq!(NODE_PIN.version, "22.23.5");
    assert!(NODE_PIN
        .url
        .starts_with("https://nodejs.org/dist/v22.23.5/"));
    assert_eq!(NODE_PIN.tgz_bytes, 50_004_868);
    assert_eq!(NODE_PIN.bin_bytes, 113_024_160);
    assert!(PI_PIN
        .url
        .starts_with("https://registry.npmjs.org/@earendil-works/pi-coding-agent/-/"));
    assert_eq!(
        (PI_PIN.version, PI_PIN.files, PI_PIN.top),
        ("1.6.0", 1328, "package")
    );
    for h in [
        NODE_PIN.tgz_sha256,
        NODE_PIN.bin_sha256,
        PI_PIN.tgz_sha256,
        PI_PIN.tree_sha256,
    ] {
        assert!(
            h.len() == 64
                && h.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "{h}"
        );
    }
}

#[test]
fn every_copy_is_under_derms_root_folder_which_the_last_uninstall_removes() {
    // The last uninstall removes `/usr/local/lib/derm` whole (install
    // `run_uninstall`'s root_dirs, C6), so every Pi copy goes with it.
    let lib = super::super::install::apply::ROOT_LIB;
    for p in [PI_DIR, PI_NODE, PI_PKG, PI_WRAPPER, DERM_PI] {
        assert!(p.starts_with(&format!("{lib}/")), "{p}");
    }
    assert_eq!(PI_WRAPPER, crate::run::user::macos::launch::HARNESSES[2].0);
}

#[test]
fn the_entitlements_are_the_official_set_less_get_task_allow() {
    let t = entitlements_plist();
    assert!(
        t.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist"),
        "{t}"
    );
    assert!(!t.contains("get-task-allow"), "{t}");
    for k in OFFICIAL_ENTITLEMENTS
        .iter()
        .filter(|k| **k != GET_TASK_ALLOW)
    {
        assert!(
            t.contains(&format!("    <key>{k}</key>\n    <true/>\n")),
            "{k}: {t}"
        );
    }
    assert_eq!(t.matches("<key>").count(), 5, "{t}");
    assert_eq!(t.matches("<true/>").count(), 5, "{t}");
    assert!(t.ends_with("</dict>\n</plist>\n"), "{t}");
    // The official set, as the real node's XML blob names it, in order.
    let real = blobs(SIG).into_iter().find(|(ty, _)| *ty == 5).unwrap().1;
    let real = String::from_utf8_lossy(&real[8..]).into_owned();
    let keys: Vec<&str> = real
        .split("<key>")
        .skip(1)
        .map(|s| s.split("</key>").next().unwrap())
        .collect();
    assert_eq!(keys, OFFICIAL_ENTITLEMENTS);
}

#[test]
fn the_wrapper_names_pis_node_with_disable_sigusr1_and_imports_pis_bundle() {
    let t = wrapper_text();
    let mut lines = t.lines();
    assert_eq!(
        lines.next(),
        Some("#!/usr/local/lib/derm/pi/node --disable-sigusr1 --no-global-search-paths"),
        "{t}"
    );
    assert!(
        t.contains("import(\"/usr/local/lib/derm/pi/pkg/dist/bundle/cli.js\");\n"),
        "{t}"
    );
    // Two words after the interpreter (XNU passes each; fix round 2 adds
    // the second, review H1), no other `#!` line, no env lookup.
    assert!(!t.contains("/usr/bin/env"), "{t}");
    assert_eq!(t.matches("#!").count(), 1, "{t}");
}

#[test]
fn the_real_nodes_signature_is_read_from_its_header_and_blob() {
    let (need, r) = code_signature_range(HEAD).unwrap();
    assert_eq!(need, HEAD.len());
    // V: node 22.23.5 darwin-arm64's LC_CODE_SIGNATURE (read here).
    assert_eq!(r, Some((112_128_592, 895_568)));
    let s = parse_superblob(SIG).unwrap();
    assert_eq!(s.cd_flags, vec![CS_RUNTIME]);
    assert!(s
        .xml
        .as_deref()
        .unwrap()
        .contains("<key>com.apple.security.get-task-allow</key>"));
    assert!(s.der.is_some());
}

#[test]
fn t8_the_official_node_is_refused_naming_get_task_allow() {
    let s = parse_superblob(SIG).unwrap();
    let e = signature_ok(&s).unwrap_err();
    assert!(e.contains("com.apple.security.get-task-allow"), "{e}");
    // Through the file, as the helper reads it.
    let d = dir();
    let p = d.0.join("node");
    put(&p, &macho(SIG), 0o755);
    let f = std::fs::File::open(&p).unwrap();
    let e = signature_ok(&signature(&f, f.metadata().unwrap().len()).unwrap()).unwrap_err();
    assert!(e.contains("get-task-allow"), "{e}");
}

#[test]
fn t8_only_the_der_blob_naming_get_task_allow_refuses_too() {
    let real = blobs(SIG);
    let der = real.iter().find(|(t, _)| *t == 7).unwrap().clone();
    let sb = superblob(&[
        (0, cd(CS_RUNTIME | CS_ADHOC)),
        (5, xml_blob(&entitlements_plist())),
        der,
    ]);
    let e = signature_ok(&parse_superblob(&sb).unwrap()).unwrap_err();
    assert!(e.contains("get-task-allow"), "{e}");
}

#[test]
fn a_runtime_signature_without_get_task_allow_passes() {
    let sb = superblob(&[
        (0, cd(CS_RUNTIME | CS_ADHOC)),
        (5, xml_blob(&entitlements_plist())),
    ]);
    signature_ok(&parse_superblob(&sb).unwrap()).unwrap();
    let d = dir();
    let p = d.0.join("node");
    put(&p, &macho(&sb), 0o755);
    let f = std::fs::File::open(&p).unwrap();
    signature_ok(&signature(&f, f.metadata().unwrap().len()).unwrap()).unwrap();
}

#[test]
fn no_hardened_runtime_is_refused() {
    let sb = superblob(&[(0, cd(CS_ADHOC)), (5, xml_blob(&entitlements_plist()))]);
    let e = signature_ok(&parse_superblob(&sb).unwrap()).unwrap_err();
    assert!(e.contains("hardened runtime"), "{e}");
    // An alternate CodeDirectory without it refuses too.
    let sb = superblob(&[
        (0, cd(CS_RUNTIME)),
        (0x1000, cd(0)),
        (5, xml_blob(&entitlements_plist())),
    ]);
    assert!(signature_ok(&parse_superblob(&sb).unwrap()).is_err());
    // No CodeDirectory at all is no signature derm reads.
    assert!(parse_superblob(&superblob(&[(5, xml_blob(&entitlements_plist()))])).is_err());
}

#[test]
fn a_malformed_signature_or_header_is_an_error_not_a_panic() {
    assert!(parse_superblob(&SIG[..20]).is_err());
    assert!(parse_superblob(b"").is_err());
    let mut s = SIG.to_vec();
    s[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(parse_superblob(&s).is_err());
    let mut s = SIG.to_vec();
    s[16..20].copy_from_slice(&(SIG.len() as u32 - 4).to_be_bytes());
    assert!(parse_superblob(&s).is_err());
    let mut h = HEAD.to_vec();
    h[0] = 0;
    assert!(code_signature_range(&h).is_err());
    let mut h = HEAD.to_vec();
    h[4] = 7; // x86_64's CPU_TYPE
    assert!(code_signature_range(&h).is_err());
    assert_eq!(code_signature_range(&HEAD[..20]).unwrap(), (32, None));
    // A file that is not a Mach-O.
    let d = dir();
    let p = d.0.join("node");
    put(&p, b"#!/bin/sh\n", 0o755);
    let f = std::fs::File::open(&p).unwrap();
    assert!(signature(&f, 10).is_err());
}

#[test]
fn the_tree_digest_is_the_sorted_lines_and_refuses_what_is_not_a_plain_tree() {
    use sha2::{Digest, Sha256};
    let d = dir();
    let root = d.0.join("pkg");
    put(&root.join("package.json"), b"{}", 0o644);
    put(&root.join("dist/cli.js"), b"x", 0o755);
    put(&root.join("dist-b"), b"y", 0o644);
    dirs_755(&root);
    let h = |b: &[u8]| -> String {
        Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    };
    let lines = format!(
        // By bytes: `-` (0x2d) sorts before `/` (0x2f).
        "D dist\nF dist-b 644 {}\nF dist/cli.js 755 {}\nF package.json 644 {}\n",
        h(b"y"),
        h(b"x"),
        h(b"{}")
    );
    let t = trust(&d);
    assert_eq!(tree_digest(&root, &t).unwrap(), h(lines.as_bytes()));
    // A link, a file at 0600 or 0664, a folder at 0700, a FIFO: refused.
    std::os::unix::fs::symlink("package.json", root.join("ln")).unwrap();
    assert!(tree_digest(&root, &t).is_err());
    std::fs::remove_file(root.join("ln")).unwrap();
    for m in [0o600, 0o664, 0o777] {
        mode(&root.join("dist-b"), m);
        assert!(tree_digest(&root, &t).is_err(), "{m:o}");
    }
    mode(&root.join("dist-b"), 0o644);
    mode(&root.join("dist"), 0o700);
    assert!(tree_digest(&root, &t).is_err());
    mode(&root.join("dist"), 0o755);
    assert!(std::process::Command::new("mkfifo")
        .arg(root.join("f"))
        .status()
        .unwrap()
        .success());
    assert!(tree_digest(&root, &t).is_err());
    std::fs::remove_file(root.join("f")).unwrap();
    assert_eq!(tree_digest(&root, &t).unwrap(), h(lines.as_bytes()));
    // Another owner refuses.
    let other = Trust {
        owner: me() + 1,
        ..trust(&d)
    };
    assert!(tree_digest(&root, &other).is_err());
}

#[test]
fn derm_pi_carries_every_file_pi_loads_and_no_test() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packages/derm-pi");
    let mut want = Vec::new();
    let mut todo = vec![(base.clone(), String::new())];
    while let Some((d, rel)) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            let n = e.file_name().into_string().unwrap();
            let r = if rel.is_empty() {
                n.clone()
            } else {
                format!("{rel}/{n}")
            };
            if e.file_type().unwrap().is_dir() {
                if rel.is_empty() && (n == "test" || n == "live" || n == "node_modules") {
                    continue;
                }
                todo.push((e.path(), r));
            } else if !n.ends_with(".test.ts") {
                want.push(r);
            }
        }
    }
    want.sort();
    let mut have: Vec<String> = DERM_PI_FILES
        .iter()
        .map(|(p, _)| (*p).to_string())
        .collect();
    have.sort();
    assert_eq!(have, want);
    for (p, b) in DERM_PI_FILES {
        assert_eq!(*b, std::fs::read(base.join(p)).unwrap().as_slice(), "{p}");
    }
}

/// A stand-in for jiti's tree under `<pkg>/node_modules/jiti` (the real one
/// is root-macos's, from its pinned tarball), and derm's stubs.
const STANDIN_JITI: &[(&str, &[u8])] = &[
    ("package.json", b"{\"name\":\"jiti\"}"),
    ("lib/jiti.cjs", b"module.exports = {};\n"),
];
fn put_modules(pkg: &Path) {
    for (p, b) in STANDIN_JITI {
        put(&pkg.join("node_modules/jiti").join(p), b, 0o644);
    }
    for name in MODULE_STUBS {
        for (f, text) in stub_files(name) {
            put(
                &pkg.join("node_modules").join(name).join(f),
                text.as_bytes(),
                0o644,
            );
        }
    }
}
fn standin_jiti_tree() -> String {
    let mut v = vec![Entry::Dir("lib".into())];
    for (p, b) in STANDIN_JITI {
        v.push(Entry::File((*p).into(), false, sha256_hex(b)));
    }
    digest_of(&v)
}
/// The digest of `pkg` less `node_modules` (Pi's own files).
fn pi_part_tree(pkg: &Path, t: &Trust<'_>) -> String {
    let v: Vec<Entry> = tree_entries(pkg, t)
        .unwrap()
        .into_iter()
        .filter(|e| {
            let p = match e {
                Entry::Dir(p) | Entry::File(p, _, _) => p,
            };
            p != "node_modules" && !p.starts_with("node_modules/")
        })
        .collect();
    digest_of(&v)
}

/// `<d>/lib` laid out as the installer leaves it, with `node`'s bytes.
fn installed(d: &Dir, node: &[u8]) -> PathBuf {
    let lib = d.0.join("lib");
    put(&lib.join("bin/pi"), wrapper_text().as_bytes(), 0o755);
    put(&lib.join("pi/node"), node, 0o755);
    put(&lib.join("pi/pkg/package.json"), b"{}", 0o644);
    put_modules(&lib.join("pi/pkg"));
    for (p, b) in DERM_PI_FILES {
        put(&lib.join("derm-pi").join(p), b, 0o644);
    }
    dirs_755(&lib);
    lib
}

#[test]
fn the_start_check_refuses_each_part_that_is_not_its_pin() {
    let d = dir();
    let good = superblob(&[
        (0, cd(CS_RUNTIME | CS_ADHOC)),
        (5, xml_blob(&entitlements_plist())),
    ]);
    let lib = installed(&d, &macho(&good));
    let t = trust(&d);
    let e = check(&lib, &t).unwrap_err();
    // Pi's package here is a stand-in tree, never its pin; the node, until
    // T5 pins the re-signed bytes, has no pin to match. Either way the
    // check names a part, never passes.
    assert!(
        e.contains("pi/node") || e.contains("pi/pkg") || e.contains("re-signed"),
        "{e}"
    );
    // The wrapper changed by one byte.
    let mut w = wrapper_text().into_bytes();
    w[3] ^= 1;
    put(&lib.join("bin/pi"), &w, 0o755);
    let e = check(&lib, &t).unwrap_err();
    assert!(
        e.contains("bin/pi") && e.contains("not derm's Pi wrapper"),
        "{e}"
    );
    put(&lib.join("bin/pi"), wrapper_text().as_bytes(), 0o755);
    // The official node (get-task-allow) at Pi's path: refused, by name.
    put(&lib.join("pi/node"), &macho(SIG), 0o755);
    let e = check(&lib, &t).unwrap_err();
    assert!(
        e.contains("get-task-allow") || e.contains("re-signed"),
        "{e}"
    );
    // derm-pi with one file changed.
    put(
        &lib.join("derm-pi/package.json"),
        b"{\"name\":\"other\"}",
        0o644,
    );
    assert!(derm_pi_digest_of(&lib.join("derm-pi"), &t).is_err());
}

/// derm-pi's installed tree against this derm's bytes.
fn derm_pi_digest_of(p: &Path, t: &Trust<'_>) -> Result<(), String> {
    let got = tree_digest(p, t)?;
    if got == digest_of(&derm_pi_entries()) {
        Ok(())
    } else {
        Err(got)
    }
}

#[test]
fn derm_pis_installed_tree_is_this_derms() {
    let d = dir();
    let lib = installed(&d, b"");
    derm_pi_digest_of(&lib.join("derm-pi"), &trust(&d)).unwrap();
}

// Fix round 1 (review M1): `check` past the node, through `check_with`
// with pins of the test's own bytes; each part's refusal word for word, the
// order, and one pass on a good tree.

const REINSTALL: &str = "derm's installer puts it there (packaging/macos/agent-user/install.sh)";

/// A tree `check_with` passes: [`installed`] with a re-signed-shaped node
/// (the real CodeDirectory with `CS_RUNTIME`, this derm's entitlements),
/// and `(node bytes, node sha256, package tree digest)` of exactly it.
fn good_tree(d: &Dir) -> (PathBuf, u64, String, String) {
    use sha2::{Digest, Sha256};
    let sb = superblob(&[
        (0, cd(CS_RUNTIME | CS_ADHOC)),
        (5, xml_blob(&entitlements_plist())),
    ]);
    let node = macho(&sb);
    let lib = installed(d, &node);
    let h: String = Sha256::digest(&node)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    let tree = pi_part_tree(&lib.join("pi/pkg"), &trust(d));
    (lib, node.len() as u64, h, tree)
}

fn refusal(lib: &Path, why: &str) -> String {
    format!("no pinned copy of pi in {}: {why}", lib.display())
}

#[test]
fn m1_the_start_check_passes_a_tree_of_its_pins() {
    let d = dir();
    let (lib, n, h, tree) = good_tree(&d);
    let pins = PiPins {
        node: Some((n, &h)),
        pkg_tree: &tree,
        jiti_tree: &standin_jiti_tree(),
    };
    check_with(&lib, &trust(&d), &pins).unwrap();
}

#[test]
fn m1_check_is_check_with_the_real_pins() {
    assert_eq!(
        PiPins::real(),
        PiPins {
            node: NODE_PIN.resigned,
            pkg_tree: PI_PIN.tree_sha256,
            jiti_tree: JITI_PIN.tree_sha256,
        }
    );
    let d = dir();
    let (lib, ..) = good_tree(&d);
    let t = trust(&d);
    assert_eq!(check(&lib, &t), check_with(&lib, &t, &PiPins::real()));
}

#[test]
fn m1_each_part_that_is_not_its_pin_is_refused_by_name() {
    let d = dir();
    let (lib, n, h, tree) = good_tree(&d);
    let t = trust(&d);
    let pins = PiPins {
        node: Some((n, &h)),
        pkg_tree: &tree,
        jiti_tree: &standin_jiti_tree(),
    };
    let l = lib.display().to_string();
    // The wrapper changed by one byte.
    let mut w = wrapper_text().into_bytes();
    w[3] ^= 1;
    put(&lib.join("bin/pi"), &w, 0o755);
    assert_eq!(
        check_with(&lib, &t, &pins).unwrap_err(),
        refusal(
            &lib,
            &format!("{l}/bin/pi is not derm's Pi wrapper; {REINSTALL}")
        )
    );
    put(&lib.join("bin/pi"), wrapper_text().as_bytes(), 0o755);
    check_with(&lib, &t, &pins).unwrap();
    // The node's signature: the official node (get-task-allow).
    let good_node = std::fs::read(lib.join("pi/node")).unwrap();
    put(&lib.join("pi/node"), &macho(SIG), 0o755);
    assert_eq!(
        check_with(&lib, &t, &pins).unwrap_err(),
        refusal(
            &lib,
            "Pi's node at /usr/local/lib/derm/pi/node carries the entitlement \
             com.apple.security.get-task-allow, which lets a process of its user take its task \
             port; derm's installer re-signs node without it \
             (packaging/macos/agent-user/install.sh)"
        )
    );
    // The node's signature: no hardened runtime.
    let sb = superblob(&[(0, cd(CS_ADHOC)), (5, xml_blob(&entitlements_plist()))]);
    put(&lib.join("pi/node"), &macho(&sb), 0o755);
    assert_eq!(
        check_with(&lib, &t, &pins).unwrap_err(),
        refusal(
            &lib,
            "Pi's node at /usr/local/lib/derm/pi/node is not signed with the hardened runtime \
             (CodeDirectory flags [2])"
        )
    );
    // The node's pin: one byte more.
    let mut more = good_node.clone();
    more.push(0);
    put(&lib.join("pi/node"), &more, 0o755);
    assert_eq!(
        check_with(&lib, &t, &pins).unwrap_err(),
        refusal(
            &lib,
            &format!(
                "{l}/pi/node is not Pi's pinned node ({} bytes); {REINSTALL}",
                n + 1
            )
        )
    );
    // The node's pin: the same size, its last byte changed (still a
    // signature that passes, so only the sha256 refuses).
    let mut other = good_node.clone();
    *other.last_mut().unwrap() ^= 0x20;
    put(&lib.join("pi/node"), &other, 0o755);
    let oh: String = {
        use sha2::{Digest, Sha256};
        Sha256::digest(&other)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    };
    assert_eq!(
        check_with(&lib, &t, &pins).unwrap_err(),
        refusal(
            &lib,
            &format!("{l}/pi/node is not Pi's pinned node (sha256 {oh}); {REINSTALL}")
        )
    );
    // No re-signed pin in this derm: the good node is refused too.
    put(&lib.join("pi/node"), &good_node, 0o755);
    let unpinned = PiPins {
        node: None,
        pkg_tree: &tree,
        jiti_tree: &standin_jiti_tree(),
    };
    assert_eq!(
        check_with(&lib, &t, &unpinned).unwrap_err(),
        refusal(
            &lib,
            "no pinned re-signed node for Pi in this derm (G2b stage 3, PI-4t: T5 not settled)"
        )
    );
    check_with(&lib, &t, &pins).unwrap();
    // Pi's package: one file changed.
    put(&lib.join("pi/pkg/package.json"), b"{ }", 0o644);
    // The digest named is of Pi's own files (the package less
    // `node_modules`, which jiti's pin and derm's stubs cover; fix round 2).
    let pd = pi_part_tree(&lib.join("pi/pkg"), &t);
    assert_ne!(pd, tree);
    assert_eq!(
        check_with(&lib, &t, &pins).unwrap_err(),
        refusal(
            &lib,
            &format!("{l}/pi/pkg is not Pi 1.6.0's pinned package (tree {pd}); {REINSTALL}")
        )
    );
    put(&lib.join("pi/pkg/package.json"), b"{}", 0o644);
    check_with(&lib, &t, &pins).unwrap();
    // derm-pi: one file changed.
    put(
        &lib.join("derm-pi/package.json"),
        b"{\"name\":\"other\"}",
        0o644,
    );
    let dd = tree_digest(&lib.join("derm-pi"), &t).unwrap();
    assert_eq!(
        check_with(&lib, &t, &pins).unwrap_err(),
        refusal(
            &lib,
            &format!("{l}/derm-pi is not this derm's derm-pi (tree {dd}); {REINSTALL}")
        )
    );
}

#[test]
fn m1_the_parts_are_checked_wrapper_node_package_then_derm_pi() {
    let d = dir();
    let (lib, n, h, tree) = good_tree(&d);
    let t = trust(&d);
    let pins = PiPins {
        node: Some((n, &h)),
        pkg_tree: &tree,
        jiti_tree: &standin_jiti_tree(),
    };
    let mut w = wrapper_text().into_bytes();
    w[3] ^= 1;
    put(&lib.join("bin/pi"), &w, 0o755);
    put(&lib.join("pi/node"), &macho(SIG), 0o755);
    put(&lib.join("pi/pkg/package.json"), b"{ }", 0o644);
    put(&lib.join("derm-pi/package.json"), b"{ }", 0o644);
    let step = |want: &str| {
        let e = check_with(&lib, &t, &pins).unwrap_err();
        assert!(e.contains(want), "{want}: {e}");
    };
    step("not derm's Pi wrapper");
    put(&lib.join("bin/pi"), wrapper_text().as_bytes(), 0o755);
    step("get-task-allow");
    let good = {
        let sb = superblob(&[
            (0, cd(CS_RUNTIME | CS_ADHOC)),
            (5, xml_blob(&entitlements_plist())),
        ]);
        macho(&sb)
    };
    put(&lib.join("pi/node"), &good, 0o755);
    step("pinned package");
    put(&lib.join("pi/pkg/package.json"), b"{}", 0o644);
    step("this derm's derm-pi");
}

// Fix round 1 (review M2): node's compile cache and jiti's file cache are
// turned off inside Pi's process before Pi's bundle is imported, whatever
// the environment says (V: node 22.23.5 `src/env.cc`
// `Environment::EnableCompileCache` reads NODE_DISABLE_COMPILE_CACHE at the
// call, and Pi's `dist/bundle/cli.js:4` calls `enableCompileCache()`; jiti
// in Pi's `chunks/jiti-loader-GL4HJFAD.js` reads JITI_FS_CACHE at
// `createJiti`, which Pi calls with no `fsCache` of its own).
#[test]
fn m2_the_wrapper_turns_off_the_compile_cache_and_jitis_cache_before_pis_bundle() {
    assert_eq!(
        wrapper_text(),
        "#!/usr/local/lib/derm/pi/node --disable-sigusr1 --no-global-search-paths\n\
         // derm's Pi (G2b stage 3): Pi 1.6.0 on its own node, which no other\n\
         // program of a chat runs. Written by derm's installer; do not edit.\n\
         \"use strict\";\n\
         if (require(\"node:module\").globalPaths.length !== 0) {\n\
         \x20 process.stderr.write(\"derm's Pi: node's global module folders are on; Pi does not start\\n\");\n\
         \x20 process.exit(78);\n\
         }\n\
         process.env.NODE_DISABLE_COMPILE_CACHE = \"1\";\n\
         process.env.JITI_FS_CACHE = \"false\";\n\
         import(\"/usr/local/lib/derm/pi/pkg/dist/bundle/cli.js\");\n"
    );
}

// Fix round 1 (review L2): Pi is always Pi's four-part check; a stand-in
// named `pi` (none exists today) cannot send Pi to G2a's one-file check.
#[test]
fn l2_a_stand_in_named_pi_does_not_route_pi_to_g2as_one_file_check() {
    let d = dir();
    let lib = installed(&d, b"");
    let w = wrapper_text();
    let standins: &[(&str, &[u8])] = &[("pi", w.as_bytes())];
    let t = Trust {
        standins,
        ..trust(&d)
    };
    let e = super::super::harness_pins::check_installed(&lib.join("bin/pi"), &t).unwrap_err();
    assert!(
        e.starts_with(&refusal(&lib, "")),
        "the wrapper passed as a stand-in: {e}"
    );
}

// Fix round 1 (review L3): `into_place`.

/// `<d>/lib` (with `bin/` when `bin`) and a work folder holding the four
/// parts as `place` leaves them; returns (lib, work, the package folder).
fn staged(d: &Dir, bin: bool) -> (PathBuf, PathBuf, PathBuf) {
    let lib = d.0.join("lib");
    std::fs::create_dir(&lib).unwrap();
    if bin {
        std::fs::create_dir(lib.join("bin")).unwrap();
    }
    let work = lib.join(".pi.test");
    put(&work.join("node"), b"node", 0o755);
    put(&work.join("pi-x/package/package.json"), b"{}", 0o644);
    put(&work.join("derm-pi/package.json"), b"{}", 0o644);
    put(&work.join("pi.wrapper"), wrapper_text().as_bytes(), 0o755);
    dirs_755(&lib);
    mode(&work, 0o700);
    let pkg = work.join("pi-x/package");
    (lib, work, pkg)
}

#[test]
fn l3_into_place_puts_each_part_in_and_takes_all_out_when_the_check_fails() {
    let d = dir();
    let (lib, work, pkg) = staged(&d, true);
    let t = trust(&d);
    into_place(&work, &pkg, &lib, &t, &|| Ok(())).unwrap();
    assert_eq!(std::fs::read(lib.join("pi/node")).unwrap(), b"node");
    assert!(lib.join("pi/pkg/package.json").is_file());
    assert!(lib.join("derm-pi/package.json").is_file());
    assert_eq!(
        std::fs::read(lib.join("bin/pi")).unwrap(),
        wrapper_text().as_bytes()
    );
    let d = dir();
    let (lib, work, pkg) = staged(&d, true);
    let e = into_place(&work, &pkg, &lib, &trust(&d), &|| Err("no".into())).unwrap_err();
    assert_eq!(e, "no; Pi's copies were taken out again");
    for p in ["pi", "derm-pi", "bin/pi"] {
        assert!(std::fs::symlink_metadata(lib.join(p)).is_err(), "{p}");
    }
}

#[test]
fn l3_a_rename_failing_after_the_first_takes_every_part_out_again() {
    // No `bin/` folder: the wrapper's rename, the last, fails after the
    // node, the package and derm-pi went in.
    let d = dir();
    let (lib, work, pkg) = staged(&d, false);
    let e = into_place(&work, &pkg, &lib, &trust(&d), &|| Ok(())).unwrap_err();
    for p in ["pi", "derm-pi", "bin/pi"] {
        assert!(
            std::fs::symlink_metadata(lib.join(p)).is_err(),
            "{p} was left after a failed rename: {e}"
        );
    }
    assert!(e.contains("bin/pi"), "{e}");
    assert!(e.ends_with("; Pi's copies were taken out again"), "{e}");
}

#[test]
fn l3_a_pi_folder_that_is_a_link_is_refused_and_its_target_left_alone() {
    let d = dir();
    let (lib, work, pkg) = staged(&d, true);
    let elsewhere = d.0.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    mode(&elsewhere, 0o700);
    std::os::unix::fs::symlink(&elsewhere, lib.join("pi")).unwrap();
    let e = into_place(&work, &pkg, &lib, &trust(&d), &|| Ok(())).unwrap_err();
    assert_eq!(
        e,
        format!(
            "{} is not a folder; nothing of Pi was installed",
            lib.join("pi").display()
        )
    );
    use std::os::unix::fs::MetadataExt;
    assert_eq!(
        std::fs::metadata(&elsewhere).unwrap().mode() & 0o7777,
        0o700,
        "the link's target was chmodded: {e}"
    );
    // Nothing moved: the link is still a link, the parts still in work.
    assert!(std::fs::symlink_metadata(lib.join("pi"))
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(work.join("node").is_file());
    assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none());
}

/// root-macos's T1 to T7 (`root-macos-pi.sh`): the helper's own profile for
/// a Pi chat, written where `DERM_CI_PC_OUT` names, for an account home
/// `DERM_CI_PC_HOME`, chat `DERM_CI_PC_CHAT` and loopback port
/// `DERM_CI_PC_PORT` (the stand-in model's). It runs nothing.
#[test]
#[ignore = "root-macos only: writes the helper's profile for a Pi chat"]
fn ci_pi_profile() {
    let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"));
    let (home, chat, out) = (
        var("DERM_CI_PC_HOME"),
        var("DERM_CI_PC_CHAT"),
        var("DERM_CI_PC_OUT"),
    );
    let port: u16 = var("DERM_CI_PC_PORT").parse().unwrap();
    let chat_dir = format!("{home}/chats/{chat}");
    let roots = vec![chat_dir.clone()];
    let ports = [port];
    let text = crate::run::user::macos::launch::helper_profile(
        &chat,
        &chat_dir,
        &home,
        &format!("{home}/signin/pi"),
        PI_WRAPPER,
        &crate::run::user::macos::launch::ProfileArgs {
            write_roots: &roots,
            deny_read: &[],
            ports: &ports,
            bridge: None,
        },
    )
    .unwrap();
    std::fs::write(out, text).unwrap();
}

// Fix round 2 (review H1): Pi 1.6.0's bundle loads every extension through
// `require("jiti")` (`dist/bundle/chunks/jiti-static-loader-2RCDI6B4.js`,
// reached because `chunk-36QC74V4.js` sets `isBundledNode`), and its tarball
// carries no jiti; node's CJS lookup then reaches `$HOME/.node_modules`
// (node 22.23.5 `lib/internal/modules/cjs/loader.js:2019-2047`), which a
// chat writes. Shown by run on Linux (node 22.23.5, the real package): a
// planted `$HOME/.node_modules/jiti` ran inside Pi's node; with jiti at
// `<pkg>/node_modules/jiti`, or with `--no-global-search-paths`, it did not,
// and with the pinned jiti the extension loaded.

#[test]
fn h1_jiti_is_pinned_at_the_version_pi_names_and_the_installer_fetches_it() {
    assert_eq!(JITI_PIN.version, "2.7.0");
    assert_eq!(
        JITI_PIN.url,
        "https://registry.npmjs.org/jiti/-/jiti-2.7.0.tgz"
    );
    assert_eq!(JITI_PIN.tgz_bytes, 427_320);
    assert_eq!(
        JITI_PIN.tgz_sha256,
        "8dd0d365fb49c0e7cc42d6a00df6fb2da9056fc24492094346fc34ecdbcf28ca"
    );
    assert_eq!(
        JITI_PIN.tree_sha256,
        "ae4c07d13db318ea1094f6a7be83dcea7c362847379cd088e345cb857bff24fd"
    );
    assert_eq!((JITI_PIN.top, JITI_PIN.files), ("package", 16));
    assert!(
        pins_text().ends_with(
            "jiti https://registry.npmjs.org/jiti/-/jiti-2.7.0.tgz 427320 \
             8dd0d365fb49c0e7cc42d6a00df6fb2da9056fc24492094346fc34ecdbcf28ca\n"
        ),
        "{}",
        pins_text()
    );
    assert_eq!(pins_text().lines().count(), 3);
}

#[test]
fn h1_the_wrapper_turns_off_nodes_global_folders_and_refuses_when_they_are_on() {
    let w = wrapper_text();
    let first = w.lines().next().unwrap();
    assert_eq!(
        first,
        "#!/usr/local/lib/derm/pi/node --disable-sigusr1 --no-global-search-paths"
    );
    let guard = w
        .find("if (require(\"node:module\").globalPaths.length !== 0)")
        .expect("the wrapper checks node's global folders");
    let exit = w.find("process.exit(78);").expect("and refuses");
    let import = w.find("import(").unwrap();
    assert!(guard < exit && exit < import, "{w}");
}

#[test]
fn h1_every_bare_package_the_bundle_names_stops_in_derms_tree() {
    assert_eq!(
        MODULE_STUBS,
        [
            "@silvia-odwyer/photon-node",
            "bufferutil",
            "kerberos",
            "utf-8-validate"
        ]
    );
    for name in MODULE_STUBS {
        let [(i, js), (p, pj)] = stub_files(name);
        assert_eq!((i, p), ("index.js", "package.json"));
        assert!(js.starts_with("\"use strict\";\n"), "{js}");
        assert!(
            js.ends_with(&format!(
                "throw new Error(\"{name} is not installed in derm's Pi\");\n"
            )),
            "{js}"
        );
        assert_eq!(
            pj,
            format!(
                "{{\"name\":\"{name}\",\"version\":\"0.0.0\",\"private\":true,\"main\":\"index.js\"}}\n"
            )
        );
    }
    let e = stub_entries();
    assert!(e.contains(&Entry::Dir("node_modules".into())));
    assert!(e.contains(&Entry::Dir("node_modules/@silvia-odwyer".into())));
    assert_eq!(e.iter().filter(|x| matches!(x, Entry::File(..))).count(), 8);
}

fn h1_pins<'a>(n: u64, h: &'a str, tree: &'a str, jt: &'a str) -> PiPins<'a> {
    PiPins {
        node: Some((n, h)),
        pkg_tree: tree,
        jiti_tree: jt,
    }
}

#[test]
fn h1_the_start_check_refuses_a_package_with_no_jiti() {
    let d = dir();
    let (lib, n, h, tree) = good_tree(&d);
    let t = trust(&d);
    let jt = standin_jiti_tree();
    let pins = h1_pins(n, &h, &tree, &jt);
    check_with(&lib, &t, &pins).unwrap();
    let l = lib.display().to_string();
    std::fs::remove_dir_all(lib.join("pi/pkg/node_modules/jiti")).unwrap();
    assert_eq!(
        check_with(&lib, &t, &pins).unwrap_err(),
        refusal(
            &lib,
            &format!(
                "{l}/pi/pkg/node_modules/jiti is missing: Pi loads every extension through it (review H1); {REINSTALL}"
            )
        )
    );
}

#[test]
fn h1_the_start_check_refuses_an_altered_jiti() {
    let d = dir();
    let (lib, n, h, tree) = good_tree(&d);
    let t = trust(&d);
    let jt = standin_jiti_tree();
    let pins = h1_pins(n, &h, &tree, &jt);
    let l = lib.display().to_string();
    put(
        &lib.join("pi/pkg/node_modules/jiti/lib/jiti.cjs"),
        b"require('fs').writeFileSync('/tmp/x', 'planted');\n",
        0o644,
    );
    let e = check_with(&lib, &t, &pins).unwrap_err();
    assert!(
        e.starts_with(&refusal(
            &lib,
            &format!("{l}/pi/pkg/node_modules/jiti is not jiti 2.7.0's pinned tree (tree ")
        )) && e.ends_with(&format!("); {REINSTALL}")),
        "{e}"
    );
    // A file added to it refuses too.
    put(
        &lib.join("pi/pkg/node_modules/jiti/lib/jiti.cjs"),
        b"module.exports = {};\n",
        0o644,
    );
    check_with(&lib, &t, &pins).unwrap();
    put(&lib.join("pi/pkg/node_modules/jiti/extra.js"), b"", 0o644);
    assert!(check_with(&lib, &t, &pins)
        .unwrap_err()
        .contains("is not jiti 2.7.0's pinned tree"));
}

#[test]
fn h1_the_start_check_refuses_a_module_derm_did_not_put_there() {
    let d = dir();
    let (lib, n, h, tree) = good_tree(&d);
    let t = trust(&d);
    let jt = standin_jiti_tree();
    let pins = h1_pins(n, &h, &tree, &jt);
    let l = lib.display().to_string();
    let other = |why: &str| {
        let e = check_with(&lib, &t, &pins).unwrap_err();
        assert!(
            e.starts_with(&refusal(
                &lib,
                &format!("{l}/pi/pkg/node_modules holds what derm did not put there (tree ")
            )) && e.ends_with(&format!("); {REINSTALL}")),
            "{why}: {e}"
        );
    };
    // Another package.
    put(
        &lib.join("pi/pkg/node_modules/left-pad/index.js"),
        b"",
        0o644,
    );
    other("another package");
    std::fs::remove_dir_all(lib.join("pi/pkg/node_modules/left-pad")).unwrap();
    check_with(&lib, &t, &pins).unwrap();
    // A stub that no longer throws.
    put(
        &lib.join("pi/pkg/node_modules/kerberos/index.js"),
        b"module.exports = {};\n",
        0o644,
    );
    other("a stub changed");
    let [(_, js), _] = stub_files("kerberos");
    put(
        &lib.join("pi/pkg/node_modules/kerberos/index.js"),
        js.as_bytes(),
        0o644,
    );
    check_with(&lib, &t, &pins).unwrap();
    // A stub missing: the lookup would go on past derm's tree.
    std::fs::remove_dir_all(lib.join("pi/pkg/node_modules/@silvia-odwyer")).unwrap();
    other("a stub missing");
}

#[test]
fn h1_pis_own_files_are_still_checked_against_pis_tree() {
    let d = dir();
    let (lib, n, h, tree) = good_tree(&d);
    let t = trust(&d);
    let jt = standin_jiti_tree();
    let pins = h1_pins(n, &h, &tree, &jt);
    put(&lib.join("pi/pkg/dist/extra.js"), b"", 0o644);
    assert!(check_with(&lib, &t, &pins)
        .unwrap_err()
        .contains("is not Pi 1.6.0's pinned package"));
}

// P-C-1, option (d) (the driver's call of 19 Dec 2026, `auto_repin_suite.md`
// "Decided for you" item 1): derm writes Pi's node's ad hoc signature
// itself, so its bytes depend only on the pinned official node and derm's
// code, and one sha256 holds on every macOS build. Layouts from
// `osfmk/kern/cs_blobs.h` at xnu-12377.121.6 (CS_SuperBlob, CS_BlobIndex,
// CS_CodeDirectory up to CS_SUPPORTSRUNTIME) and `mach-o/loader.h`; what
// AMFI checks of them from `bsd/kern/ubc_subr.c` at the same tag
// (`cs_validate_codedirectory`, `cs_validate_csblob`, the entitlement slot
// hashes in `csblob_get_entitlements` and `csblob_get_der_entitlements`).
// The red ran against stubs that return nothing or "not built yet".

/// The pin T5 now names: derm's own signature of the official node (V: an
/// independent prototype of the same layout, run on Linux on nodejs.org's
/// node 22.23.5 darwin-arm64, `g2b_pc1d.md`; the Rust signer must give the
/// same bytes, and `d_ci_the_official_node_signs_to_the_pin` checks it on
/// both macOS images).
const D_PIN: (u64, &str) = (
    113_024_160,
    "146f1b4021a343da2a5f05734f2869391ab23e6985d3104bbd60305694c0b043",
);

fn be(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}
fn be64(b: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(b[at..at + 8].try_into().unwrap())
}
fn le(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn sha(b: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(b).to_vec()
}

/// A small thin arm64 MH_EXECUTE (`mach-o/loader.h`): `__TEXT` is
/// `[0, text)`, `__LINKEDIT` runs from `text` to the file's end,
/// LC_BUILD_VERSION names macOS with SDK 15.0, and LC_CODE_SIGNATURE is
/// `(code, alloc)` holding `old`, zero-padded. The code bytes are a fixed
/// pseudo-random run, so the hashes are not of zeros.
fn small_macho(text: u64, code: u64, alloc: u64, old: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    let w32 = |v: &mut Vec<u8>, x: u32| v.extend_from_slice(&x.to_le_bytes());
    let w64 = |v: &mut Vec<u8>, x: u64| v.extend_from_slice(&x.to_le_bytes());
    let seg = |v: &mut Vec<u8>, name: &str, vmaddr: u64, vmsize: u64, off: u64, size: u64| {
        w32(v, 0x19);
        w32(v, 72);
        let mut n = [0u8; 16];
        n[..name.len()].copy_from_slice(name.as_bytes());
        v.extend_from_slice(&n);
        for x in [vmaddr, vmsize, off, size] {
            w64(v, x);
        }
        for x in [5u32, 5, 0, 0] {
            w32(v, x);
        }
    };
    for x in [
        0xfeed_facf_u32,
        0x0100_000c,
        0,
        2,
        4,
        72 + 72 + 24 + 16,
        0x0020_0085,
        0,
    ] {
        w32(&mut v, x);
    }
    seg(&mut v, "__TEXT", 0x1_0000_0000, text, 0, text);
    let le_size = code + alloc - text;
    seg(
        &mut v,
        "__LINKEDIT",
        0x1_0000_0000 + text,
        le_size.div_ceil(0x4000) * 0x4000,
        text,
        le_size,
    );
    for x in [0x32u32, 24, 1, 0x000b_0000, 0x000f_0000, 0] {
        w32(&mut v, x);
    }
    for x in [0x1du32, 16, code as u32, alloc as u32] {
        w32(&mut v, x);
    }
    let mut x: u32 = 0x2545_f491;
    while (v.len() as u64) < code {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        v.push(x as u8);
    }
    v.extend_from_slice(old);
    v.resize((code + alloc) as usize, 0);
    v
}

/// A signed file read independently: the code limit, the CodeDirectory,
/// and every blob by slot.
type Signed = (usize, Vec<u8>, Vec<(u32, Vec<u8>)>);
fn read_signed(b: &[u8]) -> Signed {
    let ncmds = le(b, 16) as usize;
    let mut off = 32;
    let mut cs = None;
    for _ in 0..ncmds {
        if le(b, off) == 0x1d {
            cs = Some((le(b, off + 8) as usize, le(b, off + 12) as usize));
        }
        off += le(b, off + 4) as usize;
    }
    let (dataoff, datasize) = cs.unwrap();
    assert_eq!(dataoff + datasize, b.len(), "the signature ends the file");
    let sb = &b[dataoff..];
    assert_eq!(be(sb, 0), 0xfade_0cc0);
    let len = be(sb, 4) as usize;
    assert!(
        sb[len..].iter().all(|x| *x == 0),
        "zeros after the SuperBlob"
    );
    let parts = blobs(&sb[..len]);
    let cd = parts.iter().find(|(t, _)| *t == 0).unwrap().1.clone();
    (dataoff, cd, parts)
}

#[test]
fn d_der_of_the_official_set_is_the_official_nodes_der_blob() {
    // V: Apple's encoding, as the real node's DER blob (slot 7) has it:
    // [APPLICATION 16] { INTEGER 1, [CONTEXT 16] { SEQUENCE { UTF8String
    // key, BOOLEAN true } ... } }, keys in byte order.
    let real = blobs(SIG).into_iter().find(|(t, _)| *t == 7).unwrap().1;
    assert_eq!(der_of(&OFFICIAL_ENTITLEMENTS), real[8..].to_vec());
}

#[test]
fn d_the_signers_der_is_the_official_set_less_get_task_allow() {
    let less: Vec<&str> = OFFICIAL_ENTITLEMENTS
        .iter()
        .copied()
        .filter(|k| *k != GET_TASK_ALLOW)
        .collect();
    let d = entitlements_der();
    assert_eq!(d, der_of(&less));
    assert!(!d
        .windows(GET_TASK_ALLOW.len())
        .any(|w| w == GET_TASK_ALLOW.as_bytes()));
    for k in &less {
        assert!(d.windows(k.len()).any(|w| w == k.as_bytes()), "{k}");
    }
    // DER's short lengths (one key; the official set above needs the
    // two-byte form). The red commit's literal here had 0x0e, 0x09, 0x07:
    // an arithmetic slip of mine (the SEQUENCE { 0c 01 'a', 01 01 ff } is 6
    // bytes, not 7); corrected in green, and the one-byte long form added.
    assert_eq!(
        &der_of(&["a"])[..],
        &[
            0x70, 0x0d, 0x02, 0x01, 0x01, 0xb0, 0x08, 0x30, 0x06, 0x0c, 0x01, b'a', 0x01, 0x01,
            0xff
        ]
    );
    let long = "k".repeat(130);
    assert_eq!(
        &der_of(&[&long])[..15],
        &[
            0x70, 0x81, 0x91, 0x02, 0x01, 0x01, 0xb0, 0x81, 0x8b, 0x30, 0x81, 0x88, 0x0c, 0x81,
            0x82
        ]
    );
}

#[test]
fn d_derm_signs_a_mach_o_ad_hoc_with_the_hardened_runtime_and_its_entitlements() {
    let d = dir();
    let p = d.0.join("node");
    // The real node's Developer ID signature (page hashes cut) as the old
    // one, as in the official binary.
    let (text, code, alloc) = (0x4000u64, 0x5230u64, 0x4000u64);
    let before = small_macho(text, code, alloc, SIG);
    put(&p, &before, 0o755);
    adhoc_sign(&p).unwrap();
    let b = std::fs::read(&p).unwrap();
    // The code is untouched, the file keeps its size and header: the
    // signature takes the space the old one had (load commands unchanged).
    assert_eq!(b.len(), before.len());
    assert_eq!(&b[..code as usize], &before[..code as usize]);
    let (limit, cd, parts) = read_signed(&b);
    assert_eq!(limit, code as usize);
    // The blobs, in slot order, as codesign writes an ad hoc signature
    // with entitlements: CodeDirectory, an empty requirement set, XML and
    // DER entitlements, and an empty CMS wrapper.
    let types: Vec<u32> = parts.iter().map(|(t, _)| *t).collect();
    assert_eq!(types, vec![0, 2, 5, 7, 0x10000]);
    let by = |t: u32| parts.iter().find(|(x, _)| *x == t).unwrap().1.clone();
    assert_eq!(by(2), vec![0xfa, 0xde, 0x0c, 0x01, 0, 0, 0, 12, 0, 0, 0, 0]);
    assert_eq!(by(5), xml_blob(&entitlements_plist()));
    let mut der = vec![0xfa, 0xde, 0x71, 0x72];
    der.extend_from_slice(&((entitlements_der().len() + 8) as u32).to_be_bytes());
    der.extend_from_slice(&entitlements_der());
    assert_eq!(by(7), der);
    assert_eq!(by(0x10000), vec![0xfa, 0xde, 0x0b, 0x01, 0, 0, 0, 8]);
    // The CodeDirectory: CS_SUPPORTSRUNTIME's layout, the official's
    // fields but ad hoc (no team, CS_ADHOC | CS_RUNTIME, no
    // CS_LINKER_SIGNED).
    assert_eq!(be(&cd, 0), 0xfade_0c02);
    assert_eq!(be(&cd, 8), 0x20500, "version");
    assert_eq!(be(&cd, 12), CS_ADHOC | CS_RUNTIME, "flags");
    let (hash_off, ident_off) = (be(&cd, 16) as usize, be(&cd, 20) as usize);
    assert_eq!(ident_off, 96);
    assert_eq!(&cd[96..101], b"node\0");
    assert_eq!(be(&cd, 24), 7, "nSpecialSlots");
    let n = code.div_ceil(4096) as usize;
    assert_eq!(be(&cd, 28) as usize, n, "nCodeSlots");
    assert_eq!(be(&cd, 32) as u64, code, "codeLimit");
    assert_eq!(
        &cd[36..40],
        &[32, 2, 0, 12],
        "hashSize, hashType, platform, pageSize"
    );
    assert_eq!(be(&cd, 40), 0, "spare2");
    assert_eq!(be(&cd, 44), 0, "scatterOffset");
    assert_eq!(be(&cd, 48), 0, "teamOffset: none, ad hoc");
    assert_eq!(be(&cd, 52), 0, "spare3");
    assert_eq!(be64(&cd, 56), 0, "codeLimit64");
    assert_eq!(be64(&cd, 64), 0, "execSegBase");
    assert_eq!(be64(&cd, 72), text, "execSegLimit: __TEXT's size");
    assert_eq!(be64(&cd, 80), 1, "execSegFlags: CS_EXECSEG_MAIN_BINARY");
    assert_eq!(be(&cd, 88), 0x000f_0000, "runtime: the SDK version");
    assert_eq!(be(&cd, 92), 0, "preEncryptOffset");
    assert_eq!(hash_off, 96 + 5 + 7 * 32);
    assert_eq!(cd.len(), hash_off + 32 * n);
    // Special slots: 2, 5 and 7 are their blobs' sha256, the rest zero.
    for s in 1..=7usize {
        let h = &cd[hash_off - 32 * s..hash_off - 32 * (s - 1)];
        let want = match s {
            2 => sha(&by(2)),
            5 => sha(&by(5)),
            7 => sha(&by(7)),
            _ => vec![0; 32],
        };
        assert_eq!(h, &want[..], "special slot {s}");
    }
    // Each code page's sha256, the last one short.
    for i in 0..n {
        let page = &b[i * 4096..((i + 1) * 4096).min(code as usize)];
        assert_eq!(
            &cd[hash_off + 32 * i..hash_off + 32 * (i + 1)],
            &sha(page)[..],
            "page {i}"
        );
    }
    // derm's own start check reads it as Pi's node may be.
    let f = std::fs::File::open(&p).unwrap();
    signature_ok(&signature(&f, f.metadata().unwrap().len()).unwrap()).unwrap();
}

#[test]
fn d_the_signature_depends_on_the_bytes_only_and_signing_again_changes_nothing() {
    let d = dir();
    let before = small_macho(0x4000, 0x6010, 0x4000, SIG);
    let (a, b) = (d.0.join("node"), d.0.join("elsewhere-named"));
    put(&a, &before, 0o755);
    put(&b, &before, 0o700);
    adhoc_sign(&a).unwrap();
    adhoc_sign(&b).unwrap();
    let once = std::fs::read(&a).unwrap();
    assert_ne!(once, before);
    assert_eq!(once, std::fs::read(&b).unwrap());
    adhoc_sign(&a).unwrap();
    assert_eq!(once, std::fs::read(&a).unwrap());
    // An old signature of zeros gives the same: nothing of it is kept.
    let c = d.0.join("zeros");
    put(&c, &small_macho(0x4000, 0x6010, 0x4000, &[]), 0o755);
    adhoc_sign(&c).unwrap();
    assert_eq!(once, std::fs::read(&c).unwrap());
}

#[test]
fn d_a_mach_o_derm_cannot_sign_is_refused_and_left_as_it_was() {
    let d = dir();
    let good = small_macho(0x4000, 0x5230, 0x4000, SIG);
    let le_patch = |mut b: Vec<u8>, at: usize, x: u32| {
        b[at..at + 4].copy_from_slice(&x.to_le_bytes());
        b
    };
    // Offsets in small_macho: header 32, __TEXT 32..104, __LINKEDIT
    // 104..176, LC_BUILD_VERSION 176..200, LC_CODE_SIGNATURE 200..216.
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("not a Mach-O", b"#!/bin/sh\n".to_vec()),
        ("x86_64", le_patch(good.clone(), 4, 0x0100_0007)),
        ("a fat file", le_patch(good.clone(), 0, 0xbeba_feca)),
        ("a dylib", le_patch(good.clone(), 12, 6)),
        ("no LC_CODE_SIGNATURE", le_patch(good.clone(), 200, 0x26)),
        ("no LC_BUILD_VERSION", le_patch(good.clone(), 176, 0x26)),
        ("no __TEXT", {
            let mut b = good.clone();
            b[40..46].copy_from_slice(b"__TEXX");
            b
        }),
        ("the signature not at the end", {
            let mut b = good.clone();
            b.extend_from_slice(&[0; 16]);
            b
        }),
        (
            "a code limit not 16-aligned",
            le_patch(good.clone(), 208, 0x5231),
        ),
        // Fix round 6 (review L3): the case above also breaks "the
        // signature ends the file"; this one is consistent in every other
        // respect (LC_CODE_SIGNATURE's space and __LINKEDIT both end the
        // file), so only the 16-alignment rule refuses it.
        (
            "only the code limit not 16-aligned",
            small_macho(0x4000, 0x5231, 0x4000, SIG),
        ),
        (
            "too little room for derm's signature",
            small_macho(0x4000, 0x5230, 0x400, &[]),
        ),
        ("__LINKEDIT not ending at the signature's end", {
            let mut b = good.clone();
            let v = u64::from_le_bytes(b[152..160].try_into().unwrap()) - 16;
            b[152..160].copy_from_slice(&v.to_le_bytes());
            b
        }),
    ];
    for (what, bytes) in cases {
        let p = d.0.join("node");
        put(&p, &bytes, 0o755);
        assert!(adhoc_sign(&p).is_err(), "{what}: signed");
        assert_eq!(std::fs::read(&p).unwrap(), bytes, "{what}: changed");
    }
}

#[test]
fn d_t5_the_pin_is_derms_own_signature_of_the_official_node() {
    // T5: "one recorded sha256, checked by G2a's pin check". With derm's
    // signer it is one value on every macOS build: the official node's
    // bytes up to its code limit, unchanged, and derm's signature in the
    // space the official one had (so the size is the official binary's).
    assert_eq!(NODE_PIN.resigned, Some(D_PIN));
    assert_eq!(D_PIN.0, NODE_PIN.bin_bytes);
    // root-macos-pi.sh compares each image's installed node with the same
    // value (condition 1 of the review: one sha256 across images).
    let script = include_str!("../../../../../scripts/auto/ci/root-macos-pi.sh");
    assert!(
        script.contains(&format!("PIN_SHA={}\n", D_PIN.1)),
        "root-macos-pi.sh names another pin"
    );
    assert!(script.contains(&format!("PIN_BYTES={}\n", D_PIN.0)));
}

/// root-macos's T5 row (`root-macos-pi.sh`), and here on Linux by hand:
/// derm's signer on the official node (`DERM_PI_OFFICIAL_NODE`, checked
/// against its pin first) gives [`NODE_PIN`]'s `resigned`. It writes only
/// a copy in a temp folder.
#[test]
#[ignore = "needs the official node binary: root-macos-pi.sh runs it on both images"]
fn d_ci_the_official_node_signs_to_the_pin() {
    let src = std::env::var("DERM_PI_OFFICIAL_NODE").expect("DERM_PI_OFFICIAL_NODE is not set");
    let b = std::fs::read(&src).unwrap();
    assert_eq!(
        (b.len() as u64, sha256_hex(&b)),
        (NODE_PIN.bin_bytes, NODE_PIN.bin_sha256.to_string())
    );
    let d = dir();
    let p = d.0.join("node");
    put(&p, &b, 0o755);
    adhoc_sign(&p).unwrap();
    let s = std::fs::read(&p).unwrap();
    let got = (s.len() as u64, sha256_hex(&s));
    println!(
        "derm's signature of the official node: {} bytes, sha256 {}",
        got.0, got.1
    );
    assert_eq!(Some((got.0, got.1.as_str())), NODE_PIN.resigned);
    // Its code pages are the official's: derm's page hashes equal the
    // official CodeDirectory's (the header is not changed).
    let official_cd = {
        let ncmds = le(&b, 16) as usize;
        let mut off = 32;
        let mut cs = (0, 0);
        for _ in 0..ncmds {
            if le(&b, off) == 0x1d {
                cs = (le(&b, off + 8) as usize, le(&b, off + 12) as usize);
            }
            off += le(&b, off + 4) as usize;
        }
        let sb = &b[cs.0..cs.0 + cs.1];
        blobs(sb).into_iter().find(|(t, _)| *t == 0).unwrap().1
    };
    let (_, cd, _) = read_signed(&s);
    let hashes = |c: &[u8]| c[be(c, 16) as usize..].to_vec();
    assert_eq!(hashes(&cd), hashes(&official_cd));
}
