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
        Some("#!/usr/local/lib/derm/pi/node --disable-sigusr1"),
        "{t}"
    );
    assert!(
        t.contains("import(\"/usr/local/lib/derm/pi/pkg/dist/bundle/cli.js\");\n"),
        "{t}"
    );
    // One word after the interpreter, no other `#!` line, no env lookup.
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

/// `<d>/lib` laid out as the installer leaves it, with `node`'s bytes.
fn installed(d: &Dir, node: &[u8]) -> PathBuf {
    let lib = d.0.join("lib");
    put(&lib.join("bin/pi"), wrapper_text().as_bytes(), 0o755);
    put(&lib.join("pi/node"), node, 0o755);
    put(&lib.join("pi/pkg/package.json"), b"{}", 0o644);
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
