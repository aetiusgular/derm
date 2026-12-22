//! G2a line 4's checks on temp folders (`lane_2_rootcopies_research.md`
//! sections 4 to 6): the pin table's shape, an installed copy checked by
//! size, hash, owner, mode and link, and `take`'s bounded single-open copy.
//! The trust walk starts at the temp folder and the owner is this test's uid,
//! as `mac_host_tests` does; the ACL half is macOS's and runs in root-macos.

use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn dir() -> Dir {
    let d = std::env::temp_dir().join(format!("derm-pins-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    Dir(d)
}
fn me() -> u32 {
    derm_core::platform::effective_user()
}
fn hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}
fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}
/// A pin whose binary is `bin` and whose tarball is `tgz`.
fn pin_of(program: &'static str, tgz: &[u8], bin: &[u8]) -> &'static Pin {
    Box::leak(Box::new(Pin {
        program,
        arch: std::env::consts::ARCH,
        url: leak(format!("https://registry.npmjs.org/x/-/{program}-1.tgz")),
        tgz_bytes: tgz.len() as u64,
        tgz_sha256: leak(hex(tgz)),
        member: "package/bin",
        bin_bytes: bin.len() as u64,
        bin_sha256: leak(hex(bin)),
        version: "1",
    }))
}
/// `<d>/lib/bin` and `<d>/lib/.harness.42`, 0755 and 0700, this uid's.
fn lib(d: &Dir) -> (PathBuf, PathBuf, PathBuf) {
    let lib = d.0.join("lib");
    let bin = lib.join("bin");
    let hf = lib.join(".harness.42");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir(&hf).unwrap();
    for (p, m) in [(&lib, 0o755), (&bin, 0o755), (&hf, 0o700)] {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    }
    (lib, bin, hf)
}
fn put(p: &Path, bytes: &[u8], mode: u32) {
    std::fs::write(p, bytes).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}
fn trust<'a>(d: &'a Dir, pins: Vec<&'a Pin>, standins: &'a [(&'a str, &'a [u8])]) -> Trust<'a> {
    Trust {
        from: &d.0,
        owner: me(),
        pins,
        standins,
    }
}
fn has_digest(s: &str) -> bool {
    s.as_bytes()
        .windows(64)
        .any(|w| w.iter().all(|c| c.is_ascii_hexdigit()))
}

const BIN: &[u8] = b"#!/bin/sh\necho the pinned harness\n";

// The table (section 4 step 2, D1, N4).

#[test]
fn g2a4_the_pins_are_the_rig_lines_arm64_builds_with_their_shape() {
    let progs: Vec<&str> = PINS.iter().map(|p| p.program).collect();
    assert_eq!(progs, ["claude", "codex"]);
    for p in PINS {
        assert_eq!(p.arch, "aarch64", "D1: arm64 only");
        assert!(
            p.url.starts_with("https://registry.npmjs.org/")
                && !p.url.contains("..")
                && p.url[8..]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"@._/-".contains(&b)),
            "{}",
            p.url
        );
        for h in [p.tgz_sha256, p.bin_sha256] {
            assert!(h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        }
        assert!(
            !p.member.starts_with('/') && !p.member.split('/').any(|c| c.is_empty() || c == "..")
        );
    }
    let claude = PINS.iter().find(|p| p.program == "claude").unwrap();
    assert_eq!((claude.version, claude.bin_bytes), ("2.1.322", 323_702_464));
    assert_eq!(
        claude.bin_sha256,
        "a9d237949db816a0b7afd88a9a8e1df36b3a597a30f5a41d1c0539eb180a3450"
    );
    let codex = PINS.iter().find(|p| p.program == "codex").unwrap();
    assert_eq!((codex.version, codex.bin_bytes), ("0.167.2", 271_027_872));
    assert_eq!(
        codex.bin_sha256,
        "97bc82fd46f117cf10efb95e6ff0c81dc4784f5797bcdc2cb75093ba09e4def0"
    );
    assert!(pins_for("x86_64").is_empty(), "D1: no x86_64 pin");
}

/// Review F5: the pins are macOS's alone; a Linux build of any arch has
/// none to print or check against.
#[test]
fn g2a4_f5_the_pins_are_for_macos_builds_only() {
    assert_eq!(pins_for_target("macos", "aarch64").len(), 2);
    assert!(pins_for_target("macos", "x86_64").is_empty());
    for arch in ["aarch64", "x86_64"] {
        assert!(pins_for_target("linux", arch).is_empty(), "{arch}");
        assert!(pins_for_target("windows", arch).is_empty(), "{arch}");
    }
}

/// S4: the installer's list is the real pins alone, in every build.
#[test]
fn g2a4_the_printed_pins_are_the_real_ones_only() {
    let text = pins_text(&pins_for("aarch64"));
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    for (l, p) in lines.iter().zip(PINS) {
        let f: Vec<&str> = l.split(' ').collect();
        assert_eq!(f.len(), 9, "{l}");
        assert_eq!(f[0], p.program);
        assert_eq!(f[7], p.bin_sha256);
    }
    for (_, bytes) in STANDINS {
        assert!(
            !text.contains(&hex(bytes)),
            "a stand-in reached the installer's pins"
        );
    }
}

/// The claude-code store version check knows the bare darwin build (note
/// section 3.1): the same size and hash as the pin.
#[test]
fn g2a4_the_darwin_claude_build_is_in_the_known_builds() {
    let claude = PINS.iter().find(|p| p.program == "claude").unwrap();
    assert!(crate::agents::signin::CLAUDE_BUILDS
        .iter()
        .any(|&(n, h, v)| n == claude.bin_bytes && h == claude.bin_sha256 && v == claude.version));
}

// The installed copy (section 5).

#[test]
fn g2a4_a_copy_with_the_pinned_bytes_passes_and_any_other_is_refused() {
    let d = dir();
    let (_, bin, _) = lib(&d);
    let p = bin.join("claude");
    put(&p, BIN, 0o755);
    let t = trust(&d, vec![pin_of("claude", b"t", BIN)], &[]);
    assert_eq!(check_installed(&p, &t), Ok(()));
    // One byte changed, same size.
    let mut other = BIN.to_vec();
    other[3] ^= 1;
    put(&p, &other, 0o755);
    let why = check_installed(&p, &t).unwrap_err();
    assert!(why.contains("pinned"), "{why}");
    // A byte more.
    let mut longer = BIN.to_vec();
    longer.push(b'\n');
    put(&p, &longer, 0o755);
    assert!(check_installed(&p, &t).unwrap_err().contains("pinned"));
}

#[test]
fn g2a4_a_copy_that_is_a_link_writable_or_anothers_is_refused() {
    let d = dir();
    let (_, bin, _) = lib(&d);
    let real = d.0.join("real");
    put(&real, BIN, 0o755);
    let p = bin.join("claude");
    std::os::unix::fs::symlink(&real, &p).unwrap();
    let pins = vec![pin_of("claude", b"t", BIN)];
    let t = trust(&d, pins.clone(), &[]);
    assert!(check_installed(&p, &t).is_err(), "a link");
    std::fs::remove_file(&p).unwrap();
    put(&p, BIN, 0o775);
    assert!(check_installed(&p, &t).is_err(), "group writable");
    put(&p, BIN, 0o755);
    let other = Trust {
        owner: me() + 1,
        ..trust(&d, pins, &[])
    };
    assert!(check_installed(&p, &other).is_err(), "not the owner's");
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(check_installed(&p, &t).is_err(), "a folder above is open");
}

/// R4: no pin for the program (Pi) or for this arch refuses, naming why.
#[test]
fn g2a4_a_harness_with_no_pin_is_refused() {
    let d = dir();
    let (_, bin, _) = lib(&d);
    let p = bin.join("pi");
    put(&p, BIN, 0o755);
    let t = trust(&d, vec![pin_of("claude", b"t", BIN)], &[]);
    let why = check_installed(&p, &t).unwrap_err();
    assert!(why.contains("no pinned copy of pi"), "{why}");
    let c = bin.join("claude");
    put(&c, BIN, 0o755);
    let none = trust(&d, vec![], &[]);
    assert!(check_installed(&c, &none)
        .unwrap_err()
        .contains("no pinned copy of claude"));
}

/// S3: a stand-in passes only under its own program's name.
#[test]
fn g2a4_a_stand_in_passes_only_as_its_own_program() {
    let d = dir();
    let (_, bin, _) = lib(&d);
    let probe: &[u8] = b"#!/bin/sh\necho probe\n";
    let standins: &[(&str, &[u8])] = &[("codex", probe)];
    let t = trust(&d, vec![pin_of("claude", b"t", BIN)], standins);
    let codex = bin.join("codex");
    put(&codex, probe, 0o755);
    assert_eq!(check_installed(&codex, &t), Ok(()));
    let claude = bin.join("claude");
    put(&claude, probe, 0o755);
    assert!(check_installed(&claude, &t).is_err());
}

#[test]
fn g2a4_a_fifo_in_the_harnesss_place_is_refused_at_once() {
    let d = dir();
    let (_, bin, _) = lib(&d);
    let p = bin.join("claude");
    let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o755) }, 0);
    let t = trust(&d, vec![pin_of("claude", b"t", BIN)], &[]);
    assert!(check_installed(&p, &t).is_err());
}

// take (section 4 step 3.0; review E2).

#[test]
fn g2a4_take_copies_the_pinned_bytes_to_its_two_destinations() {
    let d = dir();
    let (lib, bin, hf) = lib(&d);
    let tgz: &[u8] = b"a pinned tarball";
    let t = trust(&d, vec![pin_of("claude", tgz, BIN)], &[]);
    let src = hf.join("dl");
    put(&src, tgz, 0o644);
    let dest = hf.join("claude.tgz");
    assert_eq!(take("claude", Kind::Tarball, &src, &dest, &lib, &t), Ok(()));
    assert_eq!(std::fs::read(&dest).unwrap(), tgz);
    let m = std::fs::metadata(&dest).unwrap();
    assert_eq!(m.permissions().mode() & 0o7777, 0o600);
    let member = hf.join("member");
    put(&member, BIN, 0o755);
    let new = bin.join(".claude.new");
    assert_eq!(
        take("claude", Kind::Binary, &member, &new, &lib, &t),
        Ok(())
    );
    assert_eq!(std::fs::read(&new).unwrap(), BIN);
    // O_EXCL: never over what is there.
    assert!(take("claude", Kind::Binary, &member, &new, &lib, &t).is_err());
}

/// E2: exactly two destination forms, each tied to the same program.
#[test]
fn g2a4_take_writes_nowhere_else_and_never_under_another_programs_name() {
    let d = dir();
    let (lib, bin, hf) = lib(&d);
    let t = trust(
        &d,
        vec![pin_of("claude", b"tz", BIN), pin_of("codex", b"tz", BIN)],
        &[],
    );
    let member = hf.join("member");
    put(&member, BIN, 0o755);
    let tgz = hf.join("dl");
    put(&tgz, b"tz", 0o644);
    let other_hf = lib.join(".harness.x");
    std::fs::create_dir(&other_hf).unwrap();
    std::fs::set_permissions(&other_hf, std::fs::Permissions::from_mode(0o700)).unwrap();
    for (kind, src, dest) in [
        (Kind::Binary, &member, bin.join(".codex.new")),
        (Kind::Binary, &member, bin.join("claude")),
        (Kind::Binary, &member, hf.join("claude")),
        (Kind::Binary, &member, bin.join(".claude.new.x")),
        (Kind::Tarball, &tgz, hf.join("codex.tgz")),
        (Kind::Tarball, &tgz, bin.join(".claude.new")),
        (Kind::Tarball, &tgz, other_hf.join("claude.tgz")),
        (Kind::Tarball, &tgz, d.0.join("claude.tgz")),
    ] {
        let why = take("claude", kind, src, &dest, &lib, &t).unwrap_err();
        assert!(why.contains("destination"), "{}: {why}", dest.display());
        assert!(!dest.exists(), "{}", dest.display());
    }
}

#[test]
fn g2a4_take_refuses_a_source_that_is_not_the_pin_before_writing_and_prints_no_digest() {
    let d = dir();
    let (lib, _, hf) = lib(&d);
    let tgz: &[u8] = b"a pinned tarball";
    let t = trust(&d, vec![pin_of("claude", tgz, BIN)], &[]);
    let dest = hf.join("claude.tgz");
    let src = hf.join("dl");
    // Same size, one byte changed: copied, then refused and removed.
    let mut bad = tgz.to_vec();
    bad[0] ^= 1;
    put(&src, &bad, 0o644);
    let why = take("claude", Kind::Tarball, &src, &dest, &lib, &t).unwrap_err();
    assert!(why.contains("does not match the pin"), "{why}");
    assert!(!has_digest(&why), "C1: no digest: {why}");
    assert!(!dest.exists());
    // One byte short, one byte long, and a sparse file of 1 TiB: refused by
    // size before any write.
    for len in [tgz.len() as u64 - 1, tgz.len() as u64 + 1, 1 << 40] {
        let f = std::fs::File::create(&src).unwrap();
        f.set_len(len).unwrap();
        drop(f);
        let why = take("claude", Kind::Tarball, &src, &dest, &lib, &t).unwrap_err();
        assert!(
            why.contains("does not match the pin") && !has_digest(&why),
            "{why}"
        );
        assert!(!dest.exists(), "{len}");
    }
}

#[test]
fn g2a4_take_refuses_a_link_a_fifo_and_a_source_not_the_owners() {
    let d = dir();
    let (lib, _, hf) = lib(&d);
    let tgz: &[u8] = b"a pinned tarball";
    let pins = vec![pin_of("claude", tgz, BIN)];
    let t = trust(&d, pins.clone(), &[]);
    let dest = hf.join("claude.tgz");
    let real = hf.join("real");
    put(&real, tgz, 0o644);
    let link = hf.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(take("claude", Kind::Tarball, &link, &dest, &lib, &t).is_err());
    let fifo = hf.join("fifo");
    let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
    // Returns at once (O_NONBLOCK), never waits for a writer.
    assert!(take("claude", Kind::Tarball, &fifo, &dest, &lib, &t).is_err());
    let other = Trust {
        owner: me() + 1,
        ..trust(&d, pins, &[])
    };
    assert!(take("claude", Kind::Tarball, &real, &dest, &lib, &other).is_err());
    assert!(!dest.exists());
}

/// E2: `take` runs only as root, from derm's root copy.
#[test]
fn g2a4_take_has_macos_run_as_s_root_guard() {
    let root = crate::run::user::macos::run_as::ROOT_DERM;
    assert_eq!(root_guard((0, 0), root), Ok(()));
    assert!(root_guard((501, 0), root).is_err());
    assert!(root_guard((0, 501), root).is_err());
    assert!(root_guard((0, 0), "/tmp/derm").is_err());
    // A default build on macOS refuses the verb before it is parsed.
    assert!(crate::agents::macos::off::verb(Some("macos-harness-take")));
    assert!(!crate::agents::macos::off::verb(Some("macos-harness-pins")));
}
