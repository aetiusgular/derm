//! The separate review's tests of lane A4 (plans/parallel/acctA4_review.md,
//! RA4-1 to RA4-5), taken as the fix round's red tests: each fails on
//! `e205f98` for the reason its assertion names.
use super::acl::{self, Entry, ACCESS, DEFAULT, GROUP_OBJ, USER};
use super::grant::*;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
const ACCT: u32 = 54322;
const BOB: u32 = 54400;
fn me() -> u32 {
    unsafe { libc::geteuid() }
}
fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("derm-rev-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("home/proj/src")).unwrap();
    std::fs::set_permissions(d.join("home"), std::fs::Permissions::from_mode(0o750)).unwrap();
    std::fs::write(d.join("home/proj/src/a.rs"), "x").unwrap();
    std::fs::canonicalize(&d).unwrap()
}
fn h(p: &Path) -> acl::Held {
    acl::open_from_root(p, |_| Ok(())).unwrap()
}
fn who() -> Vec<Grantee> {
    vec![Grantee {
        name: "derm-t".into(),
        uid: ACCT,
    }]
}

/// R1: a project with an access list of its own and no default list:
/// after grant+undo, is a default list left (umask then ignored)? Run in a
/// child, since a umask is the whole process's.
#[test]
fn rev_had_acl_conflates_access_and_default() {
    const AGAIN: &str = "DERM_GRANT_UMASK_AGAIN";
    if std::env::var_os(AGAIN).is_none() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "project::grant_review_tests::rev_had_acl_conflates_access_and_default",
            ])
            .env(AGAIN, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && said.contains("1 passed"),
            "{said}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    let d = tmp("had");
    let proj = d.join("home/proj");
    std::fs::set_permissions(&proj, std::fs::Permissions::from_mode(0o755)).unwrap();
    let p = h(&proj);
    let l = acl::with(
        acl::from_mode(0o755),
        &[Entry {
            tag: USER,
            perm: 5,
            id: BOB,
        }],
    );
    p.set(ACCESS, Some(&l)).unwrap();
    assert!(p.get(DEFAULT).unwrap().is_none());
    let g = grant(&proj, me(), &who(), None, &[]).unwrap();
    let notes = undo(&g.records, &[], me(), &|_| None);
    eprintln!("notes {notes:?}");
    let def = h(&proj).get(DEFAULT).unwrap();
    eprintln!("R1 default after undo: {def:?}");
    unsafe { libc::umask(0o077) };
    std::fs::write(proj.join("after.txt"), "x").unwrap();
    let m = std::fs::metadata(proj.join("after.txt"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    unsafe { libc::umask(0o022) };
    eprintln!("R1 new file mode under umask 077: {m:o}");
    assert!(
        def.is_none(),
        "a default list is left where none was: {def:?}; new file {m:o}"
    );
}

/// R2: nested project B inside A; removing A strips B's grant.
#[test]
fn rev_nested_project_removal_strips_the_other() {
    let d = tmp("nest");
    let a = d.join("home/proj");
    let b = a.join("src");
    let ga = grant(&a, me(), &who(), None, &[]).unwrap();
    let gb = grant(&b, me(), &who(), None, &ga.records).unwrap();
    eprintln!("R2 B records: {:?}", gb.records);
    undo(&ga.records, &gb.records, me(), &|_| None);
    let bl = h(&b).get(ACCESS).unwrap();
    let fl = h(&b.join("a.rs")).get(ACCESS).unwrap();
    eprintln!("R2 B after A removed: {bl:?} file {fl:?}");
    let has = |l: &Option<Vec<Entry>>| {
        l.as_ref()
            .is_some_and(|l| l.iter().any(|e| e.tag == USER && e.id == ACCT))
    };
    assert!(
        has(&bl) && has(&fl),
        "B is still registered but lost its grant"
    );
}

/// R3: an entry the person had before on a file inside is removed by the tree undo.
#[test]
fn rev_tree_undo_takes_a_pre_existing_entry() {
    let d = tmp("pre");
    let proj = d.join("home/proj");
    let f = proj.join("src/a.rs");
    let l = acl::with(
        acl::from_mode(0o644),
        &[Entry {
            tag: USER,
            perm: 4,
            id: ACCT,
        }],
    );
    h(&f).set(ACCESS, Some(&l)).unwrap();
    let g = grant(&proj, me(), &who(), None, &[]).unwrap();
    undo(&g.records, &[], me(), &|_| None);
    let after = h(&f).get(ACCESS).unwrap();
    eprintln!("R3 after: {after:?}");
    assert!(
        after
            .as_ref()
            .is_some_and(|l| l.iter().any(|e| e.tag == USER && e.id == ACCT)),
        "the person's own entry was taken"
    );
}

/// R4: the person chmods a file 600 after the grant; the undo restores group read.
#[test]
fn rev_undo_widens_after_chmod() {
    let d = tmp("chmod");
    let proj = d.join("home/proj");
    let f = proj.join("src/a.rs");
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
    let g = grant(&proj, me(), &who(), None, &[]).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    undo(&g.records, &[], me(), &|_| None);
    let m = std::fs::metadata(&f).unwrap().permissions().mode() & 0o777;
    eprintln!("R4 mode after undo: {m:o}");
    assert_eq!(m, 0o600, "the undo widened a chmod the person made");
}

/// R5: a new default list on a folder with an access list takes its group
/// entry from the mode (the mask), not the list's group entry (setfacl(1)).
#[test]
fn rev_new_default_group_from_mask() {
    let d = tmp("defgrp");
    let proj = d.join("home/proj");
    std::fs::set_permissions(&proj, std::fs::Permissions::from_mode(0o750)).unwrap();
    let l = acl::with(
        acl::from_mode(0o750),
        &[Entry {
            tag: USER,
            perm: 7,
            id: BOB,
        }],
    );
    h(&proj).set(ACCESS, Some(&l)).unwrap(); // mask rwx, group r-x
    grant(&proj, me(), &who(), None, &[]).unwrap();
    let def = h(&proj).get(DEFAULT).unwrap().unwrap();
    let g = def.iter().find(|e| e.tag == GROUP_OBJ).unwrap();
    eprintln!("R5 default group::{:o}", g.perm);
    assert_eq!(
        g.perm, 5,
        "setfacl copies group:: (r-x), derm took the mask"
    );
}

/// Review 2's probe (`acctA4_review2.md`, RA4b-2; Tony's call C6 (b)): a
/// project file is 0640 with `user:bob:r--`; the person runs `chmod 600`,
/// so the mask is `---` and bob reads nothing. `derm project add` must not
/// give bob (or the owning group) read through the mask the accounts need,
/// and `derm project remove` puts the list back as it was, mask included.
#[test]
fn rv2_third_party_regains_read_through_the_mask() {
    let d = tmp("rv2mask");
    let proj = d.join("home/proj");
    let f = proj.join("src/a.rs");
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
    let l = acl::with(
        acl::from_mode(0o640),
        &[Entry {
            tag: USER,
            perm: 4,
            id: BOB,
        }],
    );
    h(&f).set(ACCESS, Some(&l)).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    let before = h(&f).get(ACCESS).unwrap().unwrap();
    assert_eq!(acl::mask_of(&before), Some(0), "{before:?}");
    // What `who` gets through the list: its entry's perm masked.
    let through = |l: &[Entry], tag: u16, id: u32| {
        let m = acl::mask_of(l).unwrap_or(7);
        l.iter()
            .find(|e| e.tag == tag && (tag != USER || e.id == id))
            .map_or(0, |e| e.perm & m)
    };
    let g = grant(&proj, me(), &who(), None, &[]).unwrap();
    let during = h(&f).get(ACCESS).unwrap().unwrap();
    assert_eq!(through(&during, USER, ACCT), 6, "{during:?}");
    assert_eq!(
        through(&during, USER, BOB),
        0,
        "bob reads again: {during:?}"
    );
    assert_eq!(
        through(&during, GROUP_OBJ, 0),
        0,
        "the owning group reads again: {during:?}"
    );
    let notes = undo(&g.records, &[], me(), &|_| None);
    assert!(notes.is_empty(), "{notes:?}");
    let after = h(&f).get(ACCESS).unwrap().unwrap();
    assert_eq!(after, before, "the list as it was, mask included");
    let m = std::fs::metadata(&f).unwrap().permissions().mode() & 0o777;
    assert_eq!(m, 0o600);
}
