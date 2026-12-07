//! Step A4's red tests (plans/toolkit_agent_accounts_plan.md step A4;
//! plans/parallel_build_accounts.md 8.10 step 6a; A4 research,
//! research-notes/CG_project_acls.md). Each is ignored with the reason it
//! fails on `86c2f01`, and fails there for that reason. Lane A4 removes the
//! `ignore` as it builds each part.
//!
//! The access lists are written here as the kernel stores them
//! (`system.posix_acl_access` and `system.posix_acl_default`, version 2,
//! entries of le16 tag, le16 perm, le32 id, in tag then id order:
//! Linux v7.0 `include/uapi/linux/posix_acl_xattr.h`,
//! `include/uapi/linux/posix_acl.h:21-38`, `fs/posix_acl.c:236-298`), so the
//! tests need no `setfacl`. The ids are made up (no user is created); the
//! scratch folders sit under the system's temp folder, which must take POSIX
//! access lists (ext4 and tmpfs do; note CG section 7).
//!
//! The registry's `acl` record in `a4_project_remove_*` is note CG section
//! 5's proposal; a lane that settles another shape changes this test with
//! it, not weakens it.
#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const DERM: &str = env!("CARGO_BIN_EXE_derm");

const USER_OBJ: u16 = 0x01;
const USER: u16 = 0x02;
const GROUP_OBJ: u16 = 0x04;
const GROUP: u16 = 0x08;
const MASK: u16 = 0x10;
const OTHER: u16 = 0x20;
const UNDEFINED: u32 = u32::MAX;

/// Made-up ids for an account and the accounts' group.
const ACCOUNT_UID: u32 = 54322;
const ACCOUNTS_GID: u32 = 54321;
/// A uid the person named themselves, which no undo of derm's may touch.
const PERSONS_OWN: u32 = 54323;

fn scratch(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("derm-a4-red-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("home/proj")).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    // A home as Ubuntu makes one (HOME_MODE 0750, /etc/login.defs).
    std::fs::set_permissions(root.join("home"), std::fs::Permissions::from_mode(0o750)).unwrap();
    std::fs::set_permissions(
        root.join("home/proj"),
        std::fs::Permissions::from_mode(0o775),
    )
    .unwrap();
    root
}

fn encode(entries: &[(u16, u16, u32)]) -> Vec<u8> {
    let mut v = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in entries {
        v.extend(tag.to_le_bytes());
        v.extend(perm.to_le_bytes());
        v.extend(id.to_le_bytes());
    }
    v
}

fn decode(raw: &[u8]) -> Vec<(u16, u16, u32)> {
    raw[4..]
        .chunks(8)
        .map(|c| {
            (
                u16::from_le_bytes([c[0], c[1]]),
                u16::from_le_bytes([c[2], c[3]]),
                u32::from_le_bytes([c[4], c[5], c[6], c[7]]),
            )
        })
        .collect()
}

fn set(path: &Path, name: &str, entries: &[(u16, u16, u32)]) {
    let p = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    let n = CString::new(name).unwrap();
    let v = encode(entries);
    // SAFETY: valid C strings and a buffer of the given length.
    let r = unsafe { libc::setxattr(p.as_ptr(), n.as_ptr(), v.as_ptr().cast(), v.len(), 0) };
    assert_eq!(
        r,
        0,
        "{name} on {}: {} (the temp folder's filesystem must take POSIX access lists)",
        path.display(),
        std::io::Error::last_os_error()
    );
}

/// The entries of `name` on `path`, or `None` when it has none.
fn get(path: &Path, name: &str) -> Option<Vec<(u16, u16, u32)>> {
    let p = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    let n = CString::new(name).unwrap();
    let mut buf = vec![0u8; 4096];
    // SAFETY: valid C strings and a buffer of the given length.
    let r = unsafe { libc::getxattr(p.as_ptr(), n.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if r < 0 {
        let e = std::io::Error::last_os_error();
        assert_eq!(
            e.raw_os_error(),
            Some(libc::ENODATA),
            "{}: {e}",
            path.display()
        );
        return None;
    }
    buf.truncate(r as usize);
    Some(decode(&buf))
}

fn names(entries: &Option<Vec<(u16, u16, u32)>>, tag: u16, id: u32) -> bool {
    entries
        .as_ref()
        .is_some_and(|e| e.iter().any(|(t, _, i)| *t == tag && *i == id))
}

const ACCESS: &str = "system.posix_acl_access";
const DEFAULT: &str = "system.posix_acl_default";

fn helper() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/linux/agent-user/accounts.py")
}

fn registry_for(root: &Path, folder: &Path) -> PathBuf {
    let reg = root.join("projects.json");
    let text = serde_json::json!({"version": 1, "projects": [
        {"id": "0000000000000000", "folder": folder, "name": "p", "added": 1}
    ]});
    std::fs::write(&reg, text.to_string()).unwrap();
    reg
}

fn run(cmd: &mut Command) -> Output {
    cmd.stdin(Stdio::null()).output().unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

// ---- The uninstaller's check (SBT-6's class, for access lists) ----

/// An access-list entry names its group by number, and outlives `groupdel`:
/// a group made later with that number gets the folder (note CG section 4,
/// run: a user made with a deleted account's uid reached the project). The
/// uninstaller keeps the group while a registered folder still names it, so
/// `group-folders` must count entries that name the gid in an access or
/// default list, not only a file's owning group.
#[test]
fn a4_the_uninstallers_group_check_names_a_folder_whose_access_list_names_the_group() {
    let root = scratch("gid");
    let proj = root.join("home/proj");
    let inner = proj.join("made-by-an-agent");
    std::fs::write(&inner, "x").unwrap();
    let rw = 0o7;
    set(
        &proj,
        ACCESS,
        &[
            (USER_OBJ, rw, UNDEFINED),
            (GROUP_OBJ, 0o5, UNDEFINED),
            (GROUP, rw, ACCOUNTS_GID),
            (MASK, rw, UNDEFINED),
            (OTHER, 0o5, UNDEFINED),
        ],
    );
    set(
        &proj,
        DEFAULT,
        &[
            (USER_OBJ, rw, UNDEFINED),
            (GROUP_OBJ, 0o5, UNDEFINED),
            (GROUP, rw, ACCOUNTS_GID),
            (MASK, rw, UNDEFINED),
            (OTHER, 0o5, UNDEFINED),
        ],
    );
    let reg = registry_for(&root, &proj);
    let o = run(Command::new("python3").arg("-I").arg(helper()).args([
        "group-folders",
        &ACCOUNTS_GID.to_string(),
        reg.to_str().unwrap(),
    ]));
    let out = format!("{}: {}", o.status, text(&o));
    assert!(out.contains(proj.to_str().unwrap()), "{out}");
    let _ = std::fs::remove_dir_all(&root);
}

/// The same for the account's uid: `userdel` leaves a named-user entry
/// behind, and a user made later with that uid reaches the project and, by
/// its traverse entry, the home (note CG section 4, run). The proposal: the
/// uninstaller's helper takes the account's uid with `--uid` and names
/// every registered folder, and every folder above it, whose access or
/// default list names it.
#[test]
fn a4_the_uninstallers_check_names_a_folder_whose_access_list_names_the_accounts_uid() {
    let root = scratch("uid");
    let home = root.join("home");
    let proj = home.join("proj");
    set(
        &home,
        ACCESS,
        &[
            (USER_OBJ, 0o7, UNDEFINED),
            (USER, 0o1, ACCOUNT_UID),
            (GROUP_OBJ, 0o5, UNDEFINED),
            (MASK, 0o5, UNDEFINED),
            (OTHER, 0, UNDEFINED),
        ],
    );
    set(
        &proj,
        ACCESS,
        &[
            (USER_OBJ, 0o7, UNDEFINED),
            (USER, 0o7, ACCOUNT_UID),
            (GROUP_OBJ, 0o7, UNDEFINED),
            (MASK, 0o7, UNDEFINED),
            (OTHER, 0o5, UNDEFINED),
        ],
    );
    let reg = registry_for(&root, &proj);
    let o = run(Command::new("python3").arg("-I").arg(helper()).args([
        "group-folders",
        &ACCOUNTS_GID.to_string(),
        "--uid",
        &ACCOUNT_UID.to_string(),
        reg.to_str().unwrap(),
    ]));
    let out = format!("{}: {}", o.status, text(&o));
    assert!(out.contains(proj.to_str().unwrap()), "{out}");
    assert!(out.contains(home.to_str().unwrap()), "{out}");
    let _ = std::fs::remove_dir_all(&root);
}

// ---- derm project remove: the undo of what derm project add granted ----

/// `derm project remove` takes back exactly the entries derm recorded when it
/// granted them (the registry's `acl` record, note CG section 5), and
/// nothing else: an entry the person added themselves stays, and a folder
/// that had no access list before derm's grant has none after (`ls -l` shows
/// no `+`; `setfacl -x` alone leaves a mask entry behind, run, note CG
/// section 4). On 86c2f01 the registry's reader refuses any field it does
/// not know (`project/mod.rs` `deny_unknown_fields`), so the remove fails.
#[test]
fn a4_project_remove_takes_back_the_recorded_grants_and_nothing_else() {
    let root = scratch("remove");
    let home = root.join("home");
    let proj = home.join("proj");
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    // derm project add, as built on 86c2f01, writes the registry.
    let add = run(Command::new(DERM)
        .args(["project", "add", proj.to_str().unwrap()])
        .env_clear()
        .env("DERM_TEST_HOME", "env")
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin"));
    assert_eq!(add.status.code(), Some(0), "{}", text(&add));
    let real_home = std::fs::canonicalize(&home).unwrap();
    let real_proj = std::fs::canonicalize(&proj).unwrap();
    // The grants derm would have made (note CG section 3's shape), set here
    // as they would be, plus one entry of the person's own on the project.
    set(
        &home,
        ACCESS,
        &[
            (USER_OBJ, 0o7, UNDEFINED),
            (USER, 0o1, ACCOUNT_UID),
            (GROUP_OBJ, 0o5, UNDEFINED),
            (MASK, 0o5, UNDEFINED),
            (OTHER, 0, UNDEFINED),
        ],
    );
    set(
        &proj,
        ACCESS,
        &[
            (USER_OBJ, 0o7, UNDEFINED),
            (USER, 0o7, ACCOUNT_UID),
            (USER, 0o5, PERSONS_OWN),
            (GROUP_OBJ, 0o7, UNDEFINED),
            (MASK, 0o7, UNDEFINED),
            (OTHER, 0o5, UNDEFINED),
        ],
    );
    set(
        &proj,
        DEFAULT,
        &[
            (USER_OBJ, 0o7, UNDEFINED),
            (USER, 0o7, me),
            (USER, 0o7, ACCOUNT_UID),
            (GROUP_OBJ, 0o7, UNDEFINED),
            (MASK, 0o7, UNDEFINED),
            (OTHER, 0o5, UNDEFINED),
        ],
    );
    let reg = home.join(".derm/projects.json");
    let mut v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&reg).unwrap()).unwrap();
    v["projects"][0]["acl"] = serde_json::json!([
        {"path": real_home, "hadAcl": false,
         "entries": [format!("user:{ACCOUNT_UID}:--x")]},
        {"path": real_proj, "hadAcl": false,
         "entries": [format!("user:{ACCOUNT_UID}:rwx"),
                     format!("default:user:{ACCOUNT_UID}:rwx"),
                     format!("default:user:{me}:rwx")]}
    ]);
    std::fs::write(&reg, v.to_string()).unwrap();
    std::fs::set_permissions(&reg, std::fs::Permissions::from_mode(0o600)).unwrap();

    let rm = run(Command::new(DERM)
        .args(["project", "remove", real_proj.to_str().unwrap()])
        .env_clear()
        .env("DERM_TEST_HOME", "env")
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin"));
    assert_eq!(rm.status.code(), Some(0), "{}", text(&rm));
    let a = get(&proj, ACCESS);
    assert!(!names(&a, USER, ACCOUNT_UID), "{a:?}");
    assert!(
        names(&a, USER, PERSONS_OWN),
        "the person's own entry: {a:?}"
    );
    let d = get(&proj, DEFAULT);
    assert!(!names(&d, USER, ACCOUNT_UID), "{d:?}");
    assert!(get(&home, ACCESS).is_none(), "{:?}", get(&home, ACCESS));
    let _ = std::fs::remove_dir_all(&root);
}

// ---- The uninstaller's take-back (fix round 1, review RA4-6) ----

/// Tony's call C-1 (a): the uninstaller takes the account's entries back,
/// by number, before `userdel` (note CG run U3: a user made later with the
/// uid reaches the home and the project). `accounts.py acl-takeback <uid>`
/// takes the uid off the access and default lists of each registered
/// folder, every folder above it and what it holds; it follows no link (a
/// link inside to a file outside keeps its entry; a registered path through
/// a link is not reached and is named); it leaves every other entry (the
/// person's own) and widens no right (the owning group cut to the mask when
/// the mask goes). `--dry-run` names and changes nothing. On `e205f98` the
/// command does not exist (the uninstaller only printed `setfacl` lines).
#[test]
fn a4_the_uninstaller_takes_the_accounts_uid_back_by_number_and_follows_no_link() {
    let root = scratch("takeback");
    let home = root.join("home");
    let proj = home.join("proj");
    let sub = proj.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let file = sub.join("made.txt");
    std::fs::write(&file, "x").unwrap();
    let outside = root.join("outside.txt");
    std::fs::write(&outside, "x").unwrap();
    std::os::unix::fs::symlink(&outside, proj.join("link")).unwrap();
    let base = |u: u16, g: u16, m: u16, o: u16| {
        vec![
            (USER_OBJ, u, UNDEFINED),
            (USER, m, ACCOUNT_UID),
            (GROUP_OBJ, g, UNDEFINED),
            (MASK, m | g, UNDEFINED),
            (OTHER, o, UNDEFINED),
        ]
    };
    set(&home, ACCESS, &base(7, 5, 1, 0));
    let mut p = base(7, 5, 7, 5);
    p.insert(2, (USER, 5, PERSONS_OWN));
    set(&proj, ACCESS, &p);
    set(&proj, DEFAULT, &p);
    set(&sub, DEFAULT, &base(7, 5, 7, 5));
    set(&file, ACCESS, &base(6, 4, 6, 4));
    set(&outside, ACCESS, &base(6, 4, 6, 4));
    let reg = registry_for(&root, &std::fs::canonicalize(&proj).unwrap());
    let py = |args: &[&str]| run(Command::new("python3").arg("-I").arg(helper()).args(args));
    let uid = ACCOUNT_UID.to_string();

    let dry = py(&["acl-takeback", &uid, "--dry-run", reg.to_str().unwrap()]);
    assert_eq!(dry.status.code(), Some(0), "{}", text(&dry));
    assert!(text(&dry).contains("named"), "{}", text(&dry));
    assert!(
        names(&get(&proj, ACCESS), USER, ACCOUNT_UID),
        "a dry run changes nothing"
    );

    let o = py(&["acl-takeback", &uid, reg.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    for (path, name) in [
        (&home, ACCESS),
        (&proj, ACCESS),
        (&proj, DEFAULT),
        (&sub, DEFAULT),
        (&file, ACCESS),
    ] {
        assert!(
            !names(&get(path, name), USER, ACCOUNT_UID),
            "{} {name}: {:?}",
            path.display(),
            get(path, name)
        );
    }
    // The person's own entry stays; the link's target is untouched.
    assert!(names(&get(&proj, ACCESS), USER, PERSONS_OWN));
    assert!(names(&get(&proj, DEFAULT), USER, PERSONS_OWN));
    assert!(names(&get(&outside, ACCESS), USER, ACCOUNT_UID));
    // Only the base was left on the home and the file: kept as the mode,
    // the owning group no wider than before.
    assert!(get(&home, ACCESS).is_none());
    assert_eq!(
        std::fs::metadata(&home).unwrap().permissions().mode() & 0o777,
        0o750
    );
    assert!(get(&file, ACCESS).is_none());
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o644
    );

    // A registered path through a link is not reached: named, exit 3.
    std::os::unix::fs::symlink(&home, root.join("homelink")).unwrap();
    set(&proj, ACCESS, &base(7, 5, 7, 5));
    let linked = registry_for(&root, &root.join("homelink/proj"));
    let o = py(&["acl-takeback", &uid, linked.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert!(text(&o).contains("not reached"), "{}", text(&o));
    assert!(names(&get(&proj, ACCESS), USER, ACCOUNT_UID));
    let _ = std::fs::remove_dir_all(&root);
}
