//! `owner.test.ts`'s `ownersFor` and `readAnchor` cases (the gate's own
//! checks under an agents' user are in `derm-cli`'s `gate/daemon_tests.rs`).

use super::*;
use serde_json::json;

fn entry(uid: u32, owner_uid: u32) -> String {
    json!({"version": 1, "agents": [{"user": "derm-agent", "uid": uid, "owner": "tony", "ownerUid": owner_uid, "path": "/usr/bin", "how": "sudo"}]}).to_string()
}

fn trusted(uids: &[u32], agent: bool) -> Owners {
    Owners {
        uids: uids.to_vec(),
        agent,
        problem: None,
    }
}

#[test]
fn trusts_this_user_when_there_is_no_file_or_no_entry_for_it() {
    assert_eq!(owners_for(1000, None), trusted(&[1000], false));
    assert_eq!(
        owners_for(1000, Some(&entry(998, 1001))),
        trusted(&[1000], false)
    );
}

#[test]
fn trusts_only_the_owner_under_an_agents_user() {
    assert_eq!(
        owners_for(998, Some(&entry(998, 1000))),
        trusted(&[1000], true)
    );
}

#[test]
fn trusts_no_one_when_the_file_is_broken_or_names_nonsense() {
    for text in [
        "{",
        "[]",
        r#"{"version":2,"agents":[]}"#,
        r#"{"version":1,"agents":[{"uid":"998"}]}"#,
    ] {
        let o = owners_for(998, Some(text));
        assert!(o.uids.is_empty(), "{text}");
        assert!(o.problem.is_some(), "{text}");
    }
    assert!(owners_for(998, Some(&entry(998, 998))).uids.is_empty());
    assert!(owners_for(998, Some(&entry(998, 0))).uids.is_empty());
    let a: Value = serde_json::from_str(&entry(998, 1000)).unwrap();
    let b: Value = serde_json::from_str(&entry(998, 1001)).unwrap();
    let two = json!({"version": 1, "agents": [a["agents"][0], b["agents"][0]]}).to_string();
    assert!(owners_for(998, Some(&two)).uids.is_empty());
}

fn accounts(uids: &[u32]) -> String {
    let a: Vec<Value> = uids
        .iter()
        .map(|u| json!({"name": format!("derm-a{u}"), "uid": u, "subscription": "s", "home": format!("/var/lib/derm/agents/a{u}")}))
        .collect();
    json!({"version": 1, "group": "derm-agents", "accounts": a}).to_string()
}

/// Review R2 (red first): an agent account trusts the people who own a
/// bridge base, never itself or another account.
#[test]
fn r2_an_agent_account_trusts_the_bridges_people_and_never_an_account() {
    let text = accounts(&[996, 995]);
    assert_eq!(
        owners_for_account(996, Some(&text), &[1000, 1001, 995, 996]),
        Some(trusted(&[1000, 1001], true)),
    );
    // Not an account: the old rules decide.
    assert_eq!(owners_for_account(1000, Some(&text), &[1000]), None);
    assert_eq!(owners_for_account(996, None, &[1000]), None);
    // No bridge base: no one, every call asks.
    let o = owners_for_account(996, Some(&text), &[]).unwrap();
    assert!(o.uids.is_empty() && o.agent && o.problem.is_some(), "{o:?}");
    // Root is never a bridge's person.
    let o = owners_for_account(996, Some(&text), &[0]).unwrap();
    assert!(o.uids.is_empty(), "{o:?}");
    // A file that cannot be read whole: no one.
    for bad in [
        "{",
        r#"{"version":2,"accounts":[]}"#,
        r#"{"version":1,"accounts":[{"uid":"996"}]}"#,
    ] {
        let o = owners_for_account(996, Some(bad), &[1000]).unwrap();
        assert!(o.uids.is_empty() && o.problem.is_some(), "{bad}: {o:?}");
    }
}

#[cfg(unix)]
#[test]
fn r2_bridge_owners_are_the_folders_that_name_their_own_owner() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: getuid has no preconditions.
    let me = unsafe { libc::getuid() };
    let root = std::env::temp_dir().join(format!("derm-bridges-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mine = root.join(me.to_string());
    std::fs::create_dir(&mine).unwrap();
    std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o711)).unwrap();
    // Named for someone else, owned by me: not theirs, dropped.
    let other = root.join((me + 1).to_string());
    std::fs::create_dir(&other).unwrap();
    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o711)).unwrap();
    // Not a number, a link, one others can write: dropped.
    std::fs::create_dir(root.join("x")).unwrap();
    std::os::unix::fs::symlink(&mine, root.join("7")).unwrap();
    assert_eq!(bridge_owners(&root, me), vec![me]);
    std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(bridge_owners(&root, me).is_empty());
    std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o711)).unwrap();
    // A root others can write trusts nothing under it.
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(bridge_owners(&root, me).is_empty());
    // A root of someone else's trusts nothing under it.
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(bridge_owners(&root, me + 7).is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
mod anchor {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::{Path, PathBuf};

    fn me() -> u32 {
        // SAFETY: getuid cannot fail.
        unsafe { libc::getuid() }
    }

    struct Tree {
        root: PathBuf,
        file: PathBuf,
    }
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
    fn mode(p: &Path, m: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    }
    fn tree() -> Tree {
        let root = std::env::temp_dir().join(format!("derm-owner-{}", uuid_like()));
        let dir = root.join("etc").join("derm");
        std::fs::create_dir_all(&dir).unwrap();
        for p in [&root, &root.join("etc"), &dir] {
            mode(p, 0o755);
        }
        let file = dir.join("agent-users.json");
        std::fs::write(&file, entry(998, 1000)).unwrap();
        mode(&file, 0o644);
        Tree { root, file }
    }
    fn uuid_like() -> String {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        format!(
            "{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        )
    }

    #[test]
    fn reads_a_file_whose_whole_path_the_trusted_user_holds() {
        let t = tree();
        assert_eq!(
            read_anchor(&t.file, &t.root, me()),
            Anchor::Text(entry(998, 1000))
        );
        assert_eq!(
            read_anchor(&t.root.join("none.json"), &t.root, me()),
            Anchor::Absent
        );
    }

    fn problem(a: Anchor, needle: &str) {
        match a {
            Anchor::Problem(p) => assert!(p.contains(needle), "{p}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn refuses_one_others_can_write_a_link_or_one_another_user_owns() {
        let t = tree();
        mode(&t.file, 0o666);
        problem(
            read_anchor(&t.file, &t.root, me()),
            "written by group or others",
        );
        let t = tree();
        mode(t.file.parent().unwrap(), 0o777);
        problem(
            read_anchor(&t.file, &t.root, me()),
            "written by group or others",
        );
        let t = tree();
        let real = t.root.join("real.json");
        std::fs::write(&real, entry(998, 1000)).unwrap();
        mode(&real, 0o644);
        std::fs::remove_file(&t.file).unwrap();
        symlink(&real, &t.file).unwrap();
        problem(read_anchor(&t.file, &t.root, me()), "is a link");
        let t = tree();
        problem(read_anchor(&t.file, &t.root, me() + 1), "not owned by uid");
    }
}

/// BT-11: a hint names only a base listing would have found; a path not
/// under the root, one through `..`, a first part that is no plain number,
/// and a base not named by its own owner name no one.
#[cfg(unix)]
#[test]
fn bt_11_a_hint_names_only_a_bridge_base_of_its_own_owner() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: getuid has no preconditions.
    let me = unsafe { libc::getuid() };
    let root = std::env::temp_dir().join(format!("derm-bt11-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mine = root.join(me.to_string());
    std::fs::create_dir(&mine).unwrap();
    std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o711)).unwrap();
    let other = root.join((me + 1).to_string());
    std::fs::create_dir(&other).unwrap();
    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o711)).unwrap();
    let tok = mine.join("chat-x/chat.token");
    assert_eq!(bridge_owners_for(&root, me, &[tok.as_path()]), vec![me]);
    for bad in [
        std::path::PathBuf::from("/tmp/x/chat.token"),
        root.join("../x/chat.token"),
        root.join(format!("+{me}/chat.token")),
        other.join("chat-x/chat.token"),
    ] {
        // Listing still finds mine; the hint adds no one.
        assert_eq!(
            bridge_owners_for(&root, me, &[bad.as_path()]),
            vec![me],
            "{bad:?}"
        );
    }
    std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o731)).unwrap();
    assert!(bridge_owners_for(&root, me, &[tok.as_path()]).is_empty());
    // A root of someone else's trusts no hint.
    std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o711)).unwrap();
    assert!(bridge_owners_for(&root, me + 7, &[tok.as_path()]).is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

/// Request PG-2 (lane PG): how an owner shows through a uid map.
#[test]
fn pg_2_an_owner_the_namespace_does_not_map_shows_the_overflow_uid() {
    assert_eq!(seen_uid_with(0, None, 65534), 0);
    assert_eq!(
        seen_uid_with(1000, Some("         0          0 4294967295\n"), 65534),
        1000
    );
    let layer = "       997        997          1\n";
    assert_eq!(seen_uid_with(997, Some(layer), 65534), 997);
    assert_eq!(seen_uid_with(0, Some(layer), 65534), 65534);
    assert_eq!(seen_uid_with(1000, Some(layer), 65534), 65534);
    assert_eq!(seen_uid_with(5, Some("0 1000 10\n"), 65534), 65534);
    assert_eq!(seen_uid_with(1003, Some("0 1000 10\n"), 65534), 3);
    // An account whose own uid is the overflow uid cannot tell root's file
    // from its own: nothing shows as root's then.
    assert_eq!(seen_other_with(0, 65534, 65534), None);
    assert_eq!(seen_other_with(0, 997, 65534), Some(65534));
    assert_eq!(seen_other_with(997, 997, 997), Some(997));
}

/// Request PG-2, run (red first: "is not owned by uid 0" on `4126607`): a
/// root-owned anchor read inside bubblewrap's user namespace, as the second
/// uid an account would be, is still root's to the reader, and a file of
/// the reader's own uid (65533, not the overflow uid) in its place is still refused.
#[cfg(target_os = "linux")]
#[test]
fn pg_2_inside_the_layers_user_namespace_roots_anchor_still_reads_as_roots() {
    const ROLE: &str = "DERM_PG2_ANCHOR";
    if let Ok(path) = std::env::var(ROLE) {
        let p = std::path::Path::new(&path);
        let base = p.parent().and_then(|d| d.parent()).unwrap();
        let got = match read_anchor(p, base, 0) {
            Anchor::Text(_) => "text".to_string(),
            Anchor::Absent => "absent".to_string(),
            Anchor::Problem(why) => format!("problem: {why}"),
        };
        println!(
            "PG2 {got} map={:?}",
            std::fs::read_to_string("/proc/self/uid_map")
                .unwrap_or_default()
                .trim()
        );
        return;
    }
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::CommandExt;
    // SAFETY: geteuid takes nothing and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("not run: needs root to make a root-owned anchor and run as a second uid");
        return;
    }
    let bwrap = "/usr/bin/bwrap";
    if !std::fs::metadata(bwrap).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0) {
        eprintln!("not run: no root-owned {bwrap}");
        return;
    }
    let base = std::path::Path::new("/run").join(format!("pg2-{}", std::process::id()));
    let dir = base.join("etc");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("agents.json");
    std::fs::write(&file, b"{}").unwrap();
    let me = std::env::current_exe().unwrap();
    let exe = base.join("t");
    std::fs::copy(&me, &exe).unwrap();
    // Review P2R-1: derm's layer passes `--dev`, with which unprivileged
    // bubblewrap nests a second user namespace (`bubblewrap.c:3285-3297,
    // 3450-3489` at v0.11.1) and `uid_map` reads "<uid> 0 1"; so the run
    // uses the layer's own `--dev` as well as the plain form.
    let dev = std::env::var("DERM_PG2_DEV").is_ok_and(|v| v == "1");
    let run = |p: &std::path::Path| {
        let mut a = vec!["--unshare-user", "--bind", "/", "/"];
        if dev {
            a.extend(["--dev", "/dev"]);
        }
        a.push("--");
        let out = std::process::Command::new(bwrap)
            .args(&a)
            .arg(&exe)
            .args(["--exact", "owner::tests::pg_2_inside_the_layers_user_namespace_roots_anchor_still_reads_as_roots", "--nocapture", "--test-threads=1"])
            .env(ROLE, p)
            .env_remove("DERM_PG2_DEV")
            .uid(65533)
            .gid(65533)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.lines()
            .find_map(|l| l.find("PG2 ").map(|i| l[i + 4..].to_string()))
            .unwrap_or_else(|| format!("no line: {text} {}", String::from_utf8_lossy(&out.stderr)))
    };
    let roots = run(&file);
    let own = base.join("own");
    std::fs::create_dir_all(own.join("etc")).unwrap();
    std::os::unix::fs::chown(&own, Some(65533), Some(65533)).unwrap();
    let theirs = own.join("etc/agents.json");
    std::fs::write(&theirs, b"{}").unwrap();
    std::os::unix::fs::chown(own.join("etc"), Some(65533), Some(65533)).unwrap();
    std::os::unix::fs::chown(&theirs, Some(65533), Some(65533)).unwrap();
    let agents = run(&theirs);
    let _ = std::fs::remove_dir_all(&base);
    eprintln!("root's anchor inside the layer: {roots}; the reader's own: {agents}");
    if roots.starts_with("no line") && roots.contains("uid map") {
        eprintln!("not run: bubblewrap could not make a user namespace here");
        return;
    }
    assert!(roots.starts_with("text"), "{roots}");
    assert!(agents.starts_with("problem"), "{agents}");
}

/// Review P2R-1 (red first: "/ is not owned by uid 0" at `f0492b2`): the
/// same run with the layer's `--dev`, where bubblewrap nests two user
/// namespaces and `uid_map` reads "<uid> 0 1".
#[cfg(target_os = "linux")]
#[test]
fn p2r_1_with_the_layers_dev_roots_anchor_still_reads_as_roots() {
    if std::env::var("DERM_PG2_ANCHOR").is_ok() {
        return;
    }
    // SAFETY: geteuid takes nothing and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("not run: needs root");
        return;
    }
    let me = std::env::current_exe().unwrap();
    let out = std::process::Command::new(me)
        .args([
            "--exact",
            "owner::tests::pg_2_inside_the_layers_user_namespace_roots_anchor_still_reads_as_roots",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("DERM_PG2_DEV", "1")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "{err} {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(!err.contains("not run"), "{err}");
}

/// Review P2R-1: in a user namespace that is not the initial one, only this
/// process's own uid is mapped (bubblewrap maps the caller alone, nested or
/// not), so every other owner shows the overflow uid whatever the map's
/// outside column says; the initial namespace is the identity.
#[test]
fn p2r_1_only_the_readers_own_uid_is_mapped_in_a_namespace() {
    let nested = "     65533          0          1\n";
    let plain = "     65533      65533          1\n";
    let initial = "         0          0 4294967295\n";
    for map in [nested, plain] {
        assert_eq!(seen_uid_in(0, 65533, Some(map), 65534), 65534, "{map}");
        assert_eq!(seen_uid_in(1000, 65533, Some(map), 65534), 65534, "{map}");
        assert_eq!(seen_uid_in(65533, 65533, Some(map), 65534), 65533, "{map}");
    }
    assert_eq!(seen_uid_in(0, 997, Some(initial), 65534), 0);
    assert_eq!(seen_uid_in(1000, 997, Some(initial), 65534), 1000);
    assert_eq!(seen_uid_in(1000, 997, None, 65534), 1000);
}

/// Second review F1 (red first): a ranged map (LXD, Docker's userns-remap,
/// rootless podman) is not derm's layer; the uids derm reads from the
/// registry and the passwd file are already the namespace's own, so they
/// are compared as they are, as before PG-2.
#[test]
fn r2_f1_a_map_that_is_not_derms_layer_is_read_as_the_identity() {
    for map in [
        "         0    1000000 1000000000\n",
        "         0     165536      65536\n",
        "         0       1000          1\n         1     100000      65536\n",
        "         0          1       1000\n      1000          0          1\n      1001       1001      64536\n",
    ] {
        assert_eq!(seen_uid_in(0, 0, Some(map), 65534), 0, "{map}");
        assert_eq!(seen_uid_in(1000, 0, Some(map), 65534), 1000, "{map}");
    }
    // derm's own layer still reads as only the reader's uid mapped.
    assert_eq!(
        seen_uid_in(0, 997, Some("       997          0          1\n"), 65534),
        65534
    );
}

/// G2a line 6, U1 (bridge note section 3, L-3): on macOS no part of the
/// gate's root files' paths, or of the bridge base, is a link, so
/// `read_anchor` can trust them. Red with `/etc/...`: `/etc` is a link to
/// `private/etc` (V on macOS 26.7.3 and 27.0.1).
#[cfg(target_os = "macos")]
#[test]
fn g2a_6_u1_the_root_files_paths_hold_no_link_on_macos() {
    for file in [ANCHOR, ACCOUNTS, BRIDGES] {
        let mut at = std::path::PathBuf::from("/");
        for c in std::path::Path::new(file).components().skip(1) {
            at.push(c);
            match std::fs::symlink_metadata(&at) {
                Ok(m) => assert!(
                    !m.file_type().is_symlink(),
                    "{} is a link ({file})",
                    at.display()
                ),
                Err(_) => break,
            }
        }
    }
}

/// Red first: what a test sets counts on its own thread. It was the whole
/// process's, and a test running beside it saw an agent account.
#[test]
fn owners_set_for_a_test_are_not_seen_by_the_test_beside_it() {
    let real = trusted_owners().unwrap();
    let set = trusted(&[4711], !real.agent);
    set_owners_for_test(Some(set.clone()));
    let here = trusted_owners().unwrap();
    let beside = std::thread::spawn(|| trusted_owners().unwrap())
        .join()
        .unwrap();
    set_owners_for_test(None);
    assert_eq!(here, set);
    assert_eq!(beside, real);
    assert_eq!(trusted_owners().unwrap(), real);
}
