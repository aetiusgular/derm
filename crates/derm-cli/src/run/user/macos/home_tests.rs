//! G2a line 5: the project home made ready as a chat's `HOME`, with every
//! link a chat could plant (research note section 10, tests 7 and 8, as
//! unit tests on the host's own folders; the macOS run is CI's).

use super::*;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

const PLIST_BYTES: &str = "bplist00 DbName ";

struct Top {
    top: PathBuf,
    home: String,
    project: String,
    /// G2b L-F (design 2.2): the project's Claude Code config folder,
    /// `<project>/.claude` beside the project home, where `.claude.json` is
    /// merged since G2b decision 46.
    cfg: String,
    keychain: String,
}

impl Drop for Top {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.top);
    }
}

fn uid() -> u32 {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

/// An account home with one project home, both 0700, as the helper finds
/// them after its root steps.
fn top() -> Top {
    let top = std::env::temp_dir().join(format!("derm-g2a-home-{}", uuid::Uuid::new_v4().simple()));
    let home = top.join("agents/max");
    let project = home.join("projects/0123456789abcdef/home");
    std::fs::create_dir_all(&project).unwrap();
    for d in [
        home.clone(),
        home.join("projects"),
        home.join("projects/0123456789abcdef"),
        project.clone(),
    ] {
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let s = |p: &Path| p.to_str().unwrap().to_string();
    Top {
        keychain: format!("{}/Library/Keychains/derm.keychain-db", s(&home)),
        cfg: s(&home.join("projects/0123456789abcdef/.claude")),
        home: s(&home),
        project: s(&project),
        top,
    }
}

/// A `security` stand-in: writes the file `security -s` writes, naming the
/// keychain in full, under the `HOME` it is given; records that `HOME`.
fn writes(seen: &mut Vec<String>) -> impl FnMut(&str, &str) -> Result<(), String> + '_ {
    move |fresh: &str, keychain: &str| {
        seen.push(fresh.to_string());
        std::fs::write(
            format!("{fresh}/Library/Preferences/{PLIST}"),
            format!("{PLIST_BYTES}{keychain}"),
        )
        .map_err(|e| e.to_string())
    }
}

fn prepare(t: &Top, claude: bool, seen: &mut Vec<String>) -> Result<Vec<String>, String> {
    prepare_home_at(
        &t.home,
        &t.project,
        uid(),
        &t.keychain,
        claude,
        &mut writes(seen),
    )
}

fn fresh_left(t: &Top) -> Vec<String> {
    std::fs::read_dir(&t.home)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(FRESH))
        .collect()
}

fn sum(p: &str) -> (u64, Vec<u8>) {
    let b = std::fs::read(p).unwrap();
    (b.len() as u64, b)
}

#[test]
fn a_fresh_project_home_gets_its_library_the_pinned_plist_and_claude_json() {
    let t = top();
    let mut seen = vec![];
    let notes = prepare(&t, true, &mut seen).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    for d in ["Library", "Library/Preferences", "Library/Keychains"] {
        let m = std::fs::symlink_metadata(format!("{}/{d}", t.project)).unwrap();
        assert!(m.is_dir(), "{d}");
        assert_eq!((m.uid(), m.mode() & 0o7777), (uid(), 0o700), "{d}");
    }
    let plist =
        std::fs::read_to_string(format!("{}/Library/Preferences/{PLIST}", t.project)).unwrap();
    assert_eq!(plist, format!("{PLIST_BYTES}{}", t.keychain));
    // G2b decision 46 and design 2.2 (changed path, recorded; was the
    // project home): `.claude.json` is in the config folder, which is the
    // account's at 0700, and HOME holds none.
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{}/.claude.json", t.cfg)).unwrap())
            .unwrap();
    assert_eq!(v["hasCompletedOnboarding"], true);
    let m = std::fs::symlink_metadata(&t.cfg).unwrap();
    assert!(m.is_dir() && (m.uid(), m.mode() & 0o7777) == (uid(), 0o700));
    assert!(!Path::new(&format!("{}/.claude.json", t.project)).exists());
    // P1: `security`'s HOME was a fresh folder directly under the account
    // home, outside chats/ and projects/, and it is gone.
    assert_eq!(seen.len(), 1, "{seen:?}");
    let (parent, name) = seen[0].rsplit_once('/').unwrap();
    assert_eq!(parent, t.home);
    assert!(
        name.starts_with(FRESH) && name.len() > FRESH.len() + 8,
        "{name}"
    );
    assert!(fresh_left(&t).is_empty(), "{:?}", fresh_left(&t));
    // Codex gets no `.claude.json`, and no config folder.
    let t = top();
    prepare(&t, false, &mut vec![]).unwrap();
    assert!(!Path::new(&format!("{}/.claude.json", t.project)).exists());
    assert!(!Path::new(&t.cfg).exists());
}

#[test]
fn a_second_start_keeps_the_view_and_the_merge() {
    let t = top();
    prepare(&t, true, &mut vec![]).unwrap();
    // G2b decision 46 (changed path, recorded): the config folder's file.
    std::fs::write(
        format!("{}/.claude.json", t.cfg),
        r#"{"hasCompletedOnboarding":true,"theme":"dark"}"#,
    )
    .unwrap();
    // A plist the chat could not write, but say it is stale: it is replaced.
    std::fs::write(format!("{}/Library/Preferences/{PLIST}", t.project), "old").unwrap();
    prepare(&t, true, &mut vec![]).unwrap();
    let plist =
        std::fs::read_to_string(format!("{}/Library/Preferences/{PLIST}", t.project)).unwrap();
    assert_eq!(plist, format!("{PLIST_BYTES}{}", t.keychain));
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{}/.claude.json", t.cfg)).unwrap())
            .unwrap();
    assert_eq!(v["theme"], "dark");
}

/// Test 7's first two plants: `Library` and `Library/Preferences` as links
/// stop the start, naming the link, and nothing is written at the target.
#[test]
fn a_planted_library_or_preferences_link_refuses_and_writes_nothing_there() {
    for (plant, target_rel, says) in [
        ("Library", "Library", "/Library is a link"),
        ("Library/Preferences", "", "/Library/Preferences is a link"),
    ] {
        let t = top();
        let target = if target_rel.is_empty() {
            t.home.clone()
        } else {
            let p = format!("{}/{target_rel}", t.home);
            std::fs::create_dir_all(format!("{p}/Preferences")).unwrap();
            p
        };
        if plant == "Library/Preferences" {
            std::fs::create_dir(format!("{}/Library", t.project)).unwrap();
        }
        std::os::unix::fs::symlink(&target, format!("{}/{plant}", t.project)).unwrap();
        let why = prepare(&t, true, &mut vec![]).unwrap_err();
        assert!(why.contains(says), "{plant}: {why}");
        assert!(why.starts_with("derm-macos-account: refused: "), "{why}");
        for p in [
            format!("{target}/Preferences/{PLIST}"),
            format!("{target}/{PLIST}"),
            format!("{target}/Keychains"),
            format!("{target}/Preferences/Keychains"),
        ] {
            assert!(!Path::new(&p).exists(), "{plant}: {p} was written");
        }
        assert!(fresh_left(&t).is_empty());
    }
}

/// A link at the plist's own name is replaced as a name; its target keeps
/// its bytes.
#[test]
fn a_planted_plist_link_is_replaced_and_its_target_untouched() {
    let t = top();
    std::fs::create_dir_all(format!("{}/Library/Preferences", t.project)).unwrap();
    let target = format!("{}/.zshrc", t.home);
    std::fs::write(&target, "export A=1\n").unwrap();
    let before = sum(&target);
    let at = format!("{}/Library/Preferences/{PLIST}", t.project);
    std::os::unix::fs::symlink(&target, &at).unwrap();
    prepare(&t, false, &mut vec![]).unwrap();
    assert_eq!(sum(&target), before);
    assert!(std::fs::symlink_metadata(&at)
        .unwrap()
        .file_type()
        .is_file());
}

/// Test 7's last two plants and test 8 (R3-2a, R3-2b, F4R-11), Linux's
/// refusals on the macOS path. G2b decision 46 and design 2.2 (changed
/// paths, recorded; were in the project home): each is in Claude Code's
/// config folder, `<project>/.claude`, now.
#[test]
fn claude_json_links_lock_and_legacy_config_as_on_linux() {
    let made = |t: &Top| {
        std::fs::create_dir(&t.cfg).unwrap();
        std::fs::set_permissions(&t.cfg, std::fs::Permissions::from_mode(0o700)).unwrap();
    };
    // `.claude.json` a link: replaced by the seed, the target untouched.
    let t = top();
    made(&t);
    let target = format!("{}/.zshrc", t.home);
    std::fs::write(&target, "export A=1\n").unwrap();
    let before = sum(&target);
    let at = format!("{}/.claude.json", t.cfg);
    std::os::unix::fs::symlink(&target, &at).unwrap();
    let notes = prepare(&t, true, &mut vec![]).unwrap();
    assert_eq!(sum(&target), before);
    assert!(std::fs::symlink_metadata(&at)
        .unwrap()
        .file_type()
        .is_file());
    assert!(
        notes
            .iter()
            .any(|n| n.contains("a link there was replaced")),
        "{notes:?}"
    );

    // The config folder a link: the start stops, naming it; nothing is
    // written there.
    let t = top();
    std::os::unix::fs::symlink(&t.home, &t.cfg).unwrap();
    let why = prepare(&t, true, &mut vec![]).unwrap_err();
    assert!(why.contains(&t.cfg) && why.contains("link"), "{why}");
    assert!(!Path::new(&format!("{}/.config.json", t.home)).exists());
    assert!(!Path::new(&format!("{}/.claude.json", t.home)).exists());

    // Not a JSON object: R3-2b's words.
    let t = top();
    made(&t);
    std::fs::write(format!("{}/.claude.json", t.cfg), "[1]").unwrap();
    let why = prepare(&t, true, &mut vec![]).unwrap_err();
    assert!(
        why.contains("Claude Code would run its onboarding and exit"),
        "{why}"
    );

    // A held lock: F4R-11's words.
    let t = top();
    made(&t);
    std::fs::create_dir(format!("{}/.claude.json.lock", t.cfg)).unwrap();
    let why = prepare(&t, true, &mut vec![]).unwrap_err();
    assert!(
        why.contains("derm merges its keys only under Claude Code's own lock"),
        "{why}"
    );

    // R3-2a: the config folder's `.config.json` moved aside.
    let t = top();
    made(&t);
    std::fs::write(format!("{}/.config.json", t.cfg), "{}").unwrap();
    let notes = prepare(&t, true, &mut vec![]).unwrap();
    assert!(!Path::new(&format!("{}/.config.json", t.cfg)).exists());
    assert!(
        notes
            .iter()
            .any(|n| n.contains("moved aside") && n.contains(&t.cfg)),
        "{notes:?}"
    );

    // G2b decision 40 (b): HOME's own `.claude.json` and `.claude/` are no
    // longer read: one a chat left there before stops nothing.
    let t = top();
    std::fs::write(format!("{}/.claude.json", t.project), "[1]").unwrap();
    std::os::unix::fs::symlink(&t.home, format!("{}/.claude", t.project)).unwrap();
    prepare(&t, true, &mut vec![]).unwrap();
}

/// A `security` that fails, or writes a file that does not name the
/// keychain in full, refuses; its fresh `HOME` is removed either way.
#[test]
fn security_failing_or_naming_no_full_path_refuses_and_leaves_no_fresh_folder() {
    let t = top();
    let mut fail = |_: &str, _: &str| Err::<(), String>("security exited 1".into());
    let why =
        prepare_home_at(&t.home, &t.project, uid(), &t.keychain, false, &mut fail).unwrap_err();
    assert!(why.contains("security exited 1"), "{why}");
    assert!(fresh_left(&t).is_empty());
    let mut tilde = |fresh: &str, _: &str| {
        std::fs::write(
            format!("{fresh}/Library/Preferences/{PLIST}"),
            "bplist00 ~/Library/Keychains/derm.keychain-db",
        )
        .map_err(|e| e.to_string())
    };
    let why =
        prepare_home_at(&t.home, &t.project, uid(), &t.keychain, false, &mut tilde).unwrap_err();
    assert!(why.contains("does not name"), "{why}");
    assert!(fresh_left(&t).is_empty());
    // And the project's plist was not written from it.
    assert!(!Path::new(&format!("{}/Library/Preferences/{PLIST}", t.project)).exists());
}

/// The project home is reached part by part: a link in its place, or a
/// path outside the account home, refuses.
#[test]
fn the_project_home_itself_is_opened_with_no_link_followed() {
    let t = top();
    let real = format!("{}/elsewhere", t.home);
    std::fs::create_dir(&real).unwrap();
    std::fs::remove_dir(&t.project).unwrap();
    std::os::unix::fs::symlink(&real, &t.project).unwrap();
    let why = prepare(&t, true, &mut vec![]).unwrap_err();
    assert!(why.contains("is a link"), "{why}");
    assert!(!Path::new(&format!("{real}/Library")).exists());
    let t = top();
    let why = prepare_home_at(
        &t.home,
        "/private/tmp/x",
        uid(),
        &t.keychain,
        true,
        &mut writes(&mut vec![]),
    )
    .unwrap_err();
    assert!(why.contains("not inside"), "{why}");
}

/// A `Library` the account's but not 0700 is set to 0700 by its
/// descriptor.
#[test]
fn a_library_of_another_mode_is_set_to_0700() {
    let t = top();
    let lib = format!("{}/Library", t.project);
    std::fs::create_dir(&lib).unwrap();
    std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o755)).unwrap();
    prepare(&t, false, &mut vec![]).unwrap();
    assert_eq!(std::fs::metadata(&lib).unwrap().mode() & 0o7777, 0o700);
}

/// Found on the red CI run (49214204428): macOS 26.7's `security` stores the
/// account's keychain as `.../derm.keychain`, without the `-db` the file on
/// disk has (`plutil -p` of the installer's file). A file naming it so, in
/// full, is the account's keychain and is taken.
#[test]
fn a_plist_naming_the_keychain_without_its_db_suffix_is_taken() {
    let t = top();
    let mut legacy = |fresh: &str, keychain: &str| {
        std::fs::write(
            format!("{fresh}/Library/Preferences/{PLIST}"),
            format!("{PLIST_BYTES}{}", keychain.strip_suffix("-db").unwrap()),
        )
        .map_err(|e| e.to_string())
    };
    prepare_home_at(&t.home, &t.project, uid(), &t.keychain, false, &mut legacy).unwrap();
    let plist =
        std::fs::read_to_string(format!("{}/Library/Preferences/{PLIST}", t.project)).unwrap();
    assert!(
        plist.ends_with("/Library/Keychains/derm.keychain"),
        "{plist}"
    );
}
