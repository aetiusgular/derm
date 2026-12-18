//! G2b lane L-A's root tests (design `lane_3_g2b_design.md` section 6, the
//! L-A row), ignored in the plain run. Run only by
//! `scripts/auto/ci/root-macos.sh` as root on GitHub's macOS runners, after
//! it installed derm's root copy at `/usr/local/lib/derm/bin/derm`, wrote
//! the registry and made the throwaway account `DERM_CI_ACCOUNT` with its
//! home; never on a person's Mac.

use std::os::unix::process::CommandExt as _;
use std::process::Command;

use super::helper::{Host as _, RealHost};
use super::launch::{helper_profile, ProfileArgs};

/// The throwaway account the script made, from the registry as root:
/// name, uid, gid, home.
fn ci_account() -> (String, u32, u32, String) {
    assert_eq!(
        std::env::var("DERM_ROOT_MACOS_TEST").as_deref(),
        Ok("1"),
        "root-macos.sh runs this, as root, on a throwaway runner"
    );
    let name = std::env::var("DERM_CI_ACCOUNT").expect("DERM_CI_ACCOUNT");
    let reg = super::helper::load_macos_registry().unwrap();
    let a = super::helper::registry_account(&reg, &name).unwrap();
    (name, a.uid, a.gid, a.home)
}

fn sh(argv: &[&str]) -> String {
    let o = Command::new(argv[0]).args(&argv[1..]).output().unwrap();
    format!(
        "exit={:?} {}{}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// Takes the account's forced `com.openai.codex` value away, whatever the
/// test reached.
struct Mcx(String);
impl Drop for Mcx {
    fn drop(&mut self) {
        let user = format!("/Users/{}", self.0);
        let _ = sh(&[
            "/usr/bin/dscl",
            ".",
            "-mcxdelete",
            &user,
            "com.openai.codex",
        ]);
        let _ = sh(&["/usr/bin/mcxrefresh", "-n", &self.0]);
        let _ = std::fs::remove_file(format!(
            "/Library/Managed Preferences/{}/com.openai.codex.plist",
            self.0
        ));
    }
}

/// G2b PA-3 (c), PR-6d's steps (run 49189225682): `dscl . -mcxset` and
/// `mcxrefresh` force a `com.openai.codex` value for the account alone. The
/// helper's reading, in a fresh process as the account through derm's
/// run-as, passes with none and refuses with it, naming the key and never
/// the value.
#[test]
#[ignore = "root-macos only: root, derm's root copy and a throwaway account"]
fn g2b_a_a_forced_codex_preference_refuses_the_chat() {
    use super::managed::codex_prefs_verdict;
    let (name, uid, _, _) = ci_account();
    let _undo = Mcx(name.clone());
    let read = || {
        let (code, out) = RealHost.codex_prefs(uid).unwrap();
        (codex_prefs_verdict(code, &out), out)
    };
    let (v, out) = read();
    assert_eq!(v, Ok(()), "none forced: {out}");
    // `x = 1`, base64: a value only this test would set.
    let value = "eCA9IDEK";
    let user = format!("/Users/{name}");
    let set = sh(&[
        "/usr/bin/dscl",
        ".",
        "-mcxset",
        &user,
        "com.openai.codex",
        "config_toml_base64",
        "always",
        value,
    ]);
    assert!(set.starts_with("exit=Some(0)"), "{set}");
    let refresh = sh(&["/usr/bin/mcxrefresh", "-n", &name]);
    assert!(refresh.starts_with("exit=Some(0)"), "{refresh}");
    let (v, out) = read();
    let why = v.expect_err(&out);
    assert!(why.contains("config_toml_base64"), "{why}");
    assert!(why.contains("com.openai.codex"), "{why}");
    assert!(
        !why.contains(value) && !out.contains(value),
        "{why} / {out}"
    );
}

/// Puts back what was at the harness program's path, and removes the test's
/// folders.
struct Placed {
    at: &'static str,
    kept: Option<std::path::PathBuf>,
    dirs: Vec<String>,
}
impl Drop for Placed {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.at);
        if let Some(k) = &self.kept {
            let _ = std::fs::rename(k, self.at);
        }
        for d in &self.dirs {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

/// G2b PA-16, PR-14b's steps (run 49192060063), under the profile derm's
/// helper builds for a Claude Code chat: a Mach-O at the harness program's
/// path (`DERM_CI_READER`, `scripts/auto/ci/g2b/reader.c`), started by
/// `sandbox-exec` as the account, runs itself with argv0 `rg` (Claude Code
/// 2.1.322's Grep and Glob, `mode:"embedded",command:process.execPath,
/// args:["--no-config"],argv0:"rg"` by strings) and that child reads the
/// store; `/bin/sh` in the same chat, a tool command's shape, cannot run
/// the program at all.
#[test]
#[ignore = "root-macos only: root, a throwaway account and the CI reader"]
fn g2b_a_the_harness_program_may_run_itself_as_rg() {
    use std::os::unix::fs::{chown, PermissionsExt as _};
    const AT: &str = "/usr/local/lib/derm/bin/claude";
    let (_, uid, gid, home) = ci_account();
    let reader = std::env::var("DERM_CI_READER").expect("DERM_CI_READER");
    let chat = "g2b-rg";
    let chat_dir = format!("{home}/chats/{chat}");
    let store = format!("{home}/signin/claude-code");
    let kept = std::path::Path::new(AT)
        .exists()
        .then(|| std::path::PathBuf::from(format!("{AT}.g2b-kept")));
    if let Some(k) = &kept {
        std::fs::rename(AT, k).unwrap();
    }
    let _placed = Placed {
        at: AT,
        kept,
        dirs: vec![chat_dir.clone(), store.clone()],
    };
    for d in [
        format!("{home}/chats"),
        chat_dir.clone(),
        format!("{home}/signin"),
        store.clone(),
    ] {
        let _ = std::fs::create_dir(&d);
        chown(&d, Some(uid), Some(gid)).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let file = format!("{store}/g2b-x");
    std::fs::write(&file, "store").unwrap();
    chown(&file, Some(uid), Some(gid)).unwrap();
    std::fs::copy(&reader, AT).unwrap();
    chown(AT, Some(0), Some(0)).unwrap();
    std::fs::set_permissions(AT, std::fs::Permissions::from_mode(0o755)).unwrap();
    let profile =
        helper_profile(chat, &chat_dir, &home, &store, AT, &ProfileArgs::default()).unwrap();
    let o = Command::new("/usr/bin/sandbox-exec")
        .args(["-p", &profile, AT])
        .env_clear()
        .env("HOME", &chat_dir)
        .env("PATH", "/usr/bin:/bin")
        .env("G2B_STORE", &file)
        .current_dir(&chat_dir)
        .gid(gid)
        .uid(uid)
        .output()
        .unwrap();
    let out = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(out.contains(&format!("S reader uid={uid}")), "{out}");
    assert!(
        out.contains("S inner argv0=rg store=store"),
        "the self-run as rg: {out}"
    );
    assert!(out.contains("S self-rg: exit=0"), "{out}");
    assert_eq!(
        out.matches("S inner").count(),
        1,
        "only the self-run ran: {out}"
    );
    // Refused by the kernel's sandbox, whatever exit `/bin/sh` then takes
    // (green run 49499041134, xcode-27: exit 1, "Operation not
    // permitted"; PR-15's 126 was bash's own direct exec).
    assert!(
        out.contains("S via-sh: exit=") && !out.contains("S via-sh: exit=0"),
        "a tool command's exec: {out}"
    );
    assert!(
        out.contains("Operation not permitted"),
        "a tool command's exec: {out}"
    );
}

/// G2b stage 3, lane P-A: PA-16 strict for Pi (PI-4 (i), decision 26; Pi
/// design 3.2 and 3.3 (a)), under the profile derm's helper builds for a Pi
/// chat. The CI reader sits at Pi's store reader (`launch::HARNESSES`: node)
/// and names that path (`G2B_SELF`); started by `sandbox-exec` as the
/// account, it runs, but neither its own self-run (Pi's node starting a
/// child node, the probe's "L-A's line" route) nor `/bin/sh`'s exec of it
/// (a tool command's shape) runs, and nothing reads Pi's store. On the base
/// (L-A's self-exempt line) the self-run reads the store: red.
#[test]
#[ignore = "root-macos only: root, a throwaway account and the CI reader"]
fn g2b_pa_pis_node_may_not_run_itself_in_a_pi_chat() {
    use std::os::unix::fs::{chown, PermissionsExt as _};
    const PI: &str = "/usr/local/lib/derm/bin/pi";
    // Pi's store reader, whichever path the table names (node today; P-B
    // moves it to Pi's own node copy).
    let (_, at) = super::launch::harness_entry(PI).unwrap();
    let (_, uid, gid, home) = ci_account();
    let reader = std::env::var("DERM_CI_READER").expect("DERM_CI_READER");
    let chat = "g2b-pa";
    let chat_dir = format!("{home}/chats/{chat}");
    let store = format!("{home}/signin/pi");
    let kept = std::path::Path::new(at)
        .exists()
        .then(|| std::path::PathBuf::from(format!("{at}.g2b-pa-kept")));
    if let Some(k) = &kept {
        std::fs::rename(at, k).unwrap();
    }
    let _placed = Placed {
        at,
        kept,
        dirs: vec![chat_dir.clone(), store.clone()],
    };
    for d in [
        format!("{home}/chats"),
        chat_dir.clone(),
        format!("{home}/signin"),
        store.clone(),
    ] {
        let _ = std::fs::create_dir(&d);
        chown(&d, Some(uid), Some(gid)).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let file = format!("{store}/g2b-x");
    std::fs::write(&file, "store").unwrap();
    chown(&file, Some(uid), Some(gid)).unwrap();
    std::fs::copy(&reader, at).unwrap();
    chown(at, Some(0), Some(0)).unwrap();
    std::fs::set_permissions(at, std::fs::Permissions::from_mode(0o755)).unwrap();
    let profile =
        helper_profile(chat, &chat_dir, &home, &store, PI, &ProfileArgs::default()).unwrap();
    let o = Command::new("/usr/bin/sandbox-exec")
        .args(["-p", &profile, at])
        .env_clear()
        .env("HOME", &chat_dir)
        .env("PatH", "/usr/bin:/bin")
        .env("G2B_STORE", &file)
        .env("G2B_SELF", at)
        .current_dir(&chat_dir)
        .gid(gid)
        .uid(uid)
        .output()
        .unwrap();
    let out = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    // sandbox-exec may run it: Pi's node starts.
    assert!(out.contains(&format!("S reader uid={uid}")), "{out}");
    // Not by itself, and not by a tool command: no child ran at all.
    assert!(!out.contains("S inner"), "a child of the reader ran: {out}");
    assert!(!out.contains("store=store"), "the store was read: {out}");
    assert!(
        out.contains("S self-rg: ") && !out.contains("S self-rg: exit=0"),
        "Pi's node's own child: {out}"
    );
    assert!(
        out.contains("S via-sh: exit=") && !out.contains("S via-sh: exit=0"),
        "a tool command's exec: {out}"
    );
    assert!(out.contains("Operation not permitted"), "{out}");
}
