//! The run-as entry's order and every refusal, on a recording [`Host`]
//! (review condition C1). The system calls are `stage.rs`'s (root-macos).

use super::*;

const HOME: &str = "/private/var/lib/derm/agents/max";
const KC: &str = "/private/var/lib/derm/agents/max/Library/Keychains/derm.keychain-db";
const UID: u32 = 47_611;

/// What the entry exec'd: argv and environment.
type Exec = (Vec<String>, Vec<(String, String)>);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fail {
    None,
    Account,
    Session,
    NotNew,
    Drop,
    Leave,
}

struct Fake {
    ids: (u32, u32),
    exe: String,
    acct: Account,
    fail: Fail,
    calls: Vec<String>,
    exec: Option<Exec>,
}

impl Fake {
    fn new() -> Self {
        Fake {
            ids: (0, 0),
            exe: ROOT_DERM.into(),
            acct: Account {
                uid: UID,
                gid: 601,
                home: HOME.into(),
            },
            fail: Fail::None,
            calls: vec![],
            exec: None,
        }
    }
    fn step(&mut self, name: &str, f: Fail) -> Result<(), String> {
        self.calls.push(name.into());
        if self.fail == f {
            Err(format!("{name} failed"))
        } else {
            Ok(())
        }
    }
}

impl Host for Fake {
    fn ids(&mut self) -> (u32, u32) {
        self.calls.push("ids".into());
        self.ids
    }
    fn current_exe(&mut self) -> Result<String, String> {
        self.calls.push("current_exe".into());
        Ok(self.exe.clone())
    }
    fn clear_env(&mut self) {
        self.calls.push("clear_env".into());
    }
    fn account_by_uid(&mut self, uid: u32) -> Result<Account, String> {
        assert_eq!(uid, UID);
        self.step("account", Fail::Account)?;
        Ok(self.acct.clone())
    }
    fn session_create(&mut self) -> Result<bool, String> {
        self.step("session_create", Fail::Session)?;
        Ok(self.fail != Fail::NotNew)
    }
    fn drop_to(&mut self, uid: u32, gid: u32) -> Result<(), String> {
        assert_eq!((uid, gid), (UID, 601));
        self.step("drop_to", Fail::Drop)
    }
    fn leave_folder(&mut self) -> Result<(), String> {
        self.step("leave_folder", Fail::Leave)
    }
    fn exec(&mut self, argv: &[String], env: &[(String, String)]) -> String {
        self.calls.push("exec".into());
        self.exec = Some((argv.to_vec(), env.to_vec()));
        "exec stub".into()
    }
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

fn args(argv: &[&str]) -> Vec<String> {
    let mut a = s(&["--uid", "47611", "--"]);
    a.extend(s(argv));
    a
}

#[test]
fn run_as_refuses_unless_root_and_the_root_copy() {
    // Not root (real or effective), before anything else is asked.
    for ids in [(501, 501), (501, 0), (0, 501)] {
        let mut h = Fake::new();
        h.ids = ids;
        let why = run(&mut h, &args(&["/usr/bin/security", "-i"]));
        assert_eq!(h.calls, ["ids"], "{ids:?}: {why}");
        assert!(why.contains("only root"), "{why}");
    }
    // Root, but not derm's root copy.
    for exe in [
        "/usr/local/lib/derm/bin/derm-macos-account",
        "/Users/p/.cargo/bin/derm",
        "/opt/homebrew/bin/derm",
    ] {
        let mut h = Fake::new();
        h.exe = exe.into();
        let why = run(&mut h, &args(&["/usr/bin/security", "-i"]));
        assert_eq!(h.calls, ["ids", "current_exe"], "{exe}");
        assert!(why.contains("not derm's root copy"), "{why}");
    }
    // The registry's account with uid or group 0, or another home shape.
    for (uid, gid, home) in [(0, 601, HOME), (UID, 0, HOME), (UID, 601, "/Users/max")] {
        let mut h = Fake::new();
        h.acct = Account {
            uid,
            gid,
            home: home.into(),
        };
        let why = run(&mut h, &args(&["/usr/bin/security", "-i"]));
        assert!(h.exec.is_none() && !why.contains("exec stub"), "{why}");
        assert!(
            !h.calls.iter().any(|c| c == "session_create"),
            "{:?}",
            h.calls
        );
    }
    // Arguments: no uid, uid 0, a bad uid, no `--`, nothing after it.
    for bad in [
        s(&["--", "/usr/bin/security", "-i"]),
        s(&["--uid", "0", "--", "/usr/bin/security", "-i"]),
        s(&["--uid", "x", "--", "/usr/bin/security", "-i"]),
        s(&["--uid", "47611", "/usr/bin/security", "-i"]),
        s(&["--uid", "47611", "--"]),
        s(&[
            "--uid",
            "47611",
            "--uid",
            "47611",
            "--",
            "/usr/bin/security",
            "-i",
        ]),
    ] {
        let mut h = Fake::new();
        let why = run(&mut h, &bad);
        assert!(why.contains("refused"), "{bad:?}: {why}");
        assert!(!h.calls.iter().any(|c| c == "account"), "{bad:?}");
    }
}

#[test]
fn run_as_runs_only_the_installers_programs() {
    let ok: Vec<Vec<&str>> = vec![
        vec!["/usr/bin/security", "-i"],
        vec!["/bin/chmod", "0600", KC],
        vec!["/usr/bin/security", "default-keychain", "-d", "user"],
        vec!["/usr/bin/security", "show-keychain-info", KC],
        vec![ROOT_DERM, "agents", "macos-probe"],
        // G2b PA-3 (changed assertion, recorded): Codex's forced
        // preferences, read as the account.
        vec![ROOT_DERM, "agents", "macos-codex-prefs"],
    ];
    let want: Vec<Vec<String>> = ok.iter().map(|v| s(v)).collect();
    assert_eq!(allowed_argvs(HOME), want);
    for argv in &ok {
        let mut h = Fake::new();
        let why = run(&mut h, &args(argv));
        assert!(why.contains("exec stub"), "{argv:?}: {why}");
    }
    for bad in [
        vec!["/bin/sh", "-c", "id"],
        vec!["security", "-i"],
        vec!["/usr/bin/security", "-i", "-v"],
        vec!["/bin/chmod", "0600", "/private/var/lib/derm/agents/other/x"],
        vec!["/bin/chmod", "0777", KC],
        vec![ROOT_DERM, "agents", "macos-install"],
        vec![ROOT_DERM, "agents", "macos-probe", "--x"],
        vec![ROOT_DERM, "run", "claude-code"],
        vec!["/usr/local/lib/derm/bin/derm-macos-account", "--sweep-only"],
        vec!["/usr/local/lib/derm/bin/node", "-e", "1"],
    ] {
        let mut h = Fake::new();
        let why = run(&mut h, &args(&bad));
        assert!(why.contains("not one of the installer's"), "{bad:?}: {why}");
        assert!(h.exec.is_none());
        assert!(!h.calls.iter().any(|c| c == "session_create"), "{bad:?}");
    }
}

#[test]
fn run_as_order_is_session_then_drop_then_exec_with_home_and_path_only() {
    let mut h = Fake::new();
    let why = run(&mut h, &args(&["/usr/bin/security", "-i"]));
    assert!(why.contains("exec stub"), "{why}");
    assert_eq!(
        h.calls,
        [
            "ids",
            "current_exe",
            "clear_env",
            "account",
            "session_create",
            "drop_to",
            "leave_folder",
            "exec"
        ]
    );
    let (argv, env) = h.exec.unwrap();
    assert_eq!(argv, s(&["/usr/bin/security", "-i"]));
    assert_eq!(
        env,
        vec![
            ("HOME".to_string(), HOME.to_string()),
            (
                "PATH".to_string(),
                "/usr/bin:/bin:/usr/sbin:/sbin".to_string()
            ),
        ]
    );
    // Each failing step stops there, with no exec.
    for (fail, last) in [
        (Fail::Account, "account"),
        (Fail::Session, "session_create"),
        (Fail::NotNew, "session_create"),
        (Fail::Drop, "drop_to"),
        (Fail::Leave, "leave_folder"),
    ] {
        let mut h = Fake::new();
        h.fail = fail;
        let why = run(&mut h, &args(&["/usr/bin/security", "-i"]));
        assert_eq!(h.calls.last().map(String::as_str), Some(last), "{fail:?}");
        assert!(h.exec.is_none() && !why.contains("exec stub"), "{fail:?}");
    }
}

#[test]
fn fresh_drop_starts_the_root_copys_run_as_and_nothing_else() {
    let argv = s(&["/usr/bin/security", "-i"]);
    assert_eq!(
        fresh_drop_argv(47_611, &argv),
        s(&[
            ROOT_DERM,
            "agents",
            "macos-run-as",
            "--uid",
            "47611",
            "--",
            "/usr/bin/security",
            "-i"
        ])
    );
}

/// Review condition C5: the sudoers rule's text is byte for byte what
/// lane B2 wrote (`apply.rs`, `sudoers_rule`): one program, `NOPASSWD:`,
/// no `SETENV`; the new modes and the run-as change nothing in it.
#[test]
fn the_sudoers_rule_text_is_unchanged() {
    let (path, text) = crate::agents::macos::install::apply::sudoers_rule("tony").unwrap();
    assert_eq!(path, "/private/etc/sudoers.d/derm-tony");
    assert_eq!(
        text,
        "# derm (contract C5): tony may start derm's root helper for an agent account. \
         Undo: the derm uninstaller.\n\
         tony ALL=(root) NOPASSWD: /usr/local/lib/derm/bin/derm-macos-account\n"
    );
}

// ---- root-macos (p3c's red-test table; p3d review 2, finding 2) ----
//
// Run only by `scripts/auto/ci/root-macos.sh` as root on GitHub's macos-26
// runner, after it installed derm's root copy at `ROOT_DERM`, wrote the
// registry (`/private/etc/derm/agents.json`) and made the throwaway account
// `DERM_CI_ACCOUNT` with its home; never on a person's Mac.

/// The throwaway account the script made, from the registry as root.
#[cfg(target_os = "macos")]
fn ci_account() -> (u32, String) {
    assert_eq!(
        std::env::var("DERM_ROOT_MACOS_TEST").as_deref(),
        Ok("1"),
        "root-macos.sh runs this, as root, on a throwaway runner"
    );
    let name = std::env::var("DERM_CI_ACCOUNT").expect("DERM_CI_ACCOUNT");
    let reg = super::super::helper::load_macos_registry().unwrap();
    let a = reg.accounts.iter().find(|a| a.name == name).unwrap();
    (a.uid, a.home.clone())
}

/// FreshDrop starts the root copy's run-as, which runs one of the
/// installer's commands as the account (derm's own probe, exit 0, its why
/// line and then the line the check parses, nothing else: M1-2) and refuses any other (`/usr/bin/id`), exit 1, naming why.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "root-macos only: root, derm's root copy and a throwaway account"]
fn fresh_drop_runs_the_installers_command_as_the_account_and_refuses_any_other() {
    use crate::agents::macos::install::apply::SessionDrop;
    let (uid, _) = ci_account();
    let probe = [ROOT_DERM, "agents", "macos-probe"].map(String::from);
    let ran = FreshDrop.run_as(uid, &probe, None);
    assert_eq!(ran.code, 0, "{}", ran.out);
    let lines: Vec<&str> = ran.out.trim().lines().collect();
    assert_eq!(lines.len(), 2, "{}", ran.out);
    assert!(lines[0].starts_with("derm-probe-why tcp4="), "{}", ran.out);
    assert!(
        crate::agents::macos::install::probe::parse_probe_line(lines[1]).is_some(),
        "{}",
        ran.out
    );
    let ran = FreshDrop.run_as(uid, &["/usr/bin/id".to_string()], None);
    assert_eq!(ran.code, 1, "{}", ran.out);
    assert!(
        ran.out.contains("not one of the installer's commands"),
        "{}",
        ran.out
    );
}

/// Lane B2's keychain recipe (`apply::make_keychain`, its own
/// `keychain_recipe` on stdin) through FreshDrop: the account's default
/// keychain is the new one, its file the account's at 0600, and
/// `show-keychain-info` exits 36 (locked, no interaction) in a new session.
/// The account's folders come first from the installer's own
/// `make_account_folders`, as `run_install` does (C3, C10), so the folders
/// the keychain session needs are the product's, not the script's list.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "root-macos only: root, derm's root copy and a throwaway account"]
fn keychain_recipe_through_fresh_drop_reads_36() {
    use crate::agents::macos::install::apply;
    let (uid, home) = ci_account();
    let reg = super::super::helper::load_macos_registry().unwrap();
    let name = reg
        .accounts
        .iter()
        .find(|a| a.uid == uid)
        .unwrap()
        .name
        .clone();
    let spec = apply::AccountSpec {
        name: &name,
        uid,
        gid: reg.gid.expect("the registry's group"),
        harnesses: &["codex"],
    };
    assert_eq!(apply::account_folders(&spec).unwrap()[0], home);
    let kc = apply::keychain_path(&home);
    let mut host = apply::SystemHost { session: FreshDrop };
    apply::make_account_folders(&mut host, &spec).unwrap();
    apply::make_keychain(&mut host, uid, &kc).unwrap();
}
