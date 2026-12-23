//! Integration p3a: the root copy's account steps on a stand-in host (lane
//! B2's `Stub`, whose replies are copied from B0's runs and named in its
//! header; `dscl -list`'s shape is I there, as `free_id` says).

use super::super::apply::tests::{dir, file, install_host, NamedByPath, Stub};
use super::super::apply::{
    Host, NoSession, Ran, SessionDrop, Stat, AT_DENY, CRON_DENY, SSHD_DROPIN,
};
use super::super::{Probes, PF_DAEMON_PLIST};
use super::*;

const PERSON_UID: u32 = 501;
const REG: &str = "/private/etc/derm/agents.json";

struct Env {
    euid: u32,
    exe: String,
    sudo_user: Option<String>,
    auid: u32,
}

impl Env {
    fn good() -> Self {
        Env {
            euid: 0,
            exe: root_derm(),
            sudo_user: Some("tony".into()),
            auid: PERSON_UID,
        }
    }
}

impl RootEnv for Env {
    fn euid(&self) -> u32 {
        self.euid
    }
    fn current_exe(&self) -> Result<String, String> {
        Ok(self.exe.clone())
    }
    fn sudo_user(&self) -> Option<String> {
        self.sudo_user.clone()
    }
    fn uid_of(&self, name: &str) -> Option<u32> {
        match name {
            "tony" => Some(PERSON_UID),
            "bob" => Some(502),
            "root" => Some(0),
            _ => None,
        }
    }
    fn audit_uid(&self) -> Result<u32, String> {
        Ok(self.auid)
    }
}

/// The stand-in with derm's root copy in place (C6) and dscl's listings.
fn mac() -> Stub {
    let mut h = install_host();
    // As macOS 26 and 27 come (V by run): an empty at.deny.
    h.files.insert(AT_DENY.into(), String::new());
    h.put(&root_derm(), file(0, 0o755));
    h.reply(
        "/usr/bin/dscl . -list /Users UniqueID",
        0,
        "_www 70\nnobody -2\nroot 0\ntony 501\n",
    );
    h.reply(
        "/usr/bin/dscl . -list /Groups PrimaryGroupID",
        0,
        "admin 80\nstaff 20\nwheel 0\n",
    );
    h
}

/// The real host's account side until a drop exists: lane B2's
/// `NoSession`, which refuses every command (fails closed).
struct NoDrop(Stub);

impl Host for NoDrop {
    fn run(&mut self, argv: &[String], stdin: Option<&str>) -> Ran {
        self.0.run(argv, stdin)
    }
    fn run_as_account(&mut self, uid: u32, argv: &[String], stdin: Option<&str>) -> Ran {
        self.0.calls.push(format!("{uid}: {}", argv.join(" ")));
        NoSession.run_as(uid, argv, stdin)
    }
    fn lstat(&self, path: &str) -> Option<Stat> {
        self.0.lstat(path)
    }
    fn lstat_checked(&self, path: &str) -> Result<Option<Stat>, String> {
        self.0.lstat_checked(path)
    }
    fn read(&self, path: &str) -> Option<String> {
        self.0.read(path)
    }
    fn write(&mut self, path: &str, text: &str, mode: u32) -> Result<(), String> {
        self.0.write(path, text, mode)
    }
    fn lock(&mut self, path: &str) -> Result<Box<dyn std::any::Any>, String> {
        self.0.lock(path)
    }
    fn list_dir(&self, path: &str) -> Result<Option<Vec<String>>, String> {
        self.0.list_dir(path)
    }
}

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

fn install_max(env: &Env, h: &mut dyn Host) -> Said {
    install(
        env,
        h,
        &args(&["--account", "max", "--subscription", "Claude Max"]),
    )
}

#[test]
fn p3a_install_writes_the_registry_then_runs_the_installer_with_free_ids() {
    let mut h = mac();
    let said = install_max(&Env::good(), &mut h);
    assert_eq!(said.code, 0, "{said:?}");
    let reg = read_registry(&h).unwrap().expect("written");
    assert_eq!(reg.gid, Some(601));
    assert_eq!(reg.accounts.len(), 1);
    let a = &reg.accounts[0];
    assert_eq!(
        (
            a.name.as_str(),
            a.uid,
            a.subscription.as_str(),
            a.home.as_str()
        ),
        (
            "derm-max",
            601,
            "Claude Max",
            "/private/var/lib/derm/agents/max"
        )
    );
    let pos = |needle: &str| h.calls.iter().position(|c| c.contains(needle)).unwrap();
    assert!(pos("dscl . -list /Users UniqueID") < pos("sysadminctl -addUser derm-max"));
    assert!(h
        .calls
        .last()
        .unwrap()
        .ends_with("/private/etc/sudoers.d/derm-tony"));
    // No ACL unless asked (C2 (4) is optional).
    assert!(h.lstat(super::super::apply::HOME_ACL_RECORD).is_none());
}

#[test]
fn p3a_the_root_steps_refuse_unless_root_from_the_root_copy_for_the_audit_person() {
    let cases: Vec<(Env, &str)> = vec![
        (
            Env {
                euid: 501,
                ..Env::good()
            },
            "run as root",
        ),
        (
            Env {
                exe: "/Users/tony/.cargo/bin/derm".into(),
                ..Env::good()
            },
            "not derm's root copy",
        ),
        (
            Env {
                sudo_user: None,
                ..Env::good()
            },
            "SUDO_USER is not set",
        ),
        (
            Env {
                sudo_user: Some("root".into()),
                ..Env::good()
            },
            "not a person's plain login name",
        ),
        (
            Env {
                sudo_user: Some("bob".into()),
                ..Env::good()
            },
            "is not the audit session's user",
        ),
        (
            Env {
                auid: u32::MAX,
                ..Env::good()
            },
            "root or unset",
        ),
        (
            Env {
                sudo_user: Some("ghost".into()),
                ..Env::good()
            },
            "is not a user on this Mac",
        ),
    ];
    for (env, says) in cases {
        for which in ["install", "uninstall"] {
            let mut h = mac();
            let said = if which == "install" {
                install_max(&env, &mut h)
            } else {
                uninstall(&env, &mut h, &args(&["--account", "max"]))
            };
            assert_eq!(said.code, 1, "{which}: {said:?}");
            assert!(said.err.join("\n").contains(says), "{which}: {said:?}");
            assert!(h.calls.is_empty(), "{which} ran {:?}", h.calls);
            assert_eq!(h.files, mac().files, "{which} wrote");
        }
    }
    // A root copy that someone else can change is not one.
    let mut h = mac();
    h.put(&root_derm(), file(501, 0o755));
    let said = install_max(&Env::good(), &mut h);
    assert_eq!(said.code, 1);
    assert!(h.calls.is_empty());
}

#[test]
fn p3a_a_fail_closed_install_leaves_the_account_in_the_registry_and_the_undo_removes_it() {
    let env = Env::good();
    let mut h = NoDrop(mac());
    let said = install_max(&env, &mut h);
    assert_eq!(said.code, 1, "{said:?}");
    let err = said.err.join("\n");
    assert!(err.contains("no SessionCreate drop yet"), "{err}");
    assert!(
        err.contains("sudo /usr/local/lib/derm/agent-user/uninstall.sh --account max"),
        "{err}"
    );
    // It stopped at the keychain: no sudoers rule, the account made.
    assert!(h.lstat("/private/etc/sudoers.d/derm-tony").is_none());
    assert!(h.0.users.contains_key("derm-max"));
    let reg = read_registry(&h).unwrap().expect("the undo's record");
    assert_eq!(reg.accounts[0].name, "derm-max");
    // A second install refuses and names the undo.
    let again = install_max(&env, &mut h);
    assert_eq!(again.code, 1);
    assert!(again.err.join("\n").contains("in the registry already"));
    // The undo the contract allows (C2 (3)) removes what was made.
    let undo = uninstall(&env, &mut h, &args(&["--account", "max"]));
    assert_eq!(undo.code, 0, "{undo:?}");
    assert!(!h.0.users.contains_key("derm-max"));
    assert!(!h.0.groups.contains("derm-agents"));
    for p in [
        "/private/var/lib/derm/agents/max",
        REG,
        PF_DAEMON_PLIST,
        "/private/etc/derm",
        "/usr/local/lib/derm",
    ] {
        assert!(h.lstat(p).is_none(), "{p} left");
    }
}

#[test]
fn p3a_uninstall_of_one_of_two_rewrites_the_registry_without_it() {
    let env = Env::good();
    let mut h = mac();
    assert_eq!(install_max(&env, &mut h).code, 0);
    // The second account: the group is there now, its gid reused.
    h.reply(
        "/usr/bin/dscl . -list /Users UniqueID",
        0,
        "root 0\ntony 501\nderm-max 601\n",
    );
    // The stand-in's keychain answers, for the second account (as
    // `install_host` gives them for the first).
    let kc = "/private/var/lib/derm/agents/pro/Library/Keychains/derm.keychain-db";
    h.put(kc, file(602, 0o644));
    h.reply(
        "/usr/bin/security default-keychain -d user",
        0,
        &format!("    \"{kc}\"\n"),
    );
    h.reply(
        &format!("/usr/bin/security show-keychain-info {kc}"),
        36,
        "",
    );
    let said = install(
        &env,
        &mut h,
        &args(&["--account", "pro", "--subscription", "Pro"]),
    );
    assert_eq!(said.code, 0, "{said:?}");
    let reg = read_registry(&h).unwrap().unwrap();
    assert_eq!(
        reg.accounts.iter().map(|a| a.uid).collect::<Vec<_>>(),
        vec![601, 602]
    );
    assert!(!h
        .calls
        .iter()
        .any(|c| c.contains("dseditgroup -o create -i 602")));
    let undo = uninstall(&env, &mut h, &args(&["--account", "max"]));
    assert_eq!(undo.code, 0, "{undo:?}");
    let reg = read_registry(&h).unwrap().unwrap();
    assert_eq!(reg.accounts.len(), 1);
    assert_eq!(reg.accounts[0].name, "derm-pro");
    assert_eq!(reg.gid, Some(601));
    // Nothing shared went (the stand-in does not model `mv`, so the
    // sudoers rule is read from the calls).
    assert!(!h
        .calls
        .iter()
        .any(|c| c.contains("rm -f /private/etc/sudoers.d/derm-tony")));
    assert!(h.lstat("/usr/local/lib/derm").is_some());
    assert!(h.lstat(PF_DAEMON_PLIST).is_some());
}

#[test]
fn p3a_a_registry_that_is_not_roots_alone_changes_nothing() {
    let env = Env::good();
    let mut h = mac();
    h.files.insert(REG.into(), "{}".into());
    h.put(REG, file(501, 0o644));
    let said = install_max(&env, &mut h);
    assert_eq!(said.code, 1);
    assert!(said.err.join("\n").contains("not a file of root's"));
    assert!(!h.calls.iter().any(|c| c.contains("sysadminctl")));
    let said = uninstall(&env, &mut h, &args(&["--account", "max"]));
    assert_eq!(said.code, 1);
    assert!(!h.calls.iter().any(|c| c.contains("sysadminctl")));
    // Not C1's shape: refused too.
    h.put(REG, file(0, 0o644));
    let said = install_max(&env, &mut h);
    assert_eq!(said.code, 1, "{said:?}");
    assert!(!h.calls.iter().any(|c| c.contains("sysadminctl")));
}

#[test]
fn p3a_an_account_not_in_the_registry_is_never_removed() {
    let env = Env::good();
    let mut h = mac();
    assert_eq!(install_max(&env, &mut h).code, 0);
    let before = h.calls.len();
    let said = uninstall(&env, &mut h, &args(&["--account", "other"]));
    assert_eq!(said.code, 1);
    assert!(said.err.join("\n").contains("not in the registry"));
    assert_eq!(h.calls.len(), before);
}

#[test]
fn p3a_the_flags_are_checked_before_anything() {
    let env = Env::good();
    for a in [
        vec!["--account", "max"],
        vec!["--account", "Max!", "--subscription", "x"],
        vec!["--account", "max", "--subscription", "x", "--yes"],
        vec![
            "--account",
            "max",
            "--account",
            "pro",
            "--subscription",
            "x",
        ],
    ] {
        let mut h = mac();
        let said = install(&env, &mut h, &args(&a));
        assert_eq!(said.code, 2, "{a:?}: {said:?}");
        assert!(h.calls.is_empty());
    }
    // A label C1 refuses is never written.
    let mut h = mac();
    let said = install(
        &env,
        &mut h,
        &args(&["--account", "max", "--subscription", "bad\u{7}label"]),
    );
    assert_eq!(said.code, 1, "{said:?}");
    assert!(h.lstat(REG).is_none());
    assert!(!h.calls.iter().any(|c| c.contains("sysadminctl")));
}

#[test]
fn p3a_check_runs_each_account_through_the_drop_and_fails_closed_without_one() {
    let env = Env::good();
    let mut h = mac();
    assert_eq!(install_max(&env, &mut h).code, 0);
    let open = || Probes {
        tcp4: true,
        tcp6: true,
        udp_other: true,
        dns_udp: true,
        dns_tcp: true,
    };
    // The stand-in drop: the account's probes print a blocked line.
    h.reply(
        "/usr/local/lib/derm/bin/derm agents macos-probe",
        0,
        "derm-probes tcp4=0 tcp6=0 udp=0 dns-udp=0 dns-tcp=0\n",
    );
    let said = check(&env, &mut h, &[], &open);
    assert_eq!(said.code, 0, "{said:?}");
    assert!(said.out[0].starts_with("derm-max: blocked"), "{said:?}");
    assert!(h
        .calls
        .iter()
        .any(|c| c == "601: /usr/local/lib/derm/bin/derm agents macos-probe"));
    // The real host until a drop exists: refused, never "blocked".
    let mut h = NoDrop(h);
    let said = check(&env, &mut h, &[], &open);
    assert_eq!(said.code, 1, "{said:?}");
    assert!(said.out[0].contains("REFUSED"), "{said:?}");
    // Not root, not the root copy: refused, naming the line to run.
    let said = check(
        &Env {
            euid: 501,
            ..Env::good()
        },
        &mut h,
        &[],
        &open,
    );
    assert_eq!(said.code, 1);
    assert!(said
        .err
        .join("\n")
        .contains("sudo /usr/local/lib/derm/bin/derm agents check"));
}

#[test]
fn p3a_the_registry_text_is_c1s_and_read_back_by_the_one_parser() {
    let a = Account {
        name: "derm-max".into(),
        uid: 601,
        subscription: "Claude \"Max\"".into(),
        home: "/private/var/lib/derm/agents/max".into(),
    };
    let t = registry_text(std::slice::from_ref(&a), 601).unwrap();
    let r = parse_os(&t, Os::MacOs).unwrap();
    assert_eq!(r.accounts, vec![a.clone()]);
    assert!(registry_text(&[a], 0).is_err());
}

/// Fix 1a (review 1 L1): the root step takes only a label lane B3's `add`
/// takes (`registry::label_ok`): not empty, no space at either end, no
/// control or format character (U+202E reverses the text after it).
#[test]
fn fix1a_a_label_add_would_refuse_is_refused_before_anything() {
    for label in ["", " a", "a ", "\u{202E}xam", "a\u{200B}b"] {
        let mut h = mac();
        let said = install(
            &Env::good(),
            &mut h,
            &args(&["--account", "max", "--subscription", label]),
        );
        assert_eq!(said.code, 1, "{label:?}: {said:?}");
        assert!(
            said.err.join("\n").contains("subscription label"),
            "{said:?}"
        );
        assert!(h.calls.is_empty(), "{label:?} ran {:?}", h.calls);
        assert!(h.lstat(REG).is_none());
    }
}

/// Fix 1a (review 2 low 6): with the registry there and the group gone (an
/// install that stopped after C1 and the anchor), the registry's gid is
/// re-read against `dscl . -list /Groups PrimaryGroupID`; when another
/// group holds it now, nothing changes (a new group would share it, and the
/// anchor's `group = <gid>` would cut that group's network).
#[test]
fn fix1a_a_registry_gid_another_group_took_meanwhile_is_refused() {
    let env = Env::good();
    let mut h = mac();
    let max = Account {
        name: "derm-max".into(),
        uid: 601,
        subscription: "Max".into(),
        home: "/private/var/lib/derm/agents/max".into(),
    };
    let text = registry_text(&[max], 601).unwrap();
    h.files.insert(REG.into(), text.clone());
    h.put(REG, file(0, 0o644));
    // The person the stopped install recorded (fix 1a, review 1 M2).
    h.files.insert(PERSON_RECORD.into(), "tony\n".into());
    h.put(PERSON_RECORD, file(0, 0o600));
    assert!(!h.groups.contains("derm-agents"));
    h.reply(
        "/usr/bin/dscl . -list /Groups PrimaryGroupID",
        0,
        "admin 80\nstaff 20\nwheel 0\nsomeone 601\n",
    );
    let said = install(
        &env,
        &mut h,
        &args(&["--account", "pro", "--subscription", "Pro"]),
    );
    assert_eq!(said.code, 1, "{said:?}");
    assert!(said.err.join("\n").contains("gid 601"), "{said:?}");
    assert!(
        !h.calls
            .iter()
            .any(|c| c.contains("dseditgroup") || c.contains("sysadminctl") || c.contains("pfctl")),
        "{:?}",
        h.calls
    );
    assert_eq!(h.files[REG], text);
    // The gid still free: the install goes on and makes the group with it.
    h.reply(
        "/usr/bin/dscl . -list /Groups PrimaryGroupID",
        0,
        "admin 80\nstaff 20\nwheel 0\n",
    );
    h.reply(
        "/usr/bin/dscl . -list /Users UniqueID",
        0,
        "root 0\ntony 501\n",
    );
    let kc = "/private/var/lib/derm/agents/pro/Library/Keychains/derm.keychain-db";
    h.put(kc, file(602, 0o644));
    h.reply(
        "/usr/bin/security default-keychain -d user",
        0,
        &format!("    \"{kc}\"\n"),
    );
    h.reply(
        &format!("/usr/bin/security show-keychain-info {kc}"),
        36,
        "",
    );
    let said = install(
        &env,
        &mut h,
        &args(&["--account", "pro", "--subscription", "Pro"]),
    );
    assert_eq!(said.code, 0, "{said:?}");
    assert!(h
        .calls
        .iter()
        .any(|c| c.contains("dseditgroup -o create -i 601 derm-agents")));
}

/// Fix 1a (review 1 L2): the registry's read, change and write (and every
/// step between) run under one lock, so two installs at once cannot pick
/// the same free uid and drop each other's entry.
#[test]
fn fix1a_the_registry_is_read_and_written_under_the_lock() {
    let env = Env::good();
    let mut h = mac();
    assert_eq!(install_max(&env, &mut h).code, 0);
    let reg: Vec<bool> = h
        .writes
        .iter()
        .filter(|(p, _)| p == REG)
        .map(|(_, l)| *l)
        .collect();
    assert_eq!(reg, vec![true], "{:?}", h.writes);
    assert!(h.writes.iter().all(|(_, l)| *l), "{:?}", h.writes);
    assert_eq!(h.held.get(), 0, "released at the end");
    // Uninstall of one of two rewrites the registry under it too.
    h.reply(
        "/usr/bin/dscl . -list /Users UniqueID",
        0,
        "root 0\ntony 501\nderm-max 601\n",
    );
    let kc = "/private/var/lib/derm/agents/pro/Library/Keychains/derm.keychain-db";
    h.put(kc, file(602, 0o644));
    h.reply(
        "/usr/bin/security default-keychain -d user",
        0,
        &format!("    \"{kc}\"\n"),
    );
    h.reply(
        &format!("/usr/bin/security show-keychain-info {kc}"),
        36,
        "",
    );
    let pro = install(
        &env,
        &mut h,
        &args(&["--account", "pro", "--subscription", "Pro"]),
    );
    assert_eq!(pro.code, 0, "{pro:?}");
    h.writes.clear();
    assert_eq!(
        uninstall(&env, &mut h, &args(&["--account", "max"])).code,
        0
    );
    assert!(h.writes.iter().any(|(p, _)| p == REG), "{:?}", h.writes);
    assert!(h.writes.iter().all(|(_, l)| *l), "{:?}", h.writes);
    assert_eq!(h.held.get(), 0);
}

fn bob() -> Env {
    Env {
        sudo_user: Some("bob".into()),
        auid: 502,
        ..Env::good()
    }
}

/// Fix 1a (review 1 M2, RCHK6-5): C2 (5) and (6) hold only while one
/// person's `sudoers.d` rule names the helper. The first install records
/// its person (root's, beside C1); an install by anyone else refuses
/// before anything changes.
#[test]
fn fix1a_a_second_persons_install_is_refused() {
    let mut h = mac();
    assert_eq!(install_max(&Env::good(), &mut h).code, 0);
    let before = (h.calls.len(), h.files.clone());
    let said = install(
        &bob(),
        &mut h,
        &args(&["--account", "pro", "--subscription", "Pro"]),
    );
    assert_eq!(said.code, 1, "{said:?}");
    assert!(said.err.join("\n").contains("\"tony\""), "{said:?}");
    assert!(
        !h.calls[before.0..]
            .iter()
            .any(|c| c.contains("sysadminctl") || c.contains("visudo") || c.contains("pfctl")),
        "{:?}",
        &h.calls[before.0..]
    );
    assert_eq!(h.files, before.1);
}

/// Fix 1a (review 1 M2): a `derm-*` rule in `sudoers.d` that is not the
/// installing person's refuses the install, naming it.
#[test]
fn fix1a_a_stray_derm_rule_refuses_the_install() {
    let mut h = mac();
    h.put("/private/etc/sudoers.d/derm-bob", file(0, 0o440));
    let said = install_max(&Env::good(), &mut h);
    assert_eq!(said.code, 1, "{said:?}");
    assert!(
        said.err
            .join("\n")
            .contains("/private/etc/sudoers.d/derm-bob"),
        "{said:?}"
    );
    assert!(h.lstat(REG).is_none());
    assert!(!h.calls.iter().any(|c| c.contains("sysadminctl")));
}

/// Fix 1a (review 1 M2, scenario B): the undo of the last account removes
/// the recorded person's rule, whoever runs it, and never leaves it naming
/// a helper a later install would bring back.
#[test]
fn fix1a_the_undo_removes_the_recorded_persons_rule_whoever_runs_it() {
    let mut h = mac();
    assert_eq!(install_max(&Env::good(), &mut h).code, 0);
    // The stand-in does not model `mv`: the rule as the install leaves it.
    h.put("/private/etc/sudoers.d/derm-tony", file(0, 0o440));
    let said = uninstall(&bob(), &mut h, &args(&["--account", "max"]));
    assert_eq!(said.code, 0, "{said:?}");
    assert!(h.lstat("/private/etc/sudoers.d/derm-tony").is_none());
    assert!(
        !h.calls.iter().any(|c| c.contains("derm-bob")),
        "{:?}",
        h.calls
    );
}

/// Fix 1a (review 1 M2): the record is written before C1, root's 0600, and
/// a registry with no record (an install from before it) or a record that
/// is not root's refuses the install.
#[test]
fn fix1a_the_person_is_recorded_before_the_registry_and_an_untrusted_record_refuses() {
    let mut h = mac();
    assert_eq!(install_max(&Env::good(), &mut h).code, 0);
    let at = |p: &str| h.writes.iter().position(|(w, _)| w == p).unwrap();
    assert!(at(PERSON_RECORD) < at(REG));
    assert_eq!(h.files[PERSON_RECORD], "tony\n");
    assert_eq!(h.lstat(PERSON_RECORD).unwrap().mode, 0o600);
    assert_eq!(read_person(&h), Ok(Some("tony".into())));
    let mut no_record = mac();
    no_record.files.insert(REG.into(), h.files[REG].clone());
    no_record.put(REG, file(0, 0o644));
    let said = install_max(&Env::good(), &mut no_record);
    assert_eq!(said.code, 1, "{said:?}");
    assert!(said.err.join("\n").contains(PERSON_RECORD), "{said:?}");
    h.put(PERSON_RECORD, file(501, 0o600));
    let said = install(
        &Env::good(),
        &mut h,
        &args(&["--account", "pro", "--subscription", "Pro"]),
    );
    assert_eq!(said.code, 1, "{said:?}");
    assert!(
        said.err.join("\n").contains("not a file of root's"),
        "{said:?}"
    );
}

/// Re-review N4: when C1's write fails after the person record was just
/// written, the install takes the record out again, so no lone record
/// refuses the next person's install with no undo to clear it.
#[test]
fn n4_a_failed_registry_write_takes_out_the_person_record_it_just_wrote() {
    struct NoReg(Stub);
    impl Host for NoReg {
        fn run(&mut self, argv: &[String], stdin: Option<&str>) -> Ran {
            self.0.run(argv, stdin)
        }
        fn run_as_account(&mut self, uid: u32, argv: &[String], stdin: Option<&str>) -> Ran {
            self.0.run_as_account(uid, argv, stdin)
        }
        fn lstat(&self, path: &str) -> Option<Stat> {
            self.0.lstat(path)
        }
        fn lstat_checked(&self, path: &str) -> Result<Option<Stat>, String> {
            self.0.lstat_checked(path)
        }
        fn read(&self, path: &str) -> Option<String> {
            self.0.read(path)
        }
        fn write(&mut self, path: &str, text: &str, mode: u32) -> Result<(), String> {
            if path == REG {
                return Err("disk full".into());
            }
            self.0.write(path, text, mode)
        }
        fn lock(&mut self, path: &str) -> Result<Box<dyn std::any::Any>, String> {
            self.0.lock(path)
        }
        fn list_dir(&self, path: &str) -> Result<Option<Vec<String>>, String> {
            self.0.list_dir(path)
        }
    }
    let mut h = NoReg(mac());
    let said = install_max(&Env::good(), &mut h);
    assert_eq!(said.code, 1, "{said:?}");
    assert!(said.err.join("\n").contains("disk full"), "{said:?}");
    assert!(h.0.lstat(PERSON_RECORD).is_none(), "{:?}", h.0.calls);
    assert_eq!(read_person(&h.0), Ok(None));
    // A record that was there before the install stays.
    let mut h = NoReg(mac());
    h.0.files.insert(PERSON_RECORD.into(), "tony\n".into());
    h.0.put(PERSON_RECORD, file(0, 0o600));
    h.0.files.insert(
        REG.into(),
        "{\"version\":1,\"group\":\"derm-agents\",\"gid\":601,\"accounts\":[]}\n".into(),
    );
    h.0.put(REG, file(0, 0o644));
    let said = install_max(&Env::good(), &mut h);
    assert_eq!(said.code, 1, "{said:?}");
    assert_eq!(read_person(&h.0), Ok(Some("tony".into())));
}

/// M1-1, the Mac's run of 6 Dec: `sysadminctl -addUser` exits 0 and makes
/// no record. The install stops there, and the one undo command clears all
/// it made.
#[test]
fn m11_an_install_that_made_no_account_is_undone_by_the_one_undo() {
    let mut h = mac();
    h.reply(
        "/usr/sbin/sysadminctl -addUser derm-max -fullName derm agent max -UID 601 -GID 601 \
         -shell /usr/bin/false -home /private/var/lib/derm/agents/max -password -",
        0,
        "New account password error.  (5402)\n",
    );
    let said = install_max(&Env::good(), &mut h);
    assert_eq!(said.code, 1, "{said:?}");
    assert!(said.err.join("\n").contains("no record"), "{said:?}");
    assert!(h.lstat(REG).is_some());
    let said = uninstall(&Env::good(), &mut h, &args(&["--account", "max"]));
    assert_eq!(said.code, 0, "{said:?}");
    assert!(h.lstat(REG).is_none());
    assert!(!h.calls.iter().any(|c| c.contains("-deleteUser")));
}

/// M1-1's review, R1: pf down after the daemon's start is never "is set up".
#[test]
fn m12_an_install_with_pf_down_names_the_undo_and_not_set_up() {
    let mut h = mac();
    h.reply("/sbin/pfctl -s info", 0, "Status: Disabled\n");
    let said = install_max(&Env::good(), &mut h);
    assert_eq!(said.code, 1, "{said:?}");
    let err = said.err.join("\n");
    assert!(
        err.contains("pf is not up") && err.contains("uninstall.sh --account max"),
        "{err}"
    );
    assert!(!said.out.iter().any(|l| l.contains("is set up")));
    assert!(!h.calls.iter().any(|c| c.contains("sysadminctl")));
}

/// M1-1: `sysadminctl -addUser` of a name that is there exits 0 too ("User
/// named '...' already exists.", V by run, CI run 47678414012). A user of
/// that name refuses the install before anything changes, so derm never
/// disables it and the undo is not left facing an account not derm's.
#[test]
fn m11_a_user_of_that_name_refuses_the_install_with_nothing_changed() {
    // N3: whatever the case, as dscl may not tell them apart.
    for there in ["derm-max", "Derm-Max"] {
        refuses_a_taken_name(there);
    }
}

fn refuses_a_taken_name(there: &str) {
    let mut h = mac();
    h.reply(
        "/usr/bin/dscl . -list /Users UniqueID",
        0,
        &format!("root 0\ntony 501\n{there}             777\n"),
    );
    let files = h.files.clone();
    let said = install_max(&Env::good(), &mut h);
    assert_eq!(said.code, 1, "{said:?}");
    assert!(
        said.err.join("\n").contains("derm-max") && said.err.join("\n").contains("nothing changed"),
        "{said:?}"
    );
    assert_eq!(h.files, files);
    assert!(!h
        .calls
        .iter()
        .any(|c| c.contains("sysadminctl") || c.contains("pwpolicy") || c.contains("pfctl")));
}

/// An upgrade: `install.sh` again on an account that is set up. It refuses
/// as before and changes nothing, but names no undo, and its own exit code
/// lets `install.sh` say so too. An account whose install stopped, or one
/// that changed since, still gets the undo.
#[test]
fn m12_an_install_again_of_a_whole_account_names_no_undo() {
    let mut h = mac();
    assert_eq!(install_max(&Env::good(), &mut h).code, 0);
    let before = (h.files.clone(), h.users.clone());
    let said = install_max(&Env::good(), &mut h);
    assert_eq!(said.code, ALREADY_SET_UP, "{said:?}");
    let err = said.err.join("\n");
    assert!(
        err.contains("in the registry already") && err.contains("no undo is needed"),
        "{err}"
    );
    assert!(!err.contains("uninstall.sh"), "{err}");
    assert_eq!((h.files.clone(), h.users.clone()), before);

    let kc = "/private/var/lib/derm/agents/max/Library/Keychains/derm.keychain-db";
    let breaks: [&dyn Fn(&mut Stub); 5] = [
        &|h| {
            h.users.clear();
        },
        &|h| {
            h.stat.remove(kc);
        },
        &|h| {
            h.files.remove("/private/etc/sudoers.d/derm-tony");
            h.stat.remove("/private/etc/sudoers.d/derm-tony");
        },
        &|h| {
            h.files
                .insert("/usr/lib/cron/at.deny".into(), String::new());
        },
        &|h| {
            h.reply(
                "/usr/bin/pwpolicy -u derm-max -authentication-allowed",
                0,
                "Policy allows user <derm-max> to authenticate\n",
            );
        },
    ];
    for (i, b) in breaks.iter().enumerate() {
        let mut h = mac();
        assert_eq!(install_max(&Env::good(), &mut h).code, 0);
        b(&mut h);
        let said = install_max(&Env::good(), &mut h);
        assert_eq!(said.code, 1, "case {i}: {said:?}");
        assert!(said.err.join("\n").contains("undo it first"), "case {i}");
    }
}

/// G2a item 5 (review L3): an install again reads the deny lines as the
/// programs do. A line with `\r\n`, or `at.deny`'s last line with no
/// newline, does not count as derm's line, so the account is not whole.
#[test]
fn e5b_an_install_again_reads_the_deny_lines_as_the_programs_do() {
    for (file, text) in [
        ("/usr/lib/cron/cron.deny", "Guest\nderm-max\r\n"),
        ("/usr/lib/cron/at.deny", "derm-max"),
    ] {
        let mut h = mac();
        assert_eq!(install_max(&Env::good(), &mut h).code, 0);
        h.files.insert(file.into(), text.into());
        let said = install_max(&Env::good(), &mut h);
        assert_eq!(said.code, 1, "{file} {text:?}: {said:?}");
    }
}

/// G2a item 5 (E5 (b)): a crontab left for the account's name, or an `at`
/// job left for its uid, refuses the install before any change: cron finds
/// the user by the file's name, so it would run for the new account.
#[test]
fn e5b_an_install_refuses_a_crontab_or_job_left_for_the_name_or_uid() {
    let mut h = mac();
    h.put("/usr/lib/cron/tabs/derm-max", file(0, 0o600));
    let said = install_max(&Env::good(), &mut h);
    assert_eq!(said.code, 1, "{said:?}");
    let err = said.err.join("\n");
    assert!(
        err.contains("/usr/lib/cron/tabs/derm-max") && err.contains("nothing changed"),
        "{err}"
    );
    assert!(read_registry(&h).unwrap().is_none(), "no registry");
    assert!(!h.calls.iter().any(|c| c.contains("sysadminctl")));

    let mut h = mac();
    h.put(
        "/usr/lib/cron/jobs",
        super::super::apply::tests::dir(1, 0o755),
    );
    h.put("/usr/lib/cron/jobs/a0000101c9101b", file(601, 0o700));
    let said = install_max(&Env::good(), &mut h);
    assert_eq!(said.code, 1, "{said:?}");
    assert!(
        said.err
            .join("\n")
            .contains("/usr/lib/cron/jobs/a0000101c9101b"),
        "{said:?}"
    );
}

/// G2a item 5, review M1: an install that cannot read `tabs/<name>`, the
/// `jobs/` folder or one job refuses before any change, naming the path and
/// the error. Only "not found" means nothing is left for the name or uid.
#[test]
fn e5b_m1_an_install_refuses_when_it_cannot_read_the_crontab_or_jobs() {
    const EPERM: &str = "Operation not permitted (os error 1)";
    let jobs = "/usr/lib/cron/jobs";
    for path in [
        "/usr/lib/cron/tabs/derm-max",
        jobs,
        "/usr/lib/cron/jobs/a0000101c9101b",
    ] {
        let mut h = mac();
        h.put(jobs, super::super::apply::tests::dir(1, 0o755));
        // Another uid's job: readable, it holds nothing back.
        h.put("/usr/lib/cron/jobs/a0000101c9101b", file(602, 0o700));
        h.denied.insert(path.into(), EPERM.into());
        let said = install_max(&Env::good(), &mut h);
        assert_eq!(said.code, 1, "{path}: {said:?}");
        let err = said.err.join("\n");
        assert!(
            err.contains(path)
                && err.contains("Operation not permitted")
                && err.contains("nothing changed"),
            "{path}: {err}"
        );
        assert!(read_registry(&h).unwrap().is_none(), "{path}: no registry");
        assert!(
            !h.calls.iter().any(|c| c.contains("sysadminctl")),
            "{path}: no account made"
        );
    }
}

/// G2a item 5, review round 2 R2-N1: `other_rules` lists `sudoers.d`
/// through `Host::list_dir`, which since review round 1's M1 refuses on an
/// error that is not "not found". An install that cannot read `sudoers.d`
/// refuses before any change, naming the folder and the error, rather than
/// reading it as holding no other person's rule.
#[test]
fn e5b_r2_n1_an_install_refuses_when_it_cannot_read_sudoers_d() {
    let mut h = mac();
    h.denied.insert(
        SUDOERS_D.into(),
        "Operation not permitted (os error 1)".into(),
    );
    let said = install_max(&Env::good(), &mut h);
    assert_eq!(said.code, 1, "{said:?}");
    let err = said.err.join("\n");
    assert!(
        err.contains(SUDOERS_D)
            && err.contains("Operation not permitted")
            && err.contains("nothing changed"),
        "{err}"
    );
    assert!(read_registry(&h).unwrap().is_none(), "no registry");
    assert!(
        !h.calls.iter().any(|c| c.contains("sysadminctl")),
        "no account made"
    );
    assert!(h.writes.is_empty(), "nothing written: {:?}", h.writes);
}

// ---- G2a line 2 (M1-5): an undo that stopped can be run again. Red first.

/// [`mac`] with derm-max set up and the SSH file `install.sh` writes.
fn mac_with_max() -> Stub {
    let mut h = mac();
    for d in ["/private/etc/ssh", "/private/etc/ssh/sshd_config.d"] {
        h.put(d, dir(0, 0o755));
    }
    h.put(SSHD_DROPIN, file(0, 0o644));
    assert_eq!(install_max(&Env::good(), &mut h).code, 0);
    h
}

fn undo(h: &mut dyn Host, slug: &str) -> Said {
    uninstall(&Env::good(), h, &args(&["--account", slug]))
}

/// The last account: what could not change is named, with the exact command
/// that runs the undo again; the registry and derm's root copy are there for
/// it; and it finishes.
#[test]
fn g2a_2_a_stopped_undo_names_its_command_and_the_next_one_finishes() {
    for locked in [CRON_DENY, AT_DENY, SSHD_DROPIN] {
        let mut h = mac_with_max();
        h.refused
            .insert(locked.into(), "Operation not permitted".into());
        let said = undo(&mut h, "max");
        assert_eq!(said.code, 1, "{locked}: {said:?}");
        let err = said.err.join("\n");
        assert!(
            err.contains(locked) && err.contains(&undo_line("max")),
            "{locked}: {err}"
        );
        assert!(
            !said.out.iter().any(|l| l.contains("is removed")),
            "{said:?}"
        );
        assert!(read_registry(&h).unwrap().is_some(), "{locked}: {said:?}");
        assert!(h.lstat(&root_derm()).is_some(), "{locked}: {said:?}");
        h.refused.clear();
        let said = undo(&mut h, "max");
        assert_eq!(said.code, 0, "{locked}: {said:?}");
        for p in [REG, &root_derm(), SSHD_DROPIN, "/private/var/lib/derm"] {
            assert!(h.lstat(p).is_none(), "{locked}: {p} left");
        }
        assert_eq!((&*h.files[CRON_DENY], &*h.files[AT_DENY]), ("", ""));
    }
}

/// The whole undo on a Mac that names a program by its path
/// ([`NamedByPath`]): it finishes in one run.
#[test]
fn g2a_2_the_undo_finishes_on_a_mac_that_names_programs_by_path() {
    let mut h = NamedByPath(mac_with_max());
    let said = undo(&mut h, "max");
    assert_eq!(said.code, 0, "{said:?}");
    assert!(h.lstat(SSHD_DROPIN).is_none());
    assert_eq!((&*h.0.files[CRON_DENY], &*h.0.files[AT_DENY]), ("", ""));
}

/// One of two accounts: the same words, the account stays in the registry
/// until the run that finishes, and the other one keeps its line.
#[test]
fn g2a_2_a_stopped_undo_of_one_of_two_finishes_on_the_next_run() {
    let mut h = mac_with_max();
    h.reply(
        "/usr/bin/dscl . -list /Users UniqueID",
        0,
        "root 0\ntony 501\nderm-max 601\n",
    );
    let kc = "/private/var/lib/derm/agents/pro/Library/Keychains/derm.keychain-db";
    h.put(kc, file(602, 0o644));
    h.reply(
        "/usr/bin/security default-keychain -d user",
        0,
        &format!("    \"{kc}\"\n"),
    );
    h.reply(
        &format!("/usr/bin/security show-keychain-info {kc}"),
        36,
        "",
    );
    let pro = args(&["--account", "pro", "--subscription", "Pro"]);
    assert_eq!(install(&Env::good(), &mut h, &pro).code, 0);
    h.refused
        .insert(AT_DENY.into(), "Operation not permitted".into());
    let said = undo(&mut h, "max");
    assert_eq!(said.code, 1, "{said:?}");
    let err = said.err.join("\n");
    assert!(
        err.contains(AT_DENY) && err.contains(&undo_line("max")),
        "{err}"
    );
    assert_eq!(read_registry(&h).unwrap().unwrap().accounts.len(), 2);
    h.refused.clear();
    let said = undo(&mut h, "max");
    assert_eq!(said.code, 0, "{said:?}");
    let left = read_registry(&h).unwrap().unwrap().accounts;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].name, "derm-pro");
    for deny in [CRON_DENY, AT_DENY] {
        assert_eq!(h.files[deny], "derm-pro\n", "{deny}");
    }
    assert!(h.lstat(SSHD_DROPIN).is_some(), "derm-pro's wall");
}

/// `chmod -a` of an entry that is not there fails (file_cmds-479
/// `chmod/chmod_acl.c:610, 645`), so an undo that took the recorded entry
/// off the person's home and stopped later must not ask for it again, or no
/// run after it would ever finish.
#[test]
fn g2a_2_a_second_run_does_not_ask_again_for_the_home_acl_entry() {
    use super::super::apply::{home_acl_entry, HOME_ACL_RECORD};
    let mut h = mac_with_max();
    h.files.insert(
        HOME_ACL_RECORD.into(),
        format!("/Users/tony\n{}\n", home_acl_entry()),
    );
    h.put(HOME_ACL_RECORD, file(0, 0o644));
    h.refused
        .insert(AT_DENY.into(), "Operation not permitted".into());
    assert_eq!(undo(&mut h, "max").code, 1);
    let off = format!("/bin/chmod -a {} /Users/tony", home_acl_entry());
    assert!(h.acts.contains(&off), "{:?}", h.acts);
    h.refused.clear();
    h.reply(&off, 1, "chmod: No ACL present '/Users/tony'\n");
    let said = undo(&mut h, "max");
    assert_eq!(said.code, 0, "{said:?}");
}
