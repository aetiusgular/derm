//! Lane B2 part 2's tests: the runners on a stand-in host.
//!
//! What the stand-in copies (rules 9.12): `launchctl bootout` of something
//! not loaded prints "No such process" (V by run, `acctB0_runs2.md:232`,
//! B0 step 19's cleanup; its exit code was not recorded, so the stand-in's
//! 3 is I and the runner reads any non-zero exit the same way);
//! `sysadminctl -deleteUser` prints the lines of `acctB0_runs2.md:268`
//! (V by run); `security show-keychain-info` on the locked keychain exits
//! 36 and `default-keychain -d user` prints the path in double quotes
//! (V by run, `acctB0_runs.md:99-102`, R4c, and line 19); `test ! -e`
//! exits 0 when nothing is there and 1 otherwise (POSIX). Folders and
//! files are a map, not a disk.

use super::super::{
    UninstallSpec, PF_ANCHOR, PF_ANCHOR_FILE, PF_DAEMON_LABEL, PF_DAEMON_PLIST, PF_TOKEN_FILE,
};
use super::*;
use std::collections::BTreeMap;

#[derive(Default)]
struct Stub {
    stat: BTreeMap<String, Stat>,
    files: BTreeMap<String, String>,
    /// Every command, as `root: argv` or `<uid>: argv`, with `stdin` noted.
    calls: Vec<String>,
    stdins: Vec<String>,
    /// argv joined by spaces → (code, out), for commands other than
    /// `rm` and `test`, whose answers follow the map.
    replies: BTreeMap<String, (i32, String)>,
}

fn dir(uid: u32, mode: u32) -> Stat {
    Stat {
        uid,
        mode,
        dir: true,
        link: false,
    }
}
fn file(uid: u32, mode: u32) -> Stat {
    Stat {
        uid,
        mode,
        dir: false,
        link: false,
    }
}
fn link() -> Stat {
    Stat {
        uid: 0,
        mode: 0o755,
        dir: false,
        link: true,
    }
}

impl Stub {
    /// `/` and the root folders on the way to every path the tests use,
    /// root's 0755, as on the Mac (`/private/var/lib` root:wheel 0755,
    /// B0-2).
    fn mac() -> Self {
        let mut s = Stub::default();
        for d in [
            "/",
            "/private",
            "/private/var",
            "/private/var/lib",
            "/private/var/lib/derm",
            "/private/var/lib/derm/agents",
            "/private/var/db",
            "/private/var/db/derm",
            "/private/etc",
            "/private/etc/derm",
            "/private/etc/sudoers.d",
            "/usr",
            "/usr/local",
            "/usr/local/lib",
            "/usr/local/lib/derm",
            "/usr/local/lib/derm/bin",
            "/Library",
            "/Library/LaunchDaemons",
        ] {
            s.stat.insert(d.into(), dir(0, 0o755));
        }
        s
    }
    fn put(&mut self, p: &str, st: Stat) {
        self.stat.insert(p.into(), st);
    }
    fn reply(&mut self, argv: &str, code: i32, out: &str) {
        self.replies.insert(argv.into(), (code, out.into()));
    }
    fn answer(&mut self, argv: &[String]) -> Ran {
        let joined = argv.join(" ");
        if argv[0] == "/bin/test" {
            let there = self.stat.contains_key(&argv[3]);
            return Ran {
                code: i32::from(there),
                out: String::new(),
            };
        }
        if argv[0] == "/bin/rm" {
            let p = argv[2].clone();
            let under = format!("{p}/");
            self.stat.retain(|k, _| *k != p && !k.starts_with(&under));
            return Ran::default();
        }
        if argv[0] == "/bin/mkdir" {
            self.stat.insert(argv[3].clone(), dir(0, 0o700));
            return Ran::default();
        }
        if argv[0] == "/usr/sbin/chown" {
            let uid: u32 = argv[2].split(':').next().unwrap().parse().unwrap();
            if let Some(s) = self.stat.get_mut(&argv[3]) {
                s.uid = uid;
            }
            return Ran::default();
        }
        if argv[0] == "/bin/chmod" && argv[1] == "-h" {
            if let Some(s) = self.stat.get_mut(&argv[3]) {
                s.mode = u32::from_str_radix(&argv[2], 8).unwrap();
            }
            return Ran::default();
        }
        let (code, out) = self
            .replies
            .get(&joined)
            .cloned()
            .unwrap_or((0, String::new()));
        Ran { code, out }
    }
}

impl Host for Stub {
    fn run(&mut self, argv: &[String], stdin: Option<&str>) -> Ran {
        self.calls.push(format!("root: {}", argv.join(" ")));
        if let Some(i) = stdin {
            self.stdins.push(i.into());
        }
        self.answer(argv)
    }
    fn run_as_account(&mut self, uid: u32, argv: &[String], stdin: Option<&str>) -> Ran {
        self.calls.push(format!("{uid}: {}", argv.join(" ")));
        if let Some(i) = stdin {
            self.stdins.push(i.into());
        }
        if argv[0] == "/bin/chmod" {
            if let Some(s) = self.stat.get_mut(&argv[2]) {
                s.mode = u32::from_str_radix(&argv[1], 8).unwrap();
            }
            return Ran::default();
        }
        self.answer(argv)
    }
    fn lstat(&self, path: &str) -> Option<Stat> {
        self.stat.get(path).copied()
    }
    fn read(&self, path: &str) -> Option<String> {
        self.files.get(path).cloned()
    }
    fn write(&mut self, path: &str, text: &str, _mode: u32) -> Result<(), String> {
        self.files.insert(path.into(), text.into());
        Ok(())
    }
}

const HOME: &str = "/private/var/lib/derm/agents/max";
const ROOTS: [&str; 4] = [
    "/usr/local/lib/derm",
    "/private/etc/derm",
    "/private/var/lib/derm",
    "/private/var/db/derm",
];

fn spec<'a>(accounts: &'a [(&'a str, u32, &'a str)]) -> UninstallSpec<'a> {
    UninstallSpec {
        accounts,
        group: "derm-agents",
        person_home: "/Users/tony",
        home_acl: Some("group:derm-agents deny list,search,readattr,readextattr,readsecurity"),
        sudoers_file: "/private/etc/sudoers.d/derm-tony",
        pf_anchor: PF_ANCHOR,
        launch_daemon: PF_DAEMON_LABEL,
        launch_daemon_plist: PF_DAEMON_PLIST,
        pf_token: Some("8313395401379684833"),
        pf_token_file: PF_TOKEN_FILE,
        root_dirs: &ROOTS,
    }
}

/// A full install, as the uninstaller finds it.
fn installed() -> Stub {
    let mut s = Stub::mac();
    s.put(HOME, dir(601, 0o700));
    s.put(&format!("{HOME}/signin"), dir(601, 0o700));
    s.put(PF_DAEMON_PLIST, file(0, 0o644));
    s.put(PF_TOKEN_FILE, file(0, 0o600));
    s.put("/private/etc/sudoers.d/derm-tony", file(0, 0o440));
    s.files
        .insert(CRON_DENY.into(), "# the person's\nbob\nderm-max\n".into());
    s.files.insert(AT_DENY.into(), "derm-max\n".into());
    s
}

#[test]
fn a_full_uninstall_removes_everything_and_takes_the_deny_lines_out() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = installed();
    let done = run_uninstall(&mut h, &spec(&accts));
    assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
    for p in [
        HOME,
        PF_DAEMON_PLIST,
        PF_TOKEN_FILE,
        "/private/etc/sudoers.d/derm-tony",
    ]
    .into_iter()
    .chain(ROOTS)
    {
        assert!(h.lstat(p).is_none(), "{p} left");
    }
    assert_eq!(h.files[CRON_DENY], "# the person's\nbob\n");
    assert_eq!(h.files[AT_DENY], "");
    assert!(h
        .calls
        .contains(&"root: /usr/sbin/sysadminctl -deleteUser derm-max -secure".to_string()));
}

#[test]
fn a_bootout_of_nothing_loaded_reads_as_already_gone() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = installed();
    h.reply(
        "/bin/launchctl bootout user/601",
        3,
        "Boot-out failed: 3: No such process\n",
    );
    h.reply(
        &format!("/bin/launchctl bootout system/{PF_DAEMON_LABEL}"),
        3,
        "Boot-out failed: 3: No such process\n",
    );
    let done = run_uninstall(&mut h, &spec(&accts));
    assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
    assert!(done
        .notes
        .iter()
        .any(|n| n.starts_with("user/601: not loaded, already gone")));
    assert!(done
        .notes
        .iter()
        .any(|n| n.contains(&format!("system/{PF_DAEMON_LABEL}: not loaded"))));
}

#[test]
fn any_other_failed_step_fails_the_uninstall_and_the_rest_still_runs() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = installed();
    h.reply(
        "/usr/sbin/sysadminctl -deleteUser derm-max -secure",
        1,
        "user not found\n",
    );
    let done = run_uninstall(&mut h, &spec(&accts));
    assert_eq!(done.failures.len(), 1, "{done:?}");
    assert!(done.failures[0].contains("sysadminctl -deleteUser derm-max"));
    // The steps after it ran.
    assert!(h.lstat(PF_TOKEN_FILE).is_none());
    assert_eq!(h.files[AT_DENY], "");
}

#[test]
fn a_home_that_is_a_link_is_never_removed() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = installed();
    h.put(HOME, link());
    let done = run_uninstall(&mut h, &spec(&accts));
    assert!(
        done.failures.iter().any(|f| f.contains("is a link")),
        "{done:?}"
    );
    assert!(!h
        .calls
        .iter()
        .any(|c| c == &format!("root: /bin/rm -rf {HOME}")));
    // And the check after it names it.
    assert!(done
        .failures
        .iter()
        .any(|f| f == &format!("{HOME} is still there")));
}

#[test]
fn a_removal_under_a_folder_that_is_a_link_or_not_roots_is_refused() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = installed();
    h.put("/private/var/lib/derm/agents", link());
    let done = run_uninstall(&mut h, &spec(&accts));
    assert!(done
        .failures
        .iter()
        .any(|f| f.contains(&format!("{HOME}: not removed")) && f.contains("is a link")));
    assert!(!h
        .calls
        .iter()
        .any(|c| c == &format!("root: /bin/rm -rf {HOME}")));

    let mut h = installed();
    h.put("/private/var/lib/derm/agents", dir(601, 0o755));
    let done = run_uninstall(&mut h, &spec(&accts));
    assert!(done
        .failures
        .iter()
        .any(|f| f.contains(&format!("{HOME}: not removed"))));

    let mut h = installed();
    h.put("/private/var/lib/derm/agents", dir(0, 0o777));
    let done = run_uninstall(&mut h, &spec(&accts));
    assert!(done
        .failures
        .iter()
        .any(|f| f.contains(&format!("{HOME}: not removed"))));
}

#[test]
fn a_file_where_a_folder_was_named_or_the_reverse_is_not_removed() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = installed();
    h.put(HOME, file(601, 0o600));
    h.put(PF_TOKEN_FILE, dir(0, 0o700));
    let done = run_uninstall(&mut h, &spec(&accts));
    assert!(done
        .failures
        .iter()
        .any(|f| f == &format!("{HOME} is not a folder: not removed")));
    assert!(done
        .failures
        .iter()
        .any(|f| f == &format!("{PF_TOKEN_FILE} is a folder: not removed")));
}

#[test]
fn a_second_run_after_a_full_uninstall_changes_nothing_and_passes() {
    let accts = [("derm-max", 601, HOME)];
    let mut h = installed();
    run_uninstall(&mut h, &spec(&accts));
    h.reply("/bin/launchctl bootout user/601", 3, "No such process");
    let before = h.calls.len();
    let done = run_uninstall(&mut h, &spec(&accts));
    assert_eq!(done.failures, Vec::<String>::new(), "{done:?}");
    assert!(!h.calls[before..].iter().any(|c| c.contains("/bin/rm ")));
    assert!(done
        .notes
        .iter()
        .any(|n| n == &format!("{HOME}: already gone")));
}

#[test]
fn a_spec_the_uninstaller_refuses_removes_nothing() {
    let accts = [("max", 601, HOME)];
    let mut h = installed();
    let done = run_uninstall(&mut h, &spec(&accts));
    assert!(done.failures[0].starts_with("nothing removed"));
    assert!(h.calls.is_empty());
    assert_eq!(h.files[AT_DENY], "derm-max\n");
}

#[test]
fn the_deny_lines_are_written_once_keeping_the_persons_lines() {
    let mut h = Stub::mac();
    h.files.insert(CRON_DENY.into(), "bob".into());
    write_deny_lines(&mut h, &["derm-max", "derm-pro"]).unwrap();
    write_deny_lines(&mut h, &["derm-max"]).unwrap();
    assert_eq!(h.files[CRON_DENY], "bob\nderm-max\nderm-pro\n");
    // `at.deny` not there: made with only the accounts.
    assert_eq!(h.files[AT_DENY], "derm-max\nderm-pro\n");
    // A deny file that is a link is refused.
    let mut h = Stub::mac();
    h.put(AT_DENY, link());
    assert!(write_deny_lines(&mut h, &["derm-max"]).is_err());
    assert!(write_deny_lines(&mut Stub::mac(), &["bob"]).is_err());
}

const KC: &str = "/private/var/lib/derm/agents/max/Library/Keychains/derm.keychain-db";

fn keychain_host() -> Stub {
    let mut h = Stub::mac();
    // What `create-keychain` leaves (B0 R4c: the file 0644, the account's).
    h.put(KC, file(601, 0o644));
    h.reply(
        "/usr/bin/security default-keychain -d user",
        0,
        &format!("    \"{KC}\"\n"),
    );
    h.reply(
        &format!("/usr/bin/security show-keychain-info {KC}"),
        36,
        "security: SecKeychainCopySettings ...: User interaction is not allowed.\n",
    );
    h
}

#[test]
fn the_keychain_is_made_as_the_account_with_the_password_on_stdin_only() {
    let mut h = keychain_host();
    make_keychain(&mut h, 601, KC).unwrap();
    // Every command as the account, none as root.
    assert!(
        h.calls.iter().all(|c| c.starts_with("601: ")),
        "{:?}",
        h.calls
    );
    assert_eq!(h.calls[0], "601: /usr/bin/security -i");
    assert_eq!(h.calls[1], format!("601: /bin/chmod 0600 {KC}"));
    // The password went in on stdin, in the recipe, and on no argv.
    let stdin = &h.stdins[0];
    let pw = stdin.lines().next().unwrap().split(' ').nth(2).unwrap();
    assert_eq!(pw.len(), 64);
    assert!(!h.calls.iter().any(|c| c.contains(pw)));
    assert_eq!(stdin.lines().count(), 4);
    assert_eq!(h.lstat(KC).unwrap().mode, 0o600);
}

#[test]
fn a_keychain_session_that_went_wrong_is_caught_after_it() {
    // `security -i` goes on after a failed line, so only the check tells.
    // Another default keychain (create-keychain failed, the file was there).
    let mut h = keychain_host();
    h.reply(
        "/usr/bin/security default-keychain -d user",
        0,
        "    \"/private/var/lib/derm/agents/max/Library/Keychains/login.keychain-db\"\n",
    );
    assert!(make_keychain(&mut h, 601, KC)
        .unwrap_err()
        .contains("default keychain"));
    // Not locked (`show-keychain-info` answers 0).
    let mut h = keychain_host();
    h.reply(&format!("/usr/bin/security show-keychain-info {KC}"), 0, "");
    assert!(make_keychain(&mut h, 601, KC)
        .unwrap_err()
        .contains("not 36"));
    // The file is not there under that name.
    let mut h = keychain_host();
    h.stat.remove(KC);
    assert!(make_keychain(&mut h, 601, KC)
        .unwrap_err()
        .contains("not there"));
    // The file is someone else's, or a link.
    let mut h = keychain_host();
    h.put(KC, file(0, 0o644));
    assert!(make_keychain(&mut h, 601, KC).is_err());
    let mut h = keychain_host();
    h.put(KC, link());
    assert!(make_keychain(&mut h, 601, KC)
        .unwrap_err()
        .contains("a link"));
    // A bad path is refused before anything runs.
    let mut h = keychain_host();
    assert!(make_keychain(&mut h, 601, "/tmp/a b").is_err());
    assert!(h.calls.is_empty());
}

#[test]
fn the_keychain_lives_in_the_accounts_own_library() {
    assert_eq!(keychain_path(HOME), KC);
}

#[test]
fn the_account_folders_are_made_0700_and_the_accounts() {
    let spec = AccountSpec {
        name: "derm-max",
        uid: 601,
        gid: 601,
        harnesses: &["claude-code", "codex", "pi"],
    };
    let mut h = Stub::mac();
    make_account_folders(&mut h, &spec).unwrap();
    for f in [
        HOME,
        &format!("{HOME}/signin"),
        &format!("{HOME}/Library/Keychains"),
        &format!("{HOME}/signin/claude-code"),
        &format!("{HOME}/signin/pi"),
    ] {
        assert_eq!(h.lstat(f), Some(dir(601, 0o700)), "{f}");
    }
    // Made by mkdir 0700, never createhomedir's 0750 (contract C3).
    assert!(h
        .calls
        .contains(&format!("root: /bin/mkdir -m 0700 {HOME}")));
    assert!(!h.calls.iter().any(|c| c.contains("createhomedir")));
}

#[test]
fn an_account_folder_that_is_a_link_or_a_file_refuses_the_install() {
    let spec = AccountSpec {
        name: "derm-max",
        uid: 601,
        gid: 601,
        harnesses: &["codex"],
    };
    let mut h = Stub::mac();
    h.put(&format!("{HOME}/signin"), link());
    let e = make_account_folders(&mut h, &spec).unwrap_err();
    assert!(e.contains("not a folder"), "{e}");
    assert!(!h
        .calls
        .iter()
        .any(|c| c.contains(&format!("{HOME}/signin "))));
    // A parent that is a link.
    let mut h = Stub::mac();
    h.put("/private/var/lib/derm/agents", link());
    assert!(make_account_folders(&mut h, &spec).is_err());
    assert!(h.calls.is_empty());
    // A name or harness that is not plain.
    let bad = AccountSpec {
        name: "derm-max",
        uid: 601,
        gid: 601,
        harnesses: &["../x"],
    };
    assert!(account_folders(&bad).is_err());
}

#[test]
fn the_ssh_deny_is_written_only_when_sshd_reads_the_dropin_folder() {
    // macOS 26.5.1's sshd_config's line (V by run on Tony's Mac, B0-15).
    let mac = "# comment\nInclude /etc/ssh/sshd_config.d/*\n";
    assert_eq!(
        sshd_dropin(mac).unwrap().lines().last().unwrap(),
        "DenyGroups derm-agents"
    );
    assert!(sshd_dropin("#Include /etc/ssh/sshd_config.d/*\n").is_err());
    assert!(sshd_dropin("").unwrap_err().contains("by hand"));
}

#[test]
fn a_root_copy_must_be_roots_on_a_path_only_root_can_change() {
    let mut h = Stub::mac();
    let p = "/usr/local/lib/derm/bin/derm";
    h.put(p, file(0, 0o755));
    root_copy_ok(&h, p).unwrap();
    h.put("/usr/local/lib", dir(501, 0o755));
    assert!(root_copy_ok(&h, p).is_err());
    let mut h = Stub::mac();
    h.put(p, file(0, 0o775));
    assert!(root_copy_ok(&h, p).is_err());
    assert!(root_copy_ok(&h, "/opt/homebrew/bin/derm").is_err());
}

/// The scripts in `packaging/macos/agent-user/`, run with `--dry-run`
/// (which changes nothing and runs on any system) by `/bin/sh`.
fn script(name: &str, args: &[&str]) -> (i32, String, String) {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/macos/agent-user");
    let out = std::process::Command::new("/bin/sh")
        .arg(dir.join(name))
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn the_installer_dry_run_names_each_root_copy_and_hands_the_account_to_it() {
    let derm = std::env::current_exe().unwrap();
    let derm = derm.to_str().unwrap();
    let (code, out, err) = script(
        "install.sh",
        &["--dry-run", "--account", "max", "--derm", derm],
    );
    assert_eq!(code, 0, "{err}");
    let cmds: Vec<&str> = out
        .lines()
        .filter_map(|l| l.strip_prefix("   $ "))
        .collect();
    assert_eq!(
        cmds[..2],
        [
            "/usr/bin/install -d -o root -g wheel -m 0755 /usr/local/lib/derm /usr/local/lib/derm/bin /private/etc/derm",
            &*format!("/usr/bin/install -o root -g wheel -m 0755 {derm} /usr/local/lib/derm/bin/derm"),
        ]
    );
    assert!(cmds
        .iter()
        .any(|c| c.ends_with(" /usr/local/lib/derm/agent-user/uninstall.sh")));
    assert!(cmds.contains(&"/usr/bin/systemextensionsctl list"));
    // The account steps run from the root copy, never from --derm.
    assert_eq!(
        cmds.last().unwrap(),
        &"/usr/local/lib/derm/bin/derm agents macos-install --account max"
    );
    // Every program by absolute path (rules case 37).
    assert!(cmds.iter().all(|c| c.starts_with('/')), "{cmds:?}");
}

#[test]
fn the_installer_refuses_a_slug_that_is_not_plain_or_is_reserved() {
    let derm = std::env::current_exe().unwrap();
    let derm = derm.to_str().unwrap();
    for bad in [
        "",
        "Max",
        "a;b",
        "a b",
        "agent",
        "agents",
        "agent-x",
        "abcdefghijklmnop",
        "../x",
    ] {
        let (code, out, _) = script(
            "install.sh",
            &["--dry-run", "--account", bad, "--derm", derm],
        );
        assert_eq!(code, 1, "{bad:?}");
        assert!(!out.contains("== 1."), "{bad:?}: {out}");
    }
    // A relative --derm, and a real run off macOS, change nothing.
    let (code, ..) = script(
        "install.sh",
        &["--dry-run", "--account", "max", "--derm", "derm"],
    );
    assert_eq!(code, 1);
    if !cfg!(target_os = "macos") {
        let (code, out, err) = script("install.sh", &["--account", "max", "--derm", derm]);
        assert_eq!(code, 1);
        assert!(err.contains("for macOS") && !out.contains("== 1."));
    }
}

#[test]
fn the_uninstaller_dry_run_checks_itself_first_and_hands_the_rest_to_the_root_copy() {
    let (code, out, err) = script("uninstall.sh", &["--dry-run", "--account", "max"]);
    assert_eq!(code, 0, "{err}");
    let steps: Vec<&str> = out.lines().filter(|l| l.starts_with("== ")).collect();
    assert!(steps[0].starts_with("== 0. this copy and derm's root copy"));
    assert!(out.contains("$ /usr/local/lib/derm/bin/derm agents macos-uninstall --account max"));
    let (code, ..) = script("uninstall.sh", &["--dry-run", "--account", "a;b"]);
    assert_eq!(code, 1);
}

#[test]
fn neither_script_removes_a_folder_itself() {
    // Folder removals are the runner's, which reads each with lstat first.
    for name in ["install.sh", "uninstall.sh"] {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/macos/agent-user");
        let text = std::fs::read_to_string(dir.join(name)).unwrap();
        for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
            assert!(!line.contains("rm -r"), "{name}: {line}");
        }
    }
}

#[test]
fn a_free_id_is_the_lowest_unused_from_601() {
    assert_eq!(free_id("root 0\ntony 501\n").unwrap(), 601);
    assert_eq!(free_id("a 601\nb   602\nc 604\n_x -2\n").unwrap(), 603);
    assert!(free_id("garbled line\n").is_err());
}

#[test]
fn the_sudoers_rule_names_only_the_helper_and_never_setenv() {
    let (path, text) = sudoers_rule("tony").unwrap();
    assert_eq!(path, "/private/etc/sudoers.d/derm-tony");
    let rule = text.lines().last().unwrap();
    assert_eq!(
        rule,
        "tony ALL=(root) NOPASSWD: /usr/local/lib/derm/bin/derm-macos-account"
    );
    assert!(!text.contains("SETENV"));
    for bad in ["root", "", "Tony", "a b", "x\nALL ALL=(ALL) ALL", "../x"] {
        assert!(sudoers_rule(bad).is_err(), "{bad:?}");
    }
}

fn install_spec<'a>(acl: Option<&'a str>) -> InstallSpec<'a> {
    InstallSpec {
        account: AccountSpec {
            name: "derm-max",
            uid: 601,
            gid: 601,
            harnesses: &["claude-code", "codex", "pi"],
        },
        all_uids: &[601],
        group_exists: false,
        person: "tony",
        person_home_acl: acl,
    }
}

fn install_host() -> Stub {
    let mut h = keychain_host();
    h.stat.remove(KC);
    // `security -i` makes the keychain file (B0 R4c: 0644, the account's).
    h.put(KC, file(601, 0o644));
    h.put("/Users", dir(0, 0o755));
    h.put("/Users/tony", dir(501, 0o750));
    h
}

#[test]
fn the_install_walls_the_uid_before_the_account_exists_and_adds_sudoers_last() {
    let mut h = install_host();
    run_install(&mut h, &install_spec(Some("/Users/tony"))).unwrap();
    let pos = |needle: &str| {
        h.calls
            .iter()
            .position(|c| c.contains(needle))
            .unwrap_or_else(|| panic!("{needle} not run: {:?}", h.calls))
    };
    assert!(pos("/sbin/pfctl -a com.apple/derm-agents -f") < pos("sysadminctl -addUser"));
    assert!(pos("launchctl bootstrap system") < pos("sysadminctl -addUser"));
    assert!(pos("dseditgroup -o create -i 601 derm-agents") < pos("sysadminctl -addUser"));
    assert!(pos("sysadminctl -addUser") < pos("pwpolicy -u derm-max -disableuser"));
    assert!(pos("pwpolicy") < pos("/usr/bin/security -i"));
    assert!(pos("/bin/chmod +a group:derm-agents deny") < pos("visudo"));
    let last = h.calls.last().unwrap();
    assert_eq!(
        last,
        "root: /bin/mv -f /private/etc/sudoers.d/derm-tony.derm-new /private/etc/sudoers.d/derm-tony"
    );
    assert!(h.calls[h.calls.len() - 2]
        .ends_with("visudo -cf /private/etc/sudoers.d/derm-tony.derm-new"));
    assert!(h
        .calls
        .iter()
        .any(|c| c.contains("-home /private/var/lib/derm/agents/max -password -")));
    assert!(h.files[PF_ANCHOR_FILE].contains("user { 601 }"));
    assert!(h.files[PF_DAEMON_PLIST].contains(PF_DAEMON_LABEL));
    assert_eq!(
        h.files[HOME_ACL_RECORD],
        format!("/Users/tony\n{}\n", home_acl_entry())
    );
    assert_eq!(h.files[CRON_DENY], "derm-max\n");
    assert_eq!(h.lstat(HOME), Some(dir(601, 0o700)));
}

#[test]
fn a_failed_install_step_stops_before_the_account_can_be_started() {
    let mut h = install_host();
    h.reply(
        "/usr/sbin/visudo -cf /private/etc/sudoers.d/derm-tony.derm-new",
        1,
        "syntax error",
    );
    let e = run_install(&mut h, &install_spec(None)).unwrap_err();
    assert!(e.contains("visudo"), "{e}");
    assert!(!h.calls.iter().any(|c| c.contains("/bin/mv")));
    // pf refuses the anchor: nothing after it runs, no account is made.
    let mut h = install_host();
    h.reply(
        "/sbin/pfctl -a com.apple/derm-agents -f /private/etc/derm/pf.anchor",
        1,
        "syntax error",
    );
    assert!(run_install(&mut h, &install_spec(None)).is_err());
    assert!(!h.calls.iter().any(|c| c.contains("sysadminctl")));
    // A keychain that did not come out locked stops it before sudoers.
    let mut h = install_host();
    h.reply(&format!("/usr/bin/security show-keychain-info {KC}"), 0, "");
    assert!(run_install(&mut h, &install_spec(None)).is_err());
    assert!(!h.calls.iter().any(|c| c.contains("visudo")));
}

#[test]
fn a_second_account_reuses_the_group_and_the_running_daemon() {
    let mut h = install_host();
    h.put(PF_TOKEN_FILE, file(0, 0o600));
    let mut spec = install_spec(None);
    spec.group_exists = true;
    spec.all_uids = &[601, 602];
    run_install(&mut h, &spec).unwrap();
    assert!(!h
        .calls
        .iter()
        .any(|c| c.contains("dseditgroup") || c.contains("bootstrap")));
    assert!(h.files[PF_ANCHOR_FILE].contains("user { 601, 602 }"));
    // The anchor must name the account being made.
    spec.all_uids = &[602];
    assert!(run_install(&mut install_host(), &spec).is_err());
}

#[test]
fn the_install_never_writes_through_a_link() {
    let mut h = install_host();
    h.put(PF_ANCHOR_FILE, link());
    assert!(run_install(&mut h, &install_spec(None))
        .unwrap_err()
        .contains("link"));
    assert!(h.calls.is_empty());
}
