//! Lane B2's own tests for the installer's rendered text (beside the red
//! tests in `contracts_acctb.rs`, which no lane edits).

use super::*;

#[test]
fn the_anchor_is_the_text_b0_loaded_on_the_mac() {
    // `acctB0_runs2.md` step 12: the four lines B0 parsed and loaded.
    let text = pf_anchor(&[601, 602], 4901).unwrap();
    let rules: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(
        rules,
        [
            "pass out quick proto { tcp, udp } from any to { 127.0.0.0/8, ::1 } user { 601, 602 }",
            "pass out quick proto { tcp, udp } from any to { 127.0.0.0/8, ::1 } group = 4901",
            "block return out quick proto { tcp, udp } from any to any user { 601, 602 }",
            "block return out quick proto { tcp, udp } from any to any group = 4901",
        ]
    );
    assert!(text.ends_with('\n'));
}

#[test]
fn the_anchor_refuses_no_uid_a_low_id_or_a_repeat() {
    assert!(pf_anchor(&[], 4901).is_err());
    // A person (501) or root must never be blocked.
    assert!(pf_anchor(&[501], 4901).unwrap_err().contains("below 601"));
    assert!(pf_anchor(&[0, 601], 4901).is_err());
    assert!(pf_anchor(&[601], 20).unwrap_err().contains("gid 20"));
    assert!(pf_anchor(&[601, 601], 4901).unwrap_err().contains("twice"));
    assert!(pf_anchor(&[601], 601).is_ok());
}

#[test]
fn every_answered_probe_but_dns_is_named_in_one_refusal() {
    let all = Probes {
        tcp4: true,
        tcp6: true,
        udp_other: true,
        dns_udp: true,
        dns_tcp: true,
    };
    match probe_verdict(&all) {
        Verdict::Refuse(r) => {
            for n in ["IPv4", "IPv6", "UDP"] {
                assert!(r.contains(n), "{r}");
            }
            assert!(r.contains(PF_ANCHOR), "{r}");
        }
        v => panic!("{v:?}"),
    }
    // A start always names what pf does not cover; DNS by the transports
    // that answered.
    match probe_verdict(&Probes {
        dns_tcp: true,
        ..Probes::default()
    }) {
        Verdict::Start { notes } => {
            assert!(notes[0].contains("over TCP"), "{notes:?}");
            assert!(!notes[0].contains("UDP"), "{notes:?}");
            assert_eq!(notes.last().map(String::as_str), Some(NOT_COVERED_NOTE));
        }
        v => panic!("{v:?}"),
    }
    assert_eq!(
        probe_verdict(&Probes::default()),
        Verdict::Start {
            notes: vec![NOT_COVERED_NOTE.to_string()]
        }
    );
}

#[test]
fn the_keychain_recipe_refuses_a_path_security_would_split_or_unescape() {
    for bad in [
        "relative/derm.keychain-db",
        "/private/var/lib/derm/agents/max/My Keychain.keychain-db",
        "/private/var/lib/derm/agents/max/a\"b",
        "/private/var/lib/derm/agents/max/a'b",
        "/private/var/lib/derm/agents/max/a\\b",
        "/private/var/lib/derm/agents/max/a\nlock-keychain -a",
        "/private/var/lib/derm/agents/max/../ann/k.keychain-db",
        "/",
    ] {
        assert!(keychain_recipe(bad).is_err(), "{bad:?}");
    }
    let long = format!("/{}", "a".repeat(4100));
    assert!(keychain_recipe(&long).is_err());
    // The password is hex: no character `security -i` reads as a split,
    // an escape or a quote.
    let r = keychain_recipe("/private/var/lib/derm/agents/max/k.keychain-db").unwrap();
    let pw = r[0].split_whitespace().nth(2).unwrap();
    assert_eq!(pw.len(), 64);
    assert!(pw.bytes().all(|b| b.is_ascii_hexdigit()), "{pw}");
}

#[test]
fn the_deny_files_keep_the_persons_lines_and_take_only_agent_names() {
    // A file with no newline at its end gets one before the first name.
    assert_eq!(
        deny_file_text("nobody", &["derm-max"], true).unwrap(),
        "nobody\nderm-max\n"
    );
    assert_eq!(
        deny_file_text("", &["derm-max"], true).unwrap(),
        "derm-max\n"
    );
    // An empty file, and a removal of a name that is not there.
    assert_eq!(deny_file_text("", &["derm-max"], false).unwrap(), "");
    assert_eq!(
        deny_file_text("nobody\n", &["derm-max"], false).unwrap(),
        "nobody\n"
    );
    // Only `derm-<slug>`: the undo can never take out the person's lines.
    for bad in [
        "nobody",
        "root",
        "derm-",
        "derm-Max",
        "derm-agents",
        "derm-max\n",
    ] {
        assert!(deny_file_text("", &[bad], false).is_err(), "{bad:?}");
    }
    // A line that only looks like the name (cron compares the whole line)
    // is kept, and the name is added on a line of its own.
    let after = deny_file_text("derm-max \n", &["derm-max"], true).unwrap();
    assert_eq!(after, "derm-max \nderm-max\n");
    assert_eq!(
        deny_file_text(&after, &["derm-max"], false).unwrap(),
        "derm-max \n"
    );
}

fn spec<'a>(accounts: &'a [(&'a str, u32, &'a str)]) -> UninstallSpec<'a> {
    UninstallSpec {
        accounts,
        group: "derm-agents",
        person_home: "/Users/person",
        home_acl: None,
        sudoers_file: "/private/etc/sudoers.d/derm-person",
        pf_anchor: PF_ANCHOR,
        launch_daemon: PF_DAEMON_LABEL,
        launch_daemon_plist: PF_DAEMON_PLIST,
        pf_token: None,
        pf_token_file: PF_TOKEN_FILE,
        root_dirs: &["/usr/local/lib/derm", "/private/etc/derm"],
    }
}

#[test]
fn the_uninstaller_refuses_what_is_not_derms() {
    let max = [("derm-max", 601, "/private/var/lib/derm/agents/max")];
    assert!(uninstall_steps(&spec(&max)).is_ok());
    // A home that is not the account's own.
    let other = [("derm-max", 601, "/Users/person")];
    assert!(uninstall_steps(&spec(&other)).is_err());
    let person = [("person", 501, "/private/var/lib/derm/agents/person")];
    assert!(uninstall_steps(&spec(&person)).is_err());
    let low = [("derm-max", 501, "/private/var/lib/derm/agents/max")];
    assert!(uninstall_steps(&spec(&low)).is_err());
    for root in [
        "/",
        "/private",
        "/usr/local",
        "/private/etc/../..",
        "relative/x/y",
    ] {
        let roots = [root];
        let s = UninstallSpec {
            root_dirs: &roots,
            ..spec(&max)
        };
        assert!(uninstall_steps(&s).is_err(), "{root:?}");
    }
    let s = UninstallSpec {
        sudoers_file: "/private/etc/sudoers",
        ..spec(&max)
    };
    assert!(uninstall_steps(&s).is_err());
    let s = UninstallSpec {
        pf_token: Some("1; rm -rf /"),
        ..spec(&max)
    };
    assert!(uninstall_steps(&s).is_err());
    let s = UninstallSpec {
        home_acl: Some("everyone deny delete"),
        ..spec(&max)
    };
    assert!(uninstall_steps(&s).is_err());
    let s = UninstallSpec {
        launch_daemon_plist: "/Library/LaunchDaemons/other.plist",
        ..spec(&max)
    };
    assert!(uninstall_steps(&s).is_err());
}

#[test]
fn with_no_token_or_acl_the_uninstaller_still_flushes_the_anchor() {
    let max = [("derm-max", 601, "/private/var/lib/derm/agents/max")];
    let steps = uninstall_steps(&spec(&max)).unwrap();
    assert!(steps
        .iter()
        .any(|s| s[0] == "/sbin/pfctl" && s.contains(&"-F".to_string())));
    assert!(!steps.iter().any(|s| s.contains(&"-X".to_string())));
    assert!(!steps.iter().any(|s| s[0] == "/bin/chmod"));
    // Every tool by absolute path (rules case 37).
    assert!(steps.iter().all(|s| s[0].starts_with('/')), "{steps:?}");
}

#[test]
fn the_launch_daemon_loads_the_anchor_then_enables_pf_keeping_the_token() {
    let p = pf_daemon_plist(PF_DAEMON_LABEL, PF_ANCHOR, PF_ANCHOR_FILE, PF_TOKEN_FILE).unwrap();
    assert!(p.contains("<key>Label</key>\n\t<string>io.github.aetiusgular.derm.agents-pf</string>"));
    assert!(p.contains("<key>RunAtLoad</key>\n\t<true/>"));
    assert!(p.contains(
        "<string>umask 077; /sbin/pfctl -a com.apple/derm-agents -f /private/etc/derm/pf.anchor \
         &amp;&amp; /sbin/pfctl -E &gt; /private/var/db/derm/pf.token 2&gt;&amp;1</string>"
    ), "{p}");
    // No raw `&` or `<` in the XML's text.
    for l in p.lines().filter(|l| l.contains("<string>")) {
        let inner = &l[l.find("<string>").unwrap() + 8..l.rfind("</string>").unwrap()];
        assert!(!inner.contains('<'), "{l}");
        assert!(
            inner
                .replace("&amp;", "")
                .replace("&gt;", "")
                .find('&')
                .is_none(),
            "{l}"
        );
    }
    assert!(pf_daemon_plist("com.example.x", PF_ANCHOR, PF_ANCHOR_FILE, PF_TOKEN_FILE).is_err());
    assert!(pf_daemon_plist(
        PF_DAEMON_LABEL,
        "com.apple/x;y",
        PF_ANCHOR_FILE,
        PF_TOKEN_FILE
    )
    .is_err());
    assert!(pf_daemon_plist(PF_DAEMON_LABEL, PF_ANCHOR, "/tmp/a b", PF_TOKEN_FILE).is_err());
    assert_eq!(
        PF_DAEMON_PLIST,
        format!("/Library/LaunchDaemons/{PF_DAEMON_LABEL}.plist")
    );
}

#[test]
fn the_token_is_read_from_what_pfctl_printed() {
    // B0 step 13's output, as recorded (`acctB0_runs2.md:146`).
    assert_eq!(
        pf_token("pf enabled\nToken : 8313395401379684833\n").as_deref(),
        Some("8313395401379684833")
    );
    assert_eq!(pf_token("pf enabled\n"), None);
    assert_eq!(pf_token("Token : 12x"), None);
    assert_eq!(pf_token("Token : "), None);
}

#[test]
fn the_paths_per_system() {
    assert_eq!(agents_path(Os::MacOs), "/private/etc/derm/agents.json");
    assert_eq!(
        agent_home(Os::MacOs, "ann"),
        "/private/var/lib/derm/agents/ann"
    );
    assert_eq!(agent_home(Os::Linux, "ann"), "/var/lib/derm/agents/ann");
}

/// Fix 1a (review 1 M1): the helper that finds a root command whose
/// program is relative to the current folder.
#[test]
fn fix1a_a_root_command_relative_to_the_current_folder_is_found() {
    use super::relative_root_commands as bad;
    assert_eq!(
        bad("then: sudo packaging/macos/agent-user/install.sh --account x").len(),
        1
    );
    assert_eq!(
        bad("  sh packaging/macos/agent-user/install.sh --dry-run").len(),
        1
    );
    assert_eq!(bad("sudo install.sh --account x").len(), 1);
    assert!(bad("undo: sudo /usr/local/lib/derm/agent-user/uninstall.sh --account x").is_empty());
    assert!(bad("  sudo <derm's macOS installer folder>/install.sh --account x").is_empty());
    assert!(bad("  sh <derm's macOS installer folder>/install.sh --dry-run").is_empty());
    assert!(bad("as root (sudo asks your password), makes").is_empty());
    assert!(bad("(one sudo run, then your projects)").is_empty());
    assert!(bad("`sudo /usr/local/lib/derm/bin/derm agents check`").is_empty());
}
