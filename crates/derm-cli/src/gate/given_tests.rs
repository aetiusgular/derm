use super::*;

fn home(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("derm-given-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    derm_core::platform::set_private_dir(&dir).unwrap();
    dir
}

fn put(home: &Path, f: &ChatFile) -> PathBuf {
    let file = chat_file(home, &f.chat);
    crate::run::write_private(&file, &serde_json::to_string(f).unwrap()).unwrap();
    file
}

fn mine(chat: &str) -> ChatFile {
    ChatFile::mine(chat, [("DERM_CHAT_TOKEN", "t"), ("PATH", "/x")].into_iter()).unwrap()
}

#[test]
fn no_variable_of_derms_passes_in_any_case() {
    let env = Env::of(&[
        ("DERM_POLICY", "/p"),
        ("derm_daemon_socket", "/s"),
        ("GEMINI_CLI_DERM_CHAT_TOKEN_FILE", "/t"),
        ("PATH", "/bin"),
    ]);
    let left: Vec<String> = without_derm(&env).0.into_keys().collect();
    assert_eq!(left, ["PATH"]);
}

#[test]
fn the_chat_is_the_one_whose_derm_run_is_the_nearest_process_above() {
    let home = home("nearest");
    let me = std::process::id();
    put(&home, &mine("near"));
    let mut far = mine("far");
    (far.pid, far.start) = (1, peer::start_time(1).unwrap_or(0));
    put(&home, &far);
    assert_eq!(above(&home, &[me, 1]).unwrap().chat, "near");
    assert!(above(&home, &[]).is_none());
    // The same pid, started at another time, is another process.
    let mut old = mine("near");
    old.start += 1;
    put(&home, &old);
    assert_ne!(above(&home, &[me]).map(|f| f.chat).as_deref(), Some("near"));
    // Only the names a gate is given are kept.
    assert_eq!(
        mine("x").vars.into_keys().collect::<Vec<_>>(),
        ["DERM_CHAT_TOKEN"]
    );
    let _ = std::fs::remove_dir_all(&home);
}

#[cfg(unix)]
#[test]
fn a_chat_file_is_a_plain_file_of_the_persons_alone() {
    use std::os::unix::fs::PermissionsExt;
    let home = home("plain");
    let mode = |p: &Path, m| std::fs::set_permissions(p, PermissionsExt::from_mode(m)).unwrap();
    let file = put(&home, &mine("c"));
    let read = || read_named(&home, "c").is_some();
    assert!(read());
    mode(&file, 0o640);
    assert!(!read());
    mode(&file, 0o600);
    for dir in [chats_dir(&home), home.join(".derm/run"), home.join(".derm")] {
        mode(&dir, 0o770);
        assert!(!read(), "{}", dir.display());
        mode(&dir, 0o700);
    }
    let second = home.join("second");
    std::fs::hard_link(&file, &second).unwrap();
    assert!(!read());
    std::fs::remove_file(&file).unwrap();
    assert!(std::fs::read(&second).is_ok());
    std::os::unix::fs::symlink(&second, &file).unwrap();
    assert!(!read());
    // A file under another chat's name, and a name that is a path.
    std::fs::remove_file(&file).unwrap();
    put(&home, &mine("c"));
    std::fs::rename(&file, chat_file(&home, "d")).unwrap();
    assert!(read_named(&home, "d").is_none());
    assert!(read_named(&home, "../chats/d").is_none());
    let _ = std::fs::remove_dir_all(&home);
}

#[cfg(unix)]
#[test]
fn gate_json_names_an_absolute_policy_and_is_the_persons() {
    use std::os::unix::fs::PermissionsExt;
    let home = home("gatejson");
    assert_eq!(policy_path(&home), Ok(None));
    let file = gate_file(&home);
    let put = |t: &str| crate::run::write_private(&file, t).unwrap();
    put(r#"{"version":1,"policy":"/srv/p.json"}"#);
    assert_eq!(policy_path(&home), Ok(Some("/srv/p.json".into())));
    for bad in [
        r#"{"version":1,"policy":"p.json"}"#,
        r#"{"version":2,"policy":"/p"}"#,
        r#"{"version":1,"policy":"/p","x":1}"#,
        "",
    ] {
        put(bad);
        assert!(policy_path(&home).is_err(), "{bad}");
    }
    put(r#"{"version":1,"policy":"/srv/p.json"}"#);
    std::fs::set_permissions(&file, PermissionsExt::from_mode(0o666)).unwrap();
    assert!(policy_path(&home).is_err());
    let _ = std::fs::remove_dir_all(&home);
}

#[cfg(unix)]
#[test]
fn an_agents_users_paths_lie_in_one_folder_of_the_bridges() {
    let base = home("bridges");
    let (a, b) = (base.join("a"), base.join("b"));
    for d in [&a, &b] {
        std::fs::create_dir(d).unwrap();
        derm_core::platform::set_private_dir(d).unwrap();
    }
    let given = |socket: &Path, policy: &Path| -> BTreeMap<String, String> {
        [("DERM_DAEMON_SOCKET", socket), ("DERM_POLICY", policy)]
            .map(|(k, v)| (k.to_string(), v.display().to_string()))
            .into()
    };
    assert!(in_one_bridge(&given(&a.join("s"), &a.join("p")), &base));
    assert!(!in_one_bridge(&given(&a.join("s"), &b.join("p")), &base));
    assert!(!in_one_bridge(
        &given(&base.join("s"), &base.join("p")),
        &base
    ));
    assert!(!in_one_bridge(
        &given(&a.join("s"), &a.join("p")),
        &base.join("other")
    ));
    let up = base.join("b/../a");
    assert!(!in_one_bridge(&given(&up.join("s"), &up.join("p")), &base));
    assert!(!in_one_bridge(&BTreeMap::new(), &base));
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn a_chats_file_is_written_in_folders_no_group_can_write() {
    use std::os::unix::fs::PermissionsExt;
    let home = home("umask");
    let run = home.join(".derm/run");
    std::fs::create_dir_all(&run).unwrap();
    derm_core::platform::set_private_dir(&home.join(".derm")).unwrap();
    std::fs::set_permissions(&run, PermissionsExt::from_mode(0o775)).unwrap();
    write_chat(&home, &mine("c")).unwrap();
    assert!(read_named(&home, "c").is_some());
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn a_hook_with_no_chat_file_refuses_on_what_a_run_or_a_person_set() {
    let home = home("refuse");
    let env = Env::of(&[(derm_core::runtime::HOME_VAR, &home.display().to_string())]);
    let none = BTreeMap::new();
    let why = |set: &[(&str, &str)], given: &BTreeMap<String, String>| {
        refuse(&env, &Env::of(set), None, given)
    };
    assert_eq!(why(&[("PATH", "/b")], &none), None);
    for k in ["DERM_CHAT_ID", "DERM_CHAT_TOKEN", "DERM_CHAT_TOKEN_FILE"] {
        assert!(why(&[(k, "x")], &none)
            .unwrap()
            .contains("restart the chat"));
    }
    let other = home.join("other.json").display().to_string();
    let own = home.join(".derm/policy.json").display().to_string();
    assert!(why(&[("DERM_POLICY", &other)], &none)
        .unwrap()
        .contains("gate.json"));
    assert_eq!(why(&[("DERM_POLICY", &own)], &none), None);
    // In a `derm run` chat nothing a project sets refuses.
    let given = BTreeMap::from([("DERM_CHAT_ID".to_string(), "c".to_string())]);
    assert_eq!(
        why(&[("DERM_POLICY", &other), ("DERM_CHAT_ID", "x")], &given),
        None
    );
    let _ = std::fs::remove_dir_all(&home);
}

/// H-1: the policy in use is a control file wherever it is.
#[cfg(unix)]
#[test]
fn the_policy_in_use_is_a_control_file_by_every_path_that_leads_to_it() {
    use crate::gate::core::{decide_call, GateCall, LoadedPolicy};
    use derm_core::policy::Action;
    let home = std::fs::canonicalize(home("control")).unwrap();
    let all = r#"{"version":1,"rules":[{"tool":"*","action":"allow"}]}"#;
    let real = home.join("dots/team/rules.json");
    crate::run::write_private(&real, all).unwrap();
    derm_core::platform::set_private_dir(&home.join("dots")).unwrap();
    let link = home.join("conf/p.json");
    std::fs::create_dir_all(home.join("conf")).unwrap();
    derm_core::platform::set_private_dir(&home.join("conf")).unwrap();
    std::os::unix::fs::symlink("../dots/team/rules.json", &link).unwrap();
    let cwd = home.join("work");
    let env = Env::of(&[("HOME", &home.display().to_string())]);
    let says = |tool: &str, input: serde_json::Value| {
        let (policy, problem) = crate::gate::policy::load_for_hook(&env, &cwd);
        assert_eq!(problem, None);
        let call = GateCall {
            harness: "codex".into(),
            tool: tool.into(),
            tool_input: input,
            ..GateCall::default()
        };
        let a = decide_call(&LoadedPolicy { policy, problem }, &call, &env);
        (a.action, a.reason)
    };
    let h = home.display().to_string();
    let check = || {
        for p in [
            format!("{h}/conf/p.json"),
            format!("{h}/dots/team/rules.json"),
            "~/conf/p.json".into(),
            "../dots/team/rules.json".into(),
            format!("{h}/conf/../dots/team/rules.json"),
        ] {
            let (action, why) = says("Write", serde_json::json!({"file_path": p, "content": "x"}));
            assert_eq!(action, Action::Ask, "{p}: {why}");
            assert!(why.contains("control file"), "{p}: {why}");
        }
        for c in [
            format!("mv {h}/dots/team /tmp/x"),
            format!("mv {h}/dots /tmp/x"),
            "mv ~/conf/ /tmp/x".into(),
            format!("ln -sfn /tmp/x '{h}/conf'"),
            "cp /tmp/x ~/dots/team/rules.json".into(),
        ] {
            let (action, why) = says("Bash", serde_json::json!({"command": c}));
            assert_eq!(action, Action::Ask, "{c}: {why}");
        }
        // Another file beside it, and a name that only starts the same.
        for p in [
            "dots/team/notes.md",
            "dots/team/rules.json.md",
            "conf2/a",
            "a/p.json",
        ] {
            let p = format!("{h}/{p}");
            let (action, why) = says("Write", serde_json::json!({"file_path": p, "content": "x"}));
            assert_eq!(action, Action::Allow, "{p}: {why}");
        }
    };
    let named = serde_json::json!({"version": 1, "policy": link}).to_string();
    crate::run::write_private(&gate_file(&home), &named).unwrap();
    check();
    // The same for a linked ~/.derm/policy.json.
    std::fs::remove_file(gate_file(&home)).unwrap();
    std::os::unix::fs::symlink(&link, home.join(".derm/policy.json")).unwrap();
    check();
    let _ = std::fs::remove_dir_all(&home);
}
