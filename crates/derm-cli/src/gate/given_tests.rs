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
