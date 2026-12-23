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

/// H-1b: a policy is named by its file name in `~/.derm`, where it is a plain
/// file of the person's, so the guard on `~/.derm` covers it.
#[cfg(unix)]
#[test]
fn gate_json_names_a_file_in_the_derm_folder_and_is_the_persons() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let home = home("gatejson");
    assert_eq!(policy_path(&home), Ok(None));
    let (file, derm) = (gate_file(&home), home.join(".derm"));
    let put = |t: &str| crate::run::write_private(&file, t).unwrap();
    let outside = home.join("mypol.json");
    crate::run::write_private(&outside, "{}").unwrap();
    crate::run::write_private(&derm.join("strict.json"), "{}").unwrap();
    symlink(&outside, derm.join("link.json")).unwrap();
    crate::run::write_private(&derm.join("twice.json"), "{}").unwrap();
    std::fs::hard_link(derm.join("twice.json"), home.join("second.json")).unwrap();
    crate::run::write_private(&derm.join("open.json"), "{}").unwrap();
    std::fs::set_permissions(derm.join("open.json"), PermissionsExt::from_mode(0o666)).unwrap();
    let named = |p: &str| {
        put(&serde_json::json!({"version": 1, "policy": p}).to_string());
        policy_path(&home)
    };
    assert_eq!(named("strict.json"), Ok(Some(derm.join("strict.json"))));
    for elsewhere in [
        outside.to_str().unwrap(),
        "../mypol.json",
        "run/p.json",
        "~/mypol.json",
        "..",
        "",
    ] {
        let why = named(elsewhere).unwrap_err();
        assert!(why.contains("move"), "{elsewhere}: {why}");
    }
    for bad in [
        "link.json",
        "twice.json",
        "open.json",
        "missing.json",
        "run",
    ] {
        assert!(named(bad).is_err(), "{bad}");
    }
    for bad in [
        r#"{"version":2,"policy":"strict.json"}"#,
        r#"{"version":1,"policy":"strict.json","x":1}"#,
        "",
    ] {
        put(bad);
        assert!(policy_path(&home).is_err(), "{bad}");
    }
    named("strict.json").unwrap();
    std::fs::set_permissions(&file, PermissionsExt::from_mode(0o666)).unwrap();
    assert!(policy_path(&home).is_err());
    named("strict.json").unwrap();
    // A `~/.derm` that is a link: the folder it leads to has another name.
    std::fs::rename(&derm, home.join("dots")).unwrap();
    symlink(home.join("dots"), &derm).unwrap();
    assert!(policy_path(&home).unwrap_err().contains("link"));
    let _ = std::fs::remove_dir_all(&home);
}

/// The same rule for `DERM_POLICY` as the person sets it for `derm run`.
#[cfg(unix)]
#[test]
fn derm_run_takes_a_derm_policy_only_from_the_derm_folder() {
    let home = home("runpolicy");
    let derm = home.join(".derm");
    crate::run::write_private(&derm.join("strict.json"), "{}").unwrap();
    crate::run::write_private(&home.join("mypol.json"), "{}").unwrap();
    let of = |p: &str| run_policy(Some(p), &home);
    let strict = Ok(Some(derm.join("strict.json")));
    assert_eq!(of(derm.join("strict.json").to_str().unwrap()), strict);
    assert_eq!(of(""), Ok(None));
    assert_eq!(run_policy(None, &home), Ok(None));
    for elsewhere in [
        home.join("mypol.json"),
        derm.join("../mypol.json"),
        derm.join("run/p.json"),
        "strict.json".into(),
    ] {
        let why = of(elsewhere.to_str().unwrap()).unwrap_err();
        assert!(why.contains("DERM_POLICY") && why.contains("move"), "{why}");
    }
    crate::run::write_private(&gate_file(&home), r#"{"version":1,"policy":"strict.json"}"#)
        .unwrap();
    assert_eq!(run_policy(None, &home), strict);
    let _ = std::fs::remove_dir_all(&home);
}

/// A gate that works in `~/.derm` asks where a rule allows, since a bare name
/// there says nothing to match; a deny stays one.
#[cfg(unix)]
#[test]
fn a_chat_inside_the_derm_folder_asks_where_a_rule_allows() {
    use derm_core::policy::Action;
    let home = home("inside");
    let rules =
        r#"{"version":1,"rules":[{"tool":"bash","action":"deny"},{"tool":"*","action":"allow"}]}"#;
    crate::run::write_private(&home.join(".derm/policy.json"), rules).unwrap();
    crate::run::write_private(&home.join(".derm/sub/x"), "").unwrap();
    std::os::unix::fs::symlink(home.join(".derm"), home.join("alias")).unwrap();
    let env = Env::of(&[("HOME", &home.display().to_string())]);
    let actions = |cwd: &str| {
        let (p, problem) = crate::gate::policy::load_for_hook(&env, &home.join(cwd));
        assert_eq!(problem, None);
        p.rules.iter().map(|r| r.action).collect::<Vec<_>>()
    };
    for cwd in [".derm", ".derm/sub", "alias"] {
        assert_eq!(actions(cwd), [Action::Deny, Action::Ask], "{cwd}");
    }
    assert_eq!(actions(""), [Action::Deny, Action::Allow]);
    let _ = std::fs::remove_dir_all(&home);
}

/// H-1b: the ordinary ways to a named policy from the project's folder ask.
#[cfg(unix)]
#[test]
fn a_policy_gate_json_names_is_behind_the_guard_on_the_derm_folder() {
    use crate::gate::core::{decide_call, GateCall, LoadedPolicy};
    let home = std::fs::canonicalize(home("guard")).unwrap();
    let all = r#"{"version":1,"rules":[{"tool":"*","action":"allow"}]}"#;
    crate::run::write_private(&home.join(".derm/mypol.json"), all).unwrap();
    crate::run::write_private(&gate_file(&home), r#"{"version":1,"policy":"mypol.json"}"#).unwrap();
    let env = Env::of(&[("HOME", &home.display().to_string())]);
    let says = |tool: &str, input: serde_json::Value| {
        // The chat started in the home folder: the policy is still used.
        let (policy, problem) = crate::gate::policy::load_for_hook(&env, &home);
        assert_eq!(problem, None);
        let call = GateCall {
            harness: "codex".into(),
            tool: tool.into(),
            tool_input: input,
            ..GateCall::default()
        };
        decide_call(&LoadedPolicy { policy, problem }, &call, &env).action
    };
    use derm_core::policy::Action;
    let write = serde_json::json!({"file_path": "../.derm/mypol.json", "content": "x"});
    assert_eq!(says("Write", write), Action::Ask);
    for c in [
        "cp x ../.derm/mypol.json",
        "cd ../.derm && cp x mypol.json",
        "cd .. && cd .derm",
        "mv ../.derm y",
    ] {
        let got = says("Bash", serde_json::json!({"command": c}));
        assert_eq!(got, Action::Ask, "{c}");
    }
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

/// H-1: a `~/.derm/policy.json` that is a link: the file it leads to asks by
/// these paths.
#[cfg(unix)]
#[test]
fn a_linked_policy_is_a_control_file_by_the_paths_that_lead_to_it() {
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
    std::fs::create_dir_all(home.join(".derm")).unwrap();
    derm_core::platform::set_private_dir(&home.join(".derm")).unwrap();
    std::os::unix::fs::symlink(&link, home.join(".derm/policy.json")).unwrap();
    check();
    let _ = std::fs::remove_dir_all(&home);
}

/// G4: the hook of root's policy file takes its chat only from a file that
/// is itself a read-only mount, the last one at that place.
#[cfg(target_os = "linux")]
#[test]
fn g4_a_chat_in_the_layer_counts_only_from_a_read_only_mount() {
    let h = home("layer");
    let file = h.join("gate.json");
    let f = file.to_str().unwrap();
    let line = |at: &str, opts: &str| format!("30 20 0:1 / {at} {opts} - tmpfs tmpfs rw\n");
    let text = r#"{"bridge":"/run/derm-agent/1/c","chat":"chat-1"}"#;
    std::fs::write(&file, text).unwrap();
    let got = layer_chat(&line(f, "ro,nosuid"), f).unwrap();
    assert_eq!(
        (got.bridge.as_str(), got.chat.as_str()),
        ("/run/derm-agent/1/c", "chat-1")
    );
    let no = |info: &str| assert_eq!(layer_chat(info, f), None, "{info}");
    no("");
    no(&line(f, "rw,nosuid"));
    no(&line(h.to_str().unwrap(), "ro"));
    no(&(line(f, "ro") + &line(f, "rw")));
    for bad in [
        "",
        "{}",
        r#"{"bridge":"b","chat":"chat-1"}"#,
        r#"{"bridge":"/b","chat":"../x"}"#,
    ] {
        std::fs::write(&file, bad).unwrap();
        no(&line(f, "ro"));
    }
    std::fs::remove_file(&file).unwrap();
    no(&line(f, "ro"));
}

#[cfg(target_os = "linux")]
const TOP: &str = "DERM_GIVEN_TOP";

/// For the test below, by [`TOP`]: says what the first process of this user's
/// line above it was started with. Without the variable, nothing.
#[cfg(target_os = "linux")]
#[test]
fn helper_what_the_top_of_the_line_was_started_with() {
    if std::env::var_os(TOP).is_some() {
        println!("TOP {:?}", started_as_this_user(false, &[TOP]));
    }
}

/// The unbroken line of this user's processes goes on past one whose name is
/// no text: what counts is what the first of them was started with, and not
/// what one beneath was given.
#[cfg(target_os = "linux")]
#[test]
fn the_line_of_this_users_processes_goes_past_a_name_that_is_no_text() {
    let home = home("top");
    let given = format!("{TOP}=beneath");
    let helper = [
        "gate::given::tests::helper_what_the_top_of_the_line_was_started_with",
        "--exact",
        "--nocapture",
        "--test-threads=1",
    ];
    let mut said = Vec::new();
    for between in [
        vec![
            "sh".into(),
            "-c".into(),
            r#""$@"; exit $?"#.into(),
            "sh".into(),
        ],
        crate::test_exec::a_cut_name(&home),
    ] {
        // The variable is not there at the top, and is from `env` on.
        let out = std::process::Command::new(&between[0])
            .args(&between[1..])
            .args(["env", &given, "sh", "-c", r#""$@"; exit $?"#, "sh"])
            .arg(std::env::current_exe().unwrap())
            .args(helper)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        // libtest prints "test <name> ... " before the test's own output.
        let line = text.lines().find_map(|l| l.split_once("TOP "));
        said.push(line.unwrap_or_else(|| panic!("{out:?}")).1.to_string());
    }
    let _ = std::fs::remove_dir_all(&home);
    assert_eq!(said, ["{}", "{}"]);
}

/// From the top down, and no process beneath the one that is taken: each start
/// environment that is read may be megabytes.
#[cfg(unix)]
#[test]
fn the_first_of_the_line_is_looked_for_from_the_top() {
    let read = std::cell::RefCell::new(Vec::new());
    // A chat's domain hides the two that made it.
    let readable = |p: u32| {
        read.borrow_mut().push(p);
        p >= 30
    };
    assert_eq!(first_of(&[50, 40, 30, 20, 10], &readable), Some(30));
    assert_eq!(*read.borrow(), [10, 20, 30]);
    assert_eq!(first_of(&[20, 10], &readable), None);
    assert_eq!(first_of(&[], &readable), None);
}

/// A gate that has not found out in time whether a chat started it refuses
/// every call. An agent whose hook runs out of its own time may run the call.
#[test]
fn a_gate_that_looks_too_long_for_its_chat_refuses() {
    let chat = BTreeMap::from([("DERM_CHAT_ID".to_string(), "c".to_string())]);
    let quick = chat.clone();
    assert_eq!(in_time(LOOKS_FOR, move || quick), chat);
    let slow = in_time(Duration::from_millis(20), move || {
        std::thread::sleep(Duration::from_secs(3));
        chat
    });
    assert_eq!(slow.keys().collect::<Vec<_>>(), [REFUSED], "{slow:?}");
    // Every agent's hook has 120 s (`connect/gates.json`), an ask 90 of them.
    let ask = u64::from(crate::gate::core::HOOK_ASK_CAP_SECONDS);
    assert!(LOOKS_FOR.as_secs() + ask <= 110);
}

/// The limit holds for the search a hook makes, and not only where a test calls
/// [`in_time`].
#[test]
fn a_hook_looks_for_its_chat_no_longer_than_the_limit() {
    LOOK.with(|l| {
        l.set(|_, _, _| {
            std::thread::sleep(LOOKS_FOR * 2);
            BTreeMap::new()
        })
    });
    let start = std::time::Instant::now();
    let env = for_hook();
    let took = start.elapsed();
    LOOK.with(|l| l.set(find));
    let why = env.get(REFUSED).unwrap_or_default().to_string();
    let limit = format!("for {} seconds", LOOKS_FOR.as_secs());
    assert!(why.contains(&limit), "{why}");
    assert!(took < LOOKS_FOR * 3 / 2, "{took:?}");
}

/// Linux gives a running program's path with no link in it, so it is compared
/// as it is. A look at it would wait on the file system the program is on, and
/// while one that has stopped answering keeps a process waiting, the process
/// does not end: the agent goes on waiting for a hook that has refused.
#[cfg(target_os = "linux")]
#[test]
fn a_program_above_is_not_looked_up_on_its_file_system() {
    let dir = home("programs");
    let me = dir.join("derm-dev");
    std::fs::write(&me, "").unwrap();
    let link = dir.join("agent");
    std::os::unix::fs::symlink(&me, &link).unwrap();
    assert!(is_derm(&me, &me));
    for by_name in ["/x/derm", "/x/derm (deleted)"] {
        assert!(is_derm(Path::new(by_name), &me), "{by_name}");
    }
    // Only a look would find out where this one leads.
    assert!(!is_derm(&link, &me));
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
const NO_ROOM: &str = "DERM_GIVEN_NO_ROOM";

/// For the test below, by [`NO_ROOM`]: looks for a chat where the system gives
/// no thread, and says what came of it. Without the variable, nothing.
#[cfg(target_os = "linux")]
#[test]
fn helper_looks_with_no_room_for_a_thread() {
    if std::env::var_os(NO_ROOM).is_none() {
        return;
    }
    // The memory it has now, and 1 MiB: room for its own small allocations, for
    // which musl asks the system for more, and none for a thread's 2 MiB stack.
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
    let pages: libc::rlim_t = statm.split(' ').next().unwrap().parse().unwrap();
    // SAFETY: an all-zero rlimit is valid. getrlimit fills one, setrlimit reads
    // one, and sysconf only answers.
    let given = unsafe {
        let page = libc::sysconf(libc::_SC_PAGESIZE) as libc::rlim_t;
        let mut was: libc::rlimit = std::mem::zeroed();
        assert_eq!(libc::getrlimit(libc::RLIMIT_AS, &mut was), 0);
        let none = libc::rlimit {
            rlim_cur: pages * page + (1 << 20),
            ..was
        };
        assert_eq!(libc::setrlimit(libc::RLIMIT_AS, &none), 0);
        let given = in_time(LOOKS_FOR, BTreeMap::new);
        assert_eq!(libc::setrlimit(libc::RLIMIT_AS, &was), 0);
        given
    };
    println!("GIVEN {given:?}");
}

/// A gate that cannot start to look for its chat refuses too, and says that:
/// no 10 seconds have gone by. The system gives no thread at the user's limit
/// of processes. Root has none, so here the thread's memory is what is missing,
/// and the system's answer is the same (`EAGAIN`).
#[cfg(target_os = "linux")]
#[test]
fn a_gate_that_cannot_start_to_look_for_its_chat_says_so() {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "gate::given::tests::helper_looks_with_no_room_for_a_thread",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(NO_ROOM, "1")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let said = text.lines().find_map(|l| l.split_once("GIVEN "));
    let said = said.unwrap_or_else(|| panic!("{out:?}")).1;
    assert!(said.contains(REFUSED), "{said}");
    assert!(said.contains("Resource temporarily unavailable"), "{said}");
    assert!(!said.contains("seconds"), "{said}");
}

/// Each refusal says what kept the gate from an answer, and that the person can
/// try again.
#[test]
fn a_gate_that_does_not_know_its_chat_says_why_and_to_try_again() {
    let why = |limit, look: fn() -> BTreeMap<String, String>| {
        let given = in_time(limit, look);
        given.get(REFUSED).cloned().unwrap_or_default()
    };
    let late = why(Duration::from_secs(2), || {
        std::thread::sleep(Duration::from_secs(5));
        BTreeMap::new()
    });
    assert!(late.contains("for 2 seconds"), "{late}");
    let failed = why(LOOKS_FOR, || panic!("a panic forced by a test"));
    assert!(failed.contains("a bug in derm"), "{failed}");
    assert!(!failed.contains("seconds"), "{failed}");
    for said in [late, failed] {
        assert!(said.contains("so it refuses: try again"), "{said}");
    }
}
