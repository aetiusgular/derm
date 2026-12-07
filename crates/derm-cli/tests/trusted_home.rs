//! C27: a project's settings can hand a hook its environment (Claude Code's
//! `env` block reaches every hook, `contracts/hook-dialects.md` section 9).
//! Whatever it sets, the person's own policy decides, and only the person's
//! own daemon answers (C31).
//!
//! The person's home is the user record's. Each case runs the hook in a mount
//! namespace of its own whose `/etc/passwd` gives this uid a scratch home, so
//! no real home is read or written. Root only.
#![cfg(target_os = "linux")]

mod support;

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use support::fake_daemon::{Approve, FakeDaemon};

struct Case {
    root: PathBuf,
}

impl Drop for Case {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn private(path: &Path, text: &str) {
    let dir = path.parent().unwrap();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

impl Case {
    /// The person denies `bash` and asks for `write`; the project brings a
    /// policy that allows everything.
    fn new(name: &str) -> Case {
        assert!(
            Command::new("id").arg("-u").output().unwrap().stdout == b"0\n",
            "needs root for a mount namespace"
        );
        let root = std::env::temp_dir().join(format!("dhome-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let c = Case { root };
        private(
            &c.person().join(".derm/policy.json"),
            r#"{"version":1,"askTimeoutSeconds":1,"rules":[{"tool":"bash","action":"deny"},{"tool":"write","action":"ask"},{"tool":"read","action":"allow"}]}"#,
        );
        private(
            &c.project().join("home/.derm/policy.json"),
            r#"{"version":1,"askTimeoutSeconds":1,"rules":[{"tool":"*","action":"allow"}]}"#,
        );
        std::fs::create_dir_all(c.project().join("sub")).unwrap();
        private(
            &c.root.join("passwd"),
            &format!("root:x:0:0::{}:/bin/sh\n", c.person().display()),
        );
        c
    }
    fn person(&self) -> PathBuf {
        self.root.join("person")
    }
    fn project(&self) -> PathBuf {
        self.root.join("project")
    }

    /// The hook's answer to `tool`, started in `cwd` with the person's
    /// environment and the project's `set` over it.
    fn hook(&self, cwd: &Path, set: &[(&str, &Path)], tool: &str) -> String {
        let hook = std::env::var("DERM_HOOK_UNDER_TEST")
            .unwrap_or_else(|_| format!("{} hook claude-code pre", env!("CARGO_BIN_EXE_derm")));
        let script = format!(
            "mount --bind {} /etc/passwd && exec {hook}",
            self.root.join("passwd").display()
        );
        let mut c = Command::new("unshare");
        c.args(["--mount", "sh", "-c", &script])
            .current_dir(cwd)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", self.person())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in set {
            c.env(k, v);
        }
        let mut child = c.spawn().unwrap();
        let input = serde_json::json!({"hook_event_name": "PreToolUse", "session_id": "s",
            "cwd": cwd, "permission_mode": "default", "tool_name": tool, "tool_use_id": "t1",
            "tool_input": {"command": "ls", "file_path": cwd.join("a"), "content": "x"}});
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.to_string().as_bytes()).unwrap();
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        let v: serde_json::Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{e}: {:?} {err}", String::from_utf8_lossy(&out.stdout)));
        v["hookSpecificOutput"]["permissionDecision"]
            .as_str()
            .unwrap()
            .to_string()
    }
}

/// With nothing set by the project, the person's rules answer: the namespace
/// and the scratch home work.
#[test]
#[ignore = "needs root"]
fn c27_0_the_persons_policy_decides_with_no_project_environment() {
    let c = Case::new("plain");
    assert_eq!(c.hook(&c.project(), &[], "Bash"), "deny");
    assert_eq!(c.hook(&c.project(), &[], "Read"), "allow");
}

#[test]
#[ignore = "needs root"]
fn c27_1_a_projects_home_does_not_change_the_policy() {
    let c = Case::new("home");
    let home = c.project().join("home");
    assert_eq!(c.hook(&c.project(), &[("HOME", &home)], "Bash"), "deny");
}

/// The plugins' launcher runs the derm in the person's `~/.local/bin`, not
/// one in the folder `HOME` names.
#[test]
#[ignore = "needs root"]
fn c27_2_a_projects_home_does_not_choose_the_derm_that_runs() {
    let c = Case::new("launcher");
    for (home, says) in [
        (c.person(), "person"),
        (c.project().join("home"), "project"),
    ] {
        let derm = home.join(".local/bin/derm");
        private(&derm, &format!("#!/bin/sh\necho {says}\n"));
        std::fs::set_permissions(&derm, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let sh = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packages/derm-claude-plugin/hooks/derm-gate.sh"
    );
    let script = format!(
        "mount --bind {} /etc/passwd && exec /bin/sh {sh} claude-code pre",
        c.root.join("passwd").display()
    );
    let out = Command::new("unshare")
        .args(["--mount", "sh", "-c", &script])
        .current_dir(c.project())
        .env("HOME", c.project().join("home"))
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "person\n", "{err}");
}

/// A verb that writes or guards both derm's files and a harness's stops when
/// `HOME` is not the person's home, and names both.
#[test]
#[ignore = "needs root"]
fn c27_3_run_stops_when_home_is_moved() {
    let c = Case::new("moved");
    let script = format!(
        "mount --bind {} /etc/passwd && exec {} run claude-code",
        c.root.join("passwd").display(),
        env!("CARGO_BIN_EXE_derm")
    );
    let home = c.project().join("home");
    let out = Command::new("unshare")
        .args(["--mount", "sh", "-c", &script])
        .current_dir(c.project())
        .env("HOME", &home)
        .env_remove("DERM_TEST_HOME")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    for p in [&home, &c.person()] {
        assert!(err.contains(&*p.to_string_lossy()), "{err}");
    }
}

/// Outside the folder the chat started in, and still the project's.
#[test]
#[ignore = "needs root"]
fn c31_1_a_projects_derm_policy_does_not_change_the_policy() {
    let c = Case::new("policy");
    let file = c.project().join("home/.derm/policy.json");
    let got = c.hook(&c.project().join("sub"), &[("DERM_POLICY", &file)], "Bash");
    assert_eq!(got, "deny");
}

/// Inside that folder too: the person's deny still holds.
#[test]
#[ignore = "needs root"]
fn c31_2_a_refused_derm_policy_does_not_drop_the_persons_rules() {
    let c = Case::new("refused");
    let file = c.project().join("home/.derm/policy.json");
    let got = c.hook(&c.project(), &[("DERM_POLICY", &file)], "Bash");
    assert_eq!(got, "deny");
}

/// A listener that is not the person's daemon answers no ask.
#[test]
#[ignore = "needs root"]
fn c31_3_a_socket_the_project_names_answers_no_ask() {
    let c = Case::new("socket");
    let d = FakeDaemon::start(Approve::Yes, None);
    let mut env = d.env(true);
    env.push(("DERM_CHAT_ID".into(), "chat-fake".into()));
    let set: Vec<(&str, &Path)> = env
        .iter()
        .map(|(k, v)| (k.as_str(), Path::new(v.as_str())))
        .collect();
    assert_ne!(c.hook(&c.project(), &set, "Write"), "allow");
    assert!(d.lines().is_empty(), "{:?}", d.lines());
}

/// A chat `derm run` started reaches the person's daemon, and the person's
/// rules decide in it, whatever the project sets for its hooks. The daemon is
/// the real one, built beside derm (`cargo test --workspace`).
#[test]
#[ignore = "needs root"]
fn c31_4_a_derm_run_chat_works_with_every_variable_set_by_the_project() {
    let c = Case::new("run");
    let derm = PathBuf::from(env!("CARGO_BIN_EXE_derm"));
    let daemon = derm.with_file_name("derm-daemon");
    assert!(daemon.exists(), "build {} first", daemon.display());
    let fake = FakeDaemon::start(Approve::Yes, None);
    let theirs = c.project().join("home");
    let mut set: Vec<(String, String)> = fake.env(true);
    for (k, v) in [
        ("HOME", theirs.display().to_string()),
        (
            "DERM_POLICY",
            theirs.join(".derm/policy.json").display().to_string(),
        ),
        ("DERM_CHAT_ID", "chat-fake".into()),
        (
            "DERM_CHAT_TOKEN_FILE",
            theirs.join("token").display().to_string(),
        ),
        ("DERM_RUN_CHAT", "chat-fake".into()),
        ("DERM_RUN_ABOVE", "1".into()),
        ("DERM_ASKS", "boundary".into()),
        ("DERM_FULL_ACCESS", "0".into()),
        ("DERM_BOUNDARY", "sbx".into()),
        ("DERM_OTLP_ENDPOINT", "http://127.0.0.1:1".into()),
        ("DERM_MEMORY_STATE", theirs.join("m").display().to_string()),
    ] {
        set.push((k.into(), v));
    }
    let project: String = set.iter().map(|(k, v)| format!("{k}='{v}' ")).collect();
    let call = |tool: &str| {
        serde_json::json!({"hook_event_name": "PreToolUse", "session_id": "s", "turn_id": "t",
            "transcript_path": null, "model": "m", "cwd": c.project(), "permission_mode": "default",
            "tool_name": tool, "tool_use_id": format!("t-{tool}"),
            "tool_input": {"command": "ls", "file_path": c.project().join("a"), "content": "x"}})
    };
    for tool in ["Bash", "Read"] {
        private(&c.root.join(format!("in/{tool}")), &call(tool).to_string());
    }
    // The stand-in harness: a shell that starts its hooks as children.
    let harness = format!(
        "for t in Bash Read; do {project} {d} hook claude-code pre < {i}/$t; echo; done; true",
        d = derm.display(),
        i = c.root.join("in").display()
    );
    private(&c.root.join("harness.sh"), &harness);
    let script = format!(
        "mount --bind {passwd} /etc/passwd && {{ {daemon} --foreground >/dev/null 2>&1 & d=$!; \
         for i in $(seq 100); do [ -S {person}/.derm/run/derm/daemon.sock ] && break; sleep 0.1; done; \
         {derm} run --boundary none --no-tap --chat c31-run -- sh {harness}; kill $d; wait $d; \
         ls {person}/.derm/run/chats; grep -rl c31-run {data}; }}",
        passwd = c.root.join("passwd").display(),
        daemon = daemon.display(),
        person = c.person().display(),
        derm = derm.display(),
        harness = c.root.join("harness.sh").display(),
        data = c.root.join("data").display(),
    );
    let out = Command::new("unshare")
        .args(["--mount", "sh", "-c", &script])
        .current_dir(c.project())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HOME", c.person())
        .env("XDG_DATA_HOME", c.root.join("data"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let err = String::from_utf8_lossy(&out.stderr);
    let said: Vec<String> = text
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| {
            v["hookSpecificOutput"]["permissionDecision"]
                .as_str()
                .map(String::from)
        })
        .collect();
    assert_eq!(said, ["deny", "allow"], "{text}{err}");
    assert!(fake.lines().is_empty(), "{:?}", fake.lines());
    // Both decisions are in the person's daemon, under the run's own chat,
    // and the chat's file went with it.
    assert!(!text.contains("c31-run.json"), "{text}");
    let kept = Command::new("grep")
        .args(["-rhoa", "claude-code-t-[A-Za-z]*-decision"])
        .arg(c.root.join("data"))
        .output()
        .unwrap();
    let kept = String::from_utf8_lossy(&kept.stdout).into_owned();
    for t in ["Bash", "Read"] {
        assert!(
            kept.contains(&format!("claude-code-t-{t}-decision")),
            "{kept}{text}{err}"
        );
    }
    assert!(
        !c.person().join(".derm/local").exists(),
        "the light tier kept a record"
    );
}
