//! C27: a project's settings can hand a hook its environment (Claude Code's
//! `env` block reaches every hook, `contracts/hook-dialects.md` section 9).
//! Whatever a hook's variables say, derm's hook reads the person's policy and
//! asks the person's daemon (C31). This is not protection from a project the
//! person trusts.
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
        // That file alone: systemd's own source knows root without one
        // (nss-systemd; GitHub's runners, run 48201485155).
        private(&c.root.join("nsswitch.conf"), "passwd: files\n");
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
        self.hook_says(cwd, set, tool).0
    }

    /// The hook's answer and its reason.
    fn hook_says(&self, cwd: &Path, set: &[(&str, &Path)], tool: &str) -> (String, String) {
        self.hook_with("", cwd, set, tool)
    }

    /// [`Case::hook_says`] with more words for `derm hook`.
    fn hook_with(
        &self,
        words: &str,
        cwd: &Path,
        set: &[(&str, &Path)],
        tool: &str,
    ) -> (String, String) {
        let hook = std::env::var("DERM_HOOK_UNDER_TEST")
            .unwrap_or_else(|_| format!("{} hook claude-code pre", env!("CARGO_BIN_EXE_derm")));
        let script = format!(
            "mount --bind {0}/passwd /etc/passwd && mount --bind {0}/nsswitch.conf /etc/nsswitch.conf && exec {hook} {words}",
            self.root.display()
        );
        let mut c = Command::new("unshare");
        c.args(["--mount", "sh", "-c", &script])
            .current_dir(cwd)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", self.person())
            // The record's home is meant: it is this case's own.
            .env("DERM_TEST_HOME", "record")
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
        let said = |k: &str| v["hookSpecificOutput"][k].as_str().unwrap().to_string();
        (said("permissionDecision"), said("permissionDecisionReason"))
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

/// Where a write really leads is held against the `.derm` of the home the
/// user record names, whatever `HOME` says.
#[test]
#[ignore = "needs root"]
fn a_link_to_the_persons_policy_asks_whatever_home_says() {
    let c = Case::new("link");
    let policy = c.person().join(".derm/policy.json");
    private(
        &policy,
        r#"{"version":1,"rules":[{"tool":"*","action":"allow"}]}"#,
    );
    let home = c.project().join("home");
    assert_eq!(c.hook(&c.project(), &[], "Write"), "allow");
    std::os::unix::fs::symlink(&policy, c.project().join("a")).unwrap();
    for set in [&[][..], &[("HOME", home.as_path())]] {
        let (said, why) = c.hook_says(&c.project(), set, "Write");
        assert_eq!(said, "deny", "{why}");
        assert!(why.contains("the file is derm's own"), "{why}");
    }
}

/// F-1: the plugin's folder stays guarded whatever a variable calls a home.
#[test]
#[ignore = "needs root"]
fn no_variable_takes_the_guard_off_the_gates_folder() {
    let c = Case::new("gatedir");
    private(
        &c.person().join(".derm/policy.json"),
        r#"{"version":1,"rules":[{"tool":"*","action":"allow"}]}"#,
    );
    let plugin = c.root.join("clone/derm-pi");
    let inside = plugin.join("src");
    std::fs::create_dir_all(&inside).unwrap();
    std::os::unix::fs::symlink(plugin.join("gate.ts"), c.project().join("a")).unwrap();
    let words = format!("--gate-dir {}", plugin.display());
    for set in [
        &[][..],
        &[("HOME", inside.as_path())],
        &[("DERM_STARTED_HOME", inside.as_path())],
    ] {
        let (said, why) = c.hook_with(&words, &c.project(), set, "Write");
        assert_eq!(said, "deny", "{set:?} {why}");
        assert!(why.contains("derm's own code"), "{set:?} {why}");
    }
}

/// A user with no record has no home: a `.derm` in the folder the hook runs
/// in is not read in its place.
#[test]
#[ignore = "needs root"]
fn a_user_with_no_record_has_no_policy() {
    let c = Case::new("norecord");
    private(&c.root.join("passwd"), "other:x:4242:4242::/:/bin/sh\n");
    private(
        &c.project().join("home/.derm/asks.json"),
        r#"{"version":1,"askFallback":"harness"}"#,
    );
    for tool in ["Bash", "Read"] {
        let (said, why) = c.hook_says(&c.project().join("home"), &[], tool);
        assert_eq!(said, "deny", "{why}");
        assert!(why.contains("no policy is read"), "{why}");
    }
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
        .env("DERM_TEST_HOME", "record")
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

/// Outside a `derm run` chat a `DERM_POLICY` the gate does not use refuses
/// every call and says what to do: the person may have set it for stricter
/// rules. Named in gate.json too, it is the policy in use.
#[test]
#[ignore = "needs root"]
fn h2_a_derm_policy_the_gate_does_not_use_refuses_every_call() {
    let c = Case::new("unused");
    let strict = c.root.join("rules/p.json");
    private(
        &strict,
        r#"{"version":1,"rules":[{"tool":"read","action":"allow"},{"tool":"*","action":"deny"}]}"#,
    );
    let set: [(&str, &Path); 1] = [("DERM_POLICY", &strict)];
    let (said, why) = c.hook_says(&c.project(), &set, "Read");
    assert_eq!(said, "deny", "{why}");
    assert!(
        why.contains("gate.json") && why.contains("derm run"),
        "{why}"
    );
    assert!(!why.contains("with a rule in"), "{why}");
    // H-1b: gate.json cannot name it there. Moved into ~/.derm, it can.
    let gate = c.person().join(".derm/gate.json");
    let naming = |p: &Path| serde_json::json!({"version": 1, "policy": p}).to_string();
    private(&gate, &naming(&strict));
    let (said, why) = c.hook_says(&c.project(), &[], "Read");
    assert_eq!(said, "deny", "{why}");
    assert!(why.contains("move the file into ~/.derm"), "{why}");
    let moved = c.person().join(".derm/p.json");
    std::fs::rename(&strict, &moved).unwrap();
    private(&gate, &naming(Path::new("p.json")));
    let set: [(&str, &Path); 1] = [("DERM_POLICY", &moved)];
    assert_eq!(c.hook(&c.project(), &set, "Read"), "allow");
    assert_eq!(c.hook(&c.project(), &[], "Write"), "deny");
    // A chat of an older `derm run`, which wrote no file for it.
    for k in ["DERM_CHAT_ID", "DERM_CHAT_TOKEN", "DERM_CHAT_TOKEN_FILE"] {
        let (said, why) = c.hook_says(&c.project(), &[(k, Path::new("x"))], "Read");
        assert_eq!(said, "deny", "{k}: {why}");
        assert!(why.contains("restart the chat"), "{k}: {why}");
    }
}

/// Every name a gate once read, set by the project.
fn project_sets(c: &Case, fake: &FakeDaemon) -> String {
    let theirs = c.project().join("home");
    let at = |p: &str| theirs.join(p).display().to_string();
    let mut set: Vec<(String, String)> = fake.env(true);
    for (k, v) in [
        ("HOME", theirs.display().to_string()),
        ("DERM_POLICY", at(".derm/policy.json")),
        ("DERM_CHAT_ID", "chat-fake".into()),
        ("DERM_CHAT_TOKEN_FILE", at("token")),
        ("DERM_RUN_CHAT", "chat-fake".into()),
        ("DERM_RUN_ABOVE", "1".into()),
        ("DERM_REFUSED", String::new()),
        ("DERM_ASKS", "boundary".into()),
        ("DERM_FULL_ACCESS", "0".into()),
        ("DERM_BOUNDARY", "sbx".into()),
        ("DERM_OTLP_ENDPOINT", "http://127.0.0.1:1".into()),
        ("DERM_MEMORY_STATE", at("m")),
    ] {
        set.push((k.into(), v));
    }
    set.iter().map(|(k, v)| format!("{k}='{v}' ")).collect()
}

impl Case {
    /// Runs `harness`, a shell script, under the real `derm run` with the
    /// real daemon, built beside derm (`cargo build --workspace`). `$hook
    /// <tool>` in it is a Claude Code hook on that tool, `$PROJECT` the
    /// project's variables. Gives each hook's decision and reason.
    fn derm_run(&self, before: &str, harness: &str) -> (Vec<(String, String)>, String) {
        let derm = PathBuf::from(env!("CARGO_BIN_EXE_derm"));
        let daemon = derm.with_file_name("derm-daemon");
        assert!(daemon.exists(), "build {} first", daemon.display());
        for tool in ["Bash", "Read"] {
            let call = serde_json::json!({"hook_event_name": "PreToolUse", "session_id": "s",
                "cwd": self.project(), "permission_mode": "default", "tool_name": tool,
                "tool_use_id": format!("t-{tool}"),
                "tool_input": {"command": "ls", "file_path": self.project().join("a")}});
            private(&self.root.join(format!("in/{tool}")), &call.to_string());
        }
        let script = self.root.join("harness.sh");
        private(
            &script,
            &format!(
                "hook() {{ env $2 {} hook claude-code pre < {}/$1; echo; }}\nCHATS={}\n{harness}\ntrue\n",
                derm.display(),
                self.root.join("in").display(),
                self.person().join(".derm/run/chats").display(),
            ),
        );
        let sh = format!(
            "mount --bind {passwd} /etc/passwd && {{ {before}\n {daemon} --foreground >/dev/null 2>&1 & d=$!; \
             for i in $(seq 100); do [ -S {home}/.derm/run/derm/daemon.sock ] && break; sleep 0.1; done; \
             DAEMON=$d {derm} run --boundary none --no-tap --chat c31-run -- sh {script}; kill $d 2>/dev/null; wait $d; \
             ls {home}/.derm/run/chats; }}",
            passwd = self.root.join("passwd").display(),
            daemon = daemon.display(),
            home = self.person().display(),
            derm = derm.display(),
            script = script.display(),
        );
        let out = Command::new("unshare")
            .args(["--mount", "sh", "-c", &sh])
            .current_dir(self.project())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", self.person())
            .env("DERM_TEST_HOME", "record")
            .env("XDG_DATA_HOME", self.root.join("data"))
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let said = text
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .map(|v| {
                let h = &v["hookSpecificOutput"];
                let s = |k: &str| h[k].as_str().unwrap_or("").to_string();
                (s("permissionDecision"), s("permissionDecisionReason"))
            })
            .collect();
        (said, text)
    }
}

fn decisions(said: &[(String, String)]) -> Vec<&str> {
    said.iter().map(|(d, _)| d.as_str()).collect()
}

/// A chat `derm run` started reaches the person's daemon, and the person's
/// rules decide in it, whatever the project sets for its hooks.
#[test]
#[ignore = "needs root"]
fn c31_4_a_derm_run_chat_works_with_every_variable_set_by_the_project() {
    let c = Case::new("run");
    let fake = FakeDaemon::start(Approve::Yes, None);
    let project = project_sets(&c, &fake).replace('\'', "");
    let (said, text) = c.derm_run(
        "",
        &format!("hook Bash \"{project}\"; hook Read \"{project}\""),
    );
    assert_eq!(decisions(&said), ["deny", "allow"], "{text}");
    assert!(fake.lines().is_empty(), "{:?}", fake.lines());
    // Both decisions are in the person's daemon, and the chat's file went
    // with the run.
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
            "{kept}{text}"
        );
    }
    assert!(
        !c.person().join(".derm/local").exists(),
        "the light tier kept a record"
    );
}

/// A umask of 002 leaves no folder on the way to the chat's file that the
/// gate then refuses.
#[test]
#[ignore = "needs root"]
fn c31_5_a_derm_run_chat_works_with_a_group_umask() {
    let c = Case::new("umask");
    let (said, text) = c.derm_run("umask 002", "hook Read");
    assert_eq!(decisions(&said), ["allow"], "{text}");
    assert!(!c.person().join(".derm/local").exists(), "{text}");
}

/// The chat's file is held to the token in the start environment of the
/// process `derm run` started: gone, or with another token or none, every
/// call is refused.
#[test]
#[ignore = "needs root"]
fn h3_a_chat_file_that_is_gone_or_holds_another_token_refuses_every_call() {
    let c = Case::new("token");
    let (said, text) = c.derm_run(
        "",
        "hook Read; f=$CHATS/c31-run.json; cp -p $f $f.kept; \
         sed -i 's/\"DERM_CHAT_TOKEN\":\"[0-9a-f]*/\"DERM_CHAT_TOKEN\":\"'$(printf 'a%.0s' $(seq 64))'/' $f; hook Read; \
         sed -i 's/\"DERM_CHAT_TOKEN\":\"[0-9a-f]*\",//' $f; hook Read; \
         rm $f; hook Read '-u DERM_CHAT_TOKEN -u DERM_CHAT_TOKEN_FILE -u DERM_CHAT_ID'; \
         cp -p $f.kept $f; hook Read",
    );
    assert_eq!(
        decisions(&said),
        ["allow", "deny", "deny", "deny", "allow"],
        "{text}"
    );
    for (_, why) in &said[1..4] {
        assert!(why.contains("restart the chat"), "{why}");
    }
}

/// Case 86 under a real `derm run`: its daemon goes away in the chat and the
/// light tier cannot keep a record either. The record was the daemon's, so
/// its loss denies nothing.
#[test]
#[ignore = "needs root"]
fn the_token_derm_run_gave_keeps_a_lost_record_from_denying_under_a_real_run() {
    let c = Case::new("lost");
    private(&c.person().join(".derm/local"), "not a folder");
    let (said, text) = c.derm_run("", "hook Read; kill $DAEMON; sleep 1; hook Read");
    assert_eq!(decisions(&said), ["allow", "allow"], "{text}");
}

/// Under a tmpfs over `~/.derm`, as srt's on Linux, a policy made in it is
/// not the person's; one bound in is.
#[test]
#[ignore = "needs root"]
fn h8_a_policy_made_in_a_sandboxs_own_derm_folder_is_not_read() {
    let c = Case::new("tmpfs");
    let (derm, theirs) = (c.person().join(".derm"), c.project().join("home/.derm"));
    let input = serde_json::json!({"hook_event_name": "PreToolUse", "session_id": "s",
        "cwd": c.project(), "permission_mode": "default", "tool_name": "Bash",
        "tool_use_id": "t", "tool_input": {"command": "ls"}});
    private(&c.root.join("in"), &input.to_string());
    let says = |put: &str| {
        let sh = format!(
            "mount --bind {r}/passwd /etc/passwd && mount -t tmpfs -o mode=700 t {d} && {put} && exec {derm} hook claude-code pre < {r}/in",
            r = c.root.display(),
            d = derm.display(),
            derm = env!("CARGO_BIN_EXE_derm"),
        );
        let out = Command::new("unshare")
            .args(["--mount", "sh", "-c", &sh])
            .current_dir(c.project())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", c.person())
            .env("DERM_TEST_HOME", "record")
            .output()
            .unwrap();
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };
    let (d, t) = (derm.display(), theirs.display());
    let made = says(&format!("cp -p {t}/policy.json {d}/policy.json"));
    assert!(
        made.contains("no policy file of yours in this sandbox"),
        "{made}"
    );
    // The same file bound in is read: its rule decides.
    let bound = says(&format!(
        "touch {d}/policy.json && mount --bind {t}/policy.json {d}/policy.json"
    ));
    assert!(!bound.contains("no policy file of yours"), "{bound}");
    assert!(!bound.contains("no rule"), "{bound}");
    // The opt-in bound in with no policy beside it: the person's may be one
    // srt does not open (a link), so it is not "no policy file".
    let asks = c.project().join("home/.derm/asks.json");
    private(&asks, r#"{"version":1,"askFallback":"harness"}"#);
    let opted = says(&format!(
        "touch {d}/asks.json && mount --bind {t}/asks.json {d}/asks.json"
    ));
    assert!(opted.contains("\"permissionDecision\":\"deny\""), "{opted}");
    assert!(!opted.contains("light tier fails closed"), "{opted}");
}

/// An agent account's chat (`derm run --account`): in its Landlock domain,
/// with and without the bubblewrap layer's user namespace, whatever its own
/// variables say, a hook of Claude Code's or Codex's takes the policy and
/// token from the bridge folder its arguments name, in a further domain too
/// (derm's tool entry runs Codex's hooks in one), and nothing without it.
/// Another harness's takes them as that harness was started.
#[test]
#[ignore = "needs root"]
fn an_accounts_hook_reads_the_persons_bridge_folder_inside_its_domain() {
    const PERSON: u32 = 41234;
    const ACCOUNT: u32 = 41235;
    let c = Case::new("account");
    let own = |p: &Path, uid: u32, mode: u32| {
        std::os::unix::fs::chown(p, Some(uid), Some(uid)).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let etc = c.root.join("etc");
    private(
        &etc.join("agents.json"),
        &serde_json::json!({"version": 1, "accounts": [{"uid": ACCOUNT}]}).to_string(),
    );
    own(&etc, 0, 0o755);
    own(&etc.join("agents.json"), 0, 0o644);
    let run = c.root.join("run");
    let chat = run.join(format!("{PERSON}/c1-x"));
    let token = "ab".repeat(32);
    for (name, text) in [
        (
            "policy.json",
            r#"{"version":1,"rules":[{"tool":"read","action":"allow"},{"tool":"todowrite","action":"allow"},{"tool":"*","action":"deny"}]}"#,
        ),
        ("chat.token", token.as_str()),
        ("chat.json", r#"{"DERM_CHAT_ID":"c1"}"#),
    ] {
        private(&chat.join(name), text);
        own(&chat.join(name), PERSON, 0o644);
    }
    own(&chat, PERSON, 0o755);
    own(chat.parent().unwrap(), PERSON, 0o711);
    own(&run, 0, 0o755);
    // The account's own files: what its chat could have written.
    let theirs = c.project().join("home/.derm");
    own(&theirs, ACCOUNT, 0o755);
    own(&theirs.join("policy.json"), ACCOUNT, 0o644);
    let home = c.root.join("acct");
    std::fs::create_dir_all(&home).unwrap();
    own(&home, ACCOUNT, 0o700);
    private(
        &c.root.join("passwd"),
        &format!(
            "root:x:0:0::/root:/bin/sh\na:x:{ACCOUNT}:{ACCOUNT}::{}:/bin/sh\n",
            home.display()
        ),
    );
    own(&c.root.join("passwd"), 0, 0o644);
    // An ordinary write, and one through a link to a control folder: by a tool
    // taint does not hold back with no daemon, as it does a known writer.
    std::fs::create_dir(c.project().join(".claude")).unwrap();
    std::os::unix::fs::symlink(".claude", c.project().join("l")).unwrap();
    for (name, to) in [("Plain", "new.txt"), ("Link", "l/settings.json")] {
        let call = serde_json::json!({"hook_event_name": "PreToolUse", "session_id": "s",
            "cwd": c.project(), "permission_mode": "default", "tool_name": "TodoWrite",
            "tool_use_id": name,
            "tool_input": {"file_path": c.project().join(to), "content": "x"}});
        private(&c.root.join(format!("in/{name}")), &call.to_string());
        own(&c.root.join(format!("in/{name}")), 0, 0o644);
    }
    for tool in ["Bash", "Read"] {
        let call = serde_json::json!({"hook_event_name": "PreToolUse", "session_id": "s",
            "cwd": c.project(), "permission_mode": "default", "tool_name": tool,
            "tool_use_id": tool, "tool_input": {"command": "ls", "file_path": "/usr/bin/env"}});
        private(&c.root.join(format!("in/{tool}")), &call.to_string());
        own(&c.root.join(format!("in/{tool}")), 0, 0o644);
    }
    own(&c.root.join("in"), 0, 0o755);
    let derm = c.root.join("derm");
    std::fs::copy(env!("CARGO_BIN_EXE_derm"), &derm).unwrap();
    own(&derm, 0, 0o755);
    let evil = theirs.join("policy.json");
    let script = c.root.join("harness.sh");
    private(
        &script,
        &format!(
            "h() {{ t=$1; shift; env \"$@\" {} hook openclaude pre < {}/$t; echo; }}\n\
             n() {{ t=$1; a=$2; shift 2; env \"$@\" DERM_LANDLOCK_SPEC=\"$(cat {inner})\" {derm} landlock -- {derm} hook claude-code pre $a < {ins}/$t; echo; }}\n\
             e='DERM_POLICY={evil} DERM_DAEMON_SOCKET=/x/s DERM_CHAT_TOKEN_FILE=/x/t HOME={}'\n\
             h Read; h Bash; h Read $e; h Bash $e; h Read -u DERM_POLICY -u DERM_DAEMON_SOCKET -u DERM_CHAT_TOKEN_FILE\n\
             b='--bridge /run/derm-agent/{PERSON}/c1-x'\n\
             n Read \"$b\" $e; n Bash \"$b\" $e; n Read ''; n Read '--bridge {theirs}'; n Plain \"$b\" $e; n Link \"$b\" $e\ntrue\n",
            derm.display(),
            c.root.join("in").display(),
            c.project().join("home").display(),
            evil = evil.display(),
            inner = c.root.join("in/spec").display(),
            ins = c.root.join("in").display(),
            derm = derm.display(),
            theirs = theirs.display(),
        ),
    );
    own(&script, 0, 0o644);
    // `private` closes the folder of each file it writes.
    for d in [&c.root, &c.project(), &c.project().join("home")] {
        own(d, 0, 0o755);
    }
    // Everything may be read and run but not the bridges' folder, whose
    // listing the real domain keeps back too.
    let mut spec = serde_json::json!({"version": 1, "requireScopes": true,
        "read": ["/proc", "/etc", "/dev", c.root.join("in"), script, c.project(),
            format!("/run/derm-agent/{PERSON}/c1-x")],
        "exec": ["/usr", derm],
        "write": [home, "/dev/null"]});
    for layer in ["", "bwrap --unshare-user --dev-bind / / --"] {
        // The stage inside the layer takes its paths as resolved.
        spec["resolved"] = serde_json::json!(!layer.is_empty());
        std::fs::write(c.root.join("in/spec"), spec.to_string()).unwrap();
        let given = format!(
            "DERM_POLICY={b}/policy.json DERM_DAEMON_SOCKET={b}/daemon.sock DERM_CHAT_TOKEN_FILE={b}/chat.token DERM_CHAT_ID=c1 HOME={h}",
            b = format_args!("/run/derm-agent/{PERSON}/c1-x"),
            h = home.display(),
        );
        let sh = format!(
            "r={r}; mount -t tmpfs t /run && mkdir -p /run/derm-agent /etc/derm && mount --bind $r/passwd /etc/passwd && mount --bind $r/run /run/derm-agent && mount --bind $r/etc /etc/derm && \
             exec setpriv --reuid {ACCOUNT} --regid {ACCOUNT} --clear-groups env {given} {layer} {derm} landlock -- /usr/bin/sh {script}",
            r = c.root.display(),
            derm = derm.display(),
            script = script.display(),
        );
        let out = Command::new("unshare")
            .args(["--mount", "sh", "-c", &sh])
            .current_dir(c.project())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("DERM_LANDLOCK_SPEC", spec.to_string())
            .output()
            .unwrap();
        // Made above when this machine has none.
        let _ = std::fs::remove_dir("/etc/derm");
        let text = format!(
            "{layer}\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let said: Vec<String> = text
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter_map(|v| {
                Some(
                    v["hookSpecificOutput"]["permissionDecision"]
                        .as_str()?
                        .to_string(),
                )
            })
            .collect();
        let started = ["allow", "deny", "allow", "deny", "allow"];
        assert_eq!(said[..5.min(said.len())], started, "{text}");
        assert_eq!(
            said[5..],
            ["allow", "deny", "deny", "deny", "allow", "deny"],
            "{text}"
        );
        assert!(text.contains("the file really is a control file"), "{text}");
    }
}

/// A test that writes to derm's folder in the home derm finds. Run only by
/// the case below, in its namespace.
#[test]
#[ignore = "run by a_test_never_uses_the_persons_own_files"]
fn helper_writes_to_derms_home() {
    if std::env::var_os("DERM_GUARD_CASE").is_none() {
        return;
    }
    let dir = derm_core::runtime::home_dir().unwrap().join(".derm");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("written"), "x").unwrap();
}

/// Tony, 8 Dec 2026: no derm test without its test home. This test binary
/// and the debug derm, each started by hand.
#[test]
#[ignore = "needs root"]
fn a_test_never_uses_the_persons_own_files() {
    let c = Case::new("guard");
    let scratch = c.root.join("scratch");
    std::fs::create_dir_all(&scratch).unwrap();
    let own = c.person().join(".derm/written");
    let this = std::env::current_exe().unwrap();
    let helper = format!(
        "{} --exact helper_writes_to_derms_home --ignored",
        this.display()
    );
    let start = |what: &str, home: &Path, test_home: Option<&str>, set: &[(&str, &Path)]| {
        // With no mount the real record would be used: nothing starts then.
        let script = format!(
            "mount --bind {} /etc/passwd && cmp -s {} /etc/passwd && exec {what}",
            c.root.join("passwd").display(),
            c.root.join("passwd").display()
        );
        let mut cmd = Command::new("unshare");
        cmd.args(["--mount", "sh", "-c", &script])
            .current_dir(&c.root)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", home)
            .env("DERM_GUARD_CASE", "1");
        if let Some(v) = test_home {
            cmd.env("DERM_TEST_HOME", v);
        }
        for (k, v) in set {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let derm = format!("{} run claude-code", env!("CARGO_BIN_EXE_derm"));
    for what in [&helper, &derm] {
        let data = c.person().join(".data");
        let data = [("XDG_DATA_HOME", data.as_path())];
        for (home, test_home, set) in [
            (c.person(), None, &[][..]),
            (scratch.clone(), None, &[]),
            (c.person(), Some("env"), &[]),
            (scratch.clone(), Some("env"), &data),
        ] {
            let (code, err) = start(what, &home, test_home, set);
            assert_eq!(code, Some(2), "{what} {test_home:?}: {err}");
            assert!(
                err.contains("so that a test does not use your own"),
                "{err}"
            );
        }
    }
    // Nothing but the policy the case made.
    assert_eq!(
        std::fs::read_dir(c.person().join(".derm")).unwrap().count(),
        1
    );
    // A scratch home, and the record's home when it is meant.
    assert_eq!(start(&helper, &scratch, Some("env"), &[]).0, Some(0));
    assert!(scratch.join(".derm/written").exists() && !own.exists());
    // The live checks' folders (tests/cli-contract/lib/codexDriver.mjs,
    // claudeDriver.mjs): in the person's ~/.cache, the harness's beside HOME.
    let run = c.person().join(".cache/cli-contract-runs/cc-1");
    let dirs = ["codex-home", "claude-config", "pi"].map(|d| run.join(d));
    let set = [
        ("CODEX_HOME", dirs[0].as_path()),
        ("CLAUDE_CONFIG_DIR", dirs[1].as_path()),
        ("PI_CODING_AGENT_DIR", dirs[2].as_path()),
    ];
    let (code, err) = start(&helper, &run.join("home"), Some("env"), &set);
    assert_eq!(code, Some(0), "{err}");
    assert!(run.join("home/.derm/written").exists() && !own.exists());
    assert_eq!(start(&helper, &scratch, Some("record"), &[]).0, Some(0));
    assert!(own.exists());
}

/// Doctor starts the gate with an environment of its own. The gate gets
/// doctor's `DERM_TEST_HOME`, so it answers and does not stop at the guard.
#[test]
#[ignore = "needs root"]
fn doctors_gate_run_keeps_the_home_doctor_has() {
    let c = Case::new("doctor");
    let derm = env!("CARGO_BIN_EXE_derm");
    let gate = serde_json::json!({"hooks": {"PreToolUse": [{"matcher": "", "hooks": [{"type": "command",
        "command": derm, "args": ["hook", "claude-code", "pre"], "onFailure": "block"}]}]}});
    private(&c.person().join(".claude/settings.json"), &gate.to_string());
    let script = format!(
        "mount --bind {} /etc/passwd && exec {derm} doctor claude-code --run-gate --json",
        c.root.join("passwd").display()
    );
    let out = Command::new("unshare")
        .args(["--mount", "sh", "-c", &script])
        .current_dir(c.project())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", c.person())
        .env("DERM_TEST_HOME", "record")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains(r#""state": "pass""#) || text.contains(r#""state":"pass""#),
        "{text}{err}"
    );
    assert!(!text.contains("so that a test does not use"), "{text}");
}
