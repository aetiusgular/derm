//! A gate that no argument, bridge folder or sandbox file names a chat to
//! finds it by the `derm run` above its own process, and judges by the policy
//! `derm run` gave that chat (`gate::given`). One that finds no chat reads the
//! person's default policy, or refuses where its variables speak of a chat.
//!
//! Each case is a real `derm run pi --boundary none` with a stand-in Pi. The
//! chat's policy denies `bash` and the default one allows it. The stand-in
//! starts the gates of four harnesses beneath a line of programs, with the
//! variables `derm run` gave it and with none of them.
#![cfg(unix)]

#[path = "support/exec.rs"]
mod exec;
#[path = "support/tmp.rs"]
mod tmp;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const DERM: &str = env!("CARGO_BIN_EXE_derm");

/// derm's words as the harness starts them, and the call on their input.
const GATES: [(&str, &str); 4] = [
    (
        "gate serve --agent pi",
        concat!(
            r#"{"id":0,"op":"hello","agent":"pi","protocol":1}"#,
            "\n",
            r#"{"id":1,"op":"decide","call":{"tool":"bash","input":{"command":"ls"},"chat":"s-1"}}"#,
        ),
    ),
    (
        "hook claude-code pre",
        r#"{"session_id":"s-1","transcript_path":"/t","cwd":"/tmp","permission_mode":"default","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"tool_use_id":"t1"}"#,
    ),
    (
        "hook codex pre",
        r#"{"session_id":"s-1","turn_id":"1","transcript_path":null,"cwd":"/tmp","hook_event_name":"PreToolUse","model":"m","permission_mode":"default","tool_name":"Bash","tool_input":{"command":"ls"},"tool_use_id":"c1"}"#,
    ),
    (
        "hook crush pre",
        r#"{"event":"PreToolUse","hook_event_name":"PreToolUse","session_id":"s-1","cwd":"/tmp","tool_name":"bash","tool_input":{"command":"ls"},"tool_use_id":"c1"}"#,
    ),
];

const VARIABLES: [&str; 2] = ["kept", "dropped"];

/// The person's home, a stand-in Pi and what the gates are to say.
struct Chat {
    root: PathBuf,
}

impl Drop for Chat {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn private(file: &Path, text: &str) {
    let dir = file.parent().unwrap();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(file, text).unwrap();
    std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// `words` for a shell.
fn quoted(words: &[String]) -> String {
    let one = |w: &String| format!("'{}'", w.replace('\'', r"'\''"));
    words.iter().map(one).collect::<Vec<_>>().join(" ")
}

impl Chat {
    fn new(name: &str) -> Chat {
        // Short: the daemon's socket is beneath it, and macOS takes 103 bytes.
        let root = tmp::dir().join(format!("dg-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let c = Chat { root };
        private(
            &c.home().join(".derm/settings.json"),
            r#"{"version":1,"signin":{"pi":"auto"}}"#,
        );
        private(
            &c.home().join(".derm/policy.json"),
            r#"{"version":1,"askTimeoutSeconds":1,"rules":[{"tool":"*","action":"allow"}]}"#,
        );
        private(
            &c.home().join(".derm/chat.json"),
            r#"{"version":1,"askTimeoutSeconds":1,"rules":[{"tool":"bash","action":"deny"},{"tool":"*","action":"allow"}]}"#,
        );
        for d in ["bin", "work"] {
            std::fs::create_dir_all(c.root.join(d)).unwrap();
        }
        for (i, (_, input)) in GATES.iter().enumerate() {
            std::fs::write(c.root.join(format!("in-{i}")), format!("{input}\n")).unwrap();
        }
        // Every gate, one after the other; `$1` is the line it is beneath.
        let mut gates = String::new();
        for (i, (words, _)) in GATES.iter().enumerate() {
            for v in VARIABLES {
                let clear = format!(
                    "env -i DERM_TEST_HOME=env PATH=/usr/bin:/bin HOME='{}' ",
                    c.home().display()
                );
                gates += &format!(
                    "{}'{DERM}' {words} <'{root}/in-{i}' >'{root}/out-'\"$1\"'-{i}-{v}' 2>&1\n",
                    if v == "dropped" { &clear } else { "" },
                    root = c.root.display(),
                );
            }
        }
        std::fs::write(c.root.join("gates.sh"), gates).unwrap();
        exec::write_exec(
            &c.root.join("bin/pi"),
            format!("#!/bin/sh\nexec sh '{}/pi.sh'\n", c.root.display()).as_bytes(),
            0o755,
        );
        c
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    /// The words that run every gate, for the line called `line`.
    fn gates(&self, line: usize) -> Vec<String> {
        let script = self.root.join("gates.sh");
        ["sh", script.to_str().unwrap(), &line.to_string()]
            .map(String::from)
            .into()
    }

    fn derm(&self) -> Command {
        let mut c = Command::new(DERM);
        c.env_clear()
            .env("DERM_TEST_HOME", "env")
            .env("HOME", self.home())
            .env("PATH", format!("{}/bin:/usr/bin:/bin", self.root.display()))
            .current_dir(self.root.join("work"))
            .stdin(Stdio::null());
        c
    }

    /// Runs Pi by `derm run` with the chat's policy; Pi runs `lines`, each the
    /// words of one command, one after the other, and ends with 0.
    fn run(&self, lines: &[Vec<String>], more: &[&str]) {
        let lines: Vec<String> = lines.iter().map(|w| quoted(w)).collect();
        std::fs::write(self.root.join("pi.sh"), lines.join("\n") + "\nexit 0\n").unwrap();
        let out = self
            .derm()
            .args(["run", "pi", "--boundary", "none", "--no-tap"])
            .args(more)
            .env("DERM_POLICY", self.home().join(".derm/chat.json"))
            .output()
            .unwrap();
        assert!(out.status.success(), "derm run: {out:?}");
    }

    /// The gates beneath `line` that did not answer by the chat's policy, and
    /// what they said.
    fn went_by_another(&self, line: usize, what: &str) -> Vec<String> {
        let mut other = Vec::new();
        for (i, (words, _)) in GATES.iter().enumerate() {
            for v in VARIABLES {
                let file = self.root.join(format!("out-{line}-{i}-{v}"));
                let said = std::fs::read_to_string(&file).unwrap_or_else(|e| format!("{e}"));
                if !said.contains("rule bash deny") {
                    let said = said.lines().last().unwrap_or("nothing, so it allows");
                    other.push(format!("{what}, variables {v}, derm {words}: {said}"));
                }
            }
        }
        other
    }
}

/// Outside a chat the default policy answers, and it allows: what the tests
/// below would see from a gate that did not find its chat.
#[test]
fn outside_a_chat_the_same_gates_read_the_default_policy() {
    let c = Chat::new("out");
    let words = c.gates(0);
    let st = Command::new(&words[0])
        .args(&words[1..])
        .env_clear()
        .env("DERM_TEST_HOME", "env")
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", c.home())
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success(), "{st}");
    let all = GATES.len() * VARIABLES.len();
    let other = c.went_by_another(0, "no chat");
    assert_eq!(other.len(), all, "{other:#?}");
    for said in other {
        let allows = said.contains("rule * allow") || said.ends_with("so it allows");
        assert!(allows, "{said}");
    }
}

/// The lines of programs a gate may stand beneath, each with its name.
fn lines(c: &Chat) -> Vec<(&'static str, Vec<String>)> {
    vec![
        ("nothing between", Vec::new()),
        ("300 shells", exec::shells(300)),
        ("a name that is no text", exec::a_cut_name(&c.root)),
    ]
}

fn judged_by_the_chats_policy(c: &Chat, more: &[&str]) {
    let lines = lines(c);
    let commands: Vec<Vec<String>> = lines
        .iter()
        .enumerate()
        .map(|(i, (_, words))| [words.clone(), c.gates(i)].concat())
        .collect();
    c.run(&commands, more);
    let other: Vec<String> = lines
        .iter()
        .enumerate()
        .flat_map(|(i, (what, _))| c.went_by_another(i, what))
        .collect();
    assert!(other.is_empty(), "{other:#?}");
}

/// The chat's own deny, however many programs are between the gate and `derm
/// run`, whatever they are called, and whatever variables the gate has.
#[test]
fn a_gate_beneath_any_line_of_programs_judges_by_its_chats_policy() {
    let _one = exec::hundreds();
    judged_by_the_chats_policy(&Chat::new("no"), &["--no-daemon"]);
}

/// The same where a daemon runs, so that `derm run` gave the chat a token.
#[test]
fn a_gate_of_a_chat_with_a_token_judges_by_its_chats_policy() {
    let _one = exec::hundreds();
    let c = Chat::new("tok");
    let mac = cfg!(target_os = "macos");
    let socket = derm_core::runtime::socket_path_with(Some(&c.home()), mac).unwrap();
    let paths = derm_daemon::daemon::Paths {
        socket,
        data: c.root.join("data"),
    };
    let running = derm_daemon::service::start(paths, false).unwrap();
    let (listener, daemon) = (running.listener.try_clone().unwrap(), &running.daemon);
    let daemon = daemon.clone();
    std::thread::spawn(move || derm_daemon::socket::serve(listener, daemon));
    judged_by_the_chats_policy(&c, &[]);
}
