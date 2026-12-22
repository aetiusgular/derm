//! A person's home and project for the open mode's tests (`open_default.rs`,
//! `open_mode.rs`, `open_asks.rs`): the files `contracts/fixtures/policy/
//! open.json` names, a policy and a mode file, and derm run in them as a
//! harness runs it (`derm gate serve`, `derm hook`). The scratch folder is
//! Cargo's own for integration tests, not the temp folder: a home under
//! `/tmp` would make every path in it a temp path.
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::{json, Value};

pub const OPEN: &str = include_str!("../../../../contracts/fixtures/policy/open.json");
pub const MODE: &str = r#"{"version":1,"mode":"open"}"#;
/// A call every older preset and an allow-all policy ask about (`$(`), and
/// the open mode runs and records: whether the mode is in force.
pub const PROBE: &str = "echo \"$(date)\"";

pub fn fixture(text: &str) -> Value {
    serde_json::from_str(text).expect("fixture parses")
}

/// open.json's policy.
pub fn policy() -> Value {
    fixture(OPEN)["policy"].clone()
}

/// The open mode works at all: a test of what turns it off means nothing
/// without this.
pub fn must_work() {
    assert_eq!(Person::open().probe(), "allow", "open mode is missing");
}

pub fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

pub struct Person {
    pub root: PathBuf,
    pub home: PathBuf,
    pub project: PathBuf,
}

impl Drop for Person {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Person {
    /// open.json's files, and no policy.
    pub fn new() -> Person {
        Person::under(Path::new(env!("CARGO_TARGET_TMPDIR")))
    }

    pub fn under(folder: &Path) -> Person {
        static N: AtomicU32 = AtomicU32::new(0);
        let root = folder.join(format!(
            "open-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let p = Person {
            home: root.join("home"),
            project: root.join("home/work/proj"),
            root,
        };
        std::fs::create_dir_all(&p.project).unwrap();
        chmod(&p.home, 0o700);
        for f in fixture(OPEN)["tree"].as_array().unwrap() {
            let path = PathBuf::from(p.fill(f["path"].as_str().unwrap()));
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            match f["link"].as_str() {
                Some(to) => std::os::unix::fs::symlink(p.fill(to), &path).unwrap(),
                None => std::fs::write(&path, f["text"].as_str().unwrap()).unwrap(),
            }
        }
        p
    }

    /// With open.json's policy and the mode file: the open mode.
    pub fn open() -> Person {
        Person::new().opened()
    }

    pub fn opened(self) -> Person {
        let p = self;
        p.derm_file("policy.json", &policy().to_string());
        p.derm_file("mode.json", MODE);
        p
    }

    /// `~/.derm/<name>`, the person's alone.
    pub fn derm_file(&self, name: &str, text: &str) -> PathBuf {
        let dir = self.home.join(".derm");
        std::fs::create_dir_all(&dir).unwrap();
        chmod(&dir, 0o700);
        let to = dir.join(name);
        std::fs::write(&to, text).unwrap();
        chmod(&to, 0o600);
        to
    }

    pub fn fill(&self, s: &str) -> String {
        // `${HOME}` is the shell's.
        s.split("${HOME}")
            .map(|t| {
                t.replace("{PROJECT}", &self.project.to_string_lossy())
                    .replace("{HOME}", &self.home.to_string_lossy())
            })
            .collect::<Vec<_>>()
            .join("${HOME}")
    }

    pub fn fill_all(&self, v: &Value) -> Value {
        match v {
            Value::String(s) => json!(self.fill(s)),
            Value::Array(a) => a.iter().map(|x| self.fill_all(x)).collect(),
            Value::Object(o) => o
                .iter()
                .map(|(k, x)| (k.clone(), self.fill_all(x)))
                .collect::<serde_json::Map<_, _>>()
                .into(),
            other => other.clone(),
        }
    }

    /// derm as a harness of this person's starts it: nothing of the test's
    /// own environment but `PATH`.
    pub fn derm(&self, cwd: &Path) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_derm"));
        c.env_clear()
            .env("DERM_TEST_HOME", "env")
            .env("HOME", &self.home)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    pub fn serve(&self, agent: &str, cwd: &Path) -> Serve {
        self.serve_with(agent, cwd, &[])
    }

    pub fn serve_with(&self, agent: &str, cwd: &Path, env: &[(&str, &str)]) -> Serve {
        let mut c = self.derm(cwd);
        c.args(["gate", "serve", "--agent", agent])
            .stderr(Stdio::null());
        for (k, v) in env {
            c.env(k, v);
        }
        let mut child = c.spawn().unwrap();
        let stdin = child.stdin.take().unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        let mut s = Serve {
            child,
            stdin,
            out,
            n: 0,
        };
        let hello = s.ask(json!({"op": "hello", "agent": agent, "protocol": 1}));
        assert_eq!(hello["ok"], true, "{hello}");
        s
    }

    /// One `derm hook` run: exit code, stdout, stderr.
    pub fn hook(
        &self,
        agent: &str,
        event: &str,
        input: &Value,
        env: &[(&str, &str)],
    ) -> (i32, String, String) {
        self.hook_text(agent, event, &input.to_string(), env)
    }

    /// [`Person::hook`] with the input as text already.
    pub fn hook_text(
        &self,
        agent: &str,
        event: &str,
        input: &str,
        env: &[(&str, &str)],
    ) -> (i32, String, String) {
        let mut c = self.derm(&self.project);
        c.args(["hook", agent, event]);
        for (k, v) in env {
            c.env(k, v);
        }
        let mut child = c.spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// Whether the open mode is in force: what Pi's gate says to [`PROBE`],
    /// in a chat of its own.
    pub fn probe(&self) -> String {
        self.serve("pi", &self.project).probe()
    }
}

/// `derm gate serve` (`contracts/gate-serve.md`), as derm's plugins drive it.
pub struct Serve {
    child: Child,
    stdin: ChildStdin,
    out: BufReader<ChildStdout>,
    n: u64,
}

impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Serve {
    pub fn ask(&mut self, mut request: Value) -> Value {
        self.n += 1;
        request["id"] = json!(self.n);
        writeln!(self.stdin, "{request}").unwrap();
        let mut line = String::new();
        self.out.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?} to {request}"))
    }

    pub fn call(&mut self, chat: &str, call: &Value) -> Value {
        let mut c = call.clone();
        c["chat"] = json!(chat);
        c["toolUseId"] = json!(format!("t{}", self.n));
        c
    }

    pub fn decide(&mut self, call: &Value) -> Value {
        let got = self.ask(json!({"op": "decide", "call": call}));
        assert_eq!(got["ok"], true, "{got}");
        got
    }

    /// The person's answer to an ask, as the plugin passes it on
    /// (`contracts/gate-serve.md` 2.2 and `record`): derm's approver's, or,
    /// with none, the one at the harness's own prompt, which the plugin
    /// records.
    pub fn answer(&mut self, call: &Value, answer: &Value, yes: bool) {
        let said = if yes { "allow" } else { "deny" };
        let got =
            self.ask(json!({"op": "approve", "call": call, "answer": answer, "canAsk": true, "terminal": true}));
        if got["kind"] != "harness" {
            assert_eq!(got["kind"], said, "{got}");
            return;
        }
        let label = if yes { "ask_accept" } else { "ask_reject" };
        let got = self.ask(
            json!({"op": "record", "call": call, "answer": answer, "decision": said, "label": label}),
        );
        assert_eq!(got["ok"], true, "{got}");
    }

    pub fn probe(&mut self) -> String {
        let call = self.call(
            "probe",
            &json!({"tool": "bash", "input": {"command": PROBE}}),
        );
        let got = self.decide(&call);
        got["action"].as_str().unwrap().to_string()
    }
}
