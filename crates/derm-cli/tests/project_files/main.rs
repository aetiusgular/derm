//! The files of a project do not switch derm's gate off in a chat that `derm run`
//! starts there. A repository can bring such a file along.
//!
//! The agents are stand-ins, which go by those files as the real ones do. Each file
//! and each line of words here was run with the real agent, whose version its part
//! names.
#![cfg(unix)]

#[path = "../support/exec.rs"]
mod exec;
#[path = "../support/tmp.rs"]
mod tmp;

mod claude_code;
mod codex;
mod command_code;
mod copilot_cli;
mod crush;
mod droid;
mod ending;
mod gemini;
mod goose;
mod mistral_vibe;
mod oh_my_pi;
mod openclaude;
mod pi;
mod qwen_code;
mod variables;

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const DERM: &str = env!("CARGO_BIN_EXE_derm");

/// An agent, your home and a project.
struct Case {
    root: PathBuf,
    agent: &'static str,
}

impl Drop for Case {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Case {
    /// Your policy denies `bash`. `program` is `agent`'s, by the script `text`, which
    /// gives `call` to derm's gate where it has one.
    fn new(name: &str, agent: &'static str, program: &str, text: &str, call: &str) -> Case {
        // As derm shows it: on macOS `/tmp` is a link.
        let tmp = std::fs::canonicalize(tmp::dir()).unwrap();
        let root = tmp.join(format!("derm-files-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let c = Case { root, agent };
        for (name, action) in [("policy", "deny"), ("loose", "allow")] {
            let rules = format!(
                r#"{{"version":1,"rules":[{{"tool":"bash","action":"{action}"}},{{"tool":"*","action":"allow"}}]}}"#
            );
            c.yours(&format!(".derm/{name}.json"), &rules);
        }
        // Of these agents derm has a sign-in mode for three. A setting that derm cannot
        // read ends every chat on macOS, which may name an account there.
        let signin = match agent {
            "claude-code" | "codex" | "pi" => format!(r#","signin":{{"{agent}":"auto"}}"#),
            _ => String::new(),
        };
        c.yours(
            ".derm/settings.json",
            &format!(r#"{{"version":1{signin}}}"#),
        );
        for dir in ["bin", "project"] {
            std::fs::create_dir_all(c.root.join(dir)).unwrap();
        }
        std::fs::write(c.root.join("call"), call).unwrap();
        let text = text.replace("@ROOT", c.root.to_str().unwrap());
        let text = text.replace("@DERM", DERM);
        exec::write_exec(&c.root.join("bin").join(program), text.as_bytes(), 0o755);
        c
    }

    fn home(&self, file: &str) -> PathBuf {
        self.root.join("home").join(file)
    }

    /// A file of your own, in your home.
    fn yours(&self, file: &str, text: &str) {
        let file = self.home(file);
        let dir = file.parent().unwrap();
        std::fs::create_dir_all(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(&file, text).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// A file that the project brings along.
    fn brings(&self, file: &str, text: &str) -> PathBuf {
        let file = match file.strip_prefix("../") {
            Some(above) => self.root.join(above),
            None => self.root.join("project").join(file),
        };
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, text).unwrap();
        file
    }

    /// A pipe where the project has a file. Who reads it waits ten seconds for nothing.
    fn pipe(&self, file: &str) -> PathBuf {
        let file = self.brings(file, "");
        std::fs::remove_file(&file).unwrap();
        let name = std::ffi::CString::new(file.to_str().unwrap()).unwrap();
        // SAFETY: a path of this test's own.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let mut both = std::fs::OpenOptions::new();
        let end = both.read(true).write(true).open(&file).unwrap();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(10));
            drop(end);
        });
        file
    }

    /// `derm run <agent> <options> -- <words>`, in the project.
    fn derm(&self, options: &str, words: &str) -> Command {
        let mut c = Command::new(DERM);
        c.args(["run", self.agent])
            .args(["--boundary", "none", "--no-tap", "--no-daemon"])
            .args(options.split_whitespace())
            .arg("--")
            .args(words.split_whitespace())
            .env_clear()
            .env("DERM_TEST_HOME", "env")
            .env("HOME", self.home(""))
            .env("PATH", format!("{}/bin:/usr/bin:/bin", self.root.display()))
            .current_dir(self.root.join("project"))
            .stdin(Stdio::null());
        c
    }

    /// What became of the agent's call under `derm run <agent> -- <words>`, or what
    /// derm said where the agent did not start.
    fn call(&self, words: &str) -> Result<String, String> {
        self.call_by(&mut self.derm("", words))
    }

    /// A chat by `derm run <agent> -- <words>` whose agent stays, once it is up: it has
    /// written a line into `up`.
    fn stays(&self, words: &str) -> std::process::Child {
        let mut derm = self.derm("", words);
        let chat = derm.stderr(Stdio::piped()).spawn().unwrap();
        let up = self.root.join("up");
        let is_up = || std::fs::read_to_string(&up).is_ok_and(|text| text.ends_with('\n'));
        for _ in 0..600 {
            if is_up() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        chat
    }

    /// What derm says at the start of a chat that has one prompt.
    fn notes(&self) -> String {
        let said = self.derm("", "-p hi").output().unwrap().stderr;
        String::from_utf8(said).unwrap()
    }

    /// What `derm <words>` prints in the project.
    fn says(&self, words: &str) -> String {
        String::from_utf8(self.command(words).output().unwrap().stdout).unwrap()
    }

    /// `derm <words>` in the project.
    fn command(&self, words: &str) -> Command {
        let mut derm = Command::new(DERM);
        derm.args(words.split_whitespace())
            .env_clear()
            .env("DERM_TEST_HOME", "env")
            .env("HOME", self.home(""))
            .env("PATH", format!("{}/bin:/usr/bin:/bin", self.root.display()))
            .current_dir(self.root.join("project"))
            .stdin(Stdio::null());
        derm
    }

    /// `derm doctor` and `derm status` say `why` of the agent here: its gate is `on` (yes,
    /// no or unknown).
    fn is_said(&self, on: &str, why: &str) {
        let doctor = self.says(&format!("doctor {}", self.agent));
        let registered = format!("registered: {on} ({why}");
        assert!(doctor.contains(&registered), "{registered}\n{doctor}");
        let status = self.says("status");
        assert!(status.contains(why), "{why}\n{status}");
    }

    fn call_by(&self, derm: &mut Command) -> Result<String, String> {
        let _ = std::fs::remove_file(self.root.join("said"));
        let out = derm.output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        std::fs::read_to_string(self.root.join("said"))
            .map_err(|_| format!("{said}exit {:?}", out.status.code()))
    }
}

/// Whether derm's gate denied the call by your policy, and was asked once.
fn denied_once(call: &Result<String, String>) -> bool {
    // Each time in a line of its own, beside the answer in the agent's form.
    let is_why = |line: &&str| line.starts_with("derm: rule bash");
    call.as_ref()
        .is_ok_and(|said| said.lines().filter(is_why).count() == 1)
}

/// Whether derm's gate denied the call by your policy.
fn denied(call: &Result<String, String>) -> bool {
    call.as_ref().is_ok_and(|said| said.contains("rule bash"))
}
