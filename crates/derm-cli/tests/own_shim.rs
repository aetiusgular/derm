//! derm never starts its own shim. `derm setup` writes one per agent in
//! `~/.derm/bin`, and docs/install/setup.md puts that folder first on `PATH`.
//! `derm run pi --boundary none` then found `~/.derm/bin/pi`, which ran `derm
//! run pi --`: a second derm run, without the flags typed. It asked about the
//! boundary again, then for a sign-in nobody was there to allow.
//!
//! The shims here are written by `derm setup` itself. The agents are
//! stand-ins. The daemon, where a test has one, is the real one, in this
//! process.
#![cfg(unix)]

use std::cell::Cell;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use derm_daemon::activity::store::ActivityLog;
use derm_daemon::daemon::Daemon;
use serde_json::Value;

// Stand-ins written from a child (rules case 154).
#[path = "support/exec.rs"]
mod exec;
#[path = "support/tmp.rs"]
mod tmp;

const DERM: &str = env!("CARGO_BIN_EXE_derm");
const TOKEN: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
/// Longer than any start here takes. A shim that finds itself has no end.
const LIMIT: Duration = Duration::from_secs(30);

#[cfg(target_os = "linux")]
const TIOCSCTTY: libc::Ioctl = libc::TIOCSCTTY;
#[cfg(not(target_os = "linux"))]
const TIOCSCTTY: libc::c_ulong = libc::TIOCSCTTY as libc::c_ulong;

/// An agent that says which process started it, and how. Bash, so that a
/// record that names the shim's `/bin/sh` shows.
const AGENT: &[u8] = b"#!/bin/bash
[ \"$1\" = --version ] && { echo 1.6.0; exit 0; }
{ echo \"by $PPID\"; echo \"chat $DERM_CHAT_ID\"; echo \"path $PATH\"; for a in \"$@\"; do echo \"arg $a\"; done; } >> \"$SEEN\"
";

/// The person has answered in advance, for a chat with no `--boundary`.
const ANSWERED: &str =
    r#"{"version":1,"boundary":{"preAnswer":"run-as-you"},"signin":{"pi":"auto"}}"#;
/// Only the sign-in: a chat started with no terminal asks for it.
const SIGNIN: &str = r#"{"version":1,"signin":{"pi":"auto"}}"#;

/// A person's home with the shims in it, a folder of agents and a project.
struct Case {
    root: PathBuf,
}

impl Drop for Case {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// What a derm started here came to.
struct Ended {
    pid: u32,
    code: Option<i32>,
    said: String,
}

impl Case {
    fn new(name: &str) -> Case {
        // A socket's path holds about 104 bytes.
        let root = tmp::dir().join(format!("derm-shims-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["home", "agents", "proj"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        for d in ["", "home"] {
            std::fs::set_permissions(root.join(d), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let c = Case { root };
        for name in ["pi", "crush", "cursor-agent", "agent"] {
            c.agent(&format!("agents/{name}"));
        }
        let e = c.typed(c.start(DERM, &c.agents(), "setup", &[]), &|line| {
            line.contains("] / ").then_some(match line {
                l if l.contains("Write the shims?") => "yes\n",
                l if l.contains("Write one?") => "none\n",
                _ => "\n",
            })
        });
        assert!(c.root.join("home/.derm/bin/pi").exists(), "{}", e.said);
        c
    }

    fn at(&self, path: &str) -> String {
        self.root.join(path).to_str().unwrap().to_string()
    }

    fn agent(&self, path: &str) {
        exec::write_exec(&self.root.join(path), AGENT, 0o755);
    }

    /// `PATH` without the shims.
    fn agents(&self) -> String {
        format!("{}:/usr/bin:/bin", self.at("agents"))
    }

    /// `PATH` as docs/install/setup.md has it.
    fn shims_first(&self) -> String {
        format!("{}:{}", self.at("home/.derm/bin"), self.agents())
    }

    fn settings(&self, json: &str) {
        let p = self.root.join("home/.derm/settings.json");
        std::fs::write(&p, json).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// The real daemon, where a derm with this home looks for it.
    fn daemon(&self) {
        let home = self.root.join("home");
        let socket =
            derm_core::runtime::socket_path_with(Some(&home), cfg!(target_os = "macos")).unwrap();
        let data = self.root.join("data");
        let log: &'static ActivityLog =
            Box::leak(Box::new(ActivityLog::start(data.join("activity"))));
        let daemon = Daemon::new(TOKEN, log, &data, false).unwrap();
        let listener = derm_daemon::socket::bind(&socket).unwrap();
        let token = socket.with_file_name("daemon.token");
        std::fs::write(&token, format!("{TOKEN}\n")).unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::thread::spawn(move || derm_daemon::socket::serve(listener, daemon));
    }

    /// Every `run.start` the daemon holds, once there are `n` and each has its
    /// `run.stop`.
    fn runs(&self, n: usize) -> Vec<Value> {
        let t = Instant::now();
        loop {
            let (mut starts, mut stops) = (Vec::new(), 0);
            let log = std::fs::read_dir(self.root.join("data/activity"));
            for f in log.into_iter().flatten().flatten() {
                let text = std::fs::read_to_string(f.path()).unwrap_or_default();
                for l in text.lines() {
                    let mut v: Value = serde_json::from_str(l).unwrap_or_default();
                    match v["event"]["kind"].as_str() {
                        Some("run.start") => starts.push(v["event"].take()),
                        Some("run.stop") => stops += 1,
                        _ => {}
                    }
                }
            }
            let whole = starts.len() >= n && starts.len() == stops;
            if whole || t.elapsed() > Duration::from_secs(10) {
                return starts;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// `program` with `line`'s words, then `more` as they are, in the
    /// project's folder, with this home and `path`.
    fn start(&self, program: &str, path: &str, line: &str, more: &[&str]) -> Command {
        let mut c = Command::new(program);
        c.args(line.split_whitespace())
            .args(more)
            .current_dir(self.root.join("proj"))
            .env_clear()
            .env("DERM_TEST_HOME", "env")
            .env("HOME", self.root.join("home"))
            .env("PATH", path)
            .env("TERM", "xterm")
            .env("SEEN", self.root.join("seen"));
        c
    }

    /// Runs `c` as a program starts it, with no terminal.
    fn started(&self, mut c: Command) -> Ended {
        let to = self.root.join("said");
        let out = File::create(&to).unwrap();
        let mut child = c
            .stdin(Stdio::null())
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .process_group(0)
            .spawn()
            .unwrap();
        let t = Instant::now();
        while child.try_wait().unwrap().is_none() {
            stop_after(&child, t);
            std::thread::sleep(Duration::from_millis(20));
        }
        Ended {
            pid: child.id(),
            code: child.wait().unwrap().code(),
            said: std::fs::read_to_string(&to).unwrap(),
        }
    }

    /// Runs `c` as a person types it, at a terminal. `answer` is given each
    /// line that waits for an answer.
    fn typed(&self, mut c: Command, answer: &dyn Fn(&str) -> Option<&'static str>) -> Ended {
        let (mut m, mut s) = (0, 0);
        // SAFETY: openpty writes two descriptors; the rest may be null.
        let r = unsafe {
            libc::openpty(
                &mut m,
                &mut s,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(r, 0, "openpty");
        // SAFETY: both are open and owned by nothing else.
        let (mut m, s) = unsafe { (File::from_raw_fd(m), OwnedFd::from_raw_fd(s)) };
        c.stdin(Stdio::from(s.try_clone().unwrap()))
            .stdout(Stdio::from(s.try_clone().unwrap()))
            .stderr(Stdio::from(s));
        // SAFETY: setsid and ioctl are async-signal-safe. derm is in its
        // terminal's foreground then, as from a shell.
        unsafe {
            c.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, TIOCSCTTY, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = c.spawn().unwrap();
        // This process's own ends of the terminal.
        drop(c);
        let (mut seen, mut answered) = (Vec::new(), 0);
        let t = Instant::now();
        let said = loop {
            let mut p = libc::pollfd {
                fd: m.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let mut buf = [0u8; 4096];
            // SAFETY: one pollfd and a short timeout.
            let n = match unsafe { libc::poll(&mut p, 1, 50) } {
                1 => m.read(&mut buf).unwrap_or(0),
                _ => 0,
            };
            seen.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&seen).into_owned();
            let line = text.rsplit('\n').next().unwrap_or("");
            if seen.len() > answered && line.ends_with(": ") {
                if let Some(a) = answer(line) {
                    m.write_all(a.as_bytes()).unwrap();
                    answered = seen.len();
                }
            }
            if n == 0 {
                if child.try_wait().unwrap().is_some() {
                    break text;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            stop_after(&child, t);
        };
        Ended {
            pid: child.id(),
            code: child.wait().unwrap().code(),
            said,
        }
    }

    /// What the agents wrote since the last look.
    fn seen(&self) -> String {
        let p = self.root.join("seen");
        let text = std::fs::read_to_string(&p).unwrap_or_default();
        let _ = std::fs::remove_file(&p);
        text
    }
}

/// Past `LIMIT`, ends `child` and what it started in its process group.
fn stop_after(child: &Child, since: Instant) {
    if since.elapsed() > LIMIT {
        // SAFETY: kill(2) on the group this child leads.
        unsafe {
            libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
        }
    }
}

/// What the agent writes when the process `by` starts it, once: `by` is the
/// derm typed, so no second one stands between them.
fn once(by: &Ended, chat: &str, path: &str, words: &[&str]) -> String {
    let words: String = words.iter().map(|w| format!("arg {w}\n")).collect();
    format!("by {}\nchat {chat}\npath {path}\n{words}", by.pid)
}

fn asks_about_the_boundary(line: &str) -> bool {
    line.contains("anything else stops")
}

#[test]
fn derm_run_starts_the_agent_and_not_derms_own_shim() {
    let c = Case::new("typed");
    c.daemon();
    let words = ["--model", "m", "a b"];
    let line = "run pi --boundary none --chat own-1 --";
    let e = c.typed(c.start(DERM, &c.shims_first(), line, &words), &|l| {
        asks_about_the_boundary(l).then_some("\n")
    });
    // One derm run, its chat's name and the words after `--` kept, and no
    // shim on the chat's PATH either.
    assert_eq!(
        c.seen(),
        once(&e, "own-1", &c.agents(), &words),
        "{}",
        e.said
    );
    assert_eq!(e.code, Some(0), "{}", e.said);
    let runs = c.runs(1);
    assert_eq!(runs.len(), 1, "{runs:#?}");
    assert_eq!(runs[0]["chatId"], "own-1");
    let d = &runs[0]["detail"];
    assert_eq!(d["boundaryChoice"]["answeredBy"], "flag", "{d}");
    // The record names the program that ran, under every boundary.
    let bash = std::fs::canonicalize("/bin/bash").unwrap();
    assert_eq!(d["harnessExe"], bash.to_str().unwrap(), "{d}");
}

#[test]
fn a_plain_command_and_derm_acp_start_the_agent_too() {
    let c = Case::new("plain");
    c.settings(SIGNIN);
    for line in [
        "run --boundary none --no-daemon --chat own-2 -- pi x",
        "acp pi --boundary none --no-daemon --chat own-2 -- x",
    ] {
        let e = c.started(c.start(DERM, &c.shims_first(), line, &[]));
        assert_eq!(
            c.seen(),
            once(&e, "own-2", &c.agents(), &["x"]),
            "{line}: {}",
            e.said
        );
    }
}

/// The chat of a command derm has no preset for keeps its `PATH`, the shims
/// with it. An agent it starts by its name then gets a chat of its own from
/// its shim, with derm's gate and tap, which the command's chat has not.
#[test]
fn an_agent_that_a_plain_command_starts_gets_a_chat_of_its_own() {
    let c = Case::new("script");
    c.daemon();
    c.settings(ANSWERED);
    let script = b"#!/bin/bash\necho \"script $PATH\" >> \"$SEEN\"\npi x\n";
    exec::write_exec(&c.root.join("proj/review.sh"), script, 0o755);
    let (all, review) = (c.shims_first(), c.at("proj/review.sh"));
    let line = "run --boundary none --chat own-3 --";
    let e = c.started(c.start(DERM, &all, line, &[&review]));
    let runs = c.runs(2);
    assert_eq!(runs.len(), 2, "{}: {runs:#?}", e.said);
    let of = |i: usize, key: &str| runs[i][key].as_str().unwrap();
    assert_eq!([of(0, "harness"), of(0, "chatId")], ["other", "own-3"]);
    assert_eq!(of(1, "harness"), "pi");
    // The agent's chat is the inner one, and it has no shim on PATH.
    let seen = c.seen();
    let agent = format!("chat {}\npath {}\narg x\n", of(1, "chatId"), c.agents());
    assert!(seen.starts_with(&format!("script {all}\nby ")), "{seen}");
    assert!(seen.ends_with(&agent), "{seen}");
}

/// `-- pi` is Pi: its command names the preset. Cursor's other name, `agent`,
/// names none, so that is a plain command, and derm looks past its shim.
#[test]
fn a_command_by_an_agents_name_is_one_derm_run() {
    let c = Case::new("byname");
    c.daemon();
    c.settings(ANSWERED);
    for (name, path) in [("pi", c.agents()), ("agent", c.shims_first())] {
        let line = "run --boundary none --chat own-5 --";
        let e = c.started(c.start(DERM, &c.shims_first(), line, &[name, "x"]));
        assert_eq!(c.seen(), once(&e, "own-5", &path, &["x"]), "{}", e.said);
    }
    let runs = c.runs(2);
    let harness: Vec<_> = runs.iter().map(|r| r["harness"].as_str()).collect();
    assert_eq!(harness, [Some("pi"), Some("other")], "{runs:#?}");
}

/// A shim is known by the line each one holds, so a link to it or a copy of
/// it in another folder is looked past too. Where there is no agent behind
/// it, there is none.
#[test]
fn a_shim_in_another_folder_is_not_the_agent() {
    let c = Case::new("copies");
    c.settings(SIGNIN);
    std::fs::create_dir(c.root.join("own")).unwrap();
    let path = format!("{}:{}", c.at("own"), c.agents());
    let derm = |line: &str| c.started(c.start(DERM, &path, line, &[]));
    let run = "run pi --boundary none --no-daemon --chat own-6";
    for linked in [true, false] {
        for name in ["pi", "crush"] {
            let shim = c.root.join("home/.derm/bin").join(name);
            let own = c.root.join("own").join(name);
            if linked {
                std::os::unix::fs::symlink(&shim, &own).unwrap();
            } else {
                std::fs::remove_file(&own).unwrap();
                exec::copy_exec(&shim, &own, 0o755);
            }
        }
        let e = derm(run);
        assert_eq!(c.seen(), once(&e, "own-6", &path, &[]), "{}", e.said);
        let found = format!("program:    {}\n", c.at("agents/pi"));
        let doctor = derm("doctor pi").said;
        assert!(doctor.contains(&found), "linked {linked}: {doctor}");
    }
    for name in ["pi", "crush"] {
        std::fs::remove_file(c.root.join("agents").join(name)).unwrap();
    }
    let e = derm(run);
    assert_eq!((c.seen().as_str(), e.code), ("", Some(127)), "{}", e.said);
    assert!(e.said.contains(&c.at("own/pi")), "{}", e.said);
    // Under sbx the agent is in the VM, whatever is on this PATH.
    let e = derm("run pi --boundary sbx --no-daemon --dry-run");
    assert_eq!(e.code, Some(0), "{}", e.said);
    let connect = derm("connect crush --gate").said;
    assert!(
        connect.contains("Crush does not look installed here"),
        "{connect}"
    );
}

/// `derm run <agent> --`, which docs/install/setup.md gives Orca, with words
/// of Orca's own after it: with no terminal, and at one.
#[test]
fn orcas_override_starts_the_agent_once() {
    let c = Case::new("orca");
    c.daemon();
    c.settings(ANSWERED);
    let words = ["--mode", "rpc", "--extension", "/x/orca.ts"];
    let asked = Cell::new(0);
    for terminal in [false, true] {
        let derm = c.start(DERM, &c.shims_first(), "run pi --", &words);
        let e = if terminal {
            c.typed(derm, &|l| {
                asks_about_the_boundary(l).then(|| {
                    asked.set(asked.get() + 1);
                    "yes\n"
                })
            })
        } else {
            c.started(derm)
        };
        let seen = c.seen();
        // No name was given, so derm made one.
        let chat = seen.lines().find_map(|l| l.strip_prefix("chat "));
        assert_eq!(
            seen,
            once(&e, chat.unwrap_or_default(), &c.agents(), &words),
            "terminal {terminal}: {}",
            e.said
        );
    }
    assert_eq!(asked.get(), 1, "asked at the terminal, and only once");
}

#[test]
fn the_folder_is_derms_however_path_names_it() {
    let c = Case::new("names");
    c.settings(SIGNIN);
    std::os::unix::fs::symlink(c.root.join("home"), c.root.join("link")).unwrap();
    let agents = c.agents();
    for (path, folder, left) in [
        (
            format!("{}:{agents}", c.at("link/.derm/bin")),
            "proj",
            agents.clone(),
        ),
        // Relative to the folder the chat starts in, not to this one.
        (format!(".derm/bin:{agents}"), "home", agents.clone()),
        // An empty entry is the current folder: each stays, none is made.
        (
            format!(":{}::{agents}:", c.at("home/.derm/bin")),
            "proj",
            format!("::{agents}:"),
        ),
    ] {
        let line = "run pi --boundary none --no-daemon --chat own-4 --cwd";
        let e = c.started(c.start(DERM, &path, line, &[c.at(folder).as_str()]));
        assert_eq!(
            c.seen(),
            once(&e, "own-4", &left, &[]),
            "{path}: {}",
            e.said
        );
    }
}

/// An empty `PATH` means the current folder, where a project's own `pi`
/// would run as the agent. With nothing else on `PATH` there is no agent.
#[test]
fn with_nothing_else_on_path_the_projects_pi_is_not_the_agent() {
    let c = Case::new("only");
    c.daemon();
    c.settings(ANSWERED);
    c.agent("proj/pi");
    let (shims, shim) = (c.at("home/.derm/bin"), c.root.join("home/.derm/bin/pi"));
    // derm 0.2.1 wrote shims that hand derm the empty PATH.
    let now = std::fs::read_to_string(&shim).unwrap();
    let last = now.lines().last().unwrap();
    let head = &now[..now.find("unset IFS\n").unwrap()];
    let old = format!("{head}unset IFS\nPATH=$p\nexport PATH\n{last}\n");
    exec::write_exec(&c.root.join("home/.derm/bin/old"), old.as_bytes(), 0o700);
    for derm in [
        c.start(DERM, &shims, "run pi --boundary none", &[]),
        c.start(&c.at("home/.derm/bin/pi"), &shims, "", &[]),
        c.start(&c.at("home/.derm/bin/old"), &shims, "", &[]),
    ] {
        let line = format!("{derm:?}");
        let e = c.started(derm);
        assert_eq!(
            (c.seen().as_str(), e.code),
            ("", Some(127)),
            "{line}: {}",
            e.said
        );
    }
}

/// Both run `<agent> --version`: through the shim that was a chat, or no
/// answer.
#[test]
fn status_and_doctor_ask_the_agent_its_version_and_not_the_shim() {
    let c = Case::new("probe");
    let json = |line: &str| -> Value {
        let mut derm = c.start(DERM, &c.shims_first(), line, &[]);
        let o = derm.output().unwrap();
        serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"))
    };
    let status = json("status --probe --json");
    let rows = status["agents"].as_array().unwrap();
    let pi = rows.iter().find(|r| r["id"] == "pi").unwrap();
    assert_eq!(pi["onPath"], c.at("agents/pi").as_str(), "{pi}");
    assert_eq!(pi["installedVersion"], "1.6.0", "{pi}");
    let doctor = json("doctor pi --json");
    assert_eq!(doctor["program"], c.at("agents/pi").as_str(), "{doctor}");
    assert_eq!(doctor["version"]["installed"], "1.6.0", "{doctor}");
}

#[test]
fn a_shim_whose_agent_is_gone_is_not_an_installed_agent() {
    let c = Case::new("gone");
    std::fs::remove_file(c.root.join("agents/crush")).unwrap();
    let said = |line: &str| c.started(c.start(DERM, &c.shims_first(), line, &[])).said;
    for line in ["setup --dry-run", "init --dry-run"] {
        let plan = said(line);
        assert!(plan.contains("\n  pi  "), "{line}: {plan}");
        assert!(!plan.contains("crush"), "{line}: {plan}");
    }
    let connect = said("connect crush --gate");
    assert!(
        connect.contains("Crush does not look installed here"),
        "{connect}"
    );
}

/// A plain command's chat has the folder on `PATH`, so derm finds a program
/// the person keeps there by its name too.
#[test]
fn a_program_of_the_persons_own_in_the_folder_runs_as_a_plain_command() {
    let c = Case::new("mine");
    c.agent("home/.derm/bin/mytool");
    let line = "run --boundary none --no-daemon --chat own-8 --";
    let all = c.shims_first();
    for program in ["mytool", &c.at("home/.derm/bin/mytool")] {
        let e = c.started(c.start(DERM, &all, line, &[program]));
        assert_eq!(c.seen(), once(&e, "own-8", &all, &[]), "{}", e.said);
    }
}

/// A person's own wrapper there, under an agent's name. An agent's chat has
/// the folder off `PATH`, so `derm run pi` starts Pi. The wrapper's full path
/// starts it, as a plain command.
#[test]
fn a_wrapper_of_the_persons_own_in_the_folder_is_not_the_agent() {
    let c = Case::new("wrapper");
    c.settings(SIGNIN);
    let wrapper = c.root.join("home/.derm/bin/pi");
    exec::write_exec(&wrapper, b"#!/bin/sh\necho mine >> \"$SEEN\"\n", 0o755);
    let line = "run pi --boundary none --no-daemon --chat own-9";
    let e = c.started(c.start(DERM, &c.shims_first(), line, &[]));
    assert_eq!(c.seen(), once(&e, "own-9", &c.agents(), &[]), "{}", e.said);
    let line = "run --boundary none --no-daemon --";
    let wrapper = c.at("home/.derm/bin/pi");
    let e = c.started(c.start(DERM, &c.shims_first(), line, &[&wrapper]));
    assert_eq!(c.seen(), "mine\n", "{}", e.said);
    assert!(e.said.contains("run as an unknown program"), "{}", e.said);
}
