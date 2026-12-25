//! One sign-in for every agent, the whole way, on a machine without Docker: `derm tools
//! add` with a stand-in server, the daemon, derm's entry in an agent (`derm mcp`), the
//! gate's answer on two calls, `derm tools list` and `remove`.
//!
//! It goes that way twice. First with a PATH that has no program of Docker's, which it
//! checks. Then with programs of Docker's names first in PATH and a socket where
//! `DOCKER_HOST` and Docker Desktop have theirs, all of which note every use: there is to
//! be none. The test tries them itself before, so that a trap that notes nothing fails it.
//!
//! What this proves: nothing on that way starts a program of Docker's by its name, or
//! speaks to the socket that Docker's own programs would take here. A machine that has
//! Docker, as CI's may, has its own at `/usr/bin/docker` and `/var/run/docker.sock`, which
//! no test without root can watch or take away. For those the last test reads the source
//! of the parts on the way: none of them names Docker.
#![cfg(unix)]

#[path = "support/exec.rs"]
mod exec;
#[path = "../../derm-remote/tests/stand_in/mod.rs"]
#[allow(dead_code)]
mod stand_in;

use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use derm_daemon::tools::remote::Remotes;
use derm_remote::{Folder, Server};
use serde_json::{json, Value};
use stand_in::{visit, Like, Pair};

const DERM: &str = env!("CARGO_BIN_EXE_derm");
const TRAPS: [&str; 4] = [
    "docker",
    "docker-mcp",
    "docker-credential-desktop",
    "docker-credential-osxkeychain",
];

fn is_dockers(name: &str) -> bool {
    name.starts_with("docker") || name.starts_with("com.docker")
}

struct Place {
    root: PathBuf,
    /// Connections to the sockets.
    met: Arc<AtomicUsize>,
}

impl Drop for Place {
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

/// A terminal for a program's input, and the other end of it.
fn terminal() -> (OwnedFd, OwnedFd) {
    let (mut ours, mut its) = (0, 0);
    use std::ptr::null_mut;
    // SAFETY: openpty writes two descriptors; the rest may be null.
    let r = unsafe { libc::openpty(&mut ours, &mut its, null_mut(), null_mut(), null_mut()) };
    assert_eq!(r, 0, "openpty");
    // SAFETY: both were just opened and belong to nobody else.
    unsafe { (OwnedFd::from_raw_fd(ours), OwnedFd::from_raw_fd(its)) }
}

impl Place {
    fn new() -> Place {
        // Short: sockets are beneath it, and macOS takes 103 bytes.
        let root = PathBuf::from(format!("/tmp/dw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let place = Place {
            root,
            met: Arc::default(),
        };
        let home = place.home();
        private(
            &home.join(".derm/settings.json"),
            r#"{"version":1,"signin":{"pi":"auto"}}"#,
        );
        let rules =
            json!([{"tool": "*", "action": "allow"}, {"tool": "exa/write_c", "action": "deny"}]);
        let policy = json!({"version": 1, "askTimeoutSeconds": 1, "rules": rules});
        private(&home.join(".derm/policy.json"), &policy.to_string());
        let real = std::fs::canonicalize(DERM).unwrap();
        let entry = json!({"mcpServers": {"derm": {"command": real, "args": ["mcp"]}}});
        private(&home.join(".pi/agent/mcp.json"), &entry.to_string());
        for d in ["pi", "traps", "plain", "work"] {
            std::fs::create_dir_all(place.root.join(d)).unwrap();
        }
        // The system's programs but Docker's.
        for dir in ["/bin", "/usr/bin"] {
            for program in std::fs::read_dir(dir).unwrap().flatten() {
                let name = program.file_name();
                if !is_dockers(&name.to_string_lossy()) {
                    let _ = symlink(program.path(), place.root.join("plain").join(name));
                }
            }
        }
        for name in TRAPS {
            let note = place.root.join("started");
            let text = format!("#!/bin/sh\necho \"$0 $*\" >>'{}'\nexit 1\n", note.display());
            exec::write_exec(&place.root.join("traps").join(name), text.as_bytes(), 0o755);
        }
        for socket in place.sockets() {
            private(&socket.with_extension("dir"), "");
            let (listener, met) = (UnixListener::bind(socket).unwrap(), place.met.clone());
            std::thread::spawn(move || {
                for _ in listener.incoming() {
                    met.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
        place
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    /// Where `DOCKER_HOST` points, and Docker Desktop's own in a home.
    fn sockets(&self) -> [PathBuf; 2] {
        [
            self.root.join("host.sock"),
            self.home().join(".docker/run/docker.sock"),
        ]
    }

    fn path(&self, traps: bool) -> String {
        let dirs = [("pi", true), ("traps", traps), ("plain", true)];
        let dirs = dirs.iter().filter(|(_, there)| *there);
        let dirs = dirs.map(|(d, _)| self.root.join(d).display().to_string());
        dirs.collect::<Vec<_>>().join(":")
    }

    fn derm(&self, args: &[&str], traps: bool) -> Command {
        let mut c = Command::new(DERM);
        c.args(args)
            .env_clear()
            .env("DERM_TEST_HOME", "env")
            .env("HOME", self.home())
            .env("PATH", self.path(traps))
            .current_dir(self.root.join("work"))
            .stdin(Stdio::null());
        if traps {
            let host = format!("unix://{}", self.sockets()[0].display());
            c.env("DOCKER_HOST", host);
        }
        c
    }

    /// Each use of a program or a socket of Docker's since the last time this was asked.
    fn used(&self) -> (String, usize) {
        let note = self.root.join("started");
        let started = std::fs::read_to_string(&note).unwrap_or_default();
        let _ = std::fs::remove_file(&note);
        // A connection is counted a moment after it is made.
        std::thread::sleep(std::time::Duration::from_millis(200));
        (started, self.met.swap(0, Ordering::SeqCst))
    }

    /// `derm tools`, typed in a terminal; `pair`'s page is allowed when it is shown.
    fn tools(&self, words: &[&str], traps: bool, pair: &Pair) -> String {
        let (_ours, its) = terminal();
        let mut c = self.derm(&[&["tools"], words].concat(), traps);
        let mut c = c.stdin(its).stdout(Stdio::piped()).spawn().unwrap();
        let mut said = String::new();
        for line in BufReader::new(c.stdout.take().unwrap()).lines() {
            let line = line.unwrap();
            if line.starts_with(&pair.signin) {
                visit(&pair.allow(&line));
            }
            said += &format!("{line}\n");
        }
        assert!(c.wait().unwrap().success(), "derm tools {words:?}: {said}");
        said
    }

    /// A chat of a stand-in Pi: its gate is asked about each of the tools, and derm's
    /// entry then is called for them, whatever the gate said. What the gate and the entry
    /// answered.
    fn chat(&self, tools: &[&str], traps: bool) -> (Vec<Value>, Vec<Value>) {
        let own = json!({"id": 0, "op": "hello", "agent": "pi", "protocol": 1});
        let mut gate = vec![own];
        let start = json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "pi", "version": "1"}});
        let rpc = |id: usize, method: &str, params: Value| json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let mut entry = vec![rpc(0, "initialize", start), rpc(1, "tools/list", json!({}))];
        for (i, tool) in tools.iter().enumerate() {
            let call = json!({"tool": format!("mcp__derm__{tool}"), "input": {}, "chat": "s-1"});
            gate.push(json!({"id": i + 1, "op": "decide", "call": call}));
            let call = json!({"name": tool, "arguments": {}});
            entry.push(rpc(i + 2, "tools/call", call));
        }
        let text = |lines: &[Value]| lines.iter().map(|l| format!("{l}\n")).collect::<String>();
        std::fs::write(self.root.join("gate.in"), text(&gate)).unwrap();
        std::fs::write(self.root.join("entry.in"), text(&entry)).unwrap();
        let root = self.root.display();
        // The entry's answers come one by one, so its input stays open for a while.
        let pi = format!(
            "#!/bin/sh\n'{DERM}' gate serve --agent pi <'{root}/gate.in' >'{root}/gate.out'\n\
             (cat '{root}/entry.in'; sleep 3) | '{DERM}' mcp >'{root}/entry.out'\nexit 0\n"
        );
        exec::write_exec(&self.root.join("pi/pi"), pi.as_bytes(), 0o755);
        let run = ["run", "pi", "--boundary", "none", "--no-tap"];
        let out = self.derm(&run, traps).output().unwrap();
        assert!(out.status.success(), "derm run: {out:?}");
        let read = |file: &str| {
            let text = std::fs::read_to_string(self.root.join(file)).unwrap();
            let lines = text.lines().map(|l| serde_json::from_str(l).unwrap());
            let mut lines: Vec<Value> = lines.collect();
            lines.retain(|l: &Value| l["id"].is_u64());
            lines.sort_by_key(|l| l["id"].as_u64());
            lines
        };
        (read("gate.out"), read("entry.out"))
    }

    fn whole_way(&self, traps: bool, pair: &Pair) {
        let added = self.tools(&["add", "exa"], traps, pair);
        assert!(added.contains("Signed in to exa"), "{added}");
        let connect = self.derm(&["connect", "pi", "--tools", "--replace"], traps);
        let connect = { connect }.output().unwrap();
        assert!(connect.status.success(), "{connect:?}");
        let list = self.tools(&["list"], traps, pair);
        assert!(list.starts_with("exa  127.0.0.1  signed in"), "{list}");

        let tools = ["exa__read_a", "exa__write_c"];
        let (gate, entry) = self.chat(&tools, traps);
        let said: Vec<&Value> = gate[1..].iter().map(|g| &g["action"]).collect();
        assert_eq!(said, ["allow", "deny"], "{gate:#?}");
        assert_eq!(entry[1]["result"]["tools"].as_array().unwrap().len(), 3);
        let found = &entry[2]["result"]["content"][0]["text"];
        assert_eq!(found, "private words", "{entry:#?}");
        assert_eq!(entry[3]["result"]["isError"], true, "{entry:#?}");
        assert_eq!(pair.asked("tools/call"), 1);

        let gone = self.tools(&["remove", "exa"], traps, pair);
        assert!(gone.contains("deleted"), "{gone}");
        let (_, entry) = self.chat(&[], traps);
        assert_eq!(entry[1]["result"]["tools"], json!([]));
    }
}

#[test]
fn every_agents_tools_work_without_docker_and_none_of_it_is_used_where_it_is() {
    let place = Place::new();
    for dir in place.path(false).split(':') {
        for program in std::fs::read_dir(dir).unwrap().flatten() {
            let name = program.file_name();
            assert!(!is_dockers(&name.to_string_lossy()), "{:?}", program.path());
        }
    }
    // The daemon runs in this process, so its PATH is this one's.
    std::env::set_var("PATH", place.path(false));
    std::env::remove_var("DOCKER_HOST");
    // Where derm's own programs look for it on this system.
    let mac = cfg!(target_os = "macos");
    let socket = derm_core::runtime::socket_path_with(Some(&place.home()), mac);
    let paths = derm_daemon::daemon::Paths {
        socket: socket.unwrap(),
        data: place.root.join("data"),
    };
    let running = derm_daemon::service::start(paths, false).unwrap();
    running.daemon.tools.home(place.home());
    let pair = Pair::start(Like::default());
    let keep = Arc::new(Folder::new(place.root.join("kept")).unwrap());
    let known = vec![Server::new("exa", &pair.url()).unwrap()];
    let remotes = Remotes::new(known, keep).unwrap();
    running.daemon.tools.remotes(remotes);
    let (listener, daemon) = (
        running.listener.try_clone().unwrap(),
        running.daemon.clone(),
    );
    std::thread::spawn(move || derm_daemon::socket::serve(listener, daemon));

    place.whole_way(false, &pair);

    // The traps note what is used.
    for name in TRAPS {
        let mut c = Command::new("/bin/sh");
        let c = c.args(["-c", name]).env("PATH", place.path(true));
        assert!(!c.status().unwrap().success());
    }
    for socket in place.sockets() {
        let _ = UnixStream::connect(socket).unwrap().write_all(b"GET");
    }
    let (started, met) = place.used();
    assert_eq!(
        (started.lines().count(), met),
        (TRAPS.len(), 2),
        "{started}"
    );

    std::env::set_var("PATH", place.path(true));
    let host = format!("unix://{}", place.sockets()[0].display());
    std::env::set_var("DOCKER_HOST", host);
    pair.forget();
    place.whole_way(true, &pair);
    assert_eq!(place.used(), (String::new(), 0));
}

/// The parts of the way, by their source: tests and comments too, so that nobody builds on
/// Docker here without meeting this line.
#[test]
fn no_part_of_the_way_names_docker() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut left = vec![
        crates.join("derm-remote"),
        crates.join("derm-daemon/src/tools"),
        crates.join("derm-cli/src/mcp"),
        crates.join("derm-cli/src/tools"),
        crates.join("derm-cli/src/gate/own_entry.rs"),
    ];
    let mut read = 0;
    while let Some(path) = left.pop() {
        if path.is_dir() {
            left.extend(std::fs::read_dir(path).unwrap().map(|e| e.unwrap().path()));
            continue;
        }
        let mut text = String::new();
        let mut file = std::fs::File::open(&path).unwrap();
        file.read_to_string(&mut text).unwrap();
        assert!(!text.to_ascii_lowercase().contains("docker"), "{path:?}");
        read += 1;
    }
    assert!(read > 15, "{read}");
}
