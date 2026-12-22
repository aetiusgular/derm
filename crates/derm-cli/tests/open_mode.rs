//! When the open mode is on: a policy and `~/.derm/mode.json`, both the
//! person's alone, both in `~/.derm` under their own names. Anything else is
//! today's behaviour, byte for byte the answer with no mode file.
//!
//! Each test of what turns it off first checks that it can be on
//! (`open::must_work`): without that the test would pass with no open mode at
//! all.
#![cfg(target_os = "linux")]

#[path = "support/given.rs"]
#[allow(dead_code)]
mod given;
#[path = "support/open.rs"]
mod open;

use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use open::{chmod, must_work, Person, MODE, PROBE};
use serde_json::{json, Value};

/// The gate's whole reply to the probe, without the id each decision gets.
fn reply(p: &Person) -> Value {
    let mut s = p.serve("pi", &p.project);
    let call = s.call(
        "probe",
        &json!({"tool": "bash", "input": {"command": PROBE}}),
    );
    without_id(s.decide(&call))
}

fn without_id(mut v: Value) -> Value {
    v.as_object_mut().unwrap().remove("decisionId");
    v
}

/// `p`'s answer is the one it gives with no mode file, and not an allow.
fn is_todays(p: &Person, what: &str) {
    let with = reply(p);
    let mode = p.home.join(".derm/mode.json");
    let _ = std::fs::remove_file(&mode).or_else(|_| std::fs::remove_dir(&mode));
    assert_eq!(with, reply(p), "{what}");
    assert_ne!(with["action"], "allow", "{what}");
}

/// Whether this is root with mount namespaces, which `what` needs. Where it
/// is not, a test says so and holds nothing of it;
/// `DERM_TEST_ROOT_REQUIRED=1` (CI's root-linux job) makes that a failure.
fn root_for(what: &str) -> bool {
    // SAFETY: geteuid takes no arguments and cannot fail.
    let can = unsafe { libc::geteuid() == 0 }
        && Command::new("unshare")
            .args(["--mount", "true"])
            .status()
            .is_ok_and(|s| s.success());
    if !can {
        assert!(
            std::env::var_os("DERM_TEST_ROOT_REQUIRED").is_none(),
            "{what} needs root"
        );
        eprintln!("not run: {what} needs root");
    }
    can
}

#[test]
fn both_files_are_needed() {
    must_work();
    let p = Person::new();
    p.derm_file("mode.json", MODE);
    is_todays(&p, "a mode file and no policy");
    let p = Person::new();
    p.derm_file("policy.json", &open::policy().to_string());
    is_todays(&p, "a policy and no mode file");
}

/// A policy that goes, or can no longer be read, ends the mode; so does the
/// mode file's going.
#[test]
fn a_file_that_goes_ends_the_mode() {
    let p = Person::open();
    assert_eq!(p.probe(), "allow", "open mode is missing");
    std::fs::remove_file(p.home.join(".derm/mode.json")).unwrap();
    assert_eq!(p.probe(), "ask");
    p.derm_file("mode.json", MODE);
    assert_eq!(p.probe(), "allow");
    p.derm_file("policy.json", "{not json");
    assert_eq!(p.probe(), "ask");
    std::fs::remove_file(p.home.join(".derm/policy.json")).unwrap();
    assert_eq!(p.probe(), "ask");
}

#[test]
fn a_mode_file_that_is_not_exactly_this_one_is_no_mode_file() {
    must_work();
    for text in [
        "",
        "{not json",
        "null",
        "[]",
        r#""open""#,
        "{}",
        r#"{"version":1}"#,
        r#"{"mode":"open"}"#,
        r#"{"version":2,"mode":"open"}"#,
        r#"{"version":"1","mode":"open"}"#,
        r#"{"version":1,"mode":"Open"}"#,
        r#"{"version":1,"mode":"other"}"#,
        r#"{"version":1,"mode":"open","note":"x"}"#,
        r#"{"version":1,"mode":"open","askFallback":"harness"}"#,
        r#"{"version":1,"mode":"open"} x"#,
    ] {
        let p = Person::open();
        p.derm_file("mode.json", text);
        is_todays(&p, text);
    }
}

#[test]
fn a_mode_file_that_is_not_the_persons_alone_is_no_mode_file() {
    must_work();
    let mode = |p: &Person| p.home.join(".derm/mode.json");
    for bits in [0o620, 0o602, 0o666] {
        let p = Person::open();
        chmod(&mode(&p), bits);
        is_todays(&p, &format!("mode {bits:o}"));
    }
    let p = Person::open();
    let elsewhere = p.derm_file("elsewhere.json", MODE);
    std::fs::remove_file(mode(&p)).unwrap();
    std::os::unix::fs::symlink(&elsewhere, mode(&p)).unwrap();
    is_todays(&p, "a link");
    let p = Person::open();
    std::fs::remove_file(mode(&p)).unwrap();
    std::fs::create_dir(mode(&p)).unwrap();
    is_todays(&p, "a folder");
    for bits in [0o720, 0o702] {
        let p = Person::open();
        chmod(&p.home.join(".derm"), bits);
        is_todays(&p, &format!("a folder of mode {bits:o}"));
    }
    if root_for("another user's mode file") {
        let p = Person::open();
        std::os::unix::fs::chown(mode(&p), Some(41234), Some(41234)).unwrap();
        is_todays(&p, "another user's");
    }
}

/// The policy is held to the mode file's rule: a link may lead to another
/// preset's, or to one an agent writes.
#[test]
fn a_linked_policy_is_never_open() {
    must_work();
    let p = Person::open();
    let elsewhere = p.derm_file("elsewhere.json", &open::policy().to_string());
    let policy = p.home.join(".derm/policy.json");
    std::fs::remove_file(&policy).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &policy).unwrap();
    is_todays(&p, "a linked policy");
}

/// `gate.json` names the policy, even the default's own name.
#[test]
fn a_policy_gate_json_names_is_never_open() {
    must_work();
    for name in ["other.json", "policy.json"] {
        let p = Person::open();
        p.derm_file(name, &open::policy().to_string());
        p.derm_file(
            "gate.json",
            &json!({"version": 1, "policy": name}).to_string(),
        );
        is_todays(&p, name);
    }
}

/// `DERM_POLICY`, from `derm run` in the chat's file and bare in the
/// environment.
#[test]
fn a_policy_derm_policy_names_is_never_open() {
    must_work();
    for name in ["other.json", "policy.json"] {
        let p = Person::open();
        let named = p.derm_file(name, &open::policy().to_string());
        let named = named.to_string_lossy().into_owned();
        given::give(&p.home, "c1", &[("DERM_POLICY".into(), named)]);
        is_todays(&p, name);
    }
    let p = Person::open();
    let other = p.derm_file("other.json", &open::policy().to_string());
    let mut s = p.serve_with(
        "pi",
        &p.project,
        &[("DERM_POLICY", other.to_str().unwrap())],
    );
    assert_ne!(s.probe(), "allow", "a bare DERM_POLICY");
}

// What writes the two files.

/// derm on a terminal of its own, `typed` given to it, no agent on `PATH`.
fn on_a_terminal(p: &Person, args: &[&str], typed: &str) -> String {
    // SAFETY: plain libc calls on a new fd; the name is copied at once.
    let (master, name) = unsafe {
        let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(m >= 0);
        assert_eq!(libc::grantpt(m), 0);
        assert_eq!(libc::unlockpt(m), 0);
        let mut buf = [0 as libc::c_char; 128];
        assert_eq!(libc::ptsname_r(m, buf.as_mut_ptr(), buf.len()), 0);
        let name = std::ffi::CStr::from_ptr(buf.as_ptr());
        (OwnedFd::from_raw_fd(m), name.to_string_lossy().into_owned())
    };
    let slave = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&name)
        .unwrap();
    let side = || Stdio::from(slave.try_clone().unwrap());
    let mut child = p
        .derm(&p.home)
        .args(args)
        .env("PATH", p.root.join("no-agents"))
        .stdin(side())
        .stdout(side())
        .stderr(side())
        .spawn()
        .unwrap();
    drop(slave);
    let mut master = std::fs::File::from(master);
    master.write_all(typed.as_bytes()).unwrap();
    let mut seen = Vec::new();
    let start = Instant::now();
    loop {
        let mut one = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one pollfd, a short timeout.
        if unsafe { libc::poll(&mut one, 1, 100) } > 0 {
            let mut buf = [0u8; 4096];
            match master.read(&mut buf) {
                Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
                _ => break,
            }
        } else if child.try_wait().unwrap().is_some() {
            break;
        }
        if start.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            panic!("{args:?} did not end: {}", String::from_utf8_lossy(&seen));
        }
    }
    child.wait().unwrap();
    String::from_utf8_lossy(&seen).into_owned()
}

/// `derm setup` with `first` at the policy's question and Return at the rest.
fn setup(p: &Person, first: &str) -> String {
    on_a_terminal(p, &["setup"], &format!("{first}{}", "\n".repeat(40)))
}

fn preset(p: &Person, name: &str) -> Value {
    let out = p
        .derm(&p.home)
        .args(["setup", "preset", name])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "no preset {name}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn json_at(p: &Person, name: &str) -> Option<Value> {
    let text = std::fs::read_to_string(p.home.join(".derm").join(name)).ok()?;
    Some(serde_json::from_str(&text).unwrap())
}

fn is_open(p: &Person, said: &str) {
    use std::os::unix::fs::MetadataExt;
    let mode: Value = serde_json::from_str(MODE).unwrap();
    assert_eq!(json_at(p, "mode.json"), Some(mode), "{said}");
    assert_eq!(json_at(p, "policy.json"), Some(preset(p, "open")), "{said}");
    let bits = std::fs::metadata(p.home.join(".derm/mode.json")).unwrap();
    assert_eq!(bits.mode() & 0o777, 0o600);
    assert_eq!(p.probe(), "allow", "{said}");
}

/// The preset asks only by derm's own rules, so no rule of a preset's stands
/// for one of the person's; it runs what no rule names, and keeps every deny
/// of the default preset's that is about derm.
#[test]
fn the_open_preset_allows_all_and_asks_only_about_derm() {
    let p = Person::new();
    let open = preset(&p, "open");
    let rules = open["rules"].as_array().unwrap();
    assert!(rules.contains(&json!({"tool": "*", "action": "allow"})));
    let about_derm = |r: &Value| {
        r["command"][0]
            .as_str()
            .is_some_and(|c| c.starts_with("derm"))
    };
    for r in rules.iter().filter(|r| r["action"] == "ask") {
        assert!(about_derm(r), "{r}");
    }
    let before = preset(&p, "workspace-write");
    for r in before["rules"].as_array().unwrap() {
        if about_derm(r) {
            assert!(rules.contains(r), "{r}");
        }
    }
}

#[test]
fn setup_with_no_policy_offers_open_first() {
    for typed in ["", "open"] {
        let p = Person::new();
        let said = setup(&p, typed);
        is_open(&p, &said);
        let asks = json!({"version": 1, "askFallback": "harness"});
        assert_eq!(json_at(&p, "asks.json"), Some(asks), "{said}");
    }
}

#[test]
fn setup_leaves_a_refuse_the_person_wrote() {
    let p = Person::new();
    let refuse = r#"{"version":1,"askFallback":"refuse"}"#;
    p.derm_file("asks.json", refuse);
    let said = setup(&p, "open");
    is_open(&p, &said);
    assert_eq!(json_at(&p, "asks.json").unwrap()["askFallback"], "refuse");
}

/// With a policy there, Return keeps it and writes no mode file; only the
/// word opens.
#[test]
fn setup_never_opens_a_policy_the_person_has() {
    for name in ["workspace-write", "read-only", "strict"] {
        let p = Person::new();
        let have = preset(&p, name);
        p.derm_file("policy.json", &have.to_string());
        let said = setup(&p, "");
        assert_eq!(json_at(&p, "policy.json"), Some(have), "{said}");
        assert_eq!(json_at(&p, "mode.json"), None, "{said}");
        let said = setup(&p, "open");
        is_open(&p, &said);
    }
}

#[test]
fn writing_another_preset_ends_the_mode() {
    for name in ["workspace-write", "read-only", "strict"] {
        let p = Person::open();
        assert_eq!(p.probe(), "allow", "open mode is missing");
        let said = setup(&p, name);
        assert_eq!(json_at(&p, "policy.json"), Some(preset(&p, name)), "{said}");
        assert_eq!(json_at(&p, "mode.json"), None, "{said}");
        assert_eq!(p.probe(), "ask");
    }
}

/// The mode file goes first: a policy that then cannot be written (here a
/// link, which `derm setup` never writes over) leaves no open mode behind.
#[test]
fn the_mode_file_goes_before_the_policy_is_written() {
    let p = Person::open();
    let policy = p.home.join(".derm/policy.json");
    let real = p.derm_file("real.json", &open::policy().to_string());
    std::fs::remove_file(&policy).unwrap();
    std::os::unix::fs::symlink(real, &policy).unwrap();
    let said = setup(&p, "strict");
    assert!(said.contains("Not written"), "{said}");
    assert_eq!(json_at(&p, "mode.json"), None, "{said}");
}

#[test]
fn init_opens_where_there_is_no_policy_and_only_there() {
    let yes = format!("yes\n{}", "\n".repeat(10));
    let p = Person::new();
    let have = preset(&p, "strict");
    p.derm_file("policy.json", &have.to_string());
    let said = on_a_terminal(&p, &["init"], &yes);
    assert_eq!(json_at(&p, "policy.json"), Some(have), "{said}");
    assert_eq!(json_at(&p, "mode.json"), None, "{said}");
    let p = Person::new();
    let said = on_a_terminal(&p, &["init"], &yes);
    is_open(&p, &said);
}

// Where it is not open in 0.3.0: an agent account, the agents' user, the sbx
// VM; and srt, where only a mode file bound in counts. Each runs in a mount
// namespace of its own, which takes root.

const PERSON: u32 = 41234;
const AGENT: u32 = 41235;

fn namespaces() -> bool {
    root_for("a mount namespace")
}

/// Pi's gate's reply to the probe, after `before` in a mount namespace.
fn there(p: &Person, before: &str) -> Value {
    let derm = p.root.join("derm");
    if !derm.exists() {
        std::fs::copy(env!("CARGO_BIN_EXE_derm"), &derm).unwrap();
        chmod(&derm, 0o755);
    }
    let call = json!({"tool": "bash", "input": {"command": PROBE}, "chat": "probe"});
    let lines = [
        json!({"id": 0, "op": "hello", "agent": "pi", "protocol": 1}),
        json!({"id": 1, "op": "decide", "call": call}),
    ];
    let input = p.root.join("in");
    std::fs::write(&input, format!("{}\n{}\n", lines[0], lines[1])).unwrap();
    chmod(&input, 0o644);
    // A shell above the gate stands for the harness: an account's gate reads
    // what `derm run` gave it from the environment that one started with.
    let script = format!(
        "{before} sh -c '{} gate serve --agent pi < {}; true'",
        derm.display(),
        input.display()
    );
    let out = Command::new("unshare")
        .args(["--mount", "sh", "-c", &script])
        .current_dir(&p.project)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("DERM_TEST_HOME", "env")
        .env("HOME", &p.home)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let last = text.lines().last().unwrap_or("");
    let v = serde_json::from_str(last)
        .unwrap_or_else(|e| panic!("{e}: {text} {}", String::from_utf8_lossy(&out.stderr)));
    without_id(v)
}

/// There, the answer with a mode file is the one without, by the policy's own
/// step.
fn is_todays_there(p: &Person, mode: &Path, before: &str) {
    let with = there(p, before);
    std::fs::remove_file(mode).unwrap();
    assert_eq!(with, there(p, before));
    assert_eq!(with["action"], "ask", "{with}");
    let why = with["reason"].as_str().unwrap();
    assert!(why.contains("shell text the matcher cannot read"), "{with}");
}

/// Every folder on the way open to other users, and `~/.derm` `uid`'s.
fn owned_by(p: &Person, uid: u32) {
    let own = |f: &Path| std::os::unix::fs::chown(f, Some(uid), Some(uid)).unwrap();
    for d in [&p.root, &p.home, &p.home.join("work"), &p.project] {
        chmod(d, 0o755);
    }
    own(&p.home);
    let derm = p.home.join(".derm");
    own(&derm);
    chmod(&derm, 0o755);
    for f in ["policy.json", "mode.json"] {
        own(&derm.join(f));
        chmod(&derm.join(f), 0o644);
    }
}

const AS_THE_AGENT: &str = "setpriv --reuid 41235 --regid 41235 --clear-groups";

#[test]
fn the_sbx_vm_is_not_open() {
    must_work();
    if !namespaces() {
        return;
    }
    let p = Person::open();
    assert_eq!(there(&p, "")["action"], "allow", "no marker");
    let vm = "mount -t tmpfs -o mode=755 t /opt && mkdir -m 755 /opt/derm-kit && install -m 644 /dev/null /opt/derm-kit/sbx-vm &&";
    is_todays_there(&p, &p.home.join(".derm/mode.json"), vm);
}

#[test]
fn the_agents_user_is_not_open() {
    must_work();
    if !namespaces() {
        return;
    }
    let p = Person::under(&std::env::temp_dir()).opened();
    owned_by(&p, PERSON);
    let etc = p.root.join("etc");
    std::fs::create_dir(&etc).unwrap();
    chmod(&etc, 0o755);
    let users = json!({"version": 1, "agents": [{"uid": AGENT, "ownerUid": PERSON}]});
    std::fs::write(etc.join("agent-users.json"), users.to_string()).unwrap();
    chmod(&etc.join("agent-users.json"), 0o644);
    let before = format!(
        "mount -t tmpfs -o mode=755 t /etc/derm 2>/dev/null || {{ mount -t tmpfs t /srv; cp -a /etc /srv/etc; mkdir -p /srv/etc/derm; mount --bind /srv/etc /etc; }}; mount --bind {} /etc/derm && {AS_THE_AGENT}",
        etc.display()
    );
    is_todays_there(&p, &p.home.join(".derm/mode.json"), &before);
}

/// The chat's bridge folder is all an account's gate reads: a mode file in it
/// beside the policy opens nothing.
#[test]
fn an_agent_account_is_not_open() {
    must_work();
    if !namespaces() {
        return;
    }
    let p = Person::under(&std::env::temp_dir()).opened();
    owned_by(&p, AGENT);
    let (etc, run) = (p.root.join("etc"), p.root.join("run"));
    let chat = run.join(format!("{PERSON}/c1-x"));
    std::fs::create_dir_all(&chat).unwrap();
    std::fs::create_dir(&etc).unwrap();
    let accounts = json!({"version": 1, "accounts": [{"uid": AGENT}]}).to_string();
    let policy = open::policy().to_string();
    let token = "ab".repeat(32);
    for (file, text) in [
        (etc.join("agents.json"), accounts.as_str()),
        (chat.join("policy.json"), policy.as_str()),
        (chat.join("mode.json"), MODE),
        (chat.join("chat.token"), token.as_str()),
        (chat.join("chat.json"), r#"{"DERM_CHAT_ID":"c1"}"#),
    ] {
        std::fs::write(&file, text).unwrap();
        chmod(&file, 0o644);
        if file.starts_with(&chat) {
            std::os::unix::fs::chown(&file, Some(PERSON), Some(PERSON)).unwrap();
        }
    }
    for (d, bits) in [
        (&etc, 0o755),
        (&run, 0o755),
        (&run.join(PERSON.to_string()), 0o711),
        (&chat, 0o755),
    ] {
        chmod(d, bits);
    }
    for d in [&run.join(PERSON.to_string()), &chat] {
        std::os::unix::fs::chown(d, Some(PERSON), Some(PERSON)).unwrap();
    }
    let bridge = format!("/run/derm-agent/{PERSON}/c1-x");
    let before = format!(
        "mount -t tmpfs t /srv; cp -a /etc /srv/etc; mkdir -p /srv/etc/derm; mount --bind /srv/etc /etc; mount --bind {} /etc/derm && mount -t tmpfs t /run && mkdir /run/derm-agent && mount --bind {} /run/derm-agent && {AS_THE_AGENT} env DERM_POLICY={bridge}/policy.json DERM_DAEMON_SOCKET={bridge}/daemon.sock DERM_CHAT_TOKEN_FILE={bridge}/chat.token DERM_CHAT_ID=c1",
        etc.display(),
        run.display()
    );
    is_todays_there(&p, &chat.join("mode.json"), &before);
}

/// srt on Linux: a tmpfs over `~/.derm`, and in it only what srt bound in is
/// the person's.
#[test]
fn under_srt_only_a_mode_file_bound_in_counts() {
    must_work();
    if !namespaces() {
        return;
    }
    let p = Person::open();
    let theirs = p.root.join("theirs");
    std::fs::rename(p.home.join(".derm"), &theirs).unwrap();
    std::fs::create_dir(p.home.join(".derm")).unwrap();
    let (derm, theirs) = (
        p.home.join(".derm").display().to_string(),
        theirs.display().to_string(),
    );
    let bind = |f: &str| format!("touch {derm}/{f} && mount --bind {theirs}/{f} {derm}/{f} &&");
    let sandbox = format!(
        "mount -t tmpfs -o mode=700 t {derm} && {}",
        bind("policy.json")
    );
    // The gate asks before it records. A call that would run is then refused
    // here, since no daemon and no log keeps it: so an open gate is one that
    // got past the ask.
    let none = there(&p, &sandbox);
    assert_eq!(none["action"], "ask", "{none}");
    let made = format!("{sandbox} cp -p {theirs}/mode.json {derm}/mode.json &&");
    assert_eq!(there(&p, &made), none, "a mode file made in the sandbox");
    let bound = there(&p, &format!("{sandbox} {}", bind("mode.json")));
    assert!(
        bound["action"] == "deny" && bound["reason"].as_str().unwrap().contains("light-tier log"),
        "a mode file bound in: {bound}"
    );
}

/// Leaving the open mode takes the `asks.json` that came with it along, and
/// says so; one the person wrote stays.
#[test]
fn leaving_the_mode_takes_setups_own_asks_file_along() {
    let ours = "{\"version\":1,\"askFallback\":\"harness\"}\n";
    for name in ["workspace-write", "read-only", "strict"] {
        let p = Person::new();
        setup(&p, "open");
        let asks = p.home.join(".derm/asks.json");
        assert_eq!(std::fs::read_to_string(&asks).unwrap(), ours);
        let said = setup(&p, name);
        assert!(!asks.exists(), "{said}");
        assert!(said.contains("asks.json: removed"), "{said}");
        assert_eq!(json_at(&p, "mode.json"), None);
        for theirs in [
            "{\"version\": 1, \"askFallback\": \"harness\"}\n",
            "{\"version\":1,\"askFallback\":\"refuse\"}\n",
        ] {
            let p = Person::open();
            p.derm_file("asks.json", theirs);
            let said = setup(&p, name);
            let left = std::fs::read_to_string(p.home.join(".derm/asks.json")).unwrap();
            assert_eq!(left, theirs, "{said}");
        }
        // The mode file gone already: derm's own file still goes.
        let p = Person::new();
        p.derm_file("policy.json", &preset(&p, "strict").to_string());
        p.derm_file("asks.json", ours);
        let said = setup(&p, name);
        assert_eq!(json_at(&p, "policy.json"), Some(preset(&p, name)));
        assert!(!p.home.join(".derm/asks.json").exists(), "{said}");
    }
}

/// `asks.json` goes first: where it cannot be removed the mode and the policy
/// stay as they were.
#[test]
fn the_asks_file_goes_before_the_mode_file() {
    let p = Person::new();
    setup(&p, "open");
    let said = setup(&p, "strict");
    let asks = said.find("asks.json: removed").expect(&said);
    assert!(asks < said.find("policy.json: the strict preset").expect(&said));
}

#[test]
fn init_says_how_to_be_asked() {
    let p = Person::new();
    let said = on_a_terminal(&p, &["init"], &format!("yes\n{}", "\n".repeat(10)));
    let line = "run `derm setup` to be asked in the agent's own prompt";
    assert!(said.contains(line), "{said}");
    // And it does: the policy kept, the one question answered with Return.
    let said = setup(&p, "");
    assert_eq!(
        json_at(&p, "asks.json").unwrap()["askFallback"],
        "harness",
        "{said}"
    );
    is_open(&p, &said);
}

#[test]
fn choosing_open_again_leaves_the_same_files() {
    let p = Person::new();
    setup(&p, "open");
    let said = setup(&p, "open");
    is_open(&p, &said);
    assert_eq!(json_at(&p, "asks.json").unwrap()["askFallback"], "harness");
    assert!(!said.contains("asks.json: removed"), "{said}");
}
