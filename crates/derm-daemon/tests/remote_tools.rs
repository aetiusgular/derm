//! `derm tools` and a chat's calls over the daemon's socket, with the tools of a stand-in
//! server that asks for a sign-in.
#![cfg(unix)]

#[path = "../../derm-remote/tests/stand_in/mod.rs"]
#[allow(dead_code)]
mod stand_in;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use derm_daemon::activity::store::ActivityLog;
use derm_daemon::daemon::Daemon;
use derm_daemon::tools::remote::Remotes;
use derm_remote::{Folder, Server};
use serde_json::{json, Value};
use stand_in::{visit, Like, Pair};

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct Rig {
    root: PathBuf,
    daemon: Arc<Daemon>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Rig {
    /// A daemon that knows `exa` and `granola`, at the two stand-ins.
    fn new(name: &str, exa: &Pair, granola: &Pair) -> Rig {
        let name = format!("derm-remote-tools-{name}-{}", std::process::id());
        let root = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&root);
        let policy = root.join("home/.derm/policy.json");
        std::fs::create_dir_all(policy.parent().unwrap()).unwrap();
        let rules = json!([{"tool": "*", "action": "allow"}]);
        std::fs::write(&policy, json!({"version": 1, "rules": rules}).to_string()).unwrap();
        let data = root.join("data");
        let log = ActivityLog::start(data.join("activity"));
        let daemon = Daemon::new(TOKEN, Box::leak(Box::new(log)), &data, false).unwrap();
        daemon.tools.home(root.join("home"));
        daemon.tools.remotes(remotes(&root, exa, granola));
        let listener = derm_daemon::socket::bind(&root.join("run/derm/daemon.sock")).unwrap();
        let serving = daemon.clone();
        std::thread::spawn(move || derm_daemon::socket::serve(listener, serving));
        Rig { root, daemon }
    }

    /// Asks over a connection of its own, greeted with `token`.
    fn ask(&self, token: &str, line: Value) -> Value {
        let mut to = UnixStream::connect(self.root.join("run/derm/daemon.sock")).unwrap();
        to.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let mut from = BufReader::new(to.try_clone().unwrap());
        let mut last = Value::Null;
        for line in [json!({"op": "hello", "token": token, "client": "t"}), line] {
            writeln!(to, "{line}").unwrap();
            let mut reply = String::new();
            from.read_line(&mut reply).unwrap();
            last = serde_json::from_str(&reply).unwrap();
        }
        last
    }

    fn chat(&self) -> String {
        let minted = self.ask(
            TOKEN,
            json!({"op": "token.mint", "chat": "c1", "harness": "pi"}),
        );
        minted["token"].as_str().unwrap().to_string()
    }

    /// Signs in to `name` as the person would, and gives the daemon's last word.
    fn sign_in(&self, name: &str, pair: &Pair) -> Value {
        let begun = self.ask(TOKEN, json!({"op": "tools.signin", "name": name}));
        let page = begun["result"]["page"].as_str();
        visit(&pair.allow(page.unwrap_or_else(|| panic!("{begun}"))));
        let id = &begun["result"]["id"];
        self.ask(TOKEN, json!({"op": "tools.signed", "name": name, "id": id}))
    }

    fn names(&self, chat: &str) -> Vec<String> {
        let list = self.ask(chat, json!({"op": "tools.list"}));
        let tools = list["result"]["tools"].as_array().unwrap().iter();
        tools.map(|t| t["name"].as_str().unwrap().into()).collect()
    }

    fn call(&self, chat: &str, tool: &str) -> Value {
        let detail = json!({"tool": tool.replacen("__", "/", 1), "decision": "allow"});
        let id = format!("pi-{}", self.root.join(tool).display().to_string().len());
        let event = json!({"id": id, "at": 0, "chatId": "c1", "harness": "pi", "source": "adapter",
            "kind": "approval", "summary": "", "detail": detail});
        assert_eq!(
            self.ask(chat, json!({"op": "event", "event": event}))["ok"],
            true
        );
        self.ask(
            chat,
            json!({"op": "tools.call", "name": tool, "arguments": {}}),
        )
    }

    fn state(&self, name: &str) -> Value {
        let all = self.ask(TOKEN, json!({"op": "tools.added"}));
        let all = all["result"]["tools"].as_array().unwrap().clone();
        let its = all.into_iter().find(|t| t["name"] == name);
        its.map_or(Value::Null, |t| t["state"].clone())
    }
}

fn remotes(root: &std::path::Path, exa: &Pair, granola: &Pair) -> Remotes {
    let known = vec![
        Server::new("exa", &exa.url()).unwrap(),
        Server::new("granola", &granola.url()).unwrap(),
    ];
    let keep = Arc::new(Folder::new(root.join("kept")).unwrap());
    Remotes::new(known, keep).unwrap()
}

#[test]
fn a_tool_is_signed_in_to_once_and_removed_and_no_reply_holds_a_sign_in() {
    let (exa, granola) = (Pair::start(Like::default()), Pair::start(Like::default()));
    let rig = Rig::new("once", &exa, &granola);
    let chat = rig.chat();
    assert!(rig.names(&chat).is_empty());
    let none = rig.ask(TOKEN, json!({"op": "tools.added"}));
    assert_eq!(
        none["result"],
        json!({"tools": [], "known": ["exa", "granola"]})
    );

    assert_eq!(rig.sign_in("exa", &exa)["ok"], true);
    let names = ["exa__read_a", "exa__read_b", "exa__write_c"];
    assert_eq!(rig.names(&chat), names);
    let found = rig.call(&chat, "exa__read_a");
    assert_eq!(
        found["result"]["content"][0]["text"], "private words",
        "{found}"
    );
    assert_eq!(rig.sign_in("granola", &granola)["ok"], true);
    assert_eq!(rig.names(&chat).len(), 6);
    assert_eq!(rig.state("exa"), "signed in");

    let all = rig.ask(TOKEN, json!({"op": "tools.added"})).to_string();
    for secret in exa.secrets().iter().chain(&granola.secrets()) {
        assert!(!all.contains(secret), "{all}");
    }
    // A daemon that starts again has the same tools.
    let again = Rig::new("again", &exa, &granola);
    std::fs::create_dir_all(again.root.join("x")).unwrap();
    let kept = derm_daemon::tools::State::default();
    kept.remotes(remotes(&rig.root, &exa, &granola));
    let list = kept.list(0, None).result.unwrap();
    assert_eq!(list["tools"].as_array().unwrap().len(), 6);

    let gone = rig.ask(TOKEN, json!({"op": "tools.remove", "name": "exa"}));
    assert_eq!(gone["result"], json!({"name": "exa", "was": true}));
    assert_eq!(rig.names(&chat).len(), 3);
    assert_eq!(rig.call(&chat, "exa__read_a")["ok"], false);
    assert_eq!(rig.state("exa"), Value::Null);
    let gone = rig.ask(TOKEN, json!({"op": "tools.remove", "name": "exa"}));
    assert_eq!(gone["result"]["was"], false);
    let _ = &rig.daemon;
}

#[test]
fn a_chat_changes_no_tool() {
    let (exa, granola) = (Pair::start(Like::default()), Pair::start(Like::default()));
    let rig = Rig::new("chat", &exa, &granola);
    let chat = rig.chat();
    for line in [
        json!({"op": "tools.signin", "name": "exa"}),
        json!({"op": "tools.signed", "name": "exa", "id": "x"}),
        json!({"op": "tools.added"}),
        json!({"op": "tools.remove", "name": "exa"}),
    ] {
        let no = rig.ask(&chat, line);
        assert_eq!(no["error"], "the tools are the person's to change", "{no}");
    }
    assert!(exa.requests().is_empty());
    let no = rig.ask(TOKEN, json!({"op": "tools.signin", "name": "other"}));
    assert_eq!(
        no["error"],
        "derm knows no such tool; it knows exa, granola"
    );
}

#[test]
fn a_new_sign_in_and_a_removal_end_the_one_under_way() {
    let (exa, granola) = (Pair::start(Like::default()), Pair::start(Like::default()));
    let rig = Rig::new("under", &exa, &granola);
    let begin = || rig.ask(TOKEN, json!({"op": "tools.signin", "name": "exa"}))["result"].clone();
    let wait = |of: &Value| {
        rig.ask(
            TOKEN,
            json!({"op": "tools.signed", "name": "exa", "id": of["id"]}),
        )
    };
    let first = begin();
    assert_eq!(rig.sign_in("exa", &exa)["ok"], true);
    assert_eq!(wait(&first)["error"], "no such sign-in is under way");
    // The old page leads nowhere now.
    let old = first["page"].as_str().unwrap();
    let old = std::panic::catch_unwind(|| visit(&exa.allow(old)).join().unwrap());
    assert!(!old.is_ok_and(|page| page.contains("200 OK")));
    let second = begin();
    std::thread::scope(|s| {
        let waits = s.spawn(|| wait(&second));
        std::thread::sleep(Duration::from_millis(300));
        let gone = rig.ask(TOKEN, json!({"op": "tools.remove", "name": "exa"}));
        assert_eq!(gone["result"]["was"], true);
        assert_eq!(waits.join().unwrap()["ok"], false);
    });
    assert!(rig.names(&rig.chat()).is_empty());
}

#[test]
fn a_refused_renewal_says_what_to_do_and_a_new_sign_in_mends_it() {
    let like = Like {
        lasts: 1,
        ..Like::default()
    };
    let (exa, granola) = (Pair::start(like), Pair::start(Like::default()));
    let rig = Rig::new("refused", &exa, &granola);
    let chat = rig.chat();
    assert_eq!(rig.sign_in("exa", &exa)["ok"], true);
    assert_eq!(rig.names(&chat).len(), 3);
    exa.like.lock().unwrap().refuses_renewal = true;
    std::thread::sleep(Duration::from_millis(1200));
    let no = rig.call(&chat, "exa__read_a");
    let why = no["error"].as_str().unwrap();
    assert!(
        why.contains("Sign in again: derm tools signin exa"),
        "{why}"
    );
    assert_eq!(rig.state("exa"), "needs a new sign-in");
    {
        let mut like = exa.like.lock().unwrap();
        (like.refuses_renewal, like.lasts) = (false, 3600);
    }
    assert_eq!(rig.sign_in("exa", &exa)["ok"], true);
    assert_eq!(rig.state("exa"), "signed in");
    assert_eq!(rig.call(&chat, "exa__read_a")["ok"], true);
}

#[test]
fn a_server_that_is_away_when_the_daemon_starts_is_asked_again() {
    let (exa, granola) = (Pair::start(Like::default()), Pair::start(Like::default()));
    let rig = Rig::new("away", &exa, &granola);
    assert_eq!(rig.sign_in("exa", &exa)["ok"], true);
    exa.like.lock().unwrap().away = true;
    let next = derm_daemon::tools::State::default();
    next.remotes(remotes(&rig.root, &exa, &granola));
    let tools = || {
        let list = next.list(0, None).result.unwrap();
        list["tools"].as_array().unwrap().len()
    };
    assert_eq!(tools(), 0);
    let state = next.manage(derm_daemon::tools::Manage::Added).result;
    let state = state.unwrap()["tools"][0]["state"].to_string();
    assert!(
        !state.contains("signed in") && !state.contains("words"),
        "{state}"
    );
    exa.like.lock().unwrap().away = false;
    // Not at once, so that a server in trouble is not asked by every chat all the time.
    assert_eq!(tools(), 0);
    std::thread::sleep(Duration::from_millis(5200));
    assert_eq!(tools(), 3);
}

#[test]
fn a_server_that_never_answers_holds_up_no_other() {
    let (exa, granola) = (Pair::start(Like::default()), Pair::start(Like::default()));
    let rig = Rig::new("slow", &exa, &granola);
    assert_eq!(rig.sign_in("exa", &exa)["ok"], true);
    assert_eq!(rig.sign_in("granola", &granola)["ok"], true);
    exa.like.lock().unwrap().hangs = true;
    // As after a new start of the daemon.
    let next = derm_daemon::tools::State::default();
    next.home(rig.root.join("home"));
    let begun = Instant::now();
    next.remotes(remotes(&rig.root, &exa, &granola));
    let names = || {
        let list = next.list(0, None).result.unwrap();
        let tools = list["tools"].as_array().unwrap().iter();
        let names = tools.map(|t| t["name"].as_str().unwrap().to_string());
        names.collect::<Vec<_>>()
    };
    let its = ["granola__read_a", "granola__read_b", "granola__write_c"];
    assert_eq!(names(), its);
    // Well within what the relay waits, and only the first time.
    assert!(
        begun.elapsed() < Duration::from_secs(8),
        "{:?}",
        begun.elapsed()
    );
    let begun = Instant::now();
    next.decided(
        "c1",
        &json!({"tool": "granola/read_a", "decision": "allow"}),
    );
    let done = next.call("c1", "pi", "granola__read_a", json!({}), None);
    assert!(done.ok, "{done:?}");
    assert_eq!(names(), its);
    assert!(
        begun.elapsed() < Duration::from_secs(2),
        "{:?}",
        begun.elapsed()
    );
}

#[test]
fn a_no_to_one_call_is_not_the_servers_trouble() {
    let (exa, granola) = (Pair::start(Like::default()), Pair::start(Like::default()));
    let rig = Rig::new("no", &exa, &granola);
    let chat = rig.chat();
    assert_eq!(rig.sign_in("exa", &exa)["ok"], true);
    exa.like.lock().unwrap().refuses_calls = true;
    let no = rig.call(&chat, "exa__read_a");
    let why = no["error"].as_str().unwrap();
    assert!(why.contains("-32602") && !why.contains("words"), "{why}");
    assert_eq!(rig.state("exa"), "signed in");
}

#[test]
fn a_tool_that_a_server_adds_is_there_without_a_new_sign_in() {
    let (exa, granola) = (Pair::start(Like::default()), Pair::start(Like::default()));
    let rig = Rig::new("adds", &exa, &granola);
    let chat = rig.chat();
    assert_eq!(rig.sign_in("exa", &exa)["ok"], true);
    let version = || rig.ask(&chat, json!({"op": "tools.list"}))["result"]["version"].clone();
    let (before, listed) = (version(), exa.asked("tools/list"));
    // This call's answer says on the way that the tools changed.
    exa.like.lock().unwrap().one_more = true;
    assert_eq!(rig.call(&chat, "exa__write_c")["ok"], true);
    for _ in 0..50 {
        std::thread::sleep(Duration::from_millis(100));
        if version() != before {
            break;
        }
    }
    assert!(exa.asked("tools/list") > listed);
    assert!(rig.names(&chat).contains(&"exa__read_d".to_string()));
}
