//! The tools behind derm's own MCP entry over the daemon's socket, as `derm mcp` and the
//! chat's gate use it.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use derm_daemon::activity::store::ActivityLog;
use derm_daemon::daemon::Daemon;
use derm_daemon::tools::Source;
use serde_json::{json, Value};

const DAEMON_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct Exa;

impl Source for Exa {
    fn server(&self) -> &str {
        "exa"
    }
    fn list(&self) -> Result<Vec<Value>, String> {
        Ok(vec![
            json!({"name": "web_search", "inputSchema": {"type": "object"}}),
        ])
    }
    fn call(&self, tool: &str, arguments: Value, _: Duration) -> Result<Value, String> {
        Ok(json!({"content": [{"type": "text", "text": format!("{tool} {arguments}")}]}))
    }
    fn changed(&self) -> u64 {
        1
    }
}

struct Root(PathBuf);

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A connection greeted with `token`.
fn client(socket: &Path, token: &str) -> impl FnMut(Value) -> Value {
    let mut to = UnixStream::connect(socket).unwrap();
    to.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut from = BufReader::new(to.try_clone().unwrap());
    let mut ask = move |line: Value| {
        writeln!(to, "{line}").unwrap();
        let mut reply = String::new();
        from.read_line(&mut reply).unwrap();
        serde_json::from_str::<Value>(&reply).unwrap()
    };
    let hello = ask(json!({"op": "hello", "token": token, "client": "test"}));
    assert_eq!(hello["ok"], true, "{hello}");
    ask
}

#[test]
fn a_chat_lists_the_tools_and_calls_one_once_its_gate_agreed() {
    let name = format!("derm-tools-{}", std::process::id());
    let root = Root(std::env::temp_dir().join(name));
    let policy = root.0.join("home/.derm/policy.json");
    std::fs::create_dir_all(policy.parent().unwrap()).unwrap();
    let rules = json!([{"tool": "*", "action": "allow"}]);
    std::fs::write(&policy, json!({"version": 1, "rules": rules}).to_string()).unwrap();
    let data = root.0.join("data");
    let log: &'static ActivityLog = Box::leak(Box::new(ActivityLog::start(data.join("activity"))));
    let daemon = Daemon::new(DAEMON_TOKEN, log, &data, false).unwrap();
    daemon.tools.home(root.0.join("home"));
    assert!(daemon.tools.set(vec![Arc::new(Exa)]).is_empty());
    let socket = root.0.join("run/derm/daemon.sock");
    let listener = derm_daemon::socket::bind(&socket).unwrap();
    let serving = daemon.clone();
    std::thread::spawn(move || derm_daemon::socket::serve(listener, serving));

    let mut owner = client(&socket, DAEMON_TOKEN);
    let minted = owner(json!({"op": "token.mint", "chat": "c1", "harness": "codex"}));
    let mut chat = client(&socket, minted["token"].as_str().unwrap());
    let list = chat(json!({"op": "tools.list"}));
    assert_eq!(list["result"]["tools"][0]["name"], "exa__web_search");
    let version = &list["result"]["version"];
    let same = chat(json!({"op": "tools.list", "from": 0, "since": version}));
    assert_eq!(same["result"], json!({"version": version, "tools": []}));

    let call = json!({"op": "tools.call", "name": "exa__web_search", "arguments": {"q": "a"}, "call": "t1"});
    let no = chat(call.clone());
    assert_eq!(no["ok"], false, "{no}");
    let event = json!({"op": "event", "event": {
        "id": "codex-t1-pre", "at": 0, "chatId": "c1", "harness": "codex", "source": "adapter",
        "kind": "approval", "summary": "",
        "detail": {"tool": "exa/web_search", "decision": "allow", "toolUseId": "t1"}
    }});
    assert_eq!(chat(event)["ok"], true);
    let yes = chat(call.clone());
    let text = &yes["result"]["content"][0]["text"];
    assert_eq!(text, "web_search {\"q\":\"a\"}", "{yes}");
    // Tools are a chat's.
    for line in [json!({"op": "tools.list"}), call] {
        assert_eq!(owner(line)["ok"], false);
    }
}
