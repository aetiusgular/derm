use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

/// A server for the tests.
struct Stand {
    server: String,
    tools: Mutex<Vec<Value>>,
    calls: Mutex<Vec<(String, Value)>>,
    answer: Mutex<Result<Value, String>>,
    changed: AtomicU64,
}

impl Stand {
    fn new(server: &str, tools: &[&str]) -> Arc<Stand> {
        Arc::new(Stand {
            server: server.into(),
            tools: Mutex::new(tools.iter().map(|t| tool(t)).collect()),
            calls: Mutex::default(),
            answer: Mutex::new(Ok(json!({"content": [{"type": "text", "text": "found"}]}))),
            changed: AtomicU64::new(0),
        })
    }
    fn has(&self, tools: Vec<Value>) {
        *held(&self.tools) = tools;
        self.changed.fetch_add(1, Ordering::SeqCst);
    }
}

impl Source for Stand {
    fn server(&self) -> &str {
        &self.server
    }
    fn list(&self) -> Result<Vec<Value>, String> {
        Ok(held(&self.tools).clone())
    }
    fn call(&self, tool: &str, arguments: Value, _: Duration) -> Result<Value, String> {
        held(&self.calls).push((tool.into(), arguments));
        held(&self.answer).clone()
    }
    fn changed(&self) -> u64 {
        self.changed.load(Ordering::SeqCst)
    }
}

fn tool(name: &str) -> Value {
    json!({"name": name, "description": format!("does {name}"), "inputSchema": {"type": "object"},
        "_meta": {"its": "own"}})
}

/// The daemon's tools with a home of their own that holds a policy.
struct Rig {
    state: State,
    home: PathBuf,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

const CHAT: &str = "derm-1";
const NOT_DECIDED: &str = "has not decided";

impl Rig {
    fn new(sources: &[&Arc<Stand>], rules: Value) -> Rig {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let home = std::env::temp_dir().join(format!("derm-tools-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join(".derm/run/chats")).unwrap();
        let state = State::default();
        state.home(home.clone());
        let rig = Rig { state, home };
        rig.put("policy.json", &json!({"version": 1, "rules": rules}));
        let all = sources.iter().map(|s| (*s).clone() as Arc<dyn Source>);
        assert!(rig.state.set(all.collect()).is_empty());
        rig
    }
    fn put(&self, file: &str, v: &Value) {
        std::fs::write(self.home.join(".derm").join(file), v.to_string()).unwrap();
    }
    fn names(&self) -> Vec<String> {
        let result = self.state.list(0, None).result.unwrap();
        let name = |t: &Value| t["name"].as_str().unwrap().to_string();
        result["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(name)
            .collect()
    }
    fn gate(&self, tool: &str, call: Option<&str>, said: &str) {
        let mut detail = json!({"tool": tool, "decision": said});
        if let Some(id) = call {
            detail["toolUseId"] = Value::from(id);
        }
        self.state.decided(CHAT, &detail);
    }
    fn call(&self, name: &str, call: Option<&str>) -> Result<Value, String> {
        let reply = self
            .state
            .call(CHAT, "claude-code", name, json!({"q": "a"}), call);
        assert_eq!(reply.ok, reply.error.is_none());
        reply.result.ok_or(reply.error.unwrap_or_default())
    }
}

fn all() -> Value {
    json!([{"tool": "*", "action": "allow"}])
}

#[test]
fn every_tool_stands_behind_the_name_of_its_server() {
    let exa = Stand::new("exa", &["web_search", "crawl"]);
    let docs = Stand::new("context7", &["web_search"]);
    let rig = Rig::new(&[&exa, &docs], all());
    assert_eq!(
        rig.names(),
        ["exa__web_search", "exa__crawl", "context7__web_search"]
    );
    let first = rig.state.list(0, None).result.unwrap()["tools"][0].clone();
    assert_eq!(first["description"], "does web_search");
    // What a server keeps for itself is not passed on.
    assert!(first.get("_meta").is_none(), "{first}");
}

#[test]
fn a_name_that_could_be_anothers_is_left_out() {
    let odd = ["", "derm", "Exa", "a__b", "_a", "a_", "a/b", "a-b"];
    let state = State::default();
    let sources = odd.map(|n| Stand::new(n, &["t"]) as Arc<dyn Source>);
    assert_eq!(state.set(sources.into()), odd);
    let twice = [Stand::new("a", &["t"]), Stand::new("a", &["u"])];
    let twice = twice.map(|s| s as Arc<dyn Source>);
    assert_eq!(state.set(twice.into()), ["a"]);
    let exa = Stand::new("exa", &["ok", "", "_x", "a b", "a/b", "ok", "é"]);
    let rig = Rig::new(&[&exa], all());
    assert_eq!(rig.names(), ["exa__ok"]);
}

#[test]
fn a_change_gives_another_version_and_a_new_start_the_same() {
    let exa = Stand::new("exa", &["a"]);
    let rig = Rig::new(&[&exa], all());
    let version = |rig: &Rig| rig.state.list(0, None).result.unwrap()["version"].clone();
    let first = version(&rig);
    assert_eq!(version(&Rig::new(&[&exa], all())), first);
    let same = rig.state.list(0, first.as_str()).result.unwrap();
    assert_eq!(same, json!({"version": first, "tools": []}));
    exa.has(vec![tool("a"), tool("b")]);
    let page = rig.state.list(0, first.as_str()).result.unwrap();
    assert_ne!(page["version"], first);
    assert_eq!(page["tools"].as_array().unwrap().len(), 2);
}

#[test]
fn a_long_list_comes_in_pages() {
    let exa = Stand::new("exa", &[]);
    let text = "x".repeat(10_000);
    let one = |n: usize| json!({"name": format!("t{n}"), "description": text});
    exa.has((0..100).map(one).collect());
    let rig = Rig::new(&[&exa], all());
    let (mut from, mut names, mut pages) = (0, Vec::new(), 0);
    loop {
        let reply = rig.state.list(from, None);
        assert!(serde_json::to_string(&reply).unwrap().len() < 512 * 1024);
        let page = reply.result.unwrap();
        names.extend(
            page["tools"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t["name"].clone()),
        );
        pages += 1;
        match page["next"].as_u64() {
            Some(next) => from = next as usize,
            None => break,
        }
    }
    assert_eq!(names.len(), 100);
    assert!(pages > 2, "{pages}");
}

#[test]
fn a_call_runs_once_the_gate_has_said_yes_to_it() {
    let exa = Stand::new("exa", &["web_search"]);
    let rig = Rig::new(&[&exa], all());
    // As from the agent's shell: no gate has seen it.
    let no = rig.call("exa__web_search", Some("t1")).unwrap_err();
    assert!(no.contains(NOT_DECIDED), "{no}");
    assert!(rig.call("exa__web_search", None).is_err());
    rig.gate("exa/web_search", Some("t1"), "allow");
    // Another call, and one that names none, do not take the place of it.
    assert!(rig.call("exa__web_search", Some("t2")).is_err());
    let found = rig.call("exa__web_search", Some("t1")).unwrap();
    assert_eq!(found["content"][0]["text"], "found");
    assert!(rig.call("exa__web_search", Some("t1")).is_err(), "once");
    assert_eq!(
        *held(&exa.calls),
        [("web_search".to_string(), json!({"q": "a"}))]
    );
    // What the person was asked about, and a gate that did not know the entry.
    rig.gate("derm/exa__web_search", Some("t3"), "ask");
    assert!(rig.call("exa__web_search", Some("t3")).is_ok());
}

#[test]
fn a_no_of_the_gate_holds() {
    let exa = Stand::new("exa", &["web_search"]);
    let rig = Rig::new(&[&exa], all());
    rig.gate("exa/web_search", Some("t1"), "deny");
    assert!(rig.call("exa__web_search", Some("t1")).is_err());
    // Also beside a yes for the same call.
    rig.gate("exa/web_search", Some("t1"), "allow");
    assert!(rig.call("exa__web_search", Some("t1")).is_err());
    rig.gate("exa/web_search", None, "deny");
    assert!(rig.call("exa__web_search", None).is_err());
    assert!(held(&exa.calls).is_empty());
}

#[test]
fn an_agent_that_names_no_call_needs_a_yes_for_the_same_tool() {
    let exa = Stand::new("exa", &["web_search", "crawl"]);
    let rig = Rig::new(&[&exa], all());
    rig.gate("exa/crawl", None, "allow");
    assert!(rig.call("exa__web_search", None).is_err());
    assert!(rig.call("exa__crawl", None).is_ok());
    assert!(rig.call("exa__crawl", None).is_err(), "once");
    rig.gate("exa/crawl", Some("t1"), "allow");
    rig.state.forget_chat(CHAT);
    assert!(rig.call("exa__crawl", None).is_err(), "the chat is over");
}

#[test]
fn a_deny_of_the_policy_holds_whatever_the_gate_wrote() {
    let exa = Stand::new("exa", &["web_search"]);
    for rule in ["exa/*", "exa/web_search", "derm/*", "mcp__exa__web_search"] {
        let deny = json!([{"tool": "*", "action": "allow"}, {"tool": rule, "action": "deny"}]);
        let rig = Rig::new(&[&exa], deny);
        rig.gate("exa/web_search", Some("t"), "allow");
        let no = rig.call("exa__web_search", Some("t")).unwrap_err();
        assert!(no.contains("rule"), "{rule}: {no}");
    }
    assert!(held(&exa.calls).is_empty());
}

#[test]
fn it_is_the_chats_own_policy_that_counts() {
    let exa = Stand::new("exa", &["web_search"]);
    let rig = Rig::new(&[&exa], all());
    let deny = json!({"version": 1, "rules": [{"tool": "exa/*", "action": "deny"}]});
    let run = || {
        rig.gate("exa/web_search", Some("t"), "allow");
        rig.gate("exa/web_search", None, "allow");
        rig.call("exa__web_search", None)
    };
    assert!(run().is_ok());
    rig.put("strict.json", &deny);
    rig.put("gate.json", &json!({"version": 1, "policy": "strict.json"}));
    assert!(run().unwrap_err().contains("deny"));
    let given = rig.home.join(".derm/policy.json");
    let file = format!("run/chats/{CHAT}.json");
    rig.put(&file, &json!({"vars": {"DERM_POLICY": given}}));
    assert!(run().is_ok());
    // One that cannot be read is no policy to run by.
    for bad in ["{", "{\"version\": 9}"] {
        std::fs::write(&given, bad).unwrap();
        assert!(run().is_err(), "{bad}");
    }
    rig.put(&file, &json!({"vars": {"DERM_POLICY": "policy.json"}}));
    assert!(run().is_err());
    let other = rig
        .state
        .call("../x", "pi", "exa__web_search", json!({}), None);
    assert!(!other.ok);
}

#[test]
fn a_removed_or_unknown_tool_is_refused() {
    let exa = Stand::new("exa", &["web_search", "crawl"]);
    let rig = Rig::new(&[&exa], all());
    rig.gate("exa/crawl", None, "allow");
    exa.has(vec![tool("web_search")]);
    let no = rig.call("exa__crawl", None).unwrap_err();
    assert!(no.contains("no such tool"), "{no}");
    for name in [
        "crawl",
        "exa",
        "exa__",
        "other__crawl",
        "derm__exa__web_search",
    ] {
        rig.gate("exa/web_search", None, "allow");
        assert!(rig.call(name, None).is_err(), "{name}");
    }
    assert!(rig.state.set(Vec::new()).is_empty());
    assert!(rig.names().is_empty());
    assert!(
        rig.call("exa__web_search", None).is_err(),
        "its server is gone"
    );
    assert!(held(&exa.calls).is_empty());
}

/// A server that is taken out and added again at once is another source, with another
/// address or sign-in, though nothing else tells the two apart.
#[test]
fn a_server_that_is_added_again_is_the_new_one() {
    let (old, new) = (Stand::new("exa", &["t"]), Stand::new("exa", &["t"]));
    let rig = Rig::new(&[&old], all());
    assert_eq!(rig.names(), ["exa__t"]);
    assert!(rig.state.set(vec![new.clone()]).is_empty());
    rig.gate("exa/t", None, "allow");
    assert!(rig.call("exa__t", None).is_ok());
    assert!(held(&old.calls).is_empty());
    assert_eq!(held(&new.calls).len(), 1);
}

#[test]
fn a_result_that_is_none_is_said() {
    let exa = Stand::new("exa", &["t"]);
    let rig = Rig::new(&[&exa], all());
    for (answer, why) in [
        (Err("connection refused".to_string()), "connection refused"),
        (Ok(json!("text")), "no result that MCP knows"),
        (Ok(json!({"content": "x".repeat(2 << 20)})), "too large"),
    ] {
        *held(&exa.answer) = answer;
        rig.gate("exa/t", None, "allow");
        let no = rig.call("exa__t", None).unwrap_err();
        assert!(no.contains(why), "{no}");
    }
}

#[test]
fn a_chat_makes_so_many_calls_at_once_and_no_more() {
    let busy = Mutex::default();
    let mut held: Vec<Place> = Vec::new();
    for _ in 0..MAX_CALLS_PER_CHAT {
        held.push(Place::take(&busy, CHAT).unwrap());
    }
    assert!(Place::take(&busy, CHAT).is_none());
    assert!(Place::take(&busy, "derm-2").is_some());
    held.pop();
    assert!(Place::take(&busy, CHAT).is_some());
}
