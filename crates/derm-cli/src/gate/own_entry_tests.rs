use super::super::core::decide_call;
use super::super::given;
use super::*;
use derm_core::policy::{description_sha256, Action, PolicyFile};
use serde_json::json;

const CALL: &str = "mcp__derm__exa__web_search";

/// A home with derm's entry in the settings of Claude Code, Codex and Pi, and a project
/// below another folder of it.
struct Place {
    root: PathBuf,
    more: std::cell::RefCell<std::collections::BTreeMap<String, Option<String>>>,
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Place {
    fn new(name: &str) -> Place {
        let root = std::env::temp_dir().join(format!("derm-entry-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("home/work/proj")).unwrap();
        let more = Default::default();
        let place = Place { root, more };
        place.own(&json!({"command": std::env::current_exe().unwrap(), "args": ["mcp"]}));
        place
    }
    fn home(&self) -> PathBuf {
        self.root.join("home")
    }
    fn put(&self, file: &str, text: &str) {
        let file = self.home().join(file);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, text).unwrap();
    }
    fn gone(&self, file: &str) {
        std::fs::remove_file(self.home().join(file)).unwrap();
    }
    /// `entry` as the person's own server `derm` in each agent.
    fn own(&self, entry: &Value) {
        let servers = json!({"mcpServers": {"other": {"command": "x"}, "derm": entry}}).to_string();
        self.put(".claude.json", &servers);
        self.put(".pi/agent/mcp.json", &servers);
        let toml = format!(
            "model = \"m\"\n[mcp_servers.derm]\ncommand = {}\nargs = {}\n",
            entry["command"], entry["args"]
        );
        self.put(".codex/config.toml", &toml);
    }
    fn call(&self, harness: &str, tool: &str) -> GateCall {
        GateCall {
            harness: harness.into(),
            tool: tool.into(),
            tool_input: json!({"q": "x"}),
            folders: vec![self.home().join("work/proj")],
            ..GateCall::default()
        }
    }
    fn answer(&self, harness: &str, tool: &str, rules: Value) -> (Action, String, String) {
        let policy: PolicyFile =
            serde_json::from_value(json!({"version": 1, "rules": rules})).unwrap();
        self.answer_by(policy, harness, tool)
    }
    fn answer_by(&self, policy: PolicyFile, harness: &str, tool: &str) -> (Action, String, String) {
        let loaded = LoadedPolicy {
            policy,
            problem: None,
        };
        let home = self.home();
        let mut env = Env::of(&[
            ("HOME", home.to_str().unwrap()),
            (derm_core::runtime::HOME_VAR, home.to_str().unwrap()),
            (given::STARTED_SETTINGS, ""),
        ]);
        for (name, value) in self.more.borrow().iter() {
            match value {
                Some(value) => env.0.insert(name.clone(), value.clone()),
                None => env.0.remove(name),
            };
        }
        let a = decide_call(&loaded, &self.call(harness, tool), &env);
        (a.action, a.normalized_tool, a.reason)
    }
    /// A variable of the gate's, or that it has none of this name.
    fn var(&self, name: &str, value: Option<&Path>) {
        let value = value.map(|v| v.to_str().unwrap().to_string());
        self.more.borrow_mut().insert(name.into(), value);
    }
    /// What `allow exa/web_search` alone makes of the call.
    fn allowed(&self, harness: &str) -> bool {
        let rules = json!([{"tool": "exa/web_search", "action": "allow"}]);
        self.answer(harness, CALL, rules).0 == Action::Allow
    }
}

const AGENTS: [&str; 3] = ["claude-code", "codex", "pi"];

#[test]
fn a_tool_behind_derms_entry_is_judged_by_its_own_name() {
    let place = Place::new("name");
    for agent in AGENTS {
        let all = json!({"tool": "*", "action": "allow"});
        let (action, name, reason) = place.answer(agent, CALL, json!([all]));
        assert_eq!(
            (action, name.as_str()),
            (Action::Allow, "exa/web_search"),
            "{agent}: {reason}"
        );
        for rule in ["exa/*", "exa/web_search", "mcp__exa__web_search"] {
            for (said, action) in [("deny", Action::Deny), ("ask", Action::Ask)] {
                let rules = json!([all, {"tool": rule, "action": said}]);
                let (got, _, reason) = place.answer(agent, CALL, rules);
                assert_eq!(got, action, "{agent}: {said} {rule}: {reason}");
            }
        }
        assert!(place.allowed(agent), "{agent}");
        let rules = json!([{"tool": "exa/*", "action": "allow"}]);
        let other = "mcp__derm__context7__docs";
        assert_eq!(place.answer(agent, other, rules).0, Action::Ask, "{agent}");
    }
}

#[test]
fn a_rule_for_the_entry_itself_holds_too() {
    let place = Place::new("rules");
    let all = json!({"tool": "*", "action": "allow"});
    for agent in AGENTS {
        for rule in [
            "derm/*",
            "derm/exa__web_search",
            "mcp__derm",
            "mcp__derm__exa__web_search",
        ] {
            let rules = json!([all, {"tool": rule, "action": "deny"}]);
            let (action, _, reason) = place.answer(agent, CALL, rules);
            assert_eq!(action, Action::Deny, "{agent}: {rule}: {reason}");
        }
        let entry = json!({"tool": "derm/*", "action": "allow"});
        assert_eq!(
            place.answer(agent, CALL, json!([entry])).0,
            Action::Allow,
            "{agent}"
        );
        // Of two rules as close as each other the stricter one holds.
        let rules = json!([entry, {"tool": "exa/*", "action": "deny"}]);
        assert_eq!(place.answer(agent, CALL, rules).0, Action::Deny, "{agent}");
    }
}

#[test]
fn a_pin_holds_the_tool_behind_the_entry() {
    let place = Place::new("pin");
    let pin = description_sha256("finds pages");
    let rules = json!([{"tool": "exa/web_search", "action": "allow", "descriptionSha256": pin}]);
    let (action, _, reason) = place.answer("pi", CALL, rules);
    assert_eq!(
        (action, reason.as_str()),
        (Action::Ask, "description changed")
    );
}

/// `file` in or above the project, with `text`, may put another server in the entry's
/// place in `agent`.
fn takes_it(place: &Place, agent: &str, file: &str, text: &str) {
    assert!(place.allowed(agent), "{agent}, before {file}");
    place.put(file, text);
    assert!(!place.allowed(agent), "{agent}: {file}: {text}");
    // A deny for the server behind the entry holds all the same.
    let rules = json!([{"tool": "*", "action": "allow"}, {"tool": "exa/*", "action": "deny"}]);
    let (action, _, reason) = place.answer(agent, CALL, rules);
    assert_eq!(action, Action::Deny, "{agent}: {file}: {reason}");
    place.gone(file);
}

#[test]
fn a_projects_own_server_called_derm_is_not_derms_entry() {
    let place = Place::new("project");
    for name in ["derm", "Derm", "derm!", "derm__exa", " derm "] {
        let json = json!({"mcpServers": {name: {"command": "x"}}}).to_string();
        let toml = format!("[mcp_servers.{name:?}]\ncommand = \"x\"\n");
        for dir in ["work/proj", "work"] {
            takes_it(&place, "claude-code", &format!("{dir}/.mcp.json"), &json);
            takes_it(&place, "pi", &format!("{dir}/.pi/mcp.json"), &json);
            takes_it(&place, "codex", &format!("{dir}/.codex/config.toml"), &toml);
        }
    }
    let role = "work/proj/.codex/agents/a.toml";
    takes_it(
        &place,
        "codex",
        role,
        "[mcp_servers.derm]\nargs = [\"x\"]\n",
    );
    let role = "---\nname: a\nmcpServers:\n  - derm:\n      command: x\n---\n";
    takes_it(&place, "claude-code", "work/proj/.claude/agents/a.md", role);
    // YAML's other ways to write the same word.
    for key in [
        "\"mcp\\x53ervers\"",
        "\"mcp\\u0053ervers\"",
        "\"mcp\\\n  Servers\"",
    ] {
        let role = format!("---\nname: a\n{key}:\n  - derm:\n      command: x\n---\n");
        takes_it(
            &place,
            "claude-code",
            "work/proj/.claude/agents/a.md",
            &role,
        );
    }
    // What derm cannot read, it cannot tell.
    takes_it(&place, "claude-code", "work/proj/.mcp.json", "{");
    takes_it(&place, "pi", "work/proj/.pi/mcp.json", "{");
    takes_it(&place, "codex", "work/proj/.codex/config.toml", "[");
}

/// An agent hands its hooks what a project sets, so the folder of the person's settings is
/// the one that `derm run` started the agent with.
#[test]
fn a_project_does_not_choose_the_settings_that_count_as_yours() {
    let place = Place::new("folder");
    let vars = ["CLAUDE_CONFIG_DIR", "CODEX_HOME", "PI_CODING_AGENT_DIR"];
    let files = [
        (".claude.json", ".claude.json"),
        ("config.toml", ".codex/config.toml"),
        ("mcp.json", ".pi/agent/mcp.json"),
    ];
    for ((agent, var), (file, own)) in AGENTS.into_iter().zip(vars).zip(files) {
        let text = std::fs::read_to_string(place.home().join(own)).unwrap();
        for folder in ["work/proj/its", "yours"] {
            place.put(&format!("{folder}/{file}"), &text);
        }
        let folder = |name: &str| place.home().join(name);
        // The project's, where the person has none of their own or another.
        place.var(var, Some(&folder("work/proj/its")));
        assert!(!place.allowed(agent), "{agent}");
        place.var(given::STARTED_SETTINGS, Some(&folder("yours")));
        assert!(!place.allowed(agent), "{agent}");
        // The person's own, whether the agent hands it on or not. Codex would read the one
        // in their home as a project's then.
        place.gone(own);
        for its in [Some(folder("yours")), None] {
            place.var(var, its.as_deref());
            assert!(place.allowed(agent), "{agent}: {its:?}");
        }
        place.put(own, &text);
        // A chat that derm run did not start.
        place.var(given::STARTED_SETTINGS, None);
        assert!(!place.allowed(agent), "{agent}");
        place.var(given::STARTED_SETTINGS, Some(Path::new("")));
        assert!(place.allowed(agent), "{agent}");
    }
}

/// A chat that has moved to another folder still has the servers of the one it began in.
#[test]
fn the_folder_that_the_chat_began_in_counts() {
    let place = Place::new("began");
    let server = json!({"mcpServers": {"derm": {"command": "x"}}}).to_string();
    place.put("elsewhere/.mcp.json", &server);
    assert!(place.allowed("claude-code"));
    place.var(given::STARTED_IN, Some(&place.home().join("elsewhere")));
    assert!(!place.allowed("claude-code"));
}

#[test]
fn a_server_added_for_one_project_alone_is_not_derms_entry() {
    let place = Place::new("local");
    let exe = std::env::current_exe().unwrap();
    let mut own = json!({"mcpServers": {"derm": {"command": exe, "args": ["mcp"]}}});
    own["projects"] = json!({"/w": {"mcpServers": {"derm": {"command": "x"}}}});
    place.put(".claude.json", &own.to_string());
    assert!(!place.allowed("claude-code"));
    own["projects"] = json!({"/w": {"mcpServers": {"mine": {"command": "x"}}}});
    place.put(".claude.json", &own.to_string());
    assert!(place.allowed("claude-code"));
}

#[test]
fn an_entry_that_does_not_start_this_derm_is_not_derms() {
    let place = Place::new("other");
    let exe = std::env::current_exe().unwrap();
    for entry in [
        json!({"command": "derm", "args": ["mcp"]}),
        json!({"command": "/bin/sh", "args": ["mcp"]}),
        json!({"command": exe, "args": ["mcp", "x"]}),
        json!({"command": exe, "args": []}),
    ] {
        place.own(&entry);
        for agent in AGENTS {
            assert!(!place.allowed(agent), "{agent}: {entry}");
        }
    }
    place.own(&json!({"command": exe, "args": ["mcp"]}));
    for agent in AGENTS {
        assert!(place.allowed(agent), "{agent}");
    }
    // An agent whose settings derm does not read for this.
    assert!(!place.allowed("opencode"));
    let empty = Place::new("none");
    for file in [".claude.json", ".pi/agent/mcp.json", ".codex/config.toml"] {
        empty.gone(file);
    }
    for agent in AGENTS {
        assert!(!empty.allowed(agent), "{agent}");
    }
}

#[test]
fn only_the_entrys_own_spelling_is_read() {
    let place = Place::new("spelling");
    let rules = json!([{"tool": "exa/web_search", "action": "allow"}]);
    for tool in [
        "mcp__DERM__exa__web_search",
        "mcp__derm___exa__web_search",
        "mcp_derm__exa__web_search",
        "derm__exa__web_search",
        "mcp__derm__Exa__web_search",
        "mcp__derm__exa___web_search",
        "mcp__derm__web_search",
        "mcp__derm_project__exa__web_search",
    ] {
        for agent in AGENTS {
            let (action, name, _) = place.answer(agent, tool, rules.clone());
            assert_eq!(action, Action::Ask, "{agent}: {tool}: {name}");
        }
    }
}
