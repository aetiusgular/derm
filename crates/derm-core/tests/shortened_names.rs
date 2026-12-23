//! Agents shorten the name of an MCP tool: they cut a long one, and they put a hash behind a name
//! that two tools or two servers would share. A rule that denies or asks reaches the tool through
//! such a name, and one that allows does not (contracts/policy.md section 4, step 3b).
//!
//! The names are the agents' own. Pi 1.6.0 and Codex 0.167.2 and 0.180.0 gave theirs to derm's hook
//! in a chat; Hermes v2026.9.24's, Qwen Code 0.26.1's and OpenClaw 2026.10.8's come from their own
//! functions; oh-my-pi's follow its source at 18.16.0, with a hash that is made up.

use derm_core::policy::{evaluate, parse, Action, Action::*, Call};
use serde_json::json;

/// What the gate answers when `agent` calls `tool` in a chat under `rules`, each `<action> <tool>`.
fn answer(rules: &[&str], agent: &str, tool: &str) -> Action {
    let rules = rules.iter().map(|rule| {
        let (action, tool) = rule.split_once(' ').expect("an action and a tool");
        json!({"tool": tool, "action": action})
    });
    let file = json!({"version": 1, "rules": rules.collect::<Vec<_>>()});
    let call = Call {
        tool: tool.into(),
        harness: agent.into(),
        chat: None,
        description: None,
        input_text: String::new(),
    };
    evaluate(&parse(&file.to_string()).expect("a policy"), &call).action
}

/// `deny` and `ask` on `rule` hold when `agent` calls `tool`, whatever allows it; and an allow on
/// `rule` alone leaves the call with no rule, which asks.
fn narrows_only(rule: &str, agent: &str, tool: &str) {
    let (server, _) = rule.split_once('/').expect("a server and a tool");
    let (deny, ask) = (format!("deny {rule}"), format!("ask {rule}"));
    for allow in ["allow *".to_string(), format!("allow {server}/*")] {
        assert_eq!(
            answer(&[&allow, &deny], agent, tool),
            Deny,
            "{deny}, {allow}: {agent}'s {tool}"
        );
        assert_eq!(
            answer(&[&allow, &ask], agent, tool),
            Ask,
            "{ask}, {allow}: {agent}'s {tool}"
        );
    }
    let allow = format!("allow {rule}");
    assert_eq!(
        answer(&[&allow], agent, tool),
        Ask,
        "{allow} alone: {agent}'s {tool}"
    );
}

const LONG: &str = "knowledge/delete_customer_records_and_attachments_permanently";
const LONGER: &str = "knowledge/delete_every_customer_record_and_all_of_the_attachments_that_belong_to_it_permanently_and_without_any_way_to_get_them_back";

#[test]
fn pi_cuts_a_name_past_64_characters() {
    narrows_only(
        LONG,
        "pi",
        "mcp__knowledge__delete_customer_records_and_attachments_5994e92f",
    );
}

/// The cut may be within the server's name, and the call then shows no server at all.
#[test]
fn pi_cuts_a_long_servers_name() {
    let server = "a_server_with_a_name_that_is_longer_than_fifty_letters";
    let tool = "mcp__a_server_with_a_name_that_is_longer_than_fifty_let_8d9f46da";
    for rule in [format!("{server}/drop"), format!("{server}/*")] {
        narrows_only(&rule, "pi", tool);
    }
    let other = ["allow *", "deny a_server_with_another_name/*"];
    assert_eq!(answer(&other, "pi", tool), Ask);
}

/// A server has `drop-it` and `drop_it`, which Pi would both call `mcp__kb__drop_it`.
#[test]
fn pi_puts_a_hash_behind_two_tools_with_one_name() {
    for tool in ["mcp__kb__drop_it_59e1b8f7", "mcp__kb__drop_it_ecfbf7db"] {
        narrows_only("kb/drop_it", "pi", tool);
    }
}

#[test]
fn codex_cuts_a_name_past_128_characters() {
    narrows_only(
        LONGER,
        "codex",
        "mcp__knowledge__delete_every_customer_record_and_all_of_the_attachments_that_belong_to_it_permanently_and_without_a_ca13d35c2217",
    );
}

#[test]
fn codex_puts_a_hash_behind_two_tools_with_one_name() {
    for tool in [
        "mcp__kb__drop_it_1d6d4f44c16d",
        "mcp__kb__drop_it_b5b489911646",
    ] {
        narrows_only("kb/drop_it", "codex", tool);
    }
}

/// The servers `my-kb` and `my_kb`, which Codex would both call `mcp__my_kb`.
#[test]
fn codex_puts_a_hash_behind_two_servers_with_one_name() {
    for tool in [
        "mcp__my_kb_06c76483cea1__drop",
        "mcp__my_kb_fc89f3c843c0__drop",
    ] {
        for rule in ["my_kb/drop", "my_kb/*"] {
            narrows_only(rule, "codex", tool);
        }
    }
    // One of them, by the name that Codex shows.
    let rules = ["allow *", "deny my_kb_06c76483cea1/*"];
    assert_eq!(
        answer(&rules, "codex", "mcp__my_kb_06c76483cea1__drop"),
        Deny
    );
    assert_eq!(
        answer(&rules, "codex", "mcp__my_kb_fc89f3c843c0__drop"),
        Allow
    );
}

#[test]
fn the_other_agents_that_shorten_a_name() {
    for (rule, agent, tool) in [
        (
            LONG,
            "hermes",
            "mcp__knowledge__delete_customer_records_and_attachments_fa045a74",
        ),
        (
            LONG,
            "qwen-code",
            "mcp__knowledge__delete_customer_records_and_attachments_0d55063",
        ),
        // Qwen Code puts a hash behind a name with a character that it has to change: `repo.delete`.
        (
            "kb/repo_delete",
            "qwen-code",
            "mcp__kb__repo_delete_11ol197",
        ),
        // oh-my-pi writes one `_` behind the server; derm's extension writes two where it knows
        // the server, and leaves a name that has two somewhere, as the first of these.
        (
            LONG,
            "oh-my-pi",
            "mcp__knowledge_delete_customer_records_and_attachments__3kq9xw2z",
        ),
        (
            "knowledge/delete_all_customer_records_and_attachments_permanently",
            "oh-my-pi",
            "mcp__knowledge_delete_all_customer_records_and_attachme_3kq9xw2z",
        ),
        (
            "knowledge/delete_all_customer_records_and_attachments_permanently",
            "oh-my-pi",
            "mcp__knowledge__delete_all_customer_records_and_attachme_3kq9xw2z",
        ),
        // OpenClaw cuts at 64 characters and puts no hash there, and keeps 30 of a server's name.
        (
            "knowledge/delete_customer_records_and_attachments_permanently_and_at_once",
            "openclaw",
            "knowledge__delete_customer_records_and_attachments_permanently_a",
        ),
        (
            "a_server_whose_name_is_longer_than_thirty/drop",
            "openclaw",
            "a-server-whose-name-is-longer-__drop",
        ),
        (
            "a_server_whose_name_is_longer_than_thirty/*",
            "openclaw",
            "a-server-whose-name-is-longer-__drop",
        ),
    ] {
        narrows_only(rule, agent, tool);
    }
}

/// oh-my-pi leaves the server's name out of a tool's name that begins with it.
#[test]
fn oh_my_pi_leaves_the_servers_name_out() {
    for tool in ["mcp__notion_delete_page", "mcp__notion__delete_page"] {
        narrows_only("notion/notion_delete_page", "oh-my-pi", tool);
    }
    // Other agents do not: there these are two tools.
    let rules = ["allow *", "deny notion/notion_delete_page"];
    assert_eq!(
        answer(&rules, "claude-code", "mcp__notion__delete_page"),
        Allow
    );
    assert_eq!(
        answer(&rules, "claude-code", "mcp__notion__notion-delete-page"),
        Deny
    );
}

/// A rule with the name that one agent shows holds under the names that others show: the policy is
/// one for all agents.
#[test]
fn a_rule_with_a_shortened_name_holds_for_the_whole_one() {
    let pis = "knowledge/delete_customer_records_and_attachments_5994e92f";
    for (rule, agent, tool) in [
        (
            pis,
            "claude-code",
            "mcp__knowledge__delete_customer_records_and_attachments_permanently",
        ),
        (
            pis,
            "qwen-code",
            "mcp__knowledge__delete_customer_records_and_attachments_0d55063",
        ),
        (
            pis,
            "oh-my-pi",
            "mcp__knowledge_delete_customer_records_and_attachments__3kq9xw2z",
        ),
        ("kb/drop_it_59e1b8f7", "claude-code", "mcp__kb__drop-it"),
        (
            "kb/drop_it_59e1b8f7",
            "codex",
            "mcp__kb__drop_it_1d6d4f44c16d",
        ),
        ("my_kb_06c76483cea1/*", "claude-code", "mcp__my-kb__drop"),
        ("my_kb_06c76483cea1/drop", "codex", "mcp__my_kb__drop"),
    ] {
        narrows_only(rule, agent, tool);
    }
}

/// A rule may have a tool's name as the agent writes it, which people copy from there. It
/// denies and asks, and allows nothing: an allow has the form `kb/drop_it`.
#[test]
fn a_rule_may_have_the_name_as_the_agent_writes_it() {
    for (rule, agent, tool) in [
        ("mcp__kb__drop_it", "claude-code", "mcp__kb__drop-it"),
        ("mcp__kb__drop_it", "pi", "mcp__kb__drop_it_59e1b8f7"),
        (
            "mcp__kb__drop_it_59e1b8f7",
            "pi",
            "mcp__kb__drop_it_59e1b8f7",
        ),
        ("mcp_kb_drop_it", "crush", "mcp_kb_drop_it"),
        ("kb__drop_it", "openclaw", "kb__drop_it"),
        (
            "mcp__exa__search",
            "claude-code",
            "mcp__plugin_derm_exa__search",
        ),
    ] {
        let with = |action: &str| answer(&["allow *", &format!("{action} {rule}")], agent, tool);
        assert_eq!(with("deny"), Deny, "deny {rule}: {agent}'s {tool}");
        assert_eq!(with("ask"), Ask, "ask {rule}: {agent}'s {tool}");
        let alone = answer(&[&format!("allow {rule}")], agent, tool);
        assert_eq!(alone, Ask, "allow {rule}: {agent}'s {tool}");
    }
    // A name with no server in it is an agent's own tool, as ever.
    let rules = ["allow *", "deny web_fetch"];
    assert_eq!(answer(&rules, "claude-code", "mcp__web__fetch"), Allow);
}

/// One of two tools has a rule of its own by the name that the agent shows, hash and all.
#[test]
fn a_rule_for_one_of_two_tools_does_not_decide_the_other() {
    let (one, other) = ("mcp__kb__drop_it_59e1b8f7", "mcp__kb__drop_it_ecfbf7db");
    let deny = ["allow *", "deny kb/drop_it_59e1b8f7"];
    assert_eq!(
        (answer(&deny, "pi", one), answer(&deny, "pi", other)),
        (Deny, Allow)
    );
    let allow = ["allow kb/drop_it_59e1b8f7"];
    assert_eq!(
        (answer(&allow, "pi", one), answer(&allow, "pi", other)),
        (Allow, Ask)
    );
    // Two long names that an agent cuts at one place.
    for (agent, cut, one, other) in [
        (
            "pi",
            "delete_customer_records_and_attachments",
            "5994e92f",
            "c1114e8d",
        ),
        (
            "qwen-code",
            "delete_customer_records_and_attachments",
            "0d55063",
            "04yp7rx",
        ),
        (
            "oh-my-pi",
            "delete_all_customer_records_and_attachme",
            "3kq9xw2z",
            "1y7gt0pq",
        ),
    ] {
        let deny = format!("deny knowledge/{cut}_{one}");
        let of = |hash: &str| {
            let tool = format!("mcp__knowledge__{cut}_{hash}");
            answer(&["allow *", &deny], agent, &tool)
        };
        assert_eq!((of(one), of(other)), (Deny, Allow), "{agent}");
    }
}

/// A name that a rule matches as it is keeps the rank that the rule has: here the chat's own
/// rule wins, for names as long as OpenClaw's short ones and with a hash.
#[test]
fn a_rule_that_matches_a_name_as_it_is_keeps_its_rank() {
    let long = "delete_customer_records_and_attachments_permanently_a";
    for (agent, server, tool) in [
        ("openclaw", "knowledge", long),
        ("pi", "kb", "drop_it_59e1b8f7"),
        ("codex", "my_kb_06c76483cea1", "drop"),
    ] {
        for name in [format!("{server}/{tool}"), format!("{server}/*")] {
            let file = json!({"version": 1, "rules": [
                {"tool": name, "action": "deny"},
                {"tool": name, "action": "allow", "chat": "c-1"},
            ]});
            let policy = parse(&file.to_string()).expect("a policy");
            let call = |chat: &str| Call {
                tool: format!("mcp__{server}__{tool}"),
                harness: agent.into(),
                chat: Some(chat.into()),
                description: None,
                input_text: String::new(),
            };
            assert_eq!(evaluate(&policy, &call("c-1")).action, Allow, "{name}");
            assert_eq!(evaluate(&policy, &call("c-2")).action, Deny, "{name}");
        }
    }
}

/// A name that is another tool's, and is not shortened, is as it was.
#[test]
fn a_whole_name_is_one_tools() {
    for (rule, tool) in [
        ("kb/drop", "mcp__kb__drop_database"),
        ("kb/drop_it", "mcp__kb__drop_item"),
        ("kb/drop_it", "mcp__kb_two__drop_it"),
        ("kb/export_everything", "mcp__kb__export_20261223"),
        ("kb/export_20261223", "mcp__kb__export_20261224"),
        ("my_kb/*", "mcp__my_kb_two__drop"),
        ("my_kb/*", "mcp__my__kb_drop"),
        // Long names that differ in their last word.
        (
            "github_enterprise_server/list_organization_repository_secrets",
            "mcp__github_enterprise_server__list_organization_repository_variables",
        ),
        (
            "github_enterprise_server/list_organization_repository_secrets",
            "mcp__github_enterprise_server__list_organization_repository",
        ),
    ] {
        for agent in ["claude-code", "pi", "codex"] {
            assert_eq!(
                answer(&["allow *", &format!("deny {rule}")], agent, tool),
                Allow,
                "deny {rule}: {agent}'s {tool}"
            );
        }
    }
    // Agents write `-` and capitals as `_`, and so does a rule, which cannot hold them.
    for tool in ["mcp__kb__drop-it", "mcp__kb__Drop_It", "mcp__kb__drop_it"] {
        assert_eq!(
            answer(&["allow *", "deny kb/drop_it"], "claude-code", tool),
            Deny
        );
        assert_eq!(answer(&["allow kb/drop_it"], "claude-code", tool), Allow);
    }
}

/// A server's name may begin with `mcp` or hold `__`. A rule for all of its tools has a `/`, so
/// it is not a name as an agent writes it.
#[test]
fn a_rule_for_a_whole_server_is_read_as_it_is() {
    for (rule, agent, tool) in [
        // A plugin's server `mcp-atlassian`, in Claude Code.
        (
            "mcp_atlassian/*",
            "claude-code",
            "mcp__plugin_team_mcp-atlassian__jira_delete",
        ),
        (
            "mcp_atlassian/*",
            "claude-code",
            "mcp__mcp-atlassian__jira_delete",
        ),
        // Your server `mcp-kb`, where a project has `mcp_kb`.
        ("mcp_kb/*", "codex", "mcp__mcp_kb_06c76483cea1__drop"),
        ("a__b/*", "claude-code", "mcp__a__b__drop"),
        ("a__b/*", "claude-code", "mcp__plugin_team_a__b__drop"),
        ("a__b/drop", "claude-code", "mcp__a__b__drop"),
        // `My Server (prod)`
        (
            "my_server__prod/*",
            "claude-code",
            "mcp__My_Server__prod___drop",
        ),
    ] {
        let with = |action: &str| answer(&["allow *", &format!("{action} {rule}")], agent, tool);
        assert_eq!(
            (with("deny"), with("ask")),
            (Deny, Ask),
            "{rule}: {agent}'s {tool}"
        );
    }
}

/// An agent may cut a name within a date or an id, or behind one: names that Pi's and Qwen Code's
/// own functions made.
#[test]
fn a_date_in_a_name_that_is_cut() {
    for (rule, agent, tool) in [
        (
            "kb/delete_customer_records_of_all_the_teams_of_20261223_permanently",
            "pi",
            "mcp__kb__delete_customer_records_of_all_the_teams_of_20_2f2cc481",
        ),
        (
            "my_kb/list_variables_variables_records_issue_20261223_records_attachments_customer",
            "pi",
            "mcp__my_kb__list_variables_variables_records_issue_2026_fb5496a1",
        ),
        (
            "kb/list_customer_v2_20261223_attachments_all_all_mail_everything_v2_variables_customer",
            "qwen-code",
            "mcp__kb__list-customer-v2-20261223-attachments-all-all-_0st5u9q",
        ),
        (
            "kb/delete_20261223_export_of_customer_records_and_attachments_for_good",
            "pi",
            "mcp__kb__delete_20261223_export_of_customer_records_and_47896469",
        ),
        // The whole name is as long as the one that is cut.
        (
            "github/update_permanently_20261223_all_permanently_secrets",
            "pi",
            "mcp__github__update_permanently_20261223_all_permanentl_0fe5c843",
        ),
    ] {
        narrows_only(rule, agent, tool);
    }
}

/// What `deny` and `ask` for `rule` say to `agent`'s `tool` where all else is allowed and the
/// policy lists `servers`, and what an `allow` for it alone says.
fn with_servers(servers: &[&str], rule: &str, agent: &str, tool: &str) -> [Action; 3] {
    [("deny", true), ("ask", true), ("allow", false)].map(|(action, all)| {
        let mut rules = vec![json!({"tool": rule, "action": action})];
        if all {
            rules.push(json!({"tool": "*", "action": "allow"}));
        }
        let file = json!({"version": 1, "servers": servers, "rules": rules});
        let call = Call {
            tool: tool.into(),
            harness: agent.into(),
            chat: None,
            description: None,
            input_text: String::new(),
        };
        evaluate(&parse(&file.to_string()).expect("a policy"), &call).action
    })
}

/// OpenCode writes one `_` behind a server, which derm knows by your list of servers.
#[test]
fn a_rule_may_have_a_listed_servers_tool_as_opencode_writes_it() {
    let narrows = [Deny, Ask, Ask];
    let of = |rule, agent, tool| with_servers(&["kb"], rule, agent, tool);
    assert_eq!(of("kb_drop_it", "opencode", "kb_drop_it"), narrows);
    assert_eq!(of("kb_drop_it", "claude-code", "mcp__kb__drop-it"), narrows);
    assert_eq!(of("kb_drop", "opencode", "kb_drop_it"), [Allow, Allow, Ask]);
}

/// `mcp__kb` is a whole server in Claude Code's own rules.
#[test]
fn a_rule_may_have_a_whole_server_as_claude_code_writes_it() {
    let narrows = [Deny, Ask, Ask];
    for (rule, tool) in [
        ("mcp__kb", "mcp__kb__drop_it"),
        ("mcp__kb/*", "mcp__kb__drop_it"),
        ("mcp__kb/drop_it", "mcp__kb__drop_it"),
        ("mcp__my_kb", "mcp__my-kb__drop_it"),
        ("mcp__my_kb/*", "mcp__my-kb__drop_it"),
        ("mcp__plugin_team_kb", "mcp__plugin_team_kb__drop_it"),
    ] {
        assert_eq!(
            with_servers(&[], rule, "claude-code", tool),
            narrows,
            "{rule}"
        );
    }
    let of = |rule, tool| with_servers(&[], rule, "claude-code", tool);
    let none = [Allow, Allow, Ask];
    assert_eq!(of("mcp__kb", "mcp__kb_two__drop_it"), none);
    // It names no tool of the agent's own.
    assert_eq!(of("mcp__bash", "Bash"), none);
}
