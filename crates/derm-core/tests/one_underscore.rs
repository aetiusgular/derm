//! OpenCode and Kilo write one `_` between an MCP server and its tool, so where the server's name
//! begins with `mcp` or holds `__`, the tool's name looks like another agent's. A rule for the
//! server holds all the same (contracts/policy.md section 4, step 3c).

use derm_core::policy::{evaluate, parse, Action, Action::*, Call};
use serde_json::json;

const AGENTS: [&str; 2] = ["opencode", "kilo"];

/// What the gate answers when `agent` calls `tool` under `rules`, each `<action> <tool>`, in a
/// policy that lists `servers`.
fn answer(servers: &[&str], rules: &[&str], agent: &str, tool: &str) -> Action {
    let rules = rules.iter().map(|rule| {
        let (action, tool) = rule.split_once(' ').expect("an action and a tool");
        json!({"tool": tool, "action": action})
    });
    let rules: Vec<_> = rules.collect();
    let file = json!({"version": 1, "servers": servers, "rules": rules});
    let call = Call {
        tool: tool.into(),
        harness: agent.into(),
        chat: None,
        description: None,
        input_text: String::new(),
    };
    evaluate(&parse(&file.to_string()).expect("a policy"), &call).action
}

/// The servers `mcp-atlassian` and `a__b`: in a rule, by the name that derm reads without a list,
/// and as the agent writes their tool.
const SERVERS: [(&str, &str, &str); 2] = [
    ("mcp_atlassian", "atlassian", "mcp-atlassian_jira_delete"),
    ("a__b", "a", "a__b_jira_delete"),
];

#[test]
fn a_deny_and_an_ask_hold_for_the_server() {
    for agent in AGENTS {
        for (server, _, tool) in SERVERS {
            for listed in [&[server][..], &[]] {
                for rule in [format!("{server}/*"), format!("{server}/jira_delete")] {
                    for (action, held) in [("deny", Deny), ("ask", Ask)] {
                        let rule = format!("{action} {rule}");
                        let got = answer(listed, &["allow *", &rule], agent, tool);
                        assert_eq!(got, held, "{rule}, {listed:?}: {agent}'s {tool}");
                    }
                }
            }
        }
    }
}

/// People wrote `atlassian/*` for the server `mcp-atlassian`, since that held.
#[test]
fn a_deny_by_the_name_read_before_goes_on_holding() {
    for agent in AGENTS {
        for (server, before, tool) in SERVERS {
            for listed in [&[server][..], &[]] {
                for (action, held) in [("deny", Deny), ("ask", Ask)] {
                    let rule = format!("{action} {before}/*");
                    let got = answer(listed, &["allow *", &rule], agent, tool);
                    assert_eq!(got, held, "{rule}, {listed:?}: {agent}'s {tool}");
                }
            }
        }
    }
}

/// `atlassian/*` is for another server than the `mcp-atlassian` that the policy lists.
#[test]
fn an_allow_for_another_server_does_not_reach_a_listed_one() {
    for agent in AGENTS {
        for (server, before, tool) in SERVERS {
            let other = format!("allow {before}/*");
            assert_eq!(answer(&[server], &[&other], agent, tool), Ask, "{tool}");
            // For the server itself it needs both.
            let own = format!("allow {server}/*");
            assert_eq!(answer(&[server], &[&own], agent, tool), Ask, "{tool}");
            assert_eq!(answer(&[server], &[&own, &other], agent, tool), Allow);
            assert_eq!(answer(&[server], &["allow *"], agent, tool), Allow);
        }
    }
}

#[test]
fn other_names_are_as_they_were() {
    let deny = ["allow *", "deny mcp_atlassian/*"];
    for agent in AGENTS {
        for tool in [
            "atlassian_jira_delete",
            "mcp-atlassians_jira_delete",
            "mcp_atlassian",
            "bash",
        ] {
            let got = answer(&["mcp_atlassian"], &deny, agent, tool);
            assert_eq!(got, Allow, "{agent}'s {tool}");
        }
        let kb = |rule| answer(&["kb"], &[rule], agent, "kb_drop_it");
        assert_eq!((kb("allow kb/*"), kb("allow k/*")), (Allow, Ask));
    }
    // Gemini CLI writes `mcp_` before every server.
    let got = answer(
        &["mcp_atlassian"],
        &["allow atlassian/*"],
        "gemini",
        "mcp_atlassian_jira",
    );
    assert_eq!(got, Allow);
}
