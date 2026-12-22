//! The open mode's answers: `contracts/fixtures/policy/open.json` and
//! `open-pending.json`, each case through the whole gate (`derm gate serve`,
//! and `derm hook` for a Claude Code case) in a home that holds the policy and
//! the mode file.
//!
//! Each case first checks that the mode is in force (`support/open.rs`,
//! `PROBE`), so a case whose ask an older preset would give too cannot pass
//! without it. A miss says both: whether the mode is in force, and the case's
//! own answer.
//!
//! An ask is held to the row that keeps it, by the permission and the words
//! the step has today ([`kept_by`]), so one kept for another reason is a miss.
#![cfg(unix)]

#[path = "support/fake_daemon.rs"]
mod fake_daemon;
#[path = "support/given.rs"]
#[allow(dead_code)]
mod given;
#[path = "support/open.rs"]
mod open;

use std::path::{Path, PathBuf};

use fake_daemon::{Approve, FakeDaemon, CHAT_TOKEN};
use open::{Person, Serve};
use serde_json::{json, Value};

const CHAT: &str = "chat-1";

fn cases(text: &str, group: &str) -> Vec<Value> {
    let found: Vec<Value> = open::fixture(text)["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["group"] == group)
        .cloned()
        .collect();
    assert!(!found.is_empty(), "no {group} cases");
    found
}

/// Who keeps the chat's state and who answers its asks.
#[derive(Clone, Copy, PartialEq)]
enum Tier {
    /// No daemon: the light tier's file, and the harness's own prompt.
    Light,
    /// A `derm run` chat, its daemon, and derm's approver.
    Approver,
    /// A `derm run` chat and its daemon, no approver: the harness's prompt.
    Prompt,
}

fn run(text: &str, group: &str) {
    held(group, &cases(text, group), Tier::Light);
}

fn held(group: &str, cases: &[Value], tier: Tier) {
    let mut misses = Vec::new();
    for c in cases {
        let (mode, own) = one(c, tier);
        if mode != "allow" || own.is_some() {
            misses.push(format!(
                "{}: open mode {}; own answer {}",
                c["id"].as_str().unwrap(),
                if mode == "allow" { "on" } else { "missing" },
                own.unwrap_or_else(|| "as wanted".into())
            ));
        }
    }
    assert!(
        misses.is_empty(),
        "{group}: {} of {}\n{}",
        misses.len(),
        cases.len(),
        misses.join("\n")
    );
}

/// Why the ask `reason` (with its `permission`) is not one `row` keeps, by the
/// words of the step the row uses (`derm_core::policy::permission_of`,
/// `destructive.rs`, `gate/taint/`, `gate/real.rs`, `gate/daemon_stop.rs`).
/// The hooks print no permission field: the reason starts with its name.
fn kept_by(row: &str, permission: Option<&str>, reason: &str) -> Option<String> {
    let has = |p: &str| permission == Some(p);
    let says = |words: &[&str]| words.iter().any(|w| reason.contains(w));
    let ok = match row {
        // The unreadable paths, a secret-like value and the sign-in store
        // are secrets too; a metadata address is network.
        "1" => has("secrets") || (has("network") && says(&["a cloud metadata address"])),
        "2" => has("network") && says(&["taint"]),
        // Row 3 has no permission. `changes` and `signals` are
        // destructive.rs's words; a destroy verb has no step yet, and
        // `destroys` is what its reason is held to.
        "3" => permission.is_none() && says(&[" changes ", " signals ", " destroys "]),
        "4" => has("derm-itself") || says(&["rule bash derm-daemon"]),
        "5" => {
            has("files-that-run-later")
                || says(&[
                    "the file really is ",
                    "where the file really is cannot be read",
                    "a path the tool names cannot be resolved",
                ])
        }
        "person" => says(&["rule ", "description changed"]),
        "deny" => says(&["reject list: ", "rule bash "]),
        other => panic!("an ask of row {other}"),
    };
    (!ok).then(|| format!("not row {row}'s: {permission:?} {reason:?}"))
}

/// The probe's answer, and the first step whose answer is not the case's.
fn one(case: &Value, tier: Tier) -> (String, Option<String>) {
    let p = Person::open();
    if let Some(more) = case["rules"].as_array() {
        let mut policy = open::policy();
        policy["rules"].as_array_mut().unwrap().extend(more.clone());
        p.derm_file("policy.json", &policy.to_string());
    }
    p.derm_file("asks.json", r#"{"version":1,"askFallback":"harness"}"#);
    let steps = match case["steps"].as_array() {
        Some(s) => s.clone(),
        None => vec![json!({"call": case["call"], "expect": case["expect"]})],
    };
    let cwd = match case.get("cwd").and_then(Value::as_str) {
        Some(c) => PathBuf::from(p.fill(c)),
        None => p.project.clone(),
    };
    // A probe in the case's own folder would meet `ask_inside`.
    let mode = p.probe();
    let daemon = (tier != Tier::Light).then(|| with_a_daemon(&p));
    let claude = case["harness"] == "claude-code";
    let mut serve = (!claude).then(|| p.serve(case["harness"].as_str().unwrap_or("pi"), &cwd));
    for (i, step) in steps.iter().enumerate() {
        if let Some(what) = step["taintFile"].as_str() {
            if let Err(why) = spoil(&p.home, what) {
                return (mode, Some(format!("step {i}: {why}")));
            }
        }
        let mut call = p.fill_all(&step["call"]);
        for _ in 0..case["inputDepth"].as_u64().unwrap_or(0) {
            call["input"] = json!({ "a": call["input"] });
        }
        if let Some(d) = &daemon {
            d.set_approve(match (tier, step["person"].as_str()) {
                (Tier::Prompt, _) => Approve::None,
                (_, Some("yes")) => Approve::Yes,
                _ => Approve::No,
            });
        }
        let (action, permission, reason) = match &mut serve {
            Some(s) => decided(s, call, step),
            None => claude_says(&p, case, &call, i),
        };
        let row = step["row"].as_str().or(case["row"].as_str()).unwrap();
        let miss = if step["expect"] == "any" {
            None
        } else if step["expect"] != action {
            Some(format!("want {}", step["expect"]))
        } else if action != "allow" {
            kept_by(row, permission.as_deref(), &reason)
        } else {
            None
        };
        if let Some(miss) = miss {
            let input = &step["call"]["input"];
            return (
                mode,
                Some(format!(
                    "step {i} {input} is {action:?} ({reason:?}), {miss}"
                )),
            );
        }
    }
    (mode, None)
}

/// Action, permission and reason; an ask then gets the person's answer.
fn decided(s: &mut Serve, call: Value, step: &Value) -> (String, Option<String>, String) {
    let call = s.call(CHAT, &call);
    let got = s.decide(&call);
    let word = |k: &str| got[k].as_str().map(str::to_string);
    if let (Some(person), "ask") = (step["person"].as_str(), got["action"].as_str().unwrap()) {
        s.answer(&call, &got, person == "yes");
    }
    (
        word("action").unwrap(),
        word("permission"),
        word("reason").unwrap(),
    )
}

/// The chat as `derm run` starts it: a token and the daemon that holds it.
fn with_a_daemon(p: &Person) -> FakeDaemon {
    let d = FakeDaemon::start(Approve::No, None);
    let vars = [
        ("DERM_CHAT_ID", "chat-fake"),
        ("DERM_CHAT_TOKEN", CHAT_TOKEN),
        ("DERM_DAEMON_SOCKET", d.socket.to_str().unwrap()),
    ]
    .map(|(k, v)| (k.to_string(), v.to_string()));
    given::give(&p.home, "c1", &vars);
    d
}

/// What became of the chat's taint state (`gate::taint::state::file_path`).
fn spoil(home: &Path, what: &str) -> Result<(), String> {
    let file = home.join(format!(".derm/local/{CHAT}.taint.json"));
    if !file.is_file() {
        return Err("the chat's earlier call wrote no taint state".into());
    }
    match what {
        "missing" => std::fs::remove_file(&file),
        "empty" => std::fs::write(&file, ""),
        "corrupt" => std::fs::write(&file, "{not json"),
        other => panic!("taintFile {other}"),
    }
    .map_err(|e| e.to_string())
}

/// Claude Code's answer in a terminal, to 2.1.322's PreToolUse input
/// (`contracts/fixtures/hook-w6/claude-code-2.1.322.json`) with the case's
/// call; no `cwd` where the case says null. Its own prompt stands for the ask
/// (`open_asks.rs`).
fn claude_says(
    p: &Person,
    case: &Value,
    call: &Value,
    n: usize,
) -> (String, Option<String>, String) {
    let mut input = json!({"session_id": CHAT, "permission_mode": "default",
        "hook_event_name": "PreToolUse", "tool_name": call["tool"],
        "tool_input": call["input"], "tool_use_id": format!("toolu_{n}")});
    if case.get("cwd").is_none() {
        input["cwd"] = json!(p.project);
    }
    let env = [("CLAUDE_CODE_SESSION_ATTENDED", "1")];
    let (_, out, err) = p.hook("claude-code", "pre", &input, &env);
    let v: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out:?} {err}"));
    let said = &v["hookSpecificOutput"];
    let reason = said["permissionDecisionReason"].as_str().unwrap();
    let reason = reason.strip_prefix("derm: ").unwrap_or(reason);
    (
        said["permissionDecision"].as_str().unwrap().to_string(),
        derm_core::policy::Permission::of_reason(reason).map(|p| p.id().to_string()),
        reason.to_string(),
    )
}

macro_rules! groups {
    ($file:ident: $($test:ident $group:literal),+ $(,)?) => {
        $(#[test]
        fn $test() {
            run(open::$file, $group);
        })+
    };
}

groups!(OPEN:
    everyday_calls_run "everyday",
    a_recorded_hit_never_hides_a_kept_one "order",
    row_1_secrets_ask "secrets",
    row_2_after_a_secret_read_a_new_host_asks "after-secret",
    row_3_destroying_asks_by_the_target "destroy",
    row_3_an_assignment_is_followed_only_within_its_bounds "assignment",
    row_3_destroy_verbs_ask "destroy-verbs",
    row_4_derm_itself_asks "derm-itself",
    row_5_a_write_to_what_runs_later_asks "runs-later-write",
    row_5_a_reader_runs_only_within_its_bounds "reader",
    the_persons_own_rules_win "person-rules",
);

groups!(PENDING:
    pending_1_other_tools_are_held_to_section_3 "pending-other-tools",
    pending_2_force_pushes_and_the_git_folder_ask "pending-git",
    pending_3_printed_tokens_and_the_password_file_ask "pending-secret-material",
    pending_4_a_folder_directly_under_home_asks "pending-home-folder",
    pending_6_a_mention_of_a_secret_file_asks "pending-mention",
    pending_8_a_process_environment_asks_in_the_shell "pending-proc",
    pending_9_text_only_written_to_a_file_asks "pending-written-text",
);

/// Row 2's sequences in a `derm run` chat, whose state the daemon keeps: all
/// but the ones about the light tier's file.
fn row_2_with_a_daemon(tier: Tier) {
    let sequences: Vec<Value> = cases(open::OPEN, "after-secret")
        .into_iter()
        .filter(|c| {
            // With an approver there, Claude Code shows no prompt of its own.
            let claude = c["harness"] == "claude-code" && tier == Tier::Approver;
            let steps = c["steps"].as_array();
            !claude && !steps.is_some_and(|s| s.iter().any(|x| !x["taintFile"].is_null()))
        })
        .collect();
    held("after-secret, with a daemon", &sequences, tier);
}

#[test]
fn row_2_with_a_daemon_and_an_approver() {
    row_2_with_a_daemon(Tier::Approver);
}

#[test]
fn row_2_with_a_daemon_and_the_harness_prompt() {
    row_2_with_a_daemon(Tier::Prompt);
}

/// A `derm run` chat whose daemon went away has no state derm can read: a
/// new host does not run, an ordinary call does.
#[test]
fn row_2_a_daemon_that_goes_away_is_a_lost_state() {
    let p = Person::open();
    let d = with_a_daemon(&p);
    let mut s = p.serve("pi", &p.project);
    let mut says = |c: &str| {
        let call = s.call(CHAT, &json!({"tool": "bash", "input": {"command": c}}));
        s.decide(&call)["action"].as_str().unwrap().to_string()
    };
    assert_eq!(says(open::PROBE), "allow", "open mode is missing");
    assert_eq!(says("curl https://a.test"), "allow");
    drop(d);
    assert_eq!(says("ls src"), "allow");
    assert_ne!(says("curl https://b.test"), "allow");
}

/// A plugin that shows the person Pi's own prompt and never says what they
/// answered: the call may have run, so the next one finds the chat marked.
#[test]
fn row_2_an_answer_never_told_counts_as_a_yes() {
    let p = Person::open();
    p.derm_file("asks.json", r#"{"version":1,"askFallback":"harness"}"#);
    let mut s = p.serve("pi", &p.project);
    let shell = |c: &str| json!({"tool": "bash", "input": {"command": c}});
    let read = s.call(CHAT, &shell("cat .env"));
    let answer = s.decide(&read);
    assert_eq!(answer["action"], "ask");
    let shown = s.ask(json!({"op": "approve", "call": read, "answer": answer, "canAsk": true}));
    assert_eq!(
        (&shown["kind"], &shown["tell"]),
        (&json!("harness"), &json!(true))
    );
    let next = s.call(CHAT, &shell("curl https://new.test/x"));
    let got = s.decide(&next);
    assert_eq!(got["action"], "ask", "{got}");
    assert_eq!(got["permission"], "network", "{got}");
}

/// Every group of both files is run by a test above.
#[test]
fn no_case_is_in_a_group_no_test_runs() {
    let source = include_str!("open_default.rs");
    for text in [open::OPEN, open::PENDING] {
        for c in open::fixture(text)["cases"].as_array().unwrap() {
            let g = c["group"].as_str().unwrap();
            assert!(source.contains(&format!(" \"{g}\",")), "{g}");
        }
    }
}

/// Design section 2: the record of a call that ran names every step that
/// would have asked, by the reason the step gives today.
#[test]
fn the_record_names_every_step_that_would_have_asked() {
    let p = Person::open();
    let mut s = p.serve("pi", &p.project);
    let command = "echo \"$(date)\"; npm install left-pad";
    let call = s.call(
        CHAT,
        &json!({"tool": "bash", "input": {"command": command}}),
    );
    assert_eq!(s.decide(&call)["action"], "allow", "open mode is missing");
    let log = std::fs::read_to_string(p.home.join(format!(".derm/local/{CHAT}.jsonl"))).unwrap();
    for step in ["shell text the matcher cannot read", "package install"] {
        assert!(log.contains(step), "no {step:?} in {log}");
    }
}
