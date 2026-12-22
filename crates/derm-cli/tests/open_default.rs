//! The open mode's answers: `contracts/fixtures/policy/open.json` and
//! `open-pending.json`, each case through the whole gate (`derm gate serve`,
//! and `derm hook` for a Claude Code case) in a home that holds the policy and
//! the mode file.
//!
//! Each case first checks that the mode is in force (`support/open.rs`,
//! `PROBE`), so a case whose ask an older preset would give too cannot pass
//! without it. A miss says both: whether the mode is in force, and the case's
//! own answer.
#![cfg(unix)]

#[path = "support/open.rs"]
mod open;

use std::path::{Path, PathBuf};

use open::Person;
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

fn run(text: &str, group: &str) {
    let cases = cases(text, group);
    let mut misses = Vec::new();
    for c in &cases {
        let (mode, own) = one(c);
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

/// The probe's answer, and the first step whose answer is not the case's.
fn one(case: &Value) -> (String, Option<String>) {
    let p = Person::open();
    if let Some(more) = case["rules"].as_array() {
        let mut policy = open::policy();
        policy["rules"].as_array_mut().unwrap().extend(more.clone());
        p.derm_file("policy.json", &policy.to_string());
    }
    let steps = match case["steps"].as_array() {
        Some(s) => s.clone(),
        None => vec![json!({"call": case["call"], "expect": case["expect"]})],
    };
    let cwd = match case.get("cwd").and_then(Value::as_str) {
        Some(c) => PathBuf::from(p.fill(c)),
        None => p.project.clone(),
    };
    if case["harness"] == "claude-code" {
        // Claude Code's own prompt stands for the ask (`open_asks.rs`).
        p.derm_file("asks.json", r#"{"version":1,"askFallback":"harness"}"#);
        return (p.probe(), claude(&p, case, &steps[0]));
    }
    let agent = case["harness"].as_str().unwrap_or("pi");
    // A probe in the case's own folder would meet `ask_inside`.
    let mode = p.probe();
    let mut s = p.serve(agent, &cwd);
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
        let call = s.call(CHAT, &call);
        let got = s.decide(&call);
        if step["expect"] != "any" && got["action"] != step["expect"] {
            return (
                mode,
                Some(format!(
                    "step {i} {} is {} ({}), want {}",
                    step["call"]["input"], got["action"], got["reason"], step["expect"]
                )),
            );
        }
        if step["person"] == "yes" && got["action"] == "ask" {
            s.yes(&call, &got);
        }
    }
    (mode, None)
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

/// Claude Code 2.1.322's PreToolUse input (`contracts/fixtures/hook-w6/
/// claude-code-2.1.322.json`), with the case's call and no `cwd`.
fn claude(p: &Person, case: &Value, step: &Value) -> Option<String> {
    assert!(case["cwd"].is_null() && step["call"]["tool"] == "Bash");
    let input = json!({"session_id": CHAT, "permission_mode": "default",
        "hook_event_name": "PreToolUse", "tool_name": "Bash",
        "tool_input": p.fill_all(&step["call"]["input"]), "tool_use_id": "toolu_1"});
    let env = [("CLAUDE_CODE_SESSION_ATTENDED", "1")];
    let (_, out, err) = p.hook("claude-code", "pre", &input, &env);
    let v: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out:?} {err}"));
    let got = &v["hookSpecificOutput"]["permissionDecision"];
    (*got != step["expect"]).then(|| format!("{got} ({out}), want {}", step["expect"]))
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
);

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
