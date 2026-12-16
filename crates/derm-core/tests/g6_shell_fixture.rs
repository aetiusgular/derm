//! G6 red tests (`plans/gate_shell_matcher_plan.md`): the shell-text step
//! (`contracts/policy.md` section 4, step 7b) against forms Terminal-Bench
//! run D's gate arm refused (`must-pass`, red until G6 lands) and forms that
//! must keep asking after it (`must-ask`, the guards). Policy:
//! `contracts/fixtures/policy/policy.json`.

use derm_core::policy::{evaluate, Action, Call, PolicyFile};
use serde::Deserialize;

const POLICY: &str = include_str!("../../../contracts/fixtures/policy/policy.json");
const CASES: &str = include_str!("../../../contracts/fixtures/policy/g6-shell.json");

#[derive(Deserialize)]
struct Cases {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    id: u32,
    group: String,
    call: Call,
    expect: Expect,
}

#[derive(Deserialize)]
struct Expect {
    action: Action,
}

fn run(group: &str) {
    let policy: PolicyFile = serde_json::from_str(POLICY).expect("policy.json parses");
    let cases: Cases = serde_json::from_str(CASES).expect("g6-shell.json parses");
    let mut misses = Vec::new();
    let mut n = 0;
    for case in cases.cases.into_iter().filter(|c| c.group == group) {
        n += 1;
        let d = evaluate(&policy, &case.call);
        if d.action != case.expect.action {
            misses.push(format!(
                "case {}: got {:?} {:?}, want {:?}",
                case.id, d.action, d.reason, case.expect.action
            ));
        }
    }
    assert!(n > 0, "no {group} cases");
    assert!(misses.is_empty(), "{} of {n}: {misses:#?}", misses.len());
}

#[test]
fn g6_quoted_text_the_shell_does_not_expand_passes() {
    run("must-pass");
}

#[test]
fn g6_what_the_shell_expands_or_runs_still_asks() {
    run("must-ask");
}
