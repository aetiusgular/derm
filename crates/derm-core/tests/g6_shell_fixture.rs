//! G6 tests (`plans/gate_shell_matcher_plan.md`): the shell-text steps
//! against forms Terminal-Bench run D's gate arm refused (`must-pass`) and
//! forms that must ask (`must-ask`). A case with `"lands": "part2"` waits on
//! G6 part 2 (quote-aware step 7b) and must still be red: when part 2 lands
//! the last test fails until the label is removed. Policy:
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
    #[serde(default)]
    lands: Option<String>,
    call: Call,
    expect: Expect,
}

#[derive(Deserialize)]
struct Expect {
    action: Action,
}

fn load() -> (PolicyFile, Vec<Case>) {
    let policy: PolicyFile = serde_json::from_str(POLICY).expect("policy.json parses");
    let cases: Cases = serde_json::from_str(CASES).expect("g6-shell.json parses");
    (policy, cases.cases)
}

fn run(group: &str) {
    let (policy, cases) = load();
    let mut misses = Vec::new();
    let mut n = 0;
    for case in cases
        .into_iter()
        .filter(|c| c.group == group && c.lands.is_none())
    {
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
fn g6_what_the_shell_expands_or_runs_asks() {
    run("must-ask");
}

#[test]
fn g6_landed_must_pass_cases_pass() {
    let (_, cases) = load();
    let landed = cases
        .iter()
        .filter(|c| c.group == "must-pass" && c.lands.is_none())
        .count();
    if landed > 0 {
        run("must-pass");
    }
}

#[test]
fn g6_part2_cases_are_still_red() {
    let (policy, cases) = load();
    let mut flipped = Vec::new();
    for case in cases.iter().filter(|c| c.lands.as_deref() == Some("part2")) {
        if evaluate(&policy, &case.call).action == case.expect.action {
            flipped.push(case.id);
        }
    }
    assert!(
        flipped.is_empty(),
        "now as expected, remove their \"lands\" label: {flipped:?}"
    );
}
