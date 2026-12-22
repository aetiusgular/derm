//! The three older presets keep their answers: every call of the existing
//! fixtures (`cases.json`, `g6-shell.json`, lane W's `preset-cases.json`) under
//! each of them, held to `contracts/fixtures/policy/older-presets.json`,
//! recorded at `1e6da351`, before the open mode. Action, permission and
//! reason. Green when written, and to stay green: a new mode or preset changes
//! no answer here.

use derm_core::policy::{evaluate, parse, Call};
use serde_json::Value;

const PRESETS: &[(&str, &str)] = &[
    (
        "workspace-write",
        include_str!("../../derm-cli/src/setup/presets/workspace-write.json"),
    ),
    (
        "read-only",
        include_str!("../../derm-cli/src/setup/presets/read-only.json"),
    ),
    (
        "strict",
        include_str!("../../derm-cli/src/setup/presets/strict.json"),
    ),
];
const FIXTURES: &[(&str, &str)] = &[
    (
        "cases",
        include_str!("../../../contracts/fixtures/policy/cases.json"),
    ),
    (
        "g6-shell",
        include_str!("../../../contracts/fixtures/policy/g6-shell.json"),
    ),
    (
        "preset-cases",
        include_str!("../../../tests/cli-contract/checks/W/preset-cases.json"),
    ),
];
const RECORDED: &str = include_str!("../../../contracts/fixtures/policy/older-presets.json");

/// `[case id, answer]` of every call of `fixture` under `preset`.
fn answers(preset: &str, fixture: &str) -> Vec<(u64, String)> {
    let doc: Value = serde_json::from_str(preset).unwrap();
    let policy = parse(&doc["policy"].to_string()).unwrap();
    let cases: Value = serde_json::from_str(fixture).unwrap();
    let cases = cases["cases"].as_array().unwrap();
    cases
        .iter()
        .map(|c| {
            let call: Call = serde_json::from_value(c["call"].clone()).unwrap();
            let d = serde_json::to_value(evaluate(&policy, &call)).unwrap();
            let word = |k: &str| d[k].as_str().unwrap_or("-").to_string();
            (
                c["id"].as_u64().unwrap(),
                [word("action"), word("permission"), word("reason")].join(" | "),
            )
        })
        .collect()
}

#[test]
fn every_existing_fixture_keeps_its_answer_under_the_older_presets() {
    let recorded: Value = serde_json::from_str(RECORDED).unwrap();
    let texts = recorded["answers"].as_array().unwrap();
    let mut misses = Vec::new();
    let mut held = 0;
    for (preset, policy) in PRESETS {
        for (fixture, cases) in FIXTURES {
            // `[id, index into answers]`, in the fixture's order. A case a
            // fixture gains later is not recorded and not held here.
            let want = recorded["presets"][preset][fixture].as_array().unwrap();
            let got = answers(policy, cases);
            assert!(got.len() >= want.len(), "{fixture} lost cases");
            for pair in want {
                let (id, text) = (&pair[0], &texts[pair[1].as_u64().unwrap() as usize]);
                let now = got.iter().find(|(i, _)| id == i).map(|(_, a)| a.as_str());
                if now != text.as_str() {
                    misses.push(format!("{preset}, {fixture} {id}: {now:?}, was {text}"));
                }
                held += 1;
            }
        }
    }
    assert_eq!(held, recorded["held"].as_u64().unwrap());
    assert!(
        misses.is_empty(),
        "{}:\n{}",
        misses.len(),
        misses.join("\n")
    );
}
