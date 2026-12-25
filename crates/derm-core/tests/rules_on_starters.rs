//! A rule on a program that starts another (`bash`, `env`, `sudo`) adds to what the
//! other rules say of the command it starts, and takes nothing from it.

use derm_core::policy::{evaluate, Action, Call, PolicyFile};

fn asked(rules: &serde_json::Value, command: &str) -> Action {
    let policy = serde_json::json!({"version": 1, "rules": rules});
    let policy: PolicyFile = serde_json::from_value(policy).unwrap();
    let call = Call {
        tool: "bash".into(),
        harness: "pi".into(),
        chat: None,
        description: None,
        input_text: command.into(),
    };
    evaluate(&policy, &call).action
}

/// `@` is the command, `%` the same in quotes.
const STARTERS: &[(&str, &str)] = &[
    ("bash", "bash -c %"),
    ("bash", "bash -lc %"),
    ("sh", "sh -c %"),
    ("sh", "sudo sh -c %"),
    ("zsh", "zsh -c %"),
    ("env", "env @"),
    ("env", "env -i A=1 @"),
    ("env", "env bash -c %"),
    ("sudo", "sudo @"),
    ("sudo", "sudo -u root @"),
    ("timeout", "timeout 5 @"),
    ("nice", "nice -n 5 @"),
    ("nohup", "nohup @"),
    ("time", "time @"),
    ("xargs", "xargs @"),
    ("xargs", "xargs -n 1 @"),
    ("command", "command @"),
    ("exec", "exec @"),
    ("eval", "eval %"),
    ("su", "su -c %"),
    ("parallel", "parallel ::: %"),
    ("flock", "flock /tmp/l @"),
];

fn rank(a: Action) -> u8 {
    match a {
        Action::Allow => 0,
        Action::Ask => 1,
        Action::Deny => 2,
    }
}

#[test]
fn a_rule_on_a_starter_takes_nothing_from_the_others() {
    let mut wrong = Vec::new();
    for (starter, form) in STARTERS {
        let line = form.replace('%', "'git push'").replace('@', "git push");
        for (its, held) in [("deny", Action::Deny), ("ask", Action::Ask)] {
            let mut rules = vec![
                serde_json::json!({"tool": "bash", "action": "allow"}),
                serde_json::json!({"tool": "bash", "command": ["git", "push"], "action": its}),
            ];
            let alone = asked(&rules.clone().into(), &line);
            assert_eq!(alone, held, "{line}");
            for more in ["deny", "ask", "allow"] {
                for own in [vec![*starter, "foo"], vec![*starter]] {
                    rules.truncate(2);
                    rules.push(serde_json::json!({"tool": "bash", "command": own, "action": more}));
                    let said = asked(&rules.clone().into(), &line);
                    if rank(said) < rank(alone) {
                        wrong.push(format!("{line}: {said:?}, with {more} on {own:?}"));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The rule on the starter itself holds too, and only for its own words.
#[test]
fn the_rule_on_the_starter_holds() {
    let rules = serde_json::json!([
        {"tool": "bash", "action": "allow"},
        {"tool": "bash", "command": ["env", "foo"], "action": "ask"},
        {"tool": "bash", "command": ["bash"], "action": "deny"}
    ]);
    assert_eq!(asked(&rules, "env foo"), Action::Ask);
    assert_eq!(asked(&rules, "env ls"), Action::Allow);
    assert_eq!(asked(&rules, "env bash x.sh"), Action::Deny);
    assert_eq!(asked(&rules, "sudo bash -c ls"), Action::Deny);
}

/// An allow for a starter opens no more than its own words, where nothing else is allowed.
#[test]
fn an_allow_on_a_starter_does_not_widen() {
    for (starter, form) in STARTERS {
        let line = form.replace('%', "'git push'").replace('@', "git push");
        let rules = serde_json::json!([
            {"tool": "bash", "command": [starter, "foo"], "action": "allow"},
            {"tool": "bash", "command": ["git", "push"], "action": "ask"}
        ]);
        assert_eq!(asked(&rules, &line), Action::Ask, "{line}");
    }
}

/// Many starters in one another are read in a time that goes with the line's length.
#[test]
fn starters_in_one_another_take_no_longer_than_their_length_says() {
    let rules = serde_json::json!([
        {"tool": "bash", "action": "allow"},
        {"tool": "bash", "command": ["env", "foo"], "action": "deny"}
    ]);
    let time = |n: usize| {
        let line = format!("{}ls", "env ".repeat(n / 4));
        let t = std::time::Instant::now();
        asked(&rules, &line);
        t.elapsed()
    };
    let (short, long) = (time(20_000), time(200_000));
    let most = short * 20 + std::time::Duration::from_secs(1);
    assert!(long < most, "{short:?}, then {long:?}");
}
