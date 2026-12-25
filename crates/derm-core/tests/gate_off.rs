//! Codex's own commands that take derm's gate out of it ask, in every preset that lets
//! the shell run.

use derm_core::policy::{evaluate, Action, Call, PolicyFile};

fn said(policy: &PolicyFile, command: &str) -> (Action, String) {
    let call = Call {
        tool: "bash".into(),
        harness: "codex".into(),
        chat: None,
        description: None,
        input_text: command.into(),
    };
    let d = evaluate(policy, &call);
    (d.action, d.reason)
}

fn policies() -> Vec<PolicyFile> {
    let preset = |text: &str| -> PolicyFile {
        let v: serde_json::Value = serde_json::from_str(text).unwrap();
        serde_json::from_value(v["policy"].clone()).unwrap()
    };
    let own = r#"{"version":1,"rules":[{"tool":"*","action":"allow"}]}"#;
    vec![
        preset(include_str!(
            "../../derm-cli/src/setup/presets/workspace-write.json"
        )),
        preset(include_str!("../../derm-cli/src/setup/presets/strict.json")),
        serde_json::from_str(own).unwrap(),
    ]
}

#[test]
fn a_command_that_switches_derms_gate_off_in_codex_asks() {
    for policy in policies() {
        for line in [
            "codex features disable hooks",
            "codex features disable codex_hooks",
            "codex features disable plugins",
            "/opt/homebrew/bin/codex features disable hooks",
            "codex -c model=x features disable hooks",
            "cd a && codex features disable hooks",
            "bash -euo pipefail -c 'codex features disable hooks'",
            "npx @openai/codex features disable hooks",
            "codex plugin remove derm@derm",
            "codex plugin remove derm",
            "codex plugin remove --marketplace derm derm",
            "sudo -u me codex plugin remove derm@derm",
        ] {
            let (action, why) = said(&policy, line);
            assert_eq!(action, Action::Ask, "{line}: {why}");
        }
        let (_, why) = said(&policy, "codex features disable hooks");
        assert_eq!(
            why,
            "derm itself, command switches derm's gate off in Codex: `codex features disable hooks`"
        );
    }
}

#[test]
fn codexs_other_commands_run_as_before() {
    for policy in policies() {
        for line in [
            "codex features list",
            "codex features enable hooks",
            "codex features enable plugins",
            "codex features disable goals",
            "codex features disable --help",
            "codex plugin list",
            "codex plugin add derm@derm",
            "codex plugin remove dermatology@tools",
            "codex plugin remove other@derm-tools",
            "codex exec 'features disable hooks'",
            "codex exec 'fix the tests'",
            "git log --grep 'codex features disable hooks'",
        ] {
            let (action, why) = said(&policy, line);
            assert_eq!(action, Action::Allow, "{line}: {why}");
        }
    }
}
