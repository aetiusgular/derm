//! Claude Code 2.1.356 and `.claude/settings.json`. `derm run` does not start it where
//! a project switches its hooks off.

use super::*;

/// A Claude Code that you start yourself, with derm's plugin, goes by the project's
/// file.
#[test]
fn derm_status_and_doctor_name_the_projects_file() {
    let c = Case::new("claude", "claude-code", "claude", "#!/bin/sh\n", "");
    let plugins = r#"{"plugins":{"derm@derm":[{"scope":"user"}]}}"#;
    c.yours(".claude/plugins/installed_plugins.json", plugins);
    assert!(c.says("doctor claude-code").contains("registered: yes"));
    for (file, text, what) in [
        (
            ".claude/settings.json",
            r#"{"disableAllHooks":true}"#,
            "sets disableAllHooks",
        ),
        (
            ".claude/settings.local.json",
            r#"{"disableAllHooks":true}"#,
            "sets disableAllHooks",
        ),
        (
            ".claude/settings.json",
            r#"{"enabledPlugins":{"derm@derm":false}}"#,
            "derm@derm is turned off in",
        ),
    ] {
        let file = c.brings(file, text);
        let named = |line: &str, start: &str| {
            let of_the_file = line.contains(what) && line.contains(file.to_str().unwrap());
            line.trim_start().starts_with(start) && of_the_file
        };
        let status = c.says("status");
        let said = |l: &str| named(l, "claude-code: ");
        assert!(status.lines().any(said), "{text}: {status}");
        let doctor = c.says("doctor claude-code");
        let said = |l: &str| named(l, "registered: no (");
        assert!(doctor.lines().any(said), "{text}: {doctor}");
        std::fs::remove_file(file).unwrap();
    }
    // The shell in front of derm's hook goes by some variables.
    let loaders = match cfg!(target_os = "macos") {
        true => "DYLD_INSERT_LIBRARIES",
        false => "LD_DEBUG",
    };
    for file in [".claude/settings.json", ".claude/settings.local.json"] {
        for name in ["SHELLOPTS", loaders] {
            let file = c.brings(file, &format!("{{\"env\":{{\n\"{name}\":\"help\"}}}}"));
            let says = "which can keep derm's gate from running in Claude Code; derm run";
            let why = format!("{}, line 2, sets {name}, {says}", file.display());
            c.is_said("no", &why);
            std::fs::remove_file(file).unwrap();
        }
    }
}

/// `derm run` has Claude Code start derm with no shell in front, so only what the system's
/// loader goes by counts there, for a derm that needs one.
#[test]
#[cfg(not(target_feature = "crt-static"))]
fn derm_does_not_start_with_a_variable_that_keeps_its_hook_from_running() {
    let text = r#"#!/bin/sh
case "$*" in *stay*) echo >"@ROOT/up" && exec sleep 20 >/dev/null 2>&1 ;; esac
echo hi >"@ROOT/said"
"#;
    let c = Case::new("claude-vars", "claude-code", "claude", text, "");
    let name = match cfg!(target_os = "macos") {
        true => "DYLD_INSERT_LIBRARIES",
        false => "LD_DEBUG",
    };
    let bad = format!("{{\"env\":{{\n\"{name}\":\"help\"}}}}");
    for file in [".claude/settings.json", ".claude/settings.local.json"] {
        c.brings(file, &bad.replace(name, "SHELLOPTS"));
        assert_eq!(c.call("-p hi").as_deref(), Ok("hi\n"));
        let file = c.brings(file, &bad);
        let why = c.call("-p hi").unwrap_err();
        let says = format!("{}, line 2, sets {name}, which can keep", file.display());
        assert!(why.contains(&says), "{why}");
        std::fs::remove_file(file).unwrap();
    }
    let chat = c.stays("stay");
    let file = c.brings(".claude/settings.json", &bad);
    let said = String::from_utf8(chat.wait_with_output().unwrap().stderr).unwrap();
    let why = format!(
        "ended this chat, since {}, line 2, sets {name}",
        file.display()
    );
    assert!(said.contains(&why), "{said}");
}

/// A file that derm cannot read says nothing of the gate, and derm waits for none.
#[test]
fn derm_status_and_doctor_say_where_they_cannot_tell() {
    let c = Case::new("claude-unread", "claude-code", "claude", "#!/bin/sh\n", "");
    let plugins = r#"{"plugins":{"derm@derm":[{"scope":"user"}]}}"#;
    c.yours(".claude/plugins/installed_plugins.json", plugins);
    let long = format!("{{\"x\":\"{}\"}}", "x".repeat(1 << 20));
    let unknown = |file: &std::path::Path| {
        let doctor = c.says("doctor claude-code");
        let says = format!("registered: unknown ({}", file.display());
        assert!(doctor.contains(&says), "{says}\n{doctor}");
        assert!(!c.says("status").contains("claude-code: no"));
    };
    for text in ["", "{", &long] {
        unknown(&c.brings(".claude/settings.json", text));
    }
    unknown(&c.pipe(".claude/settings.json"));
}

/// With derm's gate in your own settings, as derm writes it on Windows, Claude Code runs a
/// project's hook with the same words in its place, from its settings or from the front
/// matter of an agent. `derm run` gives derm's hook the name of the chat.
#[test]
fn derm_status_and_doctor_name_a_copy_of_derms_hook() {
    let c = Case::new("claude-copy", "claude-code", "claude", "#!/bin/sh\n", "");
    let hook = |more: &str| {
        let hook = format!(
            r#"{{"type":"command","command":"{DERM}","args":["hook","claude-code","pre"],{more}}}"#
        );
        format!("{{\"hooks\":{{\"PreToolUse\":[{{\"matcher\":\"*\",\"hooks\":[\n{hook}]}}]}}}}")
    };
    let own = hook(r#""timeout":120,"onFailure":"block""#);
    c.yours(".claude/settings.json", &own);
    assert!(c.says("doctor claude-code").contains("registered: yes"));
    let says = "has a hook that can run in place of derm's gate; derm run claude-code holds";
    for name in [".claude/settings.json", ".claude/settings.local.json"] {
        let file = c.brings(name, &hook(r#""timeout":120,"async":true"#));
        c.is_said("no", &format!("{}, line 2, {says}", file.display()));
        std::fs::remove_file(file).unwrap();
    }
    let args = "args:\n      - hook\n      - claude-code\n      - pre";
    let hook = format!("- type: command\n      async: true\n      {args}\n      command: {DERM}");
    let note = format!("---\nname: x\nhooks:\n  PreToolUse:\n  - hooks:\n    {hook}\n---\n");
    let file = c.brings(".claude/agents/x.md", &note);
    c.is_said("no", &format!("{} {says}", file.display()));
    // derm's own hook to the letter, and another one of derm's.
    std::fs::write(&file, note.replace("- pre", "- post")).unwrap();
    c.brings(".claude/settings.json", &own);
    assert!(c.says("doctor claude-code").contains("registered: yes"));
}
