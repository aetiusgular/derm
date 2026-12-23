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
