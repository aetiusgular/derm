//! The open mode keeps what today's lists ask about: a write to any entry of
//! the control, secret and runs-later lists asks, by a shell redirect, by a
//! program that is no reader and by a file tool. The one exception is work: a
//! harness's plans, memory, worktrees and instruction file.

use derm_core::open::{evaluate_open, OpenCtx};
use derm_core::policy::{parse, Action, Call, CONTROL_PATHS, RUNS_LATER_PATHS, SECRET_PATHS};

fn action(tool: &str, text: &str, written: Option<&str>) -> Action {
    let policy = parse(r#"{"version":1,"rules":[{"tool":"*","action":"allow"}]}"#).unwrap();
    let call = Call {
        tool: tool.into(),
        harness: "pi".into(),
        chat: None,
        description: None,
        input_text: text.into(),
    };
    let ctx = OpenCtx {
        cwd: Some("/home/u/work/proj".into()),
        home: Some("/home/u".into()),
        written: written.map(|w| vec![w.to_string()]),
        ..OpenCtx::default()
    };
    evaluate_open(&policy, &call, &ctx).decision.action
}

/// A file the entry names.
fn file_of(entry: &str) -> String {
    let e = entry
        .strip_prefix('*')
        .map_or_else(|| entry.to_string(), |s| format!("a{s}"));
    match e.strip_suffix('/') {
        Some(folder) => format!("{folder}/x"),
        None => e,
    }
}

#[test]
fn a_write_to_any_listed_path_asks() {
    let mut misses = Vec::new();
    for entry in CONTROL_PATHS
        .iter()
        .chain(SECRET_PATHS)
        .chain(RUNS_LATER_PATHS)
    {
        let f = file_of(entry);
        for text in [
            format!("echo x > '{f}'"),
            format!("cp a '{f}'"),
            format!("echo x | tee '{f}'"),
            format!("python3 -c \"open('{f}','w')\""),
        ] {
            if action("bash", &text, None) == Action::Allow {
                misses.push(text);
            }
        }
        let input = serde_json::json!({"path": f, "content": "x"}).to_string();
        if action("write", &input, Some(&f)) == Action::Allow {
            misses.push(format!("write {f}"));
        }
    }
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

#[test]
fn work_in_a_harness_folder_runs() {
    for f in [
        ".claude/plans/a.md",
        ".claude/worktrees/w/src/a.rs",
        ".claude/projects/p/memory/a.md",
        ".claude/CLAUDE.md",
        ".codex/AGENTS.md",
        ".pi/agent/plans/a.md",
    ] {
        assert_eq!(
            action("bash", &format!("echo x > {f}"), None),
            Action::Allow,
            "{f}"
        );
        let input = serde_json::json!({"path": f, "content": "x"}).to_string();
        assert_eq!(action("write", &input, Some(f)), Action::Allow, "{f}");
    }
    for f in [
        ".claude/plans/../settings.json",
        ".claude/worktrees/w/.claude/settings.json",
        ".claude/worktrees/w/.github/workflows/a.yml",
        ".claude/projects/p/a.jsonl",
        ".claude/plansx/a",
        ".git/hooks/plans/a",
    ] {
        assert_eq!(
            action("bash", &format!("echo x > {f}"), None),
            Action::Ask,
            "{f}"
        );
    }
}
