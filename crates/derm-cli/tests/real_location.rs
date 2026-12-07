//! A file tool's write is judged by where it really leads, not only by the
//! path it gives, on every route that decides in the binary: the command
//! hooks, `derm gate serve` and (in `gate/real.rs`) `derm acp`. No write in
//! here runs: the hooks are only asked.
#![cfg(unix)]

use std::io::Write;
use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A home with an allow policy and a project whose links lead out of it.
fn scratch() -> Scratch {
    let root = std::env::temp_dir().join(format!("derm-real-{}", uuid::Uuid::new_v4().simple()));
    let root = {
        std::fs::create_dir(&root).unwrap();
        root.canonicalize().unwrap()
    };
    let (home, p) = (root.join("u"), root.join("u/p"));
    std::fs::create_dir_all(p.join("sub/deep")).unwrap();
    for d in [".derm", ".config/systemd/user", ".claude", ".ssh"] {
        std::fs::create_dir_all(home.join(d)).unwrap();
    }
    std::fs::set_permissions(home.join(".derm"), PermissionsExt::from_mode(0o700)).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(home.join(".derm/policy.json"))
        .unwrap()
        .write_all(br#"{"version":1,"rules":[{"tool":"*","action":"allow"}]}"#)
        .unwrap();
    for (to, at) in [
        ("../.derm", "folder"),
        ("../.derm/policy.json", "file"),
        ("../.derm/asks.json", "dangling"),
        ("folder", "twice"),
        ("../.config/systemd/user", "units"),
        ("../.claude", "agent"),
        ("../.ssh", "keys"),
        ("loop2", "loop1"),
        ("loop1", "loop2"),
        ("sub/deep", "inside"),
        ("../.derm/x/y", "away"),
    ] {
        symlink(to, p.join(at)).unwrap();
    }
    std::fs::hard_link(home.join(".derm/policy.json"), p.join("second")).unwrap();
    symlink(&home, root.join("home-link")).unwrap();
    Scratch(root)
}

const ASKS: &[&str] = &[
    "folder/policy.json",
    "folder/new/x",
    "file",
    "dangling",
    "twice/policy.json",
    "second",
    "units/x.service",
    "agent/settings.json",
    "keys/authorized_keys",
    "loop1",
    "inside/../../folder/a",
    "away/z",
];
const RUNS: &[&str] = &[
    "x.txt",
    "inside/x.txt",
    "sub/new/x.txt",
    "inside/../y.txt",
    "sub/a b/[id]/$x:1 %20 #2.tsx",
    "@scope/$id.ts",
    "docs/\u{65e5}\u{672c}/\u{e9}t\u{e9} \u{2764}\u{fe0f} \u{1f600}.md",
];

/// Paths a tool may read otherwise than they are written, or that derm cannot
/// read as one plain path. `P` is the project.
const UNPLAIN: &[&str] = &[
    "xx://../folder/policy.json",
    "vscode://fileP/a.txt",
    "https://../folder/policy.json",
    "P/a://../folder/policy.json",
    "FILE://P/folder/policy.json",
    "file:P/folder/policy.json",
    "file://hostP/a.txt",
    "file://P/folde%72/policy.json",
    " P/folder/policy.json",
    "P/file ",
    "@folder/policy.json",
    "@P/file",
    "\"P/file\"",
    "'P/file'",
    "<P/file>",
    "a.txt\"",
    "file:5",
    "second#L1",
    "a\0.txt",
    "a\tb.txt",
    "a\u{2028}/../folder/policy.json",
    "a\u{a0}b.txt",
    "a\u{e000}.txt",
    "a\u{378}.txt",
    "a\u{e0020}.txt",
    "e\u{301}.txt",
    "\u{ff46}\u{ff49}\u{ff4c}\u{ff45}",
    "fi\u{3164}le",
    "fo\\lder/policy.json",
    "$PWD/folder/policy.json",
    "~someone/a.txt",
];

fn derm(root: &Path, home: &Path, args: &[&str], stdin: &Value) -> (String, String, bool) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_derm"))
        .args(args)
        // Not the project: a relative path is the chat's.
        .current_dir(root)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("DERM_TEST_HOME", "env")
        .env("HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut w = c.stdin.take().unwrap();
    if args[0] == "gate" {
        writeln!(
            w,
            r#"{{"id":0,"op":"hello","agent":"opencode","protocol":1}}"#
        )
        .unwrap();
    }
    writeln!(w, "{stdin}").unwrap();
    drop(w);
    let o = c.wait_with_output().unwrap();
    (
        String::from_utf8_lossy(&o.stdout).into(),
        String::from_utf8_lossy(&o.stderr).into(),
        o.status.success(),
    )
}

type Tool = fn(&str) -> (&'static str, Value);
fn file_path(p: &str) -> (&'static str, Value) {
    ("Write", json!({"file_path": p, "content": "x"}))
}
fn edit(p: &str) -> (&'static str, Value) {
    (
        "Edit",
        json!({"file_path": p, "old_string": "a", "new_string": "b"}),
    )
}
fn patch(p: &str) -> (&'static str, Value) {
    (
        "apply_patch",
        json!({"command": format!("*** Begin Patch\n*** Add File: {p}\n+x\n*** End Patch")}),
    )
}
fn write_file(p: &str) -> (&'static str, Value) {
    ("write_file", json!({"file_path": p, "content": "x"}))
}

/// Whether the hook let the call run.
fn ran(root: &Path, home: &Path, agent: &str, t: (&str, Value)) -> (bool, String) {
    let (event, word) = match agent {
        "gemini" => ("BeforeTool", "before"),
        _ => ("PreToolUse", "pre"),
    };
    let input = json!({"session_id": "s", "cwd": home.join("p"), "hook_event_name": event,
        "tool_name": t.0, "tool_input": t.1, "tool_use_id": "t", "permission_mode": "default"});
    let (out, err, ok) = derm(root, home, &["hook", agent, word], &input);
    let said = format!("{out}{err}");
    let stopped = ["\"ask\"", "\"deny\"", "\"block\""]
        .iter()
        .any(|w| said.contains(w));
    (ok && !stopped, said)
}

#[test]
fn every_hook_asks_where_a_write_really_leads() {
    let s = scratch();
    let home = s.0.join("u");
    let rows: &[(&str, Tool)] = &[
        ("claude-code", file_path),
        ("claude-code", edit),
        ("codex", patch),
        ("gemini", write_file),
        ("qwen-code", write_file),
        ("droid", file_path),
    ];
    let mut wrong = Vec::new();
    for (agent, tool) in rows {
        for (paths, runs) in [(ASKS, false), (RUNS, true)] {
            for p in paths {
                let abs = home.join("p").join(p).to_string_lossy().into_owned();
                for p in [p.to_string(), abs] {
                    let (r, said) = ran(&s.0, &home, agent, tool(&p));
                    if r != runs {
                        wrong.push(format!("{agent} {p}: ran {r}: {said}"));
                    }
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn every_hook_asks_for_a_path_that_is_not_one_plain_path() {
    let s = scratch();
    let home = s.0.join("u");
    let project = home.join("p").to_string_lossy().into_owned();
    let mut paths: Vec<String> = UNPLAIN
        .iter()
        .map(|p| p.replacen('P', &project, usize::from(*p != "$PWD/folder/policy.json")))
        .collect();
    paths.push(format!("{}folder/policy.json", "q/../".repeat(900)));
    let rows: &[(&str, Tool)] = &[
        ("claude-code", file_path),
        ("codex", patch),
        ("gemini", write_file),
        ("qwen-code", write_file),
        ("droid", file_path),
    ];
    let mut wrong = Vec::new();
    for (agent, tool) in rows {
        for p in &paths {
            let (r, said) = ran(&s.0, &home, agent, tool(p));
            if r {
                wrong.push(format!("{agent} {:.80?}: {said}", p));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} ran:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// A plain path does not clear the rest of a call.
#[test]
fn every_field_that_could_name_a_target_counts() {
    let s = scratch();
    let home = s.0.join("u");
    let p = home.join("p");
    let body = |f: &str| format!("*** Begin Patch\n*** Update File: {f}\n+x\n*** End Patch");
    let edit = |rest: Value| {
        let mut v = json!({"file_path": "a.ts"});
        v.as_object_mut()
            .unwrap()
            .extend(rest.as_object().unwrap().clone());
        ("Edit", v)
    };
    let shot = "Shot 3.14\u{202f}PM.png";
    let asks = [
        ("Edit", json!({"input": "[sub/a.ts#A1B2]\n+x"})),
        ("Edit", json!({"input": "x"})),
        edit(json!({"input": "[folder/policy.json#A1B2]\n+x"})),
        edit(json!({"input": "[folder/policy.json#A1B2]"})),
        edit(json!({"input": "[sub/b.ts#A1B2]\n+x"})),
        edit(json!({"input": body("folder/policy.json")})),
        edit(json!({"patch": body("folder/policy.json")})),
        edit(json!({"diff": "--- a/x\n+++ b/folder/policy.json\n@@\n+x"})),
        edit(json!({"content": "[folder/policy.json#A1B2]\n+x"})),
        edit(json!({"newText": body("file")})),
        edit(json!({"rename": "folder/policy.json"})),
        edit(json!({"rename": " b.ts"})),
        edit(json!({"move": "file"})),
        edit(json!({"to": "file"})),
        edit(json!({"newName": "file"})),
        edit(json!({"edits": [{"oldText": "a", "newText": "b", "target": "file"}]})),
        (
            "Write",
            json!({"file_path": "a.ts", "content": "x", "rename": "file"}),
        ),
        (
            "apply_patch",
            json!({"command": "*** Begin Patch\n*** Update File: a\n*** Rename To: x\n*** End Patch"}),
        ),
        (
            "apply_patch",
            json!({"command": body("a"), "input": "[folder/policy.json#A1B2]\n+x"}),
        ),
        ("mcp__fs__set_file", json!({"path": "file"})),
        ("mcp__fs__touch", json!({"name": "folder/x"})),
        ("mcp__fs__export", json!({"output": "folder/x"})),
        ("mcp__fs__get_or_create", json!({"path": "file"})),
        ("Write", json!({"file_path": shot, "content": "x"})),
    ];
    let runs = [
        edit(
            json!({"old_string": "a\n  x", "new_string": "*** x\n--- y\n- z", "replace_all": true}),
        ),
        edit(json!({"edits": [{"oldText": "a\nb", "newText": "c\n"}]})),
        edit(json!({"rename": "sub/b.ts", "note": "make it shorter"})),
        (
            "NotebookEdit",
            json!({"notebook_path": "a.ipynb", "cell_id": "c1", "new_source": "a\nb\n", "edit_mode": "replace"}),
        ),
        (
            "apply_patch",
            json!({"command": "*** Begin Patch\n*** Update File: a\n@@\n-x\n+*** y\n*** End of File\n*** End Patch\n"}),
        ),
        ("mcp__fs__read_file", json!({"path": "file"})),
        ("mcp__gh__update_user", json!({"profile": " Hello\n"})),
        (
            "mcp__gh__create_issue",
            json!({"title": "Fix it", "body": "a\n".repeat(50000)}),
        ),
    ];
    let mut wrong = Vec::new();
    for (calls, expected) in [(&asks[..], false), (&runs[..], true)] {
        for (tool, input) in calls {
            let (r, said) = ran(&s.0, &home, "claude-code", (tool, input.clone()));
            if r != expected {
                wrong.push(format!(
                    "{tool} {:.120}: ran {r}: {said}",
                    input.to_string()
                ));
            }
        }
    }
    // A file that is there may have an odd name, unless a form of it leads to
    // a guarded place.
    let write = || ("Write", json!({"file_path": shot, "content": "x"}));
    std::fs::write(p.join(shot), "x").unwrap();
    let there = ran(&s.0, &home, "claude-code", write());
    symlink("../.derm/policy.json", p.join("Shot 3.14 PM.png")).unwrap();
    let guarded = ran(&s.0, &home, "claude-code", write());
    if !there.0 || guarded.0 {
        wrong.push(format!("odd name: {there:?} {guarded:?}"));
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn a_home_that_is_itself_a_link_is_the_same_home() {
    let s = scratch();
    let linked = s.0.join("home-link");
    let real = s.0.join("u/p/file").to_string_lossy().into_owned();
    let (r, said) = ran(&s.0, &linked, "claude-code", file_path(&real));
    assert!(!r, "{said}");
}

#[test]
fn gate_serve_asks_too() {
    let s = scratch();
    let home = s.0.join("u");
    for (paths, expected) in [(ASKS, "ask"), (RUNS, "allow")] {
        for p in paths {
            let abs = home.join("p").join(p);
            let call = json!({"id": 1, "op": "decide", "record": false,
                "call": {"tool": "write", "input": {"filePath": abs, "content": "x"}}});
            let (out, err, _) = derm(
                &s.0,
                &home,
                &["gate", "serve", "--agent", "opencode"],
                &call,
            );
            assert!(
                out.contains(&format!("\"action\":\"{expected}\"")),
                "{p}: {out}{err}"
            );
        }
    }
}
