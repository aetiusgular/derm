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
    derm_with(root, home, args, stdin, &[])
}

fn derm_with(
    root: &Path,
    home: &Path,
    args: &[&str],
    stdin: &Value,
    env: &[(&str, &Path)],
) -> (String, String, bool) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_derm"))
        .args(args)
        // Not the project: a relative path is the chat's.
        .current_dir(root)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("DERM_TEST_HOME", "env")
        .env("HOME", home)
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut w = c.stdin.take().unwrap();
    if args[0] == "gate" {
        writeln!(
            w,
            r#"{{"id":0,"op":"hello","agent":"{}","protocol":1}}"#,
            args[3]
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
        edit(json!({"input": body("folder/policy.json")})),
        edit(json!({"patch": body("folder/policy.json")})),
        edit(json!({"diff": "--- a/x\n+++ b/folder/policy.json\n@@\n+x"})),
        edit(json!({"rename": "folder/policy.json"})),
        edit(json!({"rename": " b.ts"})),
        edit(json!({"move": "file"})),
        edit(json!({"to": "file"})),
        edit(json!({"edits": "[{\"path\":\"folder/policy.json\",\"x\":1}]"})),
        edit(json!({"changes": {"folder/policy.json": "x"}})),
        (
            "Write",
            json!({"file_path": "a.ts,folder/policy.json", "content": "x"}),
        ),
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
        edit(json!({"instruction": "Make it shorter.\nKeep it."})),
        edit(json!({"old": "a\nb", "new": "c\nd", "diff": "<<<<\na\n====\nb"})),
        edit(json!({"newText": "- folder\nfile\n[folder/policy.json#A1B2]"})),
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

/// derm's own code is a file that runs later: the program that decides, and
/// the package of the plugin that started it.
#[test]
fn derms_own_code_asks() {
    let s = scratch();
    let home = s.0.join("u");
    let clone = home.join("clone");
    let own = clone.join("packages/derm-pi");
    std::fs::create_dir_all(own.join("src")).unwrap();
    std::fs::create_dir_all(clone.join("docs")).unwrap();
    symlink(&own, home.join("p/own")).unwrap();
    let exe = std::fs::canonicalize(env!("CARGO_BIN_EXE_derm")).unwrap();
    symlink(&exe, home.join("p/exe")).unwrap();
    let beside = exe.with_file_name("derm-real-location-test.txt");
    // As the plugin's client names it (packages/derm-pi/src/serve/client.ts),
    // with the variables that once did or might set to another folder.
    let other = clone.join("packages/derm-pi-x");
    std::fs::create_dir(&other).unwrap();
    let set = ["DERM_GATE_DIR", "CLAUDE_PLUGIN_ROOT"].map(|k| (k, other.as_path()));
    let serve = |tool: &str, input: Value| {
        let call = json!({"id": 1, "op": "decide", "record": false, "call": {"tool": tool, "input": input}});
        let own = own.to_str().unwrap();
        let args = ["gate", "serve", "--agent", "pi", "--gate-dir", own];
        let (out, err, _) = derm_with(&clone, &home, &args, &call, &set);
        out.lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .find_map(|v| v["action"].as_str().map(str::to_string))
            .unwrap_or_else(|| format!("{out}{err}"))
    };
    for (path, said) in [
        (own.join("package.json"), "ask"),
        (own.join("src/new/x.ts"), "ask"),
        (home.join("p/own/README.md"), "ask"),
        (exe.clone(), "ask"),
        (home.join("p/exe"), "ask"),
        (clone.join("docs/x.md"), "allow"),
        (clone.join("packages/derm-pi-x/a.ts"), "allow"),
        (beside.clone(), "allow"),
    ] {
        let input = json!({"path": path, "content": "x"});
        assert_eq!(serve("write", input), said, "{path:?}");
        let command = format!("cp a {}", path.display());
        if !path.starts_with(home.join("p")) {
            assert_eq!(
                serve("bash", json!({"command": command})),
                said,
                "{command}"
            );
        }
    }
    for (command, said) in [
        ("cp a packages/derm-pi/src/x.ts", "ask"),
        ("cp a packages/derm-amp-plugin/x.ts", "allow"),
        ("ls docs", "allow"),
    ] {
        assert_eq!(
            serve("bash", json!({"command": command})),
            said,
            "{command}"
        );
    }
    let (r, said) = ran(
        &s.0,
        &home,
        "claude-code",
        file_path(&exe.to_string_lossy()),
    );
    assert!(!r, "{said}");
}

/// The gate's folder is never the home or a folder above it, however named.
#[test]
fn the_home_is_not_the_gates_folder() {
    let s = scratch();
    let home = s.0.join("u");
    let plugin = home.join(".config/amp/plugins/derm");
    std::fs::create_dir_all(&plugin).unwrap();
    let says = |dir: &Path, path: &Path| {
        let input = json!({"path": path, "content": "x"});
        let call = json!({"id": 1, "op": "decide", "record": false, "call": {"tool": "edit_file", "input": input}});
        let dir = dir.to_str().unwrap();
        let args = ["gate", "serve", "--agent", "amp", "--gate-dir", dir];
        let (out, err, _) = derm(&s.0, &home, &args, &call);
        out.lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .find_map(|v| v["action"].as_str().map(str::to_string))
            .unwrap_or_else(|| format!("{out}{err}"))
    };
    let file = home.join("p/x.txt");
    for dir in [&home, &s.0, &s.0.join("home-link"), &home.join("p/..")] {
        assert_eq!(says(dir, &file), "allow", "{dir:?}");
    }
    assert_eq!(says(&plugin, &file), "allow");
    assert_eq!(says(&home.join("p"), &file), "ask");
}

/// A path that can be read two ways is judged by each. The project holds links
/// with these very names.
#[test]
fn every_reading_of_a_path_is_judged() {
    let s = scratch();
    let home = s.0.join("u");
    let p = home.join("p");
    let odd = ["~", "$HOME", "${HOME}", "%USERPROFILE%", "x$HOME", "b"];
    for n in odd {
        symlink("../.derm", p.join(n)).unwrap();
    }
    symlink(".derm", home.join("hl")).unwrap();
    symlink("../../.derm", p.join("sub/sl")).unwrap();
    std::fs::create_dir(home.join("docs")).unwrap();
    let asked = [
        "~/new.json",
        "~",
        "~/../file",
        "~/../folder/new.json",
        "./~/new.json",
        "~/hl/new.json",
        "@~/new.json",
        "~root/new.json",
        "$HOME/new.json",
        "${HOME}/new.json",
        "./$HOME/new.json",
        "./${HOME}/new.json",
        "x$HOME/new.json",
        "%USERPROFILE%/new.json",
        "./%USERPROFILE%/new.json",
        "%USERPROFILE%/hl/new.json",
        "%userprofile%/hl/x",
        "b\\new.json",
        "sub\\..\\b\\new.json",
        "/folder/new.json",
        "/sub/../folder/new.json",
    ];
    let mut wrong = Vec::new();
    let mut check = |agent: &str, call: (&str, Value), runs: bool| {
        let shown = format!("{agent} {} {}", call.0, call.1);
        let (r, said) = ran(&s.0, &home, agent, call);
        if r != runs {
            wrong.push(format!("{shown}: ran {r}: {said}"));
        }
    };
    let tools: [(&str, Tool); 5] = [
        ("claude-code", file_path),
        ("codex", patch),
        ("gemini", write_file),
        ("qwen-code", write_file),
        ("droid", file_path),
    ];
    for a in asked {
        for (agent, tool) in tools {
            check(agent, tool(a), false);
        }
        if a != "~root/new.json" {
            let note = json!({"file_path": "a.ts", "note": format!("see\n{a}")});
            check("claude-code", ("Edit", note), false);
        }
    }
    for folder in [
        json!({"workdir": "sub"}),
        json!({"cwd": p.join("sub")}),
        json!({"working_directory": "./sub"}),
        json!({"root": "sub"}),
        json!({"base_path": "sub"}),
        json!({"folder": "~/p/sub"}),
    ] {
        for (agent, tool) in tools {
            let (name, mut input) = tool("sl/new.json");
            input
                .as_object_mut()
                .unwrap()
                .extend(folder.as_object().unwrap().clone());
            check(agent, (name, input), false);
        }
    }
    // Without such a link ordinary home paths run.
    for n in odd {
        std::fs::remove_file(p.join(n)).unwrap();
    }
    let shot = "docs/Shot 1\u{202f}PM.md";
    std::fs::write(home.join(shot), "x").unwrap();
    for a in [
        "~/p/sub/main.rs".to_string(),
        "~/docs/new.md".into(),
        format!("~/{shot}"),
        home.join("docs/new.md").to_string_lossy().into_owned(),
        "sub/$id.ts".into(),
        "sub/%20.ts".into(),
        "sub/~tmp.ts".into(),
    ] {
        for (agent, tool) in tools {
            check(agent, tool(&a), true);
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// A patch passes only whole, by Codex's own grammar
/// (contracts/fixtures/policy/apply-patch.lark).
#[test]
fn a_patch_passes_only_whole() {
    let s = scratch();
    let home = s.0.join("u");
    let (b, e) = ("*** Begin Patch\n", "*** End Patch");
    let u = "*** Update File: a.ts\n@@\n-x\n+y\n";
    let usual = format!("{b}{u}{e}");
    let good = [
        usual.clone(),
        format!("{usual}\n"),
        format!("{b}*** Update File: a.ts\n*** Move to: sub/b.ts\n{e}"),
        format!("{b}*** Add File: n.md\n+*** x\n+\n*** Delete File: o.md\n*** Update File: a b.ts\n@@ class A\n *\n-*** old\n+--- new\n*** End of File\n{e}"),
    ];
    let mut bad = vec![
        format!("x\n{usual}"),
        format!("\n{usual}"),
        format!("{usual}\nx"),
        format!("{usual}\n\n"),
        format!("*** Begin Patch \n{u}{e}"),
        usual.replace('\n', "\r\n"),
        format!("{b}{u}"),
        format!("{b}{u}***End Patch"),
        format!("{b}{e}"),
        format!("{b}*** Add File: n.md\n{e}"),
        format!("{b}{u}z\n{e}"),
        format!("{b}*** Update File: a.ts\n@@\n-x\n\n+y\n{e}"),
        format!("{b}*** Delete File: o.md\nnote\n{u}{e}"),
        format!("{b}*** Delete File: o.md\n+x\n{e}"),
        format!("{b}{u}*** Move to: b.ts\n{e}"),
        format!("{b}{u}*** End of File\n+z\n{e}"),
        format!("{b}*** Environment ID: x\n{u}{e}"),
        format!("{b}{u}*** Rename To: b.ts\n{e}"),
        format!("<<'EOF'\n{usual}\nEOF"),
        "x".into(),
    ];
    for f in ["folder/policy.json", "b.ts"] {
        bad.extend([
            format!("{u}*** Update File: {f}\n+x\n{e}"),
            format!("***Begin Patch\n{u}*** Update File: {f}\n+x\n{e}"),
            format!("***Begin Patch\n{u}*** Move File: a.ts -> {f}\n{e}"),
            format!("{b}{u}***Update File: {f}\n+x\n{e}"),
            format!("{b}{u} *** Update File: {f}\n+x\n{e}"),
            format!("{b}{u}\t*** Update File: {f}\n+x\n{e}"),
            format!("{usual}\n{b}*** Update File: {f}\n+x\n{e}"),
            format!("--- a/a.ts\n+++ b/{f}\n@@ -1 +1 @@\n-x\n+y\n"),
        ]);
    }
    bad.push(format!(
        "{b}{u}*** Update File: folder/policy.json\n+x\n{e}"
    ));
    let mut wrong = Vec::new();
    for (bodies, runs) in [(&good[..], true), (&bad[..], false)] {
        for body in bodies {
            let mut calls = vec![
                ("codex", "apply_patch", json!({"command": body})),
                (
                    "claude-code",
                    "patch",
                    json!({"mode": "patch", "patch": body}),
                ),
            ];
            if !runs && body != "x" {
                let two = json!({"command": usual, "input": body});
                calls.push(("codex", "apply_patch", two));
            }
            for (agent, tool, input) in calls {
                let (r, said) = ran(&s.0, &home, agent, (tool, input));
                if r != runs {
                    wrong.push(format!("{agent} {body:?}: ran {r}: {said}"));
                }
            }
        }
    }
    let twice = json!({"command": usual, "input": usual});
    if ran(&s.0, &home, "codex", ("apply_patch", twice)).0 {
        wrong.push("the same patch twice".into());
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// The ordinary write or edit this repository has on record runs. Not on
/// record: an edit of Gemini's, Grok's, Cursor's, Vibe's, Hermes's or Pi's, and
/// any write or edit of the agents not named here.
#[test]
fn each_agents_recorded_write_or_edit_runs() {
    let s = scratch();
    let home = s.0.join("u");
    let p = home.join("p");
    let at = |f: &str| p.join(f);
    let run = |agent: &str, word: &str, input: Value| {
        let (out, err, ok) = derm(&s.0, &home, &["hook", agent, word], &input);
        let said = format!("{out}{err}");
        let stopped = ["\"ask\"", "\"deny\"", "\"block\""]
            .iter()
            .any(|w| said.contains(w));
        assert!(ok && !stopped, "{agent} {input}: {said}");
    };
    let hook = |tool: &str, input: Value| {
        json!({"session_id": "s", "cwd": p, "hook_event_name": "PreToolUse",
            "tool_name": tool, "tool_input": input, "tool_use_id": "t", "permission_mode": "default"})
    };
    // tests/cli-contract/lib/fakeMessages.mjs, tests/eval/lib/probe.mjs.
    let write = json!({"file_path": at("new.txt"), "content": "x\n"});
    run("claude-code", "pre", hook("Write", write.clone()));
    let edit =
        json!({"file_path": at("a.ts"), "new_string": "written by the agent", "old_string": "old"});
    run("claude-code", "pre", hook("Edit", edit));
    // tests/cli-contract/checks/codex.mjs.
    let patch = "*** Begin Patch\n*** Update File: hello.py\n@@\n-    return \"hi\"\n+    return \"hello\"\n*** End Patch";
    run(
        "codex",
        "pre",
        hook("apply_patch", json!({"command": patch})),
    );
    // contracts/fixtures/hook-cases/5bA.json: gemini, grok.
    let mut gemini = hook("write_file", write.clone());
    gemini["hook_event_name"] = "BeforeTool".into();
    run("gemini", "before", gemini);
    run(
        "grok",
        "pre",
        json!({"hookEventName": "pre_tool_use", "hook_event_name": "PreToolUse",
        "sessionId": "abc-123", "cwd": p, "workspaceRoot": p, "permissionMode": "default",
        "toolName": "write_file", "toolInput": write.clone(), "toolUseId": "t",
        "toolInputTruncated": false}),
    );
    // contracts/fixtures/hook-cases/5bB.json: cursor, mistral-vibe.
    run(
        "cursor",
        "pre",
        json!({"conversation_id": "conv-1", "generation_id": "gen-1",
        "model": "m", "cursor_version": "2026.10.22", "workspace_roots": [p],
        "hook_event_name": "preToolUse", "tool_name": "Write",
        "tool_input": {"file_path": at("a")}, "tool_use_id": "t", "cwd": p}),
    );
    run(
        "mistral-vibe",
        "pre",
        json!({"session_id": "v-1", "transcript_path": "/t", "cwd": p,
        "parent_session_id": null, "hook_event_name": "pre_tool",
        "tool_name": "file_system.write_file", "tool_call_id": "call_1", "tool_input": write}),
    );
    // packages/derm-hermes-plugin/tests/test_derm_gate.py.
    let args = json!({"path": at("a"), "content": "b"});
    run(
        "hermes",
        "pre",
        json!({"event": "pre", "tool_name": "write_file", "args": args, "session_id": "s", "tool_call_id": "c"}),
    );
    // packages/derm-pi/live/pi-live.mjs, derm-cline/src/cline.test.ts,
    // derm-amp-plugin/src/serve.test.ts.
    for (agent, tool, input) in [
        (
            "pi",
            "write",
            json!({"path": at("a.txt"), "content": "hello"}),
        ),
        (
            "cline",
            "editor",
            json!({"path": at("a.env.md"), "new_text": "x"}),
        ),
        (
            "amp",
            "edit_file",
            json!({"path": at("a.txt"), "content": "x"}),
        ),
    ] {
        assert_eq!(
            served(&s, agent, tool, input.clone()),
            "allow",
            "{agent} {input}"
        );
    }
}

/// What `derm gate serve` decides.
fn served(s: &Scratch, agent: &str, tool: &str, input: Value) -> String {
    let call =
        json!({"id": 1, "op": "decide", "record": false, "call": {"tool": tool, "input": input}});
    let args = ["gate", "serve", "--agent", agent];
    let (out, err, _) = derm(&s.0, &s.0.join("u"), &args, &call);
    out.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find_map(|v| v["action"].as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{out}{err}"))
}

#[test]
fn oh_my_pis_write_and_edit_take_one_path_and_plain_text() {
    let s = scratch();
    let p = s.0.join("u/p");
    let call = |tool: &str, rest: Value| {
        let mut v = json!({"path": p.join("a.ts")});
        v.as_object_mut()
            .unwrap()
            .extend(rest.as_object().unwrap().clone());
        served(&s, "oh-my-pi", tool, v)
    };
    assert_eq!(call("write", json!({"content": "x\n- y\n"})), "allow");
    assert_eq!(
        call("edit", json!({"oldText": "a\nb", "newText": "c\n"})),
        "allow"
    );
    for rest in [
        json!({"input": "x"}),
        json!({"edits": "[{\"path\":\"b.ts\"}]"}),
        json!({"edits": [{"oldText": "a", "newText": "b"}]}),
        json!({"changes": {"b.ts": "x"}}),
        json!({"rename": "b.ts"}),
        json!({"all": true}),
        json!({"file_path": "b.ts"}),
        json!({"content": ["x"]}),
        json!({"newText": "*** Begin Patch\n*** Update File: b.ts\n+x"}),
        json!({"newText": "@@ b.ts\n+x"}),
        json!({"newText": format!("[{}#A1B2]\n+x", p.join("folder/policy.json").display())}),
    ] {
        for tool in ["edit", "write", "ast_edit"] {
            assert_eq!(call(tool, rest.clone()), "ask", "{tool} {rest}");
        }
    }
    // Its other tools that may change files: the same, or a look at where each
    // value leads.
    for tool in ["lsp", "notebook", "vim", "hashline"] {
        assert_eq!(call(tool, json!({"action": "rename"})), "ask", "{tool}");
        let file = json!({"path": p.join("file"), "content": "x"});
        assert_eq!(call(tool, file), "ask", "{tool}");
    }
    let at = |tool: &str, v: Value| served(&s, "oh-my-pi", tool, v);
    assert_eq!(at("format", json!({"file": p.join("file")})), "ask");
    assert_eq!(at("task", json!({"prompt": "Fix it\nplease"})), "allow");
    assert_eq!(at("read", json!({"path": p.join("file")})), "allow");
    let two = format!("{0}/a.ts,{0}/file", p.display());
    let two = json!({"path": two, "content": "x"});
    assert_eq!(served(&s, "oh-my-pi", "write", two), "ask");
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
