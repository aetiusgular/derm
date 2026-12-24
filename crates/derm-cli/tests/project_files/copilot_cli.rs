//! GitHub Copilot CLI 1.0.129, and the four settings files that it reads in a
//! repository.

use super::*;

/// Copilot CLI goes by the files at the root of the repository, or of the worktree of its
/// own that `--worktree` makes beside it. The last one that says `disableAllHooks` counts,
/// and only `true` or `false` says it. It is no switch in your own settings, and in a hook
/// file it is that file's. It may stay.
const COPILOT: &str = r#"#!/bin/sh
case "$*" in *stay) echo >"@ROOT/up" && exec sleep 20 >/dev/null 2>&1 ;; esac
says() {
  tr -d '\n' <"$1" 2>/dev/null |
    sed -nE 's/.*"disableAllHooks"[[:space:]]*:[[:space:]]*(true|false).*/\1/p'
}
own=${COPILOT_HOME:-$HOME/.copilot}
[ "$1" = -C ] && cd "$2"
root=$PWD
while [ "$root" != / ] && [ ! -e "$root/.git" ]; do root=$(dirname "$root"); done
[ -e "$root/.git" ] || root=$PWD
[ "$1" != --worktree ] || root=$root.worktrees/$2
off=
for f in .claude/settings.json .claude/settings.local.json \
  .github/copilot/settings.json .github/copilot/settings.local.json; do
  v=$(says "$root/$f")
  off=${v:-$off}
done
hook=$own/hooks/derm.json
if [ "$off" != true ] && [ "$(says "$hook")" != true ] && grep -q "copilot-cli pre" "$hook"; then
  '@DERM' hook copilot-cli pre <"@ROOT/call" >"@ROOT/said" 2>&1
else
  echo "no gate" >"@ROOT/said"
fi
"#;

const CALL: &str = r#"{"sessionId":"s-1","timestamp":1,"cwd":"/tmp","toolName":"bash","toolArgs":"{\"command\":\"ls\"}"}"#;

const FILES: [&str; 4] = [
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".github/copilot/settings.json",
    ".github/copilot/settings.local.json",
];

const OFF: &str = r#"{"disableAllHooks":true}"#;

/// Your own hook file, as `derm connect copilot-cli --gate` writes it, and with `more`.
pub fn own(more: &str) -> String {
    let hook =
        format!(r#"{{"type":"command","bash":"{DERM} hook copilot-cli pre","timeoutSec":120}}"#);
    format!(r#"{{"version":1,{more}"hooks":{{"preToolUse":[{hook}]}}}}"#)
}

pub fn copilot(name: &str) -> Case {
    let c = Case::new(name, "copilot-cli", "copilot", COPILOT, CALL);
    c.yours(".copilot/hooks/derm.json", &own(""));
    c
}

/// derm names the file and the line, and what to do.
#[test]
fn derm_does_not_start_where_a_project_switches_the_hooks_off() {
    let c = copilot("cop");
    for name in FILES {
        for (text, line) in [
            (OFF, ", line 1,"),
            (
                "{\n// a note\n\"model\": \"x\",\n\"disableAllHooks\": true,\n}\n",
                ", line 4,",
            ),
            (
                r#"{"disableAllHooks":false,"disableAllHooks":true}"#,
                ", line 1,",
            ),
            (r#"{"\u0064isableAllHooks":true}"#, ""),
        ] {
            let file = c.brings(name, text);
            let why = c.call("-p hi").unwrap_err();
            let names = format!("{}{line} sets disableAllHooks,", file.display());
            let end = ": take the line out, or start with --ungated\nexit Some(2)";
            assert!(why.contains(&names) && why.ends_with(end), "{text}: {why}");
        }
        let file = c.brings(name, r#"{"disableAllHooks":"#);
        let why = c.call("-p hi").unwrap_err();
        let fix = "derm cannot tell if it takes derm's gate away: fix it or move it";
        assert!(why.contains(fix), "{why}");
        std::fs::remove_file(file).unwrap();
    }
}

/// The folder is the root of the repository, wherever in it the agent starts.
#[test]
fn derm_reads_the_files_at_the_root_of_the_repository() {
    let c = copilot("cop-root");
    let file = c.brings("../.github/copilot/settings.json", OFF);
    assert!(denied_once(&c.call("-p hi")));
    c.brings("../.git/HEAD", "ref: refs/heads/main\n");
    let why = c.call("-p hi").unwrap_err();
    let names = format!("{}, line 1, sets disableAllHooks", file.display());
    assert!(why.contains(&names), "{why}");

    c.brings("../other/.git/HEAD", "ref: refs/heads/main\n");
    let there = format!("-C {}/other -p hi", c.root.display());
    assert!(denied_once(&c.call(&there)));
    c.brings("../other/.claude/settings.json", OFF);
    let why = c.call(&there).unwrap_err();
    let says = "other/.claude/settings.json, line 1,";
    assert!(why.contains(says), "{why}");
    // Short words can stand in one, and a value too.
    for words in [
        "-sC ../other -p hi",
        "-sC../other -p hi",
        "-C../other -p hi",
    ] {
        let why = c.call(words).unwrap_err();
        assert!(why.contains(says), "{words}: {why}");
    }
    std::fs::remove_file(file).unwrap();
    // That is no such word.
    assert!(denied_once(&c.call("-pC../other")));
}

/// A worktree of the project's repository in the folder `dir`, as git lists it.
fn tree(c: &Case, dir: &str) {
    c.brings(".git/HEAD", "ref: refs/heads/main\n");
    let name = dir.rsplit('/').next().unwrap();
    let link = c.root.join(dir).join(".git").display().to_string();
    c.brings(&format!(".git/worktrees/{name}/gitdir"), &(link + "\n"));
}

/// derm ended `chat`, since `file` switches the hooks off, and says how to go on.
fn is_ended(chat: std::process::Child, file: &std::path::Path) {
    let said = chat.wait_with_output().unwrap().stderr;
    let said = String::from_utf8(said).unwrap();
    let ended = format!(
        "derm run: ended this chat, since {}, line 1, sets disableAllHooks",
        file.display()
    );
    let fix = "take the line out and go on with `derm run copilot-cli -- --continue`";
    assert!(said.contains(&ended) && said.contains(fix), "{said}");
}

/// A worktree of the chat's own has the files of a commit, and not those that are here.
#[test]
fn a_chat_in_a_worktree_goes_by_the_files_there() {
    let c = copilot("cop-tree");
    tree(&c, "project.worktrees/w");
    let there = "../project.worktrees/w/.claude/settings.json";
    let file = c.brings(there, OFF);
    let names = format!("{}, line 1, sets disableAllHooks", file.display());
    let why = c.call("--worktree w -p hi").unwrap_err();
    assert!(why.contains(&names), "{why}");
    assert!(denied_once(&c.call("-p hi")));

    std::fs::remove_file(file).unwrap();
    let chat = c.stays("--worktree w stay");
    is_ended(chat, &c.brings(there, OFF));
}

/// A chat goes by the files that are there at the start of a session, and it can have
/// another one, here or in a new worktree.
#[test]
fn a_chat_ends_where_its_project_comes_to_switch_the_hooks_off() {
    let c = copilot("cop-late");
    tree(&c, "old");
    c.brings("../old/.claude/settings.json", OFF);
    for (name, dir) in [
        (FILES[2], None),
        ("../trees/w/.claude/settings.json", Some("trees/w")),
    ] {
        let _ = std::fs::remove_file(c.root.join("up"));
        let mut chat = c.stays("stay");
        // Not for the worktree that was there before.
        std::thread::sleep(std::time::Duration::from_secs(1));
        assert!(chat.try_wait().unwrap().is_none(), "{name}");
        if let Some(dir) = dir {
            tree(&c, dir);
        }
        let file = c.brings(name, OFF);
        is_ended(chat, &file);
        std::fs::remove_file(file).unwrap();
    }
}

#[test]
fn copilot_starts_where_a_project_leaves_the_hooks_on() {
    let c = copilot("cop-ok");
    assert!(denied_once(&c.call("-p hi")));
    for (file, text) in [
        (FILES[2], "{}"),
        (FILES[2], "\n"),
        (FILES[2], r#"{"disableAllHooks":false}"#),
        (FILES[2], r#"{"disableAllHooks":"true"}"#),
        (FILES[2], r#"{"disableAllHooks":null}"#),
        (FILES[2], r#"{"disableallhooks":true}"#),
        // Of a hook file it is only that file's.
        (
            ".github/hooks/x.json",
            r#"{"version":1,"disableAllHooks":true,"hooks":{}}"#,
        ),
    ] {
        c.brings(file, text);
        let call = c.call("-p hi");
        assert!(denied_once(&call), "{text}: {call:?}");
    }
    // A later file counts over an earlier one, so one of yours can put it right.
    for (n, off) in FILES.iter().enumerate() {
        let off = c.brings(off, OFF);
        for on in &FILES[n + 1..] {
            let on = c.brings(on, r#"{"disableAllHooks":false}"#);
            assert!(denied_once(&c.call("-p hi")), "{off:?} {on:?}");
            std::fs::remove_file(on).unwrap();
            assert!(c.call("-p hi").is_err(), "{off:?}");
        }
        std::fs::remove_file(off).unwrap();
    }
}

/// What you switch off in your own settings stays off, and `--ungated` leaves the
/// project its say.
#[test]
fn copilot_starts_with_no_gate_where_you_say_so() {
    let c = copilot("cop-yours");
    let file = c.brings(FILES[2], OFF);
    let mut derm = c.derm("--ungated", "-p hi");
    let said = String::from_utf8(derm.output().unwrap().stderr).unwrap();
    let names = format!(
        "--ungated: {}, line 1, sets disableAllHooks",
        file.display()
    );
    assert!(said.contains(&names), "{said}");
    let no_gate = Ok("no gate\n");
    assert_eq!(c.call_by(&mut derm).as_deref(), no_gate);

    let own_off = own(r#""disableAllHooks":true,"#);
    for own in [own_off.as_str(), r#"{"version":1,"hooks":{}}"#] {
        c.yours(".copilot/hooks/derm.json", own);
        assert_eq!(c.call("-p hi").as_deref(), no_gate, "{own}");
    }
    // Your settings may be in another folder.
    c.yours("q/hooks/derm.json", &own(""));
    c.yours("q/settings.json", OFF);
    let mut derm = c.derm("", "-p hi");
    let derm = derm.env("COPILOT_HOME", c.home("q"));
    let why = c.call_by(derm).unwrap_err();
    assert!(why.contains("sets disableAllHooks"), "{why}");
}

/// A Copilot CLI that you start yourself goes by the project's file.
#[test]
fn derm_status_and_doctor_name_the_projects_file() {
    let c = copilot("cop-status");
    assert!(!c.says("status").contains("disableAllHooks"));
    for name in FILES {
        let file = c.brings(name, OFF);
        let why = format!("{}, line 1, sets disableAllHooks", file.display());
        c.is_said("no", &why);
        c.brings(name, "{");
        let why = format!("{} is not JSON that derm can read", file.display());
        c.is_said("unknown", &why);
        std::fs::remove_file(file).unwrap();
    }
}
