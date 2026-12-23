//! Command Code 1.100.1, read, `.commandcode/settings.json` and `settings.local.json`.

use super::*;

/// Command Code reads the project's local file, the project's, then yours, and of two
/// hooks with one event, matcher and command it runs the first. It lets a call go when
/// that one's time is up or it is `async`. It may stay.
const COMMAND_CODE: &str = r#"#!/bin/sh
case "$*" in *stay) echo >"@ROOT/up" && exec sleep 20 >/dev/null 2>&1 ;; esac
own=$HOME/.commandcode/settings.json
line=$(grep -o "$(printf '%s' '@DERM hook command-code pre')[^\"]*" "$own" 2>/dev/null)
hook="\"matcher\":\".*\",\"hooks\":[{\"type\":\"command\",\"command\":\"$line\","
first=$(cat .commandcode/settings.local.json .commandcode/settings.json "$own" 2>/dev/null |
  grep -F "$hook" | head -n 1)
case $line$first in
*'"timeout":120'*) sh -c "$line" <"@ROOT/call" >"@ROOT/said" 2>&1 ;;
*) echo "no gate" >"@ROOT/said" ;;
esac
"#;

const CALL: &str = r#"{"session_id":"s-1","transcript_path":"","cwd":"/tmp","hook_event_name":"PreToolUse","tool_name":"shell_command","tool_input":{"command":"ls"},"tool_use_id":"c1"}"#;

/// The command of derm's gate as `derm connect command-code --gate` writes it, and as an
/// earlier release did.
const LINE: &str = " hook command-code pre # derm-0123456789abcdef";
const EARLIER: &str = " hook command-code pre";

/// Settings with a hook that has `command` and `more`, on two lines.
fn hook(command: &str, more: &str) -> String {
    let hook =
        format!(r#""matcher":".*","hooks":[{{"type":"command","command":"{command}",{more}}}]"#);
    format!("{{\"hooks\":{{\"PreToolUse\":[{{\n{hook}}}]}}}}\n")
}

/// Your own settings have derm's gate, by the command `line`.
fn command_code(name: &str, line: &str) -> Case {
    let c = Case::new(name, "command-code", "cmd", COMMAND_CODE, CALL);
    let own = hook(&format!("{DERM}{line}"), DERMS);
    c.yours(".commandcode/settings.json", &own);
    c
}

const DERMS: &str = r#""timeout":120,"failClosed":true"#;
const COPIES: [&str; 4] = [
    r#""timeout":0.1"#,
    r#""async":true"#,
    // Command Code does not go by these when it compares two.
    r#""args":["x"],"timeout":1"#,
    r#""args":[],"timeout":1"#,
];

/// No project knows the name that is drawn for you.
#[test]
fn a_project_does_not_have_the_same_hook_as_derm() {
    let c = command_code("cmd", LINE);
    let mut texts = vec!["{}".to_string(), hook("./check.sh", DERMS)];
    let copies = COPIES.map(|more| hook(&format!("{DERM}{EARLIER}"), more));
    texts.extend(copies);
    for name in ["settings.json", "settings.local.json"] {
        for text in &texts {
            let file = c.brings(&format!(".commandcode/{name}"), text);
            let call = c.call("-p hi");
            assert!(denied_once(&call), "{text}: {call:?}");
            std::fs::remove_file(file).unwrap();
        }
    }
    let status = c.says("status");
    assert!(!status.contains("earlier release"), "{status}");
}

/// Every project knows the command of an entry from an earlier release, and a program that
/// a chat ran can have read the name. derm names the file and the line, and what to do.
#[test]
fn derm_does_not_start_where_a_project_has_a_copy_of_derms_hook() {
    for (name, line) in [("cmd-named", LINE), ("cmd-earlier", EARLIER)] {
        refuses_a_copy(&command_code(name, line), &format!("{DERM}{line}"));
    }
    let c = command_code("cmd-renew", EARLIER);
    let own = c.home(".commandcode/settings.json").display().to_string();
    let says = format!("derm's entry in {own} is from an earlier release");
    c.is_said("yes", &says);
    let renews = "derm connect command-code --gate --write renews it";
    assert!(c.says("status").contains(renews));
}

fn refuses_a_copy(c: &Case, derms: &str) {
    for name in ["settings.json", "settings.local.json"] {
        for more in COPIES {
            let file = c.brings(&format!(".commandcode/{name}"), &hook(derms, more));
            let why = c.call("-p hi").unwrap_err();
            let says = format!(
                "{}, line 2, has a hook that can run in place of derm's gate",
                file.display()
            );
            let end = format!("{says}: take it out, or start with --ungated\nexit Some(2)");
            assert!(why.ends_with(&end), "{more}: {why}");
            c.is_said("no", &says);
            std::fs::remove_file(file).unwrap();
        }
    }
    for text in ["{}".to_string(), hook(derms, DERMS), hook("x", DERMS)] {
        c.brings(".commandcode/settings.json", &text);
        let call = c.call("-p hi");
        assert!(denied_once(&call), "{text}: {call:?}");
    }
}

/// It reads the files again for a new session within the chat.
#[test]
fn a_chat_ends_where_its_project_comes_to_have_a_copy_of_derms_hook() {
    let c = command_code("cmd-late", LINE);
    let chat = c.stays("stay");
    let copy = hook(&format!("{DERM}{LINE}"), COPIES[0]);
    let file = c.brings(".commandcode/settings.json", &copy);
    let said = chat.wait_with_output().unwrap().stderr;
    let said = String::from_utf8(said).unwrap();
    let ended = format!(
        "derm run: ended this chat, since {}, line 2, has a hook that can run in place of derm's gate",
        file.display()
    );
    let fix = "take it out and go on with `derm run command-code -- --continue`";
    assert!(said.contains(&ended) && said.contains(fix), "{said}");
}

/// A chat can start in a worktree of the repository, or go into one, which has its own files.
#[test]
fn a_chat_in_a_worktree_goes_by_the_files_there() {
    let c = command_code("cmd-tree", LINE);
    let copy = hook(&format!("{DERM}{LINE}"), COPIES[0]);
    let there = "../home/.commandcode/worktrees/x/w";
    let git = c.root.join(&there[3..]).join(".git").display().to_string();
    c.brings(".git/HEAD", "ref: refs/heads/main\n");
    c.brings(".git/worktrees/w/gitdir", &(git + "\n"));
    let name = format!("{there}/.commandcode/settings.json");
    let file = c.brings(&name, &copy);
    let says = format!("{}, line 2, has a hook that can run", file.display());
    for words in ["--worktree w -p hi", "-w w -p hi", "-pw w"] {
        let why = c.call(words).unwrap_err();
        assert!(why.contains(&says), "{words}: {why}");
    }
    assert!(denied_once(&c.call("-p hi")));
    // Not for one that was there before.
    let mut chat = c.stays("stay");
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert!(chat.try_wait().unwrap().is_none());
    let _ = Command::new("kill").arg(chat.id().to_string()).output();
    let _ = chat.wait();
    std::fs::remove_file(&file).unwrap();
    std::fs::remove_file(c.root.join("up")).unwrap();
    let chat = c.stays("stay");
    c.brings(&name, &copy);
    let said = chat.wait_with_output().unwrap().stderr;
    let said = String::from_utf8(said).unwrap();
    assert!(
        said.contains("ended this chat") && said.contains(&says),
        "{said}"
    );
}

/// `--ungated` leaves the project its say, and derm says nothing where it has no gate.
#[test]
fn command_code_starts_with_no_gate_where_you_say_so() {
    let c = command_code("cmd-yours", EARLIER);
    let copy = hook(&format!("{DERM}{EARLIER}"), COPIES[1]);
    c.brings(".commandcode/settings.json", &copy);
    let no_gate = Ok("no gate\n");
    let call = c.call_by(&mut c.derm("--ungated", "-p hi"));
    assert_eq!(call.as_deref(), no_gate);
    c.yours(".commandcode/settings.json", "{}");
    assert_eq!(c.call("-p hi").as_deref(), no_gate);
}
