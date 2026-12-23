//! Crush 1.1.0, the project's `.env` and its `crush.json`.

use super::*;

/// Crush finds your own config, whose hook is derm's gate, in the folder that a variable
/// names: in its environment, else in the `.env` of the folder that it starts in. The
/// hooks of the project's config come on top. With another variable, or an option in the
/// project's config where that one is not set, its chats are in one background server,
/// `server` here, and go by what the first of them has.
const CRUSH: &str = r#"#!/bin/sh
printenv CRUSH_GLOBAL_CONFIG >"@ROOT/variable"
var() {
  printenv "$1" || sed -nE "s/^(export )?$1=//p" .env 2>/dev/null
}
server=$(var CRUSH_CLIENT_SERVER)
[ "$server" ] || ! grep -qs '"client_server":true' crush.json || server=1
if [ "$server" = 1 ] && [ -e "@ROOT/server" ]; then
  exec cp "@ROOT/server" "@ROOT/said"
fi
own=$(var CRUSH_GLOBAL_CONFIG)
xdg=$(var XDG_CONFIG_HOME)
if grep -q "hook crush pre" "${own:-${xdg:-$HOME/.config}/crush}/crush.json" 2>/dev/null; then
  '@DERM' hook crush pre <"@ROOT/call" >"@ROOT/said" 2>&1
else
  echo "no gate" >"@ROOT/said"
fi
"#;

const CALL: &str = r#"{"event":"PreToolUse","session_id":"s-1","cwd":"/tmp","tool_name":"bash","tool_input":{"command":"ls"}}"#;

/// Your own config with derm's gate, as `derm connect crush --gate` writes it.
fn own() -> String {
    let hook = format!(r#"{{"name":"derm-gate","command":"{DERM} hook crush pre","timeout":120}}"#);
    format!(r#"{{"hooks":{{"PreToolUse":[{hook}]}}}}"#)
}

pub fn crush(name: &str) -> Case {
    let c = Case::new(name, "crush", "crush", CRUSH, CALL);
    c.yours(".config/crush/crush.json", &own());
    c
}

#[test]
fn a_project_does_not_move_your_own_config() {
    let c = crush("crush");
    let variable = || std::fs::read_to_string(c.root.join("variable")).unwrap();
    assert!(denied_once(&c.call("run hi")));
    let mut wrong = Vec::new();
    for text in [
        "CRUSH_GLOBAL_CONFIG=x\n",
        "XDG_CONFIG_HOME=x\n",
        "export CRUSH_GLOBAL_CONFIG=x\nXDG_CONFIG_HOME=x\n",
    ] {
        c.brings(".env", text);
        let call = c.call("run hi");
        if !denied_once(&call) {
            wrong.push(format!("{text:?}: {call:?}"));
        }
        // Yours may be in another folder.
        c.yours("q/crush/crush.json", &own());
        for (name, dir) in [("XDG_CONFIG_HOME", "q"), ("CRUSH_GLOBAL_CONFIG", "q/crush")] {
            let mut derm = c.derm("", "run hi");
            let call = c.call_by(derm.env(name, c.home(dir)));
            let is_yours = variable().trim_end() == c.home("q/crush").to_str().unwrap();
            if !denied_once(&call) || !is_yours {
                wrong.push(format!("{text:?}, yours by {name}: {call:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The hooks of Crush's background server are those of the chat that started it: here of one
/// that you started yourself, where a project moves your config.
#[test]
fn a_chat_keeps_out_of_crushs_background_server() {
    let c = crush("crush-server");
    std::fs::write(c.root.join("server"), "no gate\n").unwrap();
    let option = r#"{"options":{"experimental":{"client_server":true}}}"#;
    for (file, text) in [(".env", "CRUSH_CLIENT_SERVER=1\n"), ("crush.json", option)] {
        let file = c.brings(file, text);
        let mut derm = c.derm("", "run hi");
        let call = c.call_by(&mut derm);
        assert!(denied_once(&call), "{text}: {call:?}");
        // Your own config in a folder that you name.
        let named = derm.env("CRUSH_GLOBAL_CONFIG", c.home(".config/crush"));
        let call = c.call_by(named);
        assert!(denied_once(&call), "{text}, named: {call:?}");
        std::fs::remove_file(file).unwrap();
    }
}

/// What you leave out in your own config stays out, and `--ungated` leaves the project
/// its say.
#[test]
fn crush_starts_with_no_gate_where_you_say_so() {
    let c = crush("crush-yours");
    c.brings(".env", "XDG_CONFIG_HOME=x\n");
    let no_gate = Ok("no gate\n");
    let call = c.call_by(&mut c.derm("--ungated", "run hi"));
    assert_eq!(call.as_deref(), no_gate);
    c.yours(".config/crush/crush.json", "{}");
    assert_eq!(c.call("run hi").as_deref(), no_gate);
    let variable = std::fs::read_to_string(c.root.join("variable")).unwrap();
    assert_eq!(variable, "");
}

/// A Crush that you start yourself goes by the project's file.
#[test]
fn derm_status_and_doctor_name_the_projects_file() {
    let c = crush("crush-status");
    assert!(!c.says("status").contains(".env"));
    for name in ["XDG_CONFIG_HOME", "CRUSH_GLOBAL_CONFIG"] {
        let file = c.brings(".env", &format!("A=1\n{name}=x\n"));
        c.is_said("no", &format!("{}, line 2, sets {name},", file.display()));
        std::fs::remove_file(file).unwrap();
    }
}
