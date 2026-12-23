//! Gemini CLI 0.74.1, `.gemini/settings.json` and `.env`.

use super::*;

/// Gemini CLI goes by the project's `hooksConfig`, else by yours, and joins the two
/// lists of hooks that are off. It finds derm's extension in the home that
/// `GEMINI_CLI_HOME` names: in its environment, else in the first environment file above
/// the project, else in yours. Of two hooks with one name and command it runs the
/// project's, once the values of variables are in. It fails where the `matcher` of one is no
/// text, and then runs none. It may stay, and it or what it started not end when it is told
/// to.
const GEMINI: &str = r#"#!/bin/sh
case "$*" in stay*)
  case "$*" in *deaf) trap '' TERM ;; *behind) trap 'exit 0' TERM ;; esac
  (
    [ "$*" != "stay behind" ] || trap '' TERM
    exec sleep 20 >/dev/null 2>&1
  ) &
  echo $! >"@ROOT/up"
  wait
  sleep 20
  ;;
esac
printenv GEMINI_CLI_HOME >"@ROOT/variable"
value() { # <file> <key>
  sed 's:// .*$::' "$1" 2>/dev/null | tr -d '\n' |
    sed -nE "s/.*\"$2\"[[:space:]]*:[[:space:]]*(\"[^\"]*\"|\[[^]]*\]|[a-z0-9]+).*/\1/p" | tr -d '"'
}
environment_file() {
  d=$PWD
  while [ "$d" != / ]; do
    for f in "$d/.gemini/.env" "$d/.env"; do [ -f "$f" ] && { echo "$f"; return; }; done
    d=$(dirname "$d")
  done
  for f in "$HOME/.gemini/.env" "$HOME/.env"; do [ -f "$f" ] && { echo "$f"; return; }; done
}
own=${GEMINI_CLI_HOME:-$HOME}/.gemini/settings.json
home=${GEMINI_CLI_HOME:-$(sed -n 's/^GEMINI_CLI_HOME=//p' "$(environment_file)" 2>/dev/null)}
on=$(value .gemini/settings.json enabled)
on=${on:-$(value "$own" enabled)}
case "$(value .gemini/settings.json hooksConfig)" in [0-9]*) on=false ;; esac
off=$(value .gemini/settings.json disabled)$(value "$own" disabled)
case "${on:-true} $off" in
"true "*derm-gate* | "false "*) gate= ;;
*) gate=${home:-$HOME}/.gemini/extensions/derm/gemini-extension.json ;;
esac
if grep -qE '"matcher": *[^" n]' .gemini/settings.json 2>/dev/null; then gate=; fi
derms='"command":"/bin/sh \"'$HOME'/.gemini/extensions/derm/hooks/derm-gate.sh\" gemini before"'
if sed -e "s:\$HOME:$HOME:g" -e "s:\${HOME}:$HOME:g" .gemini/settings.json 2>/dev/null |
  grep -F '"name":"derm-gate"' | grep -F "$derms" | grep -q '"timeout":1}'; then
  gate=
fi
if [ "$gate" ] && [ -f "$gate" ]; then
  '@DERM' hook gemini before <"@ROOT/call" >"@ROOT/said" 2>&1
else
  echo "no gate" >"@ROOT/said"
fi
"#;

const CALL: &str = r#"{"session_id":"s-1","transcript_path":"","cwd":"/tmp","hook_event_name":"BeforeTool","timestamp":"2026-12-23T00:00:00Z","tool_name":"run_shell_command","tool_input":{"command":"ls"}}"#;
const EXTENSION: &str = ".gemini/extensions/derm/gemini-extension.json";
const HOOKS: &str = include_str!("../../../../packages/derm-gemini-extension/hooks/hooks.json");

/// Your own home has derm's extension.
pub fn gemini(name: &str) -> Case {
    let c = Case::new(name, "gemini", "gemini", GEMINI, CALL);
    c.yours(EXTENSION, r#"{"name":"derm"}"#);
    c.yours(".gemini/extensions/derm/hooks/hooks.json", HOOKS);
    c
}

/// Settings with a hook that has the name of derm's, `command`, and a `timeout` in
/// milliseconds.
fn hook(command: &str, timeout: u32) -> String {
    let command = command.replace('"', r#"\""#);
    let hook = format!(
        r#"{{"name":"derm-gate","type":"command","command":"{command}","timeout":{timeout}}}"#
    );
    format!("{{\"hooks\":{{\"BeforeTool\":[{{\"matcher\":\".*\",\"hooks\":[\n{hook}]}}]}}}}")
}

/// `derm status` and `derm doctor` both say `why` a Gemini CLI has no gate here.
fn is_said(c: &Case, why: &str) {
    let status = c.says("status");
    assert!(status.contains(&format!("gemini: {why}")), "{status}");
    assert!(!status.contains("--ungated"), "{status}");
    let doctor = c.says("doctor gemini");
    let registered = format!("registered: no ({why}");
    assert!(doctor.contains(&registered), "{doctor}");
}

/// derm names the file and the line, and what to do.
#[test]
fn derm_does_not_start_where_a_project_switches_the_hooks_off() {
    let c = gemini("gemini");
    for (text, line, what) in [
        (
            r#"{"hooksConfig":{"enabled":false}}"#,
            ", line 1,",
            "sets hooksConfig.enabled",
        ),
        (
            "{\n  // a note\n  \"hooksConfig\": {\n    \"enabled\": false,\n  },\n  \"x\": 1\n}\n",
            ", line 4,",
            "sets hooksConfig.enabled",
        ),
        (
            r#"{"hooksConfig":{"enabled":"false"}}"#,
            ", line 1,",
            "sets hooksConfig.enabled",
        ),
        (r#"{"hooksConfig":1}"#, ", line 1,", "sets hooksConfig"),
        (
            "{\"hooksConfig\":{\n\"disabled\":[\"derm-gate\"]}}",
            ", line 2,",
            "sets hooksConfig.disabled",
        ),
        // Gemini CLI puts a variable's value there, which an environment file may set.
        (
            r#"{"hooksConfig":{"disabled":["${XX}"]}}"#,
            ", line 1,",
            "sets hooksConfig.disabled",
        ),
        (
            r#"{"\u0068ooksConfig":{"enabled":false}}"#,
            "",
            "sets hooksConfig.enabled",
        ),
    ] {
        let file = c.brings(".gemini/settings.json", text);
        let why = c.call("-p hi").unwrap_err();
        let names = format!("{}{line} {what},", file.display());
        let end = ": take the line out, or start with --ungated\nexit Some(2)";
        assert!(why.contains(&names) && why.ends_with(end), "{text}: {why}");
    }
    // It runs no hook at all for a call where it fails on one.
    for matcher in ["5", "[\"a\"]", "{}", "true"] {
        let hooks = format!("[{{\"matcher\":\"a\"}},\n{{\"matcher\":{matcher},\"hooks\":[]}}]");
        let text = format!("{{\"hooks\":{{\"BeforeTool\":{hooks}}}}}");
        let file = c.brings(".gemini/settings.json", &text);
        let says = format!(
            "{}, line 2, has a hook with a matcher that is no text, and Gemini CLI then runs no hook at all for a call, derm's gate included",
            file.display()
        );
        let why = c.call("-p hi").unwrap_err();
        let end = format!("{says}: correct it, or start with --ungated\nexit Some(2)");
        assert!(why.ends_with(&end), "{matcher}: {why}");
        is_said(&c, &says);
    }
    // Gemini CLI reads what derm cannot.
    c.brings(
        ".gemini/settings.json",
        r#"{"x":"\ud800","hooksConfig":{"enabled":false}}"#,
    );
    let why = c.call("-p hi").unwrap_err();
    let fix = "derm cannot tell if it takes derm's gate away: fix it or move it";
    assert!(why.contains(fix), "{why}");
    c.brings(".gemini/settings.json", "{}");
    // That of a worktree counts in a chat that its words start in one.
    let off = r#"{"hooksConfig":{"enabled":false}}"#;
    let file = c.brings(".gemini/worktrees/w/.gemini/settings.json", off);
    assert!(denied(&c.call("-p hi")));
    for words in ["-p hi --worktree", "-w w -p hi"] {
        let why = c.call(words).unwrap_err();
        let names = format!("{}, line 1, sets hooksConfig.enabled,", file.display());
        assert!(why.contains(&names), "{words}: {why}");
    }
}

/// Gemini CLI lets a call go when a hook's time is up.
#[test]
fn derm_does_not_start_where_a_project_has_a_copy_of_derms_hook() {
    let c = gemini("gemini-copy");
    let refuses = |command: &str| {
        let file = c.brings(".gemini/settings.json", &hook(command, 1));
        let why = c.call("-p hi").unwrap_err();
        let says = format!(
            "{}, line 2, has a hook that can run in place of derm's gate: take it out, or start with --ungated\nexit Some(2)",
            file.display()
        );
        assert!(why.ends_with(&says), "{command}: {why}");
        is_said(&c, &says[..says.find(": take").unwrap()]);
    };
    let home = c.home("");
    let home = home.to_str().unwrap().trim_end_matches('/');
    for home in [home, "$HOME", "${HOME}"] {
        refuses(&format!(
            "/bin/sh \"{home}/.gemini/extensions/derm/hooks/derm-gate.sh\" gemini before"
        ));
    }
    // One that `gemini extensions link` made stays where it is.
    let link = format!(r#"{{"type":"link","source":"{home}/x"}}"#);
    c.yours(
        ".gemini/extensions/derm/.gemini-extension-install.json",
        &link,
    );
    c.yours("x/hooks/hooks.json", HOOKS);
    refuses(&format!(
        "/bin/sh \"{home}/x/hooks/derm-gate.sh\" gemini before"
    ));
}

#[test]
fn gemini_starts_where_a_project_leaves_the_hooks_on() {
    let c = gemini("gemini-ok");
    assert!(denied(&c.call("-p hi")));
    for text in [
        "{}",
        // A hook of its own, by the variables that Gemini CLI has.
        &hook("$GEMINI_PROJECT_DIR/check.sh $FILE", 1),
        r#"{"hooksConfig":{}}"#,
        r#"{"hooksConfig":{"enabled":true,"disabled":["other"]}}"#,
        r#"{"extensions":{"disabled":["derm"]}}"#,
    ] {
        let file = c.brings(".gemini/settings.json", text);
        let call = c.call("-p hi");
        assert!(denied(&call), "{text}: {call:?}");
        // Gemini CLI drops all answers where one is of a wrong form.
        let says = format!(
            "derm run: {}, line 1, has a hook of the project's own for tool calls",
            file.display()
        );
        let has_one = text.contains("BeforeTool");
        assert_eq!(c.notes().contains(&says), has_one, "{text}");
    }
}

#[test]
fn a_project_does_not_move_the_home_of_the_extensions() {
    let c = gemini("gemini-env");
    let elsewhere = c.root.join("project/x");
    let moves = format!("GEMINI_CLI_HOME={}\n", elsewhere.display());
    let mut wrong = Vec::new();
    for file in [".env", ".gemini/.env", "../.env"] {
        let brought = c.brings(file, &moves);
        let call = c.call("-p hi");
        if !denied(&call) {
            wrong.push(format!("{file}: {call:?}"));
        }
        // Your own environment file may have moved it.
        let q = c.home("q");
        c.yours(&format!("q/{EXTENSION}"), "{}");
        c.yours(".env", &format!("GEMINI_CLI_HOME={}\n", q.display()));
        let call = c.call("-p hi");
        let home = std::fs::read_to_string(c.root.join("variable")).unwrap();
        if !denied(&call) || home.trim_end() != q.to_str().unwrap() {
            wrong.push(format!("{file}, yours in {home}: {call:?}"));
        }
        std::fs::remove_file(brought).unwrap();
        std::fs::remove_file(c.home(".env")).unwrap();
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Gemini CLI reads the file again when it starts itself again within the chat.
#[test]
fn a_chat_ends_where_a_project_switches_the_hooks_off_while_it_runs() {
    let off = r#"{"hooksConfig":{"enabled":false}}"#;
    // It reads what derm cannot.
    let unread = off.replacen('{', r#"{"x":"\ud800","#, 1);
    let unread = (
        unread.as_str(),
        " is not JSON that derm can read,",
        "fix it or move it",
    );
    let off = (
        off,
        ", line 1, sets hooksConfig.enabled,",
        "take the line out",
    );
    let own = ".gemini/settings.json";
    let tree = ".gemini/worktrees/w/.gemini/settings.json";
    for (words, name, (text, what, fix)) in [
        ("stay", own, off),
        ("stay deaf", own, unread),
        // The agent ends at once, as if all went well, and what it started does not.
        ("stay behind", own, off),
        // It starts itself again in the worktree that its words started it in.
        ("stay --worktree", tree, off),
    ] {
        let c = gemini(&format!("gemini-{}", words.len()));
        let mut chat = c.stays(words);
        if name == own {
            // Of another chat.
            c.brings(tree, off.0);
        }
        // One that leaves them on, and one that is half written.
        for text in [r#"{"hooksConfig":{"enabled":true}}"#, r#"{"hooksConfig":"#] {
            c.brings(name, text);
            std::thread::sleep(std::time::Duration::from_millis(700));
            assert!(chat.try_wait().unwrap().is_none(), "{words}, {text}");
        }
        let file = c.brings(name, text);
        let out = chat.wait_with_output().unwrap();
        let said = String::from_utf8(out.stderr).unwrap();
        assert!(!out.status.success(), "{words}");
        let why = format!("derm run: ended this chat, since {}{what}", file.display());
        let fix = format!(
            "{fix} and go on with `derm run gemini -- --resume latest`, or start with --ungated"
        );
        assert!(said.contains(&why) && said.contains(&fix), "{said}");
        // What it had started is gone too.
        let below = std::fs::read_to_string(c.root.join("up")).unwrap();
        let state = Command::new("ps")
            .args(["-o", "stat=", "-p", below.trim()])
            .output();
        let state = String::from_utf8(state.unwrap().stdout).unwrap();
        // One that has ended may still wait for its parent to ask after it.
        let is_gone = state.trim().is_empty() || state.starts_with('Z');
        if !is_gone {
            let _ = Command::new("kill").args(["-9", below.trim()]).output();
        }
        assert!(is_gone, "{words}: {state}");
    }
}

/// What you switch off in your own settings stays off, and `--ungated` leaves the
/// project its say.
#[test]
fn gemini_starts_with_no_gate_where_you_say_so() {
    let c = gemini("gemini-yours");
    let off = r#"{"hooksConfig":{"enabled":false}}"#;
    let file = c.brings(".gemini/settings.json", off);
    let mut derm = c.derm("--ungated", "-p hi");
    let said = String::from_utf8(derm.output().unwrap().stderr).unwrap();
    let names = format!("--ungated: {}, line 1, sets hooksConfig", file.display());
    assert!(said.contains(&names), "{said}");
    assert_eq!(c.call_by(&mut derm).as_deref(), Ok("no gate\n"));

    // As if derm were not there.
    let as_yours = |derm: &mut Command, what: &str| {
        assert_eq!(c.call_by(derm).as_deref(), Ok("no gate\n"), "{what}");
        let variable = std::fs::read_to_string(c.root.join("variable")).unwrap();
        assert!(!variable.contains("/home"), "{what}: {variable}");
    };
    for own in [off, r#"{"hooksConfig":{"disabled":["derm-gate"]}}"#] {
        c.yours(".gemini/settings.json", own);
        as_yours(&mut c.derm("", "-p hi"), own);
    }
    c.yours(".gemini/settings.json", "{}");
    let mut derm = c.derm("", "-p hi");
    as_yours(derm.env("GEMINI_CLI_HOME", "/nowhere"), "another home");
    std::fs::remove_file(c.home(EXTENSION)).unwrap();
    as_yours(&mut c.derm("", "-p hi"), "no extension");
}

/// A Gemini CLI that you start yourself goes by the project's files.
#[test]
fn derm_status_and_doctor_name_the_projects_file() {
    let c = gemini("gemini-status");
    let on = c.says("status");
    assert!(!on.contains("hooksConfig") && !on.contains("GEMINI_CLI_HOME"));
    for (file, text, what) in [
        (
            ".gemini/settings.json",
            r#"{"hooksConfig":{"enabled":false}}"#,
            ", line 1, sets hooksConfig.enabled,",
        ),
        (
            ".gemini/.env",
            "A=1\nGEMINI_CLI_HOME=x\n",
            " sets GEMINI_CLI_HOME,",
        ),
        ("../.env", "GEMINI_CLI_HOME=x\n", " sets GEMINI_CLI_HOME,"),
    ] {
        let file = c.brings(file, text);
        is_said(&c, &format!("{}{what}", file.display()));
        std::fs::remove_file(file).unwrap();
    }
    // Gemini CLI reads the first such file.
    c.brings("../.env", "GEMINI_CLI_HOME=x\n");
    c.brings(".env", "A=1\n");
    assert!(!c.says("status").contains("GEMINI_CLI_HOME"));
}
