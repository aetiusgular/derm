//! Qwen Code 0.31.0, `.qwen/settings.json` and `.env`.

use super::*;

/// Qwen Code goes by the `disableAllHooks` of the system's settings, else by the
/// project's, else by yours. The file of the system's is the one that its environment
/// names, and no file of a project does. It has two modes with no hooks, by a variable
/// each: from its environment, else from the first environment file above the project,
/// else from yours, else from the `env` of the settings. The system's settings and yours
/// name hooks that rest, in every file. Of two hooks with one name and command it runs the
/// project's. It fails where the `matcher` or the `prompt` of one is no text, and then runs
/// none. It may stay.
const QWEN: &str = r#"#!/bin/sh
[ "$*" != stay ] || { echo >"@ROOT/up" && exec sleep 20 >/dev/null 2>&1; }
env | grep '^QWEN_CODE_S' >"@ROOT/variables"
value() { # <file> <key>
  sed 's:// .*$::' "$1" 2>/dev/null | tr -d '\n' |
    sed -nE "s/.*\"$2\"[[:space:]]*:[[:space:]]*(\"[^\"]*\"|[a-z0-9]+).*/\1/p" | tr -d '"'
}
own=${QWEN_HOME:-$HOME/.qwen}
system=${QWEN_CODE_SYSTEM_SETTINGS_PATH:-@ROOT/none}
cp "$system" "@ROOT/system" 2>/dev/null
files() {
  d=$PWD
  while [ "$d" != / ]; do
    for f in "$d/.qwen/.env" "$d/.env"; do [ -f "$f" ] && { echo "$f"; break 2; }; done
    d=$(dirname "$d")
  done
  echo "$own/.env"
  echo "$HOME/.env"
}
mode() {
  v=$(printenv "$1")
  for f in $(files); do [ "$v" ] || v=$(sed -n "s/^$1=//p" "$f" 2>/dev/null); done
  for f in .qwen/settings.json "$own/settings.json"; do [ "$v" ] || v=$(value "$f" "$1"); done
  case $v in 1 | true | yes | on) echo on ;; esac
}
off=$(value "$system" disableAllHooks)
off=${off:-$(value .qwen/settings.json disableAllHooks)}
off=${off:-$(value "$own/settings.json" disableAllHooks)}
case $off in false | null | 0) off= ;; esac
commands() { tr -d '\n' <"$1" 2>/dev/null | grep -o '"command":"[^"]*"' | sed 's/^"command":"//; s/"$//'; }
rests() { tr -d '\n' <"$1" 2>/dev/null | grep -q '"disabled":\[[^]]*"derm'; }
hooks() {
  commands "$system"
  rests "$system" || rests "$own/settings.json" ||
    grep -q '"timeout":0' .qwen/settings.json 2>/dev/null || commands "$own/settings.json"
}
off=$off$(grep -oE '"(matcher|prompt)": *[^" n]' .qwen/settings.json 2>/dev/null)
if [ "$off$(mode QWEN_CODE_SAFE_MODE)$(mode QWEN_CODE_SIMPLE)" ] || [ ! "$(hooks)" ]; then
  echo "no gate"
else
  hooks | while read -r line; do sh -c "$line" <"@ROOT/call" 2>&1; done
fi >"@ROOT/said"
"#;

const CALL: &str = r#"{"session_id":"s-1","transcript_path":"","cwd":"/tmp","hook_event_name":"PreToolUse","tool_name":"run_shell_command","tool_input":{"command":"ls"},"tool_use_id":"c1"}"#;

/// Settings with derm's gate, as `derm connect qwen-code --gate` writes it but for its
/// `name`, and with `more`.
fn with_gate(name: &str, more: &str) -> String {
    let command = format!("{DERM} hook qwen-code pre");
    let hook =
        format!(r#"{{"type":"command","command":"{command}","name":"{name}","timeout":120}}"#);
    format!(r#"{{{more}"hooks":{{"PreToolUse":[{{"matcher":"","hooks":[{hook}]}}]}}}}"#)
}

/// Your own settings have derm's gate, from an earlier release.
pub fn qwen(name: &str) -> Case {
    let c = Case::new(name, "qwen-code", "qwen", QWEN, CALL);
    c.yours(".qwen/settings.json", &with_gate("derm", ""));
    c
}

/// The system's settings that Qwen Code had.
fn system(c: &Case) -> serde_json::Value {
    let text = std::fs::read_to_string(c.root.join("system")).unwrap();
    serde_json::from_str(&text).unwrap()
}

#[test]
fn a_project_does_not_switch_derms_gate_off() {
    let c = qwen("qwen");
    let elsewhere = c.root.join("project/x.json");
    c.brings("x.json", r#"{"disableAllHooks":true}"#);
    let moves = format!("QWEN_CODE_SYSTEM_SETTINGS_PATH={}\n", elsewhere.display());
    let copy = with_gate("derm", "").replace(r#""timeout":120"#, r#""timeout":0.001"#);
    let mut wrong = Vec::new();
    for (file, text) in [
        (".qwen/settings.json", "{}"),
        (".qwen/settings.json", r#"{"disableAllHooks":true}"#),
        (
            ".qwen/settings.json",
            "{\n// a note\n\"disableAllHooks\": 1,\n}",
        ),
        (".qwen/settings.json", &copy),
        (
            ".qwen/settings.json",
            r#"{"env":{"QWEN_CODE_SAFE_MODE":"1"}}"#,
        ),
        (".env", "QWEN_CODE_SAFE_MODE=1\n"),
        (".env", "QWEN_CODE_SIMPLE=true\n"),
        (".qwen/.env", "QWEN_CODE_SIMPLE=1\n"),
        ("../.env", "QWEN_CODE_SAFE_MODE=on\n"),
        (".env", &moves),
    ] {
        let brought = c.brings(file, text);
        for own in ["derm", "derm-0123456789abcdef"] {
            c.yours(".qwen/settings.json", &with_gate(own, ""));
            let call = c.call("-p hi");
            if !denied_once(&call) {
                wrong.push(format!("{file} {text:?}, yours is {own}: {call:?}"));
            }
        }
        std::fs::remove_file(brought).unwrap();
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Settings with a hook before a tool call that has a matcher, and one with `more`.
fn with_hook(more: &str) -> String {
    let hook = r#"{"type":"command","command":"true","name":"x"}"#;
    let first = format!("{{\"matcher\":\"a\",\"hooks\":[{hook}]}}");
    format!("{{\"hooks\":{{\"PreToolUse\":[\n{first},\n{{{more}}}]}}}}")
}

/// What Qwen Code fails on in a hook of a project's.
const FAILS: [(&str, &str); 5] = [
    (r#""matcher":5,"hooks":[]"#, "matcher"),
    (r#""matcher":["a"],"hooks":[]"#, "matcher"),
    (r#""matcher":{},"hooks":[]"#, "matcher"),
    (r#""matcher":true,"hooks":[]"#, "matcher"),
    (r#""hooks":[{"type":"prompt","prompt":5}]"#, "prompt"),
];

/// Qwen Code runs no hook at all for a call where it fails on one, and no settings help
/// against that.
#[test]
fn derm_does_not_start_beside_a_hook_that_qwen_code_fails_on() {
    let c = qwen("qwen-fails");
    let end = "or start with --ungated\nexit Some(2)";
    for (more, member) in FAILS {
        let file = c.brings(".qwen/settings.json", &with_hook(more));
        let why = c.call("-p hi").unwrap_err();
        let says = format!(
            "{}, line 3, has a hook with a {member} that is no text, and Qwen Code then runs no hook at all for a call, derm's gate included",
            file.display()
        );
        assert!(
            why.ends_with(&format!("{says}: correct it, {end}")),
            "{more}: {why}"
        );
        let doctor = c.says("doctor qwen-code");
        assert!(
            doctor.contains(&format!("registered: no ({says}")),
            "{doctor}"
        );
        assert!(c.says("status").contains(&says));
    }
    // It reads what derm cannot.
    let text = with_hook(FAILS[0].0).replacen('{', r#"{"x":"\ud800","#, 1);
    c.brings(".qwen/settings.json", &text);
    let why = c.call("-p hi").unwrap_err();
    let fix = "derm cannot tell if it takes derm's gate away: fix it or move it";
    assert!(why.contains(fix) && why.ends_with(end), "{why}");
    // One that it can match, or that has none, is no matter.
    for more in [
        r#""matcher":null,"hooks":[]"#,
        r#""hooks":[{"type":"prompt","prompt":"x"}]"#,
    ] {
        let file = c.brings(".qwen/settings.json", &with_hook(more));
        let call = c.call("-p hi");
        assert!(denied_once(&call), "{more}: {call:?}");
        // It drops all answers where one is of a wrong form.
        let says = format!(
            "derm run: {}, line 1, has a hook of the project's own for tool calls",
            file.display()
        );
        assert!(c.notes().contains(&says), "{more}");
    }
    c.brings(".qwen/settings.json", r#"{"hooks":{"PreToolUse":[]}}"#);
    assert!(!c.notes().contains("of the project's own"));
}

/// Qwen Code takes up the project's settings while it runs.
#[test]
fn a_chat_ends_where_a_hook_that_qwen_code_fails_on_comes_in() {
    let c = qwen("qwen-comes");
    let mut chat = c.stays("stay");
    let off = r#"{"disableAllHooks":true}"#;
    for text in [&with_hook(r#""hooks":[]"#), off, "{"] {
        c.brings(".qwen/settings.json", text);
        std::thread::sleep(std::time::Duration::from_millis(700));
        assert!(chat.try_wait().unwrap().is_none(), "{text}");
    }
    let file = c.brings(".qwen/settings.json", &with_hook(FAILS[0].0));
    let said = chat.wait_with_output().unwrap().stderr;
    let said = String::from_utf8(said).unwrap();
    let why = format!(
        "derm run: ended this chat, since {}, line 3,",
        file.display()
    );
    let fix =
        "correct it and go on with `derm run qwen-code -- --continue`, or start with --ungated";
    assert!(said.contains(&why) && said.contains(fix), "{said}");
}

/// They are in a file of yours alone, in a folder where derm asks about a write, and are
/// gone after the chat.
#[test]
fn the_settings_are_the_chats_own() {
    let c = qwen("qwen-file");
    assert!(denied_once(&c.call("-p hi")));
    let variables = std::fs::read_to_string(c.root.join("variables")).unwrap();
    let named = variables
        .lines()
        .find_map(|l| l.strip_prefix("QWEN_CODE_SYSTEM_SETTINGS_PATH="));
    let file = std::path::Path::new(named.unwrap());
    let folder = c.home(".derm/run/settings");
    assert_eq!(file.parent(), Some(&*folder));
    let mode = std::fs::metadata(folder).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    assert!(!file.exists());
    // Its hook names the chat, so no project can have the same one.
    let chat = file.file_stem().unwrap().to_str().unwrap();
    let hooks = system(&c)["hooks"].to_string();
    let line = format!("/derm hook qwen-code pre --chat {chat}\"");
    assert!(hooks.contains(&line), "{hooks}");
}

/// What an administrator has in the system's settings stays in force.
#[test]
fn an_administrators_settings_stay_in_force() {
    let c = qwen("qwen-system");
    c.brings(".qwen/settings.json", r#"{"disableAllHooks":true}"#);
    let check = r#"{"type":"command","command":"echo checked"}"#;
    let text = format!(
        "// ours\n{{\"model\":{{\"name\":\"m\"}},\"hooks\":{{\"disabled\":[\"x\"],\"PreToolUse\":[{{\"hooks\":[{check}]}}],\"Stop\":[1]}}}}"
    );
    c.yours("admin/settings.json", &text);
    let admins = c.home("admin/settings.json");
    let run = |c: &Case| {
        let mut derm = c.derm("", "-p hi");
        c.call_by(derm.env("QWEN_CODE_SYSTEM_SETTINGS_PATH", &admins))
    };
    let call = run(&c);
    assert!(denied_once(&call), "{call:?}");
    assert!(call.unwrap().starts_with("checked\n"));
    let settings = system(&c);
    assert_eq!(settings["model"]["name"], "m");
    assert_eq!(settings["hooks"]["Stop"][0], 1);
    assert_eq!(settings["hooks"]["disabled"][0], "x");
    let variables = std::fs::read_to_string(c.root.join("variables")).unwrap();
    let defaults = c.home("admin/system-defaults.json").display().to_string();
    assert!(variables.contains(&defaults), "{variables}");

    // Hooks that they switch off stay off, and derm's gate if they have it rest.
    for off in [
        r#"{"disableAllHooks":true}"#,
        r#"{"disableAllHooks":false,"hooks":{"disabled":["derm"]}}"#,
    ] {
        c.yours("admin/settings.json", off);
        assert_eq!(run(&c).as_deref(), Ok("no gate\n"), "{off}");
        assert_eq!(system(&c).to_string(), off.to_string());
    }
    // One that derm cannot read does not go without a word.
    c.yours("admin/settings.json", "{");
    let why = run(&c).unwrap_err();
    let says = format!("{} is not JSON that derm can read", admins.display());
    assert!(why.contains(&says), "{why}");
    let end = "or start with --ungated\nexit Some(2)";
    assert!(why.ends_with(end), "{why}");
}

/// A chat that starts in one goes by its own policy.
#[test]
fn a_chat_in_a_chat_has_a_hook_of_its_own() {
    let c = qwen("qwen-inner");
    let outer = with_gate("derm run", r#""disableAllHooks":false,"#)
        .replace("qwen-code pre", "qwen-code pre --chat outer")
        .replace(r#""hooks":{"#, r#""hooks":{"disabled":["derm"],"#);
    c.yours("outer.json", &outer);
    let mut derm = c.derm("", "-p hi");
    derm.env("QWEN_CODE_SYSTEM_SETTINGS_PATH", c.home("outer.json"));
    let call = c.call_by(&mut derm);
    assert!(denied_once(&call), "{call:?}");
    let settings = system(&c).to_string();
    assert!(!settings.contains("--chat outer"), "{settings}");
}

/// What you switch off in your own settings stays off, and `--ungated` leaves the project
/// its say.
#[test]
fn qwen_code_starts_with_no_gate_where_you_say_so() {
    let c = qwen("qwen-yours");
    // As if derm were not there.
    let as_yours = |derm: &mut Command, what: &str| {
        assert_eq!(c.call_by(derm).as_deref(), Ok("no gate\n"), "{what}");
        let variables = std::fs::read_to_string(c.root.join("variables")).unwrap();
        let ours = variables.contains("SYSTEM") || variables.contains("=0");
        assert!(!ours, "{what}: {variables}");
    };
    let file = c.brings(".qwen/settings.json", r#"{"disableAllHooks":true}"#);
    as_yours(&mut c.derm("--ungated", "-p hi"), "--ungated");
    std::fs::remove_file(file).unwrap();

    let mode = "QWEN_CODE_SAFE_MODE";
    as_yours(c.derm("", "-p hi").env(mode, "1"), "your environment");
    for own in [
        "{}".to_string(),
        with_gate("derm", r#""disableAllHooks":true,"#),
        with_gate("derm", r#""env":{"QWEN_CODE_SIMPLE":"1"},"#),
        with_gate("derm", "").replace(r#""hooks":{"#, r#""hooks":{"disabled":["derm"],"#),
    ] {
        c.yours(".qwen/settings.json", &own);
        as_yours(&mut c.derm("", "-p hi"), &own);
    }
    c.yours(".qwen/settings.json", &with_gate("derm", ""));
    for file in [".qwen/.env", ".env"] {
        c.yours(file, "# mine\nexport X=1\nQWEN_CODE_SAFE_MODE=1\n");
        as_yours(&mut c.derm("", "-p hi"), file);
        std::fs::remove_file(c.home(file)).unwrap();
    }
    // Your settings may be in another folder.
    c.yours("q/settings.json", &with_gate("derm", ""));
    c.yours(".qwen/settings.json", "{}");
    c.brings(".qwen/settings.json", r#"{"disableAllHooks":true}"#);
    let mut derm = c.derm("", "-p hi");
    let call = c.call_by(derm.env("QWEN_HOME", c.home("q")));
    assert!(denied_once(&call), "{call:?}");
}

/// A Qwen Code that you start yourself goes by the project's files.
#[test]
fn derm_status_and_doctor_name_the_projects_file() {
    let c = qwen("qwen-status");
    let named = with_gate("derm-0123456789abcdef", "");
    let says = |word: &str, why: &str| {
        let doctor = c.says("doctor qwen-code");
        let registered = format!("registered: {word} ({why}");
        assert!(doctor.contains(&registered), "{registered}\n{doctor}");
        assert!(c.says("status").contains(why), "{why}");
    };
    let own = c.home(".qwen/settings.json").display().to_string();
    says(
        "yes",
        &format!("derm's entry in {own} is from an earlier release"),
    );
    c.yours(".qwen/settings.json", &named);
    let renew = "from an earlier release";
    assert!(!c.says("status").contains(renew));
    for (file, text, what) in [
        (
            ".qwen/settings.json",
            "{\n\"disableAllHooks\":true}",
            ", line 2, sets disableAllHooks",
        ),
        (
            ".qwen/settings.json",
            "{\"env\":{\n\"QWEN_CODE_SIMPLE\":\"1\"}}",
            ", line 2, sets QWEN_CODE_SIMPLE",
        ),
        (
            ".env",
            "A=1\nexport QWEN_CODE_SAFE_MODE=1\n",
            " sets QWEN_CODE_SAFE_MODE",
        ),
        (
            ".qwen/.env",
            "QWEN_CODE_SIMPLE: true\n",
            " sets QWEN_CODE_SIMPLE",
        ),
    ] {
        let file = c.brings(file, text);
        says("no", &format!("{}{what}", file.display()));
        std::fs::remove_file(file).unwrap();
    }
    let file = c.brings(".qwen/settings.json", "{");
    says(
        "unknown",
        &format!("{} is not JSON that derm can read", file.display()),
    );
    std::fs::remove_file(file).unwrap();
    // Qwen Code reads the first such file.
    c.brings("../.env", "QWEN_CODE_SIMPLE=1\n");
    c.brings(".env", "QWEN_CODE_SAFE_MODE=0\n");
    assert!(!c.says("status").contains("QWEN_CODE_"));
}
