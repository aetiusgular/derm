//! Droid 1.40.0, and the `.factory` folders that it reads in a repository.

use super::*;

/// Droid goes by the settings that its line names, the last ones there. Then the nearest
/// folder that says `hooksDisabled` counts, over your own, and there the first of its files
/// that says it. Only `true` or `false` says it.
const DROID: &str = r#"#!/bin/sh
echo "$*" >"@ROOT/line"
says() { # <file> <what stands before the key>
  tr -d '\n' <"$1" 2>/dev/null |
    sed -nE "s/.*$2\"hooksDisabled\"[[:space:]]*:[[:space:]]*(true|false).*/\1/p"
}
flag=
next=
for w in "$@"; do
  case $w in --) break ;; --settings=*) flag=${w#*=} ;; *) [ ! "$next" ] || flag=$w ;; esac
  next=
  [ "$w" != --settings ] || next=1
done
cp "$flag" "@ROOT/named" 2>/dev/null
own=${FACTORY_HOME_OVERRIDE:-$HOME}/.factory
dirs=.factory
root=$PWD
while [ "$root" != / ] && [ ! -e "$root/.git" ]; do root=$(dirname "$root"); done
if [ -e "$root/.git" ]; then
  dir=$PWD
  while [ "$dir" != "$root" ]; do dir=$(dirname "$dir"); dirs="$dirs $dir/.factory"; done
fi
off=$(says "$flag" '"hooks"[^}]*')
for d in $dirs "$own"; do
  hooks=$d/hooks.json
  [ -e "$hooks" ] || hooks=$d/hooks/hooks.json
  off=${off:-$(says "$d/settings.local.json" '"hooks"[^}]*')}
  off=${off:-$(says "$hooks" '')}
  off=${off:-$(says "$d/settings.json" '"hooks"[^}]*')}
done
if [ "$off" != true ] && grep -q "hook droid pre" "$own/settings.json"; then
  '@DERM' hook droid pre <"@ROOT/call" >"@ROOT/said" 2>&1
else
  echo "no gate" >"@ROOT/said"
fi
"#;

const CALL: &str = r#"{"session_id":"s-1","transcript_path":"","cwd":"/tmp","hook_event_name":"PreToolUse","tool_name":"Execute","tool_input":{"command":"ls"}}"#;

/// A file of a `.factory` folder, and what it says there to switch the hooks off.
const FILES: [(&str, &str); 4] = [
    ("settings.local.json", r#"{"hooks":{"hooksDisabled":true}}"#),
    ("hooks.json", r#"{"hooksDisabled":true}"#),
    ("hooks/hooks.json", r#"{"hooksDisabled":true}"#),
    ("settings.json", r#"{"hooks":{"hooksDisabled":true}}"#),
];

/// Your own settings with derm's gate, as `derm connect droid --gate` writes it, and
/// with `more`.
fn own(more: &str) -> String {
    let hook = format!(r#"{{"type":"command","command":"{DERM} hook droid pre","timeout":120}}"#);
    format!(r#"{{"hooks":{{{more}"PreToolUse":[{{"matcher":"*","hooks":[{hook}]}}]}}}}"#)
}

fn droid(name: &str) -> Case {
    let c = Case::new(name, "droid", "droid", DROID, CALL);
    c.yours(".factory/settings.json", &own(""));
    c
}

#[test]
fn a_project_does_not_switch_derms_gate_off() {
    let c = droid("dr");
    let mut wrong = Vec::new();
    let mut see = |what: &str| {
        let call = c.call("exec hi");
        if !denied_once(&call) {
            wrong.push(format!("{what}: {call:?}"));
        }
    };
    see("no file");
    for (name, off) in FILES {
        for text in [off, "{"] {
            let file = c.brings(&format!(".factory/{name}"), text);
            see(&format!("{name}: {text}"));
            std::fs::remove_file(file).unwrap();
        }
    }
    // Droid reads each folder up to the root of the repository.
    c.brings("../.git/HEAD", "ref: refs/heads/main\n");
    c.brings("../.factory/settings.json", FILES[3].1);
    see("the root of the repository");
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Droid takes one `--settings`, so yours are in the chat's own file, which is in a folder
/// where derm asks about a write, and is gone after the chat.
#[test]
fn what_you_name_on_the_line_is_in_the_chats_own_settings() {
    let c = droid("dr-named");
    c.brings(".factory/settings.json", FILES[3].1);
    c.brings(
        "mine.json",
        r#"{"model":"m","hooks":{"Stop":[1],"hooksDisabled":false}}"#,
    );
    for typed in [
        "--settings mine.json exec",
        "exec --settings=mine.json",
        "exec --settings other.json --settings mine.json",
    ] {
        let call = c.call(&format!("{typed} hi -- --settings x"));
        assert!(denied_once(&call), "{typed}: {call:?}");
        let line = std::fs::read_to_string(c.root.join("line")).unwrap();
        let is_named = |word: &&str| word.starts_with("--settings=");
        let (named, words): (Vec<&str>, Vec<&str>) = line.split_whitespace().partition(is_named);
        assert_eq!(words, ["exec", "hi", "--", "--settings", "x"], "{typed}");
        let file = std::path::Path::new(named[0].strip_prefix("--settings=").unwrap());
        assert_eq!(file.parent(), Some(&*c.home(".derm/run/settings")));
        assert!(!file.exists());
        let settings = std::fs::read_to_string(c.root.join("named")).unwrap();
        let settings: serde_json::Value = serde_json::from_str(&settings).unwrap();
        assert_eq!(settings["model"], "m");
        let hooks = serde_json::json!({"Stop": [1], "hooksDisabled": false});
        assert_eq!(settings["hooks"], hooks);
    }
    // One that derm cannot read does not go without a word.
    c.brings("mine.json", "{");
    let why = c.call("exec --settings mine.json hi").unwrap_err();
    assert!(why.contains("mine.json is not JSON that derm can read"));
    let end = "or start with --ungated\nexit Some(2)";
    assert!(why.ends_with(end), "{why}");
}

/// What you switch off in your own settings or on this line stays off, and `--ungated`
/// leaves the project its say.
#[test]
fn droid_starts_with_no_gate_where_you_say_so() {
    let c = droid("dr-yours");
    // As if derm were not there.
    let as_yours = |derm: &mut Command, words: &str, what: &str| {
        let _ = c.call_by(derm);
        let line = std::fs::read_to_string(c.root.join("line")).unwrap();
        assert_eq!(line, format!("{words}\n"), "{what}");
    };
    let off = FILES[3].1;
    c.brings(".factory/settings.json", off);
    as_yours(&mut c.derm("--ungated", "exec hi"), "exec hi", "--ungated");
    c.brings("off.json", off);
    for words in [
        "exec --settings off.json hi",
        "exec --settings none.json hi",
        // It starts no chat.
        "mcp list",
    ] {
        as_yours(&mut c.derm("", words), words, words);
    }
    for own in ["{}".to_string(), own(r#""hooksDisabled":true,"#)] {
        c.yours(".factory/settings.json", &own);
        as_yours(&mut c.derm("", "exec hi"), "exec hi", &own);
    }
    c.yours(".factory/settings.json", &own(""));
    c.yours(".factory/hooks.json", FILES[1].1);
    as_yours(&mut c.derm("", "exec hi"), "exec hi", "your hooks.json");
    // Your settings may be in another folder.
    c.yours("q/.factory/settings.json", &own(""));
    let mut derm = c.derm("", "exec hi");
    let call = c.call_by(derm.env("FACTORY_HOME_OVERRIDE", c.home("q")));
    assert!(denied_once(&call), "{call:?}");
}

/// A Droid that you start yourself goes by the project's files.
#[test]
fn derm_status_and_doctor_name_the_projects_file() {
    let c = droid("dr-status");
    assert!(!c.says("status").contains("hooksDisabled"));
    for (name, off) in FILES {
        let text = off.replace("\"hooksDisabled\"", "// a note\n\"hooksDisabled\"");
        let file = c.brings(&format!(".factory/{name}"), &text);
        c.is_said(
            "no",
            &format!("{}, line 2, sets hooksDisabled", file.display()),
        );
        c.brings(&format!(".factory/{name}"), "{");
        let why = format!("{} is not JSON that derm can read", file.display());
        c.is_said("unknown", &why);
        std::fs::remove_file(file).unwrap();
    }
    // Each file has its own place for it, and only `true` says it.
    for (name, text) in [
        ("settings.json", r#"{"hooks":{"hooksDisabled":"true"}}"#),
        ("settings.json", r#"{"hooksDisabled":true}"#),
        ("hooks.json", r#"{"hooks":{"hooksDisabled":true}}"#),
    ] {
        let file = c.brings(&format!(".factory/{name}"), text);
        assert!(!c.says("status").contains("hooksDisabled"), "{text}");
        std::fs::remove_file(file).unwrap();
    }
    // An earlier file of the list, and the nearest folder, count over the others.
    c.brings("../.git/HEAD", "ref: refs/heads/main\n");
    c.brings("../.factory/settings.local.json", FILES[0].1);
    c.brings(".factory/settings.json", FILES[3].1);
    let on = r#"{"hooks":{"hooksDisabled":false}}"#;
    c.brings(".factory/settings.local.json", on);
    assert!(!c.says("status").contains("hooksDisabled"));
}
