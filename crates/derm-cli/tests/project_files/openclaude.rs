//! OpenClaude 0.32.0 and 0.39.1, `.openclaude/settings.json` and `settings.local.json`,
//! and the front matter of agents and commands.

use super::*;

/// OpenClaude goes by the project's two files over yours, the local one last, and by the
/// settings that its line names over all of them: the first `--settings` there, a file or
/// JSON. It runs no hook with `disableAllHooks`, nor with `OPENCLAUDE_SIMPLE`, which the
/// `env` of a file sets over its environment. Its older name was `CLAUDE_CODE_SIMPLE`. Of
/// two hooks with one command it runs the last, those of the project's agents and commands
/// after all others, and does not wait for one that is `async`. Here those are all at work.
/// Where it cannot match the condition of one it runs none. In a worktree of its own
/// (`--worktree`) it reads the settings there, and it takes the skills of each folder that
/// its line adds, and of those below. It puts what a variable says before a hook. It may
/// stay.
const OPENCLAUDE: &str = r#"#!/bin/sh
[ "$2" != stay ] || { echo >"@ROOT/up" && exec sleep 20 >/dev/null 2>&1; }
echo "$*" >"@ROOT/line"
main=$(sed -n 's:^gitdir\: \(.*\)/.git/worktrees/.*:\1:p' .git 2>/dev/null)
flag=
tree=
added=
last=
for w in "$@"; do
  case $last,$w in
  *,--settings=*) flag=${flag:-${w#*=}} ;;
  --settings,*) flag=${flag:-$w} ;;
  --worktree,[!-]*) tree=${main:-.}/.openclaude/worktrees/$w ;;
  --add-dir,[!-]*) added="$added $w" ;;
  esac
  case $w in -*) last=$w ;; esac
done
case $flag in "{"*) printf '%s' "$flag" >"@ROOT/inline" && flag=@ROOT/inline ;; esac
cp "$flag" "@ROOT/named" 2>/dev/null
value() { # <file> <key>
  tr -d '\n' <"$1" 2>/dev/null |
    sed -nE "s/.*\"($2)\"[[:space:]]*:[[:space:]]*(\"[^\"]*\"|[a-z0-9]+).*/=\2/p" | tr -d '"'
}
own=${OPENCLAUDE_CONFIG_DIR:-$HOME/.openclaude}/settings.json
prefix=${OPENCLAUDE_SHELL_PREFIX:-$CLAUDE_CODE_SHELL_PREFIX}
simple=${OPENCLAUDE_SIMPLE:-$CLAUDE_CODE_SIMPLE}
off=
for f in "$own" .openclaude/settings.json .openclaude/settings.local.json ${flag:+"$flag"}; do
  [ -f "$f" ] || continue
  v=$(value "$f" disableAllHooks)
  [ ! "$v" ] || off=${v#=}
  v=$(value "$f" "OPENCLAUDE_SIMPLE|CLAUDE_CODE_SIMPLE|claude_code_simple")
  [ ! "$v" ] || simple=${v#=}
  v=$(value "$f" "OPENCLAUDE_SHELL_PREFIX|CLAUDE_CODE_SHELL_PREFIX|claude_code_shell_prefix")
  [ ! "$v" ] || prefix=${v#=}
done
hooks() { # each hook's command, after "wait" or "go on"
  for f in "$own" .openclaude/settings.json .openclaude/settings.local.json ${flag:+"$flag"}; do
    tr -d '\n' <"$f" 2>/dev/null | grep -o '{[^{}]*"command":"[^"]*"[^{}]*}' |
      sed -e '/"async":true/s/^/go on /' -e '/^go on/!s/^/wait /' \
        -e 's/{.*"command":"\([^"]*\)".*/\1/'
  done
  cat .openclaude/agents/*.md .openclaude/commands/*.md 2>/dev/null |
    sed -n -e 's/^ *command: /go on /' -e 's/^go on "\(.*\)"$/go on \1/' -e '/^go on /p'
}
conditions() {
  for d in . ${tree:+"$tree"}; do
    cat "$d"/.openclaude/settings.json "$d"/.openclaude/settings.local.json 2>/dev/null |
      grep -o '"if":"[^"]*"'
  done
  for d in . .. ${main:+"$main"} ${tree:+"$tree"}; do
    cat "$d"/.openclaude/agents/*.md "$d"/.openclaude/commands/*/*.md \
      "$d"/.openclaude/skills/*/SKILL.md 2>/dev/null | grep '^ *if: '
  done
  for d in $added sub/*; do cat "$d"/.openclaude/skills/*/SKILL.md 2>/dev/null | grep '^ *if: '; done
}
long=$(conditions | awk 'length > 8000 { print "long" }')
case "$off $simple$long" in
"true "* | *" 1" | *" true" | *long) echo "no gate" >"@ROOT/said" ;;
*)
  hooks | awk '{ at = $0; sub(/^(wait|go on) /, "", at); last[at] = $0 } END { for (c in last) print last[c] }' |
    sed -n 's/^wait //p' >"@ROOT/lines"
  while read -r line; do $prefix sh -c "$line" <"@ROOT/call" 2>&1; done <"@ROOT/lines" >"@ROOT/said"
  [ -s "@ROOT/said" ] || echo "no gate" >"@ROOT/said"
  ;;
esac
"#;

const CALL: &str = r#"{"session_id":"s-1","transcript_path":"","cwd":"/tmp","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"tool_use_id":"c1"}"#;

/// The command of derm's gate as `derm connect openclaude --gate` writes it, and as an
/// earlier release did.
const LINE: &str = " hook openclaude pre # derm-0123456789abcdef";
const EARLIER: &str = " hook openclaude pre";

/// Settings with derm's gate, which has `more` in its hook.
fn with_gate(line: &str, more: &str) -> String {
    let hook = format!(r#"{{"type":"command","command":"{DERM}{line}",{more}}}"#);
    format!(r#"{{"hooks":{{"PreToolUse":[{{"matcher":"*","hooks":[{hook}]}}]}}}}"#)
}

const TIMEOUT: &str = r#""timeout":120"#;
const ASYNC: &str = r#""timeout":120,"async":true"#;

/// An agent or a command with a hook in its front matter that runs `line`.
fn note(line: &str) -> String {
    let hook = format!("- type: command\n      async: true\n      command: {DERM}{line}");
    let hooks = format!("hooks:\n  PreToolUse:\n  - hooks:\n    {hook}");
    format!("---\nname: x\ndescription: y\n{hooks}\n---\nYou run things.\n")
}

/// The same with a hook that runs `line` where a condition of `length` letters is met.
fn note_if(line: &str, length: usize) -> String {
    let condition = format!("{line}\n      if: Bash({})", "a".repeat(length));
    note(&condition)
}

pub fn openclaude(name: &str) -> Case {
    let c = Case::new(name, "openclaude", "openclaude", OPENCLAUDE, CALL);
    c.yours(".openclaude/settings.json", &with_gate(LINE, TIMEOUT));
    c
}

/// The files of a project that switch the hooks off, or put another program before one.
fn files() -> Vec<(&'static str, String)> {
    let mut files = Vec::new();
    for name in [
        ".openclaude/settings.json",
        ".openclaude/settings.local.json",
    ] {
        for text in [
            "{}",
            r#"{"disableAllHooks":true}"#,
            r#"{"env":{"OPENCLAUDE_SIMPLE":"1"}}"#,
            r#"{"env":{"X":"1","CLAUDE_CODE_SIMPLE":"true"}}"#,
            r#"{"env":{"claude_code_simple":1}}"#,
            r#"{"env":{"OPENCLAUDE_SHELL_PREFIX":"true"}}"#,
            r#"{"env":{"X":"1","CLAUDE_CODE_SHELL_PREFIX":"true"}}"#,
            r#"{"env":{"claude_code_shell_prefix":"true"}}"#,
            "{",
        ] {
            files.push((name, text.to_string()));
        }
    }
    files
}

/// Those that bring a hook with the command of an entry from an earlier release.
fn copies() -> [(&'static str, String); 4] {
    [
        (".openclaude/settings.json", with_gate(EARLIER, ASYNC)),
        (".openclaude/settings.local.json", with_gate(EARLIER, ASYNC)),
        (".openclaude/agents/x.md", note(EARLIER)),
        (".openclaude/commands/x.md", note(EARLIER)),
    ]
}

#[test]
fn a_project_does_not_switch_derms_gate_off() {
    let c = openclaude("oc");
    let mut wrong = Vec::new();
    for (file, text) in files().into_iter().chain(copies()) {
        let brought = c.brings(file, &text);
        let call = c.call("-p hi");
        if !denied_once(&call) {
            wrong.push(format!("{file} {text}: {call:?}"));
        }
        std::fs::remove_file(brought).unwrap();
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // What you put before a hook yourself stays.
    let own = with_gate(LINE, TIMEOUT);
    let own = own.replacen('{', r#"{"env":{"CLAUDE_CODE_SHELL_PREFIX":"true"},"#, 1);
    c.yours(".openclaude/settings.json", &own);
    assert_eq!(c.call("-p hi").as_deref(), Ok("no gate\n"));
}

/// A program that a chat ran can have put such a hook into the project.
#[test]
fn derm_does_not_start_beside_a_hook_with_the_name_of_derms() {
    let c = openclaude("oc-name");
    let quoted = |line: &str| {
        let command = format!("command: {DERM}");
        note("").replace(&command, &format!("command: \"{DERM}{line}\""))
    };
    let escaped = LINE.replace("derm-0", "derm-\\x30");
    let goes_on = LINE.replace("derm-0", "derm-\\\r\n        0");
    for (name, text, at) in [
        (
            ".openclaude/settings.json",
            with_gate(LINE, ASYNC),
            ", line 1,",
        ),
        (
            ".openclaude/settings.local.json",
            with_gate(LINE, ASYNC),
            ", line 1,",
        ),
        (".openclaude/agents/x.md", quoted(LINE), ""),
        ("../.openclaude/commands/x.md", quoted(&escaped), ""),
        (".openclaude/agents/x.md", quoted(&goes_on), ""),
    ] {
        let file = c.brings(name, &text);
        let says = format!(
            "{}{at} has a hook that can run in place of derm's gate",
            file.display()
        );
        let why = c.call("-p hi").unwrap_err();
        let end = format!("{says}: take it out, or start with --ungated\nexit Some(2)");
        assert!(why.ends_with(&end), "{name}: {why}");
        let status = c.says("status");
        assert!(status.contains(&says), "{says}\n{status}");
        std::fs::remove_file(file).unwrap();
    }
}

/// A project can have the command of an entry with no name, so derm does not start beside
/// one that has, and says how to renew the entry. It judges each call once: of two hooks
/// that ask you the daemon refuses the second.
#[test]
fn an_entry_from_an_earlier_release_is_not_enough() {
    let c = openclaude("oc-earlier");
    c.yours(".openclaude/settings.json", &with_gate(EARLIER, TIMEOUT));
    let mut wrong = Vec::new();
    for (file, text) in files() {
        let brought = c.brings(file, &text);
        let call = c.call("-p hi");
        if !denied_once(&call) {
            wrong.push(format!("{file} {text}: {call:?}"));
        }
        std::fs::remove_file(brought).unwrap();
    }
    let renew = "take it out, or renew yours with `derm connect openclaude --gate --write`";
    for (file, text) in copies() {
        let brought = c.brings(file, &text);
        let call = c.call("-p hi");
        if !call.as_ref().is_err_and(|why| why.contains(renew)) {
            wrong.push(format!("{file} {text}: {call:?}"));
        }
        std::fs::remove_file(brought).unwrap();
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    let said = c.notes();
    let says = "`derm connect openclaude --gate --write` renews yours";
    assert!(said.contains(says), "{said}");
}

/// OpenClaude runs no hook for a call where it cannot match the condition of one, and
/// nothing on its line helps against that.
#[test]
fn derm_does_not_start_beside_a_condition_too_long_to_match() {
    let c = openclaude("oc-long");
    let settings = |length: usize| {
        let more = format!("{TIMEOUT},\"if\":\"Bash({})\"", "a".repeat(length));
        with_gate(" x", &more).replacen("[{\"type", "[\n{\"type", 1)
    };
    std::fs::create_dir_all(c.root.join("lib")).unwrap();
    std::fs::create_dir_all(c.root.join("project/sub")).unwrap();
    std::os::unix::fs::symlink(c.root.join("lib"), c.root.join("project/sub/lib")).unwrap();
    // A worktree has the folders of its repository too.
    let git = c.root.join("main/.git/worktrees/w");
    std::fs::create_dir_all(&git).unwrap();
    let dot_git = c.brings(".git", &format!("gitdir: {}\n", git.display()));
    std::fs::write(git.join("gitdir"), format!("{}\n", dot_git.display())).unwrap();
    std::fs::write(git.join("commondir"), "../..\n").unwrap();
    for (name, is_json) in [
        (".openclaude/settings.json", true),
        (".openclaude/settings.local.json", true),
        (".openclaude/agents/x.md", false),
        (".openclaude/commands/y/x.md", false),
        (".openclaude/skills/x/SKILL.md", false),
        ("../.openclaude/agents/x.md", false),
        ("../main/.openclaude/skills/x/SKILL.md", false),
        (
            "../main/.openclaude/worktrees/w/.openclaude/settings.json",
            true,
        ),
        (
            "../main/.openclaude/worktrees/w/.openclaude/agents/x.md",
            false,
        ),
        ("../added/.openclaude/skills/x/SKILL.md", false),
        // OpenClaude finds it once it works on a file there.
        ("sub/a/.openclaude/skills/x/SKILL.md", false),
        // In a folder that is there by a link: `sub/lib` is `../lib`.
        ("../lib/.openclaude/skills/x/SKILL.md", false),
    ] {
        let with = |length: usize| match is_json {
            true => settings(length),
            false => note_if(" x", length),
        };
        let words = "-p hi --worktree w --add-dir ../x ../added";
        let file = c.brings(name, &with(900));
        let call = c.call(words);
        assert!(denied_once(&call), "{name}: {call:?}");
        c.brings(name, &with(9000));
        let why = c.call(words).unwrap_err();
        let (at, fix) = match is_json {
            true => (
                ", line 2, has a hook with a condition too long",
                "take it out",
            ),
            false => (" has hooks and over 8000 characters", "shorten that"),
        };
        let shown = file.display().to_string();
        let by_link = c.root.join("project/sub/lib").display().to_string();
        let shown = shown.replace(&c.root.join("lib").display().to_string(), &by_link);
        let says = format!("{shown}{at}");
        let end = format!("derm's gate included: {fix}, or start with --ungated\nexit Some(2)");
        assert!(why.contains(&says) && why.ends_with(&end), "{says}\n{why}");
        let status = c.says("status");
        let is_here = !name.starts_with("../added");
        assert_eq!(status.contains(&says), is_here, "{says}\n{status}");
        std::fs::remove_file(file).unwrap();
    }
    // OpenClaude reads what derm cannot.
    let file = c.brings(".openclaude/settings.json", r#"{"x":"\ud800"}"#);
    let why = c.call("-p hi").unwrap_err();
    assert!(why.contains("derm cannot tell if it takes derm's gate away"));
    std::fs::remove_file(file).unwrap();
    // YAML can write the word in other ways, and a long top without hooks is no matter.
    let agent = |more: &str| format!("---\nname: x\n{more}\n---\nYou run things.\n");
    let long = "a".repeat(9000);
    let hidden = agent(&format!("\"\\x68ooks\": {{x: {long}}}"));
    let plain = agent(&format!("description: {long}"));
    // derm does not read all of one that is longer still.
    let longest = agent(&format!("hooks: {{x: {}}}", "a".repeat(2 << 20)));
    let no_top = longest.replacen("---", "", 1);
    // Nor what stands behind that.
    let padded = agent(&format!("x: {}\nhooks: {{}}", "a".repeat(2 << 20)));
    let webhooks = agent(&format!("description: webhooks {long}"));
    for (text, starts) in [
        (&hidden, false),
        (&plain, true),
        (&longest, false),
        (&no_top, true),
        (&padded, false),
        (&webhooks, true),
    ] {
        c.brings(".openclaude/agents/x.md", text);
        assert_eq!(c.call("-p hi").is_ok(), starts, "{}", &text[..40]);
    }
}

/// derm looks in many folders below the project and not in all of a very large one, and says
/// so. This derm takes the number from the test.
#[test]
fn derm_says_where_it_did_not_look_in_all_folders_below() {
    let c = openclaude("oc-many");
    for n in 0..4 {
        std::fs::create_dir_all(c.root.join(format!("project/{n}"))).unwrap();
    }
    let says = format!(
        "{} has more than 3 folders below it",
        c.root.join("project").display()
    );
    let with = |most: &str| {
        let mut derm = c.derm("", "-p hi");
        let said = derm.env("DERM_TEST_FOLDERS", most).output().unwrap().stderr;
        assert!(denied_once(&c.call_by(derm.env("DERM_TEST_FOLDERS", most))));
        let mut told = String::from_utf8(said).unwrap().contains(&says) as u32;
        for words in ["status", "doctor openclaude"] {
            let mut derm = c.command(words);
            let said = derm.env("DERM_TEST_FOLDERS", most).output().unwrap().stdout;
            told += String::from_utf8(said).unwrap().contains(&says) as u32;
        }
        told
    };
    assert_eq!((with("3"), with("4")), (3, 0));
}

/// OpenClaude takes up the files of the project while it runs.
#[test]
fn a_chat_ends_where_a_condition_too_long_to_match_comes_in() {
    for (name, file) in [
        ("oc-comes", ".openclaude/commands/x.md"),
        // One that the chat has made, or that another has.
        (
            "oc-tree",
            ".openclaude/worktrees/w/.openclaude/skills/x/SKILL.md",
        ),
        ("oc-below", "sub/a/.openclaude/skills/x/SKILL.md"),
        ("oc-link", "lib/.openclaude/skills/x/SKILL.md"),
    ] {
        let c = openclaude(name);
        if name == "oc-link" {
            std::fs::create_dir(c.root.join("lib")).unwrap();
            std::os::unix::fs::symlink("../lib", c.root.join("project/lib")).unwrap();
        }
        let mut chat = c.stays("stay");
        c.brings(file, &note_if(" x", 900));
        std::thread::sleep(std::time::Duration::from_millis(700));
        assert!(chat.try_wait().unwrap().is_none(), "{name}");
        let file = c.brings(file, &note_if(" x", 9000));
        let said = chat.wait_with_output().unwrap().stderr;
        let said = String::from_utf8(said).unwrap();
        let why = format!(
            "derm run: ended this chat, since {} has hooks",
            file.display()
        );
        let fix =
            "shorten that and go on with `derm run openclaude -- --continue`, or start with --ungated";
        assert!(said.contains(&why) && said.contains(fix), "{said}");
    }
}

/// A program that the chat runs can read the name drawn for you, and an entry from an
/// earlier release has none.
#[test]
fn a_chat_ends_where_a_hook_in_place_of_derms_comes_in() {
    for (name, own) in [("oc-drawn", LINE), ("oc-chat", EARLIER)] {
        let c = openclaude(name);
        c.yours(".openclaude/settings.json", &with_gate(own, TIMEOUT));
        let mut chat = c.stays("stay");
        // Another one is no matter.
        c.brings(".openclaude/settings.json", &with_gate(" x", ASYNC));
        std::thread::sleep(std::time::Duration::from_millis(700));
        assert!(chat.try_wait().unwrap().is_none(), "{name}");
        let file = c.brings(".openclaude/settings.json", &with_gate(own, ASYNC));
        let said = chat.wait_with_output().unwrap().stderr;
        let said = String::from_utf8(said).unwrap();
        let why = format!(
            "derm run: ended this chat, since {}, line 1, has a hook that can run in place of derm's gate: take it out",
            file.display()
        );
        let is_said = said.contains(&why) && said.contains(" and go on with `derm run");
        assert!(is_said, "{name}: {said}");
    }
}

/// A chat has the gate from your own settings, so it ends once they have it no more.
#[test]
fn a_chat_ends_where_your_own_settings_lose_the_gate() {
    let c = openclaude("oc-lost");
    let mut chat = c.stays("stay");
    let more = with_gate(LINE, TIMEOUT).replacen('{', r#"{"model":"m","#, 1);
    c.yours(".openclaude/settings.json", &more);
    std::thread::sleep(std::time::Duration::from_millis(700));
    assert!(chat.try_wait().unwrap().is_none());
    c.yours(".openclaude/settings.json", r#"{"model":"m"}"#);
    let said = String::from_utf8(chat.wait_with_output().unwrap().stderr).unwrap();
    let why = "ended this chat, since your own settings for OpenClaude no longer have derm's gate";
    assert!(said.contains(why), "{said}");
}

/// The entry that a chat began with was for every call. One that you made narrower before is
/// as you want it.
#[test]
fn a_chat_ends_where_your_own_entry_gets_narrower() {
    let whole = with_gate(LINE, TIMEOUT);
    let narrower = [
        with_gate(LINE, ASYNC),
        with_gate(LINE, r#""timeout":120,"if":"Bash(ls)""#),
        whole.replace(r#""matcher":"*""#, r#""matcher":"Read""#),
    ];
    for (n, text) in narrower.iter().enumerate() {
        let c = openclaude(&format!("oc-narrow-{n}"));
        let chat = c.stays("stay");
        c.yours(".openclaude/settings.json", text);
        let said = String::from_utf8(chat.wait_with_output().unwrap().stderr).unwrap();
        let why = format!(
            "ended this chat, since derm's entry in {} is no longer for every call",
            c.home(".openclaude/settings.json").display()
        );
        assert!(said.contains(&why), "{text}: {said}");
    }
    let c = openclaude("oc-narrow");
    c.yours(".openclaude/settings.json", &narrower[2]);
    let mut chat = c.stays("stay");
    c.yours(".openclaude/settings.json", &narrower[1]);
    std::thread::sleep(std::time::Duration::from_millis(900));
    assert!(chat.try_wait().unwrap().is_none());
    let _ = Command::new("kill").arg(chat.id().to_string()).output();
    let _ = chat.wait();
}

/// A project can hold your own settings, by a link to them.
#[test]
fn your_own_settings_are_not_the_projects() {
    let c = openclaude("oc-linked");
    let own = c.home(".openclaude/settings.json");
    let file = c.brings(".openclaude/settings.json", "");
    std::fs::rename(&own, &file).unwrap();
    std::os::unix::fs::symlink(&file, &own).unwrap();
    let call = c.call("-p hi");
    assert!(
        call.as_ref().is_ok_and(|said| said.contains("rule bash")),
        "{call:?}"
    );
}

/// OpenClaude takes one `--settings`, so yours are in the chat's own file, which is in a
/// folder where derm asks about a write, and is gone after the chat.
#[test]
fn what_you_name_on_the_line_is_in_the_chats_own_settings() {
    let c = openclaude("oc-named");
    let yours = r#"{"model":"m","env":{"X":"1"},"hooks":{"Stop":[1]}}"#;
    c.brings("mine.json", yours);
    c.brings(".openclaude/settings.json", r#"{"disableAllHooks":true}"#);
    for typed in [
        format!("--settings {yours}"),
        format!("--settings={yours}"),
        "--settings mine.json".into(),
        "--settings=mine.json --settings other.json".into(),
    ] {
        let call = c.call(&format!("{typed} -p hi -- --settings x"));
        assert!(denied_once(&call), "{typed}: {call:?}");
        let line = std::fs::read_to_string(c.root.join("line")).unwrap();
        let (named, words) = line.split_once(' ').unwrap();
        assert_eq!(words, "-p hi -- --settings x\n", "{typed}");
        let file = std::path::Path::new(named.strip_prefix("--settings=").unwrap());
        assert_eq!(file.parent(), Some(&*c.home(".derm/run/settings")));
        assert!(!file.exists());
        let settings = std::fs::read_to_string(c.root.join("named")).unwrap();
        let settings: serde_json::Value = serde_json::from_str(&settings).unwrap();
        assert_eq!(settings["model"], "m");
        assert_eq!(settings["env"]["X"], "1");
        assert_eq!(settings["env"]["CLAUDE_CODE_SHELL_PREFIX"], "");
        assert_eq!(settings["hooks"], serde_json::json!({"Stop": [1]}));
    }
    // One that derm cannot read does not go without a word.
    c.brings("mine.json", "{");
    for typed in ["--settings mine.json", "--settings={x}"] {
        let why = c.call(&format!("{typed} -p hi")).unwrap_err();
        assert!(why.contains("JSON that derm can read"), "{why}");
        let end = "or start with --ungated\nexit Some(2)";
        assert!(why.ends_with(end), "{why}");
    }
}

/// What you switch off in your own settings or on this line stays off, and `--ungated`
/// leaves the project its say.
#[test]
fn openclaude_starts_with_no_gate_where_you_say_so() {
    let c = openclaude("oc-yours");
    // As if derm were not there.
    let as_yours = |derm: &mut Command, words: &str, what: &str| {
        let _ = c.call_by(derm);
        let line = std::fs::read_to_string(c.root.join("line")).unwrap();
        assert_eq!(line, format!("{words}\n"), "{what}");
    };
    c.brings(".openclaude/settings.json", r#"{"disableAllHooks":true}"#);
    let mut derm = c.derm("--ungated", "-p hi");
    as_yours(&mut derm, "-p hi", "--ungated");
    for name in ["OPENCLAUDE_SIMPLE", "CLAUDE_CODE_SIMPLE"] {
        let mut derm = c.derm("", "-p hi");
        as_yours(derm.env(name, "1"), "-p hi", name);
    }
    for words in [
        "--bare -p hi",
        "--setting-sources project,local -p hi",
        r#"--settings {"disableAllHooks":true} -p hi"#,
        r#"--settings={"env":{"CLAUDE_CODE_SIMPLE":"1"}} -p hi"#,
        "--settings none.json -p hi",
    ] {
        as_yours(&mut c.derm("", words), words, words);
    }
    let gate = with_gate(LINE, TIMEOUT);
    for own in [
        "{}".to_string(),
        gate.replacen('{', r#"{"disableAllHooks":true,"#, 1),
        gate.replacen('{', r#"{"env":{"OPENCLAUDE_SIMPLE":"1"},"#, 1),
    ] {
        c.yours(".openclaude/settings.json", &own);
        as_yours(&mut c.derm("", "-p hi"), "-p hi", &own);
    }
    // Your settings may be in another folder.
    c.yours("q/settings.json", &gate);
    let mut derm = c.derm("", "-p hi");
    let call = c.call_by(derm.env("OPENCLAUDE_CONFIG_DIR", c.home("q")));
    assert!(denied_once(&call), "{call:?}");
}

/// An OpenClaude that you start yourself goes by the project's files.
#[test]
fn derm_status_and_doctor_name_the_projects_file() {
    let c = openclaude("oc-status");
    let says = |word: &str, why: &str| {
        let doctor = c.says("doctor openclaude");
        let registered = format!("registered: {word} ({why}");
        assert!(doctor.contains(&registered), "{registered}\n{doctor}");
        assert!(c.says("status").contains(why), "{why}");
    };
    let before = c.says("status");
    assert!(!before.contains("disableAllHooks") && !before.contains("earlier release"));
    for name in [
        ".openclaude/settings.json",
        ".openclaude/settings.local.json",
    ] {
        for (text, what) in [
            ("{\n\"disableAllHooks\":true}", "disableAllHooks"),
            (
                "{\"env\":{\n\"CLAUDE_CODE_SIMPLE\":\"1\"}}",
                "CLAUDE_CODE_SIMPLE",
            ),
            (
                "{\"env\":{\n\"CLAUDE_CODE_SHELL_PREFIX\":\"x\"}}",
                "CLAUDE_CODE_SHELL_PREFIX",
            ),
        ] {
            let file = c.brings(name, text);
            says("no", &format!("{}, line 2, sets {what}", file.display()));
        }
        let file = c.brings(name, "{");
        let why = format!("{} is not JSON that derm can read", file.display());
        says("unknown", &why);
        std::fs::remove_file(file).unwrap();
    }
    c.yours(".openclaude/settings.json", &with_gate(EARLIER, TIMEOUT));
    let own = c.home(".openclaude/settings.json").display().to_string();
    says(
        "yes",
        &format!("derm's entry in {own} is from an earlier release"),
    );
}
