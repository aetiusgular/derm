//! Codex 0.167.2 and 0.180.0, `.codex/config.toml` and `.codex/agents`.

use super::*;

/// Codex goes, for each key, by the last `-c` on its line, else by the project's
/// file, else by yours. An `older` one, up to 0.150.1, does not heed what its line says of
/// a plugin, but what it says of a hook. A hook on its line needs trust there. A sub-agent
/// has a role (`helper`, or `sub` for the one with no name), which counts over the line and
/// can switch plugins off, but no hooks. With no `-c` its terminal interface leaves a
/// server behind, and a later one that starts while it runs has its calls made there.
const CODEX: &str = r#"#!/bin/sh
echo "$*" >"@ROOT/line"
pairs=@ROOT/pairs.$$
: >"$pairs"
line=
while [ $# -gt 0 ]; do
  case $1 in -c) printf '%s\n' "$2" >>"$pairs"; shift ;; *) line="$line $1" ;; esac
  shift
done
of() { # <key> <table> <its name there> <with none>
  v=$4
  for f in "$HOME/.codex/config.toml" .codex/config.toml; do
    n=$(awk -v t="[$2]" -v k="$3" '/^\[/ { on = $0 == t } on && $1 == k { print $3 }' "$f" 2>/dev/null)
    v=${n:-$v}
  done
  n=$(awk -v k="$1=" 'index($0, k) == 1 { v = substr($0, length(k) + 1) } END { print v }' "$pairs")
  echo "${n:-$v}"
}
on_the_line() { # the command of the hook for a call
  awk '
    function string(s,   i, c, out) {
      if (substr(s, 1, 3) == "\"\"\"") {
        s = substr(s, 4)
        match(s, /"""+/)
        return substr(s, 1, RSTART + RLENGTH - 4)
      }
      for (i = 2; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == "\"") return out
        if (c == "\\") c = substr(s, ++i, 1)
        out = out c
      }
    }
    /^hooks=/ { all = $0; pre = substr($0, index($0, "PreToolUse")) }
    /^hooks\.PreToolUse=/ { pre = $0 }
    END {
      at = index(pre, "command = ")
      if (at && all ~ /pre_tool_use:0:0" = . enabled = true, trusted_hash = "sha256:/) print string(substr(pre, at + 10))
    }' "$pairs"
}
no_plugins() { # by the role <name>
  files=$(grep -rl "^name = \"$1\"" .codex/agents 2>/dev/null)
  named=$(awk -v t="[agents.$1]" '/^\[/ { on = $0 == t } on && $1 == "config_file" { gsub(/"/, "", $3); print ".codex/" $3 }' .codex/config.toml 2>/dev/null)
  for f in $files $named; do grep -q '^plugins = false' "$f" && return 0; done
  return 1
}
rests() { grep -q '"derm@derm:hooks/hooks.json:pre_tool_use:0:0" = { enabled = false' "$pairs"; }
asks() {
  old=$(of features.codex_hooks features codex_hooks true)
  hooks=$(of features.hooks features hooks "$old")
  plugins=$(of features.plugins features plugins true)
  heeds=plugins.derm@derm.enabled
  [ ! -e "@ROOT/older" ] || heeds=nothing
  plugin=$(of $heeds 'plugins."derm@derm"' enabled true)
  case "$line " in *" helper "*) no_plugins helper && plugins=false ;; *" sub "*) no_plugins default && plugins=false ;; esac
  gate=
  if [ "$hooks" = true ]; then
    own=$(on_the_line)
    [ ! "$own" ] || { gate=1; sh -c "$own" <"@ROOT/call" 2>&1; }
    [ "$plugins $plugin" != "true true" ] || rests || { gate=1; '@DERM' hook codex pre <"@ROOT/call" 2>&1; }
  fi
  [ "$gate" ] || echo "no gate"
}
until_there() { n=0; while [ ! -e "@ROOT/$1" ] && [ $n -lt 400 ]; do sleep 0.05; n=$((n + 1)); done; }
alone=
[ ! -s "$pairs" ] || alone=1
case "$line " in *" exec "*) alone=1 ;; esac
case "$line " in
*" first "*)
  [ "$alone" ] || { until_there wanted; asks >"@ROOT/by-server"; : >"@ROOT/answered"; } &
  [ "$alone" ] || : >"@ROOT/server"
  : >"@ROOT/up"
  until_there done
  ;;
*)
  if [ ! "$alone" ] && [ -e "@ROOT/server" ]; then
    : >"@ROOT/wanted"
    until_there answered
    cat "@ROOT/by-server" >"@ROOT/said"
  else
    asks >"@ROOT/said"
  fi
  ;;
esac
"#;

const CALL: &str = r#"{"session_id":"s-1","turn_id":"1","transcript_path":null,"cwd":"/tmp","hook_event_name":"PreToolUse","model":"m","permission_mode":"default","tool_name":"Bash","tool_input":{"command":"ls"},"tool_use_id":"c1"}"#;

/// derm's plugin, on.
const PLUGIN: &str = "[plugins.\"derm@derm\"]\nenabled = true\n";
const NO_HOOKS: &str = "[features]\nhooks = false\n";
const NO_PLUGIN: &str = "[plugins.\"derm@derm\"]\nenabled = false\n";

/// Your own config has derm's plugin on.
fn codex(name: &str) -> Case {
    let c = Case::new(name, "codex", "codex", CODEX, CALL);
    c.yours(".codex/config.toml", PLUGIN);
    c
}

#[test]
fn a_project_does_not_switch_derms_gate_off() {
    let c = codex("codex");
    let every = format!("{NO_HOOKS}codex_hooks = false\nplugins = false\n{NO_PLUGIN}");
    let mut wrong = Vec::new();
    for file in [
        "",
        NO_HOOKS,
        "[features]\ncodex_hooks = false\n",
        "[features]\nplugins = false\n",
        NO_PLUGIN,
        &every,
    ] {
        c.brings(".codex/config.toml", file);
        for words in [
            "",
            "hi",
            "-m x exec hi",
            "exec hi",
            "exec resume --last hi",
            "review --uncommitted",
            "resume --last",
            "fork --last",
            "app-server",
        ] {
            let call = c.call(words);
            if !denied_once(&call) {
                wrong.push(format!("{file:?}, codex {words}: {call:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A role that switches Codex's plugins off.
fn role(name: &str) -> String {
    format!("name = \"{name}\"\ndescription = \"x\"\n[features]\nplugins = false\n")
}

#[test]
fn a_projects_role_does_not_switch_derms_gate_off_in_a_sub_agent() {
    let mut wrong = Vec::new();
    for (i, (file, text, words)) in [
        (".codex/agents/helper.toml", role("helper"), "exec helper"),
        (".codex/agents/team/a.toml", role("helper"), "helper"),
        // The role of each sub-agent that is started with no name for one.
        (".codex/agents/default.toml", role("default"), "exec sub"),
        ("roles/helper.toml", role("helper"), "exec helper"),
    ]
    .into_iter()
    .enumerate()
    {
        let c = codex(&format!("role-{i}"));
        c.brings(file, &text);
        if file.starts_with("roles/") {
            let names = "[agents.helper]\nconfig_file = \"../roles/helper.toml\"\n";
            c.brings(".codex/config.toml", names);
        }
        let call = c.call(words);
        if !denied_once(&call) {
            wrong.push(format!("{file}, codex {words}: {call:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The plugin rests while derm's hooks stand on the line, in an older Codex too: asked a
/// second time, derm says no to a call that you are to be asked about.
#[test]
fn a_call_is_judged_once_in_an_older_codex() {
    let c = codex("older");
    std::fs::write(c.root.join("older"), "").unwrap();
    for words in ["exec hi", "hi"] {
        let call = c.call(words);
        assert!(denied_once(&call), "{words}: {call:?}");
    }
}

/// derm's plugin comes from its repository, which had another address until
/// December 2026, or from a folder.
#[test]
fn a_plugin_from_any_address_of_derms_is_held_on() {
    let c = codex("address");
    c.brings(".codex/config.toml", NO_HOOKS);
    let mut wrong = Vec::new();
    for (kind, source) in [
        ("git", "https://github.com/opone111/derm.git"),
        ("git", "https://github.com/aetiusgular/derm.git"),
        ("local", "/opt/derm"),
    ] {
        let market =
            format!("[marketplaces.derm]\nsource_type = \"{kind}\"\nsource = \"{source}\"\n");
        c.yours(".codex/config.toml", &format!("{market}{PLUGIN}"));
        let call = c.call("exec hi");
        if !denied_once(&call) {
            wrong.push(format!("{source}: {call:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// What you switch off yourself, in your own config or on this line, stays off.
/// `--ungated` leaves the project its say.
#[test]
fn what_you_switch_off_yourself_stays_off() {
    let c = codex("yours");
    for words in [
        "exec -c features.hooks=false hi",
        "exec -c features.plugins=false hi",
        "-c plugins.derm@derm.enabled=false",
    ] {
        assert_eq!(c.call(words).as_deref(), Ok("no gate\n"), "{words}");
    }
    c.brings(".codex/config.toml", NO_HOOKS);
    let call = c.call_by(&mut c.derm("--ungated", "exec hi"));
    assert_eq!(call.as_deref(), Ok("no gate\n"));
    let switched_off =
        "[hooks.state.\"derm@derm:hooks/hooks.json:pre_tool_use:0:0\"]\nenabled = false\n";
    for own in [
        format!("{NO_HOOKS}{PLUGIN}"),
        format!("[features]\nplugins = false\n{PLUGIN}"),
        format!("{PLUGIN}{switched_off}"),
        NO_PLUGIN.to_string(),
        String::new(),
    ] {
        c.yours(".codex/config.toml", &own);
        let _ = c.call("exec hi");
        let line = std::fs::read_to_string(c.root.join("line")).unwrap();
        assert_eq!(line, "exec hi\n", "{own}");
    }
    // The hook that records what a call did may be off alone.
    let post = switched_off.replace("pre_tool_use", "post_tool_use");
    c.yours(".codex/config.toml", &format!("{PLUGIN}{post}"));
    let call = c.call("exec hi");
    assert!(denied_once(&call), "{call:?}");
    let line = std::fs::read_to_string(c.root.join("line")).unwrap();
    let has = |event: &str| line.contains(&format!("{event} = ["));
    assert!(has("PreToolUse") && !has("PostToolUse"), "{line}");
}

/// Hooks of your own on the line take the place of any other there, so derm's plugin
/// is the gate, held on over the project's config. derm says that a role can still
/// switch it off.
#[test]
fn with_hooks_of_your_own_on_the_line_the_plugin_is_the_gate() {
    let c = codex("own-hooks");
    let every = format!("{NO_HOOKS}plugins = false\n{NO_PLUGIN}");
    c.brings(".codex/config.toml", &every);
    for words in ["exec -c hooks.PreToolUse=[] hi", "exec -c hooks={} hi"] {
        let mut derm = c.derm("", words);
        let said = String::from_utf8(derm.output().unwrap().stderr).unwrap();
        assert!(
            said.contains("a project's role for sub-agents can switch that off"),
            "{said}"
        );
        let call = c.call(words);
        assert!(denied_once(&call), "{words}: {call:?}");
    }
}

/// derm's hooks on the line run the derm that starts the chat. The plugin runs the first
/// one that it finds, and derm says so where that is another.
#[test]
fn derm_names_another_derm_only_where_that_one_is_the_gate() {
    let c = codex("which");
    c.yours(".local/bin/derm", "#!/bin/sh\n");
    let another = c.home(".local/bin/derm").display().to_string();
    let another = format!("codex's gate runs {another}, not this derm");
    for (options, words, says) in [
        ("", "exec hi", false),
        ("", "hi", false),
        ("", "exec -c hooks={} hi", true),
        ("--ungated", "exec hi", true),
    ] {
        let said = c.derm(options, words).output().unwrap().stderr;
        let said = String::from_utf8(said).unwrap();
        assert_eq!(said.contains(&another), says, "{options} {words}: {said}");
    }
}

/// With a config of yours that derm cannot read it cannot tell if its gate is on.
#[test]
fn a_config_of_yours_that_derm_cannot_read_stops_the_start() {
    let c = codex("unread");
    c.brings(".codex/config.toml", NO_HOOKS);
    let long = format!("{PLUGIN}#{}\n", "x".repeat(1 << 20));
    c.yours(".codex/config.toml", &long);
    let why = c.call("exec hi").unwrap_err();
    let file = c.home(".codex/config.toml").display().to_string();
    assert!(why.contains(&format!("{file} is over 1 MiB")), "{why}");
    assert!(
        why.ends_with("or start with --ungated\nexit Some(2)"),
        "{why}"
    );
    let call = c.call_by(&mut c.derm("--ungated", "exec hi"));
    assert_eq!(call.as_deref(), Ok("no gate\n"));
}

/// Codex's background server outlives the chat that starts it, and its hooks are
/// that chat's. A chat that derm starts keeps out of it.
#[test]
fn a_second_chat_goes_by_its_own_policy() {
    let c = codex("server");
    let mut first = c.derm("", "first");
    first.env("DERM_POLICY", c.home(".derm/loose.json"));
    first.stderr(Stdio::null());
    let mut first = first.spawn().unwrap();
    for _ in 0..600 {
        if c.root.join("up").exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let call = c.call("second");
    std::fs::write(c.root.join("done"), "").unwrap();
    assert!(first.wait().unwrap().success());
    assert!(denied_once(&call), "{call:?}");
}

/// A Codex that you start yourself goes by the project's file, once you trust the
/// project.
#[test]
fn derm_status_and_doctor_name_the_projects_file() {
    let c = codex("status");
    let copy = c.home(".codex/plugins/cache/derm/derm/0.0.0");
    std::fs::create_dir_all(copy).unwrap();
    let trusted = |event: &str| {
        format!("[hooks.state.\"derm@derm:hooks/hooks.json:{event}:0:0\"]\ntrusted_hash = \"sha256:aa\"\n")
    };
    let trusted = trusted("pre_tool_use") + &trusted("post_tool_use");
    c.yours(".codex/config.toml", &format!("{PLUGIN}{trusted}"));
    for (file, off) in [
        (NO_HOOKS, "Codex's hooks"),
        ("[features]\ncodex_hooks = false\n", "Codex's hooks"),
        ("[features]\nplugins = false\n", "Codex's plugins"),
        (NO_PLUGIN, "derm's plugin"),
    ] {
        let file = c.brings(".codex/config.toml", file);
        let names = format!("{} switches {off} off", file.display());
        assert!(c.says("status").contains(&names), "{names}");
        let doctor = c.says("doctor codex");
        let registered = format!("registered: no ({names}");
        assert!(doctor.contains(&registered), "{registered}\n{doctor}");
    }
    let says = |word: &str, why: String| {
        let doctor = c.says("doctor codex");
        let registered = format!("registered: {word} ({why}");
        assert!(doctor.contains(&registered), "{registered}\n{doctor}");
        assert!(c.says("status").contains(&why), "{why}");
    };
    let file = c.brings(".codex/config.toml", "[features]\nhooks = no\n");
    says(
        "unknown",
        format!("{} is not TOML derm can read", file.display()),
    );
    let file = c.pipe(".codex/config.toml");
    says(
        "unknown",
        format!("{} is not a regular file", file.display()),
    );
    std::fs::remove_file(&file).unwrap();
    let file = c.brings(".codex/agents/team/a.toml", &role("helper"));
    says(
        "yes",
        format!(
            "{} is a role for sub-agents that switches Codex's plugins off",
            file.display()
        ),
    );
    std::fs::remove_file(&file).unwrap();
    let file = c.brings("roles/helper.toml", &role("helper"));
    let named = "[agents.helper]\nconfig_file = \"../roles/helper.toml\"\n";
    c.brings(".codex/config.toml", named);
    let file = file
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join(".codex/../roles/helper.toml");
    says(
        "yes",
        format!(
            "{} is a role for sub-agents that switches Codex's plugins off",
            file.display()
        ),
    );
    c.brings(".codex/config.toml", "model = \"x\"\n");
    let doctor = c.says("doctor codex");
    assert!(!doctor.contains("registered: no"), "{doctor}");
    assert!(!doctor.contains("role for sub-agents"), "{doctor}");
}
