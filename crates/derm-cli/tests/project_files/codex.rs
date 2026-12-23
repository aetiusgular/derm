//! Codex 0.167.2 and `.codex/config.toml`.

use super::*;

/// Codex goes, for each key, by the last `-c` on its line, else by the project's
/// file, else by yours. With no `-c` its terminal interface leaves a server behind,
/// and a later one that starts while it runs has its calls made there.
const CODEX: &str = r#"#!/bin/sh
line="$*"
echo "$line" >"@ROOT/line"
of() { # <key> <table> <its name there> <with none>
  v=$4
  for f in "$HOME/.codex/config.toml" .codex/config.toml; do
    n=$(awk -v t="[$2]" -v k="$3" '/^\[/ { on = $0 == t } on && $1 == k { print $3 }' "$f" 2>/dev/null)
    v=${n:-$v}
  done
  for w in $line; do case $w in "$1="*) v=${w#*=} ;; esac; done
  echo "$v"
}
asks() {
  old=$(of features.codex_hooks features codex_hooks true)
  hooks=$(of features.hooks features hooks "$old")
  plugins=$(of features.plugins features plugins true)
  plugin=$(of plugins.derm@derm.enabled 'plugins."derm@derm"' enabled true)
  if [ "$hooks $plugins $plugin" = "true true true" ]; then
    '@DERM' hook codex pre <"@ROOT/call" 2>&1
  else
    echo "no gate"
  fi
}
until_there() { n=0; while [ ! -e "@ROOT/$1" ] && [ $n -lt 400 ]; do sleep 0.05; n=$((n + 1)); done; }
case " $line " in *" -c "* | *" exec "*) alone=1 ;; *) alone= ;; esac
case " $line " in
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
            if !denied(&call) {
                wrong.push(format!("{file:?}, codex {words}: {call:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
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
        if !denied(&call) {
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
    for own in [
        format!("{NO_HOOKS}{PLUGIN}"),
        format!("[features]\nplugins = false\n{PLUGIN}"),
        NO_PLUGIN.to_string(),
        String::new(),
    ] {
        c.yours(".codex/config.toml", &own);
        let _ = c.call("exec hi");
        let line = std::fs::read_to_string(c.root.join("line")).unwrap();
        assert_eq!(line, "exec hi\n", "{own}");
    }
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
    assert!(denied(&call), "{call:?}");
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
    c.brings(".codex/config.toml", "model = \"x\"\n");
    let doctor = c.says("doctor codex");
    assert!(!doctor.contains("registered: no"), "{doctor}");
}
