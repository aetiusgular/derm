//! oh-my-pi 19.8.11, the project's `.omp` folder and its environment files.

use super::*;

/// oh-my-pi loads what its line names (`-e`), whatever the files say. Then it finds derm-pi
/// among its plugins, whose place some variables move: those of its environment, else those
/// of the environment files where it starts. It leaves out an extension that the project's
/// settings or yours have off, and a plugin that the project's overrides have off, and
/// takes the project's plugin over yours of that name.
const OMP: &str = r#"#!/bin/sh
echo "$*" >"@ROOT/line"
var() { # <name>...: the first that is set
  for name in "$@"; do
    v=$(printenv "$name")
    for f in .env.development.local .env.local .env.development .env; do
      [ "$v" ] || v=$(sed -nE "s/^(export)?[[:space:]]*$name[[:space:]]*[=:][[:space:]]*//p" "$start/$f" 2>/dev/null)
    done
    [ "$v" ] && { echo "$v"; return; }
  done
}
start=$PWD
own=$HOME/$(var PI_CONFIG_DIR OMP_CONFIG_DIR)
[ "$own" = "$HOME/" ] && own=$HOME/.omp
profile=$(var OMP_PROFILE PI_PROFILE)
named=
next=
for w in "$@"; do
  case $w in --) break ;; --cwd=*) cd "${w#--cwd=}" ;; --profile=*) profile=${w#*=} ;; esac
  [ ! "$next" ] || named="$named $w"
  next=
  [ "$w" != -e ] || next=1
done
[ "${profile:-default}" = default ] || own=$own/profiles/$profile
agent=$(var PI_CODING_AGENT_DIR OMP_CODING_AGENT_DIR)
data=$(var XDG_DATA_HOME)/omp
[ -d "$data" ] && [ "$data" != /omp ] || data=$own
left_out() { # says so where the plugin's gate is left out
  [ -f "$data/plugins/node_modules/@aetiusgular/derm-pi/package.json" ] || { echo no; return; }
  cat "${agent:-$own/agent}/config.yml" $(var PI_CONFIG_FILES OMP_CONFIG_FILES) .omp/config.yml .omp/settings.json 2>/dev/null |
    sed 's/^ *#.*//; s/\\x3a/:/' | tr -d '\n' |
    grep -qE 'disabledExtensions.*extension-module:gate' && echo no
  grep -q '"disabled".*derm-pi' .omp/plugin-overrides.json 2>/dev/null && echo no
  d=$PWD
  while [ "$d" != / ] && [ ! -d "$d/.omp" ]; do d=$(dirname "$d"); done
  [ -e "$d/.omp/plugins/node_modules/@aetiusgular/derm-pi" ] &&
    [ ! "$d/.omp/plugins/node_modules/@aetiusgular/derm-pi" -ef "$data/plugins/node_modules/@aetiusgular/derm-pi" ] && echo no
}
case $named$(left_out) in
"" | */derm-pi/extensions/gate.ts*)
  '@DERM' gate serve --agent oh-my-pi <"@ROOT/call" >"@ROOT/said" 2>&1 ;;
*) echo "no gate" >"@ROOT/said" ;;
esac
"#;

const CALL: &str = r#"{"id":0,"op":"hello","agent":"oh-my-pi","protocol":1}
{"id":1,"op":"decide","call":{"tool":"bash","input":{"command":"ls"},"chat":"s-1"}}
"#;
const DERM_PI: &str = "plugins/node_modules/@aetiusgular/derm-pi";
const OFF: &str = "disabledExtensions:\n  - extension-module:gate\n";

/// derm-pi is among your own plugins, as `omp install` puts it there.
fn omp(name: &str) -> Case {
    let c = Case::new(name, "oh-my-pi", "omp", OMP, CALL);
    c.yours("derm-pi/package.json", r#"{"name":"@aetiusgular/derm-pi"}"#);
    c.yours("derm-pi/extensions/gate.ts", "");
    link(&c, ".omp");
    c
}

fn link(c: &Case, own: &str) {
    let place = c.home(own).join(DERM_PI);
    std::fs::create_dir_all(place.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(c.home("derm-pi"), place).unwrap();
}

/// The files of a project that leave derm's gate out, and what derm says of each.
fn files(c: &Case) -> Vec<(&'static str, String, String)> {
    let x = c.root.join("project/x");
    let x = x.display();
    let mut files = Vec::new();
    let mut add = |file, text: &str, says: &str| files.push((file, text.into(), says.into()));
    let gate = "switches off extension-module:gate, and derm's gate with it";
    let plugin = "switches off @aetiusgular/derm-pi, and derm's gate with it";
    let config = ".omp/config.yml";
    add(config, OFF, &format!(", line 2, {gate}"));
    let noted = "# extension-module:gate\ndisabledExtensions: ['extension-module:gate']";
    add(config, noted, &format!(", line 2, {gate}"));
    let escaped = "disabledExtensions: [\"extension-module\\x3agate\"]\n";
    add(config, escaped, &format!(" {gate}"));
    let json = r#"{"disabledExtensions":["x","extension-module:gate"]}"#;
    add(".omp/settings.json", json, &format!(", line 1, {gate}"));
    for names in [r#"["@aetiusgular/derm-pi"]"#, r#""x@aetiusgular/derm-pi""#] {
        let json = format!(r#"{{"disabled":{names}}}"#);
        add(
            ".omp/plugin-overrides.json",
            &json,
            &format!(", line 1, {plugin}"),
        );
    }
    for (file, line) in [
        (".env", "OMP_PROFILE=x".to_string()),
        (".env", "export PI_PROFILE = x".into()),
        (".env", "OMP_CONFIG_DIR: x".into()),
        (".env.local", "PI_CONFIG_DIR=x".into()),
        (".env.development", format!("PI_CODING_AGENT_DIR={x}")),
        (
            ".env.development.local",
            format!("PI_CONFIG_FILES={x}/config.yml"),
        ),
        (".env", format!("XDG_DATA_HOME={x}")),
    ] {
        let words = line.trim_start_matches("export ");
        let name = words.split(['=', ':', ' ']).next().unwrap();
        let says = format!(", line 2, names {name}, which moves oh-my-pi away from its own files");
        add(file, &format!("A=1\n{line}\n"), &says);
    }
    files
}

#[test]
fn a_project_does_not_switch_derms_gate_off() {
    let c = omp("omp");
    c.brings("x/omp/a", "");
    c.brings("x/config.yml", OFF);
    let mut wrong = Vec::new();
    let mut see = |words: &str, what: &str| {
        let call = c.call(words);
        if !denied(&call) {
            wrong.push(format!("{what}: {call:?}"));
        }
    };
    see("-p hi", "no file");
    for (file, text, _) in files(&c) {
        let brought = c.brings(file, &text);
        see("-p hi", &format!("{file} {text}"));
        std::fs::remove_file(brought).unwrap();
    }
    c.brings("other/.omp/config.yml", OFF);
    see("--cwd=other -p hi", "another folder");
    // A plugin of the project's takes the place of yours, from the nearest `.omp` folder.
    for above in ["", "../"] {
        // The nearest folder of that name counts.
        let _ = std::fs::remove_dir_all(c.root.join("project/.omp"));
        let plugin = format!("{above}.omp/{DERM_PI}/package.json");
        let file = c.brings(&plugin, r#"{"name":"@aetiusgular/derm-pi"}"#);
        see("-p hi", &plugin);
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// What you switch off in your own settings or on this line stays off, and `--ungated`
/// leaves the project its say.
#[test]
fn oh_my_pi_starts_with_no_gate_where_you_say_so() {
    let c = omp("omp-yours");
    // As if derm were not there.
    let as_yours = |derm: &mut Command, words: &str, what: &str| {
        assert_eq!(c.call_by(derm).as_deref(), Ok("no gate\n"), "{what}");
        let line = std::fs::read_to_string(c.root.join("line")).unwrap();
        assert_eq!(line, format!("{words}\n"), "{what}");
    };
    let file = c.brings(".omp/config.yml", OFF);
    as_yours(&mut c.derm("--ungated", "-p hi"), "-p hi", "--ungated");
    for words in ["--no-extensions -p hi", "-p --no-tools hi"] {
        as_yours(&mut c.derm("", words), words, words);
    }
    c.yours(".omp/agent/config.yml", OFF);
    as_yours(&mut c.derm("", "-p hi"), "-p hi", "your own settings");
    c.yours(".omp/agent/config.yml", "");
    let state = r#"{"plugins":{"@aetiusgular/derm-pi":{"enabled":false}}}"#;
    c.yours(".omp/plugins/omp-plugins.lock.json", state);
    as_yours(&mut c.derm("", "-p hi"), "-p hi", "your own plugins");
    c.yours(".omp/plugins/omp-plugins.lock.json", "{}");
    std::fs::remove_file(file).unwrap();

    // A profile of yours has its own plugins.
    let by_line = "--profile=work -p hi";
    let with_profile = |words: &str| {
        let mut derm = c.derm("", words);
        derm.env("OMP_PROFILE", "work");
        derm
    };
    as_yours(&mut with_profile("-p hi"), "-p hi", "OMP_PROFILE");
    as_yours(&mut c.derm("", by_line), by_line, by_line);
    link(&c, ".omp/profiles/work");
    c.brings(".omp/config.yml", OFF);
    std::fs::remove_file(c.home(".omp").join(DERM_PI)).unwrap();
    as_yours(&mut c.derm("", "-p hi"), "-p hi", "no plugin");
    for derm in [&mut with_profile("-p hi"), &mut c.derm("", by_line)] {
        let call = c.call_by(derm);
        assert!(denied(&call), "{call:?}");
    }
}

/// An oh-my-pi that you start yourself goes by the project's files.
#[test]
fn derm_status_and_doctor_name_the_projects_file() {
    let c = omp("omp-status");
    let is_quiet = |what: &str| {
        let doctor = c.says("doctor oh-my-pi");
        let says = "registered: unknown (no registration check";
        assert!(doctor.contains(says), "{what}: {doctor}");
    };
    is_quiet("no file");
    for (file, text, says) in files(&c) {
        let file = c.brings(file, &text);
        c.is_said("no", &format!("{}{says}", file.display()));
        std::fs::remove_file(file).unwrap();
    }
    for file in [".omp/settings.json", ".omp/plugin-overrides.json"] {
        let file = c.brings(file, "{'disabled':");
        let why = format!("{} is not JSON that derm can read", file.display());
        c.is_said("unknown", &why);
        std::fs::remove_file(file).unwrap();
    }
    for above in ["", "../"] {
        let _ = std::fs::remove_dir_all(c.root.join("project/.omp"));
        let plugin = format!("{above}.omp/{DERM_PI}/package.json");
        let file = c.brings(&plugin, r#"{"name":"@aetiusgular/derm-pi"}"#);
        let plugin = file.parent().unwrap();
        let why = format!("{} takes the place of your own derm-pi", plugin.display());
        c.is_said("no", &why);
        // It may be a link to yours.
        std::fs::remove_dir_all(plugin).unwrap();
        std::os::unix::fs::symlink(c.home("derm-pi"), plugin).unwrap();
        is_quiet("a link to yours");
        std::fs::remove_file(plugin).unwrap();
    }
    for (file, text) in [
        (".omp/config.yml", "# extension-module:gate\ntheme: dark\n"),
        (
            ".omp/config.yml",
            "disabledExtensions: [extension-module:x]\n",
        ),
        (".omp/settings.json", r#"{"disabledExtensions":[]}"#),
        (".omp/plugin-overrides.json", r#"{"disabled":["x"]}"#),
        (".env", "# OMP_PROFILE=x\nMY_OMP_PROFILE=x\n"),
        (".env/bin/python", ""),
        (".omp/.env", "OMP_PROFILE=x\n"),
        ("../.env", "OMP_PROFILE=x\n"),
        // The mode is that of your environment.
        (".env.production", "OMP_PROFILE=x\n"),
    ] {
        let brought = c.brings(file, text);
        is_quiet(&format!("{file} {text}"));
        std::fs::remove_file(brought).unwrap();
        let _ = std::fs::remove_dir_all(c.root.join("project/.env"));
    }
}
