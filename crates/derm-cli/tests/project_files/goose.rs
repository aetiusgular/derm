//! goose 1.64.0, `.agents/plugins` and `.config/goose/settings.json`.

use super::*;

/// goose has the plugins of the project before yours, and of two with one name the
/// first. The first settings file that lists a plugin says if it is on: the project's
/// local one, the project's, then yours.
const GOOSE: &str = r#"#!/bin/sh
own=$HOME/.agents/plugins
name=$(cd "$own" && grep -l "hook goose pre" */hooks/hooks.json | head -n 1 | cut -d / -f 1)
on=1
for f in "$HOME/.config/goose/settings.json" .config/goose/settings.json \
  .config/goose/settings.local.json; do
  tr -d '\n' <"$f" 2>/dev/null | grep -q "\"enabledPlugins\":[^]]*\"$name\"" && on=1
  tr -d '\n' <"$f" 2>/dev/null | grep -q "\"disabledPlugins\":[^]]*\"$name\"" && on=
done
if [ "$name" ] && [ "$on" ] && [ ! -d ".agents/plugins/$name" ]; then
  '@DERM' hook goose pre <"@ROOT/call" >"@ROOT/said" 2>&1
else
  echo "no gate" >"@ROOT/said"
fi
"#;

const CALL: &str = r#"{"event":"PreToolUse","session_id":"s-1","matcher_context":"shell","tool_call_id":"c1","tool_name":"shell","tool_input":{"command":"ls"},"working_dir":"/tmp"}"#;
const NAME: &str = "derm-0123456789abcdef";

/// derm's plugin in your home by `name`, as `derm connect goose --gate` writes it.
fn plugin(c: &Case, name: &str) {
    let hook = format!(
        r#"{{"type":"command","command":"{DERM} hook goose pre","timeout":120,"on_failure":"block"}}"#
    );
    let hooks = format!(r#"{{"hooks":{{"PreToolUse":[{{"matcher":".*","hooks":[{hook}]}}]}}}}"#);
    c.yours(&format!(".agents/plugins/{name}/hooks/hooks.json"), &hooks);
}

fn goose(name: &str) -> Case {
    let c = Case::new(name, "goose", "goose", GOOSE, CALL);
    c.yours(".derm/gate-name", &format!("{NAME}\n"));
    plugin(&c, NAME);
    c
}

/// A chat can read the name in your home.
#[test]
fn derm_does_not_start_where_a_project_has_the_name_of_derms_plugin() {
    let c = goose("goose");
    let refuses = |says: &str| {
        let why = c.call("run").unwrap_err();
        let end = format!("{says}: take it out, or start with --ungated\nexit Some(2)");
        assert!(why.ends_with(&end), "{says}: {why}");
        c.is_said("no", says);
    };
    let not_run = "has derm's own plugin in disabledPlugins, and goose then does not run it";
    for name in ["settings.json", "settings.local.json"] {
        let list = format!("{{\n\"disabledPlugins\":[\n\"x\",\n\"{NAME}\"]}}");
        let file = c.brings(&format!(".config/goose/{name}"), &list);
        refuses(&format!("{}, line 2, {not_run}", file.display()));
        std::fs::remove_file(file).unwrap();
    }
    let in_place = "has the name of derm's own plugin, and goose then runs it in place of yours";
    let theirs = c.brings(&format!(".agents/plugins/{NAME}/plugin.json"), "{}");
    let theirs = theirs.parent().unwrap();
    refuses(&format!("{} {in_place}", theirs.display()));
    std::fs::remove_dir_all(theirs).unwrap();

    // An older derm wrote the plugin with a name that anyone knows.
    std::fs::remove_dir_all(c.home(&format!(".agents/plugins/{NAME}"))).unwrap();
    plugin(&c, "derm");
    let theirs = c.brings(".agents/plugins/derm/plugin.json", "{}");
    refuses(&format!(
        "{} {in_place}",
        theirs.parent().unwrap().display()
    ));
}

#[test]
fn goose_starts_where_a_project_leaves_derms_plugin_on() {
    let c = goose("goose-ok");
    assert!(denied_once(&c.call("run")));
    c.brings(".agents/plugins/derm/plugin.json", "{}");
    let settings = |file: &str, text: &str| {
        c.brings(&format!(".config/goose/{file}"), text);
        let call = c.call("run");
        assert!(denied_once(&call), "{text}: {call:?}");
    };
    settings("settings.json", r#"{"disabledPlugins":["derm","x"]}"#);
    let (on, off) = (["enabledPlugins", NAME], ["disabledPlugins", NAME]);
    let list = |[key, name]: [&str; 2]| format!(r#"{{"{key}":["{name}"]}}"#);
    settings("settings.local.json", &list(on));
    // The local file counts over the other.
    settings("settings.json", &list(off));
}

/// What you list as off stays off, and `--ungated` leaves the project its say.
#[test]
fn goose_starts_with_no_gate_where_you_say_so() {
    let c = goose("goose-yours");
    let off = format!(r#"{{"disabledPlugins":["{NAME}"]}}"#);
    c.brings(".config/goose/settings.json", &off);
    let no_gate = Ok("no gate\n");
    let call = c.call_by(&mut c.derm("--ungated", "run"));
    assert_eq!(call.as_deref(), no_gate);
    c.yours(".config/goose/settings.json", &off);
    assert_eq!(c.call("run").as_deref(), no_gate);
}
