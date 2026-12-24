//! goose: derm does not start it where the project has a plugin by the name of derm's, or
//! lists derm's as off.
//!
//! goose asks about no folder. It takes the project's plugins and settings before yours,
//! and of two plugins with one name the first. The name of derm's plugin is one that
//! derm drew for you, and an older derm wrote `derm`. Run with goose 1.64.0.

use std::path::Path;

use serde_json::Value;

use super::{is_home, runs_the_gate, Settings, Sure, Taken};
use crate::connect::gate::read_gate_name;
use crate::watch::status::Env;

pub(super) fn taken(env: &Env) -> Option<Taken> {
    let (home, cwd) = (env.home.as_deref()?, env.cwd.as_deref()?);
    // The settings of your home are your own.
    if is_home(cwd, env) {
        return None;
    }
    let drawn = read_gate_name(home).ok().flatten();
    let mut names = drawn.iter().map(String::as_str).chain(["derm"]);
    let name = names.find(|name| is_yours_on(home, name))?;
    let plugin = cwd.join(".agents/plugins").join(name);
    if plugin.is_dir() {
        return Some(Taken {
            why: format!(
                "{} has the name of derm's own plugin, and goose then runs it in place of yours",
                plugin.display()
            ),
            fix: "take it out",
            sure: Sure::Is,
        });
    }
    let folder = cwd.join(".config/goose");
    for file in ["settings.local.json", "settings.json"] {
        let settings = match Settings::read(folder.join(file)) {
            Ok(Some(settings)) => settings,
            Ok(None) => continue,
            Err(unread) => return Some(unread),
        };
        if lists(&settings, "disabledPlugins", name) {
            return Some(Taken {
                why: format!(
                    "{} has derm's own plugin in disabledPlugins, and goose then does not run it",
                    settings.at(&["disabledPlugins"])
                ),
                fix: "take it out",
                sure: Sure::Is,
            });
        }
        if lists(&settings, "enabledPlugins", name) {
            break;
        }
    }
    None
}

fn lists(settings: &Settings, key: &str, name: &str) -> bool {
    let names = settings.json.get(key).and_then(Value::as_array);
    names.is_some_and(|names| names.iter().any(|n| n == name))
}

/// Whether the plugin `name` in your home has derm's gate, and your own settings leave
/// it on.
fn is_yours_on(home: &Path, name: &str) -> bool {
    let read = |file: &str| Settings::read(home.join(file)).ok().flatten();
    let hooks = read(&format!(".agents/plugins/{name}/hooks/hooks.json"));
    let own = read(".config/goose/settings.json");
    let is_off = own.is_some_and(|own| lists(&own, "disabledPlugins", name));
    hooks.is_some_and(|hooks| runs_the_gate(&hooks.json, "goose")) && !is_off
}
