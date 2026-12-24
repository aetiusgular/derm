//! Droid: `derm run` names settings of the chat's own on its line, which hold its hooks on.
//!
//! Droid reads the `.factory` folder of the folder that it starts in, and of each one
//! above it up to the root of the repository, over your own: the nearest that says
//! `hooksDisabled` counts, at the start or while the chat runs. `droid exec` does not ask
//! if you trust the folder. The settings that its line names (`--settings`) count over
//! all of them. It takes one file there, so derm puts what you name yourself into the
//! chat's own. Run with Droid 1.40.0.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use super::codex::layer_dirs;
use super::{is_home, name_settings, runs_the_gate, typed, Settings, Taken, SETTINGS};
use crate::run::plan::Plan;
use crate::watch::register::Registered;
use crate::watch::status::Env;

const OFF: &str = "hooksDisabled";

/// Droid's commands that start no chat.
const COMMANDS: [&str; 9] = [
    "analytics",
    "computer",
    "doctor",
    "find",
    "help",
    "mcp",
    "plugin",
    "search",
    "update",
];

/// What your words name as settings, where your own have derm's gate on and nothing that
/// you say switches it off.
fn yours(words: &[String], env: &Env) -> Result<Option<Map<String, Value>>, Taken> {
    let is_other = |word: &String| COMMANDS.contains(&word.as_str());
    if words.first().is_some_and(is_other) || !is_yours_on(env)? {
        return Ok(None);
    }
    // The last one counts.
    let Some(file) = typed(words, SETTINGS).last() else {
        return Ok(Some(Map::new()));
    };
    let cwd = env.cwd.clone().unwrap_or_default();
    // Droid does not start with one that is not there.
    let Some(settings) = Settings::read(cwd.join(file))? else {
        return Ok(None);
    };
    let settings = settings.json.as_object().cloned().unwrap_or_default();
    let off = settings.get("hooks").and_then(|hooks| hooks.get(OFF));
    Ok((off != Some(&Value::Bool(true))).then_some(settings))
}

/// Why derm cannot tell if your own settings have its gate on.
pub(super) fn unread(words: &[String], env: &Env) -> Option<Taken> {
    yours(words, env).err()
}

/// What holds derm's gate on in a chat, where your own settings and `words` have it on:
/// settings, which are to be in `file`, and in `plan` the word that names them.
pub(super) fn hold(
    plan: &mut Plan,
    words: &[String],
    env: &Env,
    file: &Path,
) -> Result<Option<Value>, Taken> {
    let Some(mut settings) = yours(words, env)? else {
        return Ok(None);
    };
    let hooks = settings.get("hooks").and_then(Value::as_object);
    let mut hooks = hooks.cloned().unwrap_or_default();
    hooks.insert(OFF.into(), false.into());
    settings.insert("hooks".into(), hooks.into());
    name_settings(plan, file);
    Ok(Some(settings.into()))
}

/// What the project in `env`'s folder does to derm's gate in a Droid that you start there
/// yourself.
pub(super) fn here(env: &Env) -> Option<Registered> {
    let cwd = env.cwd.as_deref()?;
    if !is_yours_on(env).ok()? {
        return None;
    }
    let and = "in a Droid that you start here yourself, and derm run droid holds it on";
    let dirs = layer_dirs(cwd);
    // The settings of your home are your own.
    let mut dirs = dirs.iter().filter(|dir| !is_home(dir, env));
    match dirs.find_map(|dir| say(&dir.join(".factory")).transpose())? {
        Ok((_, _, false)) => None,
        Ok((settings, at, true)) => Some(Registered::No(format!(
            "{} sets {OFF}, and derm's gate does not run {and}",
            settings.at(at)
        ))),
        Err(unread) => Some(Registered::Unknown(format!("{} {and}", unread.why))),
    }
}

type Said = (Settings, &'static [&'static str], bool);

/// What the files in `dir`, a `.factory` folder, say of the hooks, and which of them
/// says it: the first of these that says anything.
fn say(dir: &Path) -> Result<Option<Said>, Taken> {
    let hooks = dir.join("hooks.json");
    let hooks = if hooks.exists() {
        hooks
    } else {
        dir.join("hooks/hooks.json")
    };
    let in_settings: &[&str] = &["hooks", OFF];
    for (file, at) in [
        (dir.join("settings.local.json"), in_settings),
        (hooks, &[OFF]),
        (dir.join("settings.json"), in_settings),
    ] {
        let Some(settings) = Settings::read(file)? else {
            continue;
        };
        let value = at.iter().try_fold(&settings.json, |v, name| v.get(name));
        if let Some(off) = value.and_then(|v| v.as_bool()) {
            return Ok(Some((settings, at, off)));
        }
    }
    Ok(None)
}

/// Whether derm's gate is among your own hooks, and nothing of yours switches it off.
fn is_yours_on(env: &Env) -> Result<bool, Taken> {
    let home = env.var("FACTORY_HOME_OVERRIDE").map(PathBuf::from);
    let Some(home) = home.or(env.home.clone()) else {
        return Ok(false);
    };
    let dir = home.join(".factory");
    let own = Settings::read(dir.join("settings.json"))?;
    let has_it = own.is_some_and(|own| runs_the_gate(&own.json, "droid"));
    Ok(has_it && !matches!(say(&dir)?, Some((_, _, true))))
}
