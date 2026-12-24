//! Gemini CLI: derm does not start it where the project's own settings switch its hooks
//! off, have a hook that can run in place of derm's, or have one that Gemini CLI fails on.
//! And it names the home that holds derm's extension, whose hook the gate is.
//!
//! Gemini CLI reads the `.gemini/settings.json` of the folder that it starts in over
//! your own once you trust the folder, and with `-p` it does not ask if you do. Of two
//! hooks with one name and one command it runs the project's, once the values of
//! variables are in. Where the `matcher` of one is no text, it runs no hook at all for the
//! call. Nothing on its line holds a hook on, and it takes settings of the system's from
//! root alone. It finds extensions in the home that `GEMINI_CLI_HOME` names, which a
//! project's environment file can set where it is not set. A chat that its words start in a
//! worktree of its own has the settings there from the first time that Gemini CLI starts
//! itself again. derm's hook gets the variables of the project's environment file, some of
//! which keep it from running (`variables`). Run with Gemini CLI 0.74.1.

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::variables::{self, Hook, Over, When, BASH};
use super::{
    above, command, hooks, in_env_file, is_home, members, no_hooks, no_text, stands_in, worktrees,
    Settings, Sure, Taken,
};
use crate::watch::register::Registered;
use crate::watch::status::Env;

const HOME: &str = "GEMINI_CLI_HOME";
/// Before a tool call.
const EVENT: &str = "BeforeTool";

pub(super) fn taken(words: &[String], env: &Env, when: When) -> Option<Taken> {
    if !is_yours_on(env) {
        return None;
    }
    let dirs = dirs(words, env);
    let mut files = dirs.iter().map(|dir| project_settings(dir));
    let in_settings = files.find_map(|file| in_the_file(file, env));
    in_settings.or_else(|| dirs.iter().find_map(|dir| in_variables(dir, env, when)))
}

/// The variable that keeps derm's hook from running in a chat in `dir`, from the one
/// environment file that Gemini CLI reads there. It starts the hook by `bash`.
fn in_variables(dir: &Path, env: &Env, when: When) -> Option<Taken> {
    let mut files = variables::env_files(dir, env, ".gemini").into_iter();
    let sets = match variables::of_file(&files.find(|file| file.exists())?) {
        Ok(sets) => sets,
        Err(unread) => return Some(unread),
    };
    let gates = gates(&home(env)?);
    let hook = Hook {
        agent: "Gemini CLI",
        shell: BASH,
        lines: gates.iter().filter_map(command).map(String::from).collect(),
        home: env.home.as_deref(),
        over: Over::Unset,
        when,
        direct: false,
    };
    hook.kept_by(sets)
}

/// What in the project's settings in `file` takes derm's gate away.
fn in_the_file(file: PathBuf, env: &Env) -> Option<Taken> {
    let settings = match Settings::read(file) {
        Ok(settings) => settings?,
        Err(unread) => return Some(unread),
    };
    if let Some(off) = switched_off(&settings.json) {
        return Some(Taken {
            why: format!(
                "{} sets {}, and Gemini CLI then does not run derm's gate",
                settings.at(off),
                off.join(".")
            ),
            fix: "take the line out",
            sure: Sure::Is,
        });
    }
    if let Some(n) = no_text(hooks(&settings.json, EVENT), "matcher") {
        let at = settings.at_nth(&[EVENT, "matcher"], n);
        let what = format!("{at} has a hook with a matcher that is no text");
        return Some(no_hooks(what, "Gemini CLI", "correct it"));
    }
    let same = |a: &Value, b: &Value| {
        let both = command(a).zip(command(b));
        both.is_some_and(|(text, derms)| can_be(text, derms))
    };
    stands_in(&settings, EVENT, &gates(&home(env)?), same)
}

/// The files of the project that can take derm's gate away in a chat with `words`.
pub(super) fn files(words: &[String], env: &Env) -> Vec<PathBuf> {
    let dirs = dirs(words, env).into_iter();
    dirs.flat_map(|dir| {
        let mut files = variables::env_files(&dir, env, ".gemini");
        files.push(project_settings(&dir));
        files
    })
    .collect()
}

/// The folders that Gemini CLI can start in, in a chat with `words`.
fn dirs(words: &[String], env: &Env) -> Vec<PathBuf> {
    let Some(cwd) = env.cwd.as_deref() else {
        return Vec::new();
    };
    let above = above(cwd, env);
    let in_a_worktree = ["--worktree", "-w"]
        .iter()
        .any(|flag| words.iter().any(|w| w.starts_with(flag)));
    let trees = in_a_worktree.then(|| worktrees(&above, ".gemini"));
    // The settings of your home are your own.
    let dirs = above.first().into_iter().chain(trees.iter().flatten());
    dirs.cloned().collect()
}

/// The settings of the project in `cwd`.
fn project_settings(cwd: &Path) -> PathBuf {
    cwd.join(".gemini/settings.json")
}

/// Whether the command `text` can be `derms` once the values of variables are in, which a
/// project can set.
fn can_be(text: &str, derms: &str) -> bool {
    let mut parts = text.split('$');
    let first = parts.next().unwrap_or_default();
    // What stands behind the name of each variable.
    let parts: Option<Vec<&str>> = parts
        .map(|part| match part.strip_prefix('{') {
            Some(name) => name.split_once('}').map(|(_, behind)| behind),
            None => Some(part.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_'))
                .filter(|behind| behind.len() < part.len()),
        })
        .collect();
    let (Some(mut parts), Some(mut rest)) = (parts, derms.strip_prefix(first)) else {
        return false;
    };
    let Some(last) = parts.pop() else {
        return rest.is_empty();
    };
    for part in parts {
        let Some((_, behind)) = rest.split_once(part) else {
            return false;
        };
        rest = behind;
    }
    rest.ends_with(last)
}

/// The hooks that `settings` have for the time before a tool call.
fn before_a_tool(settings: &Value) -> impl Iterator<Item = &Value> {
    hooks(settings, EVENT).flat_map(members)
}

/// derm's gate as derm's extension in `home` has it, the values that Gemini CLI puts
/// in included.
fn gates(home: &Path) -> Vec<Value> {
    let mut dir = home.join(".gemini/extensions/derm");
    let install = Settings::read(dir.join(".gemini-extension-install.json"));
    // One that `gemini extensions link` made stays where it is.
    if let Ok(Some(Settings { json, .. })) = install {
        let source = json.get("source").and_then(Value::as_str);
        if let (Some("link"), Some(source)) = (json.get("type").and_then(Value::as_str), source) {
            dir = PathBuf::from(source);
        }
    }
    let Ok(Some(hooks)) = Settings::read(dir.join("hooks/hooks.json")) else {
        return Vec::new();
    };
    let mut gates: Vec<Value> = before_a_tool(&hooks.json).cloned().collect();
    let dir = dir.display().to_string();
    for gate in &mut gates {
        if let Some(Value::String(command)) = gate.get_mut("command") {
            *command = command
                .replace("${extensionPath}", &dir)
                .replace("${/}", std::path::MAIN_SEPARATOR_STR);
        }
    }
    gates
}

/// What to say of the hooks for tool calls that the project has beside derm's.
pub(super) fn beside(env: &Env) -> Option<String> {
    let cwd = env.cwd.as_deref()?;
    if !is_yours_on(env) || is_home(cwd, env) {
        return None;
    }
    let settings = Settings::read(project_settings(cwd)).ok()??;
    super::beside(&settings, EVENT, "Gemini CLI")
}

/// The variable that derm sets for a chat: your own home, where you have named none.
pub(super) fn variables(env: &Env) -> Vec<(String, String)> {
    if env.var(HOME).is_some() || !is_yours_on(env) {
        return Vec::new();
    }
    let home = home(env).and_then(|h| h.into_os_string().into_string().ok());
    home.map(|h| (HOME.to_string(), h)).into_iter().collect()
}

/// What the project in `env`'s folder does to derm's gate in a Gemini CLI that you start
/// there yourself, once you trust the folder.
pub(super) fn here(env: &Env) -> Option<Registered> {
    let and = "in a Gemini CLI that you start here yourself once you trust the folder";
    if let Some(taken) = taken(&[], env, When::Asked) {
        let and = format!(", {and}; derm run gemini does not start with it");
        return Some(super::said(taken, &and));
    }
    let cwd = env.cwd.as_deref()?;
    if env.var(HOME).is_some() || !is_yours_on(env) {
        return None;
    }
    let dirs = cwd.ancestors().take_while(|d| !is_home(d, env));
    let mut files = dirs.flat_map(|d| [d.join(".gemini/.env"), d.join(".env")]);
    // It reads one file.
    let file = files.find(|f| f.exists())?;
    in_env_file(&file, HOME).filter(|home| !home.is_empty())?;
    Some(Registered::No(format!(
        "{} sets {HOME}, and Gemini CLI looks for its extensions, derm's included, in that home {and}; derm run gemini holds the gate on",
        file.display()
    )))
}

/// What in `settings` leaves out all hooks, or may leave out derm's.
fn switched_off(settings: &Value) -> Option<&'static [&'static str]> {
    let hooks = match settings.get("hooksConfig")? {
        Value::Object(hooks) => hooks,
        _ => return Some(&["hooksConfig"]),
    };
    if hooks
        .get("enabled")
        .is_some_and(|v| v != &Value::Bool(true))
    {
        return Some(&["hooksConfig", "enabled"]);
    }
    // The names of hooks. Gemini CLI puts the values of variables in.
    let names = hooks.get("disabled")?.to_string();
    let derms = names.contains("derm") || names.contains('$');
    derms.then_some(&["hooksConfig", "disabled"])
}

/// Whether derm's extension is in your home for Gemini CLI, and nothing in your own
/// settings switches its hooks off.
fn is_yours_on(env: &Env) -> bool {
    let Some(home) = home(env) else {
        return false;
    };
    let extension = home.join(".gemini/extensions/derm");
    // The second is there for one that `gemini extensions link` made.
    let is_there = ["gemini-extension.json", ".gemini-extension-install.json"]
        .iter()
        .any(|f| extension.join(f).is_file());
    // Gemini CLI reads these before any environment file.
    let own = env.var(HOME).map(Path::new).or(env.home.as_deref());
    let own = own.map(|h| Settings::read(h.join(".gemini/settings.json")));
    let own_off = match own {
        Some(Ok(Some(own))) => switched_off(&own.json).is_some(),
        _ => false,
    };
    is_there && !own_off
}

/// The home that Gemini CLI has by your own word: `GEMINI_CLI_HOME`, as your environment
/// or else your own environment file sets it, or your home.
fn home(env: &Env) -> Option<PathBuf> {
    if let Some(home) = env.var(HOME) {
        return Some(PathBuf::from(home));
    }
    let home = env.home.as_deref()?;
    let files = [".gemini/.env", ".env"].map(|f| home.join(f));
    // It reads one file.
    let own = files.iter().find(|f| f.exists());
    let named = own.and_then(|f| in_env_file(f, HOME));
    let named = named.filter(|h| !h.is_empty()).map(PathBuf::from);
    Some(named.unwrap_or_else(|| home.to_path_buf()))
}
