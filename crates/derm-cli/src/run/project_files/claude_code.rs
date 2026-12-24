//! Claude Code with derm's gate in your own settings, as derm writes it on Windows: what
//! `derm status` and `derm doctor` say of a project that has a hook which can run in place
//! of derm's. The hook of `derm run` names its chat, and those of derm's plugin are apart
//! from the project's.
//!
//! Of two hooks with one command Claude Code runs the last: the project's, and after that
//! one in the front matter of the project's agent that is at work. Run with Claude Code
//! 2.1.356.
//!
//! The hook gets the variables that the project's settings set. derm's plugin starts it by
//! `/bin/sh`, which some of them keep from running (`variables`). In a chat of `derm run`
//! Claude Code starts derm itself, so there derm looks for them only where they can reach
//! into this derm (`loader`).

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::variables::{self, Hook, Over, When};
use super::{
    above, command, hooks, in_place, is_home, loader, members, notes, read, same_command,
    stands_in, unescaped, Settings, Taken,
};
use crate::watch::register::settings_gate;
use crate::watch::status::Env;

/// The project's settings, unless they are your own.
pub(super) fn files(env: &Env) -> Vec<PathBuf> {
    let cwd = env.cwd.iter().filter(|cwd| !is_home(cwd, env));
    let dirs = cwd.map(|cwd| cwd.join(".claude"));
    dirs.flat_map(|dir| ["settings.json", "settings.local.json"].map(|name| dir.join(name)))
        .collect()
}

/// The variable of the project's that keeps derm's hook from running, where Claude Code
/// starts derm by itself (`direct`) or by a shell.
pub(super) fn in_variables(env: &Env, direct: bool) -> Option<Taken> {
    let derm = crate::run::gate_exe();
    if direct && derm.is_some_and(|derm| !loader::is_open(Path::new(&derm))) {
        return None;
    }
    let hook = Hook {
        agent: "Claude Code",
        shell: "/bin/sh",
        lines: Vec::new(),
        home: None,
        over: Over::All,
        when: When::Asked,
        direct,
    };
    let mut files = files(env).into_iter();
    files.find_map(|file| {
        let settings = Settings::read(file).ok()??;
        hook.kept_by(variables::of_settings(&settings))
    })
}

pub(super) fn taken(env: &Env) -> Option<Taken> {
    let cwd = env.cwd.as_deref()?;
    let dir = match env.var("CLAUDE_CONFIG_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => env.home.as_deref()?.join(".claude"),
    };
    let own = Settings::read(dir.join("settings.json")).ok()??;
    let gate = Value::from(settings_gate(&own.json)?);
    // The settings of your home are your own.
    if is_home(cwd, env) {
        return None;
    }
    let args = json!(["hook", "claude-code", "pre"]);
    let is_derms = |h: &&Value| h.get("command") == Some(&gate) && h.get("args") == Some(&args);
    let yours = hooks(&own.json, "PreToolUse").flat_map(members);
    let yours: Vec<Value> = yours.filter(is_derms).cloned().collect();
    let mut files = ["settings.json", "settings.local.json"].iter();
    let in_settings = files.find_map(
        |name| match Settings::read(cwd.join(".claude").join(name)) {
            Ok(settings) => {
                let same =
                    |a: &Value, b: &Value| same_command(a, b) && a.get("args") == b.get("args");
                stands_in(&settings?, "PreToolUse", &yours, same)
            }
            Err(unread) => Some(unread),
        },
    );
    in_settings.or_else(|| in_front_matter(env, &yours))
}

/// A hook in the front matter of one of the project's agents or commands that can run in
/// place of one of `yours`.
fn in_front_matter(env: &Env, yours: &[Value]) -> Option<Taken> {
    // derm reads no YAML, which can write a text over several lines, in quotes and with
    // `\`. The letters stand there in their order.
    let letters = |text: &str| -> String {
        let is_one = |c: &char| c.is_alphanumeric() || "/._".contains(*c);
        text.chars().filter(is_one).collect()
    };
    let words = |hook: &Value| {
        let args = hook.get("args").map(|a| letters(&a.to_string()));
        Some([letters(command(hook)?), args.unwrap_or_default()])
    };
    let yours: Vec<[String; 2]> = yours.iter().filter_map(words).collect();
    let places = above(env.cwd.as_deref()?, env);
    let dirs = places.iter().flat_map(|dir| {
        let own = dir.join(".claude");
        ["agents", "commands"].map(|kind| own.join(kind))
    });
    notes(dirs.collect()).into_iter().find_map(|file| {
        let text = read(&file).ok()??;
        let forms = [letters(&text), letters(&unescaped(&text))];
        let has = |form: &String| {
            let mut yours = yours.iter();
            yours.any(|words| words.iter().all(|w| form.contains(w)))
        };
        let at = file.display().to_string();
        forms.iter().any(has).then(|| in_place(&at))
    })
}
