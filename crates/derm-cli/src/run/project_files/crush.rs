//! Crush: `derm run` names the folder of your own config, whose hook the gate is, and
//! keeps the chat out of Crush's background server.
//!
//! Crush joins the project's hooks to yours. It finds your config by variables, which the
//! `.env` of the folder that it starts in can set where they are not set. The project can
//! also switch on a server that Crush runs in the background, for its chats in every
//! folder. It outlives the chat that starts it, and goes by that chat's variables: by its
//! policy, or by no gate at all.
//!
//! derm's hook gets the variables that the project's configs and its `.env` set, some of
//! which keep it from running (`variables`): derm does not start Crush with one of those.
//! Crush needs no other program to run a hook, so a derm with no loader runs all the same.
//! It reads them when it starts. Run with Crush 1.1.0, in its terminal interface too.

use std::path::PathBuf;

use super::variables::{self, Hook, Over, When};
use super::{command, env_line, hooks, is_gate, is_home, runs_the_gate, Settings, Taken};
use crate::watch::register::Registered;
use crate::watch::status::Env;

/// It counts over `XDG_CONFIG_HOME`.
const FOLDER: &str = "CRUSH_GLOBAL_CONFIG";
/// It counts over what a config says of the server.
const SERVER: &str = "CRUSH_CLIENT_SERVER";

/// The variables that derm sets for a chat, where your own config has its gate on.
pub(super) fn variables(env: &Env) -> Vec<(String, String)> {
    let folder = folder(env).and_then(|f| f.into_os_string().into_string().ok());
    let Some(folder) = folder else {
        return Vec::new();
    };
    [(FOLDER, folder), (SERVER, "0".into())]
        .map(|(name, value)| (name.into(), value))
        .into()
}

/// The variable of the project's that keeps derm's hook from running.
pub(super) fn taken(env: &Env, when: When) -> Option<Taken> {
    let cwd = env.cwd.as_deref().filter(|cwd| !is_home(cwd, env))?;
    let own = Settings::read(folder(env)?.join("crush.json")).ok()??;
    let lines = hooks(&own.json, "PreToolUse").filter_map(command);
    let lines = lines.filter(|line| is_gate(line, "crush"));
    let mut hook = Hook {
        agent: "Crush",
        shell: "/bin/sh",
        lines: lines.map(String::from).collect(),
        home: env.home.as_deref(),
        over: Over::Unset,
        when,
        direct: true,
    };
    let in_file = match variables::of_file(&cwd.join(".env")) {
        Ok(sets) => hook.kept_by(sets),
        Err(unread) => Some(unread),
    };
    if in_file.is_some() {
        return in_file;
    }
    hook.over = Over::All;
    let above = cwd.ancestors().take_while(|dir| !is_home(dir, env));
    let configs = above.flat_map(|dir| [dir.join("crush.json"), dir.join(".crush.json")]);
    let mut configs = configs.chain([cwd.join(".crush/crush.json")]);
    configs.find_map(|file| match Settings::read(file) {
        Ok(settings) => hook.kept_by(variables::of_settings(&settings?)),
        Err(unread) => Some(unread),
    })
}

/// What the project in `env`'s folder does to derm's gate in a Crush that you start there
/// yourself.
pub(super) fn here(env: &Env) -> Option<Registered> {
    folder(env)?;
    // One of yours counts over both.
    if env.var(FOLDER).is_some() {
        return None;
    }
    let file = env.cwd.as_deref()?.join(".env");
    [FOLDER, "XDG_CONFIG_HOME"].iter().find_map(|name| {
        let is_unset = env.var(name).is_none();
        let (n, _) = env_line(&file, name).filter(|(_, v)| is_unset && !v.is_empty())?;
        Some(Registered::No(format!(
            "{}, line {n}, sets {name}, and Crush reads another config in place of yours, which has derm's gate, in a Crush that you start here yourself; derm run crush holds the gate on",
            file.display()
        )))
    })
}

/// The folder of your own config, if derm's gate is in it.
fn folder(env: &Env) -> Option<PathBuf> {
    let folder = match (env.var(FOLDER), env.var("XDG_CONFIG_HOME")) {
        (Some(dir), _) => PathBuf::from(dir),
        (None, Some(dir)) => PathBuf::from(dir).join("crush"),
        (None, None) => env.home.as_deref()?.join(".config/crush"),
    };
    let own = Settings::read(folder.join("crush.json")).ok()??;
    runs_the_gate(&own.json, "crush").then_some(folder)
}
