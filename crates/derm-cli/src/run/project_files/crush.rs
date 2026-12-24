//! Crush: `derm run` names the folder of your own config, whose hook the gate is, and
//! keeps the chat out of Crush's background server.
//!
//! Crush joins the project's hooks to yours. It finds your config by variables, which the
//! `.env` of the folder that it starts in can set where they are not set. The project can
//! also switch on a server that Crush runs in the background, for its chats in every
//! folder. It outlives the chat that starts it, and goes by that chat's variables: by its
//! policy, or by no gate at all.
//!
//! derm's hook gets the variables that the project sets, in one of many places. Crush needs
//! no other program to run it, so a derm that they cannot reach into (`loader`), as each
//! release is, runs all the same. Beside another one derm does not start Crush in a project
//! that can set any. Crush reads them as it starts: one that came in while a chat ran, by
//! `.env` or by its config, did not reach the hook. Run with Crush 1.1.0, in its terminal
//! interface too.

use std::path::{Path, PathBuf};

use super::{
    command, entries, env_line, hooks, is_gate, is_home, loader, runs_the_gate, variables,
    Settings, Sure, Taken,
};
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

/// A file by which the project can set variables in Crush, where one could keep the derm
/// that your entry names from running.
pub(super) fn taken(env: &Env) -> Option<Taken> {
    let cwd = env.cwd.as_deref().filter(|cwd| !is_home(cwd, env))?;
    let own = Settings::read(place(env)?.join("crush.json")).ok()??;
    let lines = hooks(&own.json, "PreToolUse").filter_map(command);
    // One that another program starts counts too.
    let mut lines = lines.filter(|line| line.contains("hook crush pre") || is_gate(line, "crush"));
    let (why, fix) = lines.find_map(|line| match variables::program_of(line) {
        Some(derm) if !loader::is_open(derm) => None,
        Some(derm) => Some((
            format!("{} is not a release of derm's", derm.display()),
            "have your entry name a release of derm's, which has no such limit",
        )),
        None => Some((
            "your entry for the gate names no derm by its path".into(),
            "renew your entry with `derm connect crush --gate --write`, with a release of derm's",
        )),
    })?;
    let file = sets_variables(cwd, env)?;
    Some(Taken {
        why: format!(
            "{} can set variables in Crush that keep derm's gate from running, since {why}",
            file.display()
        ),
        fix,
        sure: Sure::Is,
    })
}

/// The first file of the project's that can set a variable in Crush: a config, a script
/// that Crush runs as it starts, or an environment file. Each can name another place for
/// more of them, so derm goes by their being there and not by what they say.
fn sets_variables(cwd: &Path, env: &Env) -> Option<PathBuf> {
    let above = cwd.ancestors().take_while(|dir| !is_home(dir, env));
    let dirs = above.flat_map(|dir| [dir.to_path_buf(), dir.join(".crush")]);
    let mut files = dirs.flat_map(|dir| entries(&dir));
    files.find(|file| {
        let name = file.file_name().unwrap_or_default().to_ascii_lowercase();
        let is_in_its_own = file.parent().is_some_and(|dir| dir.ends_with(".crush"));
        let is_one = ["crush.json", ".crush.json", "crushrc", ".crushrc"]
            .iter()
            .any(|n| name == *n);
        is_one
            || (name == ".env" && file.parent() == Some(cwd))
            || (name == "plugins" && is_in_its_own && !entries(file).is_empty())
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
    let folder = place(env)?;
    let own = Settings::read(folder.join("crush.json")).ok()??;
    runs_the_gate(&own.json, "crush").then_some(folder)
}

/// The folder of your own config.
fn place(env: &Env) -> Option<PathBuf> {
    match (env.var(FOLDER), env.var("XDG_CONFIG_HOME")) {
        (Some(dir), _) => Some(PathBuf::from(dir)),
        (None, Some(dir)) => Some(PathBuf::from(dir).join("crush")),
        (None, None) => Some(env.home.as_deref()?.join(".config/crush")),
    }
}
