//! Command Code: of two hooks with one event, matcher and command it keeps the first, and
//! it reads the project's settings before yours once you trust the folder.
//!
//! The command that `derm connect` writes ends in a name that is drawn for you, which no
//! project knows, and an earlier release's did not. A program that a chat runs can read
//! the name. So derm does not start it where the project's settings have the same hook.
//! Command Code reads them again for each new session within a chat, so derm looks while
//! one runs too. Read in Command Code 1.100.1, which runs only with an account.

use std::path::PathBuf;

use super::{gates, is_home, stands_in, Gate, Settings, Taken};
use crate::watch::register::Registered;
use crate::watch::status::Env;

/// Your own settings and derm's gates in them.
fn yours(env: &Env) -> Option<(Settings, Vec<Gate>)> {
    let own = env.home.as_deref()?.join(".commandcode/settings.json");
    let own = Settings::read(own).ok()??;
    let gates = gates(&own.json, "command-code");
    (!gates.is_empty()).then_some((own, gates))
}

pub(super) fn taken(env: &Env) -> Option<Taken> {
    let cwd = env.cwd.as_deref()?;
    let (_, gates) = yours(env)?;
    // The settings of your home are your own.
    if is_home(cwd, env) {
        return None;
    }
    let yours: Vec<_> = gates.into_iter().map(|gate| gate.hook.into()).collect();
    let mut files = files(env).into_iter();
    files.find_map(|file| match Settings::read(file) {
        Ok(settings) => stands_in(&settings?, "PreToolUse", &yours, |a, b| a == b),
        Err(unread) => Some(unread),
    })
}

/// The settings of the project.
pub(super) fn files(env: &Env) -> Vec<PathBuf> {
    let folder = env.cwd.iter().map(|cwd| cwd.join(".commandcode"));
    folder
        .flat_map(|dir| ["settings.local.json", "settings.json"].map(|name| dir.join(name)))
        .collect()
}

/// What `derm status` says of an entry whose hook a project can bring too.
pub(super) fn here(env: &Env) -> Option<Registered> {
    let (own, gates) = yours(env)?;
    let can_be_copied = gates.iter().all(|gate| gate.drawn().is_none());
    can_be_copied.then(|| super::renew("command-code", &own.file))
}
