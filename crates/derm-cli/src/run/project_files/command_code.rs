//! Command Code: of two hooks with one event, matcher and command it keeps the first, and
//! it reads the project's settings before yours once you trust the folder.
//!
//! The command that `derm connect` writes ends in a name that is drawn for you, which no
//! project knows, and an earlier release's did not. A program that a chat runs can read
//! the name. So derm does not start it where the project's settings have the same hook.
//! Command Code reads them again for each new session within a chat, and a chat can go into
//! another worktree of the repository (`/worktree`), so derm looks while one runs too. Read in Command Code 1.100.1, which runs only with an account.

use std::path::{Path, PathBuf};

use super::codex::layer_dirs;
use super::{gates, is_home, same_command, stands_in, Gate, Settings, Taken};
use crate::watch::register::Registered;
use crate::watch::status::Env;

/// Your own settings and derm's gates in them.
fn yours(env: &Env) -> Option<(Settings, Vec<Gate>)> {
    let own = env.home.as_deref()?.join(".commandcode/settings.json");
    let own = Settings::read(own).ok()??;
    let gates = gates(&own.json, "command-code");
    (!gates.is_empty()).then_some((own, gates))
}

/// The hook of the project's that Command Code runs in place of derm's in a chat that starts
/// with `words`, which can have it start in a worktree that is there already.
pub(super) fn taken(words: &[String], env: &Env) -> Option<Taken> {
    let trees = || match in_a_worktree(words) {
        true => other_trees(env),
        false => Vec::new(),
    };
    taken_here(env).or_else(|| in_trees(trees(), env))
}

/// The same in the project itself.
pub(super) fn taken_here(env: &Env) -> Option<Taken> {
    let cwd = env.cwd.as_deref()?;
    // The settings of your home are your own.
    if is_home(cwd, env) {
        return None;
    }
    in_trees(vec![cwd.to_path_buf()], env)
}

/// The other worktrees that have such a hook already, where a chat with `words` is in none
/// of its own.
pub(super) fn off_before(words: &[String], env: &Env) -> Vec<PathBuf> {
    if in_a_worktree(words) {
        return Vec::new();
    }
    let mut trees = other_trees(env);
    trees.retain(|tree| in_trees(vec![tree.clone()], env).is_some());
    trees
}

/// The same in the other worktrees while a chat runs, which can go into any than those of
/// `before`.
pub(super) fn taken_since(before: &[PathBuf], env: &Env) -> Option<Taken> {
    let mut trees = other_trees(env);
    trees.retain(|tree| !before.contains(tree));
    in_trees(trees, env)
}

/// Whether `words` start the chat in a worktree. Short words can stand together.
fn in_a_worktree(words: &[String]) -> bool {
    let words = words.iter().take_while(|word| *word != "--");
    let mut flags = words.filter(|word| word.starts_with('-'));
    flags.any(|w| w.starts_with("--worktree") || (!w.starts_with("--") && w.contains('w')))
}

/// The other worktrees of the project's repository, those in `~/.commandcode/worktrees`
/// among them.
fn other_trees(env: &Env) -> Vec<PathBuf> {
    let root = env.cwd.as_deref().and_then(|cwd| layer_dirs(cwd).pop());
    root.map_or(Vec::new(), |root| super::other_trees(&root))
}

fn in_trees(trees: Vec<PathBuf>, env: &Env) -> Option<Taken> {
    let (_, gates) = yours(env)?;
    let yours: Vec<_> = gates.into_iter().map(|gate| gate.hook.into()).collect();
    let mut files = trees.iter().flat_map(|dir| settings_of(dir));
    files.find_map(|file| match Settings::read(file) {
        Ok(settings) => stands_in(&settings?, "PreToolUse", &yours, same_command),
        Err(unread) => Some(unread),
    })
}

/// The settings of the project.
pub(super) fn files(env: &Env) -> Vec<PathBuf> {
    let cwd = env.cwd.iter();
    cwd.flat_map(|cwd| settings_of(cwd)).collect()
}

/// Those of its other worktrees.
pub(super) fn files_of_others(env: &Env) -> Vec<PathBuf> {
    let trees = other_trees(env);
    trees.iter().flat_map(|tree| settings_of(tree)).collect()
}

fn settings_of(dir: &Path) -> [PathBuf; 2] {
    let dir = dir.join(".commandcode");
    ["settings.local.json", "settings.json"].map(|name| dir.join(name))
}

/// What `derm status` says of an entry whose hook a project can bring too.
pub(super) fn here(env: &Env) -> Option<Registered> {
    let (own, gates) = yours(env)?;
    let can_be_copied = gates.iter().all(|gate| gate.drawn().is_none());
    can_be_copied.then(|| super::renew("command-code", &own.file))
}
