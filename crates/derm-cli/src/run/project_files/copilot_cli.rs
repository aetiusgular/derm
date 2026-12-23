//! GitHub Copilot CLI: derm does not start it where the project's own settings switch
//! its hooks off, and ends a chat whose project comes to do so.
//!
//! Copilot CLI reads four settings files at the root of the repository once you trust the
//! folder, and the last one that says `disableAllHooks` counts, for your own hooks too. Its
//! terminal interface reads them again for each new session (`/clear`, `/new`), and a chat
//! can go into a new worktree of the repository, whose files are those of a commit
//! (`--worktree`, `/worktree`). So derm looks at them all while a chat runs. One that you
//! go on with has the files of the folder that you are in. derm does not look where you
//! send a chat yourself, with `/cwd`. Run with Copilot CLI 1.0.129.

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::codex::layer_dirs;
use super::{entries, has_the_gate, is_home, Settings, Sure, Taken};
use crate::project::worktree_common;
use crate::watch::register::read;
use crate::watch::status::Env;

/// A later one counts over an earlier one.
const FILES: [&str; 4] = [
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".github/copilot/settings.json",
    ".github/copilot/settings.local.json",
];

/// What in the project switches the hooks off in a chat that starts with `words`.
pub(super) fn taken(words: &[String], env: &Env) -> Option<Taken> {
    let trees = match in_a_worktree(words) {
        true => other_trees(env),
        false => Vec::new(),
    };
    off(env, trees)
}

/// The other worktrees that switch them off already, where a chat with `words` is in none
/// of its own.
pub(super) fn off_before(words: &[String], env: &Env) -> Vec<PathBuf> {
    let mut trees = match in_a_worktree(words) {
        true => Vec::new(),
        false => other_trees(env),
    };
    trees.retain(|tree| off_in(tree).is_some());
    trees
}

/// What in the project switches them off while a chat runs, which can go into any other
/// worktree than those of `before`.
pub(super) fn taken_since(before: &[PathBuf], env: &Env) -> Option<Taken> {
    let mut trees = other_trees(env);
    trees.retain(|tree| !before.contains(tree));
    off(env, trees)
}

/// The files of the project that can switch the hooks off in a chat.
pub(super) fn files(env: &Env) -> Vec<PathBuf> {
    let roots = root(env).into_iter().chain(other_trees(env));
    roots
        .flat_map(|root| FILES.map(|file| root.join(file)))
        .collect()
}

/// Whether `words` start the chat in a worktree, by a name that may be there already.
fn in_a_worktree(words: &[String]) -> bool {
    words.iter().any(|word| word.starts_with("--worktree"))
}

fn off(env: &Env, trees: Vec<PathBuf>) -> Option<Taken> {
    if !is_yours_on(env) {
        return None;
    }
    let mut roots = root(env).into_iter().chain(trees);
    roots.find_map(|root| off_in(&root))
}

/// The root of the project's repository, or of the worktree of it that the chat starts in.
/// The settings of your home are your own.
fn root(env: &Env) -> Option<PathBuf> {
    let root = layer_dirs(env.cwd.as_deref()?).pop()?;
    (!is_home(&root, env)).then_some(root)
}

/// The other worktrees of the repository as git lists them, since a setting
/// (`worktreePathTemplate`) says where Copilot CLI makes one.
fn other_trees(env: &Env) -> Vec<PathBuf> {
    let Some(root) = root(env) else {
        return Vec::new();
    };
    let git = worktree_common(&root).unwrap_or_else(|| root.join(".git"));
    let listed = entries(&git.join("worktrees")).into_iter();
    let trees = listed.filter_map(|dir| {
        // It names the `.git` of the worktree.
        let link = read(&dir.join("gitdir")).ok()??;
        dir.join(link.trim()).parent().map(Path::to_path_buf)
    });
    trees.filter(|tree| *tree != root).collect()
}

/// What in the project whose root is `root` switches the hooks off.
fn off_in(root: &Path) -> Option<Taken> {
    let mut last = None;
    for file in FILES {
        match Settings::read(root.join(file)) {
            Ok(Some(settings)) if says(&settings.json).is_some() => last = Some(settings),
            Ok(_) => {}
            Err(unread) => return Some(unread),
        }
    }
    let settings = last.filter(|s| says(&s.json) == Some(true))?;
    Some(Taken {
        why: format!(
            "{} sets disableAllHooks, and Copilot CLI then runs no hook, derm's gate included",
            settings.at(&["disableAllHooks"])
        ),
        fix: "take the line out",
        sure: Sure::Is,
    })
}

fn says(settings: &Value) -> Option<bool> {
    settings.get("disableAllHooks")?.as_bool()
}

/// Whether one of your own hook files has derm's gate on. In your own settings files
/// `disableAllHooks` does nothing, and in a hook file it is that file's alone.
fn is_yours_on(env: &Env) -> bool {
    let dir = match (env.var("COPILOT_HOME"), &env.home) {
        (Some(dir), _) => PathBuf::from(dir),
        (None, Some(home)) => home.join(".copilot"),
        (None, None) => return false,
    };
    let has_it_on = |file: PathBuf| {
        let Ok(Some(Settings { json, .. })) = Settings::read(file) else {
            return false;
        };
        has_the_gate(&json, "copilot-cli") && says(&json) != Some(true)
    };
    let mut files = entries(&dir.join("hooks")).into_iter();
    files.any(|f| f.extension().is_some_and(|e| e == "json") && has_it_on(f))
}
