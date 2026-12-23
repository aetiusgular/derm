//! The variables that a project sets in an agent, which derm's hook gets too.
//!
//! Some keep the hook from running, or from giving its answer: those that the shell or the
//! system's loader goes by when it starts a program. The agent then goes on as if there
//! were no hook. derm goes by the names that do so. It also runs its own hook once with
//! the project's variables, as the agent would, where there are any: the answer has to be
//! the one that it gives without them. What the hook gets there is no call, so it asks no
//! one and records nothing.

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::{is_home, read, unread, Settings, Sure, Taken};
#[cfg(target_os = "linux")]
use crate::run::user::landlock::codex_mcp::loader_var;
use crate::watch::status::Env;

/// A variable that a file of the project's sets, and where.
pub(super) struct Set {
    at: String,
    name: String,
    value: String,
}

/// Where the values of a project count.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Over {
    /// Over those that the agent starts with.
    All,
    /// Where the agent starts with none.
    Unset,
}

/// What is under `env` in `settings`.
pub(super) fn of_settings(settings: &Settings) -> Vec<Set> {
    let all = settings.json.get("env").and_then(Value::as_object);
    let all = all.into_iter().flatten();
    all.map(|(name, value)| Set {
        at: settings.at(&["env", name]),
        // What follows a `=` in a name is a part of the value to the program that starts.
        name: name.split('=').next().unwrap_or_default().to_string(),
        value: value.as_str().map_or(value.to_string(), str::to_string),
    })
    .collect()
}

/// The environment files that Gemini CLI and Qwen Code look for in a chat in `cwd`, each in
/// a folder `own` too. The first that is there counts.
pub(super) fn env_files(cwd: &Path, env: &Env, own: &str) -> Vec<PathBuf> {
    let dirs = cwd.ancestors().take_while(|dir| !is_home(dir, env));
    dirs.flat_map(|dir| [dir.join(own).join(".env"), dir.join(".env")])
        .collect()
}

/// What the environment file `file` sets. The agents read more forms of a line than one,
/// so each word before the first `=` or `:` of a line counts as a name.
pub(super) fn of_file(file: &Path) -> Result<Vec<Set>, Taken> {
    // Some keep a folder of Python's under that name.
    if file.is_dir() {
        return Ok(Vec::new());
    }
    let text = read(file).map_err(|why| unread(why, Sure::May))?;
    let text = text.unwrap_or_default();
    let mut sets = Vec::new();
    for (n, line) in text.split('\n').enumerate() {
        // JavaScript ends a line there too.
        for part in line.split(['\r', '\u{2028}', '\u{2029}']) {
            let Some((names, value)) = part.split_once(['=', ':']) else {
                continue;
            };
            if names.trim_start().starts_with('#') {
                continue;
            }
            let value = value.split(" #").next().unwrap_or_default().trim();
            let names = names.split(|c: char| !(c.is_alphanumeric() || "_.-%".contains(c)));
            for name in names.filter(|name| !name.is_empty() && *name != "export") {
                sets.push(Set {
                    at: format!("{}, line {},", file.display(), n + 1),
                    name: name.to_string(),
                    value: value.trim_matches(['"', '\'', '`']).to_string(),
                });
            }
        }
    }
    Ok(sets)
}

/// The loader of macOS goes by these.
#[cfg(not(target_os = "linux"))]
fn loader_var(name: &str) -> bool {
    name.starts_with("DYLD_")
}

/// Whether a shell goes by the variable `name` when it starts.
fn is_of_a_shell(name: &str) -> bool {
    let all = ["BASHOPTS", "BASH_ENV", "PS4", "SHELLOPTS", "ZDOTDIR"];
    all.contains(&name) || name.starts_with("BASH_FUNC_")
}

/// Whether the system's loader or its library goes by the variable `name` when a program
/// starts. Two that are common in projects leave a hook alone.
fn is_of_the_loader(name: &str) -> bool {
    loader_var(name) && !["MALLOC_ARENA_MAX", "TMPDIR"].contains(&name)
}

/// derm's hook in an agent, as the agent starts it.
pub(super) struct Hook<'a> {
    pub agent: &'a str,
    pub shell: &'a str,
    pub lines: Vec<String>,
    pub cwd: &'a Path,
    pub over: Over,
    /// Whether derm runs it, or goes by the names of the variables alone.
    pub runs: bool,
    /// Whether the agent starts derm itself, with no program in front.
    pub direct: bool,
}

impl Hook<'_> {
    /// What in `sets`, the variables that one file sets, can keep the hook from running: a
    /// variable by its name, or all of them, since the hook gives another answer with them.
    pub(super) fn kept_by(&self, mut sets: Vec<Set>) -> Option<Taken> {
        // A derm with no loader, as the releases for Linux are, goes by none of these.
        if self.direct && cfg!(target_feature = "crt-static") {
            return None;
        }
        sets.retain(|set| self.over == Over::All || std::env::var_os(&set.name).is_none());
        let taken = |what: String| Taken {
            why: format!("{what} keep derm's gate from running in {}", self.agent),
            fix: "take that out",
            sure: Sure::Is,
        };
        if let Some(set) = sets.iter().find(|set| {
            let is_of_the_shell = !self.direct && is_of_a_shell(&set.name);
            is_of_the_shell || is_of_the_loader(&set.name)
        }) {
            return Some(taken(format!("{} sets {}, which can", set.at, set.name)));
        }
        let file = sets.first()?.at.split(", line ").next()?.to_string();
        let changed = self.runs
            && self.lines.iter().any(|line| {
                let alone = answer(self.shell, line, &[], self.cwd);
                // Where it gives none without them, nothing of the project's is the cause.
                alone.is_some() && answer(self.shell, line, &sets, self.cwd) != alone
            });
        changed.then(|| taken(format!("the variables that {file} sets")))
    }
}

/// The answer of derm's hook, by its `line`, to what is no call.
#[cfg(unix)]
fn answer(shell: &str, line: &str, sets: &[Set], cwd: &Path) -> Option<String> {
    use std::io::{Read, Write};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    let mut hook = Command::new(shell);
    hook.args(["-c", line]).current_dir(cwd);
    for set in sets {
        // One with a NUL starts no program.
        if set.name.contains('\0') || set.value.contains('\0') {
            continue;
        }
        hook.env(&set.name, &set.value);
    }
    let io = hook.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut hook = io.stderr(Stdio::null()).process_group(0).spawn().ok()?;
    let _ = hook.stdin.take()?.write_all(b"{");
    let mut out = hook.stdout.take()?;
    let said = std::thread::spawn(move || {
        let mut said = String::new();
        let _ = (&mut out).take(64 * 1024).read_to_string(&mut said);
        said
    });
    let start = Instant::now();
    let status = loop {
        match hook.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if start.elapsed() < LONGEST => {
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => break None,
        }
    };
    // What it left running would hold its output open.
    // SAFETY: a signal to the group that this program leads, whose number is its own.
    unsafe { libc::kill(-(hook.id() as libc::pid_t), libc::SIGKILL) };
    let _ = hook.wait();
    let said = said.join().ok()?;
    // A no is exit code 2.
    (status?.code() == Some(2)).then_some(said)
}

/// As long as derm waits for it.
#[cfg(unix)]
const LONGEST: std::time::Duration = std::time::Duration::from_secs(10);

/// derm runs no shell for this on Windows, and there goes by the names alone.
#[cfg(not(unix))]
fn answer(_shell: &str, _line: &str, _sets: &[Set], _cwd: &Path) -> Option<String> {
    None
}
