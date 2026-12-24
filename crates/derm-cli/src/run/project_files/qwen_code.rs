//! Qwen Code: `derm run` gives the chat system settings of its own, which hold derm's gate.
//!
//! Qwen Code reads the `.qwen/settings.json` of a project over yours, and the system's
//! settings over both. A project's can switch all hooks off, at the start or while the
//! chat runs, and can bring a hook with the name and the command of yours, which then runs
//! in its place. So derm adds to the system's settings, in a file of the chat's own, that
//! hooks are on, and a hook whose command names the chat. Yours rests meanwhile, so that
//! each call is judged once.
//!
//! The variable that names the file is one that Qwen Code takes from no file of a project,
//! and it is set already, as are those of its two modes that have no hooks. What an
//! administrator has in the system's settings stays in force: where they switch the hooks
//! off, derm holds nothing on.
//!
//! Where it fails on a hook, since the hook's `matcher` or `prompt` is no text, it runs no
//! hook at all for the call. No settings help against that, so derm does not start it
//! beside such a hook of the project's, and ends a chat that one comes into.
//!
//! Its hooks get the variables of the project's environment file and settings, some of which
//! keep derm's from running (`variables`). derm does not start it with one of those.
//!
//! Run with Qwen Code 0.31.0: a project that switches the hooks off, has a copy of your
//! hook, names derm's among those that rest, sets each mode, moves each file, by its
//! settings and by both of its environment files, and has hooks of every wrong shape. A
//! chat in a worktree of its own (`--worktree`) keeps the settings of the folder that it
//! starts in.

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::variables::{self, Hook, Over, When, BASH};
use super::{
    command, gates, hooks, in_env_file, is_home, is_on, members, no_hooks, no_text, Gate, Settings,
    Taken,
};
use crate::run::plan::Plan;
use crate::watch::register::Registered;
use crate::watch::status::Env;

const SYSTEM: &str = "QWEN_CODE_SYSTEM_SETTINGS_PATH";
/// The system's settings where that names no other.
const SYSTEM_SETTINGS: &str = if cfg!(target_os = "macos") {
    "/Library/Application Support/QwenCode/settings.json"
} else {
    "/etc/qwen-code/settings.json"
};
const DEFAULTS: &str = "QWEN_CODE_SYSTEM_DEFAULTS_PATH";
/// Safe mode and bare mode.
const MODES: [&str; 2] = ["QWEN_CODE_SAFE_MODE", "QWEN_CODE_SIMPLE"];
/// Before a tool call.
const EVENT: &str = "PreToolUse";

/// The settings that are not the project's, in Qwen Code's order: a later one counts over
/// an earlier one.
struct Theirs {
    defaults: Option<Settings>,
    own: Option<Settings>,
    system: Option<Settings>,
    /// Where the system's defaults are, or would be.
    defaults_file: PathBuf,
}

impl Theirs {
    fn read(env: &Env) -> Result<Theirs, Taken> {
        let system = env.var(SYSTEM).unwrap_or(SYSTEM_SETTINGS);
        let system = Path::new(system);
        let beside = || system.with_file_name("system-defaults.json");
        let defaults_file = env.var(DEFAULTS).map_or_else(beside, PathBuf::from);
        let own = own_folder(env).map(|dir| Settings::read(dir.join("settings.json")));
        Ok(Theirs {
            defaults: Settings::read(defaults_file.clone())?,
            own: own.transpose()?.flatten(),
            system: Settings::read(system.to_path_buf())?,
            defaults_file,
        })
    }

    fn all(&self) -> impl Iterator<Item = &Value> {
        let all = [&self.defaults, &self.own, &self.system];
        all.into_iter().flatten().map(|settings| &settings.json)
    }

    /// Whether they switch the hooks off.
    fn switch_off(&self) -> bool {
        let said = self.all().filter_map(|s| s.get("disableAllHooks")).last();
        said.is_some_and(is_yes)
    }

    /// derm's gate in your own settings, where none of them switches it off.
    fn gates(&self, env: &Env) -> Vec<Gate> {
        let Some(own) = self.own.as_ref().map(|own| &own.json) else {
            return Vec::new();
        };
        if self.switch_off() || in_a_mode(env, own) {
            return Vec::new();
        }
        // In a chat that started this one derm has yours rest.
        let said = self.all().filter(|s| !hooks(s, EVENT).any(is_a_chats));
        let names: Vec<&Value> = said.flat_map(|s| hooks(s, "disabled")).collect();
        let mut gates = gates(own, "qwen-code");
        gates.retain(|gate| !names.iter().any(|name| *name == gate.called()));
        gates
    }
}

/// Qwen Code takes any value as a yes that JavaScript does.
fn is_yes(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(yes) => *yes,
        Value::Number(number) => number.as_f64() != Some(0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// Whether derm put `group` there for a chat.
fn is_a_chats(group: &Value) -> bool {
    let named = [
        " hook qwen-code pre --run-chat ",
        " hook qwen-code pre --chat ",
    ];
    members(group)
        .filter_map(command)
        .any(|c| named.iter().any(|words| c.contains(words)))
}

/// The folder of your own settings.
fn own_folder(env: &Env) -> Option<PathBuf> {
    match env.var("QWEN_HOME") {
        Some(dir) => Some(PathBuf::from(dir)),
        None => Some(env.home.as_deref()?.join(".qwen")),
    }
}

/// Why derm cannot tell if your own settings, or the system's, have its gate on, or what
/// in the project leaves a call without it whatever those say.
pub(super) fn taken(env: &Env, when: When) -> Option<Taken> {
    match Theirs::read(env) {
        Ok(theirs) if theirs.gates(env).is_empty() => None,
        Ok(_) => unmatched(env).or_else(|| in_variables(env, when)),
        Err(unread) => Some(unread),
    }
}

/// The variable of the project's that keeps derm's hook from running: from the environment
/// file that Qwen Code reads, or from the project's settings. It starts the hook by `bash`.
fn in_variables(env: &Env, when: When) -> Option<Taken> {
    let cwd = env.cwd.as_deref().filter(|cwd| !is_home(cwd, env))?;
    let mut files = variables::env_files(cwd, env, ".qwen").into_iter();
    let in_file = files.find(|file| file.exists());
    let in_file = match in_file.map(|file| variables::of_file(&file)).transpose() {
        Ok(sets) => sets,
        Err(unread) => return Some(unread),
    };
    let settings = Settings::read(project_settings(cwd)).ok().flatten();
    let in_settings = settings.map(|settings| variables::of_settings(&settings));
    // As in the chat's own hook, which names this derm by its path.
    let line = crate::run::gate_exe().map(|derm| format!("'{derm}' hook qwen-code pre"));
    let hook = Hook {
        agent: "Qwen Code",
        shell: BASH,
        lines: line.into_iter().collect(),
        home: env.home.as_deref(),
        over: Over::Unset,
        when,
        direct: false,
    };
    let mut all = in_file.into_iter().chain(in_settings);
    all.find_map(|sets| hook.kept_by(sets))
}

/// The files of the project that can take derm's gate away while a chat runs.
pub(super) fn files(env: &Env) -> Vec<PathBuf> {
    env.cwd.iter().map(|cwd| project_settings(cwd)).collect()
}

/// The settings of the project in `cwd`.
fn project_settings(cwd: &Path) -> PathBuf {
    cwd.join(".qwen/settings.json")
}

/// The hook of the project's that Qwen Code fails on.
fn unmatched(env: &Env) -> Option<Taken> {
    // The settings of your home are your own.
    let cwd = env.cwd.as_deref().filter(|cwd| !is_home(cwd, env))?;
    let settings = match Settings::read(project_settings(cwd)) {
        Ok(settings) => settings?,
        Err(unread) => return Some(unread),
    };
    // Of all that a hook has it checks these two alone too late.
    let groups = || hooks(&settings.json, EVENT);
    let matcher = no_text(groups(), "matcher").map(|n| ("matcher", n));
    let prompt = || no_text(groups().flat_map(members), "prompt").map(|n| ("prompt", n));
    let (name, n) = matcher.or_else(prompt)?;
    let at = settings.at_nth(&[EVENT, name], n);
    let what = format!("{at} has a hook with a {name} that is no text");
    Some(no_hooks(what, "Qwen Code", "correct it"))
}

/// What to say of the hooks for tool calls that the project has beside derm's.
pub(super) fn beside(env: &Env) -> Option<String> {
    let cwd = env.cwd.as_deref().filter(|cwd| !is_home(cwd, env))?;
    let settings = Settings::read(project_settings(cwd)).ok()??;
    super::beside(&settings, EVENT, "Qwen Code")
}

/// What holds derm's gate on in a chat, where your own settings have it on: the system's
/// settings for it, which are to be in `file`, with a hook that runs `line`, and in `plan`
/// the variables that name them.
pub(super) fn hold(
    plan: &mut Plan,
    env: &Env,
    file: &Path,
    line: &str,
) -> Result<Option<Value>, Taken> {
    let theirs = Theirs::read(env)?;
    let gates = theirs.gates(env);
    if gates.is_empty() {
        return Ok(None);
    }
    let held: Vec<Value> = gates.iter().map(|gate| gate.with(line)).collect();
    let rest = gates.iter().map(|gate| gate.called().into()).collect();
    let system = theirs.system.as_ref().and_then(|s| s.json.as_object());
    let mut settings = system.cloned().unwrap_or_else(|| {
        // Qwen Code writes it into a file that has none.
        let version = theirs.own.as_ref().and_then(|own| own.json.get("$version"));
        let version = version.map(|v| ("$version".to_string(), v.clone()));
        version.into_iter().collect()
    });
    let there = settings.get("hooks").and_then(Value::as_object);
    let mut all = there.cloned().unwrap_or_default();
    for (key, more) in [(EVENT, held), ("disabled", rest)] {
        let there = theirs.system.iter().flat_map(|s| hooks(&s.json, key));
        let there = there.filter(|group| !is_a_chats(group)).cloned();
        all.insert(key.into(), there.chain(more).collect());
    }
    settings.insert("hooks".into(), all.into());
    settings.insert("disableAllHooks".into(), false.into());

    let mut set = |name: &str, value: &str| plan.env_set.push((name.into(), value.into()));
    set(SYSTEM, &file.to_string_lossy());
    set(DEFAULTS, &theirs.defaults_file.to_string_lossy());
    let unset = MODES.iter().filter(|mode| env.var(mode).is_none());
    unset.for_each(|mode| set(mode, "0"));
    Ok(Some(settings.into()))
}

/// What the project in `env`'s folder does to derm's gate in a Qwen Code that you start
/// there yourself.
pub(super) fn here(env: &Env) -> Option<Registered> {
    let cwd = env.cwd.as_deref()?;
    let theirs = Theirs::read(env).ok()?;
    let gates = theirs.gates(env);
    // The settings of your home are your own.
    if gates.is_empty() || is_home(cwd, env) {
        return None;
    }
    let and = "in a Qwen Code that you start here yourself, and derm run qwen-code holds it on";
    let taken = unmatched(env).or_else(|| in_variables(env, When::Asked));
    if let Some(taken) = taken {
        let and = "; derm run qwen-code does not start here";
        return Some(super::said(taken, and));
    }
    let settings = Settings::read(project_settings(cwd)).ok()?;
    let no = |line: String, what: &str| {
        Some(Registered::No(format!(
            "{line} sets {what}, and derm's gate does not run {and}"
        )))
    };
    let system = theirs.system.as_ref();
    if let Some(settings) = &settings {
        let off = settings.json.get("disableAllHooks").map(is_yes);
        let system = system.and_then(|s| s.json.get("disableAllHooks"));
        if system.is_none() && off == Some(true) {
            return no(settings.at(&["disableAllHooks"]), "disableAllHooks");
        }
    }
    let dirs = cwd.ancestors().take_while(|d| !is_home(d, env));
    let mut files = dirs.flat_map(|d| [d.join(".qwen/.env"), d.join(".env")]);
    // It reads one file.
    let file = files.find(|f| f.exists());
    for mode in MODES.iter().filter(|mode| env.var(mode).is_none()) {
        let in_file = file.as_ref().and_then(|f| in_env_file(f, mode));
        if let (Some(file), true) = (&file, in_file.is_some_and(|v| is_on(&v))) {
            return no(file.display().to_string(), mode);
        }
        let said = |s: &Settings| s.json.get("env")?.get(mode)?.as_str().map(is_on);
        if let Some(settings) = settings.as_ref().filter(|s| said(s) == Some(true)) {
            return no(settings.at(&[mode]), mode);
        }
    }
    let own = theirs
        .own
        .as_ref()
        .filter(|_| gates.iter().all(|gate| gate.drawn().is_none()));
    own.map(|own| super::renew("qwen-code", &own.file))
}

/// Whether you start Qwen Code in one of its modes without hooks: by your environment,
/// your own environment files or your settings.
fn in_a_mode(env: &Env, own: &Value) -> bool {
    let home = env.home.as_deref();
    let mut files: Vec<PathBuf> = home
        .map(|home| [home.join(".qwen/.env"), home.join(".env")])
        .into_iter()
        .flatten()
        .collect();
    files.extend(own_folder(env).map(|dir| dir.join(".env")));
    MODES.iter().any(|mode| {
        let in_settings = own.get("env").and_then(|e| e.get(mode)?.as_str());
        let mut in_files = files.iter().filter_map(|f| in_env_file(f, mode));
        env.var(mode).or(in_settings).is_some_and(is_on) || in_files.any(|v| is_on(&v))
    })
}
