//! What keeps derm's gate on in a chat of your own, whatever the files of its project
//! say.
//!
//! An agent reads settings from the project too, and takes some of them over yours: in
//! some agents, one that switches off its hooks or its plugins, and derm's gate with
//! them. A repository can bring such a file along. `derm run` holds the gate on there, or
//! does not start the agent and names the file and the line. What you have switched off
//! in your own settings, or on this line, stays off, and `--ungated` leaves the project
//! its say. An agent that you start yourself goes by the project: `derm status` and
//! `derm doctor` say so there.
//!
//! An agent account's chat goes by the line that derm gives it, and under sbx the kit
//! registers the gate in the VM.

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::args::{Args, Boundary};
use super::plan::Plan;
use crate::watch::register::{read, strip_jsonc};
use crate::watch::status::Env;

pub(crate) mod codex;
pub(crate) mod pi;

/// What takes derm's gate away: a line of a project's file, and what to do about it.
pub struct Taken {
    why: String,
    fix: &'static str,
}

/// What the project in `env`'s folder brings that takes derm's gate out of the agent
/// `id`, where your own settings have it on.
fn taken(id: &str, env: &Env) -> Option<Taken> {
    match id {
        "pi" => pi::taken(env),
        _ => None,
    }
}

/// Why derm does not start the agent of `a` in `cwd`: the project takes derm's gate away,
/// and nothing on the agent's line holds it on. `derm acp` (`acp`) takes no `--ungated`.
pub fn refusal(a: &Args, cwd: &Path, acp: bool) -> Result<(), String> {
    let mut env = Env::real();
    env.cwd = Some(cwd.to_path_buf());
    let taken = match a.harness.id {
        "codex" => unread_config_of_codex(a, &env),
        "pi" => pi::unread(&env),
        id => taken(id, &env),
    };
    let Some(Taken { why, fix }) = taken else {
        return Ok(());
    };
    if a.ungated {
        eprintln!("derm run: --ungated: {why}");
        return Ok(());
    }
    let ungated = match a.boundary {
        Boundary::None if !acp => ", or start with --ungated",
        _ => "",
    };
    Err(format!("{why}: {fix}{ungated}"))
}

/// Puts what holds derm's gate on in the chat that `a` starts into its plan.
pub fn hold(plan: &mut Plan, a: &Args, home: &Path, cwd: &Path) {
    if a.ungated {
        return;
    }
    if a.harness.id == "codex" {
        let codex_home = std::env::var("CODEX_HOME").ok();
        let codex_home = super::own_driven::codex_home(codex_home.as_deref(), home);
        let derm = super::gate_exe();
        let say = codex::hold(plan, &a.rest, &codex_home, &etc(), derm.as_deref());
        plan.notes.extend(say.map(|say| format!("derm run: {say}")));
    }
    if a.harness.id == "pi" {
        let mut env = Env::real();
        env.home = Some(home.to_path_buf());
        env.cwd = Some(cwd.to_path_buf());
        let say = pi::hold(plan, &a.rest, &env);
        plan.notes.extend(say.map(|say| format!("derm run: {say}")));
    }
}

/// The folder of the system's config of Codex.
fn etc() -> PathBuf {
    super::codex_store::Roots::real(cfg!(target_os = "macos")).etc
}

fn unread_config_of_codex(a: &Args, env: &Env) -> Option<Taken> {
    let codex_home = super::own_driven::codex_home(env.var("CODEX_HOME"), env.home.as_deref()?);
    let why = codex::unread(&a.rest, &codex_home, &etc())?;
    Some(Taken {
        why: format!("{why}; derm cannot tell if its gate is on there"),
        fix: "fix the file",
    })
}

/// What the files of the project in `env`'s folder do to derm's gate in the agent `id`,
/// if you start it there without `derm run`.
pub fn here(id: &str, env: &Env) -> Option<String> {
    let (home, cwd) = (env.home.as_deref()?, env.cwd.as_deref()?);
    match id {
        "claude-code" => {
            use super::claude_gate::{check_settings_files, ChatOf};
            let config = env.var("CLAUDE_CONFIG_DIR");
            check_settings_files(home, config, cwd, ChatOf::You).err()
        }
        "codex" => {
            let codex_home = super::own_driven::codex_home(env.var("CODEX_HOME"), home);
            codex::off_in_project(cwd, &codex_home)
        }
        _ => taken(id, env).map(|t| format!("{}: {}", t.why, t.fix)),
    }
}

/// A settings file of JSON, and its text.
struct Settings {
    file: PathBuf,
    text: String,
    json: Value,
}

impl Settings {
    /// Read as the most lenient of the agents reads one: with a mark before it,
    /// comments in it, and a comma after the last item. `None` where there is none, or
    /// nothing in it.
    fn read(file: PathBuf) -> Result<Option<Settings>, Taken> {
        let unread = |why: String| Taken {
            why: format!("{why}, so derm cannot tell if it takes derm's gate away"),
            fix: "fix it or move it",
        };
        let Some(text) = read(&file).map_err(unread)? else {
            return Ok(None);
        };
        if text.trim().is_empty() {
            return Ok(None);
        }
        match serde_json::from_str(&strip_jsonc(text.trim_start_matches('\u{feff}'))) {
            Ok(json) => Ok(Some(Settings { file, text, json })),
            Err(_) => Err(unread(format!(
                "{} is not JSON that derm can read",
                file.display()
            ))),
        }
    }

    /// The file, and its last line that holds `word`: of two members with one name the
    /// last counts.
    fn at(&self, word: &str) -> String {
        let file = self.file.display();
        match self.text.lines().rev().position(|l| l.contains(word)) {
            Some(n) => format!("{file}, line {},", self.text.lines().count() - n),
            None => file.to_string(),
        }
    }
}
