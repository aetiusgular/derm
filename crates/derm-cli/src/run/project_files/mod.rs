//! What keeps derm's gate on in a chat of your own, whatever the files of its project
//! say.
//!
//! An agent reads settings from the project too, and takes some of them over yours: in
//! some agents, one that switches off its hooks or its plugins, and derm's gate with
//! them. A repository can bring such a file along. `derm run` holds the gate on there.
//! What you have switched off in your own settings, or on this line, stays off, and
//! `--ungated` leaves the project its say. An agent that you start yourself goes by the
//! project: `derm status` and `derm doctor` say so there.
//!
//! An agent account's chat goes by the line that derm gives it, and under sbx the kit
//! registers the gate in the VM.

use std::path::Path;

use super::args::Args;
use super::plan::Plan;
use crate::watch::status::Env;

pub(crate) mod codex;

/// Puts what holds derm's gate on in the chat that `a` starts into its plan.
pub fn hold(plan: &mut Plan, a: &Args, home: &Path) {
    if a.ungated {
        return;
    }
    if a.harness.id == "codex" {
        let codex_home = std::env::var("CODEX_HOME").ok();
        let codex_home = super::own_driven::codex_home(codex_home.as_deref(), home);
        let etc = super::codex_store::Roots::real(cfg!(target_os = "macos")).etc;
        codex::hold(plan, &a.rest, &codex_home, &etc);
    }
}

/// What the files of the project in `env`'s folder do to derm's gate in the agent `id`,
/// if you start it there without `derm run`.
pub fn here(id: &str, env: &Env) -> Option<String> {
    let (home, cwd) = (env.home.as_deref()?, env.cwd.as_deref()?);
    match id {
        "codex" => {
            let codex_home = super::own_driven::codex_home(env.var("CODEX_HOME"), home);
            codex::off_in_project(cwd, &codex_home)
        }
        _ => None,
    }
}
