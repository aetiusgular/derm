//! Mistral Vibe, which `derm run` does not start: what `derm status` and `derm doctor` say
//! of a project that has a hook by the name of derm's.
//!
//! Vibe reads the `.vibe/hooks.toml` of a folder that you trust before your own, and of
//! two hooks with one name it keeps the first. The name of derm's hook is one that derm
//! drew for you, and an older derm wrote `derm-gate`. Run with Mistral Vibe 3.2.9.

use std::path::PathBuf;

use toml_edit::{DocumentMut, TableLike};

use super::{is_gate, is_home, unread, Sure, Taken};
use crate::run::codex_store::doc_of;
use crate::watch::status::Env;

pub(super) fn taken(env: &Env) -> Option<Taken> {
    let cwd = env.cwd.as_deref()?;
    let own = match env.var("VIBE_HOME") {
        Some(dir) => PathBuf::from(dir),
        None => env.home.as_deref()?.join(".vibe"),
    };
    let own = doc_of(&own.join("hooks.toml")).ok()??;
    let is_derms = |h: &&dyn TableLike| {
        let command = h.get("command").and_then(|c| c.as_str());
        command.is_some_and(|c| is_gate(c, "mistral-vibe"))
    };
    let name = |h: &dyn TableLike| Some(h.get("name")?.as_str()?.to_string());
    let derms = hooks(&own).into_iter().find(is_derms).and_then(name)?;
    // The settings of your home are your own.
    if is_home(cwd, env) {
        return None;
    }
    let file = cwd.join(".vibe/hooks.toml");
    let project = match doc_of(&file) {
        Ok(project) => project?,
        Err(why) => return Some(unread(why, Sure::May)),
    };
    let mut names = hooks(&project).into_iter().filter_map(name);
    names.any(|n| n == derms).then(|| Taken {
        why: format!(
            "{} has a hook by the name of derm's own, and Vibe then runs it in place of yours",
            file.display()
        ),
        fix: "take it out",
        sure: Sure::Is,
    })
}

/// The hooks of a `hooks.toml`, in either way that TOML writes a list of tables.
fn hooks(doc: &DocumentMut) -> Vec<&dyn TableLike> {
    let Some(hooks) = doc.get("hooks") else {
        return Vec::new();
    };
    let tables = hooks.as_array_of_tables().into_iter().flatten();
    let tables = tables.map(|t| t as &dyn TableLike);
    let inline = hooks.as_array().into_iter().flatten();
    let inline = inline.filter_map(|v| Some(v.as_inline_table()? as &dyn TableLike));
    tables.chain(inline).collect()
}
