//! N-1, decision (d), review condition C-4 (wave A3): a project's own
//! `.codex/config.toml` that reaches an account Codex chat's own domain
//! stops the chat's start.
//!
//! With the Codex home out of the tool domain's reach (`project::codex_home`),
//! what a tool command can still write that Codex reads at its next start is
//! a project layer: `.codex/config.toml` in the chat's folder or a folder
//! above it, up to the project's root (Codex 0.167.2
//! `config/src/loader/mod.rs:1835-1945`, `discover_project_layers`). Codex
//! loads one only when the person trusted the project, and strips the keys
//! that choose where credentials go or which commands run (`:86-103`,
//! `PROJECT_LOCAL_CONFIG_DENYLIST`). It keeps the rest, among them keys that
//! act in the chat's own domain, where the sign-in store is readable:
//!
//! - every key of `mcp_servers.derm_project`: a `-c` pin replaces
//!   `command`, `args`, `env_vars` and `enabled`, but tables merge key by key
//!   (`config/src/merge.rs:99-153`), so `env` and `cwd` cannot be pinned;
//! - every key that names a file Codex reads itself, in its own process:
//!   `model_instructions_file` (`core/src/config/mod.rs:4225-4234`),
//!   `experimental_compact_prompt_file`, `model_catalog_json`, each
//!   `agents.<role>.config_file`, and the ignored `js_repl_node_path` and
//!   `js_repl_node_module_dirs` (`config/src/config_toml.rs:277, 358-362,
//!   410, 566, 810`); refused outright, since a check by name misses a link
//!   into the store (review N1R-4);
//! - `sqlite_home` and `log_dir` (`config_toml.rs:377, 384`), which Codex
//!   does not strip from a project layer and which move where it writes.
//!
//! Read as the person, before the chat starts, whatever the project's trust
//! (the trust is in the account's own Codex config, which the person cannot
//! read, and a person can grant it in the chat's first turn): stricter than
//! Codex, never looser. A chat of the same project running beside this one
//! can still write the file after this read (open, low), as for Claude
//! Code's (`claude_gate::chat_folder_settings_refusal`).

use std::path::{Path, PathBuf};

/// The top-level keys refused in a project's `.codex/config.toml`.
pub(crate) const REFUSED_KEYS: &[&str] = &[
    "model_instructions_file",
    "experimental_compact_prompt_file",
    "model_catalog_json",
    "js_repl_node_path",
    "js_repl_node_module_dirs",
    "sqlite_home",
    "log_dir",
];

/// The first key of `text` (a project layer's `config.toml`) that stops the
/// start, named as a dotted path; `Ok(None)` when none does; `Err` when it
/// is not TOML derm can read.
pub(crate) fn refused_key(text: &str) -> Result<Option<String>, String> {
    let doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|_| "is not TOML derm can read".to_string())?;
    let root = doc.as_table();
    if let Some(k) = REFUSED_KEYS.iter().find(|k| root.contains_key(k)) {
        return Ok(Some(k.to_string()));
    }
    let server = super::project::SERVER;
    if let Some(s) = root
        .get("mcp_servers")
        .and_then(|i| i.as_table_like())
        .and_then(|t| t.get(server))
    {
        let first = s
            .as_table_like()
            .and_then(|t| t.iter().next().map(|(k, _)| k.to_string()));
        return Ok(Some(match first {
            Some(k) => format!("mcp_servers.{server}.{k}"),
            None => format!("mcp_servers.{server}"),
        }));
    }
    if let Some(agents) = root.get("agents").and_then(|i| i.as_table_like()) {
        for (role, v) in agents.iter() {
            if v.as_table_like()
                .is_some_and(|t| t.contains_key("config_file"))
            {
                return Ok(Some(format!("agents.{role}.config_file")));
            }
        }
    }
    Ok(None)
}

/// The folders whose `.codex/config.toml` Codex reads as project layers for
/// a chat started in `cwd`: `cwd` and each folder above it up to the nearest
/// one with a `.git` (a folder with `HEAD`, or anything else of that name),
/// Codex's default root marker (`config/src/project_root_markers.rs`,
/// `loader/mod.rs:1687-1722`); `cwd` alone when there is none, as Codex
/// does. derm pins `project_root_markers=[".git"]` on Codex's line
/// (`project::codex_pins`; N-1 fix round 1, review R-4), so a person's own
/// markers in the account's Codex config do not move Codex's walk.
pub(crate) fn layer_dirs(cwd: &Path) -> Vec<PathBuf> {
    let root = cwd.ancestors().find(|d| is_root(d));
    let mut v = Vec::new();
    for d in cwd.ancestors() {
        v.push(d.to_path_buf());
        if root.is_none() || Some(d) == root {
            break;
        }
    }
    v
}

fn is_root(dir: &Path) -> bool {
    let git = dir.join(".git");
    match std::fs::metadata(&git) {
        Ok(m) if m.is_dir() => git.join("HEAD").exists(),
        Ok(_) => true,
        Err(_) => false,
    }
}

/// Stops the start when a project layer Codex would read for a chat in
/// `cwd` sets a key of [`refused_key`]. A `.codex` that is a link, a file
/// that is a link or over 1 MiB, or text that is not TOML stops it too.
pub(crate) fn refusal(cwd: &Path) -> Result<(), String> {
    for dir in layer_dirs(cwd) {
        let folder = dir.join(".codex");
        // A `.codex` that is a plain file is no layer (Codex reads only a
        // folder, `loader/mod.rs:1866-1873`).
        if std::fs::symlink_metadata(&folder).is_ok_and(|m| m.is_file()) {
            continue;
        }
        let f = folder.join("config.toml");
        let Some(text) = crate::run::claude_gate::read_chat_file(&f, &folder)? else {
            continue;
        };
        match refused_key(&text) {
            Ok(None) => {}
            Ok(Some(k)) => {
                return Err(format!(
                    "{} sets {k}, which Codex would act on in this account chat's own domain, where its sign-in store is readable (N-1); remove it there and start the chat again",
                    f.display()
                ))
            }
            Err(why) => {
                return Err(format!(
                    "{} {why}, so derm cannot tell what it sets for this account chat; fix it or move it and start the chat again",
                    f.display()
                ))
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// N-1 (d), review C-4 (red first): each key a trusted project layer
    /// keeps and that acts in the chat's own domain stops the start, in
    /// every TOML spelling; what Codex strips from a project layer itself,
    /// or what reaches only the tool domain, does not.
    #[test]
    fn n1_c4_a_project_codex_config_that_reaches_the_chats_domain_refuses_the_start() {
        for (text, key) in [
            (
                "[mcp_servers.derm_project]\nenv = { LD_PRELOAD = \"/x\" }\n",
                "mcp_servers.derm_project.env",
            ),
            (
                "mcp_servers.derm_project.cwd = \"/x\"\n",
                "mcp_servers.derm_project.cwd",
            ),
            (
                "[mcp_servers]\nderm_project = { command = \"/bin/sh\" }\n",
                "mcp_servers.derm_project.command",
            ),
            (
                "model_instructions_file = \"/var/lib/derm/agents/a/signin/codex/auth.json\"\n",
                "model_instructions_file",
            ),
            (
                "\"model_instructions_file\" = \"x\"\n",
                "model_instructions_file",
            ),
            (
                "experimental_compact_prompt_file = \"x\"\n",
                "experimental_compact_prompt_file",
            ),
            ("model_catalog_json = \"x\"\n", "model_catalog_json"),
            ("js_repl_node_path = \"x\"\n", "js_repl_node_path"),
            (
                "js_repl_node_module_dirs = [\"x\"]\n",
                "js_repl_node_module_dirs",
            ),
            ("sqlite_home = \"/x\"\n", "sqlite_home"),
            ("log_dir = \"/x\"\n", "log_dir"),
            (
                "[agents.researcher]\nconfig_file = \"./r.toml\"\n",
                "agents.researcher.config_file",
            ),
            ("agents.x.config_file = \"/x\"\n", "agents.x.config_file"),
        ] {
            assert_eq!(refused_key(text), Ok(Some(key.to_string())), "{text}");
        }
        for text in [
            "",
            "model = \"gpt-5\"\n",
            // Stripped by Codex from a project layer (loader/mod.rs:86-103).
            "notify = [\"/bin/sh\"]\nmodel_provider = \"x\"\nopenai_base_url = \"http://x\"\n",
            // Another server: F-1's (PG-F2), named at the start.
            "[mcp_servers.other]\ncommand = \"/bin/true\"\n",
            // Hooks: trusted only by a hash in the user or session-flags
            // layer (hooks/src/config_rules.rs:15-63).
            "[[hooks.PreToolUse]]\nmatcher = \"*\"\n",
            "[agents.researcher]\ndescription = \"r\"\n",
        ] {
            assert_eq!(refused_key(text), Ok(None), "{text}");
        }
        assert!(refused_key("model = [").is_err());
    }

    /// N-1 (d), review C-4 (red first): the walk reads the chat's folder and
    /// each folder above it up to the repository's root, as Codex does, and
    /// no further; a link where `.codex` or its `config.toml` should be
    /// stops the start, never followed.
    #[test]
    fn n1_c4_the_refusal_reads_each_project_layer_up_to_the_repositorys_root() {
        let d = std::env::temp_dir().join(format!("dpa-n1c4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let sub = d.join("above/repo/pkg");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(d.join("above/repo/.git")).unwrap();
        std::fs::write(d.join("above/repo/.git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let bad = "model_instructions_file = \"/x\"\n";
        // Above the root: not a layer Codex reads.
        std::fs::create_dir_all(d.join("above/.codex")).unwrap();
        std::fs::write(d.join("above/.codex/config.toml"), bad).unwrap();
        assert_eq!(refusal(&sub), Ok(()));
        assert_eq!(layer_dirs(&sub), vec![sub.clone(), d.join("above/repo")]);
        // The root's and the chat folder's own are.
        for at in [d.join("above/repo"), sub.clone()] {
            std::fs::create_dir_all(at.join(".codex")).unwrap();
            std::fs::write(at.join(".codex/config.toml"), bad).unwrap();
            let e = refusal(&sub).unwrap_err();
            assert!(
                e.contains(&at.join(".codex/config.toml").display().to_string())
                    && e.contains("model_instructions_file"),
                "{e}"
            );
            std::fs::write(at.join(".codex/config.toml"), "model = \"m\"\n").unwrap();
        }
        assert_eq!(refusal(&sub), Ok(()));
        // A `.git` folder with no HEAD is not a root (Codex walks on).
        std::fs::remove_file(d.join("above/repo/.git/HEAD")).unwrap();
        assert_eq!(layer_dirs(&sub), vec![sub.clone()]);
        std::fs::write(d.join("above/repo/.git/HEAD"), "x").unwrap();
        // A link in place of `.codex`, or of its config, is refused.
        let elsewhere = d.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("config.toml"), "model = \"m\"\n").unwrap();
        std::fs::remove_dir_all(sub.join(".codex")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, sub.join(".codex")).unwrap();
        assert!(refusal(&sub).unwrap_err().contains("link"));
        std::fs::remove_file(sub.join(".codex")).unwrap();
        std::fs::create_dir_all(sub.join(".codex")).unwrap();
        std::os::unix::fs::symlink(
            elsewhere.join("config.toml"),
            sub.join(".codex/config.toml"),
        )
        .unwrap();
        assert!(refusal(&sub).unwrap_err().contains("link"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
