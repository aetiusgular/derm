//! Codex: three pairs on its command line hold derm's gate on.
//!
//! Codex reads the `.codex/config.toml` of a project that you trust over your own
//! config, and that file can switch off its hooks, its plugins, or derm's plugin
//! alone. A `-c` pair on the command line counts over both files, so derm passes
//! one for each of these that your own config has on, and none for what you have
//! switched off there. The pairs stand before your own words, and of two that set one
//! key Codex takes the last, so what you type still counts over them.
//!
//! Run with Codex 0.167.2: the four switches in a project's file, each and all, in
//! `exec`, `review`, `resume`, `fork`, `app-server` and the terminal interface.
//! There a pair of any kind also keeps the interface out of Codex's background
//! server, where the hooks of a later chat would run as those of the chat that
//! started it.

use std::path::{Path, PathBuf};

use serde_json::Value;
use toml_edit::{DocumentMut, Item};

use crate::run::codex_store::doc_of;
use crate::run::plan::Plan;

/// derm's plugin, by its name in Codex's config.
const PLUGIN: &str = "derm@derm";

/// `queue` hands a prompt to a chat in the background server, and refuses `-c`
/// where one runs. It starts no chat of its own.
const QUEUE: &str = "queue";

/// Puts the pairs on the line of `plan`, where your own words for Codex are `words`.
/// `etc` holds the system's config.
pub fn hold(plan: &mut Plan, words: &[String], codex_home: &Path, etc: &Path) {
    if words.first().is_some_and(|w| w == QUEUE) {
        return;
    }
    let at = crate::run::tap::harness_args_start(plan);
    plan.args.splice(at..at, pairs(words, codex_home, etc));
}

/// The pairs for a chat that starts with `words`: none where your own config does
/// not have derm's gate on, or derm cannot read it.
fn pairs(words: &[String], codex_home: &Path, etc: &Path) -> Vec<String> {
    // In the order that Codex reads them, a later one over an earlier one.
    let mut files = vec![etc.join("config.toml"), codex_home.join("config.toml")];
    files.extend(profile(words).map(|p| codex_home.join(format!("{p}.config.toml"))));
    let mut own = Vec::new();
    for f in files {
        match doc_of(&f) {
            Ok(doc) => own.extend(doc),
            Err(_) => return Vec::new(),
        }
    }
    let feature = |name: &str| {
        own.iter()
            .rev()
            .find_map(|d| is_on(d.get("features")?, name))
    };
    // The second is the old name of the first.
    let hooks = feature("hooks").or_else(|| feature("codex_hooks"));
    if hooks == Some(false) {
        return Vec::new();
    }
    let plugin = feature("plugins") != Some(false) && has_the_plugin(&own);
    if !plugin && !in_hooks_json(codex_home) {
        return Vec::new();
    }
    let mut on = vec!["features.hooks=true".to_string()];
    if plugin {
        on.push("features.plugins=true".into());
        // Codex splits a key at each dot, and reads no quotes in it.
        on.push(format!("plugins.{PLUGIN}.enabled=true"));
    }
    on.into_iter()
        .flat_map(|pair| ["-c".to_string(), pair])
        .collect()
}

/// What the config of the project in `cwd` switches off of derm's gate, for a Codex
/// that you start there yourself.
pub fn off_in_project(cwd: &Path, codex_home: &Path) -> Option<String> {
    let by_plugin = !in_hooks_json(codex_home);
    layer_dirs(cwd).iter().find_map(|dir| {
        let folder = dir.join(".codex");
        if folder == codex_home {
            return None;
        }
        let file = folder.join("config.toml");
        let doc = doc_of(&file).ok()??;
        let off = |name: &str| is_on(doc.get("features")?, name).filter(|on| !on);
        let what = if off("hooks").or_else(|| off("codex_hooks")).is_some() {
            "Codex's hooks"
        } else if !by_plugin {
            return None;
        } else if off("plugins").is_some() {
            "Codex's plugins"
        } else if listed(&doc) == Some(Some(false)) {
            "derm's plugin"
        } else {
            return None;
        };
        Some(format!(
            "{} switches {what} off, and Codex takes it over your own config once you trust the project: a Codex that you start here yourself runs without derm's gate, and derm run codex holds it on",
            file.display()
        ))
    })
}

/// The folders whose `.codex/config.toml` Codex reads as project layers for
/// a chat started in `cwd`: `cwd` and each folder above it up to the nearest
/// one with a `.git` (a folder with `HEAD`, or anything else of that name),
/// Codex's default root marker (`config/src/project_root_markers.rs`,
/// `loader/mod.rs:1687-1722`); `cwd` alone when there is none, as Codex
/// does. derm pins `project_root_markers=[".git"]` on an account's line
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

pub(crate) fn is_root(dir: &Path) -> bool {
    let git = dir.join(".git");
    match std::fs::metadata(&git) {
        Ok(m) if m.is_dir() => git.join("HEAD").exists(),
        Ok(_) => true,
        Err(_) => false,
    }
}

/// The bool `key` in the table `t`.
fn is_on(t: &Item, key: &str) -> Option<bool> {
    t.as_table_like()?.get(key)?.as_bool()
}

/// derm's plugin in `d`: whether it is switched on or off there, if that is said.
fn listed(d: &DocumentMut) -> Option<Option<bool>> {
    let entry = d.get("plugins")?.as_table_like()?.get(PLUGIN)?;
    Some(is_on(entry, "enabled"))
}

/// Whether derm's plugin is listed and not switched off, the last word counting.
fn has_the_plugin(own: &[DocumentMut]) -> bool {
    let entries: Vec<_> = own.iter().filter_map(listed).collect();
    !entries.is_empty() && entries.into_iter().flatten().last() != Some(false)
}

/// Whether derm's gate is in Codex's own hooks file, as `derm connect codex
/// --gate` writes it on Windows.
fn in_hooks_json(codex_home: &Path) -> bool {
    let text = std::fs::read_to_string(codex_home.join("hooks.json")).ok();
    text.and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .is_some_and(|v| crate::watch::register::codex_hooks_gate(&v).is_some())
}

/// The profile that `words` name: `-p work`, `--profile=work`.
fn profile(words: &[String]) -> Option<&str> {
    let mut own = words.iter().map(String::as_str).take_while(|w| *w != "--");
    let mut found = None;
    while let Some(w) = own.next() {
        let named = match w {
            "-p" | "--profile" => own.next(),
            _ if w.starts_with("--") => w.strip_prefix("--profile="),
            _ => w.strip_prefix("-p"),
        };
        found = named.or(found);
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    /// derm's plugin as Codex lists it.
    const ON: &str = "[plugins.\"derm@derm\"]\nenabled = true\n";
    const ALL: [&str; 6] = [
        "-c",
        "features.hooks=true",
        "-c",
        "features.plugins=true",
        "-c",
        "plugins.derm@derm.enabled=true",
    ];

    struct Home(PathBuf);

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl Home {
        fn new(name: &str) -> Home {
            let d = std::env::temp_dir().join(format!("derm-pins-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(d.join("etc")).unwrap();
            Home(d)
        }

        fn put(&self, file: &str, text: &str) -> &Home {
            std::fs::write(self.0.join(file), text).unwrap();
            self
        }

        /// The pairs that `derm run codex -- <line>` passes.
        fn of(&self, line: &str) -> Vec<String> {
            let words: Vec<String> = line.split_whitespace().map(String::from).collect();
            pairs(&words, &self.0, &self.0.join("etc"))
        }
    }

    #[test]
    fn what_your_own_config_has_on_is_held_on() {
        let h = Home::new("on");
        for text in [
            ON.to_string(),
            // Codex reads an entry that says nothing as on.
            "[plugins.\"derm@derm\"]\n".into(),
            format!("[features]\nhooks = true\nplugins = true\n{ON}"),
            // The new name counts over the old one.
            format!("[features]\nhooks = true\ncodex_hooks = false\n{ON}"),
        ] {
            h.put("config.toml", &text);
            assert_eq!(h.of("exec hi"), ALL, "{text}");
        }
    }

    #[test]
    fn what_you_switched_off_is_not_switched_on() {
        let h = Home::new("off");
        for text in [
            "",
            "[plugins.\"other@x\"]\nenabled = true\n",
            "[plugins.\"derm@derm\"]\nenabled = false\n",
            &format!("[features]\nhooks = false\n{ON}"),
            &format!("[features]\ncodex_hooks = false\n{ON}"),
            &format!("[features]\nplugins = false\n{ON}"),
            // Codex does not start with it.
            &format!("[features\n{ON}"),
        ] {
            h.put("config.toml", text);
            assert_eq!(h.of("exec hi"), Vec::<String>::new(), "{text}");
        }
        std::fs::remove_file(h.0.join("config.toml")).unwrap();
        assert_eq!(h.of(""), Vec::<String>::new());
    }

    /// The system's file, yours and a profile's, the later over the earlier one.
    #[test]
    fn your_own_files_count_in_codexs_order() {
        let h = Home::new("order");
        h.put("config.toml", ON);
        h.put("quiet.config.toml", "[features]\nhooks = false\n");
        for line in [
            "-p quiet",
            "exec --profile quiet hi",
            "--profile=quiet",
            "-pquiet",
        ] {
            assert_eq!(h.of(line), Vec::<String>::new(), "{line}");
        }
        // Words of the prompt, and a profile that is not there.
        for line in ["exec -- -p quiet", "exec -p other hi"] {
            assert_eq!(h.of(line), ALL, "{line}");
        }
        h.put("etc/config.toml", "[features]\nplugins = false\n");
        assert_eq!(h.of(""), Vec::<String>::new());
        h.put("config.toml", &format!("[features]\nplugins = true\n{ON}"));
        assert_eq!(h.of(""), ALL);
    }

    #[test]
    fn a_gate_in_codexs_hooks_file_needs_its_hooks_alone() {
        let h = Home::new("file");
        let line = "\"/opt/derm\" hook codex pre";
        let hooks = serde_json::json!({"hooks": {"PreToolUse": [
            {"hooks": [{"type": "command", "command": line}]}
        ]}});
        h.put("hooks.json", &hooks.to_string());
        assert_eq!(h.of(""), &ALL[..2]);
        h.put("config.toml", "[features]\nplugins = false\n");
        assert_eq!(h.of(""), &ALL[..2]);
        h.put("config.toml", "[features]\nhooks = false\n");
        assert_eq!(h.of(""), Vec::<String>::new());
    }

    /// Codex takes `-c` on one side of a command that starts a chat, and the last
    /// of two pairs with one key.
    #[test]
    fn the_pairs_stand_before_your_own_words() {
        let h = Home::new("line");
        h.put("config.toml", ON);
        let held = |words: &[&str]| -> Vec<String> {
            let words: Vec<String> = words.iter().map(|w| w.to_string()).collect();
            let mut plan = Plan {
                program: "codex".into(),
                args: words.clone(),
                ..Plan::default()
            };
            hold(&mut plan, &words, &h.0, &h.0.join("etc"));
            plan.args
        };
        for command in ["exec", "e", "review", "resume", "fork", "app-server"] {
            let line = held(&[command, "-c", "features.hooks=false"]);
            let own = [&[command][..], &ALL, &["-c", "features.hooks=false"]].concat();
            assert_eq!(line, own);
        }
        assert_eq!(held(&[]), ALL);
        assert_eq!(
            held(&["-m", "x", "hi"]),
            [&ALL[..], &["-m", "x", "hi"]].concat()
        );
        assert_eq!(held(&["queue", "hi"]), ["queue", "hi"]);
    }
}
