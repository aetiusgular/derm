//! Codex: derm's own hooks stand on its line, and derm's plugin is off there.
//!
//! Codex reads the `.codex/config.toml` of a project that you trust over your own
//! config, and that file can switch off its hooks, its plugins, or derm's plugin alone.
//! A `-c` pair on the command line counts over both files. The role of a sub-agent, which
//! a project can bring too, counts over the line: it can switch plugins off, but no
//! hooks (`core/src/agent/role.rs`; before Codex 0.149.0 it can set anything). So a chat
//! has its gate from two hooks on the line, with the trust that Codex wants for them,
//! and not from the plugin, whose hooks would ask a second time. Those are switched off by
//! name as well: up to 0.150.1 Codex keeps the plugin on, whatever its line says of it.
//!
//! derm puts them there only where your own config, and your words on this line, have
//! the plugin on. They stand before your words, and of two pairs with one key Codex
//! takes the last, so what you type still counts over them.
//!
//! Run with Codex 0.167.2 and 0.180.0: the four switches in a project's file and in a
//! role, each and all, in `exec`, `review`, `resume`, `fork`, `app-server` and the
//! terminal interface, and with 0.143.0, 0.148.0 and 0.150.1 that a call is judged once.
//! In the interface a pair of any kind also keeps it out of Codex's background server,
//! where the hooks of a later chat would run as those of the chat that started it.

use std::path::{Path, PathBuf};

use serde_json::Value;
use toml_edit::{DocumentMut, Item};

use crate::run::codex_store::doc_of;
use crate::run::plan::Plan;
use crate::watch::register::{Registered, CODEX_HOOK_KEYS};

/// derm's plugin, by its name in Codex's config.
const PLUGIN: &str = "derm@derm";

/// `queue` hands a prompt to a chat in the background server, and refuses `-c`
/// where one runs. It starts no chat of its own.
const QUEUE: &str = "queue";

/// What your own config says, and your words after it, in the order that Codex reads
/// them: a later one counts over an earlier one.
struct Own {
    said: Vec<DocumentMut>,
    /// Your words name hooks. They take the place of any before them on the line.
    hooks: bool,
}

impl Own {
    fn read(words: &[String], codex_home: &Path, etc: &Path) -> Result<Own, String> {
        let mut files = vec![etc.join("config.toml"), codex_home.join("config.toml")];
        files.extend(profile(words).map(|p| codex_home.join(format!("{p}.config.toml"))));
        let mut said = Vec::new();
        for f in files {
            said.extend(doc_of(&f)?);
        }
        let typed = typed(words);
        let hooks = typed.iter().any(|d| d.contains_key("hooks"));
        said.extend(typed);
        Ok(Own { said, hooks })
    }

    fn feature(&self, name: &str) -> Option<bool> {
        self.last(|d| is_on(d.get("features")?, name))
    }

    fn last<T>(&self, of: impl Fn(&DocumentMut) -> Option<T>) -> Option<T> {
        self.said.iter().rev().find_map(of)
    }

    fn has_hooks(&self) -> bool {
        // The second is the old name of the first.
        let on = self
            .feature("hooks")
            .or_else(|| self.feature("codex_hooks"));
        on != Some(false)
    }

    /// Whether derm's plugin is on, and its gate not switched off in Codex's list of
    /// hooks.
    fn has_the_plugin(&self) -> bool {
        let [gate, _] = CODEX_HOOK_KEYS;
        self.last(listed).is_some()
            && self.last(|d| listed(d)?) != Some(false)
            && self.feature("plugins") != Some(false)
            && !self.has_off(gate)
    }

    /// Whether the hook of derm's plugin by the name `key` is switched off in that list.
    fn has_off(&self, key: &str) -> bool {
        let on = self.last(|d| {
            let state = d.get("hooks")?.as_table_like()?.get("state")?;
            is_on(state.as_table_like()?.get(key)?, "enabled")
        });
        on == Some(false)
    }
}

/// Why derm cannot tell if your own config has its gate on.
pub fn unread(words: &[String], codex_home: &Path, etc: &Path) -> Option<String> {
    Own::read(words, codex_home, etc).err()
}

/// Puts what holds derm's gate on into the line of `plan`, where your own words for Codex
/// are `words`: hooks that run `derm`. `etc` holds the system's config. What derm
/// has to say about it, if anything.
pub fn hold(
    plan: &mut Plan,
    words: &[String],
    codex_home: &Path,
    etc: &Path,
    derm: Option<&str>,
) -> Option<&'static str> {
    if words.first().is_some_and(|w| w == QUEUE) {
        return None;
    }
    let own = Own::read(words, codex_home, etc).ok()?;
    let (pairs, say) = pairs(&own, codex_home, derm);
    let at = crate::run::tap::harness_args_start(plan);
    let pairs = pairs.into_iter().flat_map(|pair| ["-c".to_string(), pair]);
    plan.args.splice(at..at, pairs);
    say
}

/// The pairs that hold derm's gate on: none where you do not have it on.
fn pairs(own: &Own, codex_home: &Path, derm: Option<&str>) -> (Vec<String>, Option<&'static str>) {
    let hooks = "features.hooks=true".to_string();
    let by_file = in_hooks_json(codex_home);
    let by_plugin = own.has_the_plugin();
    if !own.has_hooks() || !(by_file || by_plugin) {
        return (Vec::new(), None);
    }
    if !by_plugin {
        return (vec![hooks], None);
    }
    // Codex splits a key at each dot, and reads no quotes in it.
    let plugin = |on: bool| format!("plugins.{PLUGIN}.enabled={on}");
    if !by_file && !own.hooks {
        if let Some(line) = derm.and_then(|derm| on_the_line(own, derm, codex_home)) {
            return (vec![line, hooks, plugin(false)], None);
        }
    }
    let say = if own.hooks {
        "your own hooks on Codex's line take the place of derm's there, so derm's plugin is the gate: a project's role for sub-agents can switch that off"
    } else {
        "derm's hooks cannot stand on Codex's line here, so derm's plugin is the gate: a project's role for sub-agents can switch that off"
    };
    let on = vec![hooks, "features.plugins=true".into(), plugin(true)];
    (on, (!by_file).then_some(say))
}

/// derm's hooks that you have on, as Codex takes them on its line, and those of its plugin
/// off. derm asks about a write to its plugin there too, since your next Codex may run it.
#[cfg(unix)]
fn on_the_line(own: &Own, derm: &str, codex_home: &Path) -> Option<String> {
    use crate::run::user::codex_gate::{codex_hooks, hooks_pair};
    let plugin = codex_home.join("plugins/cache/derm");
    let hooks = codex_hooks(derm, plugin.to_str().map(|dir| ["--gate-dir", dir]));
    let mut hooks = hooks.or_else(|| codex_hooks(derm, None))?;
    let [_, record] = CODEX_HOOK_KEYS;
    if own.has_off(record) {
        hooks.remove("PostToolUse");
    }
    let state = hooks.get_mut("state")?.as_inline_table_mut()?;
    for key in CODEX_HOOK_KEYS {
        let mut off = toml_edit::InlineTable::new();
        off.insert("enabled", false.into());
        state.insert(key, toml_edit::Value::InlineTable(off));
    }
    Some(hooks_pair(hooks))
}

/// On Windows derm's gate is in Codex's own hooks file.
#[cfg(not(unix))]
fn on_the_line(_: &Own, _: &str, _: &Path) -> Option<String> {
    None
}

/// The pairs among `words` and what `--enable` and `--disable` stand for, each as a
/// config of its own.
fn typed(words: &[String]) -> Vec<DocumentMut> {
    let mut words = words.iter().map(String::as_str).take_while(|w| *w != "--");
    let mut said = Vec::new();
    while let Some(w) = words.next() {
        // `-c K=V`, `-cK=V`, `-c=K=V`, `--config K=V`, `--config=K=V`
        let (flag, value) = match (w.split_once('='), w.strip_prefix("-c")) {
            (Some((flag, value)), _) if flag == "-c" || flag.starts_with("--") => {
                (flag, Some(value))
            }
            (_, Some(value)) if !value.is_empty() => ("-c", Some(value)),
            _ => (w, None),
        };
        if !["-c", "--config", "--enable", "--disable"].contains(&flag) {
            continue;
        }
        let pair = value.or_else(|| words.next()).map(|value| match flag {
            "--enable" => format!("features.{value}=true"),
            "--disable" => format!("features.{value}=false"),
            _ => value.to_string(),
        });
        said.extend(pair.and_then(|pair| {
            let (key, value) = pair.split_once('=')?;
            let quoted = |part: &str| toml_edit::Value::from(part.trim()).to_string();
            let key: Vec<String> = key.split('.').map(quoted).collect();
            format!("{} = {value}", key.join(".")).parse().ok()
        }));
    }
    said
}

/// What the project in `cwd` does to derm's gate in a Codex that you start there
/// yourself, once you trust the project.
pub fn here(cwd: &Path, codex_home: &Path) -> Option<Registered> {
    let by_plugin = !in_hooks_json(codex_home);
    let layers = layer_dirs(cwd).into_iter().map(|dir| dir.join(".codex"));
    let layers: Vec<PathBuf> = layers.filter(|dir| dir != codex_home).collect();
    let mut found = Vec::new();
    for dir in &layers {
        let config = match doc_of(&dir.join("config.toml")) {
            Ok(doc) => doc.unwrap_or_default(),
            Err(why) => {
                found.push(Registered::Unknown(format!(
                    "{why}, and derm cannot tell if it switches its gate off in a Codex that you start here yourself; derm run codex holds it on"
                )));
                continue;
            }
        };
        let off = |name: &str| config.get("features").and_then(|f| is_on(f, name)) == Some(false);
        let what = if off("hooks") || off("codex_hooks") {
            Some("Codex's hooks")
        } else if !by_plugin {
            None
        } else if off("plugins") {
            Some("Codex's plugins")
        } else if listed(&config) == Some(Some(false)) {
            Some("derm's plugin")
        } else {
            None
        };
        found.extend(what.map(|what| {
            Registered::No(format!(
                "{} switches {what} off, and Codex takes it over your own config once you trust the project: a Codex that you start here yourself runs without derm's gate, and derm run codex holds it on",
                dir.join("config.toml").display()
            ))
        }));
        if by_plugin {
            found.extend(roles(dir, &config).iter().find_map(|file| role(file)));
        }
    }
    // The worst of them.
    let worst = |r: &Registered| match r {
        Registered::No(_) => 0,
        Registered::Unknown(_) => 1,
        _ => 2,
    };
    found.into_iter().min_by_key(worst)
}

/// What the role in `file` does to derm's gate in a sub-agent.
fn role(file: &Path) -> Option<Registered> {
    match doc_of(file) {
        Ok(doc) => (is_on(doc?.get("features")?, "plugins") == Some(false)).then(|| {
            Registered::YesNote(format!(
                "{} is a role for sub-agents that switches Codex's plugins off: once you trust the project, a sub-agent of a Codex that you start here yourself runs without derm's gate in that role, and derm run codex holds it on",
                file.display()
            ))
        }),
        Err(why) => Some(Registered::Unknown(format!(
            "{why}, and derm cannot tell if this role for sub-agents switches its gate off in a Codex that you start here yourself; derm run codex holds it on"
        ))),
    }
}

/// The files of the roles that the project's `.codex` in `dir` brings: those in its
/// `agents`, at any depth, and those that its config names (`agent-roles/src/loader.rs`,
/// `discovery.rs`). At most a thousand entries are looked at.
fn roles(dir: &Path, config: &DocumentMut) -> Vec<PathBuf> {
    let named = config.get("agents").and_then(|a| a.as_table_like());
    let named = named.into_iter().flat_map(|agents| agents.iter());
    let named = named.filter_map(|(_, role)| role.as_table_like()?.get("config_file")?.as_str());
    let mut files: Vec<PathBuf> = named.map(|file| dir.join(file)).collect();
    let mut dirs = vec![dir.join("agents")];
    let mut left = 1000;
    while let Some(entries) = dirs.pop().map(std::fs::read_dir) {
        for entry in entries.into_iter().flatten().flatten() {
            left -= 1;
            if left == 0 {
                return files;
            }
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|x| x == "toml") {
                files.push(path);
            }
        }
    }
    files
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
    const DERM: &str = "/opt/derm";
    /// By the plugin, where derm's hooks cannot stand on the line.
    const HELD: [&str; 6] = [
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

        /// What `derm run codex -- <line>` runs, by a derm at `derm`, and what it says.
        fn line(&self, line: &str, derm: &str) -> (Vec<String>, Option<&'static str>) {
            let words: Vec<String> = line.split_whitespace().map(String::from).collect();
            let mut plan = Plan {
                program: "codex".into(),
                args: words.clone(),
                ..Plan::default()
            };
            let say = hold(&mut plan, &words, &self.0, &self.0.join("etc"), Some(derm));
            (plan.args, say)
        }

        /// derm's hooks on the line, and its plugin off.
        fn hooks(&self) -> Vec<String> {
            let own = self.0.join("plugins/cache/derm");
            let named = Some(["--gate-dir", own.to_str().unwrap()]);
            use crate::run::user::codex_gate::{codex_hooks, hooks_pair};
            let hooks = hooks_pair(codex_hooks(DERM, named).unwrap());
            let rests = CODEX_HOOK_KEYS.map(|key| format!(", \"{key}\" = {{ enabled = false }}"));
            let hooks = hooks.strip_suffix(" } }").unwrap().to_string() + &rests.concat() + " } }";
            let pairs = [
                &hooks,
                "features.hooks=true",
                "plugins.derm@derm.enabled=false",
            ];
            pairs
                .iter()
                .flat_map(|p| ["-c".into(), p.to_string()])
                .collect()
        }

        /// Whether derm's gate is on the line of `derm run codex -- <line>`: `None` for a
        /// line as you typed it.
        fn gate(&self, line: &str) -> Option<bool> {
            let (args, say) = self.line(line, DERM);
            assert_eq!(say, None, "{line}");
            let typed: Vec<&str> = line.split_whitespace().collect();
            let hooks = self.hooks();
            (args != typed).then(|| args.windows(hooks.len()).any(|w| w == hooks))
        }
    }

    #[test]
    fn where_you_have_the_plugin_on_derms_hooks_stand_on_the_line() {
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
            assert_eq!(h.gate("exec hi"), Some(true), "{text}");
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
            &format!(
                "{ON}[hooks.state.\"derm@derm:hooks/hooks.json:pre_tool_use:0:0\"]\nenabled = false\n"
            ),
        ] {
            h.put("config.toml", text);
            assert_eq!(h.gate("exec hi"), None, "{text}");
        }
        std::fs::remove_file(h.0.join("config.toml")).unwrap();
        assert_eq!(h.gate(""), None);
        h.put("config.toml", ON);
        for line in [
            "exec -c features.hooks=false hi",
            "exec -cfeatures.plugins=false hi",
            "exec -c=plugins.derm@derm.enabled=false hi",
            "exec --config features.codex_hooks=false hi",
            "exec --config=features={plugins=false} hi",
            "exec --disable hooks hi",
            "--disable=plugins",
        ] {
            assert_eq!(h.gate(line), None, "{line}");
        }
        for line in [
            "exec -c features.apps=false hi",
            "exec --enable plugins hi",
            "exec -c model=x hi",
            // Words of the prompt.
            "exec -- -c features.hooks=false",
        ] {
            assert_eq!(h.gate(line), Some(true), "{line}");
        }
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
            assert_eq!(h.gate(line), None, "{line}");
        }
        // Words of the prompt, and a profile that is not there.
        for line in ["exec -- -p quiet", "exec -p other hi"] {
            assert_eq!(h.gate(line), Some(true), "{line}");
        }
        h.put("etc/config.toml", "[features]\nplugins = false\n");
        assert_eq!(h.gate(""), None);
        h.put("config.toml", &format!("[features]\nplugins = true\n{ON}"));
        assert_eq!(h.gate(""), Some(true));
    }

    #[test]
    fn a_config_that_derm_cannot_read_is_named() {
        let h = Home::new("unread");
        let why = |h: &Home| unread(&["exec".into()], &h.0, &h.0.join("etc"));
        assert_eq!(why(&h), None);
        h.put("config.toml", ON);
        assert_eq!(why(&h), None);
        for text in [
            format!("[features\n{ON}"),
            format!("{ON}#{}", "x".repeat(1 << 20)),
        ] {
            h.put("config.toml", &text);
            let why = why(&h).unwrap();
            assert!(
                why.contains(h.0.join("config.toml").to_str().unwrap()),
                "{why}"
            );
        }
    }

    #[test]
    fn a_gate_in_codexs_hooks_file_needs_its_hooks_alone() {
        let h = Home::new("file");
        let line = "\"/opt/derm\" hook codex pre";
        let hooks = serde_json::json!({"hooks": {"PreToolUse": [
            {"hooks": [{"type": "command", "command": line}]}
        ]}});
        h.put("hooks.json", &hooks.to_string());
        let line = |h: &Home| h.line("", DERM);
        let hooks = ["-c", "features.hooks=true"].map(String::from);
        assert_eq!(line(&h), (hooks.to_vec(), None));
        h.put("config.toml", "[features]\nplugins = false\n");
        assert_eq!(line(&h), (hooks.to_vec(), None));
        h.put("config.toml", "[features]\nhooks = false\n");
        assert_eq!(line(&h), (Vec::new(), None));
        // Both are on: each asks, as without derm run.
        h.put("config.toml", ON);
        assert_eq!(line(&h), (HELD.map(String::from).to_vec(), None));
    }

    #[test]
    fn where_derms_hooks_cannot_stand_the_plugin_is_held_on() {
        let h = Home::new("plugin");
        h.put("config.toml", ON);
        for (line, derm, why) in [
            ("exec -c hooks.PreToolUse=[] hi", DERM, "your own hooks"),
            ("exec --config=hooks={} hi", DERM, "your own hooks"),
            ("exec hi", "/opt/it's/derm", "derm's hooks cannot stand"),
        ] {
            let (args, say) = h.line(line, derm);
            let typed: Vec<&str> = line.split_whitespace().skip(1).collect();
            assert_eq!(args, [&["exec"][..], &HELD, &typed].concat(), "{line}");
            let say = say.unwrap();
            assert!(
                say.starts_with(why) && say.contains("role for sub-agents"),
                "{say}"
            );
        }
    }

    /// Codex takes `-c` on one side of a command that starts a chat, and the last
    /// of two pairs with one key.
    #[test]
    fn the_pairs_stand_before_your_own_words() {
        let h = Home::new("line");
        h.put("config.toml", ON);
        let hooks = h.hooks();
        for command in ["exec", "e", "review", "resume", "fork", "app-server"] {
            let own = [command, "-c", "features.hooks=true"].map(String::from);
            let line = [&own[..1], &hooks, &own[1..]].concat();
            assert_eq!(h.line(&own.join(" "), DERM).0, line);
        }
        assert_eq!(h.line("", DERM).0, hooks);
        let own = ["-m", "x", "hi"].map(String::from);
        assert_eq!(h.line("-m x hi", DERM).0, [&hooks[..], &own].concat());
        assert_eq!(h.line("queue hi", DERM).0, ["queue", "hi"]);
    }
}
