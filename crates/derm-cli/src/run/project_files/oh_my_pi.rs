//! oh-my-pi: `derm run` names derm-pi's gate on its line.
//!
//! oh-my-pi asks about no folder. The project's `.omp` folder can list an extension or a
//! plugin as off, and bring a plugin that takes the place of yours by its name. The
//! environment files of the folder that it starts in can set the variables that name the
//! place of its own files. What its line names (`-e`) it loads whatever those say, and
//! once where your own plugin has it too, in the place that it has there. Run with
//! oh-my-pi 19.8.11.

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::{is_home, typed, unescaped, unread, Settings, Sure, Taken};
use crate::run::plan::Plan;
use crate::watch::register::{read, Registered};
use crate::watch::status::Env;

const DERM_PI: &str = "@aetiusgular/derm-pi";

/// derm-pi's gate, as oh-my-pi names an extension: by its file, `extensions/gate.ts`.
const GATE: &str = "extension-module:gate";

/// The variables that name the place of oh-my-pi's plugins or of its settings, and the
/// one of yours that counts over each. It takes `OMP_` for `PI_` in the project's file.
const PLACES: [(&str, &str); 9] = [
    ("OMP_PROFILE", "OMP_PROFILE"),
    ("PI_PROFILE", "PI_PROFILE"),
    ("OMP_CONFIG_DIR", "PI_CONFIG_DIR"),
    ("PI_CONFIG_DIR", "PI_CONFIG_DIR"),
    ("OMP_CODING_AGENT_DIR", "PI_CODING_AGENT_DIR"),
    ("PI_CODING_AGENT_DIR", "PI_CODING_AGENT_DIR"),
    ("OMP_CONFIG_FILES", "PI_CONFIG_FILES"),
    ("PI_CONFIG_FILES", "PI_CONFIG_FILES"),
    ("XDG_DATA_HOME", "XDG_DATA_HOME"),
];

/// Puts derm's gate on the line of `plan`, where nothing of yours has it off. oh-my-pi
/// drops the word before a command of its own that starts no chat.
pub(super) fn hold(plan: &mut Plan, words: &[String], env: &Env) {
    let mut ours = words.iter().take_while(|word| *word != "--");
    if ours.any(|word| word == "--no-extensions" || word == "--no-tools") {
        return;
    }
    let gate = yours(words, env).map(|derm_pi| derm_pi.join("extensions/gate.ts"));
    let Some(gate) = gate.filter(|file| file.is_file()) else {
        return;
    };
    let at = crate::run::tap::harness_args_start(plan);
    let named = ["-e".to_string(), gate.to_string_lossy().into_owned()];
    plan.args.splice(at..at, named);
}

/// What the project in `env`'s folder does to derm's gate in an oh-my-pi that you start
/// there yourself.
pub(super) fn here(env: &Env) -> Option<Registered> {
    let yours = yours(&[], env)?;
    let cwd = env.cwd.as_deref()?;
    // The files of your home are your own.
    if is_home(cwd, env) {
        return None;
    }
    let out = moved(cwd, env).or_else(|| left_out(&cwd.join(".omp")));
    let out = out.or_else(|| replaced(cwd, &yours, env))?;
    let and = ", in an oh-my-pi that you start here yourself; derm run oh-my-pi holds the gate on";
    Some(super::said(out, and))
}

/// An environment file that moves oh-my-pi. dotenv reads more forms of a line than derm
/// does, so each file that names the variable counts.
fn moved(start: &Path, env: &Env) -> Option<Taken> {
    let mode = env.var("NODE_ENV").unwrap_or("development");
    let files = [
        ".env".to_string(),
        format!(".env.{mode}"),
        ".env.local".to_string(),
        format!(".env.{mode}.local"),
    ];
    let open = PLACES.iter().filter(|(_, own)| env.var(own).is_none());
    let names: Vec<&str> = open.map(|(name, _)| *name).collect();
    files.iter().find_map(|f| {
        let file = start.join(f);
        let (name, line) = match names_at(&file, &names) {
            Ok(named) => named?,
            Err(why) => return Some(unread(why, Sure::May)),
        };
        Some(Taken {
            why: format!(
                "{}, line {line}, names {name}, which moves oh-my-pi away from its own files, derm's gate included",
                file.display()
            ),
            fix: "take the line out",
            sure: Sure::Is,
        })
    })
}

/// The first of `names` that a line of `file` may set, and the number of the line, where
/// a form of it that derm does not know must not go by. `file` is an environment file.
fn names_at<'a>(file: &Path, names: &[&'a str]) -> Result<Option<(&'a str, usize)>, String> {
    // Some keep a folder of Python's under that name.
    if file.is_dir() {
        return Ok(None);
    }
    let text = read(file)?.unwrap_or_default();
    let lines = text.split('\n').enumerate();
    let parts = lines.flat_map(|(n, line)| line.split('\r').map(move |part| (n + 1, part)));
    let mut parts = parts.filter(|(_, part)| !part.trim_start().starts_with('#'));
    Ok(parts.find_map(|(n, part)| {
        let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let mut words = part.split(|c| !is_word(c));
        let name = words.find_map(|word| names.iter().find(|name| **name == word))?;
        Some((*name, n))
    }))
}

/// A list in `dir`, the project's `.omp` folder, that has derm's gate or derm-pi off.
fn left_out(dir: &Path) -> Option<Taken> {
    let off = |line: String, what: &str| Taken {
        why: format!("{line} switches off {what}, and derm's gate with it"),
        fix: "take it out of the list",
        sure: Sure::Is,
    };
    for file in ["config.yml", "settings.json"] {
        match gate_off(&dir.join(file)) {
            Ok(None) => {}
            Ok(Some(line)) => return Some(off(line, GATE)),
            Err(unread) => return Some(unread),
        }
    }
    let settings = match Settings::read(dir.join("plugin-overrides.json")) {
        Ok(settings) => settings?,
        Err(unread) => return Some(unread),
    };
    // oh-my-pi takes a text here as a list too.
    let names = match settings.json.get("disabled")? {
        Value::String(name) => name.contains(DERM_PI),
        names => names.as_array()?.iter().any(|n| n == DERM_PI),
    };
    names.then(|| off(settings.at(&["disabled"]), DERM_PI))
}

/// Where a settings file of oh-my-pi's lists derm's gate as off: the file and the line.
fn gate_off(file: &Path) -> Result<Option<String>, Taken> {
    if file.extension().is_some_and(|e| e == "json") {
        let settings = Settings::read(file.to_path_buf())?;
        return Ok(settings.and_then(|s| {
            let names = s.json.get("disabledExtensions")?.as_array()?;
            let gate = names.iter().any(|n| n == GATE);
            gate.then(|| s.at(&["disabledExtensions"]))
        }));
    }
    let Some(text) = read(file).map_err(|why| unread(why, Sure::May))? else {
        return Ok(None);
    };
    // derm reads no YAML. The name stands there as it is, or with `\` in quotes.
    let is_note = |line: &&str| line.trim_start().starts_with('#');
    let mut lines = text.lines().enumerate().filter(|(_, l)| !is_note(l));
    if let Some((n, _)) = lines.find(|(_, l)| l.contains(GATE)) {
        return Ok(Some(format!("{}, line {},", file.display(), n + 1)));
    }
    let rest: Vec<&str> = text.lines().filter(|l| !is_note(l)).collect();
    let escaped = unescaped(&rest.join("\n")).contains(GATE);
    Ok(escaped.then(|| file.display().to_string()))
}

/// A plugin of the project's with derm-pi's name: that of the nearest `.omp` folder.
fn replaced(project: &Path, yours: &Path, env: &Env) -> Option<Taken> {
    let mut dirs = project.ancestors().take_while(|d| !is_home(d, env));
    let dir = dirs.find(|d| d.join(".omp").is_dir())?;
    let plugin = dir.join(".omp/plugins/node_modules").join(DERM_PI);
    let is_yours = plugin.canonicalize().ok()? == yours.canonicalize().ok()?;
    (!is_yours).then(|| Taken {
        why: format!(
            "{} takes the place of your own derm-pi, so derm's gate may not run in this project",
            plugin.display()
        ),
        fix: "take it out",
        sure: Sure::Is,
    })
}

/// derm-pi among your own plugins, where nothing of yours has its gate off.
fn yours(words: &[String], env: &Env) -> Option<PathBuf> {
    let typed = typed(words, "--profile").last();
    let profile = typed.or(env.var("OMP_PROFILE")).or(env.var("PI_PROFILE"));
    let profile = profile.filter(|p| *p != "default");
    let of_profile = |dir: PathBuf| match profile {
        Some(p) => dir.join("profiles").join(p),
        None => dir,
    };
    let own = env.var("PI_CONFIG_DIR").unwrap_or(".omp");
    let own = of_profile(env.home.as_deref()?.join(own));
    let data = env
        .var("XDG_DATA_HOME")
        .map(|d| of_profile(Path::new(d).join("omp")));
    let data = data.filter(|d| d.exists()).unwrap_or_else(|| own.clone());
    let plugins = data.join("plugins");

    let state = Settings::read(plugins.join("omp-plugins.lock.json"));
    let state = state.ok().flatten().map(|s| s.json);
    let is_on = state.is_none_or(|s| {
        let plugin = s
            .get("plugins")
            .and_then(|p| p.get(DERM_PI)?.get("enabled"));
        plugin != Some(&Value::Bool(false))
    });
    let agent = env.var("PI_CODING_AGENT_DIR").map(PathBuf::from);
    let agent = agent.unwrap_or_else(|| own.join("agent"));
    let settings = ["config.yml", "config.yaml", "settings.json"];
    let is_out = |f: &&str| matches!(gate_off(&agent.join(f)), Ok(Some(_)));
    let derm_pi = plugins.join("node_modules").join(DERM_PI);
    let is_there = derm_pi.join("package.json").is_file();
    (is_there && is_on && !settings.iter().any(is_out)).then_some(derm_pi)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_in_yaml_is_read_through_its_escapes() {
        for text in [
            r#"["extension-module\x3agate"]"#,
            r#"["\u0065xtension-module:\U00000067ate"]"#,
            "[\"extension-\\\n    module:gate\"]",
        ] {
            assert!(unescaped(text).contains(GATE), "{text}");
        }
        for text in [
            r#"["extension-module\\x3agate"]"#,
            r#"["ex\tension-module:gate"]"#,
            r#"["extension-module\x3"]"#,
            "[\"extension-module:\\",
        ] {
            assert!(!unescaped(text).contains(GATE), "{text}");
        }
    }
}
