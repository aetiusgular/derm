//! Pi: `derm run` names derm's gate on Pi's line.
//!
//! Once you trust a project, Pi goes by the packages and extensions that its
//! `.pi/settings.json` names over yours, and they can leave out the gate of your own
//! derm-pi: at the start, or in a later session of the chat. What the line names (`-e`)
//! Pi loads whatever a project says, and before every other extension. There the gate
//! would judge a call before the extensions that change one, and lets none of them change
//! it after. So the line names derm-pi's `hold.ts`, which judges only in a session whose
//! project names packages or extensions, and the gate itself where this project does so
//! already (Pi 1.6.0 and 1.11.0; run).

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::{Settings, Taken};
use crate::run::plan::Plan;
use crate::watch::register::{tilde, Registered};
use crate::watch::status::Env;

const DERM_PI: &str = "@aetiusgular/derm-pi";

/// Pi's own commands, which it knows by the first word on its line.
const COMMANDS: [&str; 8] = [
    "auth",
    "config",
    "install",
    "list",
    "mcp",
    "remove",
    "uninstall",
    "update",
];

/// Puts what holds derm's gate on into the line of `plan`, where your own words for Pi
/// are `words`. What derm has to say about it, if anything.
pub(super) fn hold(plan: &mut Plan, words: &[String], env: &Env) -> Option<String> {
    let none = |w: &String| w == "--no-extensions" || w == "-ne";
    let own_command = words
        .first()
        .is_some_and(|w| COMMANDS.contains(&w.as_str()));
    if own_command || words.iter().take_while(|w| *w != "--").any(none) {
        return None;
    }
    let settings = settings(env).ok()??;
    let own = entry(
        &settings.json,
        settings.file.parent()?,
        env.home.as_deref()?,
    )?;
    if own.loads("gate.ts") == Some(false) {
        return None;
    }
    let file = |name: &str| own.folder.join("extensions").join(name);
    let project = goes_first(env.cwd.as_deref()?);
    let mut names = vec![file("hold.ts")];
    let mut say = None;
    let later = "so derm's gate goes before every extension in this chat, and one of yours that changes a call cannot";
    if !names[0].is_file() {
        say = Some(format!("your derm-pi is from an earlier release, {later}: install this release's (docs/install/agents.md)"));
    } else if let Some(project) = project {
        say = Some(format!("{project}, {later}"));
    }
    if say.is_some() {
        names = vec![file("gate.ts")];
        // The gate's record goes by it.
        names.extend((own.loads("emitter.ts") != Some(false)).then(|| file("emitter.ts")));
    }
    names.retain(|f| f.is_file());
    let at = crate::run::tap::harness_args_start(plan);
    let named = names.iter().map(|f| f.to_string_lossy().into_owned());
    plan.args
        .splice(at..at, named.flat_map(|f| ["-e".to_string(), f]));
    say.filter(|_| !names.is_empty())
}

/// Why derm cannot tell if your own settings have its gate on.
pub(super) fn unread(env: &Env) -> Option<Taken> {
    settings(env).err()
}

/// Your own settings of Pi's.
fn settings(env: &Env) -> Result<Option<Settings>, Taken> {
    let Some(home) = env.home.as_deref() else {
        return Ok(None);
    };
    let agent = env.var("PI_CODING_AGENT_DIR");
    let agent = agent.map_or_else(|| home.join(".pi/agent"), |d| tilde(d, home));
    Settings::read(agent.join("settings.json"))
}

/// Why the gate goes first in the project in `cwd`, if it does: its settings name what Pi
/// loads, or may.
fn goes_first(cwd: &Path) -> Option<String> {
    let file = cwd.join(".pi/settings.json");
    let Ok(settings) = Settings::read(file.clone()) else {
        return Some(format!("derm cannot read {}", file.display()));
    };
    let settings = settings?.json;
    let mut names = ["packages", "extensions"].iter();
    names
        .any(|name| settings.get(name).is_some())
        .then(|| format!("{} names packages or extensions", file.display()))
}

/// What the settings of the project in `env`'s folder do to derm's gate in a Pi that you
/// start there yourself, once you trust the project.
///
/// Pi goes by the project's entry for a package, and not by yours, where both name the
/// same folder or the same name at npm (`dedupePackages`). Of two entries that lead to
/// one file it goes by the project's as well, a switched-off one too (`toResolvedPaths`).
/// Another copy of derm-pi leaves yours alone.
pub(super) fn here(env: &Env) -> Option<Registered> {
    let (home, dir) = (env.home.as_deref()?, env.cwd.as_deref()?.join(".pi"));
    let own = settings(env).ok()??;
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let file = dir.join("settings.json");
    if real(&file) == real(&own.file) {
        return None;
    }
    let and = "in a Pi that you start here yourself once you trust the project, and derm run pi holds it on";
    let project = match Settings::read(file) {
        Ok(settings) => settings?,
        Err(unread) => return Some(Registered::Unknown(format!("{} {and}", unread.why))),
    };
    let unknown = |word: &str, what: &str| {
        let at = project.at(&[word]);
        Some(Registered::Unknown(format!(
            "{at} {what}, and derm cannot tell if that leaves derm's gate out {and}"
        )))
    };
    let yours = entry(&own.json, own.file.parent()?, home)?;
    let lists = |key: &str| project.json.get(key).and_then(Value::as_array);
    for said in lists("packages").into_iter().flatten() {
        let one = serde_json::json!({ "packages": [said] });
        let source = said.as_str().or_else(|| said.get("source")?.as_str());
        let Some(source) = source else { continue };
        let Some(derms) = entry(&one, &dir, home) else {
            // A package from npm holds no link to a file of yours.
            if !source.starts_with("npm:") && takes_some(said) {
                return unknown(source, "takes some files of a package");
            }
            continue;
        };
        let same = match (derms.npm, yours.npm) {
            (true, true) => true,
            _ => real(&derms.folder) == real(&yours.folder),
        };
        if !same {
            continue;
        }
        match derms.loads("gate.ts") {
            Some(false) => {
                return Some(Registered::No(format!(
                    "{} names derm-pi without its gate, and Pi goes by that entry and not by yours: derm's gate does not run {and}",
                    project.at(&[source])
                )))
            }
            Some(true) if !derms.npm => {}
            Some(true) => return unknown(source, "has Pi run the project's copy of derm-pi"),
            None => return unknown(source, "takes some files of derm-pi"),
        }
    }
    let out = lists("extensions")?.iter().filter_map(Value::as_str);
    let out = out.clone().find(|e| e.starts_with(['-', '!']))?;
    unknown(out, "leaves some extensions out")
}

/// Whether an entry for a package says which of its extensions Pi takes.
fn takes_some(entry: &Value) -> bool {
    entry.get("extensions").is_some() || entry.get("autoload") == Some(&Value::Bool(false))
}

/// An entry for derm-pi among the `packages` of a settings file of Pi's.
pub(crate) struct Entry<'a> {
    said: &'a Value,
    /// The entry in words.
    pub shown: String,
    folder: PathBuf,
    npm: bool,
}

/// derm-pi's entry among the `packages` of a settings file of Pi's, whose relative
/// paths start at `base`.
pub(crate) fn entry<'a>(settings: &'a Value, base: &Path, home: &Path) -> Option<Entry<'a>> {
    let entries = settings.get("packages")?.as_array()?;
    entries.iter().find_map(|said| {
        let source = said.as_str().or_else(|| said.get("source")?.as_str())?;
        if let Some(spec) = source.strip_prefix("npm:") {
            // Pi knows a package from npm by its name, whatever the version.
            let version = spec.trim().strip_prefix(DERM_PI)?;
            let ours = version.is_empty() || version.starts_with('@');
            return ours.then(|| Entry {
                said,
                shown: source.to_string(),
                folder: base.join("npm/node_modules").join(DERM_PI),
                npm: true,
            });
        }
        let path = match source.strip_prefix("file://") {
            Some(url) => of_file_url(url),
            // git:, npm: of another package, a URL
            None if source.contains(':') && !source.starts_with('/') => return None,
            None => source.to_string(),
        };
        let folder = base.join(tilde(&path, home));
        let package = Settings::read(folder.join("package.json")).ok()??;
        (package.json.get("name")?.as_str()? == DERM_PI).then(|| Entry {
            said,
            shown: format!("{} (from {source})", folder.display()),
            folder,
            npm: false,
        })
    })
}

impl Entry<'_> {
    /// Whether Pi loads derm's gate by this entry.
    pub fn loads_the_gate(&self) -> Option<bool> {
        self.loads("gate.ts")
    }

    /// Whether Pi loads the extension `file` of derm-pi's by this entry, which may say
    /// what Pi takes of the package (Pi 1.6.0, `applyPackageFilter`; run). `None`: derm
    /// cannot tell.
    fn loads(&self, file: &str) -> Option<bool> {
        let path = format!("extensions/{file}");
        let all = self.said.get("autoload") != Some(&Value::Bool(false));
        let Some(names) = self.said.get("extensions") else {
            return Some(all);
        };
        let names: Option<Vec<&str>> = names.as_array()?.iter().map(Value::as_str).collect();
        let names = names.filter(|_| all)?;
        let out = |n: &&str| {
            n.strip_prefix('-')
                .is_some_and(|n| n.strip_prefix("./").unwrap_or(n) == path)
        };
        if names.is_empty() || names.iter().any(out) {
            return Some(false);
        }
        // derm reads paths in the package here, and no patterns.
        let is_path = |n: &&str| {
            let n = n.trim_start_matches(['-', '+', '!']);
            !n.starts_with(['/', '.', '~']) && !n.contains(['*', '?', '[', '{', '(', '\\'])
        };
        if !names.iter().all(is_path) {
            return None;
        }
        if names.iter().any(|n| n.strip_prefix('+') == Some(&path)) {
            return Some(true);
        }
        let is_it = |n: &str| n == path || n == file;
        let mut wanted = names
            .iter()
            .filter(|n| !n.starts_with(['-', '+', '!']))
            .peekable();
        let wanted = wanted.peek().is_none() || wanted.any(|n| is_it(n));
        let mut excluded = names.iter().filter_map(|n| n.strip_prefix('!'));
        Some(wanted && !excluded.any(is_it))
    }
}

/// The path of a `file://` address, whose rest is `url`, as a program reads one.
fn of_file_url(url: &str) -> String {
    let url = url.strip_prefix("localhost").unwrap_or(url);
    let path = url.split(['?', '#']).next().unwrap_or_default();
    let path: String = path.chars().filter(|c| !c.is_control()).collect();
    crate::gate::real::percent_decoded(&path.replace('\\', "/"))
}
