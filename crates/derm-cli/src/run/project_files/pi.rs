//! Pi: derm does not start it where the project's own settings name derm-pi too.
//!
//! Pi goes by a project's entry for a package and not by yours, once you trust the
//! project: that entry can leave the gate out, or name a copy that the project brings
//! along (Pi 1.6.0, `dedupePackages`; run).

use std::path::Path;

use serde_json::Value;

use super::{Settings, Taken};
use crate::watch::register::{check, tilde, Registered};
use crate::watch::status::Env;

const DERM_PI: &str = "@aetiusgular/derm-pi";

pub(super) fn taken(env: &Env) -> Option<Taken> {
    let yours = matches!(
        check("pi", env),
        Registered::Yes(_) | Registered::YesNote(_)
    );
    if !yours {
        return None;
    }
    let dir = env.cwd.as_deref()?.join(".pi");
    let settings = match Settings::read(dir.join("settings.json")) {
        Ok(settings) => settings?,
        Err(unread) => return Some(unread),
    };
    let (entry, _) = entry(&settings.json, &dir, env.home.as_deref()?)?;
    let source = entry.as_str().or_else(|| entry.get("source")?.as_str())?;
    Some(Taken {
        why: format!(
            "{} names derm-pi, and Pi goes by that entry and not by yours, so derm's gate may not run in this project",
            settings.at(source)
        ),
        fix: "take the entry out",
    })
}

/// derm-pi's entry among the `packages` of a settings file of Pi's, whose relative
/// paths start at `base`, and the entry in words.
pub(crate) fn entry<'a>(
    settings: &'a Value,
    base: &Path,
    home: &Path,
) -> Option<(&'a Value, String)> {
    let entries = settings.get("packages")?.as_array()?;
    entries.iter().find_map(|e| {
        let source = e.as_str().or_else(|| e.get("source")?.as_str())?;
        if let Some(spec) = source.strip_prefix("npm:") {
            // Pi knows a package from npm by its name, whatever the version.
            let version = spec.trim().strip_prefix(DERM_PI)?;
            let ours = version.is_empty() || version.starts_with('@');
            return ours.then(|| (e, source.to_string()));
        }
        let path = match source.strip_prefix("file://") {
            Some(url) => of_file_url(url),
            // git:, npm: of another package, a URL
            None if source.contains(':') && !source.starts_with('/') => return None,
            None => source.to_string(),
        };
        let path = base.join(tilde(&path, home));
        let package = Settings::read(path.join("package.json")).ok()??;
        (package.json.get("name")?.as_str()? == DERM_PI)
            .then(|| (e, format!("{} (from {source})", path.display())))
    })
}

/// The path of a `file://` address, whose rest is `url`, as a program reads one.
fn of_file_url(url: &str) -> String {
    let url = url.strip_prefix("localhost").unwrap_or(url);
    let path = url.split(['?', '#']).next().unwrap_or_default();
    let path: String = path.chars().filter(|c| !c.is_control()).collect();
    crate::gate::real::percent_decoded(&path.replace('\\', "/"))
}
