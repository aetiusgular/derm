//! The code that root's Pi settings have an agent account's chats load: the
//! entries of `packages` and `extensions` in `/etc/derm/pi-agent/settings.json`
//! (`landlock::setup::pi_agent_dir`). Pi 1.6.0 runs it in its own process, the
//! one that reads the account's sign-in, so each entry is the full path of a
//! copy that only root can change, or the chat does not start.
//!
//! derm goes by the path alone. A name, which Pi or npm would look up, and a
//! path from the home (`~`) or from Pi's own folder are not taken, a link on
//! the way neither. Skills, prompts and themes are text and stay as written.

use serde_json::{Map, Value};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Whether Pi may start with the settings `o`, which are `file`'s: `Err` holds
/// the first entry that is not `trusted`'s alone, why, and what to write. Its
/// folders are looked at up to `from`.
pub(crate) fn check(
    o: &Map<String, Value>,
    file: &Path,
    from: &Path,
    trusted: u32,
) -> Result<(), String> {
    let refused = |what: String, instead: String| {
        format!(
            "{} {what}. Pi runs this code in its own process, so on an agent account each package and extension is a copy that only root can change, named by its full path. {instead}, and start the chat again",
            file.display()
        )
    };
    for key in ["packages", "extensions"] {
        let list = match o.get(key) {
            None | Some(Value::Null) => continue,
            Some(Value::Array(l)) => l,
            Some(_) => {
                return Err(refused(
                    format!("has {key} that is no list"),
                    "Make it one".into(),
                ))
            }
        };
        for v in list {
            // `docs/packages.md`: a package is a source, or an object with one.
            let source = v.get("source").filter(|_| key == "packages").unwrap_or(v);
            let Some(entry) = source.as_str() else {
                let what = format!("has {v} in its list of {key}");
                return Err(refused(what, "Write a full path there".into()));
            };
            // Of the extensions a pattern only picks among those that the
            // others name (`core/package-manager.js`, resolveLocalEntries).
            let pattern = entry.starts_with(['!', '+', '-']) || entry.contains(['*', '?']);
            if key == "extensions" && pattern {
                continue;
            }
            roots_alone(entry, from, trusted)
                .map_err(|(why, instead)| refused(format!("names {entry:?}, {why}"), instead))?;
        }
    }
    Ok(())
}

/// `Err` holds why `entry` is not `trusted`'s alone, and what to do.
fn roots_alone(entry: &str, from: &Path, trusted: u32) -> Result<(), (String, String)> {
    let at = Path::new(entry);
    if !at.is_absolute() {
        let instead = match entry.strip_prefix("npm:") {
            Some(spec) => {
                // `name@version` or `@scope/name@version`.
                let end = spec.char_indices().skip(1).find(|(_, c)| *c == '@');
                let name = &spec[..end.map_or(spec.len(), |(i, _)| i)];
                // The version root chose, not the latest; and no install script
                // of a package runs as root on this advice.
                let spec = crate::agents::quote(spec);
                format!("Install it as root (sudo npm install -g --ignore-scripts --prefix /usr/local {spec}), name \"/usr/local/lib/node_modules/{name}\"")
            }
            None => "Put a copy where only root can change it, name it by its full path".into(),
        };
        return Err(("which is not a full path".into(), instead));
    }
    let put_there = || "Put it there, or take the entry out".to_string();
    let real = std::fs::canonicalize(at)
        .map_err(|e| (format!("and derm cannot open it: {e}"), put_there()))?;
    if real != at {
        let real = real.display();
        return Err((
            format!("which is not its real path ({real})"),
            format!("Name \"{real}\""),
        ));
    }
    // What a file of an extension imports lies beside it.
    let folder = match real.is_dir() {
        true => real.as_path(),
        false => real.parent().unwrap_or(from),
    };
    let open = |why: String| {
        let d = folder.display();
        (
            format!("and {why}"),
            format!("Make it root's alone (sudo chown -R root:root {d} && sudo chmod -R go-w {d}), and each folder above it"),
        )
    };
    for p in real.ancestors().filter(|p| p.starts_with(from)) {
        closed(p, folder, trusted).map_err(open)?;
    }
    let (mut stack, mut seen) = (vec![(folder.to_path_buf(), 0)], 0);
    while let Some((d, depth)) = stack.pop() {
        for e in std::fs::read_dir(&d).map_err(|e| open(format!("{}: {e}", d.display())))? {
            let p = e.map_err(|e| open(format!("{}: {e}", d.display())))?.path();
            seen += 1;
            if seen > 100_000 || depth > 32 {
                return Err(open(format!(
                    "{} holds too much for derm to look at",
                    folder.display()
                )));
            }
            if closed(&p, folder, trusted).map_err(open)? {
                stack.push((p, depth + 1));
            }
        }
    }
    // Node looks for what is not there in the folders above, which derm has
    // not looked into.
    let manifest = std::fs::read_to_string(folder.join("package.json")).unwrap_or_default();
    let manifest: Value = serde_json::from_str(&manifest).unwrap_or_default();
    let needs = manifest.get("dependencies").and_then(Value::as_object);
    match needs
        .into_iter()
        .flatten()
        .find(|(n, _)| !folder.join("node_modules").join(n).is_dir())
    {
        Some((n, _)) => Err((
            format!("and {n:?}, which it needs, is not in its node_modules"),
            format!(
                "Install it there as root (sudo npm install --ignore-scripts --prefix {})",
                crate::agents::quote(&folder.to_string_lossy())
            ),
        )),
        None => Ok(()),
    }
}

/// Whether `p` is a folder, when only `trusted` can change it: it is `trusted`'s
/// and closed to group and other writes. A link's own mode means nothing; it
/// has to stay in `folder`, whose every entry is looked at.
fn closed(p: &Path, folder: &Path, trusted: u32) -> Result<bool, String> {
    let shown = p.display();
    let m = std::fs::symlink_metadata(p).map_err(|e| format!("{shown}: {e}"))?;
    if m.uid() != trusted {
        return Err(format!("{shown} is uid {}'s", m.uid()));
    }
    if m.file_type().is_symlink() {
        // Where it ends, and the first step: that one is an entry of its own.
        let inside = |p: &Path| std::fs::canonicalize(p).is_ok_and(|t| t.starts_with(folder));
        let first = std::fs::read_link(p).is_ok_and(|t| {
            let t = p.parent().unwrap_or(folder).join(t);
            t.parent().is_some_and(inside)
        });
        if first && inside(p) {
            return Ok(false);
        }
        return Err(format!("{shown} is a link that leads out of it"));
    }
    if m.mode() & 0o022 != 0 {
        return Err(format!("{shown} can be written by group or others"));
    }
    if !m.is_dir() && !m.is_file() {
        return Err(format!("{shown} is not a file or a folder"));
    }
    Ok(m.is_dir())
}
