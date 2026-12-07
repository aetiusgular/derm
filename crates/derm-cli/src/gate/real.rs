//! Where a file tool's write really leads. The policy reads the path a call
//! gives; a link already on the disk can take it elsewhere, derm's own folder
//! included. An allowed write is also judged by its real location: derm's own
//! files first, then the lists of step 7 (`contracts/policy.md` section 4).
//! It only ever turns an allow into an ask.
//!
//! The check runs before the write, so a link swapped in between is not seen.
//! A shell command is text: where its paths lead is not looked up. Unix only:
//! on Windows nothing here runs.

#[cfg(unix)]
use derm_core::policy::{
    fold_text, names_control_path, names_entry, CONTROL_PATHS, RUNS_LATER_PATHS, SECRET_PATHS,
};
use serde_json::Value;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;

/// A tool, built in or MCP, with one of these in its name changes files.
const WRITES: &[&str] = &[
    "write", "edit", "patch", "replace", "create", "append", "insert", "update", "save", "move",
    "rename", "copy", "delete", "remove", "link", "upload", "put",
];

#[cfg(unix)]
/// Endings of the input fields that name a file or folder.
const PATH_FIELDS: &[&str] = &[
    "path",
    "paths",
    "file",
    "files",
    "filename",
    "filenames",
    "file_name",
    "file_names",
    "folder",
    "folders",
    "dir",
    "directory",
    "target",
    "targets",
    "dest",
    "destination",
    "source",
    "src",
    "uri",
    "url",
    "to",
    "from",
];

#[cfg(unix)]
const MAX_PATH: usize = 4096;
#[cfg(unix)]
const MAX_LINKS: usize = 40;

/// Whether a tool the policy calls `normalized` changes files.
pub fn writes(normalized: &str) -> bool {
    let name = normalized.rsplit('/').next().unwrap_or(normalized);
    !super::core::is_shell_tool(normalized) && WRITES.iter().any(|w| name.contains(w))
}

#[cfg(unix)]
/// The files a call would write, by the fields that name them and a patch's
/// own headers.
fn written(v: &Value, key: &str, patch: bool, depth: usize, out: &mut Vec<String>) {
    if depth > 64 {
        return;
    }
    match v {
        Value::String(s) => {
            let key = key.to_ascii_lowercase();
            if PATH_FIELDS.iter().any(|f| key.ends_with(f)) && !s.is_empty() && s.len() <= MAX_PATH
            {
                out.push(s.clone());
            }
            if patch || key.contains("patch") || key.contains("diff") {
                out.extend(s.lines().filter_map(header));
            }
        }
        Value::Array(a) => a
            .iter()
            .for_each(|x| written(x, key, patch, depth + 1, out)),
        Value::Object(o) => o
            .iter()
            .for_each(|(k, x)| written(x, k, patch, depth + 1, out)),
        _ => {}
    }
}

#[cfg(unix)]
/// The file a line of a patch names: Codex's form, or a unified diff's.
fn header(line: &str) -> Option<String> {
    let l = line.trim_start_matches([' ', '\t']);
    for p in [
        "*** Add File:",
        "*** Update File:",
        "*** Delete File:",
        "*** Move to:",
    ] {
        if let Some(f) = l.strip_prefix(p) {
            return Some(f.trim().to_string());
        }
    }
    for p in ["+++ ", "--- ", "rename to ", "copy to "] {
        if let Some(f) = line.strip_prefix(p) {
            let f = f.split('\t').next().unwrap_or(f).trim_end_matches('\r');
            let f = f
                .strip_prefix("a/")
                .or_else(|| f.strip_prefix("b/"))
                .unwrap_or(f);
            return Some(f.to_string());
        }
    }
    None
}

/// Why an allowed write asks, or `None` when it does not. A relative path is
/// read from each of `folders`; `~/` under the first of `homes`.
#[cfg(unix)]
pub fn reason(
    normalized: &str,
    input: &Value,
    folders: &[PathBuf],
    homes: &[PathBuf],
) -> Option<String> {
    let mut paths = Vec::new();
    written(input, "", normalized.contains("patch"), 0, &mut paths);
    if paths.is_empty() {
        return (normalized == "apply_patch")
            .then(|| "a patch that names no file derm can read".to_string());
    }
    let own_folders: Vec<Id> = homes.iter().filter_map(|h| id(&h.join(".derm"))).collect();
    let own_files: Vec<Id> = homes
        .iter()
        .flat_map(|h| [h.join(".derm/policy.json"), h.join(".derm/asks.json")])
        .chain(derm_core::policy::default_path())
        .filter_map(|f| id(&f))
        .collect();
    let folders: Vec<&PathBuf> = folders.iter().filter(|f| f.is_absolute()).collect();
    let bases: Vec<PathBuf> = folders
        .iter()
        .filter_map(|f| leads(f).map(|p| p.path))
        .filter(|b| b != Path::new("/"))
        .collect();
    for given in paths {
        let p = match given.strip_prefix("file://") {
            Some(rest) => percent_decoded(rest.strip_prefix("localhost").unwrap_or(rest)),
            None if given.contains("://") => continue,
            None => given,
        };
        if p.contains('\0') {
            continue;
        }
        let p = match (p.strip_prefix('~'), homes.first()) {
            (Some(rest), Some(h)) if rest.is_empty() || rest.starts_with('/') => {
                PathBuf::from(format!("{}{rest}", h.display()))
            }
            _ => PathBuf::from(p),
        };
        let full: Vec<PathBuf> = if p.is_absolute() {
            vec![p]
        } else {
            folders.iter().map(|f| f.join(&p)).collect()
        };
        for abs in full {
            // A tool may read `..` before it opens the path, or leave it to
            // the system, which takes it after the link before it.
            for a in [without_dot_dot(&abs), abs] {
                let Some(place) = leads(&a) else {
                    return Some("where the file really is cannot be read".into());
                };
                // By identity, so another letter case, a linked home and a
                // second name for the file itself count too.
                if place.ids.iter().any(|i| own_folders.contains(i))
                    || place.last.is_some_and(|i| own_files.contains(&i))
                {
                    return Some("the file is derm's own".into());
                }
                // Inside the chat's folder only the part below it counts: an
                // agent's workspace may lie in a folder of the lists
                // (OpenClaw's does).
                let below = bases
                    .iter()
                    .find_map(|b| place.path.strip_prefix(b).ok())
                    .unwrap_or(&place.path);
                if let Some(what) = named(&fold_text(&below.to_string_lossy())) {
                    return Some(format!("the file really is {what}"));
                }
            }
        }
    }
    None
}

#[cfg(not(unix))]
pub fn reason(_: &str, _: &Value, _: &[PathBuf], _: &[PathBuf]) -> Option<String> {
    None
}

#[cfg(unix)]
fn named(text: &str) -> Option<String> {
    if let Some(e) = CONTROL_PATHS.iter().find(|e| names_control_path(text, e)) {
        return Some(format!("a control file ({e})"));
    }
    [
        (SECRET_PATHS, "a secret path"),
        (RUNS_LATER_PATHS, "a file that runs later"),
    ]
    .iter()
    .find_map(|(list, what)| {
        let e = list.iter().find(|e| names_entry(text, e))?;
        Some(format!("{what} ({e})"))
    })
}

#[cfg(unix)]
type Id = (u64, u64);

#[cfg(unix)]
fn id(p: &Path) -> Option<Id> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).ok().map(|m| (m.dev(), m.ino()))
}

#[cfg(unix)]
struct Place {
    path: PathBuf,
    /// Every folder and file on the way that exists.
    ids: Vec<Id>,
    /// The last part, when it exists.
    last: Option<Id>,
}

/// Where an absolute path leads, the way the system walks it: each link
/// followed, `..` taken after the link before it, what is missing kept as
/// written. `None` when that cannot be read (a loop, no permission).
#[cfg(unix)]
fn leads(p: &Path) -> Option<Place> {
    use std::ffi::OsString;
    use std::io::ErrorKind::{InvalidFilename, NotADirectory, NotFound};
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;
    let parts = |p: &Path| -> Vec<OsString> {
        p.components()
            .rev()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_os_string()),
                Component::ParentDir => Some("..".into()),
                _ => None,
            })
            .collect()
    };
    let mut todo = parts(p);
    let mut at: Vec<(OsString, Option<Id>)> = Vec::new();
    let mut links = 0;
    while let Some(part) = todo.pop() {
        if part == ".." {
            at.pop();
            continue;
        }
        let mut found = None;
        if at.last().is_none_or(|(_, i)| i.is_some()) {
            let here: PathBuf = std::iter::once(std::ffi::OsStr::new("/"))
                .chain(at.iter().map(|(n, _)| n.as_os_str()))
                .chain([part.as_os_str()])
                .collect();
            match std::fs::symlink_metadata(&here) {
                Ok(m) if m.file_type().is_symlink() => {
                    links += 1;
                    if links > MAX_LINKS {
                        return None;
                    }
                    let to = std::fs::read_link(&here).ok()?;
                    if to.is_absolute() {
                        at.clear();
                    }
                    todo.extend(parts(&to));
                    continue;
                }
                Ok(m) => found = Some((m.dev(), m.ino())),
                Err(e) if matches!(e.kind(), NotFound | NotADirectory | InvalidFilename) => {}
                Err(_) => return None,
            }
        }
        at.push((part, found));
    }
    Some(Place {
        path: std::iter::once(std::ffi::OsStr::new("/"))
            .chain(at.iter().map(|(n, _)| n.as_os_str()))
            .collect(),
        ids: at.iter().filter_map(|(_, i)| *i).collect(),
        last: at.last().and_then(|(_, i)| *i),
    })
}

/// `a/b/../c` as `a/c`, by the text alone.
#[cfg(unix)]
fn without_dot_dot(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        if c == std::path::Component::ParentDir {
            out.pop();
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(unix)]
fn percent_decoded(s: &str) -> String {
    let b = s.as_bytes();
    let hex = |i: usize| b.get(i).and_then(|c| (*c as char).to_digit(16));
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        match (b[i], hex(i + 1), hex(i + 2)) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            (c, ..) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The folders an agent's hook input names as the chat's.
pub fn folders_of(input: &serde_json::Map<String, Value>) -> Vec<PathBuf> {
    ["cwd", "workspaceRoot", "workspace_roots", "workspacePaths"]
        .iter()
        .filter_map(|k| input.get(*k))
        .flat_map(|v| match v {
            Value::Array(a) => a.iter().collect(),
            v => vec![v],
        })
        .filter_map(Value::as_str)
        .map(PathBuf::from)
        .collect()
}

/// This process's folder, after the ones the call names.
pub fn with_own_folder(mut folders: Vec<PathBuf>) -> Vec<PathBuf> {
    folders.extend(std::env::current_dir());
    folders
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn written_files_come_from_path_fields_and_patch_headers() {
        let of = |tool: &str, v: Value| {
            let mut out = Vec::new();
            written(&v, "", tool.contains("patch"), 0, &mut out);
            out
        };
        assert_eq!(
            of(
                "write",
                json!({"file_path": "a", "content": "*** Add File: b\n+++ c"})
            ),
            ["a"]
        );
        assert_eq!(
            of(
                "apply_patch",
                json!({"command": "*** Begin Patch\n*** Update File: a b.txt  \n*** Move to: c\n@@\n-x\n+y\n*** Delete File: d\n"})
            ),
            ["a b.txt", "c", "d"]
        );
        assert_eq!(
            of("edit", json!({"edits": [{"path": "a"}, {"path": "b"}]})),
            ["a", "b"]
        );
    }

    /// An MCP write that asks keeps its redacted input for the yes.
    #[test]
    fn an_ask_keeps_the_redacted_input() {
        use crate::gate::core::{decide_call, GateCall, LoadedPolicy};
        let loaded = LoadedPolicy {
            policy: derm_core::policy::parse(
                r#"{"version":1,"servers":["fs"],"rules":[{"tool":"fs/*","action":"allow"}]}"#,
            )
            .unwrap(),
            problem: None,
        };
        let root =
            std::env::temp_dir().join(format!("derm-kept-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(root.join(".claude")).unwrap();
        std::os::unix::fs::symlink(".claude", root.join("l")).unwrap();
        let token = format!("ghp_{}", "a1B2".repeat(9));
        let call = GateCall {
            harness: "claude-code".into(),
            tool: "mcp__fs__write_file".into(),
            tool_input: json!({"path": root.join("l/x"), "content": token}),
            ..GateCall::default()
        };
        let a = decide_call(&loaded, &call, &crate::gate::daemon::Env::default());
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(a.action, derm_core::policy::Action::Ask, "{}", a.reason);
        assert!(a.reason.contains("really is"), "{}", a.reason);
        assert!(!a.updated_input.unwrap().to_string().contains(&token));
    }

    #[test]
    fn shells_and_readers_are_not_looked_at() {
        for t in ["bash", "terminal", "read", "grep", "exa/search"] {
            assert!(!writes(t), "{t}");
        }
        for t in [
            "write",
            "multiedit",
            "apply_patch",
            "replace",
            "fs/move_file",
        ] {
            assert!(writes(t), "{t}");
        }
    }

    #[test]
    fn file_addresses_are_paths() {
        assert_eq!(percent_decoded("/a%20b%2Fc%"), "/a b/c%");
    }
}
