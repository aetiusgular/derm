//! Where a file tool's write really leads. The policy reads the path a call
//! gives; a link already on the disk can take it elsewhere, derm's own folder
//! included. An allowed write is also judged by its real location: derm's own
//! files first, then the lists of step 7 (`contracts/policy.md` section 4).
//! It only ever turns an allow into an ask.
//!
//! The path is looked up as given and in each form a tool may turn it into.
//! What cannot be read as one plain path asks, so a spelling nobody thought of
//! asks. Which tools write and which fields name a file is read from their
//! names, so an MCP tool that writes under other names is not seen.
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

/// Tools whose every field that may name a file does.
#[cfg(unix)]
const MOVES: &[&str] = &["move", "rename", "copy", "link"];

/// Endings of the input fields that name a file or folder.
#[cfg(unix)]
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
    "uri",
];

/// Fields that name a file in some tools and something else in others.
#[cfg(unix)]
const MAYBE_PATH_FIELDS: &[&str] = &["source", "src", "url", "to", "from"];

/// Addresses of other machines. A tool may still take one for a path, so
/// where it would lead is looked up too.
#[cfg(unix)]
const REMOTE: &[&str] = &[
    "http", "https", "ws", "wss", "ftp", "ftps", "sftp", "ssh", "git", "s3", "gs", "mailto", "data",
];

#[cfg(unix)]
const MAX_PATH: usize = 4096;
#[cfg(unix)]
const MAX_TEXT: usize = 65536;
#[cfg(unix)]
const MAX_LINES: usize = 5000;
#[cfg(unix)]
const MAX_FORMS: usize = 64;
#[cfg(unix)]
const MAX_LINKS: usize = 40;
#[cfg(unix)]
const NOT_PLAIN: &str = "a path derm cannot read as one plain path";

/// Whether a tool the policy calls `normalized` changes files.
pub fn writes(normalized: &str) -> bool {
    let name = normalized.rsplit('/').next().unwrap_or(normalized);
    !super::core::is_shell_tool(normalized) && WRITES.iter().any(|w| name.contains(w))
}

/// A value that names a file.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    /// It can be nothing else.
    Sure,
    Maybe,
    /// A line of text that may.
    Text,
}

#[cfg(unix)]
fn maybe_path_field(key: &str) -> bool {
    let low = key.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "new_source" | "newsource" | "old_source" | "oldsource"
    ) {
        return false;
    }
    MAYBE_PATH_FIELDS.iter().any(|f| {
        let Some(head) = low.strip_suffix(f) else {
            return false;
        };
        // The whole name, or its last word: `image_url`, `imageUrl`.
        head.is_empty()
            || head.ends_with('_')
            || key[head.len()..].starts_with(|c: char| c.is_ascii_uppercase())
    })
}

/// The files a call would write, by the fields that name them and a patch's
/// own headers.
#[cfg(unix)]
fn written(v: &Value, key: &str, tool: &str, depth: usize, out: &mut Vec<(String, Kind)>) {
    if depth > 64 {
        // Too deep to read: no path, so it asks.
        out.push(("\0".into(), Kind::Sure));
        return;
    }
    match v {
        Value::String(s) => {
            let low = key.to_ascii_lowercase();
            if PATH_FIELDS.iter().any(|f| low.ends_with(f)) {
                out.push((s.clone(), Kind::Sure));
            } else if maybe_path_field(key) {
                let moves = MOVES.iter().any(|m| tool.contains(m));
                out.push((s.clone(), if moves { Kind::Sure } else { Kind::Maybe }));
            }
            if tool.contains("patch") || low.contains("patch") || low.contains("diff") {
                out.extend(s.split('\n').filter_map(header));
            }
        }
        Value::Array(a) => a.iter().for_each(|x| written(x, key, tool, depth + 1, out)),
        Value::Object(o) => o
            .iter()
            .for_each(|(k, x)| written(x, k, tool, depth + 1, out)),
        _ => {}
    }
}

/// The file a line of a patch names: Codex's form, or a unified diff's, which
/// a removed line of text can look like too.
#[cfg(unix)]
fn header(line: &str) -> Option<(String, Kind)> {
    let l = line.trim_start_matches([' ', '\t']);
    for p in [
        "*** Add File:",
        "*** Update File:",
        "*** Delete File:",
        "*** Move to:",
    ] {
        if let Some(f) = l.strip_prefix(p) {
            let f = f.strip_prefix(' ').unwrap_or(f);
            return Some((f.trim_end().to_string(), Kind::Sure));
        }
    }
    for p in ["+++ ", "--- ", "rename to ", "copy to "] {
        if let Some(f) = line.strip_prefix(p) {
            let f = f.split('\t').next().unwrap_or(f).trim_end_matches('\r');
            let f = f
                .strip_prefix("a/")
                .or_else(|| f.strip_prefix("b/"))
                .unwrap_or(f);
            return Some((f.to_string(), Kind::Maybe));
        }
    }
    None
}

/// The file a line of oh-my-pi's own edit form names: `[path#tag]`, `¶path#tag`.
#[cfg(unix)]
fn edit_header(line: &str) -> Option<String> {
    let l = line.trim();
    let inner = match l.strip_prefix('[') {
        Some(r) => r.strip_suffix(']').filter(|r| !r.contains(']'))?,
        None => l.strip_prefix('\u{b6}')?,
    };
    let (path, _) = inner.split_once('#')?;
    (!path.is_empty()).then(|| path.to_string())
}

#[cfg(unix)]
fn text_lines(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.extend(s.split('\n').map(str::to_string)),
        Value::Array(a) => a.iter().for_each(|x| text_lines(x, out)),
        Value::Object(o) => o.values().for_each(|x| text_lines(x, out)),
        _ => {}
    }
}

#[cfg(unix)]
fn quote(c: char) -> bool {
    matches!(
        c,
        '"' | '\'' | '`' | '\u{2018}' | '\u{2019}' | '\u{201c}' | '\u{201d}'
    )
}

/// A control character, a backslash, a space other than the plain one, or an
/// invisible character.
#[cfg(unix)]
fn unreadable(c: char) -> bool {
    c == '\\'
        || matches!(c, '\0'..='\x1f' | '\x7f'..='\u{a0}' | '\u{ad}' | '\u{61c}' | '\u{1680}'
            | '\u{180e}' | '\u{2000}'..='\u{200f}' | '\u{2028}'..='\u{202f}'
            | '\u{205f}'..='\u{206f}' | '\u{3000}' | '\u{feff}')
}

/// `name` of `name:rest`, when it can be an address's scheme.
#[cfg(unix)]
fn scheme(p: &str) -> Option<String> {
    let (s, _) = p.split_once(':')?;
    let ok = s.starts_with(|c: char| c.is_ascii_alphabetic())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'));
    ok.then(|| s.to_ascii_lowercase())
}

/// Whether a tool can only take `given` for the one path it spells (after an
/// `@` some tools drop).
#[cfg(unix)]
fn plain(given: &str) -> bool {
    let p = given.strip_prefix('@').unwrap_or(given);
    if p.is_empty()
        || given.len() > MAX_PATH
        || p.contains(unreadable)
        || p.starts_with(|c| quote(c) || matches!(c, ' ' | '<'))
        || p.ends_with(|c| quote(c) || matches!(c, ' ' | '>'))
    {
        return false;
    }
    // Another user's home, or a variable.
    if p.strip_prefix('~')
        .is_some_and(|r| !r.is_empty() && !r.starts_with('/'))
        || p.strip_prefix('$').is_some_and(|r| {
            r.starts_with(|c: char| c.is_ascii_uppercase() || matches!(c, '_' | '{'))
        })
    {
        return false;
    }
    match scheme(p).as_deref() {
        None => true,
        Some("file") => {
            let r = &p["file:".len()..];
            let r = match r.strip_prefix("//") {
                Some(a) if a.len() >= 9 && a.is_char_boundary(9) => {
                    if a[..9].eq_ignore_ascii_case("localhost") {
                        &a[9..]
                    } else {
                        a
                    }
                }
                Some(a) => a,
                None => r,
            };
            r.starts_with('/') && !r.starts_with("//")
        }
        Some(s) => REMOTE.contains(&s) && !p.split('/').any(|x| x == ".."),
    }
}

/// The path as given and each form a tool may turn it into. `None`: too many
/// to look at.
#[cfg(unix)]
fn forms(given: &str) -> Option<Vec<String>> {
    let mut out = vec![given.to_string()];
    let mut i = 0;
    while i < out.len() {
        if out.len() > MAX_FORMS {
            return None;
        }
        let f = out[i].clone();
        i += 1;
        let mut next = vec![f.trim().to_string()];
        next.extend(f.strip_prefix('@').map(str::to_string));
        let mut inner = f.chars();
        if f.chars().count() > 1
            && inner.next().is_some_and(|c| quote(c) || c == '<')
            && inner.next_back().is_some_and(|c| quote(c) || c == '>')
        {
            next.push(inner.as_str().to_string());
        }
        if scheme(&f).as_deref() == Some("file") {
            let r = &f["file:".len()..];
            let r = r.strip_prefix("//").unwrap_or(r);
            next.push(r.to_string());
            if r.get(..10)
                .is_some_and(|h| h.eq_ignore_ascii_case("localhost/"))
            {
                next.push(r[9..].to_string());
            }
        }
        if f.len() <= MAX_PATH {
            next.push(percent_decoded(&f));
            // `a.ts:12`, `a.ts#L1`, `a?x`: a place in the file.
            next.extend(f.match_indices([':', '?', '#']).map(|(i, _)| f[..i].into()));
        }
        for n in next {
            if !n.is_empty() && !out.contains(&n) {
                out.push(n);
            }
        }
    }
    Some(out)
}

/// The policy file a gate reads, besides `~/.derm/policy.json`.
#[cfg(unix)]
fn policy_in_use(_home: &Path) -> Option<PathBuf> {
    derm_core::policy::default_path()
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
    let mut files = Vec::new();
    written(input, "", normalized, 0, &mut files);
    files.retain(|(v, _)| !v.is_empty());
    if matches!(normalized, "apply_patch" | "patch" | "edit")
        && !files.iter().any(|(_, k)| *k == Kind::Sure)
    {
        // An edit in a form of the agent's own: its lines are all there is.
        let mut lines = Vec::new();
        text_lines(input, &mut lines);
        let headers: Vec<_> = lines.iter().filter_map(|l| edit_header(l)).collect();
        if headers.is_empty() || lines.len() > MAX_LINES {
            return Some("an edit that names no file derm can read".into());
        }
        files.extend(headers.into_iter().map(|h| (h, Kind::Sure)));
        let mut seen = std::collections::BTreeSet::new();
        for l in &lines {
            let l = l
                .trim_start_matches(|c: char| {
                    !c.is_alphanumeric() && !matches!(c, '.' | '_' | '~' | '/')
                })
                .trim_end();
            if !l.is_empty() && seen.insert(l) {
                files.push((l.to_string(), Kind::Text));
            }
        }
    }
    let guard = Guard::new(folders, homes);
    files.iter().find_map(|(v, k)| guard.reason(v, *k))
}

/// What a write must not reach unasked, for the files of one call.
#[cfg(unix)]
struct Guard<'a> {
    own_folders: Vec<Id>,
    own_files: Vec<Id>,
    folders: Vec<&'a PathBuf>,
    /// Where the chat's folders really are.
    bases: Vec<PathBuf>,
    home: Option<&'a PathBuf>,
}

#[cfg(unix)]
impl<'a> Guard<'a> {
    fn new(folders: &'a [PathBuf], homes: &'a [PathBuf]) -> Guard<'a> {
        let folders: Vec<&PathBuf> = folders.iter().filter(|f| f.is_absolute()).collect();
        Guard {
            own_folders: homes.iter().filter_map(|h| id(&h.join(".derm"))).collect(),
            own_files: homes
                .iter()
                .flat_map(|h| {
                    [h.join(".derm/policy.json"), h.join(".derm/asks.json")]
                        .into_iter()
                        .chain(policy_in_use(h))
                })
                .filter_map(|f| id(&f))
                .collect(),
            bases: folders
                .iter()
                .filter_map(|f| leads(f).map(|p| p.path))
                .filter(|b| b != Path::new("/"))
                .collect(),
            folders,
            home: homes.first(),
        }
    }

    /// Why a write to `value` asks.
    fn reason(&self, value: &str, kind: Kind) -> Option<String> {
        let sure = kind == Kind::Sure;
        // What derm cannot read as one plain path asks: a tool may read it as
        // another.
        if sure && !plain(value) {
            return Some(NOT_PLAIN.into());
        }
        if value.len() > MAX_TEXT {
            return Some("a text too long to look for a path in".into());
        }
        let forms = match forms(value) {
            Some(f) => f,
            None if sure => return Some(NOT_PLAIN.into()),
            None => vec![value.to_string()],
        };
        // Text, not a path: only where it would really lead counts.
        let text = kind == Kind::Text || value.len() > MAX_PATH || value.contains(['\r', '\n']);
        for p in forms {
            if p.contains('\0') {
                if sure {
                    return Some(NOT_PLAIN.into());
                }
                continue;
            }
            let p = match (p.strip_prefix('~'), self.home) {
                (Some(rest), Some(h)) if rest.is_empty() || rest.starts_with('/') => {
                    h.join(rest.trim_start_matches('/'))
                }
                _ => PathBuf::from(p),
            };
            let full: Vec<PathBuf> = if p.is_absolute() {
                vec![p]
            } else {
                self.folders.iter().map(|f| f.join(&p)).collect()
            };
            for abs in full {
                // A tool may read `..` before it opens the path, or leave it
                // to the system, which takes it after the link before it.
                for a in [without_dot_dot(&abs), abs] {
                    if let Some(why) = self.at(&a, text) {
                        return Some(why);
                    }
                }
            }
        }
        None
    }

    fn at(&self, a: &Path, text: bool) -> Option<String> {
        let Some(place) = leads(a) else {
            return Some("where the file really is cannot be read".into());
        };
        // By identity, so another letter case, a linked home and a second name
        // for the file itself count too.
        if place.ids.iter().any(|i| self.own_folders.contains(i))
            || place.last.is_some_and(|i| self.own_files.contains(&i))
        {
            return Some("the file is derm's own".into());
        }
        if text && !place.linked {
            return None;
        }
        // Inside the chat's folder only the part below it counts: an agent's
        // workspace may lie in a folder of the lists (OpenClaw's does).
        let below = self
            .bases
            .iter()
            .find_map(|b| place.path.strip_prefix(b).ok())
            .unwrap_or(&place.path);
        named(&fold_text(&below.to_string_lossy())).map(|what| format!("the file really is {what}"))
    }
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
    /// A link was on the way.
    linked: bool,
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
        linked: links > 0,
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
            written(&v, "", tool, 0, &mut out);
            out.into_iter().map(|(v, _)| v).collect::<Vec<_>>()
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
    fn an_edit_in_another_form_asks_unless_its_file_is_read() {
        let root =
            std::env::temp_dir().join(format!("derm-edit-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(root.join(".claude")).unwrap();
        std::os::unix::fs::symlink(".claude", root.join("l")).unwrap();
        let asks =
            |tool: &str, v: Value| reason(tool, &v, std::slice::from_ref(&root), &[]).is_some();
        let got = [
            asks("edit", json!({"input": "1: x\n+y"})),
            asks("edit", json!({"input": "[l/x#A1B2]\n+x"})),
            asks("edit", json!({"input": "[a.ts#A1B2]\n+x\n>> l/x#A1B2\n+x"})),
            asks("edit", json!({"input": "[a.ts#A1B2]\n+see .bashrc"})),
            asks("fs/move_file", json!({"source": "a", "destination": " b"})),
            asks("fs/move_file", json!({"source": "a", "destination": "b"})),
            asks(
                "notebookedit",
                json!({"notebook_path": "a.ipynb", "new_source": "# .bashrc\nx"}),
            ),
            asks(
                "gh/update_issue",
                json!({"url": "https://example.com/a?b#c", "to": " Bob "}),
            ),
        ];
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(got, [true, true, true, false, true, false, false, false]);
    }

    #[test]
    fn file_addresses_are_paths() {
        assert_eq!(percent_decoded("/a%20b%2Fc%"), "/a b/c%");
    }
}
