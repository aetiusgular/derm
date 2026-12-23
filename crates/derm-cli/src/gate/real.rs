//! Where a file tool's write really leads. The policy reads the path a call
//! gives; a link already on the disk can take it elsewhere, derm's own folder
//! included. An allowed write is also judged by its real location: derm's own
//! files first, then the lists of step 7 (`contracts/policy.md` section 4).
//! It only ever turns an allow into an ask.
//!
//! In an agent's own file tool every field that names a path counts,
//! and none clears another. A path is looked up as given and in each form a
//! tool may turn it into, and one that is not plain ([`plain`]) asks. An MCP
//! tool is looked at unless its name says it reads.
//!
//! The check runs before the write, so a link swapped in between is not seen.
//! A shell command is text: where its paths lead is not looked up. Unix only:
//! on Windows nothing here runs.

#[cfg(unix)]
use super::work::{id, At, Id};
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

/// An MCP tool whose name starts with one of these words reads.
const READS: &[&str] = &[
    "cat", "check", "count", "describe", "diff", "explain", "fetch", "find", "get", "glob", "grep",
    "hover", "inspect", "list", "log", "lookup", "ls", "query", "read", "search", "show", "stat",
    "status", "tree", "view",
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

fn changes(normalized: &str) -> bool {
    let name = normalized.rsplit('/').next().unwrap_or(normalized);
    WRITES.iter().any(|w| name.contains(w))
}

/// Whether a tool the policy calls `normalized` may change files: an agent's
/// own by its name; an MCP tool, and any of [`OMP`]'s, unless its name says it
/// reads.
pub fn writes(normalized: &str, harness: &str) -> bool {
    if super::core::is_shell_tool(normalized) {
        return false;
    }
    let name = normalized.rsplit('/').next().unwrap_or(normalized);
    let reads = READS.contains(&name.split('_').next().unwrap_or(name));
    changes(normalized) || ((normalized.contains('/') || harness == OMP) && !reads)
}

/// A value that could name a file.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Kind {
    /// It can be nothing else.
    Sure,
    Maybe,
    /// A text that may.
    Text,
}

/// What cannot be read as a target: no plain path, so it asks.
#[cfg(unix)]
fn unknown() -> (String, Kind) {
    ("\0".into(), Kind::Sure)
}

/// Marks a call whose patch was read. An empty value names no file.
#[cfg(unix)]
fn patched() -> (String, Kind) {
    (String::new(), Kind::Text)
}

/// Whether `word` is the last word of a field's name: `image_url`, `imageUrl`.
#[cfg(unix)]
fn last_word(key: &str, word: &str) -> bool {
    let low = key.to_ascii_lowercase();
    low.strip_suffix(word).is_some_and(|head| {
        head.is_empty()
            || head.ends_with('_')
            || key[head.len()..].starts_with(|c: char| c.is_ascii_uppercase())
    })
}

/// A field that holds a file's text: the last word says so.
#[cfg(unix)]
fn text_field(key: &str) -> bool {
    const WORDS: &[&str] = &["content", "contents", "text", "string", "str"];
    let low = key.to_ascii_lowercase();
    let rest = low.strip_prefix("old").or_else(|| low.strip_prefix("new"));
    let rest = rest.map(|r| r.trim_start_matches('_'));
    WORDS.iter().any(|w| last_word(key, w))
        || rest.is_some_and(|r| r == "source" || WORDS.contains(&r))
}

/// A field of a file tool that gives the file another name.
#[cfg(unix)]
fn move_field(key: &str) -> bool {
    let low = key.to_ascii_lowercase();
    low == "to"
        || ["rename", "move", "newname", "new_name"]
            .iter()
            .any(|w| low.contains(w))
}

/// The lines of a text that may hold a target, and with `words` their words,
/// without the marks before them.
#[cfg(unix)]
fn in_text(text: &str, words: bool) -> Vec<(String, Kind)> {
    let bare = |w: &str| {
        w.trim_start_matches(|c: char| !c.is_alphanumeric() && !matches!(c, '.' | '_' | '~' | '/'))
            .trim_end()
            .to_string()
    };
    let apart = |c: char| c.is_whitespace() || "\"'`,;|{}()[]=".contains(c);
    let mut out = std::collections::BTreeSet::new();
    for line in text.split('\n') {
        out.extend([line.to_string(), bare(line)]);
        if words {
            for w in line.split_whitespace().chain(line.split(apart)) {
                out.extend([w.to_string(), bare(w)]);
            }
        }
    }
    out.remove("");
    out.into_iter().map(|v| (v, Kind::Text)).collect()
}

/// The harness whose own write and edit are the only tools believed to act on
/// a file named inside a body, in a form derm has no source for.
pub const OMP: &str = "oh-my-pi";

/// What oh-my-pi's write or edit, and its tools below that may change files,
/// pass with: one path and plain text. Every
/// other field, and a body that is no plain text, asks.
#[cfg(unix)]
fn path_and_text(input: &Value) -> Vec<(String, Kind)> {
    const TEXTS: &[&str] = &[
        "content",
        "oldText",
        "newText",
        "old_text",
        "new_text",
        "oldString",
        "newString",
        "old_string",
        "new_string",
    ];
    const MARKS: &[&str] = &["*** ", "@@", "+++ ", "--- "];
    let mut out = Vec::new();
    let mut paths = 0;
    for (k, v) in input.as_object().into_iter().flatten() {
        let Some(v) = v.as_str() else {
            return vec![unknown()];
        };
        if k == "path" || k == "file_path" {
            paths += 1;
            out.push((v.to_string(), Kind::Sure));
            out.extend(in_text(v, true));
        } else if TEXTS.contains(&k.as_str())
            && v.split('\n').count() <= MAX_LINES
            && !v
                .split('\n')
                .any(|l| MARKS.iter().any(|m| l.trim_start().starts_with(m)))
        {
            out.extend(in_text(v, false));
        } else {
            return vec![unknown()];
        }
    }
    if paths == 1 {
        out
    } else {
        vec![unknown()]
    }
}

/// The files of a patch that is, whole, Codex's grammar
/// (contracts/fixtures/policy/apply-patch.lark). Nothing is read leniently:
/// what a looser reader may make of any other text is not known.
#[cfg(unix)]
fn strict_patch(text: &str) -> Option<Vec<&str>> {
    let text = text.strip_suffix('\n').unwrap_or(text);
    let body = text
        .strip_prefix("*** Begin Patch\n")?
        .strip_suffix("\n*** End Patch")?;
    let mut files = Vec::new();
    let named = |l: &'_ str, p: &str| l.strip_prefix(p).is_some_and(|f| !f.is_empty());
    let mut lines = body.split('\n').peekable();
    while let Some(l) = lines.next() {
        if named(l, "*** Add File: ") {
            files.push(&l["*** Add File: ".len()..]);
            lines.next_if(|l| l.starts_with('+'))?;
            while lines.next_if(|l| l.starts_with('+')).is_some() {}
        } else if named(l, "*** Delete File: ") {
            files.push(&l["*** Delete File: ".len()..]);
        } else if named(l, "*** Update File: ") {
            files.push(&l["*** Update File: ".len()..]);
            if let Some(m) = lines.next_if(|l| named(l, "*** Move to: ")) {
                files.push(&m["*** Move to: ".len()..]);
            }
            // A line of context may not look like a header to a reader that
            // trims it.
            let change = |l: &&str| {
                *l == "@@"
                    || named(l, "@@ ")
                    || l.starts_with(['+', '-'])
                    || (l.starts_with(' ') && !l.trim_start().starts_with("***"))
            };
            if lines.next_if(change).is_some() {
                while lines.next_if(change).is_some() {}
                lines.next_if(|l| *l == "*** End of File");
            }
        } else {
            return None;
        }
    }
    Some(files)
}

/// Every value of a call that could name a file it writes.
#[cfg(unix)]
fn written(v: &Value, key: &str, tool: &str, depth: usize, out: &mut Vec<(String, Kind)>) {
    if depth > 64 {
        out.push(unknown());
        return;
    }
    match v {
        Value::String(s) => named_in(s, key, tool, out),
        Value::Array(a) => a.iter().for_each(|x| written(x, key, tool, depth + 1, out)),
        Value::Object(o) => o.iter().for_each(|(k, x)| {
            // A file can be a key: `{"a.ts": "text"}`.
            if super::taint::facts::WRITERS.contains(&tool) {
                out.extend(in_text(k, true));
            }
            written(x, k, tool, depth + 1, out)
        }),
        _ => {}
    }
}

#[cfg(unix)]
fn named_in(s: &str, key: &str, tool: &str, out: &mut Vec<(String, Kind)>) {
    let known = super::taint::facts::WRITERS.contains(&tool);
    // An MCP tool not known to write may only read the file it names.
    let sure = changes(tool) || !tool.contains('/');
    let low = key.to_ascii_lowercase();
    let profile = low.ends_with("profile") || low.ends_with("profiles");
    let path = !profile && PATH_FIELDS.iter().any(|f| low.ends_with(f));
    let patch = low.contains("patch") || low.contains("diff");
    if matches!(tool, "apply_patch" | "patch") && !path && !s.is_empty() {
        let marked =
            (s.contains('\n') || s.contains("***")) && (tool == "apply_patch" || !text_field(key));
        if patch || marked {
            // One patch, whole; a second one asks.
            match strict_patch(s) {
                Some(f) if !out.contains(&patched()) => {
                    out.extend(f.into_iter().map(|f| (f.to_string(), Kind::Sure)));
                }
                _ => out.push(unknown()),
            }
            out.push(patched());
            return;
        }
    }
    let mut targets = Vec::new();
    if patch || tool.contains("patch") {
        // Split as a patch tool does: at the line feed alone.
        targets.extend(s.split('\n').flat_map(header));
    }
    let has_targets = !targets.is_empty();
    out.append(&mut targets);
    if path {
        out.push((s.into(), if sure { Kind::Sure } else { Kind::Maybe }));
        // `a.ts,b.ts`: a tool may take it for two.
        if known && s.contains(|c: char| c.is_whitespace() || ",;|{}".contains(c)) {
            out.extend(in_text(s, true));
        }
    } else if known && move_field(key) {
        out.push((s.into(), Kind::Sure));
    } else if text_field(key) || has_targets {
        // A file's text is only text, and a patch's targets are read above.
    } else if MAYBE_PATH_FIELDS.iter().any(|f| last_word(key, f)) {
        let moves = MOVES.iter().any(|m| tool.contains(m));
        let kind = match (sure, moves) {
            (true, true) => Kind::Sure,
            (true, false) => Kind::Maybe,
            _ => Kind::Text,
        };
        out.push((s.into(), kind));
    } else if known {
        out.extend(in_text(s, true));
    } else {
        out.push((s.into(), Kind::Text));
    }
}

/// The file a line of a patch names: Codex's form, or a unified diff's, which
/// a removed line of text can look like too.
#[cfg(unix)]
fn header(line: &str) -> Vec<(String, Kind)> {
    let l = line.trim_start_matches([' ', '\t']);
    for p in [
        "*** Add File:",
        "*** Update File:",
        "*** Delete File:",
        "*** Move to:",
    ] {
        if let Some(f) = l.strip_prefix(p) {
            let f = f.strip_prefix(' ').unwrap_or(f);
            return vec![(f.to_string(), Kind::Sure)];
        }
    }
    for p in ["+++ ", "--- ", "rename to ", "copy to "] {
        if let Some(f) = line.strip_prefix(p) {
            let f = f.split('\t').next().unwrap_or(f);
            let bare = f.strip_prefix("a/").or_else(|| f.strip_prefix("b/"));
            return std::iter::once(f)
                .chain(bare)
                .map(|f| (f.to_string(), Kind::Maybe))
                .collect();
        }
    }
    Vec::new()
}

#[cfg(unix)]
fn quote(c: char) -> bool {
    matches!(
        c,
        '"' | '\'' | '`' | '\u{2018}' | '\u{2019}' | '\u{201c}' | '\u{201d}'
    )
}

/// Unicode's format, private-use and unassigned characters, and every space
/// but the plain one.
#[cfg(unix)]
fn odd(c: char) -> bool {
    use unicode_properties::{GeneralCategoryGroup as G, UnicodeGeneralCategory};
    c != ' ' && matches!(c.general_category_group(), G::Other | G::Separator)
}

/// Characters nobody sees: `odd` ones that are no space, and the marks and
/// letters of Unicode 17.0's Default_Ignorable_Code_Point.
#[cfg(unix)]
fn unseen(c: char) -> bool {
    (odd(c) && !c.is_whitespace())
        || matches!(c, '\u{34f}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180d}' | '\u{180f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{ffa0}' | '\u{e0100}'..='\u{e01ef}')
}

/// Whether a name is odd only in ways a real file's can be: macOS puts U+202F
/// in a screenshot's, joined emoji hold U+200D.
#[cfg(unix)]
fn odd_name(p: &str) -> bool {
    p.contains(odd) || !unicode_normalization::is_nfc(p)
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

/// Whether `given` is spelled as a plain path, after an `@` some tools drop: in
/// Unicode's composed form (NFC), of letters, marks, numbers, punctuation,
/// symbols and the plain space, with none of the rest below. `there`: the file
/// exists by this exact name, so an odd name is its own.
#[cfg(unix)]
fn plain(given: &str, there: bool) -> bool {
    let p = given.strip_prefix('@').unwrap_or(given);
    if p.is_empty()
        || given.len() > MAX_PATH
        || p.contains(|c: char| c.is_control() || c == '\\')
        || (!there && odd_name(p))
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
        // Unicode's other forms of a name take the longest.
        let each = if f.is_ascii() { 20 } else { 300 };
        if f.len() <= MAX_PATH && !super::work::spend(each * f.len()) {
            return None;
        }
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
            if !f.is_ascii() {
                use unicode_normalization::UnicodeNormalization;
                next.extend([f.nfc().collect(), f.nfd().collect(), f.nfkc().collect()]);
                next.push(f.replace(odd, " "));
                next.push(f.replace(unseen, ""));
            }
            next.push(percent_decoded(&f));
            // `a.ts:12`, `a.ts#L1`, `a?x`: a place in the file.
            let cuts = f.match_indices([':', '?', '#']).take(MAX_FORMS + 2);
            next.extend(cuts.map(|(i, _)| f[..i].into()));
        }
        for n in next {
            if !n.is_empty() && !out.contains(&n) {
                out.push(n);
            }
        }
    }
    Some(out)
}

static GATE_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// The package of the plugin that started this gate, which an agent can read
/// in place, so a change there is the next start's gate. The plugin's client
/// or launcher names it in derm's arguments (`--gate-dir`), from its own place
/// on the disk; no variable does. Never the home the user record names or a
/// folder above it, where every write would ask.
pub fn gate_dir(folder: &str) {
    let p = PathBuf::from(folder);
    let real = |p: PathBuf| std::fs::canonicalize(&p).unwrap_or(p);
    let p = real(p);
    let home = super::daemon::Env::process().home();
    if p.is_absolute() && p.parent().is_some() && !home.is_some_and(|h| real(h).starts_with(&p)) {
        let _ = GATE_DIR.set(p);
    }
}

/// derm's programs: the one that decides and those beside it, and the ones
/// installed.
#[cfg(unix)]
fn programs(homes: &[PathBuf]) -> Vec<PathBuf> {
    let exe = std::env::current_exe().ok();
    let beside = exe.iter().filter_map(|e| e.parent()).map(PathBuf::from);
    let system = [
        "/usr/bin",
        "/usr/local/bin",
        "/opt/homebrew/bin",
        "/home/linuxbrew/.linuxbrew/bin",
    ];
    let dirs: Vec<PathBuf> = beside
        .chain(homes.iter().map(|h| h.join(".local/bin")))
        .chain(system.iter().map(PathBuf::from))
        .collect();
    let named = dirs
        .iter()
        .flat_map(|d| ["derm", "derm-daemon", "derm-audit-feed"].map(|n| d.join(n)));
    exe.iter().cloned().chain(named).collect()
}

/// `to` as a path from `from`, both absolute, by the text.
#[cfg(unix)]
fn relative(from: &Path, to: &Path) -> PathBuf {
    let same = from
        .components()
        .zip(to.components())
        .take_while(|(a, b)| a == b)
        .count();
    let up = from.components().skip(same).map(|_| "..".as_ref());
    let down = to.components().skip(same).map(|c| c.as_os_str());
    up.chain(down).collect()
}

/// Whether a shell command names derm's own code, whole or from a folder of
/// the chat's: the package of the plugin that started this gate, or the
/// program that decides. The installed programs are control files already.
#[cfg(unix)]
pub fn names_own_code(command: &str, folders: &[PathBuf]) -> bool {
    let own = GATE_DIR
        .get()
        .cloned()
        .into_iter()
        .chain(std::env::current_exe());
    let own: Vec<PathBuf> = own
        .flat_map(|p| [std::fs::canonicalize(&p).unwrap_or_default(), p])
        .filter(|p| p.is_absolute())
        .collect();
    let names = own.iter().flat_map(|p| {
        let from = folders.iter().filter(|f| f.is_absolute());
        from.map(|f| relative(f, p)).chain([p.clone()])
    });
    let text = fold_text(command);
    let texts = [derm_core::policy::unquote(&text), text];
    names
        .map(|n| fold_text(&n.to_string_lossy()))
        .filter(|n| n.contains(|c| c != '.' && c != '/'))
        .any(|n| texts.iter().any(|t| names_entry(t, &n)))
}

#[cfg(not(unix))]
pub fn names_own_code(_: &str, _: &[PathBuf]) -> bool {
    false
}

/// Why an allowed write asks, or `None` when it does not. A relative path is
/// read from each of `folders`, and `~/` under each of `homes`, the one the
/// user record names among them: derm's own folder is there, and a tool may go
/// by `HOME`. A policy other than `policy.json` is a file of that folder too.
/// `omp`: the agent is [`OMP`].
#[cfg(unix)]
pub fn reason(
    normalized: &str,
    input: &Value,
    folders: &[PathBuf],
    homes: &[PathBuf],
    omp: bool,
) -> Option<String> {
    let mut files = Vec::new();
    let last = normalized.rsplit('_').next().unwrap_or(normalized);
    let own = super::taint::facts::WRITERS.contains(&normalized)
        || (!normalized.contains('/')
            && matches!(
                last,
                "edit" | "patch" | "lsp" | "notebook" | "vim" | "hashline"
            ));
    if omp && own {
        files = path_and_text(input);
    } else {
        written(input, "", normalized, 0, &mut files);
    }
    super::work::start();
    files.retain(|(v, _)| !v.is_empty());
    if super::taint::facts::WRITERS.contains(&normalized)
        && !files.iter().any(|(_, k)| *k == Kind::Sure)
    {
        return Some("a write that names no file derm can read".into());
    }
    let mut seen = std::collections::HashSet::new();
    files.retain(|f| seen.insert(f.clone()));
    let guard = Guard::new(input, folders, homes);
    let why = files.iter().find_map(|(v, k)| guard.reason(v, *k));
    why.or_else(|| super::work::over().map(Into::into))
}

/// The text with the home's variables (`$HOME`, `${HOME}`, `%USERPROFILE%`)
/// replaced, and where the last of them started. A tool may expand them, or
/// take them for a name.
#[cfg(unix)]
fn home_expanded(t: &str, home: &str) -> Option<(String, usize)> {
    let low = t.to_ascii_lowercase();
    let (mut out, mut last, mut i) = (String::new(), None, 0);
    while let Some(c) = t[i..].chars().next() {
        let hit = ["$home", "${home}", "%userprofile%", "%home%"]
            .iter()
            .find(|n| {
                low[i..].strip_prefix(**n).is_some_and(|rest| {
                    **n != "$home"
                        || !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                })
            });
        match hit {
            Some(n) => {
                last = Some(out.len());
                out.push_str(home);
                i += n.len();
            }
            None => {
                out.push(c);
                i += c.len_utf8();
            }
        }
    }
    last.map(|l| (out, l))
}

/// Every place one spelling may mean, and whether only a link on the way there
/// counts. No reading replaces another: the name as it stands is always among
/// them. `~`, another user's home and the home's variables are a name and what
/// they expand to; a backslash is part of a name, a separator and an escape; a
/// relative path starts in each folder; an absolute one may be taken from a
/// folder too.
#[cfg(unix)]
fn readings(p: &str, homes: &[PathBuf], folders: &[PathBuf]) -> Vec<(PathBuf, bool)> {
    // Up to seven spellings for each home, from each folder.
    let most = (1 + 7 * homes.len()) * (1 + folders.len());
    if !super::work::spend(most * (100 + p.len() / 8)) {
        return Vec::new();
    }
    let mut spelled = vec![p.to_string()];
    if p.contains('\\') {
        spelled.extend([p.replace('\\', "/"), p.replace('\\', "")]);
    }
    for t in spelled.clone() {
        for h in homes {
            let home = h.to_string_lossy();
            if let Some(rest) = t.strip_prefix('~') {
                if rest.is_empty() || rest.starts_with('/') {
                    spelled.push(format!("{home}{rest}"));
                } else if let Some(all) = h.parent() {
                    spelled.push(format!("{}/{rest}", all.display()));
                }
            }
            if let Some((full, last)) = home_expanded(&t, &home) {
                spelled.push(full[last..].to_string());
                spelled.push(full);
            }
        }
    }
    let mut out = Vec::new();
    for t in spelled {
        let absolute = t.starts_with('/');
        let below = t.trim_start_matches('/');
        out.extend(folders.iter().map(|f| (f.join(below), absolute)));
        if absolute {
            out.push((PathBuf::from(t), false));
        }
    }
    out
}

/// The folders a call names for its relative paths, each in every reading.
#[cfg(unix)]
fn folders_in(
    v: &Value,
    key: &str,
    depth: usize,
    homes: &[PathBuf],
    chat: &[PathBuf],
    out: &mut Vec<PathBuf>,
) {
    const FIELDS: &[&str] = &[
        "cwd",
        "dir",
        "directory",
        "folder",
        "root",
        "workspace",
        "base",
        "basepath",
        "base_path",
    ];
    if depth > 64 {
        return super::work::leave_out();
    }
    match v {
        Value::String(s) => {
            let low = key.to_ascii_lowercase();
            let names = FIELDS.iter().any(|f| low.ends_with(f));
            if names && !s.is_empty() && s.len() <= MAX_PATH && !s.contains('\0') {
                for (at, _) in readings(s, homes, chat) {
                    if out.contains(&at) {
                        continue;
                    }
                    if out.len() > MAX_FORMS {
                        return super::work::leave_out();
                    }
                    out.push(at);
                }
            }
        }
        Value::Array(a) => a
            .iter()
            .for_each(|x| folders_in(x, key, depth + 1, homes, chat, out)),
        Value::Object(o) => o
            .iter()
            .for_each(|(k, x)| folders_in(x, k, depth + 1, homes, chat, out)),
        _ => {}
    }
}

/// What a write must not reach unasked, for the files of one call.
#[cfg(unix)]
struct Guard<'a> {
    own_folders: Vec<Id>,
    own_files: Vec<Id>,
    gate: Vec<Id>,
    programs: Vec<Id>,
    /// Where a relative path may start: the chat's folders, and any the call
    /// names.
    folders: Vec<PathBuf>,
    /// Where the chat's own folders really are. A call can name any other.
    bases: Vec<PathBuf>,
    homes: &'a [PathBuf],
}

#[cfg(unix)]
impl<'a> Guard<'a> {
    fn new(input: &Value, folders: &[PathBuf], homes: &'a [PathBuf]) -> Guard<'a> {
        let absolute = folders.iter().filter(|f| f.is_absolute());
        let chat: Vec<PathBuf> = absolute.cloned().collect();
        let mut folders = chat.clone();
        folders_in(input, "", 0, homes, &chat, &mut folders);
        folders.dedup();
        Guard {
            own_folders: homes.iter().filter_map(|h| id(&h.join(".derm"))).collect(),
            own_files: homes
                .iter()
                .flat_map(|h| [h.join(".derm/policy.json"), h.join(".derm/asks.json")])
                .filter_map(|f| id(&f))
                .collect(),
            gate: GATE_DIR.get().into_iter().filter_map(|f| id(f)).collect(),
            programs: programs(homes).iter().filter_map(|f| id(f)).collect(),
            bases: chat
                .iter()
                .filter_map(|f| leads(f).map(|p| p.path))
                .filter(|b| b != Path::new("/"))
                .collect(),
            folders,
            homes,
        }
    }

    /// Whether the file exists by this exact name.
    fn there(&self, p: &str) -> bool {
        readings(p, self.homes, &self.folders)
            .iter()
            .any(|(a, _)| leads(a).is_some_and(|x| x.last.is_some()))
    }

    /// Why a write to `value` asks.
    fn reason(&self, value: &str, kind: Kind) -> Option<String> {
        let sure = kind == Kind::Sure;
        // A name with many blanks around it is still one.
        let value = if kind == Kind::Text && value.len() > MAX_TEXT {
            value.trim()
        } else {
            value
        };
        if sure && !plain(value, false) && !(plain(value, true) && self.there(value)) {
            return Some(NOT_PLAIN.into());
        }
        if value.len() > MAX_TEXT {
            return (kind != Kind::Text).then(|| "a text too long to look for a path in".into());
        }
        let forms = match forms(value) {
            Some(f) => f,
            None if sure => return Some(super::work::over().unwrap_or(NOT_PLAIN).into()),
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
            for (abs, link_only) in readings(&p, self.homes, &self.folders) {
                // A tool may read `..` before it opens the path, or leave it
                // to the system, which takes it after the link before it.
                let short = without_dot_dot(&abs);
                let other = (short != abs).then_some(abs);
                for a in std::iter::once(short).chain(other) {
                    if let Some(why) = self.at(&a, text || link_only) {
                        return Some(why);
                    }
                }
            }
            if let Some(why) = super::work::over() {
                return Some(why.into());
            }
        }
        None
    }

    fn at(&self, a: &Path, text: bool) -> Option<String> {
        let Some(place) = leads(a) else {
            let why = super::work::over().unwrap_or("where the file really is cannot be read");
            return Some(why.into());
        };
        // By identity, so another letter case, a linked home and a second name
        // for the file itself count too.
        if place.ids.iter().any(|i| self.own_folders.contains(i))
            || place.last.is_some_and(|i| self.own_files.contains(&i))
        {
            return Some("the file is derm's own".into());
        }
        if (!text || !place.links.is_empty())
            && (place.ids.iter().any(|i| self.gate.contains(i))
                || place.last.is_some_and(|i| self.programs.contains(&i)))
        {
            return Some("the file is derm's own code".into());
        }
        // Inside the chat's folder only the part below it counts: an agent's
        // workspace may lie in a folder of the lists (OpenClaw's does).
        let base = self.bases.iter().find(|b| place.path.starts_with(b));
        let below = base
            .and_then(|b| place.path.strip_prefix(b).ok())
            .unwrap_or(&place.path);
        // In a text only a link counts, and inside the chat's folder only one
        // below it.
        let linked = |l: &PathBuf| base.is_none_or(|b| l.starts_with(b));
        if text && !place.links.iter().any(linked) {
            return None;
        }
        let below = below.to_string_lossy();
        // The lists hold some 150 names.
        if !super::work::spend(150 * (40 + below.len())) {
            return super::work::over().map(Into::into);
        }
        named(&fold_text(&below)).map(|what| format!("the file really is {what}"))
    }
}

#[cfg(not(unix))]
pub fn reason(_: &str, _: &Value, _: &[PathBuf], _: &[PathBuf], _: bool) -> Option<String> {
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
struct Place {
    path: PathBuf,
    /// Every folder and file on the way that exists.
    ids: Vec<Id>,
    /// The last part, when it exists.
    last: Option<Id>,
    /// The links on the way.
    links: Vec<PathBuf>,
}

/// Where an absolute path leads, the way the system walks it: each link
/// followed, `..` taken after the link before it, what is missing kept as
/// written. `None` when that cannot be read (a loop, no permission), or derm
/// has looked up all it does for one call.
#[cfg(unix)]
fn leads(p: &Path) -> Option<Place> {
    use std::ffi::OsString;
    use std::io::ErrorKind::{InvalidFilename, NotADirectory, NotFound};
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
    if !super::work::spend(1_000 + 50 * p.as_os_str().len()) {
        return None;
    }
    let mut todo = parts(p);
    let mut at: Vec<(OsString, Option<Id>)> = Vec::new();
    let mut links = Vec::new();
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
            match super::work::at(&here)? {
                Ok(At::Link(to)) => {
                    links.push(here);
                    if links.len() > MAX_LINKS {
                        return None;
                    }
                    if to.is_absolute() {
                        at.clear();
                    }
                    todo.extend(parts(&to));
                    continue;
                }
                Ok(At::There(i)) => found = Some(i),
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
        links,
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

/// `%2D` in `s` as the character it stands for.
pub(crate) fn percent_decoded(s: &str) -> String {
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
            out.into_iter()
                .filter(|(_, k)| *k == Kind::Sure)
                .map(|(v, _)| v)
                .collect::<Vec<_>>()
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
                json!({"command": "*** Begin Patch\n*** Update File: a b.txt\n*** Move to: c\n@@\n-x\n+y\n*** Delete File: d\n*** End Patch"})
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
        for t in [
            "bash",
            "terminal",
            "read",
            "grep",
            "exa/search",
            "fs/get_file",
        ] {
            assert!(!writes(t, "pi"), "{t}");
        }
        for t in [
            "write",
            "multiedit",
            "apply_patch",
            "replace",
            "fs/move_file",
        ] {
            assert!(writes(t, "pi"), "{t}");
        }
    }

    #[test]
    fn an_edit_in_another_form_asks() {
        let root =
            std::env::temp_dir().join(format!("derm-edit-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(root.join(".claude")).unwrap();
        std::os::unix::fs::symlink(".claude", root.join("l")).unwrap();
        let asks = |tool: &str, v: Value| {
            reason(tool, &v, std::slice::from_ref(&root), &[], false).is_some()
        };
        let got = [
            asks("edit", json!({"input": "[a.ts#A1B2]\n+x"})),
            asks("edit", json!({"path": "a.ts", "input": "[l/x#A1B2]"})),
            asks("edit", json!({"path": "a.ts", "newText": "x\nsee .bashrc"})),
            asks("fs/move_file", json!({"source": "a", "destination": " b"})),
            asks("fs/move_file", json!({"source": "a", "destination": "b"})),
            asks(
                "gh/update_issue",
                json!({"url": "https://example.com/a?b#c", "to": " Bob "}),
            ),
        ];
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(got, [true, true, false, true, false, false]);
    }

    #[test]
    fn file_addresses_are_paths() {
        assert_eq!(percent_decoded("/a%20b%2Fc%"), "/a b/c%");
    }
}

#[cfg(all(test, unix))]
mod many_names_tests {
    use super::*;
    use crate::gate::work::on_a_slow_disk;
    use serde_json::json;

    const MANY: &str = "the call names more places than derm looks up";
    const SLOW: &str = "the disk answers too slowly for derm to look up every place the call names";

    /// A project with links into the home's `.ssh`, and the home.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Scratch {
            let id = uuid::Uuid::new_v4().simple().to_string();
            let dir = std::env::temp_dir().join(format!("derm-many-{}", &id[..8]));
            for d in ["p/src", "p/far", "home/.ssh"] {
                std::fs::create_dir_all(dir.join(d)).unwrap();
            }
            let dir = std::fs::canonicalize(dir).unwrap();
            let link = |to: &str, at: &str| {
                std::os::unix::fs::symlink(dir.join(to), dir.join(at)).unwrap();
            };
            link("home/.ssh", "p/l");
            link("home/.ssh/key", "p/far/key");
            Scratch(dir)
        }

        fn reason(&self, tool: &str, input: Value) -> Option<String> {
            let (p, home) = (self.0.join("p"), self.0.join("home"));
            super::reason(tool, &input, &[p], &[home], false)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Every name was looked up in each of its forms, from every folder the
    /// call names, without an end: the time a call took grew with all three.
    #[test]
    fn a_call_that_names_more_places_than_derm_looks_up_asks() {
        let s = Scratch::new();
        let names = |n: usize| -> Vec<String> {
            (0..n)
                .map(|i| format!("src/f{i}.ts:1:2:3:4:5:6:7"))
                .collect()
        };
        let call = |n: usize| s.reason("files/change_many", json!({ "paths": names(n) }));
        assert_eq!(call(20), None);
        assert_eq!(call(1000).as_deref(), Some(MANY));
        // The next call starts anew.
        assert_eq!(call(20), None);
        // The same name again is no new place.
        let same = vec!["src/a.ts:1:2:3:4:5:6:7"; 1000];
        assert_eq!(
            s.reason("files/change_many", json!({ "paths": same })),
            None
        );
    }

    /// Nothing counted how long the disk takes to answer: with a folder on
    /// another machine, a call with some hundred names could wait for minutes.
    #[test]
    fn a_call_that_waits_long_for_the_disk_asks() {
        let s = Scratch::new();
        let slow = std::time::Duration::from_millis(20);
        let names: Vec<String> = (0..200).map(|i| format!("src/f{i}.ts")).collect();
        let many = || s.reason("files/change_many", json!({ "paths": names }));
        assert_eq!(many(), None);
        assert_eq!(on_a_slow_disk(slow, many).as_deref(), Some(SLOW));
        // One file is still looked up.
        let one = json!({ "file_path": s.0.join("p/src/a.ts"), "content": "x" });
        assert_eq!(on_a_slow_disk(slow, || s.reason("write", one)), None);
    }

    /// What the checks of one call wait for the disk counts together.
    #[test]
    fn a_call_on_a_slow_disk_is_decided_in_time() {
        use crate::gate::core::{decide_call, GateCall, LoadedPolicy};
        let s = Scratch::new();
        let policy = r#"{"version":1,"servers":["files"],"rules":[{"tool":"*","action":"allow"}]}"#;
        let loaded = LoadedPolicy {
            policy: derm_core::policy::parse(policy).unwrap(),
            problem: None,
        };
        let home = s.0.join("home").to_string_lossy().into_owned();
        let env = crate::gate::daemon::Env::default().with("HOME", &home);
        let decide = |tool: &str, input: Value| {
            let call = GateCall {
                harness: "claude-code".into(),
                tool: tool.into(),
                tool_input: input,
                cwd: Some(s.0.join("p")),
                folders: vec![s.0.join("p")],
                ..GateCall::default()
            };
            let slow = std::time::Duration::from_millis(20);
            on_a_slow_disk(slow, || decide_call(&loaded, &call, &env))
        };
        let one = json!({ "file_path": s.0.join("p/src/a.ts"), "content": "x" });
        let a = decide("Write", one);
        assert_eq!(a.action, derm_core::policy::Action::Allow, "{}", a.reason);
        let names: Vec<String> = (0..200).map(|i| format!("src/f{i}.ts")).collect();
        let a = decide("mcp__files__change_many", json!({ "paths": names }));
        assert_eq!(a.action, derm_core::policy::Action::Ask, "{}", a.reason);
        assert!(a.reason.contains(SLOW), "{}", a.reason);
    }

    /// Past 64 folders, and in a field past 4000 words, derm looked no
    /// further and let the call run.
    #[test]
    fn what_derm_does_not_look_at_asks() {
        let s = Scratch::new();
        let mut input = json!({ "path": "key" });
        for i in 0..70 {
            input[format!("at{i}_cwd")] = json!(format!("src{i}"));
        }
        assert!(s.reason("files/change", json!({ "path": "key" })).is_none());
        input["last_cwd"] = json!("far");
        assert!(s.reason("files/change", input).is_some(), "70 folders");
        // The same folder named often is one.
        let row = json!({ "path": "src/a.ts", "database": "main" });
        let rows = json!({ "rows": vec![row; 200] });
        assert_eq!(s.reason("files/change", rows), None);
        let words = |n: usize| -> String { (0..n).map(|i| format!("w{i}\n")).collect() };
        for n in [10, 6000] {
            let note = format!("{}l/key", words(n));
            let input = json!({ "file_path": "src/a.ts", "note": note });
            assert!(s.reason("edit", input).is_some(), "{n} words");
        }
        // Blanks around a name do not make it too long for one.
        for n in [10, 70_000] {
            let note = format!("{}l/key", " ".repeat(n));
            assert!(s.reason("files/change", json!({ "note": note })).is_some());
        }
        assert_eq!(s.reason("files/change", json!({ "note": words(10) })), None);
    }
}
