//! M-6 (F5R-9's `signin.read` half; P2R-4's rest; wave A3 run 6): a
//! harness's own file tool that reaches an agent account's sign-in store
//! (`<agents root>/<slug>/signin/...`) or its Pi chat folders
//! (`<agents root>/<slug>/pi-chats/...`) is asked about, whatever the policy
//! allows. A deny stays a deny ([`super::core`] runs this on an allow only).
//! `derm hook` and `derm gate serve` reach it through `gate::core`;
//! `derm acp`, which decides in `gate::decide` and never calls
//! `gate::core`, runs it there too (fix pass 1, separate review 1's RV1-4).
//!
//! Why the gate: the harness's own file tools (Claude Code's Read, Write,
//! Edit, NotebookEdit, Grep and Glob; Pi's read, write, edit, grep, find
//! and ls; Codex's `apply_patch` and its function tools such as
//! `view_image`) run inside the harness's process, which must read its own
//! store, so neither the tool domain (which hides the store from tool
//! commands) nor the daemon's `signin.read` flag (which leaves out the
//! harness's own program, `installs/project.rs`) stands in front of them.
//! Before this the default preset answered "allow, rule read allow" to
//! Claude Code's Read of `signin/claude-code/.credentials.json` (merge
//! check, `acct_merge2.md` Look out 3, V by run).
//!
//! What is read (each harness's own shapes at derm's pins; research in
//! `plans/parallel/auto_A3_s6.md`):
//! - the top-level string fields [`PATH_KEYS`] of any tool's input but a
//!   shell's (a shell's commands run in the tool domain): Claude Code
//!   2.1.322's `file_path` and `notebook_path` and Grep's and Glob's `path`;
//!   Pi 1.6.0's `path`; a Codex function tool's raw arguments (`view_image`'s
//!   `path`). The rest of [`PATH_KEYS`] are other agents' names for a path,
//!   read too because an extra ask is the side that fails safe. Only
//!   top-level string fields are read: an MCP tool that takes a list of
//!   paths, a `source`/`destination` pair or a nested object is not seen
//!   (best effort; an MCP server opens its files in its own process,
//!   outside the gate's view, case 333);
//! - a path glob's `pattern` (Claude Code's Glob, Pi's find): its part
//!   before the first wildcard, from the search's folder;
//! - a patch's `*** Add/Update/Delete File:` and `*** Move to:` headers
//!   (`patch_paths::named`, Codex's `apply_patch`);
//! - a walk with no `path` (Grep, Glob, find, ls, grep): the call's folder.
//!
//! How a path is read: as written, trimmed (Claude Code's `expandPath`), and
//! as Pi 1.6.0's `resolveToCwd` reads it (`utils/paths.js:100-128`: Unicode
//! spaces as spaces, a leading `@` dropped, `~` and `~/` as `$HOME`, a
//! `file://` URL decoded); each joined to the call's folder lexically (`..`
//! drops a part, as Node's `path.resolve` and Codex do) and also as the
//! kernel walks it. Each of those is also read in the other spellings the
//! harnesses open when it is missing ([`fallbacks`]): Pi's `read` resolves
//! with `resolveReadPathAsync` (`dist/core/tools/read.js:197`), which wraps
//! `resolveToCwd` and then tries `" AM."`/`" PM."` with U+202F, the NFD
//! form, `'` as U+2019, and NFD with U+2019 (`path-utils.js:72-98`); Claude
//! Code 2.1.322's Read swaps the space before `AM.png`/`PM.png` (`_ct`);
//! OpenClaw 2026.10.8's `read` rewrites the last part (Unicode spaces,
//! `AM`/`PM` at a word boundary, both quote swaps, NFC and NFD); oh-my-pi
//! 18.16.0's `read` also opens the shell-unescaped spelling. Pi's write,
//! edit, grep, find and ls use `resolveToCwd` alone. derm has no Unicode
//! table for NFC or NFD, so a read-like tool's ([`READ_TOOLS`]) missing path
//! with a character outside ASCII asks for every harness but those checked
//! by source to make no such try ([`CHECKED_READERS`]: Claude Code and
//! Codex), and those others' paths are also read shell-unescaped (separate
//! review 3, RV3-1 and RV3-2, the list turned around as the driver
//! decided). `derm acp`'s requests get neither ([`check`]; RV2-1). A path
//! through `/proc/self`,
//! `/proc/thread-self`, `/proc/<pid>` or `/dev/fd` names the process that
//! opens it, so it cannot be resolved here and asks (RV2-2,
//! `patch_paths`). Each is followed through every link
//! on the way (`patch_paths`). Any of those inside a store, or a walk's
//! folder above one (`/`, `/var`, ..., `<agents root>/<slug>`), asks; so
//! does a path that cannot be resolved (a link loop, a bad `file://` URL,
//! `~` with no `$HOME`, a relative path with no folder). Names are compared
//! in ASCII lower case, as macOS's default file system compares them.
//!
//! Not covered (named in the status doc): a hard link to a store file made
//! elsewhere (the tool domain's Landlock refuses a link out of a hierarchy
//! it does not grant, case 381; a harness's own file tools make no links);
//! a link swapped between this check and the harness's open (as
//! `patch_paths`); a bind mount of a store elsewhere; Unicode normalization
//! of a name by the file system itself (macOS, where accounts are off, G2;
//! Pi's own NFD try is the fail-safe above).

use std::path::{Path, PathBuf};

use derm_core::policy::{Step, SHELL_TOOLS};
use derm_core::project::layout;
use serde_json::Value;

/// Where every agent account's home is: Linux's, and macOS's real path
/// (`/var` is a link into `/private`): `derm-daemon`'s, the folders its
/// `signin.read` flag reads by.
pub const AGENTS_ROOTS: [&str; 2] = [
    derm_daemon::installs::project::AGENTS_ROOT,
    derm_daemon::installs::project::MAC_AGENTS_ROOT,
];

/// The input fields read as paths.
pub const PATH_KEYS: [&str; 7] = [
    "file_path",
    "notebook_path",
    "path",
    "filePath",
    "absolute_path",
    "dir_path",
    "directory",
];

/// Tools that walk a folder: with no path they start in the call's folder.
const WALKERS: [&str; 4] = ["grep", "glob", "find", "ls"];

/// Tools whose `pattern` is a path glob.
const PATH_GLOBS: [&str; 2] = ["glob", "find"];

/// What a path reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// Inside `<root>/<slug>/signin`.
    Signin,
    /// Inside `<root>/<slug>/pi-chats`.
    PiChats,
    /// A folder above a store (`/` to `<root>/<slug>`).
    Above,
}

/// The harnesses checked by source to open a missing path in no spelling
/// derm cannot compute (separate review 3, RV3-1: the fail-safe is turned
/// around, on for every other harness, as the driver decided):
/// - Claude Code 2.1.322: its Read trims, expands `~` and resolves, and on
///   ENOENT tries only `_ct`, the `AM.png`/`PM.png` space swap, which
///   [`fallbacks`] models (`claude` binary, sha256 `bfb3703a...`);
/// - Codex 0.167.2: `view_image` joins the path to the cwd lexically
///   (`PathUri::join`) and fails on a miss (`core/src/tools/handlers/
///   view_image.rs:144-175` at `ce21072`); it has no other read tool.
///
/// `derm acp`'s requests are opened by the client as written and use
/// [`check`] (separate review 2, RV2-1).
pub const CHECKED_READERS: [&str; 2] = ["claude-code", "codex"];

/// Read-like tools (normalized names): every harness's name for a tool
/// that opens one file to read it. A name here only adds asks.
pub const READ_TOOLS: [&str; 10] = [
    "read",
    "read_file",
    "read_many_files",
    "readfile",
    "read_text_file",
    "view",
    "view_file",
    "view_image",
    "notebookread",
    "open",
];

/// What a harness's tool also opens that derm cannot always compute.
#[derive(Clone, Copy, Default)]
struct Tries {
    /// A read-like tool of a harness outside [`CHECKED_READERS`]: a missing
    /// path with a character outside ASCII asks (its NFC or NFD form, as
    /// Pi's, oh-my-pi's and OpenClaw's `read` open it, is not computed).
    unicode: bool,
    /// A harness outside [`CHECKED_READERS`]: the path is also read
    /// shell-unescaped, as oh-my-pi's `read` opens it.
    unescape: bool,
}

/// [`check`] for a call of `harness`'s: with the fail-safe and the
/// unescaped spelling unless `harness` is one of [`CHECKED_READERS`].
pub fn check_for(
    harness: &str,
    normalized: &str,
    input: &Value,
    cwd: Option<&Path>,
    home: Option<&str>,
) -> Option<(Step<'static>, String)> {
    let unchecked = !CHECKED_READERS.contains(&harness);
    let tries = Tries {
        unicode: unchecked && READ_TOOLS.contains(&normalized),
        unescape: unchecked,
    };
    check_with(normalized, input, cwd, home, tries)
}

/// The step and the reason when `normalized`'s input reaches a store; never
/// the input's text. With no fail-safe and no unescaped spelling:
/// [`check_for`] adds them for the harnesses that need them.
pub fn check(
    normalized: &str,
    input: &Value,
    cwd: Option<&Path>,
    home: Option<&str>,
) -> Option<(Step<'static>, String)> {
    check_with(normalized, input, cwd, home, Tries::default())
}

fn check_with(
    normalized: &str,
    input: &Value,
    cwd: Option<&Path>,
    home: Option<&str>,
    tries: Tries,
) -> Option<(Step<'static>, String)> {
    if cfg!(not(unix)) || SHELL_TOOLS.contains(&normalized) {
        return None;
    }
    let mut named: Vec<String> = Vec::new();
    if let Value::Object(fields) = input {
        for k in PATH_KEYS {
            if let Some(Value::String(s)) = fields.get(k) {
                named.push(s.clone());
            }
        }
        let root = fields
            .get("path")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(".");
        if WALKERS.contains(&normalized) && !named.iter().any(|s| !s.is_empty()) {
            named.push(".".into());
        }
        if PATH_GLOBS.contains(&normalized) {
            if let Some(pattern) = fields.get("pattern").and_then(Value::as_str) {
                let lit = literal_dir(pattern);
                named.push(if lit.starts_with('/') {
                    lit
                } else {
                    format!("{root}/{lit}")
                });
            }
        }
    }
    if matches!(normalized, "apply_patch" | "patch") {
        let mut texts = Vec::new();
        strings(input, &mut texts, 0);
        for t in texts {
            named.extend(super::patch_paths::named(t));
        }
    }
    if named.is_empty() {
        return None;
    }
    let base = match cwd.filter(|c| c.is_absolute()) {
        Some(c) => Some(c.to_path_buf()),
        None => std::env::current_dir().ok(),
    };
    let mut unresolved = false;
    let mut found: Option<Reach> = None;
    for s in &named {
        match reach_of(s, base.as_deref(), home, tries) {
            Ok(Some(r)) => {
                found = Some(match (found, r) {
                    (Some(Reach::Signin), _) | (_, Reach::Signin) => Reach::Signin,
                    (Some(Reach::PiChats), _) | (_, Reach::PiChats) => Reach::PiChats,
                    _ => Reach::Above,
                })
            }
            Ok(None) => {}
            Err(()) => unresolved = true,
        }
    }
    match found {
        Some(Reach::Signin) => Some((
            Step::SecretPath,
            "input names an agent account's sign-in store (signin/)".into(),
        )),
        Some(Reach::PiChats) => Some((
            Step::RunsLaterPath,
            "input names an agent account's Pi chat folder (pi-chats/), which Pi reads again"
                .into(),
        )),
        Some(Reach::Above) => Some((
            Step::SecretPath,
            "input names a folder that holds agent accounts' sign-in stores".into(),
        )),
        None if unresolved => Some((
            Step::SecretPath,
            "a path the tool names cannot be resolved, so derm cannot tell whether it reaches an agent account's sign-in store".into(),
        )),
        None => None,
    }
}

/// What one named path reaches, in any of its readings; `Err` when one of
/// them cannot be resolved and none reaches a store. With `tries.unicode`,
/// a missing path with any character outside ASCII in any reading is taken
/// as unresolved (asks): its NFC and NFD forms are not computed. With
/// `tries.unescape`, each reading is also read shell-unescaped.
fn reach_of(
    s: &str,
    base: Option<&Path>,
    home: Option<&str>,
    tries: Tries,
) -> Result<Option<Reach>, ()> {
    let mut spellings = vec![s.to_string(), s.trim().to_string()];
    let mut unresolved = false;
    match pi_spelling(s, home) {
        Ok(p) => spellings.push(p),
        Err(()) => unresolved = true,
    }
    spellings.dedup();
    let mut best: Option<Reach> = None;
    let mut note = |r: Option<Reach>| {
        if let Some(r) = r {
            if best.is_none_or(|b| b == Reach::Above && r != Reach::Above) {
                best = Some(r);
            }
        }
    };
    for sp in spellings.iter().filter(|s| !s.is_empty()) {
        let (lexical, raw) = if sp.starts_with('/') {
            (
                super::patch_paths::lexical(Path::new("/"), sp),
                PathBuf::from(sp),
            )
        } else if let Some(b) = base {
            (super::patch_paths::lexical(b, sp), b.join(sp))
        } else {
            unresolved = true;
            continue;
        };
        note(reach(&lexical));
        // The NFC and NFD tries (Pi `path-utils.js:83-86, 93-96`; oh-my-pi
        // `path-utils.ts:1267-1271`; OpenClaw `path-utils-S10YpSZj.mjs:
        // 57-58`): fail safe, with no Unicode table in derm.
        if tries.unicode && !lexical.as_os_str().is_ascii() && !lexical.exists() {
            unresolved = true;
        }
        let mut bases = vec![lexical.to_string_lossy().into_owned()];
        bases.push(raw.to_string_lossy().into_owned());
        if tries.unescape {
            for i in 0..2 {
                let u = shell_unescaped(&bases[i]);
                if u != bases[i] {
                    bases.push(u);
                }
            }
        }
        let mut paths: Vec<PathBuf> = Vec::new();
        for b in &bases {
            for v in std::iter::once(b.clone()).chain(fallbacks(b)) {
                let v = PathBuf::from(v);
                if !paths.contains(&v) {
                    paths.push(v);
                }
            }
        }
        for p in &paths {
            match super::patch_paths::resolve_past_unsearchable(p) {
                Ok(real) => note(reach(&real)),
                Err(_) => unresolved = true,
            }
        }
    }
    match best {
        Some(r) => Ok(Some(r)),
        None if unresolved => Err(()),
        None => Ok(None),
    }
}

/// The other spellings of an absolute path that a harness's own file tool
/// opens when that path is missing (separate review 1, RV1-1 and RV1-3),
/// each checked whether or not the path exists (an extra check only adds
/// asks):
/// - Pi 1.6.0's `read` (`resolveReadPathAsync`, `dist/core/tools/
///   path-utils.js:72-98`): `/ (AM|PM)\./gi` with U+202F for the space, and
///   every `'` as U+2019 (its NFD tries are `reach_of`'s fail-safe);
/// - Claude Code 2.1.322's Read on ENOENT (`_ct` in the `claude` binary): a
///   last part `<x>[ |U+202F](AM|PM).png` with that space swapped for the
///   other, at its first place in the path;
/// - OpenClaw 2026.10.8's `read` on ENOENT or ENOTDIR ([`openclaw_variants`]),
///   but for the NFC and NFD forms of a name outside ASCII, which
///   `reach_of`'s fail-safe covers (separate review 3, RV3-1).
fn fallbacks(abs: &str) -> Vec<String> {
    let mut out = openclaw_variants(abs);
    let mut add = |v: String| {
        if v != abs && !out.contains(&v) {
            out.push(v);
        }
    };
    add(pi_am_pm(abs));
    if abs.contains('\'') {
        add(abs.replace('\'', "\u{2019}"));
    }
    if let Some(cc) = claude_am_pm_png(abs) {
        add(cc);
    }
    out
}

/// OpenClaw 2026.10.8's `collectReadPathVariants` (`dist/path-utils-
/// S10YpSZj.mjs:48-63`), which `resolveReadToolPathFromAbsolute`
/// (`dist/tools-i9GF7Q5n.mjs:1396-1418`) probes when the path is missing.
/// Only the last part changes (Node's `basename`, trailing `/` dropped, and
/// the path before it as `slice(0, length - name.length)`): Unicode spaces
/// as spaces; as that and with [`openclaw_am_pm`]; each with `‘`/`’` as `'`
/// and with `'`/`‘` as `’`. NFC and NFD are left to the fail-safe: for a
/// name in ASCII with those quotes and U+202F both are the name itself.
fn openclaw_variants(abs: &str) -> Vec<String> {
    let name = abs.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    let Some(parent) = abs.get(..abs.len() - name.len()) else {
        return Vec::new();
    };
    let spaced: String = name.chars().map(unicode_space_as_space).collect();
    let mut out = Vec::new();
    for s in [spaced.clone(), openclaw_am_pm(&spaced)] {
        let straight = s.replace(['\u{2018}', '\u{2019}'], "'");
        let curly = s.replace(['\'', '\u{2018}'], "\u{2019}");
        for q in [straight, curly] {
            let v = format!("{parent}{q}");
            if v != abs && !out.contains(&v) {
                out.push(v);
            }
        }
    }
    out
}

/// OpenClaw's `tryMacOSScreenshotPath`: `filePath.replace(/ (?=(?:AM|PM)
/// (?:\b|\.))/gi, "\u202F")`. Without the `u` flag `i` folds ASCII letters
/// only, and `\b` after `M` holds at the end or before any character that
/// is not `[A-Za-z0-9_]`.
fn openclaw_am_pm(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len() + 4);
    let mut last = 0;
    for i in 0..b.len() {
        if b[i] == b' '
            && i + 2 < b.len()
            && matches!(b[i + 1], b'A' | b'a' | b'P' | b'p')
            && matches!(b[i + 2], b'M' | b'm')
            && b.get(i + 3)
                .is_none_or(|c| !(c.is_ascii_alphanumeric() || *c == b'_'))
        {
            out.push_str(&s[last..i]);
            out.push('\u{202F}');
            last = i + 1;
        }
    }
    out.push_str(&s[last..]);
    out
}

/// oh-my-pi 18.16.0's `tryShellEscapedPath` (`src/tools/path-utils.ts:
/// 52-55`), which `resolveReadPath` and `resolveReadPathAsync` try second
/// on the resolved path (`:1249-1290`): when it holds a `\` and a `/`,
/// `replace(/\\([ \t"'(){}[\]])/g, "$1")`, left to right.
fn shell_unescaped(s: &str) -> String {
    if !s.contains('\\') || !s.contains('/') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(&n) = chars.peek() {
                if matches!(
                    n,
                    ' ' | '\t' | '"' | '\'' | '(' | ')' | '{' | '}' | '[' | ']'
                ) {
                    out.push(n);
                    chars.next();
                    continue;
                }
            }
        }
        out.push(c);
    }
    out
}

/// Pi's and OpenClaw's `normalizeUnicodeSpaces`:
/// `/[\u00A0\u2000-\u200A\u202F\u205F\u3000]/g` as a space.
fn unicode_space_as_space(c: char) -> char {
    if matches!(
        c,
        '\u{A0}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
    ) {
        ' '
    } else {
        c
    }
}

/// Pi's `tryMacOSScreenshotPath`: `filePath.replace(/ (AM|PM)\./gi,
/// "\u202F$1.")`. Without the `u` flag, `i` folds ASCII letters only.
fn pi_am_pm(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len() + 4);
    let mut last = 0;
    for i in 0..b.len() {
        if b[i] == b' '
            && i + 3 < b.len()
            && matches!(b[i + 1], b'A' | b'a' | b'P' | b'p')
            && matches!(b[i + 2], b'M' | b'm')
            && b[i + 3] == b'.'
        {
            out.push_str(&s[last..i]);
            out.push('\u{202F}');
            last = i + 1;
        }
    }
    out.push_str(&s[last..]);
    out
}

/// Claude Code's `_ct`: the basename (trailing `/` dropped, as Node's
/// `path.basename`) matched against `/^(.+)([ \u202F])(AM|PM)(\.png)$/`,
/// and `e.replace(h + AMPM + ".png", other + AMPM + ".png")`, which
/// replaces the first place in the whole path.
fn claude_am_pm_png(abs: &str) -> Option<String> {
    let base = abs.trim_end_matches('/').rsplit('/').next()?;
    for suffix in ["AM.png", "PM.png"] {
        let Some(stem) = base.strip_suffix(suffix) else {
            continue;
        };
        let (h, y, rest) = if let Some(r) = stem.strip_suffix(' ') {
            (' ', '\u{202F}', r)
        } else {
            ('\u{202F}', ' ', stem.strip_suffix('\u{202F}')?)
        };
        if rest.is_empty() {
            return None;
        }
        return Some(abs.replacen(&format!("{h}{suffix}"), &format!("{y}{suffix}"), 1));
    }
    None
}

/// `p`'s place against the agents' roots, by parts, in ASCII lower case.
pub fn reach(p: &Path) -> Option<Reach> {
    let parts: Vec<String> = p
        .to_string_lossy()
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .map(str::to_ascii_lowercase)
        .collect();
    let mut out = None;
    for root in AGENTS_ROOTS {
        let r: Vec<&str> = root.split('/').filter(|c| !c.is_empty()).collect();
        let n = parts.len();
        let prefix = |len: usize| {
            parts
                .iter()
                .take(len)
                .map(String::as_str)
                .eq(r.iter().copied().take(len))
        };
        if n >= r.len() + 2 && prefix(r.len()) {
            match parts[r.len() + 1].as_str() {
                x if x == layout::SIGNIN => return Some(Reach::Signin),
                x if x == layout::PI_CHATS => return Some(Reach::PiChats),
                _ => {}
            }
        } else if n <= r.len() + 1 && prefix(n.min(r.len())) {
            out = Some(Reach::Above);
        }
    }
    out
}

/// The path as Pi 1.6.0's `resolveToCwd` reads it before joining it
/// (`utils/paths.js:100-123`: `normalizeUnicodeSpaces`, `stripAtPrefix`,
/// `~` and `~/` from `os.homedir()`, which is `$HOME`, and a `file://` URL
/// through `fileURLToPath`). `Err` where Pi would expand what derm cannot:
/// `~` with no `$HOME`, or a URL `fileURLToPath` refuses.
fn pi_spelling(s: &str, home: Option<&str>) -> Result<String, ()> {
    let mut p: String = s.chars().map(unicode_space_as_space).collect();
    if let Some(rest) = p.strip_prefix('@') {
        p = rest.to_string();
    }
    if p == "~" || p.starts_with("~/") {
        let home = home.filter(|h| h.starts_with('/')).ok_or(())?;
        return Ok(format!("{}{}", home.trim_end_matches('/'), &p[1..]));
    }
    if p.get(..7)
        .is_some_and(|h| h.eq_ignore_ascii_case("file://"))
    {
        return file_url_path(&p[7..]);
    }
    Ok(p)
}

/// The path of a `file://` URL after its scheme, as WHATWG's parser and
/// Node's `fileURLToPath` give it on POSIX: tabs and newlines dropped, `\`
/// as `/`, an empty or `localhost` host only, no `%2F`, and percent escapes
/// decoded (`..` is resolved later, lexically).
fn file_url_path(rest: &str) -> Result<String, ()> {
    let rest: String = rest
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .map(|c| if c == '\\' { '/' } else { c })
        .collect();
    let path = if rest.starts_with('/') {
        rest.as_str()
    } else if rest
        .get(..10)
        .is_some_and(|h| h.eq_ignore_ascii_case("localhost/"))
    {
        &rest[9..]
    } else {
        return Err(());
    };
    let path = path.split(['?', '#']).next().unwrap_or("");
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| ())?;
            if let Ok(b) = u8::from_str_radix(hex, 16) {
                if b == b'/' {
                    return Err(());
                }
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).map_err(|_| ())
}

/// The folder part of a glob before its first wildcard (`*`, `?`, `[`,
/// `{`): `/a/b/*/c` is `/a/b`, `src/**` is `src`, `*.rs` is `.`.
fn literal_dir(pattern: &str) -> String {
    let cut = pattern.find(['*', '?', '[', '{']).unwrap_or(pattern.len());
    let head = &pattern[..cut];
    if cut == pattern.len() {
        return head.to_string();
    }
    match head.rfind('/') {
        Some(0) => "/".into(),
        Some(i) => head[..i].to_string(),
        None => ".".into(),
    }
}

fn strings<'a>(v: &'a Value, out: &mut Vec<&'a str>, depth: usize) {
    if depth > 16 {
        return;
    }
    match v {
        Value::String(s) => out.push(s),
        Value::Array(a) => a.iter().for_each(|x| strings(x, out, depth + 1)),
        Value::Object(o) => o.values().for_each(|x| strings(x, out, depth + 1)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m6_a_path_is_placed_against_both_roots_by_parts() {
        let r = |p: &str| reach(Path::new(p));
        assert_eq!(r("/var/lib/derm/agents/box/signin"), Some(Reach::Signin));
        assert_eq!(
            r("/var/lib/derm/agents/box/signin/codex/auth.json"),
            Some(Reach::Signin)
        );
        assert_eq!(
            r("/private/var/lib/derm/agents/m1/Signin/claude-code/x"),
            Some(Reach::Signin)
        );
        assert_eq!(
            r("/var/lib/derm/agents/box/pi-chats/abc/settings.json"),
            Some(Reach::PiChats)
        );
        for above in [
            "/",
            "/var",
            "/var/lib/derm",
            "/var/lib/derm/agents",
            "/var/lib/derm/agents/box",
            "/private",
            "/private/var/lib/derm/agents/m1",
        ] {
            assert_eq!(r(above), Some(Reach::Above), "{above}");
        }
        for none in [
            "/var/lib/derm/agents/box/projects/0123456789abcdef/home/a",
            "/var/lib/derm/agents/box/signinx/a",
            "/var/lib/derm/agents/signin/a",
            "/home/u/work/signin/codex/auth.json",
            "/var/lib/dermx",
            "/srv/w",
        ] {
            assert_eq!(r(none), None, "{none}");
        }
    }

    #[test]
    fn m6_pis_spelling_is_its_resolve_to_cwds() {
        let h = Some("/h/u");
        assert_eq!(pi_spelling("@/a/b", h), Ok("/a/b".into()));
        assert_eq!(pi_spelling("~", h), Ok("/h/u".into()));
        assert_eq!(pi_spelling("~/x", h), Ok("/h/u/x".into()));
        assert_eq!(pi_spelling("@~/x", h), Ok("/h/u/x".into()));
        assert_eq!(pi_spelling("~x", h), Ok("~x".into()));
        assert_eq!(pi_spelling("~/x", None), Err(()));
        assert_eq!(pi_spelling("a\u{A0}b", h), Ok("a b".into()));
        assert_eq!(
            pi_spelling("file:///v/%73ignin/a%20b?q#f", h),
            Ok("/v/signin/a b".into())
        );
        assert_eq!(pi_spelling("FILE://localhost/v/x", h), Ok("/v/x".into()));
        assert_eq!(pi_spelling("file:///v\\x\ty", h), Ok("/v/xy".into()));
        assert_eq!(pi_spelling("file:///v/a%2Fb", h), Err(()));
        assert_eq!(pi_spelling("file://host/v", h), Err(()));
        assert_eq!(pi_spelling("file:///v/%zz%4", h), Ok("/v/%zz%4".into()));
    }

    /// Fix pass 1, FX-1 (found by RV1-1's control test): a path whose
    /// seventh or tenth byte falls inside a character (`résumé.md`) panicked
    /// the gate on a byte slice. A panicking hook blocks Claude Code's call
    /// (`onFailure: block`) and lets Codex's through (case 70).
    #[test]
    fn m6_fx1_a_character_across_byte_7_or_10_does_not_panic() {
        let h = Some("/h/u");
        assert_eq!(
            pi_spelling("r\u{e9}sum\u{e9}.md", h),
            Ok("r\u{e9}sum\u{e9}.md".into())
        );
        assert_eq!(pi_spelling("file://localhost\u{e9}/x", h), Err(()));
        assert_eq!(pi_spelling("file://\u{e9}", h), Err(()));
    }

    /// RV1-1 and RV1-3: the other spellings are Pi's and Claude Code's own.
    #[test]
    fn m6_rv1_the_fallback_spellings_are_pis_and_claude_codes_own() {
        assert_eq!(
            pi_am_pm("/a/Shot 1 AM.png x pm.txt"),
            "/a/Shot 1\u{202F}AM.png x\u{202F}pm.txt"
        );
        assert_eq!(pi_am_pm("/a/ AMx / P."), "/a/ AMx / P.");
        assert_eq!(
            claude_am_pm_png("/a/s AM.png"),
            Some("/a/s\u{202F}AM.png".into())
        );
        assert_eq!(
            claude_am_pm_png("/a/s\u{202F}PM.png/"),
            Some("/a/s PM.png/".into())
        );
        // `(.+)` needs a character; `AM|PM` and `.png` are case-sensitive.
        assert_eq!(claude_am_pm_png("/a/ AM.png"), None);
        assert_eq!(claude_am_pm_png("/a/s am.png"), None);
        assert_eq!(claude_am_pm_png("/a/s AM.PNG"), None);
        // JavaScript's string `replace`: the first place in the path.
        assert_eq!(
            claude_am_pm_png("/x AM.png/s AM.png"),
            Some("/x\u{202F}AM.png/s AM.png".into())
        );
        assert_eq!(fallbacks("/a/b"), Vec::<String>::new());
        assert_eq!(fallbacks("/a/it's"), vec!["/a/it\u{2019}s".to_string()]);
    }

    /// Separate review 3, RV3-1 and RV3-2: OpenClaw's last-part variants
    /// and oh-my-pi's shell unescape, as their JavaScript gives them.
    #[test]
    fn m6_rv3_openclaws_variants_and_oh_my_pis_unescape() {
        assert_eq!(openclaw_am_pm("oc AM"), "oc\u{202F}AM");
        assert_eq!(
            openclaw_am_pm("a pm.txt b Am-c"),
            "a\u{202F}pm.txt b\u{202F}Am-c"
        );
        assert_eq!(openclaw_am_pm("a AMx a PM_ a am1"), "a AMx a PM_ a am1");
        assert_eq!(openclaw_am_pm("a am\u{e9}"), "a\u{202F}am\u{e9}");
        assert_eq!(
            openclaw_variants("/d x AM/k' AM"),
            vec![
                "/d x AM/k\u{2019} AM".to_string(),
                "/d x AM/k'\u{202F}AM".to_string(),
                "/d x AM/k\u{2019}\u{202F}AM".to_string(),
            ]
        );
        assert_eq!(
            openclaw_variants("/d/k\u{2018}s\u{a0}x"),
            vec!["/d/k's x".to_string(), "/d/k\u{2019}s x".to_string()]
        );
        assert_eq!(openclaw_variants("/d/plain"), Vec::<String>::new());
        assert_eq!(shell_unescaped("/w/a\\ b/p\\(1\\)"), "/w/a b/p(1)");
        assert_eq!(
            shell_unescaped("/w/\\t\\\t\\\"\\'\\{\\}\\[\\]"),
            "/w/\\t\t\"'{}[]"
        );
        assert_eq!(shell_unescaped("/w/a\\\\(b"), "/w/a\\(b");
        assert_eq!(shell_unescaped("a\\ b"), "a\\ b");
    }

    #[test]
    fn m6_a_globs_folder_is_its_part_before_the_first_wildcard() {
        assert_eq!(literal_dir("/a/b/*/c"), "/a/b");
        assert_eq!(literal_dir("/*"), "/");
        assert_eq!(literal_dir("src/**"), "src");
        assert_eq!(literal_dir("*.rs"), ".");
        assert_eq!(literal_dir("a/{b,c}"), "a");
        assert_eq!(literal_dir("/a/b/c.json"), "/a/b/c.json");
    }

    /// Each reading names its own reason: a store hit is never the
    /// "cannot be resolved" ask.
    #[test]
    fn m6_the_reason_names_what_was_reached() {
        let s = |input: Value, cwd: Option<&str>, home: Option<&str>| {
            check("read", &input, cwd.map(Path::new), home).map(|(_, why)| why)
        };
        let signin = Some("input names an agent account's sign-in store (signin/)".to_string());
        assert_eq!(
            s(
                serde_json::json!({"path": "file:///var/lib/derm/agents/b/%73ignin/codex/auth.json"}),
                Some("/srv"),
                None
            ),
            signin
        );
        assert_eq!(
            s(
                serde_json::json!({"path": "~/../../../signin/x"}),
                Some("/srv"),
                Some("/var/lib/derm/agents/b/projects/0123456789abcdef/home")
            ),
            signin
        );
        assert!(s(serde_json::json!({"path": "~/x"}), Some("/srv"), None)
            .unwrap()
            .contains("cannot be resolved"));
        assert_eq!(
            s(serde_json::json!({"path": "/srv/x"}), Some("/srv"), None),
            None
        );
        assert_eq!(
            check(
                "bash",
                &serde_json::json!({"command": "cat /var/lib/derm/agents/b/signin/x", "path": "/var/lib/derm/agents/b/signin"}),
                None,
                None
            ),
            None
        );
    }
}
