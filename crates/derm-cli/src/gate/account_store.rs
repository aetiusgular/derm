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
//! How a path is read: as written, trimmed, as Claude Code's `expandPath`
//! reads it ([`claude_spelling`]: trimmed as JavaScript trims, then `~`), and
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
//! decided). For those others a field is also read as oh-my-pi 18.16.0's
//! path language ([`readings_of`]: cut before each `:` and `?`, and split on
//! `;`, `,` and whitespace), paths nested in the input and eval's `%load`
//! cell are read, and a read-like tool's path that its harness does not
//! open asks (oh-my-pi's `read` then searches the workspace for
//! `**/<path>`, which derm does not walk; separate review 4, RV4-1, as the
//! driver decided). What a harness opens is its resolver's spellings in its
//! own order ([`Model`]; separate review 5, RV5-1): the field exists only
//! in a spelling met before any try derm does not compute, so a missing
//! path outside ASCII asks wherever the harness's NFD try comes first. For
//! oh-my-pi itself that is what its `read` opens ([`field_open`]: the
//! literal through its resolver, else the selector-stripped path, each
//! part of a `;` list, or a web URL it fetches). `derm acp`'s client `fs/*` requests get
//! none of this ([`check`]; RV2-1); its `permission` route, the agent's own
//! tool, gets [`check_for`] (review 4, open item 1). A path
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

use derm_core::policy::{js_trim, Step, SHELL_TOOLS};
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

/// OpenClaw 2026.10.8's tools that write a file at a path the agent names:
/// its own `write`, `edit` and `apply_patch`, the file-transfer plugin's
/// `file_write`, and `nodes`, which saves a recording to `outPath`.
const OPENCLAW_WRITERS: [&str; 5] = ["write", "edit", "apply_patch", "file_write", "nodes"];

/// The answer for them in an agent account's chat.
pub const OPENCLAW_OFF: &str = "OpenClaw's tools that write files are off in agent account chats \
     for now; use Claude Code, Codex or Pi there to change files";

/// Tony's C30 (c), 7 Dec 2026: in an agent account's chat OpenClaw's
/// [`OPENCLAW_WRITERS`] are refused whatever the policy says, until goal G3
/// closes the store to them in the operating system. `raw` is the name as
/// OpenClaw gave it and `normalized` the policy's reading of it; a plugin's
/// or server's name in front is dropped from each. An accounts file that
/// cannot be read counts as an account's chat (fail safe).
pub fn openclaw_write_off(harness: &str, raw: &str, normalized: &str) -> bool {
    let writes = |name: &str| {
        let name = name.trim().to_lowercase().replace('-', "_");
        let last = name.rsplit(['/', '.', ':']).next().unwrap_or_default();
        OPENCLAW_WRITERS.contains(&last.rsplit("__").next().unwrap_or_default())
    };
    harness == "openclaw"
        && (writes(raw) || writes(normalized))
        && derm_core::owner::trusted_owners().is_some_and(|o| o.agent || o.problem.is_some())
}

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
/// `derm acp`'s client `fs/*` requests are opened by the client as written
/// and use [`check`] (separate review 2, RV2-1); its `permission` route
/// uses [`check_for`] with the agent's id.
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

/// oh-my-pi 18.16.0's other tools that open a path through
/// `resolveReadPath`, with its NFD try, but no suffix search (separate
/// review 4, RV4-1): `grep` (`src/tools/grep.ts:764`), `generate_image`'s
/// input images (`image-gen.ts:92`) and eval's `%load <path>` cell
/// (`eval/input.ts:76`).
const RESOLVER_TOOLS: [&str; 3] = ["grep", "generate_image", "eval"];

/// What a harness's tool also opens that derm cannot always compute.
#[derive(Clone, Copy, Default)]
struct Tries {
    /// A read-like tool ([`READ_TOOLS`], [`RESOLVER_TOOLS`]) of a harness
    /// outside [`CHECKED_READERS`]: a path missing in every reading, with
    /// a character outside ASCII, asks (its NFC or NFD form, as Pi's,
    /// oh-my-pi's and OpenClaw's `read` open it, is not computed).
    unicode: bool,
    /// A [`READ_TOOLS`] tool of a harness outside [`CHECKED_READERS`]: a
    /// path missing in every reading asks (oh-my-pi's `read` then opens
    /// the one `**/<path>` match in the workspace, which derm does not
    /// walk; separate review 4, RV4-1, as the driver decided).
    missing: bool,
    /// A harness outside [`CHECKED_READERS`]: the path is also read
    /// shell-unescaped, as oh-my-pi's `read` opens it.
    unescape: bool,
    /// A harness outside [`CHECKED_READERS`]: the field is also read as
    /// oh-my-pi's path language ([`readings_of`]), paths nested in the
    /// input are read, and eval's `%load` cell is read.
    language: bool,
    /// oh-my-pi itself: its own path language decides which paths its
    /// `read` opens ([`field_open`]: a `:<selector>` stripped from a missing
    /// literal, a `;` list read part by part, a web URL fetched). Any other
    /// harness opens the field as written, so it must exist as written.
    grammar: bool,
    /// The tool is `read` itself, the one tool whose resolver derm models
    /// exactly for OpenClaw ([`Model::OpenClaw`]).
    read_tool: bool,
    /// Whose resolver decides which spelling a read opens ([`Model`]).
    model: Model,
}

/// The order in which a harness's read tries a field's spellings (separate
/// review 5, RV5-1): a field counts as existing only when the harness opens
/// a spelling that exists before any try derm does not compute (an NFC or
/// NFD form, a search).
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Model {
    /// Pi 1.6.0's `resolveReadPathAsync` (`dist/core/tools/path-utils.js:
    /// 72-98`): `resolveToCwd`'s path, its AM/PM form (`/ (AM|PM)\./gi`), its
    /// NFD form, `'` as `’`, then NFD with `’`. No trim (`utils/paths.js`).
    Pi,
    /// oh-my-pi 18.16.0's `resolveReadPathAsync` (`src/tools/path-utils.ts:
    /// 1249-1290`): `resolveToCwd`'s path ([`omp_spelling`]) and its shell-
    /// unescaped form, each as written; then for each, its AM/PM form
    /// (`/ (AM|PM)\./g`, case-sensitive, `:37-39`), its NFD form, `'` as
    /// `’`, NFD with `’`.
    OhMyPi,
    /// OpenClaw 2026.10.8's `read` with its default operations (`dist/tools-
    /// i9GF7Q5n.mjs:1342-1346, 1393-1395`): `resolveLocalReadPath`
    /// (`:1388-1392`, [`openclaw_read_spelling`]: a `media://` reference opens
    /// OpenClaw's own media store, uncomputed; else a leading `@` is kept when
    /// `cwd/@x` or its first folder exists, then `resolveToCwd`); then
    /// `resolveReadToolPathFromAbsolute` (`:1396-1418`): that path; when
    /// missing, the one match among `getReadPathVariants` (`dist/path-utils-
    /// S10YpSZj.mjs:48-63`), NFC and NFD forms of the last part included.
    /// Another OpenClaw tool's resolver is unread: the field must open under
    /// both the `@`-kept and the `@`-dropped reading.
    OpenClaw,
    /// A harness whose read was not read in source: the field must exist in
    /// each of derm's spellings of it (as written, trimmed, Pi's, oh-my-pi's
    /// and OpenClaw's `resolveToCwd`'s; separate review 6, RV6-3), any of
    /// which it may open first.
    #[default]
    Unknown,
}

/// Whether a field's read opens a spelling that exists ([`Model`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Open {
    /// It opens a spelling that exists, which derm checked for reach.
    Exists,
    /// A try derm does not compute (an NFC or NFD form of a name outside
    /// the characters both leave alone) comes first.
    Uncomputed,
    /// Every try is computed and none exists.
    Missing,
}

/// [`check`] for a call of `harness`'s: with the fail-safes, the unescaped
/// spelling and oh-my-pi's path language unless `harness` is one of
/// [`CHECKED_READERS`].
pub fn check_for(
    harness: &str,
    normalized: &str,
    input: &Value,
    cwd: Option<&Path>,
    home: Option<&str>,
) -> Option<(Step<'static>, String)> {
    let unchecked = !CHECKED_READERS.contains(&harness);
    let read = READ_TOOLS.contains(&normalized);
    let tries = Tries {
        unicode: unchecked && (read || RESOLVER_TOOLS.contains(&normalized)),
        missing: unchecked && read,
        unescape: unchecked,
        language: unchecked,
        grammar: unchecked && harness == "oh-my-pi",
        read_tool: normalized == "read",
        model: match harness {
            "pi" => Model::Pi,
            "oh-my-pi" => Model::OhMyPi,
            "openclaw" => Model::OpenClaw,
            _ => Model::Unknown,
        },
    };
    check_with(normalized, input, cwd, home, tries)
}

/// The first reach by any home `~` may be: each of `homes`, where the tool
/// looks, by [`check_for`] (with no `harness` by [`check`]), and `record`, the
/// user record's, by [`check`]: that a file is not there under it says
/// nothing about the one the tool opens.
pub fn check_homes(
    harness: Option<&str>,
    normalized: &str,
    input: &Value,
    cwd: Option<&Path>,
    homes: &[Option<&str>],
    record: Option<&str>,
) -> Option<(Step<'static>, String)> {
    let by = |home: Option<&str>| match harness {
        Some(h) => check_for(h, normalized, input, cwd, home),
        None => check(normalized, input, cwd, home),
    };
    by(homes.first().copied().flatten())
        .or_else(|| homes.iter().skip(1).flatten().find_map(|h| by(Some(h))))
        .or_else(|| check(normalized, input, cwd, Some(record?)))
}

/// The step and the reason when `normalized`'s input reaches a store; never
/// the input's text. With no fail-safe, no unescaped spelling and no path
/// language: [`check_for`] adds them for the harnesses that need them.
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
    super::work::start();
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
        if tries.language {
            for v in fields.values() {
                nested_paths(v, &mut named, 1);
            }
            if normalized == "eval" {
                if let Some(code) = fields.get("code").and_then(Value::as_str) {
                    named.extend(load_args(code));
                }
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
    let mut probe = Probe {
        base: base.as_deref(),
        home,
        tries,
        seen: std::collections::HashMap::new(),
        found: None,
        unresolved: false,
    };
    for s in &named {
        if super::work::over().is_some() {
            break;
        }
        let readings = if tries.language {
            readings_of(s)
        } else {
            vec![s.clone()]
        };
        for r in &readings {
            probe.get(r);
        }
        let fail_safe = tries.missing || tries.unicode;
        if !fail_safe || s.trim().is_empty() {
            continue;
        }
        let open = if tries.grammar {
            if is_web_url(s) {
                Open::Exists
            } else {
                field_open(s, &probe)
            }
        } else {
            probe.opens(s)
        };
        match open {
            Open::Exists => {}
            Open::Uncomputed => probe.unresolved = true,
            Open::Missing => probe.unresolved |= tries.missing,
        }
    }
    match probe.found {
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
        None => super::work::over()
            .or(probe.unresolved.then_some(
                "a path the tool names cannot be resolved, so derm cannot tell whether it reaches an agent account's sign-in store",
            ))
            .map(|why| (Step::SecretPath, why.into())),
    }
}

/// One reading of a named path, in all its spellings.
#[derive(Clone, Copy, Default)]
struct Reading {
    reach: Option<Reach>,
    /// A spelling could not be resolved.
    unresolved: bool,
}

/// Each reading of a call's paths, read once; what any of them reaches.
struct Probe<'a> {
    base: Option<&'a Path>,
    home: Option<&'a str>,
    tries: Tries,
    seen: std::collections::HashMap<String, Reading>,
    found: Option<Reach>,
    unresolved: bool,
}

impl Probe<'_> {
    /// `s`'s reading; what it reaches is noted for the call.
    fn get(&mut self, s: &str) -> Reading {
        if let Some(r) = self.seen.get(s) {
            return *r;
        }
        let r = reach_of(s, self.base, self.home, self.tries);
        if let Some(x) = r.reach {
            self.found = Some(match (self.found, x) {
                (Some(Reach::Signin), _) | (_, Reach::Signin) => Reach::Signin,
                (Some(Reach::PiChats), _) | (_, Reach::PiChats) => Reach::PiChats,
                _ => Reach::Above,
            });
        }
        self.unresolved |= r.unresolved;
        self.seen.insert(s.to_string(), r);
        r
    }

    /// `s` joined to the call's folder as Node's `path.resolve` does.
    fn joined(&self, s: &str) -> Option<String> {
        let p = if s.starts_with('/') {
            super::patch_paths::lexical(Path::new("/"), s)
        } else {
            super::patch_paths::lexical(self.base?, s)
        };
        Some(p.to_string_lossy().into_owned())
    }

    /// What the harness's read of field `s` opens ([`Model`]). Every
    /// spelling tried here is also one [`reach_of`] checks.
    fn opens(&self, s: &str) -> Open {
        match self.tries.model {
            Model::Pi => match pi_spelling(s, self.home).ok().and_then(|p| self.joined(&p)) {
                Some(p) => resolver_walk(&[p], pi_am_pm),
                None => Open::Uncomputed,
            },
            Model::OhMyPi => {
                match omp_spelling(s, self.home)
                    .ok()
                    .and_then(|p| self.joined(&p))
                {
                    Some(p) => {
                        let u = shell_unescaped(&p);
                        let bases = if u != p { vec![p, u] } else { vec![p] };
                        resolver_walk(&bases, omp_am_pm)
                    }
                    None => Open::Uncomputed,
                }
            }
            Model::OpenClaw => {
                let read = self.openclaw_open(openclaw_read_spelling(s, self.base, self.home));
                if self.tries.read_tool {
                    read
                } else {
                    worst(read, self.openclaw_open(openclaw_spelling(s, self.home)))
                }
            }
            Model::Unknown => {
                let mut out = Open::Exists;
                let spellings = [
                    Ok(s.to_string()),
                    Ok(s.trim().to_string()),
                    pi_spelling(s, self.home),
                    omp_spelling(s, self.home),
                    openclaw_spelling(s, self.home),
                ];
                for sp in spellings {
                    let Some(p) = sp.ok().and_then(|p| self.joined(&p)) else {
                        return Open::Uncomputed;
                    };
                    if !exists(&p) {
                        if !nf_stable(&p) {
                            return Open::Uncomputed;
                        }
                        out = Open::Missing;
                    }
                }
                out
            }
        }
    }

    /// OpenClaw's `resolveReadToolPathFromAbsolute` (`dist/tools-
    /// i9GF7Q5n.mjs:1396-1418`) on the path `sp` names before joining: the
    /// path; when missing, its last part's variants, whose NFC and NFD forms
    /// derm computes only in ASCII.
    fn openclaw_open(&self, sp: Result<String, ()>) -> Open {
        match sp.ok().and_then(|p| self.joined(&p)) {
            Some(p) if exists(&p) => Open::Exists,
            Some(p) => {
                let name = p.trim_end_matches('/').rsplit('/').next().unwrap_or("");
                let spaced: String = name.chars().map(unicode_space_as_space).collect();
                if !nf_stable(&spaced) {
                    Open::Uncomputed
                } else if openclaw_variants(&p).iter().any(|v| exists(v)) {
                    Open::Exists
                } else {
                    Open::Missing
                }
            }
            None => Open::Uncomputed,
        }
    }

    /// oh-my-pi's path as its other readers stat it (an archive, SQLite or
    /// JSON candidate): only the spelling as written counts.
    fn plain(&self, s: &str) -> Open {
        match omp_spelling(s, self.home)
            .ok()
            .and_then(|p| self.joined(&p))
        {
            Some(p) if exists(&p) => Open::Exists,
            Some(p) if nf_stable(&p) => Open::Missing,
            _ => Open::Uncomputed,
        }
    }
}

fn exists(p: &str) -> bool {
    super::work::id(Path::new(p)).is_some()
}

/// The less certain of two answers: an uncomputed try, then a miss.
fn worst(a: Open, b: Open) -> Open {
    match (a, b) {
        (Open::Uncomputed, _) | (_, Open::Uncomputed) => Open::Uncomputed,
        (Open::Missing, _) | (_, Open::Missing) => Open::Missing,
        _ => Open::Exists,
    }
}

/// Pi's and oh-my-pi's resolver walk over `bases` (each as written first,
/// then each's AM/PM form, NFD form, `’` form and NFD `’` form): the NFD
/// form is computed only when it is the path itself ([`nf_stable`]).
fn resolver_walk(bases: &[String], am_pm: fn(&str) -> String) -> Open {
    if bases.iter().any(|b| exists(b)) {
        return Open::Exists;
    }
    for b in bases {
        let a = am_pm(b);
        if a != *b && exists(&a) {
            return Open::Exists;
        }
        if !nf_stable(b) {
            return Open::Uncomputed;
        }
        let c = b.replace('\'', "\u{2019}");
        if c != *b && exists(&c) {
            return Open::Exists;
        }
    }
    Open::Missing
}

/// Whether derm computes a path's NFC and NFD forms: only when it is ASCII,
/// which both leave as it is (separate review 3's fail-safe, per spelling,
/// as fix pass 3 had it). derm has no Unicode table. `‘`, `’` and U+202F
/// are left alone by both too (no canonical decomposition, combining class
/// 0; Unicode 15.1 by Python's `unicodedata`), but are counted as outside
/// ASCII here: separate review 5 asked for `plain’` to ask on `grep` too.
fn nf_stable(s: &str) -> bool {
    s.is_ascii()
}

/// What one named path reaches, in any of its spellings: as written,
/// trimmed, and as Claude Code's `expandPath` and Pi's `resolveToCwd` read
/// it, each joined lexically and as the kernel walks it, each also
/// shell-unescaped with `tries.unescape`, and each with [`fallbacks`].
fn reach_of(s: &str, base: Option<&Path>, home: Option<&str>, tries: Tries) -> Reading {
    let mut out = Reading::default();
    // Some ten spellings, each of them gone through some twenty times.
    if !super::work::spend(200 * (50 + s.len())) {
        out.unresolved = true;
        return out;
    }
    let mut spellings = vec![s.to_string(), s.trim().to_string()];
    for sp in [claude_spelling(s, home), pi_spelling(s, home)] {
        match sp {
            Ok(p) => spellings.push(p),
            Err(()) => out.unresolved = true,
        }
    }
    if tries.language {
        for sp in [omp_spelling(s, home), openclaw_spelling(s, home)] {
            match sp {
                Ok(p) => spellings.push(p),
                Err(()) => out.unresolved = true,
            }
        }
    }
    spellings.dedup();
    let mut uniq: Vec<String> = Vec::new();
    for sp in spellings {
        if !uniq.contains(&sp) {
            uniq.push(sp);
        }
    }
    let spellings = uniq;
    let mut note = |r: Option<Reach>| {
        if let Some(r) = r {
            if out
                .reach
                .is_none_or(|b| b == Reach::Above && r != Reach::Above)
            {
                out.reach = Some(r);
            }
        }
    };
    let mut unresolved = false;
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
    out.unresolved |= unresolved && out.reach.is_none();
    out
}

/// oh-my-pi 18.16.0's readings of one path field, each checked as a path
/// (separate review 4, RV4-1; as oh-my-pi's own approval targets name "the
/// entry itself plus its list parts", `src/tools/search-approval-
/// targets.ts:22-33`): the field; it cut before each `:` and `?` (the
/// selector split, pi-tui `src/tools/read.ts:147-185`; archive and SQLite
/// members, `@oh-my-pi/pi-utils` `src/ar/open.ts:73-95` and
/// `sqlite-reader.ts:63, 547-569`; a JSON or image question,
/// `read-json.ts:94-99`); and, when it splits, each part on `;`, `,` and
/// whitespace (`path-utils.ts:589-598, 659-764`), trimmed and stripped of
/// outer double quotes (`normalizePathLikeInput`, `:577-579`), each cut
/// the same way. More readings only add asks, and past what derm looks up
/// ([`super::work`]) there are no more: that asks too.
fn readings_of(s: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut add = |x: &str| {
        if !x.is_empty() && super::work::spend(20 * x.len()) && seen.insert(x.to_string()) {
            out.push(x.to_string());
        }
    };
    let with_cuts = |x: &str, add: &mut dyn FnMut(&str)| {
        add(x);
        for (i, c) in x.char_indices() {
            if c == ':' || c == '?' {
                add(&x[..i]);
            }
        }
    };
    with_cuts(s, &mut add);
    with_cuts(&normalize_path_like(s), &mut add);
    let parts: Vec<&str> = s
        .split(|c: char| c == ';' || c == ',' || is_js_space(c))
        .filter(|p| !p.is_empty())
        .collect();
    if parts.len() > 1 || parts.first().is_some_and(|p| *p != s) {
        for p in parts {
            with_cuts(p, &mut add);
            with_cuts(&normalize_path_like(p), &mut add);
        }
    }
    out
}

/// What oh-my-pi's `read` of the field opens (`read.ts:2040-2195`):
/// [`single_open`], or for a `;` list (`read.ts:2149-2151`, split
/// unconditionally, `path-utils.ts:760`) each part's, with the whole field's
/// archive, SQLite and JSON candidates there (they are tried first,
/// `read.ts:2051-2085`). An uncomputed try anywhere on the way wins.
fn field_open(f: &str, probe: &Probe) -> Open {
    let whole = single_open(f, probe);
    if whole != Open::Missing || !f.contains(';') {
        return whole;
    }
    let c = candidates_open(f, probe);
    if c != Open::Exists {
        return c;
    }
    let parts: Vec<String> = f
        .split(';')
        .map(normalize_path_like)
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() {
        return Open::Missing;
    }
    let mut out = Open::Exists;
    for p in &parts {
        match single_open(p, probe) {
            Open::Uncomputed => return Open::Uncomputed,
            Open::Missing => out = Open::Missing,
            Open::Exists => {}
        }
    }
    out
}

/// One path of oh-my-pi's `read`: its archive, SQLite and JSON candidates,
/// then the path through its resolver ([`Probe::opens`]; the literal probe
/// of `splitPathAndSelPreferringLiteral` is `resolveReadPath`'s, NFD try
/// included, `path-utils.ts:244-276`), and only when that is missing its
/// selector-stripped path ([`strip_selector`]) through the same resolver.
fn single_open(x: &str, probe: &Probe) -> Open {
    let c = candidates_open(x, probe);
    if c != Open::Exists {
        return c;
    }
    match probe.opens(x) {
        Open::Missing => {
            let stripped = strip_selector(x);
            if stripped != x {
                probe.opens(stripped)
            } else {
                Open::Missing
            }
        }
        o => o,
    }
}

/// The prefixes oh-my-pi's `read` stats first, each with its own suffix
/// search when missing (`read-archive.ts:110-150`, `read-sqlite.ts:43-90`,
/// `read-json.ts:403-445`): an archive candidate (a prefix ending in an
/// archive extension before a `:` or the end, `ar/open.ts:73-95`,
/// `ar/registry.ts:33-70`), a SQLite one (`.sqlite`, `.sqlite3`, `.db`,
/// `.db3` before a `:`, a `?` or the end, `sqlite-reader.ts:63`), and the
/// part before the first `?`. All must exist as written ([`Probe::plain`]).
fn candidates_open(x: &str, probe: &Probe) -> Open {
    let mut ends: Vec<(usize, char)> = x
        .char_indices()
        .filter(|(_, c)| *c == ':' || *c == '?')
        .collect();
    ends.push((x.len(), '\0'));
    for (i, c) in ends {
        let prefix = &x[..i];
        if !super::work::spend(prefix.len()) {
            return Open::Uncomputed;
        }
        let lower = prefix.to_ascii_lowercase();
        let archive = c != '?' && ARCHIVE_EXTS.iter().any(|e| ends_with_ext(&lower, e));
        let sqlite = ["sqlite", "sqlite3", "db", "db3"]
            .iter()
            .any(|e| ends_with_ext(&lower, e));
        if (archive || sqlite) && !prefix.is_empty() {
            let o = probe.plain(prefix);
            if o != Open::Exists {
                return o;
            }
        }
    }
    match x.find('?') {
        Some(0) => Open::Missing,
        Some(i) => probe.plain(&x[..i]),
        None => Open::Exists,
    }
}

fn ends_with_ext(lower: &str, ext: &str) -> bool {
    lower.len() > ext.len() + 1
        && lower.ends_with(ext)
        && lower.as_bytes()[lower.len() - ext.len() - 1] == b'.'
}

/// `@oh-my-pi/pi-utils@18.16.0` `src/ar/registry.ts:33-58`, every
/// format's extensions.
const ARCHIVE_EXTS: [&str; 41] = [
    "zip", "jar", "war", "ear", "apk", "whl", "ipa", "xpi", "vsix", "nupkg", "cbz", "tar",
    "tar.gz", "tgz", "tar.bz2", "tbz2", "tbz", "tar.xz", "txz", "tar.zst", "tzst", "tar.z", "asar",
    "rar", "cbr", "7z", "iso", "cab", "cpio", "rpm", "ar", "a", "lib", "deb", "lzh", "lha", "arj",
    "gz", "bz2", "xz", "zst",
];

/// pi-tui 18.16.0's `splitPathAndSel` (`src/tools/read.ts:147-185`)
/// path, without the folding of a list's repeated colon (that only keeps a
/// longer path, which then asks): the part before a last `:<selector>`,
/// where the selector is a line list, `raw`, `conflicts` or `img`, and a
/// `:raw` with a line list in either order.
fn strip_selector(x: &str) -> &str {
    let Some(colon) = x.rfind(':').filter(|c| *c > 0) else {
        return x;
    };
    let cand = &x[colon + 1..];
    let base = &x[..colon];
    let inner = base.rfind(':').filter(|c| *c > 0);
    if is_line_list(cand) {
        match inner {
            Some(i) if base[i + 1..].eq_ignore_ascii_case("raw") => &base[..i],
            _ => base,
        }
    } else if cand.eq_ignore_ascii_case("raw") {
        match inner {
            Some(i) if is_line_list(&base[i + 1..]) => &base[..i],
            _ => base,
        }
    } else if cand.eq_ignore_ascii_case("conflicts") || cand.eq_ignore_ascii_case("img") {
        base
    } else {
        x
    }
}

/// pi-tui's `RANGE_LIST_SRC`: chunks joined by `,`, each a tail `-N` or a
/// range `L?N((..|-|+)L?N?)?` (`line-ranges.ts:13`) whose last character
/// is a digit, `.` or `-`.
fn is_line_list(s: &str) -> bool {
    !s.is_empty()
        && s.split(',').all(|c| {
            let tail = c
                .strip_prefix('-')
                .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
            tail || is_range_chunk(c)
        })
}

fn is_range_chunk(c: &str) -> bool {
    let b = c.as_bytes();
    let mut i = 0;
    let digits = |i: &mut usize| {
        let s = *i;
        while *i < b.len() && b[*i].is_ascii_digit() {
            *i += 1;
        }
        *i > s
    };
    if i < b.len() && (b[i] == b'L' || b[i] == b'l') {
        i += 1;
    }
    if !digits(&mut i) {
        return false;
    }
    if i < b.len() {
        if b[i..].starts_with(b"..") {
            i += 2;
        } else if b[i] == b'-' || b[i] == b'+' {
            i += 1;
        } else {
            return false;
        }
        if i < b.len() && (b[i] == b'L' || b[i] == b'l') {
            i += 1;
        }
        digits(&mut i);
    }
    i == b.len() && matches!(b.last(), Some(b'0'..=b'9' | b'.' | b'-'))
}

/// oh-my-pi's `normalizePathLikeInput`: trimmed, and outer double quotes
/// dropped (`path-utils.ts:541-543, 577-579`).
fn normalize_path_like(s: &str) -> String {
    let t = s.trim_matches(is_js_space);
    match t.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        Some(inner) if t.len() > 1 => inner.to_string(),
        _ => t.to_string(),
    }
}

/// JavaScript's `\s` and `trim()` set: Unicode white space and U+FEFF.
fn is_js_space(c: char) -> bool {
    c.is_whitespace() || c == '\u{FEFF}'
}

/// A field oh-my-pi's `read` fetches and never opens: pi-tui's
/// `isReadableUrlPath` (`/^https?:\/\/?/i` or `/^www\./i`, `src/tools/
/// read.ts:260-262`), taken by `parseReadUrlTarget` before any file is
/// resolved (`read.ts:1880-1897`); not a `;` list, which is split first
/// (`splitMixedUrlPathList`, `:1864-1869`).
fn is_web_url(s: &str) -> bool {
    let t = s.trim().to_ascii_lowercase();
    !t.contains(';')
        && (t.starts_with("http:/") || t.starts_with("https:/") || t.starts_with("www."))
}

/// Strings under a [`PATH_KEYS`] key below the input's top level (oh-my-pi's
/// `generate_image` takes `input: [{ path }]`, `image-gen.ts:32-49, 110`).
fn nested_paths(v: &Value, out: &mut Vec<String>, depth: usize) {
    if depth > 16 {
        return;
    }
    match v {
        Value::Array(a) => a.iter().for_each(|x| nested_paths(x, out, depth + 1)),
        Value::Object(o) => {
            for (k, x) in o {
                match x {
                    Value::String(s) if PATH_KEYS.contains(&k.as_str()) => out.push(s.clone()),
                    _ => nested_paths(x, out, depth + 1),
                }
            }
        }
        _ => {}
    }
}

/// oh-my-pi's eval `%load <path>` cell (`eval/input.ts:36-76`): the trimmed
/// cell is `/^%load(?:[ \t]+([\s\S]*))?$/` with no line break in its
/// arguments, which `parseCommandArgs(_, { strict: true })` splits
/// (`utils/command-args.ts:2-47`); each argument is a path. A cell the
/// parser refuses opens nothing.
fn load_args(code: &str) -> Vec<String> {
    let t = code.trim_matches(is_js_space);
    let Some(rest) = t.strip_prefix("%load") else {
        return Vec::new();
    };
    if !(rest.is_empty() || rest.starts_with([' ', '\t'])) || rest.contains(['\r', '\n']) {
        return Vec::new();
    }
    let rest = rest.trim_start_matches([' ', '\t']);
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && quote != Some('\'') {
            let Some(&n) = chars.peek() else {
                return Vec::new();
            };
            if quote.is_none() || matches!(n, '"' | '\\' | '$' | '`') {
                cur.push(n);
                started = true;
                chars.next();
                continue;
            }
        }
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else {
                cur.push(c);
            }
        } else if c == '"' || c == '\'' {
            quote = Some(c);
            started = true;
        } else if c == ' ' || c == '\t' {
            if started {
                args.push(std::mem::take(&mut cur));
                started = false;
            }
        } else {
            cur.push(c);
            started = true;
        }
    }
    if quote.is_some() {
        return Vec::new();
    }
    if started {
        args.push(cur);
    }
    args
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
    add(omp_am_pm(abs));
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

/// oh-my-pi 18.16.0's `tryMacOSScreenshotPath` (`src/tools/path-utils.ts:
/// 37-39`): `filePath.replace(/ (AM|PM)\./g, "\u202F$1.")`, case-sensitive.
fn omp_am_pm(s: &str) -> String {
    let mut out = s.to_string();
    for m in ["AM.", "PM."] {
        out = out.replace(&format!(" {m}"), &format!("\u{202F}{m}"));
    }
    out
}

/// The path as oh-my-pi 18.16.0's `resolveToCwd` reads it before joining
/// it (`expandPath`, `src/tools/path-utils.ts:107-133`): a stray leading `:`
/// before `/`, `\`, `~`, `./`, `../` or a drive letter dropped; a leading
/// `@` dropped before `/`, `~`, `~/`, `\`, a drive letter or a `scheme://`
/// (`normalizeAtPrefix`, `:75-95`; the internal URLs then name no file);
/// Unicode spaces as spaces; a `file://` URL decoded (`Err` where derm's
/// decoder refuses it); `~` as `$HOME`, `~/x` and `~x` under it
/// (`expandTilde`, `:107-117`, `path.join`), and `~\x` as `home + "\x"`,
/// one name beside `$HOME`'s own (`:110-111`; separate review 6, RV6-2).
/// `Err` with no `$HOME`.
fn omp_spelling(s: &str, home: Option<&str>) -> Result<String, ()> {
    let mut p = s;
    if let Some(r) = p.strip_prefix(':') {
        let drive =
            r.len() >= 2 && r.as_bytes()[0].is_ascii_alphabetic() && r.as_bytes()[1] == b':';
        if r.starts_with(['/', '\\', '~'])
            || r.starts_with("./")
            || r.starts_with("../")
            || r.starts_with(".\\")
            || r.starts_with("..\\")
            || drive
        {
            p = r;
        }
    }
    if let Some(r) = p.strip_prefix('@') {
        let b = r.as_bytes();
        let drive = b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && matches!(b[2], b'/' | b'\\');
        if r.starts_with(['/', '\\'])
            || r == "~"
            || r.starts_with("~/")
            || drive
            || r.contains("://")
        {
            p = r;
        }
    }
    let p: String = p.chars().map(unicode_space_as_space).collect();
    if p.get(..7)
        .is_some_and(|h| h.eq_ignore_ascii_case("file://"))
    {
        return file_url_path(&p[7..]);
    }
    if let Some(rest) = p.strip_prefix('~') {
        let home = home.filter(|h| h.starts_with('/')).ok_or(())?;
        if rest.starts_with('\\') {
            return Ok(format!("{home}{rest}"));
        }
        let home = home.trim_end_matches('/');
        let rest = rest.strip_prefix('/').unwrap_or(rest);
        return Ok(if rest.is_empty() {
            home.to_string()
        } else {
            format!("{home}/{rest}")
        });
    }
    Ok(p)
}

/// The path as OpenClaw 2026.10.8's `resolveToCwd` reads it before joining
/// it (`dist/path-utils-S10YpSZj.mjs:27-43`, `normalizeFileReferencePrefix`
/// in `sandbox-paths-B9nRw-P0.mjs:20-23`): one leading `@` dropped (`@@x` is
/// `./@x`, the same path), a `file://` URL decoded, `~` and `~/` as `$HOME`.
/// No Unicode-space change and no trim on the path itself. Its `read` first
/// keeps a literal `@` when that exists ([`openclaw_read_spelling`]); that
/// spelling is the field as written, which [`reach_of`] checks too.
fn openclaw_spelling(s: &str, home: Option<&str>) -> Result<String, ()> {
    let p = s.strip_prefix('@').unwrap_or(s);
    if let Some(rest) = p.strip_prefix("file://") {
        return file_url_path(rest);
    }
    if p == "~" || p.starts_with("~/") {
        let home = home.filter(|h| h.starts_with('/')).ok_or(())?;
        return Ok(format!("{}{}", home.trim_end_matches('/'), &p[1..]));
    }
    Ok(p.to_string())
}

/// The path OpenClaw 2026.10.8's `read` resolves with its default
/// operations (`resolveLocalReadPath`, `dist/tools-i9GF7Q5n.mjs:1388-1392`),
/// before joining it: `Err` for a `media://` reference, which opens a file in
/// OpenClaw's own media store ([`openclaw_media_ref`]); else
/// `resolveLocalPathToCwd` (`dist/path-utils-S10YpSZj.mjs:45-47`):
/// `preserveAtPrefixedRelativePath` (`dist/path-policy-BaXoyN15.mjs:67-90`)
/// keeps a leading `@` as `./@x` when the rest is not empty, `~`, `~/`,
/// `~\`, a `file://` URL (any case) or absolute (POSIX or Windows), and
/// `cwd/@x` or `cwd/<its first folder>` exists (`pathExistsSync`, a `stat`
/// that follows links, `@openclaw/fs-safe@0.26.0` `dist/fs.js:14-22`, of
/// `path.resolve`, lexical); then [`openclaw_spelling`].
fn openclaw_read_spelling(s: &str, base: Option<&Path>, home: Option<&str>) -> Result<String, ()> {
    if openclaw_media_ref(s) {
        return Err(());
    }
    let Some(rest) = s.strip_prefix('@') else {
        return openclaw_spelling(s, home);
    };
    let b = rest.as_bytes();
    let win_drive =
        b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\');
    let kept_never = rest.is_empty()
        || rest == "~"
        || rest.starts_with("~/")
        || rest.starts_with("~\\")
        || rest
            .get(..7)
            .is_some_and(|h| h.eq_ignore_ascii_case("file://"))
        || rest.starts_with(['/', '\\'])
        || win_drive;
    if kept_never {
        return openclaw_spelling(s, home);
    }
    let base = base.ok_or(())?;
    let first = s.split('/').next().unwrap_or(s);
    let kept = [s, first]
        .iter()
        .any(|x| super::patch_paths::lexical(base, x).exists());
    if kept {
        openclaw_spelling(&format!("./{s}"), home)
    } else {
        openclaw_spelling(s, home)
    }
}

/// OpenClaw's media-store test in `resolveLocalReadPath`:
/// `normalizeMediaReferenceSource` (`dist/inbound-media-uri-Bc4RWtcM.mjs:
/// 11-15`: trimmed; kept when it starts `media://`, else a leading
/// `/^\s*MEDIA\s*:\s*/i` dropped and trimmed again), then
/// `/^media:\/\//i` (`dist/media-reference-U_ywDsOl.mjs:18`).
fn openclaw_media_ref(s: &str) -> bool {
    let media = |x: &str| {
        x.get(..8)
            .is_some_and(|h| h.eq_ignore_ascii_case("media://"))
    };
    let t = s.trim_matches(is_js_space);
    if media(t) {
        return true;
    }
    t.get(..5)
        .filter(|h| h.eq_ignore_ascii_case("media"))
        .and_then(|_| t[5..].trim_start_matches(is_js_space).strip_prefix(':'))
        .is_some_and(|r| media(r.trim_matches(is_js_space)))
}

/// The path as Claude Code 2.1.322's `expandPath` reads it before joining it
/// (the `claude` binary's own function): trimmed as JavaScript trims
/// ([`js_trim`]: U+FEFF too), then `~` and `~/` from `os.homedir()`, which is
/// `$HOME`. `Err` with no `$HOME`.
fn claude_spelling(s: &str, home: Option<&str>) -> Result<String, ()> {
    let p = js_trim(s);
    if p == "~" || p.starts_with("~/") {
        let home = home.filter(|h| h.starts_with('/')).ok_or(())?;
        return Ok(format!("{}{}", home.trim_end_matches('/'), &p[1..]));
    }
    Ok(p.to_string())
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

    /// C29: what asked before the user record's home was read too still asks,
    /// a path that is not there above all. `before` is 852a76f0's rule: each
    /// of `HOME` and the harness's start `HOME` by [`check_for`].
    #[cfg(unix)]
    #[test]
    fn c29_every_missing_path_that_asked_still_asks() {
        let there = std::env::temp_dir().join(format!("derm-c29-{}", std::process::id()));
        std::fs::create_dir_all(&there).unwrap();
        std::fs::write(there.join("there"), "").unwrap();
        let there = there.to_str().unwrap();
        let absolute = format!("{there}/no-such-file");
        let paths = [
            "no-such-file",
            "~/no-such-file",
            &absolute,
            "no/such/folder/x",
            "~/there",
            "there",
            "caf\u{e9}-none",
            "~/signin/codex/auth.json",
            "/var/lib/derm/agents/box/signin/codex/auth.json",
        ];
        let homes = [None, Some(there), Some("/no-such-home")];
        let (mut asked, mut missing) = (0, 0);
        for harness in [
            "pi",
            "oh-my-pi",
            "openclaw",
            "gemini",
            "claude-code",
            "codex",
        ] {
            for tool in ["read", "view", "write", "edit", "grep", "ls"] {
                for path in paths {
                    let input = serde_json::json!({ "path": path });
                    let cwd = Some(Path::new(there));
                    for home in homes {
                        for started in homes {
                            let by = |h| check_for(harness, tool, &input, cwd, h);
                            let before = by(home).or_else(|| by(Some(started?)));
                            for record in [None, Some(there), Some("/no-such-home")] {
                                let both = [home, started];
                                let now =
                                    check_homes(Some(harness), tool, &input, cwd, &both, record);
                                if before.is_some() {
                                    assert_eq!(now, before, "{harness} {tool} {path}");
                                    asked += 1;
                                    missing += usize::from(path.contains("no-such-file"));
                                }
                            }
                        }
                    }
                }
            }
        }
        std::fs::remove_dir_all(there).unwrap();
        assert!(asked > 0 && missing > 0, "{asked} {missing}");
        println!("C29: {asked} calls asked before and now, {missing} of them for a missing path");
    }

    /// `~` is the tool's home, and the user record's too.
    #[cfg(unix)]
    #[test]
    fn a_store_is_reached_by_either_home() {
        let used = std::env::temp_dir().join(format!("derm-homes-{}", std::process::id()));
        std::fs::create_dir_all(&used).unwrap();
        std::fs::write(used.join("there"), "").unwrap();
        let homes = [used.to_str()];
        let by = |path: &str, record: &str| {
            let input = serde_json::json!({ "path": path });
            check_homes(Some("pi"), "read", &input, None, &homes, Some(record)).is_some()
        };
        let record = "/var/lib/derm/agents/box";
        let got = [
            by("~/signin/codex/auth.json", record),
            by("~/there", record),
        ];
        std::fs::remove_dir_all(&used).unwrap();
        assert_eq!(got, [true, false]);
        let input = serde_json::json!({"path": "~/signin/codex/auth.json"});
        assert!(check_homes(None, "read", &input, None, &homes, Some(record)).is_some());
        assert!(check_homes(None, "read", &input, None, &homes, None).is_none());
    }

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

    /// Separate review 4, RV4-1: oh-my-pi 18.16.0's path language, as its
    /// TypeScript gives it (pi-tui `splitPathAndSel` and `line-ranges.ts:13`;
    /// `normalizePathLikeInput`; `parseCommandArgs` strict).
    #[test]
    fn m6_rv4_oh_my_pis_selectors_lists_and_load_args() {
        for (x, want) in [
            ("a:1-40", "a"),
            ("a:raw", "a"),
            ("a:RAW", "a"),
            ("a:1-40:raw", "a"),
            ("a:raw:1-40", "a"),
            ("a:-20", "a"),
            ("a:5", "a"),
            ("a:L5-L9", "a"),
            ("a:5..", "a"),
            ("a:5-", "a"),
            ("a:1-5,10-12,-3", "a"),
            ("a:conflicts", "a"),
            ("a:img", "a"),
            ("a:b:raw", "a:b"),
            ("a:5+", "a:5+"),
            ("a:foo", "a:foo"),
            ("a:", "a:"),
            (":1-5", ":1-5"),
            ("a", "a"),
            ("x.zip:inner", "x.zip:inner"),
        ] {
            assert_eq!(strip_selector(x), want, "{x}");
        }
        assert_eq!(
            readings_of("n.md; \"lnk\":1-4"),
            vec![
                "n.md; \"lnk\":1-4",
                "n.md; \"lnk\"",
                "n.md",
                "\"lnk\":1-4",
                "\"lnk\"",
            ]
        );
        assert_eq!(readings_of("a?q=1"), vec!["a?q=1", "a"]);
        assert_eq!(normalize_path_like(" \"a b\" "), "a b");
        assert_eq!(normalize_path_like("\""), "\"");
        assert_eq!(load_args("%load lnk"), vec!["lnk"]);
        assert_eq!(
            load_args("  %load \"my lnk\" 'b c' d\\ e "),
            vec!["my lnk", "b c", "d e"]
        );
        assert_eq!(load_args("%loadx a"), Vec::<String>::new());
        assert_eq!(load_args("%load a\nprint(1)"), Vec::<String>::new());
        assert_eq!(load_args("%load \"a"), Vec::<String>::new());
        assert_eq!(load_args("print(1)"), Vec::<String>::new());
        assert!(is_web_url(" HTTPS://x/a b"));
        assert!(is_web_url("www.x.com"));
        assert!(!is_web_url("https://x;lnk"));
        assert!(!is_web_url("file:///etc"));
        assert!(ends_with_ext("a/x.tar.gz", "gz"));
        assert!(ends_with_ext("a/x.tar.gz", "tar.gz"));
        assert!(!ends_with_ext("a/xgz", "gz"));
        assert!(!ends_with_ext(".gz", "gz"));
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

    /// Every place where a path may be cut was a path of its own, with a copy
    /// of all that stands before it: twice the length took four times the
    /// memory.
    #[test]
    fn a_long_path_field_is_not_copied_without_an_end() {
        for n in [100, 10_000] {
            let s = "a:".repeat(n);
            let bytes: usize = readings_of(&s).iter().map(String::len).sum();
            assert!(bytes >= s.len(), "{n}: {bytes}");
            assert!(bytes <= 8_000_000, "{n}: {bytes}");
        }
    }

    /// The disk of another machine may take a while for each answer: a call
    /// with many names waited for all of them. One with one name is looked up
    /// to its end, under each home `~` may be.
    #[test]
    fn a_call_waits_for_a_slow_disk_only_so_long() {
        use crate::gate::work::on_a_slow_disk;
        use serde_json::json;
        let slow = std::time::Duration::from_millis(20);
        let homes = [Some("/nowhere/a"), Some("/nowhere/b")];
        let cwd = std::env::temp_dir();
        let asks = |tool: &str, input: Value| {
            check_homes(Some("codex"), tool, &input, Some(&cwd), &homes, homes[0])
        };
        let one = || asks("read", json!({"path": "a/b.ts"}));
        assert_eq!(one(), None);
        assert_eq!(on_a_slow_disk(slow, one), None);
        let files: String = (0..200)
            .map(|i| {
                format!(
                    "*** Add File: d{i}/f.ts
+x
"
                )
            })
            .collect();
        let patch = json!({"input": format!("*** Begin Patch
{files}*** End Patch")});
        let many = || asks("apply_patch", patch.clone());
        assert_eq!(many(), None);
        let (_, why) = on_a_slow_disk(slow, many).expect("a slow disk");
        assert!(why.contains("the disk answers too slowly"), "{why}");
    }
}
