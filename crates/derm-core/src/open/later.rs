//! Row 5 of the open mode: files something runs later. Whatever the control
//! and runs-later lists hold counts, but for the work of a harness's folder
//! ([`WORK`]): a new entry of theirs asks here with no change of this file.
//! Reading one runs; writing one asks. A shell command that names one asks
//! unless its program is on the reader list ([`READERS`]): the list is
//! closed, and what no command accounts for asks.

use super::places::{parts, Places};
use super::shell::{Simple, Text};
use super::{readings, OpenCtx};
use crate::command::{command_base, SHELLS};
use crate::policy::{
    names_control_path, names_entry, CONTROL_PATHS, DERM_CONTROL_PATHS, RUNS_LATER_PATHS,
};

/// Beside [`RUNS_LATER_PATHS`], in the open mode only.
pub const OPEN_RUNS_LATER: &[&str] = &[
    ".travis.yml",
    ".gitea/workflows/",
    "bitbucket-pipelines.yml",
];

/// The entries of the two lists a call writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Later {
    pub kept: Vec<&'static str>,
}

/// Programs that only read the files they are given, in every form
/// [`reads_only`] leaves them.
const READERS: &[&str] = &[
    "cat",
    "head",
    "tail",
    "tac",
    "nl",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "ls",
    "diff",
    "cmp",
    "comm",
    "wc",
    "stat",
    "du",
    "cut",
    "jq",
    "od",
    "hexdump",
    "strings",
    "md5sum",
    "sha1sum",
    "sha256sum",
    "basename",
    "dirname",
    "realpath",
    "readlink",
    "find",
    "git",
    "echo",
    "printf",
    "test",
    "[",
    "cd",
    "pushd",
    "file",
    "tree",
    "sort",
    "sed",
    "yq",
    "awk",
    "yamllint",
    "actionlint",
    "shellcheck",
    "yaml-lint",
    "prettier",
    "act",
    "gh",
];
/// PowerShell's (about_Aliases, PowerShell 7.6).
const POWERSHELL_READERS: &[&str] = &[
    "get-content",
    "gc",
    "cat",
    "type",
    "get-childitem",
    "gci",
    "dir",
    "ls",
    "select-string",
    "test-path",
    "get-item",
    "gi",
];
/// git's subcommands that change no file they are given.
const GIT_READERS: &[&str] = &[
    "add",
    "blame",
    "check-ignore",
    "commit",
    "diff",
    "grep",
    "log",
    "ls-files",
    "ls-tree",
    "rev-parse",
    "show",
    "status",
];
/// Commands that do nothing to a file, for a line that must only read.
const NEUTRAL: &[&str] = &[
    "#", "(", ":", "true", "false", "popd", "done", "fi", "esac", "}", "]]", "[[", "case", "for",
    "then", "do", "else", "in", "wait", "exit", "return", "break", "continue", "sleep",
];
/// What a pipe must not feed: they run what they read, or act on each line.
const SINKS: &[&str] = &[
    "xargs",
    "parallel",
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "mksh",
    "ash",
    "fish",
    "csh",
    "tcsh",
    "rbash",
    "yash",
    "eval",
    "source",
    ".",
    "su",
    "ssh",
    "node",
    "nodejs",
    "perl",
    "ruby",
    "php",
    "deno",
    "bun",
    "osascript",
    "tclsh",
    "lua",
    "while",
    "until",
    "for",
    "if",
    "case",
    "(",
    "{",
    "at",
    "batch",
    "crontab",
    "make",
];
const RESERVED: &[&str] = &[
    "if", "then", "else", "elif", "do", "while", "until", "!", "{", "time",
];
/// Folders that hold a row 5 folder, and one each holds: changing the whole
/// changes that too.
const HOLDERS: &[(&str, &str)] = &[
    (".github", ".github/workflows/"),
    (".gitea", ".gitea/workflows/"),
    (".git", ".git/hooks/"),
];

/// Work a harness keeps in its own folder, which nothing runs later: the
/// whole list of what [`CONTROL_PATHS`]' folders leave out.
const WORK: &[&str] = &[
    "plans",
    "memory",
    "worktrees",
    "claude.md",
    "agents.md",
    "gemini.md",
    "qwen.md",
];

/// `text` with each harness folder's name taken out where it only leads to
/// its [`WORK`] (`.claude/plans/`, `.claude/projects/<p>/memory/`,
/// `.pi/agent/plans/`). What is below stays: a worktree has a `.claude` of
/// its own. Not in a path with a `..`, which may leave it again; that path
/// is also read with its `..` taken.
fn without_work(text: &str) -> String {
    let ends = |c: char| c.is_whitespace() || "\"'`;|&<>(),=".contains(c);
    let mut out = String::with_capacity(text.len());
    for token in text.split_inclusive(ends) {
        let path = token.trim_end_matches(ends);
        if !path.contains("/") || path.contains("..") {
            out.push_str(token);
            continue;
        }
        let all: Vec<&str> = path.split('/').collect();
        let mut i = 0;
        let mut kept: Vec<&str> = Vec::new();
        while i < all.len() {
            let folder = all[i].starts_with('.')
                && CONTROL_PATHS.iter().any(|e| {
                    e.strip_suffix('/') == Some(all[i]) && !DERM_CONTROL_PATHS.contains(e)
                });
            let at = |k: usize| all.get(i + k).copied().unwrap_or("");
            let work = |k: usize| WORK.contains(&at(k));
            let n = if !folder {
                0
            } else if work(1) {
                2
            } else if at(1) == "agent" && work(2) {
                3
            } else if at(1) == "projects" && at(3) == "memory" {
                4
            } else if all[i] == ".openclaw" && at(1).starts_with("workspace") {
                // OpenClaw's agents work in a folder of its own.
                2
            } else {
                0
            };
            if n > 0 {
                kept.push("work");
                i += n;
            } else {
                kept.push(all[i]);
                i += 1;
            }
        }
        out.push_str(&kept.join("/"));
        out.push_str(&token[path.len()..]);
    }
    out
}

/// The entries `texts` (a [`readings`]) name, the work left out.
fn named(texts: &[String]) -> Vec<&'static str> {
    let texts: Vec<String> = texts.iter().map(|t| without_work(t)).collect();
    let any = |f: &dyn Fn(&str) -> bool| texts.iter().any(|t| f(t));
    let control = CONTROL_PATHS
        .iter()
        .filter(|e| !DERM_CONTROL_PATHS.contains(e))
        .filter(|e| any(&|t| names_control_path(t, e)));
    let runs = RUNS_LATER_PATHS
        .iter()
        .chain(OPEN_RUNS_LATER)
        .filter(|e| any(&|t| names_entry(t, e)));
    control.chain(runs).copied().collect()
}

/// The entries `path` names, by its own text and from each folder it may
/// start in.
fn path_entries(path: &str, places: &Places) -> Vec<&'static str> {
    let mut out = named(&readings(path));
    for (dir, whole) in places.paths(path) {
        let from = named(&readings(&format!("{dir}/x")));
        // A file's entry the folder's own name already gives says nothing of
        // what is in it.
        out.extend(
            named(&readings(&whole))
                .into_iter()
                .filter(|e| e.ends_with('/') || !from.contains(e)),
        );
    }
    out
}

/// The entries one path names: for a file whose real place was looked up.
pub fn path_names(folded: &str) -> Option<&'static str> {
    named(&readings(folded)).first().copied()
}

/// What a file or MCP tool writes: each of `ctx.written`; unknown, everything
/// the input names.
pub(super) fn in_paths(texts: &[String], ctx: &OpenCtx) -> Later {
    let Some(paths) = &ctx.written else {
        return Later { kept: named(texts) };
    };
    let places = Places::new(ctx);
    let mut kept = Vec::new();
    for e in paths
        .iter()
        .flat_map(|p| path_entries(&crate::policy::fold_text(p), &places))
    {
        if !kept.contains(&e) {
            kept.push(e);
        }
    }
    Later { kept }
}

/// The folder a command changes to.
pub(super) fn goes_into(words: &[String]) -> Option<&str> {
    let w = super::shell::program_words(words);
    if !matches!(w.first()?.as_str(), "cd" | "pushd" | "set-location" | "sl") {
        return None;
    }
    w[1..]
        .iter()
        .find(|x| !x.starts_with('-'))
        .map(String::as_str)
}

/// The words of `cp` that are only read, and where they go; `None` where an
/// option may link or say otherwise.
fn copied(w: &[String]) -> Option<(std::ops::Range<usize>, &str)> {
    let plain =
        |a: &&String| a.starts_with('-') && !a.starts_with("--") && !a.contains(['t', 'l', 's']);
    let from = 1 + w.iter().skip(1).take_while(plain).count();
    let last = w.len().checked_sub(1)?;
    (w[0] == "cp" && last > from - 1 && !w[from..].iter().any(|a| a.starts_with('-')))
        .then(|| (from..last, w[last].as_str()))
}

/// The entries a glob may reach though it does not name one
/// (`.github/*/*.yml`): each part of the entry met by a part of the word, the
/// first by more than a wildcard.
fn globbed(word: &str) -> Vec<&'static str> {
    if !word.contains(['*', '?']) || word.len() > 4096 {
        return Vec::new();
    }
    let word = without_work(word);
    let parts: Vec<&str> = word
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    let is = |i: usize, name: &str| parts.get(i).is_some_and(|p| *p == "**" || like(p, name));
    let lead = |i: usize| parts[i].find(['*', '?']).unwrap_or(parts[i].len()) >= 3;
    CONTROL_PATHS
        .iter()
        .filter(|e| !DERM_CONTROL_PATHS.contains(e))
        .chain(RUNS_LATER_PATHS)
        .chain(OPEN_RUNS_LATER)
        .filter(|e| e.starts_with('.'))
        .filter(|e| {
            let own: Vec<&str> = e.split('/').filter(|p| !p.is_empty()).collect();
            (0..parts.len())
                .any(|i| lead(i) && own.iter().enumerate().all(|(k, name)| is(i + k, name)))
        })
        .copied()
        .collect()
}

/// Whether the glob `p` (`*`, `?`) matches `name`; a leading dot only by a
/// dot, as the shell has it.
fn like(p: &str, name: &str) -> bool {
    if name.starts_with('.') && !p.starts_with('.') {
        return false;
    }
    let (p, n): (Vec<char>, Vec<char>) = (p.chars().collect(), name.chars().collect());
    let (mut i, mut k, mut star) = (0, 0, None);
    while k < n.len() {
        if i < p.len() && p[i] == '*' {
            star = Some((i, k));
            i += 1;
        } else if i < p.len() && (p[i] == '?' || p[i] == n[k]) {
            i += 1;
            k += 1;
        } else if let Some((s, at)) = star {
            i = s + 1;
            k = at + 1;
            star = Some((s, at + 1));
        } else {
            return false;
        }
    }
    p[i..].iter().all(|c| *c == '*')
}

/// The words of a line that name what it writes, or may: every redirect's
/// target, and the words of each command that does more than read. For the
/// gate, which knows where a link leads.
pub fn written_words(text: &Text) -> Vec<String> {
    let mut out = Vec::new();
    for c in text.cmds.iter().filter(|c| !c.comment) {
        out.extend(c.outs.iter().cloned());
        let w = command_words(c);
        let idle = w
            .first()
            .is_none_or(|w| NEUTRAL.contains(&w.as_str()) || matches!(w.as_str(), "source" | "."));
        if idle || reads_only(c, false) {
            continue;
        }
        let from = copied(w).map(|(r, _)| r);
        for (k, x) in w.iter().enumerate().skip(1) {
            if !x.starts_with('-') && !from.as_ref().is_some_and(|r| r.contains(&k)) {
                out.push(x.clone());
            }
        }
    }
    out
}

/// A command that writes a file of row 5 it does not name: a harness's MCP
/// or plugin setting, or git's hooks.
pub(super) fn installs_one(cmds: &[Simple]) -> Option<String> {
    const HARNESSES: &[&str] = &[
        "claude",
        "codex",
        "gemini",
        "qwen",
        "cursor-agent",
        "copilot",
        "opencode",
    ];
    cmds.iter().find_map(|c| {
        let w = super::shell::program_words(&c.words);
        let plain: Vec<&str> = w
            .iter()
            .map(String::as_str)
            .filter(|x| !x.starts_with('-'))
            .skip_while(|x| {
                matches!(
                    *x,
                    "sudo" | "npx" | "bunx" | "uvx" | "pnpm" | "yarn" | "exec" | "dlx"
                )
            })
            .collect();
        let head = command_base(plain.first()?);
        let (one, two) = (plain.get(1).copied()?, plain.get(2).copied());
        let sets = |v: &str| {
            [
                "add",
                "remove",
                "install",
                "uninstall",
                "enable",
                "disable",
                "import",
            ]
            .iter()
            .any(|p| v.starts_with(p))
        };
        // `pi install npm:x` (Pi's packages.md) and `claude config set`, which
        // older releases of Claude Code had.
        let own = (head == "pi" && matches!(one, "install" | "remove" | "uninstall"))
            || (head == "claude"
                && one == "config"
                && two.is_some_and(|v| matches!(v, "set" | "add" | "remove")));
        let found = own
            || (HARNESSES.contains(&head)
                && matches!(one, "mcp" | "plugin" | "plugins" | "extensions")
                && two.is_some_and(sets))
            || (matches!(head, "pre-commit" | "husky" | "lefthook")
                && matches!(one, "install" | "init" | "uninstall" | "add"));
        found.then(|| match two.filter(|_| HARNESSES.contains(&head)) {
            Some(v) => format!("{head} {one} {v}"),
            None => format!("{head} {one}"),
        })
    })
}

fn assignment(w: &str) -> Option<&str> {
    let (name, _) = w.split_once('=')?;
    let name = name.strip_suffix('+').unwrap_or(name);
    let b = name.as_bytes();
    (!b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_'))
    .then_some(name)
}

/// The words after the reserved ones a simple command may start with, and
/// after `npx`.
fn command_words(c: &Simple) -> &[String] {
    let n = c
        .words
        .iter()
        .take_while(|w| RESERVED.contains(&w.as_str()))
        .count();
    let runner = c.words[n..]
        .iter()
        .take_while(|w| matches!(w.as_str(), "npx" | "bunx" | "-y" | "--yes" | "--no-install"))
        .count();
    &c.words[n + runner..]
}

/// Whether the line leaves the readers' names their own: no function, no
/// alias, nothing sourced, and no variable that moves a program or gives one
/// a program to run.
fn names_stand(folded: &str, cmds: &[Simple]) -> bool {
    let moves = |name: &str| {
        matches!(
            name,
            "path" | "pager" | "env" | "ifs" | "bash_env" | "lessopen" | "ripgrep_config_path"
        ) || ["git_", "ld_", "dyld_"].iter().any(|p| name.starts_with(p))
    };
    let spaced: String = folded.chars().filter(|c| !c.is_whitespace()).collect();
    !spaced.contains("(){")
        && !spaced.contains("()(")
        && cmds.iter().all(|c| {
            let w = command_words(c);
            let head = w.first().map(String::as_str).unwrap_or("");
            // Written out (`super::shell::written_out`), `eval` stands behind
            // a `:`.
            let eval = head == ":" && w.get(1).is_some_and(|w| w == "eval");
            !eval
                && !matches!(
                    head,
                    "function"
                        | "alias"
                        | "unalias"
                        | "source"
                        | "."
                        | "eval"
                        | "hash"
                        | "enable"
                        | "set-alias"
                        | "new-alias"
                )
                && !w.iter().filter_map(|w| assignment(w)).any(moves)
        })
}

/// Whether the command only reads what its words name.
pub(super) fn reads_only(c: &Simple, powershell: bool) -> bool {
    let w = command_words(c);
    let Some(first) = w.first() else {
        return true;
    };
    if powershell && POWERSHELL_READERS.contains(&first.as_str()) {
        return true;
    }
    let bare = first
        .strip_prefix("/usr/bin/")
        .or_else(|| first.strip_prefix("/bin/"))
        .unwrap_or(first);
    if !READERS.contains(&bare) {
        return false;
    }
    let args = &w[1..];
    let has = |prefixes: &[&str]| {
        args.iter()
            .any(|a| prefixes.iter().any(|p| a.starts_with(p)))
    };
    let short = |l: &[char]| {
        args.iter()
            .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains(l))
    };
    match bare {
        "rg" => !has(&["--pre", "--hostname-bin"]),
        "find" => !has(&["-delete", "-exec", "-ok", "-fprint", "-fls"]),
        "tree" | "sort" => !short(&['o']) && !has(&["--o", "--compress"]),
        // Printing lines by number, and nothing else sed can do.
        "sed" => {
            let plain = |a: &&String| a.chars().all(|c| c.is_ascii_digit() || ",$p;".contains(c));
            args.first().is_some_and(|a| a == "-n")
                && args.get(1).is_some_and(|a| plain(&a))
                && !args[2..].iter().any(|a| a.starts_with('-'))
        }
        // A program that opens, runs and pipes nothing of its own.
        "awk" => args.first().is_some_and(|a| {
            !a.starts_with('-')
                && !a.contains(['>', '|'])
                && !a.contains("system")
                && !a.contains("getline")
        }),
        // `-i` writes the file, `-s` one for each result (yq's `root.go`).
        "yq" => !short(&['i', 's']) && !has(&["--in", "--split"]),
        // Both name a program it runs (actionlint's usage.md).
        "actionlint" => !has(&["-shellcheck", "-pyflakes", "--shellcheck", "--pyflakes"]),
        // prettier's cli.md: it prints unless it is to write.
        "prettier" => !has(&["--write", "-w", "--plugin", "--config"]),
        "gh" => match args.first().map(String::as_str) {
            // GET unless a method or a field says otherwise (gh's `api.go`).
            Some("api") => !has(&["-x", "--method", "-f", "--field", "--raw-field", "--input"]),
            Some("pr" | "issue" | "workflow" | "search" | "browse" | "label") => true,
            Some("run") => args.get(1).is_none_or(|a| a != "download"),
            _ => false,
        },
        "git" => {
            // `-C <folder>` and `--no-pager` before the subcommand; any other
            // global option is no plain read. `-c <name>=<value>` folds to
            // the same option, and a setting's name holds a dot and no `/`.
            let mut args: Vec<&String> = args.iter().filter(|a| *a != "--no-pager").collect();
            while args.len() > 2
                && args[0] == "-c"
                && !args[1].contains('=')
                && (args[1].contains('/') || !args[1].contains('.'))
            {
                args.drain(..2);
            }
            args.first()
                .is_some_and(|s| GIT_READERS.contains(&s.as_str()))
                // git takes any prefix of a long option that names one only.
                && !has(&["--ou", "--ext", "--textc"])
        }
        _ => !has(&["--output"]),
    }
}

/// By pipeline, the last command that runs or acts on what it is given: a
/// file the line wrote and then runs is given what was printed into it.
pub(super) struct Sinks(std::collections::HashMap<usize, usize>);

impl Sinks {
    /// Whether what `c`, the line's command at `i`, prints is fed to one: in
    /// its own pipeline, or in that of a group it stands in.
    pub fn take(&self, i: usize, c: &Simple) -> bool {
        let mut lines = std::iter::once(&c.pipeline).chain(&c.within);
        lines.any(|p| self.0.get(p).is_some_and(|s| *s > i))
    }
}

pub(super) fn sinks(cmds: &[Simple]) -> Sinks {
    let sink = |w: &String| {
        let b = command_base(w);
        SINKS.contains(&b) || b.starts_with("python") || b.starts_with("pypy")
    };
    let last = cmds.iter().enumerate().filter(|(_, c)| {
        // Past a wrapper (`sudo sh`) the program is a later word.
        let reader = |w: &String| READERS.contains(&w.as_str());
        !c.comment
            && (c.words.first().is_some_and(sink)
                || (!c.words.first().is_some_and(reader) && c.words.iter().any(sink)))
    });
    let mut fed: std::collections::HashMap<usize, usize> =
        last.map(|(i, c)| (c.pipeline, i)).collect();
    let mut ran = std::collections::HashMap::new();
    for (i, c) in cmds.iter().enumerate() {
        ran.extend(runs_file(c).map(|f| (f, i)));
    }
    for (i, c) in cmds.iter().enumerate().filter(|_| !ran.is_empty()) {
        let w = super::shell::program_words(&c.words);
        let tee = w.iter().position(|w| command_base(w) == "tee");
        let to = tee.map_or(&[][..], |n| &w[n + 1..]);
        for f in c.outs.iter().chain(to) {
            if let Some(n) = ran.get(last_part(f)).filter(|n| **n > i) {
                let last = fed.entry(c.pipeline).or_default();
                *last = (*last).max(*n);
            }
        }
    }
    Sinks(fed)
}

fn last_part(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The file a command runs, by its own name: `sh x.sh`, `. ./x.sh`,
/// `./x.sh`.
fn runs_file(c: &Simple) -> Option<&str> {
    let w = super::shell::from_program(&c.words);
    let head = w.first().filter(|_| !c.comment)?;
    let b = command_base(head);
    let given = SHELLS.contains(&b) || matches!(b, "source" | ".") || super::destroy::code(b);
    let file = match given {
        true => w[1..].iter().find(|a| !a.starts_with('-'))?,
        false if head.contains('/') => head,
        false => return None,
    };
    Some(last_part(file))
}

/// What a shell call writes. `texts` are the whole input's readings.
pub(super) fn in_shell(
    folded: &str,
    texts: &[String],
    text: &Text,
    ctx: &OpenCtx,
    powershell: bool,
    repository: bool,
) -> Later {
    let cmds = &text.cmds[..];
    let mut kept: Vec<&'static str> = Vec::new();
    let mut keep = |e: &'static str| {
        if !kept.contains(&e) {
            kept.push(e);
        }
    };
    let whole = named(texts);
    // Where this reading may split the text wrongly nothing is known to read.
    let stand = text.sure && names_stand(folded, cmds);
    let quiet = |c: &Simple| c.outs.iter().all(|o| o == "/dev/null");
    let sinks = sinks(cmds);
    let fed_on = |i: usize| sinks.take(i, &cmds[i]);
    let reads = |i: usize| stand && reads_only(&cmds[i], powershell) && !fed_on(i);
    let idle = |c: &Simple| {
        let w = command_words(c);
        c.comment
            || w.iter().all(|w| assignment(w).is_some())
            || w.first().is_some_and(|w| NEUTRAL.contains(&w.as_str()))
    };
    // Every command of the line reads, or does nothing to a file.
    let line_reads = stand
        && cmds
            .iter()
            .enumerate()
            .all(|(i, c)| quiet(c) && (idle(c) || reads(i)));
    let mut accounted: Vec<&'static str> = Vec::new();
    let mut places = Places::new(ctx);
    for (i, c) in cmds.iter().enumerate() {
        if text.sure {
            places.enter(c.level);
        }
        let w = command_words(c);
        let head = w.first().map(String::as_str).unwrap_or("");
        let hits = |word: &str| -> Vec<&'static str> {
            let mut out = globbed(word);
            for p in parts(word) {
                if !whole.is_empty() || p != word {
                    out.extend(named(&readings(p)));
                }
                if !places.paths(p).is_empty() {
                    out.extend(path_entries(p, &places));
                }
            }
            out
        };
        for e in c.outs.iter().flat_map(|o| hits(o)) {
            accounted.push(e);
            keep(e);
        }
        // A shell start file read into the shell it is for.
        let starts = matches!(head, "source" | ".") && w.len() == 2 && text.sure;
        let sources = copied(w);
        let set = w.first().is_some_and(|w| assignment(w).is_some()) || head == "for";
        let fine = if c.comment {
            // A comment runs nothing where bash sees one too.
            text.sure
        } else if set || c.substituted {
            // What it is used for is the rest of the line's to say.
            line_reads
        } else {
            reads(i) || (starts && c.outs.is_empty())
        };
        let skipped = c.words.len() - w.len();
        let carries =
            |k: usize| text.sure && !fed_on(i) && c.text_only.get(skipped + k) == Some(&true);
        let words = w.iter().enumerate().map(|(k, x)| (k, x, carries(k)));
        for (k, word, carried) in words.chain(c.ins.iter().map(|x| (1, x, false))) {
            // The program's own name is no path it was given, unless it is one.
            if k == 0 && !word.contains('/') && !set {
                continue;
            }
            // What a copy reads is not written; its name in the new folder may
            // be one of the list.
            let source = sources
                .as_ref()
                .filter(|(from, _)| text.sure && from.contains(&k));
            if let Some((_, to)) = source {
                let name = word
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or(word);
                let there = format!("{}/{name}", to.trim_end_matches('/'));
                if !(there.starts_with("/tmp/") || there.starts_with("/var/tmp/")) {
                    hits(&there).into_iter().for_each(&mut keep);
                }
            }
            for e in hits(word) {
                accounted.push(e);
                if !fine && !carried && source.is_none() {
                    keep(e);
                }
            }
            if !fine && !carried && !idle(c) {
                let last = parts(word).last().unwrap_or(word);
                let last = last.trim_end_matches("/.").trim_end_matches('/');
                let last = last.rsplit('/').next().unwrap_or(last);
                let own = |h: &str| h == last && !(repository && h == ".git");
                if let Some((_, e)) = HOLDERS.iter().find(|(h, _)| own(h)) {
                    keep(e);
                }
            }
        }
        if let Some(to) = goes_into(&c.words) {
            places.cd(to);
        }
    }
    for e in whole {
        if !accounted.contains(&e) {
            keep(e);
        }
    }
    Later { kept }
}

/// A package manager removing derm or one of its plugins.
pub(super) fn removes_derm(cmds: &[Simple]) -> Option<String> {
    cmds.iter().find_map(|c| {
        let w = super::shell::program_words(&c.words);
        let plain: Vec<&str> = w
            .iter()
            .map(String::as_str)
            .filter(|x| !x.starts_with('-') && !matches!(*x, "sudo" | "doas"))
            .collect();
        let head = command_base(plain.first()?);
        let verbs: &[&str] = match head {
            "brew" | "port" => &["uninstall", "remove", "rm", "unlink"],
            "apt" | "apt-get" | "dnf" | "yum" | "zypper" | "aptitude" => {
                &["remove", "purge", "autoremove", "erase", "rm"]
            }
            "apk" | "pkg" => &["del", "delete", "remove"],
            "npm" | "pnpm" | "yarn" | "bun" => &["uninstall", "remove", "rm", "un", "unlink", "r"],
            "pip" | "pip3" | "pipx" | "cargo" => &["uninstall"],
            "pi" => &["remove", "uninstall"],
            "claude" | "gemini" | "codex" | "qwen" => &["uninstall", "remove", "disable"],
            _ => return None,
        };
        let at = plain.iter().position(|x| verbs.contains(x))?;
        let ours = |x: &&str| {
            let x = x.rsplit(['/', ':']).next().unwrap_or(x);
            let x = x.split('@').next().unwrap_or(x);
            x == "derm" || x.starts_with("derm-")
        };
        plain[at + 1..]
            .iter()
            .any(ours)
            .then(|| format!("{head} {}", plain[at]))
    })
}

/// A command that changes a home, or a folder above one, as a whole: derm's
/// own folder is in it. The program, and whether it deletes the folder or
/// changes one above the home, which is row 3's.
pub(super) fn changes_derms_parent(text: &Text, ctx: &OpenCtx) -> Option<(String, bool)> {
    let mut places = Places::new(ctx);
    for c in &text.cmds {
        if text.sure {
            places.enter(c.level);
        }
        let w = super::shell::program_words(&c.words);
        // Past `sudo` and the like the program is a later word.
        let first = w
            .iter()
            .position(|x| !matches!(command_base(x), "sudo" | "doas" | "env" | "nohup" | "nice"));
        let w = &w[first.unwrap_or(0)..];
        let head = w.first().map(|x| command_base(x)).unwrap_or("");
        let args = w.get(1..).unwrap_or(&[]);
        let short = |l: char| {
            args.iter()
                .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains(l))
        };
        let long = |p: &str| args.iter().any(|a| a.starts_with(p));
        let plain: Vec<&str> = args
            .iter()
            .map(String::as_str)
            .filter(|a| !a.starts_with('-'))
            .collect();
        let over = |a: &str| places.covers_derm(Some(a));
        let after = |flags: &[&str]| {
            args.iter()
                .zip(args.iter().skip(1))
                .find(|(f, _)| flags.contains(&f.as_str()))
                .map(|(_, v)| v.as_str())
        };
        let hit = match head {
            "find" => {
                let changes = ["-delete", "-exec", "-ok", "-fprint", "-fls"];
                let from = args
                    .iter()
                    .take_while(|a| !a.starts_with(['-', '(', '!']))
                    .collect::<Vec<_>>();
                // `-exec grep` only looks.
                let looks = args
                    .iter()
                    .zip(args.iter().skip(1))
                    .filter(|(f, _)| f.starts_with("-exec") || f.starts_with("-ok"))
                    .all(|(_, p)| READERS.contains(&command_base(p)))
                    && !long("-delete")
                    && !long("-f");
                changes.iter().any(|x| long(x))
                    && !looks
                    && if from.is_empty() {
                        places.covers_derm(None)
                    } else {
                        from.iter().any(|a| over(a))
                    }
            }
            "unzip" => {
                !short('l')
                    && !short('p')
                    && !short('t')
                    && match after(&["-d"]) {
                        Some(d) => over(d),
                        None => places.covers_derm(None),
                    }
            }
            "tar" | "gtar" | "bsdtar" => {
                let extracts = long("--extract")
                    || long("--get")
                    || args
                        .first()
                        .is_some_and(|a| !a.starts_with("--") && a.contains('x'))
                    || short('x');
                extracts
                    && match after(&["-c", "--directory"]) {
                        // Folded, `-C` and `-c` are one.
                        Some(d) => over(d),
                        None => places.covers_derm(None),
                    }
            }
            // A plain copy of a file adds one name; a folder's brings its own.
            "cp" => {
                (short('r') || short('a') || long("--rec") || long("--arch"))
                    && (plain.last().is_some_and(|a| over(a)) || after(&["-t"]).is_some_and(over))
            }
            "rsync" => plain.last().is_some_and(|a| over(a)),
            "mv" => {
                plain.iter().rev().skip(1).any(|a| over(a))
                    || (plain.last().is_some_and(|a| over(a))
                        && plain.iter().any(|a| a.ends_with('*')))
            }
            "rm" | "rmdir" | "shred" | "chmod" | "chown" | "chgrp" => plain.iter().any(|a| over(a)),
            _ => false,
        };
        if hit {
            let above = plain.iter().any(|a| places.is_above_home(a));
            let deletes = matches!(
                head,
                "rm" | "rmdir" | "shred" | "chmod" | "chown" | "chgrp" | "mv"
            );
            return Some((head.to_string(), above || deletes));
        }
        if let Some(to) = goes_into(&c.words) {
            places.cd(to);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept(text: &str) -> Vec<&'static str> {
        let folded = crate::policy::fold_text(text);
        let read = super::super::shell::read(&folded);
        in_shell(
            &folded,
            &readings(&folded),
            &read,
            &OpenCtx::default(),
            false,
            false,
        )
        .kept
    }

    #[test]
    fn a_harness_folder_counts_by_its_own_files() {
        for t in [
            ".claude/settings.json",
            "~/.pi/agent/extensions/x.ts",
            ".gemini/",
            "x/.qwen",
            ".claude/worktrees/w/.claude/hooks/h.sh",
            ".codex/$x",
            ".codex/x",
        ] {
            assert!(path_names(t).is_some(), "{t}");
        }
        for t in [
            ".claude/plans/a.md",
            ".claude/worktrees/w/src/config.rs",
            ".claude/projects/p/memory/config.md",
        ] {
            assert!(path_names(t).is_none(), "{t}: {:?}", path_names(t));
        }
    }

    #[test]
    fn readers_read_and_nothing_else_does() {
        for t in [
            "cat .gitlab-ci.yml",
            "if [ -f .gitlab-ci.yml ]; then cat .gitlab-ci.yml; fi",
            "echo \"$(cat .gitlab-ci.yml)\"",
            "f=.gitlab-ci.yml; head -1 \"$f\"",
            "cat .gitlab-ci.yml | sort | head",
            "cat .gitlab-ci.yml 2>/dev/null",
            "git diff --oneline .gitlab-ci.yml",
            ". .bashrc",
        ] {
            assert!(kept(t).is_empty(), "{t}: {:?}", kept(t));
        }
        for t in [
            "rm $(ls .github/workflows/x)",
            "path=./x; cat .gitlab-ci.yml",
            "path=./x cat .gitlab-ci.yml",
            "git_pager=./x git log .gitlab-ci.yml",
            "git -c core.pager=x log .gitlab-ci.yml",
            "cat .gitlab-ci.yml | sudo sh",
            "cat .gitlab-ci.yml | while read l; do $l; done",
            "cat .gitlab-ci.yml | (sh)",
            "find .github/workflows -name x -delete",
            "sudo cat .gitlab-ci.yml",
            "sh -c 'echo x > .gitlab-ci.yml'",
            "python3 -c \"open('.gitlab-ci.yml','w')\"",
            "cat x > '.gitlab-ci.yml'",
            "cat x >.gitlab-\"ci\".yml",
            "ls\r# ; echo x > .gitlab-ci.yml",
            "echo $'it\\'s' > .gitlab-ci.yml '",
            "x=\"$(cat <<'e'\n'\ne\n)\"; echo x > .gitlab-ci.yml #'",
        ] {
            assert!(!kept(t).is_empty(), "{t}");
        }
    }
}
