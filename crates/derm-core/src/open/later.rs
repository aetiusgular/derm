//! Row 5 of the open mode: files something runs later (CI workflows, git's
//! hooks and config, each harness's settings, hook, plugin and MCP files,
//! shell start files). Reading one runs; writing one asks. A shell command
//! that names one asks unless its program is on the reader list ([`READERS`]):
//! the list is closed, and what no command accounts for asks.

use super::shell::{Simple, Text};
use super::{readings, OpenCtx};
use crate::command::command_base;
use crate::policy::{
    names_control_path, names_entry, CONTROL_PATHS, DERM_CONTROL_PATHS, RUNS_LATER_PATHS,
};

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
    "add", "blame", "commit", "diff", "log", "ls-files", "show", "status",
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
/// A folder's name built from more `cd`s than this starts again at the next.
const MAX_AT: usize = 1024;
const RESERVED: &[&str] = &[
    "if", "then", "else", "elif", "do", "while", "until", "!", "{", "time",
];
/// Programs that copy or move a folder with what it holds.
const COPIERS: &[&str] = &["cp", "mv", "rsync", "ln", "ditto", "install"];
/// Folders that hold a row 5 folder, and one it holds.
const HOLDERS: &[(&str, &str)] = &[(".github", ".github/workflows/"), (".git", ".git/hooks/")];

/// Words in the names of a harness's own settings, hook, plugin and MCP
/// files.
const HARNESS_FILES: &[&str] = &[
    "setting",
    "config",
    "hook",
    "plugin",
    "extension",
    "mcp",
    "managed",
    "polic",
    "permission",
    "requirement",
    "models",
];
/// Folders in a harness's own that hold work, not settings.
const HARNESS_WORK: &[&str] = &[
    "plans",
    "worktrees",
    "projects",
    "memory",
    "todos",
    "sessions",
    "logs",
];

/// Entries of the two lists that are a harness's whole folder: only its
/// settings, hook, plugin and MCP files count here.
fn whole_harness_folder(entry: &str) -> bool {
    match entry {
        ".git/hooks/" | ".config/git/" | "cline-approvals/" => false,
        ".opencode/" | ".continue/" => true,
        e => e.ends_with('/') && CONTROL_PATHS.contains(&e),
    }
}

/// Whether `text` names one of the harness's own files in `folder`, or the
/// folder itself, which holds them.
fn harness_file(text: &str, folder: &str) -> bool {
    let base = folder.trim_end_matches('/');
    let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
    text.match_indices(base).any(|(i, _)| {
        if text[..i].chars().next_back().is_some_and(name) {
            return false;
        }
        let after = &text[i + base.len()..];
        if after.chars().next().is_some_and(name) {
            return false;
        }
        let rest = after.strip_prefix('/').unwrap_or("");
        let end = rest
            .find(|c: char| c.is_whitespace() || "\"'`;|&<>(),".contains(c))
            .unwrap_or(rest.len());
        let mut parts = rest[..end]
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".");
        let Some(first) = parts.next() else {
            return true;
        };
        if HARNESS_WORK.contains(&first) {
            return false;
        }
        std::iter::once(first).chain(parts).any(|p| {
            HARNESS_FILES.iter().any(|w| p.contains(w)) || p.contains(['*', '?', '[', '$', '{'])
        })
    })
}

/// The entries `texts` (a [`readings`]) name, as exactly as row 5 takes them.
fn named(texts: &[String]) -> Vec<&'static str> {
    let any = |f: &dyn Fn(&str) -> bool| texts.iter().any(|t| f(t));
    let control = CONTROL_PATHS
        .iter()
        .filter(|e| !DERM_CONTROL_PATHS.contains(e))
        .filter(|e| any(&|t| names_control_path(t, e)));
    let runs = RUNS_LATER_PATHS
        .iter()
        .filter(|e| any(&|t| names_entry(t, e)));
    control
        .chain(runs)
        .filter(|e| !whole_harness_folder(e) || any(&|t| harness_file(t, e)))
        .copied()
        .collect()
}

/// The entries one path names: for a file whose real place was looked up.
pub fn path_names(folded: &str) -> Option<&'static str> {
    named(&readings(folded)).first().copied()
}

/// What a file or MCP tool writes: each of `written`; unknown, everything the
/// input names.
pub(super) fn in_paths(texts: &[String], written: Option<&[String]>) -> Later {
    let mut kept = Vec::new();
    match written {
        None => kept = named(texts),
        Some(paths) => {
            for p in paths {
                for e in named(&readings(&crate::policy::fold_text(p))) {
                    if !kept.contains(&e) {
                        kept.push(e);
                    }
                }
            }
        }
    }
    Later { kept }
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

/// The words after the reserved ones a simple command may start with.
fn command_words(c: &Simple) -> &[String] {
    let n = c
        .words
        .iter()
        .take_while(|w| RESERVED.contains(&w.as_str()))
        .count();
    &c.words[n..]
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
            !matches!(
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
            ) && !w.iter().filter_map(|w| assignment(w)).any(moves)
        })
}

/// Whether the command only reads what its words name.
fn reads_only(c: &Simple, powershell: bool) -> bool {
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
    match bare {
        "rg" => !has(&["--pre", "--hostname-bin"]),
        "find" => !has(&["-delete", "-exec", "-ok", "-fprint", "-fls"]),
        "git" => {
            // `-C <folder>` and `--no-pager` before the subcommand; any other
            // global option (`-c`, folded alike, among them) is no plain read.
            let args: Vec<&String> = args.iter().filter(|a| *a != "--no-pager").collect();
            args.first()
                .is_some_and(|s| GIT_READERS.contains(&s.as_str()))
                // git takes any prefix of a long option that names one only.
                && !has(&["--ou", "--ext", "--textc"])
        }
        _ => !has(&["--output"]),
    }
}

/// By pipeline, the last command that runs or acts on what it is given: what
/// a command before it prints is fed to it.
fn sinks(cmds: &[Simple]) -> std::collections::HashMap<usize, usize> {
    let sink = |w: &String| {
        let b = command_base(w);
        SINKS.contains(&b) || b.starts_with("python") || b.starts_with("pypy")
    };
    cmds.iter()
        .enumerate()
        .filter(|(_, c)| {
            // Past a wrapper (`sudo sh`) the program is a later word.
            let reader = |w: &String| READERS.contains(&w.as_str());
            !c.comment
                && (c.words.first().is_some_and(sink)
                    || (!c.words.first().is_some_and(reader) && c.words.iter().any(sink)))
        })
        .map(|(i, c)| (c.pipeline, i))
        .collect()
}

/// What a shell call writes. `texts` are the whole input's readings. A path
/// named in a comment asks: the shell may see a command there.
pub(super) fn in_shell(
    folded: &str,
    texts: &[String],
    text: &Text,
    ctx: &OpenCtx,
    powershell: bool,
) -> Later {
    let cmds = &text.cmds[..];
    let mut kept: Vec<&'static str> = Vec::new();
    let mut keep = |e: &'static str| {
        if !kept.contains(&e) {
            kept.push(e);
        }
    };
    let whole = named(texts);
    let moves = cmds.iter().any(|c| {
        command_words(c)
            .first()
            .is_some_and(|w| matches!(w.as_str(), "cd" | "pushd" | "set-location" | "sl"))
    });
    let start = ctx
        .cwd
        .as_deref()
        .map(crate::policy::fold_text)
        .filter(|c| !named(&readings(&format!("{c}/x"))).is_empty());
    let copies = cmds
        .iter()
        .any(|c| c.words.iter().any(|w| COPIERS.contains(&command_base(w))));
    if whole.is_empty() && !moves && start.is_none() && !copies {
        return Later::default();
    }
    // Where this reading may split the text wrongly nothing is known to read.
    let stand = text.sure && names_stand(folded, cmds);
    let quiet = |c: &Simple| c.outs.iter().all(|o| o == "/dev/null");
    let sinks = sinks(cmds);
    let fed_on = |i: usize| sinks.get(&cmds[i].pipeline).is_some_and(|s| *s > i);
    let reads = |i: usize| stand && reads_only(&cmds[i], powershell) && !fed_on(i);
    // Every command of the line reads, or does nothing to a file.
    let line_reads = stand
        && cmds.iter().enumerate().all(|(i, c)| {
            let w = command_words(c);
            let idle = w.iter().all(|w| assignment(w).is_some())
                || w.first().is_some_and(|w| NEUTRAL.contains(&w.as_str()));
            quiet(c) && (idle || reads(i))
        });
    let mut accounted: Vec<&'static str> = Vec::new();
    let mut at = start;
    for (i, c) in cmds.iter().enumerate() {
        let w = command_words(c);
        let head = w.first().map(String::as_str).unwrap_or("");
        let hits = |word: &str| -> Vec<&'static str> {
            let mut out = if whole.is_empty() {
                Vec::new()
            } else {
                named(&readings(word))
            };
            let relative = !word.starts_with(['/', '~', '$', '-']) && !word.is_empty();
            if let Some(at) = at.as_deref().filter(|_| relative) {
                out.extend(named(&readings(&format!("{at}/{word}"))));
            }
            out
        };
        for e in c.outs.iter().flat_map(|o| hits(o)) {
            accounted.push(e);
            keep(e);
        }
        let set = w.first().is_some_and(|w| assignment(w).is_some()) || head == "for";
        for (k, word) in w.iter().enumerate().chain(c.ins.iter().map(|x| (1, x))) {
            // The program's own name is no path it was given, unless it is one.
            let found = if k == 0 && !word.contains('/') && !set {
                Vec::new()
            } else {
                hits(word)
            };
            for e in found {
                accounted.push(e);
                let fine = if c.comment {
                    false
                } else if set || c.substituted {
                    // What it is used for is the rest of the line's to say.
                    line_reads
                } else {
                    reads(i)
                };
                if !fine {
                    keep(e);
                }
            }
        }
        if w.iter().any(|w| COPIERS.contains(&command_base(w))) {
            for word in w {
                let last = word.trim_end_matches("/.").trim_end_matches('/');
                let last = last.rsplit('/').next().unwrap_or(last);
                if let Some((_, e)) = HOLDERS.iter().find(|(h, _)| *h == last) {
                    keep(e);
                }
            }
        }
        if matches!(head, "cd" | "pushd" | "set-location" | "sl") {
            if let Some(to) = w[1..].iter().find(|w| !w.starts_with('-')) {
                at = Some(match &at {
                    Some(at) if at.len() < MAX_AT && !to.starts_with(['/', '~', '$']) => {
                        format!("{at}/{to}")
                    }
                    _ => to.clone(),
                });
            }
        }
    }
    for e in whole {
        if !accounted.contains(&e) {
            keep(e);
        }
    }
    Later { kept }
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
        ] {
            assert!(path_names(t).is_some(), "{t}");
        }
        for t in [
            ".claude/plans/a.md",
            ".claude/worktrees/w/src/config.rs",
            ".claude/projects/p/memory/config.md",
            ".codex/x",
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
            ". .bashrc",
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
