//! Step 7d, continued (G6 part 1, `plans/gate_shell_matcher_plan.md`
//! sections 3 and 5): a program that runs a command it is given as text,
//! which the matcher would otherwise read as data. Ask, reason
//! `program text runs a command: <program>`.
//!
//! All four of these were allowed under the shipped preset on 16 Dec 2026
//! (fixture cases 9513, 9523 to 9525): `sed '1e id'`, `sed 's/x/id/e'`,
//! `awk 'system("id")'`, `find /tmp -name x -exec id ';'`.
//!
//! Options are read from the escape-decoded text before the fold, with
//! their case: GNU tools read `-P` and `-p`, `-C` and `-c`, `-F` and `-f` as
//! different options, and reading them folded let each pair pass as the
//! harmless one (G6 fourth review, plan section 8f; research note CO).
//! Program names match in any case; variables are read from the folded
//! text, which only asks more.
//!
//! sed, awk, find and tar are read against allowlists (G6 third review,
//! plan section 8e): an option or primary outside the list asks, so an
//! option this file does not know cannot run a command unseen.
//!
//! - sed: `-n -e -i[suffix] -E -r -s -u -z -l N` and the exact long names
//!   of those, `--posix`, `--debug`, `--follow-symlinks`; the script is
//!   parsed and `e`, `w`, `W` or anything the parser does not know asks
//!   (GNU sed manual 3.3, 3.7). `--sandbox` (exact) clears it. Folding reads
//!   `-E` as `-e`: a bundle that starts with `-e` (`-En`) is read both ways,
//!   and so is `-e` before an option.
//! - awk: `-v name=value`, `-F sep` whose value holds no letter or digit
//!   (`-F,`, `-F '\t'`; folded `-f progfile` is otherwise the same word),
//!   the exact `--assign` and `--field-separator`, `--`, and one program;
//!   `--sandbox` (exact) clears it. The program asks on `system`, `@`, any
//!   `#`, `|` but `||`, or `print`/`printf` with `>`, after its strings and
//!   regular expressions are dropped.
//! - find: leading `-H -L -P`, `--`, start paths, then primaries from a
//!   closed list; `-delete` only when every start path is relative with no
//!   `..` component.
//! - tar: short letters `c x t r u a v z j f p k h o s` (an old-style first
//!   word too) and long options from a closed list of exact names.
//! - fd: `-x`, `-X` (alone or in a bundle), `--exec`, `--exec-batch`.
//! - rsync: `-e` alone or ending a bundle, `--rsh`. ssh, scp, sftp: `-o`
//!   (alone or in a bundle) with ProxyCommand, LocalCommand or
//!   KnownHostsCommand; `-F`; scp and sftp `-S`, sftp `-D`.
//! - git: `bisect run`, `submodule [options] foreach`, `rebase -x`/`--exec`,
//!   `difftool -x`/`--extcmd`, `grep -O<pager>`/`--open-files-in-pager=`,
//!   `--upload-pack`, `--receive-pack` or `--exec` on `fetch`, `clone`,
//!   `ls-remote`, `pull`, `push`, `archive`, and `-u` on `clone` and
//!   `ls-remote`.
//! - An assignment (`=` or `+=`) of a variable that makes a program run or
//!   load code (`RUN_VARS`, and any `LD_` or `DYLD_` name), or such a
//!   variable named by a builtin that sets it (`printf -v`, `read`, `for`,
//!   `export`; G6RR-3). A pager or editor set to
//!   `cat`, `less`, `more` or `true` passes.
//!
//! GNU long options may be abbreviated to any unique prefix; every check
//! matches a prefix of at least its `min` length (`long`). The text is the
//! gate's folded text, so lowercase. Commands are reached through wrappers,
//! `sh -c`, `eval` and `env -S` as section 7 reads them
//! (`command::head_commands`).

use crate::command::{head_commands_fed, Added};

const HEADS: &[&str] = &[
    "sed", "gsed", "awk", "gawk", "mawk", "nawk", "find", "tar", "gtar", "bsdtar", "fd", "fdfind",
    "rsync", "ssh", "scp", "sftp", "git",
];

const RUN_VARS: &[&str] = &[
    // GNU tar's default archive; `h:a.tar` reaches a remote shell (G6R6-5).
    "tape",
    "bash_env",
    "env",
    "ld_preload",
    "ld_audit",
    "ld_library_path",
    "node_options",
    "node_path",
    "perl5opt",
    "perl5lib",
    "perllib",
    "rubyopt",
    "rubylib",
    "pythonpath",
    "pythonstartup",
    "java_tool_options",
    "_java_options",
    "git_ssh",
    "git_ssh_command",
    "git_proxy_command",
    "git_external_diff",
    "git_askpass",
    "ssh_askpass",
    "rsync_rsh",
    "lessopen",
    "lessclose",
    "prompt_command",
    "zdotdir",
    "pager",
    "git_pager",
    "manpager",
    "editor",
    "visual",
    "git_editor",
    "git_sequence_editor",
    // G6RR-4: options, config, hooks or a program by another way.
    "tar_options",
    "git_config_global",
    "git_config_system",
    "git_config",
    "git_dir",
    "git_template_dir",
    "git_exec_path",
    "perl5db",
    "pythonhome",
    "browser",
    // G6R3-9.
    "rustc_wrapper",
    "rustc",
    "rustdoc",
    "cargo_build_rustc_wrapper",
    "cargo_build_rustc",
    "gconv_path",
    "rsync_connect_prog",
];

/// Variables whose value is a program the shell runs, where a plain viewer
/// is common and harmless (`PAGER=cat git log`).
const VIEWER_VARS: &[&str] = &[
    "pager",
    "git_pager",
    "manpager",
    "editor",
    "visual",
    "git_editor",
    "git_sequence_editor",
];
const PLAIN_VIEWERS: &[&str] = &["", "cat", "less", "more", "true", ":"];

/// The program whose text runs a command, if any.
pub fn program_text(folded: &str, raw: &str) -> Option<String> {
    if let Some(v) = run_var(folded) {
        return Some(format!("{v}="));
    }
    // G6R9-1 to G6R14: a `cd`, `pushd` or `popd` before a write moves where
    // it writes (a tar extract, a tar writing a relative archive, find
    // -delete, rm, rmdir, unlink). The folder is tracked only on a line that
    // is one plain `&&` chain (no `;`, `|`, `&`, newline, parenthesis or
    // backquote once `&&` is removed) holding none of the words that run
    // text again or elsewhere (`for`, `while`, `until`, `select`, `trap`,
    // `coproc`, `eval`, `time`, `pushd`, `popd`, `function`): there each
    // `cd` ran, in the same shell, before the next (`cd a && cd .. && rm x`
    // stays in the folder). On any other line a write together with a
    // folder change asks, the change read inside quoted strings too (a
    // `trap` or `eval` string). Option B of the fourteenth review (Tony, 17
    // Dec 12:41): reading every shell form that moves the folder did not
    // converge over six review rounds. `CDPATH` and `cdable_vars`, with
    // quotes removed, make any folder change before a write ask.
    {
        let heads = [
            "find", "tar", "gtar", "bsdtar", "rm", "rmdir", "unlink", "cd", "pushd", "popd",
        ];
        let is_move = |w: &Vec<String>| matches!(w[0].as_str(), "cd" | "pushd" | "popd");
        let writes_at = |w: &Vec<String>| {
            writes_here(w)
                || (matches!(w[0].as_str(), "tar" | "gtar" | "bsdtar")
                    && tar_archive_written(&w[1..]).is_some_and(|a| !a.starts_with('/')))
        };
        let unquoted: String = folded
            .chars()
            .filter(|c| !matches!(c, '\'' | '"' | '\\'))
            .collect();
        let changed = unquoted.contains("cdpath") || unquoted.contains("cdable_vars");
        // Every word of every command, a quoted string as one word: a loop
        // word inside quotes does not count, one after `then`, `time --` or
        // `coproc` does (G6R14).
        let words: Vec<String> = crate::installs::parse::commands(folded)
            .into_iter()
            .flatten()
            .collect();
        let risky = words.iter().any(|w| {
            matches!(
                w.as_str(),
                "for"
                    | "while"
                    | "until"
                    | "select"
                    | "trap"
                    | "coproc"
                    | "eval"
                    | "time"
                    | "pushd"
                    | "popd"
                    | "function"
                    | "setopt"
            )
        });
        let physical = folded.contains("set -p")
            || folded.contains("physical")
            || crate::command::head_commands(folded, &["set"])
                .iter()
                .any(|w| {
                    w[1..]
                        .iter()
                        .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('p'))
                })
            || crate::command::head_commands(folded, &["cd", "pushd"])
                .iter()
                .any(|w| {
                    w[1..]
                        .iter()
                        .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('p'))
                });
        // A trailing read-only pipe (`| tail -5`, `2>&1 | head`) stays on the
        // chain: it reads the output and runs after every write (G6R15-3).
        let trimmed: String = {
            let t = folded.replace("2>&1", " ");
            let keep = t.rsplit_once('|').filter(|(before, after)| {
                let w: Vec<&str> = after.split_whitespace().collect();
                !before.ends_with('|')
                    && !after.starts_with('|')
                    && matches!(w.first(), Some(&"tail") | Some(&"head"))
                    && w[1..]
                        .iter()
                        .all(|a| a.starts_with('-') || a.chars().all(|c| c.is_ascii_digit()))
            });
            match keep {
                Some((before, _)) => before.to_string(),
                None => t,
            }
        };
        let chain = !trimmed
            .replace("&&", " ")
            .contains([';', '|', '&', '(', ')', '\n', '`']);
        // zsh: `set -T` is CDABLE_VARS (the fold reads it as `-t`), and
        // `cd old new` swaps a part of the folder's path (G6R15-2).
        let zsh = crate::command::head_commands(folded, &["set"])
            .iter()
            .any(|w| {
                w[1..]
                    .iter()
                    .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('t'))
            })
            || crate::command::head_commands(folded, &["cd"])
                .iter()
                .any(|w| w[1..].iter().filter(|a| !a.starts_with('-')).count() >= 2);
        // Commands inside a quoted string (a `trap` or `eval` string).
        let inner: Vec<Vec<String>> = words
            .iter()
            .filter(|w| w.contains(' '))
            .flat_map(|w| crate::command::head_commands_in_order(w, &heads))
            .collect();
        let plain = folded.replace('\\', "");
        for text in [folded, plain.as_str()] {
            let commands = crate::command::head_commands_in_order(text, &heads);
            let Some(first) = commands.iter().chain(inner.iter()).find(|w| writes_at(w)) else {
                continue;
            };
            let moves = commands.iter().chain(inner.iter()).any(&is_move);
            if !moves {
                continue;
            }
            // A folder change found below the top level (in a `sh -c`
            // string, behind a wrapper, in a quoted string) runs in another
            // shell or process: the line is not one the folder is tracked on
            // (G6R15-1).
            let top = crate::installs::parse::commands(text)
                .into_iter()
                .filter(|w| {
                    w.iter()
                        .find(|x| !x.contains('='))
                        .is_some_and(|f| matches!(f.as_str(), "cd" | "pushd" | "popd"))
                })
                .count();
            let deep =
                commands.iter().filter(|w| is_move(w)).count() != top || inner.iter().any(&is_move);
            if changed || risky || !chain || zsh || deep {
                return Some(format!("cd` before `{}", first[0]));
            }
            let mut cur: Option<Where> = None;
            for w in &commands {
                if is_move(w) {
                    cur = Some(moved(cur.as_ref(), w, physical));
                    continue;
                }
                if !writes_at(w) {
                    continue;
                }
                if let Some(wh) = &cur {
                    if !where_ok(wh, w) {
                        return Some(format!("cd` before `{}", w[0]));
                    }
                }
            }
        }
        // `env -C dir` and its spellings ask when the folder leaves,
        // whatever command follows (G6R10-b2, G6R11, G6R12-b1). The fold
        // reads `-C` as `-c`.
        for (w, _) in head_commands_fed(folded, &["env"]) {
            if let Some(d) = env_chdir(&w[1..], 'c') {
                if d == "-" || outside(&d) {
                    return Some("env` with `-C".to_string());
                }
            }
        }
    }
    // The structure (which words are a command) comes from the folded text,
    // as every other step reads it; the case of each word from the same
    // command read in the text before the fold. A command the two readings
    // do not agree on, or any non-ASCII text, asks: the fold changes
    // lengths there, and the words cannot be paired.
    let folded_commands = head_commands_fed(folded, HEADS);
    if folded_commands.is_empty() {
        return None;
    }
    let raw_commands = if raw.is_ascii() {
        head_commands_fed(raw, HEADS)
    } else {
        Vec::new()
    };
    // Paired by position: both readings walk the same text in the same
    // order. A first-match pairing read `tar -xpf a.tar; tar -xPf a.tar` as
    // the first command twice (G6R5-1).
    if raw_commands.len() != folded_commands.len() {
        return Some(folded_commands[0].0[0].clone());
    }
    for ((folded_words, appended), (words, _)) in folded_commands.iter().zip(&raw_commands) {
        let same = words.len() == folded_words.len()
            && words
                .iter()
                .zip(folded_words)
                .all(|(a, b)| a.to_ascii_lowercase() == *b);
        // xargs or parallel adds words the line does not show, and any of
        // them can be an option or a script (`echo 1eid f | xargs sed -n`;
        // G6R6-4).
        if !same {
            return Some(folded_words[0].clone());
        }
        let head = folded_words[0].as_str();
        let args = &words[1..];
        if *appended != Added::No && !(*appended == Added::AtEnd && operands_only(head, args)) {
            // Fixed text in backticks: the reason never holds the input.
            return Some(format!(
                "{head}` with words from xargs or parallel; end the command with `--"
            ));
        }
        let runs = match head {
            "sed" | "gsed" => sed(args),
            "awk" | "gawk" | "mawk" | "nawk" => awk(args),
            "find" => find(args),
            "tar" | "gtar" | "bsdtar" => tar(args),
            "fd" | "fdfind" => args.iter().any(|a| {
                long(a, "--exec", 3)
                    || long(a, "--exec-batch", 3)
                    || short_has(a, 'x')
                    || short_has(a, 'X')
            }),
            "rsync" => args
                .iter()
                .any(|a| long(a, "--rsh", 3) || long(a, "--rsync-path", 4) || rsync_e(a)),
            "ssh" | "scp" | "sftp" => ssh(head, args),
            "git" => git(args),
            _ => false,
        };
        if runs {
            return Some(head.to_string());
        }
    }
    None
}

/// Whether every word xargs or parallel adds after `args` can only be an
/// operand: the last word is `--`, the word before it waits for no value
/// (it is not an option, or holds its value after `=`), and the program
/// reads operands as data: sed with its script on the line, git with its
/// subcommand first, tar creating or listing. The standard guard against
/// argument injection (CWE-88; research note CP item 1). find, awk, rsync,
/// ssh and fd keep asking: their operands are start paths, programs or
/// hosts.
fn operands_only(head: &str, args: &[String]) -> bool {
    let Some((last, fixed)) = args.split_last() else {
        return false;
    };
    if last != "--" {
        return false;
    }
    if fixed
        .last()
        .is_some_and(|w| w.starts_with('-') && !w.contains('='))
    {
        return false;
    }
    if fixed.iter().any(|w| w == "--") {
        return false;
    }
    let short = |w: &str, c: char| w.starts_with('-') && !w.starts_with("--") && w[1..].contains(c);
    match head {
        "sed" | "gsed" => {
            // The script on the line: `-e`, `-f`, `--expression`, `--file`,
            // or a word that is no option's value. `-l N` and
            // `--line-length N` take a number, not a script (G6R8-1).
            let mut script = false;
            let mut i = 0;
            while i < fixed.len() {
                let w = fixed[i].as_str();
                let separate = !w.contains('=');
                if (w.starts_with('-') && !w.starts_with("--") && w.ends_with('l'))
                    || (long(w, "--line-length", 3) && separate)
                {
                    i += 2;
                    continue;
                }
                if short(w, 'e')
                    || short(w, 'f')
                    || long(w, "--expression", 3)
                    || long(w, "--file", 3)
                {
                    script = true;
                    let takes_next = if w.starts_with("--") {
                        separate
                    } else {
                        w.ends_with('e') || w.ends_with('f')
                    };
                    if takes_next {
                        i += 1;
                    }
                } else if !w.starts_with('-') {
                    script = true;
                }
                i += 1;
            }
            script
        }
        "git" => fixed.first().is_some_and(|w| !w.starts_with('-')),
        "tar" | "gtar" | "bsdtar" => {
            // An old-style first word (`cf`, `tf`) takes its values from the
            // next words, `--` among them (G6R8-2).
            if fixed.first().is_some_and(|w| !w.starts_with('-')) {
                return false;
            }
            let extracts = fixed.iter().any(|w| {
                short(w, 'x')
                    || long(w, "--extract", 4)
                    || long(w, "--get", 4)
                    || (!w.starts_with('-') && std::ptr::eq(w, &fixed[0]) && w.contains('x'))
            });
            let creates = fixed.iter().any(|w| {
                short(w, 'c') || short(w, 't') || long(w, "--create", 4) || long(w, "--list", 4)
            }) || fixed
                .first()
                .is_some_and(|w| !w.starts_with('-') && (w.contains('c') || w.contains('t')));
            creates && !extracts
        }
        _ => false,
    }
}

/// A short-option bundle holding `c` (`-ave`), not a long option.
fn short_has(a: &str, c: char) -> bool {
    a.starts_with('-') && !a.starts_with("--") && a.len() > 1 && a[1..].contains(c)
}

/// rsync `-e` anywhere in a word of short options (`-ve'sh -c id'`,
/// `-te ...`), its value attached or next (G6RR-8, G6R3-6). `-E` is
/// --executability and passes.
fn rsync_e(a: &str) -> bool {
    a.starts_with('-') && !a.starts_with("--") && a[1..].contains('e')
}

/// `a` is the long option `full` or a prefix of it at least `min`
/// characters long (`--ex` for `--expression`), with or without `=value`
/// (GNU getopt_long accepts any unique prefix).
fn long(a: &str, full: &str, min: usize) -> bool {
    let name = a.split_once('=').map_or(a, |(n, _)| n);
    name.starts_with("--") && name.len() >= min && full.starts_with(name)
}

/// A code-running variable: `RUN_VARS`, or any `ld_` or `dyld_` name.
fn is_run_var(name: &str) -> bool {
    RUN_VARS.contains(&name)
        || name.starts_with("dyld_")
        || name.starts_with("ld_")
        || is_viewer_var(name)
        || name.ends_with("_askpass")
        || (name.starts_with("cargo_target_") && name.ends_with("_runner"))
}

/// A pager or editor: any `*_pager` or `*_editor` name too (`GH_PAGER`).
fn is_viewer_var(name: &str) -> bool {
    VIEWER_VARS.contains(&name) || name.ends_with("_pager") || name.ends_with("_editor")
}

/// Builtins that set a variable they name without `name=` (G6RR-3).
const SETTERS: &[&str] = &[
    "printf",
    "read",
    "mapfile",
    "readarray",
    "getopts",
    "for",
    "select",
    "export",
    "declare",
    "typeset",
    "local",
    "readonly",
];
/// Words that may come before a command in a compound command.
const LEADERS: &[&str] = &[
    "do", "then", "else", "elif", "if", "while", "until", "!", "{", "time",
];

/// An assignment of a code-running variable as a word of its own, at a
/// command's start or anywhere (`env BASH_ENV=x bash`): read on every word,
/// which can only ask more. Also a code-running variable a builtin sets
/// without `name=` (`printf -v PAGER id`, `read PAGER`, `for PAGER in`,
/// `export PAGER`): its value is not on the line, so a viewer asks too.
fn run_var(folded: &str) -> Option<String> {
    for words in crate::installs::parse::commands(folded) {
        let head = words
            .iter()
            .map(String::as_str)
            .find(|w| !w.contains('=') && !LEADERS.contains(w));
        if head.is_some_and(|h| SETTERS.contains(&h)) {
            for w in &words {
                let name = w.split(['[', '=', '+']).next().unwrap_or("");
                // `declare -n r=PAGER`: a nameref's target (G6R3-8).
                let target = w.split_once('=').map_or("", |(_, v)| v);
                for n in [name, target] {
                    if is_run_var(n) {
                        return Some(n.to_string());
                    }
                }
            }
        }
        for w in &words {
            let Some((name, value)) = w.split_once('=') else {
                continue;
            };
            let name = name.strip_suffix('+').unwrap_or(name);
            if is_viewer_var(name) && PLAIN_VIEWERS.contains(&value.trim()) {
                continue;
            }
            if is_run_var(name) {
                return Some(name.to_string());
            }
        }
    }
    None
}

const SED_LONG: &[&str] = &[
    "--quiet",
    "--silent",
    "--in-place",
    "--regexp-extended",
    "--separate",
    "--unbuffered",
    "--null-data",
    "--zero-terminated",
    "--posix",
    "--debug",
];

fn sed(args: &[String]) -> bool {
    let mut scripts: Vec<&str> = Vec::new();
    let mut operands: Vec<&str> = Vec::new();
    let mut i = 0;
    let mut opts_done = false;
    while i < args.len() {
        let a = args[i].as_str();
        if opts_done || !a.starts_with('-') || a == "-" {
            operands.push(a);
        } else if a == "--" {
            opts_done = true;
        } else if a.starts_with("--") {
            let (name, value) = match a.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (a, None),
            };
            match name {
                "--sandbox" if value.is_none() => return false,
                "--expression" => match value {
                    Some(v) => scripts.push(v),
                    None => {
                        scripts.extend(args.get(i + 1).map(String::as_str));
                        i += 1;
                    }
                },
                "--line-length" => {
                    if value.is_none() {
                        i += 1;
                    }
                }
                n if SED_LONG.contains(&n) => {}
                // Abbreviated or unknown: ask.
                _ => return true,
            }
        } else if a == "-e" {
            if let Some(v) = args.get(i + 1) {
                scripts.push(v);
                i += 1;
            }
        } else {
            // A bundle of short options: `-n`, `-ne 'script'`, `-i.bak`.
            let rest: Vec<char> = a[1..].chars().collect();
            let mut k = 0;
            while k < rest.len() {
                match rest[k] {
                    'e' => {
                        let tail = &a[1 + k + 1..];
                        if tail.is_empty() {
                            if let Some(v) = args.get(i + 1) {
                                scripts.push(v);
                            }
                            i += 1;
                        } else {
                            scripts.push(tail);
                        }
                        break;
                    }
                    'l' => {
                        if k + 1 == rest.len() {
                            i += 1;
                        }
                        break;
                    }
                    // The rest of the word is the suffix.
                    'i' => break,
                    'n' | 'E' | 'r' | 's' | 'u' | 'z' => {}
                    // `-f` and every letter not listed.
                    _ => return true,
                }
                k += 1;
            }
        }
        i += 1;
    }
    if scripts.is_empty() {
        if let Some(s) = operands.first() {
            scripts.push(s);
        }
    }
    scripts.iter().any(|s| sed_runs(s))
}

/// Whether a sed script holds `e` (command or `s` flag), `w` or `W`. Any
/// construct the parser does not know counts as yes.
fn sed_runs(script: &str) -> bool {
    let c: Vec<char> = script.chars().collect();
    let n = c.len();
    let mut i = 0;
    let ws = |c: char| c == ' ' || c == '\t';
    loop {
        while i < n && (ws(c[i]) || c[i] == ';' || c[i] == '\n') {
            i += 1;
        }
        if i >= n {
            return false;
        }
        let Some(j) = address(&c, i) else {
            return true;
        };
        i = j;
        while i < n && ws(c[i]) {
            i += 1;
        }
        if i < n && c[i] == ',' {
            i += 1;
            while i < n && ws(c[i]) {
                i += 1;
            }
            if i < n && (c[i] == '+' || c[i] == '~') {
                i += 1;
                while i < n && c[i].is_ascii_digit() {
                    i += 1;
                }
            } else {
                let Some(j) = address(&c, i) else {
                    return true;
                };
                i = j;
            }
        }
        while i < n && (ws(c[i]) || c[i] == '!') {
            i += 1;
        }
        if i >= n {
            return true;
        }
        let cmd = c[i];
        i += 1;
        match cmd {
            '{' | '}' | '=' | 'd' | 'g' | 'h' | 'n' | 'p' | 'x' | 'z' | 'f' | 'D' | 'G' | 'H'
            | 'N' | 'P' | 'F' => {}
            'q' | 'l' | 'Q' | 'L' => {
                while i < n && (ws(c[i]) || c[i].is_ascii_digit()) {
                    i += 1;
                }
            }
            '#' | 'a' | 'i' | 'c' | 'r' | 'R' => {
                // To the end of the line; `a\` text continues over escaped
                // newlines. `r` reads a file: step 7d reads its name.
                while i < n && c[i] != '\n' {
                    if c[i] == '\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            ':' | 'b' | 't' | 'T' | 'v' => {
                while i < n && c[i] != ';' && c[i] != '\n' && c[i] != '}' {
                    i += 1;
                }
            }
            's' | 'y' => {
                let Some(&d) = c.get(i) else {
                    return true;
                };
                if d == '\\' || d == '\n' {
                    return true;
                }
                i += 1;
                for _ in 0..2 {
                    while i < n && c[i] != d {
                        if c[i] == '\\' {
                            i += 1;
                        }
                        i += 1;
                    }
                    if i >= n {
                        return true;
                    }
                    i += 1;
                }
                if cmd == 's' {
                    while i < n && !(ws(c[i]) || c[i] == ';' || c[i] == '\n' || c[i] == '}') {
                        if !(matches!(c[i], 'g' | 'p' | 'i' | 'm' | 'I' | 'M')
                            || c[i].is_ascii_digit())
                        {
                            // `e`, `w` and anything unknown.
                            return true;
                        }
                        i += 1;
                    }
                }
            }
            // `e`, `w`, `W` (folded to `w`), and every command not listed.
            _ => return true,
        }
    }
}

/// Past one sed address at `i` (none is fine). `None` when it does not end.
fn address(c: &[char], mut i: usize) -> Option<usize> {
    let n = c.len();
    if i >= n {
        return Some(i);
    }
    if c[i].is_ascii_digit() {
        while i < n && (c[i].is_ascii_digit() || c[i] == '~') {
            i += 1;
        }
        return Some(i);
    }
    if c[i] == '$' {
        return Some(i + 1);
    }
    let d = match c[i] {
        '/' => '/',
        '\\' => *c.get(i + 1)?,
        _ => return Some(i),
    };
    i += if c[i] == '\\' { 2 } else { 1 };
    while i < n && c[i] != d {
        if c[i] == '\\' {
            i += 1;
        }
        i += 1;
    }
    if i >= n {
        return None;
    }
    i += 1;
    while i < n && matches!(c[i], 'i' | 'm' | 'I' | 'M') {
        i += 1;
    }
    Some(i)
}

fn awk(args: &[String]) -> bool {
    let mut program: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            program = args.get(i + 1).map(String::as_str);
            break;
        }
        if !a.starts_with('-') || a == "-" {
            program = Some(a);
            break;
        }
        let (name, value) = match a.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v)),
            _ => (a, None),
        };
        match name {
            "--sandbox" if value.is_none() => return false,
            "--assign" | "--field-separator" => {
                if value.is_none() {
                    i += 1;
                }
            }
            // `-v name=value`, `-vname=value`.
            "-v" => i += 1,
            v if v.starts_with("-v") && v.contains('=') => {}
            // `-F sep`, `-Fsep`. `-f progfile` asks: the program is not on
            // the line (G6R4-6).
            "-F" => i += 1,
            f if f.starts_with("-F") => {}
            // `-f`, `-s`, `-S`, `-e`, `-i`, `-l`, bundles (`-Pv`) and every
            // other option.
            _ => return true,
        }
        i += 1;
    }
    program.is_some_and(awk_runs)
}

/// `system`, `@`, `#`, `|` but not `||`, `print`/`printf` with `>`, after
/// the program's strings and regular expressions are dropped. A `/` is
/// division after a letter, digit, `_`, `)`, `]` or `.`, else it opens a
/// regular expression; a misread can only leave more text to check.
fn awk_runs(program: &str) -> bool {
    if program.contains("system") || program.contains("@load") {
        return true;
    }
    let chars: Vec<char> = program.chars().collect();
    let mut code = String::new();
    let mut i = 0;
    let mut last = '\0'; // the last non-blank character kept in `code`
    let mut last2 = '\0'; // the one before it
    while i < chars.len() {
        let ch = chars[i];
        if ch == '"' {
            i += 1;
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' {
                    i += 1;
                }
                i += 1;
            }
            if i >= chars.len() {
                return true;
            }
            code.push_str("\"\"");
            last2 = last;
            last = '"';
            i += 1;
            continue;
        }
        // A `/` opens a regular expression only after an operator or an
        // opening: after an operand (a name, a number, a string, `)`, `]`,
        // `x++`) it divides (G6R4-1: `"4" / 2 && ("id" | getline)`). When
        // unsure, division: the text stays in `code` and is checked.
        let regex = matches!(
            last,
            '\0' | '('
                | ','
                | '!'
                | '~'
                | '{'
                | ';'
                | '&'
                | '|'
                | '\n'
                | '='
                | '<'
                | '>'
                | '?'
                | ':'
                | '*'
                | '%'
                | '^'
        ) || (matches!(last, '+' | '-') && last2 != last);
        if ch == '/' && regex {
            i += 1;
            let mut bracket = false;
            while i < chars.len() && (bracket || chars[i] != '/') {
                match chars[i] {
                    '\\' => i += 1,
                    '[' => bracket = true,
                    ']' => bracket = false,
                    _ => {}
                }
                i += 1;
            }
            if i >= chars.len() {
                return true;
            }
            code.push_str("//");
            last2 = last;
            last = '/';
            i += 1;
            continue;
        }
        code.push(ch);
        if !ch.is_whitespace() || ch == '\n' {
            last2 = last;
            last = ch;
        }
        i += 1;
    }
    // `@` (a directive or an indirect call, `@f()`) and `#` (a comment that
    // could pair a quote the reader did not, G6R3-4) ask.
    if code.contains('@') || code.contains('#') {
        return true;
    }
    let b = code.as_bytes();
    for (k, ch) in b.iter().enumerate() {
        if *ch == b'|' {
            let double = b.get(k + 1) == Some(&b'|') || (k > 0 && b[k - 1] == b'|');
            if !double {
                return true;
            }
        }
    }
    let mut rest = code.as_str();
    while let Some(p) = rest.find("print") {
        let after = &rest[p + 5..];
        let stmt_end = after.find([';', '{', '}', '\n']).unwrap_or(after.len());
        if after[..stmt_end].contains('>') {
            return true;
        }
        rest = after;
    }
    false
}

/// find primaries that take a value (GNU findutils manual, 3 and 4).
const FIND_VALUED: &[&str] = &[
    "-name",
    "-iname",
    "-path",
    "-ipath",
    "-wholename",
    "-iwholename",
    "-lname",
    "-ilname",
    "-regex",
    "-iregex",
    "-regextype",
    "-type",
    "-xtype",
    "-size",
    "-mtime",
    "-mmin",
    "-atime",
    "-amin",
    "-ctime",
    "-cmin",
    "-newer",
    "-anewer",
    "-cnewer",
    "-perm",
    "-user",
    "-group",
    "-uid",
    "-gid",
    "-links",
    "-inum",
    "-samefile",
    "-maxdepth",
    "-mindepth",
    "-used",
    "-fstype",
    "-printf",
    "-context",
];
/// find primaries and operators that take none; `-delete` is checked apart.
const FIND_PLAIN: &[&str] = &[
    "-empty",
    "-readable",
    "-writable",
    "-executable",
    "-true",
    "-false",
    "-prune",
    "-print",
    "-print0",
    "-ls",
    "-quit",
    "-depth",
    "-follow",
    "-mount",
    "-xdev",
    "-nouser",
    "-nogroup",
    "-daystart",
    "-noleaf",
    "-ignore_readdir_race",
    "-noignore_readdir_race",
    "-and",
    "-a",
    "-or",
    "-o",
    "-not",
    "!",
    "(",
    ")",
    ",",
    "\\(",
    "\\)",
    "\\!",
    "-delete",
];

fn find(args: &[String]) -> bool {
    let mut s = 0;
    // Leading -H, -L, -P; -D and -O ask by the list below. `-L` follows
    // links out of the folder (G6R4-4), `-H` a linked start path (G6R5-2).
    let mut follows = false;
    while s < args.len() && matches!(args[s].as_str(), "-H" | "-L" | "-P") {
        follows |= args[s] != "-P";
        s += 1;
    }
    if args.get(s).map(String::as_str) == Some("--") {
        s += 1;
    }
    let mut starts: Vec<&str> = Vec::new();
    while s < args.len() {
        let a = args[s].as_str();
        if a.starts_with('-') || matches!(a, "(" | "!" | ")" | "\\(" | "\\!") {
            break;
        }
        starts.push(a);
        s += 1;
    }
    let mut deletes = false;
    while s < args.len() {
        let a = args[s].as_str();
        if FIND_VALUED.contains(&a) || (a.starts_with("-newer") && a.len() == 8) {
            s += 2;
            continue;
        }
        if !FIND_PLAIN.contains(&a) {
            return true;
        }
        deletes |= a == "-delete";
        follows |= a == "-follow";
        s += 1;
    }
    // `-delete` under a start path that is absolute, under home or holds a
    // `..` component (G6R3-1, G6R3-2). No start path is the current folder.
    // A start path ending in `/` or `/.` resolves a link to its folder
    // (`find link/ -delete`, G6R5-2). A link named plainly is followed
    // only with -H or -L; whether a path is a link is not on the line.
    deletes
        && (follows
            || starts.iter().any(|p| {
                outside(p) || (p.ends_with('/') || p.ends_with("/.")) && !matches!(*p, "./" | "/")
            }))
}

/// A path that leaves the folder: absolute, under home, or holding `..`.
/// A folder under `/tmp/` stays in (temporary folders are work, as step 7e
/// reads them). A link inside the folder is not seen (contract section 4).
fn outside(p: &str) -> bool {
    if p.split('/').any(|c| c == "..") || p.starts_with('~') {
        return true;
    }
    // One name under `/tmp/` only: `/tmp` is shared, and a link another
    // user plants there (`/tmp/h -> /root/x`) is followed through
    // `/tmp/h/sub` (G6R6-7).
    p.starts_with('/')
        && !p.strip_prefix("/tmp/").is_some_and(|r| {
            let r = r.trim_end_matches('/');
            !r.is_empty() && !r.contains('/')
        })
}

/// A tar archive name GNU tar reads as `host:file`, reached through a
/// remote shell (`--rsh-command`, default `rsh`), unless `--force-local`.
fn remote_archive(args: &[String]) -> bool {
    if args.iter().any(|a| a == "--force-local") {
        return false;
    }
    args.iter().any(|a| {
        let a = a.strip_prefix("--file=").unwrap_or(a);
        !a.starts_with('-') && a.find(':').is_some_and(|c| !a[..c].contains('/'))
    })
}

/// tar long options that pass, by exact name; `true` takes a value.
const TAR_LONG: &[(&str, bool)] = &[
    ("--extract", false),
    ("--get", false),
    ("--create", false),
    ("--list", false),
    ("--append", false),
    ("--update", false),
    ("--verbose", false),
    ("--gzip", false),
    ("--gunzip", false),
    ("--ungzip", false),
    ("--bzip2", false),
    ("--xz", false),
    ("--zstd", false),
    ("--lzma", false),
    ("--auto-compress", false),
    ("--keep-old-files", false),
    ("--skip-old-files", false),
    ("--overwrite", false),
    ("--no-same-owner", false),
    ("--no-same-permissions", false),
    ("--same-permissions", false),
    ("--preserve-permissions", false),
    ("--numeric-owner", false),
    ("--wildcards", false),
    ("--no-wildcards", false),
    ("--anchored", false),
    ("--totals", false),
    ("--to-stdout", false),
    ("--exclude-vcs", false),
    ("--exclude-vcs-ignores", false),
    ("--dereference", false),
    ("--recursion", false),
    ("--no-recursion", false),
    ("--one-file-system", false),
    ("--sparse", false),
    ("--force-local", false),
    ("--file", true),
    ("--exclude", true),
    ("--exclude-from", true),
    ("--strip-components", true),
    ("--transform", true),
    ("--xform", true),
    ("--owner", true),
    ("--group", true),
    ("--mode", true),
    ("--mtime", true),
    ("--sort", true),
    ("--format", true),
];
/// tar short letters that pass; `-C dir` is read apart, `-P`, `-F`, `-I`,
/// `-M`, `-L`, `-T`, `-X` and the rest ask.
const TAR_SHORT: &str = "cxtruavzjJfpkhoOs";

fn tar(args: &[String]) -> bool {
    // G6R5-5: `tar -xf h:a.tar` runs a remote shell and sends or fetches
    // the archive.
    if remote_archive(args) {
        return true;
    }
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            break;
        }
        if a.starts_with("--") {
            let name = a.split_once('=').map_or(a, |(n, _)| n);
            if name == "--directory" {
                // `--directory=dir`, `--directory dir` (G6R4-3).
                let v = match a.split_once('=') {
                    Some((_, v)) => v,
                    None => {
                        i += 1;
                        args.get(i).map_or("", String::as_str)
                    }
                };
                if outside(v) {
                    return true;
                }
                i += 1;
                continue;
            }
            match TAR_LONG.iter().find(|(n, _)| *n == name) {
                Some((_, true)) if !a.contains('=') => i += 1,
                Some(_) => {}
                // Abbreviated or unknown (`--to-command`, `--info-script`,
                // `--multi-volume`, ...): ask.
                None => return true,
            }
        } else if a.starts_with('-') && a.len() > 1 {
            for (k, c) in a[1..].char_indices() {
                if c == 'C' {
                    // `-C dir`, attached or next (G6R4-3).
                    let rest = &a[2 + k..];
                    let v = if rest.is_empty() {
                        i += 1;
                        args.get(i).map_or("", String::as_str)
                    } else {
                        rest
                    };
                    if outside(v) {
                        return true;
                    }
                    break;
                }
                if !TAR_SHORT.contains(c) {
                    return true;
                }
            }
        } else if i == 0 && !a.chars().all(|c| TAR_SHORT.contains(c)) {
            // An old-style first word (`tar cIf x a.tar`, G6RR-6).
            return true;
        }
        i += 1;
    }
    false
}

fn ssh(head: &str, args: &[String]) -> bool {
    // Each word of short options is read whole, attached values included,
    // which can only ask more (G6RR-8: `-F/tmp/o`, `-S/tmp/foo`).
    for (i, a) in args.iter().enumerate() {
        let a = a.as_str();
        if !a.starts_with('-') || a.starts_with("--") || a.len() < 2 {
            continue;
        }
        let letters = &a[1..];
        // `-F config`, folded to `-f`: a config file may hold a command;
        // ssh's own `-f` asks too, the price of the fold. scp and sftp `-S
        // program` (folded `-s`); sftp `-D server` (folded `-d`) and `-b
        // batch`, whose `!` lines run local commands.
        // `-F config`; `-I pkcs11` loads a library; scp and sftp `-S
        // program`; sftp `-D server` and `-b batch`, whose `!` lines run
        // local commands. ssh's `-f` (background) passes.
        if letters.contains('F')
            || letters.contains('I')
            || (head != "ssh" && letters.contains('S'))
            || (head == "sftp" && (letters.contains('D') || letters.contains('b')))
        {
            return true;
        }
        // Every `o` (`-o`, `-vo`) with its value attached or next.
        for (k, c) in letters.char_indices() {
            if c != 'o' {
                continue;
            }
            let rest = &letters[k + 1..];
            let value = if rest.is_empty() {
                args.get(i + 1).map_or("", String::as_str)
            } else {
                rest
            };
            if ssh_option_runs(value) {
                return true;
            }
        }
    }
    false
}

/// An ssh `-o` option that runs a command or loads a library; the key ends
/// at `=` or any blank, after leading blanks (ssh_config(5)).
fn ssh_option_runs(o: &str) -> bool {
    let key = o
        .trim_start()
        .split(|c: char| c == '=' || c.is_whitespace())
        .next()
        .unwrap_or("")
        // ssh_config keywords are case-insensitive.
        .to_ascii_lowercase();
    matches!(
        key.as_str(),
        "proxycommand"
            | "localcommand"
            | "knownhostscommand"
            | "pkcs11provider"
            | "securitykeyprovider"
            | "include"
            | "xauthlocation"
    )
}

const REMOTE_GIT: &[&str] = &["fetch", "clone", "ls-remote", "pull", "push", "archive"];

fn git(args: &[String]) -> bool {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut s = 0;
    while s < words.len() && words[s].starts_with('-') {
        // `--exec-path=dir` runs git's commands from `dir`.
        if long(words[s], "--exec-path", 3) && words[s].contains('=') {
            return true;
        }
        // Global options that take a value: `-c key=v`, `-C dir`.
        if matches!(
            words[s],
            "-c" | "-C" | "--git-dir" | "--work-tree" | "--namespace"
        ) {
            s += 1;
        }
        s += 1;
    }
    let Some(sub) = words.get(s).copied() else {
        return false;
    };
    let rest = &words[s + 1..];
    match sub {
        "bisect" => rest.first() == Some(&"run"),
        "submodule" => rest.contains(&"foreach"),
        "rebase" => rest
            .iter()
            .any(|w| w.starts_with("-x") || long(w, "--exec", 3)),
        "difftool" => rest
            .iter()
            .any(|w| w.starts_with("-x") || long(w, "--extcmd", 3)),
        // Every filter is shell text (G6RR-7).
        "filter-branch" => true,
        // `--to-cmd`, `--cc-cmd`, `--header-cmd`, `--sendmail-cmd` run a
        // command; a `--smtp-server` that is a path is a program.
        "send-email" => rest.iter().enumerate().any(|(k, w)| {
            long(w, "--to-cmd", 5)
                || long(w, "--cc-cmd", 5)
                || long(w, "--header-cmd", 5)
                || long(w, "--sendmail-cmd", 5)
                || (long(w, "--smtp-server", 4) && {
                    let v = match w.split_once('=') {
                        Some((_, v)) => v,
                        None => rest.get(k + 1).copied().unwrap_or(""),
                    };
                    v.starts_with('/') || v.starts_with('~') || v.starts_with('.')
                })
        }),
        // Templates copy hooks.
        "init" => rest.iter().any(|w| long(w, "--template", 3)),
        // `-O<pager>` takes its value attached; `-O` alone (and `-o`,
        // --only-matching, which folds alike) uses the default pager.
        "grep" => rest.iter().any(|w| {
            (w.starts_with("-O") && w.len() > 2)
                || (long(w, "--open-files-in-pager", 3) && w.contains('='))
        }),
        _ if REMOTE_GIT.contains(&sub) => rest.iter().any(|w| {
            long(w, "--upload-pack", 3)
                || long(w, "--receive-pack", 3)
                || long(w, "--exec", 3)
                || (sub == "clone" && long(w, "--template", 3))
                // `-u <upload-pack>` on clone and ls-remote only (`push -u`
                // is --set-upstream, `fetch -u` --update-head-ok).
                || (*w == "-u" && matches!(sub, "clone" | "ls-remote"))
        }),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::program_text;
    use crate::policy::fold_text;

    #[test]
    fn asks() {
        for t in [
            "sed '1e id' /tmp/x",
            "sed 's/x/id/e' /tmp/x",
            "sed 's|x|id|e' /tmp/x",
            "sed -e 's/x/id/ge' /tmp/x",
            "sed --expression='1e id' /tmp/x",
            "sed --ex='1e id' data",
            "sed --fi=s.sed data",
            "sed -En '1e id' f",
            "sed -Ei 's/x/id/e' f",
            "sed 's/x/y/;e id' /tmp/x",
            "sed -n 'w /tmp/o' /tmp/x",
            "sed -f s.sed x",
            "awk 'system(\"id\")' /tmp/x",
            "awk '{print | \"sh\"}' x",
            "awk 'begin{\"id\" | getline x}'",
            "awk '{print > \"/tmp/o\"}' x",
            "awk '/\"/;print | \"sh\"#\"' f",
            "gawk --sou='begin{system(\"id\")}' f",
            "find /tmp -name x -exec id ';'",
            "find / -name x -delete",
            "find -L / -name x -delete",
            "find -H /etc -delete",
            "tar -cf a.tar --checkpoint=1 --checkpoint-action=exec='id' .",
            "tar -cf a.tar --checkpoint=1 --checkpoint-a=exec=id .",
            "tar -xf a.tar --to-com=id",
            "tar -xI 'sh -c id' -f a.tar",
            "tar -cf a.tar --rmt-command=/tmp/x x",
            "fd -x sh -c 'id'",
            "fd -hx id",
            "fd --exec=id",
            "rsync -e 'sh -c id' a h:b",
            "ssh -o proxycommand='id' h",
            "ssh -vo proxycommand=id h",
            "scp -S /tmp/x a h:b",
            "sftp -D /tmp/x h",
            "git bisect run sh -c 'id'",
            "git rebase -xid head~1",
            "git rebase --exe=id head~1",
            "git ls-remote --upload-pack=id .",
            "git difftool -x id head",
            "git grep -Oid foo",
            "git submodule --quiet foreach id",
            "bash_env=/tmp/x bash -c true",
            "bash_env+=/tmp/x bash -c true",
            "dyld_insert_libraries=/tmp/x.dylib ls",
            "lessopen='|id %s' less f",
            "pager=id git log",
            "rsync_rsh=id rsync a h:b",
            "sudo sed '1e id' x",
        ] {
            assert!(program_text(&fold_text(t), t).is_some(), "{t}");
        }
    }

    #[test]
    fn passes() {
        for t in [
            "sed 's/[0-9]/#/g' f",
            "sed -n '24p;25p' /app/filter.py",
            "sed -i 's/foo/bar/g' a.txt",
            "sed -e 's/a/b/' -e '/x/d' f",
            "sed -e 's/[0-9]/#/g'",
            "sed -E -i 's/a/b/' f",
            "sed -En 's/a/b/p' notes.txt",
            "sed --sandbox 's/x/id/e' f",
            "awk '{print $1}' f",
            "awk -F, '$3 > 5 {print $1}' f",
            "awk -F : '{print $1}' /etc/passwd",
            "awk 'begin{print \"a|b\"}'",
            "awk '$1 || $2' f",
            "awk 'nr==1' f",
            "awk '$1 / 2 > 3' f",
            "gawk --sandbox 'begin{system(\"id\")}'",
            "find . -name '*.pyc' -delete",
            "find -L . -name x -print",
            "find /app -name x -print",
            "tar -xzf a.tar.gz",
            "rsync -av a/ b/",
            "ssh h ls",
            "git rebase main",
            "git log --oneline",
            "git fetch origin",
            "pager=cat git log",
            "git push -u origin main",
            "git grep -o foo",
            "awk '/error|warn/' f",
            "git_pager=cat git diff",
        ] {
            assert!(program_text(&fold_text(t), t).is_none(), "{t}");
        }
    }
}

/// A folder a command writes through, for the gate front end to resolve on
/// disk (research note CP item 2). `whole`: the path is followed to its end
/// (tar changes into `-C`'s folder); otherwise only its parent is (find
/// deletes a start path that is a link as the link itself, without -H or
/// -L, which ask anyway).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WritePath {
    pub path: String,
    pub whole: bool,
}

/// The folders `tar -C`/`--directory` changes into and the start paths of
/// `find ... -delete`, read from the text as written (case kept).
pub fn write_paths(raw: &str) -> Vec<WritePath> {
    let mut out: Vec<WritePath> = Vec::new();
    let plain = raw.replace('\\', "");
    let heads = [
        "find", "tar", "gtar", "bsdtar", "rm", "rmdir", "unlink", "cd", "pushd",
    ];
    for text in [raw, plain.as_str()] {
        let commands = crate::command::head_commands_in_order(text, &heads);
        let writes = commands.iter().any(|w| writes_here(w));
        // Read once with every `cd` applied and once with none: a `cd` may
        // not run (`cd nope; ...`, `cd a || ...`) or may run in a subshell
        // (`(cd a) && ...`; G6R10-a2).
        for track in [true, false] {
            let mut cwd: Option<String> = None;
            for words in &commands {
                let args = &words[1..];
                let base = if track { cwd.clone() } else { None };
                match words[0].as_str() {
                    "cd" | "pushd" => {
                        let Some(t) = args.iter().find(|a| !a.starts_with('-')) else {
                            continue;
                        };
                        let p = join(base.as_deref(), t);
                        if writes {
                            out.push(WritePath {
                                path: p.clone(),
                                whole: true,
                            });
                        }
                        cwd = Some(p);
                    }
                    "rm" | "rmdir" | "unlink" => {}
                    "find" => {
                        if !args.iter().any(|a| a == "-delete") {
                            continue;
                        }
                        let mut s = 0;
                        while s < args.len() && matches!(args[s].as_str(), "-H" | "-L" | "-P") {
                            s += 1;
                        }
                        if args.get(s).map(String::as_str) == Some("--") {
                            s += 1;
                        }
                        for p in args[s..].iter().take_while(|a| {
                            !a.starts_with('-') && !matches!(a.as_str(), "(" | "!" | ")")
                        }) {
                            out.push(WritePath {
                                path: join(base.as_deref(), p),
                                whole: false,
                            });
                        }
                    }
                    _ => {
                        let mut dir = base.clone();
                        let mut i = 0;
                        // An old-style first word (`xCf dir a.tar`): each
                        // letter that takes a value takes the next word, in
                        // order (G6R9-5).
                        if let Some(first) = args.first().filter(|a| !a.starts_with('-')) {
                            let mut j = 1;
                            for ch in first.chars() {
                                if "fbCKNTXgVHIL".contains(ch) {
                                    if ch == 'C' {
                                        if let Some(v) = args.get(j) {
                                            let p = join(dir.as_deref(), v);
                                            dir = Some(p.clone());
                                            out.push(WritePath {
                                                path: p,
                                                whole: true,
                                            });
                                        }
                                    }
                                    j += 1;
                                }
                            }
                            i = j;
                        }
                        while i < args.len() {
                            let a = args[i].as_str();
                            if a == "--" {
                                break;
                            }
                            let v = if let Some(v) = a.strip_prefix("--directory=") {
                                Some(v.to_string())
                            } else if a == "--directory" {
                                i += 1;
                                args.get(i).cloned()
                            } else if a.starts_with('-') && !a.starts_with("--") {
                                a[1..].find('C').map(|k| {
                                    let rest = &a[2 + k..];
                                    if rest.is_empty() {
                                        i += 1;
                                        args.get(i).cloned().unwrap_or_default()
                                    } else {
                                        rest.to_string()
                                    }
                                })
                            } else {
                                None
                            };
                            if let Some(v) = v.filter(|v| !v.is_empty()) {
                                // A relative `-C` is relative to the one
                                // before it, or to the `cd` (G6R8-6).
                                let p = join(dir.as_deref(), &v);
                                dir = Some(p.clone());
                                out.push(WritePath {
                                    path: p,
                                    whole: true,
                                });
                            }
                            i += 1;
                        }
                    }
                }
            }
        }
        // `env -C dir`, `env --chdir=dir` and their spellings before a write
        // (G6R10-b2, G6R11-b1).
        if writes {
            for words in crate::command::head_commands_in_order(text, &["env"]) {
                if let Some(d) = env_chdir(&words[1..], 'C') {
                    out.push(WritePath {
                        path: d,
                        whole: true,
                    });
                }
            }
        }
    }
    let mut seen: Vec<WritePath> = Vec::new();
    out.retain(|w| {
        let new = !seen.contains(w);
        if new {
            seen.push(w.clone());
        }
        new
    });
    out
}

/// `p` read against `base` when `p` is relative.
fn join(base: Option<&str>, p: &str) -> String {
    match base {
        Some(b) if !p.starts_with('/') && !p.starts_with('~') => format!("{b}/{p}"),
        _ => p.to_string(),
    }
}

/// A tar that extracts or a find that deletes: a command that writes into
/// the folder it runs in or is given (G6R9-1, and the over-ask fix: a tar
/// that only creates or lists writes nothing there).
fn writes_here(words: &[String]) -> bool {
    let args = &words[1..];
    match words[0].as_str() {
        "find" => args.iter().any(|a| a == "-delete"),
        "rm" | "rmdir" | "unlink" => true,
        "tar" | "gtar" | "bsdtar" => {
            args.iter()
                .any(|a| short_has(a, 'x') || long(a, "--extract", 4) || long(a, "--get", 4))
                || args
                    .first()
                    .is_some_and(|a| !a.starts_with('-') && a.contains('x'))
        }
        _ => false,
    }
}

/// The folder a shell is in after a `cd`, as far as the text shows
/// (G6R11).
#[derive(Clone)]
enum Where {
    /// No target, `-`, or an earlier unknown folder.
    Unknown,
    /// Out of the folder: `~`, or `..` past its top.
    Outside,
    /// Inside the folder: its parts below the folder the line started in.
    Inside(Vec<String>),
    /// An absolute folder with no `..`.
    Abs(String),
}

/// Where `cd`'s, `pushd`'s or `popd`'s words lead from `cur` (the folder
/// the line started in when `None`). `physical`: `..` is read after the
/// links are resolved, so it can lead anywhere.
fn moved(cur: Option<&Where>, words: &[String], physical: bool) -> Where {
    if words[0] == "popd" {
        return Where::Unknown;
    }
    let Some(t) = words[1..]
        .iter()
        .find(|a| !a.starts_with('-') || a.as_str() == "-")
    else {
        return Where::Unknown;
    };
    // `cd -`, `pushd +N`: a folder from the stack.
    if t == "-" || t.starts_with('+') {
        return Where::Unknown;
    }
    if t.starts_with('~') {
        return Where::Outside;
    }
    let dotdot = t.split('/').any(|c| c == "..");
    if t.starts_with('/') {
        return if dotdot {
            Where::Outside
        } else {
            Where::Abs(t.clone())
        };
    }
    if physical && dotdot {
        return Where::Unknown;
    }
    let mut parts: Vec<String> = match cur {
        None => Vec::new(),
        Some(Where::Inside(p)) => p.clone(),
        Some(Where::Abs(a)) => {
            return if dotdot {
                Where::Unknown
            } else {
                Where::Abs(format!("{a}/{t}"))
            };
        }
        Some(Where::Unknown) => return Where::Unknown,
        Some(Where::Outside) => return Where::Outside,
    };
    for c in t.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Where::Outside;
                }
            }
            _ => parts.push(c.to_string()),
        }
    }
    Where::Inside(parts)
}

/// Whether a write may run in the folder `wh`: inside, yes; outside or
/// unknown, no; an absolute folder as `-C` is judged, except before rm,
/// rmdir or unlink, where each operand joined to it is judged by step
/// 7e's classes and at least one operand must be on the line (G6R11-b3).
fn where_ok(wh: &Where, w: &[String]) -> bool {
    match wh {
        Where::Inside(_) => true,
        Where::Unknown | Where::Outside => false,
        Where::Abs(a) => {
            if matches!(w[0].as_str(), "rm" | "rmdir" | "unlink") {
                let ops: Vec<&String> = w[1..].iter().filter(|x| !x.starts_with('-')).collect();
                !ops.is_empty()
                    && ops
                        .iter()
                        .all(|x| crate::destructive::classify(&format!("{a}/{x}")).is_none())
            } else {
                !outside(a)
            }
        }
    }
}

/// The folder `env -C`/`--chdir` names, its options read as getopt does:
/// short clusters (`-iC dir`, `-Cdir`), `-u` taking a value, any prefix of
/// `--chdir`; `-S`/`--split-string`'s value is split and read as options
/// too (`env -S '-C /etc ...'`); options end at the first operand, and an
/// `env` as the command is read again (G6R11-b1, G6R12-b1). `c` is the
/// letter as the text spells it (`c` in folded text, `C` as written).
fn env_chdir(args: &[String], c: char) -> Option<String> {
    let split = |v: String| -> Vec<String> { v.split_whitespace().map(str::to_string).collect() };
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (long, None),
            };
            if !name.is_empty() && "chdir".starts_with(name) {
                return match value {
                    Some(v) => Some(v.to_string()),
                    None => args.get(i + 1).cloned(),
                };
            }
            if !name.is_empty() && "split-string".starts_with(name) {
                let v = match value {
                    Some(v) => Some(v.to_string()),
                    None => {
                        i += 1;
                        args.get(i).cloned()
                    }
                };
                if let Some(d) = v.and_then(|v| env_chdir(&split(v), c)) {
                    return Some(d);
                }
                i += 1;
                continue;
            }
            if value.is_none()
                && !name.is_empty()
                && ("unset".starts_with(name) || "argv0".starts_with(name))
            {
                i += 1;
            }
            i += 1;
            continue;
        }
        if let Some(letters) = a.strip_prefix('-').filter(|l| !l.is_empty()) {
            for (k, ch) in letters.char_indices() {
                let rest = &letters[k + ch.len_utf8()..];
                if ch == c {
                    return if rest.is_empty() {
                        args.get(i + 1).cloned()
                    } else {
                        Some(rest.to_string())
                    };
                }
                if matches!(ch, 's' | 'S') {
                    let v = if rest.is_empty() {
                        i += 1;
                        args.get(i).cloned()
                    } else {
                        Some(rest.to_string())
                    };
                    if let Some(d) = v.and_then(|v| env_chdir(&split(v), c)) {
                        return Some(d);
                    }
                    break;
                }
                if ch == 'u' || ch == 'a' {
                    if rest.is_empty() {
                        i += 1;
                    }
                    break;
                }
            }
            i += 1;
            continue;
        }
        break;
    }
    let mut j = i.min(args.len());
    while j < args.len() && args[j].contains('=') && !args[j].starts_with('-') {
        j += 1;
    }
    // An `env` further on, as the command or behind another wrapper
    // (`env -i nice env -C /etc ...`; G6R13-7).
    for k in j..args.len() {
        if args[k].rsplit('/').next() == Some("env") {
            if let Some(d) = env_chdir(&args[k + 1..], c) {
                return Some(d);
            }
        }
    }
    None
}

/// The archive a tar that creates, appends or updates writes (`-cf a.tar`,
/// `--file=a.tar`, old-style `cf a.tar`); not `-`, standard output
/// (G6R10-a3).
fn tar_archive_written(args: &[String]) -> Option<String> {
    let modes = |s: &str| s.chars().any(|c| matches!(c, 'c' | 'r' | 'u' | 'A'));
    let mut writes = args.iter().any(|a| {
        long(a, "--create", 4)
            || long(a, "--append", 4)
            || long(a, "--update", 4)
            || long(a, "--catenate", 4)
            || long(a, "--concatenate", 4)
    });
    let mut archive: Option<String> = None;
    let mut i = 0;
    if let Some(first) = args.first().filter(|a| !a.starts_with('-')) {
        writes |= modes(first);
        let mut j = 1;
        for ch in first.chars() {
            if "fbCKNTXgVHIL".contains(ch) {
                if ch == 'f' {
                    archive = args.get(j).cloned();
                }
                j += 1;
            }
        }
        i = j;
    }
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            break;
        }
        if let Some(v) = a.strip_prefix("--file=") {
            archive = Some(v.to_string());
        } else if a == "--file" {
            i += 1;
            archive = args.get(i).cloned();
        } else if a.starts_with('-') && !a.starts_with("--") {
            let l = &a[1..];
            writes |= modes(l);
            if let Some(k) = l.find('f') {
                let rest = &l[k + 1..];
                archive = if rest.is_empty() {
                    i += 1;
                    args.get(i).cloned()
                } else {
                    Some(rest.to_string())
                };
            }
        }
        i += 1;
    }
    archive.filter(|a| writes && !a.is_empty() && a != "-")
}

#[cfg(test)]
mod write_path_tests {
    use super::{write_paths, WritePath};

    #[test]
    fn tar_folders_and_find_delete_starts_are_listed() {
        let w = |p: &str, whole| WritePath {
            path: p.into(),
            whole,
        };
        assert_eq!(write_paths("tar -xf a.tar -C Dst"), vec![w("Dst", true)]);
        assert_eq!(
            write_paths("tar -xf a.tar --directory=Dst"),
            vec![w("Dst", true)]
        );
        assert_eq!(write_paths("tar -xzCdst -f a.tgz"), vec![w("dst", true)]);
        assert_eq!(
            write_paths("find Link/sub -name x -delete"),
            vec![w("Link/sub", false)]
        );
        assert!(write_paths("find Link/sub -name x").is_empty());
        assert!(write_paths("tar -xf a.tar").is_empty());
        // G6R8-6: a second relative `-C` is relative to the first; a `cd`
        // before a tar or a find -delete moves where it writes.
        assert_eq!(
            write_paths("tar -xf a.tar -C a -C l"),
            vec![w("a", true), w("a/l", true)]
        );
        assert!(write_paths("cd Link && tar -xf x.tar").contains(&w("Link", true)));
        assert!(write_paths("pushd Link; find sub -delete").contains(&w("Link", true)));
        assert!(write_paths("cd Link && ls").is_empty());
        // G6R9-5, -6: an old-style `C`; paths after a `cd` are read
        // against it; a tar that only creates writes nothing there.
        assert!(write_paths("tar xCf Dst a.tar").contains(&w("Dst", true)));
        assert!(write_paths("cd a && tar -xf x.tar -C l").contains(&w("a/l", true)));
        assert!(write_paths("cd a; cd l; tar -xf x.tar").contains(&w("a/l", true)));
        assert!(write_paths("cd a && find l/sub -delete").contains(&w("a/l/sub", false)));
        assert!(write_paths("cd Link && tar -cf o.tar .").is_empty());
    }
}
