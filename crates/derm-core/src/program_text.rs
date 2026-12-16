//! Step 7d, continued (G6 part 1, `plans/gate_shell_matcher_plan.md`
//! sections 3 and 5): a program that runs a command it is given as text,
//! which the matcher would otherwise read as data. Ask, reason
//! `program text runs a command: <program>`.
//!
//! All four of these were allowed under the shipped preset on 16 Dec 2026
//! (fixture cases 9513, 9523 to 9525): `sed '1e id'`, `sed 's/x/id/e'`,
//! `awk 'system("id")'`, `find /tmp -name x -exec id ';'`.
//!
//! - sed: the `e` command and the `e` flag run a command, `w` and `W` write
//!   a file (GNU sed manual 3.3 and 3.7). The script is parsed; anything the
//!   parser does not know asks. `--sandbox` refuses `e`, `w` and `r` (sed
//!   manual 2.2), so it clears the check. `-f` asks: the script is not on
//!   the line. Folding reads `-E` as `-e`: a bundle that starts with `-e`
//!   (`-En`, `-Ei`) is read both ways, and so is `-e` before an option.
//! - awk: `system`, any `|` but `||` (to or from a command, `getline`
//!   included), `print` or `printf` with a `>` (a file), `@load`; `-i`,
//!   `-l` and their long forms ask; gawk's `--sandbox` (`-S`) clears it
//!   (gawk manual 2.2). `-f` takes a value (`-F sep` and `-f file` fold
//!   alike); a program file is not read, as no script file is. Strings and
//!   regular expressions are dropped before the `|` and `>` checks; a `|`
//!   inside a regular expression the reader cannot place asks.
//! - find: `-exec`, `-execdir`, `-ok`, `-okdir`, the `-fprint` family and
//!   `-fls`; `-delete` under a start path that is not relative (`-H`, `-L`,
//!   `-P`, `-D x`, `-Ox` before the paths are skipped).
//! - tar: `--to-command`, `--checkpoint-action` with `exec`,
//!   `--use-compress-program` and `-I` (alone or in a bundle),
//!   `--rsh-command`, `--rmt-command`, `--info-script`,
//!   `--new-volume-script`.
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
//!   load code (`RUN_VARS`, and any `DYLD_` name). A pager or editor set to
//!   `cat`, `less`, `more` or `true` passes.
//!
//! GNU long options may be abbreviated to any unique prefix; every check
//! matches a prefix of at least its `min` length (`long`). The text is the
//! gate's folded text, so lowercase. Commands are reached through wrappers,
//! `sh -c`, `eval` and `env -S` as section 7 reads them
//! (`command::head_commands`).

use crate::command::head_commands;

const HEADS: &[&str] = &[
    "sed", "gsed", "awk", "gawk", "mawk", "nawk", "find", "tar", "gtar", "bsdtar", "fd", "fdfind",
    "rsync", "ssh", "scp", "sftp", "git",
];

const RUN_VARS: &[&str] = &[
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
pub fn program_text(folded: &str) -> Option<String> {
    if let Some(v) = run_var(folded) {
        return Some(format!("{v}="));
    }
    for words in head_commands(folded, HEADS) {
        let head = words[0].as_str();
        let args = &words[1..];
        let runs = match head {
            "sed" | "gsed" => sed(args),
            "awk" | "gawk" | "mawk" | "nawk" => awk(args),
            "find" => find(args),
            "tar" | "gtar" | "bsdtar" => tar(args),
            "fd" | "fdfind" => args
                .iter()
                .any(|a| long(a, "--exec", 5) || long(a, "--exec-batch", 5) || short_has(a, 'x')),
            "rsync" => args
                .iter()
                .any(|a| long(a, "--rsh", 4) || short_ends(a, 'e')),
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

/// A short-option bundle holding `c` (`-ave`), not a long option.
fn short_has(a: &str, c: char) -> bool {
    a.starts_with('-') && !a.starts_with("--") && a.len() > 1 && a[1..].contains(c)
}

/// A short-option bundle ending in `c`, so the next word is its value.
fn short_ends(a: &str, c: char) -> bool {
    a.starts_with('-') && !a.starts_with("--") && a.len() > 1 && a.ends_with(c)
}

/// `a` is the long option `full` or a prefix of it at least `min`
/// characters long (`--ex` for `--expression`), with or without `=value`
/// (GNU getopt_long accepts any unique prefix).
fn long(a: &str, full: &str, min: usize) -> bool {
    let name = a.split_once('=').map_or(a, |(n, _)| n);
    name.starts_with("--") && name.len() >= min && full.starts_with(name)
}

/// The value of a long option given as `--name=value` or `--name value`.
fn long_value(args: &[String], i: usize) -> (Option<&str>, usize) {
    match args[i].split_once('=') {
        Some((_, v)) => (Some(v), i),
        None => (args.get(i + 1).map(String::as_str), i + 1),
    }
}

/// An assignment of a code-running variable as a word of its own, at a
/// command's start or anywhere (`env BASH_ENV=x bash`): read on every word,
/// which can only ask more.
fn run_var(folded: &str) -> Option<String> {
    for words in crate::installs::parse::commands(folded) {
        for w in &words {
            let Some((name, value)) = w.split_once('=') else {
                continue;
            };
            let name = name.strip_suffix('+').unwrap_or(name);
            if VIEWER_VARS.contains(&name) && PLAIN_VIEWERS.contains(&value.trim()) {
                continue;
            }
            if RUN_VARS.contains(&name) || name.starts_with("dyld_") {
                return Some(name.to_string());
            }
        }
    }
    None
}

fn sed(args: &[String]) -> bool {
    let mut scripts: Vec<&str> = Vec::new();
    let mut operands: Vec<&str> = Vec::new();
    // Folding made `-E` and `-e` one letter: the first operand may be the
    // script after all.
    let mut ambiguous = false;
    let mut i = 0;
    let mut opts_done = false;
    while i < args.len() {
        let a = args[i].as_str();
        if opts_done || !a.starts_with('-') || a == "-" {
            operands.push(a);
        } else if a == "--" {
            opts_done = true;
        } else if long(a, "--sandbox", 4) {
            return false;
        } else if long(a, "--expression", 4) {
            let (v, j) = long_value(args, i);
            scripts.extend(v);
            i = j;
        } else if long(a, "--file", 4) {
            return true;
        } else if long(a, "--line-length", 4) {
            i = long_value(args, i).1;
        } else if a.starts_with("--") {
            // --in-place[=suf], --quiet, --regexp-extended, --separate, ...
        } else if a == "-e" {
            match args.get(i + 1) {
                // `-E -n`, `-E -i`: the folded `-e` is the option letter.
                Some(v) if v.starts_with('-') => ambiguous = true,
                Some(v) => {
                    scripts.push(v);
                    i += 1;
                }
                None => {}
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
                            // `-escript` or `-En`: both readings.
                            scripts.push(tail);
                            ambiguous = true;
                        }
                        break;
                    }
                    'f' => return true,
                    'l' => {
                        if k + 1 == rest.len() {
                            i += 1;
                        }
                        break;
                    }
                    'i' => break,
                    _ => {}
                }
                k += 1;
            }
        }
        i += 1;
    }
    if scripts.is_empty() || ambiguous {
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
            '{' | '}' | '=' | 'd' | 'g' | 'h' | 'n' | 'p' | 'x' | 'z' | 'f' => {}
            'q' | 'l' => {
                while i < n && (ws(c[i]) || c[i].is_ascii_digit()) {
                    i += 1;
                }
            }
            '#' | 'a' | 'i' | 'c' | 'r' => {
                // To the end of the line; `a\` text continues over escaped
                // newlines. `r` reads a file: step 7d reads its name.
                while i < n && c[i] != '\n' {
                    if c[i] == '\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            ':' | 'b' | 't' | 'v' => {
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
                        if !(matches!(c[i], 'g' | 'p' | 'i' | 'm') || c[i].is_ascii_digit()) {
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
    while i < n && matches!(c[i], 'i' | 'm') {
        i += 1;
    }
    Some(i)
}

fn awk(args: &[String]) -> bool {
    let mut program: Option<&str> = None;
    let mut sources: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            if sources.is_empty() {
                program = args.get(i + 1).map(String::as_str);
            }
            break;
        }
        if !a.starts_with('-') || a == "-" {
            if sources.is_empty() {
                program = Some(a);
            }
            break;
        }
        if a == "-s" || long(a, "--sandbox", 4) {
            return false;
        }
        if long(a, "--include", 4) || long(a, "--load", 4) || a == "-i" || a == "-l" {
            return true;
        }
        if long(a, "--source", 4) || long(a, "--exec", 4) {
            let (v, j) = long_value(args, i);
            sources.extend(v);
            i = j;
        } else if a == "-e" {
            // gawk's program text (or `-E file`, folded to `-e`).
            if let Some(v) = args.get(i + 1) {
                sources.push(v);
            }
            i += 1;
        } else if a == "-f" || a == "-v" || a == "-w" {
            // `-f` is `-F sep` or `-f progfile` once folded: either way it
            // takes a value. A program file is not read, as no script file
            // is (section 4's known limits); taint covers files the chat
            // wrote.
            i += 1;
        }
        i += 1;
    }
    if let Some(p) = program {
        sources.push(p);
    }
    sources.iter().any(|p| awk_runs(p))
}

/// `system`, `@load`, `|` but not `||`, `print`/`printf` with `>`, after the
/// program's strings and regular expressions are dropped. A `/` that opens
/// a regular expression is one where an operand may start: at the start,
/// or after `(`, `,`, `!`, `~`, `{`, `;`, `&`, `|`, a newline or nothing but
/// blanks after one of those.
fn awk_runs(program: &str) -> bool {
    if program.contains("system") || program.contains("@load") {
        return true;
    }
    let chars: Vec<char> = program.chars().collect();
    let mut code = String::new();
    let mut i = 0;
    let mut last = '\0'; // the last non-blank character kept in `code`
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
            last = '"';
            i += 1;
            continue;
        }
        if ch == '/'
            && matches!(
                last,
                '\0' | '(' | ',' | '!' | '~' | '{' | ';' | '&' | '|' | '\n'
            )
        {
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
            last = '/';
            i += 1;
            continue;
        }
        code.push(ch);
        if !ch.is_whitespace() || ch == '\n' {
            last = ch;
        }
        i += 1;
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

fn find(args: &[String]) -> bool {
    // Options that come before the start paths: -H, -L, -P, -D debugopts,
    // -Olevel.
    let mut s = 0;
    while s < args.len() {
        match args[s].as_str() {
            "-h" | "-l" | "-p" => s += 1,
            "-d" => s += 2,
            a if a.starts_with("-o") && a.len() > 2 => s += 1,
            _ => break,
        }
    }
    let rest = args.get(s..).unwrap_or(&[]);
    let starts: Vec<&str> = rest
        .iter()
        .map(String::as_str)
        .take_while(|a| !a.starts_with('-') && *a != "(" && *a != "!")
        .collect();
    for a in args {
        match a.as_str() {
            "-exec" | "-execdir" | "-ok" | "-okdir" | "-fprint" | "-fprint0" | "-fprintf"
            | "-fls" => return true,
            "-delete"
                if starts.is_empty()
                    || starts.iter().any(|s| {
                        s.starts_with('/') || s.starts_with('~') || s.starts_with("..")
                    }) =>
            {
                // No start path read: ask rather than guess.
                return !starts.is_empty() || s > 0;
            }
            _ => {}
        }
    }
    false
}

fn tar(args: &[String]) -> bool {
    args.iter().any(|a| {
        let a = a.as_str();
        long(a, "--to-command", 4)
            || (long(a, "--checkpoint-action", 13) && a.contains("exec"))
            || long(a, "--use-compress-program", 4)
            || long(a, "--rsh-command", 4)
            || long(a, "--rmt-command", 4)
            || long(a, "--info-script", 4)
            || long(a, "--new-volume-script", 4)
            // `-I prog`, folded to `-i`, alone or in a bundle (`-xIf`). GNU
            // tar's own `-i` is --ignore-zeros: asking on it too is the price
            // of the fold.
            || short_has(a, 'i')
    })
}

fn ssh(head: &str, args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let short = a.starts_with('-') && !a.starts_with("--") && a.len() > 1;
        // `-o opt`, `-oopt`, and `o` inside a bundle (`-vo opt`).
        let opt = if short {
            match a[1..].find('o') {
                Some(p) if p + 2 == a.len() => {
                    i += 1;
                    args.get(i).map(String::as_str)
                }
                Some(p) => Some(&a[p + 2..]),
                None => None,
            }
        } else {
            None
        };
        if let Some(o) = opt {
            let key = o.split(['=', ' ']).next().unwrap_or("");
            if matches!(key, "proxycommand" | "localcommand" | "knownhostscommand") {
                return true;
            }
        }
        // `-F config`, folded to `-f`: a config file may hold a command.
        // ssh's own `-f` asks too: the price of the fold. scp and sftp `-S
        // program` (folded `-s`), sftp `-D server` (folded `-d`).
        if short && opt.is_none() {
            let letters = &a[1..];
            if letters.contains('f')
                || (head != "ssh" && letters.contains('s'))
                || (head == "sftp" && letters.contains('d'))
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

const REMOTE_GIT: &[&str] = &["fetch", "clone", "ls-remote", "pull", "push", "archive"];

fn git(args: &[String]) -> bool {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut s = 0;
    while s < words.len() && words[s].starts_with('-') {
        // Global options that take a value: `-c key=v`, `-C dir`.
        if matches!(words[s], "-c" | "--git-dir" | "--work-tree" | "--namespace") {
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
            .any(|w| w.starts_with("-x") || long(w, "--exec", 5)),
        "difftool" => rest
            .iter()
            .any(|w| w.starts_with("-x") || long(w, "--extcmd", 4)),
        // `-O<pager>` takes its value attached; `-O` alone (and `-o`,
        // --only-matching, which folds alike) uses the default pager.
        "grep" => rest.iter().any(|w| {
            (w.starts_with("-o") && w.len() > 2) || w.starts_with("--open-files-in-pager=")
        }),
        _ if REMOTE_GIT.contains(&sub) => rest.iter().any(|w| {
            long(w, "--upload-pack", 4)
                || long(w, "--receive-pack", 4)
                || long(w, "--exec", 5)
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
            "sed -en '1e id' f",
            "sed -ei 's/x/id/e' f",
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
            "find -l / -name x -delete",
            "find -h /etc -delete",
            "tar -cf a.tar --checkpoint=1 --checkpoint-action=exec='id' .",
            "tar -cf a.tar --checkpoint=1 --checkpoint-a=exec=id .",
            "tar -xf a.tar --to-com=id",
            "tar -xi 'sh -c id' -f a.tar",
            "tar -cf a.tar --rmt-command=/tmp/x x",
            "fd -x sh -c 'id'",
            "fd -hx id",
            "fd --exec=id",
            "rsync -e 'sh -c id' a h:b",
            "ssh -o proxycommand='id' h",
            "ssh -vo proxycommand=id h",
            "scp -s /tmp/x a h:b",
            "sftp -d /tmp/x h",
            "git bisect run sh -c 'id'",
            "git rebase -xid head~1",
            "git rebase --exe=id head~1",
            "git ls-remote --upload-pack=id .",
            "git difftool -x id head",
            "git grep -oid foo",
            "git submodule --quiet foreach id",
            "bash_env=/tmp/x bash -c true",
            "bash_env+=/tmp/x bash -c true",
            "dyld_insert_libraries=/tmp/x.dylib ls",
            "lessopen='|id %s' less f",
            "pager=id git log",
            "rsync_rsh=id rsync a h:b",
            "sudo sed '1e id' x",
        ] {
            assert!(program_text(t).is_some(), "{t}");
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
            "sed -e -i 's/a/b/' f",
            "sed -en 's/a/b/p' notes.txt",
            "sed --sandbox 's/x/id/e' f",
            "awk '{print $1}' f",
            "awk -f, '$3 > 5 {print $1}' f",
            "awk -f : '{print $1}' /etc/passwd",
            "awk 'begin{print \"a|b\"}'",
            "awk '$1 || $2' f",
            "awk 'nr==1' f",
            "awk '$1 / 2 > 3' f",
            "gawk --sandbox 'begin{system(\"id\")}'",
            "find . -name '*.pyc' -delete",
            "find -l . -name x -delete",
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
            assert!(program_text(t).is_none(), "{t}");
        }
    }
}
