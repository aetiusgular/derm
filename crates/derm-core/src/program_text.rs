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
                .any(|a| long(a, "--exec", 3) || long(a, "--exec-batch", 3) || short_has(a, 'x')),
            "rsync" => args.iter().any(|a| long(a, "--rsh", 3) || rsync_e(a)),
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

/// rsync `-e` in a short bundle, its value attached or next (`-ve'sh -c
/// id'`, `-avE`, folded alike): the letters up to one that takes a value
/// (`-B`, `-f`, `-T`, `-M`) are read (G6RR-8).
fn rsync_e(a: &str) -> bool {
    if !a.starts_with('-') || a.starts_with("--") {
        return false;
    }
    for c in a[1..].chars() {
        match c {
            'e' => return true,
            'b' | 'f' | 't' | 'm' => return false,
            _ => {}
        }
    }
    false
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

/// A code-running variable: `RUN_VARS`, or any `ld_` or `dyld_` name.
fn is_run_var(name: &str) -> bool {
    RUN_VARS.contains(&name) || name.starts_with("dyld_") || name.starts_with("ld_")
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
                if is_run_var(name) {
                    return Some(name.to_string());
                }
            }
        }
        for w in &words {
            let Some((name, value)) = w.split_once('=') else {
                continue;
            };
            let name = name.strip_suffix('+').unwrap_or(name);
            if VIEWER_VARS.contains(&name) && PLAIN_VIEWERS.contains(&value.trim()) {
                continue;
            }
            if is_run_var(name) {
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
        } else if long(a, "--expression", 3) {
            let (v, j) = long_value(args, i);
            scripts.extend(v);
            i = j;
        } else if long(a, "--file", 3) {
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
        // `--sandbox` clears; `-s` does not: gawk's `-S` is --sandbox but
        // `-s` is --no-optimize, and they fold alike (G6RR-9).
        if long(a, "--sandbox", 4) {
            return false;
        }
        if long(a, "--include", 3) || long(a, "--load", 3) || a == "-i" || a == "-l" {
            return true;
        }
        if (long(a, "--assign", 3) || long(a, "--field-separator", 3) || long(a, "--file", 3))
            && !a.contains('=')
        {
            // The value is the next word, not the program (G6RR-9).
            i += 1;
        } else if long(a, "--source", 3) || long(a, "--exec", 3) {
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
        if ch == '#' {
            // A comment, to the end of the line (G6RR-9: a quote in it no
            // longer pairs with one after it).
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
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
    // `@` outside strings: a directive or an indirect call (`@f()`), which
    // can reach `system` without its name (G6RR-9).
    if code.contains('@') {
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
    // Old-style options, a first word without a dash (`tar cIf x a.tar`),
    // read as a bundle (G6RR-6).
    let old = args
        .first()
        .filter(|a| !a.is_empty() && a.chars().all(|c| c.is_ascii_alphabetic()))
        .map(|a| format!("-{a}"));
    let shorts: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| a.starts_with('-') && !a.starts_with("--"))
        .chain(old.as_deref())
        .collect();
    // `-F script` (--info-script) folds to `-f`: a second `f` asks.
    let fs: usize = shorts.iter().map(|a| a[1..].matches('f').count()).sum();
    fs > 1
        // `-I prog`, folded to `-i`, alone or in a bundle (`-xIf`). GNU
        // tar's own `-i` is --ignore-zeros: asking on it too is the price
        // of the fold.
        || shorts.iter().any(|a| a[1..].contains('i'))
        || args.iter().any(|a| {
            let a = a.as_str();
            long(a, "--to-command", 3)
                || (long(a, "--checkpoint-action", 3) && a.contains("exec"))
                || long(a, "--use-compress-program", 3)
                || long(a, "--rsh-command", 3)
                || long(a, "--rmt-command", 3)
                || long(a, "--info-script", 3)
                || long(a, "--new-volume-script", 3)
        })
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
        if letters.contains('f')
            || (head != "ssh" && letters.contains('s'))
            || (head == "sftp" && (letters.contains('d') || letters.contains('b')))
        {
            return true;
        }
        // Every `o` (`-o`, `-vo`) and `i` (`-I pkcs11.so` folds to `-i`)
        // with its value attached or next.
        for (k, c) in letters.char_indices() {
            if c != 'o' && c != 'i' {
                continue;
            }
            let rest = &letters[k + 1..];
            let value = if rest.is_empty() {
                args.get(i + 1).map_or("", String::as_str)
            } else {
                rest
            };
            if c == 'o' && ssh_option_runs(value) {
                return true;
            }
            if c == 'i' && [".so", ".dylib", ".dll"].iter().any(|e| value.ends_with(e)) {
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
        .unwrap_or("");
    matches!(
        key,
        "proxycommand"
            | "localcommand"
            | "knownhostscommand"
            | "pkcs11provider"
            | "securitykeyprovider"
            | "include"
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
            (w.starts_with("-o") && w.len() > 2)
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
