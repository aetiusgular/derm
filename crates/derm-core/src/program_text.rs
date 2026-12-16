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
//!   the line.
//! - awk: `system(`, any `|` but `||` (to or from a command, `getline`
//!   included), `print` or `printf` with a `>` (a file), `@load`; `-i`,
//!   `-l` and their long forms ask; gawk's `--sandbox` (`-S`) clears it
//!   (gawk manual 2.2). `-f` takes a value (`-F sep` and `-f file` fold
//!   alike); a program file is not read, as no script file is. Strings are dropped before the check; a
//!   `|` inside a regular expression asks too (the price of not parsing
//!   awk's regex and division apart).
//! - find: `-exec`, `-execdir`, `-ok`, `-okdir`, the `-fprint` family and
//!   `-fls`; `-delete` under a start path that is not relative.
//! - tar: `--to-command`, `--checkpoint-action` with `exec`,
//!   `--use-compress-program` and `-I`, `--rsh-command`, `--info-script`
//!   and `-F`, `--new-volume-script`.
//! - fd: `-x`, `--exec`, `-X`, `--exec-batch`.
//! - rsync: `-e`, `--rsh`. ssh, scp, sftp: `-o` with ProxyCommand,
//!   LocalCommand or KnownHostsCommand, and `-F` (a config that may hold
//!   them).
//! - git: `bisect run`, `submodule foreach`, `rebase` with `-x` or `--exec`.
//! - An assignment before a command that makes it run code: `BASH_ENV`,
//!   `ENV`, `LD_PRELOAD`, `LD_AUDIT`, `NODE_OPTIONS`, `PERL5OPT`, `RUBYOPT`,
//!   `GIT_SSH`, `GIT_SSH_COMMAND`, `GIT_PROXY_COMMAND`.
//!
//! The text is the gate's folded text, so lowercase. Commands are reached
//! through wrappers, `sh -c`, `eval` and `env -S` as section 7 reads them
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
    "node_options",
    "perl5opt",
    "rubyopt",
    "git_ssh",
    "git_ssh_command",
    "git_proxy_command",
];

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
                .any(|a| matches!(a.as_str(), "-x" | "--exec" | "-X" | "--exec-batch")),
            "rsync" => args
                .iter()
                .any(|a| a == "-e" || a == "--rsh" || a.starts_with("--rsh=") || short_has(a, 'e')),
            "ssh" | "scp" | "sftp" => ssh(args),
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
    a.starts_with('-') && !a.starts_with("--") && a[1..].contains(c)
}

/// An assignment of a code-running variable as a word of its own, at a
/// command's start or anywhere (`env BASH_ENV=x bash`): read on every word,
/// which can only ask more.
fn run_var(folded: &str) -> Option<&'static str> {
    for words in crate::installs::parse::commands(folded) {
        for w in &words {
            if let Some((name, _)) = w.split_once('=') {
                if let Some(v) = RUN_VARS.iter().find(|v| **v == name) {
                    return Some(v);
                }
            }
        }
    }
    None
}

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
        } else if a == "--sandbox" {
            return false;
        } else if let Some(v) = a.strip_prefix("--expression=") {
            scripts.push(v);
        } else if a == "--expression" {
            if let Some(v) = args.get(i + 1) {
                scripts.push(v);
            }
            i += 1;
        } else if a == "--file" || a.starts_with("--file=") {
            return true;
        } else if a == "--line-length" {
            i += 1;
        } else if a.starts_with("--") {
            // --in-place[=suf], --quiet, --regexp-extended, --separate, ...
        } else {
            // A bundle of short options: `-n`, `-ne 'script'`, `-i.bak`.
            let rest: Vec<char> = a[1..].chars().collect();
            let mut k = 0;
            while k < rest.len() {
                match rest[k] {
                    'e' => {
                        let tail: String = rest[k + 1..].iter().collect();
                        if tail.is_empty() {
                            if let Some(v) = args.get(i + 1) {
                                scripts.push(v);
                            }
                            i += 1;
                        } else {
                            scripts.push(&a[a.len() - tail.len()..]);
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
    if scripts.is_empty() {
        match operands.first() {
            Some(s) => scripts.push(s),
            None => return false,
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
        if a == "-s" || a == "--sandbox" {
            return false;
        }
        if a.starts_with("--include") || a.starts_with("--load") || a == "-i" || a == "-l" {
            return true;
        }
        if a == "-e" || a == "--source" {
            // gawk's program text (or `-E file`, folded to `-e`).
            if let Some(v) = args.get(i + 1) {
                sources.push(v);
            }
            i += 1;
        } else if let Some(v) = a.strip_prefix("--source=") {
            sources.push(v);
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

/// `system(`, `|` but not `||`, `print`/`printf` with `>`, `@load`, after
/// the program's double-quoted strings are dropped.
fn awk_runs(program: &str) -> bool {
    let mut code = String::new();
    let mut in_str = false;
    let mut chars = program.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_str {
            if ch == '\\' {
                chars.next();
            } else if ch == '"' {
                in_str = false;
                code.push_str("\"\"");
            }
        } else if ch == '"' {
            in_str = true;
        } else {
            code.push(ch);
        }
    }
    if in_str || code.contains("system") || code.contains("@load") {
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
    let starts: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .take_while(|a| !a.starts_with('-') && *a != "(" && *a != "!")
        .collect();
    for a in args {
        match a.as_str() {
            "-exec" | "-execdir" | "-ok" | "-okdir" | "-fprint" | "-fprint0" | "-fprintf"
            | "-fls" => return true,
            "-delete"
                if starts
                    .iter()
                    .any(|s| s.starts_with('/') || s.starts_with('~') || s.starts_with("..")) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn tar(args: &[String]) -> bool {
    args.iter().any(|a| {
        let a = a.as_str();
        a.starts_with("--to-command")
            || (a.starts_with("--checkpoint-action") && a.contains("exec"))
            || a.starts_with("--use-compress-program")
            || a.starts_with("--rsh-command")
            || a.starts_with("--info-script")
            || a.starts_with("--new-volume-script")
            // `-I prog`, folded to `-i` (GNU tar's own `-i` is
            // --ignore-zeros: asking on it too is the price of the fold).
            || a == "-i"
    })
}

fn ssh(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let opt = if a == "-o" {
            i += 1;
            args.get(i).map(String::as_str)
        } else {
            a.strip_prefix("-o")
        };
        if let Some(o) = opt {
            let key = o.split(['=', ' ']).next().unwrap_or("");
            if matches!(key, "proxycommand" | "localcommand" | "knownhostscommand") {
                return true;
            }
        }
        // `-F config`, folded to `-f`: a config file may hold a command.
        // ssh's own `-f` (go to background) asks too: the price of the fold.
        if a.starts_with("-f") {
            return true;
        }
        i += 1;
    }
    false
}

fn git(args: &[String]) -> bool {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut s = 0;
    while s < words.len() && words[s].starts_with('-') {
        // Global options that take a value: `-c key=v`, `-C dir`.
        if matches!(
            words[s],
            "-c" | "-C" | "--git-dir" | "--work-tree" | "--namespace"
        ) {
            s += 1;
        }
        s += 1;
    }
    let Some(sub) = words.get(s) else {
        return false;
    };
    match (*sub, words.get(s + 1).copied()) {
        ("bisect", Some("run")) | ("submodule", Some("foreach")) => true,
        ("rebase", _) => words[s..]
            .iter()
            .any(|w| *w == "-x" || *w == "--exec" || w.starts_with("--exec=")),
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
            "sed 's/x/y/;e id' /tmp/x",
            "sed -n 'w /tmp/o' /tmp/x",
            "sed -f s.sed x",
            "awk 'system(\"id\")' /tmp/x",
            "awk '{print | \"sh\"}' x",
            "awk 'begin{\"id\" | getline x}'",
            "awk '{print > \"/tmp/o\"}' x",
            "find /tmp -name x -exec id ';'",
            "find / -name x -delete",
            "tar -cf a.tar --checkpoint=1 --checkpoint-action=exec='id' .",
            "fd -x sh -c 'id'",
            "rsync -e 'sh -c id' a h:b",
            "ssh -o proxycommand='id' h",
            "git bisect run sh -c 'id'",
            "bash_env=/tmp/x bash -c true",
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
            "sed --sandbox 's/x/id/e' f",
            "awk '{print $1}' f",
            "awk -f, '$3 > 5 {print $1}' f",
            "awk -f : '{print $1}' /etc/passwd",
            "awk 'begin{print \"a|b\"}'",
            "awk '$1 || $2' f",
            "gawk --sandbox 'begin{system(\"id\")}'",
            "find . -name '*.pyc' -delete",
            "find /app -name x -print",
            "tar -xzf a.tar.gz",
            "rsync -av a/ b/",
            "ssh h ls",
            "git rebase -i main",
            "git log --oneline",
        ] {
            assert!(program_text(t).is_none(), "{t}");
        }
    }
}
