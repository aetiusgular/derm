//! Step 7d, continued (G6 part 1, `plans/gate_shell_matcher_plan.md`
//! sections 3 and 5): a program that runs a command it is given as text,
//! which the matcher would otherwise read as data. Ask, reason
//! `program text runs a command: <program>`.
//!
//! All four of these were allowed under the shipped preset on 16 Dec 2026
//! (fixture cases 9513, 9523 to 9525): `sed '1e id'`, `sed 's/x/id/e'`,
//! `awk 'system("id")'`, `find /tmp -name x -exec id ';'`.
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

/// A short-option bundle holding `c` (`-ave`), not a long option.
fn short_has(a: &str, c: char) -> bool {
    a.starts_with('-') && !a.starts_with("--") && a.len() > 1 && a[1..].contains(c)
}

/// rsync `-e` anywhere in a word of short options (`-ve'sh -c id'`,
/// `-te ...`): letters that take a value fold together with ones that do
/// not, so no letter is taken to end the bundle (G6RR-8, G6R3-6). `-avE`
/// asks too.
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
    "--follow-symlinks",
];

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
                    'l' => {
                        if k + 1 == rest.len() {
                            i += 1;
                        }
                        break;
                    }
                    // The rest of the word is the suffix.
                    'i' => break,
                    'n' | 'r' | 's' | 'u' | 'z' => {}
                    // `-f` and every letter not listed.
                    _ => return true,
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

/// An awk field separator: no letter or digit but an escape's (`\t`).
fn awk_separator(v: &str) -> bool {
    let v = v.replace("\\t", "");
    !v.chars().any(|c| c.is_ascii_alphanumeric())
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
            // `-F sep` and `-f progfile` fold alike: only a separator
            // passes.
            "-f" => match args.get(i + 1) {
                Some(v) if awk_separator(v) => i += 1,
                _ => return true,
            },
            f if f.starts_with("-f") && awk_separator(&f[2..]) => {}
            // `-s` (--no-optimize or, folded, -S), `-e`, `-i`, `-l`, bundles
            // (`-Pv`) and every other option.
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
        if ch == '/' && !(last.is_ascii_alphanumeric() || matches!(last, '_' | ')' | ']' | '.')) {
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
    // Leading -H, -L, -P (folded); -D and -O ask by the list below.
    while s < args.len() && matches!(args[s].as_str(), "-h" | "-l" | "-p") {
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
        s += 1;
    }
    // `-delete` under a start path that is absolute, under home or holds a
    // `..` component (G6R3-1, G6R3-2). No start path is the current folder.
    deletes
        && starts
            .iter()
            .any(|p| p.starts_with('/') || p.starts_with('~') || p.split('/').any(|c| c == ".."))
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
    ("--file", true),
    ("--directory", true),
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
const TAR_SHORT: &str = "cxtruavzjfpkhos";

fn tar(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            break;
        }
        if a.starts_with("--") {
            let name = a.split_once('=').map_or(a, |(n, _)| n);
            match TAR_LONG.iter().find(|(n, _)| *n == name) {
                Some((_, true)) if !a.contains('=') => i += 1,
                Some(_) => {}
                // Abbreviated or unknown (`--to-command`, `--info-script`,
                // `--multi-volume`, ...): ask.
                None => return true,
            }
        } else if a.starts_with('-') && a.len() > 1 {
            if !a[1..].chars().all(|c| TAR_SHORT.contains(c)) {
                return true;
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
