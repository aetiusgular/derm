//! Command rules (`contracts/policy.md` section 7; wave 5 lane W). A rule may
//! name a CLI command by its first words (`"tool": "bash", "command": ["gh",
//! "pr", "create"]`). Ported from the hook core's `command.ts`, which with
//! derm-pi's copy was deleted on 19 Nov 2026: this is the only copy, tested
//! against `contracts/fixtures/policy/`.
//!
//! A deny or an ask rule narrows: it meets any simple command of the text,
//! past separators, subshells, backticks, lane X's wrappers, `bash -c`,
//! `eval`, `env -S` and global flags before a subcommand; a rule word that
//! starts with `-` meets that flag anywhere after the words before it. An
//! allow rule widens only a call whose whole text is one plain simple command
//! whose first words are the rule's, exactly.

use crate::installs::parse::commands;

/// At most this many words in a rule's `command`.
pub const MAX_COMMAND_WORDS: usize = 8;

fn word_char(b: u8) -> bool {
    b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || matches!(b, b'.' | b'_' | b':' | b'=' | b'+' | b'-')
}

/// `^[a-z0-9][a-z0-9._:=+-]{0,63}$`: a command's name or subcommand.
pub fn is_command_word(w: &str) -> bool {
    let b = w.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| word_char(*c))
}

/// `^--?[a-z0-9][a-z0-9._:=+-]{0,61}$`: a flag, allowed after the first word.
pub fn is_flag_word(w: &str) -> bool {
    let rest = w
        .strip_prefix("--")
        .or_else(|| w.strip_prefix('-'))
        .unwrap_or("");
    let b = rest.as_bytes();
    !b.is_empty()
        && b.len() <= 62
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| word_char(*c))
}

/// Why `words` is not a valid `command`, or `None` when it is.
pub fn command_problem(words: &[String]) -> Option<String> {
    if words.is_empty() || words.len() > MAX_COMMAND_WORDS {
        return Some(format!(
            "command has {} words (1 to {MAX_COMMAND_WORDS})",
            words.len()
        ));
    }
    for (i, w) in words.iter().enumerate() {
        if is_command_word(w) || (i > 0 && is_flag_word(w)) {
            continue;
        }
        return Some(format!("command word {i} is not a plain lowercase word"));
    }
    None
}

pub(crate) const WRAPPERS: &[&str] = &[
    "sudo",
    "doas",
    "env",
    "command",
    "exec",
    "builtin",
    "nohup",
    "time",
    "stdbuf",
    "chronic",
    "unbuffer",
    "nice",
    "ionice",
    "chrt",
    "taskset",
    "timeout",
    "xargs",
    "corepack",
    "busybox",
    "parallel",
    "setsid",
    "flock",
    "unshare",
    "run0",
    "watch",
    "strace",
    "ltrace",
    "runuser",
    "chroot",
    "fakeroot",
    "setpriv",
    "nsenter",
    "systemd-run",
    "xvfb-run",
    "bwrap",
    "pkexec",
];
pub(crate) const SHELLS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "csh", "tcsh", "rbash", "yash",
];
const MAX_DEPTH: usize = 4;

pub(crate) fn is_assignment(w: &str) -> bool {
    let Some((name, _)) = w.split_once('=') else {
        return false;
    };
    // Any case (`PAGER=cat`): `program_text` reads the text before the fold
    // too (G6R4). Folded text has no capitals, so nothing else changes.
    let b = name.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// A word's program name: no folder, no `.exe` or `.cmd`.
pub fn command_base(word: &str) -> &str {
    let b = word.rsplit('/').next().unwrap_or(word);
    b.strip_suffix(".exe")
        .or_else(|| b.strip_suffix(".cmd"))
        .unwrap_or(b)
}

/// `-c <string>` (or a combined short flag holding `c`, as `-lc`).
fn shell_command_string(words: &[String]) -> Option<String> {
    // The first word that is not an option, once `-c` has been seen; options
    // before or after `-c`, `+x` style too; `-o`, `+o`, `--rcfile` and
    // `--init-file` take a value; `--` ends the options (integration w5's
    // close, review W5-S3).
    let mut saw_c = false;
    let mut i = 0;
    while i < words.len() {
        let w = words[i].as_str();
        if w == "--" {
            return if saw_c {
                words.get(i + 1).cloned()
            } else {
                None
            };
        }
        if !w.starts_with('-') && !w.starts_with('+') {
            return if saw_c { Some(w.to_string()) } else { None };
        }
        if matches!(w, "-o" | "+o" | "-O" | "+O" | "--rcfile" | "--init-file") {
            i += 2;
            continue;
        }
        let letters = &w[1..];
        if w.starts_with('-')
            && !letters.is_empty()
            && letters.bytes().all(|b| b.is_ascii_alphabetic())
            && letters.contains('c')
        {
            saw_c = true;
        }
        i += 1;
    }
    None
}

/// Every simple command in folded shell text that starts with one of `heads`
/// (a rule's first word), its first word the bare program name. Read as
/// written and with every backslash removed; backticks end a command.
pub fn head_commands(folded: &str, heads: &[&str]) -> Vec<Vec<String>> {
    head_commands_fed(folded, heads)
        .into_iter()
        .map(|(c, _)| c)
        .collect()
}

/// Where xargs or parallel put the words they add to a command (G6R6-4,
/// research note CP item 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Added {
    /// None: every word is on the line.
    No,
    /// After the line's words (GNU xargs and parallel without a
    /// replacement string).
    AtEnd,
    /// Anywhere: `-I`, `-i` or `--replace` places them in the line.
    Placed,
}

/// [`head_commands`], each command with whether xargs or parallel adds
/// arguments to it that the line does not show: xargs always (from its
/// input or `-a`), parallel unless every argument is on the line after
/// `:::` (G6R6-4).
/// [`head_commands`] over `text` as written only, in the order the
/// commands come (no second reading with backslashes removed).
pub fn head_commands_in_order(text: &str, heads: &[&str]) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    walk(&text.replace('`', "\n"), heads, 0, &mut out);
    out.into_iter().map(|(c, _)| c).collect()
}

pub fn head_commands_fed(folded: &str, heads: &[&str]) -> Vec<(Vec<String>, Added)> {
    let mut out = Vec::new();
    let plain = folded.replace('\\', "");
    for text in [folded, plain.as_str()] {
        walk(&text.replace('`', "\n"), heads, 0, &mut out);
    }
    out
}

/// The shell strings of `su`, `script`, `flock`, `runuser` and `sg -c`:
/// `-c v`, `-cv`, a bundle `-qc v` or `-qcv`, and `--command` or
/// `--session-command`, as `--name v` or `--name=v`, under any prefix GNU
/// getopt_long accepts (`--comm`; G6R6-1). A `c` read where it is not the
/// option only reads one word more.
pub(crate) fn c_strings(head: &str, rest: &[String]) -> Vec<String> {
    // Short options that take a value: a `c` inside that value is not `-c`
    // (`su -gcdrom`, `script -O/tmp/logc -c ...`; G6R7-2). util-linux
    // su(1), runuser(1), script(1), flock(1).
    let valued = match head {
        "su" => "sgGw",
        "runuser" => "sgGwu",
        "script" => "OIBTEm",
        "flock" => "wE",
        _ => "",
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let w = rest[i].as_str();
        if let Some(long) = w.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (long, None),
            };
            if !name.is_empty()
                && ("command".starts_with(name) || "session-command".starts_with(name))
            {
                match value {
                    Some(v) => out.push(v.to_string()),
                    None => {
                        out.extend(rest.get(i + 1).cloned());
                        i += 1;
                    }
                }
            }
        } else if let Some(letters) = w.strip_prefix('-') {
            for (k, ch) in letters.char_indices() {
                let after = &letters[k + ch.len_utf8()..];
                if ch == 'c' || valued.contains(ch) {
                    if after.is_empty() {
                        if ch == 'c' {
                            out.extend(rest.get(i + 1).cloned());
                        }
                        i += 1;
                    } else if ch == 'c' {
                        out.push(after.to_string());
                    }
                    break;
                }
            }
        }
        i += 1;
    }
    out
}

/// `sg group [-c] command`: every word after the options is read as a
/// shell string (sg runs its command through `/bin/sh -c`; G6R6-6).
fn sg_strings(rest: &[String]) -> Vec<String> {
    let mut out = c_strings("sg", rest);
    out.extend(rest.iter().filter(|w| !w.starts_with('-')).cloned());
    out
}

fn walk(text: &str, heads: &[&str], depth: usize, out: &mut Vec<(Vec<String>, Added)>) {
    if depth > MAX_DEPTH {
        crate::bound::hit();
        return;
    }
    for words in commands(text) {
        read(&words, heads, depth, out);
    }
}

fn is_head(word: &str, heads: &[&str]) -> bool {
    // Any case: macOS file systems find `SED` as `sed` (G6R4). Folded text
    // is lowercase already.
    let b = command_base(word).to_ascii_lowercase();
    let b = b.as_str();
    // su, script and sg run a shell string or start a shell (G6R7-1:
    // `sudo su -c ...`).
    heads.contains(&b)
        || WRAPPERS.contains(&b)
        || SHELLS.contains(&b)
        || matches!(b, "eval" | "su" | "script" | "sg")
}

fn read(input: &[String], heads: &[&str], depth: usize, out: &mut Vec<(Vec<String>, Added)>) {
    let mut words: Vec<String> = input.to_vec();
    let mut appended = Added::No;
    for _ in 0..16 {
        // Assignments, and the reserved words a simple command may start
        // with before its program (`then rm`, `do git push`): the splitter
        // ends a command at `;`, so `if true; then rm -rf /; fi` reaches
        // here as `then rm -rf /` (eval pass 1's review, E1R-3: a deny or an
        // ask rule and step 7e missed every command inside `if`, `for` and
        // `while`).
        while words
            .first()
            .is_some_and(|w| is_assignment(w) || RESERVED.contains(&w.as_str()))
        {
            words.remove(0);
        }
        let Some(first) = words.first() else {
            return;
        };
        let head = command_base(first).to_ascii_lowercase();
        let rest: Vec<String> = words[1..].to_vec();
        if heads.contains(&head.as_str()) {
            let mut c = vec![head];
            c.extend(rest);
            out.push((c, appended));
            return;
        }
        if head == "env" {
            if let Some(i) = rest.iter().position(|w| {
                w == "-s" || w == "--split-string" || w.starts_with("--split-string=")
            }) {
                let w = &rest[i];
                let s = match w.strip_prefix("--split-string=") {
                    Some(v) => Some(v.to_string()),
                    None => rest.get(i + 1).cloned(),
                };
                if let Some(s) = s {
                    walk(&s, heads, depth + 1, out);
                }
                return;
            }
        }
        if head == "eval" {
            walk(&rest.join(" "), heads, depth + 1, out);
            return;
        }
        // `su [user] -c <string>`: the string is a shell's (E1R-8); so is
        // `script -c`, `flock ... -c` and `runuser -c` (G6R5-4). flock and
        // runuser are wrappers too: their command after the options is read
        // below.
        if matches!(head.as_str(), "su" | "script" | "flock" | "runuser" | "sg") {
            let strings = if head == "sg" {
                sg_strings(&rest)
            } else {
                c_strings(&head, &rest)
            };
            for v in strings {
                walk(&v, heads, depth + 1, out);
            }
            if matches!(head.as_str(), "su" | "script" | "sg") {
                return;
            }
        }
        // GNU parallel runs its command words and its `:::` arguments
        // through a shell (`parallel ::: 'git push --force'`; W6C-R3).
        if head == "parallel" {
            for w in rest.iter().filter(|w| !w.starts_with('-')) {
                walk(w, heads, depth + 1, out);
            }
            // The command with its arguments joined, as parallel runs it
            // (`parallel sed ::: 1eid` runs `sed 1eid`, G6R5-4).
            let joined: Vec<&str> = rest
                .iter()
                .map(String::as_str)
                .filter(|w| !w.starts_with('-') && !w.starts_with(":::"))
                .collect();
            // Every suffix: an option's value (`-j 4`) is not the command
            // (G6R6-3).
            for k in 0..joined.len() {
                walk(&joined[k..].join(" "), heads, depth + 1, out);
            }
        }
        if SHELLS.contains(&head.as_str()) {
            if let Some(c) = shell_command_string(&rest) {
                walk(&c, heads, depth + 1, out);
            }
            return;
        }
        if !WRAPPERS.contains(&head.as_str()) {
            return;
        }
        let Some(next) = rest
            .iter()
            .position(|w| !is_assignment(w) && is_head(w, heads))
        else {
            return;
        };
        // A replacement string places the added words anywhere in the
        // command: xargs `-I`, `-i`, `--replace` (the fold reads `-I` as
        // `-i`), parallel `-I`, `-i`, `--replace` and its other `*replace`
        // options.
        let places = |extra: bool| {
            rest[..next].iter().any(|w| {
                (w.starts_with('-') && !w.starts_with("--") && w[1..].contains(['i', 'I']))
                    || w.starts_with("--r")
                    || (extra && w.starts_with("--") && w.contains("replace"))
            })
        };
        if head == "xargs" {
            appended = appended.max(if places(false) {
                Added::Placed
            } else {
                Added::AtEnd
            });
        }
        if head == "parallel" {
            // Arguments from a file or input: no inline `:::`/`:::+`, any
            // `::::` form (`::::+`), `-a` in a bundle (`-ka`), or a `--a...`
            // long option (G6R6-4, G6R7-4).
            let from_file = !rest.iter().any(|w| w == ":::" || w == ":::+")
                || rest.iter().any(|w| {
                    w.starts_with("::::")
                        || w.starts_with("--a")
                        || (w.starts_with('-') && !w.starts_with("--") && w.contains('a'))
                });
            if from_file {
                appended = appended.max(if places(true) {
                    Added::Placed
                } else {
                    Added::AtEnd
                });
            }
        }
        words = rest[next..].to_vec();
    }
    crate::bound::hit();
}

// --- Step 7b's two exceptions (E1-5, eval pass 1) ----------------------------

/// Programs that hand no argument to a shell, so text inside quotes stays
/// text: quoted braces in their arguments are not expanded by anything.
/// `curl` is not here (it expands braces in a URL itself, "URL globbing",
/// curl(1)), nor `find`, `xargs`, `ssh`, `watch` or any wrapper.
const TEXT_PROGRAMS: &[&str] = &["echo", "printf", "grep", "egrep", "fgrep", "rg", "jq"];
/// git subcommands that take a message or a revision and run no command
/// string (`rebase -x`, `bisect run`, `submodule foreach` and
/// `filter-branch` do).
const TEXT_GIT: &[&str] = &["commit", "log", "show", "diff", "tag"];

/// Whether a step 7b token that the folded text holds is plain text there
/// (E1-5), so it need not ask. `plain` says the input was ASCII before the
/// fold: a typographic quote folds to an ASCII one and is no quote to the
/// shell. Two tokens only:
///
/// - `{` and `}`: every one sits inside single or double quotes, all quotes
///   closed, and every simple command is one of `TEXT_PROGRAMS` or a
///   `TEXT_GIT` git subcommand, named plainly as its first word. bash and
///   zsh expand braces only outside quotes (bash(1), Brace Expansion), and
///   none of these programs reads an argument as shell text.
/// - `~`: every one follows a letter or digit and is followed by a digit,
///   `^`, `.`, a space, a quote, `)`, `;`, `&`, `|` or the end (`HEAD~1`,
///   `main~`). The shell expands a tilde only at a word's start, or after
///   `:` or `=` in an assignment (bash(1), Tilde Expansion); zsh's
///   EXTENDED_GLOB reads `x~y` as a pattern, which a digit or an end after
///   the tilde is not worth an ask for: both sides are on the line.
pub fn token_is_text(folded: &str, token: &str, plain: bool) -> bool {
    if !plain {
        return false;
    }
    let chars: Vec<char> = folded.chars().collect();
    match token {
        "~" => chars.iter().enumerate().all(|(i, c)| {
            if *c != '~' {
                return true;
            }
            let before = i
                .checked_sub(1)
                .and_then(|j| chars.get(j))
                .is_some_and(|p| p.is_ascii_lowercase() || p.is_ascii_digit());
            let after = chars.get(i + 1).is_none_or(|n| {
                n.is_ascii_digit()
                    || matches!(
                        n,
                        '^' | '.' | ' ' | '\t' | '\n' | '\'' | '"' | ')' | ';' | '&' | '|'
                    )
            });
            before && after
        }),
        "{" | "}" => {
            // A `#` starts a comment for the shell and for `commands`, and a
            // quote inside the comment would open one for the scan below
            // only (eval pass 1's review, E1R-1: `echo hi # '` on one line
            // hid an unquoted brace on the next). No `#` at all, then.
            if folded.contains('#') {
                return false;
            }
            let mut quote: Option<char> = None;
            for c in &chars {
                match quote {
                    Some(q) if *c == q => quote = None,
                    Some(_) => {}
                    None if *c == '\'' || *c == '"' => quote = Some(*c),
                    None if *c == '{' || *c == '}' => return false,
                    None => {}
                }
            }
            if quote.is_some() {
                return false;
            }
            let cmds = commands(folded);
            !cmds.is_empty()
                && cmds.iter().all(|w| {
                    let head = w[0].as_str();
                    TEXT_PROGRAMS.contains(&head)
                        || (head == "git"
                            && w.get(1).is_some_and(|s| TEXT_GIT.contains(&s.as_str())))
                })
        }
        _ => false,
    }
}

// --- A program read from input (contract section 4, step 7b; E0's R-E0-1) --

/// What feeds a simple command's standard input, as the line shows it.
#[derive(Clone, Copy, Default)]
struct Feed {
    /// After `|` or `|&` (not `||`).
    piped: bool,
    /// `<<<`: a here-string, which the splitter keeps as one quoted word.
    here_string: bool,
    /// `<<` or `<<-`: a here-document, whose lines follow as lines.
    here_doc: bool,
    /// `<(`: a process substitution as an operand or input.
    process: bool,
}

impl Feed {
    /// A command fed either way is fed.
    fn or(self, o: Feed) -> Feed {
        Feed {
            piped: self.piped || o.piped,
            here_string: self.here_string || o.here_string,
            here_doc: self.here_doc || o.here_doc,
            process: self.process || o.process,
        }
    }
}

/// Words that open a compound command whose inner commands share the input
/// it was given (`curl x | if true; then sh; fi`), and the words that close
/// one (integration w6's re-review, W6C-R1).
const OPENERS: &[&str] = &["if", "while", "until", "for", "case", "select"];
const CLOSERS: &[&str] = &["fi", "done", "esac"];
/// Reserved words a simple command may start with before its program:
/// `then sh` runs `sh`.
const RESERVED: &[&str] = &[
    "if", "then", "else", "elif", "do", "while", "until", "!", "{", "coproc",
];

/// An open `(`: a subshell or group whose commands share `Feed`, or a
/// process substitution inside a command, with that command's words and
/// feed so far.
enum Frame {
    Group(Feed),
    Process(Vec<String>, Feed),
}

/// The splitter's state for [`fed_commands`].
struct Split {
    out: Vec<(Vec<String>, Feed)>,
    words: Vec<String>,
    word: String,
    in_word: bool,
    skip_next: bool,
    feed: Feed,
    /// What the whole text is fed (the outer command's feed for a `-c`,
    /// `env -S` or `eval` string, W6C-R1).
    base: Feed,
    frames: Vec<Frame>,
    compounds: Vec<Feed>,
}

impl Split {
    fn end_word(&mut self) {
        if self.in_word {
            if self.skip_next {
                self.skip_next = false;
            } else {
                self.words.push(std::mem::take(&mut self.word));
            }
        }
        self.word.clear();
        self.in_word = false;
    }

    /// The feed every command inside the open groups and compounds shares.
    fn shared(&self) -> Feed {
        let mut f = self.base;
        for fr in &self.frames {
            if let Frame::Group(g) = fr {
                f = f.or(*g);
            }
        }
        for c in &self.compounds {
            f = f.or(*c);
        }
        f
    }

    fn end_command(&mut self, piped_next: bool) {
        self.end_word();
        if !self.words.is_empty() {
            let first = self
                .words
                .iter()
                .map(String::as_str)
                .find(|w| !matches!(*w, "!" | "{" | "then" | "else" | "do"))
                .unwrap_or("");
            if CLOSERS.contains(&self.words[0].as_str()) {
                self.compounds.pop();
            } else if OPENERS.contains(&first) {
                self.compounds.push(self.feed);
            }
            self.out.push((std::mem::take(&mut self.words), self.feed));
        }
        self.skip_next = false;
        let shared = self.shared();
        self.feed = if piped_next {
            Feed {
                piped: true,
                ..Feed::default()
            }
            .or(shared)
        } else {
            shared
        };
    }
}

/// Simple commands of folded shell text with what feeds each: the same
/// splitting as `installs::parse::commands` (quotes, `#`, separators, a
/// redirect's target dropped), keeping the pipe and redirect forms it drops.
/// A subshell or compound command right after a pipe passes the pipe's input
/// to every command inside it, and a process substitution feeds the command
/// it sits in, before or after its program word (W6C-R1).
fn fed_commands(text: &str, base: Feed) -> Vec<(Vec<String>, Feed)> {
    // Here-document bodies split on their own (`crate::shell_text`, G6
    // part 0); the operator stays on its line, so the command it feeds keeps
    // its `here_doc` mark.
    crate::shell_text::segments(text)
        .iter()
        .flat_map(|seg| fed_commands_in(seg, base))
        .collect()
}

fn fed_commands_in(text: &str, base: Feed) -> Vec<(Vec<String>, Feed)> {
    let chars: Vec<char> = text.chars().collect();
    let mut s = Split {
        out: Vec::new(),
        words: Vec::new(),
        word: String::new(),
        in_word: false,
        skip_next: false,
        feed: base,
        base,
        frames: Vec::new(),
        compounds: Vec::new(),
    };
    let mut quote: Option<char> = None;
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else if q == '"'
                && ch == '\\'
                && matches!(chars.get(i + 1), Some('$' | '`' | '"' | '\\' | '\n'))
            {
                if chars[i + 1] != '\n' {
                    s.word.push(chars[i + 1]);
                }
                i += 2;
                continue;
            } else {
                s.word.push(ch);
            }
            i += 1;
            continue;
        }
        match ch {
            '\\' => {
                match chars.get(i + 1) {
                    Some('\n') => {}
                    Some(&next) => {
                        s.word.push(next);
                        s.in_word = true;
                    }
                    None => {
                        s.word.push('\\');
                        s.in_word = true;
                    }
                }
                i += 2;
                continue;
            }
            '\'' | '"' => {
                quote = Some(ch);
                s.in_word = true;
            }
            '#' if !s.in_word => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                s.end_command(false);
                continue;
            }
            '|' => {
                // `||` is a list operator; `|` and `|&` pipe.
                let or = chars.get(i + 1) == Some(&'|');
                if or || chars.get(i + 1) == Some(&'&') {
                    i += 1;
                }
                s.end_command(!or);
            }
            // A subshell or group: right after a pipe it takes the pipe's
            // input (`curl x | (true; sh)`; W6C-S2, W6C-R1).
            '(' => {
                if s.words.is_empty() && !s.in_word {
                    let f = s.feed;
                    s.frames.push(Frame::Group(f));
                } else {
                    s.end_command(false);
                    s.frames.push(Frame::Group(Feed::default()));
                    s.feed = s.shared();
                }
            }
            ')' => {
                s.end_command(false);
                match s.frames.pop() {
                    // The command a process substitution sat in goes on,
                    // fed by it (`< <(curl x) sh`, `bash <(curl x)`).
                    Some(Frame::Process(words, feed)) => {
                        s.words = words;
                        s.feed = Feed {
                            process: true,
                            ..feed
                        };
                    }
                    _ => s.feed = s.shared(),
                }
            }
            ';' | '&' | '\n' | '\r' => s.end_command(false),
            '<' | '>' => {
                if s.in_word && !s.word.is_empty() && s.word.chars().all(|c| c.is_ascii_digit()) {
                    s.word.clear();
                    s.in_word = false;
                }
                s.end_word();
                if ch == '<' && chars.get(i + 1) == Some(&'(') {
                    // `<(` opens a command of its own; the command around it
                    // is held until its `)`.
                    let words = std::mem::take(&mut s.words);
                    let feed = s.feed;
                    s.frames.push(Frame::Process(words, feed));
                    s.feed = s.shared();
                    s.skip_next = false;
                    i += 2;
                    continue;
                }
                if ch == '<' {
                    let run = chars[i..].iter().take_while(|c| **c == '<').count();
                    match run {
                        2 => s.feed.here_doc = true,
                        n if n >= 3 => s.feed.here_string = true,
                        _ => {}
                    }
                }
                while i + 1 < chars.len() && matches!(chars[i + 1], '>' | '<' | '&' | '|' | '-') {
                    i += 1;
                }
                s.skip_next = true;
            }
            ' ' | '\t' | '\u{b}' | '\u{c}' => s.end_word(),
            _ => {
                s.word.push(ch);
                s.in_word = true;
            }
        }
        i += 1;
    }
    s.end_word();
    if !s.words.is_empty() {
        let (w, f) = (std::mem::take(&mut s.words), s.feed);
        s.out.push((w, f));
    }
    s.out
}

/// Interpreters that run a program from their input when the line gives
/// none (OpenMoat 0.19.0's `pipe-to-shell`, `policies/default-v1.yaml:258-
/// 270`: `{python*,node,perl,ruby,php,deno,bun,pwsh}`).
fn interpreter(base: &str) -> bool {
    // OpenMoat's `python*`: `python3.12`, `python3-dbg`, `pypy3` (W6C-S2).
    python(base)
        || pwsh(base)
        || powershell(base)
        || matches!(
            base,
            "node" | "nodejs" | "perl" | "ruby" | "php" | "deno" | "bun"
        )
}

/// pwsh by name: `pwsh`, and the channel builds that install beside it as
/// `pwsh-preview` and `pwsh-lts` (review W6F-8).
fn pwsh(base: &str) -> bool {
    base == "pwsh" || base.starts_with("pwsh-")
}

/// `powershell` by name: Windows PowerShell 5.1 on Windows, and pwsh 7 where
/// the PowerShell snap installs it as `powershell` and `powershell-preview`
/// (`PowerShell/PowerShell-Snap`, `stable/snap/snapcraft.yaml`, whose wrapper
/// execs pwsh; review W6G-1, W6G-2). Read with both switch tables.
fn powershell(base: &str) -> bool {
    base == "powershell" || base.starts_with("powershell-")
}

/// A Python by name: `python*` and `pypy*`.
fn python(base: &str) -> bool {
    base.starts_with("python") || base.starts_with("pypy")
}

/// Paths a program reads its own standard input through, read lexically as
/// the kernel resolves them: `//`, `/./` and `..` (`/dev/../dev/stdin`),
/// and under `/proc/self/root` (W6C-S2, W6C-R2). A relative path whose last
/// part is `stdin` or `fd/0` counts too, since a `cd` may have put it under
/// `/dev` (`cd /dev && bash ./stdin`).
fn stdin_path(w: &str) -> bool {
    if w == "-" {
        return true;
    }
    let abs = w.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for p in w.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            x => parts.push(x),
        }
    }
    if !abs {
        return parts.last() == Some(&"stdin") || parts.ends_with(&["fd", "0"]);
    }
    let mut rest: &[&str] = &parts;
    while rest.len() > 3
        && rest[0] == "proc"
        && matches!(rest[1], "self" | "thread-self")
        && rest[2] == "root"
    {
        rest = &rest[3..];
    }
    matches!(
        rest,
        ["dev", "stdin"]
            | ["dev", "fd", "0"]
            | ["proc", "self", "fd", "0"]
            | ["proc", "thread-self", "fd", "0"]
    )
}

/// What a PowerShell switch does with the words after it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pwsh {
    Flag,
    Value,
    /// `-command`, `-commandwithargs`, `-encodedcommand`: the program is the
    /// next word, or the input when that word is `-`.
    Command,
    /// `-file`: the script is the next word, or the input for `-`.
    File,
    /// A server mode (`-servermode`, `-sshservermode` and the rest): pwsh
    /// runs the commands a client sends it, so it is read as fed (W6F-5).
    Serve,
}

/// pwsh's switches in the order its parser tries them, each with the
/// shortest form it takes (PowerShell `v7.6.10`, `16ac95d`,
/// `CommandLineParameterParser.cs:914-1290`; `MatchSwitch` at `:798-806`
/// takes a word at least the shortest form's length that the full name
/// starts with, and the first match wins). `-version` stops the parse and
/// `-help` aborts the start; both are read as flags here, which only reads
/// more as fed (review W6C-R4, note BD).
const PWSH: &[(&str, &str, Pwsh)] = &[
    ("version", "v", Pwsh::Flag),
    ("help", "h", Pwsh::Flag),
    ("?", "?", Pwsh::Flag),
    ("login", "l", Pwsh::Flag),
    ("noexit", "noe", Pwsh::Flag),
    ("noprofile", "nop", Pwsh::Flag),
    ("nologo", "nol", Pwsh::Flag),
    ("noninteractive", "noni", Pwsh::Flag),
    ("socketservermode", "so", Pwsh::Serve),
    ("v2socketservermode", "v2so", Pwsh::Serve),
    ("servermode", "s", Pwsh::Serve),
    ("namedpipeservermode", "nam", Pwsh::Serve),
    ("sshservermode", "sshs", Pwsh::Serve),
    ("noprofileloadtime", "noprofileloadtime", Pwsh::Flag),
    ("interactive", "i", Pwsh::Flag),
    ("configurationfile", "configurationfile", Pwsh::Value),
    ("configurationname", "config", Pwsh::Value),
    ("custompipename", "cus", Pwsh::Value),
    ("commandwithargs", "commandwithargs", Pwsh::Command),
    ("cwa", "cwa", Pwsh::Command),
    ("command", "c", Pwsh::Command),
    ("windowstyle", "w", Pwsh::Value),
    ("file", "f", Pwsh::File),
    ("isswait", "isswait", Pwsh::Flag),
    ("outputformat", "o", Pwsh::Value),
    ("of", "o", Pwsh::Value),
    ("inputformat", "inp", Pwsh::Value),
    ("if", "if", Pwsh::Value),
    ("executionpolicy", "ex", Pwsh::Value),
    ("ep", "ep", Pwsh::Value),
    ("encodedcommand", "e", Pwsh::Command),
    ("ec", "e", Pwsh::Command),
    ("encodedarguments", "encodeda", Pwsh::Value),
    ("ea", "ea", Pwsh::Value),
    ("settingsfile", "settings", Pwsh::Value),
    ("sta", "sta", Pwsh::Flag),
    ("mta", "mta", Pwsh::Flag),
    ("workingdirectory", "wo", Pwsh::Value),
    ("wd", "wd", Pwsh::Value),
    (
        "removeworkingdirectorytrailingcharacter",
        "removeworkingdirectorytrailingcharacter",
        Pwsh::Flag,
    ),
    ("token", "to", Pwsh::Value),
    ("utctimestamp", "utc", Pwsh::Value),
];

/// Windows PowerShell 5.1's switches (`about_PowerShell_exe`'s syntax; its
/// source is not public, so how it takes a prefix is inferred). Read so that
/// more reads as fed: the program kinds first, then the rest, any prefix;
/// its hidden `-servermode` before `-sta`, and a switch it does not list is
/// skipped as a flag (review W6F-4).
const POWERSHELL: &[(&str, &str, Pwsh)] = &[
    ("command", "c", Pwsh::Command),
    ("encodedcommand", "e", Pwsh::Command),
    ("ec", "ec", Pwsh::Command),
    ("file", "f", Pwsh::File),
    ("psconsolefile", "p", Pwsh::Value),
    ("version", "v", Pwsh::Value),
    ("inputformat", "i", Pwsh::Value),
    ("outputformat", "o", Pwsh::Value),
    ("windowstyle", "w", Pwsh::Value),
    ("encodedarguments", "e", Pwsh::Value),
    ("ea", "ea", Pwsh::Value),
    ("configurationname", "c", Pwsh::Value),
    ("executionpolicy", "e", Pwsh::Value),
    ("ep", "ep", Pwsh::Value),
    ("nologo", "n", Pwsh::Flag),
    ("noexit", "n", Pwsh::Flag),
    ("servermode", "s", Pwsh::Serve),
    ("sta", "s", Pwsh::Flag),
    ("mta", "m", Pwsh::Flag),
    ("noprofile", "n", Pwsh::Flag),
    ("noninteractive", "n", Pwsh::Flag),
];

/// Does pwsh (or Windows PowerShell) read its program from its input? A
/// switch starts with a dash (`-`, U+2013, U+2014 or U+2015) or `/`, on
/// every system, and a doubled dash is dropped (`--command`; derm drops a
/// doubled `/` too, which pwsh does not, and which only reads more as fed);
/// the first word that is no switch, or a switch it does not know, is the
/// script (PowerShell `v7.6.10` `GetSwitchKey`, `:710-738`; `IsDash`,
/// `CharTraits.cs:255-261`). `-command -` and `-file -` read the input
/// (`:1414-1425`, `:1587-1600`), and so does a line with neither.
fn pwsh_reads_input(program: &str, args: &[String]) -> bool {
    if powershell(program) {
        return table_reads_input(POWERSHELL, true, args) || table_reads_input(PWSH, false, args);
    }
    table_reads_input(PWSH, false, args)
}

/// One switch table's reading of the words; `skip_unknown` reads a switch the
/// table does not list as a flag (Windows PowerShell, W6F-4) instead of as
/// the script (pwsh).
fn table_reads_input(table: &[(&str, &str, Pwsh)], skip_unknown: bool, args: &[String]) -> bool {
    let dash = |c: char| matches!(c, '-' | '\u{2013}' | '\u{2014}' | '\u{2015}');
    let mut i = 0;
    while i < args.len() {
        let w = args[i].trim();
        let Some(first) = w.chars().next().filter(|c| dash(*c) || *c == '/') else {
            return stdin_path(w);
        };
        let mut key = &w[first.len_utf8()..];
        if key.starts_with(first) {
            key = &key[first.len_utf8()..];
        }
        let kind = table
            .iter()
            .find(|(full, shortest, _)| key.len() >= shortest.len() && full.starts_with(key))
            .map(|(_, _, k)| *k);
        match kind {
            Some(Pwsh::Flag) => i += 1,
            Some(Pwsh::Value) => i += 2,
            Some(Pwsh::Command) | Some(Pwsh::File) => {
                return args.get(i + 1).is_some_and(|v| stdin_path(v.trim()));
            }
            Some(Pwsh::Serve) => return true,
            None if skip_unknown => i += 1,
            None => return stdin_path(w),
        }
    }
    true
}

/// Does `program`, run with `args`, read its program from its input? A shell
/// does with `-s`, a stdin path, or no operand and no `-c`; `source` and `.`
/// with a stdin path or no operand; an interpreter with a stdin path, or no
/// operand and none of its program flags. Folded text is lowercase, so
/// `-E` reads as `-e` and `-X` as `-x`; where that joins a valued flag and
/// one that takes none, it is read as valued, which only reads more as fed.
fn reads_its_input(program: &str, args: &[String]) -> bool {
    if pwsh(program) || powershell(program) {
        return pwsh_reads_input(program, args);
    }
    let shell = SHELLS.contains(&program);
    let source = matches!(program, "source" | ".");
    // (letters that put the program on the line, short flags that take a
    // value, long flags that put the program on the line, long flags that
    // take a value)
    let (program_letters, valued_letters, program_long, valued_long): (
        &str,
        &str,
        &[&str],
        &[&str],
    ) = if shell {
        ("c", "o", &[], &["--rcfile", "--init-file"])
    } else if source {
        ("", "", &[], &[])
    } else if python(program) {
        ("cm", "wx", &[], &["--check-hash-based-pycs"])
    } else if matches!(program, "node" | "nodejs" | "bun") {
        (
            "ep",
            "rc",
            &["--eval", "--print"],
            &[
                "--require",
                "--import",
                "--loader",
                "--experimental-loader",
                "--conditions",
                "--input-type",
                "--title",
            ],
        )
    } else if program == "perl" {
        ("e", "", &[], &[])
    } else if program == "ruby" {
        ("e", "ric", &[], &[])
    } else if program == "php" {
        ("rf", "cdz", &[], &[])
    } else {
        ("", "", &[], &[])
    };
    let mut i = 0;
    let mut operands: Vec<&str> = Vec::new();
    while i < args.len() {
        let w = args[i].as_str();
        if w == "--" {
            operands.extend(args[i + 1..].iter().map(String::as_str));
            break;
        }
        let flag =
            (w.starts_with('-') && w.len() > 1) || (shell && w.starts_with('+') && w.len() > 1);
        if !flag {
            operands.push(w);
            i += 1;
            continue;
        }
        let name = w.split('=').next().unwrap_or(w);
        if program_long.contains(&name) {
            return false;
        }
        if valued_long.contains(&name) {
            i += if w.contains('=') { 1 } else { 2 };
            continue;
        }
        if w.starts_with("--") {
            i += 1;
            continue;
        }
        let letters = &w[1..];
        if shell && letters.contains('s') && w.starts_with('-') {
            return true;
        }
        if letters.chars().any(|c| program_letters.contains(c)) {
            return false;
        }
        // A short flag that takes a value consumes the next word unless
        // the value is attached (`-oerrexit` reads as one word).
        if letters.len() == 1 && valued_letters.contains(letters) {
            i += 2;
            continue;
        }
        i += 1;
    }
    match operands.first() {
        None => true,
        Some(first) => {
            if stdin_path(first) {
                return true;
            }
            // deno and bun name a subcommand first: `deno run -`, bare
            // `deno run` with nothing after it.
            if matches!(program, "deno" | "bun") && *first == "run" {
                return operands.get(1).is_none_or(|w| stdin_path(w));
            }
            false
        }
    }
}

/// The program name of a shell or interpreter in folded shell text that
/// reads its program from its input, fed by a pipe, a here-string, a process
/// substitution or xargs, or (an interpreter only) a here-document; `None`
/// when there is none. A shell's here-document is not counted: its lines are
/// on the line, and the matcher reads them as commands. Read as written and
/// with every backslash removed, inside `-c`, `eval` and `env -S` strings to
/// the same depth as the command rules (E0's R-E0-1; OpenMoat 0.19.0's
/// `pipe-to-shell` and `opaque-code`'s `<shell> @stdin`, read in
/// `src/shell/tests/stdin.rs`).
///
/// Permission: running downloaded code (`docs/permissions.md`), with the
/// package-install check in `installs/`.
pub fn stdin_program(folded: &str) -> Option<String> {
    let plain = folded.replace('\\', "");
    for text in [folded, plain.as_str()] {
        let text = text.replace('`', "\n");
        if let Some(p) = stdin_walk(&text, 0, Feed::default()) {
            return Some(p);
        }
        // G6R10-b4: a pipe, here-string or here-document into a function the
        // line defines (`f() ( sh ); cat x.sh | f`): its body may read its
        // input as a program.
        let names = function_names(&text);
        if !names.is_empty() {
            for (words, feed) in fed_commands(&text, Feed::default()) {
                let fed = feed.piped || feed.here_string || feed.here_doc || feed.process;
                if fed && words.first().is_some_and(|w| names.contains(w)) {
                    return Some(words[0].clone());
                }
            }
        }
    }
    None
}

/// The names of the shell functions the text defines: `name()`,
/// `name ()` and `function name`.
fn function_names(text: &str) -> Vec<String> {
    let words: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|'))
        .filter(|w| !w.is_empty())
        .collect();
    let mut out = Vec::new();
    for (i, w) in words.iter().enumerate() {
        // `f()`, and `f()(sh)` written as one word (G6R11-b5).
        if let Some(n) = w.find("()").map(|k| &w[..k]).filter(|n| !n.is_empty()) {
            out.push(n.to_string());
        } else if *w == "()" && i > 0 {
            out.push(words[i - 1].to_string());
        } else if *w == "function" {
            if let Some(n) = words.get(i + 1) {
                out.push(n.trim_end_matches("()").to_string());
            }
        }
    }
    out
}

/// `base` is what feeds the whole text: a `-c`, `env -S` or `eval` string
/// is read by commands that take the outer command's input (W6C-R1).
fn stdin_walk(text: &str, depth: usize, base: Feed) -> Option<String> {
    if depth > MAX_DEPTH {
        crate::bound::hit();
        return None;
    }
    for (words, feed) in fed_commands(text, base) {
        if let Some(p) = stdin_read(&words, feed, depth) {
            return Some(p);
        }
    }
    None
}

/// The words xargs fills from its input in a command it runs: `-I x`,
/// `-ix`, `-i` (`{}`), `--replace[=x]`; `{}` always, which only asks more.
fn xargs_tokens(args: &[String]) -> Vec<String> {
    let mut out = vec!["{}".to_string()];
    let mut i = 0;
    while i < args.len() {
        let w = args[i].as_str();
        if !w.starts_with('-') {
            break;
        }
        if w == "-i" || w == "--replace" {
            // `{}` is already there.
        } else if w == "-I" || w == "-i" {
            if let Some(v) = args.get(i + 1) {
                out.push(v.clone());
            }
            i += 1;
        } else if let Some(v) = w.strip_prefix("--replace=") {
            out.push(v.to_string());
        } else if let Some(v) = w.strip_prefix("-I").or_else(|| w.strip_prefix("-i")) {
            if !v.is_empty() {
                out.push(v.to_string());
            }
        }
        i += 1;
    }
    out.retain(|t| !t.is_empty());
    out
}

fn stdin_read(input: &[String], feed: Feed, depth: usize) -> Option<String> {
    let mut words: Vec<String> = input.to_vec();
    // `Some(tokens)` behind xargs or parallel: the words it fills from its
    // input in the command it runs.
    let mut xargs: Option<Vec<String>> = None;
    for _ in 0..16 {
        while words
            .first()
            .is_some_and(|w| is_assignment(w) || RESERVED.contains(&w.as_str()))
        {
            words.remove(0);
        }
        let first = words.first()?;
        let head = command_base(first).to_string();
        let rest: Vec<String> = words[1..].to_vec();
        if head == "env" {
            if let Some(i) = rest.iter().position(|w| {
                w == "-s" || w == "--split-string" || w.starts_with("--split-string=")
            }) {
                let s = match rest[i].strip_prefix("--split-string=") {
                    Some(v) => Some(v.to_string()),
                    None => rest.get(i + 1).cloned(),
                };
                return s.and_then(|s| stdin_walk(&s, depth + 1, feed));
            }
        }
        if head == "eval" {
            return stdin_walk(&rest.join(" "), depth + 1, feed);
        }
        // `machinectl [options] shell [machine] [program]` with no program, or
        // with a shell or interpreter as the program, runs a shell on the
        // input (machinectl(1); G6R8-4, G6R9-4). Option values are skipped;
        // the fold reads `-M` as `-m`, `-E` as `-e`.
        if head == "machinectl" {
            let valued = |w: &str| {
                matches!(
                    w,
                    "-m" | "--machine"
                        | "-e"
                        | "--setenv"
                        | "--uid"
                        | "-h"
                        | "--host"
                        | "-p"
                        | "--property"
                        | "-o"
                        | "--output"
                        | "-n"
                        | "--lines"
                )
            };
            let mut words: Vec<&str> = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                let w = rest[i].as_str();
                // A short cluster ending in a letter that takes a value
                // (`-qM host`; G6R10-b6).
                let cluster = w.starts_with('-')
                    && !w.starts_with("--")
                    && w.len() > 2
                    && w.ends_with(['m', 'e', 'h', 'p', 'o', 'n']);
                if valued(w) || cluster {
                    i += 2;
                    continue;
                }
                if !w.starts_with('-') {
                    words.push(w);
                }
                i += 1;
            }
            if words.first() == Some(&"shell") {
                let fed = feed.piped || feed.here_string || feed.here_doc || feed.process;
                let runs_shell = words.len() <= 2
                    || words.get(2).is_some_and(|p| {
                        let b = command_base(p);
                        // A wrapper as the program runs one too (G6R10-b6).
                        SHELLS.contains(&b) || interpreter(b) || WRAPPERS.contains(&b)
                    });
                if fed && runs_shell {
                    return Some(head);
                }
            }
        }
        let program = SHELLS.contains(&head.as_str())
            || matches!(head.as_str(), "source" | ".")
            || interpreter(&head);
        if program {
            if SHELLS.contains(&head.as_str()) {
                // Behind xargs or parallel a shell's `-c` takes its string
                // from the input when the line gives none, or when the
                // string holds a word the input fills (`xargs -i% sh -c %`;
                // W6C-S2); a fixed string only gets the input as arguments
                // (W6C-R5).
                if let Some(tokens) = &xargs {
                    if has_c_flag(&rest) {
                        match shell_command_string(&rest) {
                            None => return Some(head),
                            Some(c) if tokens.iter().any(|t| c.contains(t.as_str())) => {
                                return Some(head)
                            }
                            Some(_) => {}
                        }
                    }
                }
                if let Some(c) = shell_command_string(&rest) {
                    return stdin_walk(&c, depth + 1, feed);
                }
            }
            let shellish =
                SHELLS.contains(&head.as_str()) || matches!(head.as_str(), "source" | ".");
            let fed = feed.piped
                || feed.here_string
                || feed.process
                || xargs.is_some()
                || (feed.here_doc && !shellish);
            return (fed && reads_its_input(&head, &rest)).then_some(head);
        }
        // `su -c`, `script -c`, `flock -c`, `runuser -c`: a shell's string
        // (G6R5-4), read with its own pipes.
        if matches!(head.as_str(), "su" | "script" | "flock" | "runuser" | "sg") {
            let strings = if head == "sg" {
                sg_strings(&rest)
            } else {
                c_strings(&head, &rest)
            };
            // The string's shell reads the same input as su does: `echo id
            // | su -c sh` runs `id` (G6R6-2).
            for v in &strings {
                if let Some(p) = stdin_walk(v, depth + 1, feed) {
                    return Some(p);
                }
            }
            // With no command su and script start a shell, and sg with only
            // a group does, on the same input (`echo id | su`).
            let fed = feed.piped || feed.here_string || feed.here_doc || feed.process;
            let shell_on_input = match head.as_str() {
                "su" | "script" => strings.is_empty(),
                // Without `-u` runuser works as su (runuser(1); G6R7-3).
                "runuser" => {
                    strings.is_empty()
                        && !rest
                            .iter()
                            .any(|w| w.starts_with("-u") || w.starts_with("--u"))
                }
                "sg" => strings.len() <= 1,
                _ => false,
            };
            if fed && shell_on_input {
                return Some(head);
            }
            if matches!(head.as_str(), "su" | "script" | "sg") {
                return None;
            }
        }
        if head == "parallel" {
            // GNU parallel runs each input line as a command when its line
            // names none, and runs its command words and `:::` arguments
            // through a shell (GNU parallel 20231122, run; W6C-R3).
            let fed = feed.piped || feed.here_string || feed.process;
            let command = rest
                .iter()
                .take_while(|w| *w != ":::" && *w != "::::")
                .any(|w| !w.starts_with('-') && !w.chars().all(|c| c.is_ascii_digit()));
            if fed && !command && !rest.iter().any(|w| w == ":::" || w == "::::") {
                return Some(head);
            }
            for w in rest.iter().filter(|w| !w.starts_with('-')) {
                if let Some(p) = stdin_walk(w, depth + 1, Feed::default()) {
                    return Some(p);
                }
            }
        }
        if !WRAPPERS.contains(&head.as_str()) {
            return None;
        }
        // `systemd-run -S`/`--shell` starts a shell (systemd-run(1); the fold
        // reads `-S` as `-s`; G6R9-8).
        if head == "systemd-run" {
            let fed = feed.piped || feed.here_string || feed.here_doc || feed.process;
            if fed
                && rest.iter().any(|w| {
                    (w.starts_with('-') && !w.starts_with("--") && w.contains('s'))
                        || (w.len() >= 4 && "--shell".starts_with(w.as_str()))
                })
            {
                return Some(head);
            }
        }
        // `sudo -s`, `sudo -i` (and doas) with no command start a shell on
        // the same input (sudo(8)); `run0` and `pkexec` with no command run the
        // user's shell by themselves (run0(1), pkexec(1); G6R8-4). Research
        // note CP item 3. A named file on the input is read as a script
        // operand instead, which the taint step decides.
        if matches!(head.as_str(), "sudo" | "doas" | "run0" | "pkexec") {
            let fed = feed.piped || feed.here_string || feed.here_doc || feed.process;
            let mut shell = matches!(head.as_str(), "run0" | "pkexec");
            let mut command = false;
            let mut i = 0;
            while i < rest.len() {
                let w = rest[i].as_str();
                let value_next = rest.get(i + 1).is_some_and(|n| !n.starts_with('-'));
                // Any prefix getopt_long takes (`--she`, `--logi`; G6R9-7).
                if w.len() >= 4 && ("--shell".starts_with(w) || "--login".starts_with(w)) {
                    shell = true;
                } else if w.starts_with("--") {
                    // A long option's value, when not after `=`, may be the
                    // next word; reading it so can only ask more.
                    if !w.contains('=') && value_next {
                        i += 1;
                    }
                } else if let Some(letters) = w.strip_prefix('-') {
                    shell |= letters.contains('s') || letters.contains('i');
                    // Options that take a value, in folded text: `-H` reads
                    // as `-h`, `-C` as `-c`, `-D` as `-d`, `-P` as `-p`
                    // (G6R8-3). A value never starts with `-`.
                    if letters.ends_with(['u', 'g', 'c', 'd', 'h', 'p', 'r', 't', 'a'])
                        && value_next
                    {
                        i += 1;
                    }
                } else {
                    command = true;
                    break;
                }
                i += 1;
            }
            if fed && shell && !command {
                return Some(head);
            }
        }
        if head == "xargs" {
            xargs = Some(xargs_tokens(&rest));
        } else if head == "parallel" {
            xargs = Some(vec!["{".to_string()]);
        }
        let next = rest.iter().position(|w| {
            let b = command_base(w);
            !is_assignment(w)
                && (WRAPPERS.contains(&b)
                    || SHELLS.contains(&b)
                    || interpreter(b)
                    || matches!(b, "source" | "." | "eval" | "su" | "script" | "sg"))
        })?;
        words = rest[next..].to_vec();
    }
    None
}

/// Does a shell's argument list hold `-c` among its flags (`-c`, `-ec`)?
/// The values of `-o`, `+o`, `--rcfile` and `--init-file` are skipped, as
/// [`shell_command_string`] skips them (W6C-R3).
fn has_c_flag(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let w = args[i].as_str();
        if w == "--" || !(w.starts_with('-') || w.starts_with('+')) {
            return false;
        }
        if matches!(w, "-o" | "+o" | "-O" | "+O" | "--rcfile" | "--init-file") {
            i += 2;
            continue;
        }
        if w.starts_with('-') && !w.starts_with("--") && w[1..].contains('c') {
            return true;
        }
        i += 1;
    }
    false
}

/// Does a command's flag word meet a rule's flag word? `-f` also meets `-fu`.
fn flag_meets(word: &str, flag: &str) -> bool {
    if word == flag
        || word
            .strip_prefix(flag)
            .is_some_and(|rest| rest.starts_with('='))
    {
        return true;
    }
    // A long flag also meets a prefix of it of two letters or more (`--forc`,
    // `--ha`): git and others take an unambiguous prefix (integration w5's
    // close, review W5-S4). Reading more only narrows more.
    if let (Some(f), Some(w)) = (flag.strip_prefix("--"), word.strip_prefix("--")) {
        let name = w.split('=').next().unwrap_or("");
        if name.len() >= 2 && f.starts_with(name) {
            return true;
        }
    }
    let short = |w: &str, min: usize| {
        w.len() > min
            && w.starts_with('-')
            && !w.starts_with("--")
            && w[1..]
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    };
    flag.len() == 2
        && short(flag, 1)
        && word.len() >= 3
        && short(word, 2)
        && word[1..].contains(&flag[1..])
}

/// Does a deny or ask rule's `command` meet one simple command?
pub fn command_narrows(rule: &[String], words: &[String]) -> bool {
    match (rule.first(), words.first()) {
        (Some(r), Some(w)) if r == w => meets(rule, 1, words, 1),
        _ => false,
    }
}

fn meets(rule: &[String], j: usize, words: &[String], i: usize) -> bool {
    let Some(want) = rule.get(j) else {
        return true;
    };
    if want.starts_with('-') {
        return words.iter().skip(i).any(|w| flag_meets(w, want)) && meets(rule, j + 1, words, i);
    }
    let mut value_allowed = false;
    for k in i..words.len() {
        let w = words[k].as_str();
        if w == want && meets(rule, j + 1, words, k + 1) {
            return true;
        }
        if w.starts_with('-') {
            value_allowed = !w.contains('=') && w != "--";
            continue;
        }
        if value_allowed {
            value_allowed = false;
            continue;
        }
        return false;
    }
    false
}

const SPACES: [char; 4] = [' ', '\t', '\u{b}', '\u{c}'];

/// Does an allow rule's `command` cover the whole folded text? Only one plain
/// simple command whose first words are the rule's, in order and exactly.
pub fn command_allows(rule: &[String], folded: &str) -> bool {
    if folded.chars().any(|c| {
        matches!(
            c,
            ';' | '&' | '|' | '(' | ')' | '<' | '>' | '`' | '\n' | '\r' | '#'
        )
    }) {
        return false;
    }
    let words: Vec<&str> = folded
        .trim_matches(SPACES)
        .split(SPACES)
        .filter(|w| !w.is_empty())
        .collect();
    words.len() >= rule.len()
        && rule.iter().zip(&words).all(|(r, w)| r == w)
        // After the rule's own words only plain operands widen: no flag and
        // no `=` (integration w5's close, review W5-S1: `git log
        // --output=<file>` wrote through a committed link into .git/config).
        && words[rule.len()..]
            .iter()
            .all(|w| !w.starts_with('-') && !w.contains('='))
}

/// The reason a command rule gives: `rule bash <words>`.
pub fn command_reason(rule: &[String]) -> String {
    format!("rule bash {}", rule.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn words_and_flags() {
        assert!(command_problem(&s(&["gh", "pr", "create"])).is_none());
        assert!(command_problem(&s(&["git", "push", "--force"])).is_none());
        assert!(command_problem(&s(&["--force"])).is_some(), "a flag first");
        assert!(command_problem(&s(&["Git"])).is_some(), "a capital");
        assert!(command_problem(&s(&["git", "$x"])).is_some(), "a dollar");
        assert!(command_problem(&s(&[])).is_some());
        assert!(command_problem(&s(&["a"; 9])).is_some());
        assert!(command_problem(&s(&["git", "---x"])).is_some());
    }

    #[test]
    fn narrowing_reads_wrappers_shells_and_global_flags() {
        let r = s(&["git", "push"]);
        let heads = ["git"];
        let hit = |t: &str| {
            head_commands(t, &heads)
                .iter()
                .any(|c| command_narrows(&r, c))
        };
        for t in [
            "git push",
            "ls && git push origin main",
            "sudo -u me git push",
            "env a=1 git push",
            "bash -c 'git push'",
            "eval git push",
            "timeout 10 git push",
            "git -c repo push",
            "/usr/bin/git push",
            "echo `git push`",
            "g\\it push",
            "x=$(git push)",
        ] {
            assert!(hit(t), "{t}");
        }
        for t in [
            "git commit -m \"push the fix\"",
            "echo git push",
            "git status",
        ] {
            assert!(!hit(t), "{t}");
        }
    }

    #[test]
    fn flags_anywhere() {
        let r = s(&["git", "push", "--force"]);
        let c = |t: &str| head_commands(t, &["git"]);
        assert!(c("git push origin main --force")
            .iter()
            .any(|w| command_narrows(&r, w)));
        assert!(!c("git push origin main")
            .iter()
            .any(|w| command_narrows(&r, w)));
        let f = s(&["git", "push", "-f"]);
        assert!(c("git push -fu origin x")
            .iter()
            .any(|w| command_narrows(&f, w)));
    }

    #[test]
    fn allow_is_exact_and_plain() {
        let r = s(&["gh", "pr", "view"]);
        assert!(command_allows(&r, "gh pr view 12"));
        assert!(!command_allows(&r, "gh pr view 12; rm -rf x"));
        assert!(!command_allows(&r, "sudo gh pr view 12"));
        assert!(!command_allows(&r, "/usr/bin/gh pr view"));
        assert!(!command_allows(&r, "gh pr view > out"));
        assert!(!command_allows(&r, "gh pr"));
    }
}
