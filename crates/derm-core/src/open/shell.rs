//! The open mode's own reading of shell text: simple commands with their
//! words, redirect targets and pipelines, substitutions read as commands of
//! their own and still kept in the word that holds them. Used where the open
//! mode must tell a read from a write (`super::later`, `super::secrets`); a
//! misreading may only add an ask, so what no command accounts for is kept by
//! the callers. Text in, no file is looked at.

use std::collections::{HashMap, HashSet};

use crate::bound;
use crate::command::{c_strings, command_base, is_assignment, SHELLS, WRAPPERS};
use crate::shell_text::{bodies, segments, Body};

/// Substitutions and groups read into, at most; deeper text stays in the word
/// that holds it, and the open mode asks ([`bound`]).
const MAX_DEPTH: usize = 12;
/// Characters of substitutions kept as text of their own, at most: one inside
/// another is kept again. Past it the open mode asks.
const MAX_NESTED: usize = 1024 * 1024;

/// What a command stands after.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Joined {
    #[default]
    Free,
    /// `&&`: it runs only when the one before did.
    And,
    /// `||`.
    Or,
}

/// One simple command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Simple {
    /// Its words with quotes removed; a substitution stays in as written.
    pub words: Vec<String>,
    /// Files its redirects write (`>`, `>>`, `>|`, `&>`, `<>`).
    pub outs: Vec<String>,
    /// Which of them it only adds to (`>>`, `&>>`), by their places.
    pub adds: Vec<usize>,
    /// Files its redirects read (`<`, `<>`).
    pub ins: Vec<String>,
    /// The here-documents it is given, by their place among the text's.
    pub docs: Vec<usize>,
    /// Commands with one number are one pipeline, in order.
    pub pipeline: usize,
    /// Inside `$(...)`, backticks, `<(...)` or `>(...)`.
    pub substituted: bool,
    /// A comment, as one command whose first word is `#`.
    pub comment: bool,
    /// How many groups and substitutions it is in.
    pub level: usize,
    pub joined: Joined,
    /// Commands with one number are joined by `&&` or a pipe alone.
    pub chain: usize,
    /// Which words are text it carries ([`carried`]).
    pub text_only: Vec<bool>,
    /// Which words are only looked at by their name ([`by_name`]).
    pub name_only: Vec<bool>,
    /// The pipelines of the groups it stands in: what it prints goes there.
    pub within: Vec<usize>,
    /// Read out of a shell's own script, which stands beside it as a word.
    pub scripted: bool,
    /// Where each word stands in the text, by characters.
    spans: Vec<(usize, usize)>,
}

impl Simple {
    /// A command of these words alone.
    pub fn of(words: &[String]) -> Simple {
        Simple {
            words: words.to_vec(),
            ..Simple::default()
        }
    }

    /// Whether what it prints reaches `later`, a command after it.
    pub fn feeds(&self, later: &Simple) -> bool {
        self.pipeline == later.pipeline || self.within.contains(&later.pipeline)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Next {
    Word,
    Out,
    Add,
    In,
    Both,
    /// A here-document's delimiter.
    Skip,
}

struct Reader {
    chars: Vec<char>,
    i: usize,
    out: Vec<Simple>,
    /// The text inside each substitution.
    nested: Vec<String>,
    pipelines: usize,
    /// The groups open now, by the pipeline each stands in.
    within: Vec<usize>,
    /// The size of every substitution read.
    held: usize,
    /// Where each here-document's operator stands.
    docs: Vec<usize>,
    chains: usize,
    /// A quote or a substitution ran to the end of the text.
    open: bool,
    /// A `)` that closes nothing.
    stray: bool,
    /// A quote inside `$'...'`.
    odd: bool,
}

/// The command being read.
struct Open {
    cmd: Simple,
    word: String,
    in_word: bool,
    next: Next,
    /// Where the word being read starts, and where it ends so far.
    span: (usize, usize),
}

impl Open {
    fn new(pipeline: usize, substituted: bool, within: &[usize]) -> Open {
        Open {
            cmd: Simple {
                pipeline,
                substituted,
                within: within.to_vec(),
                ..Simple::default()
            },
            word: String::new(),
            in_word: false,
            next: Next::Word,
            span: (0, 0),
        }
    }

    /// The reader is at character `i`.
    fn at(&mut self, i: usize) {
        self.span.1 = i;
        if !self.in_word {
            self.span.0 = i;
        }
    }

    fn end_word(&mut self) {
        if !self.in_word {
            return;
        }
        self.in_word = false;
        let w = std::mem::take(&mut self.word);
        match std::mem::replace(&mut self.next, Next::Word) {
            Next::Word => {
                self.cmd.words.push(w);
                self.cmd.spans.push(self.span);
            }
            Next::Out => self.cmd.outs.push(w),
            Next::Add => {
                self.cmd.adds.push(self.cmd.outs.len());
                self.cmd.outs.push(w);
            }
            Next::In => self.cmd.ins.push(w),
            Next::Both => {
                self.cmd.ins.push(w.clone());
                self.cmd.outs.push(w);
            }
            Next::Skip => {}
        }
    }
}

impl Reader {
    /// `chars` read whole; numbers of pipelines and chains go on from `base`.
    fn over(chars: Vec<char>, base: usize) -> Reader {
        let mut r = Reader {
            chars,
            i: 0,
            out: Vec::new(),
            nested: Vec::new(),
            pipelines: base,
            within: Vec::new(),
            held: 0,
            docs: Vec::new(),
            chains: base,
            open: false,
            stray: false,
            odd: false,
        };
        r.list(None, false, None, 0);
        r
    }

    fn peek(&self, ahead: usize) -> Option<char> {
        self.chars.get(self.i + ahead).copied()
    }

    /// Ends the command; `piped`: the next one is in the same pipeline.
    fn end(&mut self, o: &mut Open, piped: bool) {
        o.end_word();
        let next = if piped {
            o.cmd.pipeline
        } else {
            self.pipelines += 1;
            self.pipelines
        };
        let mut fresh = Open::new(next, o.cmd.substituted, &self.within);
        fresh.cmd.level = o.cmd.level;
        fresh.cmd.chain = o.cmd.chain;
        if !piped {
            self.chains += 1;
            fresh.cmd.chain = self.chains;
        }
        let done = std::mem::replace(o, fresh).cmd;
        if !(done.words.is_empty() && done.outs.is_empty() && done.ins.is_empty()) {
            self.out.push(done);
        }
    }

    /// Reads a substitution whose text starts at `self.i`, up to `closer`,
    /// and puts it, as written from `from`, into the word.
    fn substitution(&mut self, o: &mut Open, from: usize, closer: char, depth: usize) {
        let inner = self.i;
        // What it prints is part of a word, and feeds no pipeline.
        let within = std::mem::take(&mut self.within);
        self.list(Some(closer), true, None, depth + 1);
        self.within = within;
        self.open |= self.peek(0).is_none();
        let text: String = self.chars[inner..self.i.min(self.chars.len())]
            .iter()
            .collect();
        self.held += text.len();
        if self.held <= MAX_NESTED {
            self.nested.push(text);
        } else {
            bound::hit();
        }
        self.i = (self.i + 1).min(self.chars.len());
        o.word.extend(&self.chars[from..self.i]);
        o.in_word = true;
    }

    /// Commands up to `closer` (left at it) or the end.
    fn list(&mut self, closer: Option<char>, sub: bool, pipeline: Option<usize>, depth: usize) {
        let first = pipeline.unwrap_or_else(|| {
            self.pipelines += 1;
            self.pipelines
        });
        if depth >= MAX_DEPTH {
            bound::hit();
        }
        let mut o = Open::new(first, sub, &self.within);
        self.chains += 1;
        o.cmd.level = depth;
        o.cmd.chain = self.chains;
        while let Some(ch) = self.peek(0) {
            o.at(self.i);
            if Some(ch) == closer {
                break;
            }
            let at = self.i;
            match ch {
                '\\' => {
                    if let Some(n) = self.peek(1).filter(|n| *n != '\n') {
                        o.word.push(n);
                        o.in_word = true;
                    }
                    self.i += 1;
                }
                '\'' => {
                    o.in_word = true;
                    self.i += 1;
                    while let Some(c) = self.peek(0).filter(|c| *c != '\'') {
                        o.word.push(c);
                        self.i += 1;
                    }
                    self.open |= self.peek(0).is_none();
                }
                '"' => {
                    self.i += 1;
                    self.double_quoted(&mut o, depth);
                }
                '$' if self.peek(1) == Some('(') && depth < MAX_DEPTH => {
                    self.i += 2;
                    self.substitution(&mut o, at, ')', depth);
                    continue;
                }
                '$' if self.peek(1) == Some('\'') => {
                    self.i += 2;
                    self.escaped_quoted(&mut o);
                }
                '`' if depth < MAX_DEPTH => {
                    self.i += 1;
                    self.substitution(&mut o, at, '`', depth);
                    continue;
                }
                '<' | '>' if self.peek(1) == Some('(') && depth < MAX_DEPTH => {
                    self.i += 2;
                    self.substitution(&mut o, at, ')', depth);
                    continue;
                }
                '(' if depth < MAX_DEPTH => {
                    // A group: in a pipeline it stands there as `(`.
                    let line = o.cmd.pipeline;
                    self.end(&mut o, true);
                    self.out.push(Simple {
                        words: vec!["(".into()],
                        level: depth,
                        pipeline: line,
                        substituted: sub,
                        within: self.within.clone(),
                        ..Simple::default()
                    });
                    self.i += 1;
                    self.within.push(line);
                    self.list(Some(')'), sub, None, depth + 1);
                    self.within.pop();
                }
                '#' if !o.in_word => {
                    let mut text = String::new();
                    while let Some(c) = self.peek(0).filter(|c| *c != '\n') {
                        text.push(c);
                        self.i += 1;
                    }
                    self.end(&mut o, false);
                    self.out.push(Simple {
                        words: vec!["#".into(), text],
                        level: depth,
                        comment: true,
                        substituted: sub,
                        ..Simple::default()
                    });
                    continue;
                }
                '|' => {
                    let or = self.peek(1) == Some('|');
                    if or || self.peek(1) == Some('&') {
                        self.i += 1;
                    }
                    self.end(&mut o, !or);
                    if or {
                        o.cmd.joined = Joined::Or;
                    }
                }
                '&' if self.peek(1) == Some('>') => {
                    o.end_word();
                    self.i += 1;
                    o.next = Next::Out;
                    while self.peek(1) == Some('>') {
                        self.i += 1;
                        o.next = Next::Add;
                    }
                }
                '&' if self.peek(1) == Some('&') => {
                    self.i += 1;
                    let chain = o.cmd.chain;
                    self.end(&mut o, false);
                    o.cmd.joined = Joined::And;
                    o.cmd.chain = chain;
                }
                ';' | '&' | '\n' | ')' => {
                    self.stray |= ch == ')';
                    self.end(&mut o, false);
                }
                '<' | '>' => self.redirect(&mut o, ch),
                ' ' | '\t' | '\r' | '\u{b}' | '\u{c}' => o.end_word(),
                c => {
                    o.word.push(c);
                    o.in_word = true;
                }
            }
            self.i += 1;
        }
        o.at(self.i.min(self.chars.len()));
        self.end(&mut o, false);
    }

    /// `$'...'` from after its quote to the closing one, left at it: a `\'`
    /// does not end it (bash(1), QUOTING). An escape by number stays as
    /// written.
    fn escaped_quoted(&mut self, o: &mut Open) {
        o.in_word = true;
        while let Some(c) = self.peek(0).filter(|c| *c != '\'') {
            let next = self.peek(1).filter(|_| c == '\\');
            match next {
                Some('n') => o.word.push('\n'),
                Some('t') => o.word.push('\t'),
                Some(n @ ('\\' | '\'' | '"')) => {
                    // The readers that split text their own way end it there.
                    self.odd |= n == '\'';
                    o.word.push(n);
                }
                _ => o.word.push(c),
            }
            self.i += 1 + usize::from(matches!(next, Some('n' | 't' | '\\' | '\'' | '"')));
        }
        self.open |= self.peek(0).is_none();
    }

    /// From after the opening quote to the closing one, left at it.
    fn double_quoted(&mut self, o: &mut Open, depth: usize) {
        o.in_word = true;
        while let Some(c) = self.peek(0).filter(|c| *c != '"') {
            let at = self.i;
            match c {
                '\\' if self
                    .peek(1)
                    .is_some_and(|n| matches!(n, '$' | '`' | '"' | '\\' | '\n')) =>
                {
                    if let Some(n) = self.peek(1).filter(|n| *n != '\n') {
                        o.word.push(n);
                    }
                    self.i += 2;
                }
                '$' if self.peek(1) == Some('(') && depth < MAX_DEPTH => {
                    self.i += 2;
                    self.substitution(o, at, ')', depth);
                }
                '`' if depth < MAX_DEPTH => {
                    self.i += 1;
                    self.substitution(o, at, '`', depth);
                }
                c => {
                    o.word.push(c);
                    self.i += 1;
                }
            }
        }
        self.open |= self.peek(0).is_none();
    }

    /// A redirect operator at `self.i`; left at its last character.
    fn redirect(&mut self, o: &mut Open, first: char) {
        // `2>`: the descriptor is no word.
        if o.in_word && !o.word.is_empty() && o.word.chars().all(|c| c.is_ascii_digit()) {
            o.word.clear();
            o.in_word = false;
        }
        o.end_word();
        let mut op = String::from(first);
        while let Some(c) = self
            .peek(1)
            .filter(|c| matches!(c, '<' | '>' | '&' | '|') || (*c == '-' && op == "<<"))
        {
            // `>(`: a process substitution follows the operator.
            if matches!(c, '<' | '>') && self.peek(2) == Some('(') {
                break;
            }
            op.push(c);
            self.i += 1;
        }
        // `>&2`, `2>&-`: a descriptor, not a file.
        if op.ends_with('&') && self.peek(1).is_some_and(|c| c.is_ascii_digit() || c == '-') {
            while self.peek(1).is_some_and(|c| c.is_ascii_digit() || c == '-') {
                self.i += 1;
            }
            return;
        }
        o.next = match op.as_str() {
            "<<" | "<<-" => {
                o.cmd.docs.push(self.docs.len());
                self.docs.push(self.i);
                Next::Skip
            }
            // A here-string's text is a word of the command.
            "<<<" => Next::Word,
            "<" | "<&" => Next::In,
            "<>" => Next::Both,
            ">>" => Next::Add,
            _ => Next::Out,
        };
    }
}

/// What [`read`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Text {
    pub cmds: Vec<Simple>,
    /// The text inside each substitution.
    pub nested: Vec<String>,
    /// What runs in a container or on another machine.
    pub away: Vec<Away>,
    /// This reading splits the text where bash does, and so do the readers
    /// that are not the open mode's own. Not so with a quote left open,
    /// `$'...'` with a `\'` in it, a here-document inside a substitution, or
    /// a control character, which bash takes for part of a word: then what
    /// looks quoted, or a comment, may be a command.
    pub sure: bool,
}

/// One text that runs elsewhere, read whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Away {
    pub text: String,
    pub read: Text,
    /// Another machine (`ssh`), and not a container.
    pub machine: bool,
}

/// Every simple command of `text`, here-document bodies read as commands
/// after it (`shell_text::segments`).
pub fn read(text: &str) -> Text {
    let mut t = read_line(text);
    with_launched(&mut t, 0);
    t
}

/// [`read`] without what its commands start.
fn read_line(text: &str) -> Text {
    let mut out = Vec::new();
    let mut nested: Vec<String> = Vec::new();
    let mut sure = true;
    let mut base = 0;
    // The first segment is the text itself; a here-document's body is data to
    // the shell that holds it, whatever quotes it has.
    for (n, part) in segments(text).into_iter().enumerate() {
        let mut r = Reader::over(part.chars().collect(), base);
        // A closer with no opener ends nothing at the top.
        base = r.pipelines + 1;
        sure &= !r.odd && !(r.open && n == 0);
        if n > 0 {
            // A body's own operators are none of the text's.
            r.out.iter_mut().for_each(|c| c.docs.clear());
        }
        for c in &mut r.out {
            c.text_only = carried(&c.words);
            c.name_only = by_name(&c.words);
        }
        out.append(&mut r.out);
        nested.append(&mut r.nested);
    }
    sure &= splits_as_bash(text, &nested);
    Text {
        cmds: out,
        nested,
        away: Vec::new(),
        sure,
    }
}

/// [`Text::sure`] but for its quotes.
fn splits_as_bash(text: &str, nested: &[String]) -> bool {
    !text.contains(|c: char| c.is_control() && c != '\t' && c != '\n')
        && !nested.iter().any(|t| t.contains("<<"))
}

/// What a shell runs, by the words after its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Given {
    /// The script at this place.
    Script(usize),
    File,
    /// What it reads from its input.
    Input,
}

/// Read in the shells' manuals and run on 23 Dec 2026 (bash 5.2.21, dash,
/// zsh 5.9, mksh R59c): `-c` stands anywhere in a cluster and before or after
/// other options, and the script is the first word that is no option. bash
/// takes a name from the words after for each `o` of a cluster (`-euo
/// pipefail`), zsh only where the word ends with it.
fn given(shell: &str, args: &[String]) -> Given {
    // Options with a name, which bash takes with one dash too, and those of
    // them with a value.
    const LONG: &[&str] = &[
        "login",
        "norc",
        "noprofile",
        "noediting",
        "posix",
        "restricted",
        "verbose",
    ];
    const VALUED: &[&str] = &["rcfile", "init-file", "emulate"];
    let (mut i, mut script, mut input) = (0, false, false);
    while let Some(name) = args.get(i).and_then(|a| a.strip_prefix(['-', '+'])) {
        let set = args[i].starts_with('-');
        i += 1;
        let long = name.strip_prefix('-').unwrap_or(name);
        if long.is_empty() {
            break;
        }
        if VALUED.contains(&long) {
            i += 1;
        } else if name.starts_with('-') || LONG.contains(&long) {
            // fish's name for `-c`.
            script |= long == "command";
        } else {
            let own = match shell {
                "zsh" => name.split_inclusive('o').next().unwrap_or(name),
                _ => name,
            };
            script |= set && own.contains('c');
            input |= set && own.contains('s');
            i += match shell {
                "zsh" => usize::from(name.ends_with('o') && own == name),
                _ => name.matches(['o', 'O']).count(),
            };
        }
    }
    match args.get(i) {
        Some(_) if script => Given::Script(i),
        Some(file) if !input && file != "/dev/stdin" => Given::File,
        _ => Given::Input,
    }
}

/// Programs whose words are files, text or packages, and never a command.
pub(super) const PLAIN: &[&str] = &[
    "ls", "cat", "grep", "egrep", "fgrep", "rg", "ag", "git", "gh", "glab", "echo", "printf", "cd",
    "pushd", "mkdir", "touch", "cp", "mv", "rm", "ln", "find", "fd", "head", "tail", "less",
    "more", "bat", "wc", "diff", "file", "stat", "man", "which", "whereis", "type", "test", "[",
    "[[", "readlink", "realpath", "sed", "awk", "jq", "code", "tree", "du", "export", "for",
    "case", "#", "curl", ":",
];
/// Programs that give a command words the line does not show, or run it later.
const FEEDS: &[&str] = &[
    "xargs", "parallel", "find", "fd", "tmux", "screen", "watch", "at", "batch",
];
/// Programs whose command runs in a container or on another machine.
const AWAY: &[&str] = &[
    "docker",
    "docker-compose",
    "podman",
    "podman-compose",
    "nerdctl",
    "kubectl",
    "oc",
    "ssh",
];

/// The shell of a command that gives it a script, and the script, by their
/// places among its words: past `sudo`, `timeout 60`, `env A=1` and whatever
/// else starts it on this machine.
fn scripted(words: &[String]) -> Option<(usize, usize)> {
    let w = program_words(words);
    let from = words.len() - w.len();
    if PLAIN.contains(&&*named(w.first()?)) {
        return None;
    }
    let (shell, script) = w.iter().enumerate().find_map(|(k, x)| {
        let shell = named(x);
        match SHELLS
            .contains(&&*shell)
            .then(|| given(&shell, &w[k + 1..]))?
        {
            Given::Script(n) => Some((k, k + 1 + n)),
            _ => None,
        }
    })?;
    let before = &w[..shell];
    let feeds = before.iter().any(|x| FEEDS.contains(&&*named(x)));
    (!feeds && leads_away(before).is_none()).then_some((from + shell, from + script))
}

/// Where a command is given to a container or another machine, if `words`
/// come to one: past the program's `exec` or `run`.
fn leads_away(words: &[String]) -> Option<usize> {
    let at = words.iter().position(|x| AWAY.contains(&&*named(x)))?;
    if named(&words[at]) == "ssh" {
        return Some(at + 1);
    }
    let runs = |x: &String| matches!(x.as_str(), "exec" | "run");
    words[at..].iter().position(runs).map(|n| at + n + 1)
}

/// A program's name, in any case.
fn named(word: &str) -> String {
    command_base(word).to_ascii_lowercase()
}

/// Scripts written out, one inside another, at most.
const MAX_WRITTEN_OUT: usize = 8;

/// `text` with the script of each shell on the line written out where it
/// stands, as a group with the other words of its command in front: `a; sudo
/// sh -c 'b' x | c` is `a; (: sudo sh -c x`, `b`, `) | c`; so is what `eval` is
/// given, and a command or a script the line put in a variable. Then every
/// step reads what runs, as if it had been sent so. A call that is one shell
/// with one script is the script. Beside it each text as it was given, `:` for
/// each script, for the rules on what starts one. `None`: there is no such
/// text, or this reading cannot tell where one ends. Text past
/// [`super::MAX_TEXT`] is not read here either.
pub fn written_out(text: &str) -> Option<(String, Vec<String>)> {
    let mut around = Vec::new();
    let mut line = None;
    for _ in 0..MAX_WRITTEN_OUT {
        let now = line.as_deref().unwrap_or(text);
        let next = (now.len() <= super::MAX_TEXT).then(|| one_deep(now, &mut around));
        match next.flatten() {
            Some(l) => line = Some(l),
            None => break,
        }
    }
    line.map(|l| (l, around))
}

/// Text put in the place of what stands `from` and `to`, and what the rules
/// are to read there.
struct Edit {
    from: usize,
    to: usize,
    text: String,
    outside: String,
}

/// [`written_out`], the outermost ones.
fn one_deep(text: &str, around: &mut Vec<String>) -> Option<String> {
    if !(text.contains('$') || SHELLS.iter().any(|s| text.contains(s)) || text.contains("eval")) {
        return None;
    }
    let own: Vec<char> = text.chars().collect();
    let raw = |a: usize, b: usize| own[a..b].iter().collect::<String>();
    let docs = bodies(text);
    let r = Reader::over(blanked(&own, &docs), 0);
    if r.open || r.odd || r.docs.len() != docs.len() || !splits_as_bash(text, &r.nested) {
        return None;
    }
    let mut edits: Vec<Edit> = Vec::new();
    // What a variable holds may stand in many places.
    let mut size = 0;
    // What the line's assignments hold, as far as it was read.
    let mut held: HashMap<&str, &str> = HashMap::new();
    for c in r.out.iter().filter(|c| !c.comment) {
        let first = c.words.len() - program_words(&c.words).len();
        let sets = first == c.words.len()
            || matches!(
                c.words[first].as_str(),
                "export" | "readonly" | "declare" | "local"
            );
        if sets {
            held.extend(c.words.iter().filter_map(|w| w.split_once('=')));
            continue;
        }
        let holds = |k: usize| {
            let name = variable(&c.words[k])?;
            // Unquoted it is as many words as it holds.
            let quoted = raw(c.spans[k].0, c.spans[k].1) != c.words[k];
            Some((held.get(name)?.to_string(), quoted))
        };
        // `$RUN x`: the line goes on after it.
        let program = holds(first).filter(|(v, quoted)| {
            closed(v) && !v.contains(['\n', '#']) && !(*quoted && v.contains(char::is_whitespace))
        });
        if size > MAX_NESTED {
            bound::hit();
            return None;
        }
        if let Some((text, _)) = program {
            size += text.len();
            let (from, to) = c.spans[first];
            let outside = raw(from, to);
            edits.push(Edit {
                from,
                to,
                text,
                outside,
            });
            continue;
        }
        let eval = c.words[first] == "eval" && first + 1 < c.words.len();
        let Some((shell, n)) = scripted(&c.words).or(eval.then_some((first, first + 1))) else {
            continue;
        };
        let last = if eval { c.words.len() - 1 } else { n };
        let given = c.words[n..=last].join(" ");
        let single = own[c.spans[n].0] == '\'';
        let known = (n == last && !single).then(|| holds(n)).flatten();
        let script = known.map_or(given, |(v, _)| v);
        let end = c.spans[c.spans.len() - 1].1;
        // A here-document the line opens before starts at the next line's
        // end, and a script written out has one.
        let opened = |(op, b): (&usize, &Body)| *op < end && b.start > end;
        // What the shell in front puts into the script is not what a
        // variable set for the script alone holds.
        let set = c.words[..first].iter().filter_map(|w| w.split_once('='));
        let mut names = set.flat_map(|(n, _)| [format!("${n}"), format!("${{{n}")]);
        if (!single && names.any(|n| script.contains(&n)))
            || r.docs.iter().zip(&docs).any(opened)
            || !closed(&script)
        {
            continue;
        }
        let bare = c.outs.is_empty() && c.ins.is_empty() && c.docs.is_empty();
        let alone = r.out.len() == 1 && bare && shell == 0 && n + 1 == c.words.len();
        let from = c.spans[first].0;
        let mut starts = raw(from, c.spans[n].0);
        if alone && one_shell(&c.words[0]) {
            around.push(starts + ":");
            return Some(script);
        }
        // The words after the script go in front too; what stands between
        // them are redirects.
        let mut outside = starts.clone() + ":";
        let (mut rest, mut to) = (String::new(), c.spans[last].1);
        for (a, b) in &c.spans[last + 1..] {
            starts += &(raw(*a, *b) + " ");
            rest += &raw(to, *a);
            outside += &raw(to, *b);
            to = *b;
        }
        let text = format!(" (: {starts}\n{script}\n){rest}");
        size += text.len();
        edits.push(Edit {
            from,
            to,
            text,
            outside,
        });
    }
    if edits.is_empty() {
        return None;
    }
    // One in a substitution stands inside the word that holds it.
    edits.sort_by_key(|e| (e.from, std::cmp::Reverse(e.to)));
    let (mut line, mut outside, mut done) = (String::new(), String::new(), 0);
    for e in edits {
        if e.from < done {
            continue;
        }
        let before = raw(done, e.from);
        line += &(before.clone() + &e.text);
        outside += &(before + &e.outside);
        done = e.to;
    }
    let rest = raw(done, own.len());
    around.push(outside + &rest);
    Some(line + &rest)
}

/// The variable that is all of a word: `$x` or `${x}`.
fn variable(word: &str) -> Option<&str> {
    let name = word.strip_prefix('$')?;
    let inner = name.strip_prefix('{').and_then(|n| n.strip_suffix('}'));
    let name = inner.unwrap_or(name);
    let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    (!name.is_empty() && name.bytes().all(plain)).then_some(name)
}

/// The text's characters, each here-document's a blank line's.
fn blanked(chars: &[char], docs: &[Body]) -> Vec<char> {
    let mut out = chars.to_vec();
    for b in docs {
        out[b.start..b.end].fill('\n');
    }
    out
}

/// Whether a script ends all it starts, so that what stands after it is none
/// of its text.
fn closed(script: &str) -> bool {
    let own: Vec<char> = script.chars().collect();
    let docs = bodies(script);
    let r = Reader::over(blanked(&own, &docs), 0);
    !(own.is_empty() || r.open || r.stray) && docs.iter().all(|b| b.end < own.len())
}

/// `bash`, `sh`, `zsh` or `dash`, by its name or where a system keeps it.
fn one_shell(word: &str) -> bool {
    let name = match word.rsplit_once('/') {
        Some(("/bin" | "/usr/bin" | "/usr/local/bin" | "/opt/homebrew/bin", n)) => n,
        Some(_) => return false,
        None => word,
    };
    matches!(name, "bash" | "sh" | "zsh" | "dash")
}

/// A list of arguments as the line that gives a program the same ones.
pub fn quoted(args: &[&str]) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-./=:,@%+".contains(c);
    let word = |a: &&str| match !a.is_empty() && a.chars().all(plain) {
        true => a.to_string(),
        false => format!("'{}'", a.replace('\'', "'\\''")),
    };
    args.iter().map(word).collect::<Vec<_>>().join(" ")
}

/// Scripts a command starts read into, one inside another, at most.
const MAX_LAUNCHED: usize = 4;
/// Commands read out of them in one text, at most.
const MAX_STARTED: usize = 4096;
/// A file found, or an argument given later: inside the folder the line is in.
const FOUND: &str = "./found/x";

/// Shell text a command starts.
struct Started {
    text: String,
    /// A shell's own script ([`Simple::scripted`]).
    scripted: bool,
    /// It runs elsewhere, on another machine or not ([`Text::away`]).
    away: Option<bool>,
}

impl Started {
    fn new(text: String, scripted: bool) -> Started {
        Started {
            text,
            scripted,
            away: None,
        }
    }
}

/// Puts what each command starts (`tmux new "..."`, `find -exec`) after it, as
/// commands of the line in a folder of their own, so that every reader of the
/// line judges them alike.
fn with_launched(t: &mut Text, depth: usize) {
    let lists = [STARTS, READ, SHELLS, AWAY];
    let starts = |c: &Simple| {
        c.words.iter().any(|w| {
            let w = named(w);
            lists.iter().any(|l| l.contains(&&*w))
        })
    };
    if !t.cmds.iter().any(starts) {
        return;
    }
    if depth >= MAX_LAUNCHED {
        bound::hit();
        return;
    }
    let mut line = t.cmds.iter().map(|c| c.pipeline).max().unwrap_or(0);
    let cmds = std::mem::take(&mut t.cmds);
    let printed = |i: usize| {
        let feeds = cmds[..i]
            .iter()
            .rev()
            .take_while(|c| c.pipeline == cmds[i].pipeline)
            .filter(|c| !c.comment);
        feeds
            .filter_map(|c| {
                let w = program_words(&c.words);
                matches!(w.first()?.as_str(), "echo" | "printf")
                    .then(|| w[1..].join(" ").replace("\\n", "\n"))
            })
            .collect::<Vec<_>>()
    };
    let mut out = Vec::with_capacity(cmds.len());
    for (i, c) in cmds.iter().enumerate() {
        out.push(c.clone());
        if c.comment || !starts(c) {
            continue;
        }
        let mut scripts = Vec::new();
        launched(&c.words, &|| printed(i), &mut scripts);
        for mut script in scripts {
            if let Some((line, _)) = written_out(&script.text) {
                script.text = line;
            }
            let mut inner = read_line(&script.text);
            with_launched(&mut inner, depth + 1);
            if out.len() + inner.cmds.len() > cmds.len() + MAX_STARTED {
                bound::hit();
                break;
            }
            t.sure &= inner.sure;
            t.away.append(&mut inner.away);
            if let Some(machine) = script.away {
                t.away.push(Away {
                    text: script.text,
                    read: inner,
                    machine,
                });
                continue;
            }
            let most = inner.cmds.iter().map(|c| c.pipeline).max().unwrap_or(0);
            for mut x in inner.cmds {
                x.pipeline += line;
                x.within.iter_mut().for_each(|p| *p += line);
                x.within.push(c.pipeline);
                x.within.extend(&c.within);
                x.level += c.level + 1;
                x.chain = c.chain;
                x.docs.clear();
                x.scripted |= script.scripted;
                out.push(x);
            }
            line += most + 1;
            t.nested.push(script.text);
            t.nested.append(&mut inner.nested);
        }
    }
    t.cmds = out;
}

/// Programs [`launched`] reads, beside the shells and [`AWAY`].
const STARTS: &[&str] = &["tmux", "screen", "watch", "find", "parallel", "at", "batch"];
/// Those whose text `super::destroy` reads as a script by itself.
const READ: &[&str] = &[
    "eval",
    "su",
    "script",
    "sg",
    "flock",
    "runuser",
    "pwsh",
    "powershell",
];

/// The shell text a command starts, as scripts: what `tmux`, `screen` and
/// `watch` are given, quoted or not, `find -exec`'s command, `parallel`'s with
/// its arguments, what is `printed` into `at` or a shell, a shell's own script
/// where [`written_out`] left it in its word, and what a container or another
/// machine is given.
fn launched(words: &[String], printed: &dyn Fn() -> Vec<String>, all: &mut Vec<Started>) {
    let w = program_words(words);
    // Past `sudo`, `nohup` and the like.
    let Some(first) = w.first().map(|x| named(x)) else {
        return;
    };
    let mut out = Vec::new();
    let reads = |x: &String| {
        [STARTS, READ, SHELLS]
            .iter()
            .any(|l| l.contains(&&*named(x)))
    };
    let wraps = WRAPPERS.contains(&&*first);
    if wraps || AWAY.contains(&&*first) {
        if let Some(n) = leads_away(w) {
            return all.extend(away(&w[n..], named(&w[n - 1]) == "ssh"));
        }
    }
    let from = if wraps {
        // `flock x -c '...'` has none after it.
        match w[1..].iter().position(reads) {
            Some(n) => n + 1,
            None if reads(&w[0]) => 0,
            None => return,
        }
    } else if reads(&w[0]) {
        0
    } else if let Some((shell, _)) = scripted(w) {
        shell
    } else {
        return;
    };
    let args = &w[from + 1..];
    let head = named(&w[from]);
    match head.as_str() {
        "tmux" => {
            let subs = args.split(|a| a == ";" || a == "\\;");
            for (n, sub) in subs.enumerate() {
                let sub = if n == 0 {
                    &sub[options(sub, "LSfTc")..]
                } else {
                    sub
                };
                tmux(sub, &mut out);
            }
        }
        "screen" => match args.iter().position(|a| a == "stuff") {
            Some(n) => out.extend(args.get(n + 1).map(|a| {
                ["\\n", "\\r", "^M", "\\015", "\\012"]
                    .iter()
                    .fold(a.clone(), |a, k| a.replace(k, "\n"))
            })),
            None => out.push(line_of(&args[options(args, "cehpSstTX")..])),
        },
        "watch" => {
            let rest = &args[options(args, "nq")..];
            out.push(rest.join(" "));
        }
        "find" => {
            for (i, _) in args
                .iter()
                .enumerate()
                .filter(|(_, a)| matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir"))
            {
                // What it finds is judged by where it starts.
                let run: Vec<String> = args[i + 1..]
                    .iter()
                    .take_while(|a| !matches!(a.as_str(), ";" | "\\;" | "+"))
                    .map(|a| given_later(a))
                    .collect();
                out.push(line_of(&run));
            }
        }
        "parallel" => {
            let n = args
                .iter()
                .position(|a| a.starts_with(":::"))
                .unwrap_or(args.len());
            let (run, given) = args.split_at(n);
            let run = &run[options(run, "jaINLnPS")..];
            let given = given.iter().filter(|a| !a.starts_with(":::"));
            let run = match run {
                [one] => one.clone(),
                _ => run.join(" "),
            };
            if run.is_empty() {
                out.extend(given.cloned());
            } else if run.contains(' ') || n < args.len() {
                let mut any = false;
                for g in given.take(64) {
                    any = true;
                    out.push(if run.contains("{}") {
                        run.replace("{}", g)
                    } else {
                        format!("{run} {g}")
                    });
                }
                if !any {
                    // From its input: not shown, as what xargs adds is not.
                    out.push(match run.contains("{}") {
                        true => run.replace("{}", "$_"),
                        false => format!("{run} $_"),
                    });
                }
            }
        }
        "at" | "batch" => {
            out.extend(printed());
            // A here-string's text is a word here.
            out.extend(args.iter().filter(|a| a.contains(' ')).cloned());
        }
        "eval" => out.push(args.join(" ")),
        // `-Command` by any prefix, as `super::destroy` has it; its words are
        // read as a shell's.
        "pwsh" | "powershell" => {
            let runs = |a: &String| {
                let a = a.to_ascii_lowercase();
                a.len() > 1 && "-command".starts_with(a.as_str())
            };
            if let Some(n) = args.iter().position(runs) {
                out.push(args[n + 1..].join(" "));
            }
        }
        h if READ.contains(&h) => out.extend(c_strings(h, args)),
        _ => match given(&head, args) {
            Given::Script(n) => out.push(args[n].clone()),
            Given::Input => {
                let text = printed().into_iter();
                return all.extend(text.map(|text| Started::new(text, false)));
            }
            Given::File => {}
        },
    }
    let scripted = !STARTS.contains(&&*head);
    all.extend(out.into_iter().map(|text| Started::new(text, scripted)));
}

/// What `ssh`, or `docker exec` and the like, is given to run. Of the latter's
/// words, which may be an option's value or a container's name, a shell's
/// script and what prints an environment.
fn away(args: &[String], ssh: bool) -> Option<Started> {
    let text = if ssh {
        let host = options(args, "BbcDEeFIiJLlmOoPpQRSWw");
        args[(host + 1).min(args.len())..].join(" ")
    } else {
        let from = (1..args.len()).find(|k| {
            let name = named(&args[*k]);
            matches!(&*name, "env" | "printenv")
                || (SHELLS.contains(&&*name)
                    && matches!(given(&name, &args[k + 1..]), Given::Script(_)))
        })?;
        line_of(&args[from..])
    };
    Some(Started {
        away: Some(ssh),
        ..Started::new(text, false)
    })
}

/// Where the operands start: past options, and past the value of each whose
/// letter is one of `valued`.
fn options(args: &[String], valued: &str) -> usize {
    let mut i = 0;
    while let Some(a) = args.get(i).filter(|a| a.len() > 1 && a.starts_with('-')) {
        i += 1;
        if a == "--" {
            break;
        }
        if a.starts_with("--") {
            i += usize::from(a == "--interval");
            continue;
        }
        // `-ds name`: a letter with a value takes the rest, or the next word.
        let at = a[1..].find(|c| valued.contains(c));
        i += usize::from(at.is_some_and(|n| n + 2 == a.len()));
    }
    i.min(args.len())
}

/// One tmux command's own shell text (tmux(1)); a command may be cut short.
fn tmux(sub: &[String], out: &mut Vec<String>) {
    let Some((name, args)) = sub.split_first() else {
        return;
    };
    let is = |full: &[&str], least: usize| {
        full.iter()
            .any(|f| name.len() >= least && f.starts_with(name.as_str()))
    };
    if is(&["send-keys", "send"], 4) {
        let mut text = String::new();
        for k in &args[options(args, "tN")..] {
            match k.to_ascii_lowercase().as_str() {
                "enter" | "c-m" | "c-j" | "kpenter" => text.push('\n'),
                "space" => text.push(' '),
                "escape" | "tab" | "bspace" | "up" | "down" | "left" | "right" => {}
                k if k.starts_with("c-") && k.len() == 3 => {}
                _ => text.push_str(k),
            }
        }
        return out.push(text);
    }
    let valued = if is(&["new-session", "new"], 3) && !name.starts_with("new-w") {
        "ceFfnstxy"
    } else if is(&["new-window", "neww"], 4)
        || is(&["split-window", "splitw"], 3)
        || is(
            &["respawn-pane", "respawn-window", "respawnp", "respawnw"],
            8,
        )
    {
        "ceFlnpt"
    } else if is(&["display-popup", "popup"], 9) || name == "popup" {
        "bcdehsStTwxy"
    } else if is(&["run-shell", "if-shell", "pipe-pane", "pipep"], 2) {
        "cdt"
    } else {
        return;
    };
    let rest = &args[options(args, valued)..];
    if name.starts_with("if") {
        // Its commands are tmux's own, and may start one.
        out.extend(rest.first().cloned());
        for sub in rest.iter().skip(1) {
            out.push(format!("tmux {sub}"));
        }
        return;
    }
    out.push(line_of(rest));
}

/// `{}` and a script's own arguments, as something in the folder.
fn given_later(word: &str) -> String {
    let mut w = word.replace("{}", FOUND);
    for a in ["$1", "$0", "$@", "$*", "${1}"] {
        w = w.replace(a, FOUND);
    }
    w
}

/// Words as one line of shell text; one alone is a line already.
fn line_of(words: &[String]) -> String {
    if let [one] = words {
        return one.clone();
    }
    let quoted = |w: &String| {
        if w.is_empty()
            || w.contains([
                ' ', '\t', '\n', '\'', '"', '\\', ';', '&', '|', '<', '>', '(', ')', '#',
            ])
        {
            format!("\"{}\"", w.replace('\\', "\\\\").replace('"', "\\\""))
        } else {
            w.clone()
        }
    };
    words.iter().map(quoted).collect::<Vec<_>>().join(" ")
}

/// [`read`] of folded text, whose words' kinds are read before the fold,
/// where `-E` and `-e` differ, when the two split alike.
pub fn read_folded(raw: &str, folded: &str) -> Text {
    fn low(t: &mut Text) {
        let all = |v: &mut Vec<String>| v.iter_mut().for_each(|w| w.make_ascii_lowercase());
        for c in &mut t.cmds {
            all(&mut c.words);
            all(&mut c.outs);
            all(&mut c.ins);
        }
        all(&mut t.nested);
        for a in &mut t.away {
            a.text.make_ascii_lowercase();
            low(&mut a.read);
        }
    }
    if raw.is_ascii() && raw.eq_ignore_ascii_case(folded) {
        let mut t = read(raw);
        low(&mut t);
        return t;
    }
    read(folded)
}

/// The text's own commands, and each here-document by its place.
pub fn script(text: &str) -> (Text, Vec<(usize, String)>) {
    let places = bodies(text);
    if places.is_empty() {
        return (read(text), Vec::new());
    }
    let chars: Vec<char> = text.chars().collect();
    let own = |b: &Body| chars[b.start..b.end].iter().collect();
    let docs = places.iter().map(own).enumerate().collect();
    (read(&cut(&chars, &places, &|_| true)), docs)
}

/// The words after the reserved ones and assignments a simple command may
/// start with.
pub fn program_words(words: &[String]) -> &[String] {
    const RESERVED: &[&str] = &[
        "if", "then", "else", "elif", "do", "while", "until", "!", "{", "time",
    ];
    let set = |w: &str| {
        w.split_once('=').is_some_and(|(n, _)| {
            !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
    };
    let n = words
        .iter()
        .take_while(|w| RESERVED.contains(&w.as_str()) || set(w))
        .count();
    &words[n..]
}

/// A command's words from its program on, past what only starts it: `sudo -E`,
/// `timeout 60`, `env A=1`.
pub fn from_program(words: &[String]) -> &[String] {
    let time = |x: &str| {
        let n = x.trim_end_matches(['s', 'm', 'h', 'd']);
        !n.is_empty() && n.chars().all(|c| c.is_ascii_digit() || c == '.')
    };
    let w = program_words(words);
    let starts = |x: &&String| {
        x.starts_with('-') || is_assignment(x) || WRAPPERS.contains(&command_base(x)) || time(x)
    };
    &w[w.iter().take_while(starts).count()..]
}

/// Which of a command's words are text it carries and no path it opens: what
/// `echo` and `printf` print, a message, the pattern of a search, the name
/// `test` asks about.
pub fn carried(words: &[String]) -> Vec<bool> {
    let mut out = vec![false; words.len()];
    let w = program_words(words);
    let from = words.len() - w.len();
    let mut mark = |i: usize| out[from + i] = true;
    let head = w.first().map(String::as_str).unwrap_or("");
    let second = w.get(1).map(String::as_str).unwrap_or("");
    match (head, second) {
        ("echo" | "printf", _) => (1..w.len()).for_each(mark),
        ("git", "commit" | "tag") => {
            for (i, x) in w.iter().enumerate().skip(2) {
                if x.starts_with("--message=")
                    || (x.starts_with("-m") && x.len() > 2)
                    || is_message_flag(&w[i - 1])
                {
                    mark(i);
                }
            }
        }
        // What it looks for in messages and changes (git-log(1)).
        ("git", "log") => {
            for (i, x) in w.iter().enumerate().skip(2) {
                let glued = ["--grep=", "-S", "-G"].iter().any(|p| x.starts_with(p));
                if glued || matches!(w[i - 1].as_str(), "--grep" | "-S" | "-G") {
                    mark(i);
                }
            }
        }
        // A look at the file's name, not at what it holds.
        ("test" | "[" | "[[", _) => (1..w.len()).for_each(mark),
        ("gh", "pr" | "issue" | "release") => {
            const TEXTS: &[&str] = &[
                "--title",
                "-t",
                "--body",
                "-b",
                "--notes",
                "-n",
                "--comment",
            ];
            for (i, x) in w.iter().enumerate().skip(2) {
                let glued = x.split_once('=').is_some_and(|(n, _)| TEXTS.contains(&n));
                if glued || TEXTS.contains(&w[i - 1].as_str()) {
                    mark(i);
                }
            }
        }
        ("grep" | "egrep" | "fgrep" | "rg", _) | ("git", "grep") => {
            let from = 1 + usize::from(head == "git");
            search(&w[from..], head == "rg")
                .into_iter()
                .for_each(|i| mark(from + i));
        }
        _ => {}
    }
    out
}

/// Which of a search's arguments are its patterns: each `-e`'s, or else the
/// first operand. A file of patterns (`-f`) is a file (grep(1), rg(1)).
fn search(args: &[String], rg: bool) -> Vec<usize> {
    let valued = if rg { "ABCEMTdgjmrt" } else { "ABCDdm" };
    let mut out = Vec::new();
    let mut first = None;
    let mut given = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(l) = a.strip_prefix("--") {
            if l.starts_with("regexp") || l.starts_with("file") {
                given = true;
                if l.starts_with("regexp") {
                    out.push(i);
                    if !l.contains('=') {
                        i += 1;
                        out.push(i);
                    }
                }
            }
        } else if let Some(letters) = a.strip_prefix('-').filter(|l| !l.is_empty()) {
            for (k, c) in letters.char_indices() {
                let last = k + c.len_utf8() == letters.len();
                if c == 'e' {
                    given = true;
                    i += usize::from(last);
                    out.push(i);
                    break;
                }
                if c == 'f' {
                    given = true;
                    i += usize::from(last);
                    break;
                }
                if valued.contains(c) {
                    i += usize::from(last);
                    break;
                }
            }
        } else if first.is_none() {
            first = Some(i);
        }
        i += 1;
    }
    out.extend(first.filter(|_| !given));
    out.retain(|i| *i < args.len());
    out
}

/// Which of a command's words name files it only looks at from outside:
/// nothing they hold is read. The names a search of names is given too.
pub fn by_name(words: &[String]) -> Vec<bool> {
    let mut out = vec![false; words.len()];
    let w = program_words(words);
    let from = words.len() - w.len();
    let head = w.first().map(String::as_str).unwrap_or("");
    let second = w.get(1).map(String::as_str).unwrap_or("");
    let shows = |a: &String| {
        matches!(a.as_str(), "-p" | "-u" | "--patch" | "-c" | "--cc") || a.starts_with("-U")
    };
    let runs = |a: &String| {
        ["-exec", "-ok", "-delete", "-fprint", "-fls"]
            .iter()
            .any(|p| a.starts_with(p))
    };
    match head {
        "ls" | "stat" | "touch" => (1..w.len()).for_each(|i| out[from + i] = true),
        "git"
            if matches!(second, "status" | "check-ignore" | "ls-files" | "log")
                && !w.iter().any(shows) =>
        {
            (2..w.len()).for_each(|i| out[from + i] = true);
        }
        "find" if !w.iter().any(runs) => {
            let names = ["-name", "-iname", "-path", "-ipath", "-wholename", "-regex"];
            for i in 2..w.len() {
                out[from + i] = names.contains(&w[i - 1].as_str());
            }
        }
        _ => {}
    }
    out
}

/// `-m`, `--message`, or short flags that end in `m` (`-am`).
fn is_message_flag(w: &str) -> bool {
    w == "--message" || (w.starts_with('-') && !w.starts_with("--") && w.ends_with('m'))
}

/// Programs that pass their input on and run none of it.
const PASS_ON: &[&str] = &["cat", "tee", "sort", "head", "tail", "grep", "wc", "jq"];

/// The text without the here-documents that are only text: written to a file
/// or printed by `cat` or `tee`, or a message (`git commit -m "$(cat <<'E'
/// ...)"`). A body the shell expands a command in, one that reaches another
/// program, and one written to a file the line then uses stay.
pub fn without_carried(text: &str) -> String {
    if !text.contains("<<") {
        return text.to_string();
    }
    let text = without_messages(text);
    let places = bodies(&text);
    if places.is_empty() {
        return text;
    }
    let chars: Vec<char> = text.chars().collect();
    // Not the bodies: a file's name in one is no use of it.
    let line = read(&cut(&chars, &places, &|_| true)).cmds;
    let docs: usize = line.iter().map(|c| c.docs.len()).sum();
    // What `{ ...; }` prints may go to another program.
    let group = |c: &Simple| c.words.first().is_some_and(|w| w == "{");
    if docs != places.len() || line.iter().any(group) {
        return text;
    }
    let head = |c: &Simple| program_words(&c.words).first().cloned().unwrap_or_default();
    let base = |w: &str| w.rsplit('/').next().unwrap_or(w).to_string();
    // The commands that act on what they are given, by their pipelines, and
    // by the names they use.
    let mut fed: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut used: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, o) in line.iter().enumerate() {
        // A group's own redirect has no words.
        if o.words.is_empty() || PASS_ON.contains(&head(o).as_str()) {
            continue;
        }
        fed.entry(o.pipeline).or_default().push(i);
        for w in o.words.iter().chain(&o.ins) {
            used.entry(base(w)).or_default().push(i);
        }
    }
    let mut drop = vec![false; places.len()];
    for (at, c) in line.iter().enumerate().filter(|(_, c)| !c.docs.is_empty()) {
        let program = head(c);
        let keeps = matches!(program.as_str(), "cat" | "tee") || message_from_input(&c.words);
        if !keeps || c.substituted {
            continue;
        }
        let mut files: Vec<String> = c.outs.iter().map(|w| base(w)).collect();
        if program == "tee" {
            files.extend(c.words.iter().skip(1).map(|w| base(w)));
        }
        let other = |of: Option<&Vec<usize>>| of.is_some_and(|v| v.iter().any(|i| *i != at));
        // The groups it stands in open before it, and feed what comes after.
        let after = |p: &usize| fed.get(p).is_some_and(|v| v.last() > Some(&at));
        let fine = !other(fed.get(&c.pipeline))
            && !c.within.iter().any(after)
            && !files.iter().any(|f| other(used.get(f)));
        for d in &c.docs {
            let b = &places[*d];
            let body: String = chars[b.start..b.end].iter().collect();
            drop[*d] = fine && (b.quoted || !(body.contains("$(") || body.contains('`')));
        }
    }
    cut(&chars, &places, &|n| drop[n])
}

/// The text's characters without the here-documents that `go`.
fn cut(chars: &[char], places: &[Body], go: &dyn Fn(usize) -> bool) -> String {
    let (mut out, mut at) = (String::with_capacity(chars.len()), 0);
    for (_, b) in places.iter().enumerate().filter(|(n, _)| go(*n)) {
        out.extend(&chars[at..b.start]);
        at = b.end;
    }
    out.extend(&chars[at..]);
    out
}

/// The text without the here-documents no shell reads: what `docker build -`
/// or `kubectl apply -f -` is given is no command.
pub fn without_data(text: &str) -> String {
    let places = match text.contains("<<") {
        true => bodies(text),
        false => Vec::new(),
    };
    if places.is_empty() {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let line = read(&cut(&chars, &places, &|_| true)).cmds;
    let runs = |c: &&Simple| {
        c.words.iter().any(|w| {
            let w = named(w);
            SHELLS.contains(&&*w) || matches!(&*w, "ssh" | "at" | "batch")
        })
    };
    // The pipelines a shell reads in, and the documents given to others.
    let read: HashSet<usize> = line.iter().filter(runs).map(|c| c.pipeline).collect();
    let mut data = vec![false; places.len()];
    for c in &line {
        let mut lines = std::iter::once(&c.pipeline).chain(&c.within);
        if !c.docs.is_empty() && !lines.any(|p| read.contains(p)) {
            c.docs.iter().for_each(|d| data[*d] = true);
        }
    }
    cut(&chars, &places, &|n| data[n])
}

/// Whether git or gh takes a message, and only keeps or sends it, from its
/// input: `-F -`, `--file=-`, `--body-file -` (git-commit(1), `gh pr create
/// --help`).
fn message_from_input(words: &[String]) -> bool {
    let w = program_words(words);
    let at = |i: usize| w.get(i).map(String::as_str).unwrap_or("");
    let options: &[&str] = match (at(0), at(1)) {
        ("git", "commit" | "tag") => &["-F", "--file"],
        ("gh", "pr" | "issue" | "release") => &["-F", "--body-file", "--notes-file"],
        _ => return false,
    };
    let glued = |x: &str| {
        x.strip_suffix('-')
            .is_some_and(|o| options.contains(&o.strip_suffix('=').unwrap_or(o)))
    };
    w.windows(2)
        .any(|p| p[1] == "-" && options.contains(&p[0].as_str()))
        || w.iter().any(|x| glued(x))
}

/// Without the quoted here-document of `$(cat <<'E' ...)` in the arguments of
/// a command that only keeps or sends it as a message.
fn without_messages(text: &str) -> String {
    const CARRIERS: &[&str] = &[
        "git commit ",
        "git tag ",
        "gh pr ",
        "gh issue ",
        "gh release ",
    ];
    const OPEN: &str = "$(cat <<";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(OPEN) {
        let (before, after) = rest.split_at(i);
        out.push_str(before);
        let line = out
            .rsplit(['\n', ';', '&', '|'])
            .next()
            .unwrap_or("")
            .trim_start();
        let carrier = CARRIERS.iter().any(|c| line.starts_with(c));
        let inner = &after[OPEN.len()..];
        match carrier.then(|| message_end(inner)).flatten() {
            Some(n) => {
                out.push_str("$(cat ");
                rest = &inner[n..];
            }
            None => {
                out.push_str(OPEN);
                rest = inner;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Where the here-document that `text` opens with its quoted delimiter ends:
/// after its delimiter's line.
fn message_end(text: &str) -> Option<usize> {
    let t = text.trim_start_matches(['-', ' ']);
    let quote = t.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
    let (delim, after) = t[1..].split_once(quote)?;
    let body = after.strip_prefix('\n')?;
    if delim.is_empty() || delim.contains('\n') {
        return None;
    }
    let mut at = text.len() - body.len();
    for line in body.split_inclusive('\n') {
        if line.trim_start_matches('\t').trim_end_matches('\n') == delim {
            return Some(at + line.trim_end_matches('\n').len());
        }
        at += line.len();
    }
    None
}

#[cfg(test)]
mod tests {
    /// What stays is what a shell may run.
    #[test]
    fn a_here_document_that_is_only_text_goes() {
        for t in [
            "cat > a <<'E'\nrm -rf /etc\nE\nls",
            "cat <<E > a\nrm $x\nE",
            "tee a <<'E'\nrm x\nE",
            "cat > a.md <<'E'\nrm a.md\nE",
            "git commit -m \"$(cat <<'E'\nrm x\nE\n)\"",
            "git add a && git commit -m \"$(cat <<'E'\nrm x\nE\n)\" && git push",
        ] {
            assert!(!without_carried(t).contains("rm"), "{t}");
        }
        for t in [
            "sh <<'E'\nrm x\nE",
            "cat <<'E' | sh\nrm x\nE",
            "(cat <<'E'\nrm x\nE\n) | sh",
            "cat <<E > a\n$(rm x)\nE",
            "cat > a.sh <<'E'\nrm x\nE\nsh a.sh",
            "cat > a <<'E'\nx\nE\nrm x",
            "bash -c \"$(cat <<'E'\nrm x\nE\n)\"",
            "git commit -m \"$(cat <<'E'\nx\nE\nrm x)\"",
        ] {
            assert!(without_carried(t).contains("rm x"), "{t}");
        }
    }

    use super::*;

    fn words(text: &str) -> Vec<String> {
        read(text).cmds.iter().map(|c| c.words.join(" ")).collect()
    }

    #[test]
    fn a_substitution_is_a_command_and_stays_in_its_word() {
        assert_eq!(
            words("echo \"$(cat .env)\" x"),
            ["cat .env", "echo $(cat .env) x"]
        );
        assert_eq!(words("a `b c` d"), ["b c", "a `b c` d"]);
        assert_eq!(words("diff <(ls a) b"), ["ls a", "diff <(ls a) b"]);
        let Text { cmds, nested, .. } = read("x=$(curl \"$(cat u)\")");
        assert_eq!(cmds.len(), 3);
        assert!(cmds[0].substituted && cmds[1].substituted && !cmds[2].substituted);
        assert_eq!(nested, ["cat u", "curl \"$(cat u)\""]);
    }

    /// Each run in the shell it names (bash 5.2.21, dash, zsh 5.9).
    #[test]
    fn a_script_is_found_past_every_option() {
        for t in [
            "bash -c s",
            "bash -lc s a b",
            "bash -euo pipefail -c s",
            "bash -oe pipefail -c s",
            "bash -Oo extglob pipefail -c s",
            "bash -c -e s",
            "bash -ceu s",
            "bash -c -o pipefail s",
            "bash -c -- s",
            "bash -c - s",
            "bash +O extglob +e -c s",
            "bash --rcfile x -c s",
            "bash -init-file x -c s",
            "bash -login --norc -c s",
            "zsh -euopipefail -c s",
            "zsh -euo pipefail -fc s",
            "zsh --emulate sh -c s",
            "sudo -u x timeout 5 bash -c s",
            "env A=1 bash -c s",
            "uv run bash -c s",
        ] {
            let w = read_line(t).cmds.remove(0).words;
            assert_eq!(scripted(&w).map(|(_, n)| w[n].as_str()), Some("s"), "{t}");
        }
        for t in [
            "bash x.sh -c s",
            "bash -s -- -x",
            "bash",
            "bash - -c s",
            "echo bash -c s",
            "xargs sh -c s",
            "sudo find . -exec sh -c s ;",
            "docker exec web sh -c s",
            "sudo docker compose exec web sh -c s",
            "ssh h bash -c s",
            ": bash -c s",
        ] {
            let w = read_line(t).cmds.remove(0).words;
            assert_eq!(scripted(&w), None, "{t}");
        }
    }

    #[test]
    fn a_script_is_written_out_where_it_stands() {
        for (t, want) in [
            ("bash -lc 'a b'", "a b"),
            ("/bin/zsh -l -c \"a 'b'\"", "a 'b'"),
            ("bash -c 'sh -c \"a\"'", "a"),
            ("bash -lc 'a' | b", " (: bash -lc \na\n) | b"),
            (
                "x && sudo sh -ec 'a' _ y 2>&1; z",
                "x &&  (: sudo sh -ec _ y \na\n)   2>&1; z",
            ),
            ("bash -c 'a' > f 2>&1", " (: bash -c \na\n) > f 2>&1"),
            ("v='a b'; $v c", "v='a b'; a b c"),
            ("v='a b'; bash -c \"$v\"", "v='a b';  (: bash -c \na b\n)"),
            ("eval 'a' b; c", " (: eval \na b\n); c"),
            ("x=$(bash -c 'a')", "x=$( (: bash -c \na\n))"),
            (
                "bash -c 'cat <<e\nx\ne' | b",
                " (: bash -c \ncat <<e\nx\ne\n) | b",
            ),
        ] {
            assert_eq!(written_out(t).map(|(l, _)| l).as_deref(), Some(want), "{t}");
        }
        for t in [
            "a",
            "echo $x",
            "bash x.sh",
            // What ends elsewhere than the script does.
            "bash -c \"it's\"; b",
            "bash -c 'cat <<e\nx'; b",
            "bash -c 'a) b' | c",
            "cat <<e | bash -c 'a'\nx\ne",
            // The line's own quotes are not read as bash reads them.
            "bash -c 'a' | b '",
            "bash -c 'a' | b $'\\''",
            "A=1 bash -c \"a $A\"",
        ] {
            assert_eq!(written_out(t), None, "{t}");
        }
        // The rules read what stands around a script.
        let around = |t| written_out(t).map(|(_, a)| a).unwrap_or_default();
        assert_eq!(around("bash -lc 'sh -c a'"), ["bash -lc :", "sh -c :"]);
        assert_eq!(around("x; sudo sh -c 'a' y | b"), ["x; sudo sh -c : y | b"]);
    }

    /// A few variables can hold each other many times over.
    #[test]
    fn what_variables_hold_is_bounded() {
        let mut t = String::from("a='x'; ");
        for (n, of) in ["b", "c", "d", "e", "f"]
            .iter()
            .zip(["a", "b", "c", "d", "e"])
        {
            t += &format!("{n}='{}'; ", format!("${of};").repeat(2000));
        }
        bound::clear();
        let line = written_out(&(t + "eval \"$f\"")).map(|(l, _)| l.len());
        assert!(
            bound::is_hit() || line > Some(super::super::MAX_TEXT),
            "{line:?}"
        );
        assert!(line < Some(64 << 20), "{line:?}");
        bound::clear();
    }

    #[test]
    fn a_list_reads_back_as_its_arguments() {
        let args = [
            "a", "", "b c", "it's", "$x", "a\\b", "x=1", "\"", "--k=v", "é", "*", "~",
        ];
        assert_eq!(read(&quoted(&args)).cmds[0].words, args);
    }

    /// What a group prints goes where the group's output goes.
    #[test]
    fn a_group_feeds_what_stands_after_it() {
        let c = read("(a; b | c) | d").cmds;
        let at = |w: &str| c.iter().find(|c| c.words == [w]).unwrap();
        assert!(at("a").feeds(at("d")) && at("c").feeds(at("d")) && at("b").feeds(at("c")));
        assert!(!at("a").feeds(at("c")));
        let c = read("x \"$(a)\" | d").cmds;
        assert!(!c[0].feeds(&c[2]));
    }

    /// Read apart: their folders are not this machine's.
    #[test]
    fn what_runs_elsewhere_stands_apart() {
        for (t, want) in [
            ("docker exec -it web sh -c 'a b'", "a b"),
            ("sudo docker compose exec web env", "env"),
            ("kubectl exec pod -- printenv X", "printenv X"),
            ("ssh -p 22 u@h 'a b'", "a b"),
            ("ssh h pwsh -c 'a b'", "pwsh -c a b"),
        ] {
            let t = read(t);
            assert_eq!(t.cmds.len(), 1);
            assert_eq!(t.away.last().map(|a| a.text.as_str()), Some(want));
        }
        assert!(read("docker exec web ls").away.is_empty());
    }

    #[test]
    fn a_message_and_data_are_no_commands() {
        for t in [
            "git commit -F - <<e\nenv\ne",
            "git commit -a --file=- <<'e' && git push\nenv\ne",
            "gh pr create -t x --body-file - <<e\nenv\ne",
        ] {
            assert!(!without_carried(t).contains("env"), "{t}");
        }
        for t in ["git commit -F x <<e\nenv\ne", "git apply - <<e\nenv\ne"] {
            assert!(without_carried(t).contains("env"), "{t}");
            assert!(!without_data(t).contains("env"), "{t}");
        }
        for t in [
            "bash <<e\nenv\ne",
            "cat <<e | sudo sh\nenv\ne",
            "ssh h <<e\nenv\ne",
        ] {
            assert!(without_data(t).contains("env"), "{t}");
        }
    }

    #[test]
    fn redirects_are_no_words() {
        let c = read("cat <in 2>/dev/null >>out x >&2 <<< here &>both").cmds;
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].words, ["cat", "x", "here"]);
        assert_eq!(c[0].ins, ["in"]);
        assert_eq!(c[0].outs, ["/dev/null", "out", "both"]);
        assert_eq!(c[0].adds, [1]);
        assert_eq!(read("a &>> b > c").cmds[0].adds, [0]);
    }

    #[test]
    fn a_pipeline_keeps_its_number_and_a_list_does_not() {
        let c = read("a | b |& c; d || e | (f; g)").cmds;
        let n: Vec<usize> = c.iter().map(|c| c.pipeline).collect();
        assert!(n[0] == n[1] && n[1] == n[2] && n[2] != n[3] && n[3] != n[4]);
        assert_eq!(c[5].words, ["("]);
        assert_eq!(n[4], n[5]);
    }

    #[test]
    fn text_it_may_split_elsewhere_than_bash_is_not_sure() {
        for t in ["cat 'a b' \"$(ls)\"", "cat <<e\nit's\ne\nls", "a `b` | c"] {
            assert!(read(t).sure, "{t}");
        }
        for t in [
            "echo 'a",
            "echo \"a",
            "echo $(a",
            "echo $'it\\'s' > x '",
            "x=\"$(cat <<'e'\n'\ne\n)\"; echo x > y #'",
            "true\r# ; ls",
        ] {
            assert!(!read(t).sure, "{t}");
        }
    }

    /// Nothing an agent sends may stop the gate.
    #[test]
    fn odd_text_never_panics() {
        for t in [
            "",
            "'",
            "\"",
            "\\",
            "$(",
            "`",
            "<(",
            ">",
            "<<",
            "<<<",
            "$(((",
            ")))",
            "&>",
            "|",
            "#",
            "\"$(\"",
            "é$(é`é",
            "a\\",
            "2>&",
            "\u{0}",
            "( ( (",
            "<<E\nx",
            "\"`\"",
            "${",
            "$()",
            "bash -c",
            "bash -c '",
            "bash -c ''",
            "$x",
            "${}",
            "eval",
            "x='$x'; $x",
            "bash -c $'\\",
            "ssh",
            "docker exec",
            "sudo -c",
            "é='é'; $é bash -c 'é'",
        ] {
            for t in [t.to_string(), t.repeat(300), format!("{t} ").repeat(50)] {
                read(&t);
                written_out(&t);
            }
        }
        let deep = "$(".repeat(5000);
        read(&deep);
        read(&format!("\"{deep}"));
        written_out(&"bash -c ".repeat(2000));
    }
}
