//! The open mode's own reading of shell text: simple commands with their
//! words, redirect targets and pipelines, substitutions read as commands of
//! their own and still kept in the word that holds them. Used where the open
//! mode must tell a read from a write (`super::later`, `super::secrets`); a
//! misreading may only add an ask, so what no command accounts for is kept by
//! the callers. Text in, no file is looked at.

use crate::bound;
use crate::shell_text::{bodies, segments};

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
}

#[derive(Clone, Copy, PartialEq)]
enum Next {
    Word,
    Out,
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
    /// The size of every substitution read.
    held: usize,
    docs: usize,
    chains: usize,
    /// A quote or a substitution ran to the end of the text.
    open: bool,
}

/// The command being read.
struct Open {
    cmd: Simple,
    word: String,
    in_word: bool,
    next: Next,
}

impl Open {
    fn new(pipeline: usize, substituted: bool) -> Open {
        Open {
            cmd: Simple {
                pipeline,
                substituted,
                ..Simple::default()
            },
            word: String::new(),
            in_word: false,
            next: Next::Word,
        }
    }

    fn end_word(&mut self) {
        if !self.in_word {
            return;
        }
        self.in_word = false;
        let w = std::mem::take(&mut self.word);
        match std::mem::replace(&mut self.next, Next::Word) {
            Next::Word => self.cmd.words.push(w),
            Next::Out => self.cmd.outs.push(w),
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
        let mut fresh = Open::new(next, o.cmd.substituted);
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
        self.list(Some(closer), true, None, depth + 1);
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
        let mut o = Open::new(first, sub);
        self.chains += 1;
        o.cmd.level = depth;
        o.cmd.chain = self.chains;
        while let Some(ch) = self.peek(0) {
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
                        ..Simple::default()
                    });
                    self.i += 1;
                    self.list(Some(')'), sub, None, depth + 1);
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
                    while self.peek(1) == Some('>') {
                        self.i += 1;
                    }
                    o.next = Next::Out;
                }
                '&' if self.peek(1) == Some('&') => {
                    self.i += 1;
                    let chain = o.cmd.chain;
                    self.end(&mut o, false);
                    o.cmd.joined = Joined::And;
                    o.cmd.chain = chain;
                }
                ';' | '&' | '\n' | ')' => self.end(&mut o, false),
                '<' | '>' => self.redirect(&mut o, ch),
                ' ' | '\t' | '\r' | '\u{b}' | '\u{c}' => o.end_word(),
                c => {
                    o.word.push(c);
                    o.in_word = true;
                }
            }
            self.i += 1;
        }
        self.end(&mut o, false);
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
                o.cmd.docs.push(self.docs);
                self.docs += 1;
                Next::Skip
            }
            // A here-string's text is a word of the command.
            "<<<" => Next::Word,
            "<" | "<&" => Next::In,
            "<>" => Next::Both,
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
    /// This reading splits the text where bash does. Not so with a quote
    /// left open, `$'...'` with a `\'` in it (which it does not read), a
    /// here-document inside a substitution, or a control character, which
    /// bash takes for part of a word: then what looks quoted, or a comment,
    /// may be a command.
    pub sure: bool,
}

/// Every simple command of `text`, here-document bodies read as commands
/// after it (`shell_text::segments`).
pub fn read(text: &str) -> Text {
    let mut out = Vec::new();
    let mut nested: Vec<String> = Vec::new();
    let mut open = false;
    let mut base = 0;
    // The first segment is the text itself; a here-document's body is data to
    // the shell that holds it, whatever quotes it has.
    for (n, part) in segments(text).into_iter().enumerate() {
        let mut r = Reader {
            chars: part.chars().collect(),
            i: 0,
            out: Vec::new(),
            nested: Vec::new(),
            pipelines: base,
            held: 0,
            docs: 0,
            chains: base,
            open: false,
        };
        r.list(None, false, None, 0);
        // A closer with no opener ends nothing at the top.
        base = r.pipelines + 1;
        open |= r.open && n == 0;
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
    let sure = !open
        && !(text.contains("$'") && text.contains("\\'"))
        && !text.contains(|c: char| c.is_control() && c != '\t' && c != '\n')
        && !nested.iter().any(|t| t.contains("<<"));
    Text {
        cmds: out,
        nested,
        sure,
    }
}

/// [`read`] of folded text, whose words' kinds are read before the fold,
/// where `-E` and `-e` differ, when the two split alike.
pub fn read_folded(raw: &str, folded: &str) -> Text {
    let low = |v: &mut Vec<String>| v.iter_mut().for_each(|w| w.make_ascii_lowercase());
    if raw.is_ascii() && raw.eq_ignore_ascii_case(folded) {
        let mut t = read(raw);
        for c in &mut t.cmds {
            low(&mut c.words);
            low(&mut c.outs);
            low(&mut c.ins);
        }
        low(&mut t.nested);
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
    let mut outer = String::with_capacity(text.len());
    let mut own = Vec::new();
    let mut at = 0;
    for (n, b) in places.iter().enumerate() {
        outer.extend(&chars[at..b.start]);
        own.push((n, chars[b.start..b.end].iter().collect()));
        at = b.end;
    }
    outer.extend(&chars[at..]);
    (read(&outer), own)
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
    let cmds = read(&text).cmds;
    let own: Vec<&Simple> = cmds.iter().filter(|c| !c.docs.is_empty()).collect();
    let group = |c: &Simple| matches!(c.words.first().map(String::as_str), Some("(" | "{"));
    if own.iter().map(|c| c.docs.len()).sum::<usize>() != places.len() {
        return text;
    }
    let head = |c: &Simple| program_words(&c.words).first().cloned().unwrap_or_default();
    let base = |w: &str| w.rsplit('/').next().unwrap_or(w).to_string();
    let chars: Vec<char> = text.chars().collect();
    let mut drop = vec![false; places.len()];
    // The bodies are read as commands too, after the line's own: a file's
    // name in one is no use of it.
    let line = {
        let mut outer = String::with_capacity(text.len());
        let mut at = 0;
        for b in &places {
            outer.extend(&chars[at..b.start]);
            at = b.end;
        }
        outer.extend(&chars[at..]);
        read(&outer).cmds
    };
    // A group may feed what it prints to another program.
    if line.iter().any(group) {
        return text;
    }
    for c in own {
        let program = head(c);
        if !matches!(program.as_str(), "cat" | "tee") || c.substituted {
            continue;
        }
        let mut files: Vec<String> = c.outs.iter().map(|w| base(w)).collect();
        if program == "tee" {
            files.extend(c.words.iter().skip(1).map(|w| base(w)));
        }
        let fine = line.iter().filter(|o| o.docs != c.docs).all(|o| {
            let passes = PASS_ON.contains(&head(o).as_str());
            (o.pipeline != c.pipeline || passes)
                && (passes
                    || !o
                        .words
                        .iter()
                        .chain(&o.ins)
                        .any(|w| files.contains(&base(w))))
        });
        for d in &c.docs {
            let b = &places[*d];
            let body: String = chars[b.start..b.end].iter().collect();
            drop[*d] = fine && (b.quoted || !(body.contains("$(") || body.contains('`')));
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (b, _) in places.iter().zip(&drop).filter(|(_, d)| **d) {
        out.extend(&chars[at..b.start]);
        at = b.end;
    }
    out.extend(&chars[at..]);
    out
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

    #[test]
    fn redirects_are_no_words() {
        let c = read("cat <in 2>/dev/null >>out x >&2 <<< here &>both").cmds;
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].words, ["cat", "x", "here"]);
        assert_eq!(c[0].ins, ["in"]);
        assert_eq!(c[0].outs, ["/dev/null", "out", "both"]);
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
        ] {
            read(t);
            read(&t.repeat(300));
        }
        let deep = "$(".repeat(5000);
        read(&deep);
        read(&format!("\"{deep}"));
    }
}
