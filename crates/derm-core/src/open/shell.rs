//! The open mode's own reading of shell text: simple commands with their
//! words, redirect targets and pipelines, substitutions read as commands of
//! their own and still kept in the word that holds them. Used where the open
//! mode must tell a read from a write (`super::later`, `super::secrets`); a
//! misreading may only add an ask, so what no command accounts for is kept by
//! the callers. Text in, no file is looked at.

use crate::shell_text::segments;

/// Substitutions and groups read into, at most; deeper text stays in the word
/// that holds it.
const MAX_DEPTH: usize = 12;
/// Characters of substitutions kept as text of their own, at most: one inside
/// another is kept again. Past it the reading is not sure.
const MAX_NESTED: usize = 64 * 1024;

/// One simple command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Simple {
    /// Its words with quotes removed; a substitution stays in as written.
    pub words: Vec<String>,
    /// Files its redirects write (`>`, `>>`, `>|`, `&>`, `<>`).
    pub outs: Vec<String>,
    /// Files its redirects read (`<`, `<>`).
    pub ins: Vec<String>,
    /// Commands with one number are one pipeline, in order.
    pub pipeline: usize,
    /// Inside `$(...)`, backticks, `<(...)` or `>(...)`.
    pub substituted: bool,
    /// A comment, as one command whose first word is `#`.
    pub comment: bool,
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
        let fresh = Open::new(next, o.cmd.substituted);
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
        let mut o = Open::new(first, sub);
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
                }
                '&' if self.peek(1) == Some('>') => {
                    o.end_word();
                    self.i += 1;
                    while self.peek(1) == Some('>') {
                        self.i += 1;
                    }
                    o.next = Next::Out;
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
            "<<" | "<<-" => Next::Skip,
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
    /// left open, `$'...'` (whose backslashes it does not read), a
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
            open: false,
        };
        r.list(None, false, None, 0);
        // A closer with no opener ends nothing at the top.
        base = r.pipelines + 1;
        open |= (r.open && n == 0) || r.held > MAX_NESTED;
        out.append(&mut r.out);
        nested.append(&mut r.nested);
    }
    let sure = !open
        && !text.contains("$'")
        && !text.contains(|c: char| c.is_control() && c != '\t' && c != '\n')
        && !nested.iter().any(|t| t.contains("<<"));
    Text {
        cmds: out,
        nested,
        sure,
    }
}

#[cfg(test)]
mod tests {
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
