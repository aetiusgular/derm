//! Here-documents, read beside the text that holds them. A document is no shell text to
//! the shell that reads it, whatever quotes it holds: it ends at the line that repeats the
//! word behind `<<`. The splitters read a text in one go, with its documents in it, so an
//! odd quote in one ran on past its end and hid the commands behind it.
//!
//! What this gives is read as well as the text and never in its place, so it only finds
//! more. Where a document ends was run with bash 5.2.21.

use std::collections::HashSet;

use crate::command::command_base;

const MAX_DEPTH: usize = 4;

/// Programs that take a document for text, or for code that is no shell's. Any other may
/// hand it to a shell (`at`, `sudo -s`), so its document is read.
const TAKES_TEXT: &[&str] = &[
    "cat",
    "tee",
    "git",
    "gh",
    "glab",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "sed",
    "awk",
    "jq",
    "yq",
    "wc",
    "head",
    "tail",
    "sort",
    "uniq",
    "cut",
    "tr",
    "diff",
    "patch",
    "echo",
    "printf",
    "read",
    "cd",
    "ls",
    "mkdir",
    "touch",
    "chmod",
    "cp",
    "mv",
    "rm",
    "test",
    "[",
    "true",
    "false",
    "set",
    "export",
    "less",
    "base64",
    "pbcopy",
    "xclip",
    "apply_patch",
    "curl",
    "kubectl",
    "psql",
    "mysql",
    "sqlite3",
    "node",
    "deno",
    "bun",
    "python",
    "python3",
    "ruby",
    "perl",
    "php",
];
/// Shells, and what starts one: a line that names one anywhere may hand the document to it.
const SHELLS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "csh", "tcsh", "rbash", "yash",
    "su", "ssh",
];
/// Programs and words of the shell's that a command stands behind.
const BEFORE: &[&str] = &[
    "sudo", "doas", "env", "command", "exec", "nohup", "nice", "time", "timeout", "stdbuf", "if",
    "then", "else", "elif", "do", "while", "until", "!",
];

/// The commands of `line` that a document of the operator at `at` can reach: its own, with
/// the pipeline behind it, or all of them where a group ends before the operator.
fn reached(line: &str, at: usize) -> &str {
    let b = line.as_bytes();
    let ends = |i: &usize| match b[*i] {
        b'&' => !b[..*i].ends_with(b">") && !b[i + 1..].starts_with(b">"),
        b'\n' => !b[..*i].ends_with(b"\\"),
        c => c == b';',
    };
    let from = (0..at).rev().find(ends).map_or(0, |i| i + 1);
    let to = (at..b.len()).find(ends).unwrap_or(b.len());
    let before = line[from..at].trim().trim_end_matches('<').trim_end();
    let group = before.starts_with([')', '}']) || ["done", "fi", "esac"].contains(&before);
    if group || line[at..to].contains(['(', '{']) {
        return line;
    }
    &line[from..to]
}

/// Whether a program in `line` may hand a document to a shell.
fn hands_on(line: &str) -> bool {
    let line = line.replace(['"', '\'', '\\'], "");
    let line = line.replace(">&", ">").replace("&>", ">");
    line.split([';', '|', '&', '(', ')', '`', '{', '}', '\n'])
        .any(|command| {
            let mut words = command.split_whitespace().map(command_base).peekable();
            if words.clone().any(|w| SHELLS.contains(&w)) {
                return true;
            }
            while words
                .next_if(|w| w.contains(['=', '<', '>', '$']))
                .is_some()
            {}
            match words.next() {
                None => false,
                Some(w) if w.starts_with('#') => false,
                Some(w) if BEFORE.contains(&w) => {
                    let mut behind = words.skip_while(|w| BEFORE.contains(w)).peekable();
                    behind.peek().is_some() && !behind.any(|w| TAKES_TEXT.contains(&w))
                }
                Some(w) => !TAKES_TEXT.contains(&w),
            }
        })
}

/// `<<word`.
struct Operator {
    /// The word without its quotes.
    end: String,
    /// `<<-`: the end may stand behind tabs.
    tabs: bool,
    /// With quotes in the word the shell runs nothing in the document.
    quoted: bool,
}

/// The texts to read beside `text`, each by itself; none where no document ends in it.
pub fn beside(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    if text.contains("<<") {
        add(text, 0, &mut out);
        let mut there = HashSet::new();
        out.retain(|t| there.insert(t.trim_end().to_string()));
    }
    out
}

fn add(text: &str, depth: usize, out: &mut Vec<String>) {
    let used = nested(text, depth, out);
    behind_ends(text, &used, out);
}

/// Operators of one line that are looked at one by one; past it each document is read.
const MANY: usize = 16;

/// Whether the document of the operator at `at` in `line` may reach a shell. `behind`: the
/// text behind it, where a pipeline can go on (`cat <<E |`).
fn reaches_a_shell(line: &str, at: usize, behind: &str) -> bool {
    let line = reached(line, at);
    let on = |line: &str| line.trim_end().ends_with('|');
    if hands_on(line) || !on(line) {
        return hands_on(line);
    }
    let told = |l: &&str| !l.trim().is_empty() && !l.trim_start().starts_with('#');
    for next in behind.lines().take(MANY).filter(told) {
        if hands_on(next) || !on(next) {
            return hands_on(next);
        }
    }
    true
}

/// What a character stands in.
#[derive(Clone, Copy, PartialEq)]
enum In {
    /// `"..."`
    Quotes,
    /// `$(...)`, `<(...)` and `(...)`
    Shell,
    /// Two backticks.
    Ticks,
    /// `${...}`
    Name,
    /// `$((...))`, one for each bracket.
    Sum,
}

/// Reads the text as bash nests it, so that a `<<` in a string, a comment or a sum opens
/// nothing. A text that the fold changed, or a `case` in a substitution, can lead it
/// astray, so [`behind_ends`] reads too. Gives where the lines start that ended one.
fn nested(text: &str, depth: usize, out: &mut Vec<String>) -> HashSet<usize> {
    let b = text.as_bytes();
    let at = |i: usize| b.get(i).copied().unwrap_or(b'\n');
    let mut stack: Vec<In> = Vec::new();
    let mut pending: Vec<(Operator, usize)> = Vec::new();
    let mut outside = String::with_capacity(text.len());
    // Up to where the text is taken, and where the line starts.
    let (mut taken, mut line) = (0, 0);
    let mut used = HashSet::new();
    let mut i = 0;
    while i < b.len() {
        let inside = stack.last().copied();
        let code = matches!(inside, None | Some(In::Shell | In::Ticks));
        let starts = i == 0 || b" \t\n;|&()`".contains(&b[i - 1]);
        i += 1;
        match b[i - 1] {
            b'\\' => i += 1,
            b'"' if inside == Some(In::Quotes) => drop(stack.pop()),
            b'"' => stack.push(In::Quotes),
            b'`' if inside == Some(In::Ticks) => drop(stack.pop()),
            b'`' => stack.push(In::Ticks),
            b'$' if at(i) == b'(' && at(i + 1) == b'(' => {
                stack.extend([In::Sum, In::Sum]);
                i += 2;
            }
            b'$' if at(i) == b'(' => {
                stack.push(In::Shell);
                i += 1;
            }
            b'$' if at(i) == b'{' => {
                stack.push(In::Name);
                i += 1;
            }
            b'}' if inside == Some(In::Name) => drop(stack.pop()),
            b'(' if inside == Some(In::Sum) => stack.push(In::Sum),
            b')' if matches!(inside, Some(In::Sum | In::Shell)) => drop(stack.pop()),
            b'\'' if code || (inside == Some(In::Name) && !stack.contains(&In::Quotes)) => {
                let escapes = i > 1 && b[i - 2] == b'$';
                while i < b.len() && b[i] != b'\'' {
                    i += 1 + usize::from(escapes && b[i] == b'\\');
                }
                i += 1;
            }
            b'(' if code && starts && at(i) == b'(' => {
                stack.extend([In::Sum, In::Sum]);
                i += 1;
            }
            b'(' if code => stack.push(In::Shell),
            b'#' if code && starts => i += text[i..].find('\n').unwrap_or(b.len() - i),
            b'<' if code && at(i) == b'<' => {
                let run = b[i..].iter().take_while(|c| **c == b'<').count();
                i += run;
                if run == 1 {
                    let (o, past) = operator(&text[i..]);
                    pending.extend(o.map(|o| (o, i - line)));
                    i += past;
                }
            }
            b'\n' if code => {
                let its = &text[line..i];
                outside.push_str(&text[taken.min(i)..i]);
                taken = i;
                let many = pending.len() > MANY;
                for (o, at) in std::mem::take(&mut pending) {
                    let from = i;
                    let mut to = b.len();
                    while i < b.len() {
                        let end = text[i..].find('\n').map_or(b.len(), |n| i + n);
                        let l = &text[i..end];
                        let l = if o.tabs {
                            l.trim_start_matches('\t')
                        } else {
                            l
                        };
                        let rest = l.strip_prefix(o.end.as_str());
                        let closes = !stack.is_empty() && rest.is_some_and(|r| r.starts_with(')'));
                        if closes || rest.is_some_and(|r| matches!(r, "" | "\r")) {
                            to = i;
                            used.insert(i);
                            i = end - rest.map_or(0, str::len);
                            // Its line's end is the text's, and read here.
                            i += usize::from(!closes && i < b.len() && b[i] == b'\r');
                            i += usize::from(!closes && i < b.len());
                            break;
                        }
                        i = (end + 1).min(b.len());
                    }
                    let document = &text[from..to];
                    if !o.quoted {
                        run_in(document, out);
                    }
                    if depth < MAX_DEPTH && (many || reaches_a_shell(its, at, &text[i..])) {
                        add(document, depth + 1, out);
                        out.push(document.to_string());
                    }
                    outside.push('\n');
                    taken = i;
                }
                line = i;
            }
            _ => {}
        }
    }
    if !used.is_empty() {
        outside.push_str(text.get(taken..).unwrap_or(""));
        out.push(outside);
    }
    used
}

/// Reads by itself what stands behind each line that may be an end, to the next one: where
/// one of them is none of `used`, the reading above may have taken the wrong one.
fn behind_ends(text: &str, used: &HashSet<usize>, out: &mut Vec<String>) {
    let ends: HashSet<String> = text
        .match_indices("<<")
        .filter_map(|(i, _)| operator(&text[i + 2..]).0)
        .map(|o| o.end)
        .collect();
    let mut stops: Vec<(usize, usize)> = Vec::new();
    let mut start = 0;
    for line in text.split_inclusive('\n') {
        let word = line.trim_start_matches('\t').trim_end();
        // Bash also ends one at the `)` of the substitution that it stands in.
        let closed = word.split_once(')').map_or(word, |(word, _)| word);
        if let Some(word) = [word, closed].into_iter().find(|w| ends.contains(*w)) {
            let tabs = line.len() - line.trim_start_matches('\t').len();
            stops.push((start, start + tabs + word.len()));
        }
        start += line.len();
    }
    if stops.iter().all(|(start, _)| used.contains(start)) {
        return;
    }
    for (n, (_, from)) in stops.iter().enumerate() {
        let to = stops.get(n + 1).map_or(text.len(), |(start, _)| *start);
        // What closes the substitution around the document opens nothing here.
        let behind = text[*from..to].trim_start();
        let past = behind.trim_start_matches(')');
        let closes = past.len() < behind.len();
        let quote = past.strip_prefix(['"', '\'']).filter(|_| closes);
        out.push(quote.unwrap_or(past).to_string());
    }
}

/// The operator whose `<<` stands before `text`, and where its word ends.
fn operator(text: &str) -> (Option<Operator>, usize) {
    let tabs = text.starts_with('-');
    let rest = text.strip_prefix('-').unwrap_or(text);
    let rest = rest.trim_start_matches([' ', '\t']);
    let before = text.len() - rest.len();
    let mut end = String::new();
    let mut quoted = false;
    let mut quote = None;
    let mut chars = rest.char_indices().peekable();
    let mut past = rest.len();
    while let Some((at, c)) = chars.next() {
        match (quote, c) {
            (Some(q), _) if c == q => quote = None,
            (Some(_), _) => end.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                quoted = true;
            }
            // `$'EOF'` is `EOF`.
            (None, '$') if matches!(chars.peek(), Some((_, '\'' | '"'))) => {}
            (None, '\\') => {
                quoted = true;
                end.extend(chars.next().map(|(_, c)| c));
            }
            (None, _) if " \t\r\n;|&()<>".contains(c) => {
                past = at;
                break;
            }
            (None, _) => end.push(c),
        }
    }
    let word = quoted || !end.is_empty();
    (
        word.then_some(Operator { end, tabs, quoted }),
        before + past,
    )
}

/// What the shell runs in a document: `$(...)` and what stands between two backticks.
fn run_in(document: &str, out: &mut Vec<String>) {
    let mut chars = document.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '`' => {
                let mut end = document.len();
                while let Some((i, c)) = chars.next() {
                    match c {
                        '\\' => {
                            chars.next();
                        }
                        '`' => {
                            end = i;
                            break;
                        }
                        _ => {}
                    }
                }
                out.push(document[at + 1..end].to_string());
            }
            '$' if matches!(chars.peek(), Some((_, '('))) => {
                let (mut open, mut quote, mut end) = (0, None, document.len());
                while let Some((i, c)) = chars.next() {
                    match (quote, c) {
                        (Some('\''), '\'') => quote = None,
                        (Some('\''), _) => {}
                        (_, '\\') => {
                            chars.next();
                        }
                        (Some(q), _) if c == q => quote = None,
                        (Some(_), _) => {}
                        (None, '\'' | '"') => quote = Some(c),
                        (None, '(') => open += 1,
                        (None, ')') if open == 1 => {
                            end = i;
                            break;
                        }
                        (None, ')') => open -= 1,
                        (None, _) => {}
                    }
                }
                out.push(document[at + 2..end].to_string());
            }
            _ => {}
        }
    }
}
