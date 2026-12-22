//! Here-documents, cut out of shell text the way bash reads them (G6 part 0,
//! `plans/gate_shell_matcher_plan.md` section 0).
//!
//! The splitters (`installs::parse::commands`, `command::fed_commands`) read
//! text left to right with one quote state. A here-document's body is not
//! shell text to the shell that holds it: bash takes every line after the
//! operator's line, up to the delimiter line, as the body, whatever quotes it
//! holds (bash manual 3.6.6). Read in place, one apostrophe in a body
//! (`it's`) opened a quote that ran past the delimiter and hid the commands
//! after it from steps 7d and 7e and from section 7's command rules
//! (`cat > f <<'EOF'` / `it's` / `EOF` / `rm -rf /etc` was allowed under
//! the shipped preset, 16 Dec 2026; fixture case 9541).
//!
//! [`segments`] returns the text with every body taken out, then each body
//! on its own, then each body line on its own. Each segment is split with a
//! fresh quote state, so nothing in a body can hide a line outside it. A body
//! is still read as commands, as before (a shell's here-document is a
//! script; `contracts/policy.md` section 4, step 7d continued), now twice:
//! as one text and line by line, which can only find more commands.
//!
//! The operator is found only outside quotes and comments; `<<<` is a
//! here-string, not a here-document. A missing delimiter line takes the
//! body to the end of the text, as bash does (with a warning).

const MAX_DEPTH: usize = 4;

/// The text without its here-document bodies, then every body, then every
/// body line. A text with no here-document comes back as itself, alone.
pub fn segments(text: &str) -> Vec<String> {
    segments_at(text, 0, &mut Vec::new())
}

/// One here-document of a text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Body {
    /// Its first character and the one after its last, by characters.
    pub start: usize,
    pub end: usize,
    /// Its delimiter was quoted, so the shell expands nothing in it.
    pub quoted: bool,
}

/// The text's own here-documents, in the order of their operators.
pub fn bodies(text: &str) -> Vec<Body> {
    let mut out = Vec::new();
    segments_at(text, 0, &mut out);
    out
}

fn segments_at(text: &str, depth: usize, places: &mut Vec<Body>) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut outer = String::with_capacity(text.len());
    let mut bodies: Vec<String> = Vec::new();
    // Delimiters opened on the current line, in order, and whether `<<-`
    // strips leading tabs before the delimiter is matched.
    let mut pending: Vec<(String, bool, bool)> = Vec::new();
    let mut quote: Option<char> = None;
    // A `#` starts a comment only where a word could start.
    let mut word_start = true;
    let mut i = 0;
    while i < n {
        let ch = chars[i];
        if let Some(q) = quote {
            outer.push(ch);
            if q == '"' && ch == '\\' && i + 1 < n {
                outer.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match ch {
            '\\' => {
                outer.push(ch);
                if i + 1 < n {
                    outer.push(chars[i + 1]);
                }
                i += 2;
                word_start = false;
                continue;
            }
            '\'' | '"' => {
                quote = Some(ch);
                outer.push(ch);
            }
            '#' if word_start => {
                while i < n && chars[i] != '\n' {
                    outer.push(chars[i]);
                    i += 1;
                }
                continue;
            }
            // `<<<` and longer: a here-string, never a here-document.
            '<' if chars.get(i + 1) == Some(&'<') && chars.get(i + 2) == Some(&'<') => {
                while i < n && chars[i] == '<' {
                    outer.push('<');
                    i += 1;
                }
                word_start = true;
                continue;
            }
            '<' if chars.get(i + 1) == Some(&'<') => {
                let mut j = i + 2;
                let strip = chars.get(j) == Some(&'-');
                if strip {
                    j += 1;
                }
                while j < n && (chars[j] == ' ' || chars[j] == '\t') {
                    j += 1;
                }
                let (delim, end) = delimiter(&chars, j);
                outer.extend(&chars[i..end]);
                if !delim.is_empty() {
                    let quoted = chars[j..end].iter().any(|c| matches!(c, '\'' | '"' | '\\'));
                    pending.push((delim, strip, quoted));
                }
                i = end;
                word_start = false;
                continue;
            }
            '\n' if !pending.is_empty() => {
                outer.push('\n');
                i += 1;
                for (delim, strip, quoted) in std::mem::take(&mut pending) {
                    let mut body = String::new();
                    let start = i;
                    let mut stop = n;
                    while i < n {
                        let end = chars[i..]
                            .iter()
                            .position(|c| *c == '\n')
                            .map_or(n, |p| i + p);
                        let line: String = chars[i..end].iter().collect();
                        let from = i;
                        i = if end < n { end + 1 } else { n };
                        let cmp = if strip {
                            line.trim_start_matches('\t')
                        } else {
                            line.as_str()
                        };
                        if cmp == delim {
                            stop = from;
                            break;
                        }
                        body.push_str(&line);
                        body.push('\n');
                    }
                    bodies.push(body);
                    places.push(Body {
                        start,
                        end: stop,
                        quoted,
                    });
                }
                word_start = true;
                continue;
            }
            _ => outer.push(ch),
        }
        word_start = matches!(
            ch,
            // Not `\r`: bash reads a carriage return as part of a word (G6F-1).
            ' ' | '\t' | '\n' | ';' | '&' | '|' | '(' | ')' | '<' | '>'
        );
        i += 1;
    }
    let mut out = vec![outer];
    for body in bodies {
        if depth < MAX_DEPTH {
            out.extend(segments_at(&body, depth + 1, &mut Vec::new()));
        } else {
            out.push(body.clone());
        }
        out.extend(body.lines().map(str::to_string));
    }
    out
}

/// The delimiter word after `<<` or `<<-` with its quotes removed, and where
/// the word ends: at an unquoted blank, newline or operator character.
fn delimiter(chars: &[char], start: usize) -> (String, usize) {
    let mut out = String::new();
    let mut i = start;
    let mut quote: Option<char> = None;
    while i < chars.len() {
        let c = chars[i];
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => out.push(c),
            None => match c {
                '\'' | '"' => quote = Some(c),
                '\\' => {
                    if let Some(&next) = chars.get(i + 1) {
                        out.push(next);
                        i += 1;
                    }
                }
                ' ' | '\t' | '\n' | ';' | '&' | '|' | '<' | '>' | '(' | ')' => break,
                _ => out.push(c),
            },
        }
        i += 1;
    }
    (out, i)
}

#[cfg(test)]
mod tests {
    use super::segments;

    #[test]
    fn a_body_cannot_hide_the_lines_after_it() {
        let s = segments("cat > /tmp/n <<'eof'\nit's\neof\nrm -rf /etc\necho 'x'");
        assert_eq!(s[0], "cat > /tmp/n <<'eof'\nrm -rf /etc\necho 'x'");
        assert!(s.contains(&"it's\n".to_string()));
        assert!(s.contains(&"it's".to_string()));
    }

    #[test]
    fn no_here_document_is_one_segment() {
        assert_eq!(
            segments("echo 'a<<b' # <<x\nls"),
            vec!["echo 'a<<b' # <<x\nls"]
        );
        assert_eq!(segments("cat <<< 'x'\nls"), vec!["cat <<< 'x'\nls"]);
    }

    #[test]
    fn two_bodies_on_one_line_and_tab_stripping() {
        let s = segments("cat <<'a' <<-b\nx\na\n\ty\n\tb\nls");
        assert_eq!(s[0], "cat <<'a' <<-b\nls");
        assert!(s.contains(&"x\n".to_string()));
        assert!(s.contains(&"\ty\n".to_string()));
    }

    #[test]
    fn a_missing_delimiter_takes_the_rest() {
        let s = segments("cat <<eof\n$x\nrm -rf /");
        assert_eq!(s[0], "cat <<eof\n");
        assert!(s.contains(&"rm -rf /".to_string()));
    }
}
