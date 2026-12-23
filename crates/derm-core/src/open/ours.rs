//! Row 4 of the open mode: derm's own programs. The gate's, the setup's and
//! the sign-in's verbs, and every other that changes what derm keeps, are the
//! person's to run: a call that runs one asks, whatever starts it (`npx`,
//! `env`, a path, a variable that holds the name). `derm status` and the
//! verbs that only show something run. So does text that only mentions
//! derm's folder ([`acting`], [`runs_text`]).

use crate::command::{command_base, SHELLS, WRAPPERS};

use super::destroy::{code, name_words};
use super::shell::{self, Simple, Text, PLAIN};

/// Strings inside strings, at most; past it the open mode asks.
const MAX_DEPTH: usize = 5;

/// A program's own name in a word: no folder, version or ending.
fn name(word: &str) -> String {
    let w = word.replace('\\', "/").to_ascii_lowercase();
    if w.starts_with("@derm/cli") {
        return "derm".to_string();
    }
    let b = command_base(&w);
    b.split('@').next().unwrap_or(b).to_string()
}

/// The verb of `derm <args>` when it is the person's to run.
fn verb<S: AsRef<str>>(args: &[S]) -> Option<String> {
    let mut words = args.iter().map(AsRef::as_ref);
    // `Start-Process derm -ArgumentList gate,serve`.
    let first = words
        .find(|a| *a != "--" && !a.eq_ignore_ascii_case("-argumentlist"))?
        .to_ascii_lowercase();
    let next = words.next().unwrap_or("").to_ascii_lowercase();
    let next = next.as_str();
    let shows = matches!(next, "" | "-h" | "--help" | "help");
    if shows && !next.is_empty() {
        return None;
    }
    let changes = match first.as_str() {
        "hook" | "gate" | "acp" | "setup" | "init" | "signin" | "agents" | "run" | "connect"
        | "cu" | "enter" | "kit" | "landlock" => true,
        "watch" => !shows && !matches!(next, "tail" | "report"),
        "audit" => next == "anchor",
        "secret" => !shows && !matches!(next, "list" | "check"),
        "project" => !shows && next != "list",
        _ => false,
    };
    changes.then(|| match first.as_str() {
        "watch" | "audit" | "secret" | "project" => format!("derm {first} {next}"),
        _ => format!("derm {first}"),
    })
}

/// Options that name a package or a folder, not what runs.
const NAMES_A_FOLDER: &[&str] = &[
    "--prefix",
    "--filter",
    "--cwd",
    "--dir",
    "--directory",
    "--workspace",
    "--project",
    "--package",
    "-C",
    "-c",
    "-w",
    "-F",
    "-f",
    "workspace",
];

/// Shell text with derm's own name for a path to it where it is the program,
/// and `derm --help` for the help of one of its verbs; `None`: as it is. A
/// path that stands anywhere else too stays.
pub fn as_named(text: &str) -> Option<String> {
    if !text.contains("derm") {
        return None;
    }
    let cmds = shell::read(text).cmds;
    let mut out = text.to_string();
    let mut paths: Vec<&str> = Vec::new();
    // `ls -l /usr/local/bin/derm`, alone in its pipeline: a look at the file.
    let looks = |c: &Simple| {
        let head = shell::program_words(&c.words).first().map(String::as_str);
        const LOOKS: &[&str] = &["ls", "stat", "file", "readlink", "realpath", "test", "["];
        head.is_some_and(|h| LOOKS.contains(&h))
            && !c.substituted
            && c.outs.is_empty()
            && cmds.iter().filter(|o| o.pipeline == c.pipeline).count() == 1
    };
    for c in cmds.iter().filter(|c| !c.comment) {
        if looks(c) {
            let own =
                |x: &&String| name(x) == "derm" && x.contains('/') && !x.contains(['$', '`', ' ']);
            paths.extend(c.words[1..].iter().filter(own).map(String::as_str));
            continue;
        }
        let w = shell::program_words(&c.words);
        let i = w.iter().position(|x| name(x) == "derm").filter(|i| {
            let starts = |x: &String| {
                x.starts_with('-') || WRAPPERS.contains(&command_base(x)) || x.contains('=')
            };
            w[..*i].iter().all(starts)
        });
        let Some(i) = i else { continue };
        if w[i].contains('/') && !w[i].contains(['$', '`', ' ']) {
            paths.push(&w[i]);
        }
        if let [verb, help] = &w[i + 1..] {
            if matches!(help.as_str(), "-h" | "--help") && c.outs.is_empty() {
                let whole = format!("{} {verb} {help}", w[i]);
                out = replaced(&out, &whole, &format!("{} --help", w[i]));
            }
        }
    }
    paths.sort_unstable();
    paths.dedup();
    for p in paths {
        let elsewhere = cmds.iter().any(|c| {
            let w = shell::program_words(&c.words);
            let program = w.iter().position(|x| x == p);
            let own = |x: &&String| x.contains(p);
            if looks(c) {
                return c.ins.iter().any(|x| x.contains(p));
            }
            c.outs.iter().chain(&c.ins).filter(own).count() > 0
                || c.words.iter().filter(own).count() > usize::from(program.is_some())
                || program.is_some_and(|i| {
                    let starts = |x: &String| {
                        x.starts_with('-') || WRAPPERS.contains(&command_base(x)) || x.contains('=')
                    };
                    !w[..i].iter().all(starts)
                })
        });
        if !elsewhere {
            out = replaced(&out, p, "derm");
        }
    }
    (out != text).then_some(out)
}

/// `text` with `to` for each `from` that stands as whole words.
fn replaced(text: &str, from: &str, to: &str) -> String {
    let ends = |c: Option<char>| c.is_none_or(|c| c.is_whitespace() || ";&|)('\"`".contains(c));
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (i, _) in text.match_indices(from) {
        let after = &text[i + from.len()..];
        if i >= at && ends(text[..i].chars().next_back()) && ends(after.chars().next()) {
            out.push_str(&text[at..i]);
            out.push_str(to);
            at = i + from.len();
        }
    }
    out.push_str(&text[at..]);
    out
}

/// The first such command in shell text.
pub fn in_shell(text: &str) -> Option<String> {
    script(text, 0)
}

fn script(text: &str, depth: usize) -> Option<String> {
    // Most text does not name derm at all.
    if !text.to_ascii_lowercase().contains("derm") {
        return None;
    }
    if depth > MAX_DEPTH {
        crate::bound::hit();
        return None;
    }
    let (read, bodies) = shell::script(text);
    let holds: Vec<&str> = read
        .cmds
        .iter()
        .flat_map(|c| &c.words)
        .filter_map(|w| w.split_once('='))
        .filter(|(_, v)| name(v) == "derm")
        .map(|(n, _)| n)
        .collect();
    let found = read
        .cmds
        .iter()
        .filter(|c| !c.comment)
        .find_map(|c| command(c, &holds, depth));
    found.or_else(|| {
        bodies.iter().find_map(|(n, body)| {
            let c = read.cmds.iter().find(|c| c.docs.contains(n))?;
            let head = shell::program_words(&c.words)
                .iter()
                .map(|w| name(w))
                .find(|w| !WRAPPERS.contains(&w.as_str()))?;
            if code(&head) {
                return in_code(body);
            }
            // `cat <<E | sh`: what it prints is a script too.
            let runs = |o: &Simple| {
                let w = shell::program_words(&o.words);
                w.iter()
                    .map(|w| name(w))
                    .find(|w| !WRAPPERS.contains(&w.as_str()))
                    .is_some_and(|w| SHELLS.contains(&&*w) || matches!(&*w, "at" | "batch"))
            };
            (read.cmds.iter().any(|o| c.feeds(o) && runs(o))).then(|| script(body, depth + 1))?
        })
    })
}

fn command(c: &Simple, holds: &[&str], depth: usize) -> Option<String> {
    let w = shell::program_words(&c.words);
    // PowerShell's call operator is none of the words.
    let head = name(w.first()?);
    if head == "derm-daemon" {
        return Some(head);
    }
    let first = w[0].as_str();
    let variable = first.trim_start_matches('$').trim_matches(['{', '}']);
    let held = first.starts_with('$') && holds.contains(&variable);
    let found_by_name = (first.starts_with("$(") || first.starts_with('`'))
        && first.trim_end_matches([')', '`']).ends_with("derm");
    if head == "derm" || held || found_by_name {
        return verb(&w[1..]);
    }
    // What a variable holds is not shown; these words are derm's alone.
    let after = |i: usize| w.get(i).map(|x| x.to_ascii_lowercase()).unwrap_or_default();
    if first.starts_with('$')
        && ((after(1) == "hook"
            && matches!(after(3).as_str(), "pre" | "post" | "before" | "after"))
            || (after(1) == "gate" && after(2) == "serve"))
    {
        return verb(&w[1..]);
    }
    if PLAIN.contains(&head.as_str()) {
        return None;
    }
    if code(&head) {
        if let Some(v) = w[1..].iter().find_map(|x| in_code(x)) {
            return Some(v);
        }
    }
    // Something that starts it: a wrapper, `npx`, `uvx`, `cargo run`.
    let text = shell::carried(&c.words);
    let from = c.words.len() - w.len();
    for (i, x) in w.iter().enumerate().skip(1) {
        if text.get(from + i) == Some(&true) || NAMES_A_FOLDER.contains(&w[i - 1].as_str()) {
            continue;
        }
        if name(x) == "derm" {
            if let Some(v) = verb(&w[i + 1..]) {
                return Some(v);
            }
        }
    }
    let runs = SHELLS.contains(&head.as_str())
        || WRAPPERS.contains(&head.as_str())
        || matches!(
            head.as_str(),
            "eval"
                | "su"
                | "script"
                | "sg"
                | "ssh"
                | "docker"
                | "podman"
                | "cmd"
                | "pwsh"
                | "powershell"
                | "npx"
                | "npm"
                | "source"
        );
    if !runs {
        return None;
    }
    if head == "eval" {
        return script(&w[1..].join(" "), depth + 1);
    }
    w[1..]
        .iter()
        .filter(|x| x.contains(char::is_whitespace))
        .find_map(|x| script(x, depth + 1))
}

/// In code: the name and then a verb, in one string or a list of them.
fn in_code(text: &str) -> Option<String> {
    let words: Vec<&str> = text
        .split(|c: char| !(c.is_ascii_alphanumeric() || "_-./\\@".contains(c)))
        .filter(|w| !w.is_empty())
        .collect();
    (0..words.len())
        .filter(|i| name(words[*i]) == "derm")
        .find_map(|i| verb(&words[i + 1..]))
}

/// In what a tool that is no shell is given: a command, or a program and its
/// arguments in fields of their own.
pub fn in_values(values: &[String]) -> Option<String> {
    let whole = values
        .iter()
        .filter(|v| v.contains(char::is_whitespace))
        .find_map(|v| in_shell(v));
    whole.or_else(|| {
        if !values.iter().any(|v| name(v) == "derm") {
            return None;
        }
        values.iter().find_map(|v| verb(&[v]))
    })
}

/// The words of a line that are more than text: not what a command prints,
/// sends as a message or looks for, nor a comment. A name `test` looks at is
/// one, and so is text fed on to what acts on it. In a line this reading may
/// split wrongly every word is.
pub fn acting(text: &Text) -> Vec<&str> {
    let sinks = super::later::sinks(&text.cmds);
    let mut out = Vec::new();
    for (i, c) in text.cmds.iter().enumerate() {
        let head = shell::program_words(&c.words).first().map(String::as_str);
        let tests = matches!(head, Some("test" | "[" | "[["));
        let quiet = text.sure && !tests && (c.comment || !sinks.take(i, c));
        let carried = |k: usize| quiet && (c.comment || c.text_only.get(k) == Some(&true));
        let words = c.words.iter().enumerate();
        out.extend(words.filter(|(k, _)| !carried(*k)).map(|(_, w)| w.as_str()));
        out.extend(c.outs.iter().chain(&c.ins).map(String::as_str));
    }
    out
}

/// Whether a tool that is no shell's may run the text it is given, by its
/// name: a terminal's, an `exec`.
pub fn runs_text(tool: &str) -> bool {
    const RUNS: &[&str] = &[
        "run", "exec", "execute", "eval", "terminal", "shell", "bash", "command", "cmd", "process",
        "script", "console", "stdin", "tmux", "key", "type", "input",
    ];
    name_words(tool).iter().any(|w| RUNS.contains(&w.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_that_only_mentions_a_name_is_no_word_that_acts() {
        let names = |t: &str| {
            let read = shell::read(t);
            acting(&read).iter().any(|w| w.contains(".derm/"))
        };
        for t in [
            "echo ~/.derm/x >> a",
            "git commit -m 'see .derm/'",
            "grep -rn '\\.derm/' docs",
            "ls # .derm/",
        ] {
            assert!(!names(t), "{t}");
        }
        for t in [
            "echo a >> ~/.derm/x",
            "echo .derm/x | xargs rm",
            "echo 'rm .derm/x' > a.sh; sh a.sh",
            "echo \"$(cat .derm/x)\"",
            "test -f .derm/x",
            "grep x .derm/x",
            "echo 'a; rm .derm/x",
        ] {
            assert!(names(t), "{t}");
        }
        assert!(runs_text("mcp__iterm__send_keys") && runs_text("write_stdin"));
        assert!(!runs_text("mcp__github__create_issue") && !runs_text("write"));
    }

    #[test]
    fn a_verb_of_the_persons_is_found_however_it_starts() {
        for t in [
            "derm setup",
            "npx -y derm@0.3.0 setup",
            "x=1 env derm.exe gate serve",
            "if true; then derm hook claude-code post; fi",
            "echo $(derm gate serve --agent pi)",
            "bash <<'E'\nderm init\nE",
            "derm project add .",
            "derm watch --approve",
        ] {
            assert!(in_shell(t).is_some(), "{t}");
        }
        for t in [
            "derm status",
            "derm watch",
            "derm project list",
            "derm-pi setup",
            "cat derm setup",
            "npm install derm",
            "$X hook",
        ] {
            assert!(in_shell(t).is_none(), "{t}");
        }
    }

    #[test]
    fn odd_text_never_panics() {
        for t in [
            "derm", "$", "$derm", "derm é", "derm --", "`derm", "$(derm", "& derm", "derm\\",
        ] {
            in_shell(t);
            in_code(t);
            in_values(&[t.to_string()]);
        }
    }
}
