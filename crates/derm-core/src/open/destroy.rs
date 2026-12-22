//! Row 3 of the open mode: a command that destroys, by what it would change
//! (the design's section 4) or by its verb (section 5).
//!
//! An operand is written out as far as the line shows it (`~`, `$HOME`,
//! `$PWD`, braces, a plain assignment before it, the folder the line went
//! into) and then classed: the root, a system folder, a home and what lies
//! directly under it, a disk and what holds the project ask; the project, a
//! temp folder and deeper paths under a home run; anything else is as
//! [`crate::destructive`] answers. A part the line does not show asks only
//! where a whole folder goes ([`Kind::Remove`], [`Kind::Into`],
//! [`Kind::Disk`]), and not where what is known already lies inside a place
//! that runs.
//!
//! Text only; no file is looked at. Read before the fold: `-C` and `-c`,
//! `$X` and `$x` differ. A misreading must not hide what `destructive.rs`
//! finds, which the caller asks first.

use std::collections::HashMap;

use super::places::plain;
use super::shell::{self, Joined, Simple};
use super::OpenCtx;
use crate::bound;
use crate::command::{command_base, is_assignment, SHELLS, WRAPPERS};
use crate::destructive::{classify, operands, target_directory, DISK};
use crate::policy::fold_text;

/// Scripts inside scripts, at most; past it the open mode asks.
const MAX_DEPTH: usize = 5;
/// Words one word's braces make, at most.
const MAX_BRACES: usize = 64;

/// A longer path no system opens; past it the open mode asks.
const MAX_PATH: usize = 4096;

/// A part the line does not show, and a glob.
const UNKNOWN: char = '\u{1}';
const GLOB: char = '\u{2}';
const MARKS: [char; 2] = [UNKNOWN, GLOB];

/// What is done to an operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// One file is written, or files are put in a folder that stays.
    Write,
    /// The thing named is changed or removed, and nothing below it.
    Change,
    /// It goes with all that is in it.
    Remove,
    /// An archive is unpacked there.
    Into,
    Disk,
}

/// Where a path lies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// A home, or a folder above one, the root among them.
    Home,
    /// The project itself, and a folder that holds it.
    Project,
    Parent,
    /// Directly under a home.
    UnderHome,
    /// In the project, a temp folder, or deeper under a home.
    Inside,
    /// One of `destructive.rs`'s, by its words; whether a write there counts.
    Listed(&'static str, bool),
    Temp,
    Other,
}

/// One operand, written out.
struct Target {
    path: String,
    /// Nothing is known of where it starts.
    adrift: bool,
    /// A `..` follows a part the line does not show.
    climbs: bool,
    /// A glob and nothing before it (`*`, `./*`, `*.o`).
    bare: bool,
}

/// One script being read: its folder and what its variables hold.
struct Scope {
    at: String,
    before: String,
    vars: HashMap<String, (String, Option<usize>)>,
    /// What a `for` goes over, where its words are all on the line.
    loops: Vec<(String, String)>,
    /// Names set twice, read, unset or set where it may not happen.
    unclear: Vec<String>,
}

pub struct Destroys {
    homes: Vec<String>,
    projects: Vec<String>,
    cwd: String,
}

type Why = Option<String>;

fn changes(what: &str, program: &str) -> Why {
    Some(format!("command changes {what}: `{program}`"))
}

fn destroys(what: &str, program: &str) -> Why {
    Some(format!("command destroys {what}: `{program}`"))
}

/// A path as the lists are, its marks kept.
fn folded(path: &str) -> String {
    let mut out = String::new();
    for piece in path.split_inclusive(MARKS) {
        let mark = piece.chars().next_back().filter(|c| MARKS.contains(c));
        out.push_str(&fold_text(piece.trim_end_matches(MARKS)));
        out.extend(mark);
    }
    out
}

impl Destroys {
    pub fn new(ctx: &OpenCtx) -> Destroys {
        let clean = |p: &String| plain(&fold_text(p));
        let mut homes: Vec<String> = ctx.home.iter().chain(&ctx.homes).map(clean).collect();
        homes.retain(|h| h.len() > 1);
        homes.dedup();
        let mut it = Destroys {
            homes,
            projects: Vec::new(),
            cwd: ctx.cwd.as_ref().map(clean).unwrap_or_default(),
        };
        // A home, the root or a system folder is no project. A container's
        // `/app` or `/usr/src/app` is one.
        let own = |p: &String| {
            !it.above_a_home(p)
                && (p.starts_with("/usr/src/")
                    || classify(p).is_none_or(|c| c.what == "a top-level folder"))
        };
        it.projects = ctx
            .cwd
            .iter()
            .chain(&ctx.folders)
            .map(clean)
            .filter(own)
            .collect();
        it
    }

    fn above_a_home(&self, p: &str) -> bool {
        p == "/"
            || self.homes.iter().any(|h| {
                h.strip_prefix(p)
                    .is_some_and(|r| r.is_empty() || r.starts_with('/'))
            })
    }

    fn place(&self, p: &str) -> Place {
        let below = |a: &str| p.strip_prefix(a).is_some_and(|r| r.starts_with('/'));
        if p == "/" {
            return Place::Listed("the filesystem root", true);
        }
        if self.above_a_home(p) {
            return Place::Home;
        }
        if self.projects.iter().any(|x| x == p) {
            return Place::Project;
        }
        if self.projects.iter().any(|x| below(x)) {
            return Place::Inside;
        }
        let holds = |x: &String| x.strip_prefix(p).is_some_and(|r| r.starts_with('/'));
        if self.projects.iter().any(holds) {
            return Place::Parent;
        }
        if let Some(h) = self.homes.iter().find(|h| below(h)) {
            return match p[h.len() + 1..].contains('/') {
                true => Place::Inside,
                false => Place::UnderHome,
            };
        }
        let temp = ["/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp"];
        if temp.contains(&p) {
            return Place::Temp;
        }
        if temp.iter().any(|t| below(t)) || p.contains("/var/folders/") {
            return Place::Inside;
        }
        match classify(p) {
            Some(c) => Place::Listed(c.what, c.strong),
            None => Place::Other,
        }
    }

    /// Every path `word` may be.
    fn targets(&self, word: &str, s: &Scope, line: Option<usize>) -> Vec<Target> {
        // `"$d"` of `for d in a b` is `{a,b}`.
        let mut word = word.to_string();
        for (name, words) in &s.loops {
            word = word.replace(&format!("${{{name}}}"), words);
            let bare = format!("${name}");
            let whole = |r: &str| !r.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
            if let Some(i) = word.find(&bare).filter(|i| whole(&word[i + bare.len()..])) {
                word.replace_range(i..i + bare.len(), words);
            }
        }
        braces(&word)
            .iter()
            .filter(|w| !w.is_empty())
            .map(|w| self.target(&self.written_out(w, s, line), s))
            .collect()
    }

    fn target(&self, w: &str, s: &Scope) -> Target {
        let bare = {
            let w = w.trim_start_matches("./");
            w.contains(GLOB) && !w.contains(UNKNOWN) && !w.contains('/')
        };
        let whole = if w.starts_with(['/', UNKNOWN]) || s.at.is_empty() {
            w.to_string()
        } else {
            format!("{}/{w}", s.at)
        };
        let adrift = whole.starts_with(UNKNOWN)
            || (s.at.is_empty() && !whole.starts_with('/') && whole.contains(MARKS));
        let mut parts: Vec<&str> = Vec::new();
        let mut climbs = false;
        for p in whole.split('/') {
            match p {
                "" | "." => {}
                ".." => match parts.last() {
                    Some(l) if *l != ".." => {
                        climbs |= l.contains(MARKS);
                        parts.pop();
                    }
                    _ if whole.starts_with('/') => {}
                    _ => parts.push(".."),
                },
                p => parts.push(p),
            }
        }
        let lead = if whole.starts_with('/') { "/" } else { "" };
        Target {
            path: format!("{lead}{}", parts.join("/")),
            adrift,
            climbs,
            bare,
        }
    }

    /// `word` with what the line shows of its variables and home put in, and
    /// a mark for each part it does not.
    fn written_out(&self, word: &str, s: &Scope, line: Option<usize>) -> String {
        let home = self.homes.first();
        let mut out = String::new();
        let mut rest = word;
        if let Some(r) = word.strip_prefix('~') {
            let end = r.find('/').unwrap_or(r.len());
            match (home, &r[..end]) {
                (Some(h), "") => out.push_str(h),
                (Some(h), user) if user.chars().all(|c| c.is_ascii_alphanumeric()) => {
                    out.push_str(h.rsplit_once('/').map_or("", |(up, _)| up));
                    out.push('/');
                    out.push_str(user);
                }
                _ => out.push(UNKNOWN),
            }
            rest = &r[end..];
        }
        let value = |name: &str| -> String {
            let known = match name {
                "HOME" => home.cloned(),
                "PWD" => Some(s.at.clone()),
                "USER" | "LOGNAME" => {
                    home.and_then(|h| h.rsplit_once('/').map(|(_, u)| u.to_string()))
                }
                _ => s
                    .vars
                    .get(name)
                    .filter(|(_, c)| c.is_none() || *c == line)
                    .map(|(v, _)| v.clone()),
            };
            let clear = !s.unclear.iter().any(|u| u == name || u == "*");
            known
                .filter(|v| clear && !v.is_empty())
                .unwrap_or_else(|| UNKNOWN.to_string())
        };
        let mut c = rest.char_indices().peekable();
        while let Some((i, ch)) = c.next() {
            let after = &rest[i + ch.len_utf8()..];
            let skip = match ch {
                '`' => {
                    out.push(UNKNOWN);
                    after.find('`').map_or(after.len(), |n| n + 1)
                }
                '$' if after.starts_with('(') => {
                    let n = closed(after);
                    match after[1..n].trim_end_matches(')').trim() {
                        "pwd" if !s.at.is_empty() => out.push_str(&s.at),
                        _ => out.push(UNKNOWN),
                    }
                    n
                }
                '$' if after.starts_with('{') => {
                    let n = after.find('}').map_or(after.len(), |n| n + 1);
                    let name = after[1..n].trim_end_matches('}');
                    if name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                        out.push_str(&value(name));
                    } else {
                        out.push(UNKNOWN);
                    }
                    n
                }
                '$' => {
                    let n = after
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .unwrap_or(after.len());
                    if n == 0 {
                        // `$1` is a name above; `$@`, `$*`, `$?` are not.
                        out.push(UNKNOWN);
                        after.chars().next().map_or(0, char::len_utf8)
                    } else {
                        out.push_str(&value(&after[..n]));
                        n
                    }
                }
                '*' | '?' => {
                    if !out.ends_with(GLOB) {
                        out.push(GLOB);
                    }
                    0
                }
                '[' if after.contains(']') => {
                    out.push(GLOB);
                    after.find(']').map_or(0, |n| n + 1)
                }
                ch => {
                    out.push(ch);
                    0
                }
            };
            let to = i + ch.len_utf8() + skip;
            while c.peek().is_some_and(|(k, _)| *k < to) {
                c.next();
            }
        }
        folded(&out)
    }

    fn judge(&self, t: &Target, kind: Kind, program: &str) -> Why {
        let p = &t.path;
        // bash's network files are row 2's.
        if p.starts_with("/dev/tcp/") || p.starts_with("/dev/udp/") {
            return None;
        }
        if !p.contains(MARKS) && !t.adrift {
            return self.judge_known(p, kind, program);
        }
        let whole = matches!(kind, Kind::Remove | Kind::Into | Kind::Disk);
        let unread = || changes("a path derm cannot read", program);
        if t.adrift || t.climbs {
            return whole.then(unread).flatten();
        }
        // What stands before the first part that is not shown.
        let first = p.find(MARKS).unwrap_or(p.len());
        let folder = match p[..first].rfind('/') {
            Some(0) => "/",
            Some(i) => &p[..i],
            None => "",
        };
        let place = if folder.is_empty() {
            Place::Other
        } else {
            self.place(folder)
        };
        match place {
            Place::Listed(what, strong) if strong || kind != Kind::Write || folder == "/dev" => {
                return changes(what, program)
            }
            // `rm ~/*`: every file of a home.
            Place::Home
                if kind == Kind::Change && program == "rm" && t.path.ends_with("/\u{2}") =>
            {
                return changes("a home folder", program)
            }
            _ => {}
        }
        if !whole {
            return None;
        }
        if kind == Kind::Disk {
            return None;
        }
        let left = plain(&p.replace(MARKS, ""));
        if repository(&left) {
            return destroys("a repository", program);
        }
        match self.place(&left) {
            Place::Inside => None,
            Place::Project if t.bare => None,
            _ => unread(),
        }
    }

    fn judge_known(&self, p: &str, kind: Kind, program: &str) -> Why {
        let removes = kind == Kind::Remove;
        if p.is_empty() {
            return None;
        }
        if removes && repository(p) {
            return destroys("a repository", program);
        }
        if !p.starts_with('/') {
            // No folder is known to start from.
            return classify(p)
                .filter(|c| c.strong || kind != Kind::Write)
                .and_then(|c| changes(c.what, program));
        }
        match self.place(p) {
            Place::Listed(what, strong) if strong || kind != Kind::Write => changes(what, program),
            Place::Home if kind != Kind::Write => changes("a home folder", program),
            Place::Parent if removes || kind == Kind::Change => {
                changes("a folder that holds the project", program)
            }
            Place::Project if removes => changes("the whole project", program),
            Place::UnderHome if removes => changes("a folder directly under home", program),
            Place::Temp if removes => changes("the whole temp folder", program),
            _ => None,
        }
    }

    fn all(
        &self,
        words: &[&str],
        kind: Kind,
        program: &str,
        s: &Scope,
        line: Option<usize>,
    ) -> Why {
        words.iter().find_map(|w| {
            self.targets(w, s, line)
                .iter()
                .find_map(|t| self.judge(t, kind, program))
        })
    }

    /// The first thing `text`, a shell's, destroys.
    pub fn in_shell(&self, text: &str) -> Why {
        self.script(text, &self.cwd, 0)
    }

    fn script(&self, text: &str, at: &str, depth: usize) -> Why {
        if depth > MAX_DEPTH {
            bound::hit();
            return None;
        }
        let (line, bodies) = shell::script(text);
        let cmds = &line.cmds;
        let mut s = Scope {
            at: at.to_string(),
            before: at.to_string(),
            vars: HashMap::new(),
            loops: loops(cmds),
            unclear: unclear(cmds),
        };
        let sinks = super::later::sinks(cmds);
        let mut outer: Vec<(usize, String)> = Vec::new();
        let mut level = 0;
        let mut inside = 0usize;
        let mut ats: Vec<String> = Vec::new();
        for (i, c) in cmds.iter().enumerate() {
            // A group and a substitution have a folder of their own.
            if c.level > level {
                outer.push((level, s.at.clone()));
            }
            while outer.last().is_some_and(|(l, _)| *l >= c.level) {
                s.at = outer.pop().map(|(_, a)| a).unwrap_or_default();
            }
            level = c.level;
            ats.push(s.at.clone());
            if c.comment {
                continue;
            }
            for w in c.words.iter().take_while(|w| opens(w).is_some()) {
                inside = match opens(w) {
                    Some(true) => inside + 1,
                    _ => inside.saturating_sub(1),
                };
            }
            let line = Some(c.chain);
            let outs: Vec<&str> = c.outs.iter().map(String::as_str).collect();
            let fed = sinks.get(&c.pipeline).filter(|k| **k > i);
            let why = self
                .all(&outs, Kind::Write, ">", &s, line)
                .or_else(|| self.command(&c.words, &s, line, false, depth))
                .or_else(|| sql(cmds, c))
                // What a command prints into a shell is a script.
                .or_else(|| {
                    fed?;
                    let texts = c.words.iter().skip(1).filter(|w| w.contains(' '));
                    texts
                        .into_iter()
                        .find_map(|w| self.script(w, &s.at, depth + 1))
                });
            if why.is_some() {
                return why;
            }
            self.moves(&c.words, &mut s, line);
            let set = c.words.iter().all(|w| is_assignment(w)) && c.level == 0 && inside == 0;
            for w in c.words.iter().filter(|_| set && c.joined != Joined::Or) {
                if let Some((name, v)) = w.split_once('=') {
                    let chain = (c.joined == Joined::And).then_some(c.chain);
                    if let Some(v) = self.value(v, &s, line) {
                        s.vars.insert(name.to_string(), (v, chain));
                    }
                }
            }
        }
        // A here-document runs where its command does.
        bodies.iter().find_map(|(n, body)| {
            let i = cmds.iter().position(|c| c.docs.contains(n));
            let head = i.map(|i| program(&cmds[i].words)).unwrap_or_default();
            if CLIENTS.contains(&head.as_str()) {
                return drops(body).then(|| destroys("a database", &head)).flatten();
            }
            let code = [
                "python", "node", "ruby", "perl", "php", "deno", "bun", "awk", "sed",
            ];
            if code.iter().any(|c| head.starts_with(c)) {
                return None;
            }
            let at = i.map_or(&s.at, |i| &ats[i]);
            self.script(body, at, depth + 1)
        })
    }

    /// The value of a plain assignment: a literal, or a new temp folder.
    fn value(&self, v: &str, s: &Scope, line: Option<usize>) -> Option<String> {
        let inner = v
            .strip_prefix("$(")
            .and_then(|r| r.strip_suffix(')'))
            .or_else(|| v.strip_prefix('`').and_then(|r| r.strip_suffix('`')));
        if let Some(cmd) = inner {
            let w: Vec<&str> = cmd.split_whitespace().collect();
            let plain_one = w.first() == Some(&"mktemp")
                && w[1..]
                    .iter()
                    .all(|a| matches!(*a, "-d" | "-q" | "-dq" | "-qd" | "--directory"));
            return plain_one.then(|| "/tmp/made".to_string());
        }
        let out = self.written_out(v, s, line);
        (!out.contains(MARKS)).then_some(out)
    }

    /// Where the line is after this command.
    fn moves(&self, words: &[String], s: &mut Scope, line: Option<usize>) {
        let w = shell::program_words(words);
        let head = w.first().map(String::as_str).unwrap_or("");
        let to = w
            .get(1..)
            .unwrap_or(&[])
            .iter()
            .find(|a| !a.starts_with('-') || a.as_str() == "-");
        let next = match (head, to.map(String::as_str)) {
            ("popd", _) | ("cd" | "pushd", Some("-")) => s.before.clone(),
            ("cd", None) => self.homes.first().cloned().unwrap_or_default(),
            // Where the project's repository starts.
            ("cd" | "pushd", Some("$(git rev-parse --show-toplevel)"))
                if self.projects.contains(&self.cwd) =>
            {
                self.cwd.clone()
            }
            ("cd" | "pushd" | "Set-Location" | "sl", Some(to)) => {
                let t = self.target(&self.written_out(to, s, line), s);
                let long = t.path.len() > MAX_PATH;
                if long {
                    bound::hit();
                }
                match t.adrift || t.climbs || long {
                    true => UNKNOWN.to_string(),
                    false => t.path,
                }
            }
            _ => return,
        };
        s.before = std::mem::replace(&mut s.at, next);
    }

    fn command(
        &self,
        words: &[String],
        s: &Scope,
        line: Option<usize>,
        fed: bool,
        depth: usize,
    ) -> Why {
        let mut w = shell::program_words(words);
        let mut fed = fed;
        for _ in 0..16 {
            let first = w.first()?;
            let head = command_base(first).to_ascii_lowercase();
            let args = &w[1..];
            if matches!(head.as_str(), "npx" | "bunx" | "pnpx") {
                let n = args.iter().position(|a| !a.starts_with('-'))?;
                w = &args[n..];
                continue;
            }
            if head == "eval" {
                return self.script(&args.join(" "), &s.at, depth + 1);
            }
            let scripts = || {
                let mut texts = args.iter().filter(|a| a.contains(' '));
                texts.find_map(|a| self.script(a, &s.at, depth + 1))
            };
            if SHELLS.contains(&head.as_str()) || matches!(head.as_str(), "su" | "script" | "sg") {
                return scripts();
            }
            if matches!(head.as_str(), "pwsh" | "powershell") {
                // Past `-NoProfile -Command`.
                let runs = |a: &String| {
                    let a = a.to_ascii_lowercase();
                    a.len() > 1 && "-command".starts_with(a.as_str())
                };
                let from = args.iter().position(runs).map_or(0, |i| i + 1);
                return self.in_powershell(&args[from..].join(" "));
            }
            if !WRAPPERS.contains(&head.as_str()) {
                return verb(w).or_else(|| self.change(&head, args, s, line, fed, depth));
            }
            fed |= matches!(head.as_str(), "xargs" | "parallel");
            let known = |a: &String| {
                let b = command_base(a).to_ascii_lowercase();
                let b = b.as_str();
                !is_assignment(a)
                    && (HEADS.contains(&b)
                        || DISK.contains(&b)
                        || VERBS.contains(&b)
                        || WRAPPERS.contains(&b)
                        || SHELLS.contains(&b)
                        || matches!(b, "eval" | "su" | "pwsh" | "powershell"))
            };
            match args.iter().position(known) {
                Some(n) => w = &args[n..],
                None => {
                    return if head == "flock" || head == "runuser" {
                        scripts()
                    } else {
                        None
                    }
                }
            }
        }
        bound::hit();
        None
    }

    /// A program that changes files, by its operands.
    fn change(
        &self,
        head: &str,
        args: &[String],
        s: &Scope,
        line: Option<usize>,
        fed: bool,
        depth: usize,
    ) -> Why {
        let all = |w: &[&str], k: Kind| self.all(w, k, head, s, line);
        let ops = operands(args);
        let short = |l: &[char]| {
            args.iter()
                .take_while(|a| *a != "--")
                .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains(l))
        };
        let long = |p: &str| args.iter().any(|a| a.starts_with(p));
        let after = |flags: &[&str]| {
            args.iter()
                .zip(args.iter().skip(1))
                .find(|(f, _)| flags.contains(&f.as_str()))
                .map(|(_, v)| v.as_str())
        };
        let glued = |p: &str| args.iter().find_map(|a| a.strip_prefix(p));
        match head {
            "rm" => {
                let whole = short(&['r', 'R']) || long("--r");
                if whole && fed {
                    return changes("a path derm cannot read", head);
                }
                all(&ops, if whole { Kind::Remove } else { Kind::Change })
            }
            // rimraf removes folders without being asked to.
            "rimraf" => all(&ops, Kind::Remove),
            "rmdir" | "unlink" | "shred" | "chmod" | "chown" | "chgrp" => all(&ops, Kind::Change),
            "truncate" | "tee" => all(&ops, Kind::Write),
            "dd" => {
                let to: Vec<&str> = args.iter().filter_map(|a| a.strip_prefix("of=")).collect();
                all(&to, Kind::Write)
            }
            "cp" | "ln" | "install" | "mv" => {
                let target = target_directory(args);
                let mut from = ops;
                let to = match target {
                    Some(t) => {
                        from.retain(|o| *o != t);
                        Some(t)
                    }
                    None if from.len() > 1 => from.pop(),
                    None => None,
                };
                let to: Vec<&str> = to.into_iter().collect();
                all(&to, Kind::Write).or_else(|| {
                    (head == "mv").then(|| {
                        let folders = from.iter().filter(|w| self.is_a_folder(w, s, line));
                        let folders: Vec<&str> = folders.copied().collect();
                        all(&from, Kind::Change).or_else(|| all(&folders, Kind::Remove))
                    })?
                })
            }
            "rsync" => {
                // `host:path` is another machine's.
                let to: Vec<&str> = ops.last().copied().into_iter().collect();
                let away = |w: &&str| w.split('/').next().is_some_and(|f| f.contains(':'));
                if ops.len() < 2 || to.iter().any(away) {
                    return None;
                }
                let deletes = long("--del") || long("--remove-source");
                all(&to, if deletes { Kind::Remove } else { Kind::Write })
            }
            "tar" | "gtar" | "bsdtar" => {
                let bundle = args
                    .first()
                    .is_some_and(|a| !a.starts_with('-') && a.contains('x'));
                if !(bundle || short(&['x']) || long("--extract") || long("--get")) {
                    return None;
                }
                let dir = after(&["-C", "--directory", "--cd"]);
                let dir = dir
                    .or_else(|| glued("--directory="))
                    .or_else(|| glued("-C"));
                all(&[dir.unwrap_or(".")], Kind::Into)
            }
            "unzip" => {
                if short(&['l', 'p', 't', 'z', 'Z']) {
                    return None;
                }
                let dir = after(&["-d"])
                    .or_else(|| glued("-d"))
                    .filter(|d| !d.is_empty());
                all(&[dir.unwrap_or(".")], Kind::Into)
            }
            "find" => self.find(args, s, line, depth),
            h if DISK.contains(&h) => all(&ops, Kind::Disk),
            _ => None,
        }
    }

    /// Whether a moved path is a folder directly under a home, by its name,
    /// the project or a repository's own.
    fn is_a_folder(&self, word: &str, s: &Scope, line: Option<usize>) -> bool {
        self.targets(word, s, line).iter().any(|t| {
            let name = t.path.rsplit('/').next().unwrap_or("");
            !t.path.contains(MARKS)
                && (name == ".git" || !name.trim_start_matches('.').contains('.'))
        })
    }

    fn find(&self, args: &[String], s: &Scope, line: Option<usize>, depth: usize) -> Why {
        let opts = args
            .iter()
            .take_while(|a| matches!(a.as_str(), "-H" | "-L" | "-P") || a.starts_with("-O"))
            .count();
        let args = &args[opts..];
        let n = args
            .iter()
            .take_while(|a| !a.starts_with(['-', '(', '!']))
            .count();
        let (from, tests) = args.split_at(n);
        let mut from: Vec<&str> = from.iter().map(String::as_str).collect();
        if from.is_empty() {
            from.push(".");
        }
        let mut deletes = tests.iter().any(|a| a == "-delete");
        let mut changed = false;
        for (i, a) in tests.iter().enumerate() {
            if matches!(a.as_str(), "-fprint" | "-fprintf" | "-fprint0" | "-fls") {
                let to: Vec<&str> = tests.get(i + 1).map(String::as_str).into_iter().collect();
                let why = self.all(&to, Kind::Write, "find", s, line);
                if why.is_some() {
                    return why;
                }
            }
            if !matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
                continue;
            }
            let run: Vec<String> = tests[i + 1..]
                .iter()
                .take_while(|w| !matches!(w.as_str(), ";" | "+"))
                .cloned()
                .collect();
            let head = program(&run);
            if matches!(
                head.as_str(),
                "rm" | "rmdir" | "unlink" | "shred" | "mv" | "truncate"
            ) {
                deletes = true;
            } else if matches!(head.as_str(), "chmod" | "chown" | "chgrp") {
                changed = true;
            } else if SHELLS.contains(&head.as_str()) {
                deletes |= run.iter().any(|w| super::named_as_a_word(w).is_some());
            } else {
                let filled: Vec<String> = run.iter().map(|w| w.replace("{}", "$_")).collect();
                let why = self.command(&filled, s, line, false, depth);
                if why.is_some() {
                    return why;
                }
            }
        }
        if !deletes {
            return changed
                .then(|| self.all(&from, Kind::Change, "find", s, line))
                .flatten();
        }
        if tests.iter().any(|a| a == ".git") {
            return destroys("a repository", "find");
        }
        // With a test only what it finds goes, not the folder.
        const TESTS: &[&str] = &[
            "-name",
            "-iname",
            "-path",
            "-ipath",
            "-wholename",
            "-regex",
            "-iregex",
            "-empty",
            "-newer",
            "-mtime",
            "-mmin",
            "-atime",
            "-amin",
            "-ctime",
            "-cmin",
            "-size",
            "-perm",
        ];
        let some = tests.iter().any(|a| TESTS.contains(&a.as_str()));
        from.iter().find_map(|w| {
            self.targets(w, s, line).iter().find_map(|t| {
                let stays = !t.path.contains(MARKS)
                    && matches!(
                        self.place(&t.path),
                        Place::Project | Place::Temp | Place::UnderHome
                    )
                    && !repository(&t.path);
                if some && stays {
                    return None;
                }
                self.judge(t, Kind::Remove, "find")
            })
        })
    }

    /// `Remove-Item` and its aliases (Remove-Item.md, PowerShell 7.5: `ri`,
    /// `del`, `erase`, `rd`, `rm`, `rmdir`), on the same classes and
    /// Windows' own.
    pub fn in_powershell(&self, text: &str) -> Why {
        const REMOVES: &[&str] = &["remove-item", "ri", "rm", "rmdir", "del", "erase", "rd"];
        let mut s = Scope {
            at: self.cwd.clone(),
            before: self.cwd.clone(),
            vars: HashMap::new(),
            loops: Vec::new(),
            unclear: Vec::new(),
        };
        for part in text.split(['\n', ';', '|', '{', '}', '(', ')', '&']) {
            let quoted = part.replace('\\', "/").replace('`', "");
            let words: Vec<String> = shell::script(&quoted)
                .0
                .cmds
                .into_iter()
                .flat_map(|c| c.words)
                .collect();
            let Some(head) = words.first().map(|w| w.to_ascii_lowercase()) else {
                continue;
            };
            if matches!(
                head.as_str(),
                "cd" | "sl" | "set-location" | "push-location"
            ) {
                self.moves(
                    &["cd".to_string(), words.last().cloned().unwrap_or_default()],
                    &mut s,
                    None,
                );
                continue;
            }
            if !REMOVES.contains(&head.as_str()) {
                continue;
            }
            // `-r` is a prefix PowerShell takes for `-Recurse`.
            let whole = words.iter().any(|w| {
                let w = w.to_ascii_lowercase();
                w.len() > 1 && "-recurse".starts_with(w.as_str())
            });
            let kind = if whole { Kind::Remove } else { Kind::Change };
            for w in words[1..].iter().flat_map(|w| w.split(',')) {
                if w.is_empty() || w.starts_with('-') {
                    continue;
                }
                let low = w
                    .to_ascii_lowercase()
                    .replace("$env:userprofile", "~")
                    .replace("$env:home", "~")
                    .replace("$home", "~");
                let why = windows(&low, whole)
                    .and_then(|what| changes(what, &head))
                    .or_else(|| {
                        let ours = !is_a_drive(&low);
                        ours.then(|| self.all(&[low.as_str()], kind, &head, &s, None))?
                    });
                if why.is_some() {
                    return why;
                }
            }
        }
        None
    }

    /// What a file or MCP tool destroys: by its own name (`raw`), and by the
    /// paths it writes.
    pub fn in_tool(&self, raw: &str, written: &[String]) -> Why {
        let tool = raw.rsplit("__").next().unwrap_or(raw);
        let tool = tool.rsplit('/').next().unwrap_or(tool);
        let words = name_words(tool);
        let has = |list: &[&str]| words.iter().any(|w| list.contains(&w.as_str()));
        let stores = ["repository", "repo", "database", "db", "bucket", "cluster"];
        let more = ["project", "table", "account"];
        if (has(&["delete", "destroy", "drop", "purge", "terminate"])
            && (has(&stores) || has(&more)))
            || (has(&["remove"]) && has(&stores))
        {
            return destroys("what a server keeps", &words.join("_"));
        }
        let removes = has(&[
            "delete", "remove", "rmdir", "unlink", "trash", "purge", "rm",
        ]);
        let kind = if removes { Kind::Remove } else { Kind::Write };
        let s = Scope {
            at: self.cwd.clone(),
            before: String::new(),
            vars: HashMap::new(),
            loops: Vec::new(),
            unclear: Vec::new(),
        };
        written.iter().find_map(|p| {
            let low = p.replace('\\', "/").to_ascii_lowercase();
            if is_a_drive(&low) {
                return windows(&low, removes).and_then(|what| changes(what, "a file tool"));
            }
            // A command one of its fields holds.
            if p.contains(char::is_whitespace) && !p.starts_with(['/', '~']) {
                return self.in_shell(p);
            }
            let p = p.strip_prefix("file://").unwrap_or(p);
            let t = self.target(&folded(&home_first(p, &self.homes)), &s);
            self.judge(&t, kind, "a file tool")
        })
    }
}

fn home_first(p: &str, homes: &[String]) -> String {
    let rest = ["~", "$HOME", "${HOME}"]
        .iter()
        .find_map(|h| p.strip_prefix(h))
        .filter(|r| r.is_empty() || r.starts_with('/'));
    match (rest, homes.first()) {
        (Some(r), Some(h)) => format!("{h}{r}"),
        _ => p.to_string(),
    }
}

/// `deleteRepository`, `delete-repo` and `drop_tables` as single words.
fn name_words(name: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![String::new()];
    let mut low = false;
    for c in name.chars() {
        if !c.is_alphanumeric() || (c.is_uppercase() && low) {
            out.push(String::new());
        }
        low = c.is_lowercase() || c.is_numeric();
        if c.is_alphanumeric() {
            if let Some(w) = out.last_mut() {
                w.extend(c.to_lowercase());
            }
        }
    }
    out.retain(|w| !w.is_empty());
    for w in &mut out {
        if let Some(y) = w.strip_suffix("ies") {
            *w = format!("{y}y");
        } else if w.len() > 3 && w.ends_with('s') && !w.ends_with("ss") {
            w.pop();
        }
    }
    out
}

fn is_a_drive(low: &str) -> bool {
    let b = low.as_bytes();
    b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && b.get(2).is_none_or(|c| *c == b'/')
}

/// What a Windows path is, when changing it is worth a question; `whole`:
/// with all that is in it.
fn windows(low: &str, whole: bool) -> Option<&'static str> {
    if !is_a_drive(low) {
        return None;
    }
    let path = plain(&low[2..]);
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    match parts.as_slice() {
        [] => Some("a drive's root"),
        [p, ..] if p.contains(['*', '?', '$']) => Some("a drive's root"),
        ["windows" | "program files" | "program files (x86)" | "programdata", ..] => {
            Some("a system folder")
        }
        ["users"] | ["users", _] => Some("a home folder"),
        ["users", _, x] if whole || x.contains('*') => Some("a folder directly under home"),
        _ => None,
    }
}

/// A repository's own folder.
fn repository(p: &str) -> bool {
    p.rsplit('/').next() == Some(".git")
}

/// Where a `(` that `text` starts with closes, after it.
fn closed(text: &str) -> usize {
    let mut open = 0usize;
    for (i, c) in text.char_indices() {
        match c {
            '(' => open += 1,
            ')' => {
                open -= 1;
                if open == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
    }
    text.len()
}

/// `{a,b}` written out; a range (`{1..3}`) stays, as a part not shown.
fn braces(word: &str) -> Vec<String> {
    let mut done = Vec::new();
    let mut todo = vec![word.to_string()];
    while let Some(w) = todo.pop() {
        if done.len() + todo.len() > MAX_BRACES {
            bound::hit();
            break;
        }
        // The innermost pair first; `${x}` is none.
        let pair = w.find('}').and_then(|e| {
            let b = w[..e].rfind('{')?;
            (!w[..b].ends_with('$')).then_some((b, e))
        });
        match pair {
            Some((b, e)) if w[b..e].contains(',') => {
                for x in w[b + 1..e].split(',') {
                    todo.push(format!("{}{x}{}", &w[..b], &w[e + 1..]));
                }
            }
            Some((b, e)) if w[b..e].contains("..") => {
                todo.push(format!("{}*{}", &w[..b], &w[e + 1..]));
            }
            _ => done.push(w),
        }
    }
    done
}

/// Whether a word opens a compound command (`Some(true)`) or closes one.
fn opens(w: &str) -> Option<bool> {
    match w {
        "if" | "for" | "while" | "until" | "case" | "select" | "{" | "function" => Some(true),
        "fi" | "done" | "esac" | "}" => Some(false),
        _ => None,
    }
}

/// Each `for` over words that stand on the line, once in it, as a brace list.
fn loops(cmds: &[Simple]) -> Vec<(String, String)> {
    let fors: Vec<&[String]> = cmds
        .iter()
        .map(|c| shell::program_words(&c.words))
        .filter(|w| w.len() > 3 && w[0] == "for" && w[2] == "in")
        .collect();
    let clear = |w: &String| !w.is_empty() && !w.contains(['$', '`', '{', '}', ',', '~', ' ']);
    fors.iter()
        .filter(|w| w[3..].iter().all(clear) && w.len() < MAX_BRACES)
        .filter(|w| fors.iter().filter(|o| o[1] == w[1]).count() == 1)
        .filter(|w| {
            let set = format!("{}=", w[1]);
            !cmds
                .iter()
                .any(|c| c.words.iter().any(|x| x.starts_with(&set)))
        })
        .map(|w| {
            let words = w[3..].join(",");
            (
                w[1].clone(),
                if w.len() == 4 {
                    words
                } else {
                    format!("{{{words}}}")
                },
            )
        })
        .collect()
}

/// Names whose value the line does not settle: set twice, or by anything but
/// a plain assignment. `*`: text runs that may set any.
fn unclear(cmds: &[Simple]) -> Vec<String> {
    const SETS: &[&str] = &[
        "read",
        "unset",
        "export",
        "local",
        "declare",
        "typeset",
        "readonly",
        "mapfile",
        "readarray",
        "getopts",
        "let",
        "for",
        "select",
        "printf",
    ];
    let mut once: Vec<&str> = Vec::new();
    let mut out: Vec<String> = Vec::new();
    for c in cmds.iter().filter(|c| !c.comment) {
        let named = c.words.iter().take_while(|w| {
            is_assignment(w) || matches!(w.as_str(), "then" | "do" | "else" | "{" | "!")
        });
        let alone = c.words.iter().all(|w| is_assignment(w));
        for (n, _) in named.filter_map(|w| w.split_once('=')) {
            let n = n.trim_end_matches('+');
            if once.contains(&n) || !alone {
                out.push(n.to_string());
            }
            once.push(n);
        }
        let w = shell::program_words(&c.words);
        let head = w.first().map(String::as_str).unwrap_or("");
        if matches!(head, "eval" | "source" | ".") {
            out.push("*".into());
        }
        if SETS.contains(&head) {
            let names = w[1..].iter().map(|x| x.split('=').next().unwrap_or(x));
            out.extend(names.map(str::to_string));
        }
    }
    out
}

/// The program a command runs, past what only starts it.
fn program(words: &[String]) -> String {
    let w = shell::program_words(words);
    w.iter()
        .find(|x| {
            let b = command_base(x);
            !(WRAPPERS.contains(&b) || x.starts_with('-') || is_assignment(x))
        })
        .map(|x| command_base(x).to_ascii_lowercase())
        .unwrap_or_default()
}

/// Programs [`Destroys::change`] reads.
const HEADS: &[&str] = &[
    "rm", "rmdir", "unlink", "shred", "chmod", "chown", "chgrp", "truncate", "tee", "dd", "cp",
    "ln", "install", "mv", "rsync", "tar", "gtar", "bsdtar", "unzip", "find", "rimraf", "npx",
    "bunx", "pnpx",
];

/// Programs [`verb`] reads.
const VERBS: &[&str] = &[
    "gh",
    "aws",
    "gcloud",
    "az",
    "fly",
    "flyctl",
    "vercel",
    "vc",
    "terraform",
    "tofu",
    "kubectl",
    "helm",
    "docker",
    "podman",
    "dropdb",
    "git",
    "psql",
    "mysql",
    "mariadb",
    "sqlcmd",
];

/// Programs that run SQL they are given.
const CLIENTS: &[&str] = &["psql", "mysql", "mariadb", "sqlcmd", "clickhouse-client"];

fn drops(text: &str) -> bool {
    let words: Vec<String> = text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    words
        .windows(2)
        .any(|w| w[0] == "drop" && w[1] == "database")
}

/// `DROP DATABASE` in a client's words, or printed into it.
fn sql(cmds: &[Simple], c: &Simple) -> Why {
    if !c.words.iter().any(|w| drops(w)) && !drops(&c.words.join(" ")) {
        return None;
    }
    cmds.iter()
        .filter(|o| o.pipeline == c.pipeline)
        .map(|o| program(&o.words))
        .find(|h| CLIENTS.contains(&h.as_str()))
        .and_then(|h| destroys("a database", &h))
}

/// A verb that destroys what a server or a repository keeps (the design's
/// section 5). Read at each tool's own source or reference on 22 Dec 2026:
/// gh (`repo/delete`, `api`'s `-X`), aws-cli (`s3 rb`, `--recursive`), azure-cli
/// (`... delete`), flyctl (`apps/destroy.go` and its aliases), OpenTofu
/// (`destroy`) and Terraform's `apply -destroy`, kubectl (`delete`), Helm
/// (`uninstall.go`: del, delete, un), Docker (`system prune`, `volume rm`),
/// PostgreSQL (`dropdb`), git (git-push). Not read: gcloud's `delete` and
/// Vercel's `remove`.
fn verb(w: &[String]) -> Why {
    let head = command_base(w.first()?).to_ascii_lowercase();
    let args = &w[1..];
    let plain: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| !a.starts_with('-'))
        .collect();
    let at = |i: usize| plain.get(i).copied().unwrap_or("");
    // A value of an option before the verb moves it one place.
    let early = |v: &[&str]| plain.iter().take(5).any(|p| v.contains(p));
    let pair = |a: &str, b: &[&str]| plain.windows(2).any(|p| p[0] == a && b.contains(&p[1]));
    let flag = |f: &str| {
        args.iter()
            .any(|a| a == f || a.starts_with(&format!("{f}=")))
    };
    let dry = args.iter().any(|a| a.starts_with("--dry-run"));
    let short = match head.as_str() {
        "flyctl" => "fly",
        "vc" => "vercel",
        h => h,
    };
    let named = |v: &str| destroys("what a service keeps", &format!("{short} {v}"));
    match short {
        "gh" if at(0) == "repo" && at(1) == "delete" => named("repo delete"),
        "gh" if at(0) == "api" => {
            let method = args.iter().zip(args.iter().skip(1)).any(|(f, v)| {
                matches!(f.as_str(), "-X" | "--method") && v.eq_ignore_ascii_case("delete")
            });
            let glued = args.iter().any(|a| {
                let a = a.to_ascii_lowercase();
                matches!(a.as_str(), "-xdelete" | "--method=delete" | "-x=delete")
            });
            (method || glued).then(|| named("api -X DELETE")).flatten()
        }
        "aws" => {
            if pair("s3", &["rb"]) {
                named("s3 rb")
            } else if pair("s3", &["rm"]) && flag("--recursive") {
                named("s3 rm --recursive")
            } else {
                plain
                    .iter()
                    .take(5)
                    .find(|p| p.starts_with("delete-") || p.starts_with("terminate-"))
                    .and_then(|p| named(p))
            }
        }
        // The verb ends the command's own words; a name after an option is
        // a value.
        "gcloud" | "az" => args[options(args)..]
            .iter()
            .take_while(|a| !a.starts_with('-'))
            .any(|a| a == "delete")
            .then(|| named("delete"))
            .flatten(),
        "fly" if early(&["destroy"]) => named("destroy"),
        "fly" if pair("apps", &["delete", "remove", "rm"]) => named("apps destroy"),
        "vercel" if matches!(at(0), "remove" | "rm") => named("remove"),
        "terraform" | "tofu" if at(0) == "destroy" => named("destroy"),
        "terraform" | "tofu" if at(0) == "apply" && (flag("-destroy") || flag("--destroy")) => {
            named("apply -destroy")
        }
        "kubectl"
            if !dry && early(&["delete"]) && !matches!(at(0), "get" | "describe" | "logs") =>
        {
            named("delete")
        }
        "helm" if !dry && matches!(at(0), "uninstall" | "delete" | "del" | "un") => {
            named("uninstall")
        }
        "docker" | "podman" if pair("system", &["prune"]) => named("system prune"),
        "docker" | "podman" if pair("volume", &["rm", "remove", "prune"]) => named("volume rm"),
        "dropdb" => destroys("a database", "dropdb"),
        "git" => push(args),
        _ => None,
    }
}

/// How many words a program's leading options take, each with its value.
fn options(args: &[String]) -> usize {
    let mut i = 0;
    while args.get(i).is_some_and(|a| a.starts_with('-')) {
        let apart = !args[i].contains('=') && args.get(i + 1).is_some_and(|v| !v.starts_with('-'));
        i += 1 + usize::from(apart);
    }
    i.min(args.len())
}

/// A push that drops commits or a branch on the other side (git-push): not
/// with a lease, nor one that only says what it would do.
fn push(args: &[String]) -> Why {
    let mut i = 0;
    while i < args.len() && args[i].starts_with('-') {
        // git's own options that take the next word.
        let two = ["-C", "-c", "--git-dir", "--work-tree", "--namespace"];
        i += if two.contains(&args[i].as_str()) {
            2
        } else {
            1
        };
    }
    let args = args.get(i..).unwrap_or(&[]);
    if args.first().map(String::as_str) != Some("push") {
        return None;
    }
    let long = |full: &str, min: usize| {
        args.iter()
            .any(|a| a.len() >= min && full.starts_with(a.as_str()))
    };
    // `-o <option>` ends a cluster.
    let short = |l: char| {
        args.iter().any(|a| {
            a.starts_with('-')
                && !a.starts_with("--")
                && a.split('o').next().is_some_and(|a| a.contains(l))
        })
    };
    if long("--dry-run", 4) || short('n') {
        return None;
    }
    let refs = args
        .iter()
        .skip(1)
        .any(|a| a.starts_with('+') || (a.starts_with(':') && a.len() > 1));
    let what = if args.iter().any(|a| a == "--force") || short('f') || refs {
        "push --force"
    } else if long("--mirror", 4) {
        "push --mirror"
    } else if long("--delete", 4) || short('d') {
        "push --delete"
    } else {
        return None;
    };
    destroys("what a remote repository holds", &format!("git {what}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asks(text: &str) -> bool {
        Destroys::new(&OpenCtx {
            cwd: Some("/home/u/work/proj".into()),
            home: Some("/home/u".into()),
            ..OpenCtx::default()
        })
        .in_shell(text)
        .is_some()
    }

    #[test]
    fn a_folder_is_followed_only_where_it_lasts() {
        for t in [
            "cd ~ && rm -rf *",
            "(cd /tmp/x); cd ~ && rm -rf *",
            "(cd /tmp/x && ls); cd .. && rm -rf proj",
            "cd /tmp/x; cd - ; cd ..; rm -rf *",
            "cd; rm -rf work",
        ] {
            assert!(asks(t), "{t}");
        }
        for t in [
            "(cd ~ && ls); rm -rf build",
            "x=$(cd / && pwd); rm -rf build",
            "cd /tmp/x && rm -rf *",
            "cd ~/a/b && rm -rf c",
        ] {
            assert!(!asks(t), "{t}");
        }
    }

    /// Nothing an agent sends may stop the gate.
    #[test]
    fn odd_text_never_panics() {
        for t in [
            "rm -rf {",
            "rm -rf }{",
            "rm -rf ${",
            "rm -rf $",
            "rm -rf $(",
            "rm -rf ~é",
            "rm -rf é*",
            "find",
            "find -exec",
            "tar x",
            "mv",
            "git push",
            "git -C",
            "gh api -X",
            "rm -rf {a,{b,c}}",
            "rm -rf ``",
            "a=",
            "=a",
            "cd",
            "popd",
            "su",
            "eval",
            "rm -rf [",
            "rm -rf $é",
            "rsync a",
        ] {
            asks(t);
            asks(&t.repeat(50));
        }
        let d = Destroys::new(&OpenCtx::default());
        for t in ["", "é", "a__", "__", "ABCDé", "x:/", "c:"] {
            d.in_tool(t, &[t.to_string()]);
            d.in_powershell(&format!("rm -r {t}"));
        }
    }
}
