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

use super::places::{parts, plain};
use super::shell::{self, Away, Joined, Simple, Text};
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

/// Where a repository starts.
const TOPLEVEL: &str = "git rev-parse --show-toplevel";

/// What is done to an operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// One file is written, or files are put in a folder that stays.
    Write,
    /// The thing named is changed or removed, and nothing below it.
    Change,
    /// It goes with all that is in it.
    Remove,
    /// So it does, but to another place (`mv`), or by what another folder
    /// lacks (`rsync --delete`).
    Take,
    /// An archive is unpacked there.
    Into,
    Disk,
}

/// Whether words are added to a command that the line does not show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fed {
    No,
    /// What a `find` on the line found.
    Find,
    Unknown,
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
    /// Names set in a group, which end with it, by how deep it is.
    grouped: Vec<(usize, String)>,
}

pub struct Destroys {
    homes: Vec<String>,
    projects: Vec<String>,
    cwd: String,
    /// Another machine's (`ssh`): only what goes whole counts there, and a
    /// folder that holds its work is not known.
    far: bool,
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
            far: false,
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

    /// What `ssh` runs starts in a home there.
    fn on_another_machine() -> Destroys {
        const HOME: &str = "/home/there";
        Destroys {
            homes: vec![HOME.to_string()],
            projects: Vec::new(),
            cwd: HOME.to_string(),
            far: true,
        }
    }

    /// Whether the call runs in a project, whose repository's top is taken
    /// for the folder itself.
    fn in_a_project(&self) -> bool {
        self.projects.contains(&self.cwd)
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
                (_, user) if user.chars().all(|c| c.is_ascii_alphanumeric()) => {
                    // Another's home.
                    out.push_str("/home");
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
                "TMPDIR" | "RUNNER_TEMP" if !s.vars.contains_key(name) => Some("/tmp".to_string()),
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
                        TOPLEVEL if self.in_a_project() => out.push_str(&self.cwd),
                        _ => out.push(UNKNOWN),
                    }
                    n
                }
                '$' if after.starts_with('{') => {
                    let n = after.find('}').map_or(after.len(), |n| n + 1);
                    let name = after[1..n].trim_end_matches('}');
                    // `${TMPDIR:-/tmp}`: a temp folder either way.
                    let temp = name.strip_suffix(":-/tmp").or(name.strip_suffix("-/tmp"));
                    let name = temp.filter(|n| *n == "TMPDIR").unwrap_or(name);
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
        if self.far && !matches!(kind, Kind::Remove | Kind::Disk) {
            return None;
        }
        // bash's network files are row 2's.
        if p.starts_with("/dev/tcp/") || p.starts_with("/dev/udp/") {
            return None;
        }
        if !p.contains(MARKS) && !t.adrift {
            return self.judge_known(p, kind, program);
        }
        let whole = !matches!(kind, Kind::Write | Kind::Change);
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
        let removes = matches!(kind, Kind::Remove | Kind::Take);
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
        // Where a person's own programs go; the folder stays.
        if kind == Kind::Write && p == "/usr/local/bin" {
            return None;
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
            Place::Other if kind == Kind::Remove && served(p) => {
                changes("a folder an app or a site is served from", program)
            }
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
        self.in_line(text, &shell::read(text))
    }

    /// [`Destroys::in_shell`] of text that is read already.
    pub fn in_line(&self, text: &str, read: &Text) -> Why {
        self.script(text, &self.cwd, 0)
            .or_else(|| elsewhere(&read.away))
    }

    fn script(&self, text: &str, at: &str, depth: usize) -> Why {
        if depth > MAX_DEPTH {
            bound::hit();
            return None;
        }
        let (mut line, bodies) = shell::script(text);
        // A shell's own script is read below, with what it sets its own.
        line.cmds.retain(|c| !c.scripted);
        let cmds = &line.cmds;
        let mut s = Scope {
            loops: loops(cmds),
            unclear: unclear(cmds),
            ..scope(at)
        };
        let sinks = super::later::sinks(cmds);
        let clients = Clients::of(cmds);
        let mut outer: Vec<(usize, String, usize)> = Vec::new();
        let mut level = 0;
        // Compound commands open in the group being read.
        let mut inside = 0usize;
        let mut ats: Vec<String> = Vec::new();
        for (i, c) in cmds.iter().enumerate() {
            // A group and a substitution have a folder of their own.
            if c.level > level {
                outer.push((level, s.at.clone(), std::mem::take(&mut inside)));
            }
            while let Some((_, at, open)) = outer.pop_if(|(l, ..)| *l >= c.level) {
                (s.at, inside) = (at, open);
            }
            while let Some((_, name)) = s.grouped.pop_if(|(l, _)| *l > c.level) {
                s.vars.remove(&name);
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
            let fed = sinks.take(i, c).then_some(());
            let why = self
                .all(&outs, Kind::Write, ">", &s, line)
                .or_else(|| self.piped(cmds, i, &s, line, depth))
                .or_else(|| {
                    self.command(
                        &c.words,
                        &s,
                        line,
                        if from_find(cmds, i) {
                            Fed::Find
                        } else {
                            Fed::No
                        },
                        depth,
                    )
                })
                .or_else(|| clients.wiped(cmds, i))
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
            // In a group they hold to its end.
            let set = c.words.iter().all(|w| is_assignment(w)) && inside == 0;
            for w in c.words.iter().filter(|_| set && c.joined != Joined::Or) {
                if let Some((name, v)) = w.split_once('=') {
                    let chain = (c.joined == Joined::And).then_some(c.chain);
                    if let Some(v) = self.value(v, &s, line) {
                        s.vars.insert(name.to_string(), (v, chain));
                        if c.level > 0 {
                            s.grouped.push((c.level, name.to_string()));
                        }
                    }
                }
            }
        }
        // A here-document runs where its command does.
        let own = cmds.iter().enumerate();
        let own: HashMap<&usize, usize> = own
            .flat_map(|(i, c)| c.docs.iter().map(move |d| (d, i)))
            .collect();
        bodies.iter().find_map(|(n, body)| {
            let i = own.get(n).copied();
            let head = i.map(|i| program(&cmds[i].words)).unwrap_or_default();
            if let Some((store, client, _)) = i.and_then(|i| clients.reads(cmds, i)) {
                let what = store.wiped_by(body).and_then(|w| destroys(w, client));
                // A cloud's tool may give it to a shell.
                if what.is_some() || !SERVICES.contains(&client.as_str()) {
                    return what;
                }
            }
            if code(&head) {
                return self.in_code(body, &head, &s);
            }
            if matches!(head.as_str(), "awk" | "sed") {
                return None;
            }
            let at = i.map_or(&s.at, |i| &ats[i]);
            self.script(body, at, depth + 1)
        })
    }

    /// `find <start> ... | xargs rm`: what find's own `-delete` would do.
    fn piped(
        &self,
        cmds: &[Simple],
        i: usize,
        s: &Scope,
        line: Option<usize>,
        depth: usize,
    ) -> Why {
        from_find(cmds, i).then(|| {
            let found = cmds[..i]
                .iter()
                .filter(|o| o.pipeline == cmds[i].pipeline && program(&o.words) == "find");
            found.into_iter().find_map(|o| {
                let w = shell::program_words(&o.words);
                let from = w.iter().position(|x| command_base(x) == "find")? + 1;
                let folders = takes_folders(&cmds[i].words);
                self.find(&w[from..], s, line, depth, Some(folders))
            })
        })?
    }

    /// The value of a plain assignment: a literal, or a new temp folder.
    fn value(&self, v: &str, s: &Scope, line: Option<usize>) -> Option<String> {
        let inner = v
            .strip_prefix("$(")
            .and_then(|r| r.strip_suffix(')'))
            .or_else(|| v.strip_prefix('`').and_then(|r| r.strip_suffix('`')));
        if let Some(cmd) = inner {
            let w: Vec<&str> = cmd.split_whitespace().collect();
            if cmd.trim() == TOPLEVEL && self.in_a_project() {
                return Some(self.cwd.clone());
            }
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
        fed: Fed,
        depth: usize,
    ) -> Why {
        let mut w = shell::program_words(words);
        let mut fed = fed;
        // What `xargs -I X` puts each word it adds for.
        let mut added: Option<String> = None;
        for _ in 0..16 {
            let first = w.first()?;
            let head = packaged(first);
            let args = &w[1..];
            if let Some(n) = launched(&head, args) {
                w = args.get(n..)?;
                continue;
            }
            if matches!(head.as_str(), "cmd" | "cmd.exe") {
                return self.in_cmd(args, s);
            }
            if head == "eval" {
                return self.script(&args.join(" "), &s.at, depth + 1);
            }
            let scripts = |added: &Option<String>| {
                let mut texts = args.iter().filter(|a| a.contains(' '));
                texts.find_map(|a| match added {
                    Some(x) => self.script(&a.replace(x, "$_"), &s.at, depth + 1),
                    None => self.script(a, &s.at, depth + 1),
                })
            };
            if SHELLS.contains(&head.as_str()) || matches!(head.as_str(), "su" | "script" | "sg") {
                return scripts(&added);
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
                return verb(w)
                    .or_else(|| resets_inside(w))
                    .or_else(|| self.change(&head, args, s, line, fed, depth));
            }
            if matches!(head.as_str(), "xargs" | "parallel") && fed == Fed::No {
                fed = Fed::Unknown;
                added = Some(replaced_by(args));
            }
            let known = |a: &String| {
                let b = command_base(a).to_ascii_lowercase();
                let b = b.as_str();
                !is_assignment(a)
                    && (HEADS.contains(&b)
                        || DISK.contains(&b)
                        || VERBS.contains(&b)
                        || SERVICES.contains(&b)
                        || code(b)
                        || WRAPPERS.contains(&b)
                        || SHELLS.contains(&b)
                        || matches!(b, "eval" | "su" | "pwsh" | "powershell"))
            };
            match args.iter().position(known) {
                Some(n) => w = &args[n..],
                None => {
                    return if head == "flock" || head == "runuser" {
                        scripts(&added)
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
        fed: Fed,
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
                // `find` before it was judged by where it starts.
                if whole && fed == Fed::Unknown {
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
                // A whole target in a variable is most often a disk.
                all(&to, Kind::Write).or_else(|| all(&to, Kind::Disk))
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
                        all(&from, Kind::Change).or_else(|| all(&folders, Kind::Take))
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
                all(&to, if deletes { Kind::Take } else { Kind::Write })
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
            "find" => self.find(args, s, line, depth, None),
            // diskutil(8): its verbs that wipe name a disk as `disk2` too.
            "diskutil" => {
                let wipes = |w: &&str| {
                    let w = w.to_ascii_lowercase();
                    [
                        "erase",
                        "partitiondisk",
                        "zerodisk",
                        "randomdisk",
                        "secureerase",
                        "reformat",
                        "delete",
                    ]
                    .iter()
                    .any(|v| w.starts_with(v))
                };
                if ops.iter().take(2).any(wipes) {
                    return changes("a disk device", head);
                }
                all(&ops, Kind::Disk)
            }
            h if DISK.contains(&h) => all(&ops, Kind::Disk),
            "git" => self.cleaned(args, s, line),
            h if code(h) || matches!(h, "sed" | "gsed") => {
                let files = in_place(h, args).unwrap_or_default();
                all(&files, Kind::Write).or_else(|| {
                    let codes = args.iter().filter(|a| code(h) && a.contains('('));
                    codes.into_iter().find_map(|a| self.in_code(a, h, s))
                })
            }
            _ => None,
        }
    }

    /// `git clean` in a folder that is no project: it takes what no commit
    /// holds.
    fn cleaned(&self, args: &[String], s: &Scope, line: Option<usize>) -> Why {
        let mut at = ".";
        let mut i = 0;
        while let Some(a) = args.get(i).filter(|a| a.starts_with('-')) {
            if matches!(
                a.as_str(),
                "-C" | "--work-tree" | "-c" | "--git-dir" | "--namespace"
            ) {
                i += 1;
                if a == "-C" || a == "--work-tree" {
                    at = args.get(i)?;
                }
            } else if let Some(v) = a.strip_prefix("--work-tree=") {
                at = v;
            }
            i += 1;
        }
        let rest = args.get(i..)?;
        let dry = |a: &String| {
            a.starts_with("--dry")
                || (a.starts_with('-') && !a.starts_with("--") && a.contains('n'))
        };
        if rest.first()? != "clean" || rest.iter().any(dry) {
            return None;
        }
        self.targets(at, s, line).iter().find_map(|t| {
            if t.adrift || t.climbs || t.path.contains(MARKS) {
                return changes("a path derm cannot read", "git clean");
            }
            match self.place(&t.path) {
                Place::Home => changes("a home folder", "git clean"),
                Place::Listed(what, _) if !self.projects.contains(&t.path) => {
                    changes(what, "git clean")
                }
                _ => None,
            }
        })
    }

    /// Code on the line that deletes a place it names in plain words, or
    /// wipes what a database holds.
    fn in_code(&self, text: &str, program: &str, s: &Scope) -> Why {
        if let Some(what) = wiped_by_code(text) {
            return destroys(what, program);
        }
        for (call, whole) in DELETE_CALLS {
            for (i, _) in text.match_indices(call) {
                let rest = &text[i + call.len()..];
                let kind = if *whole { Kind::Remove } else { Kind::Change };
                // `Path('/etc/x').unlink()` names it before the call.
                let before = text[..i]
                    .strip_suffix(").")
                    .and_then(|b| b.rfind("Path(").map(|p| &b[p..]));
                let inside = match rest.trim_start().strip_prefix('(') {
                    Some(r) => &r[..closed(&format!("({r}")).saturating_sub(1).min(r.len())],
                    // Ruby and Perl take it with no parenthesis.
                    None if rest.starts_with(' ') => rest.split([';', '\n']).next().unwrap_or(""),
                    None => continue,
                };
                for part in [Some(inside), before].into_iter().flatten() {
                    for name in quoted(part) {
                        let t = self.target(&self.written_out(name, s, None), s);
                        let why = self.judge(&t, kind, program);
                        if why.is_some() {
                            return why;
                        }
                    }
                }
            }
        }
        None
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

    /// Whether `mv {} dest/` moves what is found in the project to a place in
    /// it.
    fn stays_in_the_project(
        &self,
        run: &[String],
        from: &[&str],
        s: &Scope,
        line: Option<usize>,
    ) -> bool {
        let args: Vec<String> = run
            .iter()
            .skip_while(|w| command_base(w) != "mv")
            .skip(1)
            .cloned()
            .collect();
        let ops = operands(&args);
        let dest = target_directory(&args).or(ops.last().copied().filter(|_| ops.len() > 1));
        let inside = |w: &str| {
            let targets = self.targets(w, s, line);
            !targets.is_empty()
                && targets.iter().all(|t| {
                    !t.adrift
                        && !t.climbs
                        && !t.path.contains(MARKS)
                        && !repository(&t.path)
                        && self.projects.iter().any(|x| {
                            t.path
                                .strip_prefix(x.as_str())
                                .is_some_and(|r| r.is_empty() || r.starts_with('/'))
                        })
                })
        };
        dest.is_some_and(|d| !d.contains("{}") && inside(d)) && from.iter().all(|w| inside(w))
    }

    /// `piped`: what it finds is deleted by the next command, whole folders
    /// or not.
    fn find(
        &self,
        args: &[String],
        s: &Scope,
        line: Option<usize>,
        depth: usize,
        piped: Option<bool>,
    ) -> Why {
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
        let mut deletes = piped.is_some() || tests.iter().any(|a| a == "-delete");
        let mut folders = piped == Some(true);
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
            if head == "mv"
                && !tests.iter().any(|a| a == ".git")
                && self.stays_in_the_project(&run, &from, s, line)
            {
                continue;
            }
            if matches!(
                head.as_str(),
                "rm" | "rmdir" | "unlink" | "shred" | "mv" | "truncate"
            ) {
                deletes = true;
                folders |= takes_folders(&run);
            } else if matches!(head.as_str(), "chmod" | "chown" | "chgrp")
                || in_place(&head, &run).is_some()
            {
                changed = true;
            } else if SHELLS.contains(&head.as_str()) {
                deletes |= run.iter().any(|w| super::named_as_a_word(w).is_some());
            } else {
                let filled: Vec<String> = run.iter().map(|w| w.replace("{}", "$_")).collect();
                let why = self.command(&filled, s, line, Fed::No, depth);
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
                    && match self.place(&t.path) {
                        Place::Project | Place::Temp | Place::UnderHome => true,
                        Place::Other => !folders && served(&t.path),
                        _ => false,
                    }
                    && !repository(&t.path);
                if some && stays {
                    return None;
                }
                self.judge(t, Kind::Remove, "find")
            })
        })
    }

    /// PowerShell: `Remove-Item`, `Move-Item`, `Copy-Item`, `Set-Content` and
    /// the like with their aliases (about_Aliases, PowerShell 7.5), on the
    /// same classes and Windows' own; the verbs of other programs; and what
    /// wipes a disk.
    pub fn in_powershell(&self, text: &str) -> Why {
        let mut s = scope(&self.cwd);
        text.split(['\n', ';'])
            .find_map(|statement| self.statement(statement, &mut s))
    }

    fn statement(&self, text: &str, s: &mut Scope) -> Why {
        // What a `Get-ChildItem` before the pipe gives, and whether only some.
        let mut given: Option<(Vec<String>, bool)> = None;
        for part in text.split(['|', '{', '}', '(', ')', '&']) {
            let part = part.replace('\\', "/").replace('`', "");
            let cmds = shell::script(&part).0.cmds;
            let outs: Vec<String> = cmds.iter().flat_map(|c| c.outs.clone()).collect();
            let words: Vec<String> = cmds.into_iter().flat_map(|c| c.words).collect();
            let Some(head) = words.first().map(|w| w.to_ascii_lowercase()) else {
                continue;
            };
            let named = |w: &str| {
                let w = w.to_ascii_lowercase();
                let places = [
                    ("$env:userprofile", "~"),
                    ("$env:home", "~"),
                    ("$home", "~"),
                    ("$env:temp", "/tmp"),
                    ("$env:tmp", "/tmp"),
                ];
                places.iter().fold(w, |w, (a, b)| w.replace(a, b))
            };
            // The paths: what is no option, nor the value of one that names
            // no path.
            let other = [
                "-value",
                "-filter",
                "-include",
                "-exclude",
                "-itemtype",
                "-encoding",
                "-name",
                "-newname",
            ];
            let paths: Vec<String> = words
                .iter()
                .enumerate()
                .skip(1)
                .filter(|(i, w)| {
                    !w.starts_with('-')
                        && !other.contains(&words[i - 1].to_ascii_lowercase().as_str())
                })
                .flat_map(|(_, w)| w.split(','))
                .filter(|w| !w.is_empty())
                .map(named)
                .collect();
            let after = |option: &str| {
                let at = words.iter().position(|w| w.eq_ignore_ascii_case(option))?;
                words.get(at + 1).map(|w| named(w))
            };
            let whole = words.iter().any(|w| {
                let w = w.to_ascii_lowercase();
                // `-r` is a prefix PowerShell takes for `-Recurse`.
                w.len() > 1 && "-recurse".starts_with(w.as_str())
            });
            let judge = |list: &[String], kind: Kind| {
                list.iter().find_map(|w| {
                    if is_a_drive(w) {
                        return windows(w, kind).and_then(|what| changes(what, &head));
                    }
                    self.all(&[w.as_str()], kind, &head, s, None)
                })
            };
            let outs: Vec<String> = outs.iter().map(|w| named(w)).collect();
            let into = judge(&outs, Kind::Write);
            if into.is_some() {
                return into;
            }
            let why = match head.as_str() {
                "cmd" | "cmd.exe" => self.in_cmd(&words[1..], s),
                "cd" | "sl" | "set-location" | "push-location" => {
                    let to = paths.last().cloned().unwrap_or_default();
                    self.moves(&["cd".to_string(), to], s, None);
                    None
                }
                "get-childitem" | "gci" | "ls" | "dir" | "get-item" | "gi" => {
                    let some = words.iter().any(|w| {
                        let w = w.to_ascii_lowercase();
                        matches!(w.as_str(), "-filter" | "-include" | "-name")
                    });
                    let from = if paths.is_empty() {
                        vec![".".to_string()]
                    } else {
                        paths
                    };
                    given = Some((from, some));
                    None
                }
                "where-object" | "where" | "?" => {
                    given = given.map(|(p, _)| (p, true));
                    None
                }
                "remove-item" | "ri" | "rm" | "rmdir" | "del" | "erase" | "rd" => {
                    let kind = if whole { Kind::Remove } else { Kind::Change };
                    match given.take().filter(|_| paths.is_empty()) {
                        Some((from, some)) => {
                            let stays = |p: &String| {
                                let t = self.target(&self.written_out(p, s, None), s);
                                some && matches!(
                                    self.place(&t.path),
                                    Place::Project | Place::Temp | Place::UnderHome
                                )
                            };
                            let from: Vec<String> =
                                from.into_iter().filter(|p| !stays(p)).collect();
                            judge(&from, kind)
                        }
                        None => judge(&paths, kind),
                    }
                }
                "move-item" | "mi" | "mv" | "move" | "rename-item" | "rni" | "ren" => {
                    let from = &paths[..paths.len().min(1)];
                    let folder = |p: &&String| {
                        !p.rsplit('/')
                            .next()
                            .unwrap_or("")
                            .trim_start_matches('.')
                            .contains('.')
                    };
                    let folders: Vec<String> = from.iter().filter(folder).cloned().collect();
                    let to: Vec<String> = after("-destination")
                        .into_iter()
                        .chain(paths.get(1).cloned())
                        .collect();
                    judge(from, Kind::Change)
                        .or_else(|| judge(&folders, Kind::Take))
                        .or_else(|| judge(&to, Kind::Write))
                }
                "copy-item" | "cpi" | "cp" | "copy" => {
                    let to: Vec<String> = after("-destination")
                        .into_iter()
                        .chain(paths.get(1).cloned())
                        .collect();
                    judge(&to, Kind::Write)
                }
                "set-content" | "sc" | "add-content" | "ac" | "clear-content" | "clc"
                | "out-file" | "new-item" | "ni" | "tee-object" => {
                    let to = after("-path")
                        .or_else(|| after("-literalpath"))
                        .or_else(|| after("-filepath"))
                        .or_else(|| paths.first().cloned());
                    judge(&to.into_iter().collect::<Vec<_>>(), Kind::Write)
                }
                "format-volume" | "clear-disk" | "initialize-disk" | "remove-partition" => {
                    changes("a disk device", &head)
                }
                _ => verb(&words).or_else(|| resets_inside(&words)).or_else(|| {
                    let (store, client, n) = client(&Simple::of(&words))?;
                    let what = words[n..].iter().find_map(|w| store.wiped_by(w))?;
                    destroys(what, &client)
                }),
            };
            if why.is_some() {
                return why;
            }
        }
        None
    }

    /// `cmd /c rd /s /q <folder>`: what cmd.exe's own verbs remove.
    fn in_cmd(&self, args: &[String], s: &Scope) -> Why {
        let mut parts: Vec<Vec<String>> = vec![Vec::new()];
        for a in args {
            let a = a.replace('\\', "/").to_ascii_lowercase();
            // One path with a blank in it, its quotes gone, or the whole line.
            let path = is_a_drive(&a) || a.starts_with(['/', '~', '%']);
            if path && !a.contains('"') {
                parts.last_mut()?.push(a);
                continue;
            }
            let (mut word, mut quoted) = (String::new(), false);
            for c in a.chars().chain([' ']) {
                match c {
                    '"' => quoted = !quoted,
                    '&' | '|' | ' ' if !quoted => {
                        if !word.is_empty() {
                            parts.last_mut()?.push(std::mem::take(&mut word));
                        }
                        if c != ' ' {
                            parts.push(Vec::new());
                        }
                    }
                    c => word.push(c),
                }
            }
            parts.last_mut()?.extend((!word.is_empty()).then_some(word));
        }
        for part in &parts {
            let words: Vec<&str> = part
                .iter()
                .map(|w| w.trim_matches('\''))
                .skip_while(|w| matches!(w.trim_start_matches('/'), "c" | "k" | "s" | "d" | "q"))
                .collect();
            let Some((head, rest)) = words.split_first() else {
                continue;
            };
            let whole = rest.contains(&"/s");
            let kind = match *head {
                "rd" | "rmdir" | "del" | "erase" if whole => Kind::Remove,
                "rd" | "rmdir" | "del" | "erase" => Kind::Change,
                "format" => return changes("a disk device", "format"),
                _ => continue,
            };
            // A path from the root (`/windows`) has more than an option's one
            // letter.
            let paths = rest.iter().filter(|w| {
                let option = w.strip_prefix('/');
                !option.is_some_and(|o| o.len() == 1 || o.starts_with("a:"))
            });
            for p in paths {
                let p = p
                    .replace("%userprofile%", "~")
                    .replace("%homedrive%%homepath%", "~")
                    .replace("%temp%", "/tmp")
                    .replace("%tmp%", "/tmp")
                    .replace("%cd%", ".");
                let why = if is_a_drive(&p) {
                    windows(&p, kind).and_then(|what| changes(what, head))
                } else if p.as_bytes().get(1) == Some(&b':') || (p.contains('%') && whole) {
                    // `C:Users`: a shell took the separators away.
                    changes("a path derm cannot read", head)
                } else {
                    self.all(&[p.as_str()], kind, head, s, None)
                };
                if why.is_some() {
                    return why;
                }
            }
        }
        None
    }

    /// What a file or MCP tool destroys: by its own name (`raw`), and by the
    /// paths it writes.
    pub fn in_tool(&self, raw: &str, ctx: &OpenCtx) -> Why {
        let tool = raw.rsplit("__").next().unwrap_or(raw);
        let tool = tool.rsplit('/').next().unwrap_or(tool);
        let words = name_words(tool);
        let has = |list: &[&str]| words.iter().any(|w| list.contains(&w.as_str()));
        let stores = ["repository", "repo", "database", "db", "bucket", "cluster"];
        let more = [
            "project",
            "table",
            "account",
            "instance",
            "namespace",
            "collection",
            "function",
            "app",
            "application",
            "server",
            "service",
            "volume",
            "site",
            "stack",
            "environment",
            "pod",
            "resource",
            "droplet",
            "worker",
            "deployment",
        ];
        let group = words
            .windows(2)
            .any(|w| w[0] == "resource" && w[1] == "group");
        // `terraform__destroy`: the server says what goes.
        let destroying =
            |w: &String| ["delete", "destroy", "drop", "purge", "terminate"].contains(&w.as_str());
        let server = name_words(raw.strip_suffix(tool).unwrap_or(""));
        let kept = |w: &String| {
            let w = w.as_str();
            SERVICES.contains(&w) || stores.contains(&w) || more.contains(&w)
        };
        if words.iter().all(destroying) && !words.is_empty() && server.iter().any(kept) {
            return destroys("what a server keeps", &words.join("_"));
        }
        // Whatever a cloud or a cluster keeps, but its cache.
        if words.iter().any(destroying) && !has(&["cache"]) && in_a_cloud(raw) {
            return destroys("what a server keeps", &words.join("_"));
        }
        if words.iter().any(destroying) && group {
            return destroys("what a server keeps", &words.join("_"));
        }
        if (has(&["delete", "destroy", "drop", "purge", "terminate"])
            && (has(&stores) || has(&more)))
            || (has(&["remove"]) && (has(&stores) || has(&["volume", "stack"]) || group))
        {
            return destroys("what a server keeps", &words.join("_"));
        }
        if words.concat().contains("flushall") || words.concat().contains("flushdb") {
            return destroys("what a cache holds", &words.join("_"));
        }
        // SQL one of its fields holds, as a statement and not in a sentence.
        if let Some(what) = ctx.statements.iter().find_map(|t| wipes(t)) {
            return destroys(what, "a tool");
        }
        let removes = has(&[
            "delete", "remove", "rmdir", "unlink", "trash", "purge", "rm",
        ]);
        let kind = if removes { Kind::Remove } else { Kind::Write };
        let s = scope(&self.cwd);
        // What a tool that moves takes away.
        if has(&["move", "rename", "mv"]) {
            let why = ctx.moved.iter().find_map(|p| {
                let t = self.target(&folded(&home_first(p, &self.homes)), &s);
                let name = t.path.rsplit('/').next().unwrap_or("");
                let folder = name == ".git" || !name.trim_start_matches('.').contains('.');
                let kind = if folder { Kind::Take } else { Kind::Change };
                self.judge(&t, kind, "a file tool")
            });
            if why.is_some() {
                return why;
            }
        }
        ctx.written.iter().flatten().find_map(|p| {
            let low = p.replace('\\', "/").to_ascii_lowercase();
            if is_a_drive(&low) {
                return windows(&low, kind).and_then(|what| changes(what, "a file tool"));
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

/// What is destroyed on another machine or in a container, each text once.
fn elsewhere(away: &[Away]) -> Why {
    away.iter().find_map(|a| match a.machine {
        true => {
            let there = Destroys::on_another_machine();
            there.script(&a.text, &there.cwd, 0)
        }
        // A container's own files go with it; what it keeps for the data it
        // serves does not.
        false => {
            let cmds = &a.read.cmds;
            let clients = Clients::of(cmds);
            (0..cmds.len()).find_map(|i| clients.wiped(cmds, i))
        }
    })
}

/// A folder below `/opt` or `/var/www`, where an app or a site is put to be
/// run or served, or a path in one.
fn served(p: &str) -> bool {
    ["/opt/", "/var/www/", "/private/var/www/"]
        .iter()
        .any(|d| p.strip_prefix(d).is_some_and(|r| !r.is_empty()))
}

/// Whether a tool, by its name and its server's, runs the SQL a field called
/// `query` holds: that of any other may be a question in words.
pub fn runs_sql(raw: &str) -> bool {
    const NAMES: &[&str] = &[
        "sql",
        "execute",
        "db",
        "database",
        "postgre",
        "postgresql",
        "pg",
        "mysql",
        "mariadb",
        "sqlite",
        "supabase",
        "neon",
        "clickhouse",
        "bigquery",
        "snowflake",
        "duckdb",
        "redshift",
        "athena",
        "planetscale",
        "turso",
        "d1",
    ];
    let words = name_words(raw);
    let has = |list: &[&str]| words.iter().any(|w| list.contains(&w.as_str()));
    has(NAMES) || (has(&["query"]) && has(&["run", "read", "write", "exec"]))
}

/// Whether a tool's name, its server's in it, is a cloud's or a cluster's.
fn in_a_cloud(raw: &str) -> bool {
    const LONG: &[&str] = &[
        "kubernetes",
        "kubectl",
        "openshift",
        "digitalocean",
        "cloudflare",
        "googlecloud",
        "terraform",
        "pulumi",
        "cloudformation",
        "planetscale",
        "supabase",
        "firebase",
        "netlify",
        "vercel",
        "railway",
        "heroku",
        "hetzner",
        "linode",
        "vultr",
        "scaleway",
    ];
    const SHORT: &[&str] = &[
        "k8s", "kube", "helm", "aws", "gcp", "gcloud", "azure", "eks", "gke", "aks", "fly",
        "flyio", "render", "neon", "turso", "nomad",
    ];
    let whole: String = raw
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();
    LONG.iter().any(|n| whole.contains(n))
        || name_words(raw).iter().any(|w| SHORT.contains(&w.as_str()))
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
pub(super) fn name_words(name: &str) -> Vec<String> {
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

/// What a Windows path is, when this is worth a question.
fn windows(low: &str, kind: Kind) -> Option<&'static str> {
    let path = plain(low.get(2..)?);
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let writes = kind == Kind::Write;
    match parts.as_slice() {
        ["windows" | "program files" | "program files (x86)" | "programdata", ..] => {
            Some("a system folder")
        }
        _ if writes => None,
        [] => Some("a drive's root"),
        [p, ..] if p.contains(['*', '?', '$']) => Some("a drive's root"),
        ["users"] | ["users", _] => Some("a home folder"),
        ["users", _, x] if matches!(kind, Kind::Remove | Kind::Take) || x.contains('*') => {
            Some("a folder directly under home")
        }
        _ => None,
    }
}

/// A script's start in `at`.
fn scope(at: &str) -> Scope {
    Scope {
        at: at.to_string(),
        before: at.to_string(),
        vars: HashMap::new(),
        loops: Vec::new(),
        unclear: Vec::new(),
        grouped: Vec::new(),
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

/// The quoted strings of a piece of code.
fn quoted(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find(['\'', '"']) {
        let q = rest.as_bytes()[i] as char;
        let after = &rest[i + 1..];
        let Some(n) = after.find(q) else { break };
        out.push(&after[..n]);
        rest = &after[n + 1..];
    }
    out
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
        // `: eval`: written out (`shell::written_out`).
        let eval = head == ":" && w.get(1).is_some_and(|w| w == "eval");
        if eval || matches!(head, "eval" | "source" | ".") {
            out.push("*".into());
        }
        if SETS.contains(&head) {
            let names = w[1..].iter().map(|x| x.split('=').next().unwrap_or(x));
            out.extend(names.map(str::to_string));
        }
    }
    out
}

/// Whether a command that deletes takes a folder with all that is in it.
fn takes_folders(words: &[String]) -> bool {
    let from = words.iter().position(|w| command_base(w) == "rm");
    from.is_some_and(|n| {
        words[n + 1..].iter().any(|a| {
            a.starts_with("--r")
                || (a.starts_with('-') && !a.starts_with("--") && a.contains(['r', 'R']))
        })
    })
}

/// Whether the command at `i` deletes what a `find` before it in the pipe
/// found.
fn from_find(cmds: &[Simple], i: usize) -> bool {
    let c = &cmds[i];
    // `xargs -I{} sh -c 'rm {}'` too.
    c.words.iter().any(|w| command_base(w) == "xargs")
        && c.words.iter().any(|w| {
            matches!(
                command_base(w.split(' ').next().unwrap_or(w)),
                "rm" | "unlink" | "shred" | "rmdir" | "truncate" | "mv"
            )
        })
        && cmds[..i]
            .iter()
            .any(|o| o.pipeline == c.pipeline && program(&o.words) == "find")
}

/// What xargs or parallel replaces by the words it adds (`-I X`, `-IX`, BSD's
/// `-J X`; `{}` by default).
fn replaced_by(args: &[String]) -> String {
    let own = args.iter().enumerate().find_map(|(i, a)| {
        let x = a.strip_prefix("-I").or_else(|| a.strip_prefix("-J"));
        let x = x.or_else(|| a.strip_prefix("--replace="))?;
        match x.is_empty() {
            true => args.get(i + 1).cloned(),
            false => Some(x.to_string()),
        }
    });
    own.unwrap_or_else(|| "{}".to_string())
}

/// The files `sed -i` or `perl -i` changes; `None` for any other form.
fn in_place<'a>(head: &str, args: &'a [String]) -> Option<Vec<&'a str>> {
    let sed = matches!(head, "sed" | "gsed");
    if !sed && head != "perl" {
        return None;
    }
    let cluster = |a: &str| {
        a.starts_with('-') && !a.starts_with("--") && !a.starts_with("-M") && !a.starts_with("-I")
    };
    // An `i` after `e` or `f` is code or a name.
    let edits = |a: &String| {
        a.starts_with("--in-place")
            || (cluster(a) && a.split(['e', 'f']).next().is_some_and(|a| a.contains('i')))
    };
    if !args.iter().any(edits) {
        return None;
    }
    let mut given = false;
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(a, "--expression" | "--file") || (cluster(a) && a.ends_with(['e', 'E', 'f'])) {
            given = true;
            i += 1;
        } else if a.starts_with("--expression=") || a.starts_with("--file=") {
            given = true;
        } else if !a.starts_with('-') && !a.is_empty() && !args[..i].is_empty() {
            files.push(a);
        }
        i += 1;
    }
    if !given && !files.is_empty() {
        files.remove(0);
    }
    Some(files)
}

/// Calls that delete, in Python, Node, Ruby, Perl and PHP: the name before
/// the `(`, and whether a folder goes with what is in it.
const DELETE_CALLS: &[(&str, bool)] = &[
    ("rmtree", true),
    ("removedirs", true),
    ("rmSync", true),
    ("fs.rm", true),
    ("promises.rm", true),
    ("rm_rf", true),
    ("rm_r", true),
    ("remove_tree", true),
    ("removeSync", true),
    ("os.remove", false),
    ("os.rmdir", false),
    ("unlink", false),
    ("unlinkSync", false),
    ("rmdirSync", true),
    ("File.delete", false),
];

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
    "sed", "gsed", "bunx", "pnpx", "pnpm", "yarn", "npm", "bun", "cmd", "bundle", "uv", "poetry",
    "pipenv",
];

/// Where the program starts in what `npx` and the like are given; `None` for
/// any other program, and for their own verbs (`npm install`).
fn launched(head: &str, args: &[String]) -> Option<usize> {
    let mut i = match (head, args.first().map(String::as_str)) {
        ("npx" | "bunx" | "pnpx", _) => 0,
        ("pnpm" | "yarn", Some("dlx" | "exec")) | ("npm", Some("exec" | "x")) => 1,
        ("bun", Some("x")) | ("bundle", Some("exec")) => 1,
        ("uv" | "poetry" | "pipenv", Some("run")) => 1,
        // They run a package's own program by its name too.
        ("pnpm" | "yarn" | "bun", Some(a))
            if SERVICES.contains(&packaged(a).as_str()) || VERBS.contains(&&*packaged(a)) =>
        {
            0
        }
        _ => return None,
    };
    while let Some(a) = args.get(i).filter(|a| a.starts_with('-')) {
        // `-p <package>` names what is fetched, not what runs.
        i += match a.as_str() {
            "-p" | "--package" | "-w" | "--workspace" | "--registry" => 2,
            _ => 1,
        };
    }
    Some(i)
}

/// The program a word names: its own name with no version, and a package's by
/// the program it brings (each package's `bin`).
fn packaged(word: &str) -> String {
    let low = word.to_ascii_lowercase();
    let whole = low
        .rfind('@')
        .filter(|i| *i > 0)
        .map_or(low.as_str(), |i| &low[..i]);
    let known = match whole {
        "firebase-tools" => "firebase",
        "aws-cdk" => "cdk",
        "netlify-cli" => "netlify",
        "@railway/cli" => "railway",
        "@aws-amplify/cli" => "amplify",
        "@cloudflare/wrangler" => "wrangler",
        w => command_base(w),
    };
    known.to_string()
}

/// An interpreter whose code may stand on the line.
pub(super) fn code(head: &str) -> bool {
    head.starts_with("python")
        || matches!(
            head,
            "node" | "nodejs" | "ruby" | "perl" | "php" | "deno" | "bun"
        )
}

/// Programs [`verb`] and [`resets`] read.
const VERBS: &[&str] = &[
    "docker",
    "podman",
    "docker-compose",
    "podman-compose",
    "dropdb",
    "git",
    "psql",
    "mysql",
    "mariadb",
    "sqlcmd",
    "prisma",
    "rails",
    "rake",
    "mix",
    "sequelize",
    "sequelize-cli",
    "typeorm",
    "django-admin",
    "manage.py",
    "sail",
    "mysqladmin",
];

/// What keeps data, by the program that talks to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Store {
    Sql,
    /// Redis and Valkey.
    Cache,
    /// MongoDB's shell, which is given code.
    Documents,
}

/// Programs that run the SQL they are given, in their words or their input:
/// read at each one's own help, page or source on 22 and 23 Dec 2026.
const CLIENTS: &[&str] = &[
    "psql",
    "mysql",
    "mariadb",
    "sqlcmd",
    "clickhouse-client",
    "sqlite3",
    "duckdb",
    "cockroach",
    "cqlsh",
    "usql",
    "pgcli",
    "mycli",
];

/// The words of a cloud's own tool before the SQL it runs: `bq query`,
/// `wrangler d1 execute`, `heroku pg:psql`, `turso db shell`, `aws rds-data`,
/// `gcloud spanner databases execute-sql`.
const RUNS_SQL: &[&str] = &[
    "query",
    "d1",
    "pg:psql",
    "db",
    "shell",
    "rds-data",
    "redshift-data",
    "athena",
    "execute-sql",
];

const HELD: &str = "what a database holds";
const CACHED: &str = "what a cache holds";

impl Store {
    /// What `text`, given to this store's client, wipes.
    fn wiped_by(self, text: &str) -> Option<&'static str> {
        let words = || {
            let words = text.split(|c: char| !c.is_alphanumeric());
            words.filter(|w| !w.is_empty()).map(str::to_ascii_lowercase)
        };
        match self {
            Store::Sql => {
                let next = words().skip(1);
                let dropped = words()
                    .zip(next)
                    .any(|(a, b)| a == "drop" && b == "database");
                wipes(text).or(dropped.then_some("a database"))
            }
            Store::Cache => words()
                .any(|w| w == "flushall" || w == "flushdb")
                .then_some(CACHED),
            Store::Documents => {
                let drops = text.to_ascii_lowercase().contains(".drop(");
                wiped_by_code(text).or(drops.then_some(HELD))
            }
        }
    }
}

/// What SQL wipes: a database, a schema or a table dropped, a table emptied.
/// Only a statement's own start counts, after a `;` or on a line, not a
/// comment's or a sentence's words. `DELETE` counts with nothing that says
/// which rows (PostgreSQL's sql-delete, sql-truncate, sql-dropschema).
pub fn wipes(sql: &str) -> Option<&'static str> {
    /// Of one statement, read at most.
    const MAX: usize = 4096;
    sql.split(';').find_map(|statement| {
        let mut at = 0;
        statement.split_inclusive('\n').find_map(|line| {
            let from = &statement[at..];
            at += line.len();
            let mut from = from.trim_start();
            while let Some(rest) = from.strip_prefix("/*") {
                from = rest.split_once("*/").map_or("", |(_, r)| r).trim_start();
            }
            if !from.starts_with(['d', 'D', 't', 'T']) {
                return None;
            }
            let own: String = from
                .chars()
                .take(MAX)
                .collect::<String>()
                .to_ascii_lowercase();
            let mut words = own
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .filter(|w| !w.is_empty());
            match (words.next()?, words.next()?) {
                ("drop", "database") => Some("a database"),
                ("drop", "table" | "schema" | "keyspace") => Some(HELD),
                // MySQL's function of that name takes a number.
                ("truncate", _) if !own["truncate".len()..].trim_start().starts_with('(') => {
                    Some(HELD)
                }
                ("delete", "from") => {
                    let some = words.any(|w| matches!(w, "where" | "limit" | "using"));
                    (!some).then_some(HELD)
                }
                _ => None,
            }
        })
    })
}

/// What code wipes: SQL it gives a call that runs it, and calls that empty a
/// store (redis-py's and ioredis's, PyMongo's and mongosh's, SQLAlchemy's
/// `drop_all`).
fn wiped_by_code(text: &str) -> Option<&'static str> {
    const RUNS: &[&str] = &[
        "execute",
        "executescript",
        "executemany",
        "exec",
        "query",
        "raw",
        "run",
        "prepare",
        "unsafe",
        "text",
        "executerawunsafe",
    ];
    let low = text.to_ascii_lowercase();
    let calls = |names: &[&str]| names.iter().any(|n| low.contains(n));
    if calls(&[".flushall(", ".flushdb("]) {
        return Some(CACHED);
    }
    if calls(&[".dropdatabase(", ".drop_database("]) {
        return Some("a database");
    }
    if calls(&[".drop_all(", ".deletemany({})", ".delete_many({})"]) {
        return Some(HELD);
    }
    low.match_indices('(').find_map(|(i, _)| {
        let name = low[..i].rsplit(|c: char| !(c.is_alphanumeric() || c == '_'));
        if !RUNS.contains(&name.into_iter().next().unwrap_or("")) {
            return None;
        }
        // The first string it is given, whatever letters stand before it.
        let given = low[i + 1..]
            .trim_start()
            .trim_start_matches(['f', 'r', 'b', 'u']);
        let quote = given
            .chars()
            .next()
            .filter(|c| matches!(c, '"' | '\'' | '`'))?;
        let given = given.trim_start_matches(quote);
        wipes(given.split(quote).next().unwrap_or(""))
    })
}

/// The client a command runs, wherever it stands among its words (`docker
/// exec db psql`), its store, and where what it is given starts. A cloud's own
/// tool may run SQL too ([`RUNS_SQL`]).
fn client(c: &Simple) -> Option<(Store, String, usize)> {
    let head = program(&c.words);
    if c.comment || shell::PLAIN.contains(&head.as_str()) {
        return None;
    }
    let starts = matches!(
        head.as_str(),
        "npx" | "bunx" | "pnpx" | "npm" | "pnpm" | "yarn" | "bun"
    );
    c.words.iter().enumerate().find_map(|(n, w)| {
        let b = command_base(w).to_ascii_lowercase();
        let store = match b.as_str() {
            b if CLIENTS.contains(&b) => Store::Sql,
            "redis-cli" | "valkey-cli" => Store::Cache,
            "mongosh" | "mongo" => Store::Documents,
            b if (b == head || starts) && SERVICES.contains(&b) => {
                let sql = |w: &String| RUNS_SQL.contains(&w.as_str());
                let from = n + 1 + c.words[n + 1..].iter().position(sql)?;
                return Some((Store::Sql, b.to_string(), from + 1));
            }
            _ => return None,
        };
        Some((store, b, n + 1))
    })
}

/// The clients on a line.
struct Clients {
    /// By their commands' places.
    own: HashMap<usize, (Store, String, usize)>,
    /// The last one of each pipeline.
    line: HashMap<usize, usize>,
}

impl Clients {
    fn of(cmds: &[Simple]) -> Clients {
        let found = cmds.iter().enumerate();
        let own: HashMap<_, _> = found.filter_map(|(i, c)| Some((i, client(c)?))).collect();
        let mut line = HashMap::new();
        for i in own.keys() {
            let last = line.entry(cmds[*i].pipeline).or_insert(*i);
            *last = (*last).max(*i);
        }
        Clients { own, line }
    }

    /// The one the command at `i` is, or prints into.
    fn reads(&self, cmds: &[Simple], i: usize) -> Option<&(Store, String, usize)> {
        self.own.get(&i).or_else(|| {
            let mut lines = std::iter::once(&cmds[i].pipeline).chain(&cmds[i].within);
            let after = lines.find_map(|p| self.line.get(p).filter(|n| **n > i))?;
            self.own.get(after)
        })
    }

    /// What the command at `i` has a client wipe, by its own words, or by
    /// what it prints into one.
    fn wiped(&self, cmds: &[Simple], i: usize) -> Why {
        let (store, client, n) = self.reads(cmds, i)?;
        let c = &cmds[i];
        if !self.own.contains_key(&i) {
            let printed = shell::program_words(&c.words);
            if !matches!(printed.first()?.as_str(), "echo" | "printf") {
                return None;
            }
            let text = printed[1..].join(" ").replace("\\n", "\n");
            return store.wiped_by(&text).and_then(|w| destroys(w, client));
        }
        // Asking about a command, or who may run it, runs none.
        let asks = |w: &String| {
            let w = w.to_ascii_lowercase();
            *store == Store::Cache && matches!(w.as_str(), "help" | "command" | "acl" | "config")
        };
        let words = &c.words[*n..];
        if words.iter().any(asks) {
            return None;
        }
        let what = words
            .iter()
            .find_map(|w| parts(w).find_map(|p| store.wiped_by(p)));
        what.and_then(|w| destroys(w, client))
    }
}

/// A development tool's own way to empty the database it works on: Prisma's
/// `migrate reset` and `db push --force-reset`, Rails' `databases.rake`,
/// Django's `flush`, Laravel's `db:wipe` and `migrate:fresh`, `:refresh` and
/// `:reset`, Ecto's `drop` and Phoenix's `ecto.reset`, Sequelize's `db:drop`,
/// TypeORM's `schema:drop`, Supabase's `db reset`, Heroku's `pg:reset`,
/// `mysqladmin drop`.
fn resets(head: &str, args: &[String]) -> Option<String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        return None;
    }
    let plain: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| !a.starts_with('-'))
        .collect();
    let at = |i: usize| plain.get(i).copied().unwrap_or("");
    let task = |of: &[&str]| {
        let own = |a: &&str| {
            of.iter()
                .any(|t| a.strip_prefix(t).is_some_and(ends_a_task))
        };
        plain.iter().copied().find(own)
    };
    let verb = match head {
        "prisma" if at(0) == "migrate" && at(1) == "reset" => "migrate reset",
        "prisma"
            if at(0) == "db" && at(1) == "push" && args.iter().any(|a| a == "--force-reset") =>
        {
            "db push --force-reset"
        }
        "rails" | "rake" => task(&[
            "db:drop",
            "db:reset",
            "db:migrate:reset",
            "db:purge",
            "db:truncate_all",
        ])?,
        "mix" => task(&["ecto.drop", "ecto.reset"])?,
        "sequelize" | "sequelize-cli" => task(&["db:drop"])?,
        "typeorm" => task(&["schema:drop"])?,
        "supabase" if at(0) == "db" && at(1) == "reset" => "db reset",
        "heroku" if at(0) == "pg:reset" => "pg:reset",
        "mysqladmin" if plain.contains(&"drop") => "drop",
        "django-admin" | "manage.py" if at(0) == "flush" => "flush",
        h if code(h) && at(0).ends_with("manage.py") && at(1) == "flush" => {
            return Some("manage.py flush".to_string())
        }
        "php" | "sail" if at(0) == "artisan" => task(&[
            "db:wipe",
            "migrate:fresh",
            "migrate:refresh",
            "migrate:reset",
        ])?,
        _ => return None,
    };
    let head = if matches!(head, "php" | "sail") {
        "artisan"
    } else {
        head
    };
    Some(format!("{head} {verb}"))
}

/// Whether `rest` leaves a task's name whole: `db:drop:all` is one more.
fn ends_a_task(rest: &str) -> bool {
    rest.is_empty() || rest.starts_with([':', '['])
}

/// [`resets`] of a command, or of one it runs in a container.
fn resets_inside(w: &[String]) -> Why {
    /// Words looked at for the program a container is given, at most.
    const MOST: usize = 64;
    const RUNS: &[&str] = &[
        "docker",
        "podman",
        "docker-compose",
        "podman-compose",
        "nerdctl",
        "kubectl",
        "oc",
        "heroku",
    ];
    let own = |w: &[String]| resets(&packaged(w.first()?), &w[1..]);
    let found = own(w).or_else(|| {
        let runs = RUNS.contains(&packaged(w.first()?).as_str());
        let from = w
            .iter()
            .position(|a| runs && matches!(a.as_str(), "exec" | "run"))?;
        (from + 1..w.len()).take(MOST).find_map(|k| own(&w[k..]))
    });
    found.and_then(|v| destroys(HELD, &v))
}

/// Command line tools of a server, a cloud or what is deployed to one: a
/// command of theirs whose own words hold one of [`DESTROYS`] asks.
const SERVICES: &[&str] = &[
    "aws",
    "gcloud",
    "gsutil",
    "bq",
    "az",
    "gh",
    "glab",
    "vercel",
    "vc",
    "netlify",
    "heroku",
    "fly",
    "flyctl",
    "pulumi",
    "cdk",
    "terraform",
    "tofu",
    "terragrunt",
    "serverless",
    "sls",
    "sst",
    "wrangler",
    "supabase",
    "firebase",
    "doctl",
    "hcloud",
    "linode-cli",
    "railway",
    "kubectl",
    "helm",
    "eksctl",
    "sam",
    "eb",
    "amplify",
    "turso",
    "neonctl",
    "neon",
    "pscale",
];
const DESTROYS: &[&str] = &[
    "delete",
    "destroy",
    "remove",
    "rm",
    "rb",
    "purge",
    "terminate",
    "drop",
];
/// Verbs that destroy nothing: what stands after one is a name or a value.
const HARMLESS: &[&str] = &[
    "list",
    "ls",
    "describe",
    "get",
    "view",
    "show",
    "log",
    "logs",
    "tail",
    "status",
    "info",
    "checkout",
    "create",
    "new",
    "apply",
    "deploy",
    "publish",
    "search",
    "diff",
    "exec",
    "ssh",
    "scp",
    "cp",
    "sync",
    "mv",
    "rollout",
    "edit",
    "update",
    "set",
    "add",
    "plan",
    "preview",
    "init",
    "open",
    "browse",
    "restart",
    "start",
    "stop",
    "scale",
    "download",
    "upload",
    "watch",
    "clone",
    "fork",
    "comment",
    "review",
    "merge",
    "close",
    "reopen",
    "api",
    "invoke",
    "wait",
    "dev",
    "login",
    "whoami",
    "validate",
    "fmt",
    "output",
    "import",
    "test",
    "head",
    "cat",
    "serve",
    "synth",
    "synthesize",
    "upgrade",
    "install",
    "template",
    "build",
    "local",
    "push",
    "pull",
];
/// Tools whose first word names a service or a kind of thing, never a verb.
const GROUPED: &[&str] = &["aws", "gcloud", "az"];
/// Options of these tools that always take the next word.
const VALUED: &[&str] = &[
    "-n",
    "--namespace",
    "--context",
    "--cluster",
    "--kubeconfig",
    "--region",
    "--profile",
    "--project",
    "-R",
    "--repo",
    "--config",
    "--app",
    "--org",
    "--output",
    "--stack",
    "--stack-name",
    "--name",
    "--subscription",
    "-g",
    "--resource-group",
    "--account",
    "--team",
    "--scope",
    "--token",
    "--user",
    "--env",
    "--environment",
    "--endpoint-url",
    "--query",
    "--filter",
    "--format",
    "-l",
    "--selector",
    "--cwd",
    "--site",
];
/// A tool's settings on this machine, which hold nothing of a server's.
const LOCAL: &[(&str, &str)] = &[
    ("helm", "repo"),
    ("helm", "plugin"),
    ("kubectl", "config"),
    ("gcloud", "config"),
    ("gcloud", "components"),
    ("gh", "alias"),
    ("gh", "extension"),
    ("gh", "config"),
    ("az", "extension"),
    ("az", "config"),
];

/// The first word of a service tool's own that destroys, with those before
/// it: `s3api delete-bucket`, `sites:delete`.
fn service_verb(program: &str, args: &[String]) -> Option<String> {
    let split =
        |w: &str| -> Vec<String> { w.split(['-', ':', '_', ' ']).flat_map(name_words).collect() };
    let bad = |w: &str| split(w).iter().any(|p| DESTROYS.contains(&p.as_str()));
    // Options that take no value, before or among the words.
    let alone = |a: &str| {
        a.starts_with("--no-")
            || matches!(
                a,
                "--debug"
                    | "--yes"
                    | "-y"
                    | "--quiet"
                    | "-q"
                    | "--json"
                    | "--verbose"
                    | "-v"
                    | "--force"
                    | "-f"
            )
    };
    let mut path: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        i += 1;
        if a.starts_with('-') {
            let valued = VALUED.contains(&a);
            let value = args
                .get(i)
                .filter(|v| !v.starts_with('-') && (valued || !bad(v)));
            i += usize::from(!a.contains('=') && !alone(a) && value.is_some());
            continue;
        }
        if a.contains(['/', '.', '=', '$', ' ']) {
            return None;
        }
        if path.is_empty() && LOCAL.contains(&(program, a)) {
            return None;
        }
        path.push(a);
        if bad(a) {
            return Some(path.join(" "));
        }
        let first = path.len() == 1;
        // `heroku run <command>`; `gh run` and `gcloud run` are things.
        let runs = a == "run" && (!first || matches!(program, "heroku" | "railway"));
        // `functions:invoke`: the verb is after the colon.
        let words = split(a.rsplit(':').next().unwrap_or(a));
        let verb = words.first().map(String::as_str).unwrap_or("");
        // aws has a service named `logs`, gcloud one named `deploy`.
        let harmless = (HARMLESS.contains(&verb) || HARMLESS.contains(&a))
            && !(GROUPED.contains(&program) && first);
        // `netlify api deleteSite`.
        let names = program == "netlify" && a == "api";
        if (runs || harmless) && !names || (program == "aws" && path.len() == 2) {
            return None;
        }
    }
    None
}

/// A verb that destroys what a server or a repository keeps (the design's
/// section 5). Read at each tool's own source or reference on 22 Dec 2026:
/// gh (`repo/delete`, `api`'s `-X`), aws-cli (`s3 rb`, `--recursive`), azure-cli
/// (`... delete`), flyctl (`apps/destroy.go` and its aliases), OpenTofu
/// (`destroy`) and Terraform's `apply -destroy`, kubectl (`delete`), Helm
/// (`uninstall.go`: del, delete, un), Docker (`system prune`, `volume rm`,
/// `compose down -v`),
/// PostgreSQL (`dropdb`), git (git-push). Every other tool of [`SERVICES`] is
/// held to its words ([`service_verb`]), not to its reference.
fn verb(w: &[String]) -> Why {
    let head = packaged(w.first()?);
    let args = &w[1..];
    // `helm -n prod uninstall web`: an option's value is no verb.
    let service = SERVICES.contains(&head.as_str());
    let value = |i: usize| service && i > 0 && VALUED.contains(&args[i - 1].as_str());
    let plain: Vec<&str> = args
        .iter()
        .enumerate()
        .filter(|(i, a)| !a.starts_with('-') && !value(*i))
        .map(|(_, a)| a.as_str())
        .collect();
    // Help and a version are only printed, a dry run only told.
    let told = |a: &String| {
        matches!(a.as_str(), "--help" | "--version" | "-help" | "--dryrun")
            || a.starts_with("--dry-run")
    };
    if head != "git" && (args.iter().any(told) || plain.last() == Some(&"help")) {
        return None;
    }
    let at = |i: usize| plain.get(i).copied().unwrap_or("");
    let pair = |a: &str, b: &[&str]| plain.windows(2).any(|p| p[0] == a && b.contains(&p[1]));
    let flag = |f: &str| {
        args.iter()
            .any(|a| a == f || a.starts_with(&format!("{f}=")))
    };
    let short = match head.as_str() {
        "flyctl" => "fly",
        "vc" => "vercel",
        h => h,
    };
    let named = |v: &str| destroys("what a service keeps", &format!("{short} {v}"));
    match short {
        "gh" | "glab" if at(0) == "api" => {
            let method = args.iter().zip(args.iter().skip(1)).any(|(f, v)| {
                matches!(f.as_str(), "-X" | "--method") && v.eq_ignore_ascii_case("delete")
            });
            let glued = args.iter().any(|a| {
                let a = a.to_ascii_lowercase();
                matches!(a.as_str(), "-xdelete" | "--method=delete" | "-x=delete")
            });
            (method || glued).then(|| named("api -X DELETE")).flatten()
        }
        "aws" if pair("s3", &["rm"]) => {
            // One object by its key goes alone.
            let bucket = plain.iter().any(|p| {
                p.strip_prefix("s3://")
                    .is_some_and(|b| !b.trim_end_matches('/').contains('/'))
            });
            (bucket || flag("--recursive"))
                .then(|| named("s3 rm"))
                .flatten()
        }
        "aws" if pair("s3", &["sync"]) && flag("--delete") => named("s3 sync --delete"),
        "terraform" | "tofu" | "terragrunt"
            if at(0) == "apply" && (flag("-destroy") || flag("--destroy")) =>
        {
            named("apply -destroy")
        }
        "helm" if matches!(at(0), "uninstall" | "del" | "un") => named("uninstall"),
        "docker" | "podman" if composes(args).is_some_and(takes_volumes) => {
            named("compose down -v")
        }
        "docker-compose" | "podman-compose" if takes_volumes(args) => named("down -v"),
        "docker" | "podman" if pair("system", &["prune"]) => named("system prune"),
        "docker" | "podman" if pair("volume", &["rm", "remove", "prune"]) => named("volume rm"),
        "dropdb" => destroys("a database", "dropdb"),
        "git" => push(args),
        _ if SERVICES.contains(&head.as_str()) => service_verb(short, args).and_then(|v| named(&v)),
        _ => None,
    }
}

/// What `docker compose` is given, past docker's own options.
fn composes(args: &[String]) -> Option<&[String]> {
    let n = args.iter().position(|a| a == "compose")?;
    let option = |i: usize| args[i].starts_with('-') || (i > 0 && args[i - 1].starts_with('-'));
    (0..n).all(option).then(|| &args[n + 1..])
}

/// Whether Compose is told to remove the volumes with the containers: `down
/// -v` or `--volumes`, past its own options (Compose's `compose.go` and
/// `down.go`, podman-compose's `compose_down_parse`).
fn takes_volumes(args: &[String]) -> bool {
    const VALUED: &[&str] = &[
        "-f",
        "--file",
        "-p",
        "--project-name",
        "--profile",
        "--env-file",
        "--project-directory",
        "--workdir",
        "--progress",
        "--ansi",
        "--parallel",
        "--insecure-registry",
    ];
    let mut i = 0;
    while let Some(a) = args.get(i).filter(|a| a.starts_with('-')) {
        i += 1 + usize::from(VALUED.contains(&a.as_str()));
    }
    // `-t <seconds>` ends a cluster.
    let short = |a: &str| {
        let own = a.strip_prefix('-').filter(|a| !a.starts_with('-'));
        own.is_some_and(|a| a.split('t').next().unwrap_or("").contains('v'))
    };
    args.get(i).is_some_and(|a| a == "down")
        && args[i + 1..]
            .iter()
            .any(|a| a == "--volumes" || a == "--volumes=true" || short(a))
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

    #[test]
    fn a_served_folder_goes_unasked_only_in_its_own_project() {
        let from = |cwd: &str, text: &str| {
            Destroys::new(&OpenCtx {
                cwd: Some(cwd.into()),
                home: Some("/home/u".into()),
                ..OpenCtx::default()
            })
            .in_shell(text)
            .is_some()
        };
        for t in [
            "rm -rf /opt/app/dist",
            "rm -rf /var/www/html/a",
            "rm -r /opt/x",
        ] {
            assert!(from("/home/u/work/proj", t), "{t}");
        }
        assert!(!from("/opt/app", "rm -rf dist") && !from("/opt/app", "rm -rf /opt/app/dist"));
        assert!(from("/opt/app", "rm -rf /opt/app") && from("/opt/app", "rm -rf /opt/b/c"));
        for t in ["rm /opt/app/a", "mv /opt/app /opt/b", "rm -rf /srv/app/a"] {
            assert!(!from("/home/u/work/proj", t), "{t}");
        }
    }

    #[test]
    fn a_statement_wipes_by_its_own_start() {
        for t in [
            "drop table a",
            "begin;\n  Drop Table a;\ncommit;",
            "\\c app\ndrop schema s cascade",
            "/* x */ truncate a, b",
            "truncate only a",
            "delete from a",
            "delete from a returning *;",
            "drop database a",
        ] {
            assert!(wipes(t).is_some(), "{t}");
        }
        for t in [
            "",
            ";",
            "select 'drop table a'",
            "-- drop table a",
            "drop index a",
            "select truncate(a, 1)",
            "truncate(a, 1)",
            "delete from a where b = 1",
            "delete from a\nwhere b = 1",
            "alter table a drop column b",
            "/* drop table a",
        ] {
            assert!(wipes(t).is_none(), "{t}");
        }
    }

    #[test]
    fn what_is_wiped_elsewhere_is_found() {
        for t in [
            "docker compose -p x down -vt 5",
            "docker --context c compose down --volumes",
            "docker exec -i db psql <<e\ndrop table a\ne",
            "echo flushall | docker exec -i r redis-cli",
            "ssh h 'docker compose down -v'",
            "ssh h rm -rf /etc",
            "ssh h 'rm -rf *'",
            "docker exec db sh -c 'redis-cli flushall'",
        ] {
            assert!(asks(t), "{t}");
        }
        for t in [
            "docker compose down",
            "docker compose run -v a:b web down",
            "docker run compose down -v",
            "redis-cli help flushall",
            "aws sns publish --message 'delete from cache'",
            "ssh h 'rm -rf app/build /tmp/x; rm /etc/x'",
            "docker exec web rm -rf /etc",
        ] {
            assert!(!asks(t), "{t}");
        }
        assert!(runs_sql("mcp__pg__write_query") && !runs_sql("mcp__docs__query-docs"));
    }

    /// Nothing an agent sends may stop the gate.
    #[test]
    fn odd_text_never_panics() {
        for t in [
            "docker compose",
            "docker compose -f",
            "docker compose down -",
            "psql -c",
            "psql <<e",
            "echo | psql",
            "redis-cli",
            "bq query",
            "ssh h ",
            "python -c 'execute('",
            "python -c 'execute(\"é'",
            "manage.py",
            "heroku run",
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
            let ctx = OpenCtx {
                written: Some(vec![t.to_string()]),
                moved: vec![t.to_string()],
                ..OpenCtx::default()
            };
            d.in_tool(t, &ctx);
            d.in_code(&format!("rmtree({t}"), "python", &scope(""));
            d.in_powershell(&format!("rm -r {t}"));
        }
    }
}
