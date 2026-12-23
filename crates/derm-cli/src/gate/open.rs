//! The gate in the open mode (`~/.derm/mode.json`; `derm_core::open`): one
//! decide path of its own beside [`super::core::decide_call`]'s, over the
//! same steps. Here is what needs the disk or the call's own shape: which
//! paths a file or MCP tool writes, where a link leads, and the order of the
//! gate's steps after the policy's. What would have asked and does not is
//! named in the answer's reason, which every record holds.

use std::cell::RefCell;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use derm_core::bound;
use derm_core::open::places::parts;
use derm_core::open::{self, readings, secrets, shell, OpenCtx};
use derm_core::policy::{self, fold_text, Action, Step};
use serde_json::Value;

use super::core::{self, GateAnswer, GateCall, LoadedPolicy};
use super::daemon::Env;

/// Paths of one call looked up on disk, at most; past it the call asks.
const MAX_LOOKUPS: usize = 16 * 1024;
/// A longer path no system opens.
const MAX_PATH: usize = 4096;
/// Folders a line goes into that are followed, at most; past it it asks.
const MAX_FOLDERS: usize = 32;
/// How long one call is read. A text built to take longer is refused.
const DEADLINE: Duration = Duration::from_secs(5);
/// The most text of one command, and of any other tool's input, that is read.
const MAX_COMMAND: usize = 1 << 20;
const MAX_INPUT: usize = 16 << 20;
const TOO_LONG: &str = "the call is too long for derm to read; split it, or use a file";
const TOO_SLOW: &str = "the call takes derm too long to read; split it into smaller ones";

/// What each step found that is recorded and not asked.
#[derive(Default)]
pub struct Recorded(RefCell<Vec<String>>);

impl Recorded {
    pub fn add(&self, why: &str) {
        let mut r = self.0.borrow_mut();
        if !r.iter().any(|x| x == why) {
            r.push(why.to_string());
        }
    }

    /// `reason` with what was recorded after it, whole.
    fn after(&self, reason: String) -> String {
        let r = self.0.borrow();
        if r.is_empty() {
            return reason;
        }
        format!("{reason}; recorded, not asked: {}", r.join("; "))
    }
}

/// [`super::core::decide_call`] in the open mode, in a thread of its own: the
/// steps read text of an agent's making, and one that takes longer than
/// [`DEADLINE`] is refused. Nothing is kept of a call answered so: the thread
/// asks for the answer's place before it writes the chat's state.
pub fn decide_call(loaded: &LoadedPolicy, call: &GateCall, env: &Env) -> GateAnswer {
    // The size first: only counted, nothing is read.
    let shell = core::is_shell_tool(&policy::normalize_tool_name_for(
        &call.tool,
        &loaded.policy.servers,
        &call.harness,
    ));
    let mut size = 0;
    each(&call.tool_input, &mut |k, v| size += k.len() + v.len());
    let taken = Arc::new(AtomicBool::new(false));
    let (tell, answer) = mpsc::channel();
    let too_long = size > if shell { MAX_COMMAND } else { MAX_INPUT };
    let started = if too_long {
        Ok(None)
    } else {
        let (loaded, call, env, taken) = (loaded.clone(), call.clone(), env.clone(), taken.clone());
        std::thread::Builder::new()
            .stack_size(16 << 20)
            .spawn(move || {
                let _ = tell.send(decide(&loaded, &call, &env, &|| {
                    !taken.swap(true, Ordering::SeqCst)
                }));
            })
            .map(Some)
    };
    let refused = |why: &str| GateAnswer {
        action: Action::Deny,
        normalized_tool: policy::normalize_tool_name_for(
            &call.tool,
            &loaded.policy.servers,
            &call.harness,
        ),
        reason: why.to_string(),
        updated_input: None,
        redacted: 0,
        ask_timeout_seconds: loaded.policy.ask_timeout_seconds,
        permission: None,
        own_prompt: false,
    };
    match started {
        Err(e) => return refused(&format!("derm could not read the call ({e})")),
        Ok(None) => return refused(TOO_LONG),
        Ok(Some(_)) => {}
    }
    match answer.recv_timeout(DEADLINE) {
        Ok(a) => a,
        // It is writing the chat's state, which has a deadline of its own.
        Err(mpsc::RecvTimeoutError::Timeout) if taken.swap(true, Ordering::SeqCst) => answer
            .recv()
            .unwrap_or_else(|_| refused("derm failed while reading the call")),
        Err(mpsc::RecvTimeoutError::Timeout) => refused(TOO_SLOW),
        Err(_) => refused("derm failed while reading the call"),
    }
}

fn decide(
    loaded: &LoadedPolicy,
    call: &GateCall,
    env: &Env,
    in_time: &dyn Fn() -> bool,
) -> GateAnswer {
    let recorded = Recorded::default();
    let (bare, around, past) = unwrapped(loaded, call);
    let answer = read_call(loaded, &bare, env, &recorded);
    let answer = held_to_the_rules(loaded, &around, answer);
    if past {
        bound::hit();
    }
    let mut answer =
        super::taint::open::adjust(answer, &bare, env, &recorded, in_time).named_first();
    answer.reason = recorded.after(answer.reason);
    answer.own_prompt &= super::reach::shows_an_ask(&call.harness);
    let asked = answer.action == Action::Ask;
    let mut answer = core::deny_ask_in_full_access(answer, call, env);
    if asked && answer.action == Action::Deny {
        answer.reason += &super::reach::by_hand(&answer.normalized_tool, &call.tool_input);
    }
    answer
}

/// `call` as one line of shell text with each script a shell on it is given
/// written out (`shell::written_out`): every step reads what runs, as if it
/// had been sent so. And each text around a script, for the rules on what
/// starts it, and whether a limit of derm's own was met.
pub fn unwrapped(loaded: &LoadedPolicy, call: &GateCall) -> (GateCall, Vec<GateCall>, bool) {
    bound::clear();
    let mut bare = call.clone();
    let normalized =
        policy::normalize_tool_name_for(&call.tool, &loaded.policy.servers, &call.harness);
    let shell = core::is_shell_tool(&normalized)
        && !policy::POWERSHELL_TOOLS.contains(&normalized.as_str());
    let Some(line) = shell.then(|| line_of(&call.tool_input)).flatten() else {
        return (bare, Vec::new(), false);
    };
    let (line, around) = shell::written_out(&line).unwrap_or((line, Vec::new()));
    bare.tool_input["command"] = Value::from(line);
    let given = |text: String| {
        let mut outer = call.clone();
        outer.tool_input["command"] = Value::from(text);
        outer
    };
    let around = around.into_iter().map(given).collect();
    (bare, around, bound::is_hit())
}

/// A shell call's command as one line: a list of arguments (Codex's) as the
/// line that gives the program the same ones, a list of lines as they are.
pub fn line_of(input: &Value) -> Option<String> {
    match input.as_object()?.get("command")? {
        Value::String(s) => Some(s.clone()),
        Value::Array(a) => {
            let args: Vec<&str> = a.iter().map(Value::as_str).collect::<Option<_>>()?;
            Some(match args.first()?.contains(char::is_whitespace) {
                true => args.join("\n"),
                false => shell::quoted(&args),
            })
        }
        _ => None,
    }
}

/// The policy's rules on the texts around the script: the stricter answer
/// stands.
fn held_to_the_rules(
    loaded: &LoadedPolicy,
    around: &[GateCall],
    mut answer: GateAnswer,
) -> GateAnswer {
    for call in around {
        let said = open::by_the_rules(
            &loaded.policy,
            &policy::Call {
                tool: call.tool.clone(),
                harness: call.harness.clone(),
                chat: call.chat.clone(),
                description: None,
                input_text: shell_text(&answer.normalized_tool, &call.tool_input),
            },
        );
        let stricter = |a: Action| match answer.action {
            Action::Allow => a != Action::Allow,
            Action::Ask => a == Action::Deny,
            Action::Deny => false,
        };
        if let Some(d) = said.filter(|d| stricter(d.action)) {
            answer.action = d.action;
            answer.permission = d.permission;
            answer.reason = d.reason;
            answer.updated_input = None;
        }
    }
    answer
}

/// Every step but the taint state's.
fn read_call(loaded: &LoadedPolicy, call: &GateCall, env: &Env, recorded: &Recorded) -> GateAnswer {
    bound::clear();
    let answer = core::decide_call_inner(loaded, call, env, Some(recorded));
    let answer = core::really(answer, call, env, true);
    let answer = super::daemon_stop::adjust(answer, call);
    let text = line_of(&call.tool_input).filter(|t| t.to_ascii_lowercase().contains("derm"));
    if answer.action != Action::Allow || !core::is_shell_tool(&answer.normalized_tool) {
        return answer;
    }
    // What a command on the line starts (`su -c`, `tmux new`) is read too.
    let started = text.map(|t| shell::read(&t).nested).unwrap_or_default();
    started.into_iter().fold(answer, |answer, script| {
        let mut inner = call.clone();
        inner.tool_input["command"] = Value::from(script);
        super::daemon_stop::adjust(answer, &inner)
    })
}

/// Whether the call was refused unread: its text is not read for the record
/// either.
pub fn unread(answer: &GateAnswer) -> bool {
    answer.action == Action::Deny && [TOO_LONG, TOO_SLOW].contains(&answer.reason.as_str())
}

/// Whether derm stopped reading the call at a limit of its own.
pub fn past_a_limit(loaded: &LoadedPolicy, call: &GateCall, env: &Env) -> bool {
    // `call` is what [`unwrapped`] gave.
    read_call(loaded, call, env, &Recorded::default());
    bound::is_hit()
}

/// What the policy's steps are told of the call.
pub fn context(call: &GateCall, normalized: &str, env: &Env) -> OpenCtx {
    let text = |p: &Path| p.to_string_lossy().into_owned();
    let homes = env.homes();
    let real = homes.iter().filter_map(|h| std::fs::canonicalize(h).ok());
    OpenCtx {
        cwd: folder(call).map(|p| text(&p)),
        home: env.home().as_deref().map(text),
        homes: homes
            .iter()
            .cloned()
            .chain(real)
            .map(|h| text(&h))
            .collect(),
        folders: call.folders.iter().map(|f| text(f)).collect(),
        written: Some(written(normalized, &call.harness, &call.tool_input)),
        named: Some(named(normalized, &call.tool_input)),
        moved: under(
            &call.tool_input,
            &["source", "from", "src", "old", "origin"],
        ),
        fresh: fresh(call, normalized, &homes),
        statements: statements(call, normalized),
    }
}

/// The SQL a tool's fields hold: what stands under a name that says so, and a
/// `query` where the tool's own name says it runs one, or that drops a
/// database.
fn statements(call: &GateCall, normalized: &str) -> Vec<String> {
    use derm_core::open::destroy::{runs_sql, wipes};
    if normalized.contains("search") {
        return Vec::new();
    }
    let input = &call.tool_input;
    let mut out = under(input, &["sql", "statement", "statements"]);
    let queries = under(input, &["query", "queries"]).into_iter();
    out.extend(queries.filter(|q| runs_sql(&call.tool) || wipes(q) == Some("a database")));
    out
}

/// The environment files the call names that are not there yet, and of those a
/// file tool writes the ones it only adds to, folded ([`OpenCtx::fresh`]).
fn fresh(call: &GateCall, normalized: &str, homes: &[PathBuf]) -> HashSet<String> {
    let base = folder(call);
    if !core::is_shell_tool(normalized) {
        let added = added(normalized, &call.tool_input);
        let base: Vec<PathBuf> = base.into_iter().collect();
        return written(normalized, &call.harness, &call.tool_input)
            .into_iter()
            .filter(|v| secrets::env_file(&fold_text(v)))
            .filter(|v| added.contains(v) || absent(v, &base, homes))
            .map(|v| fold_text(&v))
            .collect();
    }
    let text = shell_text(normalized, &call.tool_input);
    if !text.to_ascii_lowercase().contains(".env") {
        return HashSet::new();
    }
    let read = shell::read(&shell::without_carried(&text));
    let mut at = Folders {
        at: base.into_iter().collect(),
        moved: None,
        level: 0,
        outer: Vec::new(),
    };
    let (mut fresh, mut there) = (HashSet::new(), HashSet::new());
    let mut looked = 0;
    for c in &read.cmds {
        at.enter(c.level);
        for w in c.words.iter().chain(&c.outs) {
            let low = fold_text(w);
            if !secrets::env_file(&low) {
                continue;
            }
            looked += at.at.len() + 1;
            if looked > MAX_LOOKUPS {
                bound::hit();
                return HashSet::new();
            }
            let found = match absent(w, at.of(c.chain), homes) {
                true => &mut fresh,
                false => &mut there,
            };
            found.insert(low);
        }
        at.goes(&c.words, c.chain, homes);
    }
    // One name for two files counts as the one that is there.
    fresh.retain(|w| !there.contains(w));
    fresh
}

/// The folders a line's command may run in.
struct Folders {
    at: Vec<PathBuf>,
    /// Where the last `cd` went, and its chain: what `&&` joins to it runs
    /// only there.
    moved: Option<(usize, Vec<PathBuf>)>,
    level: usize,
    outer: Vec<(usize, Vec<PathBuf>)>,
}

impl Folders {
    fn of(&self, chain: usize) -> &[PathBuf] {
        match &self.moved {
            Some((n, to)) if *n == chain => to,
            _ => &self.at,
        }
    }

    /// A group's folder ends with it.
    fn enter(&mut self, level: usize) {
        if level > self.level {
            self.outer.push((self.level, self.at.clone()));
        }
        while let Some((_, at)) = self.outer.pop_if(|(l, _)| *l >= level) {
            self.at = at;
            self.moved = None;
        }
        self.level = level;
    }

    /// After `words`: a folder that is there is gone into, any other may not
    /// be. Where that cannot be told, or is too much to tell, none is known.
    fn goes(&mut self, words: &[String], chain: usize, homes: &[PathBuf]) {
        let w = shell::program_words(words);
        let head = w.first().map(String::as_str).unwrap_or("");
        if !matches!(head, "cd" | "pushd" | "popd") {
            return;
        }
        let from = self.of(chain).to_vec();
        let to = w[1..].iter().find(|a| !a.starts_with('-'));
        let to = match to.filter(|_| head != "popd") {
            Some(to) => places_of(to, &from, homes),
            None if head == "cd" && w.len() == 1 => homes.to_vec(),
            None => Vec::new(),
        };
        if to.is_empty() || to.iter().all(|d| d.is_dir()) {
            self.at = to.clone();
        } else {
            let new = to.iter().filter(|d| !self.at.contains(d));
            let new: Vec<PathBuf> = new.cloned().collect();
            self.at.extend(new);
        }
        if self.at.len() > MAX_FOLDERS {
            self.at.clear();
        }
        self.moved = Some((chain, to));
    }
}

/// Every place `value` may name from `base` and the homes; none where a part
/// of it is not shown.
pub fn places_of(value: &str, base: &[PathBuf], homes: &[PathBuf]) -> Vec<PathBuf> {
    let value = value.strip_prefix("file://").unwrap_or(value);
    let home = ["~", "$HOME", "${HOME}"]
        .iter()
        .find_map(|h| value.strip_prefix(h))
        .filter(|r| r.is_empty() || r.starts_with('/'));
    let rest = home.unwrap_or(value);
    if rest.contains(['$', '`', '*', '?', '[', '{', '\0']) || rest.starts_with('~') {
        return Vec::new();
    }
    match home {
        Some(r) => {
            let below = r.trim_start_matches('/');
            homes.iter().map(|h| h.join(below)).collect()
        }
        None if rest.starts_with('/') => vec![PathBuf::from(rest)],
        None => base.iter().map(|b| b.join(rest)).collect(),
    }
}

/// Whether there is nothing where `value` may lead, a link among it.
fn absent(value: &str, base: &[PathBuf], homes: &[PathBuf]) -> bool {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    let places = places_of(value, base, homes);
    !places.is_empty()
        && places.iter().all(|p| {
            let plain = PathBuf::from(open::places::plain(&p.to_string_lossy()));
            std::fs::symlink_metadata(plain)
                .is_err_and(|e| matches!(e.kind(), NotFound | NotADirectory))
        })
}

/// The files a file tool only adds to: a patch that takes no line of theirs
/// out, an edit whose new text holds all of the old.
pub fn added(normalized: &str, input: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut patches = false;
    each(input, &mut |k, v| {
        let patch = matches!(normalized, "apply_patch" | "patch");
        if patch || k.to_ascii_lowercase().contains("patch") {
            patches = true;
            out.extend(added_by_patch(v));
        }
    });
    if patches || !keeps_the_old(input).unwrap_or(false) {
        return out;
    }
    named(normalized, input)
}

/// The files a patch, Codex's or a unified diff, changes with new lines alone.
fn added_by_patch(patch: &str) -> Vec<String> {
    let mut files: Vec<(String, bool)> = Vec::new();
    for line in patch.lines() {
        let named = line
            .strip_prefix("*** Update File: ")
            .or_else(|| line.strip_prefix("+++ "));
        if let Some(f) = named {
            files.push((f.trim().to_string(), true));
        } else if line.starts_with("*** ") || line.starts_with("--- ") {
            // The next file's, or a move.
            if line.starts_with("*** Move to: ") {
                files.pop();
            }
            if line.starts_with("*** Add File: ") || line.starts_with("*** Delete File: ") {
                files.push((String::new(), false));
            }
        } else if line.starts_with('-') {
            if let Some(f) = files.last_mut() {
                f.1 = false;
            }
        }
    }
    let taken: Vec<String> = files.iter().filter(|f| !f.1).map(|f| f.0.clone()).collect();
    let kept = files.into_iter().map(|f| f.0);
    kept.filter(|f| !f.is_empty() && !taken.contains(f))
        .flat_map(|f| {
            let own = f.strip_prefix("b/").map(str::to_string);
            std::iter::once(f).chain(own)
        })
        .collect()
}

/// Whether each new text of an edit holds the one it replaces; `None`: there
/// is no such pair.
fn keeps_the_old(v: &Value) -> Option<bool> {
    let mut all = None;
    let mut todo = vec![v];
    while let Some(v) = todo.pop() {
        match v {
            Value::Array(a) => todo.extend(a),
            Value::Object(o) => {
                let text = |name: &str| {
                    let has = |k: &String| key_words(k).iter().any(|w| w == name);
                    o.iter().find(|(k, _)| has(k)).and_then(|(_, v)| v.as_str())
                };
                if let (Some(old), Some(new)) = (text("old"), text("new")) {
                    let keeps = !old.is_empty() && new.contains(old);
                    all = Some(all.unwrap_or(true) && keeps);
                }
                todo.extend(o.values());
            }
            _ => {}
        }
    }
    all
}

/// The strings that stand under a key with one of `words` in its name.
fn under(input: &Value, words: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    each(input, &mut |k, v| {
        if key_words(k).iter().any(|w| words.contains(&w.as_str())) {
            out.push(v.to_string());
        }
    });
    out
}

/// The folder the call runs in, where its harness or its input says.
pub fn folder(call: &GateCall) -> Option<PathBuf> {
    const FIELDS: &[&str] = &[
        "workdir",
        "work_dir",
        "workingdirectory",
        "working_directory",
        "cwd",
        "dir",
        "directory",
    ];
    let chat = call
        .cwd
        .as_deref()
        .or(call.folders.first().map(PathBuf::as_path))
        .filter(|p| p.is_absolute());
    let own = call.tool_input.as_object().and_then(|o| {
        o.iter()
            .filter(|(k, _)| FIELDS.contains(&k.to_ascii_lowercase().as_str()))
            .find_map(|(_, v)| v.as_str().filter(|v| !v.is_empty()))
    });
    match (chat, own) {
        (_, Some(o)) if o.starts_with('/') => Some(PathBuf::from(o)),
        (Some(c), Some(o)) if !o.starts_with(['~', '$']) => Some(c.join(o)),
        (c, _) => c.map(Path::to_path_buf),
    }
}

/// Every string of an input, with the key it stands under, however deep.
pub fn each<'v>(v: &'v Value, f: &mut dyn FnMut(&'v str, &'v str)) {
    let mut todo = vec![("", v)];
    while let Some((key, v)) = todo.pop() {
        match v {
            Value::String(s) => f(key, s),
            Value::Array(a) => todo.extend(a.iter().map(|x| (key, x))),
            Value::Object(o) => {
                for (k, x) in o {
                    // A file can be a key: `{"a.ts": "text"}`.
                    f("", k);
                    todo.push((k, x));
                }
            }
            _ => {}
        }
    }
}

/// A field of text for a person, or a value that is a sentence and no path.
pub fn is_prose(key: &str, value: &str) -> bool {
    let words: Vec<&str> = value.split_whitespace().collect();
    let next_path = |w: &&str| w.starts_with(['/', '~', '.']) || w.starts_with("$HOME");
    (text_key(key) && !key_words(key).iter().any(|w| w == "source") && !path_key(key))
        || (words.len() > 2 && (prose(value) || words[1..].iter().any(next_path)))
}

/// A field's name as single words: `outputPath`, `save_to`.
fn key_words(k: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut low = false;
    for c in k.chars() {
        if !c.is_alphanumeric() || (c.is_uppercase() && low) {
            out.push(String::new());
        }
        low = c.is_lowercase();
        if let Some(w) = out.last_mut().filter(|_| c.is_alphanumeric()) {
            w.extend(c.to_lowercase());
        }
    }
    out
}

/// Tools of an agent's own that name no file: what they hold is text.
const NO_FILES: &[&str] = &[
    "exitplanmode",
    "enterplanmode",
    "todowrite",
    "askuserquestion",
    "skill",
    "task",
    "agent",
    "sendmessage",
];

/// A sentence, not a path with a blank in it.
fn prose(v: &str) -> bool {
    [", ", "; ", ": ", ". "].iter().any(|p| v.contains(p))
        || v.ends_with('.')
        || v.split_whitespace().count() > 6
}

/// A field that holds a path.
fn path_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    ["path", "file", "folder", "directory", "uri"]
        .iter()
        .any(|w| k.contains(w))
        || ["dir", "dest", "destination", "target", "targets", "cwd"].contains(&k.as_str())
}

/// A field that holds code or a command, whose whole text counts.
fn code_key(k: &str) -> bool {
    key_words(k).iter().any(|w| {
        matches!(
            w.as_str(),
            "command" | "commands" | "cmd" | "code" | "script" | "scripts" | "args" | "argv"
        )
    })
}

/// Whether a value under `key` could be a path, or holds a command. One with
/// a blank in it counts where it starts as a path does, or holds a separator
/// under a key that is not a text's.
fn could_be_a_path(key: &str, value: &str) -> bool {
    if message_key(key) && !path_key(key) && !code_key(key) {
        return false;
    }
    if path_key(key) || code_key(key) || !value.contains(char::is_whitespace) {
        return true;
    }
    if text_key(key) {
        return false;
    }
    let starts = ["/", "~/", "./", "../", "$HOME", "${HOME}", "file:"];
    !value.contains('\n')
        && value.len() <= MAX_PATH
        && (starts.iter().any(|s| value.starts_with(s))
            || (!prose(value) && value.contains(['/', '\\'])))
}

/// A field that holds words for a person, whatever they look like.
fn message_key(k: &str) -> bool {
    key_words(k).iter().any(|w| {
        matches!(
            w.as_str(),
            "body" | "subject" | "title" | "message" | "comment" | "description" | "summary"
        )
    })
}

/// The paths a tool that is no shell names, to read or to write; for one
/// that writes files, not the text it writes.
fn named(normalized: &str, input: &Value) -> Vec<String> {
    let writer = super::taint::facts::WRITERS.contains(&normalized);
    let patch = matches!(normalized, "apply_patch" | "patch");
    // What a search looks for is no path.
    let sought = |k: &str| {
        let k = k.to_ascii_lowercase();
        matches!(k.as_str(), "pattern" | "query" | "regex")
    };
    let mut out = Vec::new();
    if NO_FILES.contains(&normalized) {
        return out;
    }
    each(input, &mut |k, v| {
        // An address elsewhere is no path either.
        if sought(k) || v.starts_with("http://") || v.starts_with("https://") {
            return;
        }
        if patch || k.to_ascii_lowercase().contains("patch") {
            out.extend(patched(v));
        } else if !(writer && text_key(k)) && could_be_a_path(k, v) {
            out.push(v.to_string());
        }
    });
    out
}

/// The files a patch names.
fn patched(v: &str) -> Vec<String> {
    let mut out = super::patch_paths::named(v);
    // A unified diff's own names.
    for f in v
        .lines()
        .filter_map(|l| l.strip_prefix("+++ ").or_else(|| l.strip_prefix("--- ")))
    {
        out.push(f.to_string());
        out.extend(
            f.strip_prefix("a/")
                .or_else(|| f.strip_prefix("b/"))
                .map(str::to_string),
        );
    }
    out
}

/// A field that says where a tool that reads puts what it read.
fn save_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    [
        "save", "out", "dest", "write", "download", "store", "export",
    ]
    .iter()
    .any(|w| k.contains(w))
        || matches!(k.as_str(), "to" | "target")
}

/// The paths a tool that is no shell writes, as its input gives them; for
/// one that reads, only those it saves to.
fn written(normalized: &str, harness: &str, input: &Value) -> Vec<String> {
    const READS: &[&str] = &[
        "websearch",
        "webfetch",
        "readfile",
        "notebookread",
        "toolsearch",
    ];
    let writer = super::taint::facts::WRITERS.contains(&normalized);
    if !writer && (READS.contains(&normalized) || !super::real::may_write(normalized, harness)) {
        let mut out = Vec::new();
        each(input, &mut |k, v| {
            if save_key(k) && could_be_a_path(k, v) {
                out.push(v.to_string());
            }
        });
        return out;
    }
    named(normalized, input)
}

/// A field that holds text: a file's, a message's, a question's.
fn text_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    [
        "content",
        "text",
        "string",
        "source",
        "body",
        "query",
        "title",
        "message",
        "prompt",
        "description",
        "comment",
        "pattern",
        "summary",
        "subject",
        "note",
        "observation",
        "question",
        "reason",
        "plan",
        "detail",
        "markdown",
        "thought",
        "html",
        "instruction",
        "answer",
        "reply",
    ]
    .iter()
    .any(|w| k.contains(w))
}

/// The secret path `value`, read from `base` or a home, leads to through a
/// link; one that is still `left` to run is none.
fn leads_to_a_secret(
    value: &str,
    base: Option<&Path>,
    homes: &[PathBuf],
    left: Option<fn(&str) -> bool>,
) -> Option<&'static str> {
    leads_to(value, base, homes, &|below| {
        if left.is_some_and(|f| f(below)) {
            return None;
        }
        secrets::named(&readings(below)).or_else(|| {
            secrets::private_key(below).then_some("a key or environment file by its name")
        })
    })
}

/// What `entry` says of the path `value`, read from `base` or a home, really
/// is, when a link is on the way. A file not there yet is where its folder is.
fn leads_to(
    value: &str,
    base: Option<&Path>,
    homes: &[PathBuf],
    entry: &dyn Fn(&str) -> Option<&'static str>,
) -> Option<&'static str> {
    if value.is_empty() || value.contains('\0') {
        return None;
    }
    let value = value.strip_prefix("file://").unwrap_or(value);
    let tilde = value
        .strip_prefix("~/")
        .or_else(|| value.strip_prefix("$HOME/"))
        .or_else(|| value.strip_prefix("${HOME}/"));
    let mut at: Vec<PathBuf> = match tilde {
        Some(rest) => homes.iter().map(|h| h.join(rest)).collect(),
        None if value.starts_with('/') => vec![PathBuf::from(value)],
        None => base.map(|b| b.join(value)).into_iter().collect(),
    };
    at.dedup();
    let inside = base.and_then(|b| std::fs::canonicalize(b).ok());
    at.iter().find_map(|p| {
        let short;
        let p = if p.as_os_str().len() > MAX_PATH {
            short = PathBuf::from(open::places::plain(&p.to_string_lossy()));
            &short
        } else {
            p
        };
        let real = std::fs::canonicalize(p).or_else(|e| {
            let (Some(up), Some(name)) = (p.parent(), p.file_name()) else {
                return Err(e);
            };
            std::fs::canonicalize(up).map(|u| u.join(name))
        });
        let real = real.ok()?;
        if real == *p {
            return None;
        }
        // Inside the chat's folder only the part below it counts.
        let below = inside
            .as_deref()
            .filter(|b| *b != Path::new("/"))
            .and_then(|b| real.strip_prefix(b).ok())
            .unwrap_or(&real);
        entry(&fold_text(&below.to_string_lossy()))
    })
}

/// The file that runs later a shell line writes through a link
/// (`echo x > wf/ci.yml`), from the folder the call runs in.
pub fn linked_later(call: &GateCall, text: &str, env: &Env) -> Option<&'static str> {
    let homes = env.homes();
    let base = folder(call);
    let read = shell::read(&shell::without_carried(text));
    let words = open::later::written_words(&read);
    if words.len() > MAX_LOOKUPS {
        bound::hit();
    }
    let later = |p: &str| open::later::path_names(p);
    words
        .iter()
        .take(MAX_LOOKUPS)
        .find_map(|w| leads_to(w, base.as_deref(), &homes, &later))
}

/// The secret path something the call names leads to through a link.
pub fn linked_secret(
    call: &GateCall,
    normalized: &str,
    text: &str,
    env: &Env,
) -> Option<&'static str> {
    let homes = env.homes();
    let base = folder(call);
    let ctx = context(call, normalized, env);
    if core::is_shell_tool(normalized) {
        let text = shell::without_carried(text);
        return linked_words(&text, base.as_deref(), &homes, &ctx)
            .into_iter()
            .map(|(_, e)| e)
            .next();
    }
    let values = named(normalized, &call.tool_input);
    if values.len() > MAX_LOOKUPS {
        bound::hit();
    }
    values
        .iter()
        .take(MAX_LOOKUPS)
        .find_map(|v| leads_to_a_secret(v, base.as_deref(), &homes, left(v, &ctx)))
}

/// Whether a file tool's path may run though it is on a list
/// (`secrets::left_to_run`): one of ssh's public files it does not write, or
/// an environment file it makes or adds to.
fn left(value: &str, ctx: &OpenCtx) -> Option<fn(&str) -> bool> {
    let v = fold_text(value);
    let written = ctx.written.iter().flatten().any(|w| w == value);
    if secrets::public(&v) {
        return (!written).then_some(secrets::public);
    }
    (ctx.fresh.contains(&v) && secrets::env_file(&v)).then_some(secrets::env_file)
}

/// The words of shell text that lead to a secret through a link, folded, with
/// the entry. The text is read before the fold: a path has its own case.
fn linked_words(
    text: &str,
    base: Option<&Path>,
    homes: &[PathBuf],
    ctx: &OpenCtx,
) -> Vec<(String, &'static str)> {
    let read = shell::read(text);
    // The same commands, folded, where the fold leaves the splits alone and a
    // name on the line may be one that is left to run.
    let low = fold_text(text);
    let near = [".ssh/", ".pub", ".env"].iter().any(|n| low.contains(n));
    let folded = near.then(|| shell::read_folded(text, &low));
    let folded = folded.filter(|f| read.sure && f.cmds.len() == read.cmds.len());
    let mut at = base.map(Path::to_path_buf);
    // A folder change may fail or end with its group: each one is tried.
    let mut dirs: Vec<PathBuf> = at.iter().cloned().collect();
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut looked = 0;
    for (i, c) in read.cmds.iter().enumerate() {
        for (k, w) in c.words.iter().chain(&c.ins).enumerate() {
            let looks = [&c.text_only, &c.name_only];
            if read.sure && looks.iter().any(|v| v.get(k) == Some(&true)) {
                continue;
            }
            let left = folded.as_ref().map(|f| &f.cmds);
            let left = left.and_then(|c| secrets::left_to_run(c, i, k, false, ctx));
            // An option's own value: `--file=notes`, `if=notes`.
            for v in parts(w).filter(|v| seen.insert((v.to_string(), dirs.len()))) {
                looked += dirs.len().max(1);
                if looked > MAX_LOOKUPS {
                    bound::hit();
                    return out;
                }
                let bases = dirs.iter().map(|d| Some(d.as_path()));
                let none = dirs.is_empty().then_some(None);
                if let Some(e) = bases
                    .chain(none)
                    .find_map(|d| leads_to_a_secret(v, d, homes, left))
                {
                    out.push((fold_text(w), e));
                }
            }
        }
        if matches!(c.words.first().map(String::as_str), Some("cd" | "pushd")) {
            if let (Some(to), Some(from)) = (c.words.get(1), &at) {
                let to = from.join(to);
                let next = PathBuf::from(open::places::plain(&to.to_string_lossy()));
                if !dirs.contains(&next) {
                    if dirs.len() >= MAX_FOLDERS {
                        bound::hit();
                        return out;
                    }
                    dirs.push(next.clone());
                }
                at = Some(next);
            }
        }
    }
    out
}

/// Whether the call reads secret material: row 2's mark.
pub fn reads_a_secret(call: &GateCall, normalized: &str, env: &Env) -> bool {
    let homes = env.homes();
    let base = folder(call);
    let ctx = context(call, normalized, env);
    if core::is_shell_tool(normalized) {
        let raw = policy::decode_escapes(&shell_text(normalized, &call.tool_input));
        let raw = shell::without_carried(&raw);
        let folded = fold_text(&raw);
        let mut read = shell::read_folded(&raw, &folded);
        read.sure &= raw.is_ascii();
        let powershell = policy::POWERSHELL_TOOLS.contains(&normalized);
        if secrets::prints_a_token(&folded, &read).is_some()
            || (powershell && secrets::lists_variables(&folded))
        {
            return true;
        }
        let linked = linked_words(&raw, base.as_deref(), &homes, &ctx);
        let to_one = |w: &str| linked.iter().any(|(l, _)| l == w);
        return secrets::in_shell(&readings(&folded), &read, &ctx, &to_one).is_some_and(|o| o.read);
    }
    if super::taint::facts::WRITERS.contains(&normalized) {
        return false;
    }
    let places = open::places::Places::new(&ctx);
    ctx.named.iter().flatten().any(|v| {
        let left = left(v, &ctx);
        (left.is_none() && secrets::path_named(&fold_text(v), &places).is_some())
            || leads_to_a_secret(v, base.as_deref(), &homes, left).is_some()
    })
}

/// A shell call's text ([`core::input_text_for`]); where its other fields are
/// nested too deep for that, every string of them, each on a line.
pub fn shell_text(normalized: &str, input: &Value) -> String {
    core::input_text_for(normalized, input).unwrap_or_else(|_| {
        let command = input.get("command").cloned().unwrap_or(Value::Null);
        let head = core::input_text_for(normalized, &serde_json::json!({ "command": command }));
        let mut out = head.unwrap_or_default();
        for (k, v) in input.as_object().into_iter().flatten() {
            if k != "command" && k != "description" {
                each(v, &mut |_, s| {
                    out.push('\n');
                    out.push_str(s);
                });
            }
        }
        out
    })
}

/// The permission and words of a link into a secret path.
pub fn linked_reason(entry: &str) -> (Option<policy::Permission>, String) {
    (
        policy::permission_of(Step::SecretPath),
        format!("a path the call names leads to a secret path ({entry})"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_edit_that_only_adds_is_known() {
        let adds = |v: Value| added("edit", &v).iter().any(|f| f == "a.env");
        assert!(adds(
            json!({"path": "a.env", "oldText": "a", "newText": "a\nb"})
        ));
        assert!(adds(json!({"file_path": "a.env", "edits": [
            {"old_string": "a", "new_string": "ab"}, {"old_string": "c", "new_string": "c"}]})));
        for v in [
            json!({"path": "a.env", "oldText": "a", "newText": "b"}),
            json!({"path": "a.env", "oldText": "", "newText": "b"}),
            json!({"path": "a.env", "content": "b"}),
            json!({"path": "a.env", "edits": [
                {"oldText": "a", "newText": "ab"}, {"oldText": "c", "newText": "d"}]}),
        ] {
            assert!(!adds(v.clone()), "{v}");
        }
        let patch = "*** Begin Patch\n*** Update File: a.env\n@@\n a\n+b\n\
                     *** Update File: b.env\n@@\n-a\n+b\n*** Add File: c\n+x\n*** End Patch";
        assert_eq!(added("apply_patch", &json!(patch)), ["a.env"]);
        let moved = "*** Update File: a.env\n*** Move to: c\n@@\n+b";
        assert!(added("apply_patch", &json!(moved)).is_empty());
        let diff = "--- a/a.env\n+++ b/a.env\n@@ -1 +1,2 @@\n a\n+b\n--- a/b\n+++ b/b\n-x\n";
        assert_eq!(added_by_patch(diff), ["b/a.env", "a.env"]);
    }

    #[test]
    fn a_folder_is_gone_into_only_where_it_is_there() {
        let home = std::env::temp_dir();
        let mut f = Folders {
            at: vec![home.clone()],
            moved: None,
            level: 0,
            outer: Vec::new(),
        };
        let cd = |to: &str| ["cd".to_string(), to.to_string()];
        let gone = home.join("no such folder");
        f.enter(1);
        f.goes(&["ls".to_string()], 1, &[]);
        f.goes(&cd("no such folder"), 1, &[]);
        assert_eq!(f.of(1), std::slice::from_ref(&gone));
        assert_eq!(f.of(2), [home.clone(), gone]);
        f.enter(0);
        assert_eq!(f.of(1), std::slice::from_ref(&home));
        f.goes(&cd("$X"), 3, &[]);
        assert!(f.of(4).is_empty());
        assert!(!absent("a", f.of(4), &[]) && !absent("~", &[], &[home]));
    }

    #[test]
    fn a_writers_text_is_no_path_and_a_reader_writes_none() {
        let w = |tool: &str, v: Value| written(tool, "pi", &v);
        let own = w("write", json!({"path": "a b.md", "content": ".bashrc"}));
        assert!(own.contains(&"a b.md".to_string()) && !own.contains(&".bashrc".to_string()));
        assert!(w("read", json!({"path": ".bashrc"})).is_empty());
        assert!(w("fs/read_file", json!({"path": ".bashrc"})).is_empty());
        assert!(w("fs/write_file", json!({"path": ".bashrc"})).contains(&".bashrc".to_string()));
        assert!(
            !w("github/create_issue", json!({"body": "see .bashrc now"}))
                .contains(&"see .bashrc now".to_string())
        );
        assert!(w("x/run", json!({"command": "echo a > .bashrc"}))
            .contains(&"echo a > .bashrc".to_string()));
        assert!(w(
            "apply_patch",
            json!("*** Begin Patch\n*** Add File: .bashrc\n+x\n*** End Patch")
        )
        .contains(&".bashrc".to_string()));
    }
}
