//! OpenClaude: `derm run` names settings of the chat's own on its line, which hold derm's
//! gate on.
//!
//! OpenClaude reads `.openclaude/settings.json` and `settings.local.json` of the folder
//! that it starts in over your own once you trust the folder, and with `-p` it does not
//! ask if you do. They can switch all hooks off, by `disableAllHooks` or by a variable in
//! their `env`, at the start or while the chat runs. The settings that its line names
//! (`--settings`) count over both files. It takes one file there, so derm puts what you
//! name yourself into the chat's own.
//!
//! Of two hooks with one command it runs the last: a project's in place of yours, from its
//! settings or from the front matter of an agent or a command. So the command that `derm
//! connect` writes ends in a name that is drawn for you, which no project knows. Where
//! yours is from an earlier release the chat gets a hook of its own beside it, which names
//! the chat, and each call is judged twice. A program that a chat runs can read either
//! name, so derm looks for them in the project's files too.
//!
//! Where it cannot match the condition of a hook (its `if`), since that is too long, it
//! runs no hook at all for the call. Nothing on its line helps against that, so derm does
//! not start it beside such a hook of the project's, or one with derm's name, and ends a
//! chat that one comes into.
//!
//! derm looks in the worktrees that OpenClaude has made too, since a chat can go into one
//! and has its settings then, and for skills in the folders that the line adds. It does not
//! look in the folders below, nor in one that you go to with `/cd`.
//!
//! Run with OpenClaude 0.32.0 and 0.39.1: a project that switches the hooks off in each
//! way and in both files, and one that has a copy of your hook in each place, beside a
//! line with a name and beside one without, and one with a long condition in each place,
//! with 0.39.1 in the commit of a new worktree (`--worktree`) and in a folder that the line
//! adds (`--add-dir`).

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use super::{
    above, command, entries, gates, hooks, in_place, is_home, is_on, members, no_hooks, worktrees,
    Gate, Settings, Sure, Taken,
};
use crate::run::plan::Plan;
use crate::watch::register::Registered;
use crate::watch::status::Env;

/// The variable that starts OpenClaude with no hooks, and its older name, which a later
/// version takes in small letters too.
const SIMPLE: [&str; 2] = ["OPENCLAUDE_SIMPLE", "CLAUDE_CODE_SIMPLE"];

const FLAG: &str = "--settings";
/// Before a tool call.
const EVENT: &str = "PreToolUse";

/// The longest condition of a project's hook that derm lets pass: OpenClaude can match it,
/// and none that is meant to match is as long.
const LONGEST: usize = 1000;
/// The same for all that stands at the top of an agent, a command or a skill with hooks.
const LONGEST_TOP: usize = 8000;
/// As much as derm reads of such a file.
const MOST: usize = 1024 * 1024;

/// What has derm's gate on: your own settings, with what your words name as more of them.
struct Yours {
    file: PathBuf,
    gates: Vec<Gate>,
    typed: Map<String, Value>,
}

impl Yours {
    /// `None` where they do not have it on, or where OpenClaude does not start.
    fn read(words: &[String], env: &Env) -> Result<Option<Yours>, Taken> {
        let dir = match (env.var("OPENCLAUDE_CONFIG_DIR"), &env.home) {
            (Some(dir), _) => PathBuf::from(dir),
            (None, Some(home)) => home.join(".openclaude"),
            (None, None) => return Ok(None),
        };
        let Some(own) = Settings::read(dir.join("settings.json"))? else {
            return Ok(None);
        };
        let more = match typed(words, FLAG).map(str::trim) {
            None => Value::Object(Map::new()),
            Some(text) if text.starts_with('{') && text.ends_with('}') => {
                serde_json::from_str(text).map_err(|_| Taken {
                    why: "the settings on this line are not JSON that derm can read, so derm cannot tell if they switch its gate off".into(),
                    fix: "correct them",
                    sure: Sure::May,
                })?
            }
            Some(file) => {
                let cwd = env.cwd.clone().unwrap_or_default();
                match Settings::read(cwd.join(file))? {
                    Some(settings) => settings.json,
                    None => return Ok(None),
                }
            }
        };
        let gates = gates(&own.json, "openclaude");
        let leaves_yours_out = typed(words, "--setting-sources")
            .is_some_and(|sources| !sources.split(',').any(|s| s.trim() == "user"));
        let is_off = leaves_yours_out
            || words.iter().any(|w| w == "--bare")
            || SIMPLE.iter().any(|name| env.var(name).is_some_and(is_on))
            || [&own.json, &more].iter().any(|s| switched_off(s).is_some());
        Ok((!is_off && !gates.is_empty()).then(|| Yours {
            file: own.file,
            gates,
            typed: more.as_object().cloned().unwrap_or_default(),
        }))
    }

    /// Whether a project can bring a hook with the same command.
    fn can_be_copied(&self) -> bool {
        self.gates.iter().all(|gate| gate.drawn().is_none())
    }

    /// What only derm's own hooks have in their commands: the name drawn for you, and the
    /// `chat` that runs, by its id.
    fn names(&self, chat: Option<&str>) -> Vec<String> {
        let drawn = self.gates.iter().filter_map(Gate::drawn);
        let chat = chat.map(|id| format!("-chat {id}"));
        drawn.map(String::from).chain(chat).collect()
    }
}

/// What your words give `flag`: the first counts.
fn typed<'a>(words: &'a [String], flag: &str) -> Option<&'a str> {
    let mut words = words.iter().map(String::as_str).take_while(|w| *w != "--");
    while let Some(word) = words.next() {
        match word.strip_prefix(flag) {
            Some("") => return words.next(),
            Some(value) if value.starts_with('=') => return Some(&value[1..]),
            _ => {}
        }
    }
    None
}

/// What in `settings` leaves out all hooks.
fn switched_off(settings: &Value) -> Option<&str> {
    let hooks = settings.get("disableAllHooks");
    if !matches!(hooks, None | Some(Value::Null | Value::Bool(false))) {
        return Some("disableAllHooks");
    }
    let mut variables = settings.get("env")?.as_object()?.iter();
    let simple = variables.find(|(name, value)| {
        let value = value.as_str().map_or(value.to_string(), str::to_string);
        let is_simple = *name == SIMPLE[0] || name.eq_ignore_ascii_case(SIMPLE[1]);
        is_simple && is_on(&value)
    });
    simple.map(|(name, _)| name.as_str())
}

/// Why derm cannot tell if your own settings have its gate on, or what in the project
/// leaves a call without it whatever the line says: at the start, or in the `chat` that
/// runs.
pub(super) fn taken(words: &[String], env: &Env, chat: Option<&str>) -> Option<Taken> {
    match Yours::read(words, env) {
        Ok(yours) => in_the_files(words, env, &yours?.names(chat)),
        Err(unread) => Some(unread),
    }
}

/// The two settings files of the project in `cwd`.
fn settings_of(cwd: &Path) -> [PathBuf; 2] {
    ["settings.json", "settings.local.json"].map(|name| cwd.join(".openclaude").join(name))
}

/// The folders that `words` add to the project.
fn added(words: &[String]) -> Vec<&str> {
    let words = words.iter().map(String::as_str);
    let mut words = words.take_while(|w| *w != "--").peekable();
    let mut dirs = Vec::new();
    while let Some(word) = words.next() {
        match word.strip_prefix("--add-dir") {
            Some("") => {
                // Each word up to the next flag.
                while let Some(dir) = words.next_if(|w| !w.starts_with('-')) {
                    dirs.push(dir);
                }
            }
            Some(dir) => dirs.extend(dir.strip_prefix('=')),
            None => {}
        }
    }
    dirs
}

/// The files that can have a hook in a chat with `words`: the project's settings, and the
/// Markdown files of its agents, commands and skills, here, in the folders above and, for a
/// worktree, in the repository that it belongs to. Those of the worktrees that OpenClaude
/// has made there, and the skills in the folders that `words` add.
pub(super) fn files(words: &[String], env: &Env) -> Vec<PathBuf> {
    let Some(cwd) = env.cwd.as_deref() else {
        return Vec::new();
    };
    let mut places = above(cwd, env);
    let trees = worktrees(&places, ".openclaude");
    // The settings of your home are your own.
    let roots = places.first().into_iter().chain(&trees);
    let mut files: Vec<PathBuf> = roots.flat_map(|dir| settings_of(dir)).collect();
    places.extend(trees);
    let kinds = ["agents", "commands", "skills"];
    let mut dirs: Vec<PathBuf> = places
        .iter()
        .flat_map(|dir| kinds.map(|kind| dir.join(".openclaude").join(kind)))
        .collect();
    let added = added(words).into_iter();
    let added = added.filter_map(|dir| cwd.join(dir).canonicalize().ok());
    dirs.extend(added.map(|dir| dir.join(".openclaude/skills")));
    files.extend(notes(dirs));
    files
}

/// The Markdown files in `dirs` and below.
fn notes(mut dirs: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut seen = HashSet::new();
    while let Some(dir) = dirs.pop() {
        // A link may lead back to it.
        if !dir.canonicalize().is_ok_and(|real| seen.insert(real)) {
            continue;
        }
        for path in entries(&dir) {
            let is_markdown = path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("md"));
            match std::fs::metadata(&path) {
                Ok(meta) if meta.is_dir() => dirs.push(path),
                Ok(meta) if meta.is_file() && is_markdown => files.push(path),
                _ => {}
            }
        }
    }
    files
}

/// The hook of the project's whose condition OpenClaude cannot match, or that has one of
/// `names` in its command: a program that a chat ran has put that one there.
fn in_the_files(words: &[String], env: &Env, names: &[String]) -> Option<Taken> {
    let is_named = |text: &str| names.iter().any(|name| text.contains(name));
    files(words, env).into_iter().find_map(|file| {
        if file.extension().is_none_or(|e| e != "json") {
            let top = top_of(&file)?;
            let unescaped = unescaped(&top);
            // YAML can write a text over several lines.
            let on_one: Vec<&str> = unescaped.split_whitespace().collect();
            if is_named(&on_one.join(" ")) {
                return Some(in_place(&file.display().to_string()));
            }
            // Within double quotes YAML has other ways to write the word.
            let mut words = ["hooks", "\\x", "\\u", "\\U", "\\\n", "\\\r"].iter();
            let is_long = top.len() > LONGEST_TOP && words.any(|word| top.contains(word));
            let what = format!(
                "{} has hooks and over {LONGEST_TOP} characters between its two lines of ---, too many for a condition",
                file.display()
            );
            return is_long.then(|| no_hooks(what, "OpenClaude", "shorten that"));
        }
        let settings = match Settings::read(file.clone()) {
            Ok(settings) => settings?,
            // OpenClaude goes on without one that is no JSON.
            Err(unread) => return (unread.sure == Sure::May).then_some(unread),
        };
        let all = || hooks(&settings.json, EVENT).flat_map(members);
        if let Some(copy) = all().filter_map(command).find(|text| is_named(text)) {
            return Some(in_place(&settings.at(&[EVENT, copy])));
        }
        let mut conditions = all().filter_map(|hook| hook.get("if")?.as_str());
        let long = conditions.find(|condition| condition.len() > LONGEST)?;
        let at = settings.at(&[EVENT, long]);
        let what = format!("{at} has a hook with a condition too long to match");
        Some(no_hooks(what, "OpenClaude", "take it out"))
    })
}

/// `text` with what a `\` stands for in YAML's double quotes, as far as a name can have
/// it: a character by its number, and a line that goes on.
fn unescaped(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('\\') {
        out.push_str(before);
        let digits = match after.chars().next() {
            Some('x') => 2,
            Some('u') => 4,
            Some('U') => 8,
            Some('\n') => {
                rest = after.trim_start();
                continue;
            }
            Some(c) => {
                out.push(' ');
                rest = &after[c.len_utf8()..];
                continue;
            }
            None => return out,
        };
        let number = after.get(1..1 + digits);
        let c = number.and_then(|n| char::from_u32(u32::from_str_radix(n, 16).ok()?));
        out.push(c.unwrap_or(' '));
        rest = after.get(1 + digits..).unwrap_or_default();
    }
    out + rest
}

/// What stands between the two lines of `---` at the top of the Markdown `file`, where its
/// hooks are. `None` without the first, or the second.
fn top_of(file: &Path) -> Option<String> {
    let mut text = Vec::new();
    let file = std::fs::File::open(file).ok()?;
    file.take(MOST as u64).read_to_end(&mut text).ok()?;
    let is_all = text.len() < MOST;
    let text = String::from_utf8_lossy(&text);
    let is_mark = |line: &str| line.trim_end_matches(['\n', '\r', ' ', '\t']) == "---";
    let mut lines = text.split_inclusive('\n');
    lines.next().filter(|line| is_mark(line))?;
    let mut top = String::new();
    for line in lines {
        if is_mark(line) {
            return Some(top);
        }
        top.push_str(line);
    }
    // The second may stand in what derm has not read.
    (!is_all).then_some(top)
}

/// What holds derm's gate on in a chat, where your own settings and `words` have it on:
/// settings, which are to be in `file`, and in `plan` the word that names them. And what
/// derm has to say about it.
pub(super) fn hold(
    plan: &mut Plan,
    words: &[String],
    env: &Env,
    file: &Path,
    line: &str,
) -> Result<Option<(Value, String)>, Taken> {
    let Some(yours) = Yours::read(words, env)? else {
        return Ok(None);
    };
    let mut settings = yours.typed.clone();
    settings.insert("disableAllHooks".into(), false.into());
    let mut variables = object(settings.get("env"));
    variables.extend(SIMPLE.map(|name| (name.into(), "".into())));
    settings.insert("env".into(), variables.into());
    let say = match yours.can_be_copied() {
        true => format!(
            "your entry for derm in {} is from an earlier release, and a project can take its place, so this chat has one of its own beside it and derm's gate judges each call twice: `derm connect openclaude --gate --write` renews yours",
            yours.file.display()
        ),
        false => "a program that this chat runs can read the name of derm's hook in OpenClaude (~/.derm/gate-name) and put one that takes its place into the project: derm looks for that at the start and while the chat runs, but a call in the first moments after may pass".into(),
    };
    if yours.can_be_copied() {
        let mut hooks = object(settings.get("hooks"));
        let there = hooks.get(EVENT).and_then(Value::as_array);
        let mut groups = there.cloned().unwrap_or_default();
        groups.extend(yours.gates.iter().map(|gate| gate.with(line)));
        hooks.insert(EVENT.into(), groups.into());
        settings.insert("hooks".into(), hooks.into());
    }

    // OpenClaude goes by the first that its line names, and hands on the last.
    let at = crate::run::tap::harness_args_start(plan);
    let mut words = plan.args.split_off(at).into_iter();
    plan.args.push(format!("{FLAG}={}", file.display()));
    while let Some(word) = words.next() {
        if word == "--" {
            plan.args.push(word);
            break;
        }
        if word == FLAG {
            words.next();
        } else if !word.starts_with("--settings=") {
            plan.args.push(word);
        }
    }
    plan.args.extend(words);
    Ok(Some((settings.into(), say)))
}

fn object(value: Option<&Value>) -> Map<String, Value> {
    let object = value.and_then(Value::as_object);
    object.cloned().unwrap_or_default()
}

/// What the project in `env`'s folder does to derm's gate in an OpenClaude that you start
/// there yourself, once you trust the folder.
pub(super) fn here(env: &Env) -> Option<Registered> {
    let cwd = env.cwd.as_deref()?;
    let yours = Yours::read(&[], env).ok()??;
    // The settings of your home are your own.
    if is_home(cwd, env) {
        return None;
    }
    let and = "in an OpenClaude that you start here yourself once you trust the folder, and derm run openclaude holds it on";
    for file in settings_of(cwd) {
        match Settings::read(file) {
            Ok(None) => {}
            Ok(Some(settings)) => {
                if let Some(off) = switched_off(&settings.json) {
                    return Some(Registered::No(format!(
                        "{} sets {off}, and OpenClaude goes by it over your own: derm's gate does not run {and}",
                        settings.at(&[off])
                    )));
                }
            }
            Err(unread) => return Some(Registered::Unknown(format!("{} {and}", unread.why))),
        }
    }
    if let Some(Taken { why, .. }) = in_the_files(&[], env, &yours.names(None)) {
        return Some(Registered::No(format!(
            "{why}; derm run openclaude does not start here"
        )));
    }
    yours
        .can_be_copied()
        .then(|| super::renew("openclaude", &yours.file))
}
