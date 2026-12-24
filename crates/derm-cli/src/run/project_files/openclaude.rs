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
//! connect` writes ends in a name that is drawn for you, which no project knows. A program
//! that a chat runs can read the name, and an entry from an earlier release has none, so
//! derm looks for a hook like yours in the project's files too. The chat has no second hook
//! beside yours: each would ask you, and the daemon takes one question for a call.
//!
//! It starts a hook with the variables that the project sets, some of which keep it from
//! running (`variables`). One that is put before every command (`CLAUDE_CODE_SHELL_PREFIX`)
//! the chat's own settings hold at yours.
//!
//! Where it cannot match the condition of a hook (its `if`), since that is too long, it
//! runs no hook at all for the call. Nothing on its line helps against that, so derm does
//! not start it beside such a hook of the project's, or one with derm's name, and ends a
//! chat that one comes into.
//!
//! derm looks in the worktrees that OpenClaude has made too, since a chat can go into one
//! and has its settings then, and for skills in the folders that the line adds and in those
//! below the project, which OpenClaude finds once it works on a file there. It does not
//! look in one that you go to with `/cd`.
//!
//! Run with OpenClaude 0.32.0 and 0.39.1: a project that switches the hooks off in each
//! way and in both files, and one that has a copy of your hook in each place, beside a
//! line with a name and beside one without, and one with a long condition in each place,
//! with 0.39.1 in the commit of a new worktree (`--worktree`) and in a folder that the line
//! adds (`--add-dir`).

use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use super::variables::{self, Hook, Over, When};
use super::{
    above, below, command, gates, hooks, in_place, is_home, is_on, members, name_settings,
    no_hooks, notes, typed, unescaped, worktrees, Gate, Settings, Sure, Taken, SETTINGS,
};
use crate::run::plan::Plan;
use crate::watch::register::Registered;
use crate::watch::status::Env;

/// The variable that starts OpenClaude with no hooks, and its older name, which a later
/// version takes in small letters too.
const SIMPLE: [&str; 2] = ["OPENCLAUDE_SIMPLE", "CLAUDE_CODE_SIMPLE"];

/// The variable with what OpenClaude puts before a hook, and its older name.
const PREFIX: [&str; 2] = ["OPENCLAUDE_SHELL_PREFIX", "CLAUDE_CODE_SHELL_PREFIX"];

/// Before a tool call.
const EVENT: &str = "PreToolUse";

/// The longest condition of a project's hook that derm lets pass: OpenClaude can match it,
/// and none that is meant to match is as long.
const LONGEST: usize = 1000;
/// The same for all that stands at the top of an agent, a command or a skill with hooks.
const LONGEST_TOP: usize = 8000;
/// As much as derm reads of such a file.
const MOST: usize = 1024 * 1024;
/// As many folders below the project as derm looks in, those near it first.
fn many() -> usize {
    let of_a_test = std::env::var("DERM_TEST_FOLDERS").ok();
    let of_a_test = of_a_test.filter(|_| cfg!(debug_assertions));
    of_a_test.and_then(|n| n.parse().ok()).unwrap_or(100_000)
}

/// What has derm's gate on: your own settings, with what your words name as more of them.
struct Yours {
    file: PathBuf,
    /// The `env` in it.
    variables: Map<String, Value>,
    gates: Vec<Gate>,
    typed: Map<String, Value>,
}

impl Yours {
    /// `None` where they do not have it on, or where OpenClaude does not start.
    fn read(words: &[String], env: &Env) -> Result<Option<Yours>, Taken> {
        let Some(dir) = own_folder(env) else {
            return Ok(None);
        };
        let Some(own) = Settings::read(dir.join("settings.json"))? else {
            return Ok(None);
        };
        let more = match typed(words, SETTINGS).next().map(str::trim) {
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
            .next()
            .is_some_and(|sources| !sources.split(',').any(|s| s.trim() == "user"));
        let is_off = leaves_yours_out
            || words.iter().any(|w| w == "--bare")
            || SIMPLE.iter().any(|name| env.var(name).is_some_and(is_on))
            || [&own.json, &more].iter().any(|s| switched_off(s).is_some());
        Ok((!is_off && !gates.is_empty()).then(|| Yours {
            file: own.file,
            variables: object(own.json.get("env")),
            gates,
            typed: more.as_object().cloned().unwrap_or_default(),
        }))
    }

    /// Whether a project can bring a hook with the same command.
    fn can_be_copied(&self) -> bool {
        self.gates.iter().all(|gate| gate.drawn().is_none())
    }

    /// Whether one of derm's hooks is for every call, and waited for.
    fn is_for_all(&self) -> bool {
        self.gates.iter().any(|gate| {
            let matcher = gate.group.get("matcher").and_then(Value::as_str);
            let is_set =
                |name: &str| !matches!(gate.hook.get(name), None | Some(Value::Bool(false)));
            matches!(matcher, None | Some("" | "*"))
                && !["if", "async", "asyncRewake"]
                    .iter()
                    .any(|name| is_set(name))
        })
    }

    /// The commands of derm's hooks.
    fn lines(&self) -> Vec<String> {
        let lines = self
            .gates
            .iter()
            .filter_map(|g| g.hook.get("command")?.as_str());
        lines.map(String::from).collect()
    }

    /// Whether OpenClaude can run the hook with the command `text` in place of derm's. In
    /// YAML (`is_yaml`) one can be written in many ways, so there a part of it is enough.
    fn is_like_derms(&self, text: &str, is_yaml: bool) -> bool {
        let mut drawn = self.gates.iter().filter_map(Gate::drawn);
        let is_plain = match is_yaml {
            true => text.contains("hook openclaude pre"),
            false => self.lines().iter().any(|line| line == text),
        };
        drawn.any(|name| text.contains(name)) || (self.can_be_copied() && is_plain)
    }

    /// A hook of the project's at `at` that is like derm's.
    fn in_place(&self, at: &str) -> Taken {
        let mut taken = in_place(at);
        if self.can_be_copied() {
            taken.fix = "take it out, or renew yours with `derm connect openclaude --gate --write`";
        }
        taken
    }
}

/// The folder of your own settings.
fn own_folder(env: &Env) -> Option<PathBuf> {
    match env.var("OPENCLAUDE_CONFIG_DIR") {
        Some(dir) => Some(PathBuf::from(dir)),
        None => Some(env.home.as_deref()?.join(".openclaude")),
    }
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

/// Which of the project's files derm looks into.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Which {
    /// Your own settings, and the project's.
    Settings,
    /// The settings in the worktrees that OpenClaude has made.
    Trees,
    /// The Markdown files of agents, commands and skills.
    Notes,
}

const ALL: [Which; 3] = [Which::Settings, Which::Trees, Which::Notes];

/// The variable in `settings` that puts something before each hook.
fn prefixed(settings: &Value) -> Option<&str> {
    let mut variables = settings.get("env")?.as_object()?.iter();
    let prefix = variables
        .find(|(name, value)| PREFIX.iter().any(|p| name.eq_ignore_ascii_case(p)) && *value != "");
    prefix.map(|(name, _)| name.as_str())
}

/// Why derm cannot tell if your own settings have its gate on, or what in the project
/// leaves a call without it whatever the line says.
pub(super) fn taken(words: &[String], env: &Env) -> Option<Taken> {
    let yours = match Yours::read(words, env) {
        Ok(yours) => yours?,
        Err(unread) => return Some(unread),
    };
    ALL.iter()
        .find_map(|which| in_the_files(*which, words, env, &yours, When::Start))
}

/// Where your own settings and `words` have derm's gate on, whether it is for every call.
pub(super) fn is_yours_for_all(words: &[String], env: &Env) -> Option<bool> {
    let yours = Yours::read(words, env).ok()??;
    Some(yours.is_for_all())
}

/// The same as `taken` while a chat runs that had the gate, and had it `for_all` calls if
/// so, for the files that are `which`.
pub(super) fn taken_since(
    which: Which,
    words: &[String],
    env: &Env,
    for_all: bool,
) -> Option<Taken> {
    match Yours::read(words, env) {
        Ok(Some(yours)) if for_all && !yours.is_for_all() => Some(Taken {
            why: format!(
                "derm's entry in {} is no longer for every call",
                yours.file.display()
            ),
            fix: "put it back with `derm connect openclaude --gate --write`",
            sure: Sure::Is,
        }),
        Ok(Some(yours)) => in_the_files(which, words, env, &yours, When::Chat),
        Ok(None) => Some(Taken {
            why: "your own settings for OpenClaude no longer have derm's gate on".into(),
            fix: "put it back with `derm connect openclaude --gate --write`",
            sure: Sure::Is,
        }),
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

/// The files that can have a hook in a chat with `words`, of those that are `which`. The
/// Markdown files are those here, in the folders above and, for a worktree, in the
/// repository that it belongs to, and in the worktrees; and the skills in the folders that
/// `words` add and in those below.
pub(super) fn files(which: Which, words: &[String], env: &Env) -> Vec<PathBuf> {
    let Some(cwd) = env.cwd.as_deref() else {
        return Vec::new();
    };
    if which == Which::Notes {
        return notes_of(words, env).0;
    }
    let places = above(cwd, env);
    if which == Which::Settings {
        // The settings of your home are your own.
        let here = places.first().into_iter().flat_map(|dir| settings_of(dir));
        let own = own_folder(env).map(|dir| dir.join("settings.json"));
        return own.into_iter().chain(here).collect();
    }
    let trees = worktrees(&places, ".openclaude");
    trees.iter().flat_map(|dir| settings_of(dir)).collect()
}

/// The Markdown files, and whether derm looked in all folders below.
fn notes_of(words: &[String], env: &Env) -> (Vec<PathBuf>, bool) {
    let Some(cwd) = env.cwd.as_deref() else {
        return (Vec::new(), true);
    };
    let mut places = above(cwd, env);
    let trees = worktrees(&places, ".openclaude");
    let (mut roots, is_all) = match places.is_empty() {
        true => (Vec::new(), true),
        false => below(cwd, ".openclaude", many()),
    };
    let added = added(words).into_iter();
    roots.extend(added.filter_map(|dir| cwd.join(dir).canonicalize().ok()));
    let skills = roots.iter().map(|dir| dir.join(".openclaude/skills"));
    let mut dirs: Vec<PathBuf> = skills.collect();
    places.extend(trees);
    let kinds = ["agents", "commands", "skills"];
    let of_kinds = places
        .iter()
        .flat_map(|dir| kinds.map(|kind| dir.join(".openclaude").join(kind)));
    dirs.extend(of_kinds);
    (notes(dirs), is_all)
}

/// What derm says where it did not look in all folders below.
fn not_all(env: &Env) -> String {
    let cwd = env.cwd.as_deref().unwrap_or(Path::new(""));
    format!(
        "{} has more than {} folders below it: derm did not look for skills in all of them, and one can leave a call without derm's gate",
        cwd.display(),
        many()
    )
}

/// What in the project's files that are `which` leaves a call without derm's gate, which
/// is `yours`: a hook whose condition OpenClaude cannot match, one that it can run in place
/// of derm's, or a variable that keeps derm's from running (`variables`).
fn in_the_files(
    which: Which,
    words: &[String],
    env: &Env,
    yours: &Yours,
    when: When,
) -> Option<Taken> {
    if which == Which::Notes {
        let (files, is_all) = notes_of(words, env);
        let taken = files.iter().find_map(|file| in_a_note(file, yours));
        if taken.is_none() && !is_all && when == When::Start {
            eprintln!("derm run: {}", not_all(env));
        }
        return taken;
    }
    let own = yours.file.canonicalize().ok();
    files(which, words, env).into_iter().find_map(|file| {
        // The settings here can be a link to your own, or yours one to them.
        match file.canonicalize().ok() == own {
            true => None,
            false => in_settings(file, yours, env.home.as_deref(), when),
        }
    })
}

fn in_a_note(file: &Path, yours: &Yours) -> Option<Taken> {
    let (top, is_all) = top_of(file)?;
    let at = file.display().to_string();
    let unescaped = unescaped(&top);
    // YAML can write a text over several lines.
    let on_one: Vec<&str> = unescaped.split_whitespace().collect();
    if yours.is_like_derms(&on_one.join(" "), true) {
        return Some(yours.in_place(&at));
    }
    if !is_all {
        return Some(Taken {
            why: format!(
                "{at} has no second line of --- within {} KiB, so derm cannot tell if it takes derm's gate away",
                MOST / 1024
            ),
            fix: "shorten that",
            sure: Sure::May,
        });
    }
    // Within double quotes YAML has other ways to write the word.
    let mut ways = ["\\x", "\\u", "\\U", "\\\n", "\\\r"].iter();
    let is_long =
        top.len() > LONGEST_TOP && (has_word(&top, "hooks") || ways.any(|word| top.contains(word)));
    let what = format!(
        "{at} has hooks and over {LONGEST_TOP} characters between its two lines of ---, too many for a condition"
    );
    is_long.then(|| no_hooks(what, "OpenClaude", "shorten that"))
}

/// Whether `word` stands in `text` by itself.
fn has_word(text: &str, word: &str) -> bool {
    let is_part = |c: char| c.is_alphanumeric() || "_-".contains(c);
    text.split(|c| !is_part(c)).any(|part| part == word)
}

fn in_settings(file: PathBuf, yours: &Yours, home: Option<&Path>, when: When) -> Option<Taken> {
    let settings = match Settings::read(file) {
        Ok(settings) => settings?,
        // OpenClaude goes on without one that is no JSON.
        Err(unread) => return (unread.sure == Sure::May).then_some(unread),
    };
    let all = || hooks(&settings.json, EVENT).flat_map(members);
    let mut commands = all().filter_map(command);
    if let Some(copy) = commands.find(|text| yours.is_like_derms(text, false)) {
        return Some(yours.in_place(&settings.at(&[EVENT, copy])));
    }
    let mut conditions = all().filter_map(|hook| hook.get("if")?.as_str());
    if let Some(long) = conditions.find(|condition| condition.len() > LONGEST) {
        let at = settings.at(&[EVENT, long]);
        let what = format!("{at} has a hook with a condition too long to match");
        return Some(no_hooks(what, "OpenClaude", "take it out"));
    }
    let hook = Hook {
        agent: "OpenClaude",
        shell: "/bin/sh",
        lines: yours.lines(),
        home,
        over: Over::All,
        when,
        direct: false,
    };
    hook.kept_by(variables::of_settings(&settings))
}

/// What stands between the two lines of `---` at the top of the Markdown `file`, where its
/// hooks are, and whether that is all of it. `None` without the first, or the second.
fn top_of(file: &Path) -> Option<(String, bool)> {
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
            return Some((top, true));
        }
        top.push_str(line);
    }
    // The second may stand in what derm has not read.
    (!is_all).then_some((top, false))
}

/// What holds derm's gate on in a chat, where your own settings and `words` have it on:
/// settings, which are to be in `file`, and in `plan` the word that names them. And what
/// derm has to say about it.
pub(super) fn hold(
    plan: &mut Plan,
    words: &[String],
    env: &Env,
    file: &Path,
) -> Result<Option<(Value, Option<String>)>, Taken> {
    let Some(yours) = Yours::read(words, env)? else {
        return Ok(None);
    };
    let mut settings = yours.typed.clone();
    settings.insert("disableAllHooks".into(), false.into());
    let mut variables = object(settings.get("env"));
    // Each holds what you have there, over the project's.
    let mut set = PREFIX.iter().filter_map(|name| {
        let typed = variables.get(*name).or(yours.variables.get(*name));
        let typed = typed.and_then(Value::as_str).map(String::from);
        typed.or_else(|| std::env::var(name).ok())
    });
    let prefix = set.next().unwrap_or_default();
    variables.extend(PREFIX.map(|name| (name.into(), prefix.as_str().into())));
    variables.extend(SIMPLE.map(|name| (name.into(), "".into())));
    settings.insert("env".into(), variables.into());
    let say = yours.can_be_copied().then(|| {
        format!(
            "your entry for derm in {} is from an earlier release, and a project can bring one that takes its place: derm looks for that at the start and while the chat runs, and `derm connect openclaude --gate --write` renews yours",
            yours.file.display()
        )
    });

    // OpenClaude goes by the first that its line names, and hands on the last.
    name_settings(plan, file);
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
                let off = switched_off(&settings.json);
                if let Some(off) = off.or_else(|| prefixed(&settings.json)) {
                    return Some(Registered::No(format!(
                        "{} sets {off}, and OpenClaude goes by it over your own: derm's gate does not run {and}",
                        settings.at(&[off])
                    )));
                }
            }
            Err(unread) => return Some(Registered::Unknown(format!("{} {and}", unread.why))),
        }
    }
    let mut kinds = ALL.iter();
    let taken = kinds.find_map(|which| in_the_files(*which, &[], env, &yours, When::Asked));
    if let Some(Taken { why, .. }) = taken {
        return Some(Registered::No(format!(
            "{why}; derm run openclaude does not start here"
        )));
    }
    if yours.can_be_copied() {
        return Some(super::renew("openclaude", &yours.file));
    }
    (!notes_of(&[], env).1).then(|| Registered::YesNote(not_all(env)))
}
