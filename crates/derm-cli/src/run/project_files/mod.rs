//! What keeps derm's gate on in a chat of your own, whatever the files of its project
//! say.
//!
//! An agent reads settings from the project too, and takes some of them over yours: in
//! some agents, one that switches off its hooks or its plugins, and derm's gate with
//! them. A repository can bring such a file along. `derm run` holds the gate on there, or
//! does not start the agent and names the file and the line. What you have switched off
//! in your own settings, or on this line, stays off, and `--ungated` leaves the project
//! its say. An agent that you start yourself goes by the project: `derm status` and
//! `derm doctor` say so there.
//!
//! An agent account's chat goes by the line that derm gives it, and under sbx the kit
//! registers the gate in the VM.

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use super::args::{Args, Boundary};
use super::plan::{self, Plan};
use crate::connect::gate::{derm_hook_runs, valid_gate_name};
use crate::watch::register::{read, strip_jsonc, Registered};
use crate::watch::status::Env;

mod claude_code;
pub(crate) mod codex;
mod command_code;
mod copilot_cli;
mod crush;
mod droid;
mod gemini;
mod goose;
mod loader;
mod mistral_vibe;
mod oh_my_pi;
mod openclaude;
pub(crate) mod pi;
mod qwen_code;
mod variables;
use variables::When;
pub mod watch;

/// What takes derm's gate away, or may, and what to do about it.
pub struct Taken {
    why: String,
    fix: &'static str,
    sure: Sure,
}

/// How sure derm is of it.
#[derive(PartialEq)]
enum Sure {
    Is,
    /// derm cannot read the file, and the agent may.
    May,
    /// Nor can the agent as it stands, since it is no JSON: you may be writing it.
    NotYet,
}

/// `what` a project has makes `agent` run no hook at all for a call.
fn no_hooks(what: String, agent: &str, fix: &'static str) -> Taken {
    Taken {
        why: format!(
            "{what}, and {agent} then runs no hook at all for a call, derm's gate included"
        ),
        fix,
        sure: Sure::Is,
    }
}

/// Why derm does not start the agent of `a` in `cwd`: it cannot read the settings of your
/// own that say whether derm's gate is on, or the project takes the gate away and nothing
/// holds it on. `derm acp` (`acp`) takes no `--ungated`.
pub fn refusal(a: &Args, cwd: &Path, acp: bool) -> Result<(), String> {
    let mut env = Env::real();
    env.cwd = Some(project(a, cwd));
    let taken = match a.harness.id {
        "claude-code" => claude_code::in_variables(&env, true),
        "codex" => unread_config_of_codex(a, &env),
        "command-code" => command_code::taken(&a.rest, &env),
        "copilot-cli" => copilot_cli::taken(&a.rest, &env),
        "droid" => droid::unread(&a.rest, &env),
        "crush" => crush::taken(&env),
        "gemini" => gemini::taken(&a.rest, &env, When::Start),
        "goose" => goose::taken(&env),
        "openclaude" => openclaude::taken(&a.rest, &env),
        "pi" => pi::unread(&env),
        "qwen-code" => qwen_code::taken(&env, When::Start),
        _ => None,
    };
    let Some(Taken { why, fix, .. }) = taken else {
        return Ok(());
    };
    if a.ungated {
        eprintln!("derm run: --ungated: {why}");
        return Ok(());
    }
    Err(format!("{why}: {fix}{}", or_ungated(a, acp)))
}

/// The folder whose files the agent of `a` reads: `cwd`, or the one that its words name.
fn project(a: &Args, cwd: &Path) -> PathBuf {
    if a.harness.id != "copilot-cli" {
        return cwd.to_path_buf();
    }
    let words = a.rest.iter().take_while(|word| *word != "--").enumerate();
    // Words of one letter that take no value (-h, -s, -v) can stand before it in one.
    let after = |word: &'_ String| -> Option<usize> {
        let letters = word.strip_prefix('-')?.trim_start_matches(['h', 's', 'v']);
        let value = letters.strip_prefix('C')?;
        Some(word.len() - value.len())
    };
    let named = words.filter_map(|(n, word)| match &word[after(word)?..] {
        "" => a.rest.get(n + 1).map(String::as_str),
        dir => Some(dir),
    });
    named.last().map_or(cwd.to_path_buf(), |dir| cwd.join(dir))
}

fn or_ungated(a: &Args, acp: bool) -> &'static str {
    match a.boundary {
        Boundary::None if !acp => ", or start with --ungated",
        _ => "",
    }
}

/// A chat, for what holds derm's gate on in it.
pub struct Chat<'a> {
    pub home: &'a Path,
    pub cwd: &'a Path,
    pub id: &'a str,
    /// The flag that names it to its own hook (`hook::RUN_CHAT`).
    pub flag: &'static str,
}

/// A file of settings and its text.
pub type File = (PathBuf, String);

/// Puts what holds derm's gate on in the chat that `a` starts into its plan. The settings
/// of the chat's own that go with it, if any, are the caller's to write before the start,
/// and to take away after the chat.
pub fn hold(plan: &mut Plan, a: &Args, chat: &Chat) -> Result<Option<File>, String> {
    if a.ungated {
        return Ok(None);
    }
    let mut env = Env::real();
    env.home = Some(chat.home.to_path_buf());
    env.cwd = Some(chat.cwd.to_path_buf());
    let derm = super::gate_exe();
    // In `~/.derm` derm asks about a write.
    let file = chat.home.join(".derm/run/settings");
    let file = file.join(format!("{}.json", chat.id));
    let mut settings = None;
    let say = match a.harness.id {
        "codex" => {
            let codex_home = super::own_driven::codex_home(env.var("CODEX_HOME"), chat.home);
            codex::hold(plan, &a.rest, &codex_home, &etc(), derm.as_deref()).map(String::from)
        }
        "crush" => {
            plan.env_set.extend(crush::variables(&env));
            None
        }
        "droid" => {
            let own = droid::hold(plan, &a.rest, &env, &file);
            settings = own.map_err(|taken| taken.why)?;
            None
        }
        "gemini" => {
            plan.env_set.extend(gemini::variables(&env));
            gemini::beside(&env)
        }
        // derm registers no gate in the two on Windows.
        "openclaude" if !cfg!(windows) => {
            let own = openclaude::hold(plan, &a.rest, &env, &file);
            let (own, say) = own.map_err(|taken| taken.why)?.unzip();
            settings = own;
            say.flatten()
        }
        "oh-my-pi" => {
            oh_my_pi::hold(plan, &a.rest, &env);
            None
        }
        "pi" => pi::hold(plan, &a.rest, &env),
        "qwen-code" if !cfg!(windows) => {
            let line = gate_line(derm.as_deref(), a.harness.id, chat)?;
            settings = qwen_code::hold(plan, &env, &file, &line).map_err(|taken| taken.why)?;
            settings.as_ref().and_then(|_| qwen_code::beside(&env))
        }
        _ => None,
    };
    plan.notes.extend(say.map(|say| format!("derm run: {say}")));
    if settings.is_some() {
        plan::srt_may_read(plan, &file)?;
    }
    Ok(settings.map(|settings| (file, format!("{settings}\n"))))
}

/// What names settings on the line of an agent.
const SETTINGS: &str = "--settings";

/// What your words give `flag`, in their order.
fn typed<'a>(words: &'a [String], flag: &'a str) -> impl Iterator<Item = &'a str> {
    let ours = words.iter().take_while(|word| *word != "--").enumerate();
    ours.filter_map(move |(n, word)| match word.strip_prefix(flag)? {
        "" => words.get(n + 1).map(String::as_str),
        value => value.strip_prefix('='),
    })
}

/// Names the settings in `file` on the agent's line in `plan`, in place of those that you
/// have named there.
fn name_settings(plan: &mut Plan, file: &Path) {
    let at = super::tap::harness_args_start(plan);
    let mut words = plan.args.split_off(at).into_iter();
    plan.args.push(format!("{SETTINGS}={}", file.display()));
    while let Some(word) = words.next() {
        if word == "--" {
            plan.args.push(word);
            break;
        }
        if word == SETTINGS {
            words.next();
        } else if !word.starts_with("--settings=") {
            plan.args.push(word);
        }
    }
    plan.args.extend(words);
}

/// The command of a hook that is `chat`'s alone: no file of a project can name the chat.
fn gate_line(derm: Option<&str>, id: &str, chat: &Chat) -> Result<String, String> {
    let derm = derm.ok_or("derm's own path cannot be read")?;
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "/._@+~-".contains(c);
    let derm = match derm.chars().all(is_plain) {
        true => derm.to_string(),
        false => format!("'{}'", derm.replace('\'', r"'\''")),
    };
    Ok(format!("{derm} hook {id} pre {} {}", chat.flag, chat.id))
}

/// The folder of the system's config of Codex.
fn etc() -> PathBuf {
    super::codex_store::Roots::real(cfg!(target_os = "macos")).etc
}

fn unread_config_of_codex(a: &Args, env: &Env) -> Option<Taken> {
    let codex_home = super::own_driven::codex_home(env.var("CODEX_HOME"), env.home.as_deref()?);
    let why = codex::unread(&a.rest, &codex_home, &etc())?;
    Some(Taken {
        why: format!("{why}; derm cannot tell if its gate is on there"),
        fix: "fix the file",
        sure: Sure::May,
    })
}

/// What the files of the project in `env`'s folder do to derm's gate in the agent `id`,
/// if you start it there without `derm run`: `None` where they leave it alone.
pub fn here(id: &str, env: &Env) -> Option<Registered> {
    let (home, cwd) = (env.home.as_deref()?, env.cwd.as_deref()?);
    let not_here = format!("; derm run {id} does not start here");
    let stops = |taken: Option<Taken>| taken.map(|taken| said(taken, &not_here));
    match id {
        "claude-code" => {
            use super::claude_gate::{check_plain, Stop};
            let holds = "; derm run claude-code holds the gate on";
            match check_plain(home, env.var("CLAUDE_CONFIG_DIR"), cwd) {
                Err(Stop::Off(why)) => Some(Registered::No(why)),
                Err(Stop::Unread(why)) => Some(Registered::Unknown(why)),
                Ok(()) => {
                    let copied = claude_code::taken(env).map(|taken| said(taken, holds));
                    copied.or_else(|| {
                        let kept = claude_code::in_variables(env, false)?;
                        let is_held = claude_code::in_variables(env, true).is_none();
                        Some(said(kept, if is_held { holds } else { &not_here }))
                    })
                }
            }
        }
        "command-code" => stops(command_code::taken(&[], env)).or_else(|| command_code::here(env)),
        "copilot-cli" => stops(copilot_cli::taken(&[], env)),
        "crush" => stops(crush::taken(env)).or_else(|| crush::here(env)),
        "droid" => droid::here(env),
        "codex" => {
            let codex_home = super::own_driven::codex_home(env.var("CODEX_HOME"), home);
            codex::here(cwd, &codex_home)
        }
        "gemini" => gemini::here(env),
        "goose" => stops(goose::taken(env)),
        // derm run has no such agent.
        "mistral-vibe" => mistral_vibe::taken(env).map(|taken| said(taken, "")),
        "oh-my-pi" => oh_my_pi::here(env),
        "openclaude" => openclaude::here(env),
        "pi" => pi::here(env),
        "qwen-code" => qwen_code::here(env),
        _ => None,
    }
}

/// What `taken` does to derm's gate in an agent that you start yourself, `and` what else
/// there is to say of it.
fn said(taken: Taken, and: &str) -> Registered {
    let why = format!("{}{and}", taken.why);
    match taken.sure {
        Sure::Is => Registered::No(why),
        _ => Registered::Unknown(why),
    }
}

/// A file that derm cannot read, and `why`.
fn unread(why: String, sure: Sure) -> Taken {
    Taken {
        why: format!("{why}, so derm cannot tell if it takes derm's gate away"),
        fix: "fix it or move it",
        sure,
    }
}

/// A settings file of JSON, and its text.
struct Settings {
    file: PathBuf,
    text: String,
    json: Value,
}

impl Settings {
    /// Read as the most lenient of the agents reads one: with a mark before it,
    /// comments in it, and a comma after the last item. `None` where there is none, or
    /// nothing in it.
    fn read(file: PathBuf) -> Result<Option<Settings>, Taken> {
        let text = read(&file).map_err(|why| unread(why, Sure::May));
        let Some(text) = text? else {
            return Ok(None);
        };
        if text.trim().is_empty() {
            return Ok(None);
        }
        match serde_json::from_str(&strip_jsonc(text.trim_start_matches('\u{feff}'))) {
            Ok(json) => Ok(Some(Settings { file, text, json })),
            Err(e) => {
                let why = format!("{} is not JSON that derm can read", file.display());
                Err(unread(why, sure_of(&e.to_string())))
            }
        }
    }

    /// The file, and the line of the member at `path`: of two members with one name the
    /// last counts.
    fn at(&self, path: &[&str]) -> String {
        self.at_nth(path, 0)
    }

    /// The same where `skip` others with the last name of `path` come before it.
    fn at_nth(&self, path: &[&str], skip: usize) -> String {
        let mut at = None;
        for (n, name) in path.iter().enumerate() {
            let name = Value::from(*name).to_string();
            at = if n == 0 {
                self.text.rfind(&name)
            } else {
                let skip = if n + 1 == path.len() { skip } else { 0 };
                at.and_then(|at: usize| {
                    let mut more = self.text[at..].match_indices(&name);
                    more.nth(skip).map(|(more, _)| at + more)
                })
            };
        }
        let file = self.file.display();
        match at {
            Some(at) => format!(
                "{file}, line {},",
                self.text[..at].matches('\n').count() + 1
            ),
            None => file.to_string(),
        }
    }
}

/// Whether the agents, which read JSON as JavaScript does, may read a text where derm's
/// reader stops with `error`.
fn sure_of(error: &str) -> Sure {
    let derms = [
        "invalid unicode code point",
        "lone leading surrogate",
        "number out of range",
        "recursion limit exceeded",
        "unexpected end of hex escape",
    ];
    match derms.iter().any(|why| error.starts_with(why)) {
        true => Sure::May,
        false => Sure::NotYet,
    }
}

/// derm's gate in settings of yours: the hook, and the group that it stands in.
struct Gate {
    group: Map<String, Value>,
    hook: Map<String, Value>,
}

impl Gate {
    /// What the agent knows the hook by.
    fn called(&self) -> &str {
        let name = self.hook.get("name").or_else(|| self.hook.get("command"));
        name.and_then(Value::as_str).unwrap_or_default()
    }

    /// The name that `derm connect` draws for you, which is its `name` or stands in its
    /// command: no project knows that one, so none can bring a hook that is the same.
    fn drawn(&self) -> Option<&str> {
        let words = self.hook.get("command").and_then(Value::as_str);
        let words = words.into_iter().flat_map(|c| c.split(' '));
        let mut words = words.chain([self.called()]);
        words.find(|word| valid_gate_name(word))
    }

    /// The group with this hook alone, which runs `line` and has no name.
    fn with(&self, line: &str) -> Value {
        let mut hook = self.hook.clone();
        hook.remove("name");
        hook.insert("command".into(), line.into());
        let mut group = self.group.clone();
        group.insert("hooks".into(), vec![Value::from(hook)].into());
        group.into()
    }
}

/// derm's gates for the agent `id` in `settings`.
fn gates(settings: &Value, id: &str) -> Vec<Gate> {
    let groups = hooks(settings, "PreToolUse");
    let all = groups.flat_map(|group| members(group).map(move |hook| (group, hook)));
    let derms = all.filter(|(_, hook)| command(hook).is_some_and(|c| is_gate(c, id)));
    let map = |v: &Value| v.as_object().cloned().unwrap_or_default();
    derms
        .map(|(group, hook)| Gate {
            group: map(group),
            hook: map(hook),
        })
        .collect()
}

/// What `settings` have under `key` of their hooks: the groups of an event, say.
fn hooks<'a>(settings: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    let list = settings.get("hooks").and_then(|h| h.get(key)?.as_array());
    list.into_iter().flatten()
}

/// The hook of the project's at `at` is one that the agent can run in place of derm's.
fn in_place(at: &str) -> Taken {
    Taken {
        why: format!("{at} has a hook that can run in place of derm's gate"),
        fix: "take it out",
        sure: Sure::Is,
    }
}

/// Whether `settings`, your own for the agent `id`, run derm's gate before a tool call.
fn runs_the_gate(settings: &Value, id: &str) -> bool {
    let hooks = settings.pointer("/hooks/PreToolUse");
    hooks.is_some_and(|hooks| has_the_gate(hooks, id))
}

/// Whether derm's gate for the agent `id` is among `hooks`.
fn has_the_gate(hooks: &Value, id: &str) -> bool {
    let hooks = hooks.to_string();
    // The second is what an older derm wrote.
    !derm_hook_runs(&hooks, id).is_empty() || hooks.contains("derm-hook.mjs")
}

/// A hook of the project's `settings` that the agent can run in place of one of `yours`:
/// some agents run one of two hooks that are the `same` to them, and take the project's,
/// whatever else it says.
fn stands_in(
    settings: &Settings,
    event: &str,
    yours: &[Value],
    same: fn(&Value, &Value) -> bool,
) -> Option<Taken> {
    let mut others = hooks(&settings.json, event)
        .flat_map(members)
        .filter(|h| !yours.contains(h));
    let copy = others.find_map(|hook| {
        let is_like_yours = yours.iter().any(|y| same(hook, y));
        is_like_yours.then_some(command(hook)?)
    })?;
    Some(in_place(&settings.at(&[event, copy])))
}

/// What to say of a project whose settings have a hook for tool calls, those of `event`,
/// in an `agent` that drops all answers where one is of a wrong form.
fn beside(settings: &Settings, event: &str, agent: &str) -> Option<String> {
    hooks(&settings.json, event).flat_map(members).next()?;
    Some(format!(
        "{} has a hook of the project's own for tool calls: where that gives an answer of a wrong form, {agent} drops derm's answer too",
        settings.at(&[event])
    ))
}

/// The hooks of `group`.
fn members(group: &Value) -> impl Iterator<Item = &Value> {
    let hooks = group.get("hooks").and_then(Value::as_array);
    hooks.into_iter().flatten()
}

/// Whether two hooks run the same command.
fn same_command(a: &Value, b: &Value) -> bool {
    command(a).is_some() && command(a) == command(b)
}

fn command(hook: &Value) -> Option<&str> {
    hook.get("command")?.as_str()
}

/// Which of `all`, hooks or groups of them, has something other than a text as its `name`,
/// of those that have one.
fn no_text<'a>(all: impl Iterator<Item = &'a Value>, name: &str) -> Option<usize> {
    let mut all = all.filter_map(|hook| hook.get(name));
    all.position(|value| !matches!(value, Value::Null | Value::String(_)))
}

/// derm's gate in `file`, your own settings for the agent `id`, has no name of yours.
fn renew(id: &str, file: &Path) -> Registered {
    Registered::YesNote(format!(
        "derm's entry in {} is from an earlier release, and a project can bring one that takes its place in an agent that you start there yourself: derm connect {id} --gate --write renews it",
        file.display()
    ))
}

/// `cwd` and the folders above it, up to your home, and for a worktree the one of the
/// repository that it belongs to.
fn above(cwd: &Path, env: &Env) -> Vec<PathBuf> {
    let above = cwd.ancestors().take_while(|dir| !is_home(dir, env));
    let mut all: Vec<PathBuf> = above.map(Path::to_path_buf).collect();
    if !all.is_empty() {
        let git = crate::project::worktree_common(cwd);
        all.extend(git.as_deref().and_then(Path::parent).map(Path::to_path_buf));
    }
    all
}

/// The worktrees that an agent has made in one of `dirs`, in its own folder there.
fn worktrees(dirs: &[PathBuf], own: &str) -> Vec<PathBuf> {
    let trees = dirs.iter().map(|dir| dir.join(own).join("worktrees"));
    trees.flat_map(|dir| entries(&dir)).collect()
}

/// The folders below `dir`, up to `most` of them, that have a folder `own`, those near it
/// first, and whether that is all of them. A link to a folder counts as one, and each
/// folder once.
fn below(dir: &Path, own: &str, most: usize) -> (Vec<PathBuf>, bool) {
    let mut found = Vec::new();
    let real = |at: &Path| at.canonicalize().unwrap_or(at.to_path_buf());
    let mut seen = HashSet::from([real(dir)]);
    // Each with its real place.
    let mut dirs = VecDeque::from([(dir.to_path_buf(), real(dir))]);
    let mut is_all = true;
    while let Some((at, place)) = dirs.pop_front() {
        for entry in std::fs::read_dir(&at).into_iter().flatten().flatten() {
            let name = entry.file_name();
            if name.eq_ignore_ascii_case(own) {
                found.push(at.clone());
                continue;
            }
            let place = match entry.file_type() {
                Ok(kind) if kind.is_dir() => place.join(&name),
                Ok(kind) if kind.is_symlink() && entry.path().is_dir() => real(&entry.path()),
                _ => continue,
            };
            if name == ".git" || seen.contains(&place) {
                continue;
            }
            if seen.len() > most {
                is_all = false;
                continue;
            }
            seen.insert(place.clone());
            dirs.push_back((entry.path(), place));
        }
    }
    found.retain(|at| at != dir);
    (found, is_all)
}

/// The other worktrees of the repository at `root` as git lists them, wherever they are.
fn other_trees(root: &Path) -> Vec<PathBuf> {
    let git = crate::project::worktree_common(root).unwrap_or_else(|| root.join(".git"));
    let listed = entries(&git.join("worktrees")).into_iter();
    let trees = listed.filter_map(|dir| {
        // It names the `.git` of the worktree.
        let link = read(&dir.join("gitdir")).ok()??;
        dir.join(link.trim()).parent().map(Path::to_path_buf)
    });
    trees.filter(|tree| tree != root).collect()
}

/// What is in the folder `dir`.
fn entries(dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    entries.map(|entry| entry.path()).collect()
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

/// `text` with what a `\` stands for in YAML's double quotes, as far as a name can have
/// it: a character by its number, and a line that goes on.
fn unescaped(text: &str) -> String {
    // A line can end in any of these.
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::new();
    let mut rest = text.as_str();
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

/// Whether `dir` is your home, by whatever name.
fn is_home(dir: &Path, env: &Env) -> bool {
    let home = env.home.as_deref().and_then(|h| h.canonicalize().ok());
    home.is_some() && home == dir.canonicalize().ok()
}

/// Whether `command` runs derm's gate for the agent `id`.
fn is_gate(command: &str, id: &str) -> bool {
    has_the_gate(&command.into(), id)
}

/// What the environment file `file` sets `name` to, as dotenv reads one.
fn in_env_file(file: &Path, name: &str) -> Option<String> {
    env_line(file, name).map(|(_, value)| value)
}

/// The number of the line in `file` that does so, and the value.
fn env_line(file: &Path, name: &str) -> Option<(usize, String)> {
    let text = read(file).ok()??;
    let lines = text.lines().enumerate().filter_map(|(n, line)| {
        let line = line.trim_start();
        let named = line
            .strip_prefix("export")
            .filter(|l| l.starts_with([' ', '\t']));
        let (key, value) = named.unwrap_or(line).split_once(['=', ':'])?;
        let value = value.split(" #").next().unwrap_or_default().trim();
        let value = value.trim_matches(['"', '\'', '`']).to_string();
        (key.trim() == name).then_some((n + 1, value))
    });
    lines.last()
}

/// What the agents take as a yes in a variable.
fn is_on(value: &str) -> bool {
    let value = value.trim().to_ascii_lowercase();
    matches!(value.as_str(), "1" | "true" | "yes" | "on")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn the_folders_below_are_those_by_a_link_too_and_each_once() {
        let root = std::env::temp_dir().join(format!("derm-below-{}", std::process::id()));
        for dir in ["app/a/b/own", "app/own", "lib/c/own", "app/x/.git/own"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        let link = |to: &str, at: &str| std::os::unix::fs::symlink(to, root.join(at)).unwrap();
        link("../lib", "app/lib");
        link("../lib", "app/lib2");
        link("../app", "lib/up");
        link("..", "app/a/round");
        let app = root.join("app");
        let (found, is_all) = below(&app, "own", 100);
        assert!(is_all, "{found:?}");
        assert!(found.contains(&app.join("a/b")), "{found:?}");
        // By one of the ways that lead there.
        let of_lib = found.iter().filter(|at| at.ends_with("c"));
        assert_eq!((of_lib.count(), found.len()), (1, 2), "{found:?}");
        let (found, is_all) = below(&app, "own", 2);
        assert!(!is_all && found.len() < 2, "{found:?}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn what_an_agent_may_read_is_told_from_what_is_no_json() {
        let file = std::env::temp_dir().join(format!("derm-sure-{}", std::process::id()));
        let deep = "[".repeat(200) + &"]".repeat(200);
        for (text, sure) in [
            (r#"{"x":"\ud800"}"#, Sure::May),
            (r#"{"\udc00":1}"#, Sure::May),
            (r#"{"x":"\ud800\u0041"}"#, Sure::May),
            ("[1e999]", Sure::May),
            (&deep, Sure::May),
            ("{", Sure::NotYet),
            (r#"{"x":}"#, Sure::NotYet),
            (r#"{"x":"\q"}"#, Sure::NotYet),
        ] {
            std::fs::write(&file, text).unwrap();
            let unread = Settings::read(file.clone()).err().unwrap();
            assert!(unread.sure == sure, "{text}");
        }
        std::fs::remove_file(&file).unwrap();
    }
}
