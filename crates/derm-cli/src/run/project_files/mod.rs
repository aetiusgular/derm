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

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use super::args::{Args, Boundary};
use super::plan::{self, Plan};
use crate::connect::gate::{derm_hook_runs, valid_gate_name};
use crate::watch::register::{read, strip_jsonc, Registered};
use crate::watch::status::Env;

pub(crate) mod codex;
mod gemini;
mod openclaude;
pub(crate) mod pi;
mod qwen_code;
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
    env.cwd = Some(cwd.to_path_buf());
    let taken = match a.harness.id {
        "codex" => unread_config_of_codex(a, &env),
        "gemini" => gemini::taken(&a.rest, &env),
        "openclaude" => openclaude::taken(&a.rest, &env, None),
        "pi" => pi::unread(&env),
        "qwen-code" => qwen_code::taken(&env),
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
        "gemini" => {
            plan.env_set.extend(gemini::variables(&env));
            gemini::beside(&env)
        }
        // derm registers no gate in the two on Windows.
        "openclaude" if !cfg!(windows) => {
            let line = gate_line(derm.as_deref(), a.harness.id, chat)?;
            let own = openclaude::hold(plan, &a.rest, &env, &file, &line);
            let (own, say) = own.map_err(|taken| taken.why)?.unzip();
            settings = own;
            say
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
    match id {
        "claude-code" => {
            use super::claude_gate::{check_plain, Stop};
            match check_plain(home, env.var("CLAUDE_CONFIG_DIR"), cwd).err()? {
                Stop::Off(why) => Some(Registered::No(why)),
                Stop::Unread(why) => Some(Registered::Unknown(why)),
            }
        }
        "codex" => {
            let codex_home = super::own_driven::codex_home(env.var("CODEX_HOME"), home);
            codex::here(cwd, &codex_home)
        }
        "gemini" => gemini::here(env),
        "openclaude" => openclaude::here(env),
        "pi" => pi::here(env),
        "qwen-code" => qwen_code::here(env),
        _ => None,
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
        let unread = |why: String, sure| Taken {
            why: format!("{why}, so derm cannot tell if it takes derm's gate away"),
            fix: "fix it or move it",
            sure,
        };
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

/// What is in the folder `dir`.
fn entries(dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    entries.map(|entry| entry.path()).collect()
}

/// Whether `dir` is your home, by whatever name.
fn is_home(dir: &Path, env: &Env) -> bool {
    let home = env.home.as_deref().and_then(|h| h.canonicalize().ok());
    home.is_some() && home == dir.canonicalize().ok()
}

/// Whether `command` runs derm's gate for the agent `id`.
fn is_gate(command: &str, id: &str) -> bool {
    // As a file has it.
    let command = Value::from(command).to_string();
    // The second is what an older derm wrote.
    !derm_hook_runs(&command, id).is_empty() || command.contains("derm-hook.mjs")
}

/// What the environment file `file` sets `name` to, as dotenv reads one.
fn in_env_file(file: &Path, name: &str) -> Option<String> {
    let text = read(file).ok()??;
    let mut values = text.lines().filter_map(|line| {
        let line = line.trim_start();
        let named = line
            .strip_prefix("export")
            .filter(|l| l.starts_with([' ', '\t']));
        let (key, value) = named.unwrap_or(line).split_once(['=', ':'])?;
        let value = value.split(" #").next().unwrap_or_default().trim();
        let value = value.trim_matches(['"', '\'', '`']).to_string();
        (key.trim() == name).then_some(value)
    });
    values.next_back()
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
