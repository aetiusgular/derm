//! Whether `derm` in a chat is derm's own MCP entry, and what a call of a tool behind it
//! is judged as.
//!
//! derm's entry gives an agent the tools of many servers, each named `<server>__<tool>`,
//! so an agent names one `mcp__derm__exa__web_search`. The gate judges it as
//! `exa/web_search`, as it would with that server in the agent's own list: a person's
//! rules, their pins and the taint go by the server and the tool.
//!
//! A project can bring a server of the same name, and Claude Code, Codex and Pi then take
//! the project's. So the name is read this way only where the agent's own settings of the
//! person hold derm's entry, `<this derm> mcp`, and no file of the project names a server
//! that could stand in its place. In any doubt, and in every other agent, the name stays
//! as the agent gave it: a deny for the server behind it holds, an allow for it does not.
//!
//! An agent hands its hooks the variables that a project sets, too. So the folder of the
//! person's settings is the one that `derm run` started the agent with, and in a chat that
//! it did not start no entry is known for derm's.
//!
//! The files are read as they are at the call. What an agent took from a file that is
//! gone since is not seen here, nor a server that an administrator sets for Claude Code.

use std::path::{Path, PathBuf};

use derm_core::policy::{self, ENTRY};
use serde_json::Value;

use super::core::{GateCall, LoadedPolicy};
use super::daemon::Env;
use super::given;

/// The most of a settings file that is read: Claude Code keeps more than settings in its
/// own.
const MOST: u64 = 16 << 20;
/// The most files of a project's sub-agents that are looked at.
const MOST_ROLES: usize = 1000;

/// `call` by the name of the tool behind derm's entry, and the policy for it, where that
/// is what it calls.
pub fn named(
    loaded: &LoadedPolicy,
    call: &GateCall,
    env: &Env,
) -> Option<(LoadedPolicy, GateCall)> {
    let tool = policy::behind_the_entry(&call.tool)?;
    if !is_derms(call, env) {
        return None;
    }
    let policy = loaded
        .policy
        .behind_the_entry(&call.tool, &tool, &call.harness);
    let loaded = LoadedPolicy {
        policy,
        problem: loaded.problem.clone(),
    };
    Some((
        loaded,
        GateCall {
            tool,
            ..call.clone()
        },
    ))
}

/// The variable that names the folder of `harness`'s settings, for the agents read here.
pub fn settings_var(harness: &str) -> Option<&'static str> {
    match harness {
        "claude-code" => Some("CLAUDE_CONFIG_DIR"),
        "codex" => Some("CODEX_HOME"),
        "pi" => Some("PI_CODING_AGENT_DIR"),
        _ => None,
    }
}

/// Why it cannot be told, or that it is another's: the answer is the same.
struct Doubt;

/// Whether the agent of `call` has derm's entry under its name.
fn is_derms(call: &GateCall, env: &Env) -> bool {
    let (Some(home), Some(var)) = (env.home(), settings_var(&call.harness)) else {
        return false;
    };
    let Some(started) = env.raw(given::STARTED_SETTINGS) else {
        return false;
    };
    let own = Some(PathBuf::from(started)).filter(|p| !p.as_os_str().is_empty());
    let now = env.raw(var).filter(|v| !v.is_empty());
    if now.is_some_and(|now| now != started) || own.as_ref().is_some_and(|p| !p.is_absolute()) {
        return false;
    }
    let set = |name: &str| env.get(name).map(PathBuf::from);
    // The folder the chat started in, and the one it is in now.
    let began = [given::STARTED_IN, "CLAUDE_PROJECT_DIR"];
    let mut dirs: Vec<PathBuf> = began.into_iter().filter_map(set).collect();
    dirs.extend(call.cwd.clone());
    dirs.extend(super::real::with_own_folder(call.folders.clone()));
    let mut above: Vec<PathBuf> = Vec::new();
    for dir in dirs
        .iter()
        .filter(|d| d.is_absolute())
        .flat_map(|d| d.ancestors())
    {
        if !above.iter().any(|a| a == dir) {
            above.push(dir.to_path_buf());
        }
    }
    let found = match call.harness.as_str() {
        "claude-code" => claude_code(&home, own, &above),
        "codex" => codex(&own.unwrap_or(home.join(".codex")), &above),
        "pi" => pi(&own.unwrap_or(home.join(".pi/agent")), &above),
        _ => return false,
    };
    found.is_ok_and(|it_is| it_is)
}

/// `~/.claude.json` holds the person's servers and, by project, those added for it alone.
/// A project's are in `.mcp.json`, in its folder or one above, and in the front matter of
/// its sub-agents.
fn claude_code(home: &Path, dir: Option<PathBuf>, above: &[PathBuf]) -> Result<bool, Doubt> {
    let own = json(&dir.as_deref().unwrap_or(home).join(".claude.json"))?.ok_or(Doubt)?;
    let its = dir.unwrap_or(home.join(".claude"));
    let projects = own.get("projects").and_then(Value::as_object);
    let local = projects.into_iter().flat_map(|p| p.values());
    for project in local {
        none_stands_in(project.get("mcpServers"))?;
    }
    for dir in above {
        if let Some(file) = json(&dir.join(".mcp.json"))? {
            none_stands_in(file.get("mcpServers"))?;
        }
        let agents = dir.join(".claude");
        if agents != its {
            for note in files_below(&agents.join("agents"), "md")? {
                if may_have_servers(&text(&note)?.unwrap_or_default()) {
                    return Err(Doubt);
                }
            }
        }
    }
    Ok(is_the_entry(own.get("mcpServers")))
}

/// Whether the front matter of a sub-agent may name servers. derm reads no YAML, which can
/// write any letter of a word in quotes with a `\`.
fn may_have_servers(note: &str) -> bool {
    let note = note.strip_prefix('\u{feff}').unwrap_or(note);
    let mut lines = note.lines();
    let has_front = lines.next().is_some_and(|l| l.trim_end() == "---");
    let front: Vec<&str> = match has_front {
        true => lines.take_while(|l| l.trim_end() != "---").collect(),
        false => note.lines().collect(),
    };
    front
        .iter()
        .any(|l| l.contains('\\') || l.to_ascii_lowercase().contains("mcpservers"))
}

/// Codex reads `.codex/config.toml` in the project's folder and those above it, and a role
/// for sub-agents from files of its own there.
fn codex(home: &Path, above: &[PathBuf]) -> Result<bool, Doubt> {
    for dir in above.iter().map(|dir| dir.join(".codex")) {
        if same(&dir, home) {
            continue;
        }
        for file in files_below(&dir, "toml")? {
            let config = toml(&file)?.unwrap_or(Value::Null);
            none_stands_in(config.get("mcp_servers"))?;
            let profiles = config.get("profiles").and_then(Value::as_object);
            for profile in profiles.into_iter().flat_map(|p| p.values()) {
                none_stands_in(profile.get("mcp_servers"))?;
            }
        }
    }
    let own = toml(&home.join("config.toml"))?.ok_or(Doubt)?;
    Ok(is_the_entry(own.get("mcp_servers")))
}

/// Pi reads the person's `mcp.json`, and the project's in `.pi`.
fn pi(home: &Path, above: &[PathBuf]) -> Result<bool, Doubt> {
    for dir in above {
        if let Some(file) = json(&dir.join(".pi/mcp.json"))? {
            none_stands_in(file.get("mcpServers"))?;
        }
    }
    let own = json(&home.join("mcp.json"))?.ok_or(Doubt)?;
    Ok(is_the_entry(own.get("mcpServers")))
}

/// Whether an agent may show the tools of a server called `name` as those of derm's entry:
/// it is called so but for signs that agents change or leave out, or its name is the
/// beginning of a tool's behind it (`derm__exa`).
fn could_be_it(name: &str) -> bool {
    let plain: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    [policy::lower_name(name), policy::lower_name(&plain)]
        .iter()
        .map(|n| n.trim_matches('_'))
        .any(|n| n == ENTRY || n.starts_with("derm__"))
}

fn none_stands_in(servers: Option<&Value>) -> Result<(), Doubt> {
    match servers {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Object(servers)) if !servers.keys().any(|n| could_be_it(n)) => Ok(()),
        _ => Err(Doubt),
    }
}

/// Whether the person's servers have derm's entry, and no other that could be it.
fn is_the_entry(servers: Option<&Value>) -> bool {
    let Some(servers) = servers.and_then(Value::as_object) else {
        return false;
    };
    let mut like = servers.iter().filter(|(name, _)| could_be_it(name));
    let (Some((name, entry)), None) = (like.next(), like.next()) else {
        return false;
    };
    let command = entry.get("command").and_then(Value::as_str);
    let real = |p: &Path| p.canonicalize().ok();
    let own = std::env::current_exe().ok().and_then(|p| real(&p));
    let command = command
        .map(Path::new)
        .filter(|p| p.is_absolute())
        .and_then(real);
    name == ENTRY
        && own.is_some()
        && command == own
        && entry.get("args") == Some(&serde_json::json!(["mcp"]))
        && entry.get("url").is_none()
}

fn same(a: &Path, b: &Path) -> bool {
    a == b || matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

/// The text of `path`, `None` where there is none.
fn text(path: &Path) -> Result<Option<String>, Doubt> {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() && m.len() <= MOST => {
            std::fs::read_to_string(path).map(Some).map_err(|_| Doubt)
        }
        Ok(_) => Err(Doubt),
        Err(e) if is_missing(&e) => Ok(None),
        Err(_) => Err(Doubt),
    }
}

fn is_missing(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    matches!(e.kind(), NotFound | NotADirectory)
}

fn json(path: &Path) -> Result<Option<Value>, Doubt> {
    let Some(text) = text(path)? else {
        return Ok(None);
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    serde_json::from_str(text).map(Some).map_err(|_| Doubt)
}

fn toml(path: &Path) -> Result<Option<Value>, Doubt> {
    let Some(text) = text(path)? else {
        return Ok(None);
    };
    let doc: toml_edit::DocumentMut = text.parse().map_err(|_| Doubt)?;
    Ok(Some(of_table(doc.as_table())))
}

/// The tables and texts of a TOML file; a value of another kind only by being there.
fn of_table(table: &dyn toml_edit::TableLike) -> Value {
    fn of_value(v: &toml_edit::Value) -> Value {
        match v {
            toml_edit::Value::String(s) => Value::from(s.value().as_str()),
            toml_edit::Value::Array(a) => a.iter().map(of_value).collect(),
            toml_edit::Value::InlineTable(t) => of_table(t),
            _ => Value::Bool(true),
        }
    }
    let of = |item: &toml_edit::Item| match item {
        toml_edit::Item::Table(t) => of_table(t),
        toml_edit::Item::Value(v) => of_value(v),
        _ => Value::Bool(true),
    };
    let all = table.iter().map(|(k, item)| (k.to_string(), of(item)));
    Value::Object(all.collect())
}

/// The files of the kind `kind` in `dir` and below it.
fn files_below(dir: &Path, kind: &str) -> Result<Vec<PathBuf>, Doubt> {
    let (mut dirs, mut files, mut seen) = (vec![dir.to_path_buf()], Vec::new(), 0);
    while let Some(dir) = dirs.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if is_missing(&e) => continue,
            Err(_) => return Err(Doubt),
        };
        for entry in entries {
            seen += 1;
            if seen > MOST_ROLES {
                return Err(Doubt);
            }
            let path = entry.map_err(|_| Doubt)?.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path
                .extension()
                .is_some_and(|x| x.eq_ignore_ascii_case(kind))
            {
                files.push(path);
            }
        }
    }
    Ok(files)
}

#[cfg(test)]
#[path = "own_entry_tests.rs"]
mod tests;
