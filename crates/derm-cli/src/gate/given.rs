//! What a gate believes about its chat. `derm hook` and `derm gate serve`
//! drop every derm variable they were started with ([`for_hook`]) and put
//! back what `derm run` wrote for this chat:
//!
//! - `~/.derm/run/chats/<chat>.json` ([`ChatFile`]), in the home the user
//!   record names: a plain file of the person's alone, in folders no one
//!   else can write. The hook finds it by the chat `derm run` put in its
//!   own arguments (Claude Code), by the `derm run` it descends from, or,
//!   inside srt, as the one such file the sandbox opened to it.
//! - As an agent account, Claude Code's and Codex's hooks: the chat's bridge
//!   folder, named in the hook's own arguments (`--bridge`), a folder of the
//!   person's under root's `/run/derm-agent`, and the files in it
//!   ([`VARS_FILE`]). Nothing from any environment. In a chat that a program
//!   drives, the folder is named in a file of the layer ([`layer_in_arguments`]).
//! - As an agent account, the gate any other harness starts (derm's Pi
//!   package runs `derm gate serve`), as the agents' user, and in derm's sbx
//!   VM: the start environment of the first process that runs as this user
//!   there. In an account's Landlock domain that is the first one it may
//!   read: the harness, or where the gate sits in a further domain its own
//!   parent. The first two must name one such bridge folder.
//!
//! `~/.derm/gate.json` can name another policy file in `~/.derm`
//! ([`policy_path`]), and so can `DERM_POLICY` for `derm run`
//! ([`run_policy`]). One anywhere else is not used: tool calls are judged by
//! their text, and only `~/.derm` has a name that text can be held to.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use derm_core::platform::peer;
use serde::{Deserialize, Serialize};

use super::daemon::{self, Env};

/// The names `derm run` gives a chat's gate.
pub const GIVEN: &[&str] = &[
    "DERM_CHAT_TOKEN",
    "DERM_CHAT_TOKEN_FILE",
    "GEMINI_CLI_DERM_CHAT_TOKEN_FILE",
    "DERM_CHAT_ID",
    "DERM_BOUNDARY",
    "DERM_OTLP_ENDPOINT",
    "DERM_DAEMON_SOCKET",
    "DERM_FULL_ACCESS",
    "DERM_ASKS",
    "DERM_POLICY",
    "DERM_MEMORY_STATE",
    NO_POLICY,
    STARTED_SETTINGS,
    STARTED_IN,
];

/// The folder of the agent's settings that `derm run` started it with, empty where the
/// agent goes by its own default: what its hooks are told of it can be the project's.
pub const STARTED_SETTINGS: &str = "DERM_STARTED_SETTINGS";

/// The folder that `derm run` started the chat in.
pub const STARTED_IN: &str = "DERM_STARTED_IN";

/// `derm run` found no policy file of the person's, and an unanswered ask
/// goes to the harness's own prompt (`policy::unanswered`): for a gate in a
/// sandbox that hides `~/.derm`.
pub const NO_POLICY: &str = "DERM_NO_POLICY";

/// Set in a gate's [`Env`] by [`for_hook`] alone: a live `derm run` that gave
/// this chat its token is above this process.
pub const RUN_ABOVE: &str = "DERM_RUN_ABOVE";

/// Set by [`for_hook`] alone, in an agent account's or the agents' user's
/// chat: the `HOME` the harness was started with.
pub const STARTED_HOME: &str = "DERM_STARTED_HOME";

/// Set by [`for_hook`] alone: why every call here is refused.
pub const REFUSED: &str = "DERM_REFUSED";

const NO_FILE: &str = "this chat's file from `derm run` is gone or is not this chat's, so the hook has no chat token and no policy from it (a chat started by an older derm has none): restart the chat with `derm run`";

const MAX_BYTES: u64 = 16 * 1024;

/// How long a gate looks for its chat: it reads every program above it, and
/// what it reads may be slow. An agent may run a call whose hook runs out of its
/// time, which is 120 s where derm registers it (`connect/gates.json`), and an
/// ask waits up to 90 of them (`gate::core::HOOK_ASK_CAP_SECONDS`).
const LOOKS_FOR: Duration = Duration::from_secs(10);

/// What `derm run` writes for one chat.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatFile {
    pub version: u32,
    pub chat: String,
    /// The `derm run` process, with its start time (`peer::start_time`).
    pub pid: u32,
    pub start: u64,
    pub vars: BTreeMap<String, String>,
}

impl ChatFile {
    /// This process's chat file, with the given names out of `vars`.
    pub fn mine<'a>(
        chat: &str,
        vars: impl Iterator<Item = (&'a str, &'a str)>,
    ) -> Option<ChatFile> {
        let pid = std::process::id();
        Some(ChatFile {
            version: 1,
            chat: chat.into(),
            pid,
            start: peer::start_time(pid)?,
            vars: vars
                .filter(|(k, _)| GIVEN.contains(k))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        })
    }
}

/// `<home>/.derm/run/chats`.
pub fn chats_dir(home: &Path) -> PathBuf {
    home.join(".derm").join("run").join("chats")
}

/// `<home>/.derm/run/chats/<chat>.json`.
pub fn chat_file(home: &Path, chat: &str) -> PathBuf {
    chats_dir(home).join(format!("{chat}.json"))
}

static ARGUMENT: OnceLock<(String, bool)> = OnceLock::new();
static BRIDGE: OnceLock<PathBuf> = OnceLock::new();
static HOOK: OnceLock<String> = OnceLock::new();

/// In a bridge folder: what `derm run` gives the chat's gate beside the
/// folder's own policy, socket and token, as one JSON object of strings.
pub const VARS_FILE: &str = "chat.json";

/// The chat's bridge folder, as `derm run` named it in this hook's arguments.
pub fn bridge_in_arguments(folder: &str) {
    let _ = BRIDGE.set(folder.into());
}

/// G4: the hook of root's policy file, whose arguments are the same in every
/// chat of the account: its chat and bridge folder are in `file`, which the
/// helper mounts read-only in the chat's layer. A chat cannot mount, so no
/// file of its own passes. With none, every call is refused.
#[cfg(target_os = "linux")]
pub fn layer_in_arguments(file: &str) {
    let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    match layer_chat(&info, file) {
        Some(c) => {
            bridge_in_arguments(&c.bridge);
            named_in_arguments(&c.chat, true);
        }
        None => bridge_in_arguments(""),
    }
}

/// Off Linux there is no such layer: every call is refused.
#[cfg(not(target_os = "linux"))]
pub fn layer_in_arguments(_file: &str) {
    bridge_in_arguments("");
}

#[cfg(target_os = "linux")]
fn layer_chat(mountinfo: &str, file: &str) -> Option<crate::run::mount::LayerChat> {
    use std::io::Read;
    // The last mount at a place is the one in view; its own options are the
    // sixth field (proc(5)).
    let at = super::locallog::mount_points(mountinfo)
        .iter()
        .rposition(|p| p == file)?;
    let options = mountinfo.lines().nth(at)?.split(' ').nth(5)?;
    if !options.split(',').any(|o| o == "ro") {
        return None;
    }
    let mut text = String::new();
    let f = std::fs::File::open(file).ok()?;
    f.take(MAX_BYTES).read_to_string(&mut text).ok()?;
    let c: crate::run::mount::LayerChat = serde_json::from_str(&text).ok()?;
    (daemon::chat_id_ok(&c.chat) && Path::new(&c.bridge).is_absolute()).then_some(c)
}

/// The agent whose hook this is.
pub fn hook_of(agent: &str) {
    let _ = HOOK.set(agent.to_string());
}

/// The names that go in [`VARS_FILE`]: no path of the bridge's, no token.
pub fn in_the_vars_file(name: &str) -> bool {
    name == STARTED_HOME
        || (GIVEN.contains(&name)
            && !derm_core::owner::HINTS.contains(&name)
            && !name.contains("CHAT_TOKEN"))
}

/// The chat `derm run` named in this hook's own arguments, and whether a
/// daemon holds its taint (`hook::RUN_CHAT`).
pub fn named_in_arguments(chat: &str, held: bool) {
    let _ = ARGUMENT.set((chat.to_string(), held));
}

/// The environment a gate works with: the process's own without any derm
/// variable, and what `derm run` gave this chat.
pub fn for_hook() -> Env {
    let started_with = Env::process();
    let mut env = without_derm(&started_with);
    let argument = ARGUMENT.get().map(|(chat, _)| chat.as_str());
    if let Some(chat) = argument {
        if ARGUMENT.get().is_some_and(|(_, held)| *held) {
            env.0.insert(crate::hook::RUN_CHAT.into(), chat.into());
        }
        env.0.insert("DERM_CHAT_ID".into(), chat.into());
    }
    #[cfg(not(test))]
    let look: Look = find;
    #[cfg(test)]
    let look = LOOK.with(std::cell::Cell::get);
    let given = in_time(LOOKS_FOR, {
        let (env, started_with) = (env.clone(), started_with.clone());
        move || look(&env, &started_with, argument)
    });
    let refused = match given.get(REFUSED) {
        Some(_) => None,
        None => refuse(&env, &started_with, argument, &given),
    };
    env.0.extend(given);
    env.0.extend(refused.map(|why| (REFUSED.to_string(), why)));
    env
}

/// How a gate looks for its chat ([`find`]).
type Look = fn(&Env, &Env, Option<&str>) -> BTreeMap<String, String>;

#[cfg(test)]
thread_local! {
    /// A unit test's stand-in for [`find`], for [`for_hook`] on its thread.
    static LOOK: std::cell::Cell<Look> = const { std::cell::Cell::new(find) };
}

/// What `look` finds within `limit`, else why every call is refused. A `look`
/// that is late is left behind in its thread.
fn in_time(
    limit: Duration,
    look: impl FnOnce() -> BTreeMap<String, String> + Send + 'static,
) -> BTreeMap<String, String> {
    use std::sync::mpsc::RecvTimeoutError;
    let (say, hear) = std::sync::mpsc::channel();
    let looking = std::thread::Builder::new()
        .name("derm-gate-chat".into())
        .spawn(move || {
            let _ = say.send(look());
        });
    let why = match looking.map(|_| hear.recv_timeout(limit)) {
        Ok(Ok(found)) => return found,
        Ok(Err(RecvTimeoutError::Timeout)) => format!(
            "it looked for {} seconds: this machine hardly answers, or very many programs are between the agent and what started it",
            limit.as_secs()
        ),
        // It ended without an answer: it panicked.
        Ok(Err(RecvTimeoutError::Disconnected)) => "a bug in derm ended the search".into(),
        Err(e) => format!(
            "it could start no thread to look: {e}; your user may have as many processes as the system allows"
        ),
    };
    // A hook looks again at the next call. A gate that answers many calls looks
    // only when it starts.
    BTreeMap::from([(
        REFUSED.to_string(),
        format!("derm's gate could not find out whether a chat started it ({why}), so it refuses: try again, and restart the agent if that does not help"),
    )])
}

/// Why no call is allowed in a hook that has no chat file: its variables say
/// a `derm run` gave it a chat, or a `DERM_POLICY` the person may have set
/// for stricter rules. Nothing is taken from either; being there refuses. A
/// `gate.json` that cannot be used refuses too.
fn refuse(
    env: &Env,
    started_with: &Env,
    argument: Option<&str>,
    given: &BTreeMap<String, String>,
) -> Option<String> {
    if !given.is_empty() {
        return None;
    }
    let chat = [
        "DERM_CHAT_ID",
        "DERM_CHAT_TOKEN",
        "DERM_CHAT_TOKEN_FILE",
        crate::hook::claude_format::gemini::TOKEN_FILE_ALIAS,
    ];
    if argument.is_some()
        || BRIDGE.get().is_some()
        || chat.iter().any(|k| started_with.get(k).is_some())
    {
        return Some(NO_FILE.into());
    }
    let home = env.home()?;
    if let Err(why) = policy_path(&home) {
        return Some(format!("{why}; until then every call is refused"));
    }
    unused_policy(Path::new(started_with.get("DERM_POLICY")?), &home)
}

/// The policy a gate outside a `derm run` chat reads. For a `gate.json` that
/// cannot be used, that file, which is no policy: never the default.
pub fn policy_in_use(home: &Path) -> PathBuf {
    match policy_path(home) {
        Ok(Some(p)) => p,
        Ok(None) => home.join(".derm").join("policy.json"),
        Err(_) => gate_file(home),
    }
}

/// What to say when `DERM_POLICY` names `named` and gates read another file.
pub fn unused_policy(named: &Path, home: &Path) -> Option<String> {
    let used = policy_in_use(home);
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    (real(named) != real(&used)).then(|| {
        format!(
            "DERM_POLICY is set, and a gate outside a `derm run` chat does not read it (it reads {}), so every call is refused: move your file into ~/.derm and name it in ~/.derm/gate.json ({{\"version\": 1, \"policy\": \"its-name.json\"}}), or start the agent with `derm run`; or unset DERM_POLICY",
            used.display()
        )
    })
}

/// Writes a chat's file in folders only the person can enter: every folder
/// it may have to make, since a umask can leave one open to a group.
pub fn write_chat(home: &Path, f: &ChatFile) -> std::io::Result<PathBuf> {
    let file = chat_file(home, &f.chat);
    let run = home.join(".derm").join("run");
    std::fs::create_dir_all(&run)?;
    derm_core::platform::set_private_dir(&run)?;
    let text = serde_json::to_string(f).map_err(std::io::Error::other)?;
    crate::run::write_private(&file, &format!("{text}\n"))?;
    Ok(file)
}

/// `env` without a name of derm's, in any case (Windows reads a variable's
/// name in any). Cline's approval folder stays: the responder names the one
/// folder it wants judged (`serve::approvals`), and nothing else reads it.
pub fn without_derm(env: &Env) -> Env {
    Env(env
        .0
        .iter()
        .filter(|(k, _)| {
            let k = k.to_ascii_uppercase();
            (!k.starts_with("DERM_") || k == super::serve::approvals::DIR_VAR)
                && k != crate::hook::claude_format::gemini::TOKEN_FILE_ALIAS
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect())
}

fn find(env: &Env, started_with: &Env, argument: Option<&str>) -> BTreeMap<String, String> {
    #[cfg(unix)]
    {
        use derm_core::owner;
        if let Some(folder) = BRIDGE.get() {
            owner::set_bridge_hints(vec![folder.clone()]);
            return the_bridge(folder);
        }
        if Path::new(owner::ACCOUNTS).exists() {
            let started = started_as_this_user(true, &owner::HINTS);
            let paths = started.into_values().map(PathBuf::from);
            owner::set_bridge_hints(paths.filter(|p| p.is_absolute()).collect());
        }
        let named = |a: &String| matches!(a.as_str(), "claude-code" | "codex");
        if HOOK.get().is_some_and(named) && owner::is_account() {
            return BTreeMap::new();
        }
        if owner::trusted_owners().is_some_and(|o| o.agent) {
            return agents_user();
        }
        let vm = daemon::vm_marker(
            Path::new(daemon::VM_MARKER),
            cfg!(target_os = "linux"),
            &daemon::lstat,
        );
        if vm.is_none() && derm_core::runtime::current_uid() != 0 {
            return started_as_this_user(false, GIVEN);
        }
    }
    let Some(home) = env.home() else {
        return BTreeMap::new();
    };
    if let Some(chat) = argument {
        let Some(f) = read_named(&home, chat) else {
            return BTreeMap::new();
        };
        let above = peer::ancestors(std::process::id())
            .iter()
            .any(|p| is(&f, *p));
        return vars_of(f, above);
    }
    #[cfg(target_os = "linux")]
    if daemon::in_srt() {
        return bound_in(&home).map_or_else(BTreeMap::new, |f| vars_of(f, false));
    }
    #[cfg(target_os = "macos")]
    if hidden_by_the_sandbox(&home) {
        // Seatbelt opens one chat's file to this sandbox and no other, so
        // the name can only find that one.
        return started_with
            .get("DERM_CHAT_ID")
            .and_then(|c| read_named(&home, c))
            .map_or_else(BTreeMap::new, |f| vars_of(f, false));
    }
    let _ = started_with;
    let chain = peer::ancestors(std::process::id());
    let mut given = above(&home, &chain).map_or_else(BTreeMap::new, |f| vars_of(f, true));
    if let Some(token) = token_of_the_run_above(&chain) {
        if given.get("DERM_CHAT_TOKEN") != Some(&token) {
            // A `derm run` gave this chat a token and its file is gone or
            // says otherwise: nothing in it counts, and no light tier.
            given.clear();
            given.insert(crate::hook::RUN_CHAT.into(), "unknown".into());
            given.insert(REFUSED.into(), NO_FILE.into());
        }
    }
    given
}

fn vars_of(f: ChatFile, above: bool) -> BTreeMap<String, String> {
    let mut vars: BTreeMap<String, String> = f
        .vars
        .into_iter()
        .filter(|(k, _)| GIVEN.contains(&k.as_str()))
        .collect();
    if above {
        vars.insert(RUN_ABOVE.into(), "1".into());
    }
    vars
}

fn is(f: &ChatFile, pid: u32) -> bool {
    f.pid == pid && peer::start_time(pid) == Some(f.start)
}

/// The chat whose `derm run` is the nearest of `chain`.
fn above(home: &Path, chain: &[u32]) -> Option<ChatFile> {
    let files: Vec<ChatFile> = std::fs::read_dir(chats_dir(home))
        .ok()?
        .flatten()
        .filter_map(|e| read_chat(home, &e.path()))
        .collect();
    chain
        .iter()
        .find_map(|p| files.iter().find(|f| is(f, *p)).cloned())
}

/// The token in the start environment of the process the nearest derm above
/// started, where the system shows it (not on Windows).
fn token_of_the_run_above(chain: &[u32]) -> Option<String> {
    let me = without_links(std::env::current_exe().ok()?)?;
    let below = chain
        .windows(2)
        .find_map(|w| is_derm(&peer::program(w[1])?, &me).then_some(w[0]))?;
    peer::environ_var(below, "DERM_CHAT_TOKEN").filter(|t| !t.is_empty())
}

/// Whether the program at `x` is the derm at `me`, or a derm by its name: an
/// upgrade replaces the file an open chat's derm runs.
fn is_derm(x: &Path, me: &Path) -> bool {
    let name = x.file_name().map(|n| n.to_string_lossy().into_owned());
    name.is_some_and(|n| n.trim_end_matches(" (deleted)") == "derm")
        || without_links(x.to_path_buf()).is_some_and(|x| x == me)
}

/// The path of a running program with no link in it. Linux gives it that way
/// (`/proc/<pid>/exe`), and there nothing looks at the file: a file system that
/// has stopped answering keeps the thread that looks, and with it the process.
fn without_links(program: PathBuf) -> Option<PathBuf> {
    if cfg!(target_os = "linux") {
        return Some(program);
    }
    std::fs::canonicalize(program).ok()
}

fn read_named(home: &Path, chat: &str) -> Option<ChatFile> {
    daemon::chat_id_ok(chat)
        .then(|| read_chat(home, &chat_file(home, chat)))
        .flatten()
}

fn read_chat(home: &Path, file: &Path) -> Option<ChatFile> {
    if file.extension()? != "json" {
        return None;
    }
    let text = read_own(home, file, true).ok()?;
    let f: ChatFile = serde_json::from_str(&text).ok()?;
    (f.version == 1 && file.file_stem()?.to_str()? == f.chat).then_some(f)
}

/// The chat file srt bound into this sandbox. `~/.derm` is a tmpfs the
/// agent can write there; a mount it cannot make.
#[cfg(target_os = "linux")]
fn bound_in(home: &Path) -> Option<ChatFile> {
    let dir = std::fs::canonicalize(chats_dir(home)).ok()?;
    let info = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let mut bound = super::locallog::mount_points(&info)
        .into_iter()
        .map(PathBuf::from)
        .filter(|p| p.parent() == Some(dir.as_path()));
    let file = bound.next()?;
    if bound.next().is_some() {
        return None;
    }
    read_chat(home, &file)
}

/// Whether Seatbelt keeps this process from listing the chats' folder: EPERM,
/// where a folder's own mode gives EACCES.
#[cfg(target_os = "macos")]
fn hidden_by_the_sandbox(home: &Path) -> bool {
    std::fs::read_dir(chats_dir(home)).is_err_and(|e| e.raw_os_error() == Some(libc::EPERM))
}

/// The text of `file`: a plain file with one name, the person's, that no one
/// else may write (nor read, when `private`), in folders under `~/.derm`
/// that no one else may write.
fn read_own(home: &Path, file: &Path, private: bool) -> Result<String, String> {
    use std::io::Read;
    let shown = file.display();
    let mut text = String::new();
    open_own(home, file, private)?
        .take(MAX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("{shown}: {e}"))?;
    if text.len() as u64 > MAX_BYTES {
        return Err(format!("{shown} is over {MAX_BYTES} bytes"));
    }
    Ok(text)
}

fn open_own(home: &Path, file: &Path, private: bool) -> Result<std::fs::File, String> {
    let shown = file.display();
    #[cfg(unix)]
    let f = {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let derm = home.join(".derm");
        let real_derm = std::fs::canonicalize(&derm).unwrap_or_else(|_| derm.clone());
        for dir in file.ancestors().skip(1) {
            let m =
                std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            let top = dir == derm || dir == real_derm;
            // `~/.derm` itself may be a link of the person's.
            let m = if top {
                std::fs::metadata(dir).unwrap_or(m)
            } else {
                m
            };
            if !m.is_dir() || !derm_core::owner::owned_by_trusted(m.uid()) || m.mode() & 0o022 != 0
            {
                return Err(format!(
                    "someone other than you may write {}",
                    dir.display()
                ));
            }
            if top {
                break;
            }
        }
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(file)
            .map_err(|e| format!("{shown}: {e}"))?;
        let m = f.metadata().map_err(|e| format!("{shown}: {e}"))?;
        let others = if private { 0o077 } else { 0o022 };
        if !m.is_file()
            || m.nlink() != 1
            || !derm_core::owner::owned_by_trusted(m.uid())
            || m.mode() & others != 0
        {
            return Err(format!("{shown} is not a plain file of yours alone"));
        }
        f
    };
    #[cfg(windows)]
    let f = {
        let _ = (home, private);
        if !std::fs::symlink_metadata(file).is_ok_and(|m| m.is_file()) {
            return Err(format!("{shown} is not a plain file"));
        }
        derm_core::platform::windows::open_private_file(file)
            .map_err(|e| format!("{shown}: {e}"))?
    };
    Ok(f)
}

/// `names` in the start environment of the first process, from the top, of
/// the unbroken line of this user's processes above this one; with
/// `in_a_domain`, of those whose environment this process may read. A chat's
/// Landlock domain hides the processes that made it and not the harness.
#[cfg(unix)]
fn started_as_this_user(in_a_domain: bool, names: &[&str]) -> BTreeMap<String, String> {
    let me = derm_core::runtime::current_uid();
    let line: Vec<u32> = peer::ancestors(std::process::id())
        .into_iter()
        .take_while(|p| owner_of(*p) == Some(me))
        .collect();
    let readable = |p: u32| !in_a_domain || peer::environ_var(p, "PATH").is_some();
    let Some(first) = first_of(&line, &readable) else {
        return BTreeMap::new();
    };
    names
        .iter()
        .filter_map(|k| Some((k.to_string(), peer::environ_var(first, k)?)))
        .collect()
}

/// The first process of `line` (nearest first) from its top that is
/// `readable`. No process beneath it is asked: a start environment may be
/// megabytes.
#[cfg(unix)]
fn first_of(line: &[u32], readable: &dyn Fn(u32) -> bool) -> Option<u32> {
    line.iter().rev().copied().find(|p| readable(*p))
}

#[cfg(target_os = "linux")]
fn owner_of(pid: u32) -> Option<u32> {
    // Read as bytes: the program's name in it need not be text.
    let status = std::fs::read(format!("/proc/{pid}/status")).ok()?;
    let status = String::from_utf8_lossy(&status);
    let line = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    let mut ids = line.split_whitespace().map(|n| n.parse::<u32>().ok());
    let (real, effective) = (ids.next()??, ids.next()??);
    (real == effective).then_some(real)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn owner_of(_pid: u32) -> Option<u32> {
    None
}

/// What `derm run` put in `folder` for this chat's gate, when this process is
/// an agent account and the folder a trusted person's bridge.
#[cfg(unix)]
fn the_bridge(folder: &Path) -> BTreeMap<String, String> {
    use derm_core::owner;
    let file = |name: &str| folder.join(name).to_string_lossy().into_owned();
    let mut given: BTreeMap<String, String> = [
        ("DERM_POLICY", "policy.json"),
        ("DERM_DAEMON_SOCKET", "daemon.sock"),
        ("DERM_CHAT_TOKEN_FILE", "chat.token"),
    ]
    .iter()
    .map(|(k, f)| (k.to_string(), file(f)))
    .collect();
    let people = owner::trusted_owners().filter(|o| o.agent);
    let placed = people
        .map_or_else(Vec::new, |o| o.uids)
        .iter()
        .any(|p| in_one_bridge(&given, &Path::new(owner::BRIDGES).join(p.to_string())));
    let vars = super::policy::read_checked(&folder.join(VARS_FILE), &owner::owned_by_trusted);
    let vars = vars
        .ok()
        .and_then(|t| serde_json::from_str::<BTreeMap<String, String>>(&t).ok());
    match vars {
        Some(vars) if placed => {
            given.extend(vars.into_iter().filter(|(k, _)| in_the_vars_file(k)));
            given
        }
        _ => BTreeMap::new(),
    }
}

/// What `derm run` gave an agent account's or the agents' user's chat, when
/// every path in it lies in one folder of a trusted person's under
/// `/run/derm-agent/<the person's uid>`.
#[cfg(unix)]
fn agents_user() -> BTreeMap<String, String> {
    let mut given = started_as_this_user(true, GIVEN);
    let people = derm_core::owner::trusted_owners().map_or_else(Vec::new, |o| o.uids);
    let bridges = Path::new(derm_core::owner::BRIDGES);
    if !people
        .iter()
        .any(|p| in_one_bridge(&given, &bridges.join(p.to_string())))
    {
        return BTreeMap::new();
    }
    let home = started_as_this_user(true, &["HOME"]).remove("HOME");
    given.extend(home.map(|h| (STARTED_HOME.to_string(), h)));
    given
}

#[cfg(unix)]
fn in_one_bridge(given: &BTreeMap<String, String>, base: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let mut folders: Vec<&Path> = [
        "DERM_DAEMON_SOCKET",
        "DERM_POLICY",
        "DERM_CHAT_TOKEN_FILE",
        "GEMINI_CLI_DERM_CHAT_TOKEN_FILE",
    ]
    .iter()
    .filter_map(|k| given.get(*k))
    .map(|p| Path::new(p.as_str()).parent().unwrap_or(Path::new("")))
    .collect();
    folders.dedup();
    let [folder] = folders.as_slice() else {
        return false;
    };
    let plain = folder
        .components()
        .all(|c| !matches!(c, std::path::Component::ParentDir));
    plain
        && folder.parent() == Some(base)
        && [base, *folder].iter().all(|d| {
            std::fs::symlink_metadata(d).is_ok_and(|m| {
                m.is_dir() && derm_core::owner::owned_by_trusted(m.uid()) && m.mode() & 0o022 == 0
            })
        })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GateFile {
    version: u32,
    policy: String,
}

/// `~/.derm/gate.json`.
pub fn gate_file(home: &Path) -> PathBuf {
    home.join(".derm").join("gate.json")
}

/// The policy `~/.derm/gate.json` names, `None` when there is no such file,
/// or why the file cannot be used.
pub fn policy_path(home: &Path) -> Result<Option<PathBuf>, String> {
    let file = gate_file(home);
    if std::fs::symlink_metadata(&file).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Ok(None);
    }
    let text = read_own(home, &file, false)?;
    let g: GateFile =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", file.display()))?;
    if g.version != 1 {
        return Err(format!("{} is not version 1", file.display()));
    }
    if g.policy.contains(['/', '\\', ':']) || matches!(g.policy.as_str(), "" | "." | "..") {
        return Err(format!(
            "{} names \"{}\", and a policy is named by its file name in ~/.derm: move the file into ~/.derm and put its name alone in gate.json",
            file.display(),
            g.policy
        ));
    }
    in_the_derm_folder(home, g.policy.as_ref()).map(Some)
}

/// `name` in `~/.derm`: a plain file of the person's with one name, and no
/// link on the way from the home folder.
fn in_the_derm_folder(home: &Path, name: &std::ffi::OsStr) -> Result<PathBuf, String> {
    let derm = home.join(".derm");
    if !std::fs::symlink_metadata(&derm).is_ok_and(|m| m.is_dir()) {
        return Err(format!(
            "{} is a link or no folder, so only its policy.json is read: make it a folder of its own to name another policy",
            derm.display()
        ));
    }
    let file = derm.join(name);
    open_own(home, &file, false).map(|_| file)
}

/// The policy file `derm run` gives a chat's gate: `DERM_POLICY` as the
/// person `set` it, else the one gate.json names, else `None`, the default.
pub fn run_policy(set: Option<&str>, home: &Path) -> Result<Option<PathBuf>, String> {
    let Some(set) = set.filter(|p| !p.trim().is_empty()) else {
        return policy_path(home);
    };
    let p = Path::new(set);
    let real = |d: &Path| std::fs::canonicalize(d).ok();
    let here = p.is_absolute()
        && p.parent().and_then(real).is_some()
        && p.parent().and_then(real) == real(&home.join(".derm"));
    match p.file_name() {
        Some(name) if here => in_the_derm_folder(home, name)
            .map(Some)
            .map_err(|why| format!("DERM_POLICY: {why}")),
        _ => Err(format!(
            "DERM_POLICY names {set}, which is not a file directly in ~/.derm: move it there and set DERM_POLICY to its absolute path, or unset DERM_POLICY"
        )),
    }
}

#[cfg(test)]
#[path = "given_tests.rs"]
mod tests;
