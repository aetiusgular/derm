//! The tools behind derm's one entry in an agent's MCP servers (`derm mcp`), the daemon's
//! half: which there are, what each is called, and whether a call may run.
//!
//! A tool comes from a [`Source`], one for each server, which lists its tools, makes a
//! call and says when its list may have changed. Whatever a source needs to sign in is its
//! own: nothing here asks for it, and no reply holds it.
//!
//! **Names.** A tool is offered as `<server>__<tool>`, which an agent shows as
//! `mcp__derm__<server>__<tool>` and the gate reads as `<server>/<tool>`.
//!
//! **The second check.** The chat's token is the agent's too, so a call can come from its
//! shell as well as from its harness. A call runs only when
//! - the tool is on the list as it is now;
//! - no rule of the chat's policy denies it, and the policy could be read ([`judge`]);
//! - derm's gate decided on this very call in this chat, and did not say no. Claude Code
//!   and Codex send the id that their hook named; for an agent that sends none, the
//!   gate's decision on the same tool counts. Each decision lets one call through.
//!
//! What the gate asked the person about is a yes here: the harness makes the call only
//! after it.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};
use std::time::{Duration, Instant};

use derm_core::policy::{Action, ENTRY};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::daemon::error;
use crate::protocol::Reply;

mod judge;
pub mod remote;
#[cfg(test)]
mod tests;

/// How long a tool may take.
pub const CALL_LIMIT: Duration = Duration::from_secs(300);
/// The most of a page of tools, and of a call's result: a reply is one line of at most
/// `socket::MAX_LINE_BYTES`.
const MAX_PAGE: usize = 256 * 1024;
const MAX_RESULT: usize = 900 * 1024;
/// The most tools offered.
const MAX_TOOLS: usize = 2_000;
/// Calls of one chat at once.
const MAX_CALLS_PER_CHAT: usize = 16;
/// The gate's decisions that are kept for a chat, and for how many chats.
const DECISIONS_PER_CHAT: usize = 256;
const DECISION_CHATS: usize = 64;
/// How long a decision on a tool counts for a call that names no id.
const COUNTS_FOR: Duration = Duration::from_secs(60 * 60);
/// What of a tool a harness is shown. A source's `_meta` is its own.
const SHOWN: &[&str] = &[
    "title",
    "description",
    "inputSchema",
    "outputSchema",
    "annotations",
];

/// One server's tools.
pub trait Source: Send + Sync {
    /// The server's name, which stands before each of its tools: lower-case letters,
    /// digits and single `_`, a letter or a digit at both ends.
    fn server(&self) -> &str;
    /// Its tools now, each as MCP's `tools/list` gives one. After an error it has none
    /// until [`Source::changed`] gives another number.
    fn list(&self) -> Result<Vec<Value>, String>;
    /// Calls `tool` with `arguments` and gives MCP's result, within `limit`.
    fn call(&self, tool: &str, arguments: Value, limit: Duration) -> Result<Value, String>;
    /// A number that is another one whenever [`Source::list`] may give another list.
    fn changed(&self) -> u64;
}

/// What `derm tools` asks for.
pub enum Manage {
    SignIn(String),
    /// The end of a sign-in, by its tool and its id.
    Signed(String, String),
    Added,
    Remove(String),
}

/// The keychain items of the tools' sign-ins.
#[cfg(target_os = "macos")]
const ITEMS: &str = "derm tool sign-in";

/// The remote servers of the person's own daemon.
#[cfg(target_os = "macos")]
pub fn start(daemon: &crate::daemon::Daemon) {
    let known = derm_remote::KNOWN.iter();
    let known = known.filter_map(|(name, _)| derm_remote::known(name));
    let keep = Arc::new(derm_remote::Keychain::new(ITEMS));
    match remote::Remotes::new(known.collect(), keep) {
        Ok(remotes) => daemon.tools.remotes(remotes),
        Err(why) => eprintln!("derm-daemon: {why}"),
    }
}

/// One tool as it is offered.
#[derive(Clone)]
struct Offered {
    source: Arc<dyn Source>,
    /// Its own name at its server.
    tool: String,
    shown: Value,
}

/// The list as last read.
#[derive(Clone, Default)]
struct List {
    /// The sources it was read from, by the number of [`State::set`] that gave them and
    /// each by its name and [`Source::changed`].
    of: (u64, Vec<(String, u64)>),
    tools: Vec<(String, Offered)>,
    /// Of what is in it, so a daemon that starts again gives the same.
    version: String,
}

/// What the gate said of one call.
struct Decision {
    tool: String,
    call: Option<String>,
    yes: bool,
    used: bool,
    at: Instant,
}

#[derive(Default)]
struct Decisions {
    chats: HashMap<String, VecDeque<Decision>>,
    order: VecDeque<String>,
}

/// The daemon's tools.
#[derive(Default)]
pub struct State {
    /// With how often they were set: another source of the same name is another one.
    sources: RwLock<(u64, Vec<Arc<dyn Source>>)>,
    /// The servers that the person signed in to, whose tools stand behind `sources`.
    remotes: OnceLock<remote::Remotes>,
    list: Mutex<Option<Arc<List>>>,
    decisions: Mutex<Decisions>,
    busy: Mutex<HashMap<String, usize>>,
    /// The home whose `.derm` holds the policies; the person's own when not set.
    home: Mutex<Option<PathBuf>>,
}

fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether `name` can stand before `__`.
fn is_server(name: &str) -> bool {
    let end = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    name.len() <= 64
        && name != ENTRY
        && name.starts_with(end)
        && name.ends_with(end)
        && !name.contains("__")
        && name.chars().all(|c| end(c) || c == '_')
}

/// Whether an agent takes a tool of this name.
fn is_tool(name: &str) -> bool {
    name.len() <= 128
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn done(result: Value) -> Reply {
    Reply {
        ok: true,
        error: None,
        result: Some(result),
        ..error("")
    }
}

impl State {
    /// The servers whose tools are offered from now on. One with a name that cannot be,
    /// or that another has, is left out and named in the answer.
    pub fn set(&self, sources: Vec<Arc<dyn Source>>) -> Vec<String> {
        let mut kept: Vec<Arc<dyn Source>> = Vec::new();
        let mut left_out = Vec::new();
        for source in sources {
            let name = source.server();
            if is_server(name) && !kept.iter().any(|s| s.server() == name) {
                kept.push(source);
            } else {
                left_out.push(name.to_string());
            }
        }
        let mut all = self.sources.write().unwrap_or_else(|e| e.into_inner());
        *all = (all.0 + 1, kept);
        left_out
    }

    /// The remote servers of this daemon, once.
    pub fn remotes(&self, remotes: remote::Remotes) {
        let _ = self.remotes.set(remotes);
    }

    /// One of `derm tools`' requests.
    pub fn manage(&self, how: Manage) -> Reply {
        let Some(remotes) = self.remotes.get() else {
            return error("derm keeps sign-ins to tools on a Mac only so far");
        };
        let did = match how {
            Manage::SignIn(name) => remotes.sign_in(&name).map(|mut begun| {
                if cfg!(target_os = "macos") {
                    begun["first"] = Value::from(derm_remote::NEVER_ALLOW);
                }
                begun
            }),
            Manage::Signed(name, id) => remotes.signed(&name, &id),
            Manage::Added => Ok(remotes.added()),
            Manage::Remove(name) => remotes.remove(&name),
        };
        did.map_or_else(error, done)
    }

    /// The home whose `.derm` holds the policies.
    pub fn home(&self, home: PathBuf) {
        *held(&self.home) = Some(home);
    }

    /// The tools as they are now. A server that gives no list has none.
    fn now(&self) -> Arc<List> {
        let sources = self.sources.read().unwrap_or_else(|e| e.into_inner());
        let (set, mut sources) = sources.clone();
        let remotes = self.remotes.get().map(remote::Remotes::sources);
        for source in remotes.unwrap_or_default() {
            if !sources.iter().any(|s| s.server() == source.server()) {
                sources.push(source);
            }
        }
        // Read before the lists: a change while they are read is then read again.
        let of = |s: &Arc<dyn Source>| (s.server().to_string(), s.changed());
        let of = (set, sources.iter().map(of).collect());
        if let Some(list) = held(&self.list).as_ref().filter(|l| l.of == of) {
            return list.clone();
        }
        // With no lock held: a server that is slow to answer keeps no other chat waiting.
        let mut tools: Vec<(String, Offered)> = Vec::new();
        for source in &sources {
            let its = match source.list() {
                Ok(its) => its,
                Err(why) => {
                    eprintln!("derm-daemon: no tools of {}: {why}", source.server());
                    continue;
                }
            };
            for tool in its {
                let Some(name) = tool.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let whole = format!("{}__{name}", source.server());
                let twice = tools.iter().any(|(n, _)| *n == whole);
                if !is_tool(name) || twice || tools.len() >= MAX_TOOLS {
                    continue;
                }
                let mut shown = Map::new();
                shown.insert("name".into(), Value::from(whole.as_str()));
                for key in SHOWN {
                    if let Some(v) = tool.get(*key) {
                        shown.insert((*key).into(), v.clone());
                    }
                }
                shown
                    .entry("inputSchema")
                    .or_insert_with(|| json!({"type": "object"}));
                let shown = Value::Object(shown);
                if shown.to_string().len() > MAX_PAGE {
                    continue;
                }
                let (source, tool) = (source.clone(), name.to_string());
                tools.push((
                    whole,
                    Offered {
                        source,
                        tool,
                        shown,
                    },
                ));
            }
        }
        let mut hash = Sha256::new();
        for (_, tool) in &tools {
            hash.update(tool.shown.to_string());
            hash.update("\n");
        }
        let version: String = hash.finalize()[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let list = Arc::new(List { of, tools, version });
        *held(&self.list) = Some(list.clone());
        list
    }

    /// `tools.list`: a page of the tools, from the one numbered `from` on. With the
    /// version that is still the one, only that.
    pub fn list(&self, from: usize, since: Option<&str>) -> Reply {
        let list = self.now();
        if since == Some(list.version.as_str()) {
            return done(json!({"version": list.version, "tools": []}));
        }
        let (mut page, mut size) = (Vec::new(), 0);
        for (_, tool) in list.tools.iter().skip(from) {
            size += tool.shown.to_string().len();
            if size > MAX_PAGE && !page.is_empty() {
                break;
            }
            page.push(tool.shown.clone());
        }
        let next = from.saturating_add(page.len());
        let mut result = json!({"version": list.version, "tools": page});
        if next < list.tools.len() {
            result["next"] = Value::from(next);
        }
        done(result)
    }

    /// `tools.call`: one call of `chat`'s, checked as the head of this file says.
    /// `call`: the id the harness gave it.
    pub fn call(
        &self,
        chat: &str,
        harness: &str,
        name: &str,
        arguments: Value,
        call: Option<&str>,
    ) -> Reply {
        let list = self.now();
        let Some((_, tool)) = list.tools.iter().find(|(n, _)| n == name) else {
            return error("no such tool: it may have been removed since the chat began");
        };
        let home = held(&self.home)
            .clone()
            .or_else(derm_core::runtime::home_dir);
        let description = tool.shown.get("description").and_then(Value::as_str);
        let said = judge::judge(
            home.as_deref(),
            chat,
            harness,
            name,
            description,
            &arguments,
        );
        let said = match said {
            Ok(d) if d.action == Action::Deny => return error(d.reason),
            Ok(d) => d,
            Err(why) => return error(why),
        };
        let place = match Place::take(&self.busy, chat) {
            Some(place) => place,
            None => return error("too many calls of this chat at once; try again"),
        };
        if let Err(why) = self.spend(chat, name, &said.normalized_tool, call) {
            return error(why);
        }
        let result = tool.source.call(&tool.tool, arguments, CALL_LIMIT);
        drop(place);
        match result {
            Ok(r @ Value::Object(_)) if r.to_string().len() <= MAX_RESULT => done(r),
            Ok(Value::Object(_)) => {
                error("the tool ran, and its result is too large to pass on; ask for less")
            }
            Ok(_) => error("the tool gave no result that MCP knows"),
            Err(why) => error(format!("the tool did not answer: {}", clip(&why, 500))),
        }
    }

    /// Notes what the gate said of a call in `chat`: a record of its own, by its fields.
    pub fn decided(&self, chat: &str, detail: &Value) {
        let text = |k: &str| detail.get(k).and_then(Value::as_str);
        let (Some(tool), Some(decision)) = (text("tool"), text("decision")) else {
            return;
        };
        // Only a tool of a server can be one of these.
        if !tool.contains('/') || decision == "deferred" {
            return;
        }
        let mut all = held(&self.decisions);
        if !all.chats.contains_key(chat) {
            all.order.push_back(chat.to_string());
            while all.order.len() > DECISION_CHATS {
                if let Some(old) = all.order.pop_front() {
                    all.chats.remove(&old);
                }
            }
        }
        let its = all.chats.entry(chat.to_string()).or_default();
        its.push_back(Decision {
            tool: tool.to_string(),
            call: text("toolUseId")
                .filter(|c| !c.is_empty())
                .map(str::to_string),
            // Some gates write behind the word whom they ask.
            yes: matches!(decision.split(' ').next(), Some("allow" | "ask")),
            used: false,
            at: Instant::now(),
        });
        while its.len() > DECISIONS_PER_CHAT {
            its.pop_front();
        }
    }

    /// The chat is over.
    pub fn forget_chat(&self, chat: &str) {
        let mut all = held(&self.decisions);
        all.chats.remove(chat);
        all.order.retain(|c| c != chat);
    }

    /// Takes the gate's yes for this call, or says that there is none.
    fn spend(
        &self,
        chat: &str,
        name: &str,
        normalized: &str,
        call: Option<&str>,
    ) -> Result<(), String> {
        // Where the gate did not know the entry for derm's own, it wrote this.
        let whole = format!("{ENTRY}/{}", derm_core::policy::lower_name(name));
        let same = |d: &Decision| d.tool == normalized || d.tool == whole;
        let mut all = held(&self.decisions);
        let its = all.chats.get_mut(chat).into_iter().flatten();
        let mut its: Vec<&mut Decision> = its.filter(|d| same(d)).collect();
        match call {
            Some(id) => its.retain(|d| d.call.as_deref() == Some(id)),
            None => {
                let no = |d: &&mut Decision| !d.yes && d.call.is_some();
                let refused = its.iter().filter(|d| no(d)).map(|d| d.call.clone());
                let refused: Vec<Option<String>> = refused.collect();
                its.retain(|d| {
                    let late = d.used || d.at.elapsed() >= COUNTS_FOR;
                    !late && !(d.call.is_some() && refused.contains(&d.call))
                });
            }
        }
        // Of two that name one call, the no counts.
        let no = its.iter().any(|d| !d.yes) && call.is_some();
        let yes = its.into_iter().find(|d| d.yes && !d.used);
        match yes {
            Some(d) if !no => {
                d.used = true;
                Ok(())
            }
            _ if no => Err("derm's gate said no to this call".into()),
            _ => Err(
                "derm's gate has not decided on this call: call the tool through the agent, in a chat that derm run started".into(),
            ),
        }
    }
}

/// One of a chat's calls under way.
struct Place<'a> {
    busy: &'a Mutex<HashMap<String, usize>>,
    chat: String,
}

impl Place<'_> {
    fn take<'a>(busy: &'a Mutex<HashMap<String, usize>>, chat: &str) -> Option<Place<'a>> {
        let mut all = held(busy);
        let n = all.entry(chat.to_string()).or_default();
        if *n >= MAX_CALLS_PER_CHAT {
            return None;
        }
        *n += 1;
        Some(Place {
            busy,
            chat: chat.to_string(),
        })
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut all = held(self.busy);
        if let Some(n) = all.get_mut(&self.chat) {
            *n -= 1;
            if *n == 0 {
                all.remove(&self.chat);
            }
        }
    }
}

fn clip(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}
