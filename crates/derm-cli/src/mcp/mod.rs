//! `derm mcp`: derm's one entry in an agent's list of MCP servers, a relay on stdin and
//! stdout.
//!
//! It holds no tool and no sign-in. The tools are the daemon's: each request here is one
//! `tools.list` or `tools.call` with the token `derm run` gave the chat, found as the gate
//! finds it ([`crate::gate::given::for_hook`]), and the daemon says which tools there are,
//! judges each call and makes it. A tool is named `<server>__<tool>`.
//!
//! It stays up until the agent closes its input. Codex does not start a server again that
//! has ended, so a daemon that is away, or a chat without `derm run`, gives an error to a
//! call and never an end. Once the daemon is there, or its tools change, the agent is told
//! with `notifications/tools/list_changed`.

use std::io::{self, BufRead, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde_json::{json, Map, Value};

use crate::gate::daemon::{self, Env, Opts};

pub const USAGE: &str = "usage: derm mcp

  derm's entry for an agent's MCP servers, which the agent starts by itself: every tool
  you added to derm, by way of derm's daemon. It speaks MCP on stdin and stdout.";

/// The MCP versions this speaks, the newest first.
const PROTOCOLS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
/// The longest line taken from the agent.
const MAX_LINE: u64 = 1024 * 1024;
/// Calls made at once; one more is answered busy. Lists have places of their own.
const MAX_CALLS: usize = 16;
const MAX_LISTS: usize = 4;
/// The most pages of tools that are read.
const MAX_PAGES: usize = 64;
/// How often the daemon is asked whether its tools changed.
const EVERY: Duration = Duration::from_secs(2);
const LIST_WAIT: Duration = Duration::from_secs(30);
/// Longer than the daemon gives a tool, so that its answer comes first.
const CALL_WAIT: Duration = Duration::from_secs(330);

/// Asks the daemon one thing: its `result`, or why there is none.
pub type Ask = Arc<dyn Fn(&Value, Duration) -> Result<Value, No> + Send + Sync>;

/// Why the daemon gave no result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum No {
    /// It was not reached.
    Away(String),
    /// It said no.
    Refused(String),
}

pub fn main(args: &[String]) -> u8 {
    if let Some(a) = args.first() {
        if matches!(a.as_str(), "-h" | "--help") {
            println!("{USAGE}");
            return 0;
        }
        eprintln!("{USAGE}");
        return 2;
    }
    serve(io::stdin().lock(), Box::new(io::stdout()), asker(), EVERY);
    // A call that still waits ends with the agent that made it.
    0
}

/// The daemon of the chat this runs in. The chat is looked for, which reads every program
/// above this one, until the daemon has answered, and again once it does not: both may
/// start later.
fn asker() -> Ask {
    let chat: Mutex<Option<Env>> = Mutex::default();
    Arc::new(move |request, wait| {
        let known = held(&chat).clone();
        let env = known.unwrap_or_else(crate::gate::given::for_hook);
        let cwd = std::env::current_dir().unwrap_or_default();
        let o = Opts {
            env: &env,
            client: "derm mcp".into(),
            reply_timeout: wait,
            cwd: &cwd,
        };
        let replies = daemon::exchange(std::slice::from_ref(request), &o);
        *held(&chat) = replies.is_ok().then(|| env.clone());
        let replies = replies.map_err(No::Away)?;
        let reply = replies.first().cloned().unwrap_or(Value::Null);
        if reply.get("ok") == Some(&Value::Bool(true)) {
            return Ok(reply.get("result").cloned().unwrap_or(Value::Null));
        }
        let why = reply.get("error").and_then(Value::as_str);
        Err(No::Refused(why.unwrap_or("refused").to_string()))
    })
}

type Out = Arc<Mutex<Box<dyn Write + Send>>>;

fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn send(out: &Out, line: &Value) {
    let mut w = held(out);
    let _ = writeln!(w, "{line}");
    let _ = w.flush();
}

fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn result(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

/// What the agent was last told of the tools.
#[derive(Default)]
struct Told {
    /// The version of the list it has; `None` where the daemon was away.
    version: Option<String>,
    /// Whether it has asked for a list at all, and not been told since that it changed.
    listed: bool,
}

/// Serves MCP from `input` to `output` until `input` ends.
pub fn serve(input: impl BufRead, output: Box<dyn Write + Send>, ask: Ask, every: Duration) {
    let out: Out = Arc::new(Mutex::new(output));
    let told = Arc::new(Mutex::new(Told::default()));
    let over = Arc::new(AtomicBool::new(false));
    let (calls, lists) = (Arc::<AtomicUsize>::default(), Arc::<AtomicUsize>::default());
    let watch = {
        let (out, told, over, ask) = (out.clone(), told.clone(), over.clone(), ask.clone());
        move || watch(&out, &told, &over, &ask, every)
    };
    let _ = std::thread::Builder::new()
        .name("derm-mcp-watch".into())
        .spawn(watch);
    let mut input = input;
    loop {
        let mut line = Vec::new();
        match (&mut input).take(MAX_LINE + 1).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if line.len() as u64 > MAX_LINE {
            if line.last() != Some(&b'\n') && !skip_line(&mut input) {
                break;
            }
            send(&out, &error(&Value::Null, -32600, "Request too large"));
            continue;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let Ok(message) = serde_json::from_slice::<Value>(&line) else {
            send(&out, &error(&Value::Null, -32700, "Parse error"));
            continue;
        };
        // A notification, or an answer to nothing that was asked.
        let (Some(method), Some(id)) = (
            message.get("method").and_then(Value::as_str),
            message.get("id"),
        ) else {
            continue;
        };
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        match method {
            "initialize" => send(&out, &result(id, about(&params))),
            "ping" => send(&out, &result(id, json!({}))),
            "resources/list" => send(&out, &result(id, json!({"resources": []}))),
            "prompts/list" => send(&out, &result(id, json!({"prompts": []}))),
            "tools/list" | "tools/call" => {
                let (id, lists_them) = (id.clone(), method == "tools/list");
                let (busy, most) = match lists_them {
                    true => (&lists, MAX_LISTS),
                    false => (&calls, MAX_CALLS),
                };
                let no = |why: &str| match lists_them {
                    true => error(&id, -32000, why),
                    false => failed(&id, why),
                };
                if busy.fetch_add(1, Ordering::SeqCst) >= most {
                    busy.fetch_sub(1, Ordering::SeqCst);
                    send(&out, &no("derm is busy with others; try again"));
                    continue;
                }
                let work = {
                    let (out, told, ask) = (out.clone(), told.clone(), ask.clone());
                    let (id, busy) = (id.clone(), busy.clone());
                    move || {
                        let reply = match lists_them {
                            true => result(&id, list(&ask, &told)),
                            false => call(&ask, &id, &params),
                        };
                        // The place is free before the agent can ask again.
                        busy.fetch_sub(1, Ordering::SeqCst);
                        send(&out, &reply);
                    }
                };
                let started = std::thread::Builder::new().name("derm-mcp-call".into());
                if started.spawn(work).is_err() {
                    busy.fetch_sub(1, Ordering::SeqCst);
                    send(&out, &no("derm could not start it; try again"));
                }
            }
            _ => send(&out, &error(id, -32601, "Method not found")),
        }
    }
    over.store(true, Ordering::SeqCst);
}

/// Reads past the end of a line without keeping it. False at the end of the input.
fn skip_line(input: &mut impl BufRead) -> bool {
    loop {
        let (used, end) = match input.fill_buf() {
            Ok([]) | Err(_) => return false,
            Ok(b) => match b.iter().position(|c| *c == b'\n') {
                Some(at) => (at + 1, true),
                None => (b.len(), false),
            },
        };
        input.consume(used);
        if end {
            return true;
        }
    }
}

fn about(params: &Value) -> Value {
    let asked = params.get("protocolVersion").and_then(Value::as_str);
    let version = asked
        .filter(|v| PROTOCOLS.contains(v))
        .unwrap_or(PROTOCOLS[0]);
    json!({
        "protocolVersion": version,
        "capabilities": {"tools": {"listChanged": true}},
        "serverInfo": {"name": "derm", "version": env!("CARGO_PKG_VERSION")},
    })
}

/// Every tool the daemon has, page by page, and the version of that list.
fn tools(ask: &Ask) -> Result<(Vec<Value>, Option<String>), No> {
    'again: for _ in 0..3 {
        let (mut all, mut version, mut from) = (Vec::new(), None, 0);
        for _ in 0..MAX_PAGES {
            let page = ask(&json!({"op": "tools.list", "from": from}), LIST_WAIT)?;
            let its = page.get("version").and_then(Value::as_str);
            let its = its.map(str::to_string);
            // It changed between two pages.
            if from > 0 && its != version {
                continue 'again;
            }
            version = its;
            let part = page.get("tools").and_then(Value::as_array);
            all.extend(part.into_iter().flatten().cloned());
            match page.get("next").and_then(Value::as_u64) {
                Some(next) if next > from => from = next,
                _ => return Ok((all, version)),
            }
        }
        return Ok((all, version));
    }
    Err(No::Refused("the tools keep changing".into()))
}

/// The tools for the agent: none while the daemon is away.
fn list(ask: &Ask, told: &Mutex<Told>) -> Value {
    let (tools, version) = tools(ask).unwrap_or_else(|why| {
        let (No::Away(why) | No::Refused(why)) = why;
        eprintln!("derm mcp: no tools: {why}");
        (Vec::new(), None)
    });
    *held(told) = Told {
        version,
        listed: true,
    };
    json!({"tools": tools})
}

/// Tells the agent when the daemon has another list than the one it was given.
fn watch(out: &Out, told: &Mutex<Told>, over: &AtomicBool, ask: &Ask, every: Duration) {
    while !over.load(Ordering::SeqCst) {
        std::thread::sleep(every);
        let since = {
            let told = held(told);
            if !told.listed {
                continue;
            }
            told.version.clone()
        };
        let mut request = json!({"op": "tools.list", "from": 0});
        if let Some(v) = &since {
            request["since"] = Value::from(v.as_str());
        }
        // While it is away the agent keeps the list it has.
        let Ok(page) = ask(&request, LIST_WAIT) else {
            continue;
        };
        let now = page.get("version").and_then(Value::as_str);
        let mut told = held(told);
        if now.is_none() || now == since.as_deref() || !told.listed || told.version != since {
            continue;
        }
        // Once: the next list says what it has then.
        told.listed = false;
        drop(told);
        send(
            out,
            &json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}),
        );
    }
}

/// One call: its name, its arguments and the id under which the agent's gate knows it.
fn call(ask: &Ask, id: &Value, params: &Value) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return error(id, -32602, "a call names a tool");
    };
    let arguments = match params.get("arguments") {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(a @ Value::Object(_)) => a.clone(),
        Some(_) => return error(id, -32602, "arguments must be an object"),
    };
    let mut request = json!({"op": "tools.call", "name": name, "arguments": arguments});
    if let Some(call) = its_id(params) {
        request["call"] = Value::from(call);
    }
    match ask(&request, CALL_WAIT) {
        Ok(Value::Object(answer)) => result(id, Value::Object(answer)),
        Ok(_) => failed(id, "derm's daemon gave no result"),
        Err(No::Refused(why)) => failed(id, &format!("derm: {why}")),
        Err(No::Away(why)) => failed(
            id,
            &format!(
                "derm's daemon did not answer: {why}. Start the agent with derm run. If the call was already under way, it may have taken effect."
            ),
        ),
    }
}

/// Where the agents write the id of the call that their hook named: Claude Code and Codex.
/// Pi gives none.
fn its_id(params: &Value) -> Option<&str> {
    let meta = params.get("_meta")?;
    ["claudecode/toolUseId", "callId"]
        .iter()
        .find_map(|k| meta.get(*k).and_then(Value::as_str))
        .filter(|id| !id.is_empty())
}

/// A call that did not work, as MCP says it to the model.
fn failed(id: &Value, why: &str) -> Value {
    result(
        id,
        json!({"content": [{"type": "text", "text": why}], "isError": true}),
    )
}

#[cfg(test)]
mod tests;
