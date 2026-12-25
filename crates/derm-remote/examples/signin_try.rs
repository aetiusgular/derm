//! One real sign-in, tried by hand on a Mac before the rest is built. No release ships it.
//!
//! ```text
//! signin_try add <tool>      signs in, in your browser, by derm's document where it can
//! signin_try register <tool> the same by a registration
//! signin_try check <tool>    in a new process: renews it, lists the tools, calls one
//! signin_try remove <tool>   deletes it from the keychain
//! ```
//!
//! It keeps the sign-in in a keychain item of its own, under a name that derm itself does
//! not use. It prints names and numbers, no token, no code and nothing a server wrote but
//! the names of its tools. The last line is the result.

use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::time::Duration;

use derm_remote::{identity, known, sign_in, Fault, Keep, Remote, Server};
use serde_json::{json, Value};

const USAGE: &str =
    "usage: signin_try <add|register|check|remove> <context7|exa|granola|hugging_face|vercel>";
/// How long the person has in the browser.
const WAIT: Duration = Duration::from_secs(3 * 60);

/// A reading tool of each server, and what it is asked.
fn harmless(tool: &str) -> Option<(String, Value)> {
    match tool {
        "exa" => Some((
            "web_search_exa".into(),
            json!({"query": "Model Context Protocol", "numResults": 1}),
        )),
        "context7" => Some((
            "resolve-library-id".into(),
            json!({"libraryName": "tokio", "query": "how to start a task"}),
        )),
        "granola" => Some(("get_account_info".into(), json!({}))),
        "vercel" => Some(("list_teams".into(), json!({}))),
        "hugging_face" => Some(("hf_whoami".into(), json!({}))),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
mod here {
    use super::*;
    pub fn keep() -> Result<Arc<dyn Keep>, String> {
        Ok(Arc::new(derm_remote::Keychain::new("derm sign-in try")))
    }
    pub fn server(tool: &str) -> Option<Server> {
        known(tool)
    }
    pub fn browser() -> String {
        "/usr/bin/open".into()
    }
}

/// Elsewhere only against stand-in servers, for this program's own test.
#[cfg(not(target_os = "macos"))]
mod here {
    use super::*;
    fn var(name: &str) -> Result<String, String> {
        std::env::var(name).map_err(|_| "it is for a Mac".to_string())
    }
    #[cfg(unix)]
    pub fn keep() -> Result<Arc<dyn Keep>, String> {
        Ok(Arc::new(derm_remote::Folder::new(var(
            "SIGNIN_TRY_FOLDER",
        )?)?))
    }
    #[cfg(not(unix))]
    pub fn keep() -> Result<Arc<dyn Keep>, String> {
        Err(var("").unwrap_err())
    }
    pub fn server(tool: &str) -> Option<Server> {
        let _ = known(tool)?;
        Server::new(tool, &var("SIGNIN_TRY_AT").ok()?).ok()
    }
    pub fn browser() -> String {
        var("SIGNIN_TRY_BROWSER").unwrap_or_default()
    }
}

enum End {
    Fail(String),
    Unclear(String),
}

impl From<Fault> for End {
    fn from(e: Fault) -> End {
        let person = ["waiting for the browser", "opening the browser"].contains(&e.step);
        match person || e.unreached {
            true => End::Unclear(e.to_string()),
            false => End::Fail(e.to_string()),
        }
    }
}

fn open(page: &str) -> Result<(), String> {
    let asks = reqwest::Url::parse(page).ok();
    let asks = asks.and_then(|u| Some(u.query_pairs().find(|(k, _)| k == "client_id")?.1.into()));
    let who = match asks.map(|id: String| Some(id.as_str()) == identity::DOCUMENT) {
        Some(true) => "its document",
        _ => "a registration made just now",
    };
    println!("derm is known there by {who}. If the page shows an error, tell us what it says.");
    let mut open = Command::new(here::browser());
    let open = open.arg(page).stdin(Stdio::null()).stdout(Stdio::null());
    match open.stderr(Stdio::null()).status() {
        Ok(s) if s.success() => Ok(()),
        _ => Err("no browser opened".into()),
    }
}

/// A server's name for a tool, with nothing in it that a terminal would obey.
fn plain(name: &str) -> String {
    let good = |c: &char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
    name.chars().filter(good).take(64).collect()
}

async fn add(server: &Server, keep: Arc<dyn Keep>, document: Option<&str>) -> Result<(), End> {
    let host = server.url().host_str().unwrap_or("?");
    println!("{}", derm_remote::NEVER_ALLOW);
    println!("Your browser opens for {} ({host}).", server.name());
    println!("Allow it there only because you started this. derm waits 3 minutes.");
    let done = sign_in(server, keep, document, open, WAIT).await?;
    // Its host only: the rest is the server's own text.
    let from = reqwest::Url::parse(&done.from).ok();
    let from = from.as_ref().and_then(|u| u.host_str()).unwrap_or("?");
    println!("Signed in by {from}.");
    match done.lasts {
        Some(d) => println!("It lasts {} minutes.", d.as_secs() / 60),
        None => println!("The server does not say how long it lasts."),
    }
    match done.renews {
        true => println!("It can be renewed."),
        false => println!("The server gave nothing to renew it with."),
    }
    Ok(())
}

async fn check(server: &Server, keep: Arc<dyn Keep>) -> Result<(), End> {
    let remote = Remote::open(server, keep.clone()).await?;
    println!("Read from its place by a new process, and connected.");
    // Whatever comes of it, the rest is worth knowing.
    let renewed = remote.renew().await;
    match &renewed {
        Ok(()) => println!("Renewed, and the new one is kept."),
        Err(e) => println!("Not renewed: {}.", e.why),
    }
    remote.close().await;
    // From its place again: what is kept now is what the renewal gave.
    let remote = Remote::open(server, keep).await?;
    let tools = remote.tools().await?;
    let name = |t: &Value| plain(t["name"].as_str().unwrap_or("?"));
    let names: Vec<String> = tools.iter().map(name).collect();
    println!("{} tools: {}.", names.len(), names.join(", "));
    let (tool, asked) = harmless(server.name()).expect("a known tool");
    let tool = std::env::var("SIGNIN_TRY_TOOL").unwrap_or(tool);
    let reads = tools.iter().find(|t| t["name"] == tool.as_str());
    match reads.map(|t| &t["annotations"]["readOnlyHint"]) {
        Some(Value::Bool(true)) => {}
        Some(_) => {
            return Err(End::Unclear(format!(
                "calling {tool}: the server does not say that it only reads"
            )))
        }
        None => {
            return Err(End::Unclear(format!(
                "calling {tool}: the server has no such tool now"
            )))
        }
    }
    let called = remote.call(&tool, asked, Duration::from_secs(60)).await?;
    remote.close().await;
    if called.failed {
        return Err(End::Fail(format!(
            "calling {tool}: the tool said that it failed"
        )));
    }
    let parts = called.result["content"].as_array().map_or(0, Vec::len);
    if parts == 0 {
        return Err(End::Fail(format!("calling {tool}: it answered nothing")));
    }
    let size = called.result["content"].to_string().len();
    println!("{tool} answered, {size} characters, not shown.");
    match renewed {
        Ok(()) => Ok(()),
        // Nothing to renew it with is the server's way, not a fault of ours.
        Err(e) if e.why.contains("nothing to renew") => Err(End::Unclear(e.to_string())),
        Err(e) => Err(e.into()),
    }
}

fn remove(server: &Server, keep: &dyn Keep) -> Result<(), End> {
    let step = |e| End::Fail(format!("deleting the sign-in: {e}"));
    match keep.remove(server.name()).map_err(step)? {
        true => println!("Deleted."),
        false => println!("There was none."),
    }
    match keep.load(server.name()).map_err(step)? {
        None => Ok(()),
        Some(_) => Err(step("it is still there".into())),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [verb, tool] = &args[..] else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let verb = verb.as_str();
    if !["add", "register", "check", "remove"].contains(&verb) || harmless(tool).is_none() {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    let end = (|| {
        let keep = here::keep().map_err(End::Unclear)?;
        let server = here::server(tool).ok_or(End::Unclear("it is for a Mac".into()))?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build();
        let rt = rt.map_err(|_| End::Unclear("this machine gives no threads".into()))?;
        match verb {
            "add" => rt.block_on(add(&server, keep, identity::DOCUMENT)),
            "register" => rt.block_on(add(&server, keep, None)),
            "check" => rt.block_on(check(&server, keep)),
            _ => remove(&server, keep.as_ref()),
        }
    })();
    match end {
        Ok(()) => {
            println!("SIGN-IN TRY PASS: {verb} {tool}");
            ExitCode::SUCCESS
        }
        Err(End::Fail(why)) => {
            println!("SIGN-IN TRY FAIL: {verb} {tool}, {why}");
            ExitCode::from(1)
        }
        Err(End::Unclear(why)) => {
            println!("SIGN-IN TRY COULD NOT TELL: {verb} {tool}, {why}");
            ExitCode::from(3)
        }
    }
}
