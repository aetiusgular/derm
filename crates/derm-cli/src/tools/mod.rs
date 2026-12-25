//! `derm tools`: the tools behind derm's one entry in every agent (`derm mcp`), as the
//! person adds, signs in to, lists and removes them. The daemon does it all and keeps the
//! sign-ins; this asks it, opens the browser and says how it went. No sign-in comes here.

use std::io::{IsTerminal, Write};
use std::time::Duration;

use serde_json::{json, Value};

use crate::watch::conn::Conn;
use crate::watch::text::clean;
use crate::watch::Args;

const FLAGS: &[crate::watch::Flag] = &[("--socket", true)];

pub const USAGE: &str = "usage: derm tools list
       derm tools add <tool>       signs in, in your browser; every agent then has the tool
       derm tools signin <tool>    signs in once more
       derm tools remove <tool>    deletes derm's sign-in, and so the tool

  For an agent to have them, run once: derm connect <claude-code|codex|pi> --tools --write";

/// A little longer than the daemon waits for the browser and for the server behind it.
const IN_THE_BROWSER: Duration = Duration::from_secs(8 * 60);
const SOON: Duration = Duration::from_secs(150);
/// The longest text of the daemon's on one line, in characters.
const MOST: usize = 300;

/// What a command needs of the world around it.
struct World<'a> {
    /// Asks the daemon, and gives the `result`.
    ask: &'a mut dyn FnMut(Value, Duration) -> Result<Value, String>,
    /// Opens a page in the person's browser.
    open: &'a dyn Fn(&str) -> bool,
    out: &'a mut dyn Write,
}

pub fn main(args: &[String]) -> u8 {
    if matches!(
        args.first().map(String::as_str),
        Some("-h" | "--help" | "help")
    ) {
        println!("{USAGE}");
        return 0;
    }
    let words = args.iter().take_while(|a| !a.starts_with('-')).count();
    let (words, flags) = args.split_at(words);
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let good = matches!(words[..], ["list"] | ["add" | "signin" | "remove", _]);
    let flags = Args::parse(flags, FLAGS);
    let (true, Ok(flags)) = (good, flags) else {
        eprintln!("{USAGE}");
        return 2;
    };
    // As with `derm connect --write`: an agent's shell has none.
    if words[0] != "list" && !std::io::stdin().is_terminal() {
        eprintln!("derm tools: type this in a terminal yourself");
        return 2;
    }
    let mut ask = |line: Value, limit: Duration| {
        let mut conn = Conn::open(&flags.socket()?, "derm tools")?;
        conn.quiet_timeout(limit)?;
        Ok(conn.request(&line)?["result"].take())
    };
    let world = World {
        ask: &mut ask,
        open: &open,
        out: &mut std::io::stdout(),
    };
    match go(&words, world) {
        Ok(()) => 0,
        Err(why) => {
            eprintln!("derm tools: {}", clean(&why, MOST));
            1
        }
    }
}

fn open(page: &str) -> bool {
    // A test has a browser of its own (see `derm_core::runtime` for the variable).
    if cfg!(debug_assertions) && std::env::var_os("DERM_TEST_HOME").is_some_and(|v| v == "env") {
        return false;
    }
    let mut open = std::process::Command::new(match cfg!(target_os = "macos") {
        true => "/usr/bin/open",
        false => "/usr/bin/xdg-open",
    });
    let null = std::process::Stdio::null;
    let open = open.arg(page).stdin(null()).stdout(null()).stderr(null());
    open.status().is_ok_and(|s| s.success())
}

fn go(words: &[&str], world: World) -> Result<(), String> {
    let World { ask, open, out } = world;
    let mut say = |line: &str| {
        let _ = writeln!(out, "{line}");
    };
    let text = |v: &Value| clean(v.as_str().unwrap_or("?"), MOST);
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let name = words.get(1).copied().unwrap_or_default();
    if matches!(words[0], "list" | "add") {
        let all = ask(json!({"op": "tools.added"}), SOON)?;
        let added = list(&all["tools"]);
        if words[0] == "add" {
            if let Some(its) = added.iter().find(|t| t["name"] == name) {
                say(&format!(
                    "{name} is there already: {}.",
                    text(&its["state"])
                ));
                say(&format!("To sign in once more: derm tools signin {name}"));
                return Ok(());
            }
        } else {
            for t in &added {
                let (name, server) = (text(&t["name"]), text(&t["server"]));
                say(&format!("{name}  {server}  {}", text(&t["state"])));
            }
            let more = list(&all["known"]).into_iter();
            let more = more.filter(|k| !added.iter().any(|t| t["name"] == *k));
            let more: Vec<String> = more.map(|k| text(&k)).collect();
            if !more.is_empty() {
                say(&format!("derm tools add can add: {}", more.join(", ")));
            }
            return Ok(());
        }
    }
    if words[0] == "remove" {
        let gone = ask(json!({"op": "tools.remove", "name": name}), SOON)?;
        if gone["was"] != true {
            return Err(format!("there was no sign-in to {name}"));
        }
        say(&format!(
            "{name} is removed, and derm's sign-in to it is deleted."
        ));
        say("In your account at its own site derm stays listed until you remove it there.");
        return Ok(());
    }
    let begun = ask(json!({"op": "tools.signin", "name": name}), SOON)?;
    let (Some(page), Some(id)) = (begun["page"].as_str(), begun["id"].as_str()) else {
        return Err("the daemon gave no page to open".into());
    };
    if let Some(first) = begun["first"].as_str() {
        say(&clean(first, 2 * MOST));
    }
    say(&format!(
        "Your browser opens for {name}. Allow it there only because you started this."
    ));
    if !open(page) {
        say("No browser opened. Open this page yourself:");
        say(&clean(page, 8000));
    }
    let end = json!({"op": "tools.signed", "name": name, "id": id});
    ask(end, IN_THE_BROWSER)?;
    say(&format!(
        "Signed in to {name}. Agents with derm's entry have its tools now."
    ));
    Ok(())
}

#[cfg(test)]
mod tests;
