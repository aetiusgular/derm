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
    let mut open = std::process::Command::new(match cfg!(target_os = "macos") {
        true => "/usr/bin/open",
        false => "/usr/bin/xdg-open",
    });
    let null = std::process::Stdio::null;
    let open = open.arg(page).stdin(null()).stdout(null()).stderr(null());
    open.status().is_ok_and(|s| s.success())
}

fn go(words: &[&str], world: World) -> Result<(), String> {
    let _ = (words, world.ask, world.open, world.out, clean("", MOST), IN_THE_BROWSER, SOON);
    Err("not built yet".into())
}

#[cfg(test)]
mod tests;
