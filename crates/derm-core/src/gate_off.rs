//! The commands of Codex's own that take derm's gate out of it for good: `codex features
//! disable` with `hooks` or `plugins`, and `codex plugin remove derm@derm`. They write files that ask
//! when a call names them (`policy::CONTROL_PATHS`), and do not name them.

use crate::command::head_commands;

/// What such a command in folded shell text is, in derm's own words.
pub fn gate_off(folded: &str) -> Option<&'static str> {
    head_commands(folded, &["codex"])
        .iter()
        .find_map(|words| of(&words[1..]))
}

fn of(args: &[String]) -> Option<&'static str> {
    if args.iter().any(|w| w == "--help" || w == "-h") {
        return None;
    }
    // Options may stand anywhere, some with a value: a word more.
    let plain: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|w| !w.starts_with('-'))
        .collect();
    let behind = |verb: [&str; 2]| {
        let at = plain.windows(2).position(|w| w == verb)?;
        Some(&plain[at + 2..])
    };
    if let Some(names) = behind(["features", "disable"]) {
        if names.iter().any(|w| matches!(*w, "hooks" | "codex_hooks")) {
            return Some("codex features disable hooks");
        }
        if names.contains(&"plugins") {
            return Some("codex features disable plugins");
        }
    }
    let names = behind(["plugin", "remove"])?;
    let derm = |w: &&str| *w == "derm" || w.starts_with("derm@");
    names.iter().any(derm).then_some("codex plugin remove")
}
