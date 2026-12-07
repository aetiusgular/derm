//! The person's own Codex words that leave an agent account's chat without
//! derm's gate (review U-1 of C33 (a)), as Codex 0.167.2 reads them
//! (`codex-rs` at `rust-v0.167.2`).
//!
//! Codex puts every `-c` pair of every level in one list in the line's order
//! (`cli/src/config_override_args.rs:22-23`, `utils/cli/src/
//! config_override.rs:108-121`), then the `--enable` and `--disable` words,
//! disables last (`cli/src/main.rs:982-994, 1070-1072`), then the
//! subcommand's own pairs again (`prepend_config_flags`, `:2240-2245`). A
//! later pair replaces an earlier one, a whole table too (`config/src/
//! overrides.rs:18-72`). So derm's pins cannot simply go last: a `--disable`
//! still wins over them where no subcommand takes pairs (V by run, the TUI's
//! case by read), and Codex's `features list` neither takes a profile nor
//! shows the hooks. The words are refused instead, by key, unless
//! they repeat derm's own `false`.
//! A profile is a layer below `-c` (`config/src/loader/README.md`), and a
//! `profile=` key is refused by Codex (`core/src/config/mod.rs:3541-3547`),
//! so neither turns the pins off.
//!
//! Pi has no such words: derm's `-e` is first on its line, so no Pi command
//! is read there (`main.js`, `package-manager-cli.js:345-353` read the first
//! word only), and `--no-extensions` keeps an explicit `-e` (`core/
//! resource-loader.js:426`; Pi 1.6.0, by read).

use crate::run::args::{CODEX_APP_SERVER_SUBCOMMANDS, CODEX_ROOT_SUBCOMMANDS};
use crate::run::tap::CODEX_SESSION_SUBCOMMANDS;

/// The features derm pins in an account chat (`project::harness_gate`), with
/// the old names Codex still reads (`features/src/legacy.rs:12-53`).
const PINNED: &[&str] = &[
    "hooks",
    "codex_hooks",
    "plugins",
    "apps",
    "connectors",
    "skill_mcp_dependency_install",
];

/// Those derm pins `false`. A word that sets one `false` again changes
/// nothing; the hooks are never taken from outside.
const PINNED_OFF: &[&str] = &["plugins", "apps", "skill_mcp_dependency_install"];

/// Whether a `-c` pair only repeats derm's own value: the key exactly as
/// Codex reads it, the value as Codex parses it (`parse_toml_value`,
/// `utils/cli/src/config_override.rs:90-97`).
fn repeats(pair: &str) -> bool {
    pair.split_once('=').is_some_and(|(k, v)| {
        k.trim()
            .strip_prefix("features.")
            .is_some_and(|f| PINNED_OFF.contains(&f))
            && format!("_x_ = {}", v.trim())
                .parse::<toml_edit::DocumentMut>()
                .is_ok_and(|d| d.get("_x_").and_then(toml_edit::Item::as_bool) == Some(false))
    })
}

/// The root's options that take one value (`cli/src/main.rs:958-980`,
/// `utils/cli/src/shared_options.rs`, `tui/src/cli.rs`): the word after one
/// is no subcommand.
const ONE_VALUE: &[&str] = &[
    "-c",
    "--config",
    "--enable",
    "--disable",
    "--remote-auth-token-env",
    "-m",
    "--model",
    "--local-provider",
    "-p",
    "--profile",
    "-s",
    "--sandbox",
    "-C",
    "--cd",
    "--add-dir",
    "-a",
    "--ask-for-approval",
];

/// Whether a `-c` pair's key is one of derm's, or a table that holds one,
/// and the pair does more than repeat derm's value.
fn pins(pair: &str) -> bool {
    if repeats(pair) {
        return false;
    }
    let key = pair.split_once('=').map_or(pair, |(k, _)| k);
    // Codex splits on `.` and unquotes nothing; a quoted or spaced part is
    // read here as what it looks like.
    let mut parts = key
        .split('.')
        .map(|p| p.trim().trim_matches(['"', '\'']).trim());
    match parts.next() {
        Some("hooks") => true,
        Some("features") => parts.next().is_none_or(|f| PINNED.contains(&f)),
        _ => false,
    }
}

/// Why `words` (the person's own, after `derm run codex ... --`) start Codex
/// without derm's gate, or `None`. Options are read at every level, up to
/// `--`.
pub(crate) fn gate_off(words: &[String]) -> Option<String> {
    let end = words.iter().position(|w| w == "--").unwrap_or(words.len());
    let words = &words[..end];
    let pinned = |what: String| {
        Some(format!(
            "{what} changes derm's own Codex settings, which hold its gate"
        ))
    };
    for (i, w) in words.iter().enumerate() {
        let next = words.get(i + 1).map_or("", String::as_str);
        let (flag, value) = match w.split_once('=') {
            Some((f, v)) if w.starts_with("--") => (f, v),
            _ => (w.as_str(), next),
        };
        match flag {
            "--remote" => {
                return Some(
                    "--remote runs the chat in another Codex server, without derm's gate".into(),
                )
            }
            // "Equivalent to `-c features.<name>=false`" (`main.rs:963`).
            "--disable" if PINNED_OFF.contains(&value) => {}
            "--enable" | "--disable" if PINNED.contains(&value.trim()) => {
                return pinned(format!("{flag} {value}"))
            }
            "-c" | "--config" if pins(value) => return pinned(format!("{flag} {value}")),
            _ => {}
        }
        // `-cK=V` and `-c=K=V` (one `=` after a short flag is dropped).
        if let Some(v) = w.strip_prefix("-c").filter(|v| !v.is_empty()) {
            if pins(v.strip_prefix('=').unwrap_or(v)) {
                return pinned(w.clone());
            }
        }
    }
    subcommand(words).map(|w| format!("codex {w} is not a chat, so derm's gate is not in it"))
}

/// C38 (b): whether a program drives the chat `words` (the person's own)
/// start, by messages: `codex app-server` and Claude Code's stream input. Such
/// a program can change the chat's settings.
pub(crate) fn driven(harness: &str, words: &[String]) -> bool {
    let end = words.iter().position(|w| w == "--").unwrap_or(words.len());
    let words = &words[..end];
    match harness {
        "codex" => session(words).is_some_and(|i| words[i] == "app-server"),
        "claude-code" => {
            words.iter().any(|w| w == "--input-format=stream-json")
                || words
                    .windows(2)
                    .any(|w| w[0] == "--input-format" && w[1] == "stream-json")
        }
        _ => false,
    }
}

/// Where the line's session subcommand is, when that comes first.
fn session(words: &[String]) -> Option<usize> {
    let mut images = false;
    for (i, w) in words.iter().enumerate() {
        if w.starts_with('-') {
            images = w == "-i" || w == "--image";
        } else if i > 0 && ONE_VALUE.contains(&words[i - 1].as_str()) || images {
        } else {
            return CODEX_SESSION_SUBCOMMANDS.contains(&w.as_str()).then_some(i);
        }
    }
    None
}

/// The subcommand on the line that starts no session, or `None`.
fn subcommand(words: &[String]) -> Option<String> {
    let mut images = false;
    for (i, w) in words.iter().enumerate() {
        if w.starts_with('-') {
            // `-i` takes every word up to the next option.
            images = w == "-i" || w == "--image";
            continue;
        }
        if i > 0 && ONE_VALUE.contains(&words[i - 1].as_str()) {
            continue;
        }
        if CODEX_SESSION_SUBCOMMANDS.contains(&w.as_str()) {
            if images {
                continue;
            }
            return (w == "app-server")
                .then(|| {
                    words[i + 1..]
                        .iter()
                        .find(|x| CODEX_APP_SERVER_SUBCOMMANDS.contains(&x.as_str()))
                })
                .flatten()
                .map(|x| format!("app-server {x}"));
        }
        if CODEX_ROOT_SUBCOMMANDS.contains(&w.as_str()) {
            return Some(w.clone());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn off(line: &[&str]) -> Option<String> {
        gate_off(&line.iter().map(|w| w.to_string()).collect::<Vec<_>>())
    }

    /// Each form Codex 0.167.2 takes (its own `features list`, offline, read
    /// the first nine as `hooks false` after derm's pin; V by run), and the
    /// ones beside them that derm does not leave to Codex's reading.
    const OFF: &[&[&str]] = &[
        &["-c", "features.hooks=false"],
        &["-cfeatures.hooks=false"],
        &["-c=features.hooks=false"],
        &["--config", "features.hooks=false"],
        &["--config=features.hooks=false"],
        &["-c", " features.hooks = false"],
        &["-c", "features={hooks=false}"],
        &["--disable", "hooks"],
        &["--disable=hooks"],
        // A table in place of derm's pins, or of one of them.
        &["-c", "features={}"],
        &["-c", "features={codex_hooks=false}"],
        &["-c", "features.hooks.enabled=false"],
        &["-c", "features.codex_hooks=false"],
        &["--disable", "codex_hooks"],
        &["-c", "features.\"hooks\"=false"],
        &["-c", "\"features\" . 'hooks'=false"],
        // derm's hooks replaced, emptied or no longer trusted.
        &["-c", "hooks={}"],
        &["-c", "hooks.PreToolUse=[]"],
        &["-c", "hooks.state={}"],
        // The pins that keep tools from coming in past the gate.
        &["-c", "features.plugins=true"],
        &["--enable", "plugins"],
        &["--enable=apps"],
        &["--enable", "connectors"],
        &["-c", "features.skill_mcp_dependency_install=true"],
        // Anywhere on the line, at any level.
        &["exec", "--json", "-c", "features.hooks=false", "hi"],
        &["exec", "resume", "--last", "--disable", "hooks"],
        &["-m", "o3", "resume", "-c", "hooks={}"],
        // Another server's hooks, not this line's.
        &["--remote", "ws://127.0.0.1:1"],
        &["resume", "--remote=unix://"],
        // Not a session: no hook runs at all.
        &["sandbox", "ls"],
        &["-m", "o3", "sandbox", "ls"],
        &["-i", "exec", "--oss", "sandbox", "ls"],
        &["-i", "a.png", "sandbox", "ls"],
        &["exec-server"],
        &["agents"],
        &["migrate-nfs-db"],
        &["a", "task"],
        &["app-server", "daemon", "start"],
        &["app-server", "--strict-config", "proxy"],
    ];

    /// Review U-1 (red first).
    /// C38 (b): the two ways a program drives the chat by messages.
    #[test]
    fn c38_a_chat_a_program_drives_is_named() {
        let by = |h: &str, line: &[&str]| {
            let words: Vec<String> = line.iter().map(|w| w.to_string()).collect();
            driven(h, &words)
        };
        for (h, line) in [
            ("codex", &["app-server"][..]),
            ("codex", &["-m", "x", "app-server", "--listen", "stdio://"]),
            ("claude-code", &["-p", "--input-format", "stream-json"]),
            ("claude-code", &["--input-format=stream-json", "-p"]),
        ] {
            assert!(by(h, line), "{h} {line:?}");
        }
        for (h, line) in [
            ("codex", &[][..]),
            ("codex", &["exec", "app-server"]),
            ("codex", &["-m", "app-server"]),
            ("codex", &["--", "app-server"]),
            (
                "claude-code",
                &["-p", "hi", "--output-format", "stream-json"],
            ),
            ("claude-code", &["--input-format", "text"]),
            ("claude-code", &["--", "--input-format", "stream-json"]),
            ("pi", &["--mode", "rpc"]),
        ] {
            assert!(!by(h, line), "{h} {line:?}");
        }
    }

    #[test]
    fn u1_codex_words_that_turn_derms_gate_off_are_named() {
        for line in OFF {
            let why = off(line).unwrap_or_else(|| panic!("{line:?} passed"));
            assert!(!why.is_empty());
        }
    }

    /// A pair that only repeats derm's own value changes nothing (Orca's
    /// commit text passes two); by Codex's own parse, never for the hooks.
    #[test]
    fn u1_a_pair_that_repeats_derms_value_passes() {
        for line in [
            &[
                "exec",
                "-c",
                "features.plugins=false",
                "-c",
                "features.apps=false",
            ][..],
            &["-cfeatures.apps=false"],
            &["-c=features.plugins = false # off"],
            &["--config= features.skill_mcp_dependency_install =false"],
            &["--disable", "apps"],
            &["--disable=plugins"],
        ] {
            assert_eq!(off(line), None, "{line:?}");
        }
        for pair in [
            "features.plugins=true",
            "features.plugins=False",
            "features.plugins=\"false\"",
            "features.plugins='false'",
            "features.plugins=0",
            "features.plugins=",
            "features.plugins",
            "features.plugins={enabled=false}",
            "features.plugins.enabled=false",
            "features.\"plugins\"=false",
            "features={plugins=false}",
            "features.connectors=false",
            "features.hooks=true",
            "features.hooks=false",
            "features.codex_hooks=true",
        ] {
            assert!(off(&["-c", pair]).is_some(), "{pair}");
        }
        for line in [
            ["--enable", "hooks"],
            ["--disable", "hooks"],
            ["--disable", "connectors"],
        ] {
            assert!(off(&line).is_some(), "{line:?}");
        }
        // One that repeats does not cover one that does not.
        assert!(off(&["-c", "features.apps=false", "-c", "features.apps=true"]).is_some());
    }

    /// What people write stays as it was.
    #[test]
    fn u1_other_codex_words_pass() {
        for line in [
            &[][..],
            &["fix the hooks"],
            &["exec", "--json", "--skip-git-repo-check", "say hi"],
            &["e", "sandbox"],
            &["review", "--uncommitted"],
            &["resume", "--last"],
            &["fork", "x"],
            &["app-server"],
            &["-C", "app", "-p", "a", "go"],
            &["-c", "model=\"o3\"", "-c", "notify=[\"x\"]"],
            &["-c", "features.web_search_request=true"],
            &["--enable", "goals"],
            &["-c", "mcp_servers.hooks.command=\"x\""],
            &["-c", "model_provider=\"standin\""],
            &["exec", "--", "-c", "features.hooks=false"],
            &["--", "sandbox"],
        ] {
            assert_eq!(off(line), None, "{line:?}");
        }
    }

    /// Against the real Codex: every form it reads as hooks off after derm's
    /// own pins is one [`gate_off`] names, and derm's pins last on the line
    /// would not do instead (`--disable` still wins).
    #[test]
    #[ignore = "needs DERM_CODEX_BIN (a Codex 0.167.2 binary)"]
    fn u1_the_real_codex_turns_hooks_off_only_by_words_derm_names() {
        let codex = std::env::var_os("DERM_CODEX_BIN").expect("not run: no DERM_CODEX_BIN");
        let home = std::env::temp_dir().join(format!("u1-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        let hooks = |args: &[&str]| {
            let out = std::process::Command::new(&codex)
                .args(args)
                .env("CODEX_HOME", &home)
                .env("HOME", &home)
                .current_dir(&home)
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .find(|l| l.starts_with("hooks "))
                .map(|l| l.trim_end().ends_with("true"))
        };
        let pin = ["-c", "features.hooks=true"];
        let with = |line: &[&str]| hooks(&[&pin, line, &["features", "list"]].concat());
        assert_eq!(with(&[]), Some(true));
        for line in &OFF[..9] {
            assert_eq!(with(line), Some(false), "{line:?}");
        }
        let last = ["--disable", "hooks", "features", "list"];
        assert_eq!(hooks(&[&last[..], &pin].concat()), Some(false));
        let _ = std::fs::remove_dir_all(&home);
    }
}
