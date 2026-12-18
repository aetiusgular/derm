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
//! Pi has such words too: a caller's own `-e`/`--extension` loads after
//! derm's and could answer for derm's gate (the lane 4 review's high finding,
//! G3); they are refused in `pi_words`. derm's `-e` being first on the line
//! still means no Pi command is read there (`main.js`,
//! `package-manager-cli.js:345-353` read the first word only), and
//! `--no-extensions` keeps an explicit `-e` (`core/resource-loader.js:426`;
//! Pi 1.6.0, by read), so neither turns derm's own extension off.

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
/// without derm's gate, or `None`. Options are read at every level, past a
/// `--` too: whether Codex's clap ever takes `--` as an option's value is not
/// settled (no Codex option sets `allow_hyphen_values`, by search of
/// `cli/src`, `utils/cli/src`, `tui/src/cli.rs` and `exec/src/cli.rs`; clap
/// 4.5.58's own parser not read here), so every word is read (the lane 4
/// review's second high finding).
pub(crate) fn gate_off(words: &[String]) -> Option<String> {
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

/// L-4 of the v6 review: why a `--` followed by one of the options derm
/// reads for Codex's folder and config chain stops the start, or `None`.
///
/// `codex_cd` (`chat.rs`, `"--" => break`) and `codex_mcp::scan_line`
/// (`"--" => { s.end = i; break }`) read `-C`/`--cd`, `-c`/`--config`,
/// `-p`/`--profile`, `--enable`/`--disable` and the options the listing
/// refuses only before the first `--`. Whether Codex's clap (4.5.58) can take
/// that `--` as an option's value is not settled: no Codex option sets
/// `allow_hyphen_values` (by search of `cli/src`, `utils/cli/src`,
/// `tui/src/cli.rs`, `exec/src/cli.rs` at `rust-v0.167.2`), and clap's own
/// parser was not read. If it can, `-m -- -C /other` would have Codex read
/// `/other`'s config chain while derm checks and covers the chat folder's.
/// So such a start stops, `--ungated` or not.
pub(crate) fn option_after_double_dash(words: &[String]) -> Option<String> {
    const LONG: &[&str] = &[
        "--cd",
        "--config",
        "--profile",
        "--enable",
        "--disable",
        "--ignore-user-config",
        "--worktree",
        "--remote",
        "--remote-auth-token-env",
    ];
    let at = words.iter().position(|w| w == "--")?;
    let w = words[at + 1..].iter().find(|w| {
        let flag = w.split_once('=').map_or(w.as_str(), |(f, _)| f);
        LONG.contains(&flag)
            || matches!(flag, "-C" | "-c" | "-p")
            || ["-C", "-c", "-p"]
                .iter()
                .any(|s| w.starts_with(s) && w.len() > 2 && !w.starts_with("--"))
    })?;
    Some(format!(
        "{w} comes after a --, and Codex's parser might still read it as an option (an option can take -- as its value) while derm reads Codex's folder and config options only before the --; put {w} before the --, or leave it out; not starting the harness"
    ))
}

/// The first of Codex's words that let another program drive it (C47), in
/// `words` (the person's own) before a `--`. One reading for an account chat
/// and a chat of your own: [`crate::run::own_driven::driver_word`].
pub(crate) fn driver_word(words: &[String]) -> Option<&str> {
    crate::run::own_driven::driver_word(words)
}

/// C38 (b): whether a program drives the Claude Code chat `words` (the
/// person's own) start, by its stream input. Such a program can change the
/// chat's settings.
pub(crate) fn driven(harness: &str, words: &[String]) -> bool {
    harness == "claude-code" && crate::run::own_driven::claude_driven(words)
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

/// G2b PA-18 (design section 3.2): Code Mode and its process host off on
/// Codex's line, beside PA-8's pins, for a macOS account chat (L-B puts
/// them on the line). Codex 0.167.2 has no `codex-code-mode-host` beside
/// derm's root copy (`install-context/src/lib.rs:175-205`; G2a's hand-off,
/// `lane_2_rootcopies_research.md`), and Code Mode is "under development",
/// off by default (`features/src/lib.rs:1264-1269`).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const CODE_MODE_PINS: &[&str] = &[
    "-c",
    "features.code_mode=false",
    "-c",
    "features.code_mode_only=false",
    "-c",
    "features.code_mode_host=false",
];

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

    /// C38 (b): how a program drives a Claude Code chat by messages. Codex's
    /// words are [`driver_word`]'s (C47).
    #[test]
    fn c38_a_chat_a_program_drives_is_named() {
        let by = |h: &str, line: &[&str]| {
            let words: Vec<String> = line.iter().map(|w| w.to_string()).collect();
            driven(h, &words)
        };
        for (h, line) in [
            ("claude-code", &["-p", "--input-format", "stream-json"][..]),
            ("claude-code", &["--input-format=stream-json", "-p"]),
            // Second high finding of the lane 4 review: Claude Code 2.1.322's
            // commander checks for `--` only at the top of its loop, so a
            // value option takes `--` as its value and the words after it
            // are still options. Every word is read.
            (
                "claude-code",
                &[
                    "--append-system-prompt",
                    "--",
                    "--input-format",
                    "stream-json",
                    "-p",
                ],
            ),
            ("claude-code", &["--", "--input-format=stream-json"]),
        ] {
            assert!(by(h, line), "{h} {line:?}");
        }
        for (h, line) in [
            ("codex", &[][..]),
            (
                "claude-code",
                &["-p", "hi", "--output-format", "stream-json"],
            ),
            ("claude-code", &["--input-format", "text"]),
            // (It held `["--", "--input-format", "stream-json"]`, now driven:
            // every word is read, see above.)
            ("pi", &["--mode", "rpc"]),
        ] {
            assert!(!by(h, line), "{h} {line:?}");
        }
    }

    /// Second high finding of the lane 4 review: a `--` that an option could
    /// take as its value does not end what derm reads. Whether Codex's clap
    /// ever does is not settled here, so every word is read.
    #[test]
    fn words_after_a_double_dash_are_read_too() {
        let w = |l: &[&str]| l.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(
            driver_word(&w(&["-m", "--", "app-server"])),
            Some("app-server")
        );
        assert!(gate_off(&w(&["-m", "--", "-c", "features.hooks=false"])).is_some());
        assert!(gate_off(&w(&["--", "--disable", "hooks"])).is_some());
    }

    /// L-4 of the v6 review: `codex_cd` (`chat.rs`) and `scan_line`
    /// (`codex_mcp.rs`) read Codex's folder and config options only before a
    /// `--`. If Codex's clap took that `--` as an option's value, the options
    /// after it would move Codex to another folder's config chain than the one
    /// derm covers. Whether it can is not settled, so such a start stops.
    #[test]
    fn l4_a_folder_or_config_option_after_a_double_dash_stops_the_start() {
        let w = |l: &[&str]| l.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        for line in [
            &["-m", "--", "-C", "/other"][..],
            &["--", "--cd", "/other"],
            &["--", "--cd=/other"],
            &["--", "-C/other"],
            &["-m", "--", "-c", "model=\"x\""],
            &["--", "--config=model=\"x\""],
            &["--", "-p", "prof"],
            &["--", "--profile=prof"],
            &["--", "--enable", "goals"],
            &["--", "--worktree"],
        ] {
            let why =
                option_after_double_dash(&w(line)).unwrap_or_else(|| panic!("{line:?} started"));
            assert!(why.contains("before the --"), "{why}");
        }
        for line in [
            &[][..],
            &["-C", "/p", "-c", "model=\"x\"", "go"],
            &["--", "fix the config"],
            &["exec", "--json", "--", "hi"],
        ] {
            assert_eq!(option_after_double_dash(&w(line)), None, "{line:?}");
        }
    }

    /// Review U-1 (red first).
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
            // (It held `["exec", "--", "-c", "features.hooks=false"]` and
            // `["--", "sandbox"]`, now refused: every word is read, see
            // `words_after_a_double_dash_are_read_too`; asserted below.)
        ] {
            assert_eq!(off(line), None, "{line:?}");
        }
        // L-3 of the v6 review: the moved cases, by their exact words.
        assert_eq!(
            off(&["exec", "--", "-c", "features.hooks=false"]).as_deref(),
            Some("-c features.hooks=false changes derm's own Codex settings, which hold its gate")
        );
        assert_eq!(
            off(&["--", "sandbox"]).as_deref(),
            Some("codex sandbox is not a chat, so derm's gate is not in it")
        );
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

    /// G2b PA-18 (with L-B): all three keys, each `false`. Codex 0.167.2's
    /// `normalize_dependencies` turns Code Mode on whenever
    /// `code_mode_only` is on, after the overrides (`features/src/lib.rs:
    /// 820-834`), and its thread manager starts the process host when
    /// `code_mode_host` is on (`core/src/thread_manager.rs:681-691`), which
    /// it is by default (`features/src/lib.rs:1282-1287`).
    #[test]
    fn g2b_b_codex_mode_and_its_host_are_pinned_off() {
        for key in [
            "features.code_mode",
            "features.code_mode_only",
            "features.code_mode_host",
        ] {
            let pair = format!("{key}=false");
            assert!(
                CODE_MODE_PINS
                    .windows(2)
                    .any(|w| w[0] == "-c" && w[1] == pair),
                "{pair}: {CODE_MODE_PINS:?}"
            );
        }
        assert_eq!(CODE_MODE_PINS.len(), 6, "{CODE_MODE_PINS:?}");
    }
}
