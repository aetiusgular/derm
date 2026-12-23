//! `derm hook <agent> <event>`: the command-hook gate in Rust (wave 5b,
//! `plans/toolkit_wave5b_plan.md` section 0, item 1; cut by the wave 5b
//! base). The agent's registration runs derm by its absolute path with the
//! agent's id and event (`contracts/hook-dialects.md` section 9); the agent's
//! hook input is on stdin and its reply goes to stdout, stderr and the exit
//! code in that agent's own dialect.
//!
//! This file only dispatches, and it is integration's: `claude_format/` is
//! lane 5bA's (Claude Code, Codex, Gemini, OpenClaude, Qwen Code, Droid,
//! Command Code, Kimi Code, Auggie, Copilot CLI, Grok) and `native/` lane
//! 5bB's (Cursor, Antigravity, goose, Mistral Vibe, Crush, Kiro, and Hermes).
//! The agent comes from argv, never from the input (wave 5b plan section 5,
//! item 3), and a dialect acts only when the input's own marks agree with it
//! (BCR-7, case 109; `contracts/hook-dialects.md` section 9.2).
//!
//! Every failure is the agent's own deny ([`fail_closed`]): an unknown agent
//! or event, an input that cannot be read, a dialect not built yet.

pub mod claude_format;
pub mod native;

use crate::gate::limit::{self, Clock};
use std::io::Write;
use std::time::Duration;

/// Which lane's dialect answers an agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// `claude_format/`, lane 5bA.
    ClaudeFormat,
    /// `native/`, lane 5bB.
    Native,
}

/// The agents `derm hook` answers, with their family and the events their
/// registration passes (`contracts/hook-dialects.md` section 9.1).
pub const AGENTS: [(&str, Family, &[&str]); 18] = [
    ("claude-code", Family::ClaudeFormat, &["pre", "post"]),
    ("codex", Family::ClaudeFormat, &["pre", "post"]),
    ("gemini", Family::ClaudeFormat, &["before", "after"]),
    ("openclaude", Family::ClaudeFormat, &["pre"]),
    ("qwen-code", Family::ClaudeFormat, &["pre"]),
    ("droid", Family::ClaudeFormat, &["pre"]),
    ("command-code", Family::ClaudeFormat, &["pre"]),
    ("kimi", Family::ClaudeFormat, &["pre"]),
    ("auggie", Family::ClaudeFormat, &["pre"]),
    ("copilot-cli", Family::ClaudeFormat, &["pre"]),
    ("grok", Family::ClaudeFormat, &["pre"]),
    ("cursor", Family::Native, &["pre"]),
    ("antigravity", Family::Native, &["pre"]),
    ("goose", Family::Native, &["pre"]),
    ("mistral-vibe", Family::Native, &["pre"]),
    ("crush", Family::Native, &["pre"]),
    ("kiro", Family::Native, &["pre"]),
    ("hermes", Family::Native, &["pre", "post"]),
];

/// What a hook writes and how it exits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub stdout: String,
    pub stderr: String,
    pub exit: u8,
}

/// The reason a hook input is refused when its byte-order mark arrived read
/// as Windows-1252 and non-ASCII text follows it.
pub const GARBLED_INPUT: &str = "hook input was read as Windows-1252 on its way here (its byte-order mark arrived as \u{ef}\u{bb}\u{bf}), so its non-ASCII text is garbled; derm does not decide on it";

/// The hook's input without the byte-order marks Windows PowerShell puts in
/// front of it: at most two, each a real one (U+FEFF) or one read as
/// Windows-1252 (`\u00ef\u00bb\u00bf`, which UTF-8 then carries as six bytes).
/// Cursor pipes a hook's payload through `$input` with `$OutputEncoding`
/// UTF-8, and Windows PowerShell 5.1 writes a BOM first: `efbbbf` on the box
/// under Cursor's own wrapper (fix pass 9); Cursor staff say to strip it
/// (forum.cursor.com/t/172787); a mangled one, sometimes two, is reported
/// too (vectorize-io/hindsight#5366). A BOM is not JSON, so the call was
/// denied as "not JSON" (RFC 8259 section 8.1: a parser may ignore one).
///
/// A mark read as Windows-1252 means the whole stream was, so every
/// non-ASCII character after it is garbled too (`José` arrives as `JosÃ©`)
/// and a rule naming the real text would not match it. Such input is
/// refused with [`GARBLED_INPUT`] unless the rest is ASCII, which that
/// misreading leaves as it was (fix pass 9's second review, finding 1).
pub fn without_bom(text: &str) -> Result<&str, &'static str> {
    let mut t = text;
    let mut garbled = false;
    for _ in 0..2 {
        if let Some(rest) = t.strip_prefix('\u{feff}') {
            t = rest;
        } else if let Some(rest) = t.strip_prefix("\u{ef}\u{bb}\u{bf}") {
            t = rest;
            garbled = true;
        } else {
            break;
        }
    }
    if garbled && !t.is_ascii() {
        return Err(GARBLED_INPUT);
    }
    Ok(t)
}

/// The agent's own deny, with `derm: <reason>` (each dialect's `deny` or
/// `block` in the TypeScript, `bin/fallback.mjs` for the native ones; Hermes's
/// plugin adds the prefix itself). For an
/// agent derm does not know: the reason on stderr and exit 2, the most any
/// hook runner reads as a failure.
pub fn fail_closed(agent: &str, reason: &str) -> Reply {
    let text = format!(
        "derm: {}",
        reason.split_whitespace().collect::<Vec<_>>().join(" ")
    );
    let json = |v: serde_json::Value| format!("{v}\n");
    let exit2 = |stdout: String| Reply {
        stdout,
        stderr: format!("{text}\n"),
        exit: 2,
    };
    match agent {
        "cursor" => Reply {
            stdout: json(
                serde_json::json!({"permission": "deny", "user_message": text, "agent_message": text}),
            ),
            stderr: String::new(),
            exit: 0,
        },
        "antigravity" | "mistral-vibe" => Reply {
            stdout: json(serde_json::json!({"decision": "deny", "reason": text})),
            stderr: String::new(),
            exit: 0,
        },
        "goose" => exit2(json(
            serde_json::json!({"decision": "block", "reason": text}),
        )),
        "gemini" => exit2(json(
            serde_json::json!({"decision": "deny", "reason": text}),
        )),
        // `derm hook hermes` answers in the Node decider's shape, and
        // `derm_gate.py` adds `derm: ` itself (its `_block`), so the reason
        // goes without it, as `hook/native/hermes.rs`'s own deny does.
        "hermes" => Reply {
            stdout: json(serde_json::json!({
                "decision": "deny",
                "reason": text.trim_start_matches("derm: "),
            })),
            stderr: String::new(),
            exit: 0,
        },
        _ => exit2(String::new()),
    }
}

pub const USAGE: &str =
    "usage: derm hook <agent> <event> [--run-chat <chat> | --chat <chat>] [--bridge <folder> | --layer <file>] [--gate-dir <folder>]

  The gate for an agent's command hook: the agent's hook input on stdin, its
  reply on stdout, stderr and the exit code (contracts/hook-dialects.md).
  The agent's registration names the event (`derm connect <agent> --gate`).";

/// Runs one hook call: reads stdin, answers, writes the reply.
/// Set by `gate::given::for_hook` from `--run-chat <chat>`, never read from
/// the environment it was started with: the chat `derm run` registered this
/// hook for (fix pass 6's review). Then the chat is that one, and its
/// taint is the daemon's or the fail-closed state, never the light tier's
/// file, even when a project's or the agent's settings `env` unset the chat
/// token (`gate::taint`).
pub const RUN_CHAT: &str = "DERM_RUN_CHAT";

pub fn main(args: &[String]) -> u8 {
    let agent = args.first().map(String::as_str).unwrap_or("");
    let event = args.get(1).map(String::as_str).unwrap_or("");
    crate::gate::given::hook_of(agent);
    for pair in args[2.min(args.len())..].chunks(2) {
        match pair {
            [flag, chat] if flag == "--run-chat" && !chat.trim().is_empty() => {
                crate::gate::given::named_in_arguments(chat, true);
            }
            // The same chat file, for a chat with no daemon to hold its taint.
            [flag, chat] if flag == "--chat" && !chat.trim().is_empty() => {
                crate::gate::given::named_in_arguments(chat, false);
            }
            [flag, folder] if flag == "--bridge" && !folder.trim().is_empty() => {
                crate::gate::given::bridge_in_arguments(folder);
            }
            // In root's policy file (G4).
            [flag, file] if flag == "--layer" => crate::gate::given::layer_in_arguments(file),
            // The plugin whose launcher this is (`gate::real`).
            [flag, folder] if flag == "--gate-dir" => crate::gate::real::gate_dir(folder),
            _ => {
                let r = fail_closed(
                    agent,
                    "derm hook takes <agent> <event> [--run-chat <chat> | --chat <chat>] [--bridge <folder> | --layer <file>] [--gate-dir <folder>]",
                );
                let _ = std::io::stdout().write_all(r.stdout.as_bytes());
                let _ = std::io::stderr().write_all(r.stderr.as_bytes());
                return r.exit;
            }
        }
    }
    if before_a_call(event) {
        // A panic's own message can quote the tool input; the reply's
        // reason says what happened, so the hook prints only where.
        std::panic::set_hook(Box::new(|info| {
            let at = info
                .location()
                .map(|l| format!(" at {}:{}", l.file(), l.line()))
                .unwrap_or_default();
            let _ = writeln!(std::io::stderr(), "derm: panicked{at}");
        }));
    }
    let clock = Clock::start(limit::WORK, Some(WAITS));
    let run = || answer(agent, event, &mut std::io::stdin().lock());
    let reply = match event {
        "pre" | "before" => in_time(agent, clock, run),
        // The call has run.
        _ => run(),
    };
    say(&reply);
    reply.exit
}

/// The reply of `f` for one call of `agent`. When `clock` is over first, the
/// agent gets its own no and derm ends ([`limit`]).
fn in_time(agent: &str, clock: Clock, f: impl FnOnce() -> Reply) -> Reply {
    limit::or_end(clock, f, || {
        let r = fail_closed(agent, limit::OVER);
        say(&r);
        r.exit
    })
}

fn say(r: &Reply) {
    let _ = std::io::stdout().write_all(r.stdout.as_bytes());
    let _ = std::io::stderr().write_all(r.stderr.as_bytes());
}

/// The time an agent waits for its gate, less what the answer takes. derm
/// registers 120 seconds, of which an ask may wait 90.
const WAITS: Duration = Duration::from_secs(110);

#[cfg(test)]
fn a_short_time() -> Clock {
    Clock::start(Duration::from_millis(200), None)
}

/// The reply for one call, with stdin passed in (for tests).
pub fn answer(agent: &str, event: &str, stdin: &mut dyn std::io::Read) -> Reply {
    if agent.is_empty() {
        let mut r = fail_closed(agent, "no agent named");
        r.stderr.push_str(USAGE);
        r.stderr.push('\n');
        return r;
    }
    let Some((_, family, events)) = AGENTS.iter().find(|(a, _, _)| *a == agent) else {
        let shown: String = agent.chars().take(40).collect();
        return fail_closed(
            agent,
            &format!(
                "unknown agent {shown:?}: `derm hook` takes {}",
                agent_list()
            ),
        );
    };
    if !events.contains(&event) {
        let shown: String = event.chars().take(40).collect();
        return fail_closed(
            agent,
            &format!(
                "unknown event {shown:?} for {agent}: it takes {}",
                events.join(" or ")
            ),
        );
    }
    let family = *family;
    let mut run = || {
        #[cfg(test)]
        if PANIC_FOR_TEST.with(std::cell::Cell::get) {
            panic!("a panic forced by a test");
        }
        match family {
            Family::ClaudeFormat => claude_format::answer(agent, event, stdin),
            Family::Native => native::answer(agent, event, stdin),
        }
    };
    if !before_a_call(event) {
        return run();
    }
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
        Ok(reply) => reply,
        Err(_) => fail_closed(agent, PANICKED),
    }
}

/// The reason a call is blocked when derm's gate panicked on it.
pub const PANICKED: &str =
    "derm's gate panicked on this call (a bug in derm), so it blocks the call";

/// Where a panic is caught and answered with the agent's own deny
/// ([`fail_closed`]) instead of exit 101 (separate review 2, RV2-3): Codex
/// 0.167.2's `PreToolUse` blocks only on exit 0 with a block or exit 2 with
/// a reason on stderr, and runs the call on any other exit
/// (`codex-rs/hooks/src/events/pre_tool_use.rs:266-291` at `ce21072`).
/// The release profile unwinds (no `panic = "abort"` in `Cargo.toml`).
/// Separate review 3, RV3-3: also `claude-code pre` and `gemini before`,
/// where a panic exited 101 with its own message, which can quote the tool
/// input, on stderr; [`fail_closed`] is each one's deny there (exit 2 with
/// the reason on stderr, Gemini's `decision: "deny"` on stdout), the reply
/// derm already gives both for a bad call.
///
/// Every agent since: most of the others read an exit they do not know as
/// "go on" too (the table in `contracts/hook-dialects.md`), and
/// [`fail_closed`] is each one's own no.
fn before_a_call(event: &str) -> bool {
    matches!(event, "pre" | "before")
}

#[cfg(test)]
thread_local! {
    /// Test only: makes [`answer`] panic once the agent and event are read,
    /// standing in for a bug in a dialect (separate review 2, RV2-3).
    static PANIC_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn agent_list() -> String {
    AGENTS
        .iter()
        .map(|(a, _, _)| *a)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    /// Separate review 2, RV2-3: Codex 0.167.2 blocks a call only on exit 0
    /// with a block or exit 2 with a reason on stderr; any other exit,
    /// a panic's 101 among them, is `Failed` and the call runs
    /// (`hooks/src/events/pre_tool_use.rs:266-291` at `ce21072`). So a
    /// panic in `derm hook codex pre` is that exit 2, with a reason.
    #[test]
    fn m6_rv2_3_a_panic_in_derm_hook_codex_pre_blocks_the_call() {
        super::PANIC_FOR_TEST.with(|p| p.set(true));
        let input = br#"{"hook_event_name":"PreToolUse","tool_name":"apply_patch","tool_input":{"command":"x"}}"#;
        let r = super::answer("codex", "pre", &mut &input[..]);
        super::PANIC_FOR_TEST.with(|p| p.set(false));
        assert_eq!(r.exit, 2, "{r:?}");
        assert!(r.stdout.is_empty(), "{r:?}");
        assert!(r.stderr.starts_with("derm: "), "{r:?}");
        assert!(r.stderr.contains("panic"), "{r:?}");
        assert!(!r.stderr.contains("forced by a test"), "{r:?}");
    }

    /// Separate review 3, RV3-3: a panic in `derm hook claude-code pre` or
    /// `derm hook gemini before` exited 101 with the panic's message, which
    /// can quote the tool input, on stderr. Now it is the agent's own
    /// fail-closed deny (`fail_closed`: exit 2 with `derm: <reason>` on
    /// stderr), and the panic's message is not echoed.
    #[test]
    fn m6_rv3_3_a_panic_in_derm_hook_claude_code_pre_or_gemini_before_blocks_the_call() {
        let claude = br#"{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"x"}}"#;
        let gemini = br#"{"hook_event_name":"BeforeTool","tool_name":"read_file","tool_input":{"absolute_path":"x"}}"#;
        for (agent, event, input) in [
            ("claude-code", "pre", &claude[..]),
            ("gemini", "before", &gemini[..]),
        ] {
            super::PANIC_FOR_TEST.with(|p| p.set(true));
            let r = std::panic::catch_unwind(|| super::answer(agent, event, &mut &input[..]));
            super::PANIC_FOR_TEST.with(|p| p.set(false));
            let r = r.unwrap_or_else(|_| panic!("{agent} {event}: the panic was not caught"));
            assert_eq!(
                r,
                super::fail_closed(agent, super::PANICKED),
                "{agent} {event}"
            );
            assert_eq!(r.exit, 2, "{agent} {event}: {r:?}");
            assert!(r.stderr.starts_with("derm: "), "{r:?}");
            assert!(!r.stderr.contains("forced by a test"), "{r:?}");
            assert!(!r.stdout.contains("forced by a test"), "{r:?}");
        }
    }

    /// A panic in the gate ended derm with exit 101, which several agents take
    /// for "go on". Each agent gets the exit code and the words it reads as a
    /// no.
    #[test]
    fn a_panic_in_the_gate_of_any_agent_is_its_own_no() {
        let bad: Vec<String> = super::AGENTS
            .iter()
            .filter_map(|(agent, _, events)| {
                super::PANIC_FOR_TEST.with(|p| p.set(true));
                let r =
                    std::panic::catch_unwind(|| super::answer(agent, events[0], &mut &b"{}"[..]));
                super::PANIC_FOR_TEST.with(|p| p.set(false));
                let Ok(r) = r else {
                    return Some(format!("{agent}: not caught"));
                };
                let said: serde_json::Value = serde_json::from_str(&r.stdout).unwrap_or_default();
                let no = match *agent {
                    "gemini" => r.exit == 2 && said["decision"] == "deny",
                    "goose" => r.exit == 2 && said["decision"] == "block",
                    "cursor" => r.exit == 0 && said["permission"] == "deny",
                    "antigravity" | "mistral-vibe" | "hermes" => {
                        r.exit == 0 && said["decision"] == "deny"
                    }
                    "claude-code" | "codex" | "openclaude" | "qwen-code" | "droid"
                    | "command-code" | "kimi" | "auggie" | "copilot-cli" | "grok" | "crush"
                    | "kiro" => {
                        r.exit == 2 && r.stdout.is_empty() && r.stderr.starts_with("derm: ")
                    }
                    other => panic!("what does {other} read as a no?"),
                };
                let why = format!("{}{}", r.stdout, r.stderr);
                let named = why.contains("panicked") && !why.contains("forced by a test");
                (!no || !named).then(|| format!("{agent}: {r:?}"))
            })
            .collect();
        assert!(bad.is_empty(), "{bad:#?}");
    }

    /// Fix pass 9 (note BG section 1): a leading UTF-8 BOM, as Windows
    /// PowerShell 5.1 can put on a hook's stdin, is not a reason to deny.
    #[test]
    fn fp9_a_leading_bom_is_not_part_of_the_input() {
        let with = b"\xEF\xBB\xBF{\"hook_event_name\":\"PreToolUse\"}";
        assert!(super::claude_format::parse_input(with).is_ok());
        let read = super::native::read_stdin(&mut &with[..]).unwrap();
        assert!(read.starts_with('{'), "{read:?}");
        assert!(serde_json::from_str::<serde_json::Value>(&read).is_ok());
        // At most two, real or read as Windows-1252, and only at the start.
        assert_eq!(
            super::without_bom("\u{feff}\u{feff}\u{feff}x"),
            Ok("\u{feff}x")
        );
        assert_eq!(super::without_bom("\u{ef}\u{bb}\u{bf}\u{feff}{}"), Ok("{}"));
        assert_eq!(super::without_bom("x\u{feff}"), Ok("x\u{feff}"));
        assert_eq!(super::without_bom("\u{ef}\u{bb}x"), Ok("\u{ef}\u{bb}x"));
        // A real BOM with UTF-8 text after it is fine.
        assert_eq!(
            super::without_bom("\u{feff}{\"p\":\"Jos\u{e9}\"}"),
            Ok("{\"p\":\"Jos\u{e9}\"}")
        );
        // A garbled one with non-ASCII after it: the rest is garbled too.
        let garbled = b"\xC3\xAF\xC2\xBB\xC2\xBF{\"p\":\"C:\\\\Users\\\\Jos\xC3\x83\xC2\xA9\"}";
        assert_eq!(
            super::claude_format::parse_input(garbled).err(),
            Some(super::GARBLED_INPUT)
        );
        assert_eq!(
            super::native::read_stdin(&mut &garbled[..])
                .err()
                .as_deref(),
            Some(super::GARBLED_INPUT)
        );
        // The mangled one as bytes (UTF-8 of U+00EF U+00BB U+00BF).
        let mangled = b"\xC3\xAF\xC2\xBB\xC2\xBF{\"hook_event_name\":\"PreToolUse\"}";
        assert!(super::claude_format::parse_input(mangled).is_ok());
    }

    use super::*;

    /// The gate of `DERM_TEST_AGENT` at work on a call that does not end, in a
    /// process of its own.
    #[test]
    #[ignore = "started by the test after it"]
    fn a_call_that_does_not_end() {
        let agent = std::env::var("DERM_TEST_AGENT").unwrap();
        let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let r = in_time(&agent, a_short_time(), || {
            while std::time::Instant::now() < end {
                std::hint::spin_loop();
            }
            Reply {
                stdout: String::new(),
                stderr: String::new(),
                exit: 77,
            }
        });
        std::process::exit(i32::from(r.exit));
    }

    /// An agent waits for its hook for some time, and several then let the
    /// call run. derm answers before that, with the no each agent reads.
    #[test]
    fn a_call_that_takes_too_long_gets_the_agents_own_no() {
        let me = std::env::current_exe().unwrap();
        for (agent, _, _) in AGENTS {
            let out = std::process::Command::new(&me)
                .args(["--exact", "hook::tests::a_call_that_does_not_end"])
                .args(["--ignored", "--nocapture"])
                .env("DERM_TEST_AGENT", agent)
                .output()
                .unwrap();
            let want = fail_closed(
                agent,
                "derm's gate did not get through this call in time, so it blocks the call",
            );
            let said = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
            assert_eq!(out.status.code(), Some(i32::from(want.exit)), "{agent}");
            assert!(
                said(&out.stdout).contains(&want.stdout),
                "{agent}: {}",
                said(&out.stdout)
            );
            assert!(
                said(&out.stderr).contains(&want.stderr),
                "{agent}: {}",
                said(&out.stderr)
            );
        }
    }

    #[test]
    fn an_unknown_agent_or_event_is_a_deny() {
        let r = answer("frob", "pre", &mut std::io::empty());
        assert_eq!(r.exit, 2);
        assert!(r.stderr.starts_with("derm: unknown agent"));
        let r = answer("cursor", "post", &mut std::io::empty());
        assert_eq!(r.exit, 0);
        assert!(r.stdout.contains("\"permission\":\"deny\""));
    }

    #[test]
    fn the_fallback_matches_the_native_packages_table() {
        // packages/derm-hooks-native/bin/fallback.mjs at e29ce27.
        let r = fail_closed("crush", "x");
        assert_eq!(
            (r.stdout.as_str(), r.stderr.as_str(), r.exit),
            ("", "derm: x\n", 2)
        );
        let r = fail_closed("goose", "x");
        assert_eq!(
            r.stdout,
            "{\"decision\":\"block\",\"reason\":\"derm: x\"}\n"
        );
        assert_eq!(r.exit, 2);
    }

    /// Lane 5bB's request 1: Hermes's plugin runs `derm hook hermes`, whose
    /// reply is the old Node decider's (`hook/native/hermes.rs`), and
    /// `derm_gate.py` adds `derm: ` itself (`_block`, lines 52-54, 167-168).
    /// Recorded: `{"decision":"deny","reason":"unknown event other"}`
    /// (`decide.test.ts`, "anything it cannot read is a deny").
    #[test]
    fn hermes_fails_closed_in_the_deciders_own_shape() {
        let r = fail_closed("hermes", "unknown  event other");
        assert_eq!(
            (r.stdout.as_str(), r.stderr.as_str(), r.exit),
            (
                "{\"decision\":\"deny\",\"reason\":\"unknown event other\"}\n",
                "",
                0
            )
        );
    }
}
