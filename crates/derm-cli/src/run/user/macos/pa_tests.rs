//! G2b stage 3, lane P-A (refusals), on every system: Pi's refusals on a
//! macOS account chat (contract `goals/derm/G2-macos-accounts.md` v4,
//! decisions 24, 26 and 32, acceptance line 13; Pi design
//! `lane_3_g2b_pi_design.md` revision 4, sections 2.2, 2.3 and 3.3 (a)).
//! Red tests first, on `lane/g2b-e` `ccedba2a`: each test named for a change
//! fails there for the reason the design gives; each one named a guard
//! passes there and must keep passing. The green commit makes them pass
//! without changing what they assert (rules section 12).
//!
//! Pi is not in the readiness table yet (`off::GATED`; P-B puts it there in
//! a test build), so a Pi chat's `wrap` ends at "not ready" today. The word
//! refusals come before that check, as PA-1's driven refusals do, so these
//! tests read them through `wrap` with no daemon.
//!
//! Pi's words are as Pi 1.6.0 reads them (`@earendil-works/pi-coding-agent`
//! 1.6.0, npm tarball sha1 `c3503fe1…faf4`, `dist/cli/args.js`): `-e` and
//! `--extension` load code (`:156-158`); `-a`/`--approve` and
//! `--no-approve`/`-na` set one trust override, the last one wins
//! (`:229-234`); `--` ends options (`:24-33`) but a value option takes the
//! next word whatever it is (`args[++i]`, `:64-77`); `--mode rpc` is a
//! value option (`:41-56`).

use super::launch::{helper_profile, ProfileArgs};
use super::wire::{named_account_refusal, pi_line, wrap, Wrap};
use crate::run::plan::Plan;
use crate::run::user::accounts::Account;

const HOME: &str = "/private/var/lib/derm/agents/max";
const DIR: &str = "/private/var/lib/derm/agents/max/chats/c1";
/// Pi's program and store reader (`launch::HARNESSES`).
const PI: &str = "/usr/local/lib/derm/bin/pi";
const NODE: &str = "/usr/local/lib/derm/bin/node";
const PI_STORE: &str = "/private/var/lib/derm/agents/max/signin/pi";
const CLAUDE: &str = "/usr/local/lib/derm/bin/claude";
const CLAUDE_STORE: &str = "/private/var/lib/derm/agents/max/signin/claude-code";
const CODEX: &str = "/usr/local/lib/derm/bin/codex";
const CODEX_STORE: &str = "/private/var/lib/derm/agents/max/signin/codex";

/// `wrap` on a Pi plan whose own words are `words`, with no daemon, in a
/// test build: the refusal.
fn pi_wrap(words: &[&str]) -> String {
    let words: Vec<String> = words.iter().map(|w| w.to_string()).collect();
    let mut p = Plan {
        program: "pi".into(),
        args: words.clone(),
        env_set: vec![("DERM_HARNESS".into(), "pi".into())],
        ..Plan::default()
    };
    let account = Account {
        name: "derm-max".into(),
        uid: 47_611,
        subscription: "Max".into(),
        home: HOME.into(),
    };
    let w = Wrap {
        account: &account,
        chat: "c1",
        project: Some("0123456789abcdef"),
        person_home: "/nonexistent",
        daemon_socket: None,
        daemon_token: None,
        chat_token: None,
        policy: "/nonexistent/policy.json",
        own_prompt: false,
        words: &words,
        harness_args_at: Some(0),
        sign_in_sink: None,
        renewal: None,
        build: crate::agents::macos::off::Build {
            test: true,
            lifted: &[],
        },
    };
    let (code, why) = wrap(&mut p, &w).expect_err("a Pi chat does not start here");
    assert_eq!(code, 1, "{why}");
    why
}

/// The refusal a Pi chat gets today for not being ready (PA-13): what words
/// that are not refused reach.
const NOT_READY: &str = "macOS account chats are not ready for pi";

/// PI-2 (decision 24; PiD 2.2 (1) and (2)): `-e`, `--extension` and
/// `--extension=` are refused on a macOS account Pi chat in every word
/// position, past a `--` a value option takes as its value too, before the
/// readiness check, in Linux's words without "--ungated" (a macOS account
/// chat has none). On the base the words are never read: "not ready".
#[test]
fn g2b_pa_a_callers_pi_extension_is_refused_on_a_macos_account() {
    for line in [
        &["-e", "./y.ts"][..],
        &["--extension", "./y.ts"],
        &["--extension=./y.ts"],
        &["-p", "hi", "-e", "npm:x"],
        &["--model", "m", "--extension", "git:x"],
        &["-e", "builtin:x"],
        &["--append-system-prompt", "--", "-e", "./y.ts"],
        &["--", "-e", "x"],
        &["--mode", "rpc", "-e", "./y.ts"],
    ] {
        let why = pi_wrap(line);
        assert!(
            why.contains("loads another Pi extension"),
            "{line:?}: {why}"
        );
        assert!(why.contains("derm's gate"), "{line:?}: {why}");
        assert!(!why.contains(NOT_READY), "{line:?}: {why}");
        assert!(!why.contains("--ungated"), "{line:?}: {why}");
        assert!(
            why.ends_with("; not starting the harness"),
            "{line:?}: {why}"
        );
    }
}

/// PI-2 (3) (decision 24; PiD 2.2 (3)): `-a`/`--approve` is refused on a
/// macOS account Pi chat wherever it stands, past a value option's `--`
/// too, and after a `--no-approve` (Pi's last trust word wins), with
/// Linux's words (`pi_trust_args`), before the readiness check.
#[test]
fn g2b_pa_pis_approve_is_refused_on_a_macos_account() {
    for (line, word) in [
        (&["-a"][..], "-a"),
        (&["--approve"], "--approve"),
        (&["-p", "hi", "-a"], "-a"),
        (&["--append-system-prompt", "--", "--approve"], "--approve"),
        (&["--no-approve", "-a"], "-a"),
        (&["--mode", "rpc", "--approve"], "--approve"),
    ] {
        let why = pi_wrap(line);
        assert!(
            why.starts_with(&format!(
                "derm run: {word} would have Pi read this project's own"
            )),
            "{line:?}: {why}"
        );
        assert!(why.contains("--no-approve"), "{line:?}: {why}");
        assert!(!why.contains(NOT_READY), "{line:?}: {why}");
        assert!(
            why.ends_with("; not starting the harness"),
            "{line:?}: {why}"
        );
    }
}

/// Guard (passes on the base, and must after): words that load no code and
/// trust nothing are not refused by P-A's words, and go on to the next
/// refusal. PI-8 (decision 32; PiD 2.3's last row): a driven Pi (`--mode
/// rpc`) is allowed as on Linux, where Pi is never "driven" for derm's
/// refusals (`codex_words::driven`); its `rpc-client` record is derm-pi's
/// (P-E). Linux's `pi_words` guard list, plus `--no-approve` and `-na`.
#[test]
fn g2b_pa_guard_other_pi_words_and_a_driven_pi_go_on() {
    for line in [
        &[][..],
        &["-p", "hi"],
        &["--mode", "rpc"],
        &["--mode", "json", "-p", "hi"],
        &["--no-extensions"],
        &["--no-approve"],
        &["-na"],
        &[
            "--skill",
            "s.md",
            "--prompt-template",
            "t.md",
            "--theme",
            "t.json",
        ],
        &["--append-system-prompt", "be brief"],
        &["--model", "m", "fix the -e flag"],
        &["-p", "approve it with -a later"],
    ] {
        let why = pi_wrap(line);
        assert!(why.contains(NOT_READY), "{line:?}: {why}");
    }
}

/// `derm run`'s own refusal of a chat that names `--account` (review H1):
/// what `run_io` calls on macOS once its words are read, before the
/// account and before `wrap`, in a test build. `Ok` when it lets the chat
/// go on (to `wrap`).
fn pi_named(harness: &str, words: &[&str], named: bool) -> Result<(), (u8, String)> {
    let words: Vec<String> = words.iter().map(|w| w.to_string()).collect();
    named_account_refusal(
        &crate::agents::macos::off::Build {
            test: true,
            lifted: &[],
        },
        harness,
        &words,
        named,
    )
}

/// Fix round 1, review H1: in a real `derm run pi --account <slug>`,
/// `off::harness_refusal` ("not ready for pi") ran before `wrap`, so the
/// person's Pi words were never read for a chat that names its account.
/// `derm run`'s own step reads them first, with the same text `wrap` gives.
/// On `6c8455b7` every line here reads "not ready for pi" and names no word.
#[test]
fn g2b_pa_derm_run_reads_pis_words_before_not_ready_for_a_named_account() {
    for line in [
        &["-e", "./y.ts"][..],
        &["--extension", "./y.ts"],
        &["--extension=./y.ts"],
        &["-p", "hi", "-e", "npm:x"],
        &["--model", "m", "--extension", "git:x"],
        &["--append-system-prompt", "--", "-e", "./y.ts"],
        &["--", "-e", "x"],
        &["--mode", "rpc", "-e", "./y.ts"],
        &["-a"],
        &["--append-system-prompt", "--", "--approve"],
        &["--no-approve", "-a"],
    ] {
        let (code, why) = pi_named("pi", line, true).expect_err("refused");
        assert_eq!(code, 1, "{line:?}: {why}");
        assert!(!why.contains(NOT_READY), "{line:?}: {why}");
        assert!(!why.contains("--ungated"), "{line:?}: {why}");
        // The very text `wrap` gives a chat whose account is the default.
        assert_eq!(why, pi_wrap(line), "{line:?}");
    }
}

/// Guards for the fix: words that are not refused still reach "not ready
/// for pi" in `derm run` (PI-8's driven Pi among them); a chat that does not
/// name its account is left to `wrap` (no word read here); Claude Code and
/// Codex, which a test build opens, go on as before.
#[test]
fn g2b_pa_guard_derm_run_named_account_order() {
    for line in [
        &[][..],
        &["-p", "hi"],
        &["--mode", "rpc"],
        &["--no-extensions"],
        &["--model", "m", "fix the -e flag"],
    ] {
        let (code, why) = pi_named("pi", line, true).expect_err("not ready");
        assert_eq!(code, 1, "{line:?}: {why}");
        assert!(why.contains(NOT_READY), "{line:?}: {why}");
    }
    assert_eq!(pi_named("pi", &["-e", "./y.ts"], false), Ok(()));
    for h in ["claude-code", "codex"] {
        assert_eq!(pi_named(h, &["-e", "./y.ts", "-a"], true), Ok(()), "{h}");
    }
}

/// PI-2 (3) (decision 24 and 38's "Pi --no-approve"; PiD 2.2 (3)): derm puts
/// `--no-approve` on a macOS account Pi chat's own line once, before the
/// person's own words (so a `--` of theirs cannot make it a message), as
/// Linux's `place_gate_args` does.
#[test]
fn g2b_pa_a_macos_pi_line_gets_no_approve_before_the_persons_words() {
    let s = |l: &[&str]| -> Vec<String> { l.iter().map(|w| w.to_string()).collect() };
    let mut args = s(&["-p", "hi"]);
    pi_line(&mut args, Some(0));
    assert_eq!(args, s(&["--no-approve", "-p", "hi"]));
    let mut args = s(&["--x", "--", "-p"]);
    pi_line(&mut args, Some(1));
    assert_eq!(args, s(&["--x", "--no-approve", "--", "-p"]));
    let mut args: Vec<String> = Vec::new();
    pi_line(&mut args, None);
    assert_eq!(args, s(&["--no-approve"]));
}

/// The PA-16 line, L-A's form (`seatbelt::store_gates`): only
/// `sandbox-exec` or the program itself may run `reader`.
fn self_exempt(reader: &str) -> String {
    format!(
        "(deny process-exec (require-all (literal \"{reader}\") (require-not (process-path \"/usr/bin/sandbox-exec\")) (require-not (process-path \"{reader}\"))))"
    )
}

/// PA-16 strict (PI-4 (i), decision 26; PiD 3.2 and 3.3 (a)): only
/// `sandbox-exec` may run Pi's store reader. No self-exemption: with it,
/// Pi's own node can start a child node that reads Pi's store (PiD 3.2, the
/// probe's "L-A's line" row). After every allow, the one exec rule of its
/// kind. On the base Pi's profile holds L-A's self-exempt line.
#[test]
fn g2b_pa_pa16_is_strict_for_pi() {
    let text = helper_profile("c1", DIR, HOME, PI_STORE, PI, &ProfileArgs::default()).unwrap();
    let strict = format!(
        "(deny process-exec (require-all (literal \"{NODE}\") (require-not (process-path \"/usr/bin/sandbox-exec\"))))"
    );
    let at = text.find(&strict).unwrap_or_else(|| panic!("{text}"));
    let last_allow = text.rfind("(allow").unwrap();
    assert!(at > last_allow, "{text}");
    assert!(!text.contains(&self_exempt(NODE)), "{text}");
    assert_eq!(
        text.matches("(deny process-exec (require-all").count(),
        1,
        "{text}"
    );
    // The store gate itself is unchanged.
    assert!(
        text.contains(&format!(
            "(deny file-read* file-write* (require-all (subpath \"{PI_STORE}\") (require-not (process-path \"{NODE}\"))))"
        )),
        "{text}"
    );
}

/// Guard: Claude Code's and Codex's profiles keep L-A's line, self-exempt
/// (Claude Code's Grep and Glob run its own program as `rg`, PR-14b).
#[test]
fn g2b_pa_guard_pa16_stays_self_exempt_for_claude_code_and_codex() {
    for (harness, store) in [(CLAUDE, CLAUDE_STORE), (CODEX, CODEX_STORE)] {
        let text =
            helper_profile("c1", DIR, HOME, store, harness, &ProfileArgs::default()).unwrap();
        assert!(text.contains(&self_exempt(harness)), "{text}");
    }
}
