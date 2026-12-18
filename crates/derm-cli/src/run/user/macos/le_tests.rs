//! G2b lane L-E, the lift's machinery (contract `goals/derm/G2-macos-accounts.md`
//! v5: PA-13 to PA-15, PA-17's check and acceptance line 10; design
//! `lane_3_g2b_design.md` sections 3.5 and 6). Red tests first: written on
//! `lane/g2b-f` `af9830d`, where each test named for a change fails by its
//! assertion (the red commit's seams keep the base's behaviour), and each
//! one named a guard passes.
//!
//! The lift itself is Tony's (class C): `off::LIFTED` stays empty on this
//! branch. These tests hold every build the lift can make, a default build
//! with each list of lifted stages and a test build, to one readiness table
//! (PA-13): a macOS account chat starts, and a harness signs in, only for a
//! harness that derm gates there and that this build lifts (or a test
//! build); Pi is refused in every build until its own stage 3.

use super::helper::{off_refusal, parse_args};
use super::wire::{ready_in, wrap, Wrap};
use crate::agents::macos::off::{self, Build, GATED, LIFTED, STAGES};
use crate::run::plan::Plan;
use crate::run::user::accounts::Account;

const HOME: &str = "/private/var/lib/derm/agents/max";
const DIR: &str = "/private/var/lib/derm/agents/max/chats/c1";
/// The chat's HOME (G2a line 5; G2b decision 40 (b): write-denied).
const PHOME: &str = "/private/var/lib/derm/agents/max/projects/0123456789abcdef/home";
const WORK: &str = "/private/var/lib/derm/agents/max/projects/0123456789abcdef/work";
const CFG: &str = "/private/var/lib/derm/agents/max/projects/0123456789abcdef/.claude";
const CACHE: &str = "/private/var/lib/derm/agents/max/projects/0123456789abcdef/cache";
const CODEX_HOME: &str = "/private/var/lib/derm/agents/max/projects/0123456789abcdef/codex";
const PLAN: &str = "/Users/p/.local/state/derm/plans/c1";

/// Tony's yes for the lift (G2b line 10), as this branch has it: none. The
/// lift commit changes this line with `off::LIFTED`, and nothing else does.
const TONYS_YES: &[&str] = &[];

/// Every list of lifted stages a default build can carry: none, each of
/// Tony's two yeses alone and together, and one that names Pi, which must
/// not open it (Pi has no gate on macOS yet).
const LIFTS: [&[&str]; 5] = [
    &[],
    &["claude-code"],
    &["codex"],
    &["claude-code", "codex"],
    &["claude-code", "codex", "pi"],
];

fn s(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| w.to_string()).collect()
}

fn acct() -> Account {
    Account {
        name: "derm-max".into(),
        uid: 47_611,
        subscription: "Max".into(),
        home: HOME.into(),
    }
}

/// The root copy of `id` (`launch::HARNESSES`).
fn program(id: &str) -> &'static str {
    super::launch::HARNESSES
        .iter()
        .find(|(_, h, _)| *h == id)
        .map(|(p, _, _)| *p)
        .expect("a harness derm installs")
}

/// `wrap` in build `b` on a plan of harness `id`, with no daemon: its
/// refusal (a start the table admits gets as far as "start the daemon").
fn wrapped(b: Build<'static>, id: &str) -> String {
    let mut p = Plan {
        env_set: vec![("DERM_HARNESS".into(), id.into())],
        ..Plan::default()
    };
    let account = acct();
    let w = Wrap {
        account: &account,
        chat: "c1",
        project: None,
        person_home: "/nonexistent",
        daemon_socket: None,
        daemon_token: None,
        chat_token: None,
        policy: "/nonexistent/policy.json",
        own_prompt: false,
        words: &[],
        harness_args_at: Some(0),
        sign_in_sink: None,
        renewal: None,
        build: b,
    };
    let (code, why) = wrap(&mut p, &w).expect_err("no daemon: wrap refuses");
    assert_eq!(code, 1, "{why}");
    why
}

/// The helper's chat-start line for harness `id`, as `derm run` writes it
/// (`helper_argv`), after the helper's own name.
fn chat_line(id: &str) -> Vec<String> {
    let args = s(&["-p", "hi"]);
    let mut roots = vec![WORK.to_string(), CFG.to_string(), CACHE.to_string()];
    if id == "codex" {
        roots.push(CODEX_HOME.to_string());
    }
    let spec = super::LaunchSpec {
        account: "derm-max",
        home: HOME,
        chat: "c1",
        chat_dir: DIR,
        helper: "/usr/local/lib/derm/bin/derm-macos-account",
        harness: program(id),
        harness_args: &args,
        profile: super::ProfileArgs {
            write_roots: &roots,
            deny_read: &[],
            ports: &[41011],
            bridge: None,
        },
    };
    let store = format!("{HOME}/signin/{id}");
    let line = super::helper_argv(&spec, PLAN, &store, false).expect("the start line");
    assert_eq!(&line[..3], ["/usr/bin/sudo", "-n", "--"]);
    line[4..].to_vec()
}

/// The helper's sign-in (`out` false) or sign-out (`out` true) line for
/// harness `id`, lane B3's own (`signin::login_argv`).
fn sign_line(id: &str, out: bool) -> Vec<String> {
    use crate::agents::registry::Account as RegAccount;
    let h = crate::agents::harness::find(id).expect("a harness with a sign-in");
    let a = RegAccount {
        slug: "max".into(),
        name: "derm-max".into(),
        uid: 47_611,
        subscription: "Max".into(),
        home: HOME.into(),
    };
    let words: Vec<&str> = if out {
        h.logout.to_vec()
    } else {
        h.argv[1..].to_vec()
    };
    let line = crate::agents::macos::signin::login_argv(&crate::agents::macos::signin::LoginSpec {
        account: &a,
        harness: h,
        program: program(id),
        words: &words,
        plan: PLAN,
    })
    .expect("lane B3's line");
    assert_eq!(&line[..3], ["/usr/bin/sudo", "-n", "--"]);
    line[4..].to_vec()
}

/// PA-13, the default build: account creation, the installer, `login` and
/// the chat start open only for the harnesses the build lifts, and every
/// other harness is refused with its stage named, at `derm run`, at `derm
/// agents` and at the root helper (which the person's sudoers rule can run
/// directly). On the base a default build reads no lift: it opens nothing,
/// whatever is listed.
#[test]
fn g2b_e_a_default_build_starts_only_the_listed_harnesses() {
    for lifted in LIFTS {
        let b = Build {
            test: false,
            lifted,
        };
        let opened: Vec<&str> = STAGES
            .iter()
            .map(|(h, _)| *h)
            .filter(|h| lifted.contains(h) && *h != "pi")
            .collect();
        let any = !opened.is_empty();
        assert_eq!(b.any(), any, "{lifted:?}");
        for (h, n) in STAGES {
            let want = opened.contains(&h);
            let at = format!("{lifted:?}, {h}");
            assert_eq!(b.opens(h), want, "{at}");
            // derm run: the chat start.
            let why = wrapped(b, h);
            if want {
                assert!(why.contains("start the daemon"), "{at}: {why}");
            } else {
                assert!(
                    why.contains(off::NOT_READY) && why.contains(&format!("stage {n}")),
                    "{at}: {why}"
                );
            }
            assert_eq!(ready_in(&b, h, &[], &[]).is_ok(), want, "{at}");
            // The root helper: the chat start.
            let r = off_refusal(&b, &chat_line(h));
            if want {
                assert_eq!(r, None, "{at}");
            } else {
                let r = r.unwrap_or_default();
                assert!(
                    r.starts_with("derm-macos-account: refused: ") && r.contains(off::NOT_READY),
                    "{at}: {r}"
                );
                if any {
                    assert!(r.contains(&format!("stage {n}")), "{at}: {r}");
                }
            }
            // derm agents login, and the helper's sign-in; a sign-out stays
            // on in every build.
            let login = off::agents_refusal(&b, &s(&["login", h, "--account", "max"]));
            assert_eq!(login.is_none(), want, "{at}: {login:?}");
            if crate::agents::harness::find(h).is_some() {
                assert_eq!(
                    off_refusal(&b, &sign_line(h, false)).is_none(),
                    want,
                    "{at}"
                );
                assert_eq!(off_refusal(&b, &sign_line(h, true)), None, "{at}: sign-out");
            }
            // The table `derm agents macos-ready` prints.
            let line = format!("{h}: stage {n}, {}", if want { "on" } else { "off" });
            assert!(
                b.table().lines().any(|l| l.starts_with(&line)),
                "{at}: {}",
                b.table()
            );
        }
        // What makes or offers an account opens with any stage, or none.
        for words in [
            &["add", "max", "--subscription", "Max"][..],
            &["macos-install", "--account", "max", "--subscription", "Max"],
            &["macos-harness-take", "claude", "binary", "/a", "/b"],
        ] {
            assert_eq!(
                off::agents_refusal(&b, &s(words)).is_none(),
                any,
                "{lifted:?}, {words:?}"
            );
        }
        assert_eq!(
            off::run_refusal(&b, &s(&["claude-code", "--account", "max"])).is_none(),
            any,
            "{lifted:?}"
        );
        // What reads or removes an account stays on in every build.
        for words in [&["list"][..], &["status"], &["check"], &["logout", "codex"]] {
            assert_eq!(off::agents_refusal(&b, &s(words)), None, "{words:?}");
        }
    }
}

/// PA-13 (v2: Pi is stage 3, its own lift on its own yes): Pi is refused on
/// a macOS account in every build, a test build and every lifted one, even
/// one whose list names it, at `derm run`, at `derm agents login` and at the
/// root helper, with its stage named. On the base a test build's helper
/// starts a Pi chat's steps (it reads no table), and nothing names stage 3.
#[test]
fn g2b_e_pi_is_refused_on_a_macos_account_in_every_build() {
    for test in [false, true] {
        for lifted in LIFTS {
            let b = Build { test, lifted };
            let at = format!("test {test}, {lifted:?}");
            assert!(!b.opens("pi"), "{at}");
            let why = wrapped(b, "pi");
            assert!(
                why.contains("stage 3") && !why.contains("start the daemon"),
                "{at}: {why}"
            );
            let r = off_refusal(&b, &chat_line("pi")).unwrap_or_default();
            assert!(
                r.starts_with("derm-macos-account: refused: ") && r.contains(off::NOT_READY),
                "{at}: {r}"
            );
            if b.any() {
                assert!(r.contains("stage 3"), "{at}: {r}");
            }
            let login = off::agents_refusal(&b, &s(&["login", "pi", "--account", "max"]))
                .unwrap_or_default();
            assert!(login.contains("stage 3"), "{at}: {login}");
            assert!(
                b.table().lines().any(|l| l.starts_with("pi: stage 3, off")),
                "{at}: {}",
                b.table()
            );
        }
    }
    assert!(!off::THIS.opens("pi"));
    assert!(!GATED.contains(&"pi"));
}

/// Guard: the lift is one line, `off::LIFTED`, and it is off until Tony's
/// yes (G2b line 10): the lift commit changes `LIFTED` and `TONYS_YES`
/// together, so no other change can lift a stage unseen. Every lifted
/// harness has a stage and derm's gate, once.
#[test]
fn g2b_e_the_lift_is_one_line_and_off_until_tonys_yes() {
    assert_eq!(
        LIFTED, TONYS_YES,
        "the lift is Tony's (G2b line 10, class C); change TONYS_YES only in the lift's commit"
    );
    for (i, h) in LIFTED.iter().enumerate() {
        assert!(off::stage(h).is_some() && GATED.contains(h), "{h}");
        assert!(!LIFTED[i + 1..].contains(h), "{h} twice");
    }
    assert_eq!(off::THIS.test, off::TEST_BUILD);
    assert_eq!(off::THIS.lifted, LIFTED);
    for h in GATED {
        assert!(off::stage(h).is_some(), "{h}");
    }
}

/// Guard, PA-17's check (design 3.5; G2b v4 decision 40): a macOS account
/// chat writes neither the account's home nor its own `HOME`, so nothing in
/// `HOME` carries across projects or chats. The helper takes only the
/// project's own folders as write roots. This is the argument layer only
/// (`parse_args`); the profile's own write deny on the account home is
/// `launch.rs`'s tests' (review A L-4).
#[test]
fn g2b_e_pa_17_a_chat_never_writes_the_account_home_or_its_home() {
    let ok = chat_line("claude-code");
    let a = parse_args(&ok).expect("the start line parses");
    for w in &a.write_roots {
        assert!(
            w != HOME && w != PHOME && !PHOME.starts_with(&format!("{w}/")),
            "{w}"
        );
    }
    for bad in [HOME, PHOME, "/private/var/lib/derm/agents/max/projects"] {
        let mut line = ok.clone();
        let i = line.iter().position(|w| w == CACHE).expect("a write root");
        line[i] = bad.to_string();
        let why = parse_args(&line).expect_err("refused");
        assert!(
            why.contains(&format!("{bad:?}")),
            "{bad} as a write root: {why}"
        );
    }
}
