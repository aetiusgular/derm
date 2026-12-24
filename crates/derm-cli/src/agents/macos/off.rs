//! macOS agent accounts are off (Tony's C18 (b), 6 Dec 2026) but for the
//! stages G2b's lift opens ([`LIFTED`], Tony's yes, line 10; none yet) and
//! a test build (`macos-accounts-test`). Decided when derm is built: no
//! flag, variable or setting opens them. The readiness table (PA-13) is
//! [`Build`]. What reads or removes an account stays: `derm agents
//! list|status|check|logout`, the undo, and the root helper's `--present`,
//! `--sweep-only` and sign-out.

#[cfg(all(feature = "macos-accounts-test", not(debug_assertions)))]
compile_error!("macos-accounts-test is for tests: a release build never has it");

/// This build is a test build, with macOS accounts on.
pub(crate) const TEST_BUILD: bool = cfg!(feature = "macos-accounts-test");
/// What `derm --version` adds in a test build.
pub(crate) const VERSION_SUFFIX: &str = if TEST_BUILD {
    " macos-accounts-test (for tests, not a release)"
} else {
    ""
};
/// The refusal.
pub(crate) const NOT_READY: &str = "macOS agent accounts are not ready (goal G2); Linux is";
/// `derm agents macos-accounts-test`: what `install.sh` asks the derm it is
/// given before it changes anything. A test build prints the verb.
pub(crate) const ASK: &str = "macos-accounts-test";

/// G2b PA-13 (decisions 15 and 16, L1 v5): every harness with a macOS
/// account stage, by stage number. Stage 1 is Claude Code; stage 2 Codex,
/// after the launch; stage 3 Pi, its own lift on its own yes, after its own
/// acceptance (G2b lines 11 to 18). Each stage lifts on its own yes, and the
/// numbers are not an order: G2b v5 may lift stage 3 before stage 2.
pub(crate) const STAGES: [(&str, u8); 3] = [("claude-code", 1), ("codex", 2), ("pi", 3)];

/// The harnesses derm's gate runs for in a macOS account chat (G2b PA-13's
/// readiness table): Claude Code, by derm's `--settings` block, and Codex,
/// by derm's hooks on its own command line. An allowlist: a harness that is
/// not here refuses in every build, a test build and a lifted one too,
/// until it has a gate (Pi: stage 3's lanes).
pub(crate) const GATED: [&str; 2] = ["claude-code", "codex"];

/// **The lift** (G2b acceptance line 10, class C: Tony's yes, one stage at a
/// time). The harnesses whose macOS account chats a default build starts,
/// signs in and makes accounts for. Empty: macOS agent accounts are off in
/// every default build. Stage 1's lift is `&["claude-code"]`, in a commit of
/// its own after Tony's yes, which also changes what
/// `packaging/macos-accounts-lift.test.ts` ties to this line (the not-ready
/// texts and the release notes) and `TONYS_YES` in
/// `run/user/macos/le_tests.rs`. Stage 1 does not lift before G2b line 8's
/// end eval, lines 1 to 4, 7 and 19, and M13 green on both images.
pub(crate) const LIFTED: &[&str] = &[];

/// What a build opens: a test build (`macos-accounts-test`), or a default
/// build with its lifted stages. [`THIS`] is this build; the tests make the
/// others.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Build<'a> {
    pub(crate) test: bool,
    pub(crate) lifted: &'a [&'a str],
}

/// This build.
pub(crate) const THIS: Build<'static> = Build {
    test: TEST_BUILD,
    lifted: LIFTED,
};

/// `harness`'s stage (G2b PA-13), if it has one.
pub(crate) fn stage(harness: &str) -> Option<u8> {
    STAGES.iter().find(|(h, _)| *h == harness).map(|(_, s)| *s)
}

impl Build<'_> {
    /// Whether a macOS account chat of `harness` starts, and `harness`
    /// signs in, in this build: derm gates it there ([`GATED`]), and this is
    /// a test build or the build lifts its stage.
    pub(crate) fn opens(&self, harness: &str) -> bool {
        GATED.contains(&harness) && (self.test || self.lifted.contains(&harness))
    }

    /// Whether this build makes, installs and offers an account at all: it
    /// opens some harness.
    pub(crate) fn any(&self) -> bool {
        STAGES.iter().any(|(h, _)| self.opens(h))
    }

    /// The refusal for a chat or a sign-in of `harness` this build does
    /// not open: [`NOT_READY`], then why, naming its stage.
    pub(crate) fn not_ready(&self, harness: &str) -> String {
        match (stage(harness), GATED.contains(&harness)) {
            (Some(n), true) => {
                format!("{NOT_READY}. {harness} is G2b stage {n}, which this build has not lifted")
            }
            (Some(n), false) => format!(
                "{NOT_READY}. macOS account chats are not ready for {harness}: it is G2b stage \
                 {n}, its own lift, and derm has no gate for it there yet, so its tool calls \
                 would run unchecked. They are ready on Linux"
            ),
            (None, _) => format!(
                "{NOT_READY}. macOS account chats are not ready for {harness}: derm has no gate \
                 for it there. They are ready on Linux"
            ),
        }
    }

    /// `derm agents macos-ready`: the readiness table, a line per stage,
    /// `<harness>: stage <n>, on|off (<why>)`.
    pub(crate) fn table(&self) -> String {
        let mut out = String::from(
            "# macOS agent accounts in this build, by G2b stage (each lifts on its own yes)\n",
        );
        for (h, n) in STAGES {
            let why = if !GATED.contains(&h) {
                "derm has no gate for it in a macOS account chat yet"
            } else if self.test {
                "a test build"
            } else if self.lifted.contains(&h) {
                "lifted"
            } else {
                "not lifted in this build"
            };
            let state = if self.opens(h) { "on" } else { "off" };
            out.push_str(&format!("{h}: stage {n}, {state} ({why})\n"));
        }
        out
    }
}

/// `derm agents login`'s harness word: the first word after `login` that is
/// not `--account` or its value.
fn login_harness(rest: &[String]) -> Option<&str> {
    let mut words = rest.iter();
    while let Some(w) = words.next() {
        if w == "--account" {
            words.next();
        } else if !w.starts_with("--account=") {
            return Some(w);
        }
    }
    None
}

/// `derm agents <args>` on macOS: the refusal before anything runs, if
/// this build does not open what the words ask for. `add`,
/// `macos-install` and `macos-harness-take` need a build that opens some
/// harness; `login` needs one that opens the harness it names (a word that
/// names no harness derm knows goes on to `login`'s own refusal, or is
/// refused here in a build that opens none). Every other verb stays on.
pub(crate) fn agents_refusal(b: &Build<'_>, args: &[String]) -> Option<String> {
    let first = args.first().map(String::as_str);
    if first == Some("login") {
        if let Some(h) = login_harness(&args[1..]) {
            if stage(h).is_some() {
                return (!b.opens(h)).then(|| b.not_ready(h));
            }
        }
    }
    (!b.any() && verb(first)).then(|| NOT_READY.to_string())
}

/// `derm run <argv>` on macOS, before anything else but help: the refusal
/// of an account chat (`--account`, in any spelling) when this build opens
/// none.
pub(crate) fn run_refusal(b: &Build<'_>, argv: &[String]) -> Option<String> {
    (!b.any() && named(argv)).then(|| format!("{NOT_READY}; not starting the harness"))
}

/// `derm run`, once its words are read: the refusal of a chat that names
/// an account (`named`) for a harness this build does not open, in a build
/// that opens some ([`run_refusal`] refused the rest already). A chat that
/// takes its account from `agents.default` is held by `wire::wrap`'s table
/// check.
pub(crate) fn harness_refusal(b: &Build<'_>, harness: &str, named: bool) -> Option<String> {
    (named && !b.opens(harness))
        .then(|| format!("{}; not starting the harness", b.not_ready(harness)))
}

/// The `derm agents` verbs that make an account or sign one in, and the
/// installer's root-only copy of a harness (G2a line 4, review E2).
pub(crate) fn verb(verb: Option<&str>) -> bool {
    matches!(
        verb,
        Some("add" | "login" | "macos-install" | "macos-harness-take")
    )
}

/// `derm run`'s own words name an account, in any spelling, whatever else
/// they say (the harness's words after `--` are not derm's).
pub(crate) fn named(argv: &[String]) -> bool {
    argv.iter()
        .take_while(|a| *a != "--")
        .any(|a| a == "--account" || a.starts_with("--account="))
}

/// `derm run --boundary none` with no `--account`: whether this Mac still
/// says the chat is an account's, so that it must not run as the person
/// instead: `agents.default` names one, it cannot be read, or accounts are
/// set up (or their file cannot be read). With no account here, a settings
/// file that cannot be read is the whole reason, so the refusal says how to
/// mend it and nothing of accounts to remove.
pub(crate) fn chat(
    default: Option<&str>,
    unread: Option<&str>,
    accounts: Result<usize, &str>,
) -> Result<(), String> {
    if let (None, Some(why), Ok(0)) = (default, unread, accounts) {
        return Err(format!(
            "{why}. derm starts no chat without a boundary while derm cannot tell whether that file \
             names an agent account for it. Mend the file, or move it away to go without its \
             settings, and start the chat again, or say DERM_RUN_AS=you to run it as you all the \
             same; not starting the harness"
        ));
    }
    let why = match (default, unread, accounts) {
        (Some(slug), _, _) => format!("agents.default in ~/.derm/settings.json names {slug:?}"),
        (_, Some(why), _) => format!("{why}, so derm cannot tell whether it names an account"),
        (_, _, Err(why)) => why.to_string(),
        (_, _, Ok(0)) => return Ok(()),
        (_, _, Ok(n)) => format!("{n} agent account(s) are set up here"),
    };
    Err(format!(
        "{NOT_READY}. {why}, and derm does not run that chat as you instead. Remove what names \
         the account (sudo /usr/local/lib/derm/agent-user/uninstall.sh --account <slug>), or say \
         DERM_RUN_AS=you; not starting the harness"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Red first: a settings file derm cannot read, on a Mac with no agent
    /// account, still starts nothing, and the refusal says what is wrong
    /// with the file and how to mend it, not how to remove an account that
    /// nobody set up. One with accounts keeps their words.
    #[test]
    fn an_unreadable_settings_file_refuses_with_how_to_mend_it() {
        let dir = std::env::temp_dir().join(format!("derm-off-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("settings.json");
        let refusal = |text: &str, accounts: Result<usize, &str>| {
            std::fs::write(&file, text).unwrap();
            let (default, unread) = crate::run::user::accounts::default_from(&file);
            chat(default.as_deref(), unread.as_deref(), accounts).unwrap_err()
        };
        for (text, says) in [
            (r#"{"tap": {"on": false}}"#, "add \"version\": 1,"),
            (r#"{"version": 1, "tapp": {}}"#, "tapp"),
            ("{", "is not JSON"),
            ("{}", "{\"version\": 1}"),
            ("", "{\"version\": 1}"),
        ] {
            let why = refusal(text, Ok(0));
            assert!(
                why.contains(&file.display().to_string()) && why.contains(says),
                "{why}"
            );
            assert!(why.contains("not starting the harness"), "{why}");
            // A chat under srt starts, and so does one with DERM_RUN_AS=you.
            assert!(
                why.contains("no chat without a boundary") && why.contains("DERM_RUN_AS=you"),
                "{why}"
            );
            for not in [NOT_READY, "uninstall", "Remove what names"] {
                assert!(!why.contains(not), "{not}: {why}");
            }
            let with = refusal(text, Ok(1));
            assert!(
                with.starts_with(NOT_READY) && with.contains(says) && with.contains("uninstall.sh"),
                "{with}"
            );
        }
        // Mended, it starts.
        std::fs::write(&file, r#"{"version": 1, "tap": {"on": false}}"#).unwrap();
        let (default, unread) = crate::run::user::accounts::default_from(&file);
        assert_eq!(chat(default.as_deref(), unread.as_deref(), Ok(0)), Ok(()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn c18_every_spelling_of_an_account_chat_is_seen_and_none_runs_as_the_person() {
        let s = |w: &[&str]| w.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(named(&s(&["claude-code", "--account", "m"])));
        assert!(named(&s(&["--account=m", "pi", "--boundary", "srt"])));
        assert!(named(&s(&["pi", "--account"])));
        assert!(!named(&s(&[
            "pi",
            "--boundary",
            "none",
            "--",
            "--account",
            "m"
        ])));
        assert_eq!(chat(None, None, Ok(0)), Ok(()));
        for r in [
            chat(Some("m"), None, Ok(0)),
            chat(None, Some("settings.json is not JSON"), Ok(1)),
            chat(None, None, Ok(1)),
            chat(None, None, Err("agents.json is a link")),
        ] {
            assert!(r.unwrap_err().starts_with(NOT_READY));
        }
        for v in ["add", "login", "macos-install"] {
            assert!(verb(Some(v)));
        }
        for v in [
            "list",
            "status",
            "check",
            "logout",
            "macos-uninstall",
            "macos-probe",
        ] {
            assert!(!verb(Some(v)));
        }
    }
}
