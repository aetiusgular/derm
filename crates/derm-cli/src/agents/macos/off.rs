//! macOS agent accounts are off (Tony's C18 (b), 6 Dec 2026: "macOS account
//! chats refuse at start and in the installer with 'not ready'"; goal G2
//! turns them on). Decided when derm is built, by the Cargo feature
//! `macos-accounts-test`: no flag, variable or setting opens them. What
//! reads or removes an account stays: `derm agents list|status|check|
//! logout`, the undo, and the root helper's `--present`, `--sweep-only` and
//! sign-out.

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
/// set up (or their file cannot be read).
pub(crate) fn chat(
    default: Option<&str>,
    unread: Option<&str>,
    accounts: Result<usize, &str>,
) -> Result<(), String> {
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
            chat(None, Some("settings.json is not JSON"), Ok(0)),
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
