//! Contract C11 for a macOS account chat (lane B1, part 3): the start line,
//! the sweep's line and the macOS fields of `run.start`'s `agentUser`.
//!
//! The text is the contract's (`contracts/macos-accounts.md` C11, Tony's
//! call B-C4 (a)), with one change the recheck asked for (RCHK4-8,
//! `acctB_base.md` "Recheck of Revise 4"): the sign-in store is the
//! account's, shared by every chat, and the store gate (C7) passes the
//! harness program itself, so the line says it is walled off from other
//! programs, not from the other chats. I (text); the facts behind it as C5
//! and C7.

use serde_json::{json, Map, Value};

use super::launch::account_name_ok;
use super::Swept;

/// What `sharedInProject` names (C11): what the account's other chats of
/// the same project can read or use of this chat.
pub(crate) const SHARED_IN_PROJECT: [&str; 5] = [
    "argv",
    "environment",
    "openFiles",
    "proxyCredential",
    "tapRoute",
];

/// What C11 says the macOS profile does not cover.
pub(crate) const NOT_COVERED: [&str; 3] = ["icmp", "resolver", "storeReaders"];

/// The start line of a macOS account chat (C11, B-C4 (a), RCHK4-8's store
/// clause), and, for Codex, the line that its telemetry export is off.
/// Refuses a name that is not an agent account or an empty project.
pub(crate) fn start_line(account: &str, project: &str, codex: bool) -> Result<String, String> {
    if !account_name_ok(account) {
        return Err(format!("derm run: {account:?} is not an agent account"));
    }
    if project.trim().is_empty() || project.contains('\n') {
        return Err("derm run: the chat's project is empty or not one line".into());
    }
    let mut s = format!(
        "derm run: on macOS, {account} runs only {project}'s chats while this chat runs (one \
         project per account at a time). Its other chats of {project} can read this chat's \
         environment, arguments and open files, its sign-in tunnel's proxy credential among \
         them, but cannot reach its sign-in tunnel: each chat's profile admits only its own \
         tunnel's port. They can send model calls the tap records under this chat. Its chat \
         token and other projects' secrets stay walled off. Its sign-in \
         store is walled off from other programs, not from its other chats: the harness \
         program reads it in every chat of {account}."
    );
    if codex {
        s.push_str(
            "\nderm run: Codex's telemetry export is off here: it would carry the chat token \
             in its environment.",
        );
    }
    Ok(s)
}

/// The sweep's line (C2 (6), C11): `None` when the account was not idle (no
/// sweep ran), else what was ended and `bootout`'s failure, if any, with
/// what `launchctl print` then showed (RCHK7-2).
pub(crate) fn sweep_line(account: &str, uid: u32, swept: Option<&Swept>) -> Option<String> {
    let s = swept?;
    let mut line = format!(
        "derm run: {account} ran no chat, so every process of uid {uid} was ended before this \
         chat ({} round(s) of kill as the account); ",
        s.rounds
    );
    match &s.bootout {
        None => line.push_str(&format!("launchctl bootout user/{uid} ran clean.")),
        Some(why) => {
            line.push_str(&format!("{why}; "));
            line.push_str(s.jobs.as_deref().unwrap_or("no job check ran"));
            line.push('.');
        }
    }
    Some(line)
}

/// `agentUser.sweep` for an idle start (I-6, Tony's call (b) of 6 Dec
/// 2026): `derm run` posts `run.start` without knowing whether the helper's
/// sweep has ended, so this says what was asked and the helper's rule, not
/// a result. The result is on the terminal ([`sweep_line`], or the refusal)
/// and in the system log ([`super::sweep_log`]).
pub(crate) const SWEEP_ASKED: &str =
    "asked: the root helper sweeps the account before the harness starts, or refuses the start";
/// `agentUser.sweep` when the account was not idle: no sweep was asked for.
pub(crate) const SWEEP_NOT_ASKED: &str =
    "not asked: the daemon's list of running chats held a chat of the account";

/// The macOS fields of `run.start`'s `agentUser` (C11): `os`, the
/// profile's hash (C7), `projectLock`, `sharedInProject`, `notCovered` and
/// `sweep` ([`SWEEP_ASKED`] when `idle`, else [`SWEEP_NOT_ASKED`]).
/// Integration's `run/mod.rs` merges these with C4's probe notes (R-4).
pub(crate) fn agent_user_fields(profile_sha256: &str, idle: bool) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("os".into(), json!("macos"));
    m.insert("profileSha256".into(), json!(profile_sha256));
    m.insert("projectLock".into(), json!("account"));
    m.insert("sharedInProject".into(), json!(SHARED_IN_PROJECT));
    m.insert("notCovered".into(), json!(NOT_COVERED));
    m.insert(
        "sweep".into(),
        json!(if idle { SWEEP_ASKED } else { SWEEP_NOT_ASKED }),
    );
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_start_line_names_the_project_lock_what_is_shared_and_the_store_as_rchk4_8_words_it() {
        let l = start_line("derm-max", "web", false).unwrap();
        assert!(l.contains("derm-max runs only web's chats"), "{l}");
        assert!(
            l.contains("proxy credential") && l.contains("tap records"),
            "{l}"
        );
        assert!(
            l.contains("Its chat token and other projects' secrets stay walled off"),
            "{l}"
        );
        // RCHK4-8: never "its sign-in store ... stay walled off" alone.
        assert!(!l.contains("Its chat token, its sign-in store"), "{l}");
        assert!(
            l.contains("walled off from other programs, not from its other chats"),
            "{l}"
        );
        assert!(!l.contains("Codex"), "{l}");
        let c = start_line("derm-max", "web", true).unwrap();
        assert!(c.contains("Codex's telemetry export is off here"), "{c}");
        assert!(start_line("max", "web", false).is_err());
        assert!(start_line("derm-max", " ", false).is_err());
    }

    #[test]
    fn the_sweeps_line_has_bootouts_failure_and_the_job_check_and_run_start_only_the_ask() {
        assert!(sweep_line("derm-max", 47_611, None).is_none());
        let clean = Swept {
            bootout: None,
            rounds: 1,
            jobs: None,
        };
        let l = sweep_line("derm-max", 47_611, Some(&clean)).unwrap();
        assert!(l.contains("1 round(s)") && l.contains("ran clean"), "{l}");
        let failed = Swept {
            bootout: Some(
                "launchctl bootout user/47611: exit status: 5: Input/output error".into(),
            ),
            rounds: 2,
            jobs: Some("launchctl print user/47611: no job listed".into()),
        };
        let l = sweep_line("derm-max", 47_611, Some(&failed)).unwrap();
        assert!(
            l.contains("Input/output error") && l.contains("no job listed"),
            "{l}"
        );
        let m = agent_user_fields("ab12", true);
        assert_eq!(m["os"], "macos");
        assert_eq!(m["projectLock"], "account");
        assert_eq!(m["sharedInProject"][4], "tapRoute");
        // I-6 (b): the result is no longer in the record.
        assert_eq!(m["sweep"], SWEEP_ASKED);
        assert_eq!(agent_user_fields("ab12", false)["sweep"], SWEEP_NOT_ASKED);
    }

    /// G2b PA-10 (design Look out for 7, L-3): the two start lines say the
    /// route and the wall. A macOS account chat renews on derm's route, its
    /// own tunnel, never "straight to the vendor" (pf blocks the account);
    /// its other chats can read its proxy credential but cannot reach its
    /// tunnel, whose port only its own profile admits (PR-5's wall).
    #[test]
    fn g2b_c_the_start_lines_say_the_route_and_the_wall() {
        use crate::run::{account_on_sign_in_route, signin_start_line};
        use crate::signin::{Mode, Resolved, Why};
        let auto = Resolved {
            mode: Mode::Auto,
            why: Why::AtTerminal,
        };
        // The route: a macOS account chat is on derm's route.
        let on = account_on_sign_in_route(false, true, "claude-code");
        assert!(on, "a macOS account chat renews through its own tunnel");
        let l = signin_start_line("claude-code", auto, on, false, "none", false, None, None);
        assert!(!l.contains("straight to the vendor"), "{l}");
        assert!(l.contains("its renewals pass derm's route"), "{l}");
        assert!(account_on_sign_in_route(false, true, "codex"));
        // A harness with no sign-in host has no route; Linux is unchanged.
        assert!(!account_on_sign_in_route(false, true, "pi"));
        assert!(account_on_sign_in_route(true, false, "claude-code"));
        assert!(!account_on_sign_in_route(false, false, "claude-code"));
        // The wall: the credential is readable, the port is not reachable.
        let w = start_line("derm-max", "web", false).unwrap();
        assert!(
            !w.contains("use its proxy credential to send through"),
            "{w}"
        );
        assert!(!w.contains("derm-egress"), "no broker on macOS: {w}");
        assert!(w.contains("proxy credential"), "{w}");
        assert!(w.contains("cannot reach its sign-in tunnel"), "{w}");
        assert!(w.contains("admits only its own tunnel's port"), "{w}");
        assert!(w.contains("tap records"), "{w}");
    }
}
