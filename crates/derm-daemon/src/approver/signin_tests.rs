//! Step S's daemon tests (S2, S3, S8; S-C1, S-C3, S-C4, S-C6, S-C8): the
//! sign-in ask, its one card per sign-in at a renewal, its quiet window,
//! the start's person check, and that no chat can dress an ask as one.

use super::*;
use std::sync::mpsc::RecvTimeoutError;

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn daemon() -> (Arc<Daemon>, std::path::PathBuf) {
    let root = std::env::temp_dir().join(format!(
        "tkd-signin-{}-{}",
        std::process::id(),
        &derm_core::token::mint().unwrap()[..12]
    ));
    let data = root.join("data");
    let log: &'static ActivityLog = Box::leak(Box::new(ActivityLog::start(data.join("activity"))));
    (Daemon::new(TOKEN, log, &data, false).unwrap(), root)
}

fn ask(chat: &str, at: SigninAt, secs: u32) -> SigninAsk {
    SigninAsk {
        chat: chat.into(),
        harness: "claude-code".into(),
        service: Some("claude-code".into()),
        account: Some("derm-box".into()),
        secrets: Vec::new(),
        at,
        timeout_seconds: secs,
    }
}

/// An approver on the daemon: its pushes come out of the receiver.
fn approver(d: &Arc<Daemon>) -> (Outbox, std::sync::mpsc::Receiver<String>) {
    let (out, rx, _) = Outbox::new(d.next_conn());
    d.approvers.lock().unwrap().push(out.clone());
    (out, rx)
}

/// The request id of the next `approve` push, within `wait`.
fn pushed(rx: &std::sync::mpsc::Receiver<String>, wait: Duration) -> Option<Value> {
    loop {
        match rx.recv_timeout(wait) {
            Ok(line) => {
                let v: Value = serde_json::from_str(&line).unwrap();
                if v.get("approve").is_some() {
                    return Some(v["approve"].clone());
                }
            }
            Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => return None,
        }
    }
}

fn records(d: &Arc<Daemon>) -> Vec<Event> {
    d.order
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == "signin.ask")
        .cloned()
        .collect()
}

/// The last copy of each `signin.ask` record (case 35).
fn last_copies(d: &Arc<Daemon>) -> Vec<Event> {
    let mut by_id: Vec<Event> = Vec::new();
    for e in records(d) {
        by_id.retain(|x| x.id != e.id);
        by_id.push(e);
    }
    by_id
}

#[test]
fn s2_only_derm_run_asks_and_only_with_fields_that_name_a_sign_in() {
    let (d, root) = daemon();
    let chat = Who::Chat {
        chat: "c1".into(),
        harness: "claude-code".into(),
    };
    let r = d.op_signin_ask(&chat, ask("c1", SigninAt::Start, 5));
    assert!(!r.ok && r.error.unwrap().contains("daemon scope"));
    for bad in [
        SigninAsk {
            service: Some("cursor".into()),
            ..ask("c1", SigninAt::Start, 5)
        },
        SigninAsk {
            account: Some("root".into()),
            ..ask("c1", SigninAt::Start, 5)
        },
        SigninAsk {
            service: None,
            ..ask("c1", SigninAt::Start, 5)
        },
        SigninAsk {
            secrets: vec!["Gh".into()],
            ..ask("c1", SigninAt::Start, 5)
        },
        SigninAsk {
            secrets: vec!["gh".into()],
            ..ask("c1", SigninAt::Renewal, 5)
        },
        SigninAsk {
            chat: String::new(),
            ..ask("c1", SigninAt::Start, 5)
        },
    ] {
        let r = d.op_signin_ask(&Who::Daemon, bad.clone());
        assert!(!r.ok, "{bad:?}");
    }
    let _ = std::fs::remove_dir_all(root);
}

/// S-C6 (case 97's class): a chat's gate cannot show a card dressed as a
/// sign-in's, in any case or with spaces.
#[test]
fn s2_a_chats_approve_naming_derm_signin_is_refused() {
    let (d, root) = daemon();
    let chat = Who::Chat {
        chat: "c1".into(),
        harness: "codex".into(),
    };
    for tool in ["derm.signin", " DERM.SignIn ", "derm.signin\t"] {
        let r = d.op_approve(
            &chat,
            ApprovalRequest {
                id: "x".into(),
                chat: "c1".into(),
                harness: "codex".into(),
                tool: tool.into(),
                summary: "renew the claude-code sign-in".into(),
                timeout_seconds: 1,
                boundary_only: false,
                offers: Vec::new(),
            },
        );
        assert!(
            !r.ok && r.error.as_deref().unwrap_or("").contains("derm.signin"),
            "{tool:?}"
        );
    }
    let _ = std::fs::remove_dir_all(root);
}

/// S-C1 at a start: no approver is a no at once, by no one; the record says
/// so. Nothing here touches a store (the daemon never names one).
#[test]
fn s2_no_approver_is_a_no_at_once_and_recorded() {
    let (d, root) = daemon();
    let t = Instant::now();
    let r = d.op_signin_ask(&Who::Daemon, ask("c1", SigninAt::Start, 120));
    assert!(r.ok);
    assert_eq!(r.answer, Some(Answer::No));
    assert_eq!(r.by, Some(AnsweredBy::None));
    assert!(t.elapsed() < Duration::from_secs(2));
    let last = last_copies(&d);
    assert_eq!(last.len(), 1);
    assert_eq!(last[0].source, Source::Approval);
    assert_eq!(last[0].detail["answer"], "no");
    assert_eq!(last[0].detail["at"], "start");
    assert_eq!(last[0].detail["service"], "claude-code");
    let _ = std::fs::remove_dir_all(root);
}

/// S2 and call 28: the approver sees one card naming the sign-in and the
/// secrets, and its yes starts the chat. A start ask's yes needs no person
/// check of its own (the chat has no run.start yet, by design), but does
/// when a chat that runs as the person has run (`needed_before_start`).
#[test]
fn s2_the_approver_answers_a_start_and_the_person_check_reads_it_apart() {
    let (d, root) = daemon();
    let (out, rx) = approver(&d);
    let d2 = d.clone();
    let mut a = ask("c-start", SigninAt::Start, 30);
    a.secrets = vec!["gh".into()];
    let t = std::thread::spawn(move || d2.op_signin_ask(&Who::Daemon, a));
    let req = pushed(&rx, Duration::from_secs(5)).expect("a card");
    assert_eq!(req["tool"], SIGNIN_TOOL);
    let summary = req["summary"].as_str().unwrap();
    assert!(
        summary.contains("claude-code sign-in of derm-box"),
        "{summary}"
    );
    assert!(summary.contains("gh"), "{summary}");
    let id = req["id"].as_str().unwrap().to_string();
    // SBT-7: a sign-in card takes no yes in its first second.
    std::thread::sleep(ANSWER_DELAY);
    let r = d.op_answer_proved_scoped(
        out.conn,
        &id,
        Some("c-start"),
        Answer::Yes,
        AnswerScope::Once,
        None,
        false,
    );
    assert!(r.ok, "{r:?}");
    let got = t.join().unwrap();
    assert_eq!(got.answer, Some(Answer::Yes));
    assert_eq!(got.by, Some(AnsweredBy::Approver));
    // The same with a chat that ran as the person: the yes needs the check.
    let runs = std::collections::HashMap::new();
    assert!(person::needed_before_start(&runs, true).is_some());
    assert!(person::needed_before_start(&runs, false).is_none());
    let mut with_person = std::collections::HashMap::new();
    with_person.insert("other".to_string(), json!({"boundary": "none"}));
    assert!(person::needed_before_start(&with_person, false).is_some());
    // And `needed` still asks for an unknown chat outside a start ask.
    assert!(person::needed(&runs, "c-start", false).is_some());
    let _ = std::fs::remove_dir_all(root);
}

/// S-C3: two chats renew one sign-in at once: one card, and the one answer
/// decides both.
#[test]
fn s3_two_chats_renewing_one_sign_in_share_one_card() {
    let (d, root) = daemon();
    let (out, rx) = approver(&d);
    let (d1, d2) = (d.clone(), d.clone());
    let t1 = std::thread::spawn(move || {
        d1.op_signin_ask(&Who::Daemon, ask("c1", SigninAt::Renewal, 20))
    });
    let req = pushed(&rx, Duration::from_secs(5)).expect("a card");
    let t2 = std::thread::spawn(move || {
        d2.op_signin_ask(&Who::Daemon, ask("c2", SigninAt::Renewal, 20))
    });
    // No second card for the second chat.
    assert!(
        pushed(&rx, Duration::from_millis(500)).is_none(),
        "a second card"
    );
    let id = req["id"].as_str().unwrap().to_string();
    let chat = req["chat"].as_str().unwrap().to_string();
    // A renewal's chat has a run.start in a real run; here the check is
    // passed by the in-test answer path, which skips nothing else.
    let r = d.op_answer(out.conn, &id, Some(&chat), Answer::No, AnswerScope::Once);
    assert!(r.ok, "{r:?}");
    let (a1, a2) = (t1.join().unwrap(), t2.join().unwrap());
    assert_eq!(a1.answer, Some(Answer::No));
    assert_eq!(a2.answer, Some(Answer::No));
    assert_eq!(a2.result.as_ref().unwrap()["joined"], true);
    let _ = std::fs::remove_dir_all(root);
}

/// S-C4 and call 30: after a renewal ask ends in a no (here a timeout), the
/// sign-in's renewals are refused at once with no card and each try is
/// recorded; once the window passes, the next renewal asks again. A start
/// is never quiet-refused (S-B2: the next start asks again).
#[test]
fn s3_after_a_no_the_quiet_window_refuses_renewals_with_no_card() {
    let (d, root) = daemon();
    d.signin.set_quiet(Duration::from_millis(1500));
    let (_out, rx) = approver(&d);
    let r = d.op_signin_ask(&Who::Daemon, ask("c1", SigninAt::Renewal, 1));
    assert_eq!(r.answer, Some(Answer::No));
    assert_eq!(r.by, Some(AnsweredBy::Timeout));
    assert!(pushed(&rx, Duration::from_millis(100)).is_some());
    for n in 1..=3u64 {
        let t = Instant::now();
        let q = d.op_signin_ask(&Who::Daemon, ask("c1", SigninAt::Renewal, 20));
        assert_eq!(q.answer, Some(Answer::No));
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "a quiet refusal waits for nothing"
        );
        let res = q.result.unwrap();
        assert_eq!(res["quiet"], true);
        assert_eq!(res["refusedInWindow"], n);
    }
    assert!(
        pushed(&rx, Duration::from_millis(200)).is_none(),
        "no card in the window"
    );
    // A start is not quiet-refused: it asks (here, times out at 1 s).
    let s = d.op_signin_ask(&Who::Daemon, ask("c9", SigninAt::Start, 1));
    assert_eq!(s.by, Some(AnsweredBy::Timeout));
    assert!(pushed(&rx, Duration::from_millis(100)).is_some());
    std::thread::sleep(Duration::from_millis(1600));
    let again = d.op_signin_ask(&Who::Daemon, ask("c1", SigninAt::Renewal, 1));
    assert_eq!(
        again.by,
        Some(AnsweredBy::Timeout),
        "the window passed: a card again"
    );
    assert!(pushed(&rx, Duration::from_millis(100)).is_some());
    // Every try is in the records, the quiet ones marked.
    let quiet = last_copies(&d)
        .iter()
        .filter(|e| e.detail["quiet"] == true)
        .count();
    assert_eq!(quiet, 3);
    let _ = std::fs::remove_dir_all(root);
}

/// A renewal ask never waits past the longest a harness waits (note CF
/// section 4); a start ask never past 120 s (call 28).
#[test]
fn s3_a_renewal_waits_at_most_30_s_and_a_start_120() {
    let (d, root) = daemon();
    let (_out, rx) = approver(&d);
    let d2 = d.clone();
    std::thread::spawn(move || d2.op_signin_ask(&Who::Daemon, ask("c1", SigninAt::Renewal, 3600)));
    let req = pushed(&rx, Duration::from_secs(5)).unwrap();
    assert_eq!(req["timeoutSeconds"], RENEWAL_MAX_SECONDS);
    let d3 = d.clone();
    std::thread::spawn(move || d3.op_signin_ask(&Who::Daemon, ask("c2", SigninAt::Start, 3600)));
    let req = pushed(&rx, Duration::from_secs(5)).unwrap();
    assert_eq!(req["timeoutSeconds"], START_MAX_SECONDS);
    let _ = std::fs::remove_dir_all(root);
}

/// Review SR-3: the quiet window follows the person's no or a timeout, never
/// a no by no one (no approver connected, or the pending table full). An
/// approver that connects after a renewal found none gets the next card.
#[test]
fn sr_3_a_no_by_no_one_starts_no_quiet_window() {
    let (d, root) = daemon();
    let r = d.op_signin_ask(&Who::Daemon, ask("c1", SigninAt::Renewal, 20));
    assert_eq!(r.by, Some(AnsweredBy::None));
    let (_out, rx) = approver(&d);
    let d2 = d.clone();
    let t =
        std::thread::spawn(move || d2.op_signin_ask(&Who::Daemon, ask("c1", SigninAt::Renewal, 1)));
    assert!(
        pushed(&rx, Duration::from_secs(5)).is_some(),
        "the approver that came later gets a card"
    );
    let got = t.join().unwrap();
    assert_eq!(got.result.unwrap()["quiet"], false);
    let _ = std::fs::remove_dir_all(root);
}

/// Review SR-4: derm sees a CONNECT to the sign-in host, not what goes in
/// it (Claude Code 2.1.322 also sends its `/v1/oauth/hello` check, the code
/// exchange and the revoke there), so the card says that, not "renew".
#[test]
fn sr_4_a_renewal_card_names_a_connection_to_the_sign_in_host() {
    let (d, root) = daemon();
    let (_out, rx) = approver(&d);
    let d2 = d.clone();
    std::thread::spawn(move || d2.op_signin_ask(&Who::Daemon, ask("c1", SigninAt::Renewal, 1)));
    let req = pushed(&rx, Duration::from_secs(5)).unwrap();
    let s = req["summary"].as_str().unwrap();
    assert!(
        s.contains("a connection to the claude-code sign-in host"),
        "{s}"
    );
    assert!(s.contains("a renewal, or another request"), "{s}");
    let _ = std::fs::remove_dir_all(root);
}

/// Review SR-13: a tool name that reads as `derm.signin` with a format
/// character (a zero-width space, a word joiner, a BOM) is refused too.
#[test]
fn sr_13_a_look_alike_derm_signin_is_refused() {
    for tool in [
        "derm.signin\u{200b}",
        "\u{2060}derm.signin",
        "derm.\u{feff}signin",
        "derm.signin\u{200b}x",
    ] {
        assert!(names_signin(tool), "{tool:?}");
    }
    assert!(!names_signin("derm.signout"));
    assert!(!names_signin("bash"));
}

/// Review SR-14: in one window at most MAX_QUIET_RECORDS quiet refusals are
/// recorded; the rest are counted in the replies.
#[test]
fn sr_14_quiet_refusals_past_the_cap_are_counted_not_recorded() {
    let (d, root) = daemon();
    let (_out, _rx) = approver(&d);
    let r = d.op_signin_ask(&Who::Daemon, ask("c1", SigninAt::Renewal, 1));
    assert_eq!(r.by, Some(AnsweredBy::Timeout));
    let n = MAX_QUIET_RECORDS + 5;
    let mut last = None;
    for _ in 0..n {
        last = d
            .op_signin_ask(&Who::Daemon, ask("c1", SigninAt::Renewal, 20))
            .result;
    }
    assert_eq!(last.unwrap()["refusedInWindow"], n);
    let quiet = last_copies(&d)
        .iter()
        .filter(|e| e.detail["quiet"] == true)
        .count() as u64;
    assert_eq!(quiet, MAX_QUIET_RECORDS);
    let _ = std::fs::remove_dir_all(root);
}

/// Review SR2-4: a renewal's yes goes through the person check as any yes
/// for a running chat does (`person::needed`, not the start's rule): a yes
/// for a chat the daemon holds no run.start for, with no password, is
/// refused and the card stays until a no.
#[test]
fn sr2_4_a_renewal_yes_goes_through_the_person_check() {
    let (d, root) = daemon();
    let (out, rx) = approver(&d);
    let d2 = d.clone();
    let t = std::thread::spawn(move || {
        d2.op_signin_ask(&Who::Daemon, ask("c-renew", SigninAt::Renewal, 20))
    });
    let req = pushed(&rx, Duration::from_secs(5)).expect("a card");
    let id = req["id"].as_str().unwrap().to_string();
    // SBT-7: a sign-in card takes no yes in its first second.
    std::thread::sleep(ANSWER_DELAY);
    let r = d.op_answer_proved_scoped(
        out.conn,
        &id,
        Some("c-renew"),
        Answer::Yes,
        AnswerScope::Once,
        None,
        false,
    );
    assert!(!r.ok, "{r:?}");
    let e = r.error.unwrap_or_default();
    assert!(e.contains("c-renew was not started by derm run"), "{e}");
    let n = d.op_answer(
        out.conn,
        &id,
        Some("c-renew"),
        Answer::No,
        AnswerScope::Once,
    );
    assert!(n.ok, "{n:?}");
    assert_eq!(t.join().unwrap().answer, Some(Answer::No));
    let _ = std::fs::remove_dir_all(root);
}

/// SBT-7 (F-3 (a), with review C3-1 and C3-2): a sign-in card takes no yes
/// in its first 1000 ms after its push, by either answer path, so a yes
/// typed for the start card cannot land on a renewal card shown right after
/// it. The early yes is refused with "too soon" and the card keeps waiting;
/// a yes after the delay is taken. A no is taken at once (C3-1).
#[test]
fn sbt_7_a_signin_card_takes_no_answer_in_its_first_second() {
    // The delay, written out here so this test runs against code that has
    // no name for it.
    const DELAY: Duration = Duration::from_millis(1000);
    assert_eq!(ANSWER_DELAY, DELAY);
    let (d, root) = daemon();
    let (out, rx) = approver(&d);

    // A start card: an early yes is refused by `op_answer` and by
    // `op_answer_proved_scoped`, and the card still waits.
    let d2 = d.clone();
    let t = std::thread::spawn(move || {
        d2.op_signin_ask(&Who::Daemon, ask("c-sbt7", SigninAt::Start, 30))
    });
    let req = pushed(&rx, Duration::from_secs(5)).expect("a card");
    let at = Instant::now();
    let id = req["id"].as_str().unwrap().to_string();
    let r = d.op_answer(
        out.conn,
        &id,
        Some("c-sbt7"),
        Answer::Yes,
        AnswerScope::Once,
    );
    assert!(!r.ok, "an early yes by op_answer was taken: {r:?}");
    assert!(
        r.error.as_deref().unwrap_or("").contains("too soon"),
        "{r:?}"
    );
    let r = d.op_answer_proved_scoped(
        out.conn,
        &id,
        Some("c-sbt7"),
        Answer::Yes,
        AnswerScope::Once,
        None,
        false,
    );
    assert!(
        !r.ok,
        "an early yes by op_answer_proved_scoped was taken: {r:?}"
    );
    assert!(
        r.error.as_deref().unwrap_or("").contains("too soon"),
        "{r:?}"
    );
    assert!(
        at.elapsed() < DELAY,
        "the early answers took too long to test"
    );
    assert!(
        !t.is_finished(),
        "the card stopped waiting after an early yes"
    );
    // After the delay, the same yes is taken.
    std::thread::sleep(DELAY.saturating_sub(at.elapsed()) + Duration::from_millis(50));
    let r = d.op_answer_proved_scoped(
        out.conn,
        &id,
        Some("c-sbt7"),
        Answer::Yes,
        AnswerScope::Once,
        None,
        false,
    );
    assert!(r.ok, "{r:?}");
    let got = t.join().unwrap();
    assert_eq!(got.answer, Some(Answer::Yes));
    assert_eq!(got.by, Some(AnsweredBy::Approver));

    // Fix round 1, R-1: an early yes on a card whose yes needs a person
    // check (`ran_as_you`, `person::needed_before_start`) is refused as too
    // soon before the check, so no password is checked or spent, and the
    // password it came with is zeroed.
    let d2 = d.clone();
    let t = std::thread::spawn(move || {
        d2.op_signin_ask(&Who::Daemon, ask("c-sbt7-pw", SigninAt::Start, 30))
    });
    let req = pushed(&rx, Duration::from_secs(5)).expect("a card");
    let at = Instant::now();
    let id = req["id"].as_str().unwrap().to_string();
    let mut pw = b"not-the-password".to_vec();
    let r = d.op_answer_proved_scoped(
        out.conn,
        &id,
        Some("c-sbt7-pw"),
        Answer::Yes,
        AnswerScope::Once,
        Some(&mut pw),
        true,
    );
    assert!(
        at.elapsed() < DELAY,
        "the early answer took too long to test"
    );
    let e = r.error.clone().unwrap_or_default();
    assert!(!r.ok, "{r:?}");
    assert!(e.contains("too soon") && !e.contains("password"), "{e}");
    assert_eq!(pw.len(), 16);
    assert!(pw.iter().all(|b| *b == 0), "the password was not zeroed");
    let n = d.op_answer(
        out.conn,
        &id,
        Some("c-sbt7-pw"),
        Answer::No,
        AnswerScope::Once,
    );
    assert!(n.ok, "{n:?}");
    assert_eq!(t.join().unwrap().answer, Some(Answer::No));

    // A renewal card: an early yes is refused, an early no is taken at once
    // (C3-1), by each path.
    for proved in [false, true] {
        let chat = format!("c-sbt7-renew-{proved}");
        let d2 = d.clone();
        let c2 = chat.clone();
        let t = std::thread::spawn(move || {
            let mut a = ask(&c2, SigninAt::Renewal, 20);
            // One sign-in per round, so the first round's no starts no
            // quiet window for the second.
            a.account = Some(format!("derm-r{}", u8::from(proved)));
            d2.op_signin_ask(&Who::Daemon, a)
        });
        let req = pushed(&rx, Duration::from_secs(5)).expect("a renewal card");
        let at = Instant::now();
        let id = req["id"].as_str().unwrap().to_string();
        let yes = d.op_answer(out.conn, &id, Some(&chat), Answer::Yes, AnswerScope::Once);
        assert!(!yes.ok, "{yes:?}");
        assert!(
            yes.error.as_deref().unwrap_or("").contains("too soon"),
            "{yes:?}"
        );
        let no = if proved {
            d.op_answer_proved_scoped(
                out.conn,
                &id,
                Some(&chat),
                Answer::No,
                AnswerScope::Once,
                None,
                false,
            )
        } else {
            d.op_answer(out.conn, &id, Some(&chat), Answer::No, AnswerScope::Once)
        };
        assert!(no.ok, "an early no was refused: {no:?}");
        assert!(at.elapsed() < DELAY);
        let got = t.join().unwrap();
        assert_eq!(got.answer, Some(Answer::No));
        assert_eq!(got.by, Some(AnsweredBy::Approver));
    }
    let _ = std::fs::remove_dir_all(root);
}
