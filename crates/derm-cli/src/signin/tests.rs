//! Step S's unit tests: call 25's default, which harnesses renew in ask
//! mode (call 31, S-B1), the ask's line and the 120 s start (call 28),
//! `derm signin mode` (S1), and the renewal verdict (S3, S-C8).

use super::*;
use std::time::Duration;

#[test]
fn s1_call_25_default_is_auto_at_a_terminal_and_ask_otherwise() {
    assert_eq!(
        resolve(None, true, false),
        Resolved {
            mode: Mode::Auto,
            why: Why::AtTerminal
        }
    );
    assert_eq!(
        resolve(None, false, false),
        Resolved {
            mode: Mode::Ask,
            why: Why::NoTerminal
        }
    );
    // A chat another agent starts asks, even at a terminal.
    assert_eq!(
        resolve(None, true, true),
        Resolved {
            mode: Mode::Ask,
            why: Why::FromAChat
        }
    );
    // A mode the person set wins either way (call 25: changeable per service).
    for (t, c) in [(true, false), (false, false), (true, true), (false, true)] {
        assert_eq!(resolve(Some(Mode::Auto), t, c).mode, Mode::Auto);
        assert_eq!(resolve(Some(Mode::Ask), t, c).mode, Mode::Ask);
        assert_eq!(resolve(Some(Mode::Ask), t, c).why, Why::Set);
    }
}

#[test]
fn s3_renewal_asks_only_for_the_harness_s_b1_showed_keeps_its_store() {
    assert!(renewal_ask_built("claude-code").is_ok());
    // S box test step 8 (S-B1's Codex half, V by run): Codex 0.167.2 kept
    // its store through a refused and a held renewal, TUI and `exec`, and the
    // next chat through derm renewed it. So call 31's Codex ask is built.
    assert!(renewal_ask_built("codex").is_ok());
    let pi = renewal_ask_built("pi").unwrap_err();
    assert!(pi.contains("auto mode"), "{pi}");
    assert!(renewal_ask_built("gemini").is_err());
    // Claude Code 2.1.322 waits 30 s per attempt (note CF section 4): derm
    // answers well inside it.
    let by = answer_by("claude-code").unwrap();
    assert!(by < Duration::from_secs(30) && by >= Duration::from_secs(10));
    // Codex 0.167.2 waits 45 s for a refresh's reply (`login/src/auth/
    // manager.rs:1774-1789`), but at its start the refresh runs inside the
    // cloud config bundle's 20 s wait (`cloud-config/src/service.rs:35,
    // 130-153`; a held renewal there ended at 19.99 s on the box, S box
    // test step 8), so derm answers with room for the refresh and the
    // bundle's own fetch before 20 s. Review P2R-10: the 20 s starts before
    // the refresh (`service.rs:130-153`, auth() is the first step inside
    // it), so derm answers by 10 s, leaving 10 s.
    let by = answer_by("codex").unwrap();
    assert!(
        by <= Duration::from_secs(10) && by >= Duration::from_secs(8),
        "{by:?}"
    );
    assert_eq!(answer_by("pi"), None);
}

#[test]
fn s2_the_start_ask_line_waits_120_s_and_no_longer() {
    let ask = StartAsk {
        service: Some("claude-code".into()),
        account: Some("derm-box".into()),
        secrets: vec!["gh".into()],
    };
    let l = ask_line("derm-c1", "claude-code", &ask, At::Start, START_TIMEOUT);
    assert_eq!(l["op"], "signin.ask");
    assert_eq!(l["at"], "start");
    assert_eq!(l["timeoutSeconds"], 120);
    assert_eq!(l["service"], "claude-code");
    assert_eq!(l["account"], "derm-box");
    assert_eq!(l["secrets"], json!(["gh"]));
    // Never past 120, never 0.
    let l = ask_line("c", "codex", &ask, At::Start, Duration::from_secs(900));
    assert_eq!(l["timeoutSeconds"], 120);
    let l = ask_line("c", "codex", &ask, At::Renewal, Duration::from_millis(10));
    assert_eq!(l["timeoutSeconds"], 1);
    // The daemon's line parses as the protocol's request (one contract).
    let line = ask_line("derm-c1", "claude-code", &ask, At::Start, START_TIMEOUT);
    let r: derm_daemon::protocol::Request = serde_json::from_value(line).unwrap();
    assert!(matches!(r, derm_daemon::protocol::Request::SigninAsk(_)));
}

#[test]
fn s2_a_refusal_says_what_was_asked_and_that_nothing_changed() {
    let ask = StartAsk {
        service: Some("codex".into()),
        account: None,
        secrets: vec![],
    };
    let l = refused_line(&ask, "no one answered in 120 s");
    assert!(l.contains("the codex sign-in is in ask mode"), "{l}");
    // S box test Look out for 17: one sign-in of an account, or one secret,
    // is one thing ("is"); only two or more are "are".
    let one = StartAsk {
        service: Some("claude-code".into()),
        account: Some("derm-box".into()),
        secrets: vec![],
    };
    let l = refused_line(&one, "the approver said no");
    assert!(
        l.contains("the claude-code sign-in of derm-box is in ask mode"),
        "{l}"
    );
    let secret = StartAsk {
        service: None,
        account: None,
        secrets: vec!["stest".into()],
    };
    let l = refused_line(&secret, "the approver said no");
    assert!(l.contains("the secret stest is in ask mode"), "{l}");
    let two = StartAsk {
        service: None,
        account: None,
        secrets: vec!["gh".into(), "npm".into()],
    };
    let l = refused_line(&two, "the approver said no");
    assert!(l.contains("the secrets gh, npm are in ask mode"), "{l}");
    assert!(
        l.contains("does not start") && l.contains("not touched"),
        "{l}"
    );
    let both = StartAsk {
        service: Some("claude-code".into()),
        account: Some("derm-box".into()),
        secrets: vec!["gh".into(), "npm".into()],
    };
    assert_eq!(
        both.what(),
        "the claude-code sign-in of derm-box and the secrets gh, npm"
    );
    assert!(StartAsk::default().is_empty());
}

#[test]
fn s3_a_late_yes_a_no_a_timeout_and_the_quiet_window_each_refuse_the_attempt() {
    use crate::run::decide_renewal;
    let by = Duration::from_secs(20);
    let a = |yes: bool, by: &str, quiet: bool| Answer {
        yes,
        by: by.into(),
        quiet,
    };
    assert_eq!(
        decide_renewal(Duration::from_secs(3), by, Ok(a(true, "approver", false))),
        Ok(())
    );
    // S-C8: a yes past the answer-by point is no yes for this attempt.
    let late = decide_renewal(Duration::from_secs(21), by, Ok(a(true, "approver", false)));
    assert!(late.unwrap_err().contains("came after"));
    let no = decide_renewal(Duration::from_secs(1), by, Ok(a(false, "approver", false)));
    assert!(no.unwrap_err().contains("said no"));
    let t = decide_renewal(by, by, Ok(a(false, "timeout", false)));
    // S box test Look out for 17 (records 7068, 7476): the refusal names the
    // card's own time (the answer-by less the margin), as the card does.
    let t = t.unwrap_err();
    assert!(t.contains("no one answered"), "{t}");
    assert!(t.contains("in 18 s"), "{t}");
    let q = decide_renewal(Duration::ZERO, by, Ok(a(false, "none", true)));
    assert!(q.unwrap_err().contains("10 minutes"));
    let e = decide_renewal(Duration::ZERO, by, Err("refused".into()));
    assert!(e.unwrap_err().contains("did not reach"));
}

#[test]
fn s7_c7_the_start_line_says_what_derm_can_gate() {
    use crate::run::signin_start_line;
    let auto = Resolved {
        mode: Mode::Auto,
        why: Why::AtTerminal,
    };
    let ask = Resolved {
        mode: Mode::Ask,
        why: Why::Set,
    };
    // S-C7: a person's own unbrokered chat, and one under srt.
    let l = signin_start_line("codex", auto, false, false, "none", false, None, None);
    assert!(
        l.contains("sign-in") && l.contains("auto") && l.contains("only its start"),
        "{l}"
    );
    assert!(l.contains("straight to the vendor"), "{l}");
    let l = signin_start_line("claude-code", ask, false, false, "srt", false, None, None);
    assert!(
        l.contains("only its start") && l.contains("srt's proxy"),
        "{l}"
    );
    // On derm's route: Claude Code asks at each renewal.
    let l = signin_start_line("claude-code", ask, true, true, "none", false, None, None);
    // Review SR2-7: the card's own time, 18 s (20 s less the margin).
    assert!(l.contains("each renewal") && l.contains("18 s"), "{l}");
    // Codex on derm's route in ask mode: since S-B1's Codex half passed
    // (S box test step 8), it asks at each renewal too, within its own 8 s
    // card (10 s less the margin; review P2R-10).
    let l = signin_start_line("codex", ask, true, true, "none", false, None, None);
    assert!(l.contains("each renewal") && l.contains("8 s"), "{l}");
    let l = signin_start_line("pi", ask, true, false, "none", false, None, None);
    assert!(l.contains("Pi was not run on an agent account"), "{l}");
    // A dry run says what a run would ask.
    let l = signin_start_line("claude-code", ask, true, true, "none", true, None, None);
    assert!(l.contains("a run asks"), "{l}");
}

/// Review SR-9: a sign-in in auto mode with a secret in ask mode: the line
/// says what the start asked about, never that derm asked nothing.
#[test]
fn sr_9_the_start_line_names_a_secrets_ask_in_auto_mode() {
    use crate::run::signin_start_line;
    let auto = Resolved {
        mode: Mode::Auto,
        why: Why::AtTerminal,
    };
    let l = signin_start_line(
        "claude-code",
        auto,
        true,
        false,
        "none",
        false,
        Some("the secrets gh"),
        None,
    );
    assert!(!l.contains("asks nothing"), "{l}");
    assert!(l.contains("the approver said yes to the secrets gh"), "{l}");
}

/// Review SR-6: `run.start`'s `signin.renewalAsk` is true only where derm
/// is on the renewal's route and asks there.
#[test]
fn sr_6_renewal_ask_is_recorded_only_on_derms_route() {
    use crate::run::signin_run_record;
    let ask = Resolved {
        mode: Mode::Ask,
        why: Why::Set,
    };
    assert_eq!(
        signin_run_record("claude-code", ask, true, true, false)["renewalAsk"],
        false
    );
    assert_eq!(
        signin_run_record("claude-code", ask, true, true, true)["renewalAsk"],
        true
    );
    assert_eq!(
        signin_run_record("claude-code", ask, true, false, true)["renewalAsk"],
        false
    );
}

/// Review SR-8: a renewal's ask ends at the daemon before derm run's own
/// answer-by, with room for the connect and the hello, so a yes the daemon
/// records is one derm run takes.
#[test]
fn sr_8_a_renewal_ask_ends_before_the_answer_by() {
    let ask = StartAsk {
        service: Some("claude-code".into()),
        account: Some("derm-box".into()),
        secrets: vec![],
    };
    let l = ask_line(
        "c",
        "claude-code",
        &ask,
        At::Renewal,
        Duration::from_secs(20),
    );
    assert_eq!(l["timeoutSeconds"], 18);
    let l = ask_line("c", "claude-code", &ask, At::Start, START_TIMEOUT);
    assert_eq!(l["timeoutSeconds"], 120, "a start keeps its 120 s");
}

#[cfg(unix)]
mod command {
    use super::super::*;
    use std::os::unix::fs::PermissionsExt;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let h = std::env::temp_dir().join(format!("derm-signin-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&h);
        std::fs::create_dir_all(h.join(".derm")).unwrap();
        for d in [&h, &h.join(".derm")] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        h
    }

    fn go(h: &std::path::Path, in_chat: Option<&str>, args: &[&str]) -> (u8, String, String) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let code = run(h, in_chat.map(str::to_string), &args, &mut out, &mut err);
        (
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )
    }

    #[test]
    fn s1_a_secret_mode_and_default_take_keys_out_and_the_file_stays_valid() {
        let h = scratch("secret");
        let p = settings_path(&h);
        let r = go(&h, None, &["mode", "secret", "gh", "ask"]);
        assert_eq!(r.0, 0, "{}", r.2);
        assert_eq!(go(&h, None, &["mode", "claude-code", "auto"]).0, 0);
        let (s, warn) = load(&h);
        assert!(warn.is_none(), "{warn:?}");
        assert_eq!(s.secret("gh"), Some(Mode::Ask));
        assert_eq!(s.service("claude-code"), Some(Mode::Auto));
        assert_eq!(go(&h, None, &["mode", "secret", "gh", "default"]).0, 0);
        let (code, out, _) = go(&h, None, &["mode", "claude-code", "default"]);
        assert_eq!(code, 0);
        // S box test Look out for 17: no plan number in what the person reads.
        assert!(!out.contains("call 25"), "{out}");
        assert!(out.contains("the default (auto at a terminal"), "{out}");
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert!(v.get("signin").is_none(), "{v}");
        // Bad words write nothing.
        let before = std::fs::read(&p).unwrap();
        for bad in [
            vec!["mode", "cursor", "ask"],
            vec!["mode", "secret", "Gh", "ask"],
            vec!["mode", "codex", "always"],
            vec!["mode", "codex"],
            vec!["frob"],
        ] {
            assert_eq!(go(&h, None, &bad).0, 2, "{bad:?}");
        }
        assert_eq!(std::fs::read(&p).unwrap(), before);
        // `show` lists every service and the named secrets.
        go(&h, None, &["mode", "secret", "npm", "auto"]);
        let (code, out, _) = go(&h, None, &["show"]);
        assert_eq!(code, 0);
        for w in [
            "claude-code: default",
            "codex: default",
            "pi: default",
            "secret npm: auto (set)",
        ] {
            assert!(out.contains(w), "{w}: {out}");
        }
        let _ = std::fs::remove_dir_all(&h);
    }

    /// S-C5: an agent sets no mode, even `default`, from inside a chat.
    #[test]
    fn s1_inside_a_chat_every_mode_word_is_refused_and_nothing_is_written() {
        let h = scratch("inchat");
        for w in ["ask", "auto", "default"] {
            let (code, _, err) = go(
                &h,
                Some("DERM_CHAT_TOKEN is set, so this runs inside a derm run chat"),
                &["mode", "codex", w],
            );
            assert_eq!(code, 1, "{w}");
            assert!(err.contains("inside a derm run chat"), "{err}");
        }
        assert!(!settings_path(&h).exists());
        let _ = std::fs::remove_dir_all(&h);
    }

    /// A file the schema refuses is not rewritten: derm signin says why and
    /// leaves it, so no key of the person's is lost.
    #[test]
    fn s1_a_refused_settings_file_is_left_as_it_is() {
        let h = scratch("bad");
        let p = settings_path(&h);
        std::fs::write(&p, r#"{"version":1,"extra":true}"#).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (code, _, err) = go(&h, None, &["mode", "codex", "ask"]);
        assert_eq!(code, 1, "{err}");
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            r#"{"version":1,"extra":true}"#
        );
        let _ = std::fs::remove_dir_all(&h);
    }
}
