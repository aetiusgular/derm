//! `derm run`'s macOS arm (`wire.rs`), on every system: the account's
//! choice, the ports the profile admits, the paths, and the check that an
//! idle start's helper is past its sweep.

use super::*;
use derm_core::kinfo::Owned;

fn acct(slug: &str) -> Account {
    Account {
        name: format!("derm-{slug}"),
        uid: 47_611,
        subscription: "Max".into(),
        home: format!("/private/var/lib/derm/agents/{slug}"),
    }
}

/// P3B-R4: the account is `--account`, else `agents.default`, else none
/// when C1 names none; a name C1 does not hold refuses.
#[test]
fn p3b_r4_the_account_is_the_flag_else_the_default_else_none() {
    let found = vec![acct("max"), acct("pro")];
    assert_eq!(
        decide(&found, Some("pro"), Some("max"))
            .unwrap()
            .unwrap()
            .name,
        "derm-pro"
    );
    assert_eq!(
        decide(&found, None, Some("max")).unwrap().unwrap().name,
        "derm-max"
    );
    assert!(decide(&[], None, None).unwrap().is_none());
    assert!(
        decide(&found, None, None).is_err(),
        "accounts and no choice"
    );
    assert!(decide(&found, Some("nope"), None).is_err());
    assert!(decide(&[], Some("max"), None).is_err());
    // A boundary or DERM_RUN_AS=you: no account, nothing read.
    assert!(chat_account("srt", Some("max"), "/Users/p", false)
        .unwrap()
        .is_none());
    // Changed assertion (G2b L-E fix 2, N-1), recorded: this was
    // `Ok(None)`, a chat as the person, with `--account max` named. It is
    // now Linux's C34 (a) refusal (`run/user/mod.rs`, `chat_account`), the
    // parity P3B-R4 was built on; a stricter outcome.
    assert_eq!(
        chat_account("none", Some("max"), "/Users/p", true).unwrap_err(),
        (1, RUN_AS_YOU_BESIDE_MAX.to_string())
    );
    assert!(chat_account("none", None, "/Users/p", true)
        .unwrap()
        .is_none());
}

/// Linux's words for `DERM_RUN_AS=you` beside `--account max` (C34 (a),
/// `run/user/mod.rs`'s `chat_account`).
const RUN_AS_YOU_BESIDE_MAX: &str = "DERM_RUN_AS=you runs a chat as you, and --account max names an agent account; leave one out; not starting the harness";

/// G2b L-E fix 2 (N-1; C34 (a) on macOS): `DERM_RUN_AS=you` beside a named
/// `--account` is refused, as on Linux, in Linux's words, before the
/// boundary, the build's table and C1 are looked at, so that a chat that
/// names an account never runs as the person in any build (a lifted one
/// included). With no `--account`, `DERM_RUN_AS=you` still runs the chat as
/// the person, `agents.default` or not, as on Linux.
#[test]
fn g2b_e_n1_derm_run_as_you_beside_an_account_is_refused_as_on_linux() {
    for boundary in ["none", "srt", "sbx"] {
        assert_eq!(
            chat_account(boundary, Some("max"), "/Users/p", true).unwrap_err(),
            (1, RUN_AS_YOU_BESIDE_MAX.to_string()),
            "{boundary}"
        );
    }
    let err = chat_account("none", Some("other-slug"), "/nonexistent", true).unwrap_err();
    assert!(
        err.1.contains("DERM_RUN_AS=you") && err.1.contains("--account other-slug"),
        "{err:?}"
    );
    // No account named: the person asked for it, as on Linux; nothing read.
    for boundary in ["none", "srt"] {
        assert!(chat_account(boundary, None, "/nonexistent", true)
            .unwrap()
            .is_none());
    }
}

/// C7 (B-C4 (c)): the profile admits the loopback ports the plan's values
/// name, each once; nothing else.
#[test]
fn p3b_r4_the_profiles_ports_are_the_loopback_ports_the_plan_names() {
    let env = vec![
        (
            "HTTPS_PROXY".to_string(),
            "http://u:p@127.0.0.1:41011".to_string(),
        ),
        (
            "ANTHROPIC_BASE_URL".to_string(),
            "http://127.0.0.1:41012/x".to_string(),
        ),
        (
            "DERM_OTLP_ENDPOINT".to_string(),
            "http://localhost:41013".to_string(),
        ),
        (
            "OTHER".to_string(),
            "http://[::1]:41011 and 10.0.0.1:99".to_string(),
        ),
        (
            "NO".to_string(),
            "https://api.anthropic.com:443".to_string(),
        ),
    ];
    assert_eq!(loopback_ports(&env), vec![41011, 41012, 41013]);
    assert!(loopback_ports(&[("X".into(), "127.0.0.1:0".into())]).is_empty());
}

#[test]
fn p3b_r4_the_chat_folder_and_the_headers_script_are_in_the_accounts_chats() {
    let h = "/private/var/lib/derm/agents/max";
    assert_eq!(chat_dir(h, "c1"), format!("{h}/chats/c1"));
    assert_eq!(
        otel_helper(h, "c1"),
        format!("{h}/chats/c1/otel-headers.sh")
    );
}

fn own(pid: u32, uid: u32) -> Owned {
    Owned {
        pid,
        ruid: uid,
        euid: uid,
        svuid: uid,
        zombie: false,
    }
}

/// Lock span (part 4a): an idle start's helper is past its sweep once sudo
/// itself or sudo's own child runs as the account with all three uids. A
/// sweep child (the helper's child, sudo's grandchild) never counts, nor a
/// process half dropped, nor a zombie.
#[test]
fn lock_span_the_helper_is_past_its_sweep_only_when_sudos_child_is_the_account() {
    const U: u32 = 47_611;
    const SUDO: u32 = 900;
    // 901 the helper (sudo's child), 902 a sweep child (the helper's).
    let parent = |p: u32| match p {
        901 => Some(SUDO),
        902 => Some(901),
        _ => None,
    };
    // Fix 3a: sudo_pid's image says the shape. Here sudo forked the
    // helper, so SUDO runs sudo's image; in the in-place shape it does not.
    let sudo = |p: u32| p == SUDO;
    let in_place = |_: u32| false;
    assert!(dropped_in(&[own(901, U)], &parent, &sudo, SUDO, U));
    assert!(
        dropped_in(&[own(SUDO, U)], &parent, &in_place, SUDO, U),
        "sudo exec'd it"
    );
    assert!(
        !dropped_in(&[own(902, U)], &parent, &sudo, SUDO, U),
        "a sweep child"
    );
    let mut half = own(901, U);
    half.svuid = 0;
    assert!(!dropped_in(&[half], &parent, &sudo, SUDO, U));
    let mut z = own(901, U);
    z.zombie = true;
    assert!(!dropped_in(&[z], &parent, &sudo, SUDO, U));
    assert!(!dropped_in(&[own(901, U + 1)], &parent, &sudo, SUDO, U));
    assert!(!dropped_in(&[], &parent, &sudo, SUDO, U));
}

/// Fix 3a, review 1 L1: sudo exec'd the helper in place (sudo_pid's image
/// is no longer sudo). Each sweep round forks a child of the helper, so of
/// sudo_pid, and that child drops to the account before `kill(-1)`: it
/// must not count. Only sudo_pid itself at the account's uids does.
#[test]
fn f3a_l1_in_place_a_sweep_child_of_sudo_pid_never_lets_the_lock_go() {
    const U: u32 = 47_611;
    const SUDO: u32 = 900;
    // 950: a sweep round's child, forked by the helper at SUDO.
    let parent = |p: u32| match p {
        950 => Some(SUDO),
        _ => None,
    };
    let in_place = |_: u32| false;
    assert!(
        !dropped_in(&[own(950, U)], &parent, &in_place, SUDO, U),
        "a sweep child of the in-place helper"
    );
    let mut root_helper = own(SUDO, U);
    root_helper.ruid = 0;
    root_helper.euid = 0;
    root_helper.svuid = 0;
    assert!(
        !dropped_in(&[root_helper, own(950, U)], &parent, &in_place, SUDO, U),
        "mid-sweep: the helper still root, its child the account"
    );
    assert!(dropped_in(&[own(SUDO, U)], &parent, &in_place, SUDO, U));
}

/// Fix 3a, review 1 L2: sudo's default pty shape (use_pty, on by default
/// since 1.9.14): sudo forks a monitor (sudo's image, root), the monitor
/// forks the helper. The helper (the monitor's child) at the account's
/// uids counts; its own sweep children never do, nor an account process
/// whose parent is a child of sudo that does not run sudo's image (the
/// helper in the fork shape), nor one whose "monitor" is not sudo's child.
#[test]
fn f3a_l2_pty_shape_the_monitors_child_counts_and_the_helpers_children_never() {
    const U: u32 = 47_611;
    const SUDO: u32 = 900;
    // pty: 905 the monitor, 906 the helper, 907 a sweep child.
    // fork shape: 901 the helper, 902 a sweep child, 903 its child.
    // 960 runs sudo's image but is not sudo_pid's child; 961 its child.
    let parent = |p: u32| match p {
        905 | 901 => Some(SUDO),
        906 => Some(905),
        907 => Some(906),
        902 => Some(901),
        903 => Some(902),
        961 => Some(960),
        960 => Some(1),
        _ => None,
    };
    let images = |p: u32| matches!(p, SUDO | 905 | 960);
    assert!(
        dropped_in(&[own(906, U)], &parent, &images, SUDO, U),
        "the helper under sudo's monitor"
    );
    assert!(!dropped_in(&[own(907, U)], &parent, &images, SUDO, U));
    assert!(
        !dropped_in(&[own(902, U)], &parent, &images, SUDO, U),
        "fork shape: the helper's child is told from a monitor's by image"
    );
    assert!(!dropped_in(&[own(903, U)], &parent, &images, SUDO, U));
    assert!(!dropped_in(&[own(961, U)], &parent, &images, SUDO, U));
    // The monitor's image is read: a child of sudo that is not sudo's image
    // is never a monitor.
    let no_monitor = |p: u32| p == SUDO;
    assert!(!dropped_in(&[own(906, U)], &parent, &no_monitor, SUDO, U));
    // In the in-place shape (sudo_pid not sudo's image) no grandchild counts.
    let in_place = |p: u32| p == 905;
    assert!(!dropped_in(&[own(906, U)], &parent, &in_place, SUDO, U));
}

/// Fix 3a, review 2 L1: after RCHK4-2 refused, `derm run` sends SIGTERM
/// to sudo; when that fails it says so (the chat runs on to its end and the
/// account stays held), and never claims the chat was stopped.
#[test]
fn f3a_r2l1_a_failed_sigterm_is_said_and_the_lock_stays() {
    let sent = std::cell::Cell::new(0u32);
    let ok = |p: u32| {
        sent.set(p);
        Ok(())
    };
    let lines = stop_refused(4242, "derm run: RCHK4-2 why", &ok);
    assert_eq!(sent.get(), 4242);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("RCHK4-2 why"));
    let eperm = |_: u32| Err(std::io::Error::from_raw_os_error(libc::EPERM));
    let lines = stop_refused(4242, "derm run: RCHK4-2 why", &eperm);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains("RCHK4-2 why"));
    let said = &lines[1];
    assert!(
        said.contains("could not be stopped") && said.contains("4242"),
        "{said}"
    );
    assert!(said.contains("held"), "the lock stays: {said}");
    // Fix 4 (review 3 I4): one sentence, no runs of spaces.
    assert_eq!(
        said,
        &format!(
            "derm run: the chat could not be stopped (SIGTERM to sudo, pid 4242: {}); it runs on until it ends, the account stays held by it (no other chat of the account starts), and derm run refuses at its end",
            std::io::Error::from_raw_os_error(libc::EPERM)
        )
    );
    assert!(!said.contains("  "), "{said}");
}

/// Fix 3a: the image read (`proc_pidpath`, PROC_PIDPATHINFO, which XNU
/// lets any user read: `bsd/kern/proc_info.c` NO_CHECK_SAME_USER) names a
/// child's program and root's launchd; macOS only.
#[cfg(target_os = "macos")]
#[test]
fn f3a_the_image_read_names_a_child_and_roots_launchd() {
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("5")
        .spawn()
        .unwrap();
    let mut seen = None;
    for _ in 0..50 {
        seen = image_of(child.id());
        if seen.as_deref() == Some("/bin/sleep") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(seen.as_deref(), Some("/bin/sleep"));
    assert_eq!(image_of(1).as_deref(), Some("/sbin/launchd"));
    assert_eq!(image_of(0x7fff_fff0), None);
}

/// p4b's request (B3-R6): the daemon's join routes a macOS account chat by
/// `agentUser.os == "macos"`, `account` (the slug) and `uid`; the record
/// keeps Linux's keys and adds C11's.
#[test]
fn p3b_r4_the_agent_user_record_has_linuxs_keys_and_c11s() {
    let r = agent_user_record(
        &acct("max"),
        "/usr/local/lib/derm/bin/claude",
        "ab12",
        true,
        None,
    );
    assert_eq!(r["os"], "macos");
    assert_eq!(r["user"], "derm-max");
    assert_eq!(r["account"], "max");
    assert_eq!(r["uid"], 47_611);
    assert_eq!(r["profileSha256"], "ab12");
    assert_eq!(r["projectLock"], "account");
    assert_eq!(r["idle"], true);
    assert!(r.get("how").is_some(), "{r}");
}

/// contracts/events.md 7.3 (request PA-2) asks for `agentUser.gate` and
/// `run.start`'s `gate.route` in an agent account's chat, with no exception
/// for macOS. Claude Code's gate is derm's own `--settings` block on both
/// systems, so the record says there what Linux's does.
#[test]
fn pa_2_a_claude_code_chats_gate_names_its_route_as_on_linux() {
    let record = |harness: &str| agent_user_record(&acct("max"), harness, "ab12", true, None);
    let r = record("/usr/local/lib/derm/bin/claude");
    let gate = json!({"expected": false, "how": "settings"});
    assert_eq!(r["gate"], gate, "{r}");
    #[cfg(target_os = "linux")]
    {
        let linux = crate::run::user::project::harness_gate(
            "claude-code",
            "/usr/local/bin/derm",
            None,
            None,
        );
        assert_eq!(gate, json!({"expected": linux.expected, "how": linux.how}));
    }
    // `run.start`'s own `gate`, once derm run has registered the block.
    assert_eq!(
        crate::run::account_gate_record(&r, true),
        json!({"expected": true, "route": "settings"})
    );
    // Codex's route is its own (`codex_gate`).
    let codex = record("/usr/local/lib/derm/bin/codex");
    assert_ne!(codex["gate"]["how"], "settings", "{codex}");
}

/// contracts/events.md section 5 leaves macOS's `agentUser` keys to C11 of
/// contracts/macos-accounts.md, whose list names each key a Claude Code or a
/// Codex chat's record holds, once, and no other.
#[test]
fn c11_lists_the_keys_macos_writes_in_agent_user() {
    let contract = include_str!("../../../../../../contracts/macos-accounts.md");
    let (_, c11) = contract.split_once("\n### C11.").expect("C11");
    let c11 = c11.split("\n### ").next().unwrap_or_default();
    let mut listed: Vec<&str> = c11
        .lines()
        .filter_map(|l| l.strip_prefix("- `")?.split('`').next())
        .collect();
    listed.sort_unstable();
    let record = |harness: &str| agent_user_record(&acct("max"), harness, "ab12", true, None);
    let claude = record("/usr/local/lib/derm/bin/claude");
    let mut codex = record("/usr/local/lib/derm/bin/codex");
    // As `wrap` puts it.
    codex["gate"] = codex_gate(&mut Vec::new(), None, G2B_BRIDGE).unwrap();
    for r in [claude, codex] {
        let mut written: Vec<&str> = r
            .as_object()
            .into_iter()
            .flat_map(|o| o.keys().map(String::as_str))
            .collect();
        written.sort_unstable();
        assert_eq!(listed, written);
    }
}

/// I-6, Tony's call (b) of 6 Dec 2026: `run.start` is posted before the
/// helper's sweep is known to have ended, so `sweep` says what derm run
/// asked for and never what came of it.
#[test]
fn i6_run_start_says_what_was_asked_and_never_a_result() {
    let rec = |idle| {
        agent_user_record(
            &acct("max"),
            "/usr/local/lib/derm/bin/claude",
            "ab12",
            idle,
            None,
        )
    };
    let asked = rec(true)["sweep"].as_str().unwrap_or_default().to_string();
    assert!(
        asked.starts_with("asked:") && asked.contains("or refuses the start"),
        "{asked}"
    );
    let none = rec(false)["sweep"].as_str().unwrap_or_default().to_string();
    assert!(none.starts_with("not asked:"), "{none}");
    for said in [asked, none] {
        for claim in ["passed", "clean", "swept", "was ended", "ran "] {
            assert!(!said.contains(claim), "{claim:?} in {said:?}");
        }
    }
}

// ---- P3B-R1: the end-of-chat sweep's run (C2 (6), RCHK6-3) ----

fn sh(script: &str) -> Vec<String> {
    ["/bin/sh", "-c", script].map(String::from).to_vec()
}

/// The end-of-chat sweep's line runs with no environment and nothing on
/// stdin, its exit read: 0 is `Ok`, anything else names the exit.
#[test]
fn p3b_r1_the_end_sweep_runs_with_no_environment_and_its_exit_decides() {
    let long = Duration::from_secs(20);
    assert_eq!(run_bounded(&sh("exit 0"), long), Ok(()));
    // No variable reaches it (sudo would clear them anyway, C5), and stdin
    // is at its end. (dash gives an unset PATH a default, so PATH is not
    // asked; `cargo test` sets CARGO.)
    assert_eq!(
        run_bounded(
            &sh("[ -z \"${HOME+x}${USER+x}${LOGNAME+x}${CARGO+x}\" ] && ! read x"),
            long
        ),
        Ok(())
    );
    let e = run_bounded(&sh("exit 3"), long).unwrap_err().to_string();
    assert!(e.contains("exit 3") || e.contains("exited 3"), "{e}");
    let e = run_bounded(&["/nonexistent/p5b-sudo".to_string()], long)
        .unwrap_err()
        .to_string();
    assert!(e.contains("/nonexistent/p5b-sudo"), "{e}");
}

/// A sweep that does not end within its bound is sent SIGTERM (sudo
/// passes it on to the helper, C2 (5)'s sources) and said; `derm run` does
/// not wait on it for ever.
#[test]
fn p3b_r1_a_sweep_past_its_bound_is_stopped_and_said() {
    let t = std::time::Instant::now();
    let e = run_bounded(&sh("sleep 30"), Duration::from_millis(300))
        .unwrap_err()
        .to_string();
    assert!(e.contains("did not finish within"), "{e}");
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
}

// ---- p5e: review 1 L4 / review 2 L1 and L2 ----

/// Review 2 L1: `kill`'s result is read and said: a pid that is not there
/// gives "could not be sent" with the reason, a child of ours "was sent".
#[test]
fn p5e_sigterms_result_is_checked_and_said() {
    // Above every pid_max, so no process can have it.
    let e = sigterm(0x7fff_fff0);
    assert!(
        e.starts_with("SIGTERM could not be sent to it: ") && e.contains("No such process"),
        "{e}"
    );
    let mut c = std::process::Command::new("/bin/sleep")
        .arg("5")
        .spawn()
        .unwrap();
    assert_eq!(sigterm(c.id()), "it was sent SIGTERM");
    let _ = c.wait();
}

/// Review 1 L4 / review 2 L1: a helper that ignores SIGTERM past the bound
/// is reported still running (the caller then keeps the account's lock),
/// with the signal's result; the helper's "swept, entries left" exit is
/// its own kind.
#[test]
fn p5e_a_sweep_that_ignores_sigterm_is_still_running_and_exit_2_is_left() {
    let t = std::time::Instant::now();
    let r = run_bounded(&sh("trap '' TERM; sleep 4"), Duration::from_millis(300));
    let Err(chat::SweepFail::Running(why)) = &r else {
        panic!("{r:?}");
    };
    assert!(
        why.contains("did not finish within")
            && why.contains("it was sent SIGTERM")
            && why.contains("still running"),
        "{why}"
    );
    assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
    assert_eq!(
        run_bounded(&sh("exit 2"), Duration::from_secs(20)),
        Err(chat::SweepFail::Left("/bin/sh exited 2".into()))
    );
    assert_eq!(
        run_bounded(&sh("exit 1"), Duration::from_secs(20)),
        Err(chat::SweepFail::Failed("/bin/sh exited 1".into()))
    );
}

/// `wrap` on a plan, with no daemon: a plan that is ready gets as far as the
/// refusal for that.
fn wrapped(env: &[(&str, &str)]) -> String {
    wrapped_words(env, &[])
}

/// [`wrapped`] with the person's own words (G2b PA-1).
fn wrapped_words(env: &[(&str, &str)], words: &[&str]) -> String {
    let words: Vec<String> = words.iter().map(|w| w.to_string()).collect();
    let mut p = Plan {
        env_set: env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        ..Plan::default()
    };
    let account = acct("max");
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
        words: &words,
        harness_args_at: Some(0),
        sign_in_sink: None,
        renewal: None,
        // G2b L-E (PA-13): the test build these tests read (a new field;
        // no assertion changed).
        build: crate::agents::macos::off::Build {
            test: true,
            lifted: &[],
        },
    };
    let (code, why) = wrap(&mut p, &w).unwrap_err();
    assert_eq!(code, 1);
    why
}

/// M15R-1: a macOS account chat starts only a harness derm gates there.
/// G2b L-B (changed assertion, recorded): Codex has derm's gate there now
/// (`codex_gate`), so a Codex chat goes on to the daemon's refusal; Pi does
/// not (PA-13).
#[test]
fn m15r_1_a_harness_with_no_derm_gate_does_not_start_as_a_macos_account() {
    let e = wrapped(&[("DERM_HARNESS", "codex")]);
    assert!(e.contains("start the daemon"), "{e}");
    {
        let id = "pi";
        let e = wrapped(&[("DERM_HARNESS", id)]);
        assert!(
            e.contains(&format!("macOS account chats are not ready for {id}"))
                && e.contains("ready on Linux"),
            "{e}"
        );
    }
    assert!(ready("a-new-one", &[], &[]).is_err(), "an allowlist");
    let e = wrapped(&[("DERM_HARNESS", "claude-code")]);
    assert!(e.contains("start the daemon"), "{e}");
}

/// M15R-2: the variables the real broker gives a Standard-tier chat it does
/// not know as an account's (`account` is `None` on macOS) refuse it: its
/// derm-egress admits every host.
#[test]
fn m15r_2_a_plan_with_a_proxy_does_not_start_as_a_macos_account() {
    use crate::secret::chain;
    let secret: derm_egress::secrets::Entry = serde_json::from_value(
        json!({"id": "x", "hosts": ["api.example.com"], "from": {"env": "X"}}),
    )
    .unwrap();
    let brokered = chain::plan_for(
        &chain::Input {
            harness: "claude-code",
            tier: "standard",
            boundary: "none",
            secrets: &[(secret, "placeholder".to_string())],
            egress_url: Some("http://derm:cred-1@127.0.0.1:4001"),
            ca_file: "/t/ca.pem",
            bundle_file: "/t/bundle.pem",
            fingerprint: "f",
        },
        None,
    )
    .unwrap();
    let mut env = vec![("DERM_HARNESS", "claude-code")];
    env.extend(brokered.env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    let e = wrapped(&env);
    assert!(
        e.contains("not ready for derm's secrets proxy") && e.contains("ready on Linux"),
        "{e}"
    );
    assert!(!e.contains("cred-1"), "{e}");
    for name in [
        "HTTPS_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NODE_USE_ENV_PROXY",
    ] {
        assert!(wrapped(&[("DERM_HARNESS", "claude-code"), (name, "x")]).contains(name));
    }
    let e = wrapped(&[("DERM_HARNESS", "claude-code"), ("NO_PROXY", "localhost")]);
    assert!(e.contains("start the daemon"), "{e}");
}

/// G2a line 6, U6 (review L5): the bridge's wiring. The chat's daemon
/// socket is the bridge's and no other; Claude Code's two hooks name the
/// bridge folder; the hook's variables are the plan's with `HOME` the
/// project home. A harness that is not Claude Code keeps its arguments.
#[test]
fn g2a_6_u6_the_plan_carries_the_bridges_socket_and_folder() {
    let block = serde_json::json!({"hooks": {
        "PreToolUse": [{"hooks": [{"type": "command", "command": "/usr/local/lib/derm/bin/derm",
            "args": ["hook", "claude-code", "pre"]}]}],
        "PostToolUse": [{"hooks": [{"type": "command", "command": "/usr/local/lib/derm/bin/derm",
            "args": ["hook", "claude-code", "post"]}]}],
    }});
    let plan = || Plan {
        args: vec![
            "--settings".into(),
            block.to_string(),
            "-p".into(),
            "hi".into(),
        ],
        env_set: vec![
            (
                "DERM_DAEMON_SOCKET".into(),
                "/Users/p/Library/Application Support/derm/daemon.sock".into(),
            ),
            ("DERM_CHAT_ID".into(), "c1".into()),
        ],
        ..Plan::default()
    };
    const DIR: &str = "/private/var/lib/derm/bridges/501/c1-0123456789abcdef";
    const SOCK: &str = "/private/var/lib/derm/bridges/501/c1-0123456789abcdef/daemon.sock";
    const HOME: &str = "/private/var/lib/derm/agents/max/projects/p/home";
    let mut p = plan();
    let vars = wire_bridge(&mut p, "claude-code", DIR, SOCK, HOME).unwrap();
    let sockets: Vec<&str> = p
        .env_set
        .iter()
        .filter(|(k, _)| k == "DERM_DAEMON_SOCKET")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(sockets, [SOCK], "the bridge's socket, and only it");
    let v: serde_json::Value = serde_json::from_str(&p.args[1]).unwrap();
    for event in ["PreToolUse", "PostToolUse"] {
        let args = v["hooks"][event][0]["hooks"][0]["args"].to_string();
        assert!(
            args.ends_with(&format!(r#""--bridge","{DIR}"]"#)),
            "{event}: {args}"
        );
    }
    assert_eq!(
        &p.args[2..],
        ["-p", "hi"],
        "Claude Code's own arguments stay"
    );
    assert!(
        vars.contains(&("DERM_DAEMON_SOCKET".into(), SOCK.into())),
        "{vars:?}"
    );
    assert!(
        vars.contains(&("DERM_CHAT_ID".into(), "c1".into())),
        "{vars:?}"
    );
    assert!(
        vars.contains(&(crate::gate::given::STARTED_HOME.into(), HOME.into())),
        "{vars:?}"
    );
    // Another harness: the socket still the bridge's; its arguments kept.
    let mut p = plan();
    wire_bridge(&mut p, "codex", DIR, SOCK, HOME).unwrap();
    assert_eq!(
        p.args[1],
        block.to_string(),
        "no --bridge for a harness that is not Claude Code"
    );
    assert!(p
        .env_set
        .contains(&("DERM_DAEMON_SOCKET".into(), SOCK.into())));
    // A Claude Code plan with no derm hooks is refused, never run unbridged.
    let mut p = Plan {
        args: vec!["-p".into(), "hi".into()],
        ..Plan::default()
    };
    assert!(wire_bridge(&mut p, "claude-code", DIR, SOCK, HOME).is_err());
}

/// G2b PA-1 (design section 3.1; contract line 1): C48 on a macOS account.
/// A Claude Code chat whose words give it stream input is driven by a
/// program; it is refused before anything else (here: before the daemon's
/// refusal, which a ready plan with no daemon gets), with C48's reason, the
/// one Linux gives (`driven::CLAUDE_DRIVEN`). PR-1 (run 49186745282): on
/// the base such a chat started as the account.
#[test]
fn g2b_a_a_driven_claude_code_chat_is_refused_on_a_macos_account() {
    let claude = [("DERM_HARNESS", "claude-code")];
    for words in [
        &["-p", "hi", "--input-format", "stream-json"][..],
        &["--input-format=stream-json", "-p"],
        &[
            "-p",
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
        ],
        &["-p", "hi", "--input-format", "stream-json", "--", "x"],
    ] {
        let e = wrapped_words(&claude, words);
        assert!(
            e.contains(crate::run::user::driven::CLAUDE_DRIVEN),
            "{words:?}: {e}"
        );
        assert!(!e.contains("start the daemon"), "{words:?}: {e}");
        // macOS has no root policy file (design section 5): not named.
        assert!(!e.contains("root's policy file"), "{words:?}: {e}");
    }
    // Undriven: on to the next refusal, the daemon's.
    for words in [
        &["-p", "hi"][..],
        &["-p", "stream-json"],
        &["--input-format", "text", "-p"],
    ] {
        let e = wrapped_words(&claude, words);
        assert!(e.contains("start the daemon"), "{words:?}: {e}");
    }
}

/// G2b PA-1, G4's every-word rule (`7f59005b`; design Look out for 1, RR-2):
/// a value option takes `--` as its value in Claude Code 2.1.322's
/// commander, so the words after it are still options, and a `--` hides
/// nothing.
#[test]
fn g2b_a_a_dashdash_value_does_not_hide_a_driven_chat_on_macos() {
    let claude = [("DERM_HARNESS", "claude-code")];
    for words in [
        &[
            "--append-system-prompt",
            "--",
            "--input-format",
            "stream-json",
            "-p",
        ][..],
        &["--", "--input-format", "stream-json"],
        &["-p", "--", "--input-format=stream-json"],
    ] {
        let e = wrapped_words(&claude, words);
        assert!(
            e.contains(crate::run::user::driven::CLAUDE_DRIVEN),
            "{words:?}: {e}"
        );
    }
}

/// G2b PA-1: C47 on a macOS account. Each of Codex's driver words, wherever
/// it stands, past a `--` too, is refused with C47's words, before the
/// readiness check (`ready`), so the refusal names the word whatever the
/// readiness table says. PR-1 (run 49189343620): with Codex in a probe
/// build's table, `codex ... -- app-server` started.
#[test]
fn g2b_a_codexs_driver_words_are_refused_on_a_macos_account() {
    use crate::run::user::driven::no_codex_driver;
    let codex = [("DERM_HARNESS", "codex")];
    for word in ["app-server", "exec-server", "remote-control", "mcp-server"] {
        for words in [
            vec![word],
            vec!["--", word],
            vec!["exec", "--json", "--", word],
            vec!["-m", "o3", word, "--listen", "stdio://"],
        ] {
            let e = wrapped_words(&codex, &words);
            assert_eq!(e, no_codex_driver(word), "{words:?}");
        }
    }
    // A prompt that holds the word inside one argument is not a driver word.
    let e = wrapped_words(&codex, &["exec", "--json", "why does remote-control fail?"]);
    assert!(!e.contains("lets another program drive Codex"), "{e}");
}

/// G2b PA-1 and PA-2: Remote Control on a macOS account. Its words
/// (`--rc`, `--remote-control`, their `=` forms, and the subcommands
/// `remote-control` and `rc`; `own_driven::claude_rc_word`) are refused as
/// on Linux (`89af9093`); and derm's block for an account chat holds
/// `disableRemoteControl: true`. `derm run` registers that block with
/// `on_account` = the macOS account (`run/mod.rs`, the `--settings` step),
/// which the root-macos chat checks from the stand-in's own arguments.
#[test]
fn g2b_a_the_macos_account_block_turns_remote_control_off() {
    use crate::run::user::driven::no_remote_control;
    let claude = [("DERM_HARNESS", "claude-code")];
    for (words, word) in [
        (&["--rc"][..], "--rc"),
        (&["--rc=box"], "--rc=box"),
        (&["--remote-control"], "--remote-control"),
        (&["-p", "hi", "--remote-control", "n"], "--remote-control"),
        (&["remote-control"], "remote-control"),
        (&["rc"], "rc"),
        (&["--append-system-prompt", "--", "--rc"], "--rc"),
    ] {
        let e = wrapped_words(&claude, words);
        assert_eq!(e, no_remote_control(word), "{words:?}");
    }
    // Only names sessions: on to the daemon's refusal.
    let e = wrapped_words(&claude, &["--remote-control-session-name-prefix", "box"]);
    assert!(e.contains("start the daemon"), "{e}");
    let mut p = Plan {
        program: "claude".into(),
        args: vec![
            "--settings".into(),
            r#"{"disableRemoteControl":false}"#.into(),
        ],
        ..Plan::default()
    };
    crate::run::claude_gate::register(&mut p, ROOT_DERM, Some(["--run-chat", "c1"]), true).unwrap();
    let at = p.args.iter().rposition(|a| a == "--settings").unwrap();
    let block: Value = serde_json::from_str(&p.args[at + 1]).unwrap();
    assert_eq!(block["disableRemoteControl"], true, "{block}");
}

/// The `-c` pairs on a Codex line, in order.
fn pairs_of(args: &[String]) -> Vec<String> {
    args.windows(2)
        .filter(|w| w[0] == "-c")
        .map(|w| w[1].clone())
        .collect()
}

const G2B_BRIDGE: &str = "/private/var/lib/derm/bridges/501/c1-0123456789abcdef";

/// G2b L-B (design section 3.2; PA-6 to PA-8; acceptance line 5): a macOS
/// account Codex chat starts (Codex is in the readiness list of a test
/// build) with derm's two hooks on Codex's own line, each naming the chat's
/// bridge and trusted by Codex's own hash, `features.hooks=true`, Linux's
/// pins, and `mcp_oauth_credentials_store="file"`, all before the person's
/// words and past a session subcommand; `run.start`'s `gate.expected` is
/// false (case 326).
#[test]
fn g2b_b_a_macos_codex_chat_gets_derms_hooks_and_trust() {
    use crate::run::user::codex_gate::codex_hook_hash;
    assert_eq!(ready("codex", &[], &[]), Ok(()));
    let mut args: Vec<String> = ["-c", "model_provider=\"derm-tap\"", "exec", "hi"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let gate = codex_gate(&mut args, Some(2), G2B_BRIDGE).unwrap();
    assert_eq!(gate, json!({"expected": false, "how": "session-flags"}));
    assert_eq!(
        args[..3],
        ["-c", "model_provider=\"derm-tap\"", "exec"],
        "{args:?}"
    );
    assert_eq!(args.last().map(String::as_str), Some("hi"), "{args:?}");
    let pairs = pairs_of(&args);
    let hooks = pairs
        .iter()
        .find(|p| p.starts_with("hooks="))
        .unwrap_or_else(|| panic!("no hooks pair: {args:?}"));
    let doc: toml_edit::DocumentMut = hooks.parse().unwrap();
    for (event, label, timeout, sub) in [
        ("PreToolUse", "pre_tool_use", 120, "pre"),
        ("PostToolUse", "post_tool_use", 30, "post"),
    ] {
        let cmd = doc["hooks"][event][0]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            cmd.starts_with(&format!(
                "'{ROOT_DERM}' hook codex {sub} --bridge '{G2B_BRIDGE}'"
            )),
            "{cmd}"
        );
        let state = &doc["hooks"]["state"][&format!("/<session-flags>/config.toml:{label}:0:0")];
        assert_eq!(state["enabled"].as_bool(), Some(true), "{hooks}");
        assert_eq!(
            state["trusted_hash"].as_str(),
            Some(codex_hook_hash(label, "*", &cmd, timeout).as_str()),
            "{hooks}"
        );
    }
    for want in [
        "features.hooks=true",
        "sandbox_mode=\"danger-full-access\"",
        "check_for_update_on_startup=false",
        "features.plugins=false",
        "features.apps=false",
        "features.skill_mcp_dependency_install=false",
        "notify=[]",
        "project_root_markers=[\".git\"]",
        "mcp_oauth_credentials_store=\"file\"",
        // PA-18, L-A's `CODE_MODE_PINS`, on the line.
        "features.code_mode=false",
        "features.code_mode_only=false",
        "features.code_mode_host=false",
    ] {
        assert!(pairs.iter().any(|p| p == want), "{want}: {pairs:?}");
    }
    // The tap names the provider, so derm names none.
    assert!(
        !pairs.iter().any(|p| p == "model_provider=\"openai\""),
        "{pairs:?}"
    );
    // With no provider named, derm pins OpenAI's.
    let mut bare = vec!["hi".to_string()];
    codex_gate(&mut bare, Some(0), G2B_BRIDGE).unwrap();
    assert!(
        pairs_of(&bare)
            .iter()
            .any(|p| p == "model_provider=\"openai\""),
        "{bare:?}"
    );
    assert_eq!(bare.last().map(String::as_str), Some("hi"));
}

/// G2b PA-7 (case 195; acceptance line 5): Codex's own sandbox is off on
/// its line and the start line says derm's profile is the chat's only
/// sandbox; a word or a managed file that keeps it on refuses, and so does
/// a word that would leave derm's gate (a macOS account chat has no
/// `--ungated`).
#[test]
fn g2b_b_codexs_own_sandbox_is_off_and_said() {
    let mut args = vec!["hi".to_string()];
    codex_gate(&mut args, Some(0), G2B_BRIDGE).unwrap();
    assert!(
        pairs_of(&args)
            .iter()
            .any(|p| p == crate::run::plan::CODEX_SANDBOX_OFF),
        "{args:?}"
    );
    for said in [
        "Codex's own sandbox is off here",
        "derm's profile is this chat's only sandbox",
    ] {
        assert!(CODEX_GATE_LINE.contains(said), "{said}: {CODEX_GATE_LINE}");
    }
    let etc = std::env::temp_dir().join(format!("derm-g2b-etc-{}", std::process::id()));
    std::fs::create_dir_all(&etc).unwrap();
    let w = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<String>>();
    for line in [
        &["-s", "read-only"][..],
        &["--sandbox=workspace-write"],
        &["-c", "sandbox_mode=\"read-only\""],
        &["-c", "default_permissions=\"workspace\""],
        &["--approve-for-me"],
        &["exec", "-s", "workspace-write", "hi"],
    ] {
        let e = codex_refusal(&w(line), Some(0), &w(line), &etc).unwrap_err();
        assert!(e.contains("keeps Codex's own sandbox on"), "{line:?}: {e}");
    }
    let e = codex_refusal(
        &w(&["--disable", "hooks"]),
        Some(0),
        &w(&["--disable", "hooks"]),
        &etc,
    )
    .unwrap_err();
    assert!(e.contains("no --ungated"), "{e}");
    assert_eq!(
        codex_refusal(&w(&["hi"]), Some(0), &w(&["hi"]), &etc),
        Ok(())
    );
    std::fs::write(
        etc.join("requirements.toml"),
        "sandbox_mode = \"read-only\"\n",
    )
    .unwrap();
    let e = codex_refusal(&w(&["hi"]), Some(0), &w(&["hi"]), &etc).unwrap_err();
    assert!(e.contains("requirements.toml sets sandbox_mode"), "{e}");
    let _ = std::fs::remove_dir_all(&etc);
}

/// A claude-code plan as `derm run` gives a macOS account chat with
/// `--tier whole`: the tap's route, no proxy (`run/plan.rs`).
fn whole_tier_plan(harness: &str) -> Plan {
    Plan {
        env_set: vec![
            ("DERM_HARNESS".into(), harness.into()),
            ("ANTHROPIC_BASE_URL".into(), "http://127.0.0.1:41011".into()),
        ],
        ..Plan::default()
    }
}

fn values<'a>(env: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    env.iter()
        .filter(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
        .collect()
}

/// G2b PA-10 (design 3.3; acceptance line 3): a macOS account chat gets its
/// own sign-in tunnel, as a Linux account chat does (case 283): the four
/// variables with its own URL and credential, its port among the ports the
/// profile admits beside the tap's, only its harness's sign-in host, and
/// `run.start`'s `agentUser.signInTunnel`. A second chat gets another port
/// and another credential, and its profile does not admit the first one's.
#[test]
fn g2b_c_a_macos_account_chat_gets_its_own_tunnel_and_port() {
    let none = |_: &str| None;
    let mut p = whole_tier_plan("claude-code");
    let r = sign_in_into(&mut p, "claude-code", &none, None, None)
        .unwrap()
        .expect("a macOS account chat gets its own sign-in tunnel");
    assert_eq!(r.hosts, ["platform.claude.com:443"]);
    let url = r.tunnel.url();
    assert!(
        url.starts_with("http://derm:") && url.ends_with(&format!("@127.0.0.1:{}", r.tunnel.port)),
        "the tunnel's own URL, with its credential"
    );
    assert_eq!(values(&p.env_set, "HTTPS_PROXY"), [url.as_str()]);
    assert_eq!(values(&p.env_set, "https_proxy"), [url.as_str()]);
    assert_eq!(values(&p.env_set, "NO_PROXY"), ["localhost,127.0.0.1,::1"]);
    assert_eq!(values(&p.env_set, "no_proxy"), ["localhost,127.0.0.1,::1"]);
    assert!(
        values(&p.env_set, "HTTP_PROXY").is_empty(),
        "the tap stays direct"
    );
    // The profile's ports: the tunnel's, beside the tap's.
    let ports = loopback_ports(&p.env_set);
    let mut want = vec![41011, r.tunnel.port];
    want.sort_unstable();
    assert_eq!(ports, want);
    ready("claude-code", &p.env_set, &r.env).expect("the route's own variables pass");
    let home = "/private/var/lib/derm/agents/max";
    let dir = format!("{home}/chats/c1");
    let store = format!("{home}/signin/claude-code");
    let claude = "/usr/local/lib/derm/bin/claude";
    let roots = vec![dir.clone()];
    let profile = |ports: &[u16]| {
        launch::helper_profile(
            "c1",
            &dir,
            home,
            &store,
            claude,
            &ProfileArgs {
                write_roots: &roots,
                ports,
                ..ProfileArgs::default()
            },
        )
        .unwrap()
    };
    let rule = |port: u16| format!("(allow network-outbound (remote ip \"localhost:{port}\"))");
    let text = profile(&ports);
    assert_eq!(text.matches(&rule(r.tunnel.port)).count(), 1, "{text}");
    // A second chat of the account: its own tunnel, port and credential.
    let mut q = whole_tier_plan("claude-code");
    let r2 = sign_in_into(&mut q, "claude-code", &none, None, None)
        .unwrap()
        .expect("the second chat's own tunnel");
    assert_ne!(r2.tunnel.port, r.tunnel.port);
    assert_ne!(r2.tunnel.url(), url, "another credential");
    let text2 = profile(&loopback_ports(&q.env_set));
    assert_eq!(text2.matches(&rule(r2.tunnel.port)).count(), 1, "{text2}");
    assert!(!text2.contains(&rule(r.tunnel.port)), "{text2}");
    // run.start's agentUser names the route's hosts (contracts/events.md).
    let rec = agent_user_record(&acct("max"), claude, "ab12", true, Some(&r.hosts));
    assert_eq!(rec["signInTunnel"], json!(["platform.claude.com:443"]));
    let rec = agent_user_record(&acct("max"), claude, "ab12", true, None);
    assert!(rec["signInTunnel"].is_null(), "{rec}");
    // Codex's route admits its sign-in host and its ChatGPT backend (BT-13).
    let mut c = whole_tier_plan("codex");
    let rc = sign_in_into(&mut c, "codex", &none, None, None)
        .unwrap()
        .expect("Codex's tunnel");
    assert_eq!(rc.hosts, ["auth.openai.com:443", "chatgpt.com:443"]);
}

/// G2b PA-10: the route is the chat's own tunnel and nothing else. `ready`
/// admits exactly the route's four variables with the URL `derm run` made;
/// derm-egress's (a Standard-tier chat, the real broker's plan), any other
/// proxy name, another value beside the route's, and a plan that already
/// holds a proxy when the route opens are refused.
#[test]
fn g2b_c_any_other_proxy_is_still_refused() {
    use crate::secret::chain;
    let none = |_: &str| None;
    // Review L1: the route's four variables as `sign_in_route` makes them
    // (run/user/sign_in.rs), built by hand, so `ready`'s own admission is
    // tested apart from the tunnel's opening.
    let url = "http://derm:route-pw@127.0.0.1:50001".to_string();
    let loopback = "localhost,127.0.0.1,::1".to_string();
    let route: Vec<(String, String)> = vec![
        ("HTTPS_PROXY".into(), url.clone()),
        ("https_proxy".into(), url.clone()),
        ("NO_PROXY".into(), loopback.clone()),
        ("no_proxy".into(), loopback),
    ];
    let mut p = whole_tier_plan("claude-code");
    p.env_set.extend(route.iter().cloned());
    ready("claude-code", &p.env_set, &route)
        .expect("the route's own four variables, as made, pass");
    let with = |extra: &[(&str, &str)]| {
        let mut env = p.env_set.clone();
        env.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        env
    };
    let refused = |env: &[(String, String)], what: &str| {
        let e = ready("claude-code", env, &route).expect_err(what);
        assert!(
            e.contains("not ready for derm's secrets proxy"),
            "{what}: {e}"
        );
    };
    refused(&with(&[("HTTP_PROXY", url.as_str())]), "HTTP_PROXY");
    refused(&with(&[("ALL_PROXY", url.as_str())]), "ALL_PROXY");
    refused(
        &with(&[("all_proxy", "socks5://127.0.0.1:1080")]),
        "all_proxy",
    );
    refused(&with(&[("NODE_USE_ENV_PROXY", "1")]), "NODE_USE_ENV_PROXY");
    refused(
        &with(&[("HTTPS_PROXY", "http://derm:other@127.0.0.1:4001")]),
        "a second HTTPS_PROXY",
    );
    refused(&with(&[("no_proxy", "*")]), "another no_proxy");
    // The route's own variable with another value.
    let mut swapped = p.env_set.clone();
    for (k, v) in &mut swapped {
        if k == "https_proxy" {
            *v = "http://derm:other@127.0.0.1:4001".into();
        }
    }
    refused(&swapped, "https_proxy of another value");
    // No route: every proxy name is refused, as before.
    let bare = vec![
        ("DERM_HARNESS".to_string(), "claude-code".to_string()),
        ("HTTPS_PROXY".to_string(), url.clone()),
    ];
    let e = ready("claude-code", &bare, &[]).expect_err("a proxy with no route");
    assert!(e.contains("not ready for derm's secrets proxy"), "{e}");
    // The real broker's plan (derm-egress, a Standard-tier chat's secret):
    // refused before any tunnel opens, never routed around.
    let secret: derm_egress::secrets::Entry = serde_json::from_value(
        json!({"id": "x", "hosts": ["api.example.com"], "from": {"env": "X"}}),
    )
    .unwrap();
    let brokered = chain::plan_for(
        &chain::Input {
            harness: "claude-code",
            tier: "standard",
            boundary: "none",
            secrets: &[(secret, "placeholder".to_string())],
            egress_url: Some("http://derm:cred-1@127.0.0.1:4001"),
            ca_file: "/t/ca.pem",
            bundle_file: "/t/bundle.pem",
            fingerprint: "f",
        },
        None,
    )
    .unwrap();
    let mut b = whole_tier_plan("claude-code");
    b.env_set
        .extend(brokered.env.iter().map(|(k, v)| (k.clone(), v.clone())));
    let before = b.env_set.clone();
    let e = sign_in_into(&mut b, "claude-code", &none, None, None)
        .err()
        .expect("a brokered plan is refused, not left without a route");
    assert!(e.contains("not ready for derm's secrets proxy"), "{e}");
    assert_eq!(b.env_set, before, "nothing was added to a refused plan");
}

/// G2b L-F, M12's block pins (design `g2b_settings_port_design.md` 2.4,
/// G-L2; the red doc's named gap, `g2b_lf_red.md`): derm's block pins the
/// nine names to exactly the values the helper gives the chat
/// (`launch::chat_env`), and `pin_block_env` writes them into derm's own
/// block, the last `--settings` before any `--`, changing nothing else of
/// it; with no derm block, or a value that is not a plain path, it
/// refuses.
#[test]
fn g2b_f_m12_the_block_pins_are_the_helpers_own_values() {
    let home = "/private/var/lib/derm/agents/max";
    let dir = format!("{home}/chats/c1");
    let ph = format!("{home}/projects/0123456789abcdef/home");
    let store = format!("{home}/signin/claude-code");
    let pins = claude_block_pins(&dir, &ph, &store).expect("the pins");
    let names: Vec<&str> = pins.iter().map(|(k, _)| *k).collect();
    assert_eq!(
        names,
        [
            "HOME",
            "PATH",
            "TMPDIR",
            "CLAUDE_CODE_TMPDIR",
            "SHELL",
            "CLAUDE_CODE_SHELL",
            "ZDOTDIR",
            "CLAUDE_CONFIG_DIR",
            "CLAUDE_SECURESTORAGE_CONFIG_DIR"
        ]
    );
    let env = super::super::chat_env(&super::super::ChatEnvSpec {
        account: "derm-max",
        home,
        chat: "c1",
        chat_dir: &dir,
        project_home: Some(&ph),
        codex_home: None,
        store: &store,
        token: "c0ffee00c0ffee00c0ffee00c0ffee00",
        plan_env: &[],
    })
    .unwrap();
    for (k, v) in &pins {
        let got: Vec<&str> = env
            .iter()
            .filter(|(n, _)| n == k)
            .map(|(_, x)| x.as_str())
            .collect();
        assert_eq!(got, [v.as_str()], "{k}: the chat's own value");
    }
    // Into derm's block, and nowhere else.
    let words: Vec<String> = ["-p", "hi", "--settings", r#"{"env":{"A":"1"}}"#]
        .iter()
        .map(|w| w.to_string())
        .collect();
    let mut p = crate::run::plan::Plan {
        program: "claude".into(),
        args: words.clone(),
        ..crate::run::plan::Plan::default()
    };
    crate::run::claude_gate::register(&mut p, ROOT_DERM, Some(["--run-chat", "c1"]), true).unwrap();
    let before = p.args.clone();
    crate::run::claude_gate::pin_block_env(&mut p.args, &pins).unwrap();
    assert_eq!(p.args.len(), before.len());
    assert_eq!(
        p.args[..4],
        before[..4],
        "the person's own --settings is left"
    );
    let at = p.args.iter().rposition(|w| w == "--settings").unwrap();
    let block: serde_json::Value = serde_json::from_str(&p.args[at + 1]).unwrap();
    for (k, v) in &pins {
        assert_eq!(block["env"][*k], serde_json::json!(v), "{k}");
    }
    let old: serde_json::Value = serde_json::from_str(&before[at + 1]).unwrap();
    assert_eq!(block["hooks"], old["hooks"]);
    assert_eq!(block["env"]["A"], "1");
    // No derm block, or a URL-like value: refused, nothing changed.
    let mut bare = words.clone();
    assert!(crate::run::claude_gate::pin_block_env(&mut bare, &pins).is_err());
    assert_eq!(bare, words);
    let bad = vec![("HOME", "http://u:p@127.0.0.1:1/x".to_string())];
    let mut args = before.clone();
    assert!(crate::run::claude_gate::pin_block_env(&mut args, &bad).is_err());
    assert_eq!(args, before);
}
