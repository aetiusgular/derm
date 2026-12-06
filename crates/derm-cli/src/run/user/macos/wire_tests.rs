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
    assert!(chat_account("none", Some("max"), "/Users/p", true)
        .unwrap()
        .is_none());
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
    assert!(dropped_in(&[own(901, U)], &parent, SUDO, U));
    assert!(
        dropped_in(&[own(SUDO, U)], &parent, SUDO, U),
        "sudo exec'd it"
    );
    assert!(
        !dropped_in(&[own(902, U)], &parent, SUDO, U),
        "a sweep child"
    );
    let mut half = own(901, U);
    half.svuid = 0;
    assert!(!dropped_in(&[half], &parent, SUDO, U));
    let mut z = own(901, U);
    z.zombie = true;
    assert!(!dropped_in(&[z], &parent, SUDO, U));
    assert!(!dropped_in(&[own(901, U + 1)], &parent, SUDO, U));
    assert!(!dropped_in(&[], &parent, SUDO, U));
}

/// p4b's request (B3-R6): the daemon's join routes a macOS account chat by
/// `agentUser.os == "macos"`, `account` (the slug) and `uid`; the record
/// keeps Linux's keys and adds C11's, with no `sweep` until I-6.
#[test]
fn p3b_r4_the_agent_user_record_has_linuxs_keys_and_c11s() {
    let r = agent_user_record(&acct("max"), "/usr/local/lib/derm/bin/claude", "ab12", true);
    assert_eq!(r["os"], "macos");
    assert_eq!(r["user"], "derm-max");
    assert_eq!(r["account"], "max");
    assert_eq!(r["uid"], 47_611);
    assert_eq!(r["profileSha256"], "ab12");
    assert_eq!(r["projectLock"], "account");
    assert_eq!(r["idle"], true);
    assert!(r.get("how").is_some() && r.get("sweep").is_none(), "{r}");
}
