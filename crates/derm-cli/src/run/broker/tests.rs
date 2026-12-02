//! The broker's wiring (integration w6's close, lane 6C's R1 with Tony's R2).
//! Values here are made-up strings, never a token's shape (rules section 5,
//! item 1).

use super::*;
use derm_egress::secrets::{File, From};

const VALUE: &str = "fake-secret-value-not-a-token-0000";

/// A home with a private `.derm`, a temp folder, and a value file of the
/// user's alone.
fn home(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!("dbroker-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let h = root.join("home");
    let t = root.join("tmp");
    std::fs::create_dir_all(h.join(".derm")).unwrap();
    std::fs::create_dir_all(&t).unwrap();
    for d in [&root, &h, &h.join(".derm"), &t] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let v = root.join("gh-value");
    std::fs::write(&v, format!("{VALUE}\n")).unwrap();
    std::fs::set_permissions(&v, std::fs::Permissions::from_mode(0o600)).unwrap();
    (h, t, v)
}

fn secrets_file(h: &Path, entries: Vec<Entry>) {
    secrets::save(
        &secrets::path_for(h),
        &File {
            version: 1,
            secrets: entries,
        },
    )
    .unwrap();
}

fn entry(id: &str, from: From) -> Entry {
    Entry {
        id: id.into(),
        hosts: vec!["api.github.com".into()],
        from,
        placement: None,
        note: None,
    }
}

fn chat<'a>(h: &'a Path, t: &'a Path, tier: &'a str, boundary: &'a str, dry: bool) -> Chat<'a> {
    Chat {
        chat: "derm-broker1",
        harness: "codex",
        tier,
        boundary,
        home: h,
        dry_run: dry,
        temp: t,
        account: None,
        project: "",
        terminal: true,
        in_chat: false,
        approved: false,
        renewal: None,
    }
}

fn no_env(_: &str) -> Option<String> {
    panic!("no value is read here")
}

fn srt_plan() -> Plan {
    Plan {
        srt_settings: Some(r#"{"network":{"allowedDomains":["api.github.com"]}}"#.into()),
        ..Plan::default()
    }
}

fn holds_value(p: &Plan, b: &Broker) -> bool {
    p.env_set.iter().any(|(_, v)| v.contains(VALUE))
        || p.notes.iter().any(|n| n.contains(VALUE))
        || p.srt_settings.as_deref().is_some_and(|s| s.contains(VALUE))
        || b.record
            .as_ref()
            .is_some_and(|r| r.to_string().contains(VALUE))
}

#[test]
fn a_chat_with_no_secrets_gets_no_broker_and_no_change() {
    let (h, t, _) = home("none");
    let mut p = srt_plan();
    let before = p.clone();
    let b = wire(&chat(&h, &t, "whole", "srt", false), &mut p, &no_env, None).unwrap();
    assert!(b.egress.is_none() && b.record.is_none() && b.trust_dir.is_none());
    assert_eq!(p, before);
}

/// Mac test w6, MW6-4 (srt's half): srt's allow list held derm's ports and
/// the sign-in host, so `gh api user` in a brokered srt chat got srt's own
/// "host is not on the allow list" until `--allow-host api.github.com:443`.
/// srt admits what its list holds and chains it to `parentProxy` (note AZ
/// C2), so each secret's host is admitted on 443, the one port derm-egress
/// swaps on (case 258); a dry run plans the same.
#[test]
fn mw6_4_under_srt_each_secrets_host_is_on_srts_allow_list() {
    let (h, t, v) = home("mw64srt");
    Ca::generate()
        .unwrap()
        .save(&ca::dir_for(&h), false)
        .unwrap();
    let mut e = entry("gh", From::File(v.to_string_lossy().into_owned()));
    e.hosts = vec!["api.github.com".into(), "uploads.github.com".into()];
    secrets_file(&h, vec![e]);
    for dry in [false, true] {
        let mut p = Plan {
            srt_settings: Some(r#"{"network":{"allowedDomains":["127.0.0.1:4318"]}}"#.into()),
            ..Plan::default()
        };
        let _b = wire(&chat(&h, &t, "whole", "srt", dry), &mut p, &no_env, None).unwrap();
        let s: Value = serde_json::from_str(p.srt_settings.as_deref().unwrap()).unwrap();
        assert_eq!(
            s["network"]["allowedDomains"],
            serde_json::json!([
                "127.0.0.1:4318",
                "api.github.com:443",
                "uploads.github.com:443"
            ]),
            "dry {dry}"
        );
    }
}

#[test]
fn under_srt_the_broker_starts_and_srt_chains_to_it_and_no_value_leaves_this_process() {
    let (h, t, v) = home("srt");
    Ca::generate()
        .unwrap()
        .save(&ca::dir_for(&h), false)
        .unwrap();
    secrets_file(
        &h,
        vec![entry("gh", From::File(v.to_string_lossy().into_owned()))],
    );
    let mut p = srt_plan();
    let b = wire(&chat(&h, &t, "whole", "srt", false), &mut p, &no_env, None).unwrap();
    let egress = b.egress.as_ref().expect("started");
    let s: Value = serde_json::from_str(p.srt_settings.as_deref().unwrap()).unwrap();
    assert_eq!(s["network"]["parentProxy"]["https"], egress.url());
    assert_eq!(s["network"]["allowedDomains"][0], "api.github.com", "kept");
    let ph = p
        .env_set
        .iter()
        .find(|(k, _)| k == "DERM_SECRET_GH")
        .map(|(_, v)| v.clone())
        .unwrap();
    assert!(ph.starts_with("dermsecret_gh_"), "{ph}");
    let ca_file = p
        .env_set
        .iter()
        .find(|(k, _)| k == "NODE_EXTRA_CA_CERTS")
        .map(|(_, v)| PathBuf::from(v))
        .unwrap();
    let trust = b.trust_dir.clone().unwrap();
    assert!(ca_file.starts_with(&trust) && ca_file.exists());
    assert!(trust.starts_with(&t), "never under ~/.derm");
    let r = b.record.clone().unwrap();
    assert_eq!(r["brokered"], true);
    assert_eq!(r["port"], egress.port());
    assert_eq!(r["ids"][0], "gh");
    assert!(p
        .notes
        .iter()
        .any(|n| n.contains("brokered by derm-egress")));
    assert!(!holds_value(&p, &b));
}

#[test]
fn a_dry_run_reads_no_value_and_starts_nothing() {
    let (h, t, v) = home("dry");
    secrets_file(
        &h,
        vec![entry("gh", From::File(v.to_string_lossy().into_owned()))],
    );
    let mut p = Plan::default();
    let b = wire(
        &chat(&h, &t, "standard", "none", true),
        &mut p,
        &no_env,
        None,
    )
    .unwrap();
    assert!(b.egress.is_none() && b.trust_dir.is_none());
    assert!(p.env_set.iter().any(|(k, _)| k == "HTTPS_PROXY"));
    assert!(p
        .notes
        .iter()
        .any(|n| n.contains("brokered by derm-egress")));
    // The trust folder's name carries a random part (W6C-S9): none is left.
    assert!(std::fs::read_dir(&t).unwrap().all(|e| !e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with("derm-trust-")));
}

/// Lane L4's request R4: a chat run as an agent account with no other
/// boundary is brokered (its own network is loopback only), and a Claude
/// subscription token is refused there (note CB 4.1). A dry run, so no
/// value is read and nothing starts.
#[test]
fn an_agent_account_chat_is_brokered_and_refuses_a_subscription_token() {
    let (h, t, v) = home("acct");
    secrets_file(
        &h,
        vec![entry("gh", From::File(v.to_string_lossy().into_owned()))],
    );
    let mut c = chat(&h, &t, "whole", "none", true);
    c.account = Some("derm-max");
    let mut p = Plan::default();
    let b = wire(&c, &mut p, &no_env, None).unwrap();
    assert!(b.record.is_none(), "brokered: {:?}", b.record);
    assert!(p.env_set.iter().any(|(k, _)| k == "HTTPS_PROXY"));
    assert!(
        p.notes.iter().any(|n| n.contains("derm-max")),
        "{:?}",
        p.notes
    );
    // The same chat as the person is not brokered (case 218's rule).
    let mut q = Plan::default();
    let b = wire(&chat(&h, &t, "whole", "none", true), &mut q, &no_env, None).unwrap();
    assert_eq!(b.record.unwrap()["brokered"], false);
    // A subscription token is refused in the account's chat, and only there.
    secrets_file(
        &h,
        vec![entry("claude", From::Env("CLAUDE_CODE_OAUTH_TOKEN".into()))],
    );
    let mut p = Plan::default();
    let Err(e) = wire(&c, &mut p, &no_env, None) else {
        panic!("a subscription token was carried in an account's chat");
    };
    assert!(
        e.contains("subscription token") && e.contains("derm agents login"),
        "{e}"
    );
    let mut p = Plan::default();
    assert!(wire(&chat(&h, &t, "whole", "none", true), &mut p, &no_env, None).is_ok());
}

#[test]
fn a_chat_that_is_not_brokered_loses_its_env_sourced_variables() {
    let (h, t, _) = home("plain");
    secrets_file(&h, vec![entry("gh", From::Env("GH_TOKEN".into()))]);
    let mut p = Plan {
        env_set: vec![("GH_TOKEN".into(), "x".into())],
        ..Plan::default()
    };
    let b = wire(&chat(&h, &t, "whole", "none", false), &mut p, &no_env, None).unwrap();
    assert!(b.egress.is_none());
    assert!(p.env_remove.contains(&"GH_TOKEN".to_string()));
    assert!(!p.env_set.iter().any(|(k, _)| k == "GH_TOKEN"));
    assert_eq!(b.record.unwrap()["brokered"], false);
    // Under sbx too (case 218), and the line names sbx's own store.
    let mut q = Plan::default();
    wire(
        &chat(&h, &t, "standard", "sbx", false),
        &mut q,
        &no_env,
        None,
    )
    .unwrap();
    assert!(q.env_remove.contains(&"GH_TOKEN".to_string()));
    assert!(q.notes.iter().any(|n| n.contains("sbx secret set")));
}

#[test]
fn a_missing_ca_or_an_unreadable_value_refuses_the_start_and_leaves_nothing() {
    let (h, t, _) = home("refuse");
    secrets_file(
        &h,
        vec![entry("gh", From::File("/nonexistent/derm".into()))],
    );
    let mut p = srt_plan();
    let e = wire(&chat(&h, &t, "whole", "srt", false), &mut p, &no_env, None)
        .err()
        .unwrap();
    assert!(e.contains("derm secret ca create"), "{e}");
    Ca::generate()
        .unwrap()
        .save(&ca::dir_for(&h), false)
        .unwrap();
    let e = wire(&chat(&h, &t, "whole", "srt", false), &mut p, &no_env, None)
        .err()
        .unwrap();
    assert!(e.contains("secret gh"), "{e}");
    // The trust folder's name carries a random part (W6C-S9): none is left.
    assert!(std::fs::read_dir(&t).unwrap().all(|e| !e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with("derm-trust-")));
}

#[test]
fn the_policy_carries_the_model_hosts_and_each_secrets_placement() {
    let mut a = entry("gh", From::File("/x".into()));
    a.placement = Some(vec!["query:key".into()]);
    let mut b = entry("npm", From::File("/y".into()));
    b.placement = Some(vec!["body:auth.token".into(), "query:t".into()]);
    let c = entry("plain", From::File("/z".into()));
    let pol = policy_for(&[a, b, c]);
    let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
    assert_eq!(pol.swap_body, vec![pair("npm", "auth.token")]);
    assert_eq!(pol.swap_query, vec![pair("gh", "key"), pair("npm", "t")]);
    assert!(pol.model_hosts.iter().any(|h| h == "api.anthropic.com"));
    assert!(pol.allow.is_none());
}

#[test]
fn the_file_a_secret_is_read_from_is_hidden_by_every_sandbox_derm_writes() {
    // Integration w6's review, W6C-S1: `derm secret add --file` kept the
    // value out of the environment but left the file readable to a
    // sandboxed `cat`. srt's `denyRead` and the Standard tier's denies now
    // name it, as written and by its real path.
    let (h, _t, v) = home("hide");
    // The value file through a linked folder (the broker refuses a final
    // link, so a file named through one could not start a chat; W6C-R9).
    std::os::unix::fs::symlink(v.parent().unwrap(), h.join("keys")).unwrap();
    let link = h.join("keys").join(v.file_name().unwrap());
    secrets_file(
        &h,
        vec![entry("gh", From::File(link.to_string_lossy().into_owned()))],
    );
    let files = crate::secret::value_files(&h);
    let real = std::fs::canonicalize(&v).unwrap();
    assert!(
        files.contains(&link.to_string_lossy().into_owned()),
        "{files:?}"
    );
    assert!(
        files.contains(&real.to_string_lossy().into_owned()),
        "{files:?}"
    );
    let ctx = crate::connect::sandbox::Context {
        home: h.to_string_lossy().into_owned(),
        folders: vec![h.join("work").to_string_lossy().into_owned()],
        daemon_dir: None,
        data_dir: None,
        allowed_domains: Vec::new(),
        tmp_to_chat: false,
    };
    let denied = crate::connect::sandbox::denied_reads(&ctx);
    assert!(
        denied.contains(&real.to_string_lossy().into_owned()),
        "{denied:?}"
    );
    // Codex's profile carries the same denies.
    assert!(
        crate::connect::sandbox::codex_profile(&ctx).contains(&real.to_string_lossy().into_owned())
    );
}

/// Request PB-1 (lane PB's request 1; I-4): a chat gets only the secrets
/// bound to its own project, a chat in no project only the unbound ones,
/// and the start names what was left out. Shown by a dry run, which reads
/// no value: the plan holds a placeholder per secret the chat gets.
#[test]
fn pb_r1_a_chat_gets_only_the_secrets_bound_to_its_project() {
    let (h, t, v) = home("pbr1");
    let a = "aaaaaaaaaaaaaaaa";
    let b = "bbbbbbbbbbbbbbbb";
    secrets_file(
        &h,
        vec![
            entry("gh-a", From::File(v.to_string_lossy().into_owned())),
            entry("gh-b", From::File(v.to_string_lossy().into_owned())),
            entry("free", From::File(v.to_string_lossy().into_owned())),
        ],
    );
    let mut bind = derm_egress::bind::Bindings::default();
    bind.projects.insert("gh-a".into(), vec![a.into()]);
    bind.projects.insert("gh-b".into(), vec![b.into()]);
    derm_egress::bind::save(&derm_egress::bind::path_for(&h), &bind).unwrap();
    for (project, kept, left) in [
        (a, "gh-a", vec!["gh-b"]),
        (b, "gh-b", vec!["gh-a"]),
        ("", "free", vec!["gh-a", "gh-b"]),
    ] {
        let mut p = srt_plan();
        let mut c = chat(&h, &t, "whole", "srt", true);
        c.project = project;
        let _b = wire(&c, &mut p, &no_env, None).unwrap();
        let text = format!("{p:?}");
        assert!(text.contains(kept), "{project}: {text}");
        for l in &left {
            let note = p.notes.iter().find(|n| n.contains(l));
            assert!(
                note.is_some(),
                "{project}: {l} named as left out: {:?}",
                p.notes
            );
        }
    }
}

/// Case 283 and Tony's 22 Nov call, for an agent account's brokered chat,
/// whose `HTTPS_PROXY` is derm-egress: the harness's own sign-in host passes
/// through unread (a renewal's tokens stay in the harness's TLS, note CB
/// 4.1), and claude.ai's connector proxy is closed. A person's own chat gets
/// neither.
#[test]
fn case_283_an_account_chats_egress_passes_its_sign_in_host_and_closes_mcp_proxy() {
    let (pass, deny) = account_egress("claude-code", Some("derm-max"));
    assert_eq!(pass, vec![("platform.claude.com".to_string(), 443)]);
    assert_eq!(deny, vec!["mcp-proxy.anthropic.com".to_string()]);
    let (pass, deny) = account_egress("codex", Some("derm-max"));
    assert_eq!(
        pass,
        vec![
            ("auth.openai.com".to_string(), 443),
            ("chatgpt.com".to_string(), 443)
        ],
        "BT-13: an account Codex chat reaches its ChatGPT backend unread"
    );
    assert_eq!(deny, vec!["mcp-proxy.anthropic.com".to_string()]);
    let (pass, deny) = account_egress("pi", Some("derm-max"));
    assert!(pass.is_empty());
    assert_eq!(deny.len(), 1);
}

/// Tony's call 2a (red first): the person's own brokered chats pass their
/// harness's sign-in host through unread too, so a renewal there no longer
/// goes through derm-egress's TLS termination (`acctP_fix.md`, Look out for
/// 9); `mcp-proxy.anthropic.com` stays closed for agent accounts only, so a
/// person's chat keeps its claude.ai connectors.
#[test]
fn call_2a_a_persons_brokered_chat_passes_its_sign_in_host_and_keeps_its_connectors() {
    let (pass, deny) = account_egress("claude-code", None);
    assert_eq!(pass, vec![("platform.claude.com".to_string(), 443)]);
    assert!(deny.is_empty(), "{deny:?}");
    let (pass, deny) = account_egress("codex", None);
    assert_eq!(pass, vec![("auth.openai.com".to_string(), 443)]);
    assert!(deny.is_empty(), "{deny:?}");
    assert_eq!(account_egress("pi", None), (Vec::new(), Vec::new()));
}

/// BT-12 (P box test, high; red first): an agent account's brokered chat
/// reached every host but `mcp-proxy.anthropic.com` through derm-egress,
/// which runs as the person, past the account's loopback-only firewall
/// (`example.com` 200 from inside the chat, box step 15). Its egress allows
/// only its secrets' own hosts and its harness's sign-in pass-through; a
/// person's own chat keeps no allow list.
#[test]
fn bt_12_an_account_chats_egress_reaches_only_its_secrets_hosts_and_the_pass_through() {
    use derm_egress::{decide_with, Blocked, Outbound};
    let entries = vec![entry("gh", From::Env("GH_X".into()))];
    let blocked = |p: &Policy, host: &str| {
        decide_with(
            &Outbound {
                connect_host: host,
                sni: Some(host),
                target: "",
                headers: &[],
                body: b"",
            },
            &[],
            p,
        )
        .blocked
    };
    let (acct, pass) = egress_rules(&entries, "claude-code", Some("derm-box"));
    assert_eq!(pass, vec![("platform.claude.com".to_string(), 443)]);
    assert_eq!(blocked(&acct, "example.com"), Some(Blocked::NotAllowed));
    assert_eq!(
        blocked(&acct, "api.anthropic.com"),
        Some(Blocked::NotAllowed)
    );
    assert_eq!(blocked(&acct, "api.github.com"), None);
    assert_eq!(blocked(&acct, "platform.claude.com"), None);
    assert!(blocked(&acct, "mcp-proxy.anthropic.com").is_some());
    let (person, _) = egress_rules(&entries, "claude-code", None);
    assert!(person.allow.is_none(), "{:?}", person.allow);
    assert_eq!(blocked(&person, "example.com"), None);
    assert_eq!(blocked(&person, "mcp-proxy.anthropic.com"), None);
}

/// MP-1 (P Mac test; red first): under srt with the sign-in host shut (srt
/// on macOS with a keychain store, case 186; Codex with a keyring, FP5R-5),
/// the start said derm-egress passes that host through for renewal, a route
/// srt never opens. The note names a pass-through only where the boundary
/// admits the host.
#[test]
fn mp_1_the_egress_note_names_no_pass_through_the_boundary_keeps_shut() {
    let (h, t, v) = home("mp1");
    Ca::generate()
        .unwrap()
        .save(&ca::dir_for(&h), false)
        .unwrap();
    secrets_file(
        &h,
        vec![entry("gh", From::File(v.to_string_lossy().into_owned()))],
    );
    let says = |p: &Plan| {
        p.notes
            .iter()
            .any(|n| n.contains("passes auth.openai.com:443 through"))
    };
    let mut shut = srt_plan();
    let _b = wire(
        &chat(&h, &t, "whole", "srt", false),
        &mut shut,
        &no_env,
        None,
    )
    .unwrap();
    assert!(!says(&shut), "{:?}", shut.notes);
    let mut open = Plan {
        srt_settings: Some(
            r#"{"network":{"allowedDomains":["api.github.com","auth.openai.com:443"]}}"#.into(),
        ),
        ..Plan::default()
    };
    let _b = wire(
        &chat(&h, &t, "whole", "srt", false),
        &mut open,
        &no_env,
        None,
    )
    .unwrap();
    assert!(says(&open), "{:?}", open.notes);
    let mut none = Plan::default();
    let _b = wire(
        &chat(&h, &t, "standard", "none", false),
        &mut none,
        &no_env,
        None,
    )
    .unwrap();
    assert!(says(&none), "{:?}", none.notes);
}

/// MP-3 (P Mac test 2, info; red first): MP-1's fix filtered the start
/// line only, so `run.start`'s `broker.passThrough` still named
/// `platform.claude.com:443` under srt on macOS, where srt keeps that host
/// shut (chat `derm-906288df2f1a`). The record's `passThrough` lists what
/// the boundary admits, as the note does, and `passThroughShut` what
/// derm-egress would pass but the boundary keeps shut.
#[test]
fn mp_3_the_record_names_no_pass_through_the_boundary_keeps_shut() {
    let (h, t, v) = home("mp3");
    Ca::generate()
        .unwrap()
        .save(&ca::dir_for(&h), false)
        .unwrap();
    secrets_file(
        &h,
        vec![entry("gh", From::File(v.to_string_lossy().into_owned()))],
    );
    let rec = |b: &Broker| b.record.clone().unwrap();
    let mut shut = srt_plan();
    let b = wire(
        &chat(&h, &t, "whole", "srt", false),
        &mut shut,
        &no_env,
        None,
    )
    .unwrap();
    assert_eq!(rec(&b)["passThrough"], json!([]), "{}", rec(&b));
    assert_eq!(
        rec(&b)["passThroughShut"],
        json!(["auth.openai.com:443"]),
        "{}",
        rec(&b)
    );
    let mut open = Plan {
        srt_settings: Some(
            r#"{"network":{"allowedDomains":["api.github.com","auth.openai.com:443"]}}"#.into(),
        ),
        ..Plan::default()
    };
    let b = wire(
        &chat(&h, &t, "whole", "srt", false),
        &mut open,
        &no_env,
        None,
    )
    .unwrap();
    assert_eq!(rec(&b)["passThrough"], json!(["auth.openai.com:443"]));
    assert!(rec(&b).get("passThroughShut").is_none(), "{}", rec(&b));
    let mut none = Plan::default();
    let b = wire(
        &chat(&h, &t, "standard", "none", false),
        &mut none,
        &no_env,
        None,
    )
    .unwrap();
    assert_eq!(rec(&b)["passThrough"], json!(["auth.openai.com:443"]));
    assert!(rec(&b).get("passThroughShut").is_none(), "{}", rec(&b));
}

/// F4R-12 (P fix 4's review, low; red first): a secret bound to a host the
/// chat's sign-in route passes through unread, from before `derm secret add`
/// refused one, took that host out of the pass-through. Such a chat's
/// brokered start is refused, naming the secret; a person's own Codex chat,
/// whose route does not pass `chatgpt.com`, is not.
#[test]
fn f4r_12_a_secret_bound_to_the_sign_in_route_refuses_the_brokered_start() {
    let mut e = entry("old", From::Env("X".into()));
    e.hosts = vec!["Auth.OpenAI.com".into()];
    let why = sign_in_binding_refusal(std::slice::from_ref(&e), "codex", Some("derm-max")).unwrap();
    assert!(
        why.contains("old") && why.contains("derm secret remove old"),
        "{why}"
    );
    e.hosts = vec!["chatgpt.com".into()];
    assert!(sign_in_binding_refusal(std::slice::from_ref(&e), "codex", Some("derm-max")).is_some());
    assert!(sign_in_binding_refusal(std::slice::from_ref(&e), "codex", None).is_none());
    e.hosts = vec!["api.github.com".into()];
    assert!(sign_in_binding_refusal(&[e], "codex", Some("derm-max")).is_none());
}

// ---- Step S, S4: secrets follow the sign-in mode (S research, S0; note CF) ----

/// Plan 3.5 S4 (Tony's calls 22 and 23): a brokered chat's secrets in ask
/// mode are asked once at the chat's start, with the secrets' names on the
/// card, and derm-egress swaps none until that start is approved. With no
/// approval, `wire` names the ask in the plan's notes and in `run.start`'s
/// record, and starts no swap for the secret. The settings shape is note
/// CF's proposal (section 9).
#[test]
fn s4_a_secret_in_ask_mode_is_named_on_the_start_ask_and_not_swapped_before_a_yes() {
    use std::os::unix::fs::PermissionsExt;
    let (h, t, v) = home("s4ask");
    Ca::generate()
        .unwrap()
        .save(&ca::dir_for(&h), false)
        .unwrap();
    secrets_file(
        &h,
        vec![entry("gh", From::File(v.to_string_lossy().into_owned()))],
    );
    let s = h.join(".derm/settings.json");
    std::fs::write(&s, r#"{"version":1,"signin":{"secrets":{"gh":"ask"}}}"#).unwrap();
    std::fs::set_permissions(&s, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut p = srt_plan();
    let b = wire(&chat(&h, &t, "whole", "srt", false), &mut p, &no_env, None).unwrap();
    assert!(
        p.notes
            .iter()
            .any(|n| n.contains("gh") && n.contains("ask")),
        "{:?}",
        p.notes
    );
    let r = b.record.clone().expect("run.start's broker record");
    assert_eq!(r["ask"], serde_json::json!(["gh"]), "{r}");
    assert_eq!(r["approved"], false, "{r}");
    assert!(
        b.egress.is_none(),
        "no swap before the start is approved: derm-egress started at {:?}",
        b.egress.as_ref().map(|e| e.port())
    );
    assert!(!holds_value(&p, &b));
}

/// Review SR-7 and SR-14 (S4's yes): after the approver's yes derm run
/// wires again with the start approved: derm-egress starts with the swap,
/// the record says approved, and the plan's notes are those of the second
/// wiring alone (no "reads no value" line left from before the yes, no
/// line twice).
#[cfg(unix)]
#[test]
fn sr_7_a_yes_rewires_and_leaves_no_note_from_before_it() {
    use std::os::unix::fs::PermissionsExt;
    let (h, t, v) = home("sr7");
    Ca::generate()
        .unwrap()
        .save(&ca::dir_for(&h), false)
        .unwrap();
    secrets_file(
        &h,
        vec![entry("gh", From::File(v.to_string_lossy().into_owned()))],
    );
    let s = h.join(".derm/settings.json");
    std::fs::write(&s, r#"{"version":1,"signin":{"secrets":{"gh":"ask"}}}"#).unwrap();
    std::fs::set_permissions(&s, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut p = srt_plan();
    p.notes.push("a note from before the broker".into());
    let mark = p.notes.len();
    let first = wire(&chat(&h, &t, "whole", "srt", false), &mut p, &no_env, None).unwrap();
    assert!(first.egress.is_none());
    let yes = Chat {
        approved: true,
        ..chat(&h, &t, "whole", "srt", false)
    };
    let b = wire_after_yes(&yes, &mut p, &no_env, None, mark).unwrap();
    assert!(b.egress.is_some(), "derm-egress starts after the yes");
    let r = b.record.clone().unwrap();
    assert_eq!(r["approved"], true, "{r}");
    assert_eq!(r["ask"], serde_json::json!(["gh"]), "{r}");
    assert_eq!(p.notes[0], "a note from before the broker");
    assert!(
        !p.notes
            .iter()
            .any(|n| n.contains("until the approver says yes")),
        "{:?}",
        p.notes
    );
    let mut seen = std::collections::HashSet::new();
    for n in &p.notes {
        assert!(seen.insert(n.clone()), "twice: {n}");
    }
    assert!(!holds_value(&p, &b));
}
