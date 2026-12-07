//! `gate.test.ts`'s cases (the hook core at `e29ce27`), ported with the
//! module: the text a shell call is checked on (S7), full access (case 83,
//! W4-S3), and the install records (cases 132, 133; W5C-S9, W5R-4, W5R2-1).

use super::*;
use serde_json::json;

fn policy(v: Value) -> LoadedPolicy {
    LoadedPolicy {
        policy: derm_core::policy::parse(&v.to_string()).expect("policy"),
        problem: None,
    }
}

fn allow_bash() -> LoadedPolicy {
    policy(json!({"version": 1, "rules": [{"tool": "bash", "action": "allow"}]}))
}

fn call(harness: &str, tool: &str, input: Value) -> GateCall {
    GateCall {
        harness: harness.into(),
        tool: tool.into(),
        tool_input: input,
        ..GateCall::default()
    }
}

fn no_env() -> Env {
    Env::default()
}

#[test]
fn a_workdir_beside_the_command_is_checked() {
    let a = decide_call(
        &allow_bash(),
        &call(
            "opencode",
            "bash",
            json!({"command": "sed -i s/a/b/ settings.json", "workdir": "/home/u/.claude"}),
        ),
        &no_env(),
    );
    assert_eq!(a.action, Action::Ask);
    let b = decide_call(
        &allow_bash(),
        &call(
            "opencode",
            "bash",
            json!({"command": "cat policy.json", "workdir": "/home/u/.derm/"}),
        ),
        &no_env(),
    );
    assert_eq!(b.action, Action::Ask);
    assert!(b.reason.contains("control file"), "{}", b.reason);
}

#[test]
fn the_description_is_left_out() {
    let a = decide_call(
        &allow_bash(),
        &call(
            "claude-code",
            "Bash",
            json!({"command": "ls -la", "description": "List the files in ~ (all of them!)", "timeout": 5000}),
        ),
        &no_env(),
    );
    assert_eq!(a.action, Action::Allow);
    assert_eq!(
        input_text_for(
            "bash",
            &json!({"command": "ls", "description": "x ~", "timeout": 5})
        )
        .unwrap(),
        "ls\n5"
    );
    assert_eq!(
        input_text_for("bash", &json!({"command": "ls -la"})).unwrap(),
        "ls -la"
    );
}

fn ask_bash() -> LoadedPolicy {
    policy(
        json!({"version": 1, "rules": [{"tool": "bash", "action": "ask"}, {"tool": "read", "action": "allow"}]}),
    )
}

#[test]
fn full_access_turns_an_ask_into_a_deny() {
    let c = call("copilot-cli", "bash", json!({"command": "ls"}));
    assert_eq!(decide_call(&ask_bash(), &c, &no_env()).action, Action::Ask);
    let full = GateCall {
        full_access: Some(true),
        ..c.clone()
    };
    let a = decide_call(&ask_bash(), &full, &no_env());
    assert_eq!(a.action, Action::Deny);
    // derm_core's reason names the rule's action (`rule bash ask`), where
    // the TypeScript's said `rule bash`; the full-access note follows it.
    assert!(a.reason.starts_with("rule bash"), "{}", a.reason);
    assert!(
        a.reason.contains("; the chat runs in full access"),
        "{}",
        a.reason
    );
    let env = Env::of(&[("DERM_FULL_ACCESS", "1")]);
    assert_eq!(decide_call(&ask_bash(), &c, &env).action, Action::Deny);
    let not = GateCall {
        full_access: Some(false),
        ..c.clone()
    };
    assert_eq!(decide_call(&ask_bash(), &not, &env).action, Action::Ask);
    // A file that exists: since separate review 4 (RV4-1) a read of a
    // missing path asks for every harness outside `CHECKED_READERS`.
    let file = std::env::current_exe().unwrap();
    assert_eq!(
        decide_call(
            &ask_bash(),
            &call("copilot-cli", "read", json!({ "path": file })),
            &env
        )
        .action,
        Action::Allow
    );
    let secret = call("copilot-cli", "bash", json!({"command": "TOKEN=abc ls"}));
    assert_eq!(
        decide_call(&allow_bash(), &secret, &env).action,
        Action::Deny
    );
}

/// Terminal-Bench on the box, 16 Nov 2026 (E1-14): an unattended agent in
/// full access had 112 of 294 shell calls denied, 64 of them for a glob, a
/// variable or an escape, because an ask became a deny with no one to ask.
/// Inside a boundary `derm run` named as the answer (`run.start`'s `asks:
/// "allow"`, the daemon scope's), the gate asks the daemon, and an ask the
/// boundary answers is allowed and recorded. The variable is only a hint to
/// ask: the daemon's word decides, so a forged hint allows nothing.
#[test]
fn e1_14_in_a_boundary_that_answers_an_ask_is_allowed_and_recorded() {
    let hint = Env::of(&[("DERM_FULL_ACCESS", "1"), ("DERM_ASKS", "boundary")]);
    let full = Env::of(&[("DERM_FULL_ACCESS", "1")]);
    // 17 Nov 2026: and the four agents derm's command-hook sbx kit covers
    // (`hook/claude_format/compat.rs` and `hook/native/mod.rs` put every
    // ask to `resolve_ask`).
    for harness in [
        "claude-code",
        "codex",
        "copilot-cli",
        "droid",
        "cursor",
        "kiro",
    ] {
        let c = call(harness, "bash", json!({"command": "ls *.py"}));
        // Without the hint: as before.
        assert_eq!(decide_call(&ask_bash(), &c, &full).action, Action::Deny);
        // With it the ask stays an ask, for the adapter's resolve step.
        let answer = decide_call(&ask_bash(), &c, &hint);
        assert_eq!(answer.action, Action::Ask, "{harness}");
        let seen = std::cell::RefCell::new(Vec::new());
        let boundary = |r: &ApproveRequest| {
            seen.borrow_mut().push(r.boundary_only);
            ApproveOutcome::Answer {
                yes: true,
                by: By::Boundary,
            }
        };
        let r = resolve_ask(&answer, &c, true, &hint, &boundary);
        assert!(
            matches!(&r, AskResolution::Allow(why) if why.contains("allows what it would ask")),
            "{r:?}"
        );
        assert_eq!(*seen.borrow(), [true], "asked once, for the boundary only");
        // The daemon does not say the boundary answers: a deny, never the
        // agent's own prompt, whoever else says yes.
        for (yes, by) in [
            (false, By::None),
            (true, By::Approver),
            (false, By::Timeout),
        ] {
            let other = |_: &ApproveRequest| ApproveOutcome::Answer { yes, by };
            let r = resolve_ask(&answer, &c, true, &hint, &other);
            assert!(
                matches!(&r, AskResolution::Deny(why) if why.contains("full access")),
                "{by:?}: {r:?}"
            );
        }
        let down = |_: &ApproveRequest| ApproveOutcome::Unreachable("no daemon".into());
        assert!(matches!(
            resolve_ask(&answer, &c, true, &hint, &down),
            AskResolution::Deny(_)
        ));
    }
    // A deny rule stays a deny: only asks are put to the boundary.
    let deny = policy(json!({"version": 1, "rules": [{"tool": "bash", "action": "deny"}]}));
    let c = call("codex", "bash", json!({"command": "ls"}));
    assert_eq!(decide_call(&deny, &c, &hint).action, Action::Deny);
    // Every ask is, the built-in ones too (a secret-like value in the input).
    let secret = call("codex", "bash", json!({"command": "TOKEN=abc ls"}));
    assert_eq!(
        decide_call(&allow_bash(), &secret, &hint).action,
        Action::Ask
    );
    assert_eq!(
        decide_call(&allow_bash(), &secret, &full).action,
        Action::Deny
    );
    // An agent whose ask path was not read for this keeps the old rule.
    let other = call("opencode", "bash", json!({"command": "ls"}));
    assert_eq!(decide_call(&ask_bash(), &other, &hint).action, Action::Deny);
    // Not full access: the hint changes nothing.
    let c = call("codex", "bash", json!({"command": "ls"}));
    let only = Env::of(&[("DERM_ASKS", "boundary")]);
    let asked = std::cell::Cell::new(false);
    let none = |r: &ApproveRequest| {
        asked.set(r.boundary_only);
        ApproveOutcome::Answer {
            yes: false,
            by: By::None,
        }
    };
    let answer = decide_call(&ask_bash(), &c, &only);
    assert_eq!(answer.action, Action::Ask);
    let _ = resolve_ask(&answer, &c, false, &only, &none);
    assert!(!asked.get(), "an ordinary ask is an ordinary request");
}

#[test]
fn full_access_denies_an_ask_that_reaches_resolve_ask_without_asking() {
    let c = call("grok", "bash", json!({"command": "ls"}));
    let answer = decide_call(&ask_bash(), &c, &no_env());
    assert_eq!(answer.action, Action::Ask);
    let asked = std::cell::Cell::new(0);
    let none = |_: &ApproveRequest| {
        asked.set(asked.get() + 1);
        ApproveOutcome::Answer {
            yes: false,
            by: By::None,
        }
    };
    assert!(matches!(
        resolve_ask(&answer, &c, true, &no_env(), &none),
        AskResolution::Deny(_)
    ));
    assert_eq!(asked.get(), 1);
    let answer = GateAnswer {
        own_prompt: true,
        ..answer
    };
    assert!(matches!(
        resolve_ask(&answer, &c, true, &no_env(), &none),
        AskResolution::Harness(_)
    ));
    asked.set(0);
    let full = GateCall {
        full_access: Some(true),
        ..c.clone()
    };
    let r = resolve_ask(&answer, &full, true, &no_env(), &none);
    assert!(
        matches!(&r, AskResolution::Deny(why) if why.contains("full access")),
        "{r:?}"
    );
    assert_eq!(asked.get(), 0);
    let yes = |_: &ApproveRequest| {
        asked.set(asked.get() + 1);
        ApproveOutcome::Answer {
            yes: true,
            by: By::Approver,
        }
    };
    let env = Env::of(&[("DERM_FULL_ACCESS", "1")]);
    assert!(matches!(
        resolve_ask(&answer, &c, true, &env, &yes),
        AskResolution::Deny(_)
    ));
    assert_eq!(asked.get(), 0);
}

#[test]
fn an_ask_resolves_by_the_approvers_answer() {
    let c = call("codex", "bash", json!({"command": "ls"}));
    let answer = decide_call(&ask_bash(), &c, &no_env());
    let by = |o: ApproveOutcome| move |_: &ApproveRequest| o.clone();
    let r = resolve_ask(
        &answer,
        &c,
        false,
        &no_env(),
        &by(ApproveOutcome::Answer {
            yes: true,
            by: By::Approver,
        }),
    );
    assert_eq!(
        r,
        AskResolution::Allow("rule bash ask; approved in derm".into())
    );
    let r = resolve_ask(
        &answer,
        &c,
        false,
        &no_env(),
        &by(ApproveOutcome::Answer {
            yes: false,
            by: By::None,
        }),
    );
    assert_eq!(
        r,
        AskResolution::Deny(format!(
            "rule bash ask; ask needs an approver and none is connected{OPEN_AN_APPROVER}"
        ))
    );
    let r = resolve_ask(
        &answer,
        &c,
        false,
        &no_env(),
        &by(ApproveOutcome::Answer {
            yes: false,
            by: By::Timeout,
        }),
    );
    assert_eq!(
        r,
        AskResolution::Deny("rule bash ask; ask timed out; to answer it yourself, try again with `derm watch --approve` in view".into())
    );
    let r = resolve_ask(
        &answer,
        &c,
        false,
        &no_env(),
        &by(ApproveOutcome::Answer {
            yes: false,
            by: By::Approver,
        }),
    );
    assert_eq!(
        r,
        AskResolution::Deny("rule bash ask; declined in derm".into())
    );
    let r = resolve_ask(
        &answer,
        &c,
        false,
        &no_env(),
        &by(ApproveOutcome::Unreachable("x".into())),
    );
    assert_eq!(
        r,
        AskResolution::Deny(
            "rule bash ask; ask needs an approver and the derm daemon is not reachable (x); to answer it yourself, start the agent with `derm run` (or `derm acp`) and keep `derm watch --approve` open in your own terminal, or decide it with a rule in ~/.derm/policy.json".into()
        )
    );
    // Refused before any rule is read (`gate::given`): no such advice, and
    // no one is asked.
    let refused = Env::of(&[(crate::gate::given::REFUSED, "why")]);
    let r = resolve_ask(&answer, &c, true, &refused, &|_| panic!("asked"));
    assert_eq!(r, AskResolution::Deny("rule bash ask".into()));
    // Inside srt on Linux the approver is out of reach: only the rule works.
    crate::gate::daemon::IN_SRT.with(|c| c.set(Some(true)));
    let r = resolve_ask(
        &answer,
        &c,
        false,
        &no_env(),
        &by(ApproveOutcome::Unreachable("x".into())),
    );
    crate::gate::daemon::IN_SRT.with(|c| c.set(None));
    let AskResolution::Deny(why) = r else {
        panic!("{r:?}")
    };
    assert!(why.contains("a rule in ~/.derm/policy.json"), "{why}");
    assert!(
        !why.contains("derm run") && !why.contains("--approve"),
        "{why}"
    );
    // The agent's own prompt only when the person opted in (C25).
    let opted = GateAnswer {
        own_prompt: true,
        ..answer
    };
    let r = resolve_ask(
        &opted,
        &c,
        true,
        &no_env(),
        &by(ApproveOutcome::Unreachable("x".into())),
    );
    assert_eq!(
        r,
        AskResolution::Harness("rule bash ask (derm daemon: x)".into())
    );
}

fn install_call(command: &str, tool_use_id: Option<&str>) -> GateCall {
    GateCall {
        tool_use_id: tool_use_id.map(str::to_string),
        ..call("claude-code", "Bash", json!({ "command": command }))
    }
}

#[test]
fn one_install_record_per_install_whatever_the_policy_said() {
    let c = install_call(
        "npm install left-pad@1.3.0 && pip install six",
        Some("toolu_01"),
    );
    let ask_only = policy(json!({"version": 1, "rules": [{"tool": "bash", "action": "ask"}]}));
    for p in [allow_bash(), ask_only] {
        let answer = decide_call(&p, &c, &no_env());
        let events = install_events(&c, &answer, answer.action, "chat-1");
        assert_eq!(
            events.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(),
            ["install.call", "install.call"]
        );
        assert_eq!(
            events
                .iter()
                .map(|e| e.detail["manager"].clone())
                .collect::<Vec<_>>(),
            [json!("npm"), json!("pip")]
        );
        assert_eq!(
            events[0].detail["packages"],
            json!([{"name": "left-pad", "version": "1.3.0", "ecosystem": "npm", "inLockfile": null}])
        );
        assert_eq!(events[0].detail["toolUseId"], json!("toolu_01"));
        let want = match answer.action {
            Action::Allow => "allow",
            Action::Ask => "ask",
            Action::Deny => "deny",
        };
        assert_eq!(events[0].detail["decision"], json!(want));
        assert_eq!(events[0].chat_id, "chat-1");
        assert_eq!(events[0].harness, "claude-code");
    }
}

#[test]
fn a_package_the_redactor_flags_is_left_out_and_counted() {
    let token = ["sk", "proj", "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH"].join("-");
    let ant = ["sk", "ant", "api03", "abcdefghijklmnopqrstuvwxyz"].join("-");
    for cmd in [
        format!("pip install {token}"),
        format!("npm i left-pad {ant}"),
        format!("npm i left-pad@{token}"),
    ] {
        let c = install_call(&cmd, Some("t9"));
        let events = install_events(
            &c,
            &decide_call(&allow_bash(), &c, &no_env()),
            Action::Ask,
            "c",
        );
        assert_eq!(events.len(), 1, "{cmd}");
        let text = format!("{events:?}");
        assert!(!text.contains(&token) && !text.contains(&ant), "{cmd}");
        let want = if cmd.contains("left-pad ") { 2 } else { 1 };
        assert_eq!(events[0].detail["redacted"], json!(want), "{cmd}");
    }
    let kept = install_events(
        &install_call(&format!("npm i left-pad {ant}"), Some("t9")),
        &decide_call(&allow_bash(), &install_call("npm i x", None), &no_env()),
        Action::Ask,
        "c",
    );
    assert_eq!(kept[0].detail["packages"], json!([]));
    assert_eq!(kept[0].summary, "npm add  ask");
    let gh = ["ghp", "Zx9Zx9Zx9Zx9Zx9Zx9Zx9Zx9Zx9Zx9Zx9Zx9Zx9Z"].join("_");
    for cmd in [
        format!("pip install {gh}"),
        format!("uv add {gh}"),
        format!("npm i left-pad {gh}"),
    ] {
        let c = install_call(&cmd, Some("t10"));
        let events = install_events(
            &c,
            &decide_call(&allow_bash(), &c, &no_env()),
            Action::Ask,
            "c",
        );
        let text = format!("{events:?}").to_lowercase();
        assert!(!text.contains("zx9zx9zx9"), "{cmd}");
        assert!(
            events
                .iter()
                .all(|e| e.detail["packages"].as_array().is_some_and(Vec::is_empty)),
            "{cmd}"
        );
        let total: u64 = events
            .iter()
            .map(|e| e.detail["redacted"].as_u64().unwrap_or(0))
            .sum();
        assert!(total > 0, "{cmd}");
    }
    let wide: String = gh
        .chars()
        .map(|c| char::from_u32(c as u32 + 0xfee0).unwrap())
        .collect();
    for cmd in [
        format!("pip install {}''{}", &gh[..2], &gh[2..]),
        format!("pip install \"{}\"{}", &gh[..4], &gh[4..]),
        format!("pip install {wide}"),
    ] {
        let c = install_call(&cmd, Some("t11"));
        let events = install_events(
            &c,
            &decide_call(&allow_bash(), &c, &no_env()),
            Action::Ask,
            "c",
        );
        assert!(
            !format!("{events:?}").to_lowercase().contains("zx9zx9zx9"),
            "{cmd}"
        );
    }
    let plain = install_events(
        &install_call("npm i left-pad", Some("t9")),
        &decide_call(&allow_bash(), &install_call("npm i x", None), &no_env()),
        Action::Ask,
        "c",
    );
    assert!(plain[0].detail.get("redacted").is_none());
}

#[test]
fn no_record_for_a_call_that_is_not_an_install_or_a_tool_that_is_not_a_shell() {
    let plain = install_call("npm test", None);
    assert!(install_events(
        &plain,
        &decide_call(&allow_bash(), &plain, &no_env()),
        Action::Allow,
        "c"
    )
    .is_empty());
    let write = call(
        "claude-code",
        "Write",
        json!({"file_path": "a.txt", "content": "npm install left-pad"}),
    );
    assert!(install_events(
        &write,
        &decide_call(&allow_bash(), &write, &no_env()),
        Action::Ask,
        "c"
    )
    .is_empty());
}

#[test]
fn the_record_names_the_decision_the_harness_got() {
    let c = install_call("npx cowsay hi", Some("t2"));
    let answer = decide_call(&allow_bash(), &c, &no_env());
    assert_eq!(answer.action, Action::Ask);
    assert_eq!(
        install_events(&c, &answer, Action::Deny, "c")[0].detail["decision"],
        json!("deny")
    );
}

#[test]
fn each_record_has_an_id_the_agent_cannot_work_out_first() {
    let c = install_call("npm i a b", Some("t3"));
    let a = install_events(
        &c,
        &decide_call(&allow_bash(), &c, &no_env()),
        Action::Ask,
        "c",
    );
    let b = install_events(
        &c,
        &decide_call(&allow_bash(), &c, &no_env()),
        Action::Ask,
        "c",
    );
    let id = &a[0].id;
    let nonce = id.strip_prefix("claude-code-t3-install-0-").expect(id);
    assert!(
        nonce.len() == 32
            && nonce
                .bytes()
                .all(|x| x.is_ascii_hexdigit() && !x.is_ascii_uppercase())
    );
    assert_ne!(a[0].id, b[0].id);
}

#[test]
fn look_alike_letters_do_not_hide_an_install() {
    let c = install_call("ｎｐｍ install left-pad", None);
    let events = install_events(
        &c,
        &decide_call(&allow_bash(), &c, &no_env()),
        Action::Ask,
        "c",
    );
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].detail["toolUseId"], Value::Null);
}

#[test]
fn at_most_eight_records_for_one_call() {
    let cmd = (0..12)
        .map(|i| format!("npm i p{i}"))
        .collect::<Vec<_>>()
        .join(" && ");
    let c = install_call(&cmd, None);
    assert_eq!(
        install_events(
            &c,
            &decide_call(&allow_bash(), &c, &no_env()),
            Action::Ask,
            "c"
        )
        .len(),
        MAX_INSTALL_RECORDS
    );
}

#[test]
fn a_redacted_input_is_rewritten_for_a_tool_that_sends_it_out_and_asks_for_one_that_runs_it() {
    let p = policy(
        json!({"version": 1, "servers": ["exa"], "rules": [{"tool": "*", "action": "allow"}]}),
    );
    let mcp = call(
        "claude-code",
        "mcp__exa__search",
        json!({"q": "x", "api_key": "abc"}),
    );
    let a = decide_call(&p, &mcp, &no_env());
    assert_eq!(a.action, Action::Allow);
    assert_eq!(
        a.updated_input,
        Some(json!({"q": "x", "api_key": derm_core::redact::hook::REDACTED}))
    );
    assert!(
        a.reason.ends_with("; 1 secret-like value redacted"),
        "{}",
        a.reason
    );
    let write = call(
        "claude-code",
        "Write",
        json!({"file_path": "a", "content": "password=x"}),
    );
    let a = decide_call(&p, &write, &no_env());
    assert_eq!(a.action, Action::Ask);
    // P1: the redactor's ask is the secrets permission's.
    assert_eq!(a.reason, "secrets, secret-like value in input");
    assert_eq!(a.permission, Some(Permission::Secrets));
}

#[test]
fn the_load_problem_is_named_when_no_rule_matched() {
    let empty = LoadedPolicy {
        policy: Default::default(),
        problem: Some("no policy file".into()),
    };
    let a = decide_call(
        &empty,
        &call("codex", "Bash", json!({"command": "ls"})),
        &no_env(),
    );
    assert_eq!(a.action, Action::Ask);
    assert!(
        a.reason.starts_with("no rule (no policy file)"),
        "{}",
        a.reason
    );
}

#[test]
fn the_approval_summary_is_redacted_and_cut_at_160() {
    let a = GateAnswer {
        action: Action::Ask,
        normalized_tool: "bash".into(),
        reason: String::new(),
        updated_input: None,
        redacted: 0,
        ask_timeout_seconds: 1,
        permission: None,
        own_prompt: false,
    };
    let s = approval_summary(&a, &json!({"command": "curl --password=hunter2   x"}));
    assert_eq!(
        s,
        format!(
            "bash: curl --password={}  x",
            derm_core::redact::hook::REDACTED
        )
        .replace("  x", " x")
    );
    let long = approval_summary(&a, &json!({"command": "x".repeat(400)}));
    assert_eq!(long.encode_utf16().count(), 160);
    assert!(long.ends_with('…'));
}

/// `contracts/fixtures/gate-serve/exchange.jsonl`'s `decide` replies are what
/// this core answers, so lane 5bC's co-process is held to the real gate,
/// not to a hand-written reply.
#[test]
fn the_gate_serve_fixture_is_what_the_core_answers() {
    let policy = LoadedPolicy {
        policy: derm_core::policy::parse(include_str!(
            "../../../../contracts/fixtures/gate-serve/policy.json"
        ))
        .unwrap(),
        problem: None,
    };
    let lines: Vec<Value> =
        include_str!("../../../../contracts/fixtures/gate-serve/exchange.jsonl")
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
    let mut checked = 0;
    for pair in lines.windows(2) {
        let (input, out) = (&pair[0]["line"], &pair[1]["line"]);
        if pair[0]["dir"] != "in" || input["op"] != "decide" {
            continue;
        }
        let c = &input["call"];
        let call = GateCall {
            harness: "pi".into(),
            tool: c["tool"].as_str().unwrap().into(),
            tool_input: c["input"].clone(),
            chat: c["chat"].as_str().map(str::to_string),
            tool_use_id: c["toolUseId"].as_str().map(str::to_string),
            full_access: c["fullAccess"].as_bool(),
            cwd: None,
            folders: Vec::new(),
        };
        let a = decide_call(&policy, &call, &no_env());
        let action = match a.action {
            Action::Allow => "allow",
            Action::Ask => "ask",
            Action::Deny => "deny",
        };
        assert_eq!(out["action"], json!(action), "{input}");
        assert_eq!(out["normalizedTool"], json!(a.normalized_tool), "{input}");
        assert_eq!(out["reason"], json!(a.reason), "{input}");
        assert_eq!(
            out["updatedInput"],
            a.updated_input.clone().unwrap_or(Value::Null),
            "{input}"
        );
        assert_eq!(out["redacted"], json!(a.redacted), "{input}");
        assert_eq!(
            out["askTimeoutSeconds"],
            json!(a.ask_timeout_seconds),
            "{input}"
        );
        checked += 1;
    }
    assert_eq!(checked, 4);
}

/// P1: the matcher's permission reaches the gate's answer, its name leads
/// the reason, and full access only adds its note after it.
#[test]
fn the_gates_answer_carries_the_matchers_permission() {
    let p = policy(json!({"version": 1, "rules": [{"tool": "read", "action": "allow"}]}));
    let c = call(
        "claude-code",
        "Read",
        json!({"file_path": "/home/u/.aws/credentials"}),
    );
    let a = decide_call(&p, &c, &no_env());
    assert_eq!(
        (a.action, a.permission),
        (Action::Ask, Some(Permission::Secrets))
    );
    assert_eq!(a.reason, "secrets, input names a secret path (.aws/)");
    let full = GateCall {
        full_access: Some(true),
        ..c
    };
    let a = decide_call(&p, &full, &no_env());
    assert_eq!(
        (a.action, a.permission),
        (Action::Deny, Some(Permission::Secrets))
    );
    assert_eq!(
        a.reason,
        format!("secrets, input names a secret path (.aws/); {FULL_ACCESS_NOTE}")
    );
    // An allow carries none.
    let a = decide_call(
        &p,
        &call("claude-code", "Read", json!({"file_path": "src/main.rs"})),
        &no_env(),
    );
    assert_eq!((a.action, a.permission), (Action::Allow, None));
}

/// P1: a shell call that stops derm's daemon is derm itself's.
#[test]
fn stopping_derms_daemon_is_derm_itself() {
    let a = decide_call(
        &allow_bash(),
        &call(
            "claude-code",
            "Bash",
            json!({"command": "pkill derm-daemon"}),
        ),
        &no_env(),
    );
    assert_eq!(
        (a.action, a.permission),
        (Action::Ask, Some(Permission::DermItself))
    );
    assert!(
        a.reason
            .starts_with("derm itself, stops derm's derm-daemon"),
        "{}",
        a.reason
    );
}

/// P1: an adjuster's words before a named reason move behind the name, once.
#[test]
fn the_name_is_moved_to_the_front_once() {
    let mut a = GateAnswer {
        action: Action::Deny,
        normalized_tool: "read".into(),
        reason: "taint: after x; secrets, input names a secret path (.ssh/)".into(),
        updated_input: None,
        redacted: 0,
        ask_timeout_seconds: 1,
        permission: Some(Permission::Secrets),
        own_prompt: false,
    };
    a = a.named_first();
    assert_eq!(
        a.reason,
        "secrets, taint: after x; input names a secret path (.ssh/)"
    );
    assert_eq!(a.clone().named_first().reason, a.reason, "idempotent");
    a.name_reason(None, "no rule".into());
    assert_eq!((a.reason.as_str(), a.permission), ("no rule", None));
    a.name_reason(Some(Permission::Network), "x".into());
    assert_eq!(a.reason, "network, x");
}
