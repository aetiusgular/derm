use std::path::PathBuf;

use serde_json::{json, Value};

use super::*;

struct Script {
    answers: Vec<bool>,
    said: String,
    asked: Vec<String>,
}

impl Io for Script {
    fn say(&mut self, text: &str) {
        self.said.push_str(text);
        self.said.push('\n');
    }
    fn yes(&mut self, q: &str) -> bool {
        self.asked.push(q.to_string());
        if self.answers.is_empty() {
            false
        } else {
            self.answers.remove(0)
        }
    }
}

fn scratch(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "derm-6b-init-{name}-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn agent(id: &str, gate: &str, registered: &str, ask: &str) -> Value {
    json!({
        "id": id, "name": id, "gate": {"status": gate}, "registered": registered,
        "onPath": format!("/usr/bin/{id}"), "ask": ask, "failMode": "closed",
    })
}

struct Run {
    code: u8,
    said: String,
    asked: Vec<String>,
    connected: Vec<Vec<String>>,
    /// Step A4: the account steps run, as (slug, label).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    installed: Vec<(String, String)>,
}

/// `run_offering(.., true)`: on Linux the plan offers the agent account
/// (step A4), as `derm init` does on a system with none set up.
fn run_with(
    home: &std::path::Path,
    agents: Vec<Value>,
    rows: Vec<Value>,
    answers: &[bool],
    dry: bool,
    packages: Option<PathBuf>,
    stale: &dyn Fn(&str) -> Vec<String>,
) -> Run {
    run_offering(home, agents, rows, answers, dry, packages, stale, true)
}

/// The light tier alone, as on a system where no agent account is offered
/// (off Linux, or one set up already): the tests of the light tier's own
/// question count, written before step A4 added the account's question.
fn run_light(
    home: &std::path::Path,
    agents: Vec<Value>,
    rows: Vec<Value>,
    answers: &[bool],
    dry: bool,
    packages: Option<PathBuf>,
    stale: &dyn Fn(&str) -> Vec<String>,
) -> Run {
    run_offering(home, agents, rows, answers, dry, packages, stale, false)
}

#[allow(clippy::too_many_arguments)]
fn run_offering(
    home: &std::path::Path,
    agents: Vec<Value>,
    rows: Vec<Value>,
    answers: &[bool],
    dry: bool,
    packages: Option<PathBuf>,
    stale: &dyn Fn(&str) -> Vec<String>,
    offer: bool,
) -> Run {
    let mut io = Script {
        answers: answers.to_vec(),
        said: String::new(),
        asked: Vec::new(),
    };
    let mut connected = Vec::new();
    let mut connect = |a: &[String]| {
        connected.push(a.to_vec());
        0u8
    };
    let mut installed: Vec<(String, String)> = Vec::new();
    let mut install = |s: &str, l: &str| {
        installed.push((s.to_string(), l.to_string()));
        0u8
    };
    let account = if offer && cfg!(target_os = "linux") {
        Some(AccountStep {
            slug: "main".into(),
            label: "default".into(),
            not_offered: None,
            installer: (6, "0".repeat(64)),
            projects: vec![],
            install: &mut install,
            macos: false,
        })
    } else {
        None
    };
    let mut ctx = Ctx {
        home: home.to_path_buf(),
        io: &mut io,
        agents,
        rows,
        packages,
        stale,
        connect: &mut connect,
        dry_run: dry,
        account,
    };
    let code = run(&mut ctx);
    Run {
        code,
        said: io.said,
        asked: io.asked,
        connected,
        installed,
    }
}

fn none(_: &str) -> Vec<String> {
    Vec::new()
}

#[test]
fn a_dry_run_says_the_plan_and_writes_nothing() {
    let home = scratch("dry");
    let r = run_with(
        &home,
        vec![
            agent("claude-code", "built", "no", "own-prompt"),
            agent("codex", "built", "no", "approver-or-deny"),
            agent("crush", "built", "no", "own-prompt"),
        ],
        vec![],
        &[true],
        true,
        None,
        &none,
    );
    assert_eq!(r.code, 0);
    assert!(r.asked.is_empty());
    assert!(r.connected.is_empty());
    assert!(!home.join(".derm").exists());
    #[cfg(unix)]
    assert!(r.said.contains("the open preset"), "{}", r.said);
    #[cfg(not(unix))]
    assert!(r.said.contains("none written"), "{}", r.said);
    // On Windows Claude Code's gate is derm's settings registration since
    // fix pass 6 (gates.json's Windows row, note BE section 1.5 (d)); the
    // plugin elsewhere.
    if cfg!(windows) {
        assert!(
            r.said.contains("derm connect claude-code --gate --write"),
            "{}",
            r.said
        );
    } else {
        assert!(
            r.said.contains(
                "claude plugin marketplace add opone111/derm && claude plugin install derm@derm"
            ),
            "{}",
            r.said
        );
    }
    // Codex's gate on Windows is its own row since fix pass 7: derm
    // registers it, as for Claude Code (above).
    if cfg!(windows) {
        assert!(
            r.said.contains("derm connect codex --gate --write"),
            "{}",
            r.said
        );
    } else {
        assert!(
            r.said
                .contains(&format!("--ref v{}", env!("CARGO_PKG_VERSION"))),
            "{}",
            r.said
        );
    }
    assert!(
        r.said.contains("derm connect crush --gate --write"),
        "{}",
        r.said
    );
    assert!(
        r.said.contains("codex") && r.said.contains("an ask is a deny (no daemon to answer it)"),
        "{}",
        r.said
    );
    assert!(
        r.said.contains("does not answer: refused (the default")
            && !r.said.contains("an ask is the agent's own prompt"),
        "{}",
        r.said
    );
    let log = locallog::folder(&home).join("<chat>.jsonl");
    assert!(r.said.contains(&log.display().to_string()), "{}", r.said);
    assert!(
        r.said.contains("shows only against an anchor"),
        "{}",
        r.said
    );
    assert!(r.said.contains("A dry run"), "{}", r.said);
}

#[cfg(unix)]
#[test]
fn a_yes_writes_the_default_policy_and_registers_each_gate_through_connect() {
    let home = scratch("yes");
    let r = run_light(
        &home,
        vec![
            agent("crush", "built", "no", "own-prompt"),
            agent("claude-code", "built", "no", "own-prompt"),
            agent("pi", "built", "yes", "own-prompt"),
        ],
        vec![],
        &[true],
        false,
        None,
        &none,
    );
    assert_eq!(r.code, 0, "{}", r.said);
    assert_eq!(r.asked.len(), 1);
    // Claude Code's plugin installs through its own command: shown, not run.
    assert_eq!(
        r.connected,
        vec![vec!["crush".to_string(), "--gate".into(), "--write".into()]]
    );
    let policy = home.join(".derm/policy.json");
    let text = std::fs::read_to_string(&policy).unwrap();
    crate::setup::presets::matcher_reads(&text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(std::fs::metadata(&policy).unwrap().mode() & 0o777, 0o600);
        assert_eq!(
            std::fs::metadata(home.join(".derm")).unwrap().mode() & 0o777,
            0o700
        );
    }
    assert!(r.said.contains("Written:"), "{}", r.said);
    assert!(
        r.said.contains("pi") && r.said.contains("derm's gate registered"),
        "{}",
        r.said
    );
}

#[test]
fn a_no_writes_nothing_and_connects_nothing() {
    let home = scratch("no");
    let r = run_with(
        &home,
        vec![agent("crush", "built", "no", "own-prompt")],
        vec![],
        &[false],
        false,
        None,
        &none,
    );
    assert_eq!(r.code, 0);
    assert!(r.connected.is_empty());
    assert!(!home.join(".derm").exists());
    assert!(r.said.contains("Nothing was written."));
}

#[test]
fn a_policy_you_have_is_kept() {
    let home = scratch("keep");
    std::fs::create_dir_all(home.join(".derm")).unwrap();
    std::fs::write(home.join(".derm/policy.json"), "{\"version\":1}").unwrap();
    let r = run_light(&home, vec![], vec![], &[true], false, None, &none);
    assert_eq!(r.code, 0);
    assert!(r.said.contains("kept:"), "{}", r.said);
    // Nothing else to do: no question.
    assert!(r.asked.is_empty());
    assert!(r.said.contains("Nothing to write."));
    assert_eq!(
        std::fs::read_to_string(home.join(".derm/policy.json")).unwrap(),
        "{\"version\":1}"
    );
}

#[cfg(unix)]
#[test]
fn a_policy_that_appears_after_the_plan_is_not_written_over() {
    let home = scratch("race");
    std::fs::create_dir_all(home.join(".derm")).unwrap();
    let p = home.join(".derm/policy.json");
    assert!(write_new_private(&p, "{}").is_ok());
    let e = write_new_private(&p, "{\"x\":1}");
    assert!(e.is_err());
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "{}");
}

#[cfg(unix)]
#[test]
fn a_derm_folder_through_a_link_or_open_to_others_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let home = scratch("link");
    let other = scratch("other");
    std::os::unix::fs::symlink(&other, home.join(".derm")).unwrap();
    let r = run_with(&home, vec![], vec![], &[true], false, None, &none);
    assert_eq!(r.code, 1);
    assert!(r.said.contains("a link is refused"), "{}", r.said);
    assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0);
    std::fs::remove_file(home.join(".derm")).unwrap();
    std::fs::create_dir(home.join(".derm")).unwrap();
    std::fs::set_permissions(home.join(".derm"), std::fs::Permissions::from_mode(0o777)).unwrap();
    let r = run_with(&home, vec![], vec![], &[true], false, None, &none);
    assert_eq!(r.code, 1);
    assert!(r.said.contains("written by others"), "{}", r.said);
}

#[test]
fn an_agent_not_on_path_is_left_out_and_a_plugin_gate_names_its_folder() {
    let home = scratch("plugin");
    let mut gone = agent("gemini", "built", "no", "own-prompt");
    gone["onPath"] = Value::Null;
    let r = run_with(
        &home,
        vec![gone, agent("opencode", "built", "no", "own-prompt")],
        vec![],
        &[true],
        false,
        None,
        &none,
    );
    assert!(!r.said.contains("gemini"), "{}", r.said);
    assert!(r.said.contains("needs --packages"), "{}", r.said);
    assert!(r.connected.is_empty(), "{:?}", r.connected);
    // With the source folder, connect runs with --hook.
    let home = scratch("plugin2");
    let r = run_with(
        &home,
        vec![agent("opencode", "built", "no", "own-prompt")],
        vec![],
        &[true],
        false,
        Some(PathBuf::from("/src/derm")),
        &none,
    );
    assert_eq!(r.connected.len(), 1, "{}", r.said);
    let a = &r.connected[0];
    assert_eq!(a[0], "opencode");
    assert!(
        a.windows(2)
            .any(|w| w[0] == "--hook" && w[1].ends_with("derm-opencode-plugin")),
        "{a:?}"
    );
    assert_eq!(a.last().unwrap(), "--write");
}

#[test]
fn calls_that_decide_outside_the_rust_gate_are_named_not_covered() {
    let home = scratch("s1");
    let stale = |id: &str| {
        if id == "crush" {
            vec!["runs node found on PATH".to_string()]
        } else {
            Vec::new()
        }
    };
    let r = run_with(
        &home,
        vec![
            agent("amp", "built", "yes", "own-prompt"),
            agent("crush", "built", "yes", "own-prompt"),
            agent("codex", "built", "yes", "approver-or-deny"),
        ],
        vec![],
        &[],
        true,
        None,
        &stale,
    );
    assert!(
        r.said.contains("Not covered by the light tier:"),
        "{}",
        r.said
    );
    assert!(
        r.said.contains("amp: its plugin decides in TypeScript"),
        "{}",
        r.said
    );
    assert!(
        r.said.contains("crush: runs node found on PATH"),
        "{}",
        r.said
    );
    let section = r
        .said
        .split("Not covered by the light tier:")
        .nth(1)
        .unwrap();
    let section = section.split("\n\n").next().unwrap();
    assert!(!section.contains("codex"), "{section}");
}

#[test]
fn the_standard_tier_is_named_as_derm_run_s_never_written() {
    let home = scratch("std");
    let rows = vec![
        json!({"id": "claude-code", "sandbox": {"via": "settings-flag"}}),
        json!({"id": "codex", "sandbox": {"via": "config-override"}}),
        json!({"id": "cursor", "sandbox": {"via": "advisory"}}),
        json!({"id": "gemini", "sandbox": null}),
    ];
    let r = run_with(
        &home,
        vec![
            agent("claude-code", "built", "yes", "own-prompt"),
            agent("codex", "built", "yes", "approver-or-deny"),
            agent("cursor", "built", "yes", "own-prompt"),
            agent("gemini", "built", "yes", "own-prompt"),
        ],
        rows,
        &[true],
        false,
        None,
        &none,
    );
    assert!(
        r.said.contains("derm run claude-code --tier standard"),
        "{}",
        r.said
    );
    assert!(
        r.said.contains("derm run codex --tier standard"),
        "{}",
        r.said
    );
    assert!(
        r.said.contains("cursor: the Standard tier is not held"),
        "{}",
        r.said
    );
    assert!(!r.said.contains("gemini --tier"), "{}", r.said);
    // Nothing of a vendor's settings is written: only derm's own policy.
    let mut names: Vec<String> = walk(&home);
    names.sort();
    #[cfg(unix)]
    assert_eq!(names, [".derm", ".derm/mode.json", ".derm/policy.json"]);
    #[cfg(not(unix))]
    assert!(names.is_empty(), "{names:?}");
}

fn walk(root: &std::path::Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            out.push(
                p.strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
            if p.is_dir() {
                stack.push(p);
            }
        }
    }
    out
}

#[test]
fn the_base_s_table_has_no_sandbox_row_so_nothing_is_offered() {
    // Lane 6A fills `presets/wave6/sandbox.json`; until then no agent has a
    // Standard tier line.
    for id in ["claude-code", "codex", "cursor"] {
        let rows = table_rows();
        let line = standard_line(id, &rows);
        let has_row = rows
            .iter()
            .find(|r| s(r, "id") == id)
            .and_then(|r| r.get("sandbox"))
            .is_some_and(|v| v.is_object());
        assert_eq!(line.is_some(), has_row, "{id}");
    }
}

#[test]
fn inside_a_chat_the_writes_are_refused() {
    let token = |k: &str| (k == "DERM_CHAT_TOKEN").then(|| std::ffi::OsString::from("x"));
    assert!(inside_a_chat(&token).is_some_and(|w| w.contains("DERM_CHAT_TOKEN")));
    let file = |k: &str| (k == "DERM_CHAT_TOKEN_FILE").then(|| std::ffi::OsString::from("/t"));
    assert!(inside_a_chat(&file).is_some());
    let empty = |k: &str| (k == "DERM_CHAT_TOKEN").then(|| std::ffi::OsString::from(""));
    assert_eq!(inside_a_chat(&empty), None);
}

#[test]
fn the_arguments_are_checked() {
    assert_eq!(main(&["--bogus".into()]), 2);
    assert_eq!(main(&["--packages".into()]), 2);
    assert_eq!(main(&["--packages".into(), "relative".into()]), 2);
    assert_eq!(main(&["--help".into()]), 0);
    // Not a terminal in a test build: the write path stops before reading
    // anything.
    assert_eq!(main(&[]), 2);
}

// ---- Step A4: derm init's one question (A4 research; note CG section 6) ----

/// Plan step A4: `derm init` offers the whole agent-account setup in one
/// question. The plan it shows names what the root step installs (the line
/// `derm agents add` prints today, `install.sh --account`), its undo
/// (`uninstall.sh --account`), and that registered projects in the home get
/// the account by access list. It asks once, and a no runs nothing. Linux
/// only: agent accounts are Linux's until steps B1 to B3.
#[cfg(target_os = "linux")]
#[test]
fn a4_the_plan_offers_agent_accounts_in_one_question_with_the_root_step_and_its_undo() {
    let home = scratch("a4-ask");
    let r = run_with(
        &home,
        vec![agent("claude-code", "built", "yes", "own-prompt")],
        vec![],
        &[false, false],
        false,
        None,
        &none,
    );
    assert!(r.said.contains("agent account"), "{}", r.said);
    assert!(r.said.contains("install.sh --account"), "{}", r.said);
    assert!(r.said.contains("uninstall.sh --account"), "{}", r.said);
    assert!(
        r.said.contains("access list") || r.said.contains("ACL"),
        "{}",
        r.said
    );
    let asked: Vec<&String> = r
        .asked
        .iter()
        .filter(|q| q.contains("agent account"))
        .collect();
    assert_eq!(asked.len(), 1, "{:?}", r.asked);
}

/// The same plan on a dry run: shown, nothing asked, nothing written.
#[cfg(target_os = "linux")]
#[test]
fn a4_a_dry_run_shows_the_account_step_and_asks_nothing() {
    let home = scratch("a4-dry");
    let r = run_with(
        &home,
        vec![agent("codex", "built", "yes", "approver-or-deny")],
        vec![],
        &[true],
        true,
        None,
        &none,
    );
    assert_eq!(r.code, 0);
    assert!(r.asked.is_empty(), "{:?}", r.asked);
    assert!(r.said.contains("agent account"), "{}", r.said);
    assert!(r.said.contains("install.sh --account"), "{}", r.said);
    assert!(!home.join(".derm").exists());
}

/// A yes to the account's question runs the root step's route once, with
/// the slug and label shown, after the light tier's own question was
/// answered no; a no runs nothing.
#[cfg(target_os = "linux")]
#[test]
fn a4_a_yes_runs_the_account_step_once_and_a_no_runs_nothing() {
    let home = scratch("a4-yes");
    let r = run_with(
        &home,
        vec![agent("claude-code", "built", "yes", "own-prompt")],
        vec![],
        &[false, true],
        false,
        None,
        &none,
    );
    assert_eq!(r.code, 0, "{}", r.said);
    assert_eq!(
        r.installed,
        vec![("main".to_string(), "default".to_string())]
    );
    assert!(r.said.contains("derm-main"), "{}", r.said);
    let home = scratch("a4-no");
    let r = run_with(
        &home,
        vec![agent("claude-code", "built", "yes", "own-prompt")],
        vec![],
        &[false, false],
        false,
        None,
        &none,
    );
    assert!(r.installed.is_empty());
    assert!(r.said.contains("No agent account was set up"), "{}", r.said);
}

/// A step not offered (set up already, root, a refused agents.json) is
/// named in the plan and asks nothing.
#[cfg(target_os = "linux")]
#[test]
fn a4_an_account_not_offered_is_named_and_not_asked() {
    let home = scratch("a4-not");
    let mut io = Script {
        answers: vec![true, true],
        said: String::new(),
        asked: Vec::new(),
    };
    let mut connect = |_: &[String]| 0u8;
    let mut ran = 0;
    let mut install = |_: &str, _: &str| {
        ran += 1;
        0u8
    };
    let mut ctx = Ctx {
        home: home.clone(),
        io: &mut io,
        agents: vec![],
        rows: vec![],
        packages: None,
        stale: &none,
        connect: &mut connect,
        dry_run: false,
        account: Some(AccountStep {
            slug: "main".into(),
            label: "default".into(),
            not_offered: Some("derm-main is set up already".into()),
            installer: (6, "0".repeat(64)),
            projects: vec![],
            install: &mut install,
            macos: false,
        }),
    };
    run(&mut ctx);
    assert!(
        io.said.contains("not offered: derm-main is set up already"),
        "{}",
        io.said
    );
    assert!(
        !io.asked.iter().any(|q| q.contains("agent account")),
        "{:?}",
        io.asked
    );
    assert_eq!(ran, 0);
}

/// Review RA4-7: `derm init`'s default on Linux (the account offered)
/// with a yes to the light tier: the policy written and each gate
/// registered through `connect`, then the account's own question; a no to
/// the account installs nothing, a yes runs its step once.
#[cfg(target_os = "linux")]
#[test]
fn a4_a_yes_to_the_light_tier_with_the_account_offered_writes_and_connects() {
    for account in [false, true] {
        let home = scratch("a4-both");
        let r = run_with(
            &home,
            vec![
                agent("crush", "built", "no", "own-prompt"),
                agent("pi", "built", "yes", "own-prompt"),
            ],
            vec![],
            &[true, account],
            false,
            None,
            &none,
        );
        assert_eq!(r.code, 0, "{}", r.said);
        assert_eq!(r.asked.len(), 2, "{:?}", r.asked);
        assert_eq!(
            r.connected,
            vec![vec!["crush".to_string(), "--gate".into(), "--write".into()]]
        );
        let text = std::fs::read_to_string(home.join(".derm/policy.json")).unwrap();
        crate::setup::presets::matcher_reads(&text).unwrap();
        assert!(r.said.contains("Written:"), "{}", r.said);
        if account {
            assert_eq!(
                r.installed,
                vec![("main".to_string(), "default".to_string())]
            );
        } else {
            assert!(r.installed.is_empty());
            assert!(r.said.contains("No agent account was set up"), "{}", r.said);
        }
    }
}

/// Review RA4-7: a policy you have is kept with the account offered: the
/// light tier has nothing to write and asks nothing, so the account's is
/// the only question.
#[cfg(target_os = "linux")]
#[test]
fn a4_a_policy_you_have_is_kept_and_only_the_account_is_asked() {
    let home = scratch("a4-keep");
    std::fs::create_dir_all(home.join(".derm")).unwrap();
    std::fs::write(home.join(".derm/policy.json"), "{\"version\":1}").unwrap();
    let r = run_with(&home, vec![], vec![], &[false], false, None, &none);
    assert_eq!(r.code, 0, "{}", r.said);
    assert!(r.said.contains("kept:"), "{}", r.said);
    assert!(r.said.contains("Nothing to write."), "{}", r.said);
    assert_eq!(r.asked.len(), 1, "{:?}", r.asked);
    assert!(r.installed.is_empty());
    assert_eq!(
        std::fs::read_to_string(home.join(".derm/policy.json")).unwrap(),
        "{\"version\":1}"
    );
}

/// Review L1 (A2 round 5): `derm init` returned `light.max(account)`, so a
/// light tier that failed (1: the policy not written, here a `~/.derm`
/// others can write) beside an account step given a project only in part
/// (`PARTIAL`, 3) exited 3, which says only that a project was given in
/// part. A failure wins: it exits 1. A partial beside a light tier that did
/// its work still exits 3, and a failure of the account step beside a
/// partial-free light tier still exits with the account step's code.
#[cfg(target_os = "linux")]
#[test]
fn l1_a_failure_wins_over_a_partial_account_step() {
    use std::os::unix::fs::PermissionsExt;
    let code = |open_to_others: bool, account: u8| {
        let home = scratch("l1");
        std::fs::create_dir(home.join(".derm")).unwrap();
        let mode = if open_to_others { 0o777 } else { 0o700 };
        std::fs::set_permissions(home.join(".derm"), std::fs::Permissions::from_mode(mode))
            .unwrap();
        let mut io = Script {
            answers: vec![true, true],
            said: String::new(),
            asked: Vec::new(),
        };
        let mut connect = |_: &[String]| 0u8;
        let mut install = |_: &str, _: &str| account;
        let mut ctx = Ctx {
            home: home.clone(),
            io: &mut io,
            agents: vec![],
            rows: vec![],
            packages: None,
            stale: &none,
            connect: &mut connect,
            dry_run: false,
            account: Some(AccountStep {
                slug: "main".into(),
                label: "default".into(),
                not_offered: None,
                installer: (6, "0".repeat(64)),
                projects: vec![],
                install: &mut install,
                macos: false,
            }),
        };
        let c = run(&mut ctx);
        (c, io.said)
    };
    let partial = crate::project::PARTIAL;
    let (c, said) = code(true, partial);
    assert!(said.contains("written by others"), "{said}");
    assert_eq!(c, 1, "a failed light tier and a partial account: {said}");
    assert_eq!(code(false, partial).0, partial);
    assert_eq!(code(true, 0).0, 1);
    assert_eq!(code(false, 1).0, 1);
    assert_eq!(code(false, 0).0, 0);
}

/// Integration p3a (lane B2's request 4): on macOS the plan's account step
/// is the macOS installer's, shown with its dry run, its real line and its
/// undo; it is asked after the light tier's own question, on its own yes
/// (as Linux's C5 (a)), and nothing runs for it on a no or a dry run.
#[test]
fn p3a_the_macos_account_step_is_its_own_question_after_the_light_tier() {
    for (answers, dry, runs) in [
        (vec![true, true], false, true),
        (vec![true, false], false, false),
        (vec![], true, false),
    ] {
        let home = scratch("p3a-mac");
        let mut io = Script {
            answers,
            said: String::new(),
            asked: Vec::new(),
        };
        let mut connect = |_: &[String]| 0u8;
        let mut installed: Vec<(String, String)> = Vec::new();
        let mut install = |s: &str, l: &str| {
            installed.push((s.to_string(), l.to_string()));
            0u8
        };
        let mut ctx = Ctx {
            home: home.clone(),
            io: &mut io,
            agents: vec![],
            rows: vec![],
            packages: None,
            stale: &none,
            connect: &mut connect,
            dry_run: dry,
            account: Some(AccountStep {
                slug: "work".into(),
                label: "Tony's Max".into(),
                not_offered: None,
                installer: (0, String::new()),
                projects: vec![],
                install: &mut install,
                macos: true,
            }),
        };
        let code = run(&mut ctx);
        assert_eq!(code, 0, "{}", io.said);
        let said = &io.said;
        assert!(said.contains("An agent account (macOS)"), "{said}");
        assert!(
            said.contains("sh <derm's macOS installer folder>/install.sh --dry-run --account work --subscription 'Tony'\\''s Max'"),
            "{said}"
        );
        assert!(
            said.contains("sudo <derm's macOS installer folder>/install.sh --account work --subscription 'Tony'\\''s Max'"),
            "{said}"
        );
        assert!(
            said.contains("undo: sudo /usr/local/lib/derm/agent-user/uninstall.sh --account work"),
            "{said}"
        );
        assert!(!said.contains("An agent account (Linux)"), "{said}");
        assert!(!said.contains("entry in /etc/derm/agents.json"), "{said}");
        assert!(
            said.contains("entry in /private/etc/derm/agents.json"),
            "{said}"
        );
        if !dry {
            // The light tier's question first, then the account's own.
            assert!(io.asked.len() >= 2, "{:?}", io.asked);
            assert!(
                io.asked.last().unwrap().contains("derm-work"),
                "{:?}",
                io.asked
            );
            assert!(!io.asked[0].contains("derm-work"), "{:?}", io.asked);
        }
        assert_eq!(
            installed,
            if runs {
                vec![("work".to_string(), "Tony's Max".to_string())]
            } else {
                vec![]
            }
        );
    }
}

/// Fix 1a (review 1 M1, review 2 low 9): no root command the macOS plan
/// prints names its script relative to the current folder (a stranger's
/// checkout there would supply it); the installer is named by lane B3's
/// one wording for derm's own installer folder.
#[test]
fn fix1a_the_macos_plan_prints_no_root_command_relative_to_the_current_folder() {
    let mut install = |_: &str, _: &str| 0u8;
    let a = AccountStep {
        slug: "work".into(),
        label: "Tony's Max".into(),
        not_offered: None,
        installer: (0, String::new()),
        projects: vec![],
        install: &mut install,
        macos: true,
    };
    let text = account_plan_macos(&a).join("\n");
    assert_eq!(
        crate::agents::macos::install::relative_root_commands(&text),
        Vec::<String>::new(),
        "{text}"
    );
    assert!(
        text.contains("sudo <derm's macOS installer folder>/install.sh --account work"),
        "{text}"
    );
}

/// Fix 1a (review 2 M1): on macOS init's yes runs `derm agents add`'s real
/// route (`agents::add_asked_in`, its `Asked` yes, a terminal) on the real
/// macOS host (`MacHost`, on temp folders, whose `install` refuses as on a
/// Mac): it prints the installer line and exits 0, never "exited 1" with an
/// undo for what was never made, and the question promises no sudo run.
#[cfg(unix)]
#[test]
fn fix1a_on_macos_inits_yes_prints_the_installer_line_through_adds_real_route_and_exits_0() {
    use std::os::unix::fs::PermissionsExt;
    struct Asked;
    impl crate::connect::write::Confirm for Asked {
        fn confirm(&mut self, _: &str) -> Result<bool, String> {
            Ok(true)
        }
    }
    let home = scratch("fix1a-mac");
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).unwrap();
    let me = derm_core::platform::effective_user();
    let mut host = crate::agents::mac_host::MacHost {
        registry: home.join("agents.json"),
        registry_root: home.clone(),
        registry_owner: me,
        settings: home.join("settings.json"),
        lib: home.join("lib"),
        lib_root: home.clone(),
        lib_owner: me,
        plans: home.join("plans"),
        pins: vec![],
        standins: &[],
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut asked = Asked;
    let env = |_: &str| None;
    let mut actx = crate::agents::Ctx {
        registry: PathBuf::from("/nonexistent"),
        registry_root: PathBuf::from("/"),
        settings: home.join("settings.json"),
        registry_owner: 0,
        sudo: PathBuf::from("/nonexistent"),
        helper: Err("no helper here".into()),
        login_path_first: None,
        harness_path: &|_| Err("none here".into()),
        sh: PathBuf::from("/bin/sh"),
        path_env: String::new(),
        check_tools: true,
        package: crate::agents::PACKAGE,
        root_tmp: PathBuf::from("/nonexistent"),
        linux: false,
        terminal: true,
        in_chat: None,
        confirm: &mut asked,
        env: &env,
        activity: None,
        record: std::sync::Arc::new(|_: &derm_core::event::Event| Ok(())),
        mac_host: Some(&mut host),
        out: &mut out,
        err: &mut err,
    };
    let mut install = |s: &str, l: &str| crate::agents::add_asked_in(&mut actx, s, l);
    let mut io = Script {
        answers: vec![false, true],
        said: String::new(),
        asked: Vec::new(),
    };
    let mut connect = |_: &[String]| 0u8;
    let mut ctx = Ctx {
        home: home.clone(),
        io: &mut io,
        agents: vec![],
        rows: vec![],
        packages: None,
        stale: &none,
        connect: &mut connect,
        dry_run: false,
        account: Some(AccountStep {
            slug: "work".into(),
            label: "Max".into(),
            not_offered: None,
            installer: (0, String::new()),
            projects: vec![],
            install: &mut install,
            macos: true,
        }),
    };
    let code = run(&mut ctx);
    drop(ctx);
    let (out, err) = (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    );
    assert_eq!(code, 0, "init: {}\nadd out: {out}\nadd err: {err}", io.said);
    assert!(!io.said.contains("takes back what it made"), "{}", io.said);
    assert!(
        out.contains(
            "sudo <derm's macOS installer folder>/install.sh --account work --subscription Max"
        ),
        "{out}"
    );
    assert!(err.is_empty(), "{err}");
    let q = io.asked.last().unwrap();
    assert!(q.contains("derm-work"), "{q}");
    assert!(!q.contains("one sudo run"), "{q}");
    assert!(!home.join("agents.json").exists());
    let _ = std::fs::remove_dir_all(&home);
}
