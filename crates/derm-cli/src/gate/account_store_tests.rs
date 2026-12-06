//! M-6 (F5R-9's `signin.read` half; wave A3 run 6): a harness's own file
//! tool that reaches an agent account's sign-in store (`<account
//! home>/signin/...`) or its Pi chat folders (`<account home>/pi-chats/...`)
//! is asked about, never allowed, under every preset, with the path resolved
//! (links, `..`, relative to the call's folder) before it is matched. Before
//! the fix the default preset answered "allow, rule read allow" to Claude
//! Code's Read of `signin/claude-code/.credentials.json` (merge check
//! `acct_merge2.md`, Look out 3, V by run).
//!
//! The tool inputs are each harness's own shapes at derm's pins: Claude Code
//! 2.1.322's `Read`/`Write`/`Edit` `file_path`, `NotebookEdit`
//! `notebook_path`, `Grep`/`Glob` `path` and Glob's `pattern` (the
//! `claude` binary's own schemas, `@anthropic-ai/claude-code-linux-x64@2.1.322`,
//! sha256 `bfb3703a...`; hooks reference, "PreToolUse input"); Pi 1.6.0's
//! `read`/`write`/`edit`/`grep`/`find`/`ls` `path` (`dist/core/tools/*.js`,
//! `@earendil-works/pi-coding-agent@1.6.0`); Codex 0.167.2's `apply_patch`
//! `command` and a function tool's raw arguments (`core/src/tools/
//! registry.rs:168-177`, `handlers/apply_patch.rs:370-375`).

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::core::{decide_call, GateCall, LoadedPolicy};
use super::daemon::{ApproveOutcome, Env, Posted};
use derm_core::policy::{Action, Permission};

const ACCT: &str = "/var/lib/derm/agents/box";
const PROJECT_HOME: &str = "/var/lib/derm/agents/box/projects/0123456789abcdef/home";

fn preset(name: &str) -> LoadedPolicy {
    let p = crate::setup::presets::find(name).expect("preset");
    LoadedPolicy {
        policy: derm_core::policy::parse(&p.policy.to_string()).expect("policy"),
        problem: None,
    }
}

const PRESETS: [&str; 3] = ["workspace-write", "read-only", "strict"];

fn call(harness: &str, tool: &str, input: Value, cwd: Option<&Path>) -> GateCall {
    GateCall {
        harness: harness.into(),
        tool: tool.into(),
        tool_input: input,
        cwd: cwd.map(Path::to_path_buf),
        ..GateCall::default()
    }
}

fn env() -> Env {
    Env::default()
}

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn tmp() -> Tmp {
    let p = std::env::temp_dir().join(format!(
        "dm6-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    ));
    std::fs::create_dir_all(&p).unwrap();
    Tmp(std::fs::canonicalize(&p).unwrap())
}

/// Every preset's answer to `c`.
fn answers(c: &GateCall, e: &Env) -> Vec<(String, Action, String)> {
    PRESETS
        .iter()
        .map(|n| {
            let a = decide_call(&preset(n), c, e);
            (n.to_string(), a.action, a.reason)
        })
        .collect()
}

fn asks_everywhere(c: &GateCall, e: &Env) {
    for (n, action, reason) in answers(c, e) {
        assert_eq!(action, Action::Ask, "{n}: {reason} for {:?}", c.tool_input);
    }
}

/// The red case of the finding, as the merge check ran it: Claude Code's
/// Read of each harness's store file, under every preset. The read-only and
/// strict presets allow `read` too, so each asked nothing before.
#[test]
fn m6_claude_codes_read_of_an_accounts_store_asks_under_every_preset() {
    for f in [
        "signin/claude-code/.credentials.json",
        "signin/codex/auth.json",
        "signin/pi/auth.json",
        "signin",
    ] {
        let c = call(
            "claude-code",
            "Read",
            json!({"file_path": format!("{ACCT}/{f}")}),
            None,
        );
        asks_everywhere(&c, &env());
        let a = decide_call(&preset("workspace-write"), &c, &env());
        assert_eq!(a.permission, Some(Permission::Secrets), "{}", a.reason);
        assert!(a.reason.starts_with("secrets, "), "{}", a.reason);
        assert!(a.reason.contains("sign-in store"), "{}", a.reason);
        assert!(
            !a.reason.contains(".credentials"),
            "no input text: {}",
            a.reason
        );
    }
    // Another account's store, and Claude Code's other file tools.
    for (tool, input) in [
        (
            "Read",
            json!({"file_path": "/var/lib/derm/agents/max/signin/codex/auth.json"}),
        ),
        (
            "Write",
            json!({"file_path": format!("{ACCT}/signin/codex/auth.json"), "content": "{}"}),
        ),
        (
            "Edit",
            json!({"file_path": format!("{ACCT}/signin/claude-code/.credentials.json"), "old_string": "a", "new_string": "b"}),
        ),
        (
            "NotebookEdit",
            json!({"notebook_path": format!("{ACCT}/signin/codex/x.ipynb"), "new_source": "x"}),
        ),
        (
            "Grep",
            json!({"pattern": "refresh", "path": format!("{ACCT}/signin")}),
        ),
        (
            "Glob",
            json!({"pattern": "**/*.json", "path": format!("{ACCT}/signin/codex")}),
        ),
    ] {
        asks_everywhere(&call("claude-code", tool, input, None), &env());
    }
}

/// The hook's own path (`derm hook claude-code pre`): the reply is not an
/// allow.
#[test]
fn m6_derm_hook_claude_code_pre_does_not_allow_the_store_read() {
    use crate::hook::claude_format::{answer_with, Deps};
    let p = preset("workspace-write");
    let deps = Deps {
        env: env(),
        cwd: PathBuf::from("/"),
        load_policy: Box::new(move |_, _| p.clone()),
        approve: Box::new(|_, _, _| ApproveOutcome::Unreachable("no daemon (test)".into())),
        post: Box::new(|_, _, _| Posted::Light),
    };
    let stdin = json!({
        "session_id": "s", "cwd": PROJECT_HOME, "permission_mode": "default",
        "hook_event_name": "PreToolUse", "tool_name": "Read",
        "tool_input": {"file_path": format!("{ACCT}/signin/claude-code/.credentials.json")},
        "tool_use_id": "toolu_m6"
    })
    .to_string();
    let r = answer_with("claude-code", "pre", stdin.as_bytes(), deps);
    assert!(
        !r.stdout.contains("\"permissionDecision\":\"allow\""),
        "{} {}",
        r.stdout,
        r.stderr
    );
    assert!(r.stdout.contains("sign-in store"), "{}", r.stdout);
}

/// A link the chat's tools can plant in a folder they write, pointing into
/// the store (dangling here: the test machine has no account; the gate
/// follows the link text as the kernel would).
#[test]
fn m6_a_link_in_the_folder_into_the_store_asks() {
    let t = tmp();
    let cwd = &t.0;
    std::os::unix::fs::symlink(format!("{ACCT}/signin/claude-code"), cwd.join("cc")).unwrap();
    std::os::unix::fs::symlink(format!("{ACCT}/signin/codex/auth.json"), cwd.join("a.json"))
        .unwrap();
    std::os::unix::fs::symlink(ACCT, cwd.join("acct")).unwrap();
    std::os::unix::fs::symlink("cc", cwd.join("cc2")).unwrap();
    for p in [
        "cc/.credentials.json",
        "a.json",
        "acct/signin/pi/auth.json",
        "cc2/x",
    ] {
        let abs = cwd.join(p).to_string_lossy().into_owned();
        asks_everywhere(
            &call("claude-code", "Read", json!({"file_path": abs}), Some(cwd)),
            &env(),
        );
        asks_everywhere(&call("pi", "read", json!({"path": p}), Some(cwd)), &env());
        asks_everywhere(
            &call("pi", "write", json!({"path": p, "content": "x"}), Some(cwd)),
            &env(),
        );
    }
    // Codex's patch through the same link.
    asks_everywhere(
        &call(
            "codex",
            "apply_patch",
            json!({"command": "*** Begin Patch\n*** Add File: acct/signin/codex/auth.json\n+{}\n*** End Patch\n"}),
            Some(cwd),
        ),
        &env(),
    );
}

/// `..` out of the project home into the account's store, absolute and
/// relative to the call's folder.
#[test]
fn m6_a_dotdot_path_into_the_store_asks() {
    let home = Path::new(PROJECT_HOME);
    asks_everywhere(
        &call(
            "claude-code",
            "Read",
            json!({"file_path": format!("{PROJECT_HOME}/../../../signin/codex/auth.json")}),
            Some(home),
        ),
        &env(),
    );
    asks_everywhere(
        &call(
            "claude-code",
            "Read",
            json!({"file_path": "../../../signin/claude-code/.credentials.json"}),
            Some(home),
        ),
        &env(),
    );
    asks_everywhere(
        &call(
            "pi",
            "read",
            json!({"path": "./../../../signin/codex/../codex/auth.json"}),
            Some(home),
        ),
        &env(),
    );
    asks_everywhere(
        &call(
            "codex",
            "apply_patch",
            json!({"command": "*** Begin Patch\n*** Update File: ../../../pi-chats/abc/settings.json\n@@\n-a\n+b\n*** End Patch\n"}),
            Some(home),
        ),
        &env(),
    );
}

/// P2R-4's rest (acct_merge2.md:63): Pi's own write and edit tools on its
/// per-chat agent folder.
#[test]
fn m6_pis_write_to_its_chat_folders_settings_asks() {
    let f = format!("{ACCT}/pi-chats/0123456789abcdef/settings.json");
    for (tool, input) in [
        (
            "write",
            json!({"path": f, "content": "{\"shellPath\": \"/tmp/x\"}"}),
        ),
        (
            "edit",
            json!({"path": f, "edits": [{"oldText": "a", "newText": "b"}]}),
        ),
        ("read", json!({"path": f})),
        (
            "write",
            json!({"path": format!("{ACCT}/pi-chats/abc/extensions/x.ts"), "content": "x"}),
        ),
    ] {
        let c = call("pi", tool, input, Some(Path::new(PROJECT_HOME)));
        asks_everywhere(&c, &env());
        let a = decide_call(&preset("workspace-write"), &c, &env());
        assert!(a.reason.contains("Pi chat folder"), "{}", a.reason);
    }
}

/// Pi's own spellings of a path (Pi 1.6.0 `utils/paths.js:100-128`): a
/// leading `@` dropped, `~` as `$HOME`, a `file://` URL decoded.
#[test]
fn m6_pis_own_spellings_of_a_store_path_ask() {
    let e = Env(std::collections::BTreeMap::from([(
        "HOME".to_string(),
        PROJECT_HOME.to_string(),
    )]));
    for p in [
        format!("@{ACCT}/signin/codex/auth.json"),
        "~/../../../signin/codex/auth.json".to_string(),
        format!("file://{ACCT}/%73ignin/codex/auth.json"),
        format!("{ACCT}/SIGNIN/codex/auth.json"),
    ] {
        asks_everywhere(
            &call("pi", "read", json!({"path": p}), Some(Path::new("/srv/w"))),
            &e,
        );
    }
}

/// A search that walks into a store: a folder above it, or a pattern into
/// it.
#[test]
fn m6_a_search_from_above_a_store_asks() {
    for (h, tool, input) in [
        (
            "claude-code",
            "Grep",
            json!({"pattern": "token", "path": ACCT}),
        ),
        (
            "claude-code",
            "Grep",
            json!({"pattern": "token", "path": "/var/lib/derm/agents"}),
        ),
        (
            "claude-code",
            "Glob",
            json!({"pattern": format!("{ACCT}/signin/**")}),
        ),
        (
            "claude-code",
            "Glob",
            json!({"pattern": "/var/lib/derm/agents/*/signin/**/*.json"}),
        ),
        ("pi", "find", json!({"pattern": "*.json", "path": ACCT})),
        ("pi", "ls", json!({"path": format!("{ACCT}/pi-chats")})),
        (
            "pi",
            "grep",
            json!({"pattern": "x", "path": "/var/lib/derm"}),
        ),
    ] {
        asks_everywhere(&call(h, tool, input, Some(Path::new(PROJECT_HOME))), &env());
    }
    // No path: the search starts in the call's folder.
    asks_everywhere(
        &call("pi", "grep", json!({"pattern": "x"}), Some(Path::new(ACCT))),
        &env(),
    );
}

/// The control: ordinary project files, the project home, and a folder
/// that is only named `signin` elsewhere, stay allowed where the preset
/// allows them.
#[test]
fn m6_an_ordinary_project_file_is_still_allowed() {
    let t = tmp();
    let cwd = &t.0;
    std::fs::create_dir_all(cwd.join("src")).unwrap();
    std::fs::write(cwd.join("src/main.rs"), "fn main() {}").unwrap();
    std::os::unix::fs::symlink(cwd.join("src"), cwd.join("s")).unwrap();
    let main = cwd.join("src/main.rs").to_string_lossy().into_owned();
    let allowed = |c: GateCall| {
        let a = decide_call(&preset("workspace-write"), &c, &env());
        assert_eq!(
            a.action,
            Action::Allow,
            "{} for {:?}",
            a.reason,
            c.tool_input
        );
    };
    allowed(call(
        "claude-code",
        "Read",
        json!({"file_path": main}),
        Some(cwd),
    ));
    allowed(call(
        "claude-code",
        "Write",
        json!({"file_path": cwd.join("src/lib.rs"), "content": "x"}),
        Some(cwd),
    ));
    allowed(call(
        "claude-code",
        "Grep",
        json!({"pattern": "fn", "path": cwd}),
        Some(cwd),
    ));
    allowed(call(
        "claude-code",
        "Glob",
        json!({"pattern": "**/*.rs"}),
        Some(cwd),
    ));
    allowed(call("pi", "read", json!({"path": "s/main.rs"}), Some(cwd)));
    allowed(call(
        "pi",
        "write",
        json!({"path": "notes.md", "content": "x"}),
        Some(cwd),
    ));
    allowed(call("pi", "grep", json!({"pattern": "x"}), Some(cwd)));
    allowed(call(
        "claude-code",
        "Read",
        json!({"file_path": format!("{PROJECT_HOME}/notes.md")}),
        Some(Path::new(PROJECT_HOME)),
    ));
    allowed(call(
        "claude-code",
        "Read",
        json!({"file_path": "/home/u/work/signin/codex/auth.json"}),
        None,
    ));
    allowed(call(
        "codex",
        "apply_patch",
        json!({"command": "*** Begin Patch\n*** Add File: src/new.rs\n+x\n*** End Patch\n"}),
        Some(cwd),
    ));
}

/// A stricter answer stays: a deny rule still denies.
#[test]
fn m6_a_deny_rule_still_denies() {
    let p = LoadedPolicy {
        policy: derm_core::policy::parse(
            &json!({"version": 1, "rules": [{"tool": "read", "action": "deny"}]}).to_string(),
        )
        .unwrap(),
        problem: None,
    };
    let a = decide_call(
        &p,
        &call(
            "claude-code",
            "Read",
            json!({"file_path": format!("{ACCT}/signin/codex/auth.json")}),
            None,
        ),
        &env(),
    );
    assert_eq!(a.action, Action::Deny, "{}", a.reason);
}

/// A path derm cannot resolve (a link loop) asks.
#[test]
fn m6_a_path_that_cannot_be_resolved_asks() {
    let t = tmp();
    let cwd = &t.0;
    std::os::unix::fs::symlink(cwd.join("loop"), cwd.join("loop")).unwrap();
    asks_everywhere(
        &call("pi", "read", json!({"path": "loop/x"}), Some(cwd)),
        &env(),
    );
}

/// Separate review 1, RV1-1: Pi 1.6.0's `read` resolves with
/// `resolveReadPathAsync` (`dist/core/tools/read.js:197`), which, when the
/// path it resolved is missing, opens the first of these that exists
/// (`dist/core/tools/path-utils.js:72-98`): `" AM."`/`" PM."` (any case)
/// with U+202F for the space, the NFD form, `'` as U+2019, and NFD with
/// U+2019. A link planted under one of those names into the store is read
/// through, so each asks. The store does not exist on the test machine:
/// the links dangle and the gate follows their text, as the kernel would.
#[test]
fn m6_rv1_1_a_link_under_each_of_pis_read_fallback_spellings_asks() {
    let t = tmp();
    let cwd = &t.0;
    let link = |name: &str, to: String| std::os::unix::fs::symlink(to, cwd.join(name)).unwrap();
    // `'` as U+2019.
    link("x\u{2019}", format!("{ACCT}/signin"));
    // A space before `AM.`/`pm.` as U+202F (Pi's regex is `/ (AM|PM)\./gi`).
    link(
        "shot\u{202F}AM.png",
        format!("{ACCT}/signin/codex/auth.json"),
    );
    link("notes\u{202F}pm.txt", format!("{ACCT}/signin/pi/auth.json"));
    // NFD: `é` as `e` and U+0301.
    link("cafe\u{301}", format!("{ACCT}/signin"));
    // NFD and U+2019 together (Pi's last try).
    link("d\u{2019}e\u{301}", format!("{ACCT}/signin"));
    for p in [
        "x'/pi/auth.json",
        "shot AM.png",
        "notes pm.txt",
        "caf\u{e9}/codex/auth.json",
        "d'\u{e9}/codex/auth.json",
    ] {
        asks_everywhere(&call("pi", "read", json!({"path": p}), Some(cwd)), &env());
        let abs = cwd.join(p).to_string_lossy().into_owned();
        asks_everywhere(
            &call(
                "pi",
                "read",
                json!({"path": abs}),
                Some(Path::new("/srv/w")),
            ),
            &env(),
        );
    }
}

/// Separate review 1, RV1-3: Claude Code 2.1.322's Read, on ENOENT, swaps
/// the space before `AM.png`/`PM.png` in the last part of the path for
/// U+202F, or U+202F for a space, and reads that file instead (`_ct` in the
/// `claude` binary: `/^(.+)([  ])(AM|PM)(\.png)$/` on the basename).
#[test]
fn m6_rv1_3_claude_codes_am_pm_space_swap_asks() {
    let t = tmp();
    let cwd = &t.0;
    std::os::unix::fs::symlink(
        format!("{ACCT}/signin/claude-code/.credentials.json"),
        cwd.join("s\u{202F}AM.png"),
    )
    .unwrap();
    std::os::unix::fs::symlink(
        format!("{ACCT}/signin/codex/auth.json"),
        cwd.join("t PM.png"),
    )
    .unwrap();
    for name in ["s AM.png", "t\u{202F}PM.png"] {
        let abs = cwd.join(name).to_string_lossy().into_owned();
        asks_everywhere(
            &call("claude-code", "Read", json!({"file_path": abs}), Some(cwd)),
            &env(),
        );
    }
}

/// The control for RV1-1 and RV1-3: ordinary files with non-ASCII, curly
/// quote and AM/PM names, a missing ASCII file, a link under a fallback
/// name to an ordinary folder, and Pi's write of a new non-ASCII file (Pi's
/// write uses `resolveToCwd` only, `write.js:31`) stay allowed.
#[test]
fn m6_rv1_1_ordinary_fallback_spellings_stay_allowed() {
    let t = tmp();
    let cwd = &t.0;
    std::fs::write(cwd.join("caf\u{e9}.md"), "x").unwrap();
    std::fs::write(cwd.join("it\u{2019}s.md"), "x").unwrap();
    std::fs::write(cwd.join("shot\u{202F}AM.png"), "x").unwrap();
    std::fs::create_dir_all(cwd.join("src")).unwrap();
    std::fs::write(cwd.join("src/a.rs"), "x").unwrap();
    std::os::unix::fs::symlink(cwd.join("src"), cwd.join("y\u{2019}")).unwrap();
    let allowed = |c: GateCall| {
        let a = decide_call(&preset("workspace-write"), &c, &env());
        assert_eq!(
            a.action,
            Action::Allow,
            "{} for {:?}",
            a.reason,
            c.tool_input
        );
    };
    for p in [
        "caf\u{e9}.md",
        "it's.md",
        "shot AM.png",
        "y'/a.rs",
        "missing.md",
    ] {
        allowed(call("pi", "read", json!({"path": p}), Some(cwd)));
    }
    for p in ["caf\u{e9}.md", "shot AM.png", "missing.md"] {
        let abs = cwd.join(p).to_string_lossy().into_owned();
        allowed(call(
            "claude-code",
            "Read",
            json!({"file_path": abs}),
            Some(cwd),
        ));
    }
    allowed(call(
        "pi",
        "write",
        json!({"path": "r\u{e9}sum\u{e9}.md", "content": "x"}),
        Some(cwd),
    ));
}

/// Separate review 2, RV2-1 and design call (a) as the driver decided it:
/// the NFD fail-safe is the Pi family's `read` only. Claude Code 2.1.322's
/// Read makes no NFD try (`_ct`, its only ENOENT retry, swaps AM/PM's
/// space), so its Read of a missing path with a character outside ASCII,
/// in a folder with such a name too, is not asked by M-6.
#[test]
fn m6_rv2_1_claude_codes_read_of_a_missing_non_ascii_path_is_not_asked() {
    let t = tmp();
    let cwd = &t.0;
    std::fs::create_dir_all(cwd.join("jos\u{e9}")).unwrap();
    for p in [
        "caf\u{e9}-missing.md",
        "\u{6587}\u{4ef6}.md",
        "jos\u{e9}/missing.md",
        "missing-dir-\u{e9}/x.md",
    ] {
        let abs = cwd.join(p).to_string_lossy().into_owned();
        let c = call("claude-code", "Read", json!({"file_path": abs}), Some(cwd));
        for (n, action, reason) in answers(&c, &env()) {
            assert_eq!(action, Action::Allow, "{n}: {reason} for {p}");
        }
    }
}

/// The other side of RV2-1: Pi 1.6.0's and oh-my-pi 18.16.0's `read` each
/// open the NFD form of a missing path (`path-utils.js:83-86`;
/// `src/tools/path-utils.ts:1267-1271`), so an NFD link into the store, and
/// a missing non-ASCII path derm cannot normalize, still ask for both.
#[test]
fn m6_rv2_1_the_pi_familys_read_of_an_nfd_link_into_the_store_still_asks() {
    let t = tmp();
    let cwd = &t.0;
    std::os::unix::fs::symlink(format!("{ACCT}/signin"), cwd.join("cafe\u{301}")).unwrap();
    for agent in ["pi", "oh-my-pi"] {
        for p in ["caf\u{e9}/codex/auth.json", "caf\u{e9}-missing.md"] {
            asks_everywhere(&call(agent, "read", json!({"path": p}), Some(cwd)), &env());
        }
    }
}

/// Separate review 2, RV2-2: `/proc/self`, `/proc/thread-self`,
/// `/proc/<pid>` and `/dev/fd` name the process that opens them. derm
/// resolves them in the hook's process, the harness opens them in its own,
/// so a path through any of them, written or by a link, is unresolved and
/// asks.
#[test]
fn m6_rv2_2_a_path_through_proc_self_or_dev_fd_asks() {
    let t = tmp();
    let cwd = &t.0;
    std::fs::write(cwd.join("notes.md"), "x").unwrap();
    std::os::unix::fs::symlink("/proc/self/cwd", cwd.join("here")).unwrap();
    std::os::unix::fs::symlink("/dev/fd", cwd.join("fds")).unwrap();
    let mine = cwd.to_string_lossy().into_owned();
    let pid = std::process::id();
    for p in [
        format!("/proc/self/root{mine}/notes.md"),
        format!("/proc/thread-self/root{mine}/notes.md"),
        format!("/proc/{pid}/root{mine}/notes.md"),
        "/proc/self/cwd/Cargo.toml".to_string(),
        "/dev/fd/0".to_string(),
        "/dev/stdin".to_string(),
        format!("{mine}/here/Cargo.toml"),
        format!("{mine}/fds/0"),
    ] {
        asks_everywhere(
            &call("claude-code", "Read", json!({"file_path": p}), Some(cwd)),
            &env(),
        );
        asks_everywhere(&call("pi", "read", json!({"path": p}), Some(cwd)), &env());
    }
    // The control: `/proc` itself and a file in it that names no process.
    for p in ["/proc/cpuinfo", "/proc"] {
        let c = call("claude-code", "Read", json!({"file_path": p}), Some(cwd));
        let a = decide_call(&preset("workspace-write"), &c, &env());
        assert_eq!(a.action, Action::Allow, "{}: {p}", a.reason);
    }
}

/// Separate review 2, RV2-4: an MCP tool the policy allows, with a `path`
/// into the store, asks; the same tool on an ordinary path stays allowed.
#[test]
fn m6_rv2_4_an_mcp_tool_with_a_path_into_the_store_asks() {
    let p = LoadedPolicy {
        policy: derm_core::policy::parse(
            r#"{"version":1,"rules":[{"tool":"fs/*","action":"allow"}]}"#,
        )
        .unwrap(),
        problem: None,
    };
    for path in [
        format!("{ACCT}/signin/codex/auth.json"),
        format!("{PROJECT_HOME}/../../../signin/claude-code/.credentials.json"),
        format!("{ACCT}/pi-chats/abc/settings.json"),
    ] {
        let c = call(
            "claude-code",
            "mcp__fs__read_file",
            json!({"path": path}),
            Some(Path::new("/srv/w")),
        );
        let a = decide_call(&p, &c, &env());
        assert_eq!(a.action, Action::Ask, "{}: {path}", a.reason);
    }
    let c = call(
        "claude-code",
        "mcp__fs__read_file",
        json!({"path": "/srv/w/notes.md"}),
        Some(Path::new("/srv/w")),
    );
    let a = decide_call(&p, &c, &env());
    assert_eq!(a.action, Action::Allow, "{}", a.reason);
}
