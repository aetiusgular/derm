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
    for p in ["caf\u{e9}.md", "it's.md", "shot AM.png", "y'/a.rs"] {
        allowed(call("pi", "read", json!({"path": p}), Some(cwd)));
    }
    // Was allowed until separate review 4: Pi is outside `CHECKED_READERS`,
    // so its read of a missing path now asks (RV4-1; the driver's decision,
    // review 4's fix (b), for every harness outside that list). A design
    // change toward the stricter answer, not a weakening.
    let c = call("pi", "read", json!({"path": "missing.md"}), Some(cwd));
    let a = decide_call(&preset("workspace-write"), &c, &env());
    assert_eq!(a.action, Action::Ask, "{} for missing.md", a.reason);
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

/// A policy that allows every read-like tool these tests name, so an ask
/// can only come from M-6.
fn reads_allowed() -> LoadedPolicy {
    LoadedPolicy {
        policy: derm_core::policy::parse(
            r#"{"version":1,"rules":[{"tool":"read","action":"allow"},{"tool":"read_file","action":"allow"},{"tool":"view_image","action":"allow"},{"tool":"grep","action":"allow"}]}"#,
        )
        .unwrap(),
        problem: None,
    }
}

/// Separate review 3, RV3-1: OpenClaw 2026.10.8's `read`, on ENOENT or
/// ENOTDIR, opens the one match among `getReadPathVariants` of the path
/// (`dist/tools-i9GF7Q5n.mjs:1396-1418`), which rewrites the last part only
/// (`dist/path-utils-S10YpSZj.mjs:48-63`): Unicode spaces as spaces, then
/// as written and with `/ (?=(?:AM|PM)(?:\b|\.))/gi` given U+202F, each
/// with `‘`/`’` as `'` and with `'`/`‘` as `’`, each in NFC and (not on
/// macOS) NFD. A link under each such name into the store asks, through
/// `derm gate serve --agent openclaw` (`GateCall.harness` is the agent,
/// `gate/serve/mod.rs:364`).
#[test]
fn m6_rv3_1_openclaws_read_fallback_spellings_into_the_store_ask() {
    let t = tmp();
    let cwd = &t.0;
    let link = |name: &str, to: String| std::os::unix::fs::symlink(to, cwd.join(name)).unwrap();
    // NFD of `ré.json`.
    link("re\u{301}.json", format!("{ACCT}/signin/codex/auth.json"));
    // `’` as `'`.
    link("k'", format!("{ACCT}/signin/pi/auth.json"));
    // A space before `AM`/`pm` at a word boundary as U+202F (no `.png`, no `.`).
    link("oc\u{202F}AM", format!("{ACCT}/signin/codex/auth.json"));
    link("od\u{202F}pm", format!("{ACCT}/signin/codex/auth.json"));
    for p in ["r\u{e9}.json", "k\u{2019}", "oc AM", "od pm"] {
        asks_everywhere(
            &call("openclaw", "read", json!({"path": p}), Some(cwd)),
            &env(),
        );
        let abs = cwd.join(p).to_string_lossy().into_owned();
        asks_everywhere(
            &call(
                "openclaw",
                "read",
                json!({"path": abs}),
                Some(Path::new("/srv/w")),
            ),
            &env(),
        );
    }
}

/// Separate review 3, RV3-1's design call, as the driver decided it: the
/// read fail-safe (a missing path with a character outside ASCII, whose NFC
/// or NFD form derm cannot compute, asks) is every harness's read-like tool
/// but those checked by source to make no such try: Claude Code 2.1.322
/// (its Read's only ENOENT retry is `_ct`, the `AM.png`/`PM.png` swap) and
/// Codex 0.167.2 (`view_image` joins the path to the cwd and fails on a
/// miss, `core/src/tools/handlers/view_image.rs:144-175` at `ce21072`).
/// `derm acp`'s requests stay out of it (`account_store::check`, RV2-1).
#[test]
fn m6_rv3_1_every_unchecked_harnesss_read_of_a_missing_non_ascii_path_asks() {
    let t = tmp();
    let cwd = &t.0;
    let p = reads_allowed();
    for (agent, tool, key) in [
        ("openclaw", "read", "path"),
        ("opencode", "read", "filePath"),
        ("kilo", "read", "filePath"),
        ("amp", "read", "path"),
        ("cline", "read_file", "path"),
        ("gemini", "read_file", "absolute_path"),
        ("qwen-code", "read_file", "absolute_path"),
        ("openclaude", "Read", "file_path"),
        ("some-new-agent", "read", "path"),
    ] {
        for name in ["caf\u{e9}-missing.md", "x\u{2019}s-missing.md"] {
            let abs = cwd.join(name).to_string_lossy().into_owned();
            let c = call(agent, tool, json!({ key: abs }), Some(cwd));
            let a = decide_call(&p, &c, &env());
            assert_eq!(
                a.action,
                Action::Ask,
                "{agent} {tool}: {} for {name}",
                a.reason
            );
        }
    }
    // The checked harnesses: no ask from M-6 on the same paths.
    for (agent, tool, key) in [
        ("claude-code", "read", "file_path"),
        ("codex", "view_image", "path"),
    ] {
        for name in ["caf\u{e9}-missing.md", "x\u{2019}s-missing.md"] {
            let abs = cwd.join(name).to_string_lossy().into_owned();
            let got =
                super::account_store::check_for(agent, tool, &json!({ key: abs }), Some(cwd), None);
            assert_eq!(got, None, "{agent} {tool}: {name}");
        }
    }
}

/// Separate review 3, RV3-2: oh-my-pi 18.16.0's `read` resolves with
/// `resolveReadPathAsync` (`src/tools/path-utils.ts:1249-1290`), which
/// first tries `tryShellEscapedPath` of the resolved path when it holds a
/// `\` and a `/` (`:52-55`: `replace(/\\([ \t"'(){}[\]])/g, "$1")`). A link
/// under the unescaped name into the store, read by the escaped spelling,
/// asks. The same goes for every harness outside the checked ones.
#[test]
fn m6_rv3_2_oh_my_pis_shell_unescaped_spelling_into_the_store_asks() {
    let t = tmp();
    let cwd = &t.0;
    let link =
        |name: &str| std::os::unix::fs::symlink(format!("{ACCT}/signin"), cwd.join(name)).unwrap();
    link("a b");
    link("p(1)");
    link("q[x]{y}");
    link("t\t\"u'");
    for agent in ["oh-my-pi", "openclaw"] {
        for p in [
            "a\\ b/codex/auth.json",
            "p\\(1\\)/codex/auth.json",
            "q\\[x\\]\\{y\\}/codex/auth.json",
            "t\\\t\\\"u\\'/codex/auth.json",
        ] {
            asks_everywhere(&call(agent, "read", json!({"path": p}), Some(cwd)), &env());
            let abs = cwd.join(p).to_string_lossy().into_owned();
            asks_everywhere(
                &call(
                    agent,
                    "read",
                    json!({"path": abs}),
                    Some(Path::new("/srv/w")),
                ),
                &env(),
            );
        }
    }
}

/// The control for RV3-1 and RV3-2: ordinary files under every one of
/// those spellings, a missing ASCII path, and a write of a new non-ASCII
/// file stay allowed for OpenClaw and oh-my-pi.
#[test]
fn m6_rv3_ordinary_spellings_stay_allowed_for_openclaw_and_oh_my_pi() {
    let t = tmp();
    let cwd = &t.0;
    std::fs::write(cwd.join("caf\u{e9}.md"), "x").unwrap();
    std::fs::write(cwd.join("oc\u{202F}AM"), "x").unwrap();
    std::fs::write(cwd.join("k\u{2019}"), "x").unwrap();
    std::fs::create_dir_all(cwd.join("a b")).unwrap();
    std::fs::write(cwd.join("a b/n.md"), "x").unwrap();
    let p = preset("workspace-write");
    for agent in ["openclaw", "oh-my-pi"] {
        for path in ["caf\u{e9}.md", "oc AM", "k'", "a\\ b/n.md"] {
            let c = call(agent, "read", json!({ "path": path }), Some(cwd));
            let a = decide_call(&p, &c, &env());
            // Was allowed for both until separate review 5 (RV5-1, RV5-1b):
            // a field exists only in a spelling the harness opens before an
            // uncomputed try. oh-my-pi's AM/PM try needs `.` after AM/PM
            // (`path-utils.ts:37-39`), so `oc AM` is missing to it and its
            // read searches `**/oc AM`; OpenClaw does not unescape and
            // rewrites only the last part (`path-utils-S10YpSZj.mjs:48-63`),
            // so `a\ b/n.md` is missing to it. Missing reads ask (RV4-1).
            // Toward the stricter answer, not a weakening.
            let want = match (agent, path) {
                ("oh-my-pi", "oc AM") | ("openclaw", "a\\ b/n.md") => Action::Ask,
                _ => Action::Allow,
            };
            assert_eq!(a.action, want, "{agent}: {} for {path}", a.reason);
        }
        // Was allowed until separate review 4: a missing ASCII path now asks
        // for every harness outside `CHECKED_READERS` (RV4-1, oh-my-pi's
        // `**/<path>` suffix search; the driver's decision, review 4's fix
        // (b)). A design change toward the stricter answer, not a weakening.
        let c = call(agent, "read", json!({ "path": "missing.md" }), Some(cwd));
        let a = decide_call(&p, &c, &env());
        assert_eq!(
            a.action,
            Action::Ask,
            "{agent}: {} for missing.md",
            a.reason
        );
        let c = call(
            agent,
            "write",
            json!({"path": "r\u{e9}sum\u{e9}.md", "content": "x"}),
            Some(cwd),
        );
        let a = decide_call(&p, &c, &env());
        assert_eq!(a.action, Action::Allow, "{agent}: {}", a.reason);
    }
}

/// A policy that allows every tool these tests name, so an ask can only
/// come from M-6.
fn tools_allowed() -> LoadedPolicy {
    let rules: Vec<String> = [
        "read",
        "read_file",
        "view_image",
        "grep",
        "generate_image",
        "eval",
        "write",
    ]
    .iter()
    .map(|t| format!(r#"{{"tool":"{t}","action":"allow"}}"#))
    .collect();
    LoadedPolicy {
        policy: derm_core::policy::parse(&format!(
            r#"{{"version":1,"rules":[{}]}}"#,
            rules.join(",")
        ))
        .unwrap(),
        problem: None,
    }
}

fn asks_with(p: &LoadedPolicy, c: &GateCall) {
    let a = decide_call(p, c, &env());
    assert_eq!(
        a.action,
        Action::Ask,
        "{} {}: {} for {:?}",
        c.harness,
        c.tool,
        a.reason,
        c.tool_input
    );
}

fn allowed_with(p: &LoadedPolicy, c: &GateCall) {
    let a = decide_call(p, c, &env());
    assert_eq!(
        a.action,
        Action::Allow,
        "{} {}: {} for {:?}",
        c.harness,
        c.tool,
        a.reason,
        c.tool_input
    );
}

/// Separate review 4, RV4-1: oh-my-pi 18.16.0's `read` takes a path
/// language, not a path. `splitPathAndSelPreferringLiteral`
/// (`src/tools/read.ts:2040`, `path-utils.ts:255-276`) cuts a `:<range>`,
/// `:raw`, `:conflicts` or `:img` selector off a missing literal
/// (`@oh-my-pi/pi-tui@18.16.0` `src/tools/read.ts:147-185`) and opens the
/// rest (`read.ts:2125-2134`); a missing path holding `;` is read part by
/// part (`read.ts:2149-2151, 2193-2195`, `#tryReadDelimitedPaths`,
/// `path-utils.ts:707-764`: `;`, then `,`, then whitespace, each part
/// trimmed and stripped of outer double quotes). A link `lnk` into the store
/// read through each of those asks, for oh-my-pi and, as the driver decided
/// (split every unchecked harness's path field, as oh-my-pi's own approval
/// targets do, `search-approval-targets.ts:22-33`), for every harness
/// outside `CHECKED_READERS`, on every tool that names a path.
#[test]
fn m6_rv4_1_oh_my_pis_selectors_and_lists_into_the_store_ask() {
    let t = tmp();
    let cwd = &t.0;
    std::os::unix::fs::symlink(format!("{ACCT}/signin/codex/auth.json"), cwd.join("lnk")).unwrap();
    std::fs::write(cwd.join("notes.md"), "x").unwrap();
    let p = tools_allowed();
    for agent in ["oh-my-pi", "pi", "openclaw", "opencode"] {
        for path in [
            "lnk:1-40",
            "lnk:raw",
            "lnk:1-40:raw",
            "lnk:-20",
            "notes.md;lnk",
            "notes.md lnk",
            "notes.md,lnk",
            "notes.md; \"lnk\"",
        ] {
            let c = call(agent, "read", json!({ "path": path }), Some(cwd));
            asks_with(&p, &c);
            asks_everywhere(&c, &env());
        }
        // Every tool that names a path, not only `read`.
        asks_with(
            &p,
            &call(
                agent,
                "write",
                json!({"path": "notes.md;lnk", "content": "x"}),
                Some(cwd),
            ),
        );
        asks_with(
            &p,
            &call(
                agent,
                "grep",
                json!({"path": "lnk:1-40", "pattern": "x"}),
                Some(cwd),
            ),
        );
    }
    // Absolute, from another folder.
    let abs = format!(
        "{};{}",
        cwd.join("notes.md").display(),
        cwd.join("lnk").display()
    );
    asks_with(
        &p,
        &call(
            "oh-my-pi",
            "read",
            json!({ "path": abs }),
            Some(Path::new("/srv/w")),
        ),
    );
}

/// RV4-1's suffix search, as the driver decided it (fail-safe, structural):
/// oh-my-pi's `read` of a missing path opens the one `**/<path>` match in
/// the workspace (`read.ts:2161`, `path-utils.ts:1335-1368`), and its
/// archive, SQLite and JSON readers do the same for their own candidates
/// (`read-archive.ts:132`, `read-sqlite.ts:69`, `read-json.ts:433`). derm
/// does not walk the workspace, so a read-like tool's path that exists in
/// none of derm's computed spellings asks, for every harness outside
/// `CHECKED_READERS`.
#[test]
fn m6_rv4_1_an_unchecked_harnesss_read_of_a_missing_path_asks() {
    let t = tmp();
    let cwd = &t.0;
    std::fs::create_dir_all(cwd.join("deep/sub")).unwrap();
    std::os::unix::fs::symlink(
        format!("{ACCT}/signin/codex/auth.json"),
        cwd.join("deep/sub/auth.json"),
    )
    .unwrap();
    std::fs::write(cwd.join("notes.md"), "x").unwrap();
    let p = tools_allowed();
    for (agent, tool, key) in [
        ("oh-my-pi", "read", "path"),
        ("pi", "read", "path"),
        ("openclaw", "read", "path"),
        ("opencode", "read", "filePath"),
        ("gemini", "read_file", "absolute_path"),
        ("some-new-agent", "read", "path"),
    ] {
        for path in [
            "sub/auth.json",
            "missing.md",
            "missing.md:1-40",
            "notes.md;missing.md",
            "archive.zip:inner.txt",
        ] {
            asks_with(&p, &call(agent, tool, json!({ key: path }), Some(cwd)));
        }
    }
}

/// RV4-1, the same resolver outside `read`: oh-my-pi's `grep`
/// (`grep.ts:764`), `generate_image`'s input images (`image-gen.ts:92`,
/// `input[].path`) and eval's `%load <path>` cell (`eval/input.ts:36-76`,
/// arguments by `parseCommandArgs`) open a path through `resolveReadPath`,
/// with its NFD try; a missing path with a character outside ASCII there
/// asks, and a link into the store named there asks.
#[test]
fn m6_rv4_1_oh_my_pis_grep_image_and_eval_paths_get_the_fail_safe() {
    let t = tmp();
    let cwd = &t.0;
    std::os::unix::fs::symlink(format!("{ACCT}/signin/codex/auth.json"), cwd.join("lnk")).unwrap();
    let p = tools_allowed();
    asks_with(
        &p,
        &call(
            "oh-my-pi",
            "grep",
            json!({"path": "caf\u{e9}-missing", "pattern": "x"}),
            Some(cwd),
        ),
    );
    for path in ["caf\u{e9}-missing.png", "lnk"] {
        asks_with(
            &p,
            &call(
                "oh-my-pi",
                "generate_image",
                json!({"subject": "a cat", "input": [{ "path": path }]}),
                Some(cwd),
            ),
        );
    }
    for code in [
        "%load caf\u{e9}-missing.py",
        "%load lnk",
        "%load \"my lnk\" ",
        "%load 'lnk'",
    ] {
        if code.contains("my lnk") {
            let _ = std::os::unix::fs::symlink(
                format!("{ACCT}/signin/codex/auth.json"),
                cwd.join("my lnk"),
            );
        }
        asks_with(
            &p,
            &call(
                "oh-my-pi",
                "eval",
                json!({"language": "py", "code": code}),
                Some(cwd),
            ),
        );
    }
}

/// The controls for RV4-1: ordinary reads of files that exist stay allowed
/// for oh-my-pi, with a selector or as a `;` list of existing files too; a
/// web URL is fetched, not opened (`read.ts:1880-1897`, pi-tui
/// `isReadableUrlPath`); a missing ASCII grep path is not asked about
/// (grep has no suffix search); and Claude Code's and Codex's reads of a
/// missing file get no answer from M-6.
#[test]
fn m6_rv4_ordinary_reads_stay_allowed_and_checked_readers_are_unchanged() {
    let t = tmp();
    let cwd = &t.0;
    std::fs::write(cwd.join("notes.md"), "x").unwrap();
    std::fs::write(cwd.join("b.md"), "x").unwrap();
    std::fs::write(cwd.join("caf\u{e9}.md"), "x").unwrap();
    std::fs::create_dir_all(cwd.join("src")).unwrap();
    let p = tools_allowed();
    for path in [
        "notes.md",
        "notes.md:1-40",
        "notes.md:raw",
        "notes.md:1-40:raw",
        "notes.md;b.md",
        "src",
        "https://example.com/a b",
    ] {
        allowed_with(
            &p,
            &call("oh-my-pi", "read", json!({ "path": path }), Some(cwd)),
        );
    }
    // Was allowed until separate review 5: oh-my-pi's selector split
    // first probes the whole literal through `resolveReadPath`
    // (`probeLiteralPathExists`, `path-utils.ts:244-258`), whose NFD try of
    // the missing `café.md:5` derm does not compute (RV5-1). Toward the
    // stricter answer, not a weakening.
    asks_with(
        &p,
        &call(
            "oh-my-pi",
            "read",
            json!({"path": "caf\u{e9}.md:5"}),
            Some(cwd),
        ),
    );
    let abs = cwd.join("notes.md").to_string_lossy().into_owned();
    allowed_with(
        &p,
        &call(
            "oh-my-pi",
            "read",
            json!({ "path": abs }),
            Some(Path::new("/srv/w")),
        ),
    );
    allowed_with(
        &p,
        &call(
            "oh-my-pi",
            "grep",
            json!({"path": "missing-dir", "pattern": "x"}),
            Some(cwd),
        ),
    );
    allowed_with(
        &p,
        &call(
            "oh-my-pi",
            "write",
            json!({"path": "new notes.md", "content": "x"}),
            Some(cwd),
        ),
    );
    for (agent, tool, key) in [
        ("claude-code", "read", "file_path"),
        ("codex", "view_image", "path"),
    ] {
        for name in [
            "missing.md",
            "sub/auth.json",
            "lnk:1-40",
            "caf\u{e9}-missing.md",
        ] {
            let got = super::account_store::check_for(
                agent,
                tool,
                &json!({ key: name }),
                Some(cwd),
                None,
            );
            assert_eq!(got, None, "{agent} {tool}: {name}");
        }
    }
}

/// RV4-1's exemptions are oh-my-pi's own path language: only its `read`
/// strips a selector or reads a `;` list (pi-tui `splitPathAndSel`,
/// `#tryReadDelimitedPaths`). Pi 1.6.0's `read` opens the field as written
/// (`resolveReadPathAsync`, `dist/core/tools/read.js:197`) and makes its NFD
/// try on that, so for Pi, and every other harness outside
/// `CHECKED_READERS`, `café.md:5` (a missing non-ASCII literal) and
/// `notes.md:1-40` (a missing literal) ask while oh-my-pi's are allowed.
#[test]
fn m6_rv4_1_only_oh_my_pi_gets_its_path_languages_exemptions() {
    let t = tmp();
    let cwd = &t.0;
    std::fs::write(cwd.join("notes.md"), "x").unwrap();
    std::fs::write(cwd.join("b.md"), "x").unwrap();
    std::fs::write(cwd.join("caf\u{e9}.md"), "x").unwrap();
    let p = tools_allowed();
    // `café.md:5` was here until separate review 5 (RV5-1): oh-my-pi's
    // literal probe makes an NFD try first, so it asks for oh-my-pi too.
    for agent in ["oh-my-pi", "pi", "openclaw", "opencode"] {
        asks_with(
            &p,
            &call(agent, "read", json!({"path": "caf\u{e9}.md:5"}), Some(cwd)),
        );
    }
    for path in ["notes.md:1-40", "notes.md;b.md", "https://example.com/x"] {
        allowed_with(
            &p,
            &call("oh-my-pi", "read", json!({ "path": path }), Some(cwd)),
        );
        for agent in ["pi", "openclaw", "opencode"] {
            asks_with(&p, &call(agent, "read", json!({ "path": path }), Some(cwd)));
        }
    }
    for agent in ["pi", "openclaw", "opencode"] {
        allowed_with(
            &p,
            &call(agent, "read", json!({"path": "notes.md"}), Some(cwd)),
        );
    }
}

/// Every harness id outside `CHECKED_READERS` that `derm gate serve` runs
/// (`--agent`), with its read tool and path key, and Gemini's hook.
const UNCHECKED_READS: [(&str, &str, &str); 8] = [
    ("oh-my-pi", "read", "path"),
    ("pi", "read", "path"),
    ("openclaw", "read", "path"),
    ("opencode", "read", "filePath"),
    ("kilo", "read", "filePath"),
    ("amp", "read", "path"),
    ("cline", "read_file", "path"),
    ("gemini", "read_file", "absolute_path"),
];

/// Separate review 5, RV5-1: a field counts as existing only when the
/// harness opens that spelling before any try derm does not compute. Pi
/// 1.6.0's `resolveReadPathAsync` (`dist/core/tools/path-utils.js:72-98`)
/// tries the literal, its AM/PM form, its NFD form, its curly-quote form and
/// NFD with curly quotes, in that order, and never trims or swaps `’` for
/// `'`; oh-my-pi 18.16.0's (`src/tools/path-utils.ts:1249-1290`) the same
/// per base. So `é’.md` (missing; the ordinary `é'.md` exists, which only
/// OpenClaw's quote swap opens) and `ü.md ` (trailing space; only the
/// trimmed `ü.md` exists) open their NFD forms first: links there into the
/// store. Each asks, for every unchecked harness, on `read` and on `grep`.
/// `plain’` (only `plain'` exists) asks too.
#[test]
fn m6_rv5_1_a_missing_non_ascii_field_next_to_an_ordinary_look_alike_asks() {
    let t = tmp();
    let cwd = &t.0;
    std::fs::write(cwd.join("\u{e9}'.md"), "x").unwrap();
    std::fs::write(cwd.join("\u{fc}.md"), "x").unwrap();
    std::fs::write(cwd.join("plain'"), "x").unwrap();
    let link = |name: &str| {
        std::os::unix::fs::symlink(format!("{ACCT}/signin/codex/auth.json"), cwd.join(name))
            .unwrap()
    };
    // The NFD forms of `é’.md` and `ü.md `.
    link("e\u{301}\u{2019}.md");
    link("u\u{308}.md ");
    let p = tools_allowed();
    for (agent, tool, key) in UNCHECKED_READS {
        for path in ["\u{e9}\u{2019}.md", "\u{fc}.md ", "plain\u{2019}"] {
            let abs = cwd.join(path).to_string_lossy().into_owned();
            for v in [path.to_string(), abs] {
                let c = call(agent, tool, json!({ key: v }), Some(cwd));
                asks_with(&p, &c);
                asks_everywhere(&c, &env());
            }
            asks_with(
                &p,
                &call(
                    agent,
                    "grep",
                    json!({"path": path, "pattern": "x"}),
                    Some(cwd),
                ),
            );
        }
    }
}

/// RV5-1b, and the same rule for oh-my-pi's own path language: oh-my-pi's
/// AM/PM try is `/ (AM|PM)\./g` (`path-utils.ts:37-39`, case-sensitive, a
/// `.` after), so `oc AM` (only OpenClaw's `oc\u{202F}AM` exists) is missing
/// to oh-my-pi and its `read` then searches `**/oc AM`. And oh-my-pi's
/// selector split first probes the whole literal with `resolveReadPath`
/// (`probeLiteralPathExists`, `path-utils.ts:244-258`), NFD try included,
/// so `café.md:5` opens an NFD `café.md:5` link before the selector is cut.
#[test]
fn m6_rv5_1b_oh_my_pi_opens_only_its_own_spellings_before_a_search_or_nfd_try() {
    let t = tmp();
    let cwd = &t.0;
    std::fs::write(cwd.join("oc\u{202F}AM"), "x").unwrap();
    std::fs::write(cwd.join("caf\u{e9}.md"), "x").unwrap();
    std::os::unix::fs::symlink(
        format!("{ACCT}/signin/codex/auth.json"),
        cwd.join("cafe\u{301}.md:5"),
    )
    .unwrap();
    let p = tools_allowed();
    for path in ["oc AM", "caf\u{e9}.md:5"] {
        asks_with(
            &p,
            &call("oh-my-pi", "read", json!({ "path": path }), Some(cwd)),
        );
    }
    // OpenClaw's own AM/PM try opens `oc\u{202F}AM` (`(?:\b|\.)`, `/gi`).
    allowed_with(
        &p,
        &call("openclaw", "read", json!({"path": "oc AM"}), Some(cwd)),
    );
}

/// Found while reading oh-my-pi 18.16.0's `expandPath` for RV5-1
/// (`src/tools/path-utils.ts:107-133`): it drops a stray leading `:` before
/// `/`, `~`, `./` or `../`, and reads `~x` as `path.join(home, "x")`. Its
/// `grep` and `write` resolve with it, so a store path behind either
/// spelling asks.
#[test]
fn m6_rv5_oh_my_pis_stray_colon_and_tilde_spellings_into_the_store_ask() {
    let home = "/var/lib/derm/agents/box/projects/0123456789abcdef/home";
    for (tool, path) in [
        ("grep", ":/var/lib/derm/agents/box/signin/codex"),
        ("write", ":/var/lib/derm/agents/box/signin/codex/auth.json"),
        ("grep", "~../../../signin/codex"),
        ("write", "~../../../signin/codex/auth.json"),
    ] {
        let got = super::account_store::check_for(
            "oh-my-pi",
            tool,
            &json!({"path": path, "pattern": "x", "content": "x"}),
            Some(Path::new("/srv/w")),
            Some(home),
        );
        assert!(
            got.as_ref()
                .is_some_and(|(_, why)| why.contains("sign-in store")),
            "{tool} {path}: {got:?}"
        );
    }
}

/// The controls for RV5-1: what each harness really opens stays allowed.
/// Pi's and oh-my-pi's curly try opens `k’` for `k'`, OpenClaw's quote swap
/// too; `café.md` exists as written; Pi's AM/PM try opens `shot\u{202F}AM.png`.
#[test]
fn m6_rv5_what_each_harness_opens_stays_allowed() {
    let t = tmp();
    let cwd = &t.0;
    std::fs::write(cwd.join("k\u{2019}"), "x").unwrap();
    std::fs::write(cwd.join("caf\u{e9}.md"), "x").unwrap();
    std::fs::write(cwd.join("shot\u{202F}AM.png"), "x").unwrap();
    std::fs::write(cwd.join("notes.md"), "x").unwrap();
    let p = tools_allowed();
    for agent in ["pi", "oh-my-pi", "openclaw"] {
        for path in ["k'", "caf\u{e9}.md", "shot AM.png", "notes.md"] {
            allowed_with(&p, &call(agent, "read", json!({ "path": path }), Some(cwd)));
        }
    }
    for (agent, tool, key) in UNCHECKED_READS {
        for path in ["caf\u{e9}.md", "notes.md"] {
            let abs = cwd.join(path).to_string_lossy().into_owned();
            allowed_with(&p, &call(agent, tool, json!({ key: abs }), Some(cwd)));
        }
    }
}

/// Separate review 6, RV6-1: OpenClaw 2026.10.8's `read` resolves its path
/// with its default operations' own `resolvePath`, `resolveLocalReadPath`
/// (`dist/tools-i9GF7Q5n.mjs:1342-1346, 1388-1395`). That keeps a literal
/// leading `@` (`./@x`) when `cwd/@x` or its first folder exists
/// (`preserveAtPrefixedRelativePath`, `dist/path-policy-BaXoyN15.mjs:67-90`,
/// through `resolveLocalPathToCwd`, `dist/path-utils-S10YpSZj.mjs:45-47`),
/// and only then, on a miss, tries the last part's NFC and NFD forms
/// (`:1396-1418`). So with a folder `@sub`, `@sub/é.md` opens the NFD link
/// `@sub/é.md`, not the ordinary `sub/é.md`: it asks. Pi strips the `@`
/// always (`utils/paths.js`), so Pi's read of it stays allowed.
#[test]
fn m6_rv6_1_openclaw_keeps_a_literal_at_when_its_first_folder_exists() {
    let t = tmp();
    let cwd = &t.0;
    std::fs::create_dir(cwd.join("sub")).unwrap();
    std::fs::write(cwd.join("sub/\u{e9}.md"), "x").unwrap();
    std::fs::create_dir(cwd.join("@sub")).unwrap();
    std::os::unix::fs::symlink(
        format!("{ACCT}/signin/codex/auth.json"),
        cwd.join("@sub/e\u{301}.md"),
    )
    .unwrap();
    let p = tools_allowed();
    let c = call(
        "openclaw",
        "read",
        json!({"path": "@sub/\u{e9}.md"}),
        Some(cwd),
    );
    asks_with(&p, &c);
    asks_everywhere(&c, &env());
    // Pi 1.6.0 opens the ordinary `sub/é.md`. macOS takes both forms of `é`
    // as one name, so there the spelling as written is the link: it asks.
    let pi = call("pi", "read", json!({"path": "@sub/\u{e9}.md"}), Some(cwd));
    if cfg!(target_os = "macos") {
        asks_with(&p, &pi);
    } else {
        allowed_with(&p, &pi);
    }
}

/// RV6-1, the first branch of `resolveLocalReadPath`: a `media://` field
/// (trimmed, a `MEDIA:` prefix dropped; `inbound-media-uri-Bc4RWtcM.mjs:
/// 11-15`, `media-reference-U_ywDsOl.mjs:11-18`) opens a file in OpenClaw's
/// own media store, which derm does not model. It asks even when a file of
/// that name exists under the call's folder.
#[test]
fn m6_rv6_1_openclaws_media_store_reference_asks() {
    let t = tmp();
    let cwd = &t.0;
    std::fs::create_dir_all(cwd.join("media:/inbound")).unwrap();
    std::fs::write(cwd.join("media:/inbound/x"), "x").unwrap();
    let p = tools_allowed();
    for path in ["media://inbound/x", " MEDIA: media://inbound/x"] {
        asks_with(
            &p,
            &call("openclaw", "read", json!({ "path": path }), Some(cwd)),
        );
    }
}

/// RV6-1's controls: OpenClaw strips the `@` when neither `cwd/@x` nor its
/// first folder exists, so `@a b` (U+00A0) with only `a b` present opens it
/// (separate review 6, "Safe as such"); and when the `@` spelling exists,
/// OpenClaw opens it as written, so `@sub/é2.md` (present) is allowed
/// though `sub/é2.md` is missing. The latter asked before this pass (derm
/// read the `@`-dropped spelling): a narrowing to what OpenClaw opens, by
/// its source.
#[test]
fn m6_rv6_1_what_openclaw_opens_with_an_at_stays_allowed() {
    let t = tmp();
    let cwd = &t.0;
    std::fs::write(cwd.join("a\u{a0}b"), "x").unwrap();
    std::fs::create_dir(cwd.join("@sub")).unwrap();
    std::fs::write(cwd.join("@sub/\u{e9}2.md"), "x").unwrap();
    let p = tools_allowed();
    for path in ["@a\u{a0}b", "@sub/\u{e9}2.md"] {
        allowed_with(
            &p,
            &call("openclaw", "read", json!({ "path": path }), Some(cwd)),
        );
    }
}

/// Separate review 6, RV6-2: oh-my-pi 18.16.0's `expandTilde`
/// (`src/tools/path-utils.ts:107-117`) reads `~\x` as `home + "\x"`, one
/// name beside `$HOME`'s own (not `$HOME/x`). With `$HOME/hx.txt` present and
/// no `<home>\hx.txt`, oh-my-pi's literal is missing and its `read` then
/// searches, so it asks; so does `:~\hx.txt` (the stray `:` dropped). When
/// `<home>\hx.txt` exists, oh-my-pi opens it: allowed. `~hx.txt` and
/// `~/hx.txt` stay `$HOME/hx.txt`.
#[test]
fn m6_rv6_2_oh_my_pis_tilde_backslash_is_one_name_beside_home() {
    let t = tmp();
    let home = t.0.join("home");
    std::fs::create_dir(&home).unwrap();
    std::fs::write(home.join("hx.txt"), "x").unwrap();
    std::fs::create_dir(t.0.join("w")).unwrap();
    let cwd = t.0.join("w");
    let home_s = home.to_string_lossy().into_owned();
    let ask = |path: &str| {
        super::account_store::check_for(
            "oh-my-pi",
            "read",
            &json!({ "path": path }),
            Some(&cwd),
            Some(&home_s),
        )
    };
    for path in ["~\\hx.txt", ":~\\hx.txt"] {
        assert!(ask(path).is_some(), "{path}");
    }
    for path in ["~hx.txt", "~/hx.txt"] {
        assert_eq!(ask(path), None, "{path}");
    }
    std::fs::write(t.0.join("home\\hx.txt"), "x").unwrap();
    for path in ["~\\hx.txt", ":~\\hx.txt"] {
        assert_eq!(ask(path), None, "{path}");
    }
}

/// Separate review 6, RV6-3: a harness whose read is unread must find the
/// field in each of derm's spellings, oh-my-pi's and OpenClaw's included.
/// `~é.md` exists as written, but oh-my-pi's spelling `$HOME/é.md` is
/// missing and outside ASCII; `@é\u{a0}.md` and Pi's `é .md` exist, but
/// OpenClaw's `é\u{a0}.md` is missing. Both ask.
#[test]
fn m6_rv6_3_an_unread_harness_needs_oh_my_pis_and_openclaws_spellings_too() {
    let t = tmp();
    let home = t.0.join("home");
    std::fs::create_dir(&home).unwrap();
    std::fs::create_dir(t.0.join("w")).unwrap();
    let cwd = t.0.join("w");
    std::fs::write(cwd.join("~\u{e9}.md"), "x").unwrap();
    std::fs::write(cwd.join("@\u{e9}\u{a0}.md"), "x").unwrap();
    std::fs::write(cwd.join("\u{e9} .md"), "x").unwrap();
    let home_s = home.to_string_lossy().into_owned();
    for path in ["~\u{e9}.md", "@\u{e9}\u{a0}.md"] {
        let got = super::account_store::check_for(
            "opencode",
            "read",
            &json!({ "filePath": path }),
            Some(&cwd),
            Some(&home_s),
        );
        assert!(got.is_some(), "{path}");
    }
}

/// Runs `f` with this process an agents' user, or not (`derm_core::owner`).
fn as_agent<T>(agent: bool, problem: Option<&str>, f: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            derm_core::owner::set_owners_for_test(None);
        }
    }
    let _lock = derm_core::owner::TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _reset = Reset;
    derm_core::owner::set_owners_for_test(Some(derm_core::owner::Owners {
        // This user's files stay trusted for the tests running beside this.
        uids: vec![derm_core::platform::effective_user()],
        agent,
        problem: problem.map(str::to_string),
    }));
    f()
}

/// A policy that allows every tool.
fn allow_all() -> LoadedPolicy {
    LoadedPolicy {
        policy: derm_core::policy::parse(
            r#"{"version":1,"rules":[{"tool":"*","action":"allow"}]}"#,
        )
        .expect("policy"),
        problem: None,
    }
}

/// OpenClaw 2026.10.8's tools that write a file at a path the agent names,
/// each as OpenClaw, an alias, a plugin or another case spells it.
const OPENCLAW_WRITES: [&str; 18] = [
    "write",
    "WRITE",
    " Write ",
    "edit",
    "Edit",
    "apply_patch",
    "apply-patch",
    "APPLY-PATCH",
    "file_write",
    "File_Write",
    "nodes",
    "NODES",
    "openclaw/write",
    "openclaw__edit",
    "mcp__OpenClaw__Apply_Patch",
    "mcp_openclaw_write",
    "file-transfer/file_write",
    "file-transfer.file_write",
];

/// C30 (c), Tony, 7 Dec 2026: in an agent account's chat OpenClaw's
/// file-writing tools are refused, whatever the policy says.
#[test]
fn c30_openclaws_file_writes_are_refused_in_an_account_chat() {
    let d = tmp();
    let mut policies = vec![allow_all()];
    policies.extend(PRESETS.iter().map(|n| preset(n)));
    // A server named so that the policy's own reading splits the name.
    let mut split = allow_all();
    split.policy.servers = vec!["apply".into(), "file".into()];
    policies.push(split);
    for (agent, problem) in [(true, None), (false, Some("agents.json is a link"))] {
        as_agent(agent, problem, || {
            for tool in OPENCLAW_WRITES {
                let c = call("openclaw", tool, json!({"path": "notes.md"}), Some(&d.0));
                for p in &policies {
                    let a = decide_call(p, &c, &env());
                    assert_eq!(a.action, Action::Deny, "{tool}: {}", a.reason);
                    assert!(
                        a.reason.contains("off in agent account chats"),
                        "{}",
                        a.reason
                    );
                    assert!(
                        a.reason.contains("Claude Code, Codex or Pi"),
                        "{}",
                        a.reason
                    );
                }
            }
        });
    }
}

/// Only those tools, only OpenClaw, only an account's chat.
#[test]
fn c30_other_tools_other_harnesses_and_other_chats_are_as_before() {
    let d = tmp();
    std::fs::write(d.0.join("notes.md"), "x").unwrap();
    let answer = |harness: &str, tool: &str| {
        let c = call(harness, tool, json!({"path": "notes.md"}), Some(&d.0));
        decide_call(&allow_all(), &c, &env())
    };
    as_agent(true, None, || {
        for tool in [
            "read",
            "ls",
            "web_search",
            "todo_write",
            "credit",
            "memory_get",
        ] {
            let a = answer("openclaw", tool);
            assert_eq!(a.action, Action::Allow, "{tool}: {}", a.reason);
        }
        for h in ["claude-code", "codex", "pi", "oh-my-pi", "opencode"] {
            for tool in ["write", "edit"] {
                let a = answer(h, tool);
                assert_eq!(a.action, Action::Allow, "{h} {tool}: {}", a.reason);
            }
        }
    });
    as_agent(false, None, || {
        for tool in ["write", "edit", "file_write", "nodes"] {
            let a = answer("openclaw", tool);
            assert_eq!(a.action, Action::Allow, "{tool}: {}", a.reason);
        }
    });
}

/// 0.2.1, option 1 (e) (review R2-L2), a guard: an account Claude Code
/// chat's config folder is `<account home>/projects/<id>/.claude`, out of
/// the tool domain's reach (`run/user/project.rs` `tool_cover`), and Claude
/// Code's own file tools still reach it, from inside its process. A tool
/// command can plant a link to it in a folder it writes, which needs no
/// access to the target, and a later Write or Edit through the link names
/// neither the folder nor `.claude/`. The gate judges an allowed write by
/// where it really leads (`gate/real.rs`, on v0.2.0 already) against the
/// control list, which names the folder by its name, `.claude/` (option 1
/// (d)), so each such write asks. Green on v0.2.0 (run here: "the file
/// really is a control file (.claude/)", "(.claude/settings)" for
/// `settings.json`, and step 7a's "(.claude.json)" for `.claude.json`); it
/// holds while the folder keeps that name.
#[test]
fn v021_guard_a_link_into_a_projects_claude_code_config_folder_asks() {
    let t = tmp();
    let cwd = &t.0;
    let cfg = format!("{ACCT}/projects/0123456789abcdef/.claude");
    std::os::unix::fs::symlink(&cfg, cwd.join("cfg")).unwrap();
    std::os::unix::fs::symlink(format!("{cfg}/remote-settings.json"), cwd.join("r.json")).unwrap();
    // The control: a link to the project home is not the config folder.
    std::os::unix::fs::symlink(PROJECT_HOME, cwd.join("home")).unwrap();
    for p in [
        "cfg/remote-settings.json",
        "cfg/settings.json",
        "cfg/.claude.json",
        "r.json",
    ] {
        let abs = cwd.join(p).to_string_lossy().into_owned();
        for (tool, input) in [
            ("Write", json!({"file_path": abs, "content": "{}"})),
            (
                "Edit",
                json!({"file_path": abs, "old_string": "a", "new_string": "b"}),
            ),
        ] {
            let c = call("claude-code", tool, input, Some(cwd));
            asks_everywhere(&c, &env());
            let a = decide_call(&preset("workspace-write"), &c, &env());
            assert!(
                a.reason.contains("control file (.claude"),
                "{p}: {}",
                a.reason
            );
        }
    }
    let ok = call(
        "claude-code",
        "Write",
        json!({"file_path": cwd.join("home/notes.txt").to_string_lossy(), "content": "x"}),
        Some(cwd),
    );
    assert_eq!(
        decide_call(&preset("workspace-write"), &ok, &env()).action,
        Action::Allow
    );
}

/// Claude Code 2.1.322 reads a path as its `expandPath` gives it (the
/// `claude` binary's own function): trimmed as JavaScript trims, which takes
/// U+FEFF as it takes a space. Each field that names a path is read so, in
/// Linux's and macOS's layout.
#[test]
fn a_path_is_read_as_claude_code_trims_it() {
    for root in ["/var/lib/derm/agents", "/private/var/lib/derm/agents"] {
        for (a, z) in [
            ("\u{FEFF}", ""),
            ("", "\u{FEFF}"),
            ("\u{FEFF}", "\u{FEFF}"),
            ("\u{FEFF}\u{FEFF}", "\u{FEFF}\u{FEFF}"),
            (" \u{FEFF}\t", ""),
            ("\u{FEFF} \u{A0}\u{2028}", "\r\n\u{FEFF} "),
            ("\u{3000}\u{FEFF}\u{1680}", "\u{202F}"),
        ] {
            let p = |rest: &str| format!("{a}{root}/box/{rest}{z}");
            for (tool, input) in [
                (
                    "Read",
                    json!({"file_path": p("signin/claude-code/.credentials.json")}),
                ),
                (
                    "Write",
                    json!({"file_path": p("signin/codex/auth.json"), "content": "{}"}),
                ),
                (
                    "Edit",
                    json!({"file_path": p("signin/pi/auth.json"), "old_string": "a", "new_string": "b"}),
                ),
                (
                    "NotebookEdit",
                    json!({"notebook_path": p("signin/codex/x.ipynb"), "new_source": "x"}),
                ),
                ("Grep", json!({"pattern": "x", "path": p("signin")})),
                (
                    "Glob",
                    json!({"pattern": "**/*.json", "path": p("signin/codex")}),
                ),
                (
                    "Write",
                    json!({"file_path": p("pi-chats/abc/settings.json"), "content": "{}"}),
                ),
                (
                    "Grep",
                    json!({"pattern": "x", "path": format!("{a}{root}{z}")}),
                ),
            ] {
                let c = call("claude-code", tool, input, Some(Path::new("/srv/w")));
                asks_everywhere(&c, &env());
            }
        }
    }
}

/// `~` is the home once the path is trimmed, and the names under it are kept
/// as they are written, their spaces too.
#[test]
fn a_home_path_is_read_as_claude_code_expands_it() {
    let home = |h: &str| {
        Env(std::collections::BTreeMap::from([(
            "HOME".to_string(),
            h.to_string(),
        )]))
    };
    let reads = |p: &str| {
        [
            call(
                "claude-code",
                "Read",
                json!({"file_path": p}),
                Some(Path::new("/srv/w")),
            ),
            call(
                "claude-code",
                "Grep",
                json!({"pattern": "x", "path": p}),
                Some(Path::new("/srv/w")),
            ),
        ]
    };
    for (a, z) in [
        (" ", ""),
        ("\n", ""),
        ("\u{FEFF}", ""),
        ("\u{FEFF} ", "\u{FEFF}"),
        ("", "\u{FEFF}"),
    ] {
        for c in reads(&format!("{a}~/../../../signin/codex{z}")) {
            asks_everywhere(&c, &home(PROJECT_HOME));
        }
    }
    let t = tmp();
    std::os::unix::fs::symlink(format!("{ACCT}/signin"), t.0.join("\u{A0}s")).unwrap();
    for c in reads("~/\u{A0}s/codex/auth.json") {
        asks_everywhere(&c, &home(&t.0.to_string_lossy()));
    }
}

/// The control: a project's file with U+FEFF in its own name keeps its
/// answer, by its whole path and from its folder, and so does a list of
/// files of a harness derm reads in every way.
#[test]
fn a_file_with_the_character_in_its_name_keeps_its_answer() {
    let t = tmp();
    let cwd = &t.0;
    std::fs::create_dir(cwd.join("a")).unwrap();
    for name in [
        "\u{FEFF}notes.md",
        "notes.md\u{FEFF}",
        "no\u{FEFF}tes.md",
        "a/\u{FEFF}b.md",
    ] {
        std::fs::write(cwd.join(name), "x").unwrap();
        for p in [
            name.to_string(),
            cwd.join(name).to_string_lossy().into_owned(),
        ] {
            for (harness, tool, input) in [
                ("claude-code", "Read", json!({"file_path": p})),
                ("claude-code", "Grep", json!({"pattern": "x", "path": p})),
                ("codex", "view_image", json!({"path": p})),
                ("gemini", "read_file", json!({"path": p})),
            ] {
                allowed_with(&tools_allowed(), &call(harness, tool, input, Some(cwd)));
            }
        }
    }
    for list in [
        json!({"files": [{"path": format!("\u{FEFF}{ACCT}/signin/codex/auth.json")}]}),
        json!({"path": format!("a.md;\u{FEFF}{ACCT}/signin/codex/auth.json")}),
    ] {
        asks_with(&tools_allowed(), &call("oh-my-pi", "read", list, Some(cwd)));
    }
}

/// Codex 0.167.2 reads a patch's headers from a line trimmed as Rust trims
/// (`apply-patch/src/streaming_parser.rs:176`), and a path as written
/// (`view_image.rs`): derm reads both so.
#[test]
fn a_patchs_header_is_read_as_codex_trims_it() {
    let spaces = (0..=0x3000u32)
        .filter_map(char::from_u32)
        .filter(|c| c.is_whitespace() && *c != '\n');
    for s in spaces {
        let text = format!(
            "*** Begin Patch\n{s}*** Update File: {ACCT}/signin/codex/auth.json{s}\n@@\n-a\n+b\n*** End Patch"
        );
        let c = call(
            "codex",
            "apply_patch",
            json!({"command": text}),
            Some(Path::new("/srv/w")),
        );
        asks_everywhere(&c, &env());
    }
}
