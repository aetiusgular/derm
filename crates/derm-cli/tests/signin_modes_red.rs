//! Step S's red tests (plans/toolkit_agent_accounts_plan.md 3.5; S research,
//! step S0; research-notes/CF_signin_modes_s0.md). Each is ignored with the
//! reason it fails on `2a096b1`, and fails there for that reason. The S build
//! (plans/parallel_build_accounts.md 8.8, step 4y) removes the `ignore` as it
//! builds each substep. Every value is made up (rules section 5, item 1).
//!
//! The settings shape these tests read is the proposal in note CF section 9
//! (S1's design is the S build's to settle; a test that changes with it is
//! changed, not weakened): a `signin` object of `"claude-code"`, `"codex"`
//! and `"pi"` each `"ask"` or `"auto"`, and `"secrets"`, an object from a
//! secret's id to `"ask"` or `"auto"`.
#![cfg(unix)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

// Stand-ins written from a child (rules case 154).
#[path = "support/exec.rs"]
mod exec;

const DERM: &str = env!("CARGO_BIN_EXE_derm");

/// A scratch home with a private `.derm`, a project folder and a `bin` with
/// fake harnesses that write one line to `$OUT` when they start.
fn scratch(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("derm-s-red-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for d in ["home/.derm", "bin", "proj"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    for d in ["", "home", "home/.derm"] {
        std::fs::set_permissions(root.join(d), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    for h in ["claude", "codex", "pi"] {
        let p = root.join("bin").join(h);
        exec::write_exec(&p, b"#!/bin/sh\necho started >> \"$OUT\"\n", 0o755);
    }
    root
}

fn settings(root: &Path, json: &str) -> PathBuf {
    let p = root.join("home/.derm/settings.json");
    std::fs::write(&p, json).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    p
}

/// Made-up sign-in stores where each harness keeps its own (Claude Code
/// 2.1.322 on Linux: `~/.claude/.credentials.json`; Codex 0.167.2 with the
/// file store: `~/.codex/auth.json`). Their shape only; no real token.
fn stores(root: &Path) -> Vec<PathBuf> {
    let h = root.join("home");
    std::fs::create_dir_all(h.join(".claude")).unwrap();
    std::fs::create_dir_all(h.join(".codex")).unwrap();
    let cc = h.join(".claude/.credentials.json");
    std::fs::write(
        &cc,
        r#"{"claudeAiOauth":{"accessToken":"made-up-access","refreshToken":"made-up-refresh","expiresAt":1}}"#,
    )
    .unwrap();
    let cx = h.join(".codex/auth.json");
    std::fs::write(
        &cx,
        r#"{"auth_mode":"chatgpt","tokens":{"access_token":"made-up","refresh_token":"made-up"}}"#,
    )
    .unwrap();
    for p in [&cc, &cx] {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    vec![cc, cx]
}

/// What S8 compares: size, inode, mtime to the nanosecond and the bytes.
fn snap(paths: &[PathBuf]) -> Vec<(u64, u64, i64, i64, Vec<u8>)> {
    paths
        .iter()
        .map(|p| {
            let m = std::fs::symlink_metadata(p).unwrap();
            (
                m.len(),
                m.ino(),
                m.mtime(),
                m.mtime_nsec(),
                std::fs::read(p).unwrap(),
            )
        })
        .collect()
}

/// `derm <args>` with a clean environment (never this process's own, which
/// in a cloud session holds a harness's variables), `HOME` the scratch home
/// and the fake harnesses first on `PATH`, cut off after `limit`.
fn derm(root: &Path, args: &[&str], extra: &[(&str, &str)], limit: Duration) -> Output {
    // The cut is kept here, not by GNU `timeout`, which macOS does not have
    // (CI's rust-macos job, S build).
    let mut c = Command::new(DERM);
    c.args(args)
        .env_clear()
        .env("DERM_TEST_HOME", "env")
        .env("HOME", root.join("home"))
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", root.join("bin").display()),
        )
        .env("OUT", root.join("started"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra {
        c.env(k, v);
    }
    let mut child = c.spawn().unwrap();
    let (mut out, mut err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let read_out = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = std::io::Read::read_to_end(&mut out, &mut b);
        b
    });
    let read_err = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = std::io::Read::read_to_end(&mut err, &mut b);
        b
    });
    let deadline = std::time::Instant::now() + limit;
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            break child.wait().unwrap();
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    Output {
        status,
        stdout: read_out.join().unwrap(),
        stderr: read_err.join().unwrap(),
    }
}

fn started(root: &Path) -> bool {
    root.join("started").exists()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

// ---- S1: the mode setting ----

#[test]
fn s1_settings_accept_a_signin_object() {
    let r = derm_tap::settings::parse(
        r#"{"version":1,"agents":{"default":null},"signin":{"claude-code":"ask","codex":"auto","pi":"auto","secrets":{"gh":"ask"}}}"#,
    );
    assert!(r.is_ok(), "{r:?}");
}

#[test]
fn s1_a_mode_other_than_ask_or_auto_is_refused_by_its_key() {
    for bad in [
        r#"{"version":1,"signin":{"codex":"always"}}"#,
        r#"{"version":1,"signin":{"codex":true}}"#,
        r#"{"version":1,"signin":{"secrets":{"gh":"never"}}}"#,
        r#"{"version":1,"signin":{"cursor":"ask"}}"#,
    ] {
        let e = derm_tap::settings::parse(bad).unwrap_err();
        assert!(e.contains("signin."), "{bad}: {e}");
    }
}

#[test]
fn s1_the_settings_schema_names_signin() {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/settings.schema.json");
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let s = &v["properties"]["signin"];
    assert_eq!(s["type"], "object", "{s}");
    assert_eq!(s["additionalProperties"], false, "{s}");
    for k in ["claude-code", "codex", "pi", "secrets"] {
        assert!(s["properties"].get(k).is_some(), "{k}: {s}");
    }
}

#[test]
fn s1_signin_mode_refuses_inside_a_chat() {
    let root = scratch("s1-inchat");
    let o = derm(
        &root,
        &["signin", "mode", "codex", "ask"],
        &[("DERM_CHAT_TOKEN", "made-up-chat-token")],
        Duration::from_secs(10),
    );
    assert_ne!(o.status.code(), Some(0));
    assert!(err(&o).contains("inside a derm run chat"), "{}", err(&o));
    assert!(!root.join("home/.derm/settings.json").exists());
}

#[test]
fn s1_signin_mode_sets_one_service_and_keeps_the_rest_of_the_file() {
    let root = scratch("s1-write");
    let p = settings(
        &root,
        r#"{"version":1,"agents":{"default":null},"tap":{"on":true}}"#,
    );
    let o = derm(
        &root,
        &["signin", "mode", "codex", "ask"],
        &[],
        Duration::from_secs(10),
    );
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    assert_eq!(v["signin"]["codex"], "ask");
    assert_eq!(v["agents"]["default"], serde_json::Value::Null, "kept");
    assert_eq!(v["tap"]["on"], true, "kept");
    let m = std::fs::symlink_metadata(&p).unwrap();
    assert_eq!(m.mode() & 0o777, 0o600);
    assert!(derm_tap::settings::parse(&std::fs::read_to_string(&p).unwrap()).is_ok());
    // A mode that is neither is refused and changes nothing.
    let before = std::fs::read(&p).unwrap();
    let o = derm(
        &root,
        &["signin", "mode", "codex", "sometimes"],
        &[],
        Duration::from_secs(10),
    );
    assert_ne!(o.status.code(), Some(0));
    assert_eq!(std::fs::read(&p).unwrap(), before);
}

// ---- S2: the ask at a chat's start ----

#[test]
fn s2_ask_mode_with_no_approver_denies_the_start_at_once() {
    let root = scratch("s2-deny");
    let p = settings(&root, r#"{"version":1,"signin":{"claude-code":"ask"}}"#);
    let st = stores(&root);
    let (before, mode_before) = (snap(&st), std::fs::read(&p).unwrap());
    // `--no-daemon`: no approver can answer, so there is nothing to wait
    // for (plan 3.5 S2: only the daemon's approver answers, case 97).
    let o = derm(
        &root,
        &[
            "run",
            "claude-code",
            "--boundary",
            "none",
            "--no-daemon",
            "--cwd",
            root.join("proj").to_str().unwrap(),
        ],
        &[],
        Duration::from_secs(20),
    );
    assert!(!started(&root), "the harness started: {}", err(&o));
    assert_ne!(o.status.code(), Some(0));
    let e = err(&o);
    assert!(e.contains("claude-code") && e.contains("ask"), "{e}");
    // S8's start route: the mode stays as set and the store is not touched.
    assert_eq!(std::fs::read(&p).unwrap(), mode_before);
    assert_eq!(snap(&st), before);
}

#[test]
fn s2_auto_mode_starts_and_the_start_line_names_the_mode() {
    let root = scratch("s2-auto");
    settings(&root, r#"{"version":1,"signin":{"codex":"auto"}}"#);
    let o = derm(
        &root,
        &[
            "run",
            "codex",
            "--boundary",
            "none",
            "--no-daemon",
            "--cwd",
            root.join("proj").to_str().unwrap(),
        ],
        &[],
        Duration::from_secs(20),
    );
    assert!(started(&root), "{}", err(&o));
    let e = err(&o);
    assert!(!e.contains("schema does not name"), "{e}");
    assert!(e.contains("sign-in") && e.contains("auto"), "{e}");
    // S-C7: a person's own unbrokered chat renews straight to the vendor,
    // so the start line says that only the start was gated.
    assert!(e.contains("only its start"), "{e}");
}

// ---- S8: the store is never touched on a deny (the start route) ----

#[test]
fn s8_a_denied_start_leaves_every_store_and_the_mode_as_they_were() {
    let root = scratch("s8-start");
    let p = settings(
        &root,
        r#"{"version":1,"signin":{"codex":"ask","claude-code":"ask"}}"#,
    );
    let st = stores(&root);
    let (before, mode_before) = (snap(&st), std::fs::read(&p).unwrap());
    for _ in 0..2 {
        // Twice: a denied start is no quiet refusal for the next one, which
        // asks again (plan 3.5 S-B2).
        let o = derm(
            &root,
            &[
                "run",
                "codex",
                "--boundary",
                "none",
                "--no-daemon",
                "--cwd",
                root.join("proj").to_str().unwrap(),
            ],
            &[],
            Duration::from_secs(20),
        );
        assert!(!started(&root), "{}", err(&o));
        assert!(err(&o).contains("ask"), "{}", err(&o));
    }
    assert_eq!(snap(&st), before, "files, inodes, sizes, times and bytes");
    assert_eq!(std::fs::read(&p).unwrap(), mode_before, "the mode as set");
    // Nothing new beside the stores either (no lock or temp file left).
    for d in [".claude", ".codex"] {
        let n = std::fs::read_dir(root.join("home").join(d))
            .unwrap()
            .count();
        assert_eq!(n, 1, "{d}");
    }
}
