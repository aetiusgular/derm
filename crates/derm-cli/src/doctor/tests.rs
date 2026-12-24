//! `derm doctor` against fake homes: a fake agent on PATH, the agents' own
//! files, and the real Claude Code and Codex hooks from this repository as
//! the "installed" gate.

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde_json::json;

use super::*;

struct Home {
    root: PathBuf,
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn home(name: &str) -> Home {
    let root = std::env::temp_dir().join(format!(
        "derm-doctor-t-{name}-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(root.join("home")).unwrap();
    std::fs::create_dir_all(root.join("bin")).unwrap();
    std::fs::create_dir_all(root.join("proj")).unwrap();
    Home { root }
}

fn put(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// A stand-in on the fake PATH, written from a child so no exec of it meets
/// ETXTBSY while another test forks (rules case 154,
/// `tests/support/exec.rs`).
#[cfg(unix)]
fn program(h: &Home, name: &str, body: &str) {
    let p = h.root.join("bin").join(name);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    crate::test_exec::write_exec(&p, format!("#!/bin/sh\n{body}\n").as_bytes(), 0o755);
}

fn env(h: &Home) -> Env {
    Env {
        home: Some(h.root.join("home")),
        path: h.root.join("bin").to_string_lossy().into_owned(),
        vars: vec![],
        cwd: Some(h.root.join("proj")),
    }
}

/// A path printed by this OS, its separators as `/` (Windows prints `\\`).
fn slashed(text: &str) -> String {
    text.replace('\\', "/")
}

fn probes() -> Probes {
    Probes {
        version: probe_version,
        node: find_on_path("node", &std::env::var("PATH").unwrap_or_default()),
        sh: PathBuf::from("/bin/sh"),
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let t = e.file_type().unwrap();
        let dest = to.join(e.file_name());
        if t.is_dir() {
            if e.file_name() != "node_modules" {
                copy_dir(&e.path(), &dest);
            }
        } else if t.is_file() {
            std::fs::copy(e.path(), &dest).unwrap();
            // The launcher finds the user record's home (C27); here a test's.
            #[cfg(unix)]
            if dest.ends_with("hooks/derm-gate.sh") {
                let text = crate::connect::launcher_for_tests();
                std::fs::write(&dest, text).unwrap();
            }
        }
    }
}

/// A copy of the plugin where Claude Code 2.1.311 puts it: its versioned
/// cache under `<config>/plugins/cache` (`b(Ne(),"plugins","cache")` in the
/// binary), with the record pointing there.
fn claude_install(h: &Home, src: &Path) -> PathBuf {
    let dest = h.root.join("home/.claude/plugins/cache/derm/derm/0.1.3");
    copy_dir(src, &dest);
    put(
        &h.root.join("home/.claude/plugins/installed_plugins.json"),
        &json!({"version": 2, "plugins": {"derm@derm": [{"scope": "user", "installPath": dest, "version": "0.1.3"}]}}).to_string(),
    );
    dest
}

/// A stand-in for derm at `~/.local/bin/derm`, where the plugins' launcher
/// finds it (wave 5b lane 5bF): it answers a shell call as `derm hook
/// <agent> pre` answers one a policy denies, in that agent's own form
/// (Claude Code's deny decision, Codex's exit 2 with the reason on stderr,
/// Gemini's JSON deny), and records its argv. The real derm answers the
/// same call in the contract checks (`tests/cli-contract/checks/5bF/`).
/// Built on every OS, since the tests that call it run on Windows too
/// (they were among the Windows job's failures before wave 5b); the modes
/// are Unix-only.
fn derm_at_home(h: &Home) {
    let bin = h.root.join("home/.local/bin");
    let body = "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$HOME/derm-argv\"\ncat >/dev/null\ncase \"$2\" in\nclaude-code) printf '%s\\n' '{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"derm: rule bash deny\"}}' ;;\ncodex) echo 'derm: rule bash deny' >&2; exit 2 ;;\ngemini) printf '%s\\n' '{\"decision\":\"deny\",\"reason\":\"derm: rule bash deny\"}'; exit 2 ;;\nesac\n";
    // On Unix written from a child (rules case 154, `tests/support/exec.rs`):
    // the gate runs this file. Elsewhere, with no /bin/sh, in-process as before.
    #[cfg(unix)]
    {
        std::fs::create_dir_all(&bin).unwrap();
        crate::test_exec::write_exec(&bin.join("derm"), body.as_bytes(), 0o755);
        for p in [h.root.join("home"), h.root.join("home/.local"), bin.clone()] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    #[cfg(not(unix))]
    put(&bin.join("derm"), body);
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

/// What the plugin's launcher, the `hook` of report `r`, hands derm: its own
/// plugin's folder too.
fn launched(words: &str, r: &Value) -> String {
    let hooks = Path::new(r["hook"].as_str().unwrap()).parent().unwrap();
    format!("hook {words} --gate-dir {}/..\n", hooks.display())
}

#[test]
fn version_tokens_are_read_from_rows_and_programs() {
    assert_eq!(version_token("2.1.311, run").as_deref(), Some("2.1.311"));
    assert_eq!(
        version_token("2.1.318 (Claude Code)").as_deref(),
        Some("2.1.318")
    );
    assert_eq!(
        version_token("codex-cli 0.166.0").as_deref(),
        Some("0.166.0")
    );
    assert_eq!(version_token("v0.22.5, source").as_deref(), Some("0.22.5"));
    assert_eq!(
        version_token("2026.10.22, docs").as_deref(),
        Some("2026.10.22")
    );
    assert_eq!(version_token("NF"), None);
    assert_eq!(version_token("x86_64 7"), None);
}

#[test]
fn rows_are_found_by_preset_id_or_orcas_id() {
    assert_eq!(find_row("claude-code").unwrap()["id"], "claude-code");
    assert_eq!(find_row("claude").unwrap()["id"], "claude-code");
    assert_eq!(find_row("aug").unwrap()["id"], "auggie");
    assert_eq!(find_row("cline").unwrap()["id"], "cline");
    assert!(find_row("vim").is_none());
}

#[cfg(unix)]
#[test]
fn a_version_other_than_the_rows_is_unverified() {
    // Case 81.
    let h = home("ver");
    program(&h, "claude", "echo '2.1.318 (Claude Code)'");
    let row = find_row("claude-code").unwrap();
    let r = doctor(&row, &env(&h), &probes(), false, false);
    assert_eq!(r["version"]["state"], "unverified");
    assert_eq!(r["version"]["installed"], "2.1.318");
    assert_eq!(r["version"]["verifiedAt"], "2.1.322");
    assert!(r["problems"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p.as_str().unwrap().contains("unverified at 2.1.318")));
    assert!(render(&r).contains("unverified at 2.1.318"));
    // The same version: nothing to say about it.
    program(&h, "claude", "echo '2.1.322 (Claude Code)'");
    let r = doctor(&row, &env(&h), &probes(), false, false);
    assert_eq!(r["version"]["state"], "matches");
    // Not installed: said, not a problem.
    let h2 = home("ver-none");
    let r = doctor(&row, &env(&h2), &probes(), false, false);
    assert_eq!(r["version"]["state"], "not found");
    // A shim that exits non-zero is not a working install (case 102).
    program(&h2, "claude", "echo 'claude: not found'; exit 127");
    let r = doctor(&row, &env(&h2), &probes(), false, false);
    assert_eq!(r["version"]["state"], "unknown");
}

#[test]
fn switches_that_turn_the_gate_off_are_named() {
    let h = home("shadow");
    let row = find_row("claude-code").unwrap();
    put(
        &h.root.join("proj/.claude/settings.json"),
        r#"{"disableAllHooks": true}"#,
    );
    put(
        &h.root.join("proj/.claude/settings.local.json"),
        r#"{"enabledPlugins": {"derm@derm": false}}"#,
    );
    put(&h.root.join("proj/.mcp.json"), "{}");
    let r = doctor(&row, &env(&h), &probes(), false, false);
    let sh = r["shadows"].as_array().unwrap();
    let whats: Vec<&str> = sh.iter().map(|s| s["what"].as_str().unwrap()).collect();
    assert!(
        whats
            .iter()
            .any(|w| w.contains("disableAllHooks") && w.contains("project")),
        "{whats:?}"
    );
    assert!(
        whats
            .iter()
            .any(|w| w.contains("enabledPlugins") && w.contains("local")),
        "{whats:?}"
    );
    assert!(
        whats.iter().any(|w| w.contains("project-level config")),
        "{whats:?}"
    );
    let problems = r["problems"].as_array().unwrap();
    let off: Vec<_> = problems
        .iter()
        .filter(|p| {
            let p = p.as_str().unwrap();
            p.contains("disableAllHooks") || p.contains("enabledPlugins")
        })
        .collect();
    assert_eq!(off.len(), 2, "{problems:?}");
    // The project-level file is listed, not counted as a switch.
    assert!(!problems
        .iter()
        .any(|p| p.as_str().unwrap().contains("project-level")));
    assert!(problems
        .iter()
        .any(|p| p.as_str().unwrap().contains("not registered")));
    // Droid's hooks.json shadows its settings.json.
    let row = find_row("droid").unwrap();
    put(&h.root.join("home/.factory/hooks.json"), "{}");
    let r = doctor(&row, &env(&h), &probes(), false, false);
    assert_eq!(r["shadows"][0]["turnsOff"], json!(true));
    assert!(r["shadows"][0]["what"]
        .as_str()
        .unwrap()
        .contains("hooks.json"));
}

#[test]
fn the_installed_claude_code_gate_denies_a_denied_call() {
    let h = home("cc-gate");
    derm_at_home(&h);
    let dest = claude_install(&h, &repo().join("packages/derm-claude-plugin"));
    let r = run_fixture("claude-code", &env(&h), &probes());
    // On Windows the plugin's hooks file starts /bin/sh, which is not
    // there, so Claude Code blocks every call (onFailure: block): the
    // plugin is not derm's route there since fix pass 6 (note BE section
    // 1.5, option (d); `fp6_the_settings_gate_is_run_as_claude_code_runs_it`).
    if cfg!(windows) {
        assert_eq!(r["state"], "fail-closed", "{r}");
        return;
    }
    assert_eq!(r["state"], "pass", "{r}");
    std::fs::remove_dir_all(&dest).unwrap();
    // The launcher ran `derm hook claude-code pre` from ~/.local/bin.
    assert!(
        Path::new(r["hook"].as_str().unwrap()).ends_with("hooks/derm-gate.sh"),
        "{r}"
    );
    assert_eq!(
        std::fs::read_to_string(h.root.join("home/derm-argv")).unwrap(),
        launched("claude-code pre", &r)
    );
    // A plugin from before wave 5b (only bin/derm-hook.mjs) is still run,
    // with node, as before.
    // A hook that lets everything through fails the check.
    let fake = h.root.join("fake-plugin");
    put(
        &fake.join("bin/derm-hook.mjs"),
        "process.stdout.write('{}');",
    );
    claude_install(&h, &fake);
    let r = run_fixture("claude-code", &env(&h), &probes());
    assert_eq!(r["state"], "fail", "{r}");
    // A hook that blocks only because it broke is not a pass.
    put(
        &fake.join("bin/derm-hook.mjs"),
        "process.stderr.write('derm: hook error: boom\\n'); process.exitCode = 2;",
    );
    claude_install(&h, &fake);
    let r = run_fixture("claude-code", &env(&h), &probes());
    assert_eq!(r["state"], "fail-closed", "{r}");
}

#[test]
fn the_installed_codex_gate_denies_a_denied_call() {
    let h = home("cx-gate");
    derm_at_home(&h);
    let cache = h.root.join("home/.codex/plugins/cache/derm/derm");
    copy_dir(
        &repo().join("packages/derm-codex-plugin"),
        &cache.join("0.1.3"),
    );
    let r = run_fixture("codex", &env(&h), &probes());
    // Fix pass 7: on Windows Codex runs the plugin's `commandWindows`, which
    // blocks every call and names `derm connect codex --gate --write`, the
    // route there (`fp7_codexs_hooks_json_gate_is_run_when_it_is_this_derm`).
    if cfg!(windows) {
        assert_eq!(r["state"], "fail-closed", "{r}");
        return;
    }
    assert_eq!(r["state"], "pass", "{r}");
    // Nothing installed: not run, and why.
    let h2 = home("cx-none");
    let r = run_fixture("codex", &env(&h2), &probes());
    assert_eq!(r["state"], "not run");
    // An agent with no runner says so.
    let r = run_fixture("crush", &env(&h2), &probes());
    assert_eq!(r["state"], "not run");
    assert!(r["why"].as_str().unwrap().contains("no fixture runner"));
}

/// Wave 5b lane 5bF: Gemini's extension, copied where Gemini installs it,
/// runs the launcher with Gemini's own input, and its JSON deny passes.
#[cfg(unix)]
#[test]
fn the_installed_gemini_gate_denies_a_denied_call() {
    let h = home("gm-gate");
    derm_at_home(&h);
    let r = run_fixture("gemini", &env(&h), &probes());
    assert_eq!(r["state"], "not run", "{r}");
    copy_dir(
        &repo().join("packages/derm-gemini-extension"),
        &h.root.join("home/.gemini/extensions/derm"),
    );
    let r = run_fixture("gemini", &env(&h), &probes());
    assert_eq!(r["state"], "pass", "{r}");
    assert_eq!(
        std::fs::read_to_string(h.root.join("home/derm-argv")).unwrap(),
        launched("gemini before", &r)
    );
}

/// MW5B-6 (Mac test w5b retest, step 4): a registration whose derm is not
/// there any more (a Homebrew keg `brew upgrade` cleaned up) runs nothing:
/// Cursor then blocks every call (`failClosed`), an agent that fails open
/// runs it ungated (case 70). Doctor names the line, the path and the fix,
/// for every agent whose gate is a `derm hook` line.
#[cfg(unix)]
#[test]
fn mw5b_6_a_registration_whose_derm_is_gone_is_named() {
    let h = home("gone-derm");
    let e = env(&h);
    let gone = h.root.join("Cellar/derm/0.1.3-w5b/bin/derm");
    let crush = h.root.join("home/.config/crush/crush.json");
    put(
        &crush,
        &format!(
            "{{\"hooks\":{{\"PreToolUse\":[{{\"name\":\"derm-gate\",\"command\":\"{} hook crush pre\"}}]}}}}",
            gone.display()
        ),
    );
    let p = stale_registrations("crush", &e);
    assert_eq!(p.len(), 1, "{p:?}");
    assert!(p[0].contains(&gone.display().to_string()), "{p:?}");
    assert!(p[0].contains("is not there"), "{p:?}");
    assert!(p[0].contains("derm connect crush --gate --write"), "{p:?}");
    // Cursor's two entries, as derm connect writes them.
    let cursor = h.root.join("home/.cursor/hooks.json");
    let entry = format!(
        "{{\"command\":\"{} hook cursor pre\",\"timeout\":120,\"failClosed\":true}}",
        gone.display()
    );
    put(
        &cursor,
        &format!("{{\"version\":1,\"hooks\":{{\"preToolUse\":[{entry}],\"beforeMCPExecution\":[{entry}]}}}}"),
    );
    let p = stale_registrations("cursor", &e);
    assert!(
        p.iter().any(|x| x.contains("is not there") && x.contains("derm connect cursor --gate --write")),
        "{p:?}"
    );
    // Once it is there again, nothing.
    put(&gone, "#!/bin/sh\n");
    assert!(stale_registrations("crush", &e).is_empty());
}

/// Case 227 (wave 5b lane 5bF): a registration that finds derm's gate, or
/// its node, on PATH is a problem with the fix; one naming derm by its
/// absolute path is not.
#[cfg(unix)]
#[test]
fn a_registration_that_finds_the_gate_on_path_is_a_problem() {
    let h = home("on-path");
    let crush = h.root.join("home/.config/crush/crush.json");
    let mut e = env(&h);
    // Programs that are there: since fix pass 2 (MW5B-6) a line naming a
    // derm that is not there is a problem of its own (the next test).
    let there = h.root.join("bin/derm");
    put(&there, "#!/bin/sh\n");
    let there = there.display().to_string();
    let quoted = format!("\"{there}\" hook crush pre");
    let plain = format!("{there} hook crush pre");
    let line = |cmd: &str| {
        format!(
            "{{\"hooks\":{{\"PreToolUse\":[{{\"name\":\"derm-gate\",\"command\":{}}}]}}}}",
            serde_json::to_string(cmd).unwrap()
        )
    };
    for (cmd, want) in [
        (
            "node --no-warnings \"/x/derm-hooks-native/bin/derm-hook.mjs\" crush",
            Some("before wave 5b"),
        ),
        ("derm hook crush pre", Some("found on PATH")),
        ("\"derm\" hook crush pre", Some("found on PATH")),
        (plain.as_str(), None),
        (quoted.as_str(), None),
    ] {
        put(&crush, &line(cmd));
        let p = stale_registrations("crush", &e);
        match want {
            Some(w) => {
                assert_eq!(p.len(), 1, "{cmd}: {p:?}");
                assert!(
                    p[0].contains(w) && p[0].contains("derm connect crush --gate --write"),
                    "{cmd}: {p:?}"
                );
            }
            None => assert!(p.is_empty(), "{cmd}: {p:?}"),
        }
    }
    // XDG_CONFIG_HOME moves the file, as derm connect reads it.
    let xdg = h.root.join("xdg");
    put(&xdg.join("crush/crush.json"), &line("derm hook crush pre"));
    e.vars
        .push(("XDG_CONFIG_HOME".into(), xdg.display().to_string()));
    put(&crush, &line(&plain));
    assert_eq!(stale_registrations("crush", &e).len(), 1);
    // A plugin copy from before wave 5b.
    let h2 = home("on-path-plugin");
    let old = h2.root.join("old-plugin");
    put(&old.join("bin/derm-hook.mjs"), "process.exitCode = 2;");
    claude_install(&h2, &old);
    let p = stale_registrations("claude-code", &env(&h2));
    assert!(
        p.iter().any(|x| x.contains("runs `node` found on PATH")),
        "{p:?}"
    );
    claude_install(&h2, &repo().join("packages/derm-claude-plugin"));
    assert!(stale_registrations("claude-code", &env(&h2)).is_empty());
    // And the report lists them as problems.
    let row = find_row("crush").unwrap();
    put(&crush, &line("derm hook crush pre"));
    let r = doctor(&row, &env(&h), &probes(), false, false);
    assert!(r["problems"].to_string().contains("found on PATH"), "{r}");
}

#[test]
fn a_planned_gate_is_said_and_live_is_not_built() {
    let h = home("planned");
    // Cline's gate is built since wave 4 (lane P, integration w4); Rovo Dev
    // has none after wave 4 and stays the planned example.
    assert_eq!(
        find_row("cline").unwrap()["coverage"]["gate"]["status"],
        "built"
    );
    let row = find_row("rovo-dev").unwrap();
    let r = doctor(&row, &env(&h), &probes(), true, false);
    assert_eq!(r["gate"]["status"], "planned");
    assert_eq!(r["registered"], "n/a");
    assert_eq!(r["gateRun"]["state"], "not run");
    assert!(r["live"].as_str().unwrap().starts_with("not built"));
    let text = render(&r);
    assert!(text.contains("planned, wave 4 lane Q"), "{text}");
    assert!(text.contains("nothing to do"), "{text}");
}

#[test]
fn usage_errors_exit_2() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    assert_eq!(main(&s(&[])), 2);
    assert_eq!(main(&s(&["--bogus"])), 2);
    assert_eq!(main(&s(&["vim"])), 2);
    assert_eq!(main(&s(&["pi", "codex"])), 2);
}

#[cfg(unix)]
#[test]
fn the_report_is_kept_private_and_a_link_is_never_followed() {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    let h = home("save");
    let home_dir = h.root.join("home");
    let r = json!({"agent": "codex", "problems": []});
    save(&home_dir, &r).unwrap();
    let p = report_path(&home_dir, "codex");
    assert_eq!(std::fs::metadata(&p).unwrap().mode() & 0o777, 0o600);
    assert_eq!(
        std::fs::metadata(p.parent().unwrap()).unwrap().mode() & 0o777,
        0o700
    );
    // Saved again over the old one.
    save(&home_dir, &json!({"agent": "codex", "problems": ["x"]})).unwrap();
    let back: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    assert_eq!(back["problems"], json!(["x"]));
    // A folder that is a link is refused.
    let h2 = home("save-link");
    let target = h2.root.join("elsewhere");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::create_dir_all(h2.root.join("home/.derm")).unwrap();
    std::os::unix::fs::symlink(&target, h2.root.join("home/.derm/doctor")).unwrap();
    assert!(save(&h2.root.join("home"), &r).is_err());
    assert!(std::fs::read_dir(&target).unwrap().next().is_none());
    // An id that is not one is refused.
    assert!(save(&home_dir, &json!({"agent": "../x"})).is_err());
}

#[cfg(unix)]
/// Security review L9: `derm doctor` runs the hook as you, outside any
/// sandbox, so it runs only the copy the agent loads from its own plugin
/// cache, owned by you and writable by no one else.
#[test]
fn the_hook_derm_runs_is_the_agents_own_copy_and_no_other() {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    // An installPath outside the plugin cache: not run.
    let h = home("hook-out");
    put(
        &h.root.join("home/.claude/plugins/installed_plugins.json"),
        &json!({"plugins": {"derm@derm": [{"installPath": repo().join("packages/derm-claude-plugin")}]}}).to_string(),
    );
    let r = run_fixture("claude-code", &env(&h), &probes());
    assert_eq!(r["state"], "not run", "{r}");
    assert!(r["why"].as_str().unwrap().contains("outside"), "{r}");
    // A link in the cache to a copy elsewhere: not run either.
    let link = h.root.join("home/.claude/plugins/cache/derm/derm/0.1.3");
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(repo().join("packages/derm-claude-plugin"), &link).unwrap();
    put(
        &h.root.join("home/.claude/plugins/installed_plugins.json"),
        &json!({"plugins": {"derm@derm": [{"installPath": link}]}}).to_string(),
    );
    let r = run_fixture("claude-code", &env(&h), &probes());
    assert_eq!(r["state"], "not run", "{r}");
    // A copy whose folder others can write: not run.
    let h = home("hook-mode");
    let dest = claude_install(&h, &repo().join("packages/derm-claude-plugin"));
    std::fs::set_permissions(dest.join("hooks"), std::fs::Permissions::from_mode(0o777)).unwrap();
    let r = run_fixture("claude-code", &env(&h), &probes());
    assert_eq!(r["state"], "not run", "{r}");
    assert!(r["why"].as_str().unwrap().contains("writable"), "{r}");
    // Codex: the highest version, read as a version; a name that is not one
    // is never picked.
    let h = home("hook-semver");
    derm_at_home(&h);
    let cache = h.root.join("home/.codex/plugins/cache/derm/derm");
    for v in ["0.2.0", "zzz"] {
        put(
            &cache.join(v).join("bin/derm-hook.mjs"),
            "process.stdout.write('{}');",
        );
    }
    copy_dir(
        &repo().join("packages/derm-codex-plugin"),
        &cache.join("0.10.0"),
    );
    let r = run_fixture("codex", &env(&h), &probes());
    assert_eq!(r["state"], "pass", "{r}");
    assert!(
        Path::new(r["hook"].as_str().unwrap()).ends_with("0.10.0/hooks/derm-gate.sh"),
        "{r}"
    );
}

/// Security review L9 and L18: the run is asked for, and the report names
/// the file before anything runs it.
#[test]
fn the_gate_runs_only_when_asked_and_the_file_is_named() {
    let h = home("ask-gate");
    derm_at_home(&h);
    let cache = h.root.join("home/.codex/plugins/cache/derm/derm");
    copy_dir(
        &repo().join("packages/derm-codex-plugin"),
        &cache.join("0.1.3"),
    );
    let row = find_row("codex").unwrap();
    let r = doctor(&row, &env(&h), &probes(), false, false);
    assert_eq!(r["gateRun"]["state"], "not run", "{r}");
    let why = r["gateRun"]["why"].as_str().unwrap();
    assert!(why.contains("--run-gate"), "{why}");
    // A path as this OS prints it: `\\` between parts on Windows.
    assert!(slashed(why).contains("0.1.3/hooks/derm-gate.sh"), "{why}");
    assert!(why.contains("/bin/sh, which runs derm hook"), "{why}");
    assert!(render(&r).contains("--run-gate"));
    let r = doctor(&row, &env(&h), &probes(), false, true);
    // Fix pass 7: the plugin blocks every call on Windows (above).
    let want = if cfg!(windows) { "fail-closed" } else { "pass" };
    assert_eq!(r["gateRun"]["state"], want, "{r}");
    let named = if cfg!(windows) {
        "derm connect codex"
    } else {
        "0.1.3/hooks/derm-gate.sh"
    };
    assert!(slashed(&render(&r)).contains(named), "{}", render(&r));
}

/// Mac test w4, MW4-4: with two `derm@derm` records, a local install for
/// another folder (0.1.0) and a local install for this one (0.1.3),
/// `derm doctor claude-code` named and ran the first record's hook. Claude
/// Code loads a project or local record only in its `projectPath` (case
/// 103), so doctor takes the record that applies here, as `derm status` does.
#[test]
fn the_claude_code_hook_doctor_names_is_the_one_this_folder_loads() {
    let h = home("two-installs");
    let src = repo().join("packages/derm-claude-plugin");
    let plugins = h.root.join("home/.claude/plugins");
    let other = plugins.join("cache/derm/derm/0.1.0");
    let here = plugins.join("cache/derm/derm/0.1.3");
    copy_dir(&src, &other);
    copy_dir(&src, &here);
    let elsewhere = h.root.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let proj = h.root.join("proj");
    put(
        &plugins.join("installed_plugins.json"),
        &json!({"version": 2, "plugins": {"derm@derm": [
            {"scope": "local", "projectPath": elsewhere, "installPath": other, "version": "0.1.0"},
            {"scope": "local", "projectPath": proj, "installPath": here, "version": "0.1.3"}
        ]}})
        .to_string(),
    );
    let got = installed_hook("claude-code", &env(&h)).unwrap();
    assert!(
        got.starts_with(here.canonicalize().unwrap()),
        "{}",
        got.display()
    );
    // From a folder no record names, no hook: not another folder's.
    let mut away = env(&h);
    away.cwd = Some(h.root.join("bin"));
    let err = installed_hook("claude-code", &away).unwrap_err();
    assert!(err.contains("this folder"), "{err}");
    // A user record applies anywhere; a local one for here comes first.
    put(
        &plugins.join("installed_plugins.json"),
        &json!({"version": 2, "plugins": {"derm@derm": [
            {"scope": "user", "installPath": other, "version": "0.1.0"},
            {"scope": "local", "projectPath": proj, "installPath": here, "version": "0.1.3"}
        ]}})
        .to_string(),
    );
    let got = installed_hook("claude-code", &env(&h)).unwrap();
    assert!(
        got.starts_with(here.canonicalize().unwrap()),
        "{}",
        got.display()
    );
    let got = installed_hook("claude-code", &away).unwrap();
    assert!(
        got.starts_with(other.canonicalize().unwrap()),
        "{}",
        got.display()
    );
}

/// BW5B-3 (box test w5b, step 3): goose 1.59.0 loads every folder under the
/// session folder's `.agents/plugins/` as a project plugin with no prompt,
/// ranks it before yours, keeps the first plugin of a name, and reads
/// `disabledPlugins` from the session folder's `.config/goose/settings.json`
/// and `settings.local.json` and from your own (`plugins/discovery.rs:52-101,
/// 155-176, 181-250`, `agents/services.rs:383` at 5d03ef6). doctor names
/// each, and says which one switches derm's gate off.
#[test]
fn bw5b_3_goose_project_plugins_and_disabled_plugins_are_named() {
    let h = home("goose-shadows");
    let e = env(&h);
    let row = find_row("goose").unwrap();
    assert!(shadows("goose", &row, &e).is_empty());
    let proj = h.root.join("proj");
    let name = "derm-0123456789abcdef";
    put(&h.root.join("home/.derm/gate-name"), &format!("{name}\n"));
    #[cfg(unix)]
    std::fs::set_permissions(
        h.root.join("home/.derm/gate-name"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    put(&proj.join(".agents/plugins/derm/hooks/hooks.json"), "{}");
    put(&proj.join(".agents/plugins/lint/plugin.json"), "{}");
    put(
        &proj.join(".config/goose/settings.json"),
        "{\"disabledPlugins\": [\"derm\", \"derm-gate\"]}",
    );
    let s = shadows("goose", &row, &e);
    let paths: Vec<String> = s
        .iter()
        .map(|v| v["path"].as_str().unwrap().replace('\\', "/"))
        .collect();
    for want in [
        ".agents/plugins/derm",
        ".agents/plugins/lint",
        ".config/goose/settings.json",
    ] {
        assert!(paths.iter().any(|p| p.ends_with(want)), "{want}: {s:?}");
    }
    // None of these is derm's drawn name: each adds hooks, none turns derm off.
    assert!(s.iter().all(|v| v["turnsOff"] == json!(false)), "{s:?}");
    // A project plugin under derm's drawn name, or a disabledPlugins that
    // names it (project, local or yours), switches derm's gate off.
    put(
        &proj.join(format!(".agents/plugins/{name}/plugin.json")),
        "{}",
    );
    put(
        &proj.join(".config/goose/settings.local.json"),
        &format!("{{\"disabledPlugins\": [\"{name}\"]}}"),
    );
    put(
        &h.root.join("home/.config/goose/settings.json"),
        &format!("{{\"disabledPlugins\": [\"{name}\"]}}"),
    );
    let s = shadows("goose", &row, &e);
    let off: Vec<String> = s
        .iter()
        .filter(|v| v["turnsOff"] == json!(true))
        .map(|v| v["path"].as_str().unwrap().replace('\\', "/"))
        .collect();
    // goose stops at the first scope that lists derm's (local), so your own
    // settings do not decide here (FP1-S11).
    assert_eq!(off.len(), 2, "{s:?}");
    assert!(
        off.iter()
            .any(|p| p.ends_with(&format!(".agents/plugins/{name}"))),
        "{off:?}"
    );
    assert!(
        off.iter()
            .any(|p| p.ends_with("proj/.config/goose/settings.local.json")),
        "{off:?}"
    );
    assert!(
        !off.iter()
            .any(|p| p.ends_with("home/.config/goose/settings.json")),
        "{off:?}"
    );
    // The session folder is your home: goose reads one plugins folder, yours.
    let mut at_home = env(&h);
    at_home.cwd = Some(h.root.join("home"));
    put(
        &h.root
            .join("home/.agents/plugins")
            .join(name)
            .join("plugin.json"),
        "{}",
    );
    let s = shadows("goose", &row, &at_home);
    assert!(
        !s.iter()
            .any(|v| v["path"].as_str().unwrap().contains(".agents/plugins")),
        "{s:?}"
    );
}

/// BW5B-3: a repository decides how many plugin folders doctor reads; it
/// names derm's own always and at most 32 others.
#[test]
fn bw5b_3_a_project_with_many_goose_plugins_is_listed_in_bounds() {
    let h = home("goose-many");
    let e = env(&h);
    let row = find_row("goose").unwrap();
    let name = "derm-fedcba9876543210";
    put(&h.root.join("home/.derm/gate-name"), &format!("{name}\n"));
    #[cfg(unix)]
    std::fs::set_permissions(
        h.root.join("home/.derm/gate-name"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let plugins = h.root.join("proj/.agents/plugins");
    for i in 0..100 {
        std::fs::create_dir_all(plugins.join(format!("p{i:03}"))).unwrap();
    }
    std::fs::create_dir_all(plugins.join(name)).unwrap();
    let s = shadows("goose", &row, &e);
    assert_eq!(s.len(), 34, "{s:?}");
    assert!(s
        .iter()
        .any(|v| v["turnsOff"] == json!(true) && v["path"].as_str().unwrap().ends_with(name)));
    assert!(
        s.iter()
            .any(|v| v["what"].as_str().unwrap().starts_with("68 more")),
        "{s:?}"
    );
}

/// FP1-S11 (the fix pass's review): goose decides a plugin by the first
/// scope that lists it, local, then project, then yours, `enabledPlugins` as
/// well as `disabledPlugins` (`plugins/discovery.rs:155-176` at 5d03ef6);
/// with no drawn name, derm's gate is under the older fixed name `derm`.
#[test]
fn fp1_s11_goose_scopes_decide_in_order_and_the_old_name_counts() {
    let h = home("goose-scopes");
    let e = env(&h);
    let row = find_row("goose").unwrap();
    // No ~/.derm/gate-name: derm's plugin is the one named `derm`.
    put(&h.root.join("proj/.agents/plugins/derm/plugin.json"), "{}");
    put(
        &h.root.join("home/.config/goose/settings.json"),
        "{\"disabledPlugins\": [\"derm\"]}",
    );
    let off = |s: &Vec<serde_json::Value>| {
        s.iter()
            .filter(|v| v["turnsOff"] == json!(true))
            .map(|v| v["path"].as_str().unwrap().replace('\\', "/"))
            .collect::<Vec<_>>()
    };
    let s = shadows("goose", &row, &e);
    let o = off(&s);
    assert!(
        o.iter().any(|p| p.ends_with("proj/.agents/plugins/derm")),
        "{s:?}"
    );
    assert!(
        o.iter()
            .any(|p| p.ends_with("home/.config/goose/settings.json")),
        "{s:?}"
    );
    // The session folder's local settings enable it: your disable no longer counts.
    put(
        &h.root.join("proj/.config/goose/settings.local.json"),
        "{\"enabledPlugins\": [\"derm\"]}",
    );
    let s = shadows("goose", &row, &e);
    assert!(
        !off(&s)
            .iter()
            .any(|p| p.ends_with("home/.config/goose/settings.json")),
        "{s:?}"
    );
}

/// Lane 6C's request R6 (integration w6's close): the report names the
/// secrets file's state and the CA's, and each fault is a problem with its
/// fix; no value is read.
#[cfg(unix)]
#[test]
fn the_report_names_the_secrets_file_and_the_ca() {
    use derm_egress::ca::{self, Ca};
    use derm_egress::secrets::{self, Entry, File, From};
    use std::os::unix::fs::PermissionsExt;
    let h = std::env::temp_dir().join(format!("ddoc-secrets-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&h);
    std::fs::create_dir_all(h.join(".derm")).unwrap();
    std::fs::set_permissions(h.join(".derm"), std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut problems = Vec::new();
    let r = super::secrets_check(Some(&h), &mut problems);
    assert_eq!(r["state"], "ok");
    assert_eq!(r["secrets"], 0);
    assert_eq!(r["ca"]["state"], "none");
    assert!(problems.is_empty(), "{problems:?}");
    let path = secrets::path_for(&h);
    secrets::save(
        &path,
        &File {
            version: 1,
            secrets: vec![Entry {
                id: "gh".into(),
                hosts: vec!["api.github.com".into()],
                from: From::File("/nonexistent".into()),
                placement: None,
                note: None,
            }],
        },
    )
    .unwrap();
    let mut problems = Vec::new();
    super::secrets_check(Some(&h), &mut problems);
    assert!(
        problems.iter().any(|p| p.contains("derm secret ca create")),
        "{problems:?}"
    );
    Ca::generate()
        .unwrap()
        .save(&ca::dir_for(&h), false)
        .unwrap();
    let mut problems = Vec::new();
    let r = super::secrets_check(Some(&h), &mut problems);
    assert_eq!(r["ca"]["state"], "present");
    assert!(r["ca"]["daysLeft"].as_i64().unwrap() > 300);
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(r["bound"], 0, "{r}");
    // Request PB-5: the bindings file is checked as a chat start checks it.
    let bind = derm_egress::bind::path_for(&h);
    std::fs::write(&bind, "{").unwrap();
    std::fs::set_permissions(&bind, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut problems = Vec::new();
    let r = super::secrets_check(Some(&h), &mut problems);
    assert_eq!(r["bound"], "unreadable", "{r}");
    assert!(
        problems.iter().any(|p| p.contains("derm secret bind")),
        "{problems:?}"
    );
    std::fs::remove_file(&bind).unwrap();
    // A file others can read is refused, as a chat start refuses it.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut problems = Vec::new();
    let r = super::secrets_check(Some(&h), &mut problems);
    assert_eq!(r["state"], "unreadable");
    assert!(
        problems.iter().any(|p| p.contains("derm secret")),
        "{problems:?}"
    );
    let _ = std::fs::remove_dir_all(&h);
}

/// Windows CI (run 43687193459): the plugins' hooks files start `/bin/sh`,
/// which Windows does not have, and doctor said "not run" for a gate it had
/// run as the agent runs it. The agent cannot start it either: Claude Code's
/// plugin hook blocks every call (`onFailure: block`), Codex lets every call
/// through (case 70). A `/bin/sh` that is not there stands in for Windows.
#[test]
fn a_launcher_that_cannot_start_is_the_agents_own_outcome() {
    let h = home("no-sh");
    derm_at_home(&h);
    let cc = claude_install(&h, &repo().join("packages/derm-claude-plugin"));
    let cache = h.root.join("home/.codex/plugins/cache/derm/derm");
    copy_dir(
        &repo().join("packages/derm-codex-plugin"),
        &cache.join("0.1.3"),
    );
    let mut p = probes();
    p.sh = h.root.join("no-such-sh");
    let r = run_fixture("claude-code", &env(&h), &p);
    assert_eq!(r["state"], "fail-closed", "{r}");
    assert!(
        r["saw"].as_str().unwrap().contains("blocks every call"),
        "{r}"
    );
    let r = run_fixture("codex", &env(&h), &p);
    // Fix pass 7: on Windows Codex runs the hooks file's `commandWindows`,
    // which blocks every call and names derm's Windows route; elsewhere a
    // missing /bin/sh lets every call through (case 70).
    if cfg!(windows) {
        assert_eq!(r["state"], "fail-closed", "{r}");
        assert!(
            r["saw"].as_str().unwrap().contains("derm connect codex"),
            "{r}"
        );
    } else {
        assert_eq!(r["state"], "fail", "{r}");
        assert!(
            r["saw"]
                .as_str()
                .unwrap()
                .contains("lets every call through"),
            "{r}"
        );
    }
    // Review FP5-R1: a copy whose hooks file does not block on a failure
    // lets the call run, whatever the row says Claude Code can do.
    let hooks = cc.join("hooks/hooks.json");
    let text = std::fs::read_to_string(&hooks).unwrap();
    std::fs::write(
        &hooks,
        text.replace("\"onFailure\": \"block\"", "\"onFailure\": \"continue\""),
    )
    .unwrap();
    let r = run_fixture("claude-code", &env(&h), &p);
    assert_eq!(r["state"], "fail", "{r}");
    std::fs::remove_dir_all(&cc).unwrap();
}

/// The `when the gate fails` line of a report, and what it says to look at.
#[cfg(unix)]
fn when_it_fails(h: &Home) -> (String, String) {
    let r = doctor(
        &find_row("codex").unwrap(),
        &env(h),
        &probes(),
        false,
        false,
    );
    let text = render(&r);
    let line = text
        .lines()
        .find_map(|l| l.trim_start().strip_prefix("when the gate fails: "))
        .unwrap_or_else(|| panic!("{text}"));
    (line.to_string(), r["problems"].to_string())
}

/// derm's Codex plugin in a home, as Codex keeps it: this release's, or an
/// earlier one's, whose hook says nothing of a failure.
#[cfg(unix)]
fn codex_plugin(h: &Home, earlier: bool) {
    let copy = h
        .root
        .join("home/.codex/plugins/cache/derm/derm")
        .join("0.2.1");
    copy_dir(&repo().join("packages/derm-codex-plugin"), &copy);
    if earlier {
        let hooks = copy.join("hooks/hooks.json");
        let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&hooks).unwrap()).unwrap();
        let hook = v
            .pointer_mut("/hooks/PreToolUse/0/hooks/0")
            .and_then(Value::as_object_mut)
            .unwrap();
        assert_eq!(hook.remove("onFailure"), Some(json!("block")));
        std::fs::write(&hooks, v.to_string()).unwrap();
    }
}

/// Codex blocks a call when derm's hook fails only when that hook sets
/// `onFailure` and the version reads it (0.173.0 and later). doctor said
/// "blocks" of every Codex, from derm's own table; it says what the
/// installed plugin and the installed version do.
#[cfg(unix)]
#[test]
fn doctor_says_what_the_installed_codex_does_when_the_gate_fails() {
    for (version, earlier, blocks) in [
        ("codex-cli 0.180.0", false, true),
        ("codex-cli 0.173.0", false, true),
        ("codex-cli 1.0.0", false, true),
        ("codex-cli 0.172.0", false, false),
        ("codex-cli 0.167.2", false, false),
        ("codex-cli 0.173.0-alpha.3", false, false),
        ("codex-cli dev", false, false),
        ("codex-cli 0.180.0", true, false),
        ("codex-cli 0.167.2", true, false),
    ] {
        let h = home("codex-fails");
        program(&h, "codex", &format!("echo '{version}'"));
        codex_plugin(&h, earlier);
        let (line, problems) = when_it_fails(&h);
        let at = format!("{version}, an earlier plugin: {earlier}: {line}");
        assert_eq!(line.starts_with("blocks"), blocks, "{at}");
        assert_eq!(line.starts_with("FAILS OPEN"), !blocks, "{at}");
        // The way to a call that is blocked is named: the version, or the
        // plugin of this release.
        assert!(line.contains("0.173.0"), "{at}");
        assert_eq!(
            problems.contains("codex plugin add derm@derm"),
            earlier && version.contains("0.180.0"),
            "{at}: {problems}"
        );
    }
    // No Codex on PATH, and no plugin of derm's.
    let h = home("codex-fails-none");
    codex_plugin(&h, false);
    let (line, _) = when_it_fails(&h);
    assert!(line.starts_with("FAILS OPEN"), "{line}");
    let h = home("codex-fails-bare");
    program(&h, "codex", "echo 'codex-cli 0.180.0'");
    let (line, _) = when_it_fails(&h);
    assert!(line.starts_with("FAILS OPEN"), "{line}");
}

/// derm's hook in Codex's own hooks.json (the Windows row) sets no
/// `onFailure`, so doctor does not say that a failure blocks the call there.
#[cfg(unix)]
#[test]
fn doctor_does_not_say_blocks_of_derms_hook_in_codexs_hooks_json() {
    let h = home("codex-fails-json");
    program(&h, "codex", "echo 'codex-cli 0.180.0'");
    let entry = |more: Value| {
        let mut hook = json!({"type": "command", "timeout": 120, "command": format!(
            "& 'C:\\derm\\derm.exe'{}", crate::watch::register::CODEX_PS_PRE_TAIL)});
        hook.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        put(
            &h.root.join("home/.codex/hooks.json"),
            &json!({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [hook]}]}}).to_string(),
        );
    };
    entry(json!({}));
    let (line, _) = when_it_fails(&h);
    assert!(line.starts_with("FAILS OPEN"), "{line}");
    entry(json!({"onFailure": "block"}));
    let (line, _) = when_it_fails(&h);
    assert!(line.starts_with("blocks"), "{line}");
}

/// Codex keeps a plugin's files with the modes git gave them, and under umask
/// 002 a group may write those. derm runs no such file, but what it says holds
/// for Codex, which does. doctor found no hook there and said that every call
/// goes through.
#[cfg(unix)]
#[test]
fn doctor_reads_a_codex_plugin_that_a_group_may_write() {
    for (earlier, says) in [(false, "blocks"), (true, "is an earlier one")] {
        let h = home("codex-group");
        program(&h, "codex", "echo 'codex-cli 0.180.0'");
        codex_plugin(&h, earlier);
        let copy = h.root.join("home/.codex/plugins/cache/derm/derm/0.2.1");
        for (path, mode) in [
            ("hooks", 0o775),
            ("hooks/derm-gate.sh", 0o775),
            ("hooks/hooks.json", 0o664),
        ] {
            std::fs::set_permissions(copy.join(path), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
        let (line, problems) = when_it_fails(&h);
        assert!(line.contains(says), "{line}");
        assert_eq!(line.starts_with("blocks"), !earlier, "{line}");
        assert_eq!(
            problems.contains("codex plugin add derm@derm"),
            earlier,
            "{problems}"
        );
        assert_eq!(
            problems.contains(&format!(
                "codex plugin marketplace add aetiusgular/derm --ref v{},",
                env!("CARGO_PKG_VERSION")
            )),
            earlier,
            "{problems}"
        );
        // It is still not run.
        let ran = run_fixture("codex", &env(&h), &probes());
        assert_eq!(ran["state"], "not run", "{ran}");
    }
}

/// The same in a run of the gate whose launcher cannot start: Codex 0.173.0
/// and later block the call, and earlier versions let it through.
#[cfg(unix)]
#[test]
fn a_launcher_that_cannot_start_blocks_in_a_codex_that_reads_on_failure() {
    for (version, earlier, state) in [
        ("0.180.0", false, "fail-closed"),
        ("0.172.0", false, "fail"),
        ("0.180.0", true, "fail"),
    ] {
        let h = home("codex-no-sh");
        derm_at_home(&h);
        program(&h, "codex", &format!("echo 'codex-cli {version}'"));
        codex_plugin(&h, earlier);
        let mut p = probes();
        p.sh = h.root.join("no-such-sh");
        let r = run_fixture("codex", &env(&h), &p);
        assert_eq!(r["state"], state, "{version}, {earlier}: {r}");
    }
}

/// Fix pass 6 (note BE section 1.5, option (d)): Claude Code's gate in the
/// user's settings, in exec form, is run as Claude Code runs it (the program
/// and its arguments, no shell), before any plugin's, and only when it is
/// this derm.
#[cfg(unix)]
#[test]
fn fp6_the_settings_gate_is_run_as_claude_code_runs_it() {
    let h = home("cc-settings");
    derm_at_home(&h);
    let derm = h.root.join("home/.local/bin/derm");
    put(
        &h.root.join("home/.claude/settings.json"),
        &json!({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command",
            "command": derm, "args": ["hook", "claude-code", "pre"], "onFailure": "block"}]}]}})
        .to_string(),
    );
    super::TEST_SELF.with(|t| *t.borrow_mut() = Some(derm.canonicalize().unwrap()));
    let r = run_fixture("claude-code", &env(&h), &probes());
    assert_eq!(r["state"], "pass", "{r}");
    assert_eq!(
        std::fs::read_to_string(h.root.join("home/derm-argv")).unwrap(),
        "hook claude-code pre\n"
    );
    // A settings gate that runs another program is not run.
    super::TEST_SELF.with(|t| *t.borrow_mut() = Some(PathBuf::from("/usr/bin/true")));
    let r = run_fixture("claude-code", &env(&h), &probes());
    super::TEST_SELF.with(|t| *t.borrow_mut() = None);
    assert_eq!(r["state"], "not run", "{r}");
    assert!(r["why"].as_str().unwrap().contains("not this derm"), "{r}");
}

/// Fix pass 7: Codex's gate in its own hooks.json (the Windows row) is run
/// only when it is this derm. Fix pass 8: the row's line is PowerShell's
/// (Codex runs a Windows hook with PowerShell; the box run), which doctor
/// runs through PowerShell on Windows and as derm and its words here; fix
/// pass 7's cmd.exe line is not run, and doctor says to connect again.
#[cfg(unix)]
#[test]
fn fp7_codexs_hooks_json_gate_is_run_when_it_is_this_derm() {
    let h = home("cx-hooks");
    derm_at_home(&h);
    let derm = h.root.join("home/.local/bin/derm");
    put(
        &h.root.join("home/.codex/hooks.json"),
        &json!({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command",
            "command": format!("\"{}\" hook codex pre", derm.display()), "timeout": 120}]}]}})
        .to_string(),
    );
    super::TEST_SELF.with(|t| *t.borrow_mut() = Some(derm.canonicalize().unwrap()));
    let r = run_fixture("codex", &env(&h), &probes());
    assert_eq!(r["state"], "not run", "{r}");
    assert!(r["why"].as_str().unwrap().contains("PowerShell"), "{r}");
    put(
        &h.root.join("home/.codex/hooks.json"),
        &json!({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command",
            "command": format!("& '{}'{}", derm.display(), crate::watch::register::CODEX_PS_PRE_TAIL), "timeout": 120}]}]}})
        .to_string(),
    );
    let r = run_fixture("codex", &env(&h), &probes());
    assert_eq!(r["state"], "pass", "{r}");
    assert_eq!(
        std::fs::read_to_string(h.root.join("home/derm-argv")).unwrap(),
        "hook codex pre\n"
    );
    super::TEST_SELF.with(|t| *t.borrow_mut() = Some(PathBuf::from("/usr/bin/true")));
    let r = run_fixture("codex", &env(&h), &probes());
    super::TEST_SELF.with(|t| *t.borrow_mut() = None);
    assert_eq!(r["state"], "not run", "{r}");
    assert!(r["why"].as_str().unwrap().contains("not this derm"), "{r}");
}

/// Fix pass 9: doctor runs a Windows PowerShell line with an emptied
/// environment and `keep_powershell_env`. That is enough for Windows
/// PowerShell to start a program by `&` and its absolute path and give its
/// exit code back; with `SystemRoot` and `USERPROFILE` alone it started none
/// (the box, `w9d`), so the guard said "derm.exe did not start" and doctor
/// reported every Codex gate as failing closed.
#[cfg(windows)]
#[test]
fn fp9_doctors_powershell_environment_starts_a_program_by_its_path() {
    let root = std::env::var_os("SystemRoot").expect("SystemRoot");
    let ps = std::path::Path::new(&root).join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let cmd_exe = std::path::Path::new(&root).join("System32\\cmd.exe");
    let line = format!(
        "& '{}' /c exit 7; if ($null -eq $LASTEXITCODE) {{ [Console]::Error.WriteLine('did not start'); exit 2 }}; exit $LASTEXITCODE",
        cmd_exe.display()
    );
    let mut c = std::process::Command::new(&ps);
    c.args(["-NoProfile", "-Command", &line]).env_clear();
    super::keep_powershell_env(&mut c);
    let out = c.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Fix pass 9: a row verified at more than one version lists them in its
/// leading comma parts, a part holding one version or several joined by
/// " and "; an installed version that is any of them matches.
#[test]
fn fp9_a_row_can_be_verified_at_more_than_one_version() {
    let two = "0.169.0 and 0.167.2, run (0.169.0 on the Windows box, fix pass 9)";
    assert_eq!(super::verified_versions(two), vec!["0.169.0", "0.167.2"]);
    assert!(super::verified_matches(two, "0.167.2"));
    assert!(super::verified_matches(two, "0.169.0"));
    assert!(!super::verified_matches(two, "0.168.0"));
    assert_eq!(
        super::verified_versions("1.0.70, 1.0.71, 1.0.74, run (custom model, fake chat server)"),
        vec!["1.0.70", "1.0.71", "1.0.74"]
    );
    // A version inside the note after the list is not the row's.
    assert!(!super::verified_matches(
        "1.0.105, run (COPILOT_OFFLINE, 9.9.9)",
        "9.9.9"
    ));
    assert_eq!(super::verified_versions("v0.22.5, source"), vec!["0.22.5"]);
    assert!(super::verified_versions("NF").is_empty());
}

/// Fix pass 9's second review, finding 2: every preset row's `verifiedAt`
/// still gives the version it gave before (the first in it), so a row that
/// starts with words (Cursor's, Kiro's) is not made "unverified".
#[test]
fn fp9_every_presets_verified_version_still_reads() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/connect/presets");
    let mut seen = 0;
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().and_then(|x| x.to_str()) != Some("json") {
            continue;
        }
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        let Some(at) = v.pointer("/coverage/verifiedAt").and_then(|x| x.as_str()) else {
            continue;
        };
        seen += 1;
        if let Some(first) = super::version_token(at) {
            assert!(
                super::verified_versions(at).contains(&first),
                "{}: {at:?} lost {first}",
                p.display()
            );
        }
    }
    assert!(seen > 20, "{seen} rows read");
    assert!(super::verified_matches(
        "docs, 3 Nov 2026 (CLI changelog v2026.10.22); unverified, not run",
        "2026.10.22"
    ));
    assert!(super::verified_matches(
        "docs (hooks/actions 10 Oct 2026, CLI 2.36.0 and V3), 3 Nov 2026; unverified, not run",
        "2.36.0"
    ));
}

/// Tony's call 4a: `derm doctor claude-code` names the store variable's
/// verified release against the one agent accounts run.
#[test]
fn call_4a_doctor_names_the_store_variables_release() {
    let mut r = json!({"problems": []});
    super::account_store_into(&mut r, Some("2.1.322"));
    assert_eq!(r["accountStore"]["found"], "2.1.322");
    assert!(r["problems"].as_array().unwrap().is_empty(), "{r}");
    let mut r = json!({"problems": []});
    super::account_store_into(&mut r, Some("2.1.330"));
    let p = r["problems"][0].as_str().unwrap();
    assert!(p.contains("unverified at 2.1.330"), "{p}");
}

/// C34 (a): a problem only where there are accounts.
#[test]
fn c34_doctor_says_why_no_account_chat_starts() {
    for accounts in [false, true] {
        let mut r = json!({"problems": []});
        super::account_landlock_into(&mut r, "no Landlock", accounts);
        assert_eq!(r["accountLandlock"], "no Landlock");
        assert_eq!(
            r["problems"].as_array().unwrap().len(),
            usize::from(accounts)
        );
    }
}

/// C33 (a): doctor names an agent that account chats refuse.
#[test]
fn c33_doctor_names_an_agent_with_no_gate_on_an_account() {
    let mut r = json!({"problems": []});
    super::account_gate_into(&mut r, "codex", true);
    assert_eq!(r, json!({"problems": [], "accountGate": true}));
    for (id, fix) in [("gemini", "Claude Code, Codex or Pi"), ("pi", "Pi package")] {
        let mut r = json!({"problems": []});
        super::account_gate_into(&mut r, id, false);
        let p = r["problems"][0].as_str().unwrap();
        assert!(
            p.contains(id) && p.contains(fix) && p.contains("--ungated"),
            "{p}"
        );
    }
}

// ---- Step A4's doctor half (Tony's call C-3 (a); A2's integration) ----

/// A home the person owns, for the exposure checks: `mode` on the home
/// itself, and the files and folders named with their modes.
#[cfg(target_os = "linux")]
fn exposed_home(h: &Home, mode: u32, entries: &[(&str, bool, u32)]) -> PathBuf {
    let home = h.root.join("home");
    for (name, dir, m) in entries {
        let p = home.join(name);
        if *dir {
            std::fs::create_dir_all(&p).unwrap();
        } else {
            std::fs::write(&p, "x").unwrap();
        }
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(*m)).unwrap();
    }
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(mode)).unwrap();
    std::fs::set_permissions(&h.root, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::canonicalize(home).unwrap()
}

/// Whether another user can pass every folder above `p` by its mode: a
/// `TMPDIR` made by `mktemp -d` (0700) is closed to the account, and the
/// checks below would then be about it, not about the home.
#[cfg(target_os = "linux")]
fn others_pass_above(p: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let p = std::fs::canonicalize(p).unwrap();
    let open = p
        .ancestors()
        .skip(1)
        .all(|a| std::fs::metadata(a).is_ok_and(|m| m.mode() & 0o001 != 0));
    if !open {
        eprintln!(
            "not run: a folder above {} is closed to other users (TMPDIR 0700?)",
            p.display()
        );
    }
    open
}

/// C-3 (a), doctor's half: when an agent account can pass through the home,
/// doctor names, from the person's side, each file of `EXPOSED_IN_HOME` that
/// the account can read and each such folder it can search; a file closed
/// to others, a missing one and a folder others cannot search are not
/// named. It is a note, never a problem (doctor's exit stays 0 for it).
#[cfg(target_os = "linux")]
#[test]
fn a2_doctor_names_the_home_files_an_account_can_open_by_mode() {
    let h = home("exposed");
    let home = exposed_home(
        &h,
        0o711,
        &[
            (".gitconfig", false, 0o644),
            (".netrc", false, 0o600),
            (".npmrc", false, 0o640),
            (".config", true, 0o755),
            (".ssh", true, 0o700),
            (".aws", true, 0o754),
        ],
    );
    if !others_pass_above(&home) {
        return;
    }
    let s = |n: &str| home.join(n).display().to_string();
    let got = super::exposed_for(&home, 54_397, &[54_397]).expect("the account passes 0711");
    assert_eq!(got, vec![s(".gitconfig"), s(".config")]);

    let mut r = json!({"problems": [], "agent": "claude-code"});
    super::home_exposed_into(
        &mut r,
        &home,
        &[("derm-max".to_string(), 54_397)],
        &[54_397],
    );
    assert!(r["problems"].as_array().unwrap().is_empty(), "{r}");
    assert_eq!(r["homeExposed"][0]["account"], "derm-max");
    assert_eq!(
        r["homeExposed"][0]["paths"],
        json!([s(".gitconfig"), s(".config")])
    );
    let text = render(&r);
    assert!(
        text.contains("derm-max can pass through your home"),
        "{text}"
    );
    assert!(
        text.contains(&s(".gitconfig")) && !text.contains(&s(".netrc")),
        "{text}"
    );
    assert!(text.contains("nothing to do"), "{text}");

    // A home the account cannot pass: nothing named, nothing kept.
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(super::exposed_for(&home, 54_397, &[54_397]), None);
    let mut r = json!({"problems": []});
    super::home_exposed_into(
        &mut r,
        &home,
        &[("derm-max".to_string(), 54_397)],
        &[54_397],
    );
    assert!(r.get("homeExposed").is_none(), "{r}");
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// The home's access list naming the account (the grant's `--x`, the way
/// `derm project add` makes it) is what lets it pass a 0700 home, and a
/// file whose own list names the account with no read is not named, even
/// when others may read it. Needs a filesystem with access lists; says so
/// otherwise.
#[cfg(target_os = "linux")]
#[test]
fn a2_doctor_reads_the_homes_access_list_and_each_files_own() {
    use crate::project::acl::{self, Entry, ACCESS, GROUP_OBJ, MASK, OTHER, USER, USER_OBJ};
    let h = home("exposed-acl");
    let home = exposed_home(
        &h,
        0o700,
        &[(".gitconfig", false, 0o644), (".claude.json", false, 0o644)],
    );
    if !others_pass_above(&home) {
        return;
    }
    let e = |tag, perm, id| Entry { tag, perm, id };
    let held = acl::open_from_root(&home, |_| Ok(())).unwrap();
    let list = [
        e(USER_OBJ, 7, u32::MAX),
        e(USER, 1, 54_397),
        e(GROUP_OBJ, 0, u32::MAX),
        e(MASK, 1, u32::MAX),
        e(OTHER, 0, u32::MAX),
    ];
    match held.set(ACCESS, Some(&list)) {
        Err(acl::Error::NoLists(why)) => {
            eprintln!("not run: {why}");
            return;
        }
        r => r.unwrap(),
    }
    let cj = acl::open_from_root(&home.join(".claude.json"), |_| Ok(())).unwrap();
    cj.set(
        ACCESS,
        Some(&[
            e(USER_OBJ, 6, u32::MAX),
            e(USER, 0, 54_397),
            e(GROUP_OBJ, 4, u32::MAX),
            e(MASK, 4, u32::MAX),
            e(OTHER, 4, u32::MAX),
        ]),
    )
    .unwrap();
    let s = |n: &str| home.join(n).display().to_string();
    assert_eq!(
        super::exposed_for(&home, 54_397, &[54_397]),
        Some(vec![s(".gitconfig")])
    );
    // Another uid the list does not name, with the home's other bits off.
    assert_eq!(super::exposed_for(&home, 54_398, &[54_398]), None);
}
