//! G2b lane L-F, the settings port (contract `goals/derm/G2-macos-accounts.md`
//! v4, decisions 38 to 50 and acceptance line 19; design
//! `g2b_settings_port_design.md` revision 3, sections 2 and 4). Red tests
//! first: written on `lane/g2b-base2` `45c07d61`, where each test named for
//! a change below fails for the reason the design gives, and each one named
//! a guard passes. The green builder makes them pass without changing what
//! they assert (rules section 12: no test weakened).
//!
//! Where a test reads a step of `wire::wrap`, it reads the plan at wrap's
//! first refusal that needs the outside world (no daemon: "start the
//! daemon"), so nothing is opened, made or started; the words and pins it
//! asks for depend on nothing the daemon gives.

use super::launch::{self, ProfileArgs, CHAT_PATH, ZDOTDIR};
use super::wire::{wrap, Wrap, ROOT_DERM};
use super::{chat_env, ChatEnvSpec};
use crate::run::plan::Plan;
use crate::run::user::accounts::Account;

const HOME: &str = "/private/var/lib/derm/agents/max";
const CHAT: &str = "c1";
const DIR: &str = "/private/var/lib/derm/agents/max/chats/c1";
const PROJECT: &str = "/private/var/lib/derm/agents/max/projects/0123456789abcdef";
/// The chat's HOME under decision 40 (b): write-denied.
const PHOME: &str = "/private/var/lib/derm/agents/max/projects/0123456789abcdef/home";
/// Decision 40 (b): the working folder, the chat's start folder.
const WORK: &str = "/private/var/lib/derm/agents/max/projects/0123456789abcdef/work";
/// Design 2.2: `layout::claude_config_dir`, Claude Code's `CLAUDE_CONFIG_DIR`.
const CFG: &str = "/private/var/lib/derm/agents/max/projects/0123456789abcdef/.claude";
/// L-B's Codex home on macOS (`launch::codex_home_of`).
const CODEX_HOME: &str = "/private/var/lib/derm/agents/max/projects/0123456789abcdef/codex";
const CLAUDE: &str = "/usr/local/lib/derm/bin/claude";
const CODEX: &str = "/usr/local/lib/derm/bin/codex";
const CLAUDE_STORE: &str = "/private/var/lib/derm/agents/max/signin/claude-code";
const CODEX_STORE: &str = "/private/var/lib/derm/agents/max/signin/codex";
const BRIDGE: &str = "/private/var/lib/derm/bridges/501/c1-0123456789abcdef";
const TOKEN: &str = "c0ffee00c0ffee00c0ffee00c0ffee00";

fn acct() -> Account {
    Account {
        name: "derm-max".into(),
        uid: 47_611,
        subscription: "Max".into(),
        home: HOME.into(),
    }
}

fn s(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| w.to_string()).collect()
}

/// `wrap` on `p` with the person's `words` and no daemon: the refusal, and
/// the plan as wrap left it.
fn wrap_no_daemon(p: &mut Plan, words: &[String]) -> String {
    let account = acct();
    let w = Wrap {
        account: &account,
        chat: CHAT,
        project: chat_project(),
        person_home: "/nonexistent",
        daemon_socket: None,
        daemon_token: None,
        chat_token: None,
        policy: "/nonexistent/policy.json",
        own_prompt: false,
        words,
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
    let (code, why) = wrap(p, &w).expect_err("no daemon: wrap refuses");
    assert_eq!(code, 1, "{why}");
    why
}

fn chat_project() -> Option<&'static str> {
    Some("0123456789abcdef")
}

/// A Claude Code plan as `derm run` builds it for a macOS account chat: the
/// person's words, then derm's block (`claude_gate::register` with
/// `account` true, `run/mod.rs`), and the harness named.
fn claude_plan(words: &[String]) -> Plan {
    let mut p = Plan {
        program: "claude".into(),
        args: words.to_vec(),
        env_set: vec![("DERM_HARNESS".into(), "claude-code".into())],
        ..Plan::default()
    };
    crate::run::claude_gate::register(&mut p, ROOT_DERM, Some(["--run-chat", CHAT]), true)
        .expect("derm's block");
    p
}

/// The last `(allow` in a profile: every rule that must hold after every
/// allow (the last match wins) comes after it.
fn after_every_allow(text: &str, rule: &str) -> bool {
    match (text.find(rule), text.rfind("(allow")) {
        (Some(at), Some(last)) => at > last,
        _ => false,
    }
}

/// The profile the helper builds for a chat of `harness` with these
/// write roots (`launch::helper_profile`).
fn profile(
    harness: &str,
    store: &str,
    roots: &[&str],
    bridge: Option<&str>,
    ports: &[u16],
) -> String {
    let roots: Vec<String> = roots.iter().map(|r| r.to_string()).collect();
    launch::helper_profile(
        CHAT,
        DIR,
        HOME,
        store,
        harness,
        &ProfileArgs {
            write_roots: &roots,
            ports,
            bridge,
            ..ProfileArgs::default()
        },
    )
    .unwrap_or_else(|e| {
        panic!(
            "decision 40 (b): a {harness} chat's write roots are its folder, {WORK} and its \
             harness's own folder; refused: {e}"
        )
    })
}

/// The write roots `wrap` gives a chat under decision 40 (b) and design 2.2:
/// the chat's folder, the working folder, and the harness's own folder
/// (Claude Code's config folder, Codex's home).
fn roots_of(harness: &str) -> [&'static str; 3] {
    if harness == CODEX {
        [DIR, WORK, CODEX_HOME]
    } else {
        [DIR, WORK, CFG]
    }
}

/// M12 (design section 4; 2.1, decision 45): a macOS account Claude Code
/// chat's line turns every settings source a chat can write off and every
/// MCP server off: one `--setting-sources=` and one `--strict-mcp-config`,
/// first among Claude Code's words, and no `--mcp-config` (macOS has no
/// derm entry yet). On the base the line holds neither (V by read:
/// `wire::wrap` places Codex's gate words only).
#[test]
fn g2b_f_m12_a_claude_code_line_turns_every_settings_source_and_mcp_server_off() {
    let words = s(&["-p", "hi"]);
    let mut p = claude_plan(&words);
    let why = wrap_no_daemon(&mut p, &words);
    assert!(why.contains("start the daemon"), "{why}");
    let count = |w: &str| p.args.iter().filter(|a| *a == w).count();
    assert_eq!(count("--setting-sources="), 1, "{:?}", p.args);
    assert_eq!(count("--strict-mcp-config"), 1, "{:?}", p.args);
    assert!(
        !p.args
            .iter()
            .any(|a| a.starts_with("--mcp-config") || a == "--setting-sources"),
        "{:?}",
        p.args
    );
    let at = |w: &str| p.args.iter().position(|a| a == w).unwrap();
    assert!(
        at("--setting-sources=") < at("-p") && at("--strict-mcp-config") < at("-p"),
        "derm's words come first among Claude Code's: {:?}",
        p.args
    );
}

/// M12 (design 2.2 and 2.4; decision 42): the helper's environment for a
/// Claude Code chat names its config folder, `CLAUDE_CONFIG_DIR` =
/// `<home>/projects/<id>/.claude`, and pins its shell, `CLAUDE_CODE_SHELL`
/// = `SHELL` = `/bin/zsh`; a Codex chat of the project gets no
/// `CLAUDE_CONFIG_DIR`. `HOME` stays the project home (decision 40 (b): it
/// is write-denied, not moved). On the base neither name is set (V by read,
/// `launch::chat_env`).
#[test]
fn g2b_f_m12_the_chat_env_names_the_config_folder_and_zsh_for_claude_code() {
    let env = chat_env(&ChatEnvSpec {
        account: "derm-max",
        home: HOME,
        chat: CHAT,
        chat_dir: DIR,
        project_home: Some(PHOME),
        codex_home: None,
        store: CLAUDE_STORE,
        token: TOKEN,
        plan_env: &[],
    })
    .expect("the chat's environment");
    let get = |k: &str| {
        env.iter()
            .filter(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(get("CLAUDE_CONFIG_DIR"), [CFG], "{env:?}");
    assert_eq!(get("CLAUDE_CODE_SHELL"), ["/bin/zsh"], "{env:?}");
    assert_eq!(get("SHELL"), ["/bin/zsh"], "{env:?}");
    assert_eq!(get("HOME"), [PHOME], "{env:?}");
    assert_eq!(get("ZDOTDIR"), [ZDOTDIR], "{env:?}");
    let env = chat_env(&ChatEnvSpec {
        account: "derm-max",
        home: HOME,
        chat: CHAT,
        chat_dir: DIR,
        project_home: Some(PHOME),
        codex_home: Some(CODEX_HOME),
        store: CODEX_STORE,
        token: TOKEN,
        plan_env: &[],
    })
    .expect("a Codex chat's environment");
    assert!(
        !env.iter().any(|(n, _)| n == "CLAUDE_CONFIG_DIR"),
        "a Codex chat names no Claude Code config folder: {env:?}"
    );
}

/// B-C4's names (design 2.2, 2.4): the contract's B-C4 line names the two
/// variables the port adds to a macOS account chat, `CLAUDE_CONFIG_DIR` and
/// `CLAUDE_CODE_SHELL`, beside `ZDOTDIR`, which L-A added. On the base it
/// names neither (V by read, `contracts/macos-accounts.md:66`).
#[test]
fn g2b_f_b_c4_names_the_config_folder_and_the_shell() {
    let contract = include_str!("../../../../../../contracts/macos-accounts.md");
    let line = contract
        .lines()
        .find(|l| l.starts_with("- **The environment** (B-C4)"))
        .expect("the B-C4 line");
    for name in ["ZDOTDIR", "CLAUDE_CONFIG_DIR", "CLAUDE_CODE_SHELL"] {
        assert!(
            line.contains(&format!("`{name}`")),
            "B-C4 does not name {name}"
        );
    }
}

/// M9 (design 2.5; 0.2.1 M-1, L-1, L-2): the person's words that would undo
/// derm's line, or move a folder or the shell derm gives Claude Code, are
/// refused before anything is made, naming the word, as on Linux, with
/// macOS's slice (`ZDOTDIR`, `BASH_ENV`, `CLAUDE_ENV_FILE`, `HOME`, `PATH`)
/// added to the variables. On the base a macOS account chat calls no
/// `account_words_refusal` (V by read, `wire::wrap`), so each goes on to the
/// daemon's refusal.
#[test]
fn g2b_f_m9_the_persons_words_that_undo_derms_line_are_refused_on_macos() {
    let mut cases: Vec<(Vec<String>, String)> = [
        (
            &["--setting-sources=user", "-p", "hi"][..],
            "--setting-sources",
        ),
        (
            &["--setting-sources", "user", "-p", "hi"],
            "--setting-sources",
        ),
        (&["--mcp-config", "x.json", "-p", "hi"], "--mcp-config"),
        (&["--strict-mcp-config", "-p", "hi"], "--strict-mcp-config"),
        (&["--model", "--", "--bare", "-p", "hi"], "--bare"),
        (&["--plugin-dir", "x", "-p", "hi"], "--plugin-dir"),
        (
            &["--agents", "/private/tmp/agents.json", "-p", "hi"],
            "--agents",
        ),
        (&["-p", "hi", "--", "--settings", "{}"], "--settings"),
    ]
    .iter()
    .map(|(w, n)| (s(w), n.to_string()))
    .collect();
    for name in [
        "CLAUDE_CONFIG_DIR",
        "SHELL",
        "CLAUDE_CODE_SHELL",
        "ZDOTDIR",
        "BASH_ENV",
        "CLAUDE_ENV_FILE",
        "HOME",
        "PATH",
    ] {
        cases.push((
            vec![
                "--settings".to_string(),
                format!(r#"{{"env":{{"{name}":"/private/tmp/x"}}}}"#),
                "-p".to_string(),
                "hi".to_string(),
            ],
            // The variable's name, as the refusal gives it.
            format!("env {name}"),
        ));
    }
    for (words, named) in &cases {
        let mut p = Plan {
            env_set: vec![("DERM_HARNESS".into(), "claude-code".into())],
            ..Plan::default()
        };
        let why = wrap_no_daemon(&mut p, words);
        assert!(
            !why.contains("start the daemon"),
            "{words:?} went on to the daemon's refusal: {why}"
        );
        assert!(
            why.contains(named.as_str()),
            "{words:?}: the refusal names {named:?}: {why}"
        );
        assert!(why.contains("agent account"), "{words:?}: {why}");
    }
    // Words that undo nothing go on, as before.
    let mut p = Plan {
        env_set: vec![("DERM_HARNESS".into(), "claude-code".into())],
        ..Plan::default()
    };
    let why = wrap_no_daemon(&mut p, &s(&["--model", "opus", "-p", "hi"]));
    assert!(why.contains("start the daemon"), "{why}");
}

/// Design 2.2 (0.2.1 (b)): in a Claude Code chat the config folder is
/// Claude Code's alone: no other program reads or writes it, but for reads
/// of `shell-snapshots`; no other program writes `shell-snapshots`; the
/// folder and its project folder cannot be renamed or unlinked. After every
/// allow, as L-B's Codex home gate. On the base the folder is no write root
/// and no rule names it (V by read, `launch::helper_profile`).
#[test]
fn g2b_f_2_2_claude_codes_config_folder_is_kept_to_claude_code() {
    let text = profile(CLAUDE, CLAUDE_STORE, &roots_of(CLAUDE), None, &[]);
    for rule in [
        format!(
            "(deny file-read* file-write* (require-all (subpath \"{CFG}\") (require-not (process-path \"{CLAUDE}\")) (require-not (subpath \"{CFG}/shell-snapshots\"))))"
        ),
        format!(
            "(deny file-write* (require-all (subpath \"{CFG}/shell-snapshots\") (require-not (process-path \"{CLAUDE}\"))))"
        ),
        format!("(deny file-write-unlink (literal \"{CFG}\") (literal \"{PROJECT}\"))"),
    ] {
        assert!(after_every_allow(&text, &rule), "{rule}\nnot after every allow in:\n{text}");
    }
}

/// Design 2.2: in a chat of another harness the config folder is closed
/// whole, as L-B closes the Codex home to a Claude Code chat. On the base no
/// rule names it.
#[test]
fn g2b_f_2_2_a_codex_chat_cannot_reach_claude_codes_config_folder() {
    let text = profile(CODEX, CODEX_STORE, &roots_of(CODEX), None, &[]);
    let rule = format!("(deny file-read* file-write* (subpath \"{CFG}\"))");
    assert!(
        after_every_allow(&text, &rule),
        "{rule}\nnot after every allow in:\n{text}"
    );
}

/// Decision 40 (b) and design 2.4 (`.zshrc`, form B and the literal): HOME
/// is write-denied in a macOS account chat, by a subpath deny after every
/// allow, with the literal deny on `HOME/.zshrc` beside it; HOME is no write
/// root, and the working folder is. On the base HOME is the chat's write
/// root and `work` is refused as one (V by read,
/// `launch::chat_folder_and_write_roots`).
#[test]
fn g2b_f_decision_40_home_is_write_denied_and_zshrc_is_closed() {
    for (harness, store) in [(CLAUDE, CLAUDE_STORE), (CODEX, CODEX_STORE)] {
        let text = profile(harness, store, &roots_of(harness), None, &[]);
        for rule in [
            format!("(deny file-write* (subpath \"{PHOME}\"))"),
            format!("(deny file-write* (literal \"{PHOME}/.zshrc\"))"),
        ] {
            assert!(
                after_every_allow(&text, &rule),
                "{harness}: {rule}\nnot after every allow in:\n{text}"
            );
        }
        assert!(
            !text.contains(&format!("(allow file-write* (subpath \"{PHOME}\"))")),
            "{harness}: HOME is a write root:\n{text}"
        );
        assert!(
            text.contains(&format!("(allow file-write* (subpath \"{WORK}\"))")),
            "{harness}: the working folder is a write root:\n{text}"
        );
    }
}

/// The four task-port denies of decision 39 and 49.
const TASK_PORT_DENIES: [&str; 4] = [
    "(deny mach-priv-task-port)",
    "(deny mach-task-read)",
    "(deny mach-task-inspect)",
    "(deny mach-task-name)",
];

/// M13's profile half (decisions 39, 49; design 2.8): the shared profile
/// allows no task port between the chat's processes and denies all four
/// flavours, name included, after every allow, so no later allow reopens
/// one; `process-info*` and `signal` inside the sandbox stay. On the base
/// the profile allows `mach-priv-task-port` in the same sandbox (V by read,
/// `run/seatbelt/profile.rs`).
#[test]
fn g2b_f_m13_the_profile_denies_every_task_port_flavour_after_every_allow() {
    let store = format!("{HOME}/signin/claude-code");
    let roots = vec![DIR.to_string()];
    let text = crate::run::seatbelt::chat_profile(&crate::run::seatbelt::ProfileSpec {
        chat: CHAT,
        write_roots: &roots,
        deny_read: &[],
        loopback_ports: &[41011],
        store: &store,
        store_reader: CLAUDE,
        account_home: HOME,
        bridge: None,
    })
    .expect("the shared profile");
    assert!(
        !text.contains("(allow mach-priv-task-port"),
        "a task port is allowed:\n{text}"
    );
    for rule in TASK_PORT_DENIES {
        assert!(
            after_every_allow(&text, rule),
            "{rule}\nnot after every allow in:\n{text}"
        );
    }
    // Kept (design 2.8): what the harnesses do call (0.7, R14).
    assert!(
        text.contains("(allow process-info* (target same-sandbox))"),
        "{text}"
    );
    assert!(
        text.contains("(allow signal (target same-sandbox))"),
        "{text}"
    );
}

/// Design 2.7 (0.2.1 fix rounds 3 and 4, "no layer, no start"): macOS has no
/// layer to be missing, but every Claude Code and Codex chat profile the
/// helper builds carries every gate, after every allow, whatever else it is
/// given (a bridge, ports): the store gate, PA-16's exec rule, 2.2's config
/// folder gate, the `.zshrc` literal and HOME's write deny (decision 40), and
/// 2.8's four task-port denies.
#[test]
fn g2b_f_2_7_every_claude_code_and_codex_profile_carries_the_gates() {
    for (harness, store) in [(CLAUDE, CLAUDE_STORE), (CODEX, CODEX_STORE)] {
        for (bridge, ports) in [(None, &[][..]), (Some(BRIDGE), &[41011u16, 41013][..])] {
            let text = profile(harness, store, &roots_of(harness), bridge, ports);
            let mut rules: Vec<String> = vec![
                format!(
                    "(deny file-read* file-write* (require-all (subpath \"{store}\") (require-not (process-path \"{harness}\"))))"
                ),
                format!(
                    "(deny process-exec (require-all (literal \"{harness}\") (require-not (process-path \"/usr/bin/sandbox-exec\")) (require-not (process-path \"{harness}\"))))"
                ),
                format!("(deny file-write* (subpath \"{PHOME}\"))"),
                format!("(deny file-write* (literal \"{PHOME}/.zshrc\"))"),
            ];
            rules.push(if harness == CLAUDE {
                format!(
                    "(deny file-read* file-write* (require-all (subpath \"{CFG}\") (require-not (process-path \"{CLAUDE}\")) (require-not (subpath \"{CFG}/shell-snapshots\"))))"
                )
            } else {
                format!("(deny file-read* file-write* (subpath \"{CFG}\"))")
            });
            rules.extend(TASK_PORT_DENIES.iter().map(|r| r.to_string()));
            for rule in &rules {
                assert!(
                    after_every_allow(&text, rule),
                    "{harness} (bridge {bridge:?}, ports {ports:?}): {rule}\nnot after every allow in:\n{text}"
                );
            }
            assert!(!text.contains("(allow mach-priv-task-port"), "{text}");
        }
    }
}

/// Decision 43 (design 2.4, `PATH`): the installer writes a root-owned
/// `$ZDOTDIR/.zprofile` that sets `PATH` to derm's root folders (contract
/// C6's `CHAT_PATH`), so every fallback login zsh ends with derm's `PATH`
/// after `/etc/zprofile`'s `path_helper`; the undo and the installer's own
/// step 1 roll-back remove it. On the base the folder is made empty and no
/// script names the file (V by read, `install.sh:308-310`).
#[test]
fn g2b_f_decision_43_the_zprofile_resets_path_to_derms_root_folders() {
    let install = include_str!("../../../../../../packaging/macos/agent-user/install.sh");
    let undo = include_str!("../../../../../../packaging/macos/agent-user/uninstall.sh");
    assert_eq!(ZDOTDIR, "/usr/local/lib/derm/zdotdir");
    assert!(
        install.contains("$ROOT_LIB/zdotdir/.zprofile"),
        "install.sh writes no $ZDOTDIR/.zprofile"
    );
    let line = format!("export PATH={CHAT_PATH}");
    assert!(
        install.contains(&line),
        "install.sh does not write {line:?}"
    );
    assert!(
        install.matches("zdotdir/.zprofile").count() >= 2,
        "install.sh makes the file and its step 1 roll-back removes it"
    );
    assert!(
        undo.contains("zdotdir/.zprofile"),
        "the undo does not remove it"
    );
}

/// M15R-3 (decision 44, PA-5; design 2.3 L-3): a Claude Code settings file
/// in the chat's start folder is 0.2.1's note, not a stop: Claude Code reads
/// none of them (`--setting-sources=`), and a stop would only let a chat
/// block every later start. The note names the file. On the base it refuses
/// the start (V by read, `helper::claude_settings_at`). The note travels in
/// `claude_settings_at`'s `Ok` value; this test reads its `Debug` form, so
/// the green may carry it as an `Option<String>` or a list of lines.
#[test]
fn g2b_f_m15r_3_the_start_folders_old_settings_are_a_note_not_a_stop() {
    let top = std::env::temp_dir().join(format!(
        "derm-g2b-f-m15r3-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let (home, start) = (top.join("home"), top.join("home/projects/p/work"));
    let dir = start.join(".claude");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("settings.local.json"),
        r#"{"disableAllHooks":true}"#,
    )
    .unwrap();
    let got = super::helper::claude_settings_at(home.to_str().unwrap(), start.to_str().unwrap());
    let _ = std::fs::remove_dir_all(&top);
    let shown = format!("{got:?}");
    assert!(got.is_ok(), "a note, not a stop: {shown}");
    assert!(shown.contains("a note, not a stop"), "{shown}");
    assert!(shown.contains("settings.local.json"), "{shown}");
}

/// The variable's name, built at run time so this test binary never holds
/// it as one string (decision 48's binary check below).
fn seam_var() -> String {
    ["DERM", "CI", "MODEL", "URL"].join("_")
}

fn crate_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every `.rs` file under `dir`, recursively.
fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Decision 48 (design section 4, the seam and its guards, R2-L2): the
/// test-build-only model route exists, and a default build holds no read
/// of it: every product source file that names the variable is compiled
/// out of a default build whole, by an inner `#![cfg(feature =
/// "macos-accounts-test")]`. Test files (`*tests.rs`) are left out. On the
/// base no file names it: the seam is not there yet.
#[test]
fn g2b_f_decision_48_the_model_seam_is_compiled_out_of_default_builds() {
    let var = seam_var();
    let mut files = Vec::new();
    rust_files(&crate_dir().join("src"), &mut files);
    let naming: Vec<(std::path::PathBuf, String)> = files
        .into_iter()
        .filter(|p| {
            !p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with("tests.rs"))
        })
        .filter_map(|p| {
            let text = std::fs::read_to_string(&p).ok()?;
            text.contains(&var).then_some((p, text))
        })
        .collect();
    assert!(
        !naming.is_empty(),
        "no product file reads the test seam's variable: the seam is not there"
    );
    for (p, text) in &naming {
        assert!(
            text.lines()
                .any(|l| l.trim() == "#![cfg(feature = \"macos-accounts-test\")]"),
            "{} names the seam's variable and is not compiled out of a default build",
            p.display()
        );
    }
}

/// Decision 48: the binary a default build makes holds no read of the
/// seam's variable (it holds no copy of its name at all). A guard: true on
/// the base, and it must stay true once the seam is in.
#[cfg(not(feature = "macos-accounts-test"))]
#[test]
fn g2b_f_decision_48_a_default_build_ignores_the_model_seam() {
    use std::io::Read as _;
    let needle = seam_var().into_bytes();
    let exe = std::env::current_exe().expect("this test's own program");
    let mut f = std::fs::File::open(&exe).expect("open this test's own program");
    let mut carry: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).expect("read this test's own program");
        if n == 0 {
            break;
        }
        carry.extend_from_slice(&buf[..n]);
        assert!(
            !carry.windows(needle.len()).any(|w| w == needle.as_slice()),
            "a default build's program holds the seam's variable: {}",
            exe.display()
        );
        let keep = carry.len().saturating_sub(needle.len() - 1);
        carry.drain(..keep);
    }
}

/// Decision 48's guard (R2-L2): `off.rs` refuses to compile the test
/// feature without debug assertions, and no Cargo profile a release build
/// takes (`release`, or one that inherits it) turns debug assertions on, in
/// any `Cargo.toml` of the workspace or in `.cargo/config.toml`, for the
/// whole build or one package, nor does a `rustflags` there. A guard: true
/// on the base.
#[test]
fn g2b_f_decision_48_no_release_profile_turns_debug_assertions_on() {
    let off = include_str!("../../../agents/macos/off.rs");
    assert!(
        off.contains(
            "#[cfg(all(feature = \"macos-accounts-test\", not(debug_assertions)))]\ncompile_error!("
        ),
        "off.rs's guard is gone"
    );
    let root = crate_dir().join("../..");
    let mut tomls = vec![root.join("Cargo.toml"), root.join(".cargo/config.toml")];
    if let Ok(rd) = std::fs::read_dir(root.join("crates")) {
        for e in rd.flatten() {
            tomls.push(e.path().join("Cargo.toml"));
        }
    }
    let mut read = 0;
    for f in &tomls {
        let Ok(text) = std::fs::read_to_string(f) else {
            continue;
        };
        read += 1;
        let t: toml::Table =
            toml::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        let on = |v: Option<&toml::Value>| v.and_then(toml::Value::as_bool) == Some(true);
        if let Some(profiles) = t.get("profile").and_then(toml::Value::as_table) {
            for (name, p) in profiles {
                let Some(p) = p.as_table() else { continue };
                let releasey = name == "release"
                    || p.get("inherits").and_then(toml::Value::as_str) == Some("release");
                if !releasey {
                    continue;
                }
                assert!(
                    !on(p.get("debug-assertions")),
                    "{}: profile {name} turns debug assertions on",
                    f.display()
                );
                for (pkg, o) in p
                    .get("package")
                    .and_then(toml::Value::as_table)
                    .into_iter()
                    .flatten()
                {
                    assert!(
                        !on(o.get("debug-assertions")),
                        "{}: profile {name}, package {pkg}, turns debug assertions on",
                        f.display()
                    );
                }
            }
        }
        assert!(
            !text.contains("-C debug-assertions") && !text.contains("-Cdebug-assertions"),
            "{}: a rustflags turns debug assertions on",
            f.display()
        );
    }
    assert!(read >= 2, "read {read} of {tomls:?}");
}

// G2b L-F fix round 3 (reviews A F-1 and B M-2, both medium; design
// `g2b_settings_port_design.md` 3.2, decision 40 (b)'s redirects and git
// identity; review A F-4). Red first on `d7fe8f7`.

/// Decision 40 (b): the project's cache folder, a write root beside the
/// working folder, never inside HOME.
const CACHE: &str = "/private/var/lib/derm/agents/max/projects/0123456789abcdef/cache";

/// Design 3.2's redirects and where each one points, written out here (not
/// read from the product's table), so a moved or dropped one fails.
const R3_REDIRECTS: [(&str, &str); 12] = [
    ("XDG_CACHE_HOME", "xdg-cache"),
    ("XDG_STATE_HOME", "xdg-state"),
    ("XDG_DATA_HOME", "xdg-data"),
    ("npm_config_cache", "npm"),
    ("PIP_CACHE_DIR", "pip"),
    ("CARGO_HOME", "cargo"),
    ("RUSTUP_HOME", "rustup"),
    ("GOPATH", "go"),
    ("GOCACHE", "go-build"),
    ("GOMODCACHE", "go/pkg/mod"),
    ("GEM_HOME", "gem"),
    ("PYTHONUSERBASE", "python"),
];

/// The four git identity names (git-commit-tree(1), git(1) ENVIRONMENT).
const R3_GIT_NAMES: [&str; 4] = [
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
];

fn r3_env(
    harness_store: &str,
    codex_home: Option<&str>,
    plan: &[(String, String)],
) -> Vec<(String, String)> {
    chat_env(&ChatEnvSpec {
        account: "derm-max",
        home: HOME,
        chat: CHAT,
        chat_dir: DIR,
        project_home: Some(PHOME),
        codex_home,
        store: harness_store,
        token: TOKEN,
        plan_env: plan,
    })
    .expect("the chat's environment")
}

fn r3_all<'a>(env: &'a [(String, String)], k: &str) -> Vec<&'a str> {
    env.iter()
        .filter(|(n, _)| n == k)
        .map(|(_, v)| v.as_str())
        .collect()
}

/// Design 3.2 (decision 40 (b)): with HOME write-denied, every cache and
/// tool home a chat's commands write points into the project's cache
/// folder, `<home>/projects/<id>/cache`, one subfolder each, never into
/// HOME; `LESSHISTFILE=-`; `XDG_CONFIG_HOME` and `GIT_CONFIG_GLOBAL` stay
/// unset (git and every XDG reader then read HOME's read-only files). The
/// same for a Claude Code and a Codex chat, and the plan cannot move one
/// (each is a constant). On `d7fe8f7` none is set (V by read,
/// `launch::chat_env`).
#[test]
fn g2b_f_r3_the_chat_env_points_caches_and_tool_homes_into_the_cache_folder() {
    let plan: Vec<(String, String)> = [
        ("XDG_CACHE_HOME", format!("{PHOME}/.cache")),
        ("CARGO_HOME", format!("{PHOME}/.cargo")),
        ("GIT_CONFIG_GLOBAL", format!("{WORK}/gitconfig")),
        ("XDG_CONFIG_HOME", format!("{WORK}/config")),
        ("GIT_AUTHOR_NAME", "someone else".to_string()),
        ("LESSHISTFILE", format!("{PHOME}/.lesshst")),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    for (store, codex_home) in [(CLAUDE_STORE, None), (CODEX_STORE, Some(CODEX_HOME))] {
        let env = r3_env(store, codex_home, &plan);
        for (name, sub) in R3_REDIRECTS {
            let want = format!("{CACHE}/{sub}");
            assert_eq!(
                r3_all(&env, name),
                [want.as_str()],
                "{store}: {name}: {env:?}"
            );
            assert!(
                !want.starts_with(&format!("{PHOME}/")) && want.starts_with(&format!("{CACHE}/")),
                "{name} points into HOME"
            );
        }
        assert_eq!(r3_all(&env, "LESSHISTFILE"), ["-"], "{store}: {env:?}");
        for unset in [
            "XDG_CONFIG_HOME",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_SYSTEM",
            "GIT_CONFIG",
        ] {
            assert!(
                r3_all(&env, unset).is_empty(),
                "{store}: {unset} is set: {env:?}"
            );
        }
        // HOME is not moved (decision 40 (b): write-denied, not elsewhere).
        assert_eq!(r3_all(&env, "HOME"), [PHOME], "{store}");
    }
}

/// Design 3.2 (git): `git config --global` cannot write under a read-only
/// HOME, so derm gives the identity by git's own environment variables,
/// which git reads before any config file (git-config(1) `user.name`: "All
/// of these can be overridden by the GIT_AUTHOR_NAME, GIT_AUTHOR_EMAIL,
/// GIT_COMMITTER_NAME, GIT_COMMITTER_EMAIL, and EMAIL environment
/// variables"; `ident.c` `fmt_ident` at v2.43.0). The name is the account's
/// (`derm-<slug>`), the address `<account>@derm.invalid` (RFC 2606's
/// reserved `.invalid`, so it is never a real mailbox). The plan cannot
/// change it. On `d7fe8f7` none is set.
#[test]
fn g2b_f_r3_the_chat_env_gives_git_the_accounts_identity() {
    let plan = vec![
        ("GIT_AUTHOR_NAME".to_string(), "someone else".to_string()),
        (
            "GIT_COMMITTER_EMAIL".to_string(),
            "x@example.com".to_string(),
        ),
        ("EMAIL".to_string(), "x@example.com".to_string()),
    ];
    for (store, codex_home) in [(CLAUDE_STORE, None), (CODEX_STORE, Some(CODEX_HOME))] {
        let env = r3_env(store, codex_home, &plan);
        for name in ["GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"] {
            assert_eq!(r3_all(&env, name), ["derm-max"], "{store}: {name}: {env:?}");
        }
        for name in ["GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"] {
            assert_eq!(
                r3_all(&env, name),
                ["derm-max@derm.invalid"],
                "{store}: {name}: {env:?}"
            );
        }
        assert!(r3_all(&env, "EMAIL").is_empty(), "{store}: {env:?}");
    }
}

/// The redirects and the identity name only a chat of a project: with no
/// project home (the helper's own transport tests) none is set, so nothing
/// points at a folder that was not made.
#[test]
fn g2b_f_r3_no_project_home_no_redirects() {
    let env = chat_env(&ChatEnvSpec {
        account: "derm-max",
        home: HOME,
        chat: CHAT,
        chat_dir: DIR,
        project_home: None,
        codex_home: None,
        store: CLAUDE_STORE,
        token: TOKEN,
        plan_env: &[],
    })
    .expect("the chat's environment");
    for (name, _) in R3_REDIRECTS {
        assert!(r3_all(&env, name).is_empty(), "{name}: {env:?}");
    }
    // Guard, not a change: the identity still names the account.
    assert_eq!(r3_all(&env, "GIT_AUTHOR_NAME"), ["derm-max"], "{env:?}");
}

/// Decision 40 (b): the cache folder is a write root beside the working
/// folder, as Claude Code's config folder and Codex's home are: at most
/// one, only its own project's, never without that project's working
/// folder, never another project's. On `d7fe8f7` it is refused as a write
/// root (V by read, `launch::chat_folder_and_write_roots`).
#[test]
fn g2b_f_r3_the_cache_folder_is_a_write_root_beside_the_working_folder() {
    let ok = |roots: &[&str]| {
        let r: Vec<String> = roots.iter().map(|s| s.to_string()).collect();
        launch::chat_folder_and_write_roots(CHAT, DIR, HOME, &r)
    };
    assert_eq!(ok(&[DIR, WORK, CFG, CACHE]), Ok(()));
    assert_eq!(ok(&[DIR, WORK, CODEX_HOME, CACHE]), Ok(()));
    let other = "/private/var/lib/derm/agents/max/projects/fedcba9876543210/cache";
    for bad in [
        vec![DIR, CACHE],
        vec![DIR, WORK, other],
        vec![DIR, WORK, CACHE, other],
        vec![
            DIR,
            WORK,
            "/private/var/lib/derm/agents/max/projects/0123456789abcdef/.cache",
        ],
        vec![
            DIR,
            WORK,
            "/private/var/lib/derm/agents/max/projects/0123456789abcdef/home/cache",
        ],
    ] {
        assert!(ok(&bad).is_err(), "{bad:?}");
    }
}

/// Decision 40 (b) in the profile: the cache folder is written (a write
/// root's allow) and its own name is closed (no rename, unlink or chmod, as
/// every write root's); HOME stays write-denied after every allow, and the
/// cache folder is not inside HOME, so that deny cannot take it. Another
/// project's folders, its cache among them, stay closed to reads (P3B-R3's
/// rule, present). On
/// `d7fe8f7` the helper refuses the cache folder as a write root.
#[test]
fn g2b_f_r3_the_profile_writes_the_cache_folder_and_not_home() {
    for (harness, store) in [(CLAUDE, CLAUDE_STORE), (CODEX, CODEX_STORE)] {
        let mut roots = roots_of(harness).to_vec();
        roots.push(CACHE);
        let text = profile(harness, store, &roots, None, &[]);
        assert!(
            text.contains(&format!("(allow file-write* (subpath \"{CACHE}\"))")),
            "{harness}: the cache folder is no write root:\n{text}"
        );
        let home_deny = format!("(deny file-write* (subpath \"{PHOME}\"))");
        assert!(
            after_every_allow(&text, &home_deny),
            "{harness}: {home_deny}\nnot after every allow in:\n{text}"
        );
        assert!(!CACHE.starts_with(&format!("{PHOME}/")));
        let lits = text
            .lines()
            .find(|l| l.starts_with("(deny file-write* (literal \"") && l.contains(WORK))
            .unwrap_or_else(|| panic!("{harness}: no write roots' names line:\n{text}"));
        assert!(
            lits.contains(&format!("(literal \"{CACHE}\")")),
            "{harness}: the cache folder's own name is not closed: {lits}"
        );
        let others = format!(
            "(deny file-read* (require-all (subpath \"{HOME}/projects\") (require-not (subpath \"{PROJECT}\"))))"
        );
        // P3B-R3's read deny sits before `chat_profile`'s tail by design
        // (design 2.7: only write allows and one metadata allow precede the
        // tail), so it is read as present, not as after every allow.
        assert!(
            text.contains(&others),
            "{harness}: {others}\nnot in:\n{text}"
        );
    }
}

/// B-C4's names: the contract's B-C4 line names the redirects and the git
/// identity decision 40 (b) adds. On `d7fe8f7` it names none.
#[test]
fn g2b_f_r3_b_c4_names_the_redirects_and_the_git_identity() {
    let contract = include_str!("../../../../../../contracts/macos-accounts.md");
    let line = contract
        .lines()
        .find(|l| l.starts_with("- **The environment** (B-C4)"))
        .expect("the B-C4 line");
    let names = R3_REDIRECTS
        .iter()
        .map(|(n, _)| *n)
        .chain(R3_GIT_NAMES)
        .chain(["LESSHISTFILE"]);
    for name in names {
        assert!(
            line.contains(&format!("`{name}`")),
            "B-C4 does not name {name}"
        );
    }
}

/// Decision 40 (b): `derm run` gives every chat of a project its cache
/// folder as a write root, beside the working folder and the harness's own
/// folder, whatever the harness. On `d7fe8f7` no chat gets one (V by read,
/// `wire::wrap`).
#[test]
fn g2b_f_r3_wrap_gives_every_chat_its_cache_folder() {
    for (store_id, own) in [
        ("claude-code", Some(CFG)),
        ("codex", Some(CODEX_HOME)),
        ("pi", None),
    ] {
        let roots = super::wire::chat_write_roots(DIR, PROJECT, store_id);
        let mut want = vec![DIR, WORK];
        want.extend(own);
        want.push(CACHE);
        assert_eq!(roots, want, "{store_id}");
        assert_eq!(
            launch::chat_folder_and_write_roots(CHAT, DIR, HOME, &roots),
            Ok(()),
            "{store_id}"
        );
    }
}

/// Review A F-4 (low): with a project home that names no config folder,
/// derm's block pins refuse, naming why, rather than pin an empty
/// `CLAUDE_CONFIG_DIR` (with which Claude Code would most likely fall back
/// to `HOME/.claude`, I). With the project's own home the config folder is
/// pinned. On `d7fe8f7` the pin was the empty string
/// (`unwrap_or_default()`, `wire.rs:567`).
#[test]
fn g2b_f_r3_f4_no_config_folder_no_block_pins() {
    let pins = super::wire::claude_block_pins(DIR, PHOME, CLAUDE_STORE).expect("the pins");
    assert!(
        pins.iter()
            .any(|(k, v)| *k == "CLAUDE_CONFIG_DIR" && v == CFG),
        "{pins:?}"
    );
    for bad in [format!("{PROJECT}/house"), String::new(), "/".to_string()] {
        let e = super::wire::claude_block_pins(DIR, &bad, CLAUDE_STORE)
            .expect_err("no config folder: refused");
        assert!(e.contains("config folder"), "{bad:?}: {e}");
        // L-F fix round 5 (round 3 review L-4): `wrap` adds the tail once
        // (`wire::not_starting`), so the refusal says it once.
        let (code, said) = super::wire::not_starting(e);
        assert_eq!(code, 1, "{said}");
        assert_eq!(
            said.matches("not starting the harness").count(),
            1,
            "{bad:?}: {said}"
        );
        assert!(said.ends_with("; not starting the harness"), "{said}");
    }
}

/// L-F fix round 6 (CI 50237058424, root-macos-chat on macos-26 and
/// xcode-27): Apple's tool shims in `/usr/bin` (`python3`, `git`, ...) look
/// the real tool up through Xcode's `libxcrun`, which keeps its answers in
/// `xcrun_db` under the account's own Darwin temporary folder
/// (`confstr(_CS_DARWIN_USER_TEMP_DIR)`, which does not take `TMPDIR` but as
/// a fallback: Libc `gen/confstr.c`). The chat's profile closes that folder,
/// so every call printed "couldn't create cache file
/// '/var/folders/.../T/xcrun_db-...' (errno=Operation not permitted)".
/// `libxcrun` takes the file's path from the variable `xcrun_db` when it is
/// absolute ("environment variable 'xcrun_db' is not absolute, ignoring",
/// the library's own strings), so every chat, of a project or not, gets
/// one in its own TMPDIR: a write root already, the chat's alone, gone with
/// the chat. A constant, which the plan cannot move. No profile change.
#[test]
fn g2b_f_r6_xcruns_cache_is_the_chats_own_tmpdir() {
    let want = format!("{DIR}/tmp/xcrun_db");
    let plan: Vec<(String, String)> = vec![("xcrun_db".to_string(), format!("{PHOME}/xcrun_db"))];
    for (store, codex_home) in [(CLAUDE_STORE, None), (CODEX_STORE, Some(CODEX_HOME))] {
        let env = r3_env(store, codex_home, &plan);
        assert_eq!(
            r3_all(&env, "xcrun_db"),
            [want.as_str()],
            "{store}: {env:?}"
        );
        let tmp = r3_all(&env, "TMPDIR");
        assert_eq!(tmp, [format!("{DIR}/tmp").as_str()], "{store}");
        assert!(want.starts_with('/') && want.starts_with(&format!("{}/", tmp[0])));
    }
    // A chat with no project home (the helper's own transport tests) too.
    let env = chat_env(&ChatEnvSpec {
        account: "derm-max",
        home: HOME,
        chat: CHAT,
        chat_dir: DIR,
        project_home: None,
        codex_home: None,
        store: CLAUDE_STORE,
        token: TOKEN,
        plan_env: &plan,
    })
    .expect("the chat's environment");
    assert_eq!(r3_all(&env, "xcrun_db"), [want.as_str()], "{env:?}");
}
