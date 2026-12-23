//! macOS agent accounts' red tests inside derm-cli (the B base;
//! `plans/parallel/acctB_base.md`, "One red test per lane"; note CH 9.6,
//! CHK-6; revised for RCHK-1 to RCHK-5, `acctB_base.md` "Revise 2", and for
//! RCHK2-1 to RCHK2-3, "Revise 3"; for Tony's call B-C4, "Revise 4"; for
//! call C9 (a), RCHK4-1, "Revise 5"; for RCHK5-1, "Revise 6"; and for
//! RCHK6-1 to RCHK6-4, "Revise 7").
//! The base `#[ignore]`d each with its owner and the reason it failed;
//! the B integration (`integration/acct-p4`, request R-3) dropped every
//! `ignore` whose test passes, so CI runs them (the macOS-only ones in
//! `rust-macos`, as the runner's own non-root user). Three root tests keep
//! their `ignore` and run in CI's root step (`sudo -n ... -- --ignored
//! --exact`, `.github/workflows/ci.yml`), and `b1_role` is a child process,
//! never a test of its own. Each test calls only the functions the base
//! declared (`run/seatbelt/`, `run/user/macos/`, `agents/macos/install/`).
//! No lane edits this file (`scripts/lane-ownership.json`, `noLane`).
//!
//! The collector's red test is `macos/activity-collector/tests/contracts_acctb.rs`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::agents::macos::install::{self, Os, Probes, Verdict};
use crate::run::seatbelt::{chat_profile, ProfileSpec};
use crate::run::user::anchor::trusted_path;
use crate::run::user::macos::{
    account_idle, account_project_verdict, chat_env, keychain_verdict, launch_argv,
    leftover_verdict, ChatEnvSpec, KeychainProbe, LaunchSpec,
};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(name: &str) -> Scratch {
    let p = std::env::temp_dir().join(format!("dacctb-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    // The trust check compares real paths (rules case 111).
    Scratch(std::fs::canonicalize(&p).unwrap())
}

fn me() -> u32 {
    derm_core::platform::effective_user()
}

/// `<root>/private/etc/derm/agents.json`, every part the test's, folders
/// 0755, the file 0644, and `<root>/etc` a link to `private/etc` as on macOS.
fn macos_shaped_tree(root: &Path) -> PathBuf {
    let file = root.join("private/etc/derm/agents.json");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    for p in [
        root.join("private"),
        root.join("private/etc"),
        root.join("private/etc/derm"),
    ] {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(&file, "{}").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::os::unix::fs::symlink("private/etc", root.join("etc")).unwrap();
    file
}

// ---------- shared (the base's): contract C1 ----------

#[test]
fn c1_the_macos_registry_path_has_no_link_from_the_root() {
    let s = scratch("c1");
    let file = macos_shaped_tree(&s.0);

    // The reader's check refuses the path through the link, as it would
    // `/etc/derm/agents.json` on macOS (`anchor.rs:169-182`), and takes the
    // real path. Both halves pass on the base: they pin the cause.
    let through_link = s.0.join("etc/derm/agents.json");
    let err = trusted_path(&through_link, &s.0, me()).unwrap_err();
    assert!(err.contains("is a link"), "{err}");
    assert_eq!(trusted_path(&file, &s.0, me()), Ok(()));

    // On a Mac the real `/etc` is that link.
    #[cfg(target_os = "macos")]
    {
        let err = trusted_path(Path::new("/etc/derm/agents.json"), Path::new("/"), 0).unwrap_err();
        assert!(err.contains("/etc is a link"), "{err}");
    }

    // The red half: the path derm uses on each system.
    assert_eq!(install::agents_path(Os::Linux), "/etc/derm/agents.json");
    assert_eq!(
        install::agents_path(Os::MacOs),
        "/private/etc/derm/agents.json",
        "contract C1: the macOS path has no link from /"
    );
}

// ---------- shared (the base's): contract C3 ----------

#[test]
fn c3_the_macos_home_is_the_linux_shape_by_its_real_path() {
    // Tony's call C-2 (b) (`parallel_build_accounts.md` 8.11): the Linux
    // shape, by its real path on macOS (`/var` is a link, rules case 111).
    assert_eq!(
        install::agent_home(Os::Linux, "max"),
        "/var/lib/derm/agents/max"
    );
    assert_eq!(
        install::agent_home(Os::MacOs, "max"),
        "/private/var/lib/derm/agents/max",
        "contract C3: the macOS home has no link from /"
    );
}

// ---------- lane B1: contracts C2, C5, C7 and C10 ----------

/// The examples' paths: Tony's C-2 (b) home, a chat's own folder in it, the
/// store (C10) and the root-owned copies (C6).
const HOME: &str = "/private/var/lib/derm/agents/max";
const CHAT: &str = "c0ffee";
const CHAT_DIR: &str = "/private/var/lib/derm/agents/max/chats/c0ffee";
const OTHER_CHAT_DIR: &str = "/private/var/lib/derm/agents/max/chats/beef";
const STORE: &str = "/private/var/lib/derm/agents/max/signin/claude-code";
const HELPER: &str = "/usr/local/lib/derm/bin/derm-macos-account";
const HARNESS: &str = "/usr/local/lib/derm/harness/claude-code/claude";

fn launch_spec(args: &[String]) -> LaunchSpec<'_> {
    LaunchSpec {
        account: "derm-max",
        home: HOME,
        chat: CHAT,
        chat_dir: CHAT_DIR,
        helper: HELPER,
        harness: HARNESS,
        harness_args: args,
        profile: crate::run::user::macos::ProfileArgs::default(),
    }
}

#[test]
fn b1_the_macos_launch_is_a_root_step_by_absolute_root_paths() {
    let args = vec!["-p".to_string(), "hello".to_string()];
    let spec = launch_spec(&args);
    let argv = launch_argv(&spec).expect("contract C5: the launch argv");

    // `/usr/bin/sudo -n -- <helper>`: a root step that never asks for a
    // password (CHK-4: only root makes the new security session; B0 step
    // 15c: a plain `sudo -u` start ran a job as the person). Sudo never
    // drops to the account here, the helper does, so the earlier clause
    // "`-H` where sudo drops" is replaced by this exact prefix (RCHK-2).
    let head: Vec<&str> = argv.iter().take(4).map(String::as_str).collect();
    assert_eq!(head, ["/usr/bin/sudo", "-n", "--", HELPER], "{argv:?}");
    // The account, the chat, its folder and the harness, as arguments the
    // helper checks; the harness by its absolute root-owned path.
    for want in [spec.account, spec.chat, spec.chat_dir, spec.harness] {
        assert!(argv.iter().any(|a| a == want), "{want:?} not in {argv:?}");
    }
    // Nothing from the person's own installs or a PATH lookup (C6).
    for a in &argv {
        for bad in ["/opt/homebrew", "/.npm-global", "/usr/bin/env", "#!"] {
            assert!(!a.contains(bad), "{a:?} names {bad:?}");
        }
    }
}

/// A `NAME=value` word: what sudo 1.9.17p2 takes as a variable when it
/// comes before the command and before `--` (`src/parse_args.c:282, 524-531`:
/// `!got_end_of_args && is_envar`).
fn is_assignment(a: &str) -> bool {
    match a.split_once('=') {
        Some((n, _)) => {
            !n.is_empty()
                && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !n.starts_with(|c: char| c.is_ascii_digit())
        }
        None => false,
    }
}

/// The tap's argv for every preset row whose route rides in a Codex `-c`
/// flag (`derm-tap/src/launch.rs:96-118`), built by derm's own tap code
/// with `route` (Revise 3, RCHK2-2: these flags follow the program, as on
/// Linux, `run/user/mod.rs:811-815` at `91e3a47`).
fn tap_codex_args(route: &str) -> Vec<Vec<String>> {
    let table: serde_json::Value =
        serde_json::from_str(crate::connect::presets::table_json()).expect("preset table");
    ["harnesses", "planned"]
        .iter()
        .filter_map(|l| table.get(*l).and_then(serde_json::Value::as_array))
        .flatten()
        .filter_map(|row| row.get("tap").filter(|t| !t.is_null()))
        .filter_map(|tap| derm_tap::launch::launch(tap, "http://127.0.0.1:4000", route).ok())
        .filter(|l| !l.args.is_empty())
        .map(|l| l.args)
        .collect()
}

#[test]
fn b1_the_macos_launch_passes_no_environment_through_sudo() {
    // RCHK-2: the rule is `<person> ALL=(root) NOPASSWD: <helper>` without
    // `SETENV` (B0 step 14: a `SETENV` root rule hands the person's PATH,
    // BASH_ENV and PYTHONPATH to root). Sudo 1.9.17p2 then refuses any
    // `--preserve-env=<name>` outside `env_keep` (`sudoers.c:604-615`), so
    // the line carries none, and no `-E`, no `-u`, no `-i`/`-s` shell.
    //
    // Revise 3 (RCHK2-2): sudo reads a `NAME=value` word as a variable only
    // before the command and before `--` (`parse_args.c:282, 524-531`), so
    // the ban on such words holds for sudo's part of the line; after `--`
    // they are the helper's and the harness's arguments, where the tap's
    // Codex `-c key=value` flags belong. There the line must carry no
    // per-chat secret's value (RCHK-1: argv is readable by every chat of
    // the account, B0 step 6). The earlier clause "no `NAME=value` anywhere"
    // passed only because no test gave the tap's flags; it is replaced, not
    // dropped (the record is `acctB_base.md`, Revise 3).
    let route = "0123456789abcdef0123456789abcdef";
    let codex = tap_codex_args(route);
    assert!(!codex.is_empty(), "no preset row routes by a Codex flag");
    let mut cases = vec![vec!["-p".to_string(), "hello".to_string()]];
    cases.extend(codex.iter().cloned());
    for args in &cases {
        let argv = launch_argv(&launch_spec(args)).expect("contract C5: the launch argv");
        let end = argv
            .iter()
            .position(|a| a == "--")
            .expect("a `--` before the helper");
        for o in &argv[1..end] {
            assert!(o.starts_with('-'), "sudo option {o:?}");
            assert!(!is_assignment(o), "{o:?}: sudo would set a variable");
            assert!(!o.starts_with("--preserve-env"), "{o:?}");
            assert!(!o.starts_with("--"), "{o:?}");
            for flag in ['E', 'u', 'i', 's', 'H'] {
                assert!(!o.contains(flag), "sudo option {o:?} has -{flag}");
            }
        }
        for a in &argv {
            assert!(a != "-E" && !a.starts_with("--preserve-env"), "{a:?}");
        }
        // After `--`: the harness's own arguments reach it as given, after
        // the program (the tap's flags included).
        let after = &argv[end + 1..];
        let h = after
            .iter()
            .position(|a| a == HARNESS)
            .expect("the harness after `--`");
        for a in args {
            assert!(
                after[h + 1..].contains(a),
                "{a:?} not after the harness: {argv:?}"
            );
        }
        // No per-chat secret's value on the line: the route the tap was
        // given (its flags name `DERM_TAP_ROUTE`, not the value), a proxy
        // URL with a user part, or an assignment to a variable that holds
        // one (contract C5, "Every variable a macOS account chat gets").
        for a in &argv {
            assert!(!a.contains(route), "{a:?} carries the chat's route");
            assert!(
                !(a.contains("://") && a.contains('@')),
                "{a:?} carries a proxy credential"
            );
            if let Some((n, _)) = a.split_once('=') {
                for secret in [
                    "DERM_CHAT_TOKEN",
                    "DERM_TAP_ROUTE",
                    "ANTHROPIC_BASE_URL",
                    "HTTPS_PROXY",
                    "https_proxy",
                    "HTTP_PROXY",
                    "http_proxy",
                    "ALL_PROXY",
                    "all_proxy",
                ] {
                    assert_ne!(n, secret, "{a:?} sets {secret} on argv");
                }
            }
        }
    }
}

// Call B-C4 (Tony, 5 Dec 2026, 16:15 UTC: "(d) with (a)'s start line and (c)
// at M1"; `acctB_base.md`, Calls for Tony and Revise 4). The chat-environment
// test Revise 3 kept blocked is replaced, as the call's recommendation
// lists, by (i) the allowlist, (ii) no chat token or subscription token by
// value, (iii) (d)'s start check and (iv) (c)'s profile test. Every
// assertion of the old test is kept in (i) and (ii); only its closed list of
// eleven names is widened to the names below.

/// Every variable a macOS account chat may get (contract C5 as Revise 4
/// settles it). Revise 3's table (`acctB_base.md`, Revise 3 section 1),
/// then what Revise 4 found in derm's own code at `91e3a47` (V by read):
/// derm's own non-secret marks (`run/plan.rs:27-39`) and Claude Code's
/// non-secret OTLP export (`derm-daemon/src/otel_receiver/harness_env.rs:98-120`;
/// the shared OTLP port is in C7's list). Never on it: `DERM_CHAT_TOKEN`
/// and the OTLP header variables (`harness_env.rs:125-130, 192-198`), which
/// carry the chat token by value; `DERM_GATEWAY_URL` (a URL the person
/// gives, `plan.rs:778-783`; whether it can hold a credential is NF here).
const B_C4_NAMES: [&str; 61] = [
    // Constants and checked arguments (C5; B0 R5).
    "HOME",
    "USER",
    "LOGNAME",
    "PATH",
    "SHELL",
    // G2b PA-4 (Tony's lock of 14 Dec; changed list, recorded): zsh's
    // start-up folder, an empty folder of root's.
    "ZDOTDIR",
    "TMPDIR",
    // Item 3's review Q1 (changed list, recorded): Claude Code's own
    // temporary folder, the chat's TMPDIR.
    "CLAUDE_CODE_TMPDIR",
    // L-F fix round 6 (changed list, recorded, 60 to 61): libxcrun's lookup
    // cache, a file in the chat's TMPDIR, for Apple's /usr/bin tool shims.
    "xcrun_db",
    "LANG",
    "TERM",
    "DERM_CHAT_ID",
    "DERM_CHAT_TOKEN_FILE",
    "CLAUDE_SECURESTORAGE_CONFIG_DIR",
    // G2b L-F (contract v4, decisions 38 and 42; design
    // `g2b_settings_port_design.md` 2.2 and 2.4; changed list, recorded):
    // a Claude Code chat's config folder and its shell, both constants.
    "CLAUDE_CONFIG_DIR",
    "CLAUDE_CODE_SHELL",
    // G2b L-F fix round 3 (decision 40 (b); design 3.2; reviews A F-1 and B
    // M-2; changed list, recorded, 43 to 60 names): with HOME write-denied,
    // a chat of a project's caches and tool homes, each a subfolder of its
    // cache folder `<home>/projects/<id>/cache` (`launch::CACHE_REDIRECTS`),
    // less's history off, and git's identity, the account's, by git's own
    // variables. All constants.
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "XDG_DATA_HOME",
    "npm_config_cache",
    "PIP_CACHE_DIR",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "GOPATH",
    "GOCACHE",
    "GOMODCACHE",
    "GEM_HOME",
    "PYTHONUSERBASE",
    "LESSHISTFILE",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
    // Project tools (`run/user/project.rs:26-33`).
    "DERM_DAEMON_SOCKET",
    // The proxy: derm-egress's or the sign-in tunnel's URL with its
    // credential (`secret/chain.rs:29-36`, `run/user/chat.rs:757-768`).
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
    // Trust (`secret/chain.rs:38-44`).
    "NODE_USE_ENV_PROXY",
    "NODE_EXTRA_CA_CERTS",
    "SSL_CERT_FILE",
    "CODEX_CA_CERTIFICATE",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    // The tap's route (`derm-tap/src/launch.rs:84-118`; the tap table's
    // rows: Claude Code `ANTHROPIC_BASE_URL`, Codex `DERM_TAP_ROUTE`, Pi
    // untapped, `via: none`).
    "ANTHROPIC_BASE_URL",
    "DERM_TAP_ROUTE",
    // Revise 4: derm's own marks (`run/plan.rs:27-39`).
    "DERM_HARNESS",
    "DERM_BOUNDARY",
    "DERM_FULL_ACCESS",
    "DERM_ASKS",
    "DERM_OTLP_ENDPOINT",
    // Revise 4: Claude Code's OTLP export, its token by `otelHeadersHelper`
    // only (`otel_receiver/mod.rs:1533-1553`).
    "CLAUDE_CODE_ENABLE_TELEMETRY",
    "OTEL_LOGS_EXPORTER",
    "OTEL_EXPORTER_OTLP_PROTOCOL",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_LOGS_EXPORT_INTERVAL",
    "OTEL_LOG_TOOL_DETAILS",
    "OTEL_LOG_USER_PROMPTS",
];

/// A chat token's shape (`derm_core::token`: 64 hex), a dummy.
const TOKEN: &str = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00";
const ROUTE: &str = "0123456789abcdef0123456789abcdef";

/// What `derm run`'s plan would hand the helper for a tapped, brokered
/// Claude Code chat: a value for every name of `B_C4_NAMES` derm sets
/// (dummies), the variables that carry the token (dropped), and what the
/// person's session would carry (dropped, or overridden by the constants).
fn plan_env() -> Vec<(String, String)> {
    let proxy = "http://derm:8f0c1d2e3a4b5c6d7e8f90a1b2c3d4e5@127.0.0.1:41011";
    let trust = "/private/var/lib/derm/agents/max/chats/c0ffee/trust";
    let mut v: Vec<(&str, String)> = vec![
        ("DERM_CHAT_TOKEN", TOKEN.into()),
        ("DERM_CHAT_ID", CHAT.into()),
        (
            "DERM_DAEMON_SOCKET",
            "/private/var/run/derm/daemon.sock".into(),
        ),
        ("DERM_HARNESS", "claude-code".into()),
        ("DERM_BOUNDARY", "none".into()),
        ("DERM_OTLP_ENDPOINT", "http://127.0.0.1:41014".into()),
        ("HTTPS_PROXY", proxy.into()),
        ("https_proxy", proxy.into()),
        ("NO_PROXY", "localhost,127.0.0.1,::1".into()),
        ("no_proxy", "localhost,127.0.0.1,::1".into()),
        ("NODE_USE_ENV_PROXY", "1".into()),
        ("NODE_EXTRA_CA_CERTS", format!("{trust}/derm-ca.pem")),
        ("SSL_CERT_FILE", format!("{trust}/bundle.pem")),
        (
            "ANTHROPIC_BASE_URL",
            format!("http://127.0.0.1:41013/r/{ROUTE}/anthropic"),
        ),
        ("CLAUDE_CODE_ENABLE_TELEMETRY", "1".into()),
        (
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            "http://127.0.0.1:41014".into(),
        ),
        // The token by value: never kept.
        (
            "OTEL_EXPORTER_OTLP_HEADERS",
            format!("x-derm-token={TOKEN}"),
        ),
        (
            "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
            format!("x-derm-token={TOKEN}"),
        ),
        // The person's: never kept, and never over the constants.
        ("HOME", "/Users/tonyg".into()),
        (
            "PATH",
            "/opt/homebrew/bin:/Users/tonyg/.npm-global/bin".into(),
        ),
        ("BASH_ENV", "/Users/tonyg/.bashrc".into()),
        ("DYLD_INSERT_LIBRARIES", "/private/tmp/x.dylib".into()),
        ("SSH_AUTH_SOCK", "/private/tmp/ssh-x/agent.1".into()),
    ];
    v.sort_by_key(|(n, _)| *n);
    v.into_iter().map(|(n, x)| (n.to_string(), x)).collect()
}

fn env_spec<'a>(plan: &'a [(String, String)]) -> ChatEnvSpec<'a> {
    ChatEnvSpec {
        account: "derm-max",
        home: HOME,
        chat: CHAT,
        chat_dir: CHAT_DIR,
        project_home: None,
        codex_home: None,
        store: STORE,
        token: TOKEN,
        plan_env: plan,
    }
}

#[test]
fn b1_the_chat_environment_keeps_only_the_b_c4_names() {
    // (i) The chat gets the names of B-C4's table and nothing else; the
    // values derm's plan set for those names reach it (as Linux's
    // `the_taps_launch_variables_reach_the_agents_user`, `run/user/mod.rs:783-822`,
    // holds: else `run.start` says tapped while the chat runs untapped);
    // the constants are the account's, whatever the plan carried.
    let plan = plan_env();
    let env = chat_env(&env_spec(&plan)).expect("contract C5: the chat's environment");
    let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());

    assert_eq!(get("HOME"), Some(HOME));
    assert_eq!(get("USER"), Some("derm-max"));
    assert_eq!(get("LOGNAME"), Some("derm-max"));
    // Root-owned folders only on PATH (C6; Apple's sudo keeps the person's
    // PATH, Recheck section 3, so the helper sets its own).
    let path = get("PATH").expect("PATH");
    for p in path.split(':') {
        assert!(
            p.starts_with("/usr/local/lib/derm/")
                || ["/usr/bin", "/bin", "/usr/sbin", "/sbin"].contains(&p),
            "PATH entry {p:?}"
        );
    }
    let f = get("DERM_CHAT_TOKEN_FILE").expect("DERM_CHAT_TOKEN_FILE");
    assert!(f.starts_with(&format!("{CHAT_DIR}/")), "{f}");
    assert_eq!(get("CLAUDE_SECURESTORAGE_CONFIG_DIR"), Some(STORE));
    assert_eq!(get("DERM_CHAT_ID"), Some(CHAT));
    // What the plan set for a B-C4 name reaches the harness as set.
    for (n, v) in &plan {
        if B_C4_NAMES.contains(&n.as_str())
            && !["HOME", "USER", "LOGNAME", "PATH", "DERM_CHAT_TOKEN_FILE"].contains(&n.as_str())
        {
            assert_eq!(get(n), Some(v.as_str()), "{n} did not reach the chat");
        }
    }
    // Only these names; nothing the person's session would carry.
    for (n, v) in &env {
        assert!(
            B_C4_NAMES.contains(&n.as_str()),
            "{n} is not a chat variable"
        );
        for bad in ["/Users/", "/opt/homebrew", ".npm-global"] {
            assert!(!v.contains(bad), "{n}={v:?} names {bad:?}");
        }
    }
    // One value per name.
    let mut names: Vec<&str> = env.iter().map(|(n, _)| n.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), env.len(), "a name twice: {env:?}");
}

/// G2b L-F fix round 3 (decision 40 (b), design 3.2; changed list,
/// recorded): a chat of a project, as `derm run` starts every one, keeps
/// only B-C4's names too, the redirects and the git identity among them;
/// (i) above runs with no project home, where none of those is set.
#[test]
fn b1_a_project_chats_environment_keeps_only_the_b_c4_names() {
    let plan = plan_env();
    let ph = format!("{HOME}/projects/0123456789abcdef/home");
    let mut spec = env_spec(&plan);
    spec.project_home = Some(&ph);
    let env = chat_env(&spec).expect("contract C5: a project chat's environment");
    for (n, _) in &env {
        assert!(
            B_C4_NAMES.contains(&n.as_str()),
            "{n} is not a chat variable"
        );
    }
    for n in ["XDG_CACHE_HOME", "GIT_AUTHOR_NAME", "LESSHISTFILE"] {
        assert!(env.iter().any(|(k, _)| k == n), "{n} is not set: {env:?}");
    }
}

#[test]
fn b1_the_chat_environment_carries_no_chat_token_or_subscription_token_by_value() {
    // (ii) The chat token goes by its file only (RCHK-1; case 156: a
    // sibling that holds it acts in that chat), and the subscription's
    // token never reaches an account chat (case 286,
    // `acct_rules_fold.md:30`). The plan's `DERM_CHAT_TOKEN` and the OTLP
    // header variables, which carry the token by value, are dropped.
    let plan = plan_env();
    let env = chat_env(&env_spec(&plan)).expect("contract C5: the chat's environment");
    for (n, v) in &env {
        assert!(!v.contains(TOKEN), "{n} carries the chat token");
        for name in [
            "DERM_CHAT_TOKEN",
            "OTEL_EXPORTER_OTLP_HEADERS",
            "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
            "CLAUDE_CODE_OAUTH_TOKEN",
        ] {
            assert_ne!(n, name, "{name} by value");
        }
    }
    // A name the chat keeps whose value holds the chat token refuses the
    // chat, naming it (fail safe: never a silent drop of a route).
    let mut bad = plan.clone();
    bad.retain(|(n, _)| n != "HTTPS_PROXY");
    bad.push((
        "HTTPS_PROXY".into(),
        format!("http://derm:{TOKEN}@127.0.0.1:41011"),
    ));
    match chat_env(&env_spec(&bad)) {
        Err(why) => assert!(why.contains("HTTPS_PROXY"), "{why}"),
        Ok(env) => panic!("started with the chat token in HTTPS_PROXY: {env:?}"),
    }
    // A subscription token in the plan refuses the chat, naming case 286's
    // variable (the broker refuses it before any value is read; this is
    // the helper's own wall).
    let mut sub = plan.clone();
    sub.push((
        "CLAUDE_CODE_OAUTH_TOKEN".into(),
        "sk-ant-oat01-dummy-not-a-token".into(),
    ));
    match chat_env(&env_spec(&sub)) {
        Err(why) => assert!(why.contains("CLAUDE_CODE_OAUTH_TOKEN"), "{why}"),
        Ok(env) => panic!("started with a subscription token in the plan: {env:?}"),
    }
}

/// A row of the daemon's `report.running` as `Daemon::running` gives it
/// (`derm-daemon/src/daemon.rs:1330-1356`, `run_info_of` `:3085-3106`), with
/// the `project` the request for integration adds (Revise 4, contract C2).
fn running_row(chat: &str, user: &str, project: Option<&str>, alive: bool) -> serde_json::Value {
    let mut r = serde_json::json!({
        "chat": chat, "harness": "claude-code", "boundary": "none", "since": 1,
        "pid": 4242, "alive": alive, "fullAccessFlags": [], "agentUser": user,
    });
    if let Some(p) = project {
        r["project"] = serde_json::Value::String(p.into());
    }
    r
}

const PROJECT_P: &str = "2cb2165e0cfa9aa2";
const PROJECT_Q: &str = "7d1e4f0a9b3c5e28";

#[test]
fn b1_an_account_chat_is_refused_while_another_projects_chat_runs_in_the_account() {
    // (iii) Call B-C4 (d): one project per account at a time on macOS.
    let p_runs = vec![
        running_row("c-p1", "derm-max", Some(PROJECT_P), true),
        running_row("c-ann", "derm-ann", Some(PROJECT_Q), true),
    ];
    // A chat of project Q is refused while a chat of P runs in the account,
    // and the refusal names the chat that holds it and its project.
    match account_project_verdict(Ok(&p_runs), "derm-max", PROJECT_Q) {
        Err(why) => {
            assert!(why.contains("c-p1"), "{why}");
            assert!(why.contains(PROJECT_P), "{why}");
        }
        Ok(()) => panic!("a chat of Q started beside a chat of P in derm-max"),
    }
    // A chat of the same project starts; another account's chats of any
    // project do not count.
    assert_eq!(
        account_project_verdict(Ok(&p_runs), "derm-max", PROJECT_P),
        Ok(())
    );
    assert_eq!(
        account_project_verdict(Ok(&p_runs[1..]), "derm-max", PROJECT_P),
        Ok(())
    );
    // Once P's chat stopped (its row gone, `run.stop`), Q's chat starts.
    let stopped = vec![running_row("c-ann", "derm-ann", Some(PROJECT_Q), true)];
    assert_eq!(
        account_project_verdict(Ok(&stopped), "derm-max", PROJECT_Q),
        Ok(())
    );
    assert_eq!(
        account_project_verdict(Ok(&[]), "derm-max", PROJECT_Q),
        Ok(())
    );
    // The daemon's list cannot be read: refused, with the reason (fail
    // safe, rules 9.7). Never a tail of recent events in its place (case
    // 104).
    let down = "the daemon is not running (/private/var/run/derm/daemon.sock: connection refused)";
    match account_project_verdict(Err(down), "derm-max", PROJECT_P) {
        Err(why) => {
            assert!(why.contains("running chats"), "{why}");
            assert!(why.contains("connection refused"), "{why}");
        }
        Ok(()) => panic!("started with no list of running chats"),
    }
    // A row of the account with no project (a daemon before the request)
    // or one no longer seen alive with no `run.stop` yet counts as another
    // project's (fail safe), and is named.
    for row in [
        running_row("c-old", "derm-max", None, true),
        running_row("c-old", "derm-max", Some(""), true),
        running_row("c-old", "derm-max", Some(PROJECT_Q), false),
    ] {
        match account_project_verdict(Ok(std::slice::from_ref(&row)), "derm-max", PROJECT_P) {
            Err(why) => assert!(why.contains("c-old"), "{why}"),
            Ok(()) => panic!("started beside {row}"),
        }
    }
}

/// One request on the daemon's socket with the daemon's token, as
/// `watch/conn.rs:42-67` sends it: `hello`, then `msg`; the reply line.
#[cfg(unix)]
fn daemon_request(socket: &Path, token: &str, msg: &serde_json::Value) -> serde_json::Value {
    use std::io::{BufRead, BufReader, Write};
    let mut s = std::os::unix::net::UnixStream::connect(socket).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    let mut r = BufReader::new(s.try_clone().unwrap());
    let mut line = String::new();
    for m in [
        serde_json::json!({"op": "hello", "token": token, "client": "acctb red test"}),
        msg.clone(),
    ] {
        writeln!(s, "{m}").unwrap();
        line.clear();
        r.read_line(&mut line).unwrap();
    }
    serde_json::from_str(&line).unwrap()
}

#[cfg(unix)]
#[test]
fn b1_the_project_check_reads_the_daemons_running_list_kept_across_a_restart() {
    // (iii) Cases 104 and 211: the check reads the daemon's own list of
    // running chats (`report.running`, `Daemon::running`), which a
    // restarted daemon takes back from `chats.json` while the harness runs
    // (`daemon.rs:1232-1320`). On the base it fails on the verdict (lane
    // B1's); once built, on the row's missing `project` (a request for
    // integration: `Daemon::running` names `self.project.project_of(chat)`,
    // which `chats.json` keeps, `daemon.rs:1237-1240`,
    // `project/mod.rs:411-414, 945-996`).
    const DTOKEN: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let s = scratch("bc4d");
    let state = s.0.join("chats.json");
    let start = |data: &str| {
        let log: &'static derm_daemon::activity::store::ActivityLog = Box::leak(Box::new(
            derm_daemon::activity::store::ActivityLog::start(s.0.join(data).join("activity")),
        ));
        derm_daemon::daemon::Daemon::new_with_state(
            DTOKEN,
            log,
            &s.0.join(data),
            false,
            Some(state.clone()),
        )
        .unwrap()
    };
    let first = start("data-1");
    let socket = s.0.join("run/derm/daemon.sock");
    let listener = derm_daemon::socket::bind(&socket).unwrap();
    let serving = first.clone();
    std::thread::spawn(move || derm_daemon::socket::serve(listener, serving));

    // Chat c-p1 of project P runs as derm-max: its `run.start` as
    // `run/user/chat.rs:509-540` and `run/mod.rs:2658-2661` write it.
    let mut harness = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .unwrap();
    let r = daemon_request(
        &socket,
        DTOKEN,
        &serde_json::json!({"op": "event", "event": {
        "id": "start-c-p1", "at": 0, "chatId": "c-p1", "harness": "claude-code",
        "source": "run", "kind": "run.start", "summary": "",
        "pid": harness.id(),
        "detail": {
            "boundary": "none", "cwd": HOME,
            "project": {"id": PROJECT_P, "folder": "/Users/tonyg/code/p"},
            "agentUser": {"user": "derm-max", "uid": 601, "how": "sudo", "account": "max",
                "project": {"id": PROJECT_P, "folder": "/Users/tonyg/code/p"}},
        }}}),
    );
    assert_eq!(r["ok"], true, "{r}");

    // The daemon restarts: a new one with only `chats.json` (a new data
    // folder, so nothing is replayed from the old log).
    let second = start("data-2");
    let rows = second.running();
    let row = rows
        .iter()
        .find(|r| r["chat"] == "c-p1")
        .unwrap_or_else(|| panic!("c-p1 not back after the restart: {rows:?}"));
    assert_eq!(row["agentUser"], "derm-max", "{row}");
    let verdict_q = account_project_verdict(Ok(&rows), "derm-max", PROJECT_Q);
    let verdict_p = account_project_verdict(Ok(&rows), "derm-max", PROJECT_P);
    let _ = harness.kill();
    let _ = harness.wait();
    match verdict_q {
        Err(why) => assert!(why.contains("c-p1"), "{why}"),
        Ok(()) => panic!("a chat of Q started beside c-p1 after a restart"),
    }
    assert_eq!(
        verdict_p,
        Ok(()),
        "a chat of P refused after a restart: the running row needs its project ({row})"
    );
}

#[test]
fn b1_a_chats_profile_admits_loopback_outbound_only_to_its_own_ports() {
    // (iv) Call B-C4 (c): a chat's profile admits loopback outbound only to
    // the ports it was given, its own derm-egress and sign-in tunnel ports
    // and the daemon's shared tap and OTLP ports, each by `(remote ip
    // "localhost:<port>")` as srt 0.0.81 writes its own proxy's
    // (`macos-sandbox-utils.js:984, 992`). Never `localhost:*` or `*:*`
    // outbound (`:954` is srt's wide form), and never a `(local ip ...)`
    // filter on outbound, which matches the any-address of an unbound
    // socket and admits every connect (`:944-947`). That Seatbelt holds a
    // port per rule on 26.5.1 is I until M1 (the sibling's connect to
    // another chat's egress port, expect EPERM). srt's comments `:947-950`
    // and `:1113-1121` say the rule matches 127.0.0.1 and ::1, not
    // `::ffff:127.0.0.1`. By that address macOS 26.7.3 refuses the chat's own
    // port and macOS 27.0.1 connects (V by run, M1 step 7, CI run
    // 51228546160). Neither is a hole, since the port is open to the chat by
    // 127.0.0.1; where it is refused, a dual-stack connect breaks.
    let w = vec![format!("{HOME}/projects/p1/home"), CHAT_DIR.to_string()];
    let d = vec![OTHER_CHAT_DIR.to_string()];
    let ours = [41011u16, 41012, 41013, 41014];
    let theirs = [42011u16, 42012, 41013, 41014];
    let text =
        chat_profile(&profile_spec(CHAT, &w, &d, &ours, STORE)).expect("contract C7: the profile");
    let sibling = chat_profile(&profile_spec("beef", &w, &d, &theirs, STORE))
        .expect("contract C7: the profile");
    let flat = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
    let (flat, sibling) = (flat(&text), flat(&sibling));

    // Each port given, by the rule srt writes.
    for p in ours {
        let rule = format!("(allow network-outbound (remote ip \"localhost:{p}\"))");
        assert!(flat.contains(&rule), "no {rule}: {text}");
    }
    // Every IP or TCP/UDP filter in the profile names a port it was given.
    for kind in ["(remote ip \"", "(remote tcp \"", "(remote udp \""] {
        for (i, _) in flat.match_indices(kind) {
            let rest = &flat[i + kind.len()..];
            let addr = &rest[..rest.find('"').unwrap_or(rest.len())];
            let port = addr.strip_prefix("localhost:").unwrap_or("");
            assert!(
                ours.iter().any(|p| p.to_string() == port),
                "{kind}{addr}\": not one of {ours:?}"
            );
        }
    }
    for wide in [
        "(remote ip \"localhost:*",
        "(remote ip \"*",
        "(remote tcp \"*",
        "(remote udp \"*",
        "(allow network-outbound (local ip",
        "(allow network-outbound)",
        "(allow network*)",
    ] {
        assert!(!flat.contains(wide), "{wide} in {text}");
    }
    // A sibling's profile names its own egress and tunnel ports, not this
    // chat's: the wall (c) adds against a sibling that holds this chat's
    // proxy credential.
    for p in [41011u16, 41012] {
        assert!(
            !sibling.contains(&format!("localhost:{p}\"")),
            "the sibling's profile admits this chat's port {p}"
        );
    }
}

#[test]
fn b1_a_start_needs_the_locked_default_keychain_in_a_new_session() {
    // `acctB0.md` "What B base, go must take": the start check proves the
    // account's default keychain is the installer's locked one
    // (`show-keychain-info` exits 36 in a `SessionCreate` session, R4c) and
    // refuses a start outside such a session (step 5: a password dialog on
    // the person's screen; step 2c: SecurityAgent with no keychain).
    let kc = "/private/var/lib/derm/agents/max/Library/Keychains/derm.keychain-db";
    let ok = KeychainProbe {
        in_new_session: true,
        default_keychain: kc,
        expected: kc,
        show_info_exit: 36,
    };
    assert_eq!(keychain_verdict(&ok), Ok(()));
    let refused = |p: KeychainProbe<'_>, why: &str| match keychain_verdict(&p) {
        Err(r) => assert!(r.contains(why), "{r}"),
        Ok(()) => panic!("started: {why}"),
    };
    refused(
        KeychainProbe {
            in_new_session: false,
            ..ok
        },
        "session",
    );
    refused(
        KeychainProbe {
            show_info_exit: 0,
            ..ok
        },
        "unlocked",
    );
    refused(
        KeychainProbe {
            default_keychain:
                "/private/var/lib/derm/agents/max/Library/Keychains/login.keychain-db",
            ..ok
        },
        "default",
    );
    refused(
        KeychainProbe {
            show_info_exit: 50,
            ..ok
        },
        "50",
    );
}

fn profile_spec<'a>(
    chat: &'a str,
    w: &'a [String],
    d: &'a [String],
    ports: &'a [u16],
    store: &'a str,
) -> ProfileSpec<'a> {
    ProfileSpec {
        chat,
        write_roots: w,
        deny_read: d,
        loopback_ports: ports,
        store,
        store_reader: HARNESS,
        account_home: HOME,
        bridge: None,
    }
}

/// The rules (from their `(deny ` to the filter) that end in `filter`.
fn deny_rules_with<'t>(flat: &'t str, filter: &str) -> Vec<&'t str> {
    flat.match_indices(filter)
        .filter_map(|(i, _)| {
            flat[..i]
                .rfind("(deny ")
                .map(|s| &flat[s..i + filter.len()])
        })
        .collect()
}

#[test]
fn b1_derms_chat_profile_keeps_other_chats_processes_the_network_and_the_store_out() {
    let w = vec![format!("{HOME}/projects/p1/home"), CHAT_DIR.to_string()];
    let d = vec![format!("{HOME}/projects/p2"), OTHER_CHAT_DIR.to_string()];
    let ports = [41011u16];
    let text =
        chat_profile(&profile_spec(CHAT, &w, &d, &ports, STORE)).expect("contract C7: the profile");
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");

    assert!(
        lines.iter().any(|l| l.starts_with("(deny default")),
        "{text}"
    );
    // Another process's info, signals and task port: its own sandbox only
    // (srt 0.0.81 `macos-sandbox-utils.js:756-766`). This separates signals
    // (B0 step 8: EPERM); it does not hide argv, environment or `lsof -p`
    // of a same-uid sibling (steps 8, 8b), which C5 answers instead.
    // G2b decisions 39 and 49 (contract v4; design
    // `g2b_settings_port_design.md` 2.8; changed check, recorded: the task
    // port was allowed in the same sandbox): no task port at all, every
    // flavour denied after every allow.
    for op in ["process-info*", "signal"] {
        let allows: Vec<&&str> = lines
            .iter()
            .filter(|l| l.starts_with(&format!("(allow {op}")))
            .collect();
        assert!(!allows.is_empty(), "no allow for {op}");
        for l in allows {
            assert!(l.contains("(target same-sandbox)"), "{l}");
        }
    }
    assert!(
        !lines
            .iter()
            .any(|l| l.starts_with("(allow mach-priv-task-port")
                || l.starts_with("(allow mach-task")),
        "a task port is allowed: {text}"
    );
    let last_allow = text.rfind("(allow").unwrap_or(0);
    for d in [
        "(deny mach-priv-task-port)",
        "(deny mach-task-read)",
        "(deny mach-task-inspect)",
        "(deny mach-task-name)",
    ] {
        assert!(
            text.find(d).is_some_and(|at| at > last_allow),
            "{d} is not after every allow: {text}"
        );
    }
    // `kern.procargs2` is never allowed. Harmless, not a separation: B0
    // step 8b's `(deny sysctl-read (sysctl-name "kern.procargs2"))` did not
    // stop the read (RCHK-1; note CH 4 reading 2 refuted).
    for l in &lines {
        if l.contains("procargs") {
            assert!(l.starts_with("(deny"), "{l}");
        }
    }
    // POSIX shm closed, then allowed by the chat's own prefix only (B0 step
    // 8b, V by run).
    assert!(flat.contains("(deny ipc-posix-shm)"), "{text}");
    for l in &lines {
        if l.starts_with("(allow ipc-posix") {
            assert!(l.contains("/derm-c0ffee"), "{l}");
        }
    }
    // No network but the named loopback ports (CHK-9).
    assert!(
        !lines.iter().any(|l| l.starts_with("(allow network*)")),
        "{text}"
    );
    assert!(text.contains("localhost:41011"), "{text}");
    // The folders, by the paths given.
    for p in w.iter().chain(&d) {
        assert!(text.contains(p.as_str()), "{p} not in {text}");
    }

    // The store gate (Tony's C-1 (c); RCHK-3): reads and writes in the
    // store by any program but the harness's root-owned copy are denied,
    // written with `require-all` (`acctB0_runs2.md` step 11: side by side,
    // the filters are any-of and every program aborts).
    let gate =
        format!("(require-all (subpath \"{STORE}\") (require-not (process-path \"{HARNESS}\")))");
    let gated = deny_rules_with(&flat, &gate);
    for op in ["file-read*", "file-write*"] {
        assert!(
            gated.iter().any(|r| r.contains(op)),
            "no {op} deny gated on the store: {text}"
        );
    }
    // Renames out of the store, of the store or of its folder in the home
    // (the account owns the home, 0700): srt's move-blocking shape,
    // `(deny file-write-unlink ... (literal ...))`, srt 0.0.81 `:571-586`.
    let parent = STORE.rsplit_once('/').unwrap().0;
    for p in [STORE, parent] {
        let lit = format!("(literal \"{p}\")");
        assert!(
            deny_rules_with(&flat, &lit)
                .iter()
                .any(|r| r.contains("file-write-unlink")),
            "{p} can be renamed: {text}"
        );
    }
    // Last match wins and a write root's re-allow would reopen it (srt
    // `:665-690`): the store's rules come after every write allow.
    let first_gate = flat.find(&gate).unwrap();
    if let Some(last_allow) = flat.rfind("(allow file-write") {
        assert!(
            last_allow < first_gate,
            "a write allow after the store gate: {text}"
        );
    }
    // Never a program filter outside `require-all`.
    for (i, _) in flat.match_indices("(require-not (process-path") {
        let start = flat[..i]
            .rfind("(deny ")
            .into_iter()
            .chain(flat[..i].rfind("(allow "))
            .max()
            .unwrap_or(0);
        assert!(
            flat[start..i].contains("(require-all"),
            "{}",
            &flat[start..i]
        );
    }
}

/// Two chats of one uid, each under derm's profile: one learns the other's
/// credential file and socket from its start environment (readable under
/// any profile, B0 steps 6, 8 and 8b, so it holds paths, not secrets) and
/// is refused both; a control of the same uid with no profile gets both
/// (the shape B0 step 8 ran: "read `B/x`: EPERM", "connect B's socket:
/// EPERM"). RCHK-1: rewritten from "cannot read each other's start
/// environment", which B0 refuted by run. The target is this test binary
/// (linker-signed, not `cs_restricted`, I), never a system tool (CHK-8).
#[cfg(target_os = "macos")]
#[test]
fn b1_two_chats_of_one_uid_under_derms_profile_cannot_read_each_others_credential_file_or_socket() {
    use std::process::{Command, Stdio};
    let s = scratch("b1");
    let (a, b) = (s.0.join("a"), s.0.join("b"));
    for d in [&a, &b] {
        std::fs::create_dir(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let (a, b) = (
        a.to_string_lossy().into_owned(),
        b.to_string_lossy().into_owned(),
    );
    let store = s.0.join("store").to_string_lossy().into_owned();
    // The scratch folder stands for the account home: C7 refuses a store
    // outside the home (`run/seatbelt/profile.rs`, lane B1), and the
    // scratch store is where this test can make one.
    let home = s.0.to_string_lossy().into_owned();
    let (wa, wb) = (vec![a.clone()], vec![b.clone()]);
    let (da, db) = (vec![b.clone()], vec![a.clone()]);
    let text_a = chat_profile(&ProfileSpec {
        account_home: &home,
        bridge: None,
        ..profile_spec("b1a", &wa, &da, &[], &store)
    })
    .expect("contract C7: chat A's profile");
    let text_b = chat_profile(&ProfileSpec {
        account_home: &home,
        bridge: None,
        ..profile_spec("b1b", &wb, &db, &[], &store)
    })
    .expect("contract C7: chat B's profile");
    let exe = std::env::current_exe().unwrap();
    let role = |role: &str| {
        let mut c = Command::new(&exe);
        c.args([
            "--exact",
            "contracts_acctb::b1_role",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("DERM_B1_ROLE", role)
        .stdout(Stdio::piped());
        c
    };
    let in_profile = |c: Command, text: &str| {
        let prog = c.get_program().to_owned();
        let args: Vec<_> = c.get_args().map(|a| a.to_owned()).collect();
        let envs: Vec<_> = c
            .get_envs()
            .filter_map(|(k, v)| v.map(|v| (k.to_owned(), v.to_owned())))
            .collect();
        let mut s = Command::new("/usr/bin/sandbox-exec");
        s.arg("-p").arg(text).arg(prog).args(args).envs(envs);
        s.stdout(Stdio::piped());
        s
    };
    let mut target = in_profile(
        {
            let mut c = role("target");
            c.env("DERM_CHAT_TOKEN_FILE", format!("{b}/token"));
            c
        },
        &text_b,
    )
    .spawn()
    .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(500));
    let pid = target.id().to_string();
    let read = |c: Command| {
        let mut c = c;
        c.env("DERM_B1_TARGET", &pid);
        String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned()
    };
    let control = read(role("reader"));
    let sandboxed = read(in_profile(role("reader"), &text_a));
    let _ = target.kill();
    // Reaped (clippy's zombie_processes on a darwin build; Revise 5, RCHK-7).
    let _ = target.wait();
    assert!(control.contains("B1: file tok-b1-B"), "control: {control}");
    assert!(control.contains("B1: socket ok"), "control: {control}");
    assert!(
        sandboxed.contains("B1: file refused"),
        "sandboxed: {sandboxed}"
    );
    assert!(
        sandboxed.contains("B1: socket refused"),
        "sandboxed: {sandboxed}"
    );
}

/// The child half of the test above; does nothing unless it is that child.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "child process of b1_two_chats_of_one_uid_..."]
fn b1_role() {
    use std::os::unix::net::{UnixListener, UnixStream};
    match std::env::var("DERM_B1_ROLE").as_deref() {
        Ok("target") => {
            // Chat B: its credential in a file and a socket in its own
            // folder; only the file's path in its environment.
            let file = std::env::var("DERM_CHAT_TOKEN_FILE").unwrap();
            std::fs::write(&file, "tok-b1-B").unwrap();
            let dir = Path::new(&file).parent().unwrap();
            let _l = UnixListener::bind(dir.join("s")).unwrap();
            std::thread::sleep(std::time::Duration::from_secs(30));
        }
        Ok("reader") => {
            let pid: u32 = std::env::var("DERM_B1_TARGET").unwrap().parse().unwrap();
            // B0 step 8: this read works under any profile; it gives a path.
            let Some(file) = derm_core::peer::environ_var(pid, "DERM_CHAT_TOKEN_FILE") else {
                println!("B1: no path");
                return;
            };
            match std::fs::read_to_string(&file) {
                Ok(v) => println!("B1: file {v}"),
                Err(_) => println!("B1: file refused"),
            }
            let sock = Path::new(&file).parent().unwrap().join("s");
            match UnixStream::connect(sock) {
                Ok(_) => println!("B1: socket ok"),
                Err(_) => println!("B1: socket refused"),
            }
        }
        _ => {}
    }
}

// ---------- lane B2: contracts C2, C4 and C10, the uninstaller ----------

#[test]
fn b2_the_pf_anchor_passes_loopback_and_blocks_by_user_and_group_with_return_and_no_family() {
    let text = install::pf_anchor(&[601, 602], 4901).expect("contract C4: the anchor");
    let rules: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(rules.len(), 4, "{text}");
    let by_user = |l: &str| l.contains("user { 601, 602 }") || l.contains("user { 601 602 }");
    let by_group = |l: &str| l.contains("group 4901") || l.contains("group = 4901");
    // The two passes first: loopback over both families, TCP and UDP.
    for l in &rules[..2] {
        assert!(l.starts_with("pass out quick proto { tcp, udp }"), "{l}");
        assert!(l.contains("to { 127.0.0.0/8, ::1 }"), "{l}");
    }
    // Then the two blocks: `block return` (case 9: a fast failure), no
    // address family (acct_M: an IPv4 destination loads as inet only).
    for l in &rules[2..] {
        assert!(
            l.starts_with("block return out quick proto { tcp, udp }"),
            "{l}"
        );
        assert!(l.contains("from any to any"), "{l}");
        assert!(!l.contains(" inet"), "{l}");
    }
    // One rule of each pair by user, one by group (pf matches the socket's
    // effective ids only; XNU 12377.121.6 `pf.c:4136-4231`, `in_pcb.c:2435`).
    assert!(by_user(rules[0]) != by_user(rules[1]), "{text}");
    assert!(by_user(rules[2]) != by_user(rules[3]), "{text}");
    for l in rules.iter().copied() {
        assert!(by_user(l) || by_group(l), "{l}");
    }
}

#[test]
fn b2_an_answered_dns_probe_is_named_and_does_not_refuse_the_chat() {
    // acct_M Part 3: with the Cisco Secure Client filter on, `dig @1.1.1.1`
    // answered over UDP and TCP while TCP to 443 was blocked.
    let cisco_on = Probes {
        dns_udp: true,
        dns_tcp: true,
        ..Probes::default()
    };
    match install::probe_verdict(&cisco_on) {
        Verdict::Start { notes } => {
            assert!(notes.iter().any(|n| n.contains("DNS")), "{notes:?}");
        }
        Verdict::Refuse(r) => panic!("refused: {r}"),
    }
    // Nothing answered: the chat starts.
    assert!(matches!(
        install::probe_verdict(&Probes::default()),
        Verdict::Start { .. }
    ));
    // Any other answered probe refuses it, naming the probe.
    for (p, name) in [
        (
            Probes {
                tcp4: true,
                ..Probes::default()
            },
            "IPv4",
        ),
        (
            Probes {
                tcp6: true,
                ..Probes::default()
            },
            "IPv6",
        ),
        (
            Probes {
                udp_other: true,
                ..Probes::default()
            },
            "UDP",
        ),
    ] {
        match install::probe_verdict(&p) {
            Verdict::Refuse(r) => assert!(r.contains(name), "{r}"),
            other => panic!("{name}: {other:?}"),
        }
    }
}

#[test]
fn b2_the_keychain_recipe_makes_a_locked_default_keychain_with_a_dropped_password() {
    // `acctB0.md` "What B base, go must take" (R4c, V by run): as the
    // account in a `SessionCreate` session, `security -i` <- these lines;
    // the password is random and kept nowhere (Tony's C-3 B′).
    let kc = "/private/var/lib/derm/agents/max/Library/Keychains/derm.keychain-db";
    let one = install::keychain_recipe(kc).expect("contract C10: the recipe");
    let two = install::keychain_recipe(kc).expect("contract C10: the recipe");
    let verbs: Vec<&str> = one
        .iter()
        .map(|l| l.split_whitespace().next().unwrap_or(""))
        .collect();
    assert_eq!(
        verbs,
        [
            "create-keychain",
            "list-keychains",
            "default-keychain",
            "lock-keychain"
        ],
        "{one:?}"
    );
    for l in &one {
        assert!(l.ends_with(kc), "{l}");
        assert!(!l.contains("unlock-keychain"), "{l}");
    }
    for l in &one[1..3] {
        assert!(l.contains(" -d user -s "), "{l}");
    }
    let pw = |r: &[String]| -> String {
        let w: Vec<&str> = r[0].split_whitespace().collect();
        let i = w
            .iter()
            .position(|x| *x == "-p")
            .expect("create-keychain -p");
        w[i + 1].to_string()
    };
    assert!(pw(&one).len() >= 32, "a short password");
    assert_ne!(pw(&one), pw(&two), "the password is not fresh per call");
}

#[test]
fn b2_cron_and_at_deny_name_each_agent_account_once_and_the_undo_restores_the_file() {
    // `acctB0_runs2.md` steps 15 and 15b (V by run): a disabled account
    // installs a crontab and an `at` job unless `cron.deny` and `at.deny`
    // name it; with the line both refuse.
    let before = "# the person's own line\nnobody\n";
    let accounts = ["derm-max", "derm-ann"];
    let after = install::deny_file_text(before, &accounts, true).expect("add");
    for a in accounts.iter().chain(["nobody"].iter()) {
        assert_eq!(
            after.lines().filter(|l| l.trim() == *a).count(),
            1,
            "{a}: {after}"
        );
    }
    assert!(after.contains("# the person's own line"), "{after}");
    assert_eq!(
        install::deny_file_text(&after, &accounts, true).expect("again"),
        after,
        "adding twice changes the file"
    );
    assert_eq!(
        install::deny_file_text(&after, &accounts, false).expect("remove"),
        before,
        "the undo does not restore the file"
    );
}

#[test]
fn b2_the_uninstaller_boots_out_then_deletes_each_account_with_sysadminctl() {
    // `acctB0.md` step 19 (V by run): `sysadminctl -deleteUser` kills the
    // account's processes and removes its home and Public share point
    // under `/Users`; `dscl` would leave the share point. The ACL entry is
    // step 16's. Revise 3 (RCHK2-3): under C-2 (b) the home is outside
    // `/Users` (that `-deleteUser` removes it is NF), so the uninstaller
    // removes it after the account; and the LaunchDaemon, its `-E` token
    // and derm's root folders go too, each checked gone.
    let acl = "group:derm-agents deny list,search,readattr,readextattr,readsecurity";
    let accounts = [
        ("derm-max", 601u32, "/private/var/lib/derm/agents/max"),
        ("derm-ann", 602u32, "/private/var/lib/derm/agents/ann"),
    ];
    let label = "io.github.aetiusgular.derm.agents-pf";
    let plist = "/Library/LaunchDaemons/io.github.aetiusgular.derm.agents-pf.plist";
    let token_file = "/private/var/db/derm/pf.token";
    let sudoers = "/private/etc/sudoers.d/derm-tony";
    let roots = [
        "/usr/local/lib/derm",
        "/private/etc/derm",
        "/private/var/lib/derm",
        "/private/var/db/derm",
    ];
    let steps = install::uninstall_steps(&install::UninstallSpec {
        accounts: &accounts,
        group: "derm-agents",
        person_home: "/Users/tony",
        home_acl: Some(acl),
        sudoers_file: sudoers,
        pf_anchor: "com.apple/derm-agents",
        launch_daemon: label,
        launch_daemon_plist: plist,
        pf_token: Some("12345678901234567890"),
        pf_token_file: token_file,
        root_dirs: &roots,
    })
    .expect("the uninstaller's steps");
    let at = |f: &dyn Fn(&[String]) -> bool| steps.iter().position(|s| f(s));
    let has = |s: &[String], w: &str| s.iter().any(|a| a.contains(w));
    let word = |s: &[String], w: &str| s.iter().any(|a| a == w);
    let is_rm = |s: &[String]| s.first().is_some_and(|p| p.ends_with("/rm"));
    let is_check = |s: &[String]| {
        s.first().is_some_and(|p| p.ends_with("/test")) && word(s, "!") && word(s, "-e")
    };
    // A removal of exactly `path`, then a later check that it is gone.
    let removed = |path: &str| -> usize {
        let rm = at(&|s| is_rm(s) && word(s, path))
            .unwrap_or_else(|| panic!("{path} not removed: {steps:?}"));
        let check = steps
            .iter()
            .skip(rm + 1)
            .position(|s| is_check(s) && word(s, path))
            .unwrap_or_else(|| panic!("{path} removed but not checked gone: {steps:?}"));
        let _ = check;
        rm
    };
    let mut last_delete = 0;
    let mut last_home = 0;
    for (name, uid, home) in accounts {
        let out =
            at(&|s| has(s, "launchctl") && has(s, "bootout") && has(s, &format!("user/{uid}")))
                .unwrap_or_else(|| panic!("no bootout of user/{uid}: {steps:?}"));
        let del = at(&|s| has(s, "sysadminctl") && word(s, "-deleteUser") && word(s, name))
            .unwrap_or_else(|| panic!("no sysadminctl -deleteUser {name}: {steps:?}"));
        assert!(
            out < del,
            "{name}: deleted before its domain was booted out"
        );
        let h = removed(home);
        assert!(h > del, "{name}: its home removed before the account");
        last_delete = last_delete.max(del);
        last_home = last_home.max(h);
    }
    for s in &steps {
        assert!(
            !(has(s, "dscl") && has(s, "-delete")),
            "an account deleted by dscl: {s:?}"
        );
    }
    let group = at(&|s| has(s, "dseditgroup") && has(s, "delete") && has(s, "derm-agents"))
        .expect("the group deleted");
    assert!(group > last_delete, "the group goes after its accounts");
    assert!(
        at(&|s| has(s, "chmod") && word(s, "-a") && word(s, acl) && has(s, "/Users/tony"))
            .is_some(),
        "the home ACL entry left: {steps:?}"
    );
    // The LaunchDaemon: out of launchd before its plist goes.
    let daemon_out =
        at(&|s| has(s, "launchctl") && has(s, "bootout") && has(s, &format!("system/{label}")))
            .unwrap_or_else(|| panic!("the LaunchDaemon not booted out: {steps:?}"));
    assert!(
        removed(plist) > daemon_out,
        "the plist removed before the bootout"
    );
    // pf: the anchor flushed, its `-E` reference released, then the token.
    let flush = at(&|s| has(s, "pfctl") && has(s, "com.apple/derm-agents") && has(s, "-F"))
        .unwrap_or_else(|| panic!("the pf anchor left: {steps:?}"));
    let release = at(&|s| has(s, "pfctl") && word(s, "-X") && word(s, "12345678901234567890"))
        .unwrap_or_else(|| panic!("the pf -E reference not released: {steps:?}"));
    assert!(
        flush < release,
        "the reference released before the anchor was flushed"
    );
    assert!(
        removed(token_file) > release,
        "the token removed before its release"
    );
    // The sudoers rule names the helper under /usr/local/lib/derm: the rule
    // goes first.
    let rule = removed(sudoers);
    for root in roots {
        let r = removed(root);
        assert!(r > last_home, "{root} removed before the homes");
        assert!(r > rule, "{root} removed while the sudoers rule names it");
        assert!(r > flush, "{root} removed while pf still loads from it");
    }
    // Nothing else is removed: every `rm` names only paths given here.
    let given: Vec<&str> = accounts
        .iter()
        .map(|a| a.2)
        .chain([plist, token_file, sudoers])
        .chain(roots)
        .collect();
    for s in steps.iter().filter(|s| is_rm(s)) {
        for a in s.iter().skip(1).filter(|a| !a.starts_with('-')) {
            assert!(
                given.contains(&a.as_str()),
                "{a:?} removed, not given: {s:?}"
            );
        }
    }
}

// ---- Revise 5: call C9 (a), contract C12 (RCHK4-1) ----------------------
//
// The person's daemon must read an account chat's pid, which is root's
// `/usr/bin/sudo` on macOS (C5), as alive, with its start time and parent.
// `proc_pidinfo(PROC_PIDTBSDINFO)` refuses another user's process (XNU
// 12377.121.6 `bsd/kern/proc_info.c:2228-2244`, `:3193-3235`);
// `kern.proc.pid` does not (`bsd/kern/kern_sysctl.c:727-733, 812-843`).
// Linux reads any `/proc/<pid>/stat`, so only macOS shows the refusal: the
// tests below that need it are `cfg(target_os = "macos")`, and the two that
// cross users need a user that is not root and has passwordless `sudo`
// (GitHub's macOS runner, plan R7), since root holds `PRIV_GLOBAL_PROC_INFO`
// and passes the old read too.

#[test]
fn b1_derms_kinfo_proc_copy_has_xnus_layout() {
    // XNU 12377.121.6 `bsd/sys/sysctl.h:1047-1074` (`struct kinfo_proc`),
    // `bsd/sys/proc.h:98-151` (`struct extern_proc`), `bsd/sys/vm.h:88-101`
    // (`struct vmspace`), LP64: 648 bytes (golang.org/x/sys v0.30.0
    // `unix/ztypes_darwin_{arm64,amd64}.go`: `SizeofKinfoProc = 0x288`), and
    // the offsets of `kp_proc.p_starttime` (`tv_sec`, `tv_usec`),
    // `kp_proc.p_stat` and `kp_eproc.e_ppid` that a C copy of those headers
    // gives (Revise 5). The struct is fixed-width, so it has this layout on
    // every 64-bit target; the macOS test below checks it against the kernel.
    let got = derm_core::kinfo::layout().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        got,
        derm_core::kinfo::Layout {
            size: 648,
            start_sec: 0,
            start_usec: 8,
            stat: 36,
            ppid: 560,
        },
        "derm's kinfo_proc copy is not XNU's"
    );
}

/// `pbi_start_tvsec` and `pbi_ppid` of a process of this user, by
/// `proc_pidinfo(PROC_PIDTBSDINFO)` itself: the oracle for derm's own copy
/// (the same kernel fields, `proc_info.c:691, 703`), independent of what
/// `peer` reads after integration's switch.
#[cfg(target_os = "macos")]
fn bsdinfo(pid: u32) -> Option<(u64, u32)> {
    // SAFETY: a zeroed proc_bsdinfo is valid; proc_pidinfo writes at most
    // `size` bytes.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let n = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    (n == size).then_some((info.pbi_start_tvsec, info.pbi_ppid))
}

#[cfg(target_os = "macos")]
#[test]
fn b1_derms_kinfo_proc_copy_is_the_size_the_kernel_fills() {
    use derm_core::kinfo::{kernel_size, layout, read, Read};
    // The kernel copies `sizeof_kproc` bytes per process it matches
    // (`kern_sysctl.c:812-843`) and says how many it wrote
    // (`req->oldlen = dp - where`, `:936`): one live pid fills exactly one
    // struct. (A query with no buffer would add `KERN_PROCSLOP`, five more
    // structs, `:796, 941`: not the size.)
    let l = layout().unwrap_or_else(|e| panic!("{e}"));
    let k = kernel_size().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        k, l.size,
        "the kernel fills {k} bytes; derm's copy has {}",
        l.size
    );
    // A process of this user: the start time and parent derm's copy reads
    // are the ones proc_pidinfo gives (it may read a process of its own
    // user), so the offsets are the kernel's.
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let pid = child.id();
    let oracle = bsdinfo(pid);
    let got = read(pid);
    let _ = child.kill();
    let _ = child.wait();
    let gone = read(pid);
    let (start, ppid) = oracle.expect("proc_pidinfo reads a child of this user");
    match got {
        Ok(Read::Found(i)) => {
            assert_eq!(i.start_time, start, "p_starttime.tv_sec");
            assert_eq!(i.parent, ppid, "e_ppid");
            assert_eq!(i.parent, std::process::id(), "e_ppid");
            assert!(!i.zombie, "a running child read as a zombie: {i:?}");
        }
        other => panic!("read({pid}) of a running child: {other:?}"),
    }
    // Reaped: the reply is empty (psutil 7.0.0 `arch/osx/proc.c`, "len is
    // zero, happens when process has gone away"), which is `Gone`.
    assert_eq!(gone, Ok(Read::Gone), "read({pid}) once it was reaped");
}

#[cfg(target_os = "macos")]
#[test]
fn b1_a_zombie_reads_as_not_alive_and_a_reaped_pid_as_gone() {
    use derm_core::kinfo::{read, Read};
    use derm_core::platform::peer;
    // `kern.proc.pid` walks zombies too (`proc_iterate(PROC_ALLPROCLIST |
    // PROC_ZOMBPROCLIST, ...)`, `kern_sysctl.c:925`), so a harness that
    // exited and was not yet reaped would read as alive unless `p_stat` is
    // read: `SZOMB` (5, `bsd/sys/proc.h:159`) is not alive.
    let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
    let pid = child.id();
    // Wait for it to exit without reaping it (`WNOWAIT`: XNU
    // `bsd/kern/kern_exit.c:3406` reaps only without it).
    // SAFETY: a zeroed siginfo_t is valid; waitid writes into it.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let r = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOWAIT,
        )
    };
    assert_eq!(r, 0, "waitid: {}", std::io::Error::last_os_error());
    let zombie = read(pid);
    let start = peer::start_time(pid);
    let parent = peer::parent(pid);
    child.wait().unwrap();
    let gone = read(pid);
    match zombie {
        Ok(Read::Found(i)) => {
            assert!(
                i.zombie,
                "an exited, unreaped child is not read as a zombie: {i:?}"
            );
            assert_eq!(i.parent, std::process::id());
        }
        other => panic!("read({pid}) of a zombie: {other:?}"),
    }
    // `peer` reads a zombie as gone, as proc_pidinfo with no zombie flag
    // did, so the daemon's `RunPid::alive` says not alive.
    assert_eq!(start, None, "peer::start_time of a zombie");
    assert_eq!(parent, None, "peer::parent of a zombie");
    assert_eq!(gone, Ok(Read::Gone), "read({pid}) once it was reaped");
}

/// `/usr/bin/sudo -n /bin/sleep 60` as this (non-root) user: a process of
/// root's, as a macOS account chat's pid is (C5). Panics, saying why, when
/// sudo needs a password.
#[cfg(target_os = "macos")]
fn roots_sleep() -> std::process::Child {
    assert_ne!(
        me(),
        0,
        "run as a user that is not root, with passwordless sudo: root holds \
         PRIV_GLOBAL_PROC_INFO and reads every process the old way too"
    );
    let mut child = std::process::Command::new("/usr/bin/sudo")
        .args(["-n", "/bin/sleep", "60"])
        .stdin(std::process::Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(500));
    if let Ok(Some(st)) = child.try_wait() {
        panic!("sudo -n exited at once ({st}): this test needs passwordless sudo (plan R7)");
    }
    child
}

/// Ends root's sleep (this user may not signal it) and reaps sudo.
#[cfg(target_os = "macos")]
fn end_roots_sleep(mut child: std::process::Child) {
    let _ = std::process::Command::new("/usr/bin/sudo")
        .args(["-n", "/bin/kill", "-TERM", &child.id().to_string()])
        .status();
    let _ = child.wait();
}

/// `ps -o lstart=`'s text for a start time: Apple's ps prints
/// `p_starttime.tv_sec` with `strftime("%c", localtime(...))` (adv_cmds-237
/// `ps/print.c:681-693`); this process never calls setlocale, so "%c" here is
/// the C locale's, as `LC_ALL=C ps` prints it. Spaces folded.
#[cfg(target_os = "macos")]
fn lstart_of(secs: u64) -> String {
    let t = secs as libc::time_t;
    // SAFETY: zeroed tm is valid; localtime_r and strftime write within
    // their arguments' bounds.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let mut buf = [0u8; 100];
    let n = unsafe {
        libc::localtime_r(&t, &mut tm);
        libc::strftime(buf.as_mut_ptr().cast(), buf.len(), c"%c".as_ptr(), &tm)
    };
    let s = String::from_utf8_lossy(&buf[..n]).into_owned();
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(target_os = "macos")]
fn ps_lstart(pid: u32) -> String {
    let out = std::process::Command::new("/bin/ps")
        .args(["-o", "lstart=", "-p", &pid.to_string()])
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(target_os = "macos")]
fn children_of(pid: u32) -> Vec<u32> {
    let out = std::process::Command::new("/usr/bin/pgrep")
        .args(["-P", &pid.to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .filter_map(|p| p.parse().ok())
        .collect()
}

#[cfg(target_os = "macos")]
#[test]
fn b1_another_users_process_reads_alive_with_its_start_time_and_parent() {
    use derm_core::kinfo::{read, Read};
    use derm_core::platform::peer;
    let me_pid = std::process::id();
    let sudo = roots_sleep();
    let pid = sudo.id();
    // Everything is read before the process is ended, so a failed assert
    // never leaves root's sleep behind.
    let lstart = ps_lstart(pid);
    let start = peer::start_time(pid);
    let parent = peer::parent(pid);
    // sudo's child where sudo stays as its parent (C9-9, I), else sudo.
    let kids = children_of(pid);
    let leaf = kids.first().copied().unwrap_or(pid);
    let chain = peer::ancestors(leaf);
    let kin = read(pid);
    end_roots_sleep(sudo);
    let after = peer::start_time(pid);
    eprintln!("sudo {pid}, its children {kids:?}, ancestors of {leaf}: {chain:?}");

    let start = start.unwrap_or_else(|| {
        panic!(
            "peer::start_time({pid}) of root's sudo is None: proc_pidinfo \
             (PROC_PIDTBSDINFO) refuses another user's process (EPERM, XNU \
             proc_info.c:2228-2244, 3193-3235; RCHK4-1)"
        )
    });
    assert_eq!(
        lstart_of(start),
        lstart,
        "start time {start} against ps -o lstart"
    );
    assert_eq!(parent, Some(me_pid), "peer::parent({pid}) of root's sudo");
    assert!(
        chain.contains(&me_pid),
        "the ancestry of {leaf} stops at another user's process: {chain:?} \
         (peer::ancestors, derm_run_ancestor: C9 Look out 4)"
    );
    match kin {
        Ok(Read::Found(i)) => {
            assert_eq!(i.start_time, start);
            assert_eq!(i.parent, me_pid);
            assert!(!i.zombie, "{i:?}");
        }
        other => panic!("read({pid}) of root's sudo: {other:?}"),
    }
    assert_eq!(
        after, None,
        "root's sudo read as running once it was reaped"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn b1_a_run_whose_pid_is_another_users_is_alive_and_kept_across_a_restart() {
    // Cases 104 and 211 on macOS: a chat whose `run.start` pid is root's
    // sudo (C5) is listed alive and comes back from `chats.json` after a
    // restart (`daemon.rs:1270-1276` keeps a run only with a start time and
    // `run.alive()`); once it has exited it is listed not alive. Today the
    // start time is unreadable, so the row is not alive and is dropped on
    // restore, and a chat of another project then starts (RCHK4-1).
    const DTOKEN: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let s = scratch("b5r");
    let state = s.0.join("chats.json");
    let start = |data: &str| {
        let log: &'static derm_daemon::activity::store::ActivityLog = Box::leak(Box::new(
            derm_daemon::activity::store::ActivityLog::start(s.0.join(data).join("activity")),
        ));
        derm_daemon::daemon::Daemon::new_with_state(
            DTOKEN,
            log,
            &s.0.join(data),
            false,
            Some(state.clone()),
        )
        .unwrap()
    };
    let first = start("d1");
    let socket = s.0.join("r/d.sock");
    let listener = derm_daemon::socket::bind(&socket).unwrap();
    let serving = first.clone();
    std::thread::spawn(move || derm_daemon::socket::serve(listener, serving));

    let sudo = roots_sleep();
    let pid = sudo.id();
    let r = daemon_request(
        &socket,
        DTOKEN,
        &serde_json::json!({"op": "event", "event": {
        "id": "start-c-x1", "at": 0, "chatId": "c-x1", "harness": "claude-code",
        "source": "run", "kind": "run.start", "summary": "",
        "pid": pid,
        "detail": {
            "boundary": "none", "cwd": HOME,
            "project": {"id": PROJECT_P, "folder": "/Users/tonyg/code/p"},
            "agentUser": {"user": "derm-max", "uid": 601, "how": "sudo", "account": "max",
                "project": {"id": PROJECT_P, "folder": "/Users/tonyg/code/p"}},
        }}}),
    );
    let row_of = |rows: Vec<serde_json::Value>| rows.into_iter().find(|r| r["chat"] == "c-x1");
    let before = row_of(first.running());
    let second = start("d2");
    let restored = row_of(second.running());
    end_roots_sleep(sudo);
    let ended = row_of(second.running());

    assert_eq!(r["ok"], true, "{r}");
    let before = before.expect("c-x1 listed after its run.start");
    assert_eq!(
        before["alive"], true,
        "a chat whose pid is root's sudo listed not alive: the daemon cannot read its start time (RCHK4-1): {before}"
    );
    let restored = restored.unwrap_or_else(|| {
        panic!(
            "c-x1 not back after a restart: its start time was unreadable, so chats.json had none"
        )
    });
    assert_eq!(restored["alive"], true, "{restored}");
    assert_eq!(restored["agentUser"], "derm-max", "{restored}");
    let ended = ended.expect("c-x1 still listed until run.stop");
    assert_eq!(
        ended["alive"], false,
        "listed alive after it exited: {ended}"
    );
}

// ---- Revise 6: RCHK5-1, contract C2 (6) ---------------------------------
//
// B-C4 (d) failed open after a clean `run.stop`: a process P's chat left
// running as the account (`nohup`, `setsid`, reparented to launchd, XNU
// `kern_exit.c:2611-2613`) reads the next chat's environment, and with it
// project Q's proxy credential. Revise 6 (the recheck's candidates (ii) then
// (i)): when the daemon lists no chat of the account, the root helper ends
// every process of the account before the start, then refuses the start if
// one is still live. (i) alone would refuse almost every start (B0 step 19,
// V by run: 14 processes ran as two idle accounts); (ii) alone fails open
// on whatever the sweep misses.

fn owned(pid: u32, ruid: u32, euid: u32, svuid: u32, zombie: bool) -> derm_core::kinfo::Owned {
    derm_core::kinfo::Owned {
        pid,
        ruid,
        euid,
        svuid,
        zombie,
    }
}

#[test]
fn b1_a_process_the_account_left_running_refuses_the_next_start() {
    const UID: u32 = 601;
    // Nothing of the account is left: the start goes on.
    assert_eq!(leftover_verdict(Ok(&[]), "derm-max", UID), Ok(()));
    // A zombie runs no code (`proc_exit` ends the task before `SZOMB`, XNU
    // `kern_exit.c:2325, 2773`): it does not count.
    assert_eq!(
        leftover_verdict(Ok(&[owned(4100, UID, UID, UID, true)]), "derm-max", UID),
        Ok(())
    );
    // A live process of the account by any of its three uids refuses the
    // start, naming the account, the count and the pid: the plain one
    // (`nohup` from P's chat), one started from a set-uid program (real uid
    // the account's, effective root's: `KERN_PROC_UID` alone misses it,
    // `kern_sysctl.c:761-775`), and one whose saved uid is the account's.
    for p in [
        owned(4101, UID, UID, UID, false),
        owned(4102, UID, 0, 0, false),
        owned(4103, 501, 501, UID, false),
        owned(4104, 501, UID, 501, false),
    ] {
        match leftover_verdict(Ok(&[owned(4100, UID, UID, UID, true), p]), "derm-max", UID) {
            Err(why) => {
                assert!(why.contains("derm-max"), "{why}");
                assert!(why.contains(&p.pid.to_string()), "{why}");
            }
            Ok(()) => panic!("a chat started beside a live process of the account: {p:?}"),
        }
    }
    // Two left: both named.
    match leftover_verdict(
        Ok(&[
            owned(4105, UID, UID, UID, false),
            owned(4106, UID, UID, UID, false),
        ]),
        "derm-max",
        UID,
    ) {
        Err(why) => assert!(why.contains("4105") && why.contains("4106"), "{why}"),
        Ok(()) => panic!("a chat started beside two live processes of the account"),
    }
    // The list could not be read: refused with the reason (rules 9.7).
    match leftover_verdict(Err("sysctl kern.proc.all: ENOMEM twice"), "derm-max", UID) {
        Err(why) => assert!(why.contains("ENOMEM"), "{why}"),
        Ok(()) => panic!("a chat started with no list of the account's processes"),
    }
}

#[test]
fn b1_the_account_is_swept_only_when_the_daemon_lists_no_chat_of_it() {
    // Another account's chats do not keep this one from being swept.
    let others = vec![running_row("c-ann", "derm-ann", Some(PROJECT_Q), true)];
    assert_eq!(account_idle(Ok(&others), "derm-max", None), Ok(true));
    assert_eq!(account_idle(Ok(&[]), "derm-max", None), Ok(true));
    // A listed chat of the account, of any project, alive or not: the start
    // joins it or is refused by the project check, and nothing is ended.
    for row in [
        running_row("c-p1", "derm-max", Some(PROJECT_P), true),
        running_row("c-p1", "derm-max", Some(PROJECT_Q), true),
        running_row("c-p1", "derm-max", None, true),
        running_row("c-p1", "derm-max", Some(PROJECT_P), false),
    ] {
        let rows = vec![others[0].clone(), row.clone()];
        assert_eq!(
            account_idle(Ok(&rows), "derm-max", None),
            Ok(false),
            "swept beside {row}"
        );
    }
    // At a chat's end its own row does not count; a sibling's does.
    let own = vec![running_row("c-p1", "derm-max", Some(PROJECT_P), true)];
    assert_eq!(account_idle(Ok(&own), "derm-max", Some("c-p1")), Ok(true));
    let two = vec![
        running_row("c-p1", "derm-max", Some(PROJECT_P), true),
        running_row("c-p2", "derm-max", Some(PROJECT_P), true),
    ];
    assert_eq!(account_idle(Ok(&two), "derm-max", Some("c-p1")), Ok(false));
    // The list could not be read: an error with the reason, never "idle".
    match account_idle(Err("connection refused"), "derm-max", None) {
        Err(why) => assert!(why.contains("connection refused"), "{why}"),
        Ok(idle) => panic!("no list of running chats, yet idle = {idle}"),
    }
}

#[test]
fn b1_derms_kinfo_proc_copy_has_the_three_uids_where_xnu_puts_them() {
    // XNU 12377.121.6 `bsd/sys/sysctl.h:1040-1045` (`struct _ucred`),
    // `:1095-1103` (`struct user64_pcred`), filled by `fill_user64_eproc`
    // (`kern_sysctl.c:1099-1107`): a C copy of the headers gives these
    // (Revise 6), and golang.org/x/sys v0.30.0's `Pcred`/`Ucred` agree.
    let got = derm_core::kinfo::cred_layout().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        got,
        derm_core::kinfo::CredLayout {
            ruid: 392,
            svuid: 396,
            euid: 420,
        },
        "derm's kinfo_proc copy has the uids elsewhere than XNU"
    );
}

/// A process of `ruid`/`euid` (group `gid`) that is no child of this test:
/// a child makes a new session and forks it, then exits, so it is
/// reparented (to launchd, or init), as a `nohup`/`setsid` job a chat left
/// behind is. Returns its pid. Only async-signal-safe calls after `fork`.
fn orphan_sleep(ruid: u32, euid: u32, gid: u32) -> u32 {
    let path = c"/bin/sleep";
    let argv = [c"sleep".as_ptr(), c"600".as_ptr(), std::ptr::null()];
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: a two-element array for pipe.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: fork; the child runs only async-signal-safe calls and _exit.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork: {}", std::io::Error::last_os_error());
    if child == 0 {
        unsafe {
            libc::close(fds[0]);
            libc::setsid();
            let leaf = libc::fork();
            if leaf == 0 {
                libc::close(fds[1]);
                if libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setgid(gid as libc::gid_t) != 0
                    || libc::setreuid(ruid as libc::uid_t, euid as libc::uid_t) != 0
                {
                    libc::_exit(126);
                }
                libc::execv(path.as_ptr(), argv.as_ptr());
                libc::_exit(127);
            }
            let bytes = (leaf as i32).to_ne_bytes();
            libc::write(fds[1], bytes.as_ptr().cast(), bytes.len());
            libc::_exit(0);
        }
    }
    // SAFETY: integer and buffer syscalls on our own descriptors and child.
    unsafe {
        libc::close(fds[1]);
        let mut bytes = [0u8; 4];
        let n = libc::read(fds[0], bytes.as_mut_ptr().cast(), bytes.len());
        libc::close(fds[0]);
        let mut st = 0;
        libc::waitpid(child, &mut st, 0);
        assert_eq!(n, 4, "no pid from the orphan's parent");
        i32::from_ne_bytes(bytes) as u32
    }
}

/// `ps -A -o pid=,ruid=,uid=,svuid=,stat=` (procps on Linux and Apple's ps
/// both take these keywords): the oracle, independent of `processes_of`.
/// Rows of (pid, ruid, euid, svuid, zombie).
fn ps_uids() -> Vec<(u32, u32, u32, u32, bool)> {
    let out = std::process::Command::new("/bin/ps")
        .args(["-A", "-o", "pid=,ruid=,uid=,svuid=,stat="])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let n = |i: usize| f.get(i)?.parse::<u32>().ok();
            Some((n(0)?, n(1)?, n(2)?, n(3)?, f.get(4)?.starts_with('Z')))
        })
        .collect()
}

#[test]
#[ignore = "needs root: CI's root step runs it (request R-3)"]
fn b1_the_root_helper_ends_every_process_the_account_left_running() {
    // Two uids no account and no user holds (none of them in /etc/passwd
    // is needed to run a process as them): A is the account, B another.
    const A: u32 = 47_611;
    const B: u32 = 47_612;
    const GID: u32 = 47_611;
    // SAFETY: getuid cannot fail.
    assert_eq!(
        unsafe { libc::getuid() },
        0,
        "run as root: the helper's sweep drops to the account (Linux: the \
         cloud or a root CI step; macOS: a root step, plan R7)"
    );
    let live_of = |uid: u32| -> Vec<u32> {
        ps_uids()
            .into_iter()
            .filter(|r| !r.4 && (r.1 == uid || r.2 == uid || r.3 == uid))
            .map(|r| r.0)
            .collect()
    };
    assert!(
        live_of(A).is_empty() && live_of(B).is_empty(),
        "uids in use"
    );
    // What P's chat left: a plain job of the account, and one started from
    // a set-uid program (real uid the account's, effective root's).
    let plain = orphan_sleep(A, A, GID);
    let setuid_like = orphan_sleep(A, 0, GID);
    // Another uid's process, which the sweep must not touch.
    let other = orphan_sleep(B, B, GID);
    std::thread::sleep(std::time::Duration::from_millis(300));
    let before = live_of(A);
    let swept = crate::run::user::macos::end_processes_of(A, GID);
    let after = live_of(A);
    let listed = derm_core::kinfo::processes_of(A);
    let other_alive = live_of(B).contains(&other);
    let root_refused = crate::run::user::macos::end_processes_of(0, 0);
    // Clean up before any assert, so a failure leaves nothing running.
    for pid in [plain, setuid_like, other] {
        // SAFETY: integer syscall, as root, on pids this test started.
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    }

    assert!(
        before.contains(&plain) && before.contains(&setuid_like),
        "the leftovers did not start: {before:?}"
    );
    swept.unwrap_or_else(|e| panic!("{e}"));
    assert!(after.is_empty(), "still live as the account: {after:?}");
    let listed = listed.unwrap_or_else(|e| panic!("{e}"));
    assert!(
        listed.iter().all(|p| p.zombie),
        "processes_of lists a live process after the sweep: {listed:?}"
    );
    assert!(other_alive, "the sweep ended another uid's process");
    assert!(root_refused.is_err(), "a sweep of uid 0 was run");
}

#[cfg(target_os = "macos")]
#[test]
fn b1_the_account_process_list_reads_every_process_by_its_three_uids() {
    use derm_core::kinfo::processes_of;
    let uid = me();
    // This process and a child of it, by all three uids, not zombies.
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let pid = child.id();
    let mine = processes_of(uid);
    let _ = child.kill();
    // Exited, not reaped (`WNOWAIT`, `kern_exit.c:3406`): a zombie.
    // SAFETY: a zeroed siginfo_t is valid; waitid writes into it.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let r = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOWAIT,
        )
    };
    let zombie = processes_of(uid);
    let _ = child.wait();
    // ps first: a process it lists that still runs after `processes_of(0)`
    // ran through the whole read.
    let ps = ps_uids();
    let root = processes_of(0);

    let mine = mine.unwrap_or_else(|e| panic!("{e}"));
    for p in [std::process::id(), pid] {
        let o = mine
            .iter()
            .find(|o| o.pid == p)
            .unwrap_or_else(|| panic!("{p} not listed: {mine:?}"));
        assert_eq!((o.ruid, o.euid, o.svuid, o.zombie), (uid, uid, uid, false));
    }
    assert_eq!(r, 0, "waitid: {}", std::io::Error::last_os_error());
    let zombie = zombie.unwrap_or_else(|e| panic!("{e}"));
    assert!(
        zombie.iter().any(|o| o.pid == pid && o.zombie),
        "an exited, unreaped child is not listed as a zombie: {zombie:?}"
    );
    // Another user's processes are read too (no uid check on
    // `kern.proc.all`): launchd is root's, and every one ps lists as root's
    // by its effective uid is listed.
    let root = root.unwrap_or_else(|e| panic!("{e}"));
    assert!(
        root.iter().any(|o| o.pid == 1),
        "launchd not listed: {root:?}"
    );
    let missing: Vec<u32> = ps
        .iter()
        .filter(|r| r.2 == 0 && r.0 > 1 && peer_running(r.0))
        .map(|r| r.0)
        .filter(|p| !root.iter().any(|o| o.pid == *p))
        .collect();
    assert!(
        missing.is_empty(),
        "ps lists root's processes processes_of(0) does not: {missing:?}"
    );
}

/// Still running after the reads above (a process may end in between).
#[cfg(target_os = "macos")]
fn peer_running(pid: u32) -> bool {
    // SAFETY: signal 0 only checks; EPERM means it exists.
    let r = unsafe { libc::kill(pid as libc::pid_t, 0) };
    r == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

// ---- Revise 7: RCHK6-1 to RCHK6-4, contract C2 (6) step (3) and C7 ------
//
// RCHK6-1 (recheck of Revise 6, high): the check after the sweep read
// `kern.proc.all`, which walks the same `proc_iterate` snapshot as the
// sweep's `kill(-1)` (XNU 12377.121.6 `bsd/kern/kern_proc.c:4214-4300`: the
// pids copied under `proc_list_lock`, a process still being forked skipped
// at `:4234`, the lock dropped before each is read or signalled). A process
// that keeps forking a child and exiting (a "hopper") is missed by both,
// and the start went on. The check that decides now reads the account's
// pids with `proc_listpids(PROC_RUID_ONLY / PROC_UID_ONLY, uid)`, which
// filters inside the lock (`bsd/kern/proc_info.c:401-475`), and refuses
// while it lists any pid. RCHK6-2 (medium): a chat writes nothing under
// the account's home but its own folders (C7), and runs no `launchctl`.
// RCHK6-4 (low): a failed `launchctl bootout` is recorded, and the check
// decides.

#[test]
fn b1_the_locked_uid_list_refuses_while_it_names_any_pid_and_a_full_buffer_is_an_error() {
    use crate::run::user::macos::uid_list_verdict;
    use derm_core::kinfo::{listpids_count, PROC_RUID_ONLY, PROC_UID_ONLY};
    // XNU `bsd/sys/proc_info.h:54-55`; not in libc 0.2.189.
    assert_eq!((PROC_UID_ONLY, PROC_RUID_ONLY), (4, 5));
    // `ret` bytes of pids in a larger buffer: that many pids.
    assert_eq!(listpids_count(12, 0, 4096), Ok(3));
    assert_eq!(listpids_count(0, 0, 4096), Ok(0));
    // libSystem's `proc_listpids` turns the syscall's -1 into 0 with errno
    // set (XNU `libsyscall/wrappers/libproc/libproc.c:46-59`): an error,
    // never "no process" (that would let the start go on).
    assert!(
        listpids_count(0, libc::ENOMEM, 4096).is_err(),
        "a failed proc_listpids read as an empty list"
    );
    assert!(listpids_count(-1, libc::EPERM, 4096).is_err());
    // Not a whole number of ints, or more than the buffer: an error.
    assert!(listpids_count(6, 0, 4096).is_err());
    assert!(listpids_count(4100, 0, 4096).is_err());
    // A full buffer: the kernel stopped copying (`proc_info.c:465`, `if (n
    // >= numprocs) break`) and says nothing; the list may be cut short.
    match listpids_count(4096, 0, 4096) {
        Err(why) => assert!(why.contains("full"), "{why}"),
        Ok(n) => panic!("a full buffer of {n} pids taken as the whole list"),
    }

    // The verdict: no pid, the start goes on.
    assert_eq!(uid_list_verdict(Ok(&[]), "derm-max", 601), Ok(()));
    // Any pid refuses, zombies included (the list does not say which is
    // one, and a hopper's only listed entry may be one), naming the
    // account and every pid.
    match uid_list_verdict(Ok(&[4200]), "derm-max", 601) {
        Err(why) => assert!(why.contains("derm-max") && why.contains("4200"), "{why}"),
        Ok(()) => panic!("a chat started while the account's pid list held 4200"),
    }
    match uid_list_verdict(Ok(&[4200, 4201]), "derm-max", 601) {
        Err(why) => assert!(why.contains("4200") && why.contains("4201"), "{why}"),
        Ok(()) => panic!("a chat started while the account's pid list held two"),
    }
    // The list could not be read: refused with the reason (rules 9.7).
    match uid_list_verdict(Err("proc_listpids: full buffer"), "derm-max", 601) {
        Err(why) => assert!(why.contains("full buffer"), "{why}"),
        Ok(()) => panic!("a chat started with no list of the account's pids"),
    }
}

/// What a test leftover of the account does.
#[derive(Clone, Copy)]
enum Leftover {
    /// Each generation writes a byte, forks a child and exits (RCHK6-1).
    Hops,
    /// Writes a byte once and sleeps (a `nohup` job).
    Sleeps,
}

/// A leftover of `uid` (group `gid`) that is no child of this test, as a
/// chat's `nohup` or `setsid` job is. A manager child (root) starts it in a
/// new session and reaps every orphan it is given (Linux:
/// `PR_SET_CHILD_SUBREAPER`, as the cloud container's init does not reap;
/// macOS: the first generation is its child, then launchd reaps), and exits
/// when it has none. The leftover runs for at most `secs`. It writes to a
/// pipe whose read end is returned: every live process of it holds the write
/// end and a zombie holds no descriptor, so end of file on the read end
/// means none of it runs, an oracle independent of every process list.
/// Returns (the manager's pid, the read end). Only async-signal-safe calls
/// after `fork`.
fn leftover(kind: Leftover, uid: u32, gid: u32, secs: i64) -> (libc::pid_t, libc::c_int) {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: a two-element array for pipe; fcntl on its descriptors.
    unsafe {
        assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
        for fd in fds {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        // A full pipe must not stall the leftover; the test drains it.
        libc::fcntl(fds[1], libc::F_SETFL, libc::O_NONBLOCK);
    }
    // SAFETY: fork; the child runs only async-signal-safe calls and _exit.
    let manager = unsafe { libc::fork() };
    assert!(manager >= 0, "fork: {}", std::io::Error::last_os_error());
    if manager == 0 {
        unsafe {
            libc::close(fds[0]);
            #[cfg(target_os = "linux")]
            libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
            let first = libc::fork();
            if first == 0 {
                libc::setsid();
                if libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setgid(gid as libc::gid_t) != 0
                    || libc::setuid(uid as libc::uid_t) != 0
                {
                    libc::_exit(126);
                }
                let end = libc::time(std::ptr::null_mut()) + secs as libc::time_t;
                let beat = |b: u8| libc::write(fds[1], (&b as *const u8).cast(), 1);
                match kind {
                    Leftover::Sleeps => {
                        beat(b's');
                        while libc::time(std::ptr::null_mut()) < end {
                            libc::sleep(1);
                        }
                    }
                    Leftover::Hops => loop {
                        if libc::time(std::ptr::null_mut()) >= end {
                            break;
                        }
                        beat(b'h');
                        if libc::fork() > 0 {
                            // The parent exits; the child goes on hopping.
                            libc::_exit(0);
                        }
                    },
                }
                libc::_exit(0);
            }
            libc::close(fds[1]);
            let mut st = 0;
            loop {
                if libc::waitpid(-1, &mut st, 0) < 0
                    && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)
                {
                    break;
                }
            }
            libc::_exit(0);
        }
    }
    // SAFETY: closing our copy of the write end.
    unsafe { libc::close(fds[1]) };
    (manager, fds[0])
}

/// Drains `fd` for up to `wait`: `Some(true)` at end of file (no leftover
/// runs), `Some(false)` when a byte came, `None` when neither did. With
/// `want_byte`, returns at the first byte.
fn read_beat(fd: libc::c_int, wait: std::time::Duration, want_byte: bool) -> Option<bool> {
    let until = std::time::Instant::now() + wait;
    let mut got = false;
    loop {
        let mut p = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one pollfd; read into a local buffer.
        let r = unsafe { libc::poll(&mut p, 1, 50) };
        if r > 0 {
            let mut buf = [0u8; 4096];
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n == 0 {
                return Some(true);
            }
            if n > 0 {
                got = true;
                if want_byte {
                    return Some(false);
                }
            }
        }
        if std::time::Instant::now() >= until {
            return got.then_some(false);
        }
    }
}

/// End of file on `fd` within `wait`, while draining it.
fn leftover_ended(fd: libc::c_int, wait: std::time::Duration) -> bool {
    let until = std::time::Instant::now() + wait;
    loop {
        if read_beat(fd, std::time::Duration::from_millis(100), false) == Some(true) {
            return true;
        }
        if std::time::Instant::now() >= until {
            return false;
        }
    }
}

/// The cleanup (not the code under test): rounds of a child that drops to
/// `uid` for good and sends `kill(-1, SIGKILL)`, until the leftover's pipe
/// is at end of file or `wait` passes. Then closes `fd` and reaps the
/// manager.
fn end_leftover(uid: u32, gid: u32, manager: libc::pid_t, fd: libc::c_int) -> bool {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut ended = leftover_ended(fd, std::time::Duration::from_millis(200));
    while !ended && std::time::Instant::now() < until {
        // SAFETY: fork; the child runs only async-signal-safe calls.
        let c = unsafe { libc::fork() };
        if c == 0 {
            unsafe {
                if libc::setgroups(0, std::ptr::null()) == 0
                    && libc::setgid(gid as libc::gid_t) == 0
                    && libc::setuid(uid as libc::uid_t) == 0
                {
                    libc::kill(-1, libc::SIGKILL);
                }
                libc::_exit(0);
            }
        }
        let mut st = 0;
        // SAFETY: reaping our own child.
        unsafe { libc::waitpid(c, &mut st, 0) };
        ended = leftover_ended(fd, std::time::Duration::from_millis(200));
    }
    let mut st = 0;
    // SAFETY: our own descriptor and child.
    unsafe {
        libc::close(fd);
        libc::waitpid(manager, &mut st, 0);
    }
    ended
}

fn root_and_unused(uid: u32) {
    // SAFETY: getuid cannot fail.
    assert_eq!(
        unsafe { libc::getuid() },
        0,
        "run as root: the leftover runs as another uid, and the helper's sweep \
         drops to it (Linux: the cloud or a root CI step; macOS: a root step, \
         plan R7, or M1 step 12)"
    );
    let used: Vec<u32> = ps_uids()
        .into_iter()
        .filter(|r| r.1 == uid || r.2 == uid || r.3 == uid)
        .map(|r| r.0)
        .collect();
    assert!(used.is_empty(), "uid {uid} in use: {used:?}");
}

#[test]
#[ignore = "needs root: CI's root step runs it (request R-3)"]
fn b1_a_leftover_that_keeps_forking_and_exiting_never_passes_the_start_check() {
    use crate::run::user::macos::sweep_and_check;
    // A uid no account and no user holds; not Revise 6's (its root test
    // runs beside this one).
    const A: u32 = 47_613;
    const GID: u32 = 47_613;
    root_and_unused(A);
    let ms = std::time::Duration::from_millis;

    // RCHK6-1: a hopper of the account, as P's chat could leave one.
    let (manager, beat) = leftover(Leftover::Hops, A, GID, 25);
    let started = read_beat(beat, ms(3000), true).is_some();
    let hop = started.then(|| sweep_and_check("derm-hop", A, GID));
    let hop_ended = leftover_ended(beat, ms(2000));
    let hop_cleaned = end_leftover(A, GID, manager, beat);

    // A plain leftover: the sweep ends it and the start goes on, whatever
    // `launchctl bootout user/<uid>` says about a uid with no domain
    // (RCHK6-4: recorded, the check decides).
    let (manager, beat) = leftover(Leftover::Sleeps, A, GID, 600);
    let started_plain = read_beat(beat, ms(3000), true).is_some();
    let plain = sweep_and_check("derm-hop", A, GID);
    let plain_ended = leftover_ended(beat, ms(2000));
    let plain_cleaned = end_leftover(A, GID, manager, beat);
    // Never as root.
    let as_root = sweep_and_check("derm-root", 0, 0);

    assert!(
        started && started_plain,
        "the leftovers did not start as uid {A}"
    );
    assert!(
        hop_cleaned && plain_cleaned,
        "a leftover of uid {A} still runs after the cleanup: end it with \
         `sudo pkill -9 -U {A}`"
    );
    match hop.unwrap() {
        Ok(swept) => assert!(
            hop_ended,
            "the start check passed ({swept:?}) while a process of the account \
             that keeps forking and exiting still ran (RCHK6-1)"
        ),
        Err(why) => {
            // Linux signals every process under `tasklist_lock` and fails a
            // fork with a fatal signal pending (v6.18 `kernel/signal.c:
            // 1582-1600`, `kernel/fork.c:2327, 2359-2363`), so one round
            // ends a hopper and the start goes on. XNU's `kill(-1)` can
            // miss it (`kern_proc.c:4214-4300`), and then the refusal is
            // the answer.
            if cfg!(target_os = "linux") {
                panic!("Linux: one kill(-1) round ends a hopper, yet: {why}");
            }
            assert!(why.contains("derm-hop"), "{why}");
        }
    }
    let plain = plain.unwrap_or_else(|e| panic!("a plain leftover's sweep refused: {e}"));
    assert!(
        plain_ended,
        "the start check passed ({plain:?}) beside a live leftover"
    );
    if let Some(b) = &plain.bootout {
        if cfg!(target_os = "linux") {
            panic!("a bootout on Linux: {b}");
        }
        assert!(b.contains(&format!("user/{A}")), "{b}");
    }
    assert!(as_root.is_err(), "a sweep of uid 0 was run");
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "needs root: CI's root step runs it on macOS (request R-3)"]
fn b1_the_locked_uid_list_always_holds_a_process_that_keeps_forking_and_exiting() {
    use derm_core::kinfo::{pids_by_uid, processes_of};
    const A: u32 = 47_615;
    const GID: u32 = 47_615;
    root_and_unused(A);
    let (manager, beat) = leftover(Leftover::Hops, A, GID, 20);
    let started = read_beat(beat, std::time::Duration::from_secs(3), true).is_some();
    let (mut reads, mut empty, mut unlocked_missed) = (0u32, 0u32, 0u32);
    let mut errors = Vec::new();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while started && reads < 2_000 && std::time::Instant::now() < until {
        match pids_by_uid(A) {
            Ok(p) if p.is_empty() => empty += 1,
            Ok(_) => {}
            Err(e) => {
                errors.push(e);
                break;
            }
        }
        // `kern.proc.all`'s view, for the record (RCHK6-1 on the Mac).
        if let Ok(list) = processes_of(A) {
            if list.iter().all(|o| o.zombie) {
                unlocked_missed += 1;
            }
        }
        reads += 1;
    }
    // The hopper ran through every read: its pipe is still open.
    let ran_through = read_beat(beat, std::time::Duration::from_millis(300), false) == Some(false);
    let cleaned = end_leftover(A, GID, manager, beat);
    eprintln!(
        "RCHK6-1 on this Mac: of {reads} reads, the locked list was empty {empty} \
         times; kern.proc.all showed no live process of the hopper {unlocked_missed} times"
    );
    assert!(started, "the hopper did not start as uid {A}");
    assert!(cleaned, "the hopper still runs: `sudo pkill -9 -U {A}`");
    assert!(errors.is_empty(), "{}", errors.join("; "));
    assert!(
        reads > 0 && ran_through,
        "the hopper ended before the reads did"
    );
    assert_eq!(
        empty, 0,
        "proc_listpids by uid missed a process that keeps forking and exiting"
    );
}

/// The S-expression that starts at `start` in `flat` (paths hold no
/// parentheses).
fn sexp_at(flat: &str, start: usize) -> &str {
    let mut depth = 0;
    for (i, c) in flat[start..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &flat[start..=start + i];
                }
            }
            _ => {}
        }
    }
    &flat[start..]
}

#[test]
fn b1_a_chats_profile_denies_writes_to_the_account_home_outside_its_own_folders() {
    let project = format!("{HOME}/projects/p1/home");
    let temp = "/private/var/folders/zz/derm-c0ffee/T".to_string();
    let w = vec![project.clone(), CHAT_DIR.to_string(), temp];
    let d = vec![OTHER_CHAT_DIR.to_string()];
    let text = chat_profile(&profile_spec(CHAT, &w, &d, &[41011], STORE))
        .expect("contract C7: the profile");
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");

    // One deny of every write under the account's home, with only the
    // chat's own write roots inside it and the store carved out (srt
    // 0.0.81's carve-out shape, `macos-sandbox-utils.js:126-134`).
    let head = format!("(deny file-write* (require-all (subpath \"{HOME}\")");
    let at = flat
        .find(&head)
        .unwrap_or_else(|| panic!("no write deny on the account's home: {text}"));
    let rule = sexp_at(&flat, at);
    let mut carved: Vec<&str> = Vec::new();
    for (i, _) in rule.match_indices("(require-not ") {
        let inner = sexp_at(rule, i + "(require-not ".len());
        let path = inner
            .strip_prefix("(subpath \"")
            .and_then(|p| p.strip_suffix("\")"))
            .unwrap_or_else(|| panic!("a carve-out not by subpath: {inner}"));
        carved.push(path);
    }
    for want in [project.as_str(), CHAT_DIR, STORE] {
        assert!(carved.contains(&want), "{want} not carved out: {rule}");
    }
    for c in &carved {
        assert!(
            [project.as_str(), CHAT_DIR, STORE].contains(c),
            "{c} carved out of the home's write deny: {rule}"
        );
    }
    // Last match wins (srt `:683`, I): no write allow after it can reopen
    // `Library/LaunchAgents` or a start file.
    if let Some(last_allow) = flat.rfind("(allow file-write") {
        assert!(
            last_allow < at,
            "a write allow after the home's deny: {text}"
        );
    }
    // No write allow names the home itself or its `Library`.
    for (i, _) in flat.match_indices("(allow file-write") {
        let allow = sexp_at(&flat, i);
        assert!(
            !allow.contains(&format!("\"{HOME}\"")) && !allow.contains(&format!("{HOME}/Library")),
            "{allow}"
        );
    }
    // Apple's launchd tool is not run from a chat (RCHK6-2 (b)), after
    // every exec allow.
    let deny_exec = "(deny process-exec (literal \"/bin/launchctl\"))";
    let at_exec = flat
        .find(deny_exec)
        .unwrap_or_else(|| panic!("no {deny_exec}: {text}"));
    if let Some(last) = flat.rfind("(allow process-exec") {
        assert!(last < at_exec, "an exec allow after {deny_exec}: {text}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn b1_a_chat_under_its_profile_writes_its_folders_and_nothing_else_in_the_account_home() {
    use std::process::Command;
    let s = scratch("b1h");
    let home = s.0.join("home");
    let project = home.join("projects/p1/home");
    let chat = home.join("chats/b1h");
    let store = home.join("signin/claude-code");
    let agents = home.join("Library/LaunchAgents");
    for d in [&project, &chat, &store, &agents] {
        std::fs::create_dir_all(d).unwrap();
    }
    let str_of = |p: &Path| p.to_string_lossy().into_owned();
    let w = vec![str_of(&project), str_of(&chat)];
    let (store_s, home_s) = (str_of(&store), str_of(&home));
    let spec = ProfileSpec {
        chat: "b1h",
        write_roots: &w,
        deny_read: &[],
        loopback_ports: &[],
        store: &store_s,
        store_reader: HARNESS,
        account_home: &home_s,
        bridge: None,
    };
    let text = chat_profile(&spec).expect("contract C7: the profile");
    let run = |prog: &str, args: &[&str], profile: bool| -> bool {
        let mut c = if profile {
            let mut c = Command::new("/usr/bin/sandbox-exec");
            c.arg("-p").arg(&text).arg(prog);
            c
        } else {
            Command::new(prog)
        };
        c.args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    let plist = agents.join("derm.b1h.plist");
    let rc = home.join(".zshrc");
    // The control: with no profile, the same user writes both.
    let control = run("/usr/bin/touch", &[&str_of(&plist)], false)
        && run("/usr/bin/touch", &[&str_of(&rc)], false);
    let _ = std::fs::remove_file(&plist);
    let _ = std::fs::remove_file(&rc);
    let control_launchctl = run("/bin/launchctl", &["version"], false);

    let in_project = run("/usr/bin/touch", &[&str_of(&project.join("f"))], true);
    let in_chat = run("/usr/bin/touch", &[&str_of(&chat.join("f"))], true);
    let wrote_plist = run("/usr/bin/touch", &[&str_of(&plist)], true) || plist.exists();
    let wrote_rc = run("/usr/bin/touch", &[&str_of(&rc)], true) || rc.exists();
    let ran_launchctl = run("/bin/launchctl", &["version"], true);

    assert!(control && control_launchctl, "the control failed");
    assert!(
        in_project && in_chat,
        "the chat cannot write its own folders"
    );
    assert!(
        !wrote_plist,
        "a chat wrote a LaunchAgent plist into the account's home"
    );
    assert!(
        !wrote_rc,
        "a chat wrote a start file into the account's home"
    );
    assert!(!ran_launchctl, "a chat ran /bin/launchctl");
}
