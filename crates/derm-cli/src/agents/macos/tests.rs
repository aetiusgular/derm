//! Lane B3, part 2: `derm agents` on macOS (contracts C3, C5, C10). The
//! commands run against a hand-written host that records every line and
//! answers with exit codes chosen here (rules 9.12: no real tool's output is
//! copied; every test that uses it says `handwritten`). Paths come from lane
//! B2's `agent_home(Os::MacOs, ..)` (the base's stub on this branch, B2's
//! real rule after integration), never written out here.

use super::cli::{self, Host};
use super::install::{agent_home, Os};
use super::signin::{self, LoginEnvSpec, LoginSpec};
use crate::agents::harness;
use crate::agents::registry::Account;
use crate::connect::write::Confirm;
use crate::run::user::macos::KeychainProbe;

fn account(slug: &str) -> Account {
    Account {
        slug: slug.into(),
        name: format!("derm-{slug}"),
        uid: 601,
        subscription: "Person's Max".into(),
        home: agent_home(Os::MacOs, slug),
    }
}

const CLAUDE: &str = "/usr/local/lib/derm/bin/claude";

fn claude() -> &'static harness::SignIn {
    harness::find("claude-code").unwrap()
}

fn codex() -> &'static harness::SignIn {
    harness::find("codex").unwrap()
}

// ---- the pure half (`signin.rs`) ----

#[test]
fn each_store_is_signin_harness_under_the_accounts_home() {
    let a = account("work");
    let home = signin::account_home(&a).unwrap();
    assert_eq!(home, agent_home(Os::MacOs, "work"));
    for h in ["claude-code", "codex", "pi"] {
        assert_eq!(
            signin::store_dir(&home, h).unwrap(),
            format!("{home}/signin/{h}")
        );
    }
    assert!(signin::store_dir(&home, "gemini").is_err());
    assert!(signin::store_dir("relative/home", "codex").is_err());
    assert_eq!(
        signin::store_file("claude-code").as_deref(),
        Some("signin/claude-code/.credentials.json")
    );
    assert_eq!(
        signin::store_file("codex").as_deref(),
        Some("signin/codex/auth.json")
    );
    assert_eq!(
        signin::store_file("pi").as_deref(),
        Some("signin/pi/auth.json")
    );
}

#[test]
fn a_home_or_name_the_contract_does_not_give_refuses() {
    let mut a = account("work");
    a.home = "/Users/derm-work".into();
    assert!(signin::account_home(&a)
        .unwrap_err()
        .contains("contract C3"));
    let mut a = account("work");
    a.home = format!("{}/../other", agent_home(Os::MacOs, "work"));
    assert!(signin::account_home(&a).is_err());
    let mut a = account("work");
    a.name = "person".into();
    assert!(signin::account_home(&a).is_err());
    let mut a = account("work");
    a.uid = 0;
    assert!(signin::account_home(&a).is_err());
    let mut a = account("Work");
    a.name = "derm-Work".into();
    assert!(signin::account_home(&a).is_err());
}

#[test]
fn plain_paths_only() {
    for ok in ["/usr/local/lib/derm/bin/claude", "/a"] {
        assert!(signin::plain_abs(ok), "{ok}");
    }
    for bad in [
        "", "/", "rel/x", "/a/", "/a//b", "/a/./b", "/a/../b", "/a\nb", "/a\0b",
    ] {
        assert!(!signin::plain_abs(bad), "{bad:?}");
    }
}

#[test]
fn claude_codes_login_env_names_its_store_and_carries_the_proxy_off_argv() {
    let a = account("work");
    let home = agent_home(Os::MacOs, "work");
    let store = format!("{home}/signin/claude-code");
    let env = signin::login_env(&LoginEnvSpec {
        account: &a,
        harness: "claude-code",
        store: &store,
        proxy: Some("http://u:secret@127.0.0.1:4000"),
        term: Some("xterm-256color"),
        lang: Some("en_US.UTF-8"),
    })
    .unwrap();
    let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    assert_eq!(get("CLAUDE_SECURESTORAGE_CONFIG_DIR"), Some(store.as_str()));
    assert_eq!(get("HOME"), Some(home.as_str()));
    assert_eq!(get("USER"), Some("derm-work"));
    assert_eq!(get("LOGNAME"), Some("derm-work"));
    assert_eq!(get("PATH"), Some(signin::LOGIN_PATH));
    assert_eq!(get("DISABLE_AUTOUPDATER"), Some("1"));
    assert_eq!(get("HTTPS_PROXY"), Some("http://u:secret@127.0.0.1:4000"));
    assert_eq!(get("https_proxy"), Some("http://u:secret@127.0.0.1:4000"));
    assert_eq!(get("NO_PROXY"), Some(""));
    assert_eq!(get("TERM"), Some("xterm-256color"));
    assert_eq!(get("CODEX_HOME"), None);
    // No folder of a home on PATH (box research BR-4).
    assert!(!signin::LOGIN_PATH.contains("/Users/") && !signin::LOGIN_PATH.contains(&home));
    // Each name once.
    let mut names: Vec<&str> = env.iter().map(|(n, _)| n.as_str()).collect();
    names.sort_unstable();
    let n = names.len();
    names.dedup();
    assert_eq!(names.len(), n);
}

#[test]
fn codexs_login_env_is_its_home_in_the_store_and_unplain_terminal_values_drop() {
    let a = account("work");
    let store = format!("{}/signin/codex", agent_home(Os::MacOs, "work"));
    let env = signin::login_env(&LoginEnvSpec {
        account: &a,
        harness: "codex",
        store: &store,
        proxy: None,
        term: Some("xterm\nEVIL=1"),
        lang: Some("has space"),
    })
    .unwrap();
    let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    assert_eq!(get("CODEX_HOME"), Some(store.as_str()));
    assert_eq!(get("CLAUDE_SECURESTORAGE_CONFIG_DIR"), None);
    assert_eq!(get("DISABLE_AUTOUPDATER"), None);
    assert_eq!(get("HTTPS_PROXY"), None);
    assert_eq!(get("TERM"), None);
    assert_eq!(get("LANG"), None);
}

#[test]
fn a_login_env_refuses_another_store_or_a_proxy_with_a_line_break() {
    let a = account("work");
    let home = agent_home(Os::MacOs, "work");
    let other = format!("{home}/signin/codex");
    assert!(signin::login_env(&LoginEnvSpec {
        account: &a,
        harness: "claude-code",
        store: &other,
        proxy: None,
        term: None,
        lang: None,
    })
    .is_err());
    let store = format!("{home}/signin/claude-code");
    assert!(signin::login_env(&LoginEnvSpec {
        account: &a,
        harness: "claude-code",
        store: &store,
        proxy: Some("http://x@127.0.0.1:1\nX=1"),
        term: None,
        lang: None,
    })
    .is_err());
}

/// Contract C5's rules for the line: sudo by path with `-n` only, the root
/// helper, no `NAME=value` word, no `-E`/`--preserve-env`/`-u`/`-H`/`-i`/`-s`.
fn assert_c5_line(argv: &[String]) {
    assert_eq!(argv[0], "/usr/bin/sudo");
    assert_eq!(argv[1], "-n");
    assert_eq!(argv[2], "--");
    assert_eq!(argv[3], signin::HELPER);
    let helper_args = &argv[4..argv.iter().skip(3).position(|w| w == "--").unwrap() + 3];
    for w in argv.iter().take(3 + helper_args.len() + 1) {
        assert!(!w.contains('=') || w.starts_with('/'), "{w}");
        assert!(
            !["-E", "-u", "-H", "-i", "-s"].contains(&w.as_str())
                && !w.starts_with("--preserve-env"),
            "{w}"
        );
    }
}

#[test]
fn the_login_line_is_c5s_root_step_with_no_secret() {
    let a = account("work");
    let home = agent_home(Os::MacOs, "work");
    let argv = signin::login_argv(&LoginSpec {
        account: &a,
        harness: claude(),
        program: CLAUDE,
        words: &["auth", "login"],
        plan: "/private/var/folders/x/derm-plan-1",
    })
    .unwrap();
    assert_c5_line(&argv);
    let at = |w: &str| argv.iter().position(|x| x == w).unwrap();
    assert_eq!(argv[4], signin::LOGIN_MODE);
    assert_eq!(argv[at("--account") + 1], "derm-work");
    assert_eq!(argv[at("--home") + 1], home);
    assert_eq!(
        argv[at("--store") + 1],
        format!("{home}/signin/claude-code")
    );
    assert_eq!(argv[at("--plan") + 1], "/private/var/folders/x/derm-plan-1");
    let sep = at("--");
    // The first `--` is sudo's; the helper's is the second.
    let sep2 = argv.iter().skip(sep + 1).position(|w| w == "--").unwrap() + sep + 1;
    assert_eq!(argv[sep2 + 1], CLAUDE);
    assert_eq!(&argv[argv.len() - 2..], ["auth", "login"]);
    // Claude Code's flag block carries the store and the updater keys, no
    // credential.
    let block = &argv[at("--settings") + 1];
    let v: serde_json::Value = serde_json::from_str(block).unwrap();
    assert_eq!(
        v["env"]["CLAUDE_SECURESTORAGE_CONFIG_DIR"],
        format!("{home}/signin/claude-code")
    );
    assert_eq!(v["env"]["DISABLE_AUTOUPDATER"], "1");
    assert_eq!(v["env"]["PATH"], signin::LOGIN_PATH);
    assert!(!argv
        .iter()
        .any(|w| w.contains("PROXY") || w.contains("proxy")));
    // SI-1 F2 on macOS (red first; docs/si1_signin_research.md section 5):
    // `--setting-sources=`, one word with an empty list, right after the
    // block and before `auth`, so the sign-in reads no user, project or
    // local settings, as on Linux.
    assert_eq!(
        &argv[at("--settings") + 2..],
        ["--setting-sources=", "auth", "login"]
    );
}

#[test]
fn codexs_line_has_no_flag_block_and_its_words_follow_the_program() {
    let a = account("work");
    let argv = signin::login_argv(&LoginSpec {
        account: &a,
        harness: codex(),
        program: "/usr/local/lib/derm/bin/codex",
        words: &["login", "--device-auth"],
        plan: "/tmp/p",
    })
    .unwrap();
    assert_c5_line(&argv);
    assert!(!argv.iter().any(|w| w == "--settings"));
    assert_eq!(
        &argv[argv.len() - 3..],
        ["/usr/local/lib/derm/bin/codex", "login", "--device-auth"]
    );
}

#[test]
fn a_harness_outside_root_lib_or_an_unplain_plan_refuses() {
    let a = account("work");
    for program in [
        "/opt/homebrew/bin/claude",
        "/usr/local/lib/derm/../../bin/claude",
        "claude",
        "/usr/local/lib/dermx/claude",
    ] {
        let e = signin::login_argv(&LoginSpec {
            account: &a,
            harness: claude(),
            program,
            words: &["auth", "login"],
            plan: "/tmp/p",
        });
        assert!(e.is_err(), "{program}");
    }
    assert!(signin::login_argv(&LoginSpec {
        account: &a,
        harness: claude(),
        program: CLAUDE,
        words: &["auth", "login"],
        plan: "relative",
    })
    .is_err());
    assert!(signin::login_argv(&LoginSpec {
        account: &a,
        harness: claude(),
        program: CLAUDE,
        words: &["auth\nlogin"],
        plan: "/tmp/p",
    })
    .is_err());
}

#[test]
fn status_asks_only_for_the_known_store_files_through_the_helper() {
    let a = account("work");
    let argv = signin::present_argv(&a, "signin/codex/auth.json").unwrap();
    assert_c5_line(&argv);
    assert_eq!(argv[4], signin::PRESENT_MODE);
    assert_eq!(argv.last().unwrap(), "signin/codex/auth.json");
    for bad in [
        "signin/codex/../../.ssh/id_ed25519",
        ".claude/.credentials.json",
        "/etc/passwd",
    ] {
        assert!(signin::present_argv(&a, bad).is_err(), "{bad}");
    }
}

#[test]
fn the_logins_keychain_check_refuses_outside_a_new_session() {
    let p = KeychainProbe {
        in_new_session: false,
        default_keychain: "/private/var/lib/derm/agents/work/Library/Keychains/derm.keychain-db",
        expected: "/private/var/lib/derm/agents/work/Library/Keychains/derm.keychain-db",
        show_info_exit: 36,
    };
    assert!(signin::login_keychain_check(&p).is_err());
}

/// Needs lane B1's `keychain_verdict` (the base's stub refuses every
/// reading on this branch); its `ignore` goes at integration, when B1's is
/// in.
#[test]
fn the_logins_keychain_check_passes_the_locked_default_keychain() {
    let kc = "/private/var/lib/derm/agents/work/Library/Keychains/derm.keychain-db";
    let p = KeychainProbe {
        in_new_session: true,
        default_keychain: kc,
        expected: kc,
        show_info_exit: 36,
    };
    signin::login_keychain_check(&p).unwrap();
    let unlocked = KeychainProbe {
        show_info_exit: 0,
        ..p
    };
    assert!(signin::login_keychain_check(&unlocked)
        .unwrap_err()
        .starts_with("derm agents login:"));
}

#[test]
fn codexs_mcp_oauth_pin_names_the_file_store_as_one_toml_string() {
    let [flag, kv] = signin::CODEX_MCP_FILE_STORE;
    assert_eq!(flag, "-c");
    let (k, v) = kv.split_once('=').unwrap();
    assert_eq!(k, "mcp_oauth_credentials_store");
    // Codex parses the value as TOML (`_x_ = <value>`): a quoted string.
    let t: toml_edit::DocumentMut = format!("_x_ = {v}").parse().unwrap();
    assert_eq!(t["_x_"].as_str(), Some("file"));
}

// ---- the commands (`cli.rs`), on a hand-written host ----

#[derive(Default)]
struct Rec {
    accounts: Vec<Account>,
    accounts_err: Option<String>,
    default: Option<String>,
    /// Exit code per helper mode (`--login`, `--present`).
    login_exit: Option<i32>,
    present_exit: Option<i32>,
    ran: Vec<(Vec<String>, bool)>,
    plans: Vec<Vec<(String, String)>>,
    removed: Vec<String>,
    installed: Vec<(String, String)>,
    install_adds: bool,
    /// `prepare_install` calls, what it shows, or why it refuses.
    prepared: usize,
    prepare_shows: Option<String>,
    prepare_err: Option<String>,
}

impl Host for Rec {
    fn accounts(&mut self) -> Result<Vec<Account>, String> {
        match &self.accounts_err {
            Some(e) => Err(e.clone()),
            None => Ok(self.accounts.clone()),
        }
    }
    fn default_slug(&mut self) -> Option<String> {
        self.default.clone()
    }
    fn harness_path(&self, program: &str) -> Result<String, String> {
        Ok(format!("/usr/local/lib/derm/bin/{program}"))
    }
    fn write_plan(&mut self, env: &[(String, String)]) -> Result<String, String> {
        self.plans.push(env.to_vec());
        Ok(format!("/private/tmp/derm-plan-{}", self.plans.len()))
    }
    fn remove_plan(&mut self, path: &str) {
        self.removed.push(path.into());
    }
    fn run(&mut self, argv: &[String], interactive: bool) -> Result<Option<i32>, String> {
        self.ran.push((argv.to_vec(), interactive));
        Ok(match argv.get(4).map(String::as_str) {
            Some(signin::LOGIN_MODE) => self.login_exit,
            Some(signin::PRESENT_MODE) => self.present_exit,
            _ => Some(99),
        })
    }
    fn prepare_install(&mut self) -> Result<Option<String>, String> {
        self.prepared += 1;
        match &self.prepare_err {
            Some(e) => Err(e.clone()),
            None => Ok(self.prepare_shows.clone()),
        }
    }
    fn install(&mut self, slug: &str, label: &str) -> Result<i32, String> {
        self.installed.push((slug.into(), label.into()));
        if self.install_adds {
            self.accounts.push(account(slug));
        }
        Ok(0)
    }
}

struct Yes(bool);
impl Confirm for Yes {
    fn confirm(&mut self, _q: &str) -> Result<bool, String> {
        Ok(self.0)
    }
}

struct Out {
    code: u8,
    out: String,
    err: String,
}

fn go(host: &mut Rec, terminal: bool, in_chat: Option<&str>, yes: bool, args: &[&str]) -> Out {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut c = Yes(yes);
    let env = |k: &str| match k {
        "TERM" => Some("xterm-256color".to_string()),
        _ => None,
    };
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let code = cli::run(
        &mut cli::Ctx {
            terminal,
            in_chat: in_chat.map(str::to_string),
            confirm: &mut c,
            env: &env,
            host,
            out: &mut out,
            err: &mut err,
        },
        &args,
    );
    Out {
        code,
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
    }
}

#[test]
fn handwritten_login_runs_the_harness_through_the_root_step_with_the_proxy_in_the_plan_only() {
    let mut h = Rec {
        accounts: vec![account("work")],
        login_exit: Some(0),
        present_exit: Some(0),
        ..Default::default()
    };
    let o = go(
        &mut h,
        true,
        None,
        true,
        &["login", "claude-code", "--account", "work"],
    );
    assert_eq!(o.code, 0, "{}{}", o.out, o.err);
    let (argv, interactive) = &h.ran[0];
    assert!(
        *interactive,
        "the sign-in takes the pasted code on this terminal"
    );
    assert_c5_line(argv);
    assert_eq!(argv[4], signin::LOGIN_MODE);
    assert_eq!(&argv[argv.len() - 2..], ["auth", "login"]);
    let plan = &h.plans[0];
    let proxy = &plan.iter().find(|(k, _)| k == "HTTPS_PROXY").unwrap().1;
    assert!(proxy.starts_with("http://") && proxy.contains("@127.0.0.1:"));
    // The credential never reaches argv or what derm prints.
    let cred = proxy
        .trim_start_matches("http://")
        .split('@')
        .next()
        .unwrap();
    assert!(!cred.is_empty());
    assert!(!argv.iter().any(|w| w.contains(cred)));
    assert!(!o.out.contains(cred) && !o.err.contains(cred));
    assert_eq!(h.removed, vec!["/private/tmp/derm-plan-1".to_string()]);
    // Then the store file is asked for, without a terminal.
    let (p, inter) = &h.ran[1];
    assert!(!inter);
    assert_eq!(p.last().unwrap(), "signin/claude-code/.credentials.json");
    assert!(o.out.contains("paste the code"), "{}", o.out);
    assert!(
        o.out.contains("has claude-code's sign-in file"),
        "{}",
        o.out
    );
}

#[test]
fn handwritten_login_refuses_inside_a_chat_without_a_terminal_or_for_an_unknown_harness() {
    let mut h = Rec {
        accounts: vec![account("work")],
        login_exit: Some(0),
        ..Default::default()
    };
    let o = go(
        &mut h,
        true,
        Some("DERM_CHAT_TOKEN_FILE is set"),
        true,
        &["login", "codex", "--account", "work"],
    );
    assert_eq!(o.code, 1);
    assert!(o.err.contains("inside a chat"));
    let o = go(
        &mut h,
        false,
        None,
        true,
        &["login", "codex", "--account", "work"],
    );
    assert_eq!(o.code, 1);
    assert!(o.err.contains("terminal"));
    let o = go(
        &mut h,
        true,
        None,
        true,
        &["login", "pi", "--account", "work"],
    );
    assert_eq!(o.code, 2);
    let o = go(
        &mut h,
        true,
        None,
        true,
        &["login", "codex", "--account", "other"],
    );
    assert_eq!(o.code, 1);
    assert!(h.ran.is_empty() && h.plans.is_empty());
}

#[test]
fn handwritten_login_refuses_an_account_whose_home_is_not_c3s() {
    let mut a = account("work");
    a.home = "/Users/derm-work".into();
    let mut h = Rec {
        accounts: vec![a],
        login_exit: Some(0),
        ..Default::default()
    };
    let o = go(
        &mut h,
        true,
        None,
        true,
        &["login", "codex", "--account", "work"],
    );
    assert_eq!(o.code, 1);
    assert!(o.err.contains("contract C3"), "{}", o.err);
    assert!(h.ran.is_empty());
}

#[test]
fn handwritten_a_failed_sign_in_says_so_and_still_removes_the_plan() {
    let mut h = Rec {
        accounts: vec![account("work")],
        default: Some("work".into()),
        login_exit: Some(1),
        present_exit: Some(3),
        ..Default::default()
    };
    let o = go(&mut h, true, None, true, &["login", "codex"]);
    assert_eq!(o.code, 1);
    assert!(o.err.contains("the sign-in ended (exit 1)"), "{}", o.err);
    assert_eq!(h.removed.len(), 1);
    assert!(o.out.contains("has no codex sign-in file"), "{}", o.out);
    let plan = &h.plans[0];
    assert!(plan
        .iter()
        .any(|(k, v)| k == "CODEX_HOME" && v.ends_with("/signin/codex")));
}

#[test]
fn handwritten_logout_runs_the_harness_logout_and_names_the_revoke() {
    let mut h = Rec {
        accounts: vec![account("work")],
        login_exit: Some(0),
        present_exit: Some(3),
        ..Default::default()
    };
    // No terminal needed for a sign-out.
    let o = go(
        &mut h,
        false,
        None,
        true,
        &["logout", "claude-code", "--account", "work"],
    );
    assert_eq!(o.code, 0, "{}", o.err);
    let (argv, _) = &h.ran[0];
    assert_eq!(&argv[argv.len() - 2..], ["auth", "logout"]);
    // SI-1 F2 on macOS (red first): nor does the logout.
    assert_eq!(argv[argv.len() - 3], "--setting-sources=");
    assert!(o.out.contains(claude().revoke));
}

#[test]
fn handwritten_status_reads_presence_only_and_says_unknown_when_the_helper_cannot_answer() {
    let mut h = Rec {
        accounts: vec![account("work")],
        present_exit: Some(0),
        ..Default::default()
    };
    let o = go(&mut h, false, None, false, &["status"]);
    assert_eq!(o.code, 0);
    assert!(
        o.out.contains("claude-code sign-in file there"),
        "{}",
        o.out
    );
    assert!(o.out.contains("codex sign-in file there"));
    assert!(o.out.contains("pi sign-in file there"));
    assert_eq!(h.ran.len(), 3);
    assert!(h
        .ran
        .iter()
        .all(|(a, i)| !i && a[4] == signin::PRESENT_MODE));
    // sudo's own refusal (exit 1: no rule, a password asked) is unknown.
    let mut h = Rec {
        accounts: vec![account("work")],
        present_exit: Some(1),
        ..Default::default()
    };
    let o = go(&mut h, false, None, false, &["status", "--account", "work"]);
    assert!(o.out.contains("codex unknown"), "{}", o.out);
    assert!(o.out.contains("could not answer"));
    let mut h = Rec {
        accounts: vec![account("work")],
        present_exit: Some(3),
        ..Default::default()
    };
    let o = go(&mut h, false, None, false, &["status"]);
    assert!(o.out.contains("codex no sign-in file"), "{}", o.out);
}

#[test]
fn handwritten_add_prints_the_installer_line_and_runs_it_only_on_a_yes() {
    let mut h = Rec {
        install_adds: true,
        ..Default::default()
    };
    let o = go(
        &mut h,
        true,
        None,
        false,
        &["add", "work", "--subscription", "Person's Max", "--print"],
    );
    assert_eq!(o.code, 0);
    assert!(o.out.contains("install.sh --account work"), "{}", o.out);
    assert!(o.out.contains("uninstall.sh --account work"));
    assert!(o.out.contains(&agent_home(Os::MacOs, "work")));
    assert!(h.installed.is_empty());
    // B3-R4: the installer line carries the label, quoted for a shell.
    assert!(
        o.out
            .contains("install.sh --account work --subscription 'Person'\\''s Max'"),
        "{}",
        o.out
    );
    let o = go(
        &mut h,
        true,
        None,
        false,
        &["add", "work", "--subscription", "Max"],
    );
    assert_eq!(o.code, 1);
    assert!(h.installed.is_empty());
    let o = go(
        &mut h,
        true,
        None,
        true,
        &["add", "work", "--subscription", "Max"],
    );
    assert_eq!(o.code, 0, "{}", o.err);
    assert_eq!(h.installed, vec![("work".to_string(), "Max".to_string())]);
    // Set up already.
    let o = go(
        &mut h,
        true,
        None,
        true,
        &["add", "work", "--subscription", "Max"],
    );
    assert_eq!(o.code, 1);
    assert!(o.err.contains("set up already"));
}

#[test]
fn handwritten_add_refuses_a_bad_slug_or_label_or_inside_a_chat() {
    let mut h = Rec::default();
    assert_eq!(
        go(
            &mut h,
            true,
            None,
            true,
            &["add", "Work", "--subscription", "x"]
        )
        .code,
        2
    );
    assert_eq!(
        go(
            &mut h,
            true,
            None,
            true,
            &["add", "agent", "--subscription", "x"]
        )
        .code,
        2
    );
    assert_eq!(
        go(
            &mut h,
            true,
            None,
            true,
            &["add", "work", "--subscription", " x"]
        )
        .code,
        2
    );
    assert_eq!(go(&mut h, true, None, true, &["add", "work"]).code, 2);
    let o = go(
        &mut h,
        true,
        Some("a derm run (pid 9)"),
        true,
        &["add", "work", "--subscription", "x"],
    );
    assert_eq!(o.code, 1);
    assert!(h.installed.is_empty());
}

#[test]
fn handwritten_list_names_each_account_and_a_home_that_is_not_c3s() {
    let mut bad = account("old");
    bad.home = "/Users/derm-old".into();
    let mut h = Rec {
        accounts: vec![account("work"), bad],
        default: Some("work".into()),
        ..Default::default()
    };
    let o = go(&mut h, false, None, false, &["list"]);
    assert_eq!(o.code, 0);
    assert!(o.out.contains("derm-work (default)  uid 601"), "{}", o.out);
    assert!(o.out.contains("not usable"), "{}", o.out);
    let mut h = Rec {
        accounts_err: Some("/private/etc/derm/agents.json: missing".into()),
        ..Default::default()
    };
    let o = go(&mut h, false, None, false, &["list"]);
    assert_eq!(o.code, 0);
    assert!(o.err.contains("acting as if there are no accounts"));
    assert!(o.out.contains("no agent accounts"));
    assert_eq!(go(&mut h, false, None, false, &["nope"]).code, 2);
}

/// Fix 1a (review 1 M1): every root command `add` prints names its program
/// by an absolute path or by derm's own installer folder.
#[test]
fn fix1a_add_prints_no_root_command_relative_to_the_current_folder() {
    let mut h = Rec::default();
    let o = go(
        &mut h,
        true,
        None,
        false,
        &["add", "work", "--subscription", "Max", "--print"],
    );
    assert_eq!(o.code, 0);
    assert_eq!(
        crate::agents::macos::install::relative_root_commands(&o.out),
        Vec::<String>::new(),
        "{}",
        o.out
    );
}

/// P4C-4: `add` reads this derm (and runs every check root's run needs)
/// before it asks, and shows what it read: a "no" still found it read; a
/// refusal there asks nothing and runs nothing; `--print` reads nothing.
#[test]
fn handwritten_add_reads_this_derm_before_the_yes_and_shows_it() {
    let mut h = Rec {
        prepare_shows: Some("this derm: /opt/derm (sha256 0123abcd)".into()),
        ..Default::default()
    };
    let o = go(
        &mut h,
        true,
        None,
        false,
        &["add", "work", "--subscription", "Max"],
    );
    assert_eq!((o.code, h.prepared), (1, 1), "{}{}", o.out, o.err);
    let shown = o
        .out
        .find("this derm: /opt/derm (sha256 0123abcd)")
        .expect(&o.out);
    assert!(shown < o.out.find("not run").unwrap(), "{}", o.out);
    assert!(h.installed.is_empty());
    let o = go(
        &mut h,
        true,
        None,
        true,
        &["add", "work", "--subscription", "Max", "--print"],
    );
    assert_eq!((o.code, h.prepared), (0, 1));
    let mut h = Rec {
        prepare_err: Some("this derm's program: gone".into()),
        ..Default::default()
    };
    let o = go(
        &mut h,
        true,
        None,
        true,
        &["add", "work", "--subscription", "Max"],
    );
    assert_eq!(o.code, 1);
    assert!(
        o.err.contains("this derm's program: gone; not run"),
        "{}",
        o.err
    );
    assert!(h.installed.is_empty());
}
