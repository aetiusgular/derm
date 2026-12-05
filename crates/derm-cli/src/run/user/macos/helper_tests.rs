//! The root helper's order and every refusal, on a recording [`Host`]
//! (lane B1, part 3). The system calls themselves are macOS's (M1).

use super::*;

const HOME: &str = "/private/var/lib/derm/agents/max";
const DIR: &str = "/private/var/lib/derm/agents/max/chats/c1";
const STORE: &str = "/private/var/lib/derm/agents/max/signin/claude-code";
const PLAN: &str = "/Users/p/.local/state/derm/plans/c1";
const HARNESS: &str = "/usr/local/lib/derm/harness/claude-code/claude";
const TOKEN: &str = "c0ffee00c0ffee00c0ffee00c0ffee00";
const PERSON: u32 = 501;
const UID: u32 = 47_611;

/// What the helper exec'd: argv and environment.
type Exec = (Vec<String>, Vec<(String, String)>);

/// Which step fails, if any.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fail {
    None,
    Audit,
    Account,
    RealPath,
    Plan,
    Session,
    NotNew,
    Sweep,
    Drop,
    Keychain,
    Token,
}

struct Fake {
    calls: Vec<String>,
    fail: Fail,
    auid: u32,
    acct: Account,
    plan_file: PlanFile,
    plan_text: String,
    real: Option<(&'static str, &'static str)>,
    default_kc: String,
    kc_exit: i32,
    swept: Option<Swept>,
    said: Vec<String>,
    token_written: Option<(String, String)>,
    exec: Option<Exec>,
}

impl Fake {
    fn new() -> Self {
        let plan = launch::encode_plan_with_token(
            &[
                (
                    "HTTPS_PROXY".to_string(),
                    "http://u:p@127.0.0.1:4001".to_string(),
                ),
                ("SECRET_FROM_THE_PERSON".to_string(), "x".to_string()),
            ],
            TOKEN,
        )
        .unwrap();
        Fake {
            calls: vec![],
            fail: Fail::None,
            auid: PERSON,
            acct: Account {
                uid: UID,
                gid: UID,
                home: HOME.into(),
            },
            plan_file: PlanFile {
                regular: true,
                owner: PERSON,
                mode: 0o100600,
                size: 100,
            },
            plan_text: plan,
            real: None,
            default_kc: expected_keychain(HOME),
            kc_exit: 36,
            swept: Some(Swept {
                bootout: None,
                rounds: 1,
                jobs: None,
            }),
            said: vec![],
            token_written: None,
            exec: None,
        }
    }
    fn step(&mut self, name: &str, f: Fail) -> Result<(), String> {
        self.calls.push(name.to_string());
        if self.fail == f {
            Err(format!("{name} failed"))
        } else {
            Ok(())
        }
    }
}

impl Host for Fake {
    fn clear_env(&mut self) {
        self.calls.push("clear_env".into());
    }
    fn audit_uid(&mut self) -> Result<u32, String> {
        self.step("audit_uid", Fail::Audit)?;
        Ok(self.auid)
    }
    fn account(&mut self, _name: &str) -> Result<Account, String> {
        self.step("account", Fail::Account)?;
        Ok(self.acct.clone())
    }
    fn real_path(&mut self, p: &str) -> Result<String, String> {
        self.step("real_path", Fail::RealPath)?;
        match self.real {
            Some((from, to)) if from == p => Ok(to.to_string()),
            _ => Ok(p.to_string()),
        }
    }
    fn read_plan(
        &mut self,
        _path: &str,
        check: &dyn Fn(PlanFile) -> Result<(), String>,
    ) -> Result<String, String> {
        self.step("read_plan", Fail::Plan)?;
        check(self.plan_file)?;
        self.calls.push("plan_read".into());
        Ok(self.plan_text.clone())
    }
    fn session_create(&mut self) -> Result<bool, String> {
        self.step("session_create", Fail::Session)?;
        Ok(self.fail != Fail::NotNew)
    }
    fn sweep(&mut self, _account: &str, _uid: u32, _gid: u32) -> Result<Swept, String> {
        self.step("sweep", Fail::Sweep)?;
        Ok(self.swept.take().unwrap())
    }
    fn drop_to(&mut self, uid: u32, gid: u32) -> Result<(), String> {
        assert_eq!((uid, gid), (UID, UID));
        self.step("drop_to", Fail::Drop)
    }
    fn keychain(&mut self, _home: &str, _expected: &str) -> Result<(String, i32), String> {
        self.step("keychain", Fail::Keychain)?;
        Ok((self.default_kc.clone(), self.kc_exit))
    }
    fn write_token(&mut self, path: &str, token: &str, uid: u32) -> Result<(), String> {
        assert_eq!(uid, UID);
        self.step("write_token", Fail::Token)?;
        self.token_written = Some((path.into(), token.into()));
        Ok(())
    }
    fn say(&mut self, line: &str) {
        self.said.push(line.into());
    }
    fn exec(&mut self, argv: &[String], env: &[(String, String)]) -> String {
        self.calls.push("exec".into());
        self.exec = Some((argv.to_vec(), env.to_vec()));
        "exec stub".into()
    }
}

fn argv(idle: bool) -> Vec<String> {
    let args = vec!["-p".to_string(), "hi".to_string()];
    let spec = super::super::LaunchSpec {
        account: "derm-max",
        home: HOME,
        chat: "c1",
        chat_dir: DIR,
        helper: "/usr/local/lib/derm/bin/derm-macos-account",
        harness: HARNESS,
        harness_args: &args,
        profile: "(version 1)\n(deny default)",
    };
    let line = super::super::helper_argv(&spec, PLAN, STORE, idle).unwrap();
    // What sudo runs: the helper and its arguments; the helper sees those
    // after its own name.
    assert_eq!(&line[..3], ["/usr/bin/sudo", "-n", "--"]);
    line[4..].to_vec()
}

const ALL: [&str; 13] = [
    "clear_env",
    "audit_uid",
    "account",
    "real_path",
    "real_path",
    "real_path",
    "read_plan",
    "plan_read",
    "session_create",
    "sweep",
    "drop_to",
    "keychain",
    "write_token",
];

#[test]
fn the_helper_runs_its_steps_in_order_and_execs_sandbox_exec_with_the_chat_env() {
    let mut h = Fake::new();
    let why = run(&mut h, &argv(true));
    assert!(why.contains("exec stub"), "{why}");
    let mut want: Vec<&str> = ALL.to_vec();
    want.push("exec");
    assert_eq!(h.calls, want);
    let (x, env) = h.exec.unwrap();
    assert_eq!(
        x[..4],
        [
            SANDBOX_EXEC.to_string(),
            "-p".into(),
            "(version 1)\n(deny default)".into(),
            HARNESS.into()
        ]
    );
    assert_eq!(x[4..], ["-p".to_string(), "hi".into()]);
    // The chat's environment: the token by file only, the person's other
    // names dropped, the kept plan name there.
    assert!(env
        .iter()
        .all(|(k, v)| !v.contains(TOKEN) && k != "DERM_CHAT_TOKEN"));
    assert!(env.iter().all(|(k, _)| k != "SECRET_FROM_THE_PERSON"));
    assert!(env.iter().any(|(k, _)| k == "HTTPS_PROXY"));
    assert!(env
        .iter()
        .any(|(k, v)| k == "DERM_CHAT_TOKEN_FILE" && v == &format!("{DIR}/token")));
    assert_eq!(
        h.token_written,
        Some((format!("{DIR}/token"), TOKEN.to_string()))
    );
    assert_eq!(h.said.len(), 1, "{:?}", h.said);
    assert!(h.said[0].contains("ran clean"), "{:?}", h.said);
}

#[test]
fn without_idle_the_helper_never_sweeps() {
    let mut h = Fake::new();
    run(&mut h, &argv(false));
    assert!(!h.calls.iter().any(|c| c == "sweep"), "{:?}", h.calls);
    assert!(h.calls.iter().any(|c| c == "exec"));
    assert!(h.said.is_empty());
}

/// Every failing step stops the helper there: nothing after it runs, and
/// above all no exec.
#[test]
fn each_failing_step_refuses_and_nothing_after_it_runs() {
    for (fail, last) in [
        (Fail::Audit, "audit_uid"),
        (Fail::Account, "account"),
        (Fail::RealPath, "real_path"),
        (Fail::Plan, "read_plan"),
        (Fail::Session, "session_create"),
        (Fail::NotNew, "session_create"),
        (Fail::Sweep, "sweep"),
        (Fail::Drop, "drop_to"),
        (Fail::Keychain, "keychain"),
        (Fail::Token, "write_token"),
    ] {
        let mut h = Fake::new();
        h.fail = fail;
        let why = run(&mut h, &argv(true));
        assert_eq!(h.calls.last().map(String::as_str), Some(last), "{fail:?}");
        assert!(h.exec.is_none(), "{fail:?}");
        assert!(!why.contains("exec stub"), "{fail:?}: {why}");
    }
}

fn refused_after(h: &mut Fake, args: &[String], last: &str, says: &str) {
    let why = run(h, args);
    assert!(h.exec.is_none(), "{why}");
    assert_eq!(h.calls.last().map(String::as_str), Some(last), "{why}");
    assert!(why.contains(says), "want {says:?} in {why}");
}

#[test]
fn the_caller_the_kernel_names_must_be_a_person() {
    for (auid, says) in [(0, "root or unset"), (u32::MAX, "root or unset")] {
        let mut h = Fake::new();
        h.auid = auid;
        refused_after(&mut h, &argv(true), "audit_uid", says);
    }
    let mut h = Fake::new();
    h.auid = UID;
    refused_after(&mut h, &argv(true), "account", "derm-max itself");
}

#[test]
fn the_account_must_be_the_registrys_with_the_named_home() {
    let mut h = Fake::new();
    h.acct.home = "/private/var/lib/derm/agents/other".into();
    refused_after(&mut h, &argv(true), "account", "home");
    let mut h = Fake::new();
    h.acct.gid = 0;
    refused_after(&mut h, &argv(true), "account", "group 0");
    let mut h = Fake::new();
    h.real = Some((DIR, "/private/var/lib/derm/agents/other/c1"));
    refused_after(&mut h, &argv(true), "real_path", "by its real path");
}

#[test]
fn the_plan_file_is_checked_before_a_byte_is_read_and_must_carry_one_token() {
    for (f, says) in [
        (
            PlanFile {
                regular: true,
                owner: 0,
                mode: 0o100600,
                size: 10,
            },
            "not the caller's",
        ),
        (
            PlanFile {
                regular: true,
                owner: PERSON,
                mode: 0o100644,
                size: 10,
            },
            "others can read",
        ),
        (
            PlanFile {
                regular: false,
                owner: PERSON,
                mode: 0o010600,
                size: 0,
            },
            "not a regular file",
        ),
    ] {
        let mut h = Fake::new();
        h.plan_file = f;
        refused_after(&mut h, &argv(true), "read_plan", says);
    }
    let mut h = Fake::new();
    h.plan_text = launch::encode_plan(&[("HTTPS_PROXY".into(), "x".into())]).unwrap();
    refused_after(&mut h, &argv(true), "plan_read", "no DERM_CHAT_TOKEN line");
    let mut h = Fake::new();
    h.plan_text = format!("{}DERM_CHAT_TOKEN=again0000000000000\n", h.plan_text);
    refused_after(&mut h, &argv(true), "plan_read", "more than one");
    let mut h = Fake::new();
    h.plan_text = "not a line\n".into();
    refused_after(&mut h, &argv(true), "plan_read", "not NAME=value");
    // Case 286: a subscription token in the plan refuses, before the token
    // is written.
    let mut h = Fake::new();
    h.plan_text =
        launch::encode_plan_with_token(&[("CLAUDE_CODE_OAUTH_TOKEN".into(), "sk-x".into())], TOKEN)
            .unwrap();
    refused_after(&mut h, &argv(true), "keychain", "case 286");
    assert!(h.token_written.is_none());
}

#[test]
fn the_keychain_must_be_derms_locked_default_in_the_new_session() {
    let mut h = Fake::new();
    h.kc_exit = 0;
    refused_after(&mut h, &argv(true), "keychain", "unlocked");
    let mut h = Fake::new();
    h.default_kc = format!("{HOME}/Library/Keychains/login.keychain-db");
    refused_after(
        &mut h,
        &argv(true),
        "keychain",
        "not derm's locked keychain",
    );
    assert!(h.token_written.is_none());
}

#[test]
fn a_failed_bootout_and_its_job_check_are_said_before_the_chat() {
    let mut h = Fake::new();
    h.swept = Some(Swept {
        bootout: Some("launchctl bootout user/47611: exit status: 5: x".into()),
        rounds: 2,
        jobs: Some("launchctl print user/47611: no job listed".into()),
    });
    run(&mut h, &argv(true));
    assert!(
        h.said[0].contains("exit status: 5") && h.said[0].contains("no job listed"),
        "{:?}",
        h.said
    );
}

#[test]
fn the_arguments_refuse_anything_helper_argv_would_not_write() {
    let good = argv(true);
    assert!(parse_args(&good).is_ok());
    let a = parse_args(&good).unwrap();
    assert!(a.idle && a.store == STORE && a.plan == PLAN && a.harness == HARNESS);
    let swap = |from: &str, to: &str| -> Vec<String> {
        let mut v = good.clone();
        let i = v.iter().position(|x| x == from).unwrap();
        v[i] = to.to_string();
        v
    };
    let with = |flag: &str, val: &str| -> Vec<String> {
        let mut v = good.clone();
        let i = v.iter().position(|x| x == flag).unwrap();
        v[i + 1] = val.to_string();
        v
    };
    let mut cases: Vec<(Vec<String>, &str)> = vec![
        (swap("--store", "--shop"), "unknown argument"),
        (with("--account", "root"), "not an agent account"),
        (with("--chat", "../x"), "not a chat id"),
        (
            with("--chat-dir", "/private/var/lib/derm/agents/other/c1"),
            "not inside",
        ),
        (
            with("--store", "/private/var/lib/derm/agents/max/Library"),
            "signin",
        ),
        (with("--plan", "plans/c1"), "plain absolute"),
        (with("--profile", " "), "profile"),
        (swap(HARNESS, "/opt/homebrew/bin/claude"), "not under"),
    ];
    let mut twice = good.clone();
    twice.insert(0, "--idle".to_string());
    twice.insert(0, "--idle".to_string());
    cases.push((twice, "twice"));
    let mut dup = good.clone();
    dup.splice(0..0, ["--chat".to_string(), "c2".to_string()]);
    cases.push((dup, "given twice"));
    let no_end: Vec<String> = good.iter().take_while(|x| *x != "--").cloned().collect();
    cases.push((no_end, "no `--`"));
    let mut missing = good.clone();
    let i = missing.iter().position(|x| x == "--plan").unwrap();
    missing.drain(i..i + 2);
    cases.push((missing, "--plan is missing"));
    for (v, says) in cases {
        let e = parse_args(&v).unwrap_err();
        assert!(e.contains(says), "want {says:?} in {e}");
        // And the helper refuses there, before the kernel is asked anything.
        let mut h = Fake::new();
        run(&mut h, &v);
        assert_eq!(h.calls, ["clear_env"], "{v:?}");
    }
}

#[test]
fn the_plan_carries_the_token_on_its_own_line_and_split_takes_it_out() {
    let text = launch::encode_plan_with_token(&[("A".into(), "1".into())], TOKEN).unwrap();
    let (t, rest) = launch::split_token(launch::decode_plan(&text).unwrap()).unwrap();
    assert_eq!(t, TOKEN);
    assert_eq!(rest, vec![("A".to_string(), "1".to_string())]);
    assert!(
        launch::encode_plan_with_token(&[("DERM_CHAT_TOKEN".into(), "x".into())], TOKEN).is_err()
    );
}

/// Integration I-2: the helper's account is the macOS registry's entry,
/// with the file's top-level `gid`; anything else refuses.
#[test]
fn i2_the_helpers_account_is_the_registrys_entry_with_its_gid() {
    use crate::agents::macos::install::Os;
    use crate::run::user::accounts::parse_os;
    let text = r#"{"version":1,"group":"derm-agents","gid":601,"accounts":[
        {"name":"derm-max","uid":601,"subscription":"Claude Max","home":"/private/var/lib/derm/agents/max"}]}"#;
    let reg = parse_os(text, Os::MacOs).unwrap();
    assert_eq!(
        registry_account(&reg, "derm-max"),
        Ok(Account {
            uid: 601,
            gid: 601,
            home: HOME.into()
        })
    );
    let r = registry_account(&reg, "derm-ann").unwrap_err();
    assert!(r.contains("derm-ann") && r.contains("refused"), "{r}");
    let no_gid = parse_os(text, Os::MacOs).map(|mut r| {
        r.gid = None;
        r
    });
    let r = registry_account(&no_gid.unwrap(), "derm-max").unwrap_err();
    assert!(r.contains("gid"), "{r}");
}
