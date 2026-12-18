//! The root helper's order and every refusal, on a recording [`Host`]
//! (lane B1, part 3). The system calls themselves are macOS's (M1).

use super::*;

const HOME: &str = "/private/var/lib/derm/agents/max";
const DIR: &str = "/private/var/lib/derm/agents/max/chats/c1";
const STORE: &str = "/private/var/lib/derm/agents/max/signin/claude-code";
const PLAN: &str = "/Users/p/.local/state/derm/plans/c1";
const HARNESS: &str = "/usr/local/lib/derm/bin/claude";
const TOKEN: &str = "c0ffee00c0ffee00c0ffee00c0ffee00";
const PERSON: u32 = 501;
const UID: u32 = 47_611;

/// What the helper exec'd: argv and environment.
type Exec = (Vec<String>, Vec<(String, String)>);

/// Which step fails, if any.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fail {
    None,
    Settings,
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
    Walls,
    Leave,
    /// G2a line 4: the harness fails its pin.
    Harness,
    /// G2a line 5: the project home cannot be made ready.
    Home,
    /// G2b PA-6b: the Codex home cannot be made ready (its `.env`).
    CodexHome,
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
    /// I-6: the system log's entries, with how many calls came before.
    logged: Vec<(usize, SweepLog)>,
    token_written: Option<(String, String)>,
    exec: Option<Exec>,
    /// What `lstat` answers, by path; anything else is not there.
    stats: Vec<(String, FileStat)>,
    out: Vec<String>,
    /// P3B-R2: the folders made, as `<home>/<rel>`, with the ids given.
    made: Vec<(String, u32, u32)>,
    script: Option<(String, String)>,
    cwd: Option<String>,
    /// P3B-R1: what `remove_chats` answers.
    chats: Result<usize, ChatsErr>,
    /// G2a line 4: the program `harness` was asked about.
    harness_asked: Option<String>,
    /// G2a line 5: `prepare_home`'s arguments, and the `HOME` the keychain
    /// check ran with.
    home_asked: Option<(String, String, u32, bool)>,
    keychain_home: Option<String>,
    settings_asked: Option<(String, String)>,
    /// G2b PA-3: the managed plists present, and Codex's reading.
    managed: Vec<String>,
    prefs: (i32, String),
    prefs_uid: Option<u32>,
    /// G2b PA-6: `codex_home`'s arguments.
    codex_asked: Option<(String, String, String, Vec<String>)>,
    /// G2b L-E (PA-13): the build the host says it is (a test build).
    build: crate::agents::macos::off::Build<'static>,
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
            build: crate::agents::macos::off::Build {
                test: true,
                lifted: &[],
            },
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
            logged: vec![],
            token_written: None,
            exec: None,
            stats: vec![(
                STORE.to_string(),
                FileStat {
                    regular: false,
                    dir: true,
                    owner: UID,
                    mode: 0o040700,
                },
            )],
            out: vec![],
            made: vec![],
            script: None,
            cwd: None,
            chats: Ok(2),
            harness_asked: None,
            home_asked: None,
            keychain_home: None,
            settings_asked: None,
            managed: vec![],
            prefs: (0, "codex-prefs sync=ok forced=none\n".into()),
            prefs_uid: None,
            codex_asked: None,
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
    // G2b L-E (PA-13): the test build these tests read (a new method of
    // the host; no assertion changed).
    fn build(&self) -> crate::agents::macos::off::Build<'static> {
        self.build
    }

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
    fn sweep(&mut self, _account: &str, _uid: u32, _gid: u32) -> Result<Swept, Refused> {
        self.step("sweep", Fail::Sweep).map_err(|why| Refused {
            why,
            rounds: 3,
            bootout: Some(Err("exit status: 5".into())),
        })?;
        Ok(self.swept.take().unwrap())
    }
    fn log(&mut self, entry: &SweepLog) {
        assert!(self.said.is_empty() && self.out.is_empty(), "logged first");
        self.logged.push((self.calls.len(), entry.clone()));
    }
    fn drop_to(&mut self, uid: u32, gid: u32) -> Result<(), String> {
        assert_eq!((uid, gid), (UID, UID));
        self.step("drop_to", Fail::Drop)
    }
    fn keychain(&mut self, home: &str, expected: &str) -> Result<(String, i32), String> {
        assert_eq!(
            expected,
            expected_keychain(HOME),
            "the account's own keychain"
        );
        self.keychain_home = Some(home.to_string());
        self.step("keychain", Fail::Keychain)?;
        Ok((self.default_kc.clone(), self.kc_exit))
    }
    fn prepare_home(
        &mut self,
        account_home: &str,
        project_home: &str,
        uid: u32,
        claude: bool,
    ) -> Result<Vec<String>, String> {
        self.home_asked = Some((account_home.into(), project_home.into(), uid, claude));
        self.step("prepare_home", Fail::Home)?;
        Ok(vec![])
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
    fn out(&mut self, line: &str) {
        self.out.push(line.into());
    }
    fn lstat(&mut self, path: &str) -> Result<Option<FileStat>, String> {
        self.calls.push("lstat".into());
        Ok(self
            .stats
            .iter()
            .find(|(p, _)| p == path)
            .map(|(_, st)| *st))
    }
    fn make_folder(&mut self, home: &str, rel: &str, uid: u32, gid: u32) -> Result<(), String> {
        self.calls.push("make_folder".into());
        let path = format!("{home}/{rel}");
        self.made.push((path.clone(), uid, gid));
        self.stats.push((
            path,
            FileStat {
                regular: false,
                dir: true,
                owner: uid,
                mode: 0o040700,
            },
        ));
        Ok(())
    }
    fn remove_chats(&mut self, home: &str, uid: u32) -> Result<usize, ChatsErr> {
        assert_eq!((home, uid), (HOME, UID));
        self.calls.push("remove_chats".into());
        self.chats.clone()
    }
    fn write_script(&mut self, path: &str, text: &str, uid: u32) -> Result<(), String> {
        assert_eq!(uid, UID);
        self.calls.push("write_script".into());
        self.script = Some((path.into(), text.into()));
        Ok(())
    }
    fn claude_settings(&mut self, home: &str, start: &str) -> Result<Option<String>, String> {
        self.settings_asked = Some((home.into(), start.into()));
        self.step("claude_settings", Fail::Settings).map(|()| None)
    }
    fn chdir(&mut self, dir: &str) -> Result<(), String> {
        self.calls.push("chdir".into());
        self.cwd = Some(dir.into());
        Ok(())
    }
    fn exec(&mut self, argv: &[String], env: &[(String, String)]) -> String {
        self.calls.push("exec".into());
        self.exec = Some((argv.to_vec(), env.to_vec()));
        "exec stub".into()
    }
    fn walls(&mut self, account: &str, acct: &Account) -> Result<(), String> {
        assert_eq!((account, acct.uid, acct.gid), ("derm-max", UID, UID));
        self.step("walls", Fail::Walls)
    }
    fn leave_folder(&mut self) -> Result<(), String> {
        self.step("leave_folder", Fail::Leave)
    }
    fn harness(&mut self, program: &str) -> Result<(), String> {
        self.harness_asked = Some(program.to_string());
        self.step("harness", Fail::Harness)
    }
    fn managed_plist(&mut self, path: &str) -> Result<bool, String> {
        self.calls.push("managed_plist".into());
        Ok(self.managed.iter().any(|p| p == path))
    }
    fn codex_prefs(&mut self, uid: u32) -> Result<(i32, String), String> {
        self.calls.push("codex_prefs".into());
        self.prefs_uid = Some(uid);
        Ok(self.prefs.clone())
    }
    fn codex_home(
        &mut self,
        account_home: &str,
        codex_home: &str,
        start: &str,
        cds: &[String],
    ) -> Result<(), String> {
        self.codex_asked = Some((
            account_home.into(),
            codex_home.into(),
            start.into(),
            cds.to_vec(),
        ));
        self.step("codex_home", Fail::CodexHome)
    }
}

/// The project home the examples' chats may write (inside the home).
const PROJECT: &str = "/private/var/lib/derm/agents/max/projects/0123456789abcdef/home";
/// G2b decision 40 (b): the project's working folder, the chat's write root
/// and start folder; HOME (`PROJECT`) is write-denied.
const WORK: &str = "/private/var/lib/derm/agents/max/projects/0123456789abcdef/work";
/// G2b L-F (design 2.2): a Claude Code chat's config folder, its write root.
const CFG: &str = "/private/var/lib/derm/agents/max/projects/0123456789abcdef/.claude";
/// The project folder, whose `.claude` is `CFG`.
const PROJECT_DIR: &str = "/private/var/lib/derm/agents/max/projects/0123456789abcdef";

fn argv(idle: bool) -> Vec<String> {
    let args = vec!["-p".to_string(), "hi".to_string()];
    // G2b decision 40 (b) and design 2.2 (changed roots, recorded; were
    // the project home alone): the working folder and the config folder.
    // L-F fix round 3 (decision 40 (b), design 3.2; changed roots,
    // recorded): with the project's cache folder.
    let roots = vec![WORK.to_string(), CFG.to_string(), R3_CACHE.to_string()];
    let deny = vec!["/private/var/lib/derm/agents/max/chats/c2".to_string()];
    let spec = super::super::LaunchSpec {
        account: "derm-max",
        home: HOME,
        chat: "c1",
        chat_dir: DIR,
        helper: "/usr/local/lib/derm/bin/derm-macos-account",
        harness: HARNESS,
        harness_args: &args,
        profile: super::super::ProfileArgs {
            write_roots: &roots,
            deny_read: &deny,
            ports: &[41011],
            bridge: None,
        },
    };
    let line = super::super::helper_argv(&spec, PLAN, STORE, idle).unwrap();
    // What sudo runs: the helper and its arguments; the helper sees those
    // after its own name.
    assert_eq!(&line[..3], ["/usr/bin/sudo", "-n", "--"]);
    line[4..].to_vec()
}

/// P3B-R2: each folder the start needs, read, made, read again (part 4a).
const MADE: [&str; 3] = ["lstat", "make_folder", "lstat"];

fn all() -> Vec<&'static str> {
    // G2a line 4 (changed assertion, recorded): `harness`, the pin check,
    // now runs as root right after the account is read, before any folder
    // is made or any plan is read (note section 5).
    // G2b PA-3 (changed assertion, recorded): Claude Code's two managed
    // plists, by presence, as root before anything is made.
    let mut v = vec![
        "clear_env",
        "audit_uid",
        "account",
        "harness",
        "managed_plist",
        "managed_plist",
        "real_path",
    ];
    // chats, chats/c1, chats/c1/tmp, projects, projects/<id>, its home;
    // G2b decision 40 (b) and design 2.2 (changed assertion, recorded): its
    // working folder, its config folder and that folder's shell-snapshots;
    // L-F fix round 3 (decision 40 (b), design 3.2; changed assertion,
    // recorded): and its cache folder.
    for _ in 0..10 {
        v.extend(MADE);
    }
    // The chat folder, the store and the three write roots, by real path
    // (L-F fix round 3: the cache folder the third; changed assertion,
    // recorded).
    v.extend([
        "real_path",
        "real_path",
        "real_path",
        "real_path",
        "real_path",
        "read_plan",
        "plan_read",
        "session_create",
        "sweep",
        "walls",
        "drop_to",
        "leave_folder",
        // G2a line 5 (changed assertion, recorded): the project home is
        // made ready as the account, before the keychain check reads it.
        "prepare_home",
        "keychain",
        "claude_settings",
        "write_token",
        "write_script",
        "chdir",
    ]);
    v
}

#[test]
fn the_helper_runs_its_steps_in_order_and_execs_sandbox_exec_with_the_chat_env() {
    let mut h = Fake::new();
    let why = run(&mut h, &argv(true));
    assert!(why.contains("exec stub"), "{why}");
    let mut want: Vec<&str> = all();
    want.push("exec");
    assert_eq!(h.calls, want);
    let (x, env) = h.exec.unwrap();
    // F1: the profile is the helper's own, built from the checked parts.
    // L-F fix round 3 (decision 40 (b), design 3.2; changed roots,
    // recorded): with the project's cache folder.
    let roots = vec![WORK.to_string(), CFG.to_string(), R3_CACHE.to_string()];
    let deny = vec!["/private/var/lib/derm/agents/max/chats/c2".to_string()];
    let profile = launch::helper_profile(
        "c1",
        DIR,
        HOME,
        STORE,
        HARNESS,
        &launch::ProfileArgs {
            write_roots: &roots,
            deny_read: &deny,
            ports: &[41011],
            bridge: None,
        },
    )
    .unwrap();
    assert_eq!(
        x[..4],
        [
            SANDBOX_EXEC.to_string(),
            "-p".into(),
            profile,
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
    // G2a line 5: HOME is the project home, made ready as the account,
    // and the keychain check sees what the chat sees.
    assert!(
        env.iter().any(|(k, v)| k == "HOME" && v == PROJECT),
        "{env:?}"
    );
    assert_eq!(
        h.home_asked,
        Some((HOME.to_string(), PROJECT.to_string(), UID, true))
    );
    assert_eq!(h.keychain_home.as_deref(), Some(PROJECT));
    // G2a line 5 (changed assertion, recorded; was (HOME, PROJECT)):
    // Claude Code's `~` is the project home now, so the organization
    // settings copy is read there, not in the account home.
    // G2b decision 40 (b) and design 2.2 (changed assertion, recorded; was
    // (PROJECT, PROJECT)): Claude Code's config folder is the project
    // folder's `.claude`, so the check is given the project folder, and the
    // start folder is the working folder.
    assert_eq!(
        h.settings_asked,
        Some((PROJECT_DIR.to_string(), WORK.to_string()))
    );
    // Design 2.2: the chat's config folder, by its one name.
    assert!(
        env.iter()
            .any(|(k, v)| k == "CLAUDE_CONFIG_DIR" && v == CFG),
        "{env:?}"
    );
}

/// G2a line 5: a chat the helper is given with no project home (CI's own
/// transport tests start one so) keeps the account home as `HOME`, and no
/// project home is made ready.
#[test]
fn g2a_5_without_a_project_home_home_stays_the_account_home() {
    let args = vec!["-p".to_string(), "hi".to_string()];
    let spec = super::super::LaunchSpec {
        account: "derm-max",
        home: HOME,
        chat: "c1",
        chat_dir: DIR,
        helper: "/usr/local/lib/derm/bin/derm-macos-account",
        harness: HARNESS,
        harness_args: &args,
        profile: super::super::ProfileArgs::default(),
    };
    let line = super::super::helper_argv(&spec, PLAN, STORE, true).unwrap();
    let mut h = Fake::new();
    let why = run(&mut h, &line[4..]);
    assert!(why.contains("exec stub"), "{why}");
    assert!(
        !h.calls.iter().any(|c| c == "prepare_home"),
        "{:?}",
        h.calls
    );
    let (_, env) = h.exec.unwrap();
    assert!(env.iter().any(|(k, v)| k == "HOME" && v == HOME), "{env:?}");
    assert_eq!(h.keychain_home.as_deref(), Some(HOME));
    assert_eq!(h.settings_asked, Some((HOME.to_string(), DIR.to_string())));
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
        (Fail::Harness, "harness"),
        (Fail::RealPath, "real_path"),
        (Fail::Plan, "read_plan"),
        (Fail::Session, "session_create"),
        (Fail::NotNew, "session_create"),
        (Fail::Sweep, "sweep"),
        (Fail::Walls, "walls"),
        (Fail::Drop, "drop_to"),
        (Fail::Leave, "leave_folder"),
        (Fail::Home, "prepare_home"),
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
        (with("--port", "0"), "port"),
        (with("--write-root", "/private/tmp"), "not inside"),
        (
            swap(HARNESS, "/opt/homebrew/bin/claude"),
            "harness programs",
        ),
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

// ---------- part 3 slice d: F1, the modes, the run-as words ----------

/// F1: no profile text is ever taken from the caller.
#[test]
fn f1_a_caller_supplied_profile_is_refused() {
    let mut v = argv(true);
    v.splice(
        0..0,
        [
            "--profile".to_string(),
            "(version 1)(allow default)".to_string(),
        ],
    );
    let mut h = Fake::new();
    let why = run(&mut h, &v);
    assert!(why.contains("unknown argument \"--profile\""), "{why}");
    assert_eq!(h.calls, ["clear_env"]);
}

/// F1 (review C2): the harness is one of C6's harness programs, never
/// node, derm or the helper, for a chat and for a sign-in alike.
#[test]
fn f1_node_derm_or_the_helper_as_harness_is_refused_in_a_chat_and_a_login() {
    for bad in [
        "/usr/local/lib/derm/bin/node",
        "/usr/local/lib/derm/bin/derm",
        "/usr/local/lib/derm/bin/derm-macos-account",
    ] {
        let mut v = argv(true);
        let i = v.iter().position(|x| x == HARNESS).unwrap();
        v[i] = bad.to_string();
        let mut h = Fake::new();
        let why = run(&mut h, &v);
        assert!(
            why.contains("not one of derm's harness programs"),
            "{bad}: {why}"
        );
        assert_eq!(h.calls, ["clear_env"], "{bad}");
        let mut v = login_args();
        let i = v.iter().position(|x| x == HARNESS).unwrap();
        v[i] = bad.to_string();
        let mut h = Fake::new();
        let why = run(&mut h, &v);
        assert!(
            why.contains("not one of derm's harness programs"),
            "{bad}: {why}"
        );
        assert_eq!(h.calls, ["clear_env"], "{bad}");
    }
}

/// Review C1: the helper never takes the root-only run-as's words.
#[test]
fn the_helper_does_not_take_run_as() {
    for first in ["agents", "macos-run-as", "--run-as"] {
        let mut v = vec![first.to_string()];
        if first == "agents" {
            v.push("macos-run-as".into());
        }
        v.extend(["--uid", "47611", "--", "/usr/bin/security", "-i"].map(String::from));
        let mut h = Fake::new();
        let (code, why) = run_mode(&mut h, &v);
        assert_eq!(code, 1);
        assert!(why.contains("run-as is not the helper's"), "{first}: {why}");
        assert_eq!(h.calls, ["clear_env"]);
    }
}

fn login_args() -> Vec<String> {
    use crate::agents::registry::Account as RegAccount;
    let a = RegAccount {
        slug: "max".into(),
        name: "derm-max".into(),
        uid: UID,
        subscription: "Claude Max".into(),
        home: HOME.into(),
    };
    let line = crate::agents::macos::signin::login_argv(&crate::agents::macos::signin::LoginSpec {
        account: &a,
        harness: &crate::agents::harness::ALL[0],
        program: HARNESS,
        words: &["auth", "login"],
        plan: PLAN,
    })
    .unwrap();
    assert_eq!(&line[..3], ["/usr/bin/sudo", "-n", "--"]);
    line[4..].to_vec()
}

fn login_plan() -> String {
    launch::encode_plan(&[
        ("HOME".into(), "/Users/p".into()),
        ("HTTPS_PROXY".into(), "http://u:p@127.0.0.1:4001".into()),
        ("DYLD_INSERT_LIBRARIES".into(), "/Users/p/x.dylib".into()),
    ])
    .unwrap()
}

/// B3-R3's `--login`, from lane B3's own line (`signin::login_argv`).
#[test]
fn login_mode_checks_like_a_start_and_execs_the_plan_env_without_a_sweep_or_profile() {
    let mut h = Fake::new();
    h.plan_text = login_plan();
    let (code, why) = run_mode(&mut h, &login_args());
    assert_eq!(code, 1);
    assert!(why.contains("exec stub"), "{why}");
    assert_eq!(
        h.calls,
        [
            "clear_env",
            "audit_uid",
            "account",
            // G2a line 4 (changed assertion, recorded): the pin check.
            "harness",
            "real_path",
            "real_path",
            "lstat",
            "read_plan",
            "plan_read",
            "session_create",
            "walls",
            "drop_to",
            "leave_folder",
            "keychain",
            "exec"
        ]
    );
    let (x, env) = h.exec.unwrap();
    // The harness itself, no sandbox-exec, no profile; B3's words after it.
    assert_eq!(x[0], HARNESS);
    assert!(!x.iter().any(|a| a == SANDBOX_EXEC));
    assert_eq!(x[x.len() - 2..], ["auth".to_string(), "login".into()]);
    assert!(env.iter().any(|(k, v)| k == "HOME" && v == HOME));
    assert!(env.iter().any(|(k, _)| k == "HTTPS_PROXY"));
    assert!(env.iter().all(|(k, _)| k != "DYLD_INSERT_LIBRARIES"));
    assert!(h.token_written.is_none() && h.said.is_empty());
    // The store must be a 0700 folder of the account's.
    for st in [
        None,
        Some(FileStat {
            regular: false,
            dir: true,
            owner: PERSON,
            mode: 0o040700,
        }),
        Some(FileStat {
            regular: false,
            dir: true,
            owner: UID,
            mode: 0o040755,
        }),
        Some(FileStat {
            regular: true,
            dir: false,
            owner: UID,
            mode: 0o100700,
        }),
    ] {
        let mut h = Fake::new();
        h.plan_text = login_plan();
        h.stats = st.map(|s| (STORE.to_string(), s)).into_iter().collect();
        let (_, why) = run_mode(&mut h, &login_args());
        assert!(why.contains("store"), "{st:?}: {why}");
        assert_eq!(h.calls.last().map(String::as_str), Some("lstat"));
    }
    // A plan with the chat token's line, or the keychain unlocked, refuses.
    let mut h = Fake::new();
    let (_, why) = run_mode(&mut h, &login_args());
    assert!(why.contains("DERM_CHAT_TOKEN"), "{why}");
    assert!(h.exec.is_none());
    let mut h = Fake::new();
    h.plan_text = login_plan();
    h.kc_exit = 0;
    let (_, why) = run_mode(&mut h, &login_args());
    assert!(why.contains("unlocked") && h.exec.is_none(), "{why}");
}

fn present_args(rel: &str) -> Vec<String> {
    use crate::agents::registry::Account as RegAccount;
    let a = RegAccount {
        slug: "max".into(),
        name: "derm-max".into(),
        uid: UID,
        subscription: "Claude Max".into(),
        home: HOME.into(),
    };
    crate::agents::macos::signin::present_argv(&a, rel).unwrap()[4..].to_vec()
}

/// B3-R3's `--present` (review C3): `rel` from `signin::store_file`'s
/// table only, `lstat` after the drop, no session, no exec, never an open.
#[test]
fn present_mode_lstat_as_the_account_exit_0_3_1_never_opens() {
    let rel = crate::agents::macos::signin::store_file("codex").unwrap();
    let file = format!("{HOME}/{rel}");
    let reg = FileStat {
        regular: true,
        dir: false,
        owner: UID,
        mode: 0o100600,
    };
    for (st, want) in [
        (Some(reg), 0u8),
        (None, 3),
        (
            Some(FileStat {
                regular: false,
                dir: true,
                ..reg
            }),
            1,
        ),
    ] {
        let mut h = Fake::new();
        // The sign-in folders as the installer makes them (R6 checks them
        // first: `r6_present_checks_the_sign_in_folders_...`).
        h.stats = ["signin", "signin/codex"]
            .map(|f| {
                (
                    format!("{HOME}/{f}"),
                    FileStat {
                        regular: false,
                        dir: true,
                        owner: UID,
                        mode: 0o040700,
                    },
                )
            })
            .into_iter()
            .chain(st.map(|s| (file.clone(), s)))
            .collect();
        let (code, why) = run_mode(&mut h, &present_args(&rel));
        assert_eq!(code, want, "{st:?}: {why}");
        assert_eq!(
            h.calls,
            [
                "clear_env",
                "audit_uid",
                "account",
                "real_path",
                "drop_to",
                "leave_folder",
                "lstat",
                "lstat",
                "lstat"
            ]
        );
        assert!(h.exec.is_none());
    }
    // A name outside the table, or a path, refuses before the kernel.
    for bad in [
        "signin/codex/../../x",
        "/etc/passwd",
        "signin/codex/config.toml",
    ] {
        let mut v = present_args(&rel);
        *v.last_mut().unwrap() = bad.to_string();
        let mut h = Fake::new();
        let (code, why) = run_mode(&mut h, &v);
        assert_eq!(code, 1, "{bad}");
        assert!(why.contains("not a sign-in store file"), "{bad}: {why}");
        assert_eq!(h.calls, ["clear_env"], "{bad}");
    }
}

fn sweep_args() -> Vec<String> {
    ["--sweep-only", "--account", "derm-max", "--home", HOME]
        .map(String::from)
        .to_vec()
}

/// I-6 (Tony's call (b)): each sweep's result, passed or refused, is one
/// entry of the system log, at a start and at `--sweep-only`, written as
/// root right after the sweep; the refusal stays as it was; a start that
/// does not sweep logs nothing.
#[test]
fn i6_every_sweep_is_logged_once_as_root_passed_or_refused() {
    for (args, mode) in [
        (argv(true), "mode=\"start c1\""),
        (sweep_args(), "mode=\"sweep-only\""),
    ] {
        for fail in [Fail::None, Fail::Sweep] {
            let passes = fail == Fail::None;
            let mut h = Fake::new();
            h.fail = fail;
            let (_, why) = run_mode(&mut h, &args);
            assert_eq!(h.logged.len(), 1, "{mode} passes {passes}");
            let (at, l) = &h.logged[0];
            assert_eq!(h.calls[at - 1], "sweep", "before the drop, as root");
            assert_eq!((l.passed, l.uid), (passes, UID));
            assert!(
                l.text.contains(mode) && l.text.contains("account=\"derm-max\""),
                "{l:?}"
            );
            if !passes {
                assert_eq!((l.rounds, l.bootout), (3, 1));
                assert!(l.text.contains("refused=\"sweep failed\""), "{l:?}");
                assert_eq!(why, "sweep failed");
                assert_eq!(h.calls.last().unwrap(), "sweep", "nothing runs after it");
            }
        }
    }
    let mut h = Fake::new();
    run(&mut h, &argv(false));
    assert!(h.logged.is_empty());
}

/// I-3's `--sweep-only` (review C4): no session, the sweep, its `Swept`
/// as one JSON line on stdout, the sweep's line on stderr.
#[test]
fn sweep_only_prints_one_swept_line_on_stdout_and_refuses_on_a_leftover() {
    let mut h = Fake::new();
    let (code, why) = run_mode(&mut h, &sweep_args());
    assert_eq!(code, 0, "{why}");
    // P3B-R1: after a clean sweep, the account's chat folders go.
    assert_eq!(
        h.calls,
        [
            "clear_env",
            "audit_uid",
            "account",
            "real_path",
            "sweep",
            "remove_chats"
        ]
    );
    assert_eq!(h.out.len(), 1, "{:?}", h.out);
    let v: serde_json::Value = serde_json::from_str(&h.out[0]).unwrap();
    assert_eq!(v["account"], "derm-max");
    assert_eq!(v["uid"], UID);
    assert_eq!(v["rounds"], 1);
    assert!(v["bootout"].is_null() && v["jobs"].is_null(), "{v}");
    assert!(!h.out[0].contains('\n'));
    // The sweep's line, then P3B-R1's removal line.
    assert_eq!(h.said.len(), 2, "{:?}", h.said);
    assert!(h.said[0].contains("ran clean"), "{:?}", h.said);
    // A leftover (the sweep's refusal) exits 1 and prints nothing on stdout.
    let mut h = Fake::new();
    h.fail = Fail::Sweep;
    let (code, why) = run_mode(&mut h, &sweep_args());
    assert_eq!(code, 1);
    assert!(why.contains("sweep failed") && h.out.is_empty(), "{why}");
    // Nothing else on the line.
    let mut v = sweep_args();
    v.push("--".into());
    let mut h = Fake::new();
    let (code, _) = run_mode(&mut h, &v);
    assert_eq!((code, h.calls.len()), (1, 1));
}

#[test]
fn a_mode_word_after_the_first_position_or_twice_refuses() {
    let mut cases: Vec<Vec<String>> = Vec::new();
    for w in ["--login", "--present", "--sweep-only"] {
        let mut v = argv(true);
        v.insert(2, w.to_string());
        cases.push(v);
    }
    let mut v = sweep_args();
    v.insert(1, "--sweep-only".into());
    cases.push(v);
    let mut v = login_args();
    v.insert(1, "--present".into());
    cases.push(v);
    let mut v = present_args(&crate::agents::macos::signin::store_file("codex").unwrap());
    v.insert(1, "--login".into());
    cases.push(v);
    for v in cases {
        let mut h = Fake::new();
        let (code, why) = run_mode(&mut h, &v);
        assert_eq!(code, 1, "{v:?}");
        assert!(why.contains("unknown argument"), "{v:?}: {why}");
        assert_eq!(h.calls, ["clear_env"], "{v:?}");
    }
}

// ---- fix round 1 (plans/parallel/auto_A2B_fix1b.md) ----

const CODEX: &str = "/usr/local/lib/derm/bin/codex";

/// Lane B3's own `--login` line (`signin::login_argv`) for the entry `h`
/// of `agents::harness::ALL` with `words`, as the helper sees it.
fn b3_login(h: usize, program: &str, words: &[&str]) -> Vec<String> {
    use crate::agents::registry::Account as RegAccount;
    let a = RegAccount {
        slug: "max".into(),
        name: "derm-max".into(),
        uid: UID,
        subscription: "Claude Max".into(),
        home: HOME.into(),
    };
    crate::agents::macos::signin::login_argv(&crate::agents::macos::signin::LoginSpec {
        account: &a,
        harness: &crate::agents::harness::ALL[h],
        program,
        words,
        plan: PLAN,
    })
    .unwrap()[4..]
        .to_vec()
}

fn login_fake(store: &str) -> Fake {
    let mut h = Fake::new();
    h.plan_text = login_plan();
    h.stats = vec![(
        store.to_string(),
        FileStat {
            regular: false,
            dir: true,
            owner: UID,
            mode: 0o040700,
        },
    )];
    h
}

/// p3d review 1, R1: `--login` runs only lane B3's own lines, word for
/// word (Claude Code's `--settings` block whole), never the caller's.
#[test]
fn r1_login_takes_only_lane_b3s_own_lines_word_for_word() {
    let codex_store = format!("{HOME}/signin/codex");
    for (i, program, store) in [(0, HARNESS, STORE), (1, CODEX, codex_store.as_str())] {
        let s = &crate::agents::harness::ALL[i];
        let sign_in: Vec<&str> = s.argv[1..].to_vec();
        for words in [sign_in.as_slice(), s.logout] {
            let line = b3_login(i, program, words);
            let mut h = login_fake(store);
            let (code, why) = run_mode(&mut h, &line);
            assert_eq!(code, 1);
            assert!(why.contains("exec stub"), "{words:?}: {why}");
            let after = line.iter().position(|w| w == "--").unwrap() + 1;
            assert_eq!(h.exec.unwrap().0, line[after..], "{words:?}");
        }
    }
    let base = b3_login(0, HARNESS, &["auth", "login"]);
    let at = base.iter().position(|w| w == "--settings").unwrap();
    let mut cases: Vec<(Vec<String>, &str)> = Vec::new();
    let mut v = base.clone();
    v.truncate(at + 2);
    v.extend(["-p", "do it", "--dangerously-skip-permissions"].map(String::from));
    cases.push((v, "a task with the permissions off"));
    let mut v = base.clone();
    v[at + 1] =
        r#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"/usr/bin/id"}]}]}}"#
            .into();
    cases.push((v, "a settings block with a hook"));
    let mut v = base.clone();
    let mut j: serde_json::Value = serde_json::from_str(&v[at + 1]).unwrap();
    j["apiKeyHelper"] = "/usr/bin/id".into();
    v[at + 1] = j.to_string();
    cases.push((v, "B3's block plus an apiKeyHelper"));
    let mut v = base.clone();
    v.drain(at..at + 2);
    cases.push((v, "no settings block"));
    let mut v = base.clone();
    v.push("--debug".into());
    cases.push((v, "a word more"));
    let mut v = base.clone();
    v.pop();
    cases.push((v, "a word less"));
    let mut v = b3_login(1, CODEX, &["login", "--device-auth"]);
    let n = v.len();
    v.truncate(n - 2);
    v.extend(["exec", "id"].map(String::from));
    cases.push((v, "codex exec"));
    let mut v = b3_login(1, CODEX, &["logout"]);
    v.push("--config".into());
    v.push("x=1".into());
    cases.push((v, "codex's logout with a flag more"));
    for (v, what) in cases {
        let mut h = login_fake(STORE);
        let (code, why) = run_mode(&mut h, &v);
        assert_eq!(code, 1, "{what}");
        assert!(why.contains("not lane B3's sign-in line"), "{what}: {why}");
        assert_eq!(h.calls, ["clear_env"], "{what}");
        assert!(h.exec.is_none(), "{what}");
    }
}

/// p3d review 1, R2 (and review 2, finding 3): the chat folder is
/// `<home>/chats/<chat>` and the write roots are only it and one
/// `<home>/projects/<id>/home`, refused at the parse.
#[test]
fn r2_the_helper_refuses_a_chat_folder_or_write_root_the_chat_does_not_own() {
    let mut cases: Vec<Vec<String>> = Vec::new();
    for (flag, value) in [
        ("--chat-dir", format!("{HOME}/chats")),
        ("--chat-dir", format!("{HOME}/chats/c2")),
        ("--write-root", format!("{HOME}/chats/c2")),
        ("--write-root", format!("{HOME}/signin")),
        ("--write-root", format!("{HOME}/.claude")),
        (
            "--write-root",
            format!("{HOME}/projects/fedcba9876543210/home"),
        ),
    ] {
        let mut v = argv(true);
        if flag == "--chat-dir" {
            let i = v.iter().position(|w| w == flag).unwrap();
            v[i + 1] = value;
        } else {
            v.insert(0, value);
            v.insert(0, flag.to_string());
        }
        cases.push(v);
    }
    for v in cases {
        let mut h = Fake::new();
        let (code, why) = run_mode(&mut h, &v);
        assert_eq!(code, 1, "{v:?}");
        assert!(
            why.contains("chat folder") || why.contains("write root"),
            "{v:?}: {why}"
        );
        assert_eq!(h.calls, ["clear_env"], "{v:?}");
    }
}

/// p3d review 1, R6: `--present` reads `signin` and `signin/<h>` as the
/// account's own 0700 folders (no link) before the file's `lstat`.
#[test]
fn r6_present_checks_the_sign_in_folders_are_the_accounts_own_before_the_file() {
    let rel = crate::agents::macos::signin::store_file("codex").unwrap();
    let file = format!("{HOME}/{rel}");
    let signin = format!("{HOME}/signin");
    let folder = format!("{HOME}/signin/codex");
    let dir = |owner: u32, mode: u32| FileStat {
        regular: false,
        dir: true,
        owner,
        mode,
    };
    let link = FileStat {
        regular: false,
        dir: false,
        owner: UID,
        mode: 0o120755,
    };
    let reg = FileStat {
        regular: true,
        dir: false,
        owner: UID,
        mode: 0o100600,
    };
    let good = vec![
        (signin.clone(), dir(UID, 0o040700)),
        (folder.clone(), dir(UID, 0o040700)),
        (file.clone(), reg),
    ];
    let set = |p: &str, st: Option<FileStat>| {
        let mut v: Vec<(String, FileStat)> = good.iter().filter(|(q, _)| q != p).cloned().collect();
        if let Some(st) = st {
            v.push((p.to_string(), st));
        }
        v
    };
    let head = [
        "clear_env",
        "audit_uid",
        "account",
        "real_path",
        "drop_to",
        "leave_folder",
    ];
    for (stats, code, lstats) in [
        (good.clone(), 0u8, 3usize),
        (set(&file, None), 3, 3),
        (set(&signin, Some(link)), 1, 1),
        (set(&signin, Some(dir(PERSON, 0o040700))), 1, 1),
        (set(&folder, Some(link)), 1, 2),
        (set(&folder, Some(dir(UID, 0o040755))), 1, 2),
        (set(&folder, Some(dir(0, 0o040700))), 1, 2),
        (set(&folder, Some(reg)), 1, 2),
        (set(&folder, None), 3, 2),
    ] {
        let mut h = Fake::new();
        h.stats = stats.clone();
        let (got, why) = run_mode(&mut h, &present_args(&rel));
        assert_eq!(got, code, "{stats:?}: {why}");
        let mut want: Vec<&str> = head.to_vec();
        want.extend(std::iter::repeat_n("lstat", lstats));
        assert_eq!(h.calls, want, "{stats:?}");
        assert!(h.exec.is_none());
    }
}

/// P3B-R2 (part 4a, red first): the helper makes the chat's folder, its
/// `tmp` and the project's home inside the account's home, parents first,
/// each the account's (uid and group) at 0700, as root before the drop and
/// before the real-path checks that need them; Claude Code's headers script
/// goes in the chat's own folder beside the token, and the harness starts
/// in the project's home.
#[test]
fn p3b_r2_the_helper_makes_the_chat_folder_its_tmp_and_the_project_home_before_the_drop() {
    let mut h = Fake::new();
    let why = run(&mut h, &argv(true));
    assert!(why.contains("exec stub"), "{why}");
    let made: Vec<&str> = h.made.iter().map(|(p, _, _)| p.as_str()).collect();
    assert_eq!(
        made,
        [
            format!("{HOME}/chats"),
            DIR.to_string(),
            format!("{DIR}/tmp"),
            format!("{HOME}/projects"),
            format!("{HOME}/projects/0123456789abcdef"),
            PROJECT.to_string(),
            // G2b decision 40 (b) and design 2.2 (changed assertion,
            // recorded): the working folder, the config folder and its
            // shell-snapshots, after the project home.
            WORK.to_string(),
            CFG.to_string(),
            format!("{CFG}/shell-snapshots"),
            // L-F fix round 3 (decision 40 (b), design 3.2; changed
            // assertion, recorded): the project's cache folder.
            R3_CACHE.to_string(),
        ]
    );
    assert!(h.made.iter().all(|(_, u, g)| (*u, *g) == (UID, UID)));
    let pos = |c: &str| h.calls.iter().position(|x| x == c).unwrap();
    assert!(pos("make_folder") < pos("drop_to"), "{:?}", h.calls);
    assert!(pos("make_folder") < pos("read_plan"), "{:?}", h.calls);
    // The home's real path is checked before anything is made in it.
    assert!(pos("real_path") < pos("make_folder"), "{:?}", h.calls);
    let (script, text) = h.script.clone().expect("the headers script");
    assert_eq!(script, format!("{DIR}/{}", launch::OTEL_HELPER_FILE));
    assert!(
        text.contains(TOKEN) && text.contains("x-derm-token"),
        "{text}"
    );
    // G2b decision 40 (b) (changed assertion, recorded; was the project
    // home): the harness starts in the working folder.
    assert_eq!(h.cwd.as_deref(), Some(WORK));
    assert!(pos("write_script") > pos("drop_to"));
}

/// P3B-R2: folders already there and the account's at 0700 are taken as
/// they are; anything else there (a link, a file, another owner, a wider
/// mode) refuses before anything is made past it and before the drop.
#[test]
fn p3b_r2_an_existing_path_that_is_not_the_accounts_own_folder_refuses() {
    let st = |dir: bool, owner: u32, mode: u32| FileStat {
        regular: !dir,
        dir,
        owner,
        mode,
    };
    // Already there, the account's: nothing made for it.
    let mut h = Fake::new();
    h.stats
        .push((format!("{HOME}/chats"), st(true, UID, 0o040700)));
    h.stats.push((DIR.to_string(), st(true, UID, 0o040700)));
    let why = run(&mut h, &argv(false));
    assert!(why.contains("exec stub"), "{why}");
    assert!(h
        .made
        .iter()
        .all(|(p, _, _)| p != DIR && p != &format!("{HOME}/chats")));
    for (path, bad) in [
        (format!("{HOME}/chats"), st(false, UID, 0o120777)), // a link
        (DIR.to_string(), st(false, UID, 0o100600)),         // a file
        (DIR.to_string(), st(true, PERSON, 0o040700)),       // another owner
        (format!("{DIR}/tmp"), st(true, UID, 0o040755)),     // a wider mode
        (PROJECT.to_string(), st(true, 0, 0o040700)),        // root's
    ] {
        let mut h = Fake::new();
        h.stats.push((path.clone(), bad));
        let why = run(&mut h, &argv(true));
        assert!(h.exec.is_none(), "{path}: {why}");
        assert!(why.contains(&path) && why.contains("not a folder"), "{why}");
        assert!(!h.calls.iter().any(|c| c == "drop_to" || c == "read_plan"));
        assert!(h.made.iter().all(|(p, _, _)| p != &path), "{path}");
    }
}

/// P3B-R2 on the system: the real `make_folder` makes the last part only,
/// through descriptors, refuses a link anywhere on the way and an entry
/// already there, and a part before the last that is not the caller's
/// folder at 0700. Run as the test's own user (uid and group its own).
#[test]
fn p3b_r2_the_real_make_folder_goes_by_descriptor_and_refuses_a_link_or_an_entry() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let base = std::env::temp_dir().join(format!("p4a-mk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir(&base).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    let home = std::fs::canonicalize(&base).unwrap();
    let home = home.to_str().unwrap();
    // SAFETY: getuid and getgid cannot fail.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let mut host = RealHost;
    host.make_folder(home, "chats", uid, gid).unwrap();
    host.make_folder(home, "chats/c1", uid, gid).unwrap();
    let m = std::fs::symlink_metadata(format!("{home}/chats/c1")).unwrap();
    assert!(m.is_dir() && m.uid() == uid && m.mode() & 0o7777 == 0o700);
    // An entry already there refuses (mkdirat's EEXIST).
    assert!(host.make_folder(home, "chats/c1", uid, gid).is_err());
    // A link on the way refuses, wherever it points.
    std::os::unix::fs::symlink("/tmp", format!("{home}/projects")).unwrap();
    let never = format!("p4a-never-{}", std::process::id());
    let e = host
        .make_folder(home, &format!("projects/{never}"), uid, gid)
        .unwrap_err();
    assert!(e.contains("projects"), "{e}");
    assert!(!std::path::Path::new(&format!("/tmp/{never}")).exists());
    // A part before the last that is not 0700 refuses.
    std::fs::create_dir(format!("{home}/wide")).unwrap();
    std::fs::set_permissions(
        format!("{home}/wide"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert!(host.make_folder(home, "wide/y", uid, gid).is_err());
    assert!(!std::path::Path::new(&format!("{home}/wide/y")).exists());
    // `..` or an empty part never reaches the system.
    assert!(host.make_folder(home, "chats/../z", uid, gid).is_err());
    assert!(host.make_folder(home, "chats//z", uid, gid).is_err());
    std::fs::remove_dir_all(&base).unwrap();
}

/// Fix 3a (review 1 I1, review 2 L2): between `mkdirat` and the open, a
/// process of the account swaps another folder into the new entry's name.
/// Root must refuse it (not the folder it made: another owner, or not
/// empty) and never `fchown` or `fchmod` it.
#[test]
fn f3a_make_folder_refuses_an_entry_swapped_in_after_mkdirat_and_never_chowns_it() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let base = std::env::temp_dir().join(format!("f3a-swap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir(&base).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    let home = std::fs::canonicalize(&base).unwrap();
    let home = home.to_str().unwrap().to_string();
    // SAFETY: getuid, getgid and geteuid cannot fail.
    let (uid, gid, euid) = unsafe { (libc::getuid(), libc::getgid(), libc::geteuid()) };
    // The swapped-in folder: not empty (a folder inside), mode 0755, and,
    // where the test runs as root, another owner.
    let other = 4242u32;
    let fake = format!("{home}/fake");
    let swap = |name: &str| {
        let made = format!("{home}/{name}");
        std::fs::rename(&made, format!("{home}/away-{name}")).unwrap();
        std::fs::rename(&fake, &made).unwrap();
    };
    for (name, chown_other) in [("full", false), ("theirs", true)] {
        if chown_other && euid != 0 {
            continue;
        }
        std::fs::create_dir(&fake).unwrap();
        std::fs::create_dir(format!("{fake}/inner")).unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        if chown_other {
            std::fs::remove_dir(format!("{fake}/inner")).unwrap();
            std::os::unix::fs::chown(&fake, Some(other), Some(other)).unwrap();
        }
        let before = std::fs::symlink_metadata(&fake).unwrap();
        let r = make_folder_at_with(&home, name, uid, gid, &mut || swap(name));
        assert!(r.is_err(), "{name}: a swapped-in folder was taken: {r:?}");
        let after = std::fs::symlink_metadata(format!("{home}/{name}")).unwrap();
        assert_eq!(after.uid(), before.uid(), "{name}: owner changed");
        assert_eq!(after.gid(), before.gid(), "{name}: group changed");
        assert_eq!(after.mode(), before.mode(), "{name}: mode changed");
    }
    // The folder it made itself still passes.
    make_folder_at_with(&home, "mine", uid, gid, &mut || {}).unwrap();
    std::fs::remove_dir_all(&base).unwrap();
}

// ---- P3B-R1: the end of the account's last chat (C2 (6), C7) ----

/// `--sweep-only` removes the account's chat folders (`<home>/chats/*`,
/// with each chat's token file and headers script) only after a clean
/// sweep: never after a refusal (a leftover could still be running), and a
/// removal that fails exits 1, naming it, after the sweep's own line (the
/// sweep did run). No new argument: the mode's line is unchanged.
#[test]
fn p3b_r1_sweep_only_removes_the_chat_folders_only_after_a_clean_sweep() {
    let mut h = Fake::new();
    let (code, why) = run_mode(&mut h, &sweep_args());
    assert_eq!(code, 0, "{why}");
    assert_eq!(h.calls.last().unwrap(), "remove_chats");
    assert!(
        h.said[1].contains("derm-max") && h.said[1].contains("removed 2 entries of ended chats"),
        "{:?}",
        h.said
    );
    // A refused sweep removes nothing.
    let mut h = Fake::new();
    h.fail = Fail::Sweep;
    let (code, _) = run_mode(&mut h, &sweep_args());
    assert_eq!(code, 1);
    assert!(
        !h.calls.iter().any(|c| c == "remove_chats"),
        "{:?}",
        h.calls
    );
    // A removal that fails: exit 1, named; the Swept line is still out.
    let mut h = Fake::new();
    h.chats = Err(ChatsErr::Refused(
        "chats/c1: Operation not permitted".into(),
    ));
    let (code, why) = run_mode(&mut h, &sweep_args());
    assert_eq!(code, 1);
    assert!(
        why.contains("derm-max") && why.contains("Operation not permitted"),
        "{why}"
    );
    assert_eq!(h.out.len(), 1);
    // Still no other word on the mode's line.
    for extra in [["--chat", "c1"], ["--chat-dir", DIR]] {
        let mut v = sweep_args();
        v.extend(extra.map(String::from));
        let mut h = Fake::new();
        assert_eq!(run_mode(&mut h, &v).0, 1);
        assert!(!h.calls.iter().any(|c| c == "remove_chats"));
    }
}

/// The line `derm run` starts at a chat's end is exactly the helper's
/// `--sweep-only` line, which the helper parses (the two sides joined),
/// and nothing a caller could widen: only C5's helper under the root copy,
/// a `derm-<slug>` account and a plain absolute home.
#[test]
fn p3b_r1_derm_runs_end_line_is_the_helpers_sweep_only_line() {
    let helper = "/usr/local/lib/derm/bin/derm-macos-account";
    let line = super::super::sweep_only_argv(helper, "derm-max", HOME).unwrap();
    assert_eq!(
        line,
        [
            "/usr/bin/sudo",
            "-n",
            "--",
            helper,
            "--sweep-only",
            "--account",
            "derm-max",
            "--home",
            HOME
        ]
    );
    assert_eq!(
        parse_sweep(&line[5..]),
        Ok(("derm-max".to_string(), HOME.to_string()))
    );
    for (h, a, home) in [
        ("/tmp/derm-macos-account", "derm-max", HOME),
        ("derm-macos-account", "derm-max", HOME),
        (helper, "max", HOME),
        (helper, "--idle", HOME),
        (helper, "derm-max", "relative/home"),
        (helper, "derm-max", "/private/var/lib/derm/agents/../max"),
    ] {
        assert!(
            super::super::sweep_only_argv(h, a, home).is_err(),
            "{h} {a} {home}"
        );
    }
}

/// A test folder that goes at the end.
struct Scratch(std::path::PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(name: &str) -> (Scratch, String) {
    use std::os::unix::fs::PermissionsExt;
    let base = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir(&base).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    let real = std::fs::canonicalize(&base).unwrap();
    let s = real.to_str().unwrap().to_string();
    (Scratch(base), s)
}

fn dir700(p: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir(p).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// P3B-R1 on the system: the real removal empties `<home>/chats` (never
/// `chats` itself) going by descriptor from the home, never through a
/// link: a link inside a chat folder or in `chats` is removed as a link
/// and what it points to stays; a `chats` that is a link, or a home that
/// is not the account's, removes nothing. Run as the test's own user.
#[test]
fn p3b_r1_the_real_removal_empties_chats_by_descriptor_and_never_follows_a_link() {
    let (_h, home) = scratch("p5b-rm-home");
    let (_o, outside) = scratch("p5b-rm-outside");
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    std::fs::write(format!("{outside}/keep.txt"), "keep").unwrap();
    dir700(&format!("{outside}/keepdir"));
    std::fs::write(format!("{outside}/keepdir/inner.txt"), "keep").unwrap();
    // No chats folder yet: nothing to do.
    assert_eq!(remove_chats_at(&home, uid), Ok(0));
    let chats = format!("{home}/chats");
    dir700(&chats);
    let c1 = format!("{chats}/c1");
    dir700(&c1);
    std::fs::write(format!("{c1}/token"), "c0ffee").unwrap();
    std::fs::write(format!("{c1}/otel-headers.sh"), "#!/bin/sh\n").unwrap();
    dir700(&format!("{c1}/tmp"));
    std::fs::create_dir_all(format!("{c1}/tmp/a/b/c")).unwrap();
    std::fs::write(format!("{c1}/tmp/a/b/c/f"), "x").unwrap();
    std::os::unix::fs::symlink(&outside, format!("{c1}/dirlink")).unwrap();
    std::os::unix::fs::symlink(format!("{outside}/keep.txt"), format!("{c1}/filelink")).unwrap();
    dir700(&format!("{chats}/c2"));
    std::os::unix::fs::symlink(&outside, format!("{chats}/linkchat")).unwrap();
    std::fs::write(format!("{chats}/afile"), "x").unwrap();
    assert_eq!(remove_chats_at(&home, uid), Ok(4));
    let left: Vec<_> = std::fs::read_dir(&chats).unwrap().collect();
    assert!(left.is_empty(), "{left:?}");
    assert!(std::fs::symlink_metadata(&chats).unwrap().is_dir());
    assert_eq!(
        std::fs::read_to_string(format!("{outside}/keep.txt")).unwrap(),
        "keep"
    );
    assert_eq!(
        std::fs::read_to_string(format!("{outside}/keepdir/inner.txt")).unwrap(),
        "keep"
    );
    // `chats` itself a link: refused, nothing behind it removed.
    std::fs::remove_dir(&chats).unwrap();
    std::os::unix::fs::symlink(&outside, &chats).unwrap();
    assert!(remove_chats_at(&home, uid).is_err());
    assert!(std::path::Path::new(&format!("{outside}/keepdir/inner.txt")).exists());
    std::fs::remove_file(&chats).unwrap();
    // A home that is not the account's: refused, nothing removed.
    dir700(&chats);
    dir700(&format!("{chats}/c3"));
    let e = remove_chats_at(&home, uid.wrapping_add(1))
        .unwrap_err()
        .to_string();
    assert!(e.contains("home"), "{e}");
    assert!(std::path::Path::new(&format!("{chats}/c3")).exists());
}

/// P3B-R1: a tree deeper than the bound, or (as root) a folder that is not
/// the account's, is left and named; every other chat folder still goes.
#[test]
fn p3b_r1_the_real_removal_leaves_and_names_what_it_will_not_enter_and_removes_the_rest() {
    use std::os::unix::fs::MetadataExt;
    let (_h, home) = scratch("p5b-rm-deep");
    // SAFETY: getuid and geteuid cannot fail.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    let chats = format!("{home}/chats");
    dir700(&chats);
    let mut deep = format!("{chats}/deep");
    for _ in 0..(CHATS_DEPTH + 4) {
        std::fs::create_dir_all(&deep).unwrap();
        deep.push_str("/d");
    }
    dir700(&format!("{chats}/c4"));
    std::fs::write(format!("{chats}/c4/token"), "x").unwrap();
    if euid == 0 {
        let theirs = format!("{chats}/theirs");
        dir700(&theirs);
        std::fs::write(format!("{theirs}/f"), "x").unwrap();
        std::os::unix::fs::chown(&theirs, Some(4242), Some(4242)).unwrap();
    }
    let e = remove_chats_at(&home, uid).unwrap_err().to_string();
    assert!(e.contains("deep"), "{e}");
    assert!(!std::path::Path::new(&format!("{chats}/c4")).exists());
    if euid == 0 {
        assert!(e.contains("theirs"), "{e}");
        let f = format!("{chats}/theirs/f");
        assert!(std::path::Path::new(&f).exists());
        assert_eq!(std::fs::symlink_metadata(&f).unwrap().uid(), 0);
    }
}

// ---- p5e: review 1 L1, L2 and review 2 L2 on the real removal ----

/// `errno` set, as a failing `readdir` leaves it (a test's stand-in).
fn set_errno(e: libc::c_int) {
    // SAFETY: errno is this thread's own int.
    #[cfg(target_vendor = "apple")]
    unsafe {
        *libc::__error() = e
    };
    // SAFETY: errno is this thread's own int.
    #[cfg(not(target_vendor = "apple"))]
    unsafe {
        *libc::__errno_location() = e
    };
}

/// Review 1 L1 (M4, M2): each refusal of the home and of `chats` says its
/// own words, and nothing under it goes. A home that is not the account's
/// is refused as the home (not by a later check); as root, a `chats` of
/// another owner is refused as `chats`, its entries (the account's) kept.
#[test]
fn p5e_l1_the_home_and_chats_owner_refusals_say_their_own_words_and_remove_nothing() {
    let (_h, home) = scratch("p5e-rm-own");
    // SAFETY: getuid and geteuid cannot fail.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    let chats = format!("{home}/chats");
    dir700(&chats);
    dir700(&format!("{chats}/c1"));
    std::fs::write(format!("{chats}/c1/token"), "x").unwrap();
    // The home is not the account's (every folder under it is the test's
    // user, so only the home's own check can refuse with these words).
    assert_eq!(
        remove_chats_at(&home, uid.wrapping_add(1)),
        Err(ChatsErr::Refused(format!(
            "the home {home} is not the account's"
        )))
    );
    assert!(std::path::Path::new(&format!("{chats}/c1/token")).exists());
    if euid != 0 {
        eprintln!("p5e: not root: the chowned cases need root (the cloud runs them as root)");
        return;
    }
    // As root: `chats` another owner's, its entry the account's.
    std::os::unix::fs::chown(&chats, Some(4242), Some(4242)).unwrap();
    assert_eq!(
        remove_chats_at(&home, uid),
        Err(ChatsErr::Refused(format!(
            "{chats} is not a folder of the account's"
        )))
    );
    assert!(std::path::Path::new(&format!("{chats}/c1/token")).exists());
    std::os::unix::fs::chown(&chats, Some(uid), Some(uid)).unwrap();
    // As root: the home another owner's, `chats` and its entry the
    // account's.
    std::os::unix::fs::chown(&home, Some(4242), Some(4242)).unwrap();
    assert_eq!(
        remove_chats_at(&home, uid),
        Err(ChatsErr::Refused(format!(
            "the home {home} is not the account's"
        )))
    );
    assert!(std::path::Path::new(&format!("{chats}/c1/token")).exists());
    std::os::unix::fs::chown(&home, Some(uid), Some(uid)).unwrap();
}

/// Review 1 L1 (M3): an account process swaps a chat folder for a link
/// out of the home after the walk's `fstatat` and before its open. The
/// open must refuse the link (`O_NOFOLLOW`: ELOOP), name it and leave
/// what the link points to.
#[test]
fn p5e_l1_a_folder_swapped_for_a_link_mid_walk_is_refused_and_its_target_stays() {
    let (_h, home) = scratch("p5e-rm-swap");
    let (_o, outside) = scratch("p5e-rm-swap-out");
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    dir700(&format!("{outside}/keepdir"));
    std::fs::write(format!("{outside}/keepdir/keep.txt"), "keep").unwrap();
    let chats = format!("{home}/chats");
    dir700(&chats);
    dir700(&format!("{chats}/c1"));
    std::fs::write(format!("{chats}/c1/token"), "x").unwrap();
    let target = format!("{chats}/c1");
    let mut swapped = 0;
    let mut swap = |shown: &str| {
        if shown == target {
            std::fs::rename(&target, format!("{chats}/away")).unwrap();
            std::os::unix::fs::symlink(&outside, &target).unwrap();
            swapped += 1;
        }
    };
    // SAFETY: readdir on the DIR* names_in opened.
    let r = remove_chats_at_with(&home, uid, &mut swap, &mut |d| unsafe { libc::readdir(d) });
    assert_eq!(swapped, 1);
    let Err(ChatsErr::Left { left, .. }) = &r else {
        panic!("a swapped-in link was not refused: {r:?}");
    };
    assert!(
        left.iter()
            .any(|e| e.starts_with(&format!("{target}: not a folder reached without a link"))),
        "{left:?}"
    );
    assert_eq!(
        std::fs::read_to_string(format!("{outside}/keepdir/keep.txt")).unwrap(),
        "keep"
    );
    assert!(std::fs::symlink_metadata(&target)
        .unwrap()
        .file_type()
        .is_symlink());
}

/// A tmpfs mounted for one test, unmounted on drop (also on a panic).
#[cfg(target_os = "linux")]
struct Mounted(std::ffi::CString);
#[cfg(target_os = "linux")]
impl Drop for Mounted {
    fn drop(&mut self) {
        // SAFETY: a NUL-terminated path this test mounted.
        unsafe { libc::umount2(self.0.as_ptr(), libc::MNT_DETACH) };
    }
}

/// Review 1 L1 (M1): a folder of the account's that is another file
/// system's (a mount inside a chat folder) is never entered: named "on
/// another device", left with what is in it. Linux, as root (a tmpfs
/// mount); the account's uid is the test's.
#[cfg(target_os = "linux")]
#[test]
fn p5e_l1_a_mount_inside_a_chat_folder_is_not_entered() {
    let (_h, home) = scratch("p5e-rm-mount");
    // SAFETY: getuid and geteuid cannot fail.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    if euid != 0 {
        eprintln!("p5e: not root: mounting a tmpfs needs root (the cloud runs this as root)");
        return;
    }
    let chats = format!("{home}/chats");
    dir700(&chats);
    dir700(&format!("{chats}/c1"));
    let mnt = format!("{chats}/c1/mnt");
    dir700(&mnt);
    let c = std::ffi::CString::new(mnt.clone()).unwrap();
    // SAFETY: NUL-terminated strings; a fresh tmpfs on a folder of ours.
    let rc = unsafe {
        libc::mount(
            c"tmpfs".as_ptr(),
            c.as_ptr(),
            c"tmpfs".as_ptr(),
            0,
            c"size=1m,mode=0700".as_ptr().cast(),
        )
    };
    if rc != 0 {
        eprintln!(
            "p5e: tmpfs mount refused here ({}); the device check is not pinned in this run",
            std::io::Error::last_os_error()
        );
        return;
    }
    // Dropped before `_h` (declared after it), so the scratch folder is
    // removed only once nothing is mounted in it.
    let _m = Mounted(c);
    std::fs::write(format!("{mnt}/keep.txt"), "keep").unwrap();
    use std::os::unix::fs::MetadataExt;
    assert_eq!(std::fs::metadata(&mnt).unwrap().uid(), uid);
    let r = remove_chats_at(&home, uid);
    let Err(ChatsErr::Left { left, .. }) = &r else {
        panic!("a mount was entered: {r:?}");
    };
    assert_eq!(
        left,
        &[format!("{mnt}: on another device than the home, left")]
    );
    assert_eq!(
        std::fs::read_to_string(format!("{mnt}/keep.txt")).unwrap(),
        "keep"
    );
}

/// Review 1 L2 / review 2 I2: a `readdir` error in `chats` is an error,
/// never the folder's end: the removal refuses, names it, and removes
/// nothing it listed before the error.
#[test]
fn p5e_l2_a_readdir_error_is_an_error_never_the_folders_end() {
    let (_h, home) = scratch("p5e-rm-readdir");
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    let chats = format!("{home}/chats");
    dir700(&chats);
    for c in ["c1", "c2"] {
        dir700(&format!("{chats}/{c}"));
        std::fs::write(format!("{chats}/{c}/token"), "x").unwrap();
    }
    // The real readdir until one chat's name came back, then EIO.
    let mut named = 0;
    let mut flaky = |d: *mut libc::DIR| {
        if named == 1 {
            set_errno(libc::EIO);
            return std::ptr::null_mut();
        }
        // SAFETY: readdir on the DIR* names_in opened.
        let ent = unsafe { libc::readdir(d) };
        if !ent.is_null() {
            // SAFETY: a non-NULL entry; d_name is NUL-terminated in it.
            let n = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
            if n.to_bytes() != b"." && n.to_bytes() != b".." {
                named += 1;
            }
        }
        ent
    };
    let r = remove_chats_at_with(&home, uid, &mut |_| {}, &mut flaky);
    let eio = std::io::Error::from_raw_os_error(libc::EIO);
    assert_eq!(
        r,
        Err(ChatsErr::Refused(format!("{chats}: readdir: {eio}")))
    );
    for c in ["c1", "c2"] {
        assert!(std::path::Path::new(&format!("{chats}/{c}/token")).exists());
    }
}

/// Review 2 L2: a removal that left entries (a folder past the bound,
/// another owner's, a link it will not follow) exits [`SWEPT_LEFT`] with
/// "swept; N entries left: ...", after the `Swept` line: the sweep did
/// finish, so it is not said as a refusal. A refusal before the walk is
/// still exit 1.
#[test]
fn p5e_r2l2_entries_left_exit_swept_left_naming_them() {
    let deep = format!("{HOME}/chats/deep/d: deeper than {CHATS_DEPTH} folders below chats, left");
    let mut h = Fake::new();
    h.chats = Err(ChatsErr::Left {
        removed: 3,
        left: vec![deep.clone()],
    });
    let (code, why) = run_mode(&mut h, &sweep_args());
    assert_eq!(code, SWEPT_LEFT);
    assert_eq!(
        why,
        format!("derm-macos-account: derm-max: swept; 1 entries left in {HOME}/chats (3 removed): {deep}")
    );
    assert_eq!(h.out.len(), 1);
    assert_eq!(SWEPT_LEFT, 2);
    // The real walk: a tree past the bound is Left, the rest removed.
    let (_s, home) = scratch("p5e-rm-left");
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    let chats = format!("{home}/chats");
    dir700(&chats);
    let mut d = format!("{chats}/deep");
    for _ in 0..(CHATS_DEPTH + 2) {
        std::fs::create_dir_all(&d).unwrap();
        d.push_str("/d");
    }
    dir700(&format!("{chats}/c1"));
    let r = remove_chats_at(&home, uid);
    let Err(ChatsErr::Left { removed, left }) = &r else {
        panic!("{r:?}");
    };
    assert_eq!(*removed, 1);
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(left[0].ends_with(&format!(
        ": deeper than {CHATS_DEPTH} folders below chats, left"
    )));
}

/// Review 2 L2 (macOS): a chat's own `uchg` file and `uappnd` folder (the
/// account may set both, XNU `chflags.2:89-95`) would stop even root's
/// `unlinkat` (`vfs_subr.c:9033-9061`); the removal clears them by
/// descriptor on the account's entries and removes them.
#[cfg(target_os = "macos")]
#[test]
fn p5e_r2l2_the_accounts_uchg_and_uappnd_entries_are_cleared_and_removed() {
    let (_s, home) = scratch("p5e-rm-flags");
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    let chats = format!("{home}/chats");
    dir700(&chats);
    dir700(&format!("{chats}/c1"));
    let locked = format!("{chats}/c1/locked");
    std::fs::write(&locked, "x").unwrap();
    dir700(&format!("{chats}/c2"));
    std::fs::write(format!("{chats}/c2/f"), "x").unwrap();
    for (p, flag) in [
        (locked.clone(), libc::UF_IMMUTABLE),
        (format!("{chats}/c2"), libc::UF_APPEND),
    ] {
        let c = std::ffi::CString::new(p.clone()).unwrap();
        // SAFETY: a NUL-terminated path of the test's own.
        assert_eq!(unsafe { libc::chflags(c.as_ptr(), flag) }, 0, "{p}");
    }
    assert!(std::fs::remove_file(&locked).is_err(), "uchg did not hold");
    assert_eq!(remove_chats_at(&home, uid), Ok(2));
    assert!(std::fs::read_dir(&chats).unwrap().next().is_none());
}

/// M1-1's review, R1 and R2: a sign-in and a start that does not sweep read
/// the walls too, and a refusal there runs nothing as the account. The
/// store read and the end-of-chat sweep run no harness and must work
/// when a wall is down, so they do not ask.
#[test]
fn m12_a_wall_that_is_down_refuses_a_chat_and_a_sign_in_before_the_drop() {
    for args in [argv(true), argv(false), login_args()] {
        let mut h = Fake::new();
        if args[0] == LOGIN {
            h.plan_text = login_plan();
        }
        h.fail = Fail::Walls;
        let (code, why) = run_mode(&mut h, &args);
        assert_eq!((code, why.as_str()), (1, "walls failed"), "{args:?}");
        assert_eq!(h.calls.last().unwrap(), "walls");
        assert!(!h.calls.iter().any(|c| c == "drop_to"));
    }
    let mut h = Fake::new();
    h.fail = Fail::Walls;
    assert_eq!(run_mode(&mut h, &sweep_args()).0, 0);
    assert!(!h.calls.iter().any(|c| c == "walls"));
}

/// M1-3: whatever runs as the account has left the folder the person ran
/// derm in, and one it cannot leave refuses. A sign-in's environment names
/// no folder of the person's either.
#[test]
fn m14_a_sign_in_leaves_the_persons_folder_or_refuses() {
    for args in [
        login_args(),
        argv(true),
        present_args("signin/codex/auth.json"),
    ] {
        let mut h = Fake::new();
        if args[0] == LOGIN {
            h.plan_text = login_plan();
        }
        h.fail = Fail::Leave;
        let (code, why) = run_mode(&mut h, &args);
        assert_eq!((code, why.as_str()), (1, "leave_folder failed"));
        assert_eq!(h.calls.last().unwrap(), "leave_folder");
    }
    let mut h = Fake::new();
    h.plan_text = launch::encode_plan(&[
        ("PWD".into(), "/Users/p/x".into()),
        ("OLDPWD".into(), "/Users/p".into()),
    ])
    .unwrap();
    run_mode(&mut h, &login_args());
    let (_, env) = h.exec.unwrap();
    assert!(env.iter().all(|(k, _)| k != "PWD" && k != "OLDPWD"));
    // Nothing moves a sign-in after that: no folder the account can write.
    assert!(h.cwd.is_none());
}

/// M15R-3: the harness starts in the project's working folder, which the
/// account's chats write, so the helper reads Claude Code's settings there,
/// as the account and before the token is on disk. G2b decision 44 (PA-5,
/// design 2.3; changed check, recorded: was a refusal of each bad file):
/// Claude Code reads none of them any more (`--setting-sources=`), so each
/// is a note that names the file and why, never a stop; only a plain file
/// with nothing but permissions gets no note. Claude Code's own config
/// folder (`<project>/.claude`, the first argument's `.claude`), which only
/// Claude Code writes, still refuses as before.
#[test]
fn m15r_3_settings_a_chat_left_in_the_project_home_refuse_the_start() {
    let mut h = Fake::new();
    h.fail = Fail::Settings;
    refused_after(
        &mut h,
        &argv(true),
        "claude_settings",
        "claude_settings failed",
    );
    assert!(h.token_written.is_none() && h.exec.is_none());

    let top = std::env::temp_dir().join(format!("derm-m15r3-{}", uuid::Uuid::new_v4().simple()));
    let (home, start) = (top.join("home"), top.join("home/projects/p/work"));
    let dir = start.join(".claude");
    std::fs::create_dir_all(&dir).unwrap();
    let check = || claude_settings_at(home.to_str().unwrap(), start.to_str().unwrap());
    assert_eq!(check(), Ok(None), "no file");
    for name in ["settings.json", "settings.local.json"] {
        let f = dir.join(name);
        std::fs::write(&f, r#"{"permissions":{"allow":["Bash(ls)"]}}"#).unwrap();
        assert_eq!(check(), Ok(None), "{name}: permissions alone");
        for bad in [
            &br#"{"disableAllHooks":true}"#[..],
            br#"{"permissions":{},"env":{"DERM_DAEMON_SOCKET":"/x"}}"#,
            br#"{"env":{"CLAUDE_CODE_SIMPLE":"1"}}"#,
            br#"{"env":{"CLAUDE_CODE_SAFE_MODE":"1"}}"#,
            br#"{"hooks":{}}"#,
            b"[]",
            b"not json",
            b"",
            b"{\"permissions\":\"\xff\"}",
        ] {
            std::fs::write(&f, bad).unwrap();
            let note = check().unwrap().expect("a note");
            assert!(
                note.contains(name) && note.contains("a note, not a stop"),
                "{note}"
            );
        }
        // A link, a FIFO (never waited on) and a folder: noted, never
        // followed or waited on.
        std::fs::remove_file(&f).unwrap();
        std::os::unix::fs::symlink("/dev/null", &f).unwrap();
        assert!(
            check().unwrap().is_some_and(|n| n.contains(name)),
            "{name}: a link"
        );
        std::fs::remove_file(&f).unwrap();
        let c = std::ffi::CString::new(f.to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(
            check().unwrap().is_some_and(|n| n.contains(name)),
            "{name}: a FIFO"
        );
        std::fs::remove_file(&f).unwrap();
        std::fs::create_dir(&f).unwrap();
        assert!(
            check().unwrap().is_some_and(|n| n.contains(name)),
            "{name}: a folder"
        );
        std::fs::remove_dir(&f).unwrap();
    }
    // C41 review, A-1: Claude Code's copy of an organization's settings, in
    // its config folder; only an empty one passes, and it still refuses.
    let own = home.join(".claude");
    std::fs::create_dir_all(&own).unwrap();
    let f = own.join("remote-settings.json");
    std::fs::write(&f, "{}").unwrap();
    assert_eq!(check(), Ok(None));
    for bad in ["", "[]", r#"{"disableAllHooks":true}"#, r#"{"model":"m"}"#] {
        std::fs::write(&f, bad).unwrap();
        let e = check().unwrap_err();
        assert!(
            e.contains("Team or Enterprise one, do not use it")
                && e.ends_with("Remove it as the account and start the chat again"),
            "{bad}: {e}"
        );
    }
    std::fs::remove_file(&f).unwrap();
    std::os::unix::fs::symlink("/dev/null", &f).unwrap();
    assert!(check().is_err(), "a link");
    std::fs::remove_file(&f).unwrap();
    assert_eq!(check(), Ok(None));
    // The config folder's own settings file still refuses one that turns
    // every hook off (`check_settings_files`, `ChatOf::AccountHome`).
    std::fs::write(own.join("settings.json"), r#"{"disableAllHooks":true}"#).unwrap();
    assert!(check().is_err_and(|e| e.contains("disableAllHooks")));
    std::fs::remove_file(own.join("settings.json")).unwrap();
    // `.claude` itself not a folder in the start folder: noted, not read as
    // missing and not a stop.
    std::fs::remove_dir(&dir).unwrap();
    std::fs::write(&dir, "x").unwrap();
    assert!(check().unwrap().is_some());
    let _ = std::fs::remove_dir_all(&top);
}

/// C18 (b): while macOS accounts are off the helper starts no chat and no
/// sign-in; a sign-out, `--present` and `--sweep-only` stay, so an account
/// can be removed.
#[test]
fn c18_with_accounts_off_the_helper_only_signs_out_reads_and_sweeps() {
    use crate::agents::macos::signin;
    assert!(!stays_on(&argv(true)) && !stays_on(&argv(false)) && !stays_on(&[]));
    assert!(stays_on(&sweep_args()) && stays_on(&["--present".to_string()]));
    let a = crate::agents::registry::Account {
        slug: "max".into(),
        name: "derm-max".into(),
        uid: UID,
        subscription: "Max".into(),
        home: HOME.into(),
    };
    for (id, program) in [
        ("claude-code", HARNESS),
        ("codex", "/usr/local/lib/derm/bin/codex"),
    ] {
        let h = crate::agents::harness::ALL
            .iter()
            .find(|h| h.id == id)
            .unwrap();
        let sign_in: Vec<&str> = h.argv.iter().skip(1).copied().collect();
        for (words, stays) in [(sign_in.as_slice(), false), (h.logout, true)] {
            let line = signin::login_argv(&signin::LoginSpec {
                account: &a,
                harness: h,
                program,
                words,
                plan: PLAN,
            })
            .unwrap();
            assert_eq!(stays_on(&line[4..]), stays, "{id} {words:?}");
        }
    }
}

/// G2a line 4 (note section 5; review L3): the harness's pin is checked as
/// root right after the account is read, for a chat and a sign-in, with the
/// program the line names; a refusal makes no folder, reads no plan and runs
/// nothing as the account.
#[test]
fn g2a4_a_harness_that_fails_its_pin_refuses_a_chat_and_a_sign_in_before_anything_else() {
    for args in [argv(true), argv(false), login_args()] {
        let mut h = Fake::new();
        if args[0] == LOGIN {
            h.plan_text = login_plan();
        }
        h.fail = Fail::Harness;
        let (code, why) = run_mode(&mut h, &args);
        assert_eq!((code, why.as_str()), (1, "harness failed"), "{args:?}");
        assert_eq!(
            h.calls,
            ["clear_env", "audit_uid", "account", "harness"],
            "{args:?}"
        );
        assert_eq!(h.harness_asked.as_deref(), Some(HARNESS), "{args:?}");
        assert!(h.exec.is_none());
    }
    // --sweep-only runs no harness and asks nothing.
    let mut h = Fake::new();
    h.fail = Fail::Harness;
    let _ = run_mode(&mut h, &sweep_args());
    assert!(h.harness_asked.is_none());
}

const BRIDGE: &str = "/private/var/lib/derm/bridges/501/c1-0123456789abcdef";

/// The helper's line for the examples' chat with a bridge.
fn argv_with_bridge() -> Vec<String> {
    let args = vec!["-p".to_string(), "hi".to_string()];
    // L-F fix round 3 (decision 40 (b), design 3.2; changed roots,
    // recorded): with the project's cache folder.
    let roots = vec![WORK.to_string(), CFG.to_string(), R3_CACHE.to_string()];
    let spec = super::super::LaunchSpec {
        account: "derm-max",
        home: HOME,
        chat: "c1",
        chat_dir: DIR,
        helper: "/usr/local/lib/derm/bin/derm-macos-account",
        harness: HARNESS,
        harness_args: &args,
        profile: super::super::ProfileArgs {
            write_roots: &roots,
            bridge: Some(BRIDGE),
            ..super::super::ProfileArgs::default()
        },
    };
    let line = super::super::helper_argv(&spec, PLAN, STORE, true).unwrap();
    line[4..].to_vec()
}

fn stat(dir: bool, owner: u32, mode: u32) -> FileStat {
    FileStat {
        regular: false,
        dir,
        owner,
        mode,
    }
}

/// What `derm run` and root's install made for the bridge (G2a line 6).
fn bridge_made(h: &mut Fake) {
    h.stats.extend([
        (
            "/private/var/lib/derm/bridges".to_string(),
            stat(true, 0, 0o040755),
        ),
        (
            "/private/var/lib/derm/bridges/501".to_string(),
            stat(true, PERSON, 0o040711),
        ),
        (BRIDGE.to_string(), stat(true, PERSON, 0o040711)),
        (
            format!("{BRIDGE}/daemon.sock"),
            stat(false, PERSON, 0o140666),
        ),
    ]);
}

/// G2a line 6, U2 (L-5): the helper takes `--bridge` once, the profile
/// admits that one socket, and the folders and the socket on disk must be
/// what `derm run` and the install made, the caller's.
#[test]
fn g2a_6_u2_the_helper_checks_the_bridge_on_disk() {
    let line = argv_with_bridge();
    assert!(
        line.windows(2)
            .any(|w| w[0] == "--bridge" && w[1] == BRIDGE),
        "{line:?}"
    );
    let a = parse_args(&line).unwrap();
    assert_eq!(a.bridge.as_deref(), Some(BRIDGE));
    assert!(a
        .profile
        .contains(&format!("(path-literal \"{BRIDGE}/daemon.sock\")")));
    let mut twice = line.clone();
    let at = twice.iter().position(|w| w == "--").unwrap();
    twice.splice(at..at, ["--bridge".to_string(), BRIDGE.to_string()]);
    assert!(parse_args(&twice)
        .unwrap_err()
        .contains("--bridge given twice"));

    let mut h = Fake::new();
    bridge_made(&mut h);
    let why = run(&mut h, &line);
    assert!(why.contains("exec stub"), "{why}");

    // Each part not as made refuses, naming it, before any folder is made.
    for (path, bad) in [
        (
            "/private/var/lib/derm/bridges".to_string(),
            stat(true, PERSON, 0o040755),
        ),
        (
            "/private/var/lib/derm/bridges/501".to_string(),
            stat(true, PERSON, 0o040755),
        ),
        (BRIDGE.to_string(), stat(true, UID, 0o040711)),
        (BRIDGE.to_string(), stat(false, PERSON, 0o120755)),
        (
            format!("{BRIDGE}/daemon.sock"),
            stat(false, PERSON, 0o100644),
        ),
    ] {
        let mut h = Fake::new();
        bridge_made(&mut h);
        h.stats.retain(|(p, _)| *p != path);
        h.stats.push((path.clone(), bad));
        let why = run(&mut h, &line);
        assert!(why.contains(&format!("{path} is not")), "{path}: {why}");
        assert!(h.exec.is_none() && h.made.is_empty(), "{path}");
    }
    // A bridge in another person's folder: refused, whatever is on disk.
    let mut h = Fake::new();
    bridge_made(&mut h);
    h.auid = PERSON + 1;
    let why = run(&mut h, &line);
    assert!(why.contains("the caller's"), "{why}");
    assert!(h.exec.is_none());
}

/// G2b PA-3: the two paths of Claude Code's managed preferences for the
/// account `derm-max` (PR-6c's: the device's, and the account's own).
const MDM_DEVICE: &str = "/Library/Managed Preferences/com.anthropic.claudecode.plist";
const MDM_USER: &str = "/Library/Managed Preferences/derm-max/com.anthropic.claudecode.plist";

/// A Codex start's helper words: [`argv`]'s with Codex and its store.
/// G2b merge of L-A and L-B (L-B's PA-6): with its Codex home, a write root
/// every Codex chat `derm run` starts has, else the helper refuses it.
fn codex_argv() -> Vec<String> {
    let args = vec!["exec".to_string(), "hi".to_string()];
    // L-F fix round 3 (decision 40 (b); changed roots, recorded): with the
    // project's cache folder.
    let roots = vec![
        WORK.to_string(),
        G2B_CODEX_HOME.to_string(),
        R3_CACHE.to_string(),
    ];
    let spec = super::super::LaunchSpec {
        account: "derm-max",
        home: HOME,
        chat: "c1",
        chat_dir: DIR,
        helper: "/usr/local/lib/derm/bin/derm-macos-account",
        harness: "/usr/local/lib/derm/bin/codex",
        harness_args: &args,
        profile: super::super::ProfileArgs {
            write_roots: &roots,
            deny_read: &[],
            ports: &[41011],
            bridge: None,
        },
    };
    let store = "/private/var/lib/derm/agents/max/signin/codex";
    super::super::helper_argv(&spec, PLAN, store, true).unwrap()[4..].to_vec()
}

/// G2b PA-3 (contract line 2, "An MDM plist refuses the start"): a Claude
/// Code chat does not start while either plist is there, the device's or
/// the account's own, by presence alone (never opened). It is refused as
/// root before anything is made for the chat, naming the file and saying
/// that Team and Enterprise sign-ins are not supported for agent accounts.
#[test]
fn g2b_a_a_claude_code_mdm_plist_refuses_the_chat() {
    for present in [vec![MDM_DEVICE], vec![MDM_USER], vec![MDM_DEVICE, MDM_USER]] {
        let mut h = Fake::new();
        h.managed = present.iter().map(|p| p.to_string()).collect();
        let why = run(&mut h, &argv(true));
        assert!(why.contains(present[0]), "{present:?}: {why}");
        assert!(why.contains("Team and Enterprise"), "{why}");
        assert!(
            h.exec.is_none() && h.token_written.is_none(),
            "{:?}",
            h.calls
        );
        for later in ["make_folder", "read_plan", "session_create", "drop_to"] {
            assert!(
                !h.calls.iter().any(|c| c == later),
                "{later}: {:?}",
                h.calls
            );
        }
    }
    // Neither: the chat goes on to its exec.
    let mut h = Fake::new();
    let why = run(&mut h, &argv(true));
    assert!(why.contains("exec stub"), "{why}");
}

/// G2b PA-3 (b): Codex's forced preferences are read in a fresh process as
/// the account, and anything but a clean reading refuses: a failed
/// `CFPreferencesAppSynchronize`, a forced value (named by key, never by
/// value), a run-as that did not run, a reading derm cannot parse. A
/// Claude Code chat does not ask it.
#[test]
fn g2b_a_a_failed_preference_sync_refuses() {
    for (code, out, says) in [
        (0, "codex-prefs sync=failed forced=none\n", "synchroniz"),
        (
            0,
            "codex-prefs sync=ok forced=config_toml_base64\n",
            "config_toml_base64",
        ),
        (
            0,
            "codex-prefs sync=ok forced=config_toml_base64,requirements_toml_base64\n",
            "requirements_toml_base64",
        ),
        (1, "derm agents macos-run-as: refused: x\n", "macos-run-as"),
        (0, "", "com.openai.codex"),
        (0, "codex-prefs sync=ok\n", "com.openai.codex"),
        (
            0,
            "codex-prefs sync=ok forced=none\nmore\n",
            "com.openai.codex",
        ),
    ] {
        let mut h = Fake::new();
        h.prefs = (code, out.into());
        let why = run(&mut h, &codex_argv());
        assert!(why.contains(says), "{out:?}: {why}");
        assert!(why.contains("com.openai.codex"), "{out:?}: {why}");
        assert!(
            h.exec.is_none() && h.token_written.is_none(),
            "{out:?}: {:?}",
            h.calls
        );
        assert_eq!(h.prefs_uid, Some(UID), "{out:?}");
        assert!(!h.calls.iter().any(|c| c == "make_folder"), "{:?}", h.calls);
    }
    let mut h = Fake::new();
    let why = run(&mut h, &codex_argv());
    assert!(why.contains("exec stub"), "{why}");
    assert_eq!(h.prefs_uid, Some(UID));
    let mut h = Fake::new();
    h.prefs = (0, "codex-prefs sync=failed forced=none\n".into());
    run(&mut h, &argv(true));
    assert!(h.prefs_uid.is_none(), "{:?}", h.calls);
}

/// G2b PA-5 (design section 3.1), as G2b decision 44 changed it (design
/// 2.3; changed check, recorded: was "the refusal stays for good"): M15R-3's
/// reading of a project's `.claude/settings*.json` is a note, for good, and
/// its words say why; never that macOS chats are "not ready" for the file.
#[test]
fn g2b_a_the_project_settings_refusal_is_permanent() {
    let top = std::env::temp_dir().join(format!("derm-g2b-pa5-{}", uuid::Uuid::new_v4().simple()));
    let (home, start) = (top.join("home"), top.join("home/projects/p/work"));
    let dir = start.join(".claude");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("settings.json"), r#"{"disableAllHooks":true}"#).unwrap();
    let e = claude_settings_at(home.to_str().unwrap(), start.to_str().unwrap())
        .unwrap()
        .expect("a note");
    let _ = std::fs::remove_dir_all(&top);
    assert!(
        e.contains("settings.json")
            && e.contains("a note, not a stop")
            && e.contains("disableAllHooks"),
        "{e}"
    );
    assert!(
        !e.contains("not ready") && !e.contains("they are on Linux"),
        "{e}"
    );
}

const G2B_CODEX: &str = "/usr/local/lib/derm/bin/codex";
const G2B_CODEX_STORE: &str = "/private/var/lib/derm/agents/max/signin/codex";
const G2B_CODEX_HOME: &str = "/private/var/lib/derm/agents/max/projects/0123456789abcdef/codex";

/// A Codex chat's helper line with these write roots and words.
fn g2b_codex_argv(roots: &[&str], words: &[&str]) -> Vec<String> {
    let args: Vec<String> = words.iter().map(|w| w.to_string()).collect();
    let roots: Vec<String> = roots.iter().map(|r| r.to_string()).collect();
    let spec = super::super::LaunchSpec {
        account: "derm-max",
        home: HOME,
        chat: "c1",
        chat_dir: DIR,
        helper: "/usr/local/lib/derm/bin/derm-macos-account",
        harness: G2B_CODEX,
        harness_args: &args,
        profile: super::super::ProfileArgs {
            write_roots: &roots,
            ..super::super::ProfileArgs::default()
        },
    };
    super::super::helper_argv(&spec, PLAN, G2B_CODEX_STORE, false).unwrap()[4..].to_vec()
}

/// G2b PA-6 and PA-6b (design section 3.2): for a Codex chat the helper
/// makes its Codex home as root before the drop, as the chat's folders,
/// then makes it ready as the account (the `.env` refusal, the project
/// layers, the links) before the token is written, and gives it to Codex
/// as `CODEX_HOME`. A refusal there runs nothing after it; a Codex chat
/// with no Codex home refuses; a Claude Code chat gets none.
#[test]
fn g2b_b_the_helper_makes_codexs_home_ready_as_the_account_before_the_token() {
    let mut h = Fake::new();
    let why = run(
        &mut h,
        &g2b_codex_argv(
            // L-F fix round 3 (changed roots, recorded): with the cache folder.
            &[WORK, G2B_CODEX_HOME, R3_CACHE],
            &["-C", "sub", "exec", "hi"],
        ),
    );
    assert!(why.contains("exec stub"), "{why}");
    let at = |h: &Fake, n: &str| h.calls.iter().position(|c| c == n);
    let codex = at(&h, "codex_home").unwrap_or_else(|| panic!("{:?}", h.calls));
    assert!(at(&h, "drop_to").unwrap() < codex, "{:?}", h.calls);
    assert!(codex < at(&h, "write_token").unwrap(), "{:?}", h.calls);
    assert_eq!(
        h.codex_asked,
        // G2b decision 40 (b) (changed assertion, recorded; was the
        // project home): Codex starts in the working folder.
        Some((
            HOME.to_string(),
            G2B_CODEX_HOME.to_string(),
            WORK.to_string(),
            vec!["sub".to_string()]
        ))
    );
    assert!(
        h.made
            .iter()
            .any(|(p, u, _)| p == G2B_CODEX_HOME && *u == UID),
        "{:?}",
        h.made
    );
    let (_, env) = h.exec.clone().unwrap();
    assert!(
        env.iter()
            .any(|(k, v)| k == "CODEX_HOME" && v == G2B_CODEX_HOME),
        "{env:?}"
    );
    assert!(
        env.iter().any(|(k, v)| k == "HOME" && v == PROJECT),
        "{env:?}"
    );
    // The step refuses: nothing after it runs.
    let mut h = Fake::new();
    h.fail = Fail::CodexHome;
    let why = run(&mut h, &g2b_codex_argv(&[WORK, G2B_CODEX_HOME], &["hi"]));
    assert!(why.contains("codex_home failed"), "{why}");
    assert!(
        at(&h, "write_token").is_none() && h.exec.is_none(),
        "{:?}",
        h.calls
    );
    // A Codex chat with no Codex home refuses before the token.
    let mut h = Fake::new();
    let why = run(&mut h, &g2b_codex_argv(&[WORK], &["hi"]));
    assert!(why.contains("needs its own Codex home"), "{why}");
    assert!(h.exec.is_none());
    // A Claude Code chat: no Codex home asked for, no CODEX_HOME.
    let mut h = Fake::new();
    let why = run(&mut h, &argv(false));
    assert!(why.contains("exec stub"), "{why}");
    assert!(h.codex_asked.is_none());
    assert!(h.exec.unwrap().1.iter().all(|(k, _)| k != "CODEX_HOME"));
}

/// G2b PA-5, found by red run 49490888825: the refusal's undo line names
/// the account, not the project home's last part (`derm-home`).
#[test]
fn g2b_a_the_settings_refusal_names_the_account() {
    assert_eq!(account_slug_of(PROJECT), "max");
    assert_eq!(account_slug_of(HOME), "max");
    assert_eq!(account_slug_of("/tmp/x/home"), "home");
}

/// G2b L-F fix round 3 (decision 40 (b), design 3.2): the project's cache
/// folder, beside its working folder.
const R3_CACHE: &str = "/private/var/lib/derm/agents/max/projects/0123456789abcdef/cache";

/// A Claude Code chat's helper arguments with these write roots.
fn r3_claude_argv(roots: &[&str]) -> Vec<String> {
    let args = vec!["-p".to_string(), "hi".to_string()];
    let roots: Vec<String> = roots.iter().map(|r| r.to_string()).collect();
    let spec = super::super::LaunchSpec {
        account: "derm-max",
        home: HOME,
        chat: "c1",
        chat_dir: DIR,
        helper: "/usr/local/lib/derm/bin/derm-macos-account",
        harness: HARNESS,
        harness_args: &args,
        profile: super::super::ProfileArgs {
            write_roots: &roots,
            ..super::super::ProfileArgs::default()
        },
    };
    super::super::helper_argv(&spec, PLAN, STORE, false).unwrap()[4..].to_vec()
}

/// Decision 40 (b): a chat of a project has its cache folder among its
/// write roots, made as root before the drop with the chat's other folders
/// (the account's, 0700), and its redirects name it; a chat of a project
/// with none refuses before the token is written and before anything runs
/// (fail safe: its redirects would name a folder it cannot write). On
/// `d7fe8f7` the cache folder is refused as a write root and a chat with
/// none starts.
#[test]
fn g2b_f_r3_a_chat_of_a_project_has_its_cache_folder_or_is_refused() {
    let mut h = Fake::new();
    let why = run(&mut h, &r3_claude_argv(&[WORK, CFG, R3_CACHE]));
    assert!(why.contains("exec stub"), "{why}");
    assert!(
        h.made
            .iter()
            .any(|(p, u, g)| p == R3_CACHE && (*u, *g) == (UID, UID)),
        "the cache folder was not made: {:?}",
        h.made
    );
    let pos = |h: &Fake, c: &str| h.calls.iter().position(|x| x == c);
    assert!(pos(&h, "make_folder") < pos(&h, "drop_to"), "{:?}", h.calls);
    let env = h.exec.clone().expect("exec").1;
    assert!(
        env.iter()
            .any(|(k, v)| k == "XDG_CACHE_HOME" && *v == format!("{R3_CACHE}/xdg-cache")),
        "{env:?}"
    );
    let a = parse_args(&r3_claude_argv(&[WORK, CFG, R3_CACHE])).expect("the arguments");
    assert!(
        chat_folder_parts(&a).contains(&"projects/0123456789abcdef/cache".to_string()),
        "{:?}",
        chat_folder_parts(&a)
    );
    // With no cache folder: refused, naming it, before the token.
    let mut h = Fake::new();
    let why = run(&mut h, &r3_claude_argv(&[WORK, CFG]));
    assert!(why.contains("needs its own cache folder"), "{why}");
    assert!(
        pos(&h, "write_token").is_none() && h.exec.is_none(),
        "{:?}",
        h.calls
    );
}

/// L-F fix round 5 (round 3 review M-1): root-macos.sh's direct helper line
/// for a Codex chat of a project (`starts_block`'s `chat()`) passes the
/// project's working folder, its Codex home and its cache folder, and its
/// `chat_nocache()` the first two only. The helper starts the first and
/// refuses the second in the words the script's case matches.
#[test]
fn g2b_f_r5_root_macos_codex_line_takes_the_cache_root() {
    let mut h = Fake::new();
    let why = run(
        &mut h,
        &g2b_codex_argv(&[WORK, G2B_CODEX_HOME, R3_CACHE], &["exec", "hi"]),
    );
    assert!(why.contains("exec stub"), "{why}");
    let mut h = Fake::new();
    let why = run(
        &mut h,
        &g2b_codex_argv(&[WORK, G2B_CODEX_HOME], &["exec", "hi"]),
    );
    let words = "derm-macos-account: refused: a chat of a project needs its own cache folder";
    assert!(why.starts_with(words), "{why}");
    assert!(h.exec.is_none(), "{:?}", h.calls);
    let script = include_str!("../../../../../../scripts/auto/ci/root-macos.sh");
    let line = |name: &str| {
        script
            .lines()
            .find(|l| l.trim_start().starts_with(&format!("{name}() {{")))
            .unwrap_or_else(|| panic!("no {name}() in root-macos.sh"))
    };
    let root = |part: &str| format!("--write-root \"$h/projects/0123456789abcdef/{part}\"");
    for part in ["work", "codex", "cache"] {
        assert!(line("chat").contains(&root(part)), "chat(): no {part} root");
    }
    for part in ["work", "codex"] {
        assert!(
            line("chat_nocache").contains(&root(part)),
            "chat_nocache(): no {part} root"
        );
    }
    assert!(
        !line("chat_nocache").contains(&root("cache")),
        "chat_nocache() has the cache root"
    );
    assert!(
        script.contains(&format!("1:*\"{words}\"*)")),
        "root-macos.sh's case does not match the helper's words"
    );
}

/// G2b L-E (PA-13): in a default build that lifts only Codex, the helper
/// refuses a Claude Code chat start and sign-in by its readiness table,
/// right after the harness's pin check and before anything is made or read
/// for the account; the sign-out stays on.
#[test]
fn g2b_e_the_helper_holds_a_start_and_a_sign_in_to_the_table_after_the_pin() {
    let only_codex = crate::agents::macos::off::Build {
        test: false,
        lifted: &["codex"],
    };
    let mut h = Fake::new();
    h.build = only_codex;
    let why = run(&mut h, &argv(true));
    assert!(
        why.contains("claude-code is G2b stage 1, which this build has not lifted"),
        "{why}"
    );
    assert_eq!(h.calls, ["clear_env", "audit_uid", "account", "harness"]);
    let mut h = Fake::new();
    h.build = only_codex;
    let why = run(&mut h, &login_args());
    assert!(why.contains("G2b stage 1"), "{why}");
    assert_eq!(h.calls, ["clear_env", "audit_uid", "account", "harness"]);
}

/// G2b L-E fix 1 (review A L-2): the table through the path the helper
/// runs in a build that opens some harness (`main` refuses before
/// `run_mode` only in one that opens none): `run_steps` and `run_login`,
/// right after the pin, for every list of lifted stages and a test build,
/// for Claude Code's and Codex's chat start and sign-in, and Pi's start. A
/// harness the build does not open is refused there with its stage named,
/// nothing made or read for the account; one it opens goes past the table;
/// Codex's sign-out goes past it in every build.
#[test]
fn g2b_e_the_helper_holds_every_lifted_build_to_its_table_through_run() {
    use crate::agents::macos::off::{stage, Build};
    const PINNED: [&str; 4] = ["clear_env", "audit_uid", "account", "harness"];
    let pi = {
        let args = vec!["-p".to_string(), "hi".to_string()];
        let roots = vec![WORK.to_string(), CFG.to_string(), R3_CACHE.to_string()];
        let spec = super::super::LaunchSpec {
            account: "derm-max",
            home: HOME,
            chat: "c1",
            chat_dir: DIR,
            helper: "/usr/local/lib/derm/bin/derm-macos-account",
            harness: "/usr/local/lib/derm/bin/pi",
            harness_args: &args,
            profile: super::super::ProfileArgs {
                write_roots: &roots,
                ..super::super::ProfileArgs::default()
            },
        };
        super::super::helper_argv(&spec, PLAN, &format!("{HOME}/signin/pi"), false).unwrap()[4..]
            .to_vec()
    };
    let lines: [(&str, &str, Vec<String>); 5] = [
        ("claude-code", "start", argv(true)),
        ("claude-code", "sign-in", login_args()),
        ("codex", "start", codex_argv()),
        (
            "codex",
            "sign-in",
            b3_login(1, CODEX, &["login", "--device-auth"]),
        ),
        ("pi", "start", pi),
    ];
    let lifts: [&[&str]; 5] = [
        &["claude-code"],
        &["codex"],
        &["claude-code", "codex"],
        &["claude-code", "codex", "pi"],
        &["pi"],
    ];
    let mut builds: Vec<Build<'static>> = lifts
        .iter()
        .map(|lifted| Build {
            test: false,
            lifted,
        })
        .collect();
    builds.push(Build {
        test: true,
        lifted: &[],
    });
    let mut seen = 0;
    for b in builds {
        if !b.any() {
            // `main` refuses before any step (`off_refusal`, le_tests).
            continue;
        }
        for (id, what, line) in &lines {
            let at = format!("{b:?}, {id} {what}");
            let mut h = Fake::new();
            h.build = b;
            let why = run(&mut h, line);
            if b.opens(id) {
                assert!(
                    !why.contains("has not lifted") && !why.contains("G2b stage"),
                    "{at}: {why}"
                );
                assert!(
                    h.calls.len() > PINNED.len() && h.calls[..4] == PINNED,
                    "{at}: {:?}",
                    h.calls
                );
            } else {
                let n = stage(id).expect("a stage");
                assert!(
                    why.starts_with("derm-macos-account: refused: ")
                        && why.contains(crate::agents::macos::off::NOT_READY)
                        && why.contains(&format!("G2b stage {n}")),
                    "{at}: {why}"
                );
                assert_eq!(h.calls, PINNED, "{at}");
                assert!(h.exec.is_none(), "{at}");
                seen += 1;
            }
        }
        let mut h = Fake::new();
        h.build = b;
        let why = run(&mut h, &b3_login(1, CODEX, &["logout"]));
        assert!(!why.contains("G2b stage"), "{b:?}, codex sign-out: {why}");
        assert!(h.calls.len() > PINNED.len(), "{b:?}: {:?}", h.calls);
    }
    // Pi in each of the five builds that open some harness; Codex's start
    // and sign-in where only Claude Code is lifted, and Claude Code's where
    // only Codex is (the list of Pi alone opens none).
    assert_eq!(seen, 5 + 2 + 2, "the refusals checked");
}
