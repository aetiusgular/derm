//! I-3's order and refusals, on every system (`chat.rs`).

use super::*;
use serde_json::json;

const HOME: &str = "/private/var/lib/derm/agents/max";
const DIR: &str = "/private/var/lib/derm/agents/max/chats/c1";
const STORE: &str = "/private/var/lib/derm/agents/max/signin/claude-code";
const HELPER: &str = "/usr/local/lib/derm/bin/derm-macos-account";
const TOKEN: &str = "c0ffee00c0ffee00c0ffee00c0ffee00";

/// Records every step, in order.
#[derive(Default)]
struct Fake {
    steps: Vec<String>,
    locked: Option<String>,
    running: Option<Result<Vec<Value>, String>>,
    plans: Vec<(String, String)>,
    write_fails: bool,
    /// What `sweep_only` answers when it fails (P3B-R1).
    sweep_fails: Option<SweepFail>,
}

#[derive(Debug)]
struct FakeLock;

impl Seam for Fake {
    type Lock = FakeLock;
    fn lock(&mut self, account: &str) -> Result<FakeLock, String> {
        self.steps.push(format!("lock {account}"));
        match &self.locked {
            Some(why) => Err(why.clone()),
            None => Ok(FakeLock),
        }
    }
    fn running(&mut self) -> Result<Vec<Value>, String> {
        self.steps.push("running".into());
        self.running.clone().unwrap_or(Ok(Vec::new()))
    }
    fn write_plan(&mut self, chat: &str, text: &str) -> Result<String, String> {
        self.steps.push("write_plan".into());
        if self.write_fails {
            return Err("disk full".into());
        }
        let path = format!("/Users/p/.derm/plans/run-{chat}-1");
        self.plans.push((path.clone(), text.to_string()));
        Ok(path)
    }
    fn remove_plan(&mut self, path: &str) {
        self.steps.push(format!("remove_plan {path}"));
        self.plans.retain(|(p, _)| p != path);
    }
    fn say(&mut self, line: &str) {
        self.steps.push(format!("say {line}"));
    }
    fn sweep_only(&mut self, account: &str, home: &str) -> Result<(), SweepFail> {
        self.steps.push(format!("sweep_only {account} {home}"));
        match &self.sweep_fails {
            Some(why) => Err(why.clone()),
            None => Ok(()),
        }
    }
}

fn start<'a>(args: &'a [String], env: &'a [(String, String)], helper: &'a str) -> ChatStart<'a> {
    ChatStart {
        spec: LaunchSpec {
            account: "derm-max",
            home: HOME,
            chat: "c1",
            chat_dir: DIR,
            helper,
            harness: "/usr/local/lib/derm/bin/claude",
            harness_args: args,
            profile: crate::run::user::macos::ProfileArgs::default(),
        },
        project: "web",
        codex: false,
        store: STORE,
        plan_env: env,
        token: TOKEN,
    }
}

fn row(chat: &str, account: &str, project: &str) -> Value {
    json!({"chat": chat, "agentUser": account, "project": project, "alive": true})
}

#[test]
fn i3_an_idle_accounts_start_locks_reads_the_list_writes_the_plan_says_the_line_and_sweeps() {
    let args = vec!["-p".to_string()];
    let env = vec![("DERM_HARNESS".to_string(), "claude-code".to_string())];
    let mut f = Fake::default();
    let p = prepare(&mut f, &start(&args, &env, HELPER)).unwrap();
    assert_eq!(f.steps[0], "lock derm-max");
    assert_eq!(f.steps[1], "running");
    assert_eq!(f.steps[2], "write_plan");
    assert!(
        f.steps[3].starts_with("say derm run: on macOS, derm-max runs only web's chats"),
        "{:?}",
        f.steps
    );
    assert_eq!(f.steps.len(), 4);
    assert!(p.idle);
    // The line: sudo, the helper, the plan by path, the store, --idle; the
    // token only in the plan file.
    assert_eq!(&p.argv[..3], ["/usr/bin/sudo", "-n", "--"]);
    assert_eq!(p.argv[3], HELPER);
    let at = |w: &str| p.argv.iter().position(|x| x == w).unwrap();
    assert_eq!(p.argv[at("--plan") + 1], p.plan);
    assert_eq!(p.argv[at("--store") + 1], STORE);
    assert!(p.argv.iter().any(|x| x == "--idle"), "{:?}", p.argv);
    assert!(!p.argv.iter().any(|x| x.contains(TOKEN)), "{:?}", p.argv);
    let (_, text) = &f.plans[0];
    assert!(
        text.contains(TOKEN) && text.contains("DERM_HARNESS"),
        "{text}"
    );
    // The chat's end: the plan file goes, first (P3B-R1's end-of-chat
    // sweep follows it: `p3b_r1_*` below).
    let plan = p.plan.clone();
    let end = f.steps.len();
    finish(&mut f, p);
    assert_eq!(f.steps[end], format!("remove_plan {plan}"));
    assert!(f.plans.is_empty());
}

#[test]
fn i3_a_chat_of_the_same_project_joins_without_a_sweep_and_another_project_is_refused() {
    let args: Vec<String> = Vec::new();
    let mut f = Fake {
        running: Some(Ok(vec![
            row("c0", "derm-max", "web"),
            row("x", "derm-ann", "api"),
        ])),
        ..Fake::default()
    };
    let p = prepare(&mut f, &start(&args, &[], HELPER)).unwrap();
    assert!(!p.idle);
    assert!(!p.argv.iter().any(|x| x == "--idle"), "{:?}", p.argv);

    let mut f = Fake {
        running: Some(Ok(vec![row("c0", "derm-max", "api")])),
        ..Fake::default()
    };
    let e = prepare(&mut f, &start(&args, &[], HELPER)).unwrap_err();
    assert!(
        e.contains("held by chat c0") && e.contains("runs project api"),
        "{e}"
    );
    assert_eq!(f.steps, ["lock derm-max", "running"], "nothing written");
}

#[test]
fn i3_an_unread_list_a_held_lock_or_a_bad_plan_refuses_and_leaves_no_plan_file() {
    let args: Vec<String> = Vec::new();
    // The list cannot be read: refused, naming why (case 104: never a tail).
    let mut f = Fake {
        running: Some(Err("the daemon is not running".into())),
        ..Fake::default()
    };
    let e = prepare(&mut f, &start(&args, &[], HELPER)).unwrap_err();
    assert!(e.contains("the daemon is not running"), "{e}");
    assert!(f.plans.is_empty());
    // Another start holds the lock: nothing read or written.
    let mut f = Fake {
        locked: Some("another start of derm-max holds its lock".into()),
        ..Fake::default()
    };
    assert!(prepare(&mut f, &start(&args, &[], HELPER)).is_err());
    assert_eq!(f.steps, ["lock derm-max"]);
    // The plan's own token line (`DERM_CHAT_TOKEN`) named by the caller:
    // refused, no file is written (case 286 is the OAuth token: below).
    let env = vec![("DERM_CHAT_TOKEN".to_string(), "x".to_string())];
    let mut f = Fake::default();
    assert!(prepare(&mut f, &start(&args, &env, HELPER)).is_err());
    assert!(!f.steps.iter().any(|s| s == "write_plan"), "{:?}", f.steps);
    // The file could not be written: refused, nothing said.
    let mut f = Fake {
        write_fails: true,
        ..Fake::default()
    };
    assert!(prepare(&mut f, &start(&args, &[], HELPER)).is_err());
    assert!(!f.steps.iter().any(|s| s.starts_with("say")));
    // The line refuses (a helper outside derm's root copies): since
    // re-review N3 before the lock, so no plan file is ever written.
    let mut f = Fake::default();
    let e = prepare(&mut f, &start(&args, &[], "/opt/homebrew/bin/derm")).unwrap_err();
    assert!(e.contains("helper"), "{e}");
    assert!(f.plans.is_empty(), "{:?}", f.steps);
    assert!(f.steps.is_empty(), "{:?}", f.steps);
    // The line refuses only after the plan was written (a store that is
    // not `<home>/signin/<harness>`, which only the helper's line names):
    // the plan file is removed.
    let mut f = Fake::default();
    let mut s = start(&args, &[], HELPER);
    s.store = "/private/var/lib/derm/agents/max/elsewhere";
    let e = prepare(&mut f, &s).unwrap_err();
    assert!(e.contains("store"), "{e}");
    assert!(f.plans.is_empty(), "{:?}", f.steps);
    assert!(f.steps.iter().any(|s| s.starts_with("remove_plan")));
}

#[test]
fn i3_a_codex_chat_says_its_export_is_off() {
    let args: Vec<String> = Vec::new();
    let mut s = start(&args, &[], HELPER);
    s.codex = true;
    let mut f = Fake::default();
    prepare(&mut f, &s).unwrap();
    assert!(
        f.steps
            .iter()
            .any(|l| l.contains("Codex's telemetry export is off")),
        "{:?}",
        f.steps
    );
}

#[test]
fn i3_running_is_read_from_the_daemons_report_and_a_reply_without_it_refuses() {
    let rows = running_of(Ok(json!({"report": {"running": [{"chat": "c0"}]}}))).unwrap();
    assert_eq!(rows[0]["chat"], "c0");
    assert!(running_of(Ok(json!({"report": {"events": 3}}))).is_err());
    assert_eq!(running_of(Err("down".into())).unwrap_err(), "down");
}

/// A [`RealSeam`]'s sweep in tests that end no account: never called.
fn no_sweep(_account: &str, _home: &str) -> Result<(), SweepFail> {
    Ok(())
}

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn i3_the_real_seam_keeps_its_lock_and_a_0600_plan_in_the_persons_private_folders() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let d = Dir(std::env::temp_dir().join(format!("dchat-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&d.0);
    std::fs::create_dir_all(&d.0).unwrap();
    let read = || Ok(vec![]);
    let mut seam = RealSeam {
        state: d.0.clone(),
        running: &read,
        // A retake after a drop waits out another thread's fork window (lock.rs).
        wait: Duration::from_secs(1),
        dropped: None,
        sweep: &no_sweep,
    };
    let args: Vec<String> = Vec::new();
    let p = prepare(&mut seam, &start(&args, &[], HELPER)).unwrap();
    let plans = d.0.join("plans");
    let m = std::fs::metadata(&plans).unwrap();
    assert_eq!(m.mode() & 0o777, 0o700);
    assert_eq!(
        std::fs::metadata(d.0.join("locks")).unwrap().mode() & 0o777,
        0o700
    );
    let file = std::fs::symlink_metadata(&p.plan).unwrap();
    assert!(file.file_type().is_file());
    assert_eq!(file.mode() & 0o777, 0o600);
    assert!(std::fs::read_to_string(&p.plan).unwrap().contains(TOKEN));
    // A second start of the account while the first runs: the lock is held.
    let e = prepare(&mut seam, &start(&args, &[], HELPER)).unwrap_err();
    assert!(e.contains("holds its lock"), "{e}");
    let plan = p.plan.clone();
    finish(&mut seam, p);
    assert!(!Path::new(&plan).exists());
    // remove_plan touches only its own files.
    let other = d.0.join("plans").join("login-x");
    std::fs::write(&other, "").unwrap();
    seam.remove_plan(other.to_str().unwrap());
    assert!(other.exists());
    // A plans folder others can read refuses the start.
    std::fs::set_permissions(&plans, std::fs::Permissions::from_mode(0o755)).unwrap();
    let e = prepare(&mut seam, &start(&args, &[], HELPER)).unwrap_err();
    assert!(e.contains("0700"), "{e}");
}

// ---- fix round 1 (plans/parallel/auto_A2B_fix1b.md) ----

/// p3ab review 2, low 3: case 286 (`CLAUDE_CODE_OAUTH_TOKEN`, every name
/// the helper refuses) refuses in `prepare`, before any plan file.
#[test]
fn case_286_an_oauth_token_in_the_plan_refuses_before_a_plan_file_is_written() {
    let args: Vec<String> = Vec::new();
    let env = vec![(
        "CLAUDE_CODE_OAUTH_TOKEN".to_string(),
        "sk-ant-oat01-x".to_string(),
    )];
    let mut f = Fake::default();
    let e = prepare(&mut f, &start(&args, &env, HELPER)).unwrap_err();
    assert!(
        e.contains("CLAUDE_CODE_OAUTH_TOKEN") && e.contains("case 286"),
        "{e}"
    );
    assert!(!e.contains("sk-ant"), "{e}");
    assert!(!f.steps.iter().any(|s| s == "write_plan"), "{:?}", f.steps);
    assert!(f.plans.is_empty());
}

/// p3ab review 1, L3: a `run-*` plan file a killed `derm run` left behind
/// goes at the next start, when it is old and its chat is not listed.
#[test]
fn l3_a_start_prunes_stale_plan_files_of_chats_the_daemon_does_not_list() {
    let d = Dir(std::env::temp_dir().join(format!("dprune-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&d.0);
    std::fs::create_dir_all(d.0.join("plans")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(d.0.join("plans"), std::fs::Permissions::from_mode(0o700)).unwrap();
    let old = std::time::SystemTime::now() - Duration::from_secs(3600);
    let mk = |name: &str, aged: bool| {
        let p = d.0.join("plans").join(name);
        std::fs::write(&p, "DERM_CHAT_TOKEN=x\n").unwrap();
        if aged {
            std::fs::File::options()
                .write(true)
                .open(&p)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        p
    };
    let uuid = "0123456789abcdef0123456789abcdef";
    let stale = mk(&format!("run-gone-{uuid}"), true);
    let live = mk(&format!("run-c0-{uuid}"), true);
    let young = mk(&format!("run-starting-{uuid}"), false);
    let other = mk("login-x", true);
    let rows = vec![row("c0", "derm-max", "web")];
    let read = || Ok(rows.clone());
    let mut seam = RealSeam {
        state: d.0.clone(),
        running: &read,
        wait: Duration::from_secs(1),
        dropped: None,
        sweep: &no_sweep,
    };
    let args: Vec<String> = Vec::new();
    let p = prepare(&mut seam, &start(&args, &[], HELPER)).unwrap();
    assert!(!stale.exists(), "a stale file of a chat not listed stays");
    assert!(live.exists() && young.exists() && other.exists());
    assert!(Path::new(&p.plan).exists());
    finish(&mut seam, p);
}

/// p3ab review 2, low 1 (contract C2 (5), RCHK4-2): after `run.start`, the
/// chat runs on only when the daemon lists its own row, alive.
#[test]
fn rchk4_2_the_chat_runs_on_only_once_its_own_row_is_listed_alive() {
    let mut f = Fake {
        running: Some(Ok(vec![row("c1", "derm-max", "web")])),
        ..Fake::default()
    };
    assert_eq!(confirm_live_row(&mut f, "derm-max", "c1"), Ok(Live::Alive));
    let mut dead = row("c1", "derm-max", "web");
    dead["alive"] = json!(false);
    for (rows, why) in [
        (Ok(vec![]), "no row (the daemon's run cap)"),
        (Ok(vec![dead]), "not alive"),
        (
            Ok(vec![row("c1", "derm-ann", "web")]),
            "another account's row",
        ),
        (Ok(vec![row("c2", "derm-max", "web")]), "another chat's row"),
        (Err("the daemon is not running".to_string()), "unread"),
    ] {
        let mut f = Fake {
            running: Some(rows),
            ..Fake::default()
        };
        let e = confirm_live_row(&mut f, "derm-max", "c1").unwrap_err();
        assert!(e.contains("RCHK4-2") && e.contains("c1"), "{why}: {e}");
    }
}

/// Re-review N3: a chat folder or write root the helper's profile would
/// refuse refuses in `prepare`, before the lock is taken or a plan file
/// written (it used to pass here and fail only at the helper).
#[test]
fn n3_a_write_root_the_helper_refuses_refuses_before_the_lock_and_the_plan() {
    let args: Vec<String> = Vec::new();
    let env: Vec<(String, String)> = Vec::new();
    let roots = vec![format!("{HOME}/projects/web/home")];
    let mut s = start(&args, &env, HELPER);
    s.spec.profile.write_roots = &roots;
    let mut f = Fake::default();
    let e = prepare(&mut f, &s).unwrap_err();
    // G2b decision 40 (b) (changed words, recorded; were "or a project's
    // home"): a project's write root is its working folder now.
    assert!(
        e.contains("not this chat's folder or a project's working folder"),
        "{e}"
    );
    assert!(f.steps.is_empty(), "{:?}", f.steps);
    assert!(f.plans.is_empty());
}

/// A seam with the real per-account lock (`lock.rs`) in a folder of the
/// test's, and the daemon's list as given.
struct LockSeam {
    dir: std::path::PathBuf,
    rows: Vec<Value>,
    /// What `helper_dropped` answers.
    dropped: bool,
    /// P3B-R1: one entry per end-of-chat sweep, whether the account's lock
    /// was held while it ran.
    swept: Vec<bool>,
}

impl Seam for LockSeam {
    type Lock = super::super::lock::AccountLock;
    fn lock(&mut self, account: &str) -> Result<Self::Lock, String> {
        super::super::lock::lock_account(&self.dir, account, Duration::from_millis(300))
    }
    fn running(&mut self) -> Result<Vec<Value>, String> {
        Ok(self.rows.clone())
    }
    fn write_plan(&mut self, chat: &str, _text: &str) -> Result<String, String> {
        Ok(format!("/Users/p/.derm/plans/run-{chat}-1"))
    }
    fn remove_plan(&mut self, _path: &str) {}
    fn say(&mut self, _line: &str) {}
    fn helper_dropped(&mut self) -> bool {
        self.dropped
    }
    fn sweep_only(&mut self, account: &str, _home: &str) -> Result<(), SweepFail> {
        // P3B-R1: the sweep runs under the account's lock, so another
        // take of it now must be refused.
        let held = super::super::lock::lock_account(&self.dir, account, Duration::from_millis(50))
            .is_err();
        self.swept.push(held);
        Ok(())
    }
}

/// p3ab review 2, low 2 (part 4a, red first): contract C2 (5) holds the
/// account's lock "until `report.running` shows the chat's own row,
/// alive", and C11 has several chats of one project at once. Until the row
/// is listed a second start waits and is refused; once
/// [`confirm_and_release`] reads it alive the lock goes: a second chat of
/// the same project starts (no sweep), a chat of another project is
/// refused by the row it reads. A row not listed keeps the lock.
#[test]
fn lock_span_the_lock_goes_once_the_row_is_live_so_the_projects_second_chat_starts() {
    let dir = std::env::temp_dir().join(format!("p4a-lockspan-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let begin = |chat: &'static str, dir_: &'static str, project: &'static str| ChatStart {
        spec: LaunchSpec {
            account: "derm-max",
            home: HOME,
            chat,
            chat_dir: dir_,
            helper: HELPER,
            harness: "/usr/local/lib/derm/bin/claude",
            harness_args: &[],
            profile: crate::run::user::macos::ProfileArgs::default(),
        },
        project,
        codex: false,
        store: STORE,
        plan_env: &[],
        token: TOKEN,
    };
    const C2: &str = "/private/var/lib/derm/agents/max/chats/c2";
    const C3: &str = "/private/var/lib/derm/agents/max/chats/c3";
    let mut a = LockSeam {
        dir: dir.clone(),
        rows: vec![],
        dropped: false,
        swept: vec![],
    };
    let mut first = prepare(&mut a, &begin("c1", DIR, "web")).unwrap();
    assert!(first.idle);
    // Not listed yet: the lock stays, and a second start waits, refused.
    let listed = vec![row("c1", "derm-max", "web")];
    let mut b = LockSeam {
        dir: dir.clone(),
        rows: listed.clone(),
        dropped: true,
        swept: vec![],
    };
    let e = prepare(&mut b, &begin("c2", C2, "web")).unwrap_err();
    assert!(e.contains("lock") || e.contains("holds"), "{e}");
    // The daemon lists no row for c1: refused, and the lock is kept.
    assert!(confirm_and_release(&mut a, &mut first, "derm-max", "c1").is_err());
    assert!(first.lock.is_some());
    assert!(prepare(&mut b, &begin("c2", C2, "web")).is_err());
    // Listed alive, but this idle start's helper has not shown it is past
    // its sweep (C2 (6) runs under the lock): the lock is kept.
    a.rows = listed.clone();
    assert_eq!(
        confirm_and_release(&mut a, &mut first, "derm-max", "c1"),
        Ok(false)
    );
    assert!(first.lock.is_some());
    assert!(prepare(&mut b, &begin("c2", C2, "web")).is_err());
    // Listed alive and the helper past its sweep: the lock goes.
    a.dropped = true;
    assert_eq!(
        confirm_and_release(&mut a, &mut first, "derm-max", "c1"),
        Ok(true)
    );
    assert!(first.lock.is_none());
    let mut second = prepare(&mut b, &begin("c2", C2, "web")).unwrap();
    assert!(!second.idle, "a joining chat never sweeps");
    b.rows.push(row("c2", "derm-max", "web"));
    // A joining start swept nothing: its row alone lets the lock go.
    b.dropped = false;
    assert_eq!(
        confirm_and_release(&mut b, &mut second, "derm-max", "c2"),
        Ok(true)
    );
    // Another project: refused by the rows, with the lock free.
    let mut c = LockSeam {
        dir: dir.clone(),
        rows: b.rows.clone(),
        dropped: true,
        swept: vec![],
    };
    let e = prepare(&mut c, &begin("c3", C3, "api")).unwrap_err();
    assert!(e.contains("runs project web"), "{e}");
    finish(&mut a, first);
    finish(&mut b, second);
    std::fs::remove_dir_all(&dir).unwrap();
}

// ---- P3B-R1: the end of the account's last chat (C2 (6), RCHK6-3) ----

/// The steps `finish` took, from the plan file's removal on.
fn ended(f: &Fake, from: usize) -> Vec<String> {
    f.steps[from..].to_vec()
}

/// C2 (6), RCHK6-3: at a chat's end, after its plan file, `derm run` reads
/// `report.running` again under the account's lock (the start's, when it
/// was kept for the chat's life; else taken again) and, only when no other
/// chat of the account is listed, starts the helper's `--sweep-only`. The
/// chat's own row (alive, not alive, or gone) never counts.
#[test]
fn p3b_r1_the_last_chats_end_rereads_the_list_under_the_lock_and_sweeps_the_account() {
    let args: Vec<String> = Vec::new();
    let sweep = format!("sweep_only derm-max {HOME}");
    // The start's lock kept for the chat's life: no second take.
    let mut f = Fake::default();
    let p = prepare(&mut f, &start(&args, &[], HELPER)).unwrap();
    assert!(p.lock.is_some());
    let plan = format!("remove_plan {}", p.plan);
    f.running = Some(Ok(vec![row("c1", "derm-max", "web")]));
    let at = f.steps.len();
    finish(&mut f, p);
    assert_eq!(ended(&f, at), [plan.as_str(), "running", sweep.as_str()]);
    // The lock went once the row was live: taken again before the read.
    let mut f = Fake::default();
    let mut p = prepare(&mut f, &start(&args, &[], HELPER)).unwrap();
    p.lock = None;
    let plan = format!("remove_plan {}", p.plan);
    let mut gone = row("c1", "derm-max", "web");
    gone["alive"] = json!(false);
    f.running = Some(Ok(vec![gone, row("x", "derm-ann", "api")]));
    let at = f.steps.len();
    finish(&mut f, p);
    assert_eq!(
        ended(&f, at),
        [plan.as_str(), "lock derm-max", "running", sweep.as_str()]
    );
}

/// RCHK6-3: another chat of the account still listed (alive or not) keeps
/// the sweep from running; an unread list, a lock that cannot be taken, or
/// a sweep that fails is said on the terminal and ends nothing more. The
/// chat's own exit is never touched (`finish` returns nothing).
#[test]
fn p3b_r1_a_listed_sibling_an_unread_list_or_a_held_lock_never_sweeps_and_failures_are_said() {
    let args: Vec<String> = Vec::new();
    let begin = |f: &mut Fake| prepare(f, &start(&args, &[], HELPER)).unwrap();
    // Another chat of the account is listed: nothing more.
    for sibling_alive in [true, false] {
        let mut f = Fake::default();
        let p = begin(&mut f);
        let mut sib = row("c2", "derm-max", "web");
        sib["alive"] = json!(sibling_alive);
        f.running = Some(Ok(vec![row("c1", "derm-max", "web"), sib]));
        let at = f.steps.len();
        finish(&mut f, p);
        assert_eq!(ended(&f, at).len(), 2, "{:?}", ended(&f, at));
        assert_eq!(ended(&f, at)[1], "running");
    }
    // The list cannot be read: no sweep, said.
    let mut f = Fake::default();
    let p = begin(&mut f);
    f.running = Some(Err("the daemon is not running".into()));
    let at = f.steps.len();
    finish(&mut f, p);
    let end = ended(&f, at);
    assert_eq!(end.len(), 3, "{end:?}");
    assert!(
        end[2].starts_with("say derm run: ")
            && end[2].contains("derm-max")
            && end[2].contains("end-of-chat sweep did not run")
            && end[2].contains("the daemon is not running"),
        "{end:?}"
    );
    // The lock cannot be taken again: no read, no sweep, said.
    let mut f = Fake::default();
    let mut p = begin(&mut f);
    p.lock = None;
    f.locked = Some("derm-max holds its lock".into());
    let at = f.steps.len();
    finish(&mut f, p);
    let end = ended(&f, at);
    assert_eq!(end.len(), 3, "{end:?}");
    assert_eq!(end[1], "lock derm-max");
    assert!(
        end[2].contains("end-of-chat sweep did not run") && end[2].contains("holds its lock"),
        "{end:?}"
    );
    // The sweep fails: said after it, naming why.
    let mut f = Fake {
        sweep_fails: Some(SweepFail::Failed("the helper exited 1".into())),
        ..Fake::default()
    };
    let p = begin(&mut f);
    let at = f.steps.len();
    finish(&mut f, p);
    let end = ended(&f, at);
    assert_eq!(end.len(), 4, "{end:?}");
    assert!(end[2].starts_with("sweep_only "), "{end:?}");
    assert!(
        end[3].contains("end-of-chat sweep")
            && end[3].contains("did not finish")
            && end[3].contains("the helper exited 1"),
        "{end:?}"
    );
}

/// `derm run` leaving on an error path (`atexit`) removes the plan file and
/// lets the lock go, and starts nothing from an exit handler.
#[test]
fn p3b_r1_release_at_exit_removes_the_plan_and_never_sweeps() {
    let args: Vec<String> = Vec::new();
    let mut f = Fake::default();
    let p = prepare(&mut f, &start(&args, &[], HELPER)).unwrap();
    let plan = format!("remove_plan {}", p.plan);
    let at = f.steps.len();
    release(&mut f, p);
    assert_eq!(ended(&f, at), [plan]);
}

/// RCHK6-3 with the real per-account lock: the end-of-chat sweep runs
/// while the account's lock is held, whether the start kept it or the end
/// took it again; after `finish` the lock is free.
#[test]
fn p3b_r1_the_end_sweep_runs_under_the_accounts_real_lock() {
    let dir = std::env::temp_dir().join(format!("p5b-endlock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let args: Vec<String> = Vec::new();
    let listed = vec![row("c1", "derm-max", "web")];
    for keep in [true, false] {
        let mut s = LockSeam {
            dir: dir.clone(),
            rows: vec![],
            dropped: true,
            swept: vec![],
        };
        let mut p = prepare(&mut s, &start(&args, &[], HELPER)).unwrap();
        s.rows = listed.clone();
        if !keep {
            assert_eq!(
                confirm_and_release(&mut s, &mut p, "derm-max", "c1"),
                Ok(true)
            );
            assert!(p.lock.is_none());
        }
        finish(&mut s, p);
        assert_eq!(
            s.swept,
            [true],
            "keep {keep}: the sweep ran without the lock"
        );
        // Free again (a retake waits out another thread's fork window).
        assert!(super::super::lock::lock_account(&dir, "derm-max", Duration::from_secs(1)).is_ok());
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

// ---- p5e: review 2 L2 (the wording) and review 1 L4 / review 2 L1 ----

/// Review 2 L2: a sweep the helper finished but that left entries in
/// `<home>/chats` (its exit [`super::super::helper::SWEPT_LEFT`]) is said
/// as swept, never as a sweep that "did not finish"; the lock then goes.
#[test]
fn p5e_a_sweep_that_left_entries_is_said_as_swept_not_as_unfinished() {
    let args: Vec<String> = Vec::new();
    let mut f = Fake {
        sweep_fails: Some(SweepFail::Left("the helper exited 2".into())),
        ..Fake::default()
    };
    let p = prepare(&mut f, &start(&args, &[], HELPER)).unwrap();
    let at = f.steps.len();
    finish(&mut f, p);
    let end = ended(&f, at);
    assert_eq!(end.len(), 4, "{end:?}");
    assert!(
        end[3].starts_with("say derm run: derm-max is swept; entries of its ended chats were left")
            && end[3].contains("the helper exited 2")
            && !end[3].contains("did not finish"),
        "{end:?}"
    );
}

/// The real per-account lock and a sweep reported by its seam.
struct KeptSeam {
    dir: std::path::PathBuf,
    end: SweepFail,
    said: Vec<String>,
}

impl Seam for KeptSeam {
    type Lock = super::super::lock::AccountLock;
    fn lock(&mut self, account: &str) -> Result<Self::Lock, String> {
        super::super::lock::lock_account(&self.dir, account, Duration::from_millis(300))
    }
    fn running(&mut self) -> Result<Vec<Value>, String> {
        Ok(vec![row("c1", "derm-max", "web")])
    }
    fn write_plan(&mut self, chat: &str, _text: &str) -> Result<String, String> {
        Ok(format!("/Users/p/.derm/plans/run-{chat}-1"))
    }
    fn remove_plan(&mut self, _path: &str) {}
    fn say(&mut self, line: &str) {
        self.said.push(line.to_string());
    }
    fn sweep_only(&mut self, _account: &str, _home: &str) -> Result<(), SweepFail> {
        Err(self.end.clone())
    }
}

/// Review 1 L4 / review 2 L1: a sweep still running past its bound (its
/// helper ignored SIGTERM, or could not be sent it) keeps the account's
/// real lock after `finish` returns, until `derm run` exits, and says so;
/// a sweep that ended (failed or not) lets it go.
#[test]
fn p5e_a_sweep_still_running_past_its_bound_keeps_the_accounts_lock() {
    let args: Vec<String> = Vec::new();
    for (i, (end, kept)) in [
        (
            SweepFail::Running("sudo did not finish within 60 s".into()),
            true,
        ),
        (SweepFail::Failed("sudo exited 1".into()), false),
        (SweepFail::Left("sudo exited 2".into()), false),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = std::env::temp_dir().join(format!("p5e-kept-{}-{i}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let mut s = KeptSeam {
            dir: dir.clone(),
            end: end.clone(),
            said: vec![],
        };
        let p = prepare(&mut s, &start(&args, &[], HELPER)).unwrap();
        assert!(p.lock.is_some());
        finish(&mut s, p);
        let free = super::super::lock::lock_account(&dir, "derm-max", Duration::from_millis(300));
        assert_eq!(free.is_err(), kept, "{end:?}: {:?}", s.said);
        if kept {
            assert!(
                s.said
                    .iter()
                    .any(|l| l.contains("did not finish within 60 s")
                        && l.contains("lock is kept until this derm run exits")),
                "{:?}",
                s.said
            );
        }
        drop(free);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// What `derm run` itself builds for a macOS account chat with a daemon: its
/// plan (`plan::build`), the tap's, the export's and Claude Code's gate's
/// parts, in `run_io`'s order. No value is written by hand.
fn real_plan(harness: &str, token: &str) -> crate::run::plan::Plan {
    use crate::run::{args, claude_gate, plan, tap, wire_export_in};
    let dir = std::env::temp_dir().join(format!("derm-m15-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("tap.endpoint"), "http://127.0.0.1:53004\n").unwrap();
    let words = [
        harness,
        "--boundary",
        "none",
        "--account",
        "max",
        "--",
        "hi",
    ];
    let a = args::parse(&words.map(String::from)).unwrap();
    let otlp = Some("http://127.0.0.1:4318".to_string());
    let mut p = plan::build(&plan::Inputs {
        args: &a,
        chat: "c1".into(),
        cwd: "/Users/p/web".into(),
        home: "/Users/p".into(),
        token: Some(token.into()),
        otlp: otlp.clone(),
        gateway: None,
        daemon_dir: dir.to_str().map(String::from),
        daemon_socket: Some("/Users/p/Library/Application Support/derm/daemon.sock".into()),
        settings_path: "/Users/p/Library/Application Support/derm/srt/c1.json".into(),
        token_file: "/Users/p/Library/Application Support/derm/chats/c1.token".into(),
        chat_file: "/Users/p/.derm/run/chats/c1.json".into(),
        policy: "/Users/p/.derm/policy.json".into(),
        policy_regular: true,
        asks_regular: false,
        policy_asks: true,
        goose_mode: None,
        cline_dir: "/Users/p/.cline/derm-approval/c1".into(),
        cline_responder: None,
        gate_paths: Vec::new(),
        derm_exe: None,
        git_controls: Vec::new(),
        sbx_readonly: Vec::new(),
        sbx_unheld: Vec::new(),
        cu_endpoint: None,
        macos: true,
        terminal: true,
        codex_store: plan::CodexStoreFiles::default(),
        srt_route: None,
    })
    .unwrap();
    let tapped = tap::environment_with(
        harness,
        &mut p,
        &tap::Inputs {
            daemon_dir: Some(dir.clone()),
            home: None,
            cwd: None,
            inherited: Vec::new(),
            claude_managed: dir.join("none"),
            preview: false,
            account: false,
        },
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(tapped.unwrap().unwrap()["on"], true, "{harness} is tapped");
    let script = crate::run::user::macos::wire::otel_helper(HOME, "c1");
    wire_export_in(
        &mut p,
        &a.rest,
        harness,
        otlp.as_deref(),
        Some(token),
        None,
        false,
        false,
        Some(&script),
    );
    if harness == "claude-code" {
        let derm = crate::run::user::macos::wire::ROOT_DERM;
        claude_gate::register(&mut p, derm, Some(["--run-chat", "c1"]), true).unwrap();
    }
    p
}

/// M1-4: the plan `derm run` builds with a daemon holds `DERM_CHAT_TOKEN`,
/// and every macOS account chat was refused on it. The token goes to the
/// helper once, on the plan file's own line; the chat's environment names
/// the token file in the chat's folder and holds the token nowhere; nor do
/// the argv, what is said or the profile.
#[test]
fn m1_4_the_plan_derm_run_builds_with_a_daemon_starts_and_keeps_the_token_out_of_the_chat() {
    use crate::run::user::macos::{chat_env, launch, wire, ChatEnvSpec};
    let token = "c0ffee00".repeat(8);
    for (harness, program) in [("claude-code", "claude"), ("codex", "codex")] {
        let p = real_plan(harness, &token);
        let named = p
            .env_set
            .iter()
            .any(|(k, v)| k == "DERM_CHAT_TOKEN" && *v == token);
        assert!(named, "the real plan names the token: the case under test");
        let ports = wire::loopback_ports(&p.env_set);
        let program = format!("/usr/local/lib/derm/bin/{program}");
        let store = format!("{HOME}/signin/{harness}");
        let mut s = start(&p.args, &p.env_set, HELPER);
        s.spec.harness = &program;
        s.spec.profile.ports = &ports;
        s.store = &store;
        s.token = &token;
        s.codex = harness == "codex";
        let mut f = Fake::default();
        let got = prepare(&mut f, &s).unwrap_or_else(|e| panic!("{harness}: {e}"));
        let (_, text) = &f.plans[0];
        assert_eq!(text.matches(&token).count(), 1, "{harness}");
        let (tok, rest) = launch::split_token(launch::decode_plan(text).unwrap()).unwrap();
        assert_eq!(tok, token);
        let env = chat_env(&ChatEnvSpec {
            account: "derm-max",
            home: HOME,
            chat: "c1",
            chat_dir: DIR,
            project_home: None,
            codex_home: None,
            store: &store,
            token: &tok,
            plan_env: &rest,
        })
        .unwrap();
        let var = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(
            var("DERM_CHAT_TOKEN_FILE"),
            Some(format!("{DIR}/token").as_str())
        );
        assert_eq!(var("DERM_CHAT_TOKEN"), None);
        let profile =
            launch::helper_profile("c1", DIR, HOME, &store, &program, &s.spec.profile).unwrap();
        let seen = format!("{env:?} {:?} {:?} {profile}", got.argv, f.steps);
        assert!(!seen.contains(&token), "{harness}: the token is in {seen}");
    }
}

/// G2b-F3: the state RCHK4-2 reads after a harness that ended at once
/// (`root-macos-chat`'s Codex stand-in with no plant, `exit 0`; CI job
/// 155253988466). `derm run` spawned it and waits on it only after
/// RCHK4-2 (`run/mod.rs`), so it is a zombie: on macOS the daemon's
/// `RunPid::alive` reads `peer::start_time`, which is `None` for
/// `p_stat == SZOMB` (`derm-core/src/peer.rs`, `live`), and lists the row
/// `alive: false`. Gives the child, exited and not reaped (waitid with
/// `WNOWAIT`, XNU `bsd/kern/kern_exit.c` `waitid_nocancel`).
fn f3_child(program: &str, args: &[&str]) -> std::process::Child {
    std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap()
}

/// Waits (10 s bound) until `pid`, a child of this test, has exited, and
/// leaves it unreaped.
fn f3_wait_exited_unreaped(pid: u32) {
    let until = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        // SAFETY: waitid into a zeroed siginfo, for our own child; WNOWAIT
        // leaves it waitable.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let r = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        // SAFETY: si_pid of a siginfo waitid filled (0 while it runs).
        if r == 0 && unsafe { info.si_pid() } == pid as libc::pid_t {
            return;
        }
        assert!(
            std::time::Instant::now() < until,
            "child {pid} did not exit"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The daemon's row for chat `c1` of `derm-max` with `pid`, read as the
/// macOS daemon reads a zombie (`alive: false`).
fn f3_row(pid: u32, alive: bool) -> Value {
    json!({"chat": "c1", "agentUser": "derm-max", "project": "web", "pid": pid, "alive": alive})
}

/// [`confirm_and_release`] through [`RealSeam`], `sudo_pid` as `derm run`
/// passes it (`wire::confirm_started`), the daemon's list as given, for an
/// idle start.
fn f3_confirm(name: &str, rows: Vec<Value>, sudo_pid: u32) -> Result<bool, String> {
    let (out, held) = f3_confirm_start(name, rows, sudo_pid, true);
    if out.is_ok() {
        // The chat ended: its lock is kept for `finish`, never let go here.
        assert!(held, "{name}: the lock went");
    }
    out
}

/// [`f3_confirm`] for an idle or a joining (`idle: false`) start; gives
/// the result and whether the account's lock is still held after it.
fn f3_confirm_start(
    name: &str,
    rows: Vec<Value>,
    sudo_pid: u32,
    idle: bool,
) -> (Result<bool, String>, bool) {
    let d = std::env::temp_dir().join(format!("f3-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let read = move || Ok(rows.clone());
    let mut seam = RealSeam {
        state: d.clone(),
        running: &read,
        wait: Duration::from_secs(1),
        dropped: Some((
            derm_core::platform::effective_user(),
            sudo_pid,
            Duration::ZERO,
        )),
        sweep: &no_sweep,
    };
    let mut p = Prepared {
        argv: Vec::new(),
        plan: String::new(),
        idle,
        lock: seam.lock("derm-max").ok(),
        account: "derm-max".into(),
        home: HOME.into(),
        chat: "c1".into(),
    };
    assert!(p.lock.is_some(), "{name}: the lock was not taken");
    let out = confirm_and_release(&mut seam, &mut p, "derm-max", "c1");
    let held = p.lock.is_some();
    drop(p);
    let _ = std::fs::remove_dir_all(&d);
    (out, held)
}

/// G2b-F3 (red first): a chat whose harness ended normally before
/// RCHK4-2's one read is not refused. Its row is listed, not alive, with
/// the pid `derm run` started, and that pid is `derm run`'s own child,
/// exited and not yet reaped (so the pid is not reused and is not another
/// process): the chat ended, it was not an impostor. RCHK4-2 passes, the
/// account's lock is kept until `finish` (the chat's end takes it as it
/// would), and `derm run` goes on to wait and report the harness's own
/// exit. Before the fix this was "stopped and refused (RCHK4-2)", exit 1.
#[test]
fn f3_rchk4_2_a_chat_that_ended_before_the_read_is_ended_not_refused() {
    let mut child = f3_child("true", &[]);
    let pid = child.id();
    f3_wait_exited_unreaped(pid);
    // What the macOS daemon reads for this pid (the race of CI job
    // 155253988466): gone. On Linux `/proc/<pid>/stat` still reads, so the
    // row is given as macOS's daemon lists it.
    #[cfg(target_os = "macos")]
    assert_eq!(derm_core::platform::peer::start_time(pid), None);
    let out = f3_confirm("ended", vec![f3_row(pid, false)], pid);
    assert_eq!(out, Ok(false), "a chat that ended was refused");
    child.wait().unwrap();
}

/// G2b-F3 fix round 1 (review L1): the same ended chat in a joining
/// (`idle: false`) start. There no helper sweep keeps the lock, so only
/// [`confirm_and_release`]'s `Live::Ended` early return does: it must
/// give `Ok(false)` and keep the account's lock for `finish`, not let it
/// go while the daemon lists no live holder (C2 (5)).
#[test]
fn f3_rchk4_2_an_ended_chat_in_a_joining_start_keeps_the_lock() {
    let mut child = f3_child("true", &[]);
    let pid = child.id();
    f3_wait_exited_unreaped(pid);
    let (out, held) = f3_confirm_start("ended-joining", vec![f3_row(pid, false)], pid, false);
    assert_eq!(out, Ok(false), "an ended chat in a joining start");
    assert!(held, "the account's lock went for an ended chat");
    child.wait().unwrap();
}

/// G2b-F3, what stays refused (RCHK4-2 not weakened): a row not alive whose
/// pid still runs, is not `derm run`'s child, was already reaped, or is
/// not the pid `derm run` started; a missing row or a row with no pid.
#[test]
fn f3_rchk4_2_still_refuses_a_row_not_alive_unless_its_own_child_ended() {
    let refused = |name: &str, rows: Vec<Value>, sudo: u32| {
        let e = f3_confirm(name, rows, sudo).unwrap_err();
        assert!(e.contains("RCHK4-2") && e.contains("c1"), "{name}: {e}");
    };
    // Still running: listed not alive (another process's start time).
    let mut running = f3_child("sleep", &["30"]);
    let rp = running.id();
    refused("running", vec![f3_row(rp, false)], rp);
    let _ = running.kill();
    let _ = running.wait();
    // Ended, but the row names another pid than the one derm run started.
    let mut ended = f3_child("true", &[]);
    let ep = ended.id();
    f3_wait_exited_unreaped(ep);
    refused("other-pid", vec![f3_row(ep + 1, false)], ep);
    refused("not-sudo", vec![f3_row(ep, false)], ep + 1);
    // Ended, but no row (the daemon's cap), or a row with no pid.
    refused("no-row", vec![], ep);
    let mut nopid = f3_row(ep, false);
    nopid.as_object_mut().unwrap().remove("pid");
    refused("no-pid", vec![nopid], ep);
    // Ended and reaped: the pid is gone and may be reused.
    ended.wait().unwrap();
    refused("reaped", vec![f3_row(ep, false)], ep);
    // Not derm run's child at all (its parent, alive or not).
    let parent = std::os::unix::process::parent_id();
    refused("not-a-child", vec![f3_row(parent, false)], parent);
}
