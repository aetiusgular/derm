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
    // The chat's end: the plan file goes.
    let plan = p.plan.clone();
    finish(&mut f, p);
    assert_eq!(f.steps.last().unwrap(), &format!("remove_plan {plan}"));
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
    assert_eq!(confirm_live_row(&mut f, "derm-max", "c1"), Ok(()));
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
    assert!(
        e.contains("not this chat's folder or a project's home"),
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
    };
    let mut first = prepare(&mut a, &begin("c1", DIR, "web")).unwrap();
    assert!(first.idle);
    // Not listed yet: the lock stays, and a second start waits, refused.
    let listed = vec![row("c1", "derm-max", "web")];
    let mut b = LockSeam {
        dir: dir.clone(),
        rows: listed.clone(),
        dropped: true,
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
    };
    let e = prepare(&mut c, &begin("c3", C3, "api")).unwrap_err();
    assert!(e.contains("runs project web"), "{e}");
    finish(&mut a, first);
    finish(&mut b, second);
    std::fs::remove_dir_all(&dir).unwrap();
}
