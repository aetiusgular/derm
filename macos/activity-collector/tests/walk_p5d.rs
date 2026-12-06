//! P4A-R1-T, option (g): a registration adopts the root's live descendants.
//! Red tests R1 and R2 of the p5c review, on the probe's recorded lines
//! (`fixtures/sudo_pty_account_26.7.2.jsonl`, job 145921537418, macOS
//! 26.7.2 25G332, eslogger schema 10, pruned: its first line says how).
//!
//! The case: `script` runs `sudo -n -u derm-probe -- /bin/sleep 0.3`; sudo
//! (2306) forks its pty monitor (2307), which forks the command (2308).
//! The registration of sudo's pid is applied after the collector ingested
//! those forks and the command's exec (global_seq_num 978-981), the
//! ordering the probe measured as a load-dependent race. The fake lister
//! answers what the kernel's table held then, as the recorded lines show
//! it: 2306's child 2307, 2307's child 2308, none a zombie, sudo's real
//! uid 501 (the person's, whose launch agent derm-daemon registers).

use derm_activity_collector::daemon::{apply_register, process_line};
use derm_activity_collector::protocol::RegisterRequest;
use derm_activity_collector::tree::{ProcessKind, Tracker};
use derm_activity_collector::walk::{ChildLister, ProcStatus};

const FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/sudo_pty_account_26.7.2.jsonl"
));

const CHAT: &str = "chat-p5d";
const PERSON: u32 = 501;

/// The kernel's table at the registration, from the recorded lines.
#[derive(Debug)]
struct TableAtRegistration;

impl ChildLister for TableAtRegistration {
    fn list_children(&self, pid: u32, buf: &mut [u32]) -> i32 {
        let kids: &[u32] = match pid {
            2306 => &[2307],
            2307 => &[2308],
            _ => &[],
        };
        buf[..kids.len()].copy_from_slice(kids);
        kids.len() as i32
    }
    fn status(&self, pid: u32) -> Option<ProcStatus> {
        // Real uids from the recorded audit tokens (fork lines 979-980,
        // exec line 981).
        let ruid = match pid {
            2306 | 2307 => 501,
            2308 => 621,
            _ => return None,
        };
        Some(ProcStatus {
            ruid,
            zombie: false,
        })
    }
}

fn seq_of(line: &str) -> Option<u64> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    v.get("global_seq_num")?.as_u64()
}

/// The fixture's lines, split at the registration: up to the command's
/// exec (981), and after it.
fn split() -> (Vec<&'static str>, Vec<&'static str>) {
    let lines: Vec<&str> = FIXTURE.lines().filter(|l| seq_of(l).is_some()).collect();
    assert_eq!(lines.len(), 14, "the recorded case has 14 lines");
    lines.into_iter().partition(|l| seq_of(l).unwrap() <= 981)
}

fn register(tracker: &mut Tracker) {
    let req = RegisterRequest::Register {
        pid: 2306,
        chat_id: CHAT.into(),
        kind: ProcessKind::Harness,
        at: 0,
    };
    apply_register(tracker, &req, &TableAtRegistration, Some(PERSON)).unwrap();
}

/// (pid, kind, chat) of what each line logs; `None` for a dropped line.
fn ingest(tracker: &mut Tracker, lines: &[&str]) -> Vec<Option<(u32, String, String)>> {
    lines
        .iter()
        .map(|l| process_line(tracker, l).map(|e| (e.pid.unwrap(), e.kind, e.chat_id)))
        .collect()
}

#[test]
fn p5d_r1_a_registration_applied_after_sudos_forks_were_ingested_keeps_the_monitor_and_command() {
    let (before, after) = split();
    let mut t = Tracker::new();
    ingest(&mut t, &before);
    register(&mut t);
    let logged = ingest(&mut t, &after);
    let chat = |pid: u32, kind: &str| Some((pid, kind.to_owned(), CHAT.to_owned()));
    // 982-984: the command's, the monitor's and sudo's exits are the chat's.
    // Before (g), only sudo's own exit was (p5c F19: `Exit:2306`).
    assert_eq!(
        logged,
        vec![
            chat(2308, "exit"),
            chat(2307, "exit"),
            chat(2306, "exit"),
            None, // 985: script, the registered pid's parent
            None, // 986: the runner's bash
        ]
    );
    // Their exits removed them: nothing of the chat stays tracked.
    assert_eq!(t.tracked_count(), 0);
}

#[test]
fn p5d_r2_events_ingested_before_the_registration_stay_dropped_the_gap_only_c_or_f_closes() {
    // Review P5CR-1: (g) makes membership of live descendants
    // deterministic; it does not bring back what was ingested before the
    // registration was applied. sudo's exec and fork, the monitor's fork
    // and the command's exec (978-981) were dropped and stay dropped.
    let (before, after) = split();
    let mut t = Tracker::new();
    assert!(ingest(&mut t, &before).iter().all(Option::is_none));
    register(&mut t);
    // Nothing is replayed: ingesting the same lines' successors logs only
    // what comes after.
    let logged = ingest(&mut t, &after);
    assert_eq!(logged.iter().filter(|e| e.is_some()).count(), 3);
    assert!(logged
        .iter()
        .flatten()
        .all(|(_, kind, _)| kind == "exit"));
}
