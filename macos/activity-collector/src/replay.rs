//! `parse-fixture`: what the daemon would log for a file of eslogger JSON
//! lines, given one registered pid (and optionally grants). Used by tests
//! and by the Mac test with a real capture.

use std::io::{self, BufRead};

use crate::daemon::{self, MAX_ESLOGGER_LINE};
use crate::event::ActivityEvent;
use crate::lines::{self, Line};
use crate::tree::{ProcessKind, Tracker};

/// What `replay` starts from.
#[derive(Clone, Debug, Default)]
pub struct Setup {
    /// `(pid, chat id)` registered as harness roots before the first line.
    pub roots: Vec<(u32, String)>,
    /// `(chat id, bundle id, app path)` grants open before the first line.
    pub grants: Vec<(String, String, String)>,
}

/// The events the daemon would log for these lines, in order, without ids.
/// Lines over 1 MiB and malformed lines are skipped, as in the daemon.
pub fn replay<R: BufRead>(reader: R, setup: &Setup) -> io::Result<Vec<ActivityEvent>> {
    replay_with_agent_uids(reader, setup, &[])
}

/// A tracker with the setup's roots and grants.
fn tracker_for(setup: &Setup) -> io::Result<Tracker> {
    let mut tracker = Tracker::new();
    for (pid, chat) in &setup.roots {
        tracker
            .register(*pid, chat, ProcessKind::Harness, 0)
            .map_err(|_| io::Error::other("too many roots"))?;
    }
    for (chat, bundle, app) in &setup.grants {
        tracker
            .grant(chat, bundle, Some(app), 0)
            .map_err(|_| io::Error::other("too many grants"))?;
    }
    Ok(tracker)
}

/// `replay`, with the uids of root's agent accounts (contract C8, the B base;
/// lane B3's): an event whose acting process's audit token has one of them
/// as its `euid` or `ruid` is kept whether or not a tree registered it, with
/// `uid` in its detail (`daemon::process_line_with_agent_uids`).
pub fn replay_with_agent_uids<R: BufRead>(
    mut reader: R,
    setup: &Setup,
    agent_uids: &[u32],
) -> io::Result<Vec<ActivityEvent>> {
    let mut tracker = tracker_for(setup)?;
    let mut out = Vec::new();
    let mut buf = Vec::new();
    loop {
        match lines::read_capped(&mut reader, &mut buf, MAX_ESLOGGER_LINE)? {
            Line::Eof => break,
            Line::TooLong => continue,
            Line::Complete | Line::Cut => {
                let Ok(text) = std::str::from_utf8(&buf) else {
                    continue;
                };
                if let Some(ev) =
                    daemon::process_line_with_agent_uids(&mut tracker, text, agent_uids)
                {
                    out.push(ev);
                }
            }
        }
    }
    Ok(out)
}

/// Lane B3's tests of C8 on records shaped from Apple's `es_message_t` and
/// `es_process_t` pages (developer.apple.com/documentation/endpointsecurity)
/// and XNU's audit token (xnu-12377.121.6 `bsd/kern/kern_prot.c:1661-1668`),
/// in the key names this collector's own fixtures use. **Hand-written, not a
/// capture** (rules 9.12): eslogger's JSON keys for the token are NF until
/// milestone M1 records `tests/fixtures/agent_uid_exec_26.5.1.jsonl`, which
/// the red test in `tests/contracts_acctb.rs` reads. Every test name here
/// says `handwritten`.
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const AGENT: u32 = 601;
    const PERSON: u32 = 501;

    fn token(pid: u32, euid: u32, ruid: u32) -> String {
        format!(
            r#"{{"asid":100001,"auid":{PERSON},"egid":20,"euid":{euid},"pid":{pid},"pidversion":{v},"rgid":20,"ruid":{ruid}}}"#,
            v = 70_000 + pid
        )
    }

    fn process(pid: u32, euid: u32, ruid: u32, exe: &str) -> String {
        format!(
            r#"{{"audit_token":{t},"ppid":1,"original_ppid":1,"group_id":{pid},"session_id":100001,"executable":{{"path":"{exe}","path_truncated":false}},"signing_id":"","team_id":null,"is_platform_binary":true,"codesigning_flags":0,"start_time":"2025-10-09T11:59:59.000000000Z","tty":null}}"#,
            t = token(pid, euid, ruid)
        )
    }

    fn message(seq: u32, process: &str, event: &str) -> String {
        format!(
            r#"{{"version":7,"schema_version":1,"seq_num":{seq},"global_seq_num":{seq},"mach_time":{seq},"action_type":1,"time":"2025-10-09T12:00:0{seq}.000000000Z","thread":{{"thread_id":1}},"process":{process},"event":{event}}}"#
        )
    }

    fn exec_line(
        seq: u32,
        pid: u32,
        euid: u32,
        ruid: u32,
        target: (u32, u32),
        exe: &str,
    ) -> String {
        let target = process(pid, target.0, target.1, exe);
        message(
            seq,
            &process(pid, euid, ruid, "/bin/zsh"),
            &format!(
                r#"{{"exec":{{"target":{target},"args":["{exe}"],"env":[],"cwd":{{"path":"/tmp"}}}}}}"#
            ),
        )
    }

    fn open_line(seq: u32, pid: u32, euid: u32, ruid: u32, path: &str) -> String {
        message(
            seq,
            &process(pid, euid, ruid, "/bin/cat"),
            &format!(
                r#"{{"open":{{"file":{{"path":"{path}","path_truncated":false}},"fflag":1}}}}"#
            ),
        )
    }

    fn run(lines: &[String], setup: &Setup, uids: &[u32]) -> Vec<ActivityEvent> {
        replay_with_agent_uids(Cursor::new(lines.join("\n")), setup, uids).unwrap()
    }

    fn uid_of(e: &ActivityEvent) -> Option<u64> {
        e.detail.get("uid").and_then(|u| u.as_u64())
    }

    #[test]
    fn handwritten_an_agent_uid_exec_outside_any_tree_is_kept_with_its_uid() {
        let events = run(
            &[exec_line(
                1,
                4000,
                AGENT,
                AGENT,
                (AGENT, AGENT),
                "/usr/bin/true",
            )],
            &Setup::default(),
            &[AGENT],
        );
        assert_eq!(events.len(), 1, "{events:?}");
        let e = &events[0];
        assert_eq!(e.kind, "exec");
        assert_eq!(uid_of(e), Some(u64::from(AGENT)));
        assert_eq!(e.chat_id, "");
        assert_eq!(e.detail["tier"], "account");
        assert_eq!(e.pid, Some(4000));
    }

    #[test]
    fn handwritten_without_agent_uids_it_is_the_old_replay() {
        let lines = [exec_line(
            1,
            4000,
            AGENT,
            AGENT,
            (AGENT, AGENT),
            "/usr/bin/true",
        )];
        assert!(run(&lines, &Setup::default(), &[]).is_empty());
        assert!(replay(Cursor::new(lines.join("\n")), &Setup::default())
            .unwrap()
            .is_empty());
    }

    #[test]
    fn handwritten_the_persons_and_roots_events_are_still_dropped() {
        let lines = [
            exec_line(1, 4001, PERSON, PERSON, (PERSON, PERSON), "/usr/bin/true"),
            exec_line(2, 4002, 0, 0, (0, 0), "/usr/bin/true"),
        ];
        // Uid 0 in the list (a broken registry) never keeps root's events.
        assert!(run(&lines, &Setup::default(), &[AGENT, 0]).is_empty());
    }

    #[test]
    fn handwritten_the_real_uid_alone_keeps_a_setuid_programs_event() {
        // A set-uid-root program the account runs: euid 0, ruid the account.
        let events = run(
            &[exec_line(1, 4003, 0, AGENT, (0, AGENT), "/usr/bin/login")],
            &Setup::default(),
            &[AGENT],
        );
        assert_eq!(events.len(), 1);
        assert_eq!(uid_of(&events[0]), Some(u64::from(AGENT)));
    }

    #[test]
    fn handwritten_the_effective_uid_alone_keeps_a_seteuid_process() {
        let events = run(
            &[exec_line(
                1,
                4004,
                AGENT,
                PERSON,
                (AGENT, PERSON),
                "/bin/ls",
            )],
            &Setup::default(),
            &[AGENT],
        );
        assert_eq!(events.len(), 1);
        assert_eq!(uid_of(&events[0]), Some(u64::from(AGENT)));
    }

    #[test]
    fn handwritten_an_exec_into_the_account_by_sudo_is_kept() {
        // sudo (euid 0, ruid the person) execs the account's first command.
        let events = run(
            &[exec_line(
                1,
                4005,
                0,
                PERSON,
                (AGENT, AGENT),
                "/usr/local/lib/derm/derm",
            )],
            &Setup::default(),
            &[AGENT],
        );
        assert_eq!(events.len(), 1);
        assert_eq!(uid_of(&events[0]), Some(u64::from(AGENT)));
    }

    #[test]
    fn handwritten_a_tree_event_keeps_its_chat_and_gains_the_uid() {
        let setup = Setup {
            roots: vec![(4006, "chat-a".into())],
            grants: vec![],
        };
        let lines = [
            exec_line(1, 4006, AGENT, AGENT, (AGENT, AGENT), "/usr/bin/git"),
            exec_line(2, 4006, PERSON, PERSON, (PERSON, PERSON), "/usr/bin/git"),
        ];
        let events = run(&lines, &setup, &[AGENT]);
        assert_eq!(events.len(), 2, "{events:?}");
        assert_eq!(events[0].chat_id, "chat-a");
        assert_eq!(uid_of(&events[0]), Some(u64::from(AGENT)));
        assert_eq!(events[0].detail["tier"], "root");
        assert_eq!(events[1].chat_id, "chat-a");
        assert_eq!(uid_of(&events[1]), None);
    }

    #[test]
    fn handwritten_an_open_of_the_accounts_sign_in_store_is_kept() {
        let store = "/private/var/lib/derm/agents/max/signin/claude-code/.credentials.json";
        let lines = [
            open_line(1, 4007, AGENT, AGENT, store),
            open_line(
                2,
                4007,
                AGENT,
                AGENT,
                "/private/var/lib/derm/agents/max/notes.txt",
            ),
        ];
        let events = run(&lines, &Setup::default(), &[AGENT]);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].kind, "open");
        assert_eq!(events[0].detail["path"], store);
        // Another uid reading the store, outside any tree, is the account
        // feed's only if that uid is an agent's: here it is not kept.
        assert!(run(
            &[open_line(3, 4008, PERSON, PERSON, store)],
            &Setup::default(),
            &[AGENT]
        )
        .is_empty());
    }

    #[test]
    fn handwritten_a_token_without_uids_keeps_nothing_by_uid() {
        let line = message(
            1,
            r#"{"audit_token":{"pid":4009},"ppid":1,"executable":{"path":"/bin/zsh"}}"#,
            r#"{"exec":{"target":{"executable":{"path":"/usr/bin/true"}},"args":["true"]}}"#,
        );
        assert!(run(&[line], &Setup::default(), &[AGENT]).is_empty());
    }

    #[test]
    fn handwritten_a_uid_past_u32_or_a_string_uid_is_not_read() {
        let bad = message(
            1,
            r#"{"audit_token":{"pid":4010,"euid":4294967897,"ruid":"601"},"ppid":1,"executable":{"path":"/bin/zsh"}}"#,
            r#"{"exec":{"target":{"executable":{"path":"/usr/bin/true"}},"args":["true"]}}"#,
        );
        assert!(run(&[bad], &Setup::default(), &[AGENT]).is_empty());
    }

    #[test]
    fn handwritten_the_store_path_rule_takes_real_paths_only() {
        use crate::filter::is_agent_store_path as s;
        assert!(s("/private/var/lib/derm/agents/max/signin/codex/auth.json"));
        assert!(s("/private/var/lib/derm/agents/max/signin/codex"));
        assert!(!s("/private/var/lib/derm/agents/max/signin"));
        assert!(!s("/private/var/lib/derm/agents/max/signin/"));
        assert!(!s("/private/var/lib/derm/agents/max/other/signin/x"));
        assert!(!s("/private/var/lib/derm/agents//signin/x"));
        assert!(!s("/private/var/lib/derm/agents/../signin/x"));
        assert!(!s("/private/var/lib/derm/agents/max/signin/../x"));
        assert!(!s("/var/lib/derm/agents/max/signin/x"));
        assert!(!s("/private/var/lib/derm/agents/max/signin/a\0b"));
    }
}
