//! macOS agent accounts' red test in the collector (the B base,
//! `plans/parallel/acctB_base.md`; note CH 9.6, CHK-6 e). No lane edits this
//! file (`scripts/lane-ownership.json`: lane B3's `except`). Lane B3 runs it
//! with `cargo test --manifest-path macos/activity-collector/Cargo.toml --
//! --ignored`.
//!
//! The line comes from a real `eslogger exec` on Tony's Mac (macOS 26.5.1,
//! 25F80), with `/usr/bin/true` run as a test account of uid 601: never a
//! line written by hand (rules 9.12). B0's merged step 17
//! (`plans/parallel/acctB0.md`) was skipped (Tony, 3 Dec 03:00), so
//! milestone M1 records it (`acctB_base.md`, Revise 2, RCHK-6). Until then
//! the fixture is missing and the test says so.

use std::io::BufReader;

use derm_activity_collector::replay::{self, Setup};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/agent_uid_exec_26.5.1.jsonl"
);
const AGENT_UID: u32 = 601;

#[test]
#[ignore = "lane B3: the collector keeps only registered trees and grants (PROTOCOL.md:99-106); the fixture is M1's (B0 step 17 skipped)"]
fn b3_an_event_of_an_agent_uid_outside_any_registered_tree_is_kept() {
    let file = std::fs::File::open(FIXTURE).unwrap_or_else(|e| {
        panic!("{FIXTURE}: {e} (milestone M1 records it; B0 step 17 was skipped)")
    });
    // No registered root, no grant: only the account's uid can keep it.
    let events =
        replay::replay_with_agent_uids(BufReader::new(file), &Setup::default(), &[AGENT_UID])
            .expect("replay");
    assert!(
        events.iter().any(|e| {
            e.detail.get("uid").and_then(|u| u.as_u64()) == Some(u64::from(AGENT_UID))
        }),
        "no event kept for uid {AGENT_UID}: {events:?}"
    );
}
