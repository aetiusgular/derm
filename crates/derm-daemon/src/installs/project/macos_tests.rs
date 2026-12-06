//! B3-R6 (integration p4b; `plans/parallel/acctB_B3.md`, "Requests for
//! integration"): the join for macOS account chats. The collector's records
//! (`Source::Eslogger`) are read where the Linux feed's are; the account's
//! home is C3's real path, `/private/var/lib/derm/agents/<slug>`
//! (`agents::macos::install::agent_home(Os::MacOs, slug)`); a record the
//! collector kept only for its uid (empty chat, `detail.uid`, `detail.tier`
//! `"account"`) goes to the chat(s) of that account; and such a record that
//! arrives before its chat's `run.start` is held a short while, so the
//! chat's first events are kept.
//!
//! The records are the real collector's (rules 9.12): `fixtures/
//! collector_reply.jsonl` is lane B3's collector's own reply to the pump's
//! request, made by running its code (that file's first line says how); the
//! Linux shapes below (`tests.rs:255-387`) use the fields that reply holds.
//!
//! Not verified (review L2, rules 9.12): the collector's INPUT,
//! `fixtures/eslogger_account_input.jsonl`, is hand-written in eslogger's
//! shape, not a capture; every test here that reads `collector_reply.jsonl`
//! rests on it. It is to be replaced with M1's eslogger capture when C8's
//! fixture is recorded.

use super::*;

const SLUG: &str = "max";
const UID: u64 = 601;
const ID: &str = "aaaaaaaaaaaaaaaa";
const MAC_HOME: &str = "/private/var/lib/derm/agents/max";
const PROJECT_HOME: &str = "/private/var/lib/derm/agents/max/projects/aaaaaaaaaaaaaaaa/home";
const STORE_FILE: &str = "/private/var/lib/derm/agents/max/signin/claude-code/.credentials.json";
/// Where the macOS account route looks for a harness's program
/// (`plans/parallel/auto_A2B.md` part 2, Look out 4: `/usr/local/lib/derm/
/// bin/<program>`, on B1's `CHAT_PATH`).
const HARNESS: &str = "/usr/local/lib/derm/bin/claude";
const CHAT: &str = "derm-c1";

/// The collector's reply, as the pump reads it.
const REPLY: &str = include_str!("fixtures/collector_reply.jsonl");

/// A macOS account chat's `run.start`: the Linux route's `agentUser` keys
/// (`user`, `uid`, `how`, `account`; `run/user/chat.rs:515-518`) with C11's
/// `os: "macos"` (`run/user/macos/start.rs`, `agent_user_fields`).
fn mac_start(chat: &str, at: i64) -> Event {
    Event {
        project: String::new(),
        id: format!("run-start-{chat}"),
        at,
        chat_id: chat.into(),
        harness: "claude-code".into(),
        source: Source::Run,
        kind: "run.start".into(),
        summary: String::new(),
        detail: json!({
            "cwd": "/Users/dev/work/repo",
            "harnessExe": HARNESS,
            "harnessChildExe": null,
            "agentUser": {"user": "derm-max", "uid": UID, "how": "sudo", "account": SLUG,
                "os": "macos", "projectLock": "account"},
            "project": {"id": ID, "folder": "/Users/dev/work"},
        }),
        pid: Some(7000),
        approval_id: None,
    }
}

fn stop(chat: &str, at: i64) -> Event {
    let mut e = mac_start(chat, at);
    e.id = format!("run-stop-{chat}");
    e.kind = "run.stop".into();
    e.detail = json!({});
    e
}

/// The collector's reply through the daemon's own reader and pump
/// (`activity::collector::parse_events_reply`, `collector::Pump::take`), by
/// id, with `at` set as `Daemon::ingest` stamps it.
fn records() -> HashMap<String, Event> {
    let reply = crate::activity::collector::parse_events_reply(REPLY.as_bytes(), 1_000);
    assert!(reply.complete && reply.problem.is_none(), "{reply:?}");
    let mut pump = crate::collector::Pump::new(0);
    pump.take(reply)
        .into_iter()
        .map(|e| (e.id.clone(), e))
        .collect()
}

fn rec(id: &str, at: i64) -> Event {
    let mut e = records()
        .remove(id)
        .unwrap_or_else(|| panic!("{id} in the reply"));
    e.at = at;
    e
}

/// A collector record of the reply's shape with another path, exe or kind
/// (the Linux shapes below): `es-2026-12-06-5`'s fields (kept for its uid
/// alone) or `-4`'s (kept by the chat's tree).
fn like(base: &str, id: &str, kind: &str, at: i64, path: &str, exe: &str) -> Event {
    let mut e = rec(base, at);
    e.id = id.into();
    e.kind = kind.into();
    e.detail["path"] = json!(path);
    e.detail["exe"] = json!(exe);
    e
}

fn kinds_of(out: &[Event]) -> Vec<&str> {
    out.iter().map(|e| e.kind.as_str()).collect()
}

#[test]
fn b3r6_the_fixture_is_the_collectors_reply_with_its_account_records() {
    let r = records();
    assert_eq!(r.len(), 9);
    let only_uid = &r["es-2026-12-06-5"];
    assert_eq!(only_uid.source, Source::Eslogger);
    assert_eq!(only_uid.chat_id, "");
    assert_eq!(only_uid.detail["tier"], "account");
    assert_eq!(only_uid.detail["uid"], UID);
    assert_eq!(only_uid.detail["path"], STORE_FILE);
    assert!(
        only_uid.detail["osAt"].is_i64(),
        "the pump keeps the collector's time"
    );
    let tree = &r["es-2026-12-06-4"];
    assert_eq!(tree.chat_id, CHAT);
    assert_eq!(tree.detail["tier"], "child");
    assert_eq!(tree.detail["uid"], UID);
}

/// The macOS home is C3's real path (`agent_home(Os::MacOs, slug)`).
#[test]
fn b3r6_a_macos_account_chats_home_is_the_private_var_path() {
    assert_eq!(MAC_AGENTS_ROOT, "/private/var/lib/derm/agents");
    assert_eq!(account_home(SLUG, true), MAC_HOME);
    assert_eq!(account_home(SLUG, false), "/var/lib/derm/agents/max");
}

/// The whole reply, in order, through one macOS account chat.
#[test]
fn b3r6_the_collectors_records_give_signin_read_and_project_control_on_macos() {
    let mut f = ProjectFlags::new();
    assert!(f.observe(&mac_start(CHAT, 1_000)).is_empty());
    assert!(f.is_account_chat(CHAT));
    let mut ids: Vec<String> = records().into_keys().collect();
    ids.sort_by_key(|i| i.rsplit('-').next().unwrap().parse::<u32>().unwrap());
    let mut out = Vec::new();
    for (n, id) in ids.iter().enumerate() {
        out.extend(f.observe(&rec(id, 2_000 + n as i64)));
    }
    let got: Vec<(&str, &str, &str)> = out
        .iter()
        .map(|e| {
            (
                e.kind.as_str(),
                e.detail["effect"].as_str().unwrap(),
                e.detail["process"]["exe"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            // python3 in the chat's tree reads the store.
            (kinds::SIGNIN_READ, "es-2026-12-06-4", "/usr/bin/python3"),
            // A process of the account outside every tree reads it.
            (kinds::SIGNIN_READ, "es-2026-12-06-5", "/bin/cat"),
            // One outside every tree writes a run-later file in the home.
            (kinds::CONTROL, "es-2026-12-06-7", "/bin/zsh"),
        ],
        "{out:?}"
    );
    for e in &out {
        assert_eq!(e.chat_id, CHAT);
        assert_eq!(e.project, ID);
        assert_eq!(e.source, Source::Derm);
        assert_eq!(e.detail["account"], SLUG);
        assert_eq!(e.harness, "claude-code", "the chat's harness");
    }
    assert_eq!(out[2].detail["marker"], ".zshrc");
    assert_eq!(out[2].detail["path"], format!("{PROJECT_HOME}/.zshrc"));
}

/// The Linux join's sign-in shapes (`tests.rs`,
/// `a_sign_in_file_opened_by_anything_but_the_harness_is_flagged`) with
/// `source: eslogger` and the macOS home, through a tree record and through
/// a record kept for its uid alone.
#[test]
fn b3r6_the_linux_sign_in_shapes_hold_for_the_collectors_records() {
    for base in ["es-2026-12-06-4", "es-2026-12-06-5"] {
        let mut f = ProjectFlags::new();
        f.observe(&mac_start(CHAT, 1_000));
        let n = |k: &str| format!("{base}-{k}");
        // The harness's own reads and its `.storage-write` lock.
        for (id, p) in [
            (n("1"), STORE_FILE.to_string()),
            (
                n("2"),
                format!("{MAC_HOME}/signin/claude-code/.storage-write"),
            ),
        ] {
            assert!(
                f.observe(&like(base, &id, "open", 2_000, &p, HARNESS))
                    .is_empty(),
                "{base} {p}"
            );
        }
        let out = f.observe(&like(
            base,
            &n("3"),
            "open",
            2_100,
            STORE_FILE,
            "/usr/bin/python3",
        ));
        assert_eq!(kinds_of(&out), vec![kinds::SIGNIN_READ], "{base} {out:?}");
        assert_eq!(out[0].chat_id, CHAT);
        assert_eq!(out[0].detail["process"]["exe"], "/usr/bin/python3");
        assert!(out[0].detail.get("forWrite").is_none());
        // The same process again within a minute is not recorded again; a
        // second process is its own record.
        assert!(f
            .observe(&like(
                base,
                &n("4"),
                "open",
                2_200,
                STORE_FILE,
                "/usr/bin/python3"
            ))
            .is_empty());
        assert_eq!(
            kinds_of(&f.observe(&like(base, &n("5"), "open", 2_300, STORE_FILE, "/bin/cat"))),
            vec![kinds::SIGNIN_READ]
        );
        // A file of the store written (the collector's `close` with
        // `modified`, kind `write`; or `create`) is opened for writing.
        for (k, kind, exe) in [
            ("6", "write", "/usr/bin/vim"),
            ("6c", "create", "/usr/bin/vi"),
        ] {
            let out = f.observe(&like(
                base,
                &n(k),
                kind,
                2_400,
                &format!("{MAC_HOME}/signin/codex/auth.json"),
                exe,
            ));
            assert_eq!(kinds_of(&out), vec![kinds::SIGNIN_READ], "{base} {kind}");
            assert_eq!(out[0].detail["forWrite"], true);
        }
        // A path beside the store, another account's store, and the Linux
        // home's path are not this account's store on macOS.
        for (k, p) in [
            ("8", format!("{MAC_HOME}/signinx/a")),
            (
                "9",
                "/private/var/lib/derm/agents/other/signin/codex/auth.json".to_string(),
            ),
            (
                "9l",
                "/var/lib/derm/agents/maxx/signin/codex/auth.json".into(),
            ),
        ] {
            assert!(
                f.observe(&like(base, &n(k), "open", 2_500, &p, "/bin/cat"))
                    .is_empty(),
                "{base} {p}"
            );
        }
        // Through a link P3 makes in a project home.
        for (i, link) in SIGNIN_LINKS.iter().enumerate() {
            let p = format!("{MAC_HOME}/projects/bbbbbbbbbbbbbbbb/home/{link}");
            assert_eq!(
                kinds_of(&f.observe(&like(
                    base,
                    &n(&format!("link-{i}")),
                    "open",
                    2_550,
                    &p,
                    "/bin/cat"
                ))),
                vec![kinds::SIGNIN_READ],
                "{base} {p}"
            );
        }
        // eslogger is taken to print real paths (I, B3's part 1 research);
        // the same file by `/var` (a link into `/private`) is the store too.
        assert_eq!(
            kinds_of(&f.observe(&like(
                base,
                &n("var"),
                "open",
                2_560,
                "/var/lib/derm/agents/max/signin/pi/auth.json",
                "/bin/cat"
            ))),
            vec![kinds::SIGNIN_READ],
            "{base}"
        );
        // Linux's uid rule (any path the account's own rules matched) rests
        // on the account's audit rules file, which watches only the store and
        // four system files; the collector keeps other sensitive opens too
        // (`.env`, `~/.ssh`), so on macOS a read elsewhere is no sign-in read.
        assert!(f
            .observe(&like(
                base,
                &n("u1"),
                "open",
                2_570,
                "/Users/dev/proj/.env",
                "/bin/cat"
            ))
            .is_empty());
        // A `..` that lands in the store is in it.
        assert_eq!(
            kinds_of(&f.observe(&like(
                base,
                &n("10"),
                "open",
                2_600,
                &format!("{MAC_HOME}/projects/../signin/pi/auth.json"),
                "/bin/cat"
            ))),
            vec![kinds::SIGNIN_READ],
            "{base}"
        );
        // A write in the project home by a process of the account.
        let out = f.observe(&like(
            base,
            &n("c"),
            "create",
            2_700,
            &format!("{PROJECT_HOME}/.claude/settings.json"),
            "/bin/zsh",
        ));
        assert_eq!(kinds_of(&out), vec![kinds::CONTROL], "{base}");
        assert_eq!(out[0].detail["marker"], ".claude/");
    }
}

/// A record kept only for its uid goes to the chat(s) of that account that
/// were running when it happened (C2 (5): one project per account), each as
/// its own record; to no chat of another account, of a stopped chat that
/// ended before it, or of no account at all.
#[test]
fn b3r6_a_record_kept_for_its_uid_goes_to_the_accounts_running_chats() {
    let mut f = ProjectFlags::new();
    f.observe(&mac_start(CHAT, 1_000));
    f.observe(&mac_start("derm-c2", 1_000));
    let mut other = mac_start("derm-c3", 1_000);
    other.detail["agentUser"]["uid"] = json!(602);
    other.detail["agentUser"]["account"] = json!("gpt");
    f.observe(&other);
    let out = f.observe(&rec("es-2026-12-06-5", 2_000));
    let mut chats: Vec<&str> = out.iter().map(|e| e.chat_id.as_str()).collect();
    chats.sort();
    assert_eq!(chats, vec![CHAT, "derm-c2"], "{out:?}");
    assert_ne!(out[0].id, out[1].id, "each its own record");
    assert!(out.iter().all(|e| e.kind == kinds::SIGNIN_READ));
    // Another account's uid: that account's chat only, and its own store.
    let out = f.observe(&rec("es-2026-12-06-9", 2_100));
    assert_eq!(
        out.iter().map(|e| e.chat_id.as_str()).collect::<Vec<_>>(),
        vec!["derm-c3"]
    );
    // A chat stopped before the record happened gets none; one stopped
    // after it (the pump reads the collector a little late) does.
    let mut f = ProjectFlags::new();
    f.observe(&mac_start(CHAT, 1_000));
    f.observe(&mac_start("derm-c2", 1_000));
    let mut r = rec("es-2026-12-06-5", 9_000);
    let os_at = r.detail["osAt"].as_i64().unwrap();
    f.observe(&stop(CHAT, os_at - 1));
    f.observe(&stop("derm-c2", os_at + 1));
    r.at = os_at + 2_000;
    let out = f.observe(&r);
    assert_eq!(
        out.iter().map(|e| e.chat_id.as_str()).collect::<Vec<_>>(),
        vec!["derm-c2"],
        "{out:?}"
    );
    // Not an account record: no uid, another tier, or the Linux feed's.
    let mut f = ProjectFlags::new();
    f.observe(&mac_start(CHAT, 1_000));
    let edits: [fn(&mut Event); 5] = [
        |e: &mut Event| {
            e.detail.as_object_mut().unwrap().remove("uid");
        },
        |e: &mut Event| e.detail["tier"] = json!("child"),
        |e: &mut Event| e.detail["uid"] = json!(0),
        |e: &mut Event| e.source = Source::Auditd,
        |e: &mut Event| e.source = Source::Adapter,
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut e = rec("es-2026-12-06-5", 2_000);
        e.id = format!("es-x-{i}");
        edit(&mut e);
        assert!(f.observe(&e).is_empty(), "case {i}");
    }
}

/// (d): a record kept for its uid that the pump hands over before its
/// chat's `run.start` is held a short while and read at that start, so the
/// chat's first events are kept; one held too long, or of another uid, is
/// not.
#[test]
fn b3r6_an_account_record_before_its_run_start_is_kept_for_that_chat() {
    let mut f = ProjectFlags::new();
    assert!(f.observe(&rec("es-2026-12-06-5", 2_000)).is_empty());
    assert!(f.observe(&rec("es-2026-12-06-7", 2_100)).is_empty());
    assert!(f.observe(&rec("es-2026-12-06-9", 2_100)).is_empty());
    let out = f.observe(&mac_start(CHAT, 2_500));
    assert_eq!(
        kinds_of(&out),
        vec![kinds::SIGNIN_READ, kinds::CONTROL],
        "{out:?}"
    );
    assert!(out.iter().all(|e| e.chat_id == CHAT && e.project == ID));
    // Read once: a second chat of the account starts with none of them.
    assert!(f.observe(&mac_start("derm-c2", 2_600)).is_empty());
    // Held past HOLD_MS: dropped.
    let mut f = ProjectFlags::new();
    f.observe(&rec("es-2026-12-06-5", 2_000));
    assert!(f.observe(&mac_start(CHAT, 2_000 + HOLD_MS + 1)).is_empty());
    // At most MAX_HELD are held.
    let mut f = ProjectFlags::new();
    for i in 0..(MAX_HELD + 10) {
        let mut e = rec("es-2026-12-06-5", 2_000);
        e.id = format!("es-h-{i}");
        e.detail["exe"] = json!(format!("/bin/cat{i}"));
        f.observe(&e);
    }
    assert_eq!(f.observe(&mac_start(CHAT, 2_100)).len(), MAX_HELD);
}

/// P4B-1 and L1 (p4b/p4c reviews): records are held per uid, and only
/// those that can give a flag, so another account's records, or this
/// account's `.env` opens, cannot push this account's held store read out.
#[test]
fn p4b1_another_accounts_records_cannot_push_out_a_held_store_read() {
    let mut f = ProjectFlags::new();
    assert!(f.observe(&rec("es-2026-12-06-5", 2_000)).is_empty());
    // Account Y (uid 602): 65 `.env` opens and 65 reads of its own store.
    for i in 0..(MAX_HELD + 1) {
        let mut e = like(
            "es-2026-12-06-8",
            &format!("es-y-env-{i}"),
            "open",
            2_100,
            "/Users/dev/proj/.env",
            "/bin/cat",
        );
        e.detail["uid"] = json!(602);
        assert!(f.observe(&e).is_empty());
        let mut e = rec("es-2026-12-06-9", 2_100);
        e.id = format!("es-y-store-{i}");
        e.detail["exe"] = json!(format!("/bin/cat{i}"));
        assert!(f.observe(&e).is_empty());
    }
    // Account X's own `.env` opens (they cannot give a flag).
    for i in 0..(MAX_HELD + 1) {
        let e = like(
            "es-2026-12-06-8",
            &format!("es-x-env-{i}"),
            "open",
            2_200,
            "/Users/dev/proj/.env",
            "/bin/cat",
        );
        assert!(f.observe(&e).is_empty());
    }
    let out = f.observe(&mac_start(CHAT, 2_500));
    assert_eq!(kinds_of(&out), vec![kinds::SIGNIN_READ], "{out:?}");
    assert_eq!(out[0].detail["effect"], "es-2026-12-06-5");
    assert!(
        out[0].detail.get("notRecorded").is_none(),
        "nothing of X's that could flag was dropped: {out:?}"
    );
}

/// L1: a held record dropped past the per-uid cap is counted, and the first
/// record the chat's start gives says how many (`notRecorded`, as the
/// per-minute cap does).
#[test]
fn p4b1_a_dropped_held_record_is_counted_on_the_chats_first_record() {
    let mut f = ProjectFlags::new();
    for i in 0..(MAX_HELD + 10) {
        let mut e = rec("es-2026-12-06-5", 2_000);
        e.id = format!("es-h-{i}");
        e.detail["exe"] = json!(format!("/bin/cat{i}"));
        f.observe(&e);
    }
    let out = f.observe(&mac_start(CHAT, 2_100));
    assert_eq!(out.len(), MAX_HELD);
    assert_eq!(out[0].detail["notRecorded"], 10, "{:?}", out[0]);
    assert!(out[1..]
        .iter()
        .all(|e| e.detail.get("notRecorded").is_none()));
    // Drops older than HOLD_MS are not counted for a later chat.
    let mut f = ProjectFlags::new();
    for i in 0..(MAX_HELD + 10) {
        let mut e = rec("es-2026-12-06-5", 2_000);
        e.id = format!("es-o-{i}");
        e.detail["exe"] = json!(format!("/bin/cat{i}"));
        f.observe(&e);
    }
    let late = 2_000 + HOLD_MS + 1;
    f.observe(&rec("es-2026-12-06-7", late));
    let out = f.observe(&mac_start(CHAT, late + 1));
    assert_eq!(kinds_of(&out), vec![kinds::CONTROL], "{out:?}");
    assert!(out[0].detail.get("notRecorded").is_none(), "{out:?}");
}

/// P4B-2: an account record that happened (by the collector's time) before
/// the chat's `run.start` says so (`"before": "start"`), so a reader can
/// tell a leftover process's act from the chat's own; one after it does not.
#[test]
fn p4b2_an_account_record_from_before_the_chat_started_is_marked() {
    let r = rec("es-2026-12-06-5", 0);
    let os_at = r.detail["osAt"].as_i64().unwrap();
    let mut f = ProjectFlags::new();
    f.observe(&mac_start(CHAT, os_at + 1));
    let out = f.observe(&rec("es-2026-12-06-5", os_at + 2_000));
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].detail["before"], "start");
    let mut f = ProjectFlags::new();
    f.observe(&mac_start(CHAT, os_at - 1));
    let out = f.observe(&rec("es-2026-12-06-5", os_at + 2_000));
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].detail.get("before").is_none(), "{out:?}");
    // Held, then read at a later start: marked.
    let mut f = ProjectFlags::new();
    f.observe(&rec("es-2026-12-06-5", os_at + 100));
    let out = f.observe(&mac_start(CHAT, os_at + 200));
    assert_eq!(out[0].detail["before"], "start", "{out:?}");
}

/// Item 4 of fix 3c: the daemon's macOS home root is the contract's
/// (`contracts/macos-accounts.md`, C-2 (b) and C3), read without derm-cli
/// (which holds `agent_home`; derm-daemon does not depend on it).
#[test]
fn the_macos_agents_root_is_the_contracts() {
    let contract = include_str!("../../../../../contracts/macos-accounts.md");
    assert!(
        contract.contains(&format!("the home at `{MAC_AGENTS_ROOT}/<slug>`")),
        "C-2 (b)"
    );
    assert!(
        contract.contains(&format!("macOS `{MAC_AGENTS_ROOT}/<slug>`")),
        "C3's rule per OS"
    );
    assert!(contract.contains(&format!("Linux `{AGENTS_ROOT}/<slug>`")));
}

/// Linux is unchanged: a `run.start` that does not name `os: "macos"` keeps
/// the Linux home, on any system the daemon runs on.
#[test]
fn b3r6_a_linux_chat_keeps_the_linux_home() {
    let mut f = ProjectFlags::new();
    let mut s = mac_start(CHAT, 1_000);
    s.detail["agentUser"].as_object_mut().unwrap().remove("os");
    f.observe(&s);
    let mut e = rec("es-2026-12-06-4", 2_000);
    e.source = Source::Auditd;
    e.detail["path"] = json!("/var/lib/derm/agents/max/signin/codex/auth.json");
    assert_eq!(kinds_of(&f.observe(&e)), vec![kinds::SIGNIN_READ]);
    e.id = "es-linux-2".into();
    e.detail["path"] = json!(STORE_FILE);
    e.detail["exe"] = json!("/bin/cat2");
    // (Linux's uid rule would take any path the account's rules matched.)
    e.detail.as_object_mut().unwrap().remove("uid");
    assert!(
        f.observe(&e).is_empty(),
        "the macOS home is not a Linux chat's"
    );
}

/// macOS's own kinds that put a file in place (`copyfile`, `clone`): the
/// collector puts the new file in `dest` (`macos/activity-collector/src/
/// event.rs:296-306`, from Apple's `es_event_copyfile_t` and
/// `es_event_clone_t`), so `dest` is read as a rename's or a link's is.
#[test]
fn b3r6_a_copy_or_clone_into_the_project_home_is_a_control_write() {
    let mut f = ProjectFlags::new();
    f.observe(&mac_start(CHAT, 1_000));
    for (i, kind) in ["clone", "copyfile"].iter().enumerate() {
        let mut e = like(
            "es-2026-12-06-5",
            &format!("es-cp-{i}"),
            kind,
            2_000,
            "/Users/dev/x.sh",
            "/bin/cp",
        );
        let dest = format!("{PROJECT_HOME}/.local/bin/{kind}");
        e.detail["dest"] = json!(dest);
        let out = f.observe(&e);
        assert_eq!(kinds_of(&out), vec![kinds::CONTROL], "{kind}");
        assert_eq!(out[0].detail["path"], dest);
        // The source alone in the home is no write there.
        let mut e = like(
            "es-2026-12-06-5",
            &format!("es-cp-src-{i}"),
            kind,
            2_100,
            &format!("{PROJECT_HOME}/.bashrc"),
            "/bin/cp",
        );
        e.detail["dest"] = json!("/Users/dev/copy");
        assert!(f.observe(&e).is_empty(), "{kind}");
    }
}

/// End to end through the daemon: the macOS `run.start` by `ingest`, then
/// the collector's reply by the pump (`collector::pump_once`), as on a Mac;
/// the records are stored and counted for the chat.
#[test]
fn b3r6_the_daemon_pumps_the_collectors_reply_into_the_chats_records() {
    let root = std::env::temp_dir().join(format!(
        "derm-b3r6-{}-{}",
        std::process::id(),
        &derm_core::token::mint().unwrap()[..12]
    ));
    let data = root.join("data");
    let log: &'static crate::activity::store::ActivityLog = Box::leak(Box::new(
        crate::activity::store::ActivityLog::start(data.join("activity")),
    ));
    let d = crate::daemon::Daemon::new(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        log,
        &data,
        false,
    )
    .unwrap();
    let t0 = crate::activity::store::now_ms();
    d.ingest(mac_start(CHAT, 0));
    let mut pump = crate::collector::Pump::new(0);
    let n = crate::collector::pump_once(&d, &mut pump, t0, |_, _| {
        crate::activity::collector::parse_events_reply(REPLY.as_bytes(), 1_000)
    });
    assert_eq!(n, 9);
    let mut by_kind = Value::Null;
    for _ in 0..200 {
        let r = d.report(
            Some(CHAT),
            t0 - 1_000,
            crate::activity::store::now_ms() + 1_000,
        );
        by_kind = r["byKind"].clone();
        if by_kind.get(kinds::CONTROL).is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert_eq!(by_kind[kinds::SIGNIN_READ], 2, "{by_kind}");
    assert_eq!(by_kind[kinds::CONTROL], 1, "{by_kind}");
    let _ = std::fs::remove_dir_all(root);
}
