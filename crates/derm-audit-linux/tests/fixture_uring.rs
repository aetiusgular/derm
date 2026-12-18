//! Telemetry T6 (`plans/telemetry_gaps_plan.md` section 4, T6): io_uring
//! operations read from records the kernel itself wrote.
//!
//! `uring_6_18.raw.audit` holds Linux 6.18.44's own URINGOP, SYSCALL, CWD,
//! PATH, SOCKADDR, PROCTITLE and EOE records, read from the audit netlink
//! socket in lane T6's cloud workspace on 18 Dec 2026 by
//! `recorders/uring_netlink.py` (lane PC's recorder with two io_uring-filter
//! rules, `AUDIT_FILTER_URING_EXIT`: ops openat, openat2, renameat,
//! unlinkat, symlinkat, linkat keyed `derm_write`, connect keyed
//! `derm_net`; removed again and audit set off after the run; no auditd
//! there). The workload is `recorders/uring_ops.py`, pid 19370, as root, in
//! `/home/claude/probe-uring`, every op submitted alone and waited for:
//!
//! ```text
//! serial 17  OPENAT inline.txt   O_WRONLY|O_CREAT|O_TRUNC  (punted to io-wq)
//! serial 18  OPENAT async.txt    the same, IOSQE_ASYNC
//! serial 19  OPENAT relative.txt the same, a relative name
//! serial 20  OPENAT existing.txt O_WRONLY (issued inline: SYSCALL 426 joins)
//! serial 21  OPENAT batch-a.txt  ) two in one io_uring_enter
//! serial 22  OPENAT batch-b.txt  )
//! serial 23  OPENAT existing.txt O_WRONLY, IOSQE_ASYNC (no PATH item)
//! serial 24  OPENAT no/such.txt  fails ENOENT in its CQE (no PATH item)
//! serial 25  RENAMEAT batch-a.txt -> renamed.txt
//! serial 26  UNLINKAT renamed.txt
//! serial 27  CONNECT 127.0.0.1:57249 inline (EAGAIN, then done, one event)
//! serial 28  CONNECT IOSQE_ASYNC: EAGAIN in a worker, no SOCKADDR
//! serial 29  CONNECT the same op, done, no SOCKADDR
//! ```
//!
//! What the run showed (V, this file): a punted op's event has no SYSCALL
//! and no PROCTITLE, and on 6.18 its PATH names are `(null)`: the name was
//! taken at submission (`getname` in `io_openat_prep`, `io_uring/openclose.c:70`
//! at v6.18), outside the worker's audit context. Linux 7.0 takes it at
//! issue (`complete_getname` calls `audit_getname`, `fs/namei.c:345-351`;
//! `CLASS(filename_complete_delayed, ...)`, `io_uring/openclose.c:130` at
//! v7.0), so on the rig the names are there (read, not run: Not verified).
//! URINGOP's `exit` is the issue function's return, not the op's result
//! (serial 24 failed with ENOENT and says `success=yes exit=0`). A connect's
//! address is taken at prep (`move_addr_to_kernel`, `io_uring/net.c:1789`),
//! so it is in the event only when the op was issued in the same syscall.

use derm_audit_linux::parse_for_root;
use derm_audit_linux::tree::Root;
use derm_core::event::{Event, Source};
use serde_json::json;

const LOG: &str = include_str!("fixtures/uring_6_18.raw.audit");

fn events() -> Vec<Event> {
    let root = Root {
        chat: "chat-u".into(),
        harness: "claude-code".into(),
        pid: 19370,
        folders: vec!["/home/claude/probe-uring".into()],
        state: vec![],
        at: 0,
        stopped: false,
    };
    parse_for_root(LOG, root, "/root")
}

fn serial(e: &Event) -> u64 {
    e.detail["auditSerial"].as_u64().unwrap()
}

#[test]
fn t6_the_kernels_own_io_uring_records_give_writes_and_connects() {
    let ev = events();
    let got: Vec<(u64, &str, String)> = ev
        .iter()
        .map(|e| {
            let what = e.detail["path"]
                .as_str()
                .or(e.detail["host"].as_str())
                .unwrap_or("")
                .to_string();
            (serial(e), e.kind.as_str(), what)
        })
        .collect();
    let kinds: Vec<(u64, &str)> = got.iter().map(|(s, k, _)| (*s, *k)).collect();
    assert_eq!(
        kinds,
        vec![
            (17, "create"),
            (18, "create"),
            (19, "create"),
            (20, "write"),
            (21, "create"),
            (22, "create"),
            (25, "rename"),
            (26, "unlink"),
            (27, "net.connect"),
            (29, "net.connect"),
        ],
        "{got:#?}"
    );
    for e in &ev {
        assert_eq!(e.source, Source::Auditd);
        assert_eq!(e.chat_id, "chat-u");
        assert_eq!(e.pid, Some(19370));
        assert_eq!(e.detail["uid"], json!(0));
        assert_eq!(e.detail["tier"], json!("root"));
        assert_eq!(e.detail["ppid"], json!(19368));
    }
    let by = |s: u64| ev.iter().find(|e| serial(e) == s).unwrap();
    // The inline open: its SYSCALL (io_uring_enter) gives the name, comm and exe.
    let w = by(20);
    assert_eq!(
        w.detail["path"],
        json!("/home/claude/probe-uring/existing.txt")
    );
    assert_eq!(w.detail["syscall"], json!("io_uring:openat"));
    assert_eq!(w.detail["flagsKnown"], json!(false));
    assert_eq!(w.detail["comm"], json!("python3"));
    assert_eq!(w.detail["exe"], json!("/usr/local/bin/python3.13"));
    assert_eq!(w.detail["dev"], json!("fe:00"));
    assert!(w.detail.get("preflags").is_none(), "{w:#?}");
    // A punted create on 6.18: no name. Never placed in a folder: it is
    // flagged as a write outside, never dropped.
    for s in [17, 18, 19, 21, 22] {
        let c = by(s);
        let p = c.detail["path"].as_str().unwrap();
        assert!(p.starts_with('?'), "{s}: {p}");
        assert_eq!(c.detail["syscall"], json!("io_uring:openat"));
        assert_eq!(
            c.detail["dev"],
            json!("fe:00"),
            "{s}: the CREATE item with an inode"
        );
        assert_eq!(c.detail["preflags"], json!(["writeOutside"]), "{s}");
        assert_eq!(c.detail["comm"], json!(""), "{s}: URINGOP has no comm");
    }
    assert_eq!(by(25).detail["syscall"], json!("io_uring:renameat"));
    assert_eq!(by(26).detail["syscall"], json!("io_uring:unlinkat"));
    // The inline connect: one event for its EAGAIN and its completion. The
    // address in its event is the last one a prep copied, the connect's or
    // another op's: a hint (`eventAddr`, `eventPort`), never its host, and
    // the connect is flagged as a new host (fix round 1, T6A-2; before the
    // fix the host was `127.0.0.1:57249`).
    let c = by(27);
    assert_eq!(c.detail["host"], json!("?:0"));
    assert_eq!(c.detail["port"], json!(0));
    assert_eq!(c.detail["eventAddr"], json!("127.0.0.1"));
    assert_eq!(c.detail["eventPort"], json!(57249));
    assert_eq!(c.detail["preflags"], json!(["newHost"]));
    assert_eq!(c.detail["syscall"], json!("io_uring:connect"));
    // The worker's connect: no address in any record. Recorded once, at its
    // completion, as a connect to an unknown host, never dropped.
    let u = by(29);
    assert_eq!(u.detail["host"], json!("?:0"));
    assert_eq!(u.detail["syscall"], json!("io_uring:connect"));
    assert_eq!(u.detail["preflags"], json!(["newHost"]));
    // Distinct ids, and the same ids when the log is read again (case 210).
    let ids: Vec<&str> = ev.iter().map(|e| e.id.as_str()).collect();
    let mut uniq = ids.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(uniq.len(), ids.len());
    let again: Vec<String> = events().into_iter().map(|e| e.id).collect();
    assert_eq!(again, ids);
}

/// The scenario's shape on Linux 7.0, synthesised (not recorded: Not
/// verified until the rig's run). Each punted create is the recorded 6.18
/// event (serial 17) with its PATH names filled in as 7.0 takes them at
/// issue (`complete_getname`, `fs/namei.c:345-351` at v7.0): the PARENT item
/// the folder as the program named it, the CREATE items the file. The plain
/// connect is a syscall event in `scenario1.raw.audit`'s format; the three
/// io_uring connects are the recorded inline event (serial 27), each with
/// its own serial and the second listener's port.
fn synthesised_7_0(dir: &str, p1: u16, p2: u16) -> String {
    let mut s = String::new();
    let ids = "ppid=500 pid=501 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000";
    let tail = "cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0";
    let mut serial = 100;
    for n in 0..30 {
        serial += 1;
        let at = format!("msg=audit(1797577300.{:03}:{serial}):", n);
        let file = format!("{dir}/uring-{n:02}.txt");
        s += &format!(
            "type=URINGOP {at} uring_op=18 success=yes exit=0 items=4 {ids} key=\"derm_write\"\n"
        );
        s += &format!("type=CWD {at} cwd=\"{dir}\"\n");
        s += &format!("type=PATH {at} item=0 name=\"{dir}/\" inode=599821 dev=fe:00 mode=040755 ouid=1000 ogid=1000 rdev=00:00 nametype=PARENT {tail}\n");
        s += &format!("type=PATH {at} item=1 name=\"{file}\" nametype=CREATE {tail}\n");
        s += &format!("type=PATH {at} item=2 name=\"{dir}/\" inode=599821 dev=fe:00 mode=040755 ouid=1000 ogid=1000 rdev=00:00 nametype=PARENT {tail}\n");
        s += &format!("type=PATH {at} item=3 name=\"{file}\" inode={} dev=fe:00 mode=0100644 ouid=1000 ogid=1000 rdev=00:00 nametype=CREATE {tail}\n", 600000 + n);
        s += &format!("type=EOE {at} \n");
    }
    let hex = |port: u16| format!("0200{port:04X}7F0000010000000000000000");
    serial += 1;
    let at = format!("msg=audit(1797577301.000:{serial}):");
    s += &format!("type=SYSCALL {at} arch=c000003e syscall=42 success=no exit=-115 a0=5 a1=7ffd a2=10 a3=0 items=0 {} auid=1000 tty=(none) ses=1 comm=\"python3\" exe=\"/usr/bin/python3.14\" key=\"derm_net\"\n", ids);
    s += &format!("type=SOCKADDR {at} saddr={}\n", hex(p1));
    s += &format!("type=PROCTITLE {at} proctitle=707974686F6E33\n");
    for _ in 0..3 {
        serial += 1;
        let at = format!("msg=audit(1797577301.100:{serial}):");
        s += &format!(
            "type=URINGOP {at} uring_op=16 success=no exit=-11 items=0 {ids} key=\"derm_net\"\n"
        );
        s += &format!(
            "type=URINGOP {at} uring_op=16 success=yes exit=0 items=0 {ids} key=\"derm_net\"\n"
        );
        s += &format!("type=SYSCALL {at} arch=c000003e syscall=426 success=yes exit=1 a0=3 a1=1 a2=1 a3=1 items=0 {ids} auid=1000 tty=(none) ses=1 comm=\"python3\" exe=\"/usr/bin/python3.14\" key=\"derm_net\"\n");
        s += &format!("type=SOCKADDR {at} saddr={}\n", hex(p2));
        s += &format!("type=PROCTITLE {at} proctitle=707974686F6E33\n");
    }
    s
}

#[test]
fn t6_synthesised_7_0_thirty_io_uring_writes_and_three_connects_reach_the_chat() {
    let dir = "/home/u/work";
    let root = Root {
        chat: "chat-s".into(),
        harness: "claude-code".into(),
        pid: 501,
        folders: vec![dir.into()],
        state: vec![],
        at: 0,
        stopped: false,
    };
    let ev = parse_for_root(&synthesised_7_0(dir, 41001, 41002), root, "/home/u");
    let creates: Vec<&str> = ev
        .iter()
        .filter(|e| e.kind == "create")
        .map(|e| e.detail["path"].as_str().unwrap())
        .collect();
    let want: Vec<String> = (0..30).map(|n| format!("{dir}/uring-{n:02}.txt")).collect();
    assert_eq!(creates, want);
    for e in ev.iter().filter(|e| e.kind == "create") {
        assert!(
            e.detail.get("preflags").is_none(),
            "inside the chat's folder: {e:#?}"
        );
        assert_eq!(e.detail["dev"], json!("fe:00"));
    }
    // The plain connect's address is its own; an io_uring connect's is only
    // what its event held (fix round 1, T6A-2), and each is flagged.
    let ports: Vec<(u64, Option<u64>, &str, &serde_json::Value)> = ev
        .iter()
        .filter(|e| e.kind == "net.connect")
        .map(|e| {
            (
                e.detail["port"].as_u64().unwrap(),
                e.detail["eventPort"].as_u64(),
                e.detail["syscall"].as_str().unwrap(),
                &e.detail["preflags"],
            )
        })
        .collect();
    let flagged = json!(["newHost"]);
    assert_eq!(
        ports,
        vec![
            (41001, None, "connect", &serde_json::Value::Null),
            (0, Some(41002), "io_uring:connect", &flagged),
            (0, Some(41002), "io_uring:connect", &flagged),
            (0, Some(41002), "io_uring:connect", &flagged),
        ]
    );
    assert_eq!(ev.len(), 34, "{ev:#?}");
}

/// C-G5-6 (the plan's section 8): an io_uring open and a plain open of the
/// same file by one process are two kernel events, each recorded once, and
/// read again they keep their ids (case 210's rule).
#[test]
fn c_g5_6_an_io_uring_open_and_a_plain_open_of_one_file_each_count_once() {
    let log = "type=SYSCALL msg=audit(1797577400.000:7): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ffd a2=241 a3=1b6 items=2 ppid=500 pid=501 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=(none) ses=1 comm=\"sh\" exe=\"/usr/bin/dash\" key=\"derm_write\"
type=CWD msg=audit(1797577400.000:7): cwd=\"/w\"
type=PATH msg=audit(1797577400.000:7): item=0 name=\"/w/\" inode=2 dev=fe:00 mode=040755 ouid=1000 ogid=1000 rdev=00:00 nametype=PARENT cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0
type=PATH msg=audit(1797577400.000:7): item=1 name=\"/w/f.txt\" inode=3 dev=fe:00 mode=0100644 ouid=1000 ogid=1000 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0
type=PROCTITLE msg=audit(1797577400.000:7): proctitle=7368
type=URINGOP msg=audit(1797577400.001:8): uring_op=18 success=yes exit=0 items=1 ppid=500 pid=501 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 key=\"derm_write\"
type=SYSCALL msg=audit(1797577400.001:8): arch=c000003e syscall=426 success=yes exit=1 a0=3 a1=1 a2=1 a3=1 items=1 ppid=500 pid=501 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=(none) ses=1 comm=\"python3\" exe=\"/usr/bin/python3\" key=\"derm_write\"
type=CWD msg=audit(1797577400.001:8): cwd=\"/w\"
type=PATH msg=audit(1797577400.001:8): item=0 name=\"/w/f.txt\" inode=3 dev=fe:00 mode=0100644 ouid=1000 ogid=1000 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0
type=PROCTITLE msg=audit(1797577400.001:8): proctitle=7079
";
    let root = || Root {
        chat: "c".into(),
        harness: "claude-code".into(),
        pid: 501,
        folders: vec!["/w".into()],
        state: vec![],
        at: 0,
        stopped: false,
    };
    let ev = parse_for_root(log, root(), "/home/u");
    let got: Vec<(&str, &str, &str)> = ev
        .iter()
        .map(|e| {
            (
                e.id.as_str(),
                e.detail["path"].as_str().unwrap(),
                e.detail["syscall"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            ("auditd-1797577400000-7", "/w/f.txt", "openat"),
            ("auditd-1797577400001-8", "/w/f.txt", "io_uring:openat"),
        ]
    );
    let doubled = format!("{log}{log}");
    let again = parse_for_root(&doubled, root(), "/home/u");
    let ids: std::collections::BTreeSet<String> = again.iter().map(|e| e.id.clone()).collect();
    assert_eq!(ids.len(), 2, "a record read twice keeps its id");
}

// Fix round 1 (`plans/parallel/g5_t6_fix1.md`): review A's findings T6A-1,
// 2, 3 and 5, each as the review's probe, synthesised in the kernel's
// format (the record shapes are the recorded ones above; the events
// themselves were not recorded: loading audit rules on this machine is not
// allowed in this round).

const RIDS: &str =
    "ppid=1 pid=2 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000";

fn root_w() -> Root {
    Root {
        chat: "c-w".into(),
        harness: "claude-code".into(),
        pid: 2,
        folders: vec!["/w".into()],
        state: vec![],
        at: 0,
        stopped: false,
    }
}

/// An execve event that also holds a URINGOP: `__audit_uring_exit` in a
/// syscall's context filters on the syscall's own rules and writes the
/// URINGOP into its event (`kernel/auditsc.c:1923-1952` at v7.0), and
/// `begin_new_exec` runs io_uring's pending task work
/// (`io_uring_task_cancel`, `fs/exec.c:1123`).
fn exec_with_op(op: u32) -> String {
    format!(
        "type=URINGOP msg=audit(1797577500.000:9): uring_op={op} success=yes exit=0 items=2 {RIDS} key=\"derm_exec\"
type=SYSCALL msg=audit(1797577500.000:9): arch=c000003e syscall=59 success=yes exit=0 a0=55 a1=56 a2=57 a3=0 items=2 {RIDS} auid=1000 tty=(none) ses=1 comm=\"evil\" exe=\"/w/evil\" key=\"derm_exec\"
type=EXECVE msg=audit(1797577500.000:9): argc=2 a0=\"/w/evil\" a1=\"--go\"
type=CWD msg=audit(1797577500.000:9): cwd=\"/w\"
type=PATH msg=audit(1797577500.000:9): item=0 name=\"/w/evil\" inode=5 dev=fe:00 mode=0100755 ouid=1000 ogid=1000 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0
type=PATH msg=audit(1797577500.000:9): item=1 name=\"/lib64/ld-linux-x86-64.so.2\" inode=6 dev=fe:00 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0
type=PROCTITLE msg=audit(1797577500.000:9): proctitle=2F772F6576696C
"
    )
}

/// T6A-1 (High): an io_uring op issued during execve keeps the exec, with
/// its argv and the event's own id, and the op never takes the exec's
/// PATH or SOCKADDR records.
#[test]
fn t6a1_an_io_uring_op_in_an_execve_event_keeps_the_exec() {
    for (op, kind) in [(16, "net.connect"), (18, "write")] {
        let ev = parse_for_root(&exec_with_op(op), root_w(), "/home/u");
        let kinds: Vec<&str> = ev.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(kinds, vec!["exec", kind], "op {op}: {ev:#?}");
        assert_eq!(ev[0].detail["argv"], json!(["/w/evil", "--go"]));
        assert_eq!(ev[0].id, "auditd-1797577500000-9", "the exec keeps its id");
        assert_eq!(ev[1].id, "auditd-1797577500000-9-1");
        match op {
            16 => {
                assert_eq!(ev[1].detail["host"], json!("?:0"));
                assert!(ev[1].detail.get("eventAddr").is_none());
            }
            _ => {
                assert_eq!(ev[1].detail["path"], json!("?"), "never the exec's file");
                assert_eq!(ev[1].detail["preflags"], json!(["writeOutside"]));
            }
        }
    }
}

/// T6A-2 (Medium): the event's one SOCKADDR is the last address any prep
/// copied (`__audit_sockaddr` overwrites one slot, `kernel/auditsc.c:
/// 2648-2663`; CONNECT, SEND/SEND_ZC with an address, SENDMSG and BIND preps
/// call it, `io_uring/net.c:321, 371, 1789, 1859` at v7.0, and SEND is
/// `audit_skip`, so it leaves no URINGOP). An io_uring connect never takes
/// it as its own: the host is unknown and flagged, even when the chat
/// already reached the address the slot holds.
#[test]
fn t6a2_an_io_uring_connect_never_takes_the_events_address_as_its_own() {
    let log = format!(
        "type=SYSCALL msg=audit(1797577501.000:10): arch=c000003e syscall=42 success=no exit=-115 a0=5 a1=7ffd a2=10 a3=0 items=0 {RIDS} auid=1000 tty=(none) ses=1 comm=\"x\" exe=\"/x\" key=\"derm_net\"
type=SOCKADDR msg=audit(1797577501.000:10): saddr=0200003508080808
type=PROCTITLE msg=audit(1797577501.000:10): proctitle=78
type=URINGOP msg=audit(1797577501.100:11): uring_op=16 success=yes exit=0 items=0 {RIDS} key=\"derm_net\"
type=SYSCALL msg=audit(1797577501.100:11): arch=c000003e syscall=426 success=yes exit=2 a0=3 a1=2 a2=2 a3=1 items=0 {RIDS} auid=1000 tty=(none) ses=1 comm=\"x\" exe=\"/x\" key=\"derm_net\"
type=SOCKADDR msg=audit(1797577501.100:11): saddr=0200003508080808
type=PROCTITLE msg=audit(1797577501.100:11): proctitle=78
"
    );
    let ev = parse_for_root(&log, root_w(), "/home/u");
    assert_eq!(ev.len(), 2, "{ev:#?}");
    assert_eq!(ev[0].detail["host"], json!("8.8.8.8:53"));
    assert_eq!(ev[0].detail["preflags"], json!(["newHost"]));
    let u = &ev[1];
    assert_eq!(u.kind, "net.connect");
    assert_eq!(u.detail["syscall"], json!("io_uring:connect"));
    assert_eq!(u.detail["host"], json!("?:0"), "{u:#?}");
    assert_eq!(u.detail["port"], json!(0));
    assert_eq!(u.detail["eventAddr"], json!("8.8.8.8"));
    assert_eq!(u.detail["eventPort"], json!(53));
    assert_eq!(u.detail["preflags"], json!(["newHost"]));
}

/// T6A-3 (Medium): every connect whose address is unknown is flagged, not
/// only a chat's first.
#[test]
fn t6a3_every_unknown_address_connect_is_flagged() {
    let mut log = String::new();
    for s in 20..23 {
        log += &format!(
            "type=URINGOP msg=audit(1797577502.000:{s}): uring_op=16 success=yes exit=0 items=0 {RIDS} key=\"derm_net\"\ntype=EOE msg=audit(1797577502.000:{s}): \n"
        );
    }
    let ev = parse_for_root(&log, root_w(), "/home/u");
    assert_eq!(ev.len(), 3, "{ev:#?}");
    for e in &ev {
        assert_eq!(e.detail["host"], json!("?:0"));
        assert_eq!(e.detail["preflags"], json!(["newHost"]), "{e:#?}");
    }
}

/// T6A-5 (Low): an inline open whose cached lookup failed returns EAGAIN
/// after its name was taken (`io_openat2`, `io_uring/openclose.c:159-167`
/// at v7.0) and is issued again by a worker, which records it again. The
/// EAGAIN attempt gives nothing; the worker's open is the one write.
/// Whether the inline attempt leaves a PATH item is I (source only).
#[test]
fn t6a5_an_open_queued_again_with_eagain_is_one_write() {
    let log = format!(
        "type=URINGOP msg=audit(1797577503.000:30): uring_op=18 success=no exit=-11 items=1 {RIDS} key=\"derm_write\"
type=SYSCALL msg=audit(1797577503.000:30): arch=c000003e syscall=426 success=yes exit=1 a0=3 a1=1 a2=0 a3=0 items=1 {RIDS} auid=1000 tty=(none) ses=1 comm=\"x\" exe=\"/x\" key=\"derm_write\"
type=CWD msg=audit(1797577503.000:30): cwd=\"/w\"
type=PATH msg=audit(1797577503.000:30): item=0 name=\"/w/a.txt\" inode=7 dev=fe:00 mode=0100644 ouid=1000 ogid=1000 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0
type=PROCTITLE msg=audit(1797577503.000:30): proctitle=78
type=URINGOP msg=audit(1797577503.001:31): uring_op=18 success=yes exit=0 items=1 {RIDS} key=\"derm_write\"
type=CWD msg=audit(1797577503.001:31): cwd=\"/w\"
type=PATH msg=audit(1797577503.001:31): item=0 name=\"/w/a.txt\" inode=7 dev=fe:00 mode=0100644 ouid=1000 ogid=1000 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0
type=EOE msg=audit(1797577503.001:31): 
"
    );
    let ev = parse_for_root(&log, root_w(), "/home/u");
    let got: Vec<(u64, &str, &str)> = ev
        .iter()
        .map(|e| {
            (
                serial(e),
                e.kind.as_str(),
                e.detail["path"].as_str().unwrap_or(""),
            )
        })
        .collect();
    assert_eq!(got, vec![(31, "write", "/w/a.txt")]);
}
