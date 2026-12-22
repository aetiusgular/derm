//! An action, placed in a chat, to the daemon's event
//! (`contracts/daemon-protocol.md` section 3, `derm_core::event::Event`).
//!
//! Kinds and detail keys are the macOS collector's (`macos/activity-
//! collector/src/filter.rs:92-170`), because the daemon's checks read those
//! (`crates/derm-daemon/src/activity/check.rs`): `exec`, `fork`, `write`,
//! `create`, `open`, `truncate`, `rename`, `unlink`, `link`, with `path`,
//! `dest`, `argv`, `ppid`, `child`, `tier`, `exe`, and on Linux `dev`. Connections are
//! `net.connect` with `host` (`check.rs` `event_host` reads `host`); a
//! connect to a Unix socket is `unix.connect` with `path` and `abstract`
//! (step P8's first part, lane PC: the daemon reads it for `net.unix`). The
//! bounds are the collector's: 32 argv items of 512 bytes, 4,096 bytes per
//! field; the summary is at most 200 characters (the contract).

use derm_core::event::{Event, Source};
use serde_json::{json, Map, Value};

use crate::action::{Action, Slot, What};
use crate::checks::{host_key, Reason};
use crate::redact;
use crate::tree::Placement;

pub const MAX_ARGV_ITEMS: usize = 32;
pub const MAX_ARGV_ITEM_BYTES: usize = 512;
pub const MAX_FIELD_BYTES: usize = 4096;
pub const MAX_SUMMARY_CHARS: usize = 200;
/// The kind of a connect to a Unix socket (step P8, lane PC). The daemon
/// keeps its own copy of the name (`installs::project::UNIX_CONNECT`); a
/// test holds them equal.
pub const UNIX_CONNECT: &str = "unix.connect";

pub fn truncate_bytes(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// The event id: the kernel's timestamp and serial, so reading the same
/// record twice (a feed restart over the same log) replaces the first copy
/// rather than adding one (case 35).
pub fn event_id(action: &Action) -> String {
    match action.part {
        0 => format!("auditd-{}-{}", action.ts_ms, action.serial),
        // The second and later ops of one io_uring event (telemetry T6).
        n => format!("auditd-{}-{}-{n}", action.ts_ms, action.serial),
    }
}

pub fn to_event(action: &Action, placed: &Placement, reasons: &[Reason]) -> Event {
    let mut d = Map::new();
    let put = |d: &mut Map<String, Value>, k: &str, v: &str| {
        d.insert(
            k.to_string(),
            Value::String(truncate_bytes(v, MAX_FIELD_BYTES)),
        );
    };
    let kind: &str;
    let summary: String;
    match &action.what {
        What::Exec { argv } => {
            kind = "exec";
            let args: Vec<String> = redact::argv(argv)
                .into_iter()
                .take(MAX_ARGV_ITEMS)
                .map(|a| truncate_bytes(&a, MAX_ARGV_ITEM_BYTES))
                .collect();
            summary = format!("exec {}", args.join(" "));
            d.insert("argv".into(), json!(args));
            if argv.len() > MAX_ARGV_ITEMS {
                d.insert("argvTruncated".into(), json!(argv.len()));
            }
        }
        What::Fork { child } => {
            kind = "fork";
            summary = format!("fork {} child {child}", action.comm);
            d.insert("child".into(), json!(child));
        }
        What::Write {
            path,
            created,
            flags_known,
        } => {
            kind = if *created { "create" } else { "write" };
            summary = format!("{kind} {path}");
            put(&mut d, "path", path);
            if !flags_known {
                d.insert("flagsKnown".into(), json!(false));
            }
        }
        What::Open { path, path_only } => {
            kind = "open";
            summary = format!("open {path}");
            put(&mut d, "path", path);
            if *path_only {
                d.insert("pathOnly".into(), json!(true));
            }
        }
        What::Truncate { path } => {
            kind = "truncate";
            summary = format!("truncate {path}");
            put(&mut d, "path", path);
        }
        What::Rename { from, to } => {
            kind = "rename";
            summary = format!("rename {from} -> {to}");
            put(&mut d, "path", from);
            put(&mut d, "dest", to);
        }
        What::Unlink { path } => {
            kind = "unlink";
            summary = format!("unlink {path}");
            put(&mut d, "path", path);
        }
        What::Link { from, to } => {
            kind = "link";
            summary = format!("link {from} -> {to}");
            put(&mut d, "path", from);
            put(&mut d, "dest", to);
        }
        What::Connect {
            addr, port, slot, ..
        } => {
            kind = "net.connect";
            let host = host_key(addr, *port);
            put(&mut d, "host", &host);
            d.insert("addr".into(), json!(addr));
            d.insert("port".into(), json!(port));
            // An io_uring connect: what its event's one address slot held,
            // which may be this op's or another's (fix round 1, T6A-2).
            // Never `host`: a check never reads it as a host reached.
            summary = match slot {
                Some(Slot::Inet { addr, port }) => {
                    d.insert("eventAddr".into(), json!(addr));
                    d.insert("eventPort".into(), json!(port));
                    format!(
                        "connect {host} (its event held {}, maybe another op's)",
                        host_key(addr, *port)
                    )
                }
                Some(Slot::Unix { path }) => {
                    put(&mut d, "eventPath", path);
                    format!("connect {host} (its event held unix {path}, maybe another op's)")
                }
                None => format!("connect {host}"),
            };
        }
        What::UnixConnect { path } => {
            kind = UNIX_CONNECT;
            summary = format!("connect unix {path}");
            put(&mut d, "path", path);
            d.insert("abstract".into(), json!(path.starts_with('@')));
        }
    }
    d.insert("ppid".into(), json!(action.ppid));
    // The process's uid (step P, lane PC): the daemon tells an agent
    // account's processes in a chat from the person's own (`derm run`) by it.
    if let Some(uid) = action.uid {
        d.insert("uid".into(), json!(uid));
    }
    d.insert(
        "tier".into(),
        json!(if placed.is_root { "root" } else { "child" }),
    );
    put(&mut d, "exe", &action.exe);
    put(&mut d, "comm", &action.comm);
    d.insert("syscall".into(), json!(action.syscall));
    if let Some(cwd) = &action.cwd {
        put(&mut d, "cwd", cwd);
    }
    // The written file's device (box test w6 retest 2, BW6R2-2): the daemon
    // tells bubblewrap's mount points in its own tmpfs from the host's file.
    if let Some(dev) = &action.dev {
        put(&mut d, "dev", dev);
    }
    if action.denied {
        d.insert("denied".into(), json!(true));
    }
    d.insert("auditAt".into(), json!(action.ts_ms));
    d.insert("auditSerial".into(), json!(action.serial));
    if !reasons.is_empty() {
        d.insert(
            "preflags".into(),
            json!(reasons.iter().map(|r| r.key()).collect::<Vec<_>>()),
        );
    }
    let summary: String = summary
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_SUMMARY_CHARS)
        .collect();
    Event {
        project: String::new(),
        id: event_id(action),
        at: action.ts_ms,
        chat_id: placed.chat.clone(),
        harness: placed.harness.clone(),
        source: Source::Auditd,
        kind: kind.to_string(),
        summary,
        detail: Value::Object(d),
        pid: Some(action.pid),
        approval_id: None,
    }
}
