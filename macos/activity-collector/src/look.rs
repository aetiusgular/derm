//! A first look at an eslogger line, without parsing it: whether it can be
//! about anything the collector follows.
//!
//! A line is kept, or changes the tracker, for one of three reasons only: its
//! acting pid is tracked, one of its audit tokens has an agent account's uid,
//! or its program is in an app with an open grant. The first two are numbers
//! under the keys `pid`, `euid` and `ruid`, so a line with no such number of
//! interest, anywhere in it, needs no parsing. It may say yes too often (a
//! parent's pid, the same words in an argument), never no: a key is looked for
//! in every place it can be, and one with an escaped letter counts as found.
//! With a grant open every line is parsed.

use crate::tree::Tracker;

/// Whether the parsed line could be kept or change the tracker.
pub fn may_be_kept(line: &str, tracker: &Tracker, agent_uids: &[u32]) -> bool {
    if tracker.grant_count() > 0 {
        return true;
    }
    if tracker.tracked_count() == 0 && agent_uids.is_empty() {
        return false;
    }
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            // `"pid"`, `"euid"` or `"ruid"`, at its closing quote.
            b'"' if bytes[..i].ends_with(b"id") => {
                let before = &bytes[..i - 2];
                let hit = if before.ends_with(b"\"p") {
                    number_at(&bytes[i + 1..]).is_some_and(|n| tracker.follows(n))
                } else if before.ends_with(b"\"eu") || before.ends_with(b"\"ru") {
                    number_at(&bytes[i + 1..]).is_some_and(|n| agent_uids.contains(&n))
                } else {
                    false
                };
                if hit {
                    return true;
                }
            }
            // `\u006x` or `\u007x`: any letter of the three keys.
            b'\\' if bytes[i + 1..].starts_with(b"u006") || bytes[i + 1..].starts_with(b"u007") => {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// The whole number after a key: `: 123`. `None` for anything else, and for
/// one that is no `u32`, which the parser takes for no pid or uid either.
fn number_at(rest: &[u8]) -> Option<u32> {
    let rest = rest.trim_ascii_start().strip_prefix(b":")?;
    let mut n: Option<u32> = None;
    for &b in rest.trim_ascii_start() {
        if !b.is_ascii_digit() {
            break;
        }
        n = Some(
            n.unwrap_or(0)
                .checked_mul(10)?
                .checked_add(u32::from(b - b'0'))?,
        );
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::{process_line_with_agent_uids, process_parsed};
    use crate::log::tests::Numbers;
    use crate::tree::ProcessKind;

    /// Numbers near each other in digits: parts of one another, past `u32`
    /// and `u64` (each `7` more than a power of two), and not whole.
    const PIDS: [&str; 16] = [
        "7",
        "70",
        "17",
        "177",
        "7",
        "701",
        "17",
        "4294967295",
        "4294967303",
        "18446744073709551623",
        "7.0",
        "7e0",
        "-7",
        "\"7\"",
        "null",
        "[7]",
    ];
    const UIDS: [&str; 8] = [
        "0",
        "501",
        "47612",
        "476120",
        "4761",
        "4295014908",
        "\"501\"",
        "502",
    ];
    const TEXTS: [&str; 10] = [
        "/usr/bin/true",
        "/Applications/A.app/Contents/MacOS/A",
        r#"\"pid\":7"#,
        r#"{\"audit_token\":{\"pid\": 17, \"euid\":501}}"#,
        r"\u0070id",
        r"C:\\u0070",
        "pid",
        "/tmp/\u{e9}\\n",
        r"\\",
        "/Users/a/.ssh/id",
    ];

    fn pick<'a>(n: &mut Numbers, of: &[&'a str]) -> &'a str {
        of[usize::try_from(n.below(of.len() as u64)).unwrap()]
    }

    /// A key as eslogger prints it, or, seldom, in another spelling.
    fn key(n: &mut Numbers, name: &str) -> String {
        let name = match n.below(60) {
            0 => name.replacen('i', r"\u0069", 1),
            1 => name.replacen('d', r"\u0064", 1),
            2 => name.replacen(
                ['p', 'e', 'r'],
                if name == "pid" { r"\u0070" } else { r"\u0065" },
                1,
            ),
            3 => name.to_uppercase(),
            _ => name.to_owned(),
        };
        format!(
            "\"{name}\"{}",
            pick(n, &[":", ":", ":", " : ", ":\t", "\r:"])
        )
    }

    fn token(n: &mut Numbers) -> String {
        let mut parts = [
            format!("{}{}", key(n, "pid"), pick(n, &PIDS)),
            format!("{}{}", key(n, "euid"), pick(n, &UIDS)),
            format!("{}{}", key(n, "ruid"), pick(n, &UIDS)),
            // A key twice: the parser takes the last.
            format!("{}{}", key(n, "pid"), pick(n, &PIDS)),
        ]
        .to_vec();
        if n.below(20) > 0 {
            parts.pop();
        }
        let len = parts.len() as u64;
        parts.rotate_left(usize::try_from(n.below(len)).unwrap());
        format!("{{{}}}", parts.join(","))
    }

    fn line(n: &mut Numbers) -> String {
        let text = pick(n, &TEXTS);
        let event = match n.below(8) {
            0 | 1 => format!(r#"{{"fork":{{"child":{{"audit_token":{}}}}}}}"#, token(n)),
            2 => format!(
                r#"{{"exec":{{"target":{{"audit_token":{},"executable":{{"path":"{text}"}}}},"args":["{}","{text}"]}}}}"#,
                token(n),
                pick(n, &TEXTS)
            ),
            3 => r#"{"exit":{"stat":0}}"#.to_owned(),
            4 => format!(r#"{{"open":{{"file":{{"path":"{text}"}}}}}}"#),
            5 => format!(r#"{{"close":{{"modified":true,"target":{{"path":"{text}"}}}}}}"#),
            6 => format!(r#"{{"unlink":{{"target":{{"path":"{text}"}}}}}}"#),
            _ => format!(r#"{{"other":{{"pid":{}}}}}"#, pick(n, &PIDS)),
        };
        let mut line = format!(
            r#"{{"time":"2025-10-09T12:00:00Z","event":{event},"process":{{"ppid":{},"audit_token":{},"executable":{{"path":"{}"}}}}}}"#,
            pick(n, &PIDS),
            token(n),
            pick(n, &TEXTS)
        );
        if n.below(50) == 0 {
            // Cut somewhere.
            while line.pop().is_some() && n.below(30) > 0 {}
        }
        line
    }

    #[test]
    fn the_first_look_drops_only_what_the_parser_drops() {
        let mut n = Numbers(0xb1ac);
        let (mut looked, mut parsed) = (Tracker::new(), Tracker::new());
        let (mut kept, mut skipped, mut by_uid) = (0, 0, 0);
        for step in 0..200_000 {
            let line = line(&mut n);
            let uids: &[u32] = if step % 1_000 < 400 {
                &[501, 47612]
            } else {
                &[]
            };
            for t in [&mut looked, &mut parsed] {
                match step % 500 {
                    0 => t.register(7, "a", ProcessKind::Harness, 1).unwrap(),
                    250 => t.register(17, "b", ProcessKind::Harness, 1).unwrap(),
                    // A grant for a short while.
                    400 => t.grant("a", "app", Some("/Applications/A.app"), 1).unwrap(),
                    410 => t.grant_ended("a", "app", 1),
                    _ => {}
                }
            }
            skipped += u32::from(!may_be_kept(&line, &looked, uids));
            let a = process_line_with_agent_uids(&mut looked, &line, uids);
            let b = process_parsed(&mut parsed, &line, uids);
            assert_eq!(a, b, "{line}");
            kept += u32::from(a.is_some());
            by_uid += u32::from(a.is_some_and(|ev| ev.chat_id.is_empty()));
            assert_eq!(looked.tracked_count(), parsed.tracked_count(), "{line}");
            for pid in [7, 70, 17, 177, 701, u32::MAX] {
                assert_eq!(looked.follows(pid), parsed.follows(pid), "{pid} {line}");
            }
        }
        assert!(
            kept > 10_000 && skipped > 50_000 && by_uid > 2_000,
            "{kept} {skipped} {by_uid}"
        );
    }

    #[test]
    fn only_a_whole_number_under_its_key_counts() {
        let mut t = Tracker::new();
        assert!(!may_be_kept(r#"{"pid":7}"#, &t, &[]));
        t.register(7, "a", ProcessKind::Harness, 1).unwrap();
        for (line, may) in [
            (r#"{"pid":7}"#, true),
            (r#"{"pid" : 7 }"#, true),
            (r#"{"pid":70}"#, false),
            (r#"{"pid":17}"#, false),
            (r#"{"pid":4294967303}"#, false),
            (r#"{"pid":18446744073709551623}"#, false),
            (r#"{"ppid":7}"#, false),
            (r#"{"euid":7}"#, false),
            (r#"{"arg":"\"pid\":7"}"#, false),
            (r#"{"p\u0069d":7}"#, true),
        ] {
            assert_eq!(may_be_kept(line, &t, &[501]), may, "{line}");
        }
        assert!(may_be_kept(r#"{"ruid":501}"#, &t, &[501]));
        t.grant("a", "app", None, 1).unwrap();
        assert!(may_be_kept("{}", &t, &[]));
    }
}
