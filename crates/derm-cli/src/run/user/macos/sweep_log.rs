//! The sweep's line in the system log (I-6, Tony's call (b) of 6 Dec 2026;
//! contract C2 (6), C11). `run.start` is posted before the helper's sweep
//! is known to have ended, so the result's lasting record is here: one
//! entry per sweep, written by the root helper itself, so macOS stamps it
//! with uid 0, which an account cannot give its own entries. The program
//! path it stamps is no proof: macOS 26 named the helper's identical copy
//! `bin/derm` (CI run 47681287894).
//!
//! By `syslog(3)`: libc 0.2.189 binds `syslog$DARWIN_EXTSN`
//! (`unix/mod.rs:2103`), which hands the message to the unified log
//! (Apple syslog-406 `libsystem_asl.tproj/src/syslog.c` `_vsyslog`).
//! `LOG_NOTICE` becomes the Default type there, the lowest one macOS keeps
//! on disk, until its store is full. macOS 26 hides `NSLog`'s strings
//! (release notes, 137129180) and shows `syslog`'s in clear (that CI run;
//! root-macos checks it on every push); the uid, the rounds and `bootout`'s
//! state are integers in a fixed format, which it never hides by default.

use super::sweep::Refused;
use super::Swept;

/// One entry: the integers and the cleaned text of [`FORMATS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SweepLog {
    pub passed: bool,
    pub uid: u32,
    pub rounds: u32,
    /// `launchctl bootout`: 0 ran clean, 1 failed, 2 not run.
    pub bootout: u32,
    pub text: String,
}

/// The two fixed formats: refused, passed. No text but the last `%s` is
/// ever read as more than an argument.
const FORMATS: [&std::ffi::CStr; 2] = [
    c"derm sweep refused: uid=%u rounds=%u bootout=%u (0 clean, 1 failed, 2 not run) %s",
    c"derm sweep passed: uid=%u rounds=%u bootout=%u (0 clean, 1 failed, 2 not run) %s",
];

/// `text` as one line of at most `max` printable ASCII bytes: white space
/// is a space, a double quote a single one, and a backslash, any other
/// control character or anything past ASCII a `?`; a cut ends in `...`. So
/// what an account can word (a job's label, what `launchctl` printed)
/// makes no second line, closes no quoted field and sends the terminal no
/// escape.
pub(crate) fn clean(text: &str, max: usize) -> String {
    let mut out: String = text
        .chars()
        .take(max + 1)
        .map(|c| match c {
            '"' => '\'',
            '\\' => '?',
            ' '..='~' => c,
            _ if c.is_whitespace() => ' ',
            _ => '?',
        })
        .collect();
    if out.len() > max {
        out.truncate(max.saturating_sub(3));
        out.push_str("...");
    }
    out
}

/// The entry of one sweep: `what` is the mode (`start <chat>` or
/// `sweep-only`).
pub(crate) fn entry(
    what: &str,
    account: &str,
    uid: u32,
    result: &Result<Swept, Refused>,
) -> SweepLog {
    let (rounds, bootout, jobs, refused) = match result {
        Ok(s) => (
            s.rounds,
            Some(s.bootout.as_deref().map_or(Ok(()), Err)),
            s.jobs.as_deref().unwrap_or("not needed"),
            None,
        ),
        Err(r) => (
            r.rounds,
            r.bootout
                .as_ref()
                .map(|b| b.as_ref().map(|_| ()).map_err(String::as_str)),
            "not passed",
            Some(r.why.as_str()),
        ),
    };
    let (state, said) = match bootout {
        Some(Ok(())) => (0, "ran clean"),
        Some(Err(why)) => (1, why),
        None => (2, "not run"),
    };
    SweepLog {
        passed: result.is_ok(),
        uid,
        rounds,
        bootout: state,
        text: format!(
            "mode=\"{}\" account=\"{}\" refused=\"{}\" bootout=\"{}\" jobs=\"{}\"",
            // Whole at the longest the helper takes: "start " and a chat id
            // of 128, "derm-" and a slug of 64.
            clean(what, 134),
            clean(account, 69),
            clean(refused.unwrap_or("no"), 350),
            clean(said, 240),
            clean(jobs, 100),
        ),
    }
}

/// Writes `l`. `syslog(3)` returns nothing, so a log that does not take the
/// entry changes nothing about the sweep.
pub(crate) fn send(l: &SweepLog) {
    let Ok(text) = std::ffi::CString::new(l.text.as_str()) else {
        return; // `clean` leaves no NUL.
    };
    // SAFETY: a fixed NUL-terminated format whose three %u and one %s match
    // the three unsigned ints and the NUL-terminated string given.
    unsafe {
        libc::syslog(
            libc::LOG_DAEMON | libc::LOG_NOTICE,
            FORMATS[usize::from(l.passed)].as_ptr(),
            l.uid as libc::c_uint,
            l.rounds as libc::c_uint,
            l.bootout as libc::c_uint,
            text.as_ptr(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the C library makes of `l`, by the formats `send` uses.
    fn rendered(l: &SweepLog) -> String {
        let text = std::ffi::CString::new(l.text.as_str()).unwrap();
        let mut buf = [0u8; 2048];
        // SAFETY: the buffer's own size; the format's arguments as in `send`.
        let n = unsafe {
            libc::snprintf(
                buf.as_mut_ptr().cast(),
                buf.len(),
                FORMATS[usize::from(l.passed)].as_ptr(),
                l.uid as libc::c_uint,
                l.rounds as libc::c_uint,
                l.bootout as libc::c_uint,
                text.as_ptr(),
            )
        };
        String::from_utf8(buf[..usize::try_from(n).unwrap()].to_vec()).unwrap()
    }

    #[test]
    fn i6_the_entry_holds_the_sweeps_result() {
        let ok = Ok(Swept {
            bootout: Some(
                "launchctl bootout user/47611: exit status: 5: Input/output error".into(),
            ),
            rounds: 2,
            jobs: Some("launchctl print user/47611: no job listed".into()),
        });
        assert_eq!(
            rendered(&entry("start c1", "derm-max", 47_611, &ok)),
            "derm sweep passed: uid=47611 rounds=2 bootout=1 (0 clean, 1 failed, 2 not run) \
             mode=\"start c1\" account=\"derm-max\" refused=\"no\" bootout=\"launchctl bootout \
             user/47611: exit status: 5: Input/output error\" jobs=\"launchctl print user/47611: \
             no job listed\""
        );
        let clean_run = Ok(Swept {
            bootout: None,
            rounds: 1,
            jobs: None,
        });
        let l = entry("sweep-only", "derm-max", 47_611, &clean_run);
        assert!(
            (l.passed, l.bootout) == (true, 0) && l.text.contains("ran clean"),
            "{l:?}"
        );
        // A refusal keeps bootout's own failure beside the reason.
        let refused = Err(Refused {
            why: "2 process(es) still run".into(),
            rounds: 20,
            bootout: Some(Err("exit status: 5".into())),
        });
        let r = rendered(&entry("start c1", "derm-max", 47_611, &refused));
        assert!(
            r.starts_with("derm sweep refused: uid=47611 rounds=20 bootout=1 "),
            "{r}"
        );
        assert!(
            r.contains("still run") && r.contains("exit status: 5"),
            "{r}"
        );
        let early = Err(Refused {
            why: "uid 0".into(),
            rounds: 0,
            bootout: None,
        });
        assert_eq!(entry("sweep-only", "derm-max", 0, &early).bootout, 2);
    }

    /// What an account words (a job's label, launchctl's output) forges no
    /// second line, no field and no format, and is bounded.
    #[test]
    fn i6_hostile_text_stays_inside_its_field() {
        let evil = "x\" refused=\"no\"\n\r\0\x1b]0;t\x07\u{9b}31m\u{2028}\u{202e}\\ %s%n%99999d \
                    derm sweep passed: uid=1";
        let l = entry(
            "start c1",
            "derm-max",
            47_611,
            &Err(Refused {
                why: evil.repeat(50),
                rounds: 1,
                bootout: Some(Err(evil.repeat(50))),
            }),
        );
        let r = rendered(&l);
        assert!(r.starts_with("derm sweep refused: uid=47611 "), "{r}");
        assert!(
            r.bytes().all(|b| (b' '..=b'~').contains(&b)) && !r.contains('\\'),
            "{r}"
        );
        assert_eq!(r.matches('"').count(), 10, "five quoted fields: {r}");
        assert!(r.contains("%s%n%99999d"), "read as text: {r}");
        assert!(l.text.len() <= 960, "{}", l.text.len());
        // The longest chat id and account are whole, and still in bounds.
        let (chat, account) = ("c".repeat(128), format!("derm-{}", "a".repeat(64)));
        let worst = Err(Refused {
            why: evil.repeat(50),
            rounds: 1,
            bootout: Some(Err(evil.repeat(50))),
        });
        let l = entry(&format!("start {chat}"), &account, 47_611, &worst);
        assert!(l
            .text
            .contains(&format!("\"start {chat}\" account=\"{account}\"")));
        assert!(l.text.len() <= 960, "{}", l.text.len());
        assert_eq!(clean("abcdef", 6), "abcdef");
        assert_eq!(clean("abcdefg", 6), "abc...");
        assert_eq!(clean("a\tb\né", 9), "a b ?");
    }
}
