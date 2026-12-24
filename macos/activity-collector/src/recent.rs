//! The newest events the log took, kept in memory, so that the daemon's ask
//! every 2 seconds reads no file (PROTOCOL.md, "Read socket", `check`).
//!
//! An answer from here is the one `log::read_events` gives from the files:
//! the same events in the same order, with the same limit. Where it cannot be
//! (an event of the asked time may be older than what is kept) there is none,
//! and the files are read. Only what the files say of themselves is missing:
//! nobody has checked their chain.

use std::collections::VecDeque;
use std::sync::Arc;

use crate::event::ActivityEvent;
use crate::protocol;
use crate::timefmt;

/// At most this many bytes of events: about 20,000 of the usual size.
pub const MAX_BYTES: usize = 16 << 20;
/// What one event costs beside its own text (this entry, and the text's
/// allocation).
const ENTRY_BYTES: usize = 128;

#[derive(Debug)]
struct Kept {
    at: i64,
    /// The day of the file it was logged in, which may be later than its own.
    file_day: i64,
    chat_id: String,
    /// Its line in an answer.
    line: Arc<str>,
}

impl Kept {
    fn bytes(&self) -> usize {
        ENTRY_BYTES + self.chat_id.len() + self.line.len()
    }
}

/// The events of one ask, as lines of an answer, oldest first.
#[derive(Debug, PartialEq, Eq)]
pub struct Answer {
    pub lines: Vec<Arc<str>>,
    pub truncated: bool,
}

impl Answer {
    /// No event: the ask knows them all.
    pub fn nothing() -> Answer {
        Answer {
            lines: Vec::new(),
            truncated: false,
        }
    }
}

#[derive(Debug)]
pub struct Recent {
    kept: VecDeque<Kept>,
    bytes: usize,
    max_bytes: usize,
    /// No event outside of `kept` is later than this.
    floor: i64,
    /// No event at all is later than this.
    newest: i64,
    /// Which collector this is, and how many events it logged.
    started: String,
    logged: u64,
}

impl Recent {
    /// Nothing kept yet, with a log whose events are at most `floor`, and
    /// room for `max_bytes`.
    pub fn within(floor: i64, max_bytes: usize) -> Recent {
        use std::sync::atomic::{AtomicU64, Ordering};
        static OPENED: AtomicU64 = AtomicU64::new(0);
        Recent {
            kept: VecDeque::new(),
            bytes: 0,
            max_bytes,
            floor,
            newest: floor,
            started: format!(
                "{}-{}-{}",
                timefmt::now_ms(),
                std::process::id(),
                OPENED.fetch_add(1, Ordering::Relaxed)
            ),
            logged: 0,
        }
    }

    /// One event as logged, in the file of `file_day`.
    pub fn push(&mut self, event: &ActivityEvent, file_day: i64) {
        self.logged = self.logged.wrapping_add(1);
        self.newest = self.newest.max(event.at);
        let entry = Kept {
            at: event.at,
            file_day,
            chat_id: event.chat_id.clone(),
            line: protocol::reply_event(event).into(),
        };
        self.bytes += entry.bytes();
        self.kept.push_back(entry);
        while self.bytes > self.max_bytes {
            let Some(old) = self.kept.pop_front() else {
                break;
            };
            self.bytes -= old.bytes();
            self.floor = self.floor.max(old.at);
        }
    }

    /// Forgets what was logged in files that retention deleted: those
    /// before `oldest`.
    pub fn forget_before(&mut self, oldest: i64) {
        while self.kept.front().is_some_and(|k| k.file_day < oldest) {
            if let Some(old) = self.kept.pop_front() {
                self.bytes -= old.bytes();
            }
        }
    }

    /// What `log::read_events` answers, or `None` when an event later than
    /// `since` may not be here.
    pub fn answer(&self, since: i64, until: i64, chat_id: &str, limit: usize) -> Option<Answer> {
        if since <= self.floor {
            return None;
        }
        // The files are read up to the day after the last one asked for.
        let last_day = timefmt::day_of_ms(until).saturating_add(1);
        let mut lines = VecDeque::new();
        let mut truncated = false;
        for k in &self.kept {
            if k.at < since
                || k.at > until
                || k.file_day > last_day
                || (!chat_id.is_empty() && k.chat_id != chat_id)
            {
                continue;
            }
            lines.push_back(Arc::clone(&k.line));
            if lines.len() > limit {
                lines.pop_front();
                truncated = true;
            }
        }
        Some(Answer {
            lines: lines.into(),
            truncated,
        })
    }

    /// The word for "every event so far", for an ask up to `until`: `None`
    /// when a later event is there, which that ask does not get.
    pub fn logged(&self, until: i64) -> Option<String> {
        (self.newest <= until).then(|| format!("{}-{}", self.started, self.logged))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::tests::event;

    #[test]
    fn memory_stays_within_its_bytes_and_knows_what_it_lost() {
        let mut recent = Recent::within(i64::MIN, 10_000);
        for at in 0..1_000 {
            recent.push(&event(at, "chat"), 0);
            assert!(recent.bytes <= 10_000);
            assert_eq!(
                recent.bytes,
                recent.kept.iter().map(Kept::bytes).sum::<usize>()
            );
        }
        let kept = i64::try_from(recent.kept.len()).unwrap();
        assert!((10..100).contains(&kept));
        assert_eq!(recent.answer(999 - kept, 2_000, "", 10_000), None);
        let answer = recent.answer(1_000 - kept, 2_000, "", 10_000).unwrap();
        assert_eq!(answer.lines.len(), recent.kept.len());
        assert!(!answer.truncated);
    }

    #[test]
    fn an_event_larger_than_the_memory_is_not_kept() {
        let mut recent = Recent::within(i64::MIN, 10);
        recent.push(&event(5, "chat"), 0);
        assert_eq!((recent.kept.len(), recent.bytes), (0, 0));
        assert_eq!(recent.answer(5, 9, "", 10), None);
        assert_eq!(recent.answer(6, 9, "", 10).map(|a| a.lines.len()), Some(0));
    }
}
