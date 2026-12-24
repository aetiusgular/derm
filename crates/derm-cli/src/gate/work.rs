//! What the checks of a call look up, and how much of it. A call can name any
//! number of files, and a name can mean many places: as written, in each form
//! a tool may turn it into, from each folder. Past a fixed amount derm stops
//! looking, and the call asks ([`over`]).
//!
//! The amount counts work, not seconds, so a call gets the same answer on a
//! slow machine. Only the wait for the file system is timed: a folder on
//! another machine may take a while for each answer.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// What one check may cost, about a nanosecond each. Tests go over it sooner.
const LIMIT: usize = if cfg!(test) { 40_000_000 } else { 400_000_000 };
/// One question to the file system, but for the length of its path.
const LOOKUP: usize = 2_000;
/// How long the file system may take for all it is asked about one call.
const WAIT: Duration = Duration::from_secs(2);
/// How much of its answers is kept, in bytes of their paths.
const KEPT: usize = 4_000_000;

/// Why a call asks that derm does not look up to its end.
pub const MANY: &str = "the call names more places than derm looks up";
/// The same, when it is the disk that takes too long.
pub const SLOW: &str = "the disk answers too slowly for derm to look up every place the call names";

/// A file's identity: its device and its number there.
pub type Id = (u64, u64);

/// What is at a place, a link not followed.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone)]
pub enum At {
    Link(PathBuf),
    There(Id),
}

#[derive(Default)]
struct State {
    in_call: bool,
    /// The work of this check.
    spent: usize,
    /// The wait for the file system, and its answers by path.
    waited: Duration,
    at: HashMap<PathBuf, Result<At, i32>>,
    ids: HashMap<PathBuf, Option<Id>>,
    kept: usize,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::default();
}

/// One call, until this is dropped: its checks share what they learn of the
/// disk, and the time they wait for it.
pub struct Call(());

pub fn call() -> Call {
    STATE.set(State {
        in_call: true,
        ..State::default()
    });
    Call(())
}

impl Drop for Call {
    fn drop(&mut self) {
        STATE.set(State::default());
    }
}

/// A new check starts, with no work done. Outside a [`call`] it is one.
pub fn start() {
    STATE.with_borrow_mut(|s| {
        s.spent = 0;
        if !s.in_call {
            *s = State::default();
        }
    });
}

/// Adds `n` to the work. False when it is too much: then the call asks,
/// whatever was found so far.
#[must_use]
pub fn spend(n: usize) -> bool {
    STATE.with_borrow_mut(|s| s.spent = s.spent.saturating_add(n));
    over().is_none()
}

/// Something is left out, so nothing more is looked up.
pub fn leave_out() {
    STATE.with_borrow_mut(|s| s.spent = LIMIT);
}

/// Why the check stops before its end, if it does.
pub fn over() -> Option<&'static str> {
    STATE.with_borrow(|s| {
        let slow = (s.waited > WAIT).then_some(SLOW);
        slow.or((s.spent >= LIMIT).then_some(MANY))
    })
}

/// One question to the file system about `p`, or `None` when the check is
/// over.
pub fn look_up<T>(p: &Path, ask: impl FnOnce(&Path) -> T) -> Option<T> {
    if !spend(LOOKUP + p.as_os_str().len()) {
        return None;
    }
    let asked = Instant::now();
    let answer = ask(p);
    let took = asked.elapsed() + slower();
    STATE.with_borrow_mut(|s| s.waited += took);
    Some(answer)
}

/// What is at `p`, or why that cannot be read. The same place is asked for
/// once. `None` when the check is over.
pub fn at(p: &Path) -> Option<std::io::Result<At>> {
    let found = match STATE.with_borrow(|s| s.at.get(p).cloned()) {
        Some(found) if spend(100 + p.as_os_str().len()) => found,
        Some(_) => return None,
        None => {
            let found = look_up(p, ask)?;
            keep(p, |s, p| s.at.insert(p, found.clone()));
            found
        }
    };
    Some(found.map_err(std::io::Error::from_raw_os_error))
}

fn ask(p: &Path) -> Result<At, i32> {
    let found = std::fs::symlink_metadata(p).and_then(|m| {
        Ok(if m.file_type().is_symlink() {
            At::Link(std::fs::read_link(p)?)
        } else {
            At::There(id_of(&m))
        })
    });
    found.map_err(|e| e.raw_os_error().unwrap_or(libc::EINVAL))
}

/// The file `p` leads to, or `None` when derm sees none, or the check is over.
pub fn id(p: &Path) -> Option<Id> {
    if let Some(found) = STATE.with_borrow(|s| s.ids.get(p).copied()) {
        return found.filter(|_| spend(100 + p.as_os_str().len()));
    }
    let found = look_up(p, |p| std::fs::metadata(p).ok().map(|m| id_of(&m)))?;
    keep(p, |s, p| s.ids.insert(p, found));
    found
}

fn keep<T>(p: &Path, put: impl FnOnce(&mut State, PathBuf) -> T) {
    STATE.with_borrow_mut(|s| {
        s.kept += p.as_os_str().len();
        if s.kept <= KEPT {
            put(s, p.to_path_buf());
        }
    });
}

#[cfg(unix)]
fn id_of(m: &std::fs::Metadata) -> Id {
    use std::os::unix::fs::MetadataExt;
    (m.dev(), m.ino())
}

/// Nothing goes by it there.
#[cfg(not(unix))]
fn id_of(_: &std::fs::Metadata) -> Id {
    (0, 0)
}

#[cfg(not(test))]
fn slower() -> Duration {
    Duration::ZERO
}

#[cfg(test)]
thread_local! {
    static SLOWER: std::cell::Cell<Duration> = const { std::cell::Cell::new(Duration::ZERO) };
}

#[cfg(test)]
fn slower() -> Duration {
    SLOWER.get()
}

/// `f` on a disk that takes `by` longer for each answer. Nobody waits: the
/// time is only counted.
#[cfg(test)]
pub fn on_a_slow_disk<T>(by: Duration, f: impl FnOnce() -> T) -> T {
    SLOWER.set(by);
    let out = f();
    SLOWER.set(Duration::ZERO);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A place is asked for once in a call, whichever of its checks needs it,
    /// and again in the next: it may have changed.
    #[test]
    fn a_call_asks_the_disk_once_for_each_place() {
        let dir = std::env::temp_dir();
        let slow = Duration::from_millis(900);
        let asks = || {
            start();
            (at(&dir).is_some() && id(&dir).is_some(), over())
        };
        on_a_slow_disk(slow, || {
            for _ in 0..2 {
                let _call = call();
                for _ in 0..3 {
                    assert_eq!(asks(), (true, None));
                }
                let _ = (look_up(&dir, |_| ()), look_up(&dir, |_| ()));
                assert_eq!(asks(), (false, Some(SLOW)));
            }
            assert_eq!(asks(), (true, None));
        });
    }
}
