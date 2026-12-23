//! A slow disk, for the tests: none waits for one.

use std::cell::Cell;
use std::time::Duration;

thread_local! {
    static SLOWER: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}

/// `f` on a disk that takes `by` longer for each answer. Nobody waits: the
/// time is only counted.
pub fn on_a_slow_disk<T>(by: Duration, f: impl FnOnce() -> T) -> T {
    SLOWER.set(by);
    let out = f();
    SLOWER.set(Duration::ZERO);
    out
}
