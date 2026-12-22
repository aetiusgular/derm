//! Whether a reader stopped at a limit of derm's own (depth, count, length)
//! with text left unread, on this thread. The open mode asks then
//! (`crate::open`); nothing else looks, so the other presets answer as they
//! did.

use std::cell::Cell;

thread_local! {
    static HIT: Cell<bool> = const { Cell::new(false) };
}

/// A limit was met.
pub fn hit() {
    HIT.with(|h| h.set(true));
}

/// Whether one was met since the last [`clear`].
pub fn is_hit() -> bool {
    HIT.with(Cell::get)
}

pub fn clear() {
    HIT.with(|h| h.set(false));
}
