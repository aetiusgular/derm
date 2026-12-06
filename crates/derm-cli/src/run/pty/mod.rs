//! The terminal reader (lane PD's; `contracts/project-tools.md` section 3;
//! plan step P5, call 18).
//!
//! `derm run` holds the harness on its own pty ([`Session`], Unix), copies
//! the harness's output to the person's terminal unchanged, and feeds the
//! same bytes to a [`Reader`] that keeps a rendered screen and scrollback.
//! The rendered text goes to the daemon by `screen.put` ([`Publisher`]),
//! where `derm_terminal_read` (lane PE) serves it.
//!
//! Nothing ever writes to the harness's input from here: the parser
//! (vt100 0.18.1) has no writer, so a query in the output (a cursor report,
//! a device attribute, DECRQSS, an OSC 52 read) is never answered by derm.
//! The person's own terminal still sees it and answers, as before.
//!
//! What the text holds: the terminal's rows joined by `\n`, after
//! `derm_core::project::screen::clean` (no Cc but `\n` and `\t`, no Cf, no
//! U+FFFD), at most `MAX_TEXT_BYTES`, cut from the top.

pub(crate) mod put;
#[cfg(unix)]
pub(crate) mod session;
#[cfg(test)]
mod tests;

use std::num::NonZeroU16;

use derm_core::project::screen::{self, Clean, MAX_READ_LINES};

/// Scrollback the reader keeps: what one read can ask for
/// (`MAX_READ_LINES`), below the contract's ceiling of
/// `MAX_SCROLLBACK_LINES`. A row costs 32 bytes a column in vt100 0.18.1
/// (`cell.rs`: `size_of::<Cell>() == 32`), so 2,000 rows of 80 columns are
/// about 5 MB per chat; 10,000 would be 25 MB and no read could reach the
/// rest.
pub(crate) const SCROLLBACK_ROWS: usize = MAX_READ_LINES as usize;

/// The largest screen the reader renders. vt100 allocates every cell of the
/// screen up front, and a terminal (or a harness asking its terminal to
/// resize) can report up to 65,535 by 65,535; past this the reader keeps
/// the top left part and says so in `rows` and `cols` (the pty itself keeps
/// the real size).
pub(crate) const MAX_ROWS: u16 = 500;
pub(crate) const MAX_COLS: u16 = 500;

/// The size used when a terminal reports none (0 rows or 0 columns).
pub(crate) const DEFAULT_ROWS: u16 = 24;
pub(crate) const DEFAULT_COLS: u16 = 80;

/// One chat's screen, sized to the person's terminal.
pub(crate) struct Reader {
    parser: vt100::Parser<Seen>,
}

/// kitty keeps 8 key-flag entries per screen and evicts the oldest past
/// that (`kitty/screen.h:189`, `screen.c` `screen_push_key_encoding_flags`,
/// v0.51.1): more pops than this would only empty the stack.
const KITTY_STACK: u16 = 8;

/// MS-5: the terminal modes the harness set that vt100 0.18.1 does not
/// track (focus reporting and kitty's key flags fall to its
/// `unhandled_csi`; `perform.rs` `csi_dispatch`, `screen.rs` `decset`), seen
/// in the same bytes, so derm can reset them if the harness exits, by a
/// signal or otherwise, with them set.
#[derive(Default, Debug)]
pub(crate) struct Seen {
    /// `CSI ? 1004 h` last, not `l`.
    focus: bool,
    /// kitty pushes (`CSI > flags u`) not yet popped (`CSI < n u`), on the
    /// main screen `[0]` and the alternate one `[1]`: kitty keeps one stack
    /// per screen (`docs/keyboard-protocol.rst`, "Terminals must maintain
    /// separate stacks for the main and alternate screens", v0.51.1).
    kitty: [u16; 2],
}

impl vt100::Callbacks for Seen {
    fn unhandled_csi(
        &mut self,
        screen: &mut vt100::Screen,
        i1: Option<u8>,
        i2: Option<u8>,
        params: &[&[u16]],
        c: char,
    ) {
        if i2.is_some() {
            return;
        }
        // vt100 calls this once per param it does not handle, with all of
        // them; each arm below is idempotent for that. vte 0.15.0 gives a
        // missing param as 0 (`action_csi_dispatch`), so a pop of 0 is 1.
        let first = params.first().and_then(|p| p.first()).copied().unwrap_or(0);
        let on = usize::from(screen.alternate_screen());
        match (i1, c) {
            (Some(b'?'), 'h' | 'l') if params.iter().any(|p| p.first() == Some(&1004)) => {
                self.focus = c == 'h';
            }
            (Some(b'>'), 'u') => self.kitty[on] = (self.kitty[on] + 1).min(KITTY_STACK),
            (Some(b'<'), 'u') => self.kitty[on] = self.kitty[on].saturating_sub(first.max(1)),
            _ => {}
        }
    }
}

/// What a reader hands to `screen.put`: the screen with up to
/// `SCROLLBACK_ROWS` of scrollback above it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rendered {
    pub rows: u16,
    pub cols: u16,
    pub text: String,
    /// Lines of `text` above the screen's own rows.
    pub scrollback_lines: u32,
    pub truncated: bool,
}

fn fit(v: u16, default: u16, max: u16) -> NonZeroU16 {
    let v = if v == 0 { default } else { v.min(max) };
    NonZeroU16::new(v).unwrap_or(NonZeroU16::MIN)
}

impl Reader {
    pub(crate) fn new(rows: u16, cols: u16) -> Reader {
        Reader {
            parser: vt100::Parser::new_with_callbacks(
                fit(rows, DEFAULT_ROWS, MAX_ROWS),
                fit(cols, DEFAULT_COLS, MAX_COLS),
                SCROLLBACK_ROWS,
                Seen::default(),
            ),
        }
    }

    /// The harness's output, as it reached the person's terminal.
    pub(crate) fn feed(&mut self, bytes: &[u8]) {
        self.parser.process(bytes);
    }

    /// MS-5 (the driver's calls F-4 (a) and (b), 6 Dec 2026): the escape
    /// sequences, written after every harness exit, that take the person's
    /// terminal out of the modes the harness set and left set, and only
    /// those, in an order that works: kitty's key flags pushed on the
    /// alternate screen popped while still on it; focus
    /// reporting off; vt100's own `input_mode_diff` from the harness's
    /// modes to a fresh terminal's (the keypad, cursor keys, bracketed
    /// paste, mouse mode and encoding, cursor style; `screen.rs:540-583` at
    /// 0.18.1); the cursor shown; the alternate screen left; then kitty's
    /// main-screen pushes popped. Empty when nothing was left set.
    ///
    /// Not reset: kitty flags set with `CSI = flags u` without a push (the
    /// value before is not known), pushes left on an alternate screen the
    /// harness already left, xterm's modifyOtherKeys (`CSI > 4 ; n m`), and
    /// an alternate screen entered by `?1047h` (vt100 does not track it).
    pub(crate) fn reset_seen_modes(&self) -> String {
        use std::fmt::Write;
        let screen = self.parser.screen();
        let seen = self.parser.callbacks();
        let alt = screen.alternate_screen();
        let mut out = String::new();
        if alt && seen.kitty[1] > 0 {
            let _ = write!(out, "\x1b[<{}u", seen.kitty[1]);
        }
        if seen.focus {
            out.push_str("\x1b[?1004l");
        }
        out.push_str(&vt100::Parser::default().screen().input_mode_diff(screen));
        if screen.hide_cursor() {
            out.push_str("\x1b[?25h");
        }
        if alt {
            out.push_str("\x1b[?1049l");
        }
        if seen.kitty[0] > 0 {
            let _ = write!(out, "\x1b[<{}u", seen.kitty[0]);
        }
        out
    }

    /// The person's terminal changed size.
    pub(crate) fn resize(&mut self, rows: u16, cols: u16) {
        self.parser.set_size(
            fit(rows, DEFAULT_ROWS, MAX_ROWS),
            fit(cols, DEFAULT_COLS, MAX_COLS),
        );
    }

    /// The size the reader renders at (at most `MAX_ROWS` by `MAX_COLS`).
    pub(crate) fn size(&self) -> (u16, u16) {
        let (r, c) = self.parser.screen().size();
        (r.get(), c.get())
    }

    /// The screen's rows, and above them the last `lines` rows of
    /// scrollback (at most `MAX_READ_LINES`; none on the alternate screen,
    /// which has no scrollback in vt100), as `(scrollback, screen)`.
    fn rows(&mut self, lines: u32) -> (Vec<String>, Vec<String>) {
        let (rows, cols) = self.size();
        let screen = self.parser.screen_mut();
        let want = (lines.min(MAX_READ_LINES) as usize).min(screen.scrollback_len());
        let mut back = Vec::with_capacity(want);
        // `set_scrollback(o)` shows the window that starts `o` rows above the
        // screen (vt100 `grid.rs` `visible_rows`); take its first
        // `min(o, rows)` rows, which are scrollback, and step down.
        let mut offset = want;
        while offset > 0 {
            screen.set_scrollback(offset);
            let take = offset.min(usize::from(rows));
            back.extend(screen.rows(0, cols).take(take));
            offset -= take;
        }
        screen.set_scrollback(0);
        let now: Vec<String> = screen.rows(0, cols).collect();
        (back, now)
    }

    /// The screen and up to `lines` of scrollback above it, cleaned by
    /// `derm_core::project::screen::clean`.
    pub(crate) fn text(&mut self, lines: Option<u32>) -> Clean {
        let (back, now) = self.rows(lines.unwrap_or(0));
        let mut all = back;
        all.extend(now);
        screen::clean(&all.join("\n"))
    }

    /// What `screen.put` sends: the screen and up to `SCROLLBACK_ROWS` of
    /// scrollback, cleaned and cut.
    pub(crate) fn render(&mut self) -> Rendered {
        let (rows, cols) = self.size();
        let c = self.text(Some(MAX_READ_LINES));
        let lines = c.text.split('\n').count();
        Rendered {
            rows,
            cols,
            scrollback_lines: u32::try_from(lines.saturating_sub(usize::from(rows)))
                .unwrap_or(u32::MAX),
            text: c.text,
            truncated: c.truncated,
        }
    }
}
