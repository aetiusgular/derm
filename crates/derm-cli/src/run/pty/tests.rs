//! Lane PD's tests: the reader on its own (every OS), then the pty session
//! with a pty of the test's own standing in for the person's terminal, and
//! `screen.put` against the real daemon (Unix).

use super::put::Publisher;
use super::*;
use derm_core::project::screen::MAX_TEXT_BYTES;

fn lines_of(r: &mut Reader, n: Option<u32>) -> Vec<String> {
    r.text(n).text.split('\n').map(str::to_string).collect()
}

#[test]
fn rows_are_joined_one_per_terminal_row_even_when_a_line_wraps() {
    let mut r = Reader::new(3, 10);
    r.feed(b"abcdefghijKLM");
    assert_eq!(lines_of(&mut r, None), ["abcdefghij", "KLM", ""]);
}

#[test]
fn scrollback_comes_above_the_screen_up_to_what_a_read_asks() {
    let mut r = Reader::new(24, 80);
    for n in 0..3000 {
        r.feed(format!("line {n}\r\n").as_bytes());
    }
    // The screen: lines 2977 to 2999 and the empty row under the cursor.
    let screen = lines_of(&mut r, None);
    assert_eq!(screen.len(), 24);
    assert_eq!(screen[0], "line 2977");
    assert_eq!(screen[22], "line 2999");
    let five = lines_of(&mut r, Some(5));
    assert_eq!(five.len(), 29);
    assert_eq!(five[0], "line 2972");
    assert_eq!(five[5], "line 2977");
    // Kept: SCROLLBACK_ROWS above the screen, the oldest dropped.
    let all = lines_of(&mut r, Some(MAX_READ_LINES));
    assert_eq!(all.len(), SCROLLBACK_ROWS + 24);
    assert_eq!(all[0], "line 977");
    // More than a read may ask is a read of the most.
    assert_eq!(lines_of(&mut r, Some(u32::MAX)), all);
    let put = r.render();
    assert_eq!((put.rows, put.cols), (24, 80));
    assert_eq!(put.scrollback_lines as usize, SCROLLBACK_ROWS);
    assert!(!put.truncated);
    // Reading scrollback leaves the live screen where it was.
    assert_eq!(lines_of(&mut r, None), screen);
    r.feed(b"next");
    assert_eq!(lines_of(&mut r, None)[23], "next");
}

#[test]
fn the_alternate_screen_has_no_scrollback_and_the_main_one_comes_back() {
    let mut r = Reader::new(4, 20);
    for n in 0..10 {
        r.feed(format!("main {n}\r\n").as_bytes());
    }
    r.feed(b"\x1b[?1049h\x1b[Halt view");
    let t = r.text(Some(100)).text;
    assert!(t.contains("alt view") && !t.contains("main"), "{t:?}");
    assert_eq!(t.split('\n').count(), 4);
    r.feed(b"\x1b[?1049l");
    let t = r.text(Some(100)).text;
    assert!(t.contains("main 9") && !t.contains("alt view"), "{t:?}");
}

#[test]
fn a_render_too_big_for_one_put_is_cut_from_the_top_and_keeps_the_screen() {
    let mut r = Reader::new(10, 500);
    for n in 0..2600 {
        r.feed(format!("{n:04}{}\r\n", "x".repeat(495)).as_bytes());
    }
    let put = r.render();
    assert!(put.truncated);
    assert!(put.text.len() <= MAX_TEXT_BYTES, "{}", put.text.len());
    assert!((put.scrollback_lines as usize) < SCROLLBACK_ROWS);
    let last: Vec<&str> = put.text.split('\n').collect();
    assert_eq!(last.len(), put.scrollback_lines as usize + 10);
    assert!(
        last[last.len() - 2].starts_with("2599"),
        "{:?}",
        &last[last.len() - 2][..8]
    );
}

#[test]
fn sizes_are_kept_inside_what_the_reader_renders() {
    assert_eq!(Reader::new(0, 0).size(), (DEFAULT_ROWS, DEFAULT_COLS));
    assert_eq!(Reader::new(u16::MAX, u16::MAX).size(), (MAX_ROWS, MAX_COLS));
    let mut r = Reader::new(24, 80);
    r.resize(30, 100);
    assert_eq!(r.size(), (30, 100));
    r.resize(0, 7);
    assert_eq!(r.size(), (DEFAULT_ROWS, 7));
}

#[test]
fn the_reader_answers_no_query_and_keeps_no_clipboard() {
    // vt100 has no writer: a reader is a sink. Its text keeps only what a
    // terminal shows (the corpus test covers the rest).
    let mut r = Reader::new(4, 40);
    r.feed(b"\x1b[6n\x1b[c\x1bP$qm\x1b\\\x1b]52;c;?\x07\x1b]52;c;ZXZpbA==\x07shown");
    assert_eq!(lines_of(&mut r, None)[0], "shown");
}

/// MS-5: what the reader resets, read from the harness's bytes alone.
#[test]
fn ms_5_the_reset_covers_each_mode_left_set_and_nothing_else() {
    // Nothing set, or everything set and cleared again: nothing to write.
    let mut r = Reader::new(24, 80);
    assert_eq!(r.reset_seen_modes(), "");
    r.feed(b"\x1b[?1h\x1b=\x1b[?2004h\x1b[?1002h\x1b[?1006h\x1b[5 q\x1b[?25l\x1b[?1004h\x1b[>1u");
    r.feed(b"\x1b[?1l\x1b>\x1b[?2004l\x1b[?1002l\x1b[?1006l\x1b[0 q\x1b[?25h\x1b[?1004l\x1b[<u");
    assert_eq!(r.reset_seen_modes(), "");

    // Each of vt100's modes, from its own input-mode diff.
    let mut r = Reader::new(24, 80);
    r.feed(b"\x1b[?1h\x1b=\x1b[?1003h\x1b[?1006h\x1b[2 q");
    let out = r.reset_seen_modes();
    for seq in [
        "\x1b>",
        "\x1b[?1l",
        "\x1b[?1003l",
        "\x1b[?1006l",
        "\x1b[0 q",
    ] {
        assert!(out.contains(seq), "{seq:?} not in {out:?}");
    }
    assert!(
        !out.contains("\x1b[?1049l") && !out.contains("\x1b[?25h"),
        "{out:?}"
    );
}

/// MS-5's corner cases: a mode set in a list with others, a sequence split
/// across two reads, more pops than pushes, more pushes than kitty keeps.
#[test]
fn ms_5_focus_in_a_list_split_reads_and_kitty_counts_are_read_right() {
    let mut r = Reader::new(24, 80);
    r.feed(b"\x1b[?2004;1004h");
    assert_eq!(r.reset_seen_modes(), "\x1b[?1004l\x1b[?2004l");
    r.feed(b"\x1b[?10");
    r.feed(b"04l");
    assert_eq!(r.reset_seen_modes(), "\x1b[?2004l");

    let mut r = Reader::new(24, 80);
    r.feed(b"\x1b[>1u\x1b[>1u\x1b[<5u");
    assert_eq!(r.reset_seen_modes(), "");
    for _ in 0..12 {
        r.feed(b"\x1b[>1u");
    }
    assert_eq!(r.reset_seen_modes(), "\x1b[<8u");
    r.feed(b"\x1b[<3u");
    assert_eq!(r.reset_seen_modes(), "\x1b[<5u");

    // A push left on an alternate screen the harness already left is not
    // popped (that would mean entering it again); one on the main screen is.
    let mut r = Reader::new(24, 80);
    r.feed(b"\x1b[?1049h\x1b[>1u\x1b[?1049l\x1b[>1u");
    assert_eq!(r.reset_seen_modes(), "\x1b[<1u");
}

#[test]
fn the_put_line_is_the_daemons_own_screen_put() {
    let r = Rendered {
        rows: 24,
        cols: 80,
        text: "$ cargo test\nok".into(),
        scrollback_lines: 0,
        truncated: false,
    };
    let line = put::line("c-a1", &r, 1795250000000);
    // The fixture's line (contracts/fixtures/project/exchange.jsonl, line 7).
    let want: serde_json::Value = serde_json::from_str(
        r#"{"op": "screen.put", "chat": "c-a1", "rows": 24, "cols": 80, "text": "$ cargo test\nok", "scrollbackLines": 0, "at": 1795250000000}"#,
    )
    .unwrap();
    assert_eq!(line, want);
    let parsed: derm_daemon::protocol::Request = serde_json::from_value(line).unwrap();
    assert!(matches!(
        parsed,
        derm_daemon::protocol::Request::ScreenPut(_)
    ));
}

#[test]
fn a_publisher_with_no_daemon_counts_failures_and_finishes() {
    let p = Publisher::start(
        std::env::temp_dir().join(format!("pd-none-{}/daemon.sock", std::process::id())),
        "0".repeat(64),
        "c-none".into(),
    );
    for n in 0..3 {
        p.offer(Rendered {
            rows: 1,
            cols: 1,
            text: n.to_string(),
            scrollback_lines: 0,
            truncated: false,
        });
    }
    let t = std::time::Instant::now();
    let s = p.finish(std::time::Duration::from_secs(10));
    assert!(t.elapsed() < std::time::Duration::from_secs(10));
    assert_eq!(s.sent, 0);
    assert!(s.failed >= 1, "{s:?}");
    assert!(s.failed + s.replaced >= 1);
    // The daemon's token is never in what the publisher reports.
    let why = s.last_error.unwrap_or_default();
    assert!(!why.contains(&"0".repeat(64)), "{why}");
}

#[cfg(unix)]
mod session_tests {
    use super::super::put::Publisher;
    use super::super::session::{self, open_pty, Terminal};
    use super::super::Reader;
    use crate::run::plan::Plan;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    /// Signal handlers are the process's: one session at a time.
    static ONE: Mutex<()> = Mutex::new(());

    /// A pty of the test's own as the person's terminal: the test types on
    /// its master and reads what the person would see there.
    struct Person {
        master: OwnedFd,
        slave: OwnedFd,
        seen: Arc<Mutex<Vec<u8>>>,
    }

    fn winsize(rows: u16, cols: u16) -> libc::winsize {
        libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }
    }

    impl Person {
        fn new() -> Person {
            let (master, slave) = open_pty().unwrap();
            // SAFETY: TIOCSWINSZ with a live winsize on our own pty.
            unsafe {
                libc::ioctl(slave.as_raw_fd(), libc::TIOCSWINSZ, &winsize(24, 80));
            }
            let seen = Arc::new(Mutex::new(Vec::new()));
            let theirs = seen.clone();
            let reading = master.try_clone().unwrap();
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    // SAFETY: read into a live buffer from our own descriptor.
                    let n = unsafe {
                        libc::read(reading.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len())
                    };
                    if n <= 0 {
                        if n < 0
                            && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
                        {
                            continue;
                        }
                        return;
                    }
                    theirs.lock().unwrap().extend_from_slice(&buf[..n as usize]);
                }
            });
            Person {
                master,
                slave,
                seen,
            }
        }

        fn terminal(&self) -> Terminal {
            Terminal {
                input: self.slave.as_raw_fd(),
                output: self.slave.as_raw_fd(),
            }
        }

        fn typed(&self, keys: &[u8]) {
            // SAFETY: write from a live buffer to our own descriptor.
            let n =
                unsafe { libc::write(self.master.as_raw_fd(), keys.as_ptr().cast(), keys.len()) };
            assert_eq!(n as usize, keys.len());
        }

        fn seen(&self) -> String {
            String::from_utf8_lossy(&self.seen.lock().unwrap()).into_owned()
        }

        fn wait_for(&self, needle: &str) {
            let t = Instant::now();
            while !self.seen().contains(needle) {
                assert!(
                    t.elapsed() < Duration::from_secs(10),
                    "{needle:?} not seen in {:?}",
                    self.seen()
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        fn termios(&self) -> libc::termios {
            // SAFETY: tcgetattr into a zeroed termios on our own pty.
            unsafe {
                let mut t: libc::termios = std::mem::zeroed();
                assert_eq!(libc::tcgetattr(self.slave.as_raw_fd(), &mut t), 0);
                t
            }
        }
    }

    fn sh(script: &str) -> Plan {
        Plan {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), script.into()],
            ..Plan::default()
        }
    }

    fn cwd() -> String {
        std::env::temp_dir().display().to_string()
    }

    /// Starts `script` under a session on `p` and waits for it on another
    /// thread.
    fn run(
        p: &Person,
        script: &str,
        publisher: Option<Publisher>,
    ) -> std::thread::JoinHandle<(
        std::process::ExitStatus,
        session::Session,
        Option<Publisher>,
    )> {
        let mut s = session::spawn(&sh(script), &cwd(), p.terminal()).unwrap();
        std::thread::spawn(move || {
            let st = s.wait(publisher.as_ref()).unwrap();
            (st, s, publisher)
        })
    }

    fn kill_self(sig: libc::c_int) {
        // SAFETY: a process-directed signal to this test process; the
        // session's handler is installed and catches it.
        unsafe {
            libc::kill(libc::getpid(), sig);
        }
    }

    /// The processor time this thread has used.
    fn cpu() -> Duration {
        // SAFETY: clock_gettime into a zeroed timespec.
        unsafe {
            let mut t: libc::timespec = std::mem::zeroed();
            assert_eq!(
                libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t),
                0
            );
            Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
        }
    }

    /// poll(2) answers POLLNVAL at once, each time, for a descriptor that is
    /// not open: the wait took a whole core until the harness ended.
    #[test]
    fn a_closed_input_leaves_derm_waiting_and_not_spinning() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let p = Person::new();
        let term = Terminal {
            // Never open: past every limit on descriptors.
            input: i32::MAX,
            output: p.slave.as_raw_fd(),
        };
        let mut s = session::spawn(&sh("sleep 1; echo end"), &cwd(), term).unwrap();
        let before = cpu();
        assert!(s.wait(None).unwrap().success());
        let used = cpu() - before;
        p.wait_for("end");
        assert!(used < Duration::from_millis(300), "{used:?} in one second");
    }

    /// The way the wait takes for a terminal poll(2) does not: keys, output, a
    /// signal and the end, as with poll; and a closed input ends the reading.
    #[test]
    fn a_session_waits_by_select_as_it_does_by_poll() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let p = Person::new();
        let script = "echo ready; read a; sleep 1; echo \"got $a\"; exit 7";
        let mut s = session::spawn(&sh(script), &cwd(), p.terminal()).unwrap();
        s.by_select = true;
        let h = std::thread::spawn(move || {
            let before = cpu();
            (s.wait(None).unwrap(), cpu() - before)
        });
        p.wait_for("ready");
        p.typed(b"hello\r");
        let (st, used) = h.join().unwrap();
        assert_eq!(st.code(), Some(7));
        assert!(used < Duration::from_millis(300), "{used:?} in one second");
        p.wait_for("got hello");

        // More keys than the pty holds at once: they wait for the harness.
        let p = Person::new();
        let script = "stty raw -echo; echo ready; head -c 60000 | wc -c; echo end";
        let mut s = session::spawn(&sh(script), &cwd(), p.terminal()).unwrap();
        s.by_select = true;
        let h = std::thread::spawn(move || s.wait(None).unwrap());
        p.wait_for("ready");
        for _ in 0..60 {
            p.typed(&[b'x'; 1000]);
        }
        assert!(h.join().unwrap().success());
        p.wait_for("60000");

        let p = Person::new();
        // SAFETY: a copy of our own descriptor, at 200 or above.
        let copy = unsafe { libc::fcntl(p.slave.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 200) };
        assert!(copy >= 200);
        let term = Terminal {
            input: copy,
            output: p.slave.as_raw_fd(),
        };
        let mut s = session::spawn(&sh("sleep 1; echo end"), &cwd(), term).unwrap();
        s.by_select = true;
        // SAFETY: ours, and nothing else opens one that high.
        unsafe { libc::close(copy) };
        let before = cpu();
        assert!(s.wait(None).unwrap().success());
        let used = cpu() - before;
        assert!(used < Duration::from_millis(300), "{used:?} in one second");
        p.wait_for("end");
    }

    /// `derm run < /dev/tty`: macOS's poll(2) answers POLLNVAL for /dev/tty,
    /// so no key reached the harness. Runs again in a process whose
    /// controlling terminal is the test's pty.
    #[test]
    fn keys_from_dev_tty_reach_the_harness() {
        use std::os::unix::process::CommandExt;
        const AGAIN: &str = "DERM_PTY_DEV_TTY_AGAIN";
        if std::env::var_os(AGAIN).is_some() {
            let tty = std::fs::File::open("/dev/tty").unwrap();
            let term = Terminal {
                input: tty.as_raw_fd(),
                output: libc::STDOUT_FILENO,
            };
            let script = "echo ready; read a; sleep 1; echo \"got $a\"";
            let mut s = session::spawn(&sh(script), &cwd(), term).unwrap();
            let before = cpu();
            assert!(s.wait(None).unwrap().success());
            let used = cpu() - before;
            assert!(used < Duration::from_millis(300), "{used:?} in one second");
            println!("quiet");
            return;
        }
        struct Ended(std::process::Child);
        impl Drop for Ended {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let p = Person::new();
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        c.args([
            "--exact",
            "run::pty::tests::session_tests::keys_from_dev_tty_reach_the_harness",
            "--nocapture",
        ])
        .env(AGAIN, "1")
        .stdin(p.slave.try_clone().unwrap())
        .stdout(p.slave.try_clone().unwrap())
        .stderr(p.slave.try_clone().unwrap());
        // SAFETY: setsid and ioctl are async-signal-safe; the child's fd 0
        // is the pty by now.
        unsafe {
            c.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut c = Ended(c.spawn().unwrap());
        p.wait_for("ready");
        p.typed(b"hello\r");
        p.wait_for("got hello");
        p.wait_for("quiet");
        assert!(c.0.wait().unwrap().success(), "{}", p.seen());
    }

    #[test]
    fn output_reaches_the_person_unchanged_and_the_reader_renders_it() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let p = Person::new();
        let (st, mut s, _) = run(&p, r"printf 'a\033[31mb\033[0m\n'", None)
            .join()
            .unwrap();
        assert!(st.success());
        p.wait_for("\r\n");
        // ONLCR on the harness's own pty (the person's settings, copied)
        // made the \r; the person's side, raw, passed it as it came.
        assert!(p.seen().contains("a\x1b[31mb\x1b[0m\r\n"), "{:?}", p.seen());
        assert_eq!(s.reader().text(None).text.split('\n').next(), Some("ab"));
    }

    #[test]
    fn the_harness_has_its_own_terminal_and_the_persons_is_raw_then_given_back() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let p = Person::new();
        let before = p.termios();
        let h = run(
            &p,
            "test -t 0 && test -t 1 && echo TTY; echo hi > /dev/tty && echo CTTY; \
             stty raw -echo; stty -a | grep -q -- -icanon && echo RAWOK; echo ready; sleep 1",
            None,
        );
        p.wait_for("ready");
        let during = p.termios();
        assert_eq!(during.c_lflag & (libc::ICANON | libc::ECHO | libc::ISIG), 0);
        assert_eq!(during.c_oflag & libc::OPOST, 0);
        let (st, _, _) = h.join().unwrap();
        assert!(st.success());
        let seen = p.seen();
        for want in ["TTY", "CTTY", "RAWOK"] {
            assert!(seen.contains(want), "{want} not in {seen:?}");
        }
        let after = p.termios();
        // PENDIN is the kernel's state, not a setting: XNU sets it whenever
        // a tcsetattr turns ICANON back on ("retype pending input",
        // `bsd/sys/termios.h:259`; `bsd/kern/tty.c:1358-1361` and `1391`,
        // apple-oss-distributions/xnu `main`), as derm's restore does; CI's
        // macOS job showed 0x20000000 there and nothing else changed.
        let settings =
            |t: &libc::termios| (t.c_iflag, t.c_oflag, t.c_lflag & !libc::PENDIN, t.c_cflag);
        assert_eq!(settings(&after), settings(&before));
    }

    const COUNT_INTS: &str = "n=0; trap 'n=$((n+1)); echo GOT$n' INT; echo ready; i=0; \
         while [ $i -lt 30 ]; do sleep 0.05; i=$((i+1)); done; echo done$n";

    #[test]
    fn a_typed_ctrl_c_reaches_the_harness_once() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let p = Person::new();
        let h = run(&p, COUNT_INTS, None);
        p.wait_for("ready");
        p.typed(b"\x03");
        let (st, _, _) = h.join().unwrap();
        assert!(st.success());
        // The person's side is read on another thread: wait for the end.
        p.wait_for("done1");
        assert!(!p.seen().contains("GOT2"), "{:?}", p.seen());
    }

    #[test]
    fn sigint_sigterm_and_sighup_sent_to_derm_reach_the_harness() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let p = Person::new();
        let h = run(&p, COUNT_INTS, None);
        p.wait_for("ready");
        kill_self(libc::SIGINT);
        let (st, _, _) = h.join().unwrap();
        assert!(st.success());
        p.wait_for("done1");
        assert!(!p.seen().contains("GOT2"), "{:?}", p.seen());

        let p = Person::new();
        let h = run(
            &p,
            "trap 'echo TERMED; exit 7' TERM; echo ready; while :; do sleep 0.05; done",
            None,
        );
        p.wait_for("ready");
        kill_self(libc::SIGTERM);
        let (st, _, _) = h.join().unwrap();
        assert_eq!(st.code(), Some(7));
        p.wait_for("TERMED");

        let p = Person::new();
        let h = run(
            &p,
            "trap 'echo HUNG; exit 8' HUP; echo ready; while :; do sleep 0.05; done",
            None,
        );
        p.wait_for("ready");
        kill_self(libc::SIGHUP);
        let (st, _, _) = h.join().unwrap();
        assert_eq!(st.code(), Some(8));
        p.wait_for("HUNG");
    }

    #[test]
    fn a_resize_reaches_the_harness_and_the_reader() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let p = Person::new();
        let h = run(
            &p,
            "stty size; echo ready; read x; stty size; echo end",
            None,
        );
        p.wait_for("ready");
        assert!(p.seen().contains("24 80"), "{:?}", p.seen());
        // SAFETY: TIOCSWINSZ with a live winsize on our own pty.
        unsafe {
            libc::ioctl(p.slave.as_raw_fd(), libc::TIOCSWINSZ, &winsize(40, 100));
        }
        kill_self(libc::SIGWINCH);
        std::thread::sleep(Duration::from_millis(300));
        p.typed(b"\r");
        let (st, mut s, _) = h.join().unwrap();
        assert!(st.success());
        p.wait_for("40 100");
        assert_eq!(s.reader().size(), (40, 100));
    }

    #[test]
    fn nothing_from_derm_reaches_the_harness_input() {
        // P-C5: the harness asks its terminal four questions; the person's
        // terminal here (the test) never answers, so anything the harness
        // reads would have come from derm.
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let p = Person::new();
        let (st, mut s, _) = run(
            &p,
            r"printf '\033[6n\033[c\033P$qm\033\\\033]52;c;?\007'; sleep 0.3; \
              stty -icanon -echo min 0 time 5; printf X; od -An -c | tr -d ' \n'; echo YEND",
            None,
        )
        .join()
        .unwrap();
        assert!(st.success());
        let t = s.reader().text(None).text;
        assert!(t.contains("XYEND"), "{t:?}");
    }

    #[test]
    fn exit_codes_and_signals_pass_through() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        use std::os::unix::process::ExitStatusExt;
        let p = Person::new();
        let (st, _, _) = run(&p, "exit 5", None).join().unwrap();
        assert_eq!(st.code(), Some(5));
        let (st, _, _) = run(&p, "kill -9 $$", None).join().unwrap();
        assert_eq!(st.signal(), Some(9));
    }

    /// What the person's terminal got after the harness's last bytes.
    fn after(seen: &str, last: &str) -> String {
        let at = seen.rfind(last).expect("the harness's output") + last.len();
        seen[at..].to_string()
    }

    /// Waits up to 2 s for `want` after `last` (the reader thread may still
    /// be copying), and returns what came after `last`.
    fn tail_with(p: &Person, last: &str, want: &str) -> String {
        p.wait_for(last);
        let t = Instant::now();
        while !after(&p.seen(), last).contains(want) && t.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(10));
        }
        after(&p.seen(), last)
    }

    /// MS-5 (F-4 (a), kept by (b)): a harness killed by a signal leaves the modes it set
    /// on the person's terminal. derm writes the resets for what it saw
    /// set, and only those: kitty's key flags pushed on the alternate screen
    /// popped there, focus reporting off, vt100's own input-mode diff
    /// (bracketed paste, mouse), the cursor shown, the alternate screen
    /// left, in that order.
    #[test]
    fn ms_5_a_harness_killed_by_a_signal_leaves_the_terminal_as_it_found_it() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        use std::os::unix::process::ExitStatusExt;
        let p = Person::new();
        let (st, _, _) = run(
            &p,
            r"printf '\033[?1049h\033[?2004h\033[?1000h\033[>1u\033[?25l\033[?1004hMS5END'; kill -9 $$",
            None,
        )
        .join()
        .unwrap();
        assert_eq!(st.signal(), Some(9));
        let tail = tail_with(&p, "MS5END", "\x1b[?1049l");
        let order = [
            "\x1b[<1u",
            "\x1b[?1004l",
            "\x1b[?2004l",
            "\x1b[?1000l",
            "\x1b[?25h",
            "\x1b[?1049l",
        ];
        let mut from = 0;
        for seq in order {
            let at = tail[from..]
                .find(seq)
                .unwrap_or_else(|| panic!("{seq:?} not written after the harness died: {tail:?}"));
            from += at + seq.len();
        }
    }

    /// MS-5: modes the harness set and cleared itself get no reset: derm
    /// writes nothing the terminal did not have. A kitty push on the main
    /// screen is popped after the alternate screen is left, one on the
    /// alternate screen before (kitty keeps one stack per screen).
    #[test]
    fn ms_5_only_modes_still_set_are_reset_and_each_screens_key_flags_on_that_screen() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let p = Person::new();
        let _ = run(
            &p,
            r"printf '\033[?2004h\033[?2004l\033[?1004h\033[?1004lCLEANEND'; kill -9 $$",
            None,
        )
        .join()
        .unwrap();
        p.wait_for("CLEANEND");
        std::thread::sleep(Duration::from_millis(200));
        let tail = after(&p.seen(), "CLEANEND");
        assert!(
            !tail.contains('\x1b'),
            "a reset for a mode not set: {tail:?}"
        );

        let p = Person::new();
        let _ = run(
            &p,
            r"printf '\033[>1u\033[>3u\033[?1049h\033[>1uMAINEND'; kill -9 $$",
            None,
        )
        .join()
        .unwrap();
        let tail = tail_with(&p, "MAINEND", "\x1b[<2u");
        let alt_pop = tail.find("\x1b[<1u").unwrap_or_else(|| panic!("{tail:?}"));
        let leave = tail
            .find("\x1b[?1049l")
            .unwrap_or_else(|| panic!("{tail:?}"));
        let main_pop = tail.find("\x1b[<2u").unwrap_or_else(|| panic!("{tail:?}"));
        assert!(alt_pop < leave && leave < main_pop, "{tail:?}");
    }

    /// MS-5, F-4 (b) (review condition C-1): a harness that cleaned up the
    /// modes it set and then exited gets nothing, at a clean exit and at a
    /// non-zero one: the reset on every exit writes nothing the terminal
    /// did not have. Replaces fix round 1's (R-2)
    /// `ms_5_a_harness_that_exits_on_its_own_gets_no_reset`, whose 128 and
    /// 193 now get the reset (`ms_5_any_exit_that_leaves_a_mode_set_*`).
    #[test]
    fn ms_5_an_exit_that_cleaned_up_gets_nothing() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        for code in [0, 1] {
            let p = Person::new();
            let script = format!(
                r"printf '\033[?2004h\033[?2004l\033[?1049h\033[?1049l\033[?1004h\033[?1004l\033[>1u\033[<u\033[?25l\033[?25hOWNEND'; exit {code}"
            );
            let (st, _, _) = run(&p, &script, None).join().unwrap();
            assert_eq!(st.code(), Some(code));
            p.wait_for("OWNEND");
            std::thread::sleep(Duration::from_millis(200));
            let tail = after(&p.seen(), "OWNEND");
            assert!(
                !tail.contains('\x1b'),
                "exit {code}: a reset for a mode not left set: {tail:?}"
            );
        }
    }

    /// MS-5, the driver's call F-4 (b), 6 Dec 2026: a harness that leaves a
    /// mode set gets the reset on any exit, not only a signal death. The
    /// codes span both sides of the old 129 to 192 range (0, 1, a Rust
    /// panic's 101, 128, 193, 255).
    #[test]
    fn ms_5_any_exit_that_leaves_a_mode_set_gets_the_reset() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        for code in [0, 1, 101, 128, 193, 255] {
            let p = Person::new();
            let script = format!(r"printf '\033[?2004h\033[?1049hOWNEND'; exit {code}");
            let (st, _, _) = run(&p, &script, None).join().unwrap();
            assert_eq!(st.code(), Some(code));
            let tail = tail_with(&p, "OWNEND", "\x1b[?1049l");
            let paste = tail
                .find("\x1b[?2004l")
                .unwrap_or_else(|| panic!("exit {code}: no ?2004l: {tail:?}"));
            let leave = tail
                .find("\x1b[?1049l")
                .unwrap_or_else(|| panic!("exit {code}: no ?1049l: {tail:?}"));
            assert!(paste < leave, "exit {code}: {tail:?}");
        }
    }

    /// MS-5 under srt (case 354): a stand-in for srt 0.0.81's exit mapping,
    /// copied from its source, not the real srt (rules 9.12; the real srt on
    /// the Mac is Not verified in `auto_A3_f4b.md`). npm
    /// `@anthropic-ai/sandbox-runtime@0.0.81`, `dist/cli.js:493-500`: a
    /// child killed by SIGINT or SIGTERM makes srt `process.exit(0)`; any
    /// other signal, SIGKILL included, prints "Process killed by signal"
    /// and `process.exit(1)`; a plain code passes through (`:502`). Here the
    /// inner sh is the harness and the outer script maps its 128 + n the
    /// same way, so derm sees 0 or 1 for a signal death.
    #[test]
    fn ms_5_srt_s_exit_for_a_signal_death_gets_the_reset() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        const SRT: &str = r#"s=$?; if [ $s -eq 130 ] || [ $s -eq 143 ]; then exit 0; elif [ $s -gt 128 ]; then exit 1; else exit $s; fi"#;
        for (harness, code, resets) in [
            (
                r#"sh -c 'printf "\033[?2004h\033[?1000hSRTEND"; kill -TERM $$'"#,
                0,
                &["\x1b[?2004l", "\x1b[?1000l"][..],
            ),
            (
                r#"sh -c 'printf "\033[?2004hSRTEND"; kill -9 $$'"#,
                1,
                &["\x1b[?2004l"][..],
            ),
        ] {
            let p = Person::new();
            let script = format!("{harness}; {SRT}");
            let (st, _, _) = run(&p, &script, None).join().unwrap();
            assert_eq!(st.code(), Some(code));
            let last = resets[resets.len() - 1];
            let tail = tail_with(&p, "SRTEND", last);
            for seq in resets {
                assert!(tail.contains(seq), "srt exit {code}: no {seq:?}: {tail:?}");
            }
        }
    }

    /// MS-5 through a wrapper: bubblewrap 0.11.1 reports a child killed by
    /// signal n as exit 128 + n (`bubblewrap.c` `propagate_exit_status`),
    /// as sh does, so derm sees a code, not a signal. The resets are
    /// written for that too.
    #[test]
    fn ms_5_a_wrapper_that_reports_the_signal_as_128_plus_n_gets_the_resets() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let p = Person::new();
        let (st, _, _) = run(
            &p,
            r#"sh -c 'printf "\033[?2004hWRAPEND"; kill -9 $$'; exit $?"#,
            None,
        )
        .join()
        .unwrap();
        assert_eq!(st.code(), Some(137));
        let tail = tail_with(&p, "WRAPEND", "\x1b[?2004l");
        assert!(tail.contains("\x1b[?2004l"), "{tail:?}");
    }

    #[test]
    fn a_process_left_holding_the_pty_does_not_hold_derm() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let p = Person::new();
        let t = Instant::now();
        let (st, _, _) = run(&p, "(sleep 5; echo late) & echo bye", None)
            .join()
            .unwrap();
        assert!(st.success());
        assert!(
            t.elapsed() < session::DRAIN_MAX + Duration::from_secs(2),
            "{:?}",
            t.elapsed()
        );
        p.wait_for("bye");
    }

    #[test]
    fn a_harness_that_cannot_start_leaves_the_terminal_and_handlers_as_they_were() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let p = Person::new();
        let before = p.termios();
        let plan = Plan {
            program: "/nonexistent/derm-pd-harness".into(),
            ..Plan::default()
        };
        assert!(session::spawn(&plan, &cwd(), p.terminal()).is_err());
        let after = p.termios();
        assert_eq!(after.c_lflag, before.c_lflag);
        // SAFETY: sigaction read-only query into a zeroed struct.
        let cur = unsafe {
            let mut cur: libc::sigaction = std::mem::zeroed();
            libc::sigaction(libc::SIGWINCH, std::ptr::null(), &mut cur);
            cur
        };
        assert_eq!(cur.sa_sigaction, libc::SIG_DFL);
    }

    #[test]
    fn usable_refuses_pipes() {
        assert!(session::usable(true).is_err());
    }

    /// Case 112: `screen.put` against lane B's real daemon, started in this
    /// test process on a temporary socket, as `watch/live_tests.rs` does.
    /// Until lane PE builds the screens the daemon answers `not built`; the
    /// line still had to parse as the daemon's own op to get that far.
    #[test]
    fn screens_reach_the_real_daemon_with_its_token() {
        use std::os::unix::fs::PermissionsExt;
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        const TOKEN: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let root = std::env::temp_dir().join(format!(
            "pd-{}-{}",
            std::process::id(),
            &derm_core::token::mint().unwrap()[..8]
        ));
        std::fs::create_dir_all(&root).unwrap();
        let data = root.join("data");
        let log: &'static derm_daemon::activity::store::ActivityLog = Box::leak(Box::new(
            derm_daemon::activity::store::ActivityLog::start(data.join("activity")),
        ));
        let daemon = derm_daemon::daemon::Daemon::new(TOKEN, log, &data, false).unwrap();
        let socket = root.join("run/derm/daemon.sock");
        let listener = derm_daemon::socket::bind(&socket).unwrap();
        let tok = socket.parent().unwrap().join("daemon.token");
        std::fs::write(&tok, format!("{TOKEN}\n")).unwrap();
        std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o600)).unwrap();
        let serving = daemon.clone();
        std::thread::spawn(move || derm_daemon::socket::serve(listener, serving));

        // Since P integration the daemon is lane PE's: a screen is taken for
        // a running chat only, so the chat is minted first, as derm run does.
        let (mut c, _) =
            derm_audit_linux::client::Client::connect(&socket, TOKEN, "pd test").unwrap();
        c.mint("c-pd1", "pi").unwrap();
        let p = Person::new();
        let publisher = Publisher::start(socket.clone(), TOKEN.into(), "c-pd1".into());
        let (st, _, publisher) = run(&p, "echo hello pd", Some(publisher)).join().unwrap();
        assert!(st.success());
        let stats = publisher.unwrap().finish(Duration::from_secs(10));
        assert_eq!(stats.failed, 0, "{stats:?}");
        assert_eq!(stats.refused, 0, "{stats:?}");
        assert!(stats.sent >= 1, "{stats:?}");
        // And a chat the daemon does not know is refused, never kept.
        let stray = Publisher::start(socket.clone(), TOKEN.into(), "c-pd-none".into());
        let (_, _, stray) = run(&p, "echo stray", Some(stray)).join().unwrap();
        let stats = stray.unwrap().finish(Duration::from_secs(10));
        assert_eq!(stats.sent, 0, "{stats:?}");
        assert!(
            stats
                .last_error
                .as_deref()
                .unwrap_or("")
                .contains("no running chat"),
            "{stats:?}"
        );
        drop(daemon);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// End to end with real full-screen programs (rules 9.13): vim on the
    /// alternate screen, and Claude Code's TUI with a scratch HOME and a
    /// fake key (its first screen; nothing reaches Anthropic, the proxy
    /// refuses). Needs `vim` and `claude` on PATH, so run by hand:
    /// `cargo test -p derm-cli --bin derm -- --ignored pd_e2e`.
    #[test]
    #[ignore = "needs vim and Claude Code on PATH; run by hand"]
    fn pd_e2e_vim_and_claude_codes_tui_render_with_no_control_bytes() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("pd-e2e-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("note.txt"),
            "first line of the note\nsecond line\n",
        )
        .unwrap();
        let p = Person::new();
        let plan = Plan {
            program: "vim".into(),
            env_set: vec![("TERM".into(), "xterm-256color".into())],
            args: ["-u", "NONE", "-N", "-n", "note.txt"]
                .map(String::from)
                .to_vec(),
            ..Plan::default()
        };
        let mut s = session::spawn(&plan, &dir.display().to_string(), p.terminal()).unwrap();
        let h = std::thread::spawn(move || {
            let st = s.wait(None).unwrap();
            (st, s)
        });
        std::thread::sleep(Duration::from_millis(1500));
        // What the person sees now, through a reader fed the same bytes.
        let mid = {
            let mut r = Reader::new(24, 80);
            r.feed(&p.seen.lock().unwrap());
            r.text(None).text
        };
        assert!(mid.contains("first line of the note"), "{mid:?}");
        assert!(
            !mid.chars().any(derm_core::project::screen::removes),
            "{mid:?}"
        );
        p.typed(b"\x1b:q!\r");
        let (st, mut s) = h.join().unwrap();
        assert!(st.success());
        assert!(
            p.seen().contains("\x1b[?1049h"),
            "vim used the alternate screen"
        );
        let t = s.reader().text(Some(50)).text;
        assert!(!t.chars().any(derm_core::project::screen::removes), "{t:?}");

        let home = dir.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let p = Person::new();
        let plan = Plan {
            program: "claude".into(),
            args: vec![],
            env_set: vec![
                ("HOME".into(), home.display().to_string()),
                (
                    "ANTHROPIC_API_KEY".into(),
                    "sk-ant-api03-FAKE-pd-e2e".into(),
                ),
                ("DISABLE_AUTOUPDATER".into(), "1".into()),
                ("TERM".into(), "xterm-256color".into()),
            ],
            env_remove: [
                "ANTHROPIC_AUTH_TOKEN",
                "CLAUDE_CODE_OAUTH_TOKEN",
                "ANTHROPIC_BASE_URL",
            ]
            .map(String::from)
            .to_vec(),
            ..Plan::default()
        };
        let mut s = session::spawn(&plan, &dir.display().to_string(), p.terminal()).unwrap();
        let h = std::thread::spawn(move || {
            let st = s.wait(None).unwrap();
            (st, s)
        });
        std::thread::sleep(Duration::from_secs(8));
        let shown = {
            let mut r = Reader::new(24, 80);
            r.feed(&p.seen.lock().unwrap());
            r.render().text
        };
        assert!(
            !shown.chars().any(derm_core::project::screen::removes),
            "{shown:?}"
        );
        for _ in 0..3 {
            p.typed(b"\x03");
            std::thread::sleep(Duration::from_millis(400));
        }
        let (_, mut s) = h.join().unwrap();
        let t = s.reader().render().text;
        eprintln!("PD-E2E claude, while it ran:\n{shown}\nPD-E2E claude, at the end:\n{t}");
        assert!(!t.chars().any(derm_core::project::screen::removes), "{t:?}");
        assert!(t.chars().any(char::is_alphanumeric), "{t:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// P2B-5 (P2 box test, medium): the harness's own suspend reaches the
    /// person's shell. An account chat's child is sudo, in its own session
    /// on derm's pty (`setsid` above), and sudo-rs 0.2.13 stops its own group
    /// when its command stops (`use_pty/parent.rs:74, 627-628`), so derm's
    /// child stops and derm, which waited for an exit only (`try_wait`), ran
    /// on with the person's terminal raw: the chat froze and `fg` went into
    /// it. derm now stops itself when its child stops, with the person's
    /// terminal given back, and continues the child when it is continued
    /// (util-linux `script`, `term-utils/script.c:656-664` at v2.41).
    #[test]
    fn p2b_5_a_child_that_stops_stops_derm_and_is_continued_with_it() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        session::hold_stops_for_test(true);
        let p = Person::new();
        let h = run(&p, "echo ready; kill -STOP $$; echo back", None);
        p.wait_for("ready");
        let t = Instant::now();
        while !p.seen().contains("back") && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let stops = session::stops_for_test();
        if !p.seen().contains("back") {
            // The old loop leaves the child stopped: continue it so the
            // session ends, then fail.
            let pid = std::process::Command::new("pgrep")
                .args(["-f", "kill -STOP"])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default();
            for l in pid.lines() {
                if let Ok(n) = l.trim().parse::<libc::pid_t>() {
                    // SAFETY: SIGCONT to a pid pgrep named.
                    unsafe {
                        libc::kill(n, libc::SIGCONT);
                    }
                }
            }
            let _ = h.join();
            session::hold_stops_for_test(false);
            panic!("the child stayed stopped; derm stopped {stops} times");
        }
        let (st, _, _) = h.join().unwrap();
        session::hold_stops_for_test(false);
        assert!(st.success());
        assert_eq!(stops, 1, "derm stops once for the child's stop");
    }
}
