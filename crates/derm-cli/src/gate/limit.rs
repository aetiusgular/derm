//! How long `derm hook` works on one call. An agent that waits for a gate
//! stops waiting some time, and several then let the call run
//! (`contracts/hook-dialects.md`, column "Fail switch"). So derm answers
//! before that, with a no, and its work ends.
//!
//! What counts is the processor time this process spends, not the time that
//! passes: a slow or busy machine denies nothing, and neither does a wait for
//! the person's answer. A thread cannot be stopped from outside, so where the
//! work does not come to its end the process ends ([`or_end`]).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::time::{Duration, Instant};

/// Processor time for one call. An ordinary call takes some milliseconds,
/// and a file of a megabyte some seconds. A debug build is about ten times
/// slower.
pub const WORK: Duration = Duration::from_secs(if cfg!(debug_assertions) { 200 } else { 20 });

/// Why the call is blocked.
pub const OVER: &str = "derm's gate did not get through this call in time, so it blocks the call";

/// How often the work so far is looked at.
const LOOK: Duration = Duration::from_millis(50);

/// The time since a call came in.
#[derive(Clone, Copy)]
pub struct Clock {
    spent: Duration,
    came: Instant,
    work: Duration,
    wait: Option<Duration>,
}

impl Clock {
    /// `work`: how much processor time the call may take. `wait`: how much
    /// time may pass in all, where the agent waits no longer.
    pub fn start(work: Duration, wait: Option<Duration>) -> Clock {
        Clock {
            spent: processor_time(),
            came: Instant::now(),
            work,
            wait,
        }
    }

    pub fn over(&self) -> bool {
        processor_time().saturating_sub(self.spent) > self.work
            || self.wait.is_some_and(|w| self.came.elapsed() > w)
    }
}

/// Runs `f`, which answers one call. When `clock` is over first, `last` gives
/// the agent its no and the exit code, and the process ends with it.
pub fn or_end<T>(clock: Clock, f: impl FnOnce() -> T, last: impl FnOnce() -> u8 + Send) -> T {
    // Who speaks to the agent: the one that sets this first.
    let said = AtomicBool::new(false);
    let (done, wait) = channel::<()>();
    std::thread::scope(|s| {
        let said = &said;
        // With no room for a thread the call is answered without a watch.
        let _ = std::thread::Builder::new().spawn_scoped(s, move || {
            while wait.recv_timeout(LOOK) == Err(RecvTimeoutError::Timeout) {
                if clock.over() {
                    if !said.swap(true, Ordering::SeqCst) {
                        std::process::exit(i32::from(last()));
                    }
                    return;
                }
            }
        });
        let out = f();
        while said.swap(true, Ordering::SeqCst) {
            std::thread::park();
        }
        drop(done);
        out
    })
}

/// The processor time of this process, all its threads together.
#[cfg(unix)]
fn processor_time() -> Duration {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `t` is valid for the write.
    unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut t) };
    Duration::new(
        u64::try_from(t.tv_sec).unwrap_or(0),
        u32::try_from(t.tv_nsec).unwrap_or(0),
    )
}

#[cfg(windows)]
fn processor_time() -> Duration {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
    let mut t = [FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    }; 4];
    let [made, ended, kernel, user] = &mut t;
    // SAFETY: the four are valid for the writes, and the handle needs no close.
    unsafe { GetProcessTimes(GetCurrentProcess(), made, ended, kernel, user) };
    // In units of 100 nanoseconds.
    let of = |f: &FILETIME| (u64::from(f.dwHighDateTime) << 32) | u64::from(f.dwLowDateTime);
    Duration::from_nanos((of(&t[2]) + of(&t[3])).saturating_mul(100))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spin(for_: Duration) -> u64 {
        let c = Clock::start(for_, None);
        let mut n = 0u64;
        while !c.over() {
            n = std::hint::black_box(n + 1);
        }
        n
    }

    /// Time that passes is no work: a wait for an answer, a busy machine.
    #[test]
    fn a_wait_is_no_work() {
        let c = Clock::start(Duration::from_secs(3600), Some(Duration::from_millis(40)));
        assert!(!c.over());
        std::thread::sleep(Duration::from_millis(60));
        assert!(c.over(), "the agent waits no longer");
        let out = or_end(
            Clock::start(Duration::from_secs(3600), None),
            || {
                std::thread::sleep(Duration::from_millis(120));
                7
            },
            || unreachable!("it was in time"),
        );
        assert_eq!(out, 7);
        assert!(spin(Duration::from_millis(20)) > 0);
    }
}
