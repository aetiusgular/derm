//! Whether a reading's work grows in step with its text. It goes by the processor time of
//! the thread, so that neither a busy machine nor a slower core counts.

/// The processor time that this thread takes for `run`, in seconds.
#[cfg(unix)]
fn spent(run: &dyn Fn()) -> f64 {
    let now = || {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `t` is valid for the write.
        let done = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
        assert_eq!(done, 0);
        t.tv_sec as f64 + t.tv_nsec as f64 / 1e9
    };
    let start = now();
    run();
    now() - start
}

#[cfg(not(unix))]
fn spent(run: &dyn Fn()) -> f64 {
    let start = std::time::Instant::now();
    run();
    start.elapsed().as_secs_f64()
}

/// `long` may take `times` as long as `short`, each by the least of a few runs.
pub fn in_step(what: &str, times: f64, short: &dyn Fn(), long: &dyn Fn()) {
    let (mut a, mut b) = (f64::MAX, f64::MAX);
    for _ in 0..4 {
        a = a.min(spent(short));
        b = b.min(spent(long));
        if b < a * times {
            return;
        }
    }
    panic!("{what}: {a:.4} s, then {b:.4} s");
}
