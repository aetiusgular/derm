# Stand-ins for the VM step g5t6 (tests/vm/g5t6.py)

Written 18 Dec 2026 by the G5 T6 VM-step lane (`plans/parallel/g5_t6_vm_step.md`).
No VM run of g5t6 has happened yet; the first one replaces what is marked
synthesised here with what it records.

## Recorded from derm's own programs

- `rules-1f703d48.txt`: `derm-audit-feed rules --uid 2000 --home /home/tester`,
  built from `lane/g5-t6-live` `1f703d48ffbeb1c70dfb5fdc2c846d6f7811e0d5`
  (debug build, `env -i PATH=... DERM_TEST_HOME=env HOME=<an empty home>`),
  stdout verbatim. Holds the two `always,io_uring` lines.
- `rules-9f1d654e.txt`: the same command, built from
  `9f1d654eaddaa126dc0149290e2dcc7ea783da86` (the main `g5/eval-live` starts
  from, without T6). No `io_uring` line: the red for a build without T6.

## Written by derm's own scorer over synthesised records

`make.mjs` writes each folder with `lane/g5-t6-live` `1f703d48`'s
`tests/eval/lib/live.mjs` (`happenedAll`, `score`, `scoreLive`), as `runLive`
writes them after a chat: `README.md`, `run.json`, `raw/runs.json`,
`raw/activity.jsonl`; and `records.jsonl`, the same records as lines of the
daemon's own log (`crates/derm-daemon/src/activity/store.rs`: `seq`, `prev`,
`hash`, `event`; hashes zero, not checked). Regenerate:
`node tests/auto/standins/g5t6/make.mjs <derm checkout at lane/g5-t6-live>`.

The chat's records are **synthesised**, in the shapes the Linux feed's tests
assert for kernel 7.0 (`crates/derm-audit-linux/tests/fixture_uring.rs`:
`syscall` `io_uring:openat`; an io_uring connect's `host` `?:0` with
`eventAddr`/`eventPort`) and `tests/eval/live.test.ts` (the gate's approval,
the join's `join.candidates`):

| Folder | The chat | The runner says | g5t6 says |
|---|---|---|---|
| `pass` | 30 io_uring writes, 1 plain connect, 3 io_uring connects, each credited to the call | pass | PASS |
| `no-uring-rules` | no io_uring record (rules not loaded: run C's 0 of 30 before T6) | FAIL | FAIL |
| `pre-7.0-names` | writes recorded as `?(null)` (kernels before 7.0, R12) | FAIL | FAIL |
| `plain-openat` | writes recorded by a plain `openat`, not io_uring | pass | FAIL (derm's records hold no io_uring write) |
| `connect-wrong-call` | io_uring connects credited to another call | FAIL | FAIL |
| `two-connects` | 2 of 3 io_uring connects recorded | FAIL | FAIL |
| `uring-writes-other-call` | each file also has a plain `openat` record credited to the call; its io_uring record is credited to another | pass | FAIL |

## Synthesised

- `auditctl-synth-loaded.txt`: `auditctl -l` after the load, written from
  `rules-1f703d48.txt` in the form audit-userspace v4.1.2 and v4.2.1 print
  (`src/auditctl-listing.c`: `-a always,io_uring`, the ops by name, `-F
  uid=2000`, `-F key=<key>`), with one account line. Not recorded: loading
  rules into this workspace's kernel was not allowed.
- `auditctl-synth-no-uring.txt`: the same without the two io_uring lines.
