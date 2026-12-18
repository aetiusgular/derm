# Stand-ins for the VM step g5t6 (tests/vm/g5t6.py)

Written 18 Dec 2026 by the G5 T6 VM-step lane (`plans/parallel/g5_t6_vm_step.md`).
The VM runs r-20261218-1420 and r-20261218-1706 have happened; what is
still marked synthesised here is to be replaced by what the next run records.

## Recorded from derm's own programs

- `rules-1f703d48.txt`: `derm-audit-feed rules --uid 2000 --home /home/tester`,
  built from `lane/g5-t6-live` `1f703d48ffbeb1c70dfb5fdc2c846d6f7811e0d5`
  (debug build, `env -i PATH=... DERM_TEST_HOME=env HOME=<an empty home>`),
  stdout verbatim. Holds the two `always,io_uring` lines.
- `rules-9f1d654e.txt`: the same command, built from
  `9f1d654eaddaa126dc0149290e2dcc7ea783da86` (the main `g5/eval-live` starts
  from, without T6). No `io_uring` line: the red for a build without T6.

## Written by derm's own scorer over synthesised records

`make.mjs` writes each folder with `lane/g5-t6-live` `7342ea68`'s (fix round 3: `runAs`)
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
| `account-refused` | none: `derm run` refused it before the harness started (r-20261218-1743, no `--run-as you` on a VM with the agent account `box`); exit 1, its stderr's last 300 characters verbatim from that log; `runAs` null | FAIL (0 of 34 happened) | FAIL (did not run as the person) |

## Recorded from the VM and from a real kernel (fix round 2)

- `auditctl-r-20261218-1706.txt`: the four io_uring lines of `auditctl -l`
  verbatim from the VM run r-20261218-1706 (`results/r-20261218-1706/steps/g5t6.log`
  in derm-vm-results, the step at suite `d6997fa8`, build `1f703d48`; Ubuntu
  26.04, audit 1:4.1.2, kernel 7.0.0-48-generic). The log keeps only the
  io_uring lines (`grep -F io_uring`). derm's write rule is listed without
  `symlinkat,linkat`: auditctl 4.1.2 prints io_uring ops below 37 only
  (`g5t6.py` LISTED_BELOW, with sources).
- `kernel-empty-6.18.hex`: `g5t6.py kernel-dump` as root in the cloud
  workspace (kernel 6.18.44, no audit rules loaded): the real framing, the
  NLMSG_ERROR ack then NLMSG_DONE, no rule.

## Recorded from the VM run r-20261218-1743 (fix round 3)

From derm-vm-results `results/r-20261218-1743/steps/g5t6.log` (sha256
`54089326ccfb3666a69cddf69f697293ded151d5155227d5f83b56ce1be041ff`; suite
`03bd3b9d`, build `lane/g5-t6-live` `1f703d48`; Ubuntu 26.04, kernel
7.0.0-48-generic, audit 1:4.1.2), verbatim:

- `kernel-r-20261218-1743-rules.hex`: the four io_uring rule datagrams the step
  logged (`grep -E '^.{8}f503.{20}07000000'` of its `kernel-dump`): uid 986's
  derm_write and derm_net (installed by derm's account installer), then uid
  2000's (the step's rules file). The kernel holds every op derm asks for,
  symlinkat(38) and linkat(39) included.
- `kernel-r-20261218-1743-kernel-lines.txt`: the step's four `kernel:` lines
  for them; `g5t6.py kernel` on the recording prints the same four.
- `readme-r-20261218-1743.md`: the runner's README.md as the step logged it
  (the chat refused for want of an account choice, 0 of 34 happened).

`make_kernel.py` writes `kernel-r-20261218-1743.hex` (the real 6.18 ack, the
four recorded rules, the real 16-byte NLMSG_DONE) and each
`kernel-r1743-*.hex`, that file with one named change: `no-38-39`,
`no-openat`, `no-connect`, `account-only`, `exit-list` (every rule moved to
the syscall exit list), `never` (the person's write rule's action never),
`extra-field` (an arch field beside uid and key), `extra-op` (mkdirat, 37,
added), `refused` (the ack's error EPERM, no list). These replace fix round
2's `kernel-synth-*.hex`, which were built from the layout alone (and whose
NLMSG_DONE carried a 4-byte payload, 20 bytes where the kernel sends 16:
review of fix 2, L1).

## Synthesised

- `auditctl-synth-loaded.txt`: `auditctl -l` after the load, written from
  `rules-1f703d48.txt` in the form an audit that printed every io_uring op
  would give (`-a always,io_uring`, the ops by name, `-F uid=2000`, `-F
  key=<key>`), with one account line. Ubuntu 26.04's audit 4.1.2 does not
  print it so (see `auditctl-r-20261218-1706.txt`); the judge takes both
  forms, exactly.
- `auditctl-synth-no-uring.txt`: the same without the two io_uring lines.
