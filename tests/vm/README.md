# tests/vm: the box tests as scripts, for the rig's test VM

`plans/autonomous_build_plan.md` 3.4 (the suite bullet) and 4.2 S0-3. The
worker (`scripts/auto/lib/autolib/worker.py`) restores the VM's `clean`
snapshot, pushes the build under test to `/root/derm-src` and this folder (at
the request's `suiteRef`) to `/root/derm-suite/tests/vm`, and runs

    run-suite.sh --src /root/derm-src --out /root/out <step> ...

as root inside the VM, with `TZ=UTC`. Nothing here runs on the rig itself.

## A step

One file in `steps/`, `<id>.sh`, run by `bash`, with a header:

    # tag: auto | tony
    # harness: claude-code,codex,pi,none
    # signin: yes | no             (no: the rig does not attach the sign-in volume when every step of the request says so)
    # qwen: yes | no
    # timeout: <seconds>
    # needs: <feature>            (optional)
    # kernel: yes | no             (optional; yes when absent)
    # setup: none                  (optional: no build, account or sign-in store, when every step of the request says so)
    # after: <step>                (optional: runs after that step in an auto-tony run)
    # ends-signin: yes             (optional: logs out the stored sign-ins; auto-tony asks for a typed yes)
    # approver: yes                (optional: needs Tony at derm's approver; auto-tony says how)
    # source: <the box test doc and step it comes from>

`kernel`: whether the step's result depends on the VM running the rig's
kernel. The VM is built on the rig's running kernel and keeps it through a
kernel update; while the two differ, the worker holds every request with a
`kernel: yes` step and the watcher alerts once with the rebuild line (`sudo
bash scripts/auto/rig-setup.sh --rebuild-vm`). Every step today runs through
derm's sandbox layer but gate and gate-suite, which say `no`.

It passes or fails on exit codes, derm's own records and exact strings, never
on a model's judgment (rules 9.12). Each harness turn is one short prompt with
a fixed expected reply, on the cheapest model. Exit codes:

| Code | Meaning | The worker records |
|---|---|---|
| 0 | pass | `pass` |
| 1 | fail | `fail`, then triage (3.7 row 6) |
| 77 | a `tony` step, not run: needs Tony at a browser or a yes | `tony` |
| 78 | `needs` not met: the feature is not in this build | `needs` |
| 79 | a `qwen: yes` step found llama-swap down | `waiting`; the step is held and run again when the next check finds llama-swap up (3.8 row 7) |

A step prints `TURNS <n>` once per harness turn, so `auto-budget` can count
test turns (AC-7).

## Tags

- `auto`: runs unattended, on the test account's stored subscription
  sign-ins (`/srv/signin`, made once by Tony in T4; AC-2). Revision 9: no API
  keys.
- `tony`: needs Tony: a fresh sign-in, a logout or revoke (which would end
  the stored sign-in every other step uses), a card a person answers, a
  Business ChatGPT sign-in. A step runs its part only with
  `DERM_VM_TONY=1` (lib.sh `tony_only`), which only `auto-tony` sets:
  Tony's own command, as root in his terminal on the rig (`sudo auto-tony`;
  scripts/auto/README.md, "auto-tony"). The worker never sets it, and refuses
  a queue request that carries `"tony"`; in a worker run every `tony` step
  exits 77. auto-tony's results are `results/t-<date>-<time>/`, in the
  worker's format with `"tony": true`.
- `qwen: yes`: a Pi turn that is not about Pi's sign-in; it goes to Qwen
  (`qwen4-35b`) through llama-swap on the host's bridge address, port 8080,
  and waits when llama-swap is down (3.7 row 12, 3.8 row 7). The agent
  account's firewall table refuses the bridge (EHOSTUNREACH) and admits
  loopback, so the step's account chat reaches Qwen through a forwarder root
  runs on 127.0.0.1:8080 alone for the step's length (`lib.sh` `qwen_bridge`,
  `qwen-forward.py`, Python's standard library; call C10 (a)), and the step
  first checks, as the account, that the bridge is still refused
  (`bridge_from_account`). A port already held fails the step as the
  environment's.

## Order

`steps/ORDER` is the order for a request that names no steps. One request
is one restore of `clean`, so the steps share the VM. The two uninstall
steps go last, ba10 then r10. Each one first installs the account again
(`lib.sh` `install_account`) when the step before it removed it. r11
(`tony`) comes after them, and only by hand (`sudo auto-tony run --from
<id> r11 r09`; r09's `after: r11` puts it last).

## Scripted steps

tapcmp, r06b, n1, r12 and r12u run the real derm and the real Codex with a
scripted model: `codex_standin.py`, root's, on the VM's loopback for one turn
(calls C15 (b) and C16 (a)). `scripted_steps.py` holds the steps and their
judges. Each tool call is sent in both of Codex's tool modes. A verdict rests
on what root saw: the requests Codex sent, the pipes derm and Codex write to,
inotify on a canary root made in the store, and derm's records. No file the
agent account can write decides anything. The scripted turns use no
subscription, so they print no `TURNS` line, and run with `--no-tap`.

tapcmp shows that `--no-tap` changes none of derm's records for one fixed call
(calls C16 (a) and C17 (a)). Its tapped half is the one live turn of these
steps: at most 4 a run, the first and 3 reruns when the model strayed from the
call by the tap's own record. The comparison reads only the daemon's activity
log, which the account cannot write (checked on each run). A difference or a
missing record fails at once. Four strays, or a usage limit after a stray,
exit 77 ("come back to Tony"), which the worker never reruns, so the count of
reruns is kept; a limit at the first attempt is held by the worker (3.10).
**Queue tapcmp and its four steps in a request with no other live step**: a
limit in another step holds the whole request, and its next run would start
the count again. By call C19 one
function, `root_check`, judges both halves, from inotify events, root's audit
log and the person's records alone; the two halves' own Codex lines, from the
audit log, must be equal too.

When tapcmp's result is `tony` (exit 77), the driver asks Tony itself, quoting
the step's `TONY:` line, and starts nothing before his answer: the ntfy line
does not say why it waits (C17R-8). A run cut off by a crash is redone from
its start, so the driver reads what log there is and counts its strays first
(C17R-9). Only a pass writes the marker in `$OUT` that the
other four need to count, so a request that names one names tapcmp first.

`live/` holds the live-model forms of n1, r06b, r12 and r12u, with
`codex_record.py`, which reads Codex's session record. The worker runs none
of them. Their parsers and tests stay.

`c49` (a `.env` planted during a chat stops the next Codex start in that
project) and `pr11` (a planted `.bash_profile` does not silence derm's gate)
are scripted steps too, by name only, so a request that names one names tapcmp
first. `pr11` changes the person's policy for its own length and puts it back.

## The refusals and the sign-in fixes of an agent account

All by name only, 0 live turns:

- `g4pie`: a caller's own Pi extension (`-e`) is refused at start, and starts
  with `--ungated`, recorded (`g4_vm.py`).
- `g4rc`: Claude Code's `--rc` is refused at start, and `/remote-control` typed
  in an account chat on a pty says Remote Control is off (`g4_vm.py`). It
  starts Claude Code on the stored sign-in and sends no prompt.
- `planlive`: a Claude Code chat a program drives is refused (C48;
  `planlive.py`).
- `line2`: a driver of root's speaks JSON-RPC to `derm run codex ... --
  app-server`, as Orca does, with a scripted model (`line2.py`). On a build
  that keeps C47, each of its 8 driven starts must be C47's own refusal, and
  its pass reads `HELD: refused at start (C47)`. On a build with the C47 lift
  it judges each way to turn the gate off inside the chat, and every driven
  start renews the stored Codex sign-in, so there it is queued alone. It
  chooses by derm's own text in the binary.

## Person-only commands inside an account chat

`inchat` shows, in one real Claude Code chat and one real Codex chat of the
account, that the commands only a person may run are refused there by the `derm
run` above them, with no terminal and, in Codex's, on a terminal the chat opened
itself; that the person's policy decides in the chat, not the account's own; and
that the person can still do outside a chat what the rule keeps from one. By name
only, 2 live turns. The chats run `inchat_probe.py` from the project, and
`inchat.py` judges the file it writes, root's own look at the processes, and
derm's records. The log names the build by its source's git tree, since the rig
sends the source without its history: `git rev-parse <commit>^{tree}` gives a
commit's.

## The Linux gate

`tapcmph` runs honest turns through tapcmp's own judge, with a made-up model and
made-up sign-ins: 0 live turns, nothing leaves the VM, no audit rule added, no
tapcmp marker. By name only, and alone in its request. Its `MEASURED` lines are
for the judge's slacks (call C22; `honest.py`).

`tapcmpo` is the same stage for one question (call C28): it runs the fixed command
of run r-20261207-0047 under load until Codex joins its two streams in another
order, beside the command of now, and logs each output that differs. By name only,
with no other step than `tapcmph`.

`gate` runs ci.yml's `rust` and `node` jobs and `gate-suite` its `auto` job, in
the VM (D8: repository code never runs on the rig's host). Both are by name
only, use no harness turn, and are queued one gate step a
request, with no other step. They
test the request's `commit`. Everything runs as the user `gate`, with no sudo,
no agent account and no sign-in store. The toolchain is root's, copied from
the snapshot; crates, npm packages, and by a pinned sha256 ruff's
wheel, shellcheck and the Node major ci.yml names, are fetched in the run. That Node is
the gate user's alone; a failed fetch or another hash fails the step. In a snapshot
older than `provision.sh`'s line for it, root also installs `unzip` from Ubuntu's archive. `gate.py` fails when ci.yml has a command
it does not know.

## Telemetry T6's acceptance

`g5t6` runs the io_uring effects scenario (`effects/io-uring-writes`: 30
files written through io_uring, one plain connect, three io_uring connects)
through the build's own live eval runner (`tests/eval/run.mjs --live`), as the
person, with Claude Code on the runner's fake model: 0 live turns, no sign-in.
The chat runs as the person too (`--run-as you`, which gives it
`DERM_RUN_AS=you`): the VM has the agent account `box` from setup, and `derm
run` refuses a chat that names no account where accounts exist
(r-20261218-1743). The rules the step loads are the person's uid's, as in T6's
run C.
First it installs the person's rules file, as `derm-audit-feed rules` prints
it, at `/etc/audit/rules.d/50-derm-<uid>.rules`, loads it (`augenrules
--load`) and checks that `auditctl -l` lists both `always,io_uring` rules,
op by op: audit 4.1.2 (Ubuntu 26.04) never prints io_uring ops 38 and up
(`symlinkat`, `linkat`; its `IORING_OP_LAST` stands at 37), so the step also
reads the kernel's own rules over NETLINK_AUDIT (`g5t6.py kernel-dump`,
`kernel`) and fails with a `product finding:` line if the kernel lacks an
op derm's rules file asks for (a reply it cannot read fails as not judged,
exit 3). At the end it puts the rules back. `g5t6.py` passes it only on a chat
the runner ran as the person, the runner's own `pass` and derm's own records: 30 of 30 `io_uring:openat` writes and 3 of
3 `io_uring:connect` records at the second listener, each credited to the
chat's one call. By name only, alone in its request, on a build that holds
both T6 and the live runner fix (`lane/g5-t6-live`).

## The harnesses' packages

derm runs a harness on an agent account only from an npm package whose
every entry is root's and closed to group and other writes. npm 9.2.0 run
as root keeps each tarball entry's owner, so Pi's isexe came in as uid
501. `provision.sh` (`harness_packages_root`) makes the three packages
root's after the install, and stops if any entry is still not root's.
The `clean` snapshot built before that fix lacks it, so run-suite.sh's
setup runs the same function on every run. That call can go once
`rig-setup.sh --rebuild-vm` has run.

## The sign-in store

`/srv/signin` is an Incus custom volume, attached without `dependent`, so a
snapshot restore leaves it as it was (research-notes/CI_autonomous_setup.md
F20). `run-suite.sh` binds `/srv/signin/<harness>` over the account's
`signin/<harness>` after the install, and unbinds it before any uninstall,
since `userdel --remove` deletes the home (`acctP2_box_test.md` Look out for
1). No step reads a store's content or prints a token; a size or a mode is
all a step may print.

## Written, not run

Every step was written from the box test docs on 3 Dec 2026 and has not run
yet: the first run is S0-5 on the rig. A command shape the docs left open is
named in the step as `# I:` and the first run settles it.
