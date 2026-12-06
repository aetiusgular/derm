# VM step logs, recorded

Step logs of four suite runs on the test VM, copied verbatim from
`aetiusgular/derm-vm-results` `results/<run>/steps/<step>.log` on 5 Dec 2026
by A1's fix round 2 (tests/auto/test_steps_a1b.py) and suite round 4
(r05q's, below). Nothing edited.

- `r-20261205-0453-*.log`: run r-20261205-0453, derm at lane/acct-A4
  `bc5f0324537b55ae0d655828fa5c9a3472f3f599`, suite at auto/setup `95166c2`.
  Each holds what the step printed: the harness turn's output (the step's
  own `tail`), its `TURNS 1` line and its log lines (`[hh:mm:ss] ...`).
- `r-20261205-0452-r06.log`: its P2 sibling run, the same suite.
- `r-20261205-0531-r05q.log`: run r-20261205-0531, derm at lane/acct-A4
  `c9197fd`, suite at auto/setup `e7e743f`; copied on 5 Dec 2026 by A1's
  suite round 4 (tests/auto/test_steps_a1_sigpipe.py).
- `r-20261205-1725-r05q.log` and `r-20261205-1725-r01.log`: run
  r-20261205-1725, derm at lane/acct-A4 `c9197fd`, suite at auto/setup
  `2c11108`; copied on 5 Dec 2026 by A2's suite round 1
  (tests/auto/test_steps_a2.py). r05q's holds derm's refusal of the Pi
  chat (no root-owned derm-pi), r01's a cargo run that ran 22 tests.
- `r-20261205-1913-r05q.log` and `r-20261205-1913-r05r.log`: run
  r-20261205-1913, derm at integration/acct-p3 `0025973`, suite at
  auto/setup `269657b`; copied from derm-vm-results `627f82f` on 5 Dec
  2026 by A2's suite round 3 (tests/auto/test_steps_a2c.py). Both hold
  Pi's `Unknown provider "derm-qwen"`: the suite wrote the provider into
  the account's `~/.pi/agent`, which an account Pi chat does not read.
- `r-20261205-1936-r05q.log` and `r-20261205-1936-r05r.log`: run
  r-20261205-1936, derm at integration/acct-p3 `0025973`, suite at
  auto/setup `5614ed7`; copied from derm-vm-results
  `results/r-20261205-1936/steps/` on 5 Dec 2026 by A2's suite round 4
  (tests/auto/test_steps_a2d.py). Every Pi request in both got `connect
  EHOSTUNREACH 10.211.77.1:8080`: the account's table refuses the bridge.
- `r-20261205-0453-ba00-home.acl`: the `getfacl -p /home/tester` block of
  that run's ba00 log (what ba00 tees into `$OUT/ba00-home.acl`), cut out
  of the log as it stands.

- `r-20261206-0315-r06.log`: run r-20261206-0315, derm at
  integration/acct-p4 `4f08740`, suite at auto/setup `fa73ccc`; copied
  from derm-vm-results `results/r-20261206-0315/steps/r06.log` on 6 Dec
  2026 by wave A3's F-2 lane (tests/auto/test_steps_a3a.py). Both turns
  hold Codex's echo `/usr/bin/sh -lc '...' in /srv/agents/pa`: a login
  call, the route r06b counts as not exercised.
- `r-20261206-0630-r06b.log` and `r-20261206-0631-r06b.log`: runs
  r-20261206-0630 (derm wip/acct-p4-a3d `caa1eb2`) and r-20261206-0631
  (derm integration/acct-p4 `d4920ec`), both with the suite at
  wip/auto-setup-n1 `b061173`; copied from derm-vm-results `f94c07a` and
  `7e2ae75` (`results/<run>/steps/r06b.log`) on 6 Dec 2026 by wave A3's
  r06c fix (tests/auto/test_steps_a3a.py). The first real recording of
  r06b's turns: the six one-call cases with `login: false`, a `workdir`
  and pwsh as Codex 0.167.2 echoes them, each refused; and arg0-c, whose
  plant derm's gate blocked before it ran ("shell text the matcher cannot
  read: `$`; ask needs an approver and none is connected"), so Codex
  echoed no exec of it.
- `r-20261206-0848-r06b.log`, `r-20261206-0849-r06b.log`,
  `r-20261206-0848-n1.log` and `r-20261206-0849-n1.log`: runs
  r-20261206-0848 (derm integration/acct-p4 `6fa947d`) and r-20261206-0849
  (derm wip/acct-p4-a3d `caa1eb2`), both with the suite at
  wip/auto-setup-a3s `9840911`; copied from derm-vm-results `fc036ca`
  (`results/<run>/steps/<step>.log`) on 6 Dec 2026 by wave A3's fix round 6
  (tests/auto/test_steps_a3a.py, test_steps_n1.py). Codex 0.167.2 in code
  mode: r06b's sh-c ran (`/…/.derm-tool/sh -c`, denied) and failed "the
  turn's rollout holds other tool calls: ['custom_tool_call exec']"; n1's
  Part D was blocked by derm's gate and failed "0 apply_patch calls in the
  turn's rollout, not one". The rollouts themselves were not kept.
- `r-20261206-0957-r06b.log` (derm `6fa947d`, suite `e45b211`) and
  `r-20261206-1646-n1.log` (derm `624b7a7`, suite `9840911`): copied the
  same way by wave A3's fix round 7. 0957: r06b's six cases ran and arg0-c's
  plant went to Codex's codex-path folder, first on a tool command's PATH.
  1646: F-1 started n1's control server in the tool domain, so it left no
  marker in the store, and Codex had marked the project trusted by itself.

One file is not from the VM:

- `getfacl-2.3.2-ba08-tree.txt`: `getfacl -R -n -p ~/a4proj ~` (ba08's
  call) by getfacl 2.3.2 (the VM's is 2.3.2-2, its ba00 log) run as root in
  a cloud container, Ubuntu 24.04, on a tree made to match the VM's after
  ba08's `derm project remove` in r-20261205-0453: the person uid 2000,
  `a4proj/README`, `README.copy`, and `a4proj/a4-agent.txt` owned by uid 986
  with `user:986:rw-` and `user:2000:rw-` (the entries the remove's line
  names). The tree's temporary folder was cut from the paths with sed, so
  they read `/home/tester/...`; nothing else changed. The VM's own listing
  was not kept (ba08 prints only the count, 2).
- `activity-chainwriter.jsonl`: four activity-log lines written by derm's
  own writer, `derm_daemon::activity::store::ChainWriter` at `d5df507`
  (built with rustc 1.97.0 in a throwaway example, removed after), as the
  daemon writes `~/.local/share/derm/activity/app-<day>.jsonl`. The
  envelope (seq, prev, hash, event) and the event's fields are the
  writer's; the kind, summary and detail values were chosen to hold the
  strings r02 and r05q look for (an approval for r02's and r05q's chats,
  derm_project connected and failed). No activity log of a VM run is kept
  in derm-vm-results, so none could be copied (A1 suite round 4).
