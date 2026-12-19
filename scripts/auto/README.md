# scripts/auto: derm's autonomous loop on the rig

The design is `plans/autonomous_build_plan.md` (3.2 to 3.10); the install is
`rig-setup.sh`, its undo `rig-undo.sh`; the suite the VM runs is `tests/vm/`
(its README). The tests are `tests/auto/`. This file holds the notes a
script's own docstring cannot.

Run the tests from the top of the tree, as CI's `auto` job does:

    GIT_ALLOW_PROTOCOL=file DERM_AUTO_TEST=1 python3 -m unittest discover -s tests/auto -t tests/auto

The two variables keep every test off the network (review rounds 17 and 18):
git takes only local paths, and `load_cfg` refuses a config that names a real
host. `tests/auto/helpers.py` sets both when they are unset, so a run without
them is guarded too; CI and this line set them for the whole run anyway.

## The RAM gate

Before each VM start the worker asks llama-swap's `/running` what is loaded,
and starts no VM while a model on `vm_blocking_models` (root's config;
default `qwen-flashnext`) is, or while MemAvailable is under
`vm_mem_floor_gib` (20). Any answer that is not v266's, a timeout, or one
that stops short, refuses. Only when llama-swap refuses the connection
(stopped) does it read the llama-server command lines instead
(`lib/autolib/ramgate.py`), and then a start goes on only if every
llama-server (any binary whose name starts with `llama-server`) carries
`--alias`, none of them blocking. Install checks, on the rig, with Flash-Next
loaded:

    curl -s http://10.211.77.1:8080/running | python3 -c 'import json,sys; print(" ".join(e["model"] for e in json.load(sys.stdin)["running"]))'
    ps -C llama-server -o pid=,args=
    ps -eo pid=,args= | grep '[l]lama-server'

The first lists the ids `/running` returns: Flash-Next's must be on
`vm_blocking_models`. The other two show each llama-server's command line,
the second also for llama-swap's renamed binaries (`llama-server-<hash>`).
Each must carry `--alias <its id>` (in its llama-swap.yaml entry, for example
`--alias ${MODEL_ID}`): with llama-swap stopped, a llama-server with no
alias, or an empty one, stops every VM start, since its model cannot be
told. The alias must equal llama-swap's id for that entry, character for
character (Flash-Next's: `qwen-flashnext`, the id on `vm_blocking_models`).
No code can check this while llama-swap is stopped: an alias such as
`flashnext` would let a VM start while Flash-Next is loaded. Check it in
the yaml by eye.

## auto-tony

Tony's call C2 (a), 5 Dec 2026: "the command that starts the `tony` steps",
and the ntfy line that lists the waiting ones (plan 3.8 row 11). Code:
`lib/autolib/tony.py`; tests: `tests/auto/test_tony.py`.

    sudo auto-tony                                  what waits, and a run line per result
    sudo auto-tony run [--from <result id>] <step>...
    sudo auto-tony approver                         (a second terminal, for r07)
    auto-tony waiting --repo <derm-vm-results clone> [--json]   (anyone; the driver)

### What it does

1. Root, at Tony's terminal only (euid 0 and a terminal, else it refuses).
   Refuses while another auto-tony run is live (`/run/derm-auto-tony.json`)
   or the VM's network rules are not loaded (`/run/derm-auto-net.ok`).
2. Starts its derm-auto half with `runuser -u derm-auto` and a fresh
   environment (the worker unit's `GIT_SSH_COMMAND`). That half takes the
   worker's own lock (`/var/lib/derm-auto/vm.lock`, waiting for a running
   suite to end) and keeps it to the end, so the worker and the watcher's
   limit probe find the VM busy. It syncs derm-vm-results, finds the result
   the steps wait on (or `--from`), checks the commit and the suite against
   `refs/heads/<branch>` of aetiusgular/derm (`worker.ref_ok`), checks the
   VM's kernel, orders the steps (`# after:`), and sends root one header line
   and the `git archive` tar.
3. Root checks the header is a tony request (`worker.validate(req,
   tony=True)`), prints the plan, asks for a typed `yes` naming the steps on
   every run (a step with `# ends-signin: yes`, r11, gets a warning first),
   names `sudo auto-tony approver` for a step with `# approver: yes` (r07),
   takes the marker under a flock (a run is live only while that flock is
   held, never by its pid), then under the helper's root lock
   (`/run/derm-auto-vm.lock`): restores `clean` (else `clean-prev`), starts
   the VM, pipes the tar in unread, runs `run-suite.sh` with
   `DERM_VM_TONY=1`, takes the output tar back (scratch in root's
   `/var/lib/derm-auto-root`, never TMPDIR), stops the VM. The VM's log lines
   reach Tony's terminal through `Clean`, which drops every escape sequence
   (CSI, OSC, DCS and the rest, 7-bit and C1) and control character. SIGTERM
   and SIGHUP raise, so the guest command's group is killed, the VM stopped
   and the marker dropped.
4. The derm-auto half extracts the output with the worker's guards, scrubs,
   triages, and writes `results/t-<YYYYMMDD>-<HHMM>/` in the worker's format
   with `"tony": true`, `"from"` and `"suiteBranch"`, then pushes. A usage
   limit writes no result and holds the kind, as the worker does (3.10).
   Nothing is queued again: a `tony` step in a worker run is only ever 77.

A step waits when the newest worker result that has it recorded it `tony`
(77), and auto-tony has not run it on that result's commit since.

### The ntfy line

The watcher (`watch.run_check`) calls `tony.alert_waiting` every check:
`derm: <n> tony steps wait: <ids>. Start them on the rig: sudo
/usr/local/bin/auto-tony`, key `tony-steps`, priority `default`, at most one
per 6 hours (the alerter's rate limit), and `derm: no tony steps wait` once
when none wait. Only ids that match the step pattern go in; at most 200
characters, one line. No repository text, no secret.

### Why this route (sources; V verified, I inference, NF not found)

| # | Claim | Mark | Source |
|---|---|---|---|
| 1 | A `tony` step runs only when Tony starts it; root on the rig host is his yes per step | V | rules_of_engagement.md section 11 |
| 2 | r07 needs a person at derm's approver while it runs; the approver reads answers only from its controlling terminal | V | tests/vm/steps/r07.sh; crates/derm-cli/src/watch/approve.rs:11-14 |
| 3 | Only root (incus-admin) may run `incus exec` here. auto-tony runs it with `-T` ("Disable pseudo-terminal allocation"): handing Tony's terminal to a guest that runs the commit under test would let its `derm` write the clipboard (OSC 52), the title, links and the screen (review M1) | V | https://linuxcontainers.org/incus/docs/main/reference/manpages/incus/exec/; rig-setup.sh steps 2 and 7 |
| 3a | The approver's terminal is made inside the VM: `script -q -f -e -E never -c "/usr/local/bin/derm watch --approve" /dev/null` as the person. script makes the child a session leader with the pty slave as its controlling terminal; EOF on a pipe stdin is sent to the child as EOF; `-E never` keeps the slave's ECHO off (Tony's terminal echoes) | V (source, v2.41) | util-linux v2.41 `lib/pty-session.c:291-293`, `:745-749`; `term-utils/script.1.adoc:72-77`; `script` is in bsdutils, Essential on Ubuntu (24.04 read; the VM's 26.04 version I) |
| 4 | No other `tony` step needs a terminal: `derm agents logout` has no terminal check (only `add` and `login` do), and run-suite.sh sends each step's output to its log | V | crates/derm-cli/src/agents/mod.rs:590 (`add`), 1513 (`login`), 1238 (`logout`); tests/vm/run-suite.sh, the step loop |
| 5 | The helper's protocol carries no terminal; giving it one would widen a root service, so `auto-vm` is unchanged | V (read) | lib/autolib/vmhelper.py (frames `o`, `e`, `x`); test_tony `test_the_root_helper_never_sets_tony` |
| 6 | Prior art: Tony's own root command into the VM, with the mirror fetched as derm-auto and the archive piped in | V | tests/vm/signin.sh (T4) |
| 7 | Holding the worker's lock is enough for one run at a time (flock on one file; the worker exits "the VM is busy", the probe returns None) | V (test) | worker.py `Lock`, `main`, `probe`; test_tony `test_one_run_at_a_time_with_the_worker` |
| 8 | `runuser -u derm-auto` works on the rig | V (run) | rig-setup.sh step 6 made the deploy key with it (T3) |
| 9 | An ntfy button cannot start it: actions are view, broadcast, http (a request to a URL when tapped) and copy; there is no listener on the rig and none is added | V | https://docs.ntfy.sh/publish/ ("Action buttons"); which device sends `http` is not said there (NF) |
| 10 | A `copy` button could put the command on the phone's clipboard | V (docs), I (Tony's app version) | https://docs.ntfy.sh/publish/ (`copy, <label>, <value>`); not used |
| 11 | Priority `default` is below the GPU watchdog's `urgent` | V | https://docs.ntfy.sh/publish/ (priorities 3 and 5); alert.py `PRIORITIES` |
| 12 | `sudo` finds `/usr/local/bin/auto-tony` | I | Ubuntu's sudoers `secure_path`, not read on the rig; the alert names the full path |

### Where this differs from the plan's text

- Plan 3.6 says root on the rig host is "the setup night only"; auto-tony is
  root each run, on Tony's own `sudo`, as T4's `signin.sh` is. Rules section
  11 (newer) allows it per step on Tony's yes.
- Plan 3.6 and 3.8 row 11 say Tony can start the steps "by a tap on the ntfy
  alert": not without a listener (row 9 above). The alert carries the command.

### Install, and its undo

    git fetch -q origin && git checkout -q <sha> && git log --oneline -1
    sudo bash scripts/auto/rig-setup.sh --only host     # adds /usr/local/bin/auto-tony
    sudo bash scripts/auto/rig-undo.sh                  # undo of the whole install, the link included

To take out auto-tony alone: `sudo rm /usr/local/bin/auto-tony
/usr/local/lib/derm-auto/bin/auto-tony /usr/local/lib/derm-auto/lib/autolib/tony.py`
(the watcher's alert then logs "tony steps: ..." and goes on), or install the
commit before it.

### For a security review

Root's half (`root_run`, `root_approver`, `TonyHelper`) is new root code on
the rig host, run only by Tony's own `sudo`. Check: it opens no file
derm-auto can write (pipes only; root's config by `vmhelper.load_root_cfg`;
writes only `/run/derm-auto-tony.json` and a `mkdtemp` folder); every
program by absolute path; it trusts the header derm-auto sends only after
`validate(req, tony=True)`, and passes only validated step ids to the VM;
the approver runs only while a run holds the marker's flock and stops when
it is released, so it never answers a worker run; no guest output reaches the
terminal but through `Clean`. Patterns end in `\Z` (a trailing newline never
passes). The root helper `auto-vm` is unchanged. Open: a password typed at
the approver would show on Tony's screen (his terminal echoes); the banner
says not to type one, and r07 wants only No.

## The VM's way out and the sign-in volume (Tony's call C40)

- `auto-egress` (`lib/autolib/egress.py`, its own throwaway user) is the test
  VM's only way out: names in `net/egress-hosts`, and nothing else. DNS
  questions for other names do not leave the host. What was blocked is in the
  step's log (`NET blocked <name>`), in `journalctl -u derm-auto-egress`, and
  in `/usr/local/lib/derm-auto/bin/auto-egress seen`.
- A DNS question for a CNAME target of a listed name (index.crates.io ->
  fastly-index.crates.io -> dualstack.k.sni.global.fastly.net) is answered
  while the chain the service fetched for the listed name holds it: that
  link's TTL, at most 5 minutes (the VM's copy of each CNAME is cut to the
  same). The journal says `admitted <name> (DNS) as a CNAME of <listed name>`.
  TCP to the target still needs the target's own name in `egress-hosts`
  (finding of 19 Dec: cargo under `on`).
- `sudo /usr/local/lib/derm-auto/net/net-up.sh log|on|off` sets the mode.
  `log`, the first install's, blocks nothing and writes "would block".
- A request whose every step says `# signin: no` gets no sign-in volume. Only
  then do GitHub, npm, PyPI and the package mirrors open.
- `rig-upgrade.sh` installs over an older version, with a backup and its
  `undo.sh`.

## auto-agent

The one way an agent may be started on this host (Tony, 8 Dec 2026), as
`derm-auto`, never as root, and as a person's login user only with
`--as-person`:

    auto-agent --work /var/lib/derm-auto/tasks/<task> -- <command>
    auto-agent take --work /var/lib/derm-auto/tasks/<task> --into <host repository> --as <name>

- The command gets an empty HOME in memory, the task's folder at `/work`, no
  `/home`, `/root`, `/var` or `/run`, and **no network**. Agents need one, so
  they are refused until a way out to named hosts is built.
- A check from inside the layer comes first. If it fails, nothing starts (97).
- Make a task folder with `git clone --no-hardlinks`.
- **The host never runs git, a build or a script in a task folder, and follows
  no link there.** A config or hook left in it would run outside the layer.
  `take` brings the task's HEAD out as `refs/agent/<name>`; build it in the VM.
- The programs must be root's, in `/usr`: one in a home is not there. Never
  bind a home to fix that.
- HOME and `/tmp` are 1 GiB each at most. The worker's unit has a memory limit;
  a start by hand has none.
- The worker's and the watcher's units are the second wall: another user,
  `ProtectHome=yes`, and `NoExecPaths=` for the agents' programs. That holds in
  a layer made from them too, so an agent will need a unit of its own.
- **An agent that Tony, or anyone, starts by hand without auto-agent is not
  covered.** `tests/auto/test_agent_guard.py` reads the scripts for other
  starts, and says what it cannot see.
