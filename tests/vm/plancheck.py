"""Step plancheck (goal G4 v3, condition 1 of Tony's C47 lift): does derm's own
Codex plan check pass on the VM's stored sign-in, and is the account still
signed in after it? No model turn.

As the person, twice: `derm agents plan <slug>` (crates/derm-cli/src/agents/
mod.rs `plan`, opt/g4 d621ad95 on). Each run asks OpenAI, as the account and
through a sign-in tunnel of its own, which plan the account's Codex sign-in is
on (account/read with refreshToken: true), and records it (`signin.plan`,
contracts/events.md, review L-6).

PASS: both runs exit 0 naming a personal plan, and the person's activity log
holds two `signin.plan` records that passed. The second run is the sign that
the first renewal left the account signed in. FAIL: a run refused, or named a
workspace or unknown plan. NOT SETTLED: anything else (a record missing, a line
not read). The account id is never printed or read here.

The step runs alone: another renewal of the store during it would look the
same. Root also lstats the store's auth.json around each run and wants a
change (review PC-L1). NOT SETTLED and FAIL both exit 1, as the worker knows
only 0 and 1 here; the last line's word tells them apart.

`judge` is pure; tests/auto/test_steps_plancheck.py gives it forged runs.
"""

import glob
import json
import os
import pwd
import signal
import subprocess
import sys

PERSONAL = ("free", "go", "plus", "pro", "prolite", "promax")
LIMIT = 300  # two checks of at most 120 s each, and the lock's wait
LINE = "codex: {slug}: OpenAI says the plan is "


def argv(derm, person, uid, slug):
    """derm agents plan, as the person, with a minimal environment."""
    return ["/usr/sbin/runuser", "-u", person, "--", "/usr/bin/env", "-i", f"HOME=/home/{person}",
            "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8", f"XDG_RUNTIME_DIR=/run/user/{uid}",
            derm, "agents", "plan", slug]


def plan_of(text, slug="box"):
    """The plan a passing run named, or None."""
    for x in text.splitlines():
        if x.startswith(LINE.format(slug=slug)):
            return x[len(LINE.format(slug=slug)):].split(";", 1)[0]
    return None


def judge(runs, records, slug="box", stored=None):
    """(word, why) from the two runs' (exit, output), this account's new
    signin.plan records, and root's lstat of auth.json before and after each
    run (`stored`, review PC-L1)."""
    plans = []
    for n, (rc, text) in enumerate(runs):
        which = ("first", "second")[n]
        # Review PC-L4: a timeout or a crash settles nothing.
        if not isinstance(rc, int) or rc < 0:
            return "NOT SETTLED", f"the {which} check ended by {rc if isinstance(rc, str) else f'signal {-rc}'}"
        plan = plan_of(text, slug)
        if rc != 0 or plan is None:
            why = next((x for x in text.splitlines() if "does not start" in x), f"exit {rc}")
            return "FAIL", f"the {which} check did not pass: {why[:300]}"
        if plan not in PERSONAL:
            return "FAIL", f"the {which} check passed a plan that is not personal: {plan[:40]}"
        plans.append(plan)
    good = [r for r in records if r.get("kind") == "signin.plan" and (r.get("detail") or {}).get("passed") is True]
    if len(good) != 2:
        return "NOT SETTLED", f"{len(good)} passing signin.plan record(s) in the person's log, not 2"
    for n, pair in enumerate(stored or []):
        if pair[0] == pair[1]:
            return "NOT SETTLED", f"derm's {('first', 'second')[n]} check passed, but root saw auth.json unchanged"
    if plans[0] != plans[1]:
        return "NOT SETTLED", f"the two checks named different plans: {plans[0]}, {plans[1]}"
    return "PASS", f"{plans[0]}, twice; both recorded"


def own_records(records, slug, since_ms):
    """Review PC-L2: only this account's signin.plan records, made since the
    step began."""
    return [r for r in records if r.get("kind") == "signin.plan" and r.get("chatId") == f"agents-{slug}"
            and isinstance(r.get("at"), (int, float)) and r["at"] >= since_ms]


def records(person):
    """The person's activity records, whatever their shape."""
    out = []
    for f in sorted(glob.glob(f"/home/{person}/.local/share/derm/activity/*.jsonl")):
        with open(f, encoding="utf-8", errors="replace") as h:
            for line in h:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                e = r.get("event", r) if isinstance(r, dict) else None
                if isinstance(e, dict):
                    out.append(e)
    return out


def run(cmd):
    # Review PC-L4: read while waiting (communicate), so a long output cannot block.
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                         start_new_session=True)
    try:
        out = p.communicate(timeout=LIMIT)[0]
        return p.returncode, out
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        return "a timeout", p.communicate()[0] or ""


def lstat(path):
    """auth.json's size, modification time and inode; never its content."""
    try:
        m = os.lstat(path)
    except OSError:
        return None
    return (m.st_size, m.st_mtime_ns, m.st_ino)


def main(derm, person, slug, store=None):
    import time
    uid = pwd.getpwnam(person).pw_uid
    since = int(time.time() * 1000)
    runs, stored = [], []
    for n in (1, 2):
        before = lstat(f"{store}/auth.json") if store else None
        rc, text = run(argv(derm, person, uid, slug))
        if store:
            stored.append((before, lstat(f"{store}/auth.json")))
        print(f"check {n}: exit {rc}")
        for x in text.splitlines()[-4:]:
            print("    derm said: " + "".join(c for c in x if c.isprintable())[:400])
        runs.append((rc, text))
    new = own_records(records(person), slug, since)
    for r in new:
        d = r.get("detail") or {}
        print(f"record signin.plan: passed {d.get('passed')}, plan {d.get('plan')}, admitted {d.get('admitted')}, "
              f"refused {d.get('refused')}, failed {d.get('failed')}")
    word, why = judge(runs, new, slug, stored if store else None)
    print(f"{word}: {why}")
    return 0 if word == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
