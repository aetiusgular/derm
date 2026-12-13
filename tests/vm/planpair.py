"""Step planpair (goal G4 v3): condition 4 of Tony's C47 lift (13 Dec 22:45
PST), "a VM run with two driven Codex starts at the same moment on one account
shows the forced renewals don't race or sign the account out", and the build
review's M-1 case: a plan check while a running chat's own driver asks Codex
to renew. No model turn.

It needs a test-only build of the lift (opt/g4-c47-lift-2 on): a driven Codex
start on an account then runs derm's plan check, and Codex's app-server
starts after it. As root, first `derm agents policy box --write`, which pins
root's file to the sign-in (its own check); a failed pin is NOT SETTLED
(review PP-L1). Then, as the person:

1. Two `derm run codex --boundary none --account box -- app-server` at once.
   Each must say the plan OpenAI named (derm's line) and answer the
   driver's `initialize`. derm runs the two checks one at a time (its flock
   on the sign-in folder); Codex's own renewals are not ordered by it.
2. One driven chat up. Then up to ATTEMPTS times: `derm agents plan box`
   starts, and a measured delay later the driver sends `account/read` with
   `refreshToken: true` (review PP-H1). The first delay is the pair's first
   auth.json rewrite less a second; each next one is taken from what the last
   attempt measured (`stagger`). The driver must get an account back and the
   check must pass.
3. A second `account/read` with `refreshToken: true` on the same chat, which
   must rewrite auth.json (review PP-M1: Codex 0.167.2's get_account drops
   the refresh's outcome, workspace_routing.rs:262 and account_processor.rs:
   1082-1095, so only the rewrite shows the chat can still renew).
4. `derm agents plan box` once more: the account is still signed in.

Root polls the store's auth.json by lstat every POLL seconds through the
step. Codex replaces it whole, a `.auth-*` file renamed over it
(login/src/auth/storage_file.rs:62-63), so each rewrite is a new inode. Every
start, derm line, send, answer, check, rewrite and signin.plan record `at` is
printed from the step's start (review PP-M2). Names and sizes only, never
content.

PASS: all of the above, an attempt in which the driver's renewal window and
the check's overlap with a rewrite of auth.json inside each and two in all
(`overlap`), and a store left with a non-empty auth.json and no `.auth-*`
file. That shows the two windows overlapped and each renewal wrote; it does
not show the two refresh requests were in flight in the same millisecond.
FAIL: a check refused, a driver got no account, the second renewal wrote
nothing, the last check refused (signed out), or a torn folder. NOT SETTLED:
no attempt showed the overlap, a timeout (the check's whole group is killed,
review PP-L2), or anything else.

`judge`, `overlap`, `stagger` and `first_delay` are pure;
tests/auto/test_steps_planpair.py gives them forged runs.
"""

import glob
import json
import os
import pwd
import select
import signal
import subprocess
import sys
import threading
import time

SAID = "derm run: OpenAI says this account's Codex plan is "
CHECKED = "OpenAI says the plan is "
LIMIT = 300
# Root's lstat poll of auth.json (review PP-H1), and the slack given to a
# window's end for a rewrite the poll saw a little after it.
POLL = 0.015
SLACK = 2 * POLL
# Tries at an overlap: each spends two renewals of the stored sign-in.
ATTEMPTS = 3
# Codex 0.167.2's refresh request may take 45 s (login/src/auth/manager.rs:
# 1787); a chat is not killed before that, so a renewal is not cut off and its
# refresh token spent (review PP-L3, as derm's codex_plan GRACE reasons).
END_GRACE = 50
# No send waits longer than this after its check starts.
MAX_DELAY = 60.0


def driven_argv(derm, slug, cwd):
    return [derm, "run", "codex", "--boundary", "none", "--account", slug, "--cwd", cwd, "--", "app-server"]


def inside(times, lo, hi):
    return [x for x in times if lo <= x <= hi + SLACK]


def overlap(rewrites, a):
    """(shown, why): the driver's window (send to answer) and the check's
    (start to end) overlap, with a rewrite of auth.json inside each and two
    rewrites in all, so each renewal wrote inside its own window."""
    if a.get("ds") is None or a.get("da") is None:
        return False, "the driver sent no account/read"
    lo, hi = max(a["ds"], a["cs"]), min(a["da"], a["ce"])
    if lo > hi + SLACK:
        return False, "the driver's window and the check's do not overlap"
    chat, check = inside(rewrites, a["ds"], a["da"]), inside(rewrites, a["cs"], a["ce"])
    if not chat:
        return False, "no rewrite of auth.json inside the driver's window"
    if not check:
        return False, "no rewrite of auth.json inside the check's window"
    if len(set(chat) | set(check)) < 2:
        return False, "one rewrite of auth.json lies in both windows, not one for each renewal"
    return True, "the two windows overlap, and auth.json was rewritten inside each"


def first_delay(rewrites, start):
    """The first send's delay after the check starts: when the pair's first
    check rewrote auth.json, less a second for the chat's own refresh (probe
    r-20261213-0601: account/read in 1.9 s)."""
    after = [x for x in rewrites if x >= start]
    return min(MAX_DELAY, max(0.0, min(after) - start - 1.0)) if after else 0.0


def stagger(a, rewrites):
    """The next attempt's delay, from what this one measured: the driver's
    send moved so that the chat's refresh is halfway done when the check's
    rewrite came. With nothing to measure by, a second later."""
    if a.get("ds") is not None and a.get("da") is not None:
        chat = inside(rewrites, a["ds"], a["da"])
        check = [x for x in inside(rewrites, a["cs"], a["ce"]) if x not in chat]
        if chat and check:
            return min(MAX_DELAY, max(0.0, (min(check) - a["cs"]) - (min(chat) - a["ds"]) / 2))
    return min(MAX_DELAY, a["delay"] + 1.0)


def _start(which, s):
    if not s["said"].startswith(SAID):
        return "FAIL", f"the {which} did not pass its plan check: {s['said'][:300]}"
    if not s["answered"]:
        return "NOT SETTLED", f"the {which} passed its check but Codex did not answer initialize"
    return None


def _check(which, rc, text):
    if isinstance(rc, str):
        return "NOT SETTLED", f"the {which} ended by {rc}; its group was killed"
    if rc != 0 or CHECKED not in text:
        return "FAIL", f"the {which} did not pass: " + text.strip()[-300:]
    return None


def judge(t):
    """(word, why) from what the step saw."""
    if t["policy"] != 0:
        return "NOT SETTLED", f"policy --write failed (exit {t['policy']}), so root's file is not pinned; nothing was started"
    for n, s in enumerate(t["pair"]):
        bad = _start(("first", "second")[n] + " of the two starts", s)
        if bad:
            return bad
    bad = _start("chat for the renewal", t["chat"])
    if bad:
        return bad
    for n, a in enumerate(t["attempts"], 1):
        bad = _check(f"check during the chat's own renewal (attempt {n})", *a["check"])
        if bad:
            return bad
        if not a["driver"]:
            return "FAIL", f"the chat's own renewal (account/read, refreshToken: true) gave its driver no account (attempt {n})"
    sec = t["second"]
    if not sec["driver"]:
        return "FAIL", "the chat's second renewal gave its driver no account"
    if sec.get("ds") is None or not inside(t["rewrites"], sec["ds"], sec["da"]):
        return "FAIL", ("the chat's second renewal rewrote nothing: its sign-in no longer renews (M-1's spent refresh "
                        "token), or the renewal failed on the way")
    if isinstance(t["last"][0], str):
        return "NOT SETTLED", f"the last check ended by {t['last'][0]}; its group was killed"
    rc, text = t["last"]
    if rc != 0 or CHECKED not in text:
        return "FAIL", "the last check refused: the account may be signed out: " + text.strip()[-300:]
    after = dict(t["after"])
    if after.get("auth.json", 0) <= 0:
        return "FAIL", f"the sign-in folder holds no non-empty auth.json after: {sorted(after)}"
    if any(n.startswith(".auth-") for n in after):
        return "FAIL", f"a half-saved file was left in the sign-in folder: {sorted(after)}"
    shown = [n for n, a in enumerate(t["attempts"], 1) if overlap(t["rewrites"], a)[0]]
    if not shown:
        whys = "; ".join(f"attempt {n}: {overlap(t['rewrites'], a)[1]}" for n, a in enumerate(t["attempts"], 1))
        return "NOT SETTLED", f"no attempt showed the chat's renewal and the check's overlap ({whys or 'none ran'})"
    return "PASS", (f"two driven starts at once; the chat's renewal and a check overlap (attempt {shown[0]}) and both "
                    "passed; the chat renewed again after; a last check passed")


def rel(x, t0):
    return "never" if x is None else f"+{x - t0:.3f} s"


def listing(folder):
    """Names and sizes, by lstat, never content."""
    out = []
    for n in sorted(os.listdir(folder)):
        out.append((n, os.lstat(os.path.join(folder, n)).st_size))
    return out


class Watch:
    """Root's poll of one file by lstat (size, modification time, inode):
    the time of each change, never the content."""

    def __init__(self, path):
        self.path, self.seen, self.halt = path, [], threading.Event()
        self.t = threading.Thread(target=self._run, daemon=True)

    def _key(self):
        try:
            m = os.lstat(self.path)
        except OSError:
            return None
        return (m.st_size, m.st_mtime_ns, m.st_ino)

    def _run(self):
        last = self._key()
        while not self.halt.wait(POLL):
            k = self._key()
            if k != last:
                self.seen.append(time.time())
                last = k

    def start(self):
        self.t.start()

    def stop(self):
        self.halt.set()
        self.t.join()

    def times(self):
        return list(self.seen)


def as_person(person, argv):
    uid = pwd.getpwnam(person).pw_uid
    return ["/usr/sbin/runuser", "-u", person, "--", "/usr/bin/env", "-i", f"HOME=/home/{person}",
            "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8", f"XDG_RUNTIME_DIR=/run/user/{uid}", *argv]


def run_group(argv, limit):
    """(exit, output); in its own session, and on a timeout its whole group
    is killed and the exit is "a timeout" (review PP-L2)."""
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                         start_new_session=True)
    try:
        out = p.communicate(timeout=limit)[0]
        return p.returncode, out
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        return "a timeout", p.communicate()[0] or ""


def check(derm, person, slug):
    return run_group(as_person(person, [derm, "agents", "plan", slug]), LIMIT)


class Driven:
    """One driven chat: derm's line and its arrival time, its stderr kept,
    JSON-RPC on stdio."""

    def __init__(self, argv):
        self.started = time.time()
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  start_new_session=True)
        self.err = []
        threading.Thread(target=self._err, daemon=True).start()
        self.buf = b""

    def _err(self):
        for line in self.p.stderr:
            self.err.append((time.time(), line.decode("utf-8", "replace").rstrip()))

    def send(self, m):
        self.p.stdin.write(json.dumps(m).encode() + b"\n")
        self.p.stdin.flush()
        return time.time()

    def wait_for(self, rid, secs):
        """(the response to request `rid` or None, when it came)."""
        end = time.time() + secs
        while time.time() < end:
            if b"\n" not in self.buf:
                r, _, _ = select.select([self.p.stdout], [], [], 0.5)
                if not r:
                    if self.p.poll() is not None:
                        return None, None
                    continue
                chunk = os.read(self.p.stdout.fileno(), 65536)
                if not chunk:
                    return None, None
                self.buf += chunk
                continue
            line, self.buf = self.buf.split(b"\n", 1)
            try:
                v = json.loads(line)
            except ValueError:
                continue
            if v.get("id") == rid and "method" not in v:
                return v, time.time()
        return None, None

    def said(self):
        lines = [x for _, x in self.err]
        return next((x for x in lines if x.startswith(SAID)), next((x for x in lines[-3:]), ""))

    def said_at(self):
        return next((t for t, x in self.err if x.startswith(SAID)), None)

    def end(self):
        try:
            self.p.stdin.close()
        except OSError:
            pass
        try:
            self.p.wait(timeout=END_GRACE)
        except subprocess.TimeoutExpired:
            os.killpg(self.p.pid, signal.SIGKILL)
            self.p.wait()


INIT = {"id": 1, "method": "initialize", "params": {"clientInfo": {"name": "derm-planpair", "title": None, "version": "0"}}}


def account_of(r):
    res = (r or {}).get("result")
    return isinstance(res, dict) and isinstance(res.get("account"), dict)


def up(c):
    """Send initialize; (the start's record for judge, whether it is up)."""
    c.send(INIT)
    a, _ = c.wait_for(1, LIMIT)
    s = {"said": c.said(), "answered": a is not None and "result" in a, "start": c.started, "line_at": c.said_at()}
    return s, s["answered"]


def records(person, since):
    """The person's signin.plan records since `since` (s), whatever their
    shape; as plancheck reads them (review PC-L2), every chat id."""
    out = []
    for f in sorted(glob.glob(f"/home/{person}/.local/share/derm/activity/*.jsonl")):
        with open(f, encoding="utf-8", errors="replace") as h:
            for line in h:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                e = r.get("event", r) if isinstance(r, dict) else None
                if isinstance(e, dict) and e.get("kind") == "signin.plan" and isinstance(e.get("at"), (int, float)) \
                        and e["at"] >= since * 1000:
                    out.append(e)
    return sorted(out, key=lambda e: e["at"])


def attempt(derm, person, slug, chat, delay, rid):
    """One try at M-1: the check starts, and `delay` s later the driver asks
    its chat to renew."""
    got = {}
    a = {"delay": delay, "cs": time.time(), "ds": None, "da": None, "driver": False}
    th = threading.Thread(target=lambda: got.update(check=check(derm, person, slug), ce=time.time()))
    th.start()
    time.sleep(delay)
    a["ds"] = chat.send({"id": rid, "method": "account/read", "params": {"refreshToken": True}})
    r, a["da"] = chat.wait_for(rid, LIMIT)
    a["driver"] = account_of(r)
    th.join()
    a["check"], a["ce"] = got["check"], got["ce"]
    return a


def main(derm, person, slug, cwd, folder):
    t0 = time.time()
    watch = Watch(os.path.join(folder, "auth.json"))
    watch.start()
    t = {"before": listing(folder)}
    try:
        rc, out = run_group([derm, "agents", "policy", slug, "--write"], LIMIT)
        t["policy"] = rc if isinstance(rc, int) else -1
        print(f"policy --write: exit {rc}; " + " | ".join(out.splitlines()[-3:])[:600])
        if t["policy"] == 0:
            run(derm, person, slug, cwd, folder, t, t0, watch)
    finally:
        watch.stop()
    word, why = judge(t)
    print(f"{word}: {why}")
    return 0 if word == "PASS" else 1


def run(derm, person, slug, cwd, folder, t, t0, watch):
    pair_at = time.time()
    chats = [Driven(as_person(person, driven_argv(derm, slug, cwd))) for _ in range(2)]
    try:
        t["pair"] = [up(c)[0] for c in chats]
    finally:
        for c in chats:
            c.end()
    for n, s in enumerate(t["pair"], 1):
        print(f"start {n} at {rel(s['start'], t0)}; derm's line at {rel(s['line_at'], t0)}: {s['said'][:300]}; "
              f"answered initialize: {s['answered']}")
    delay = first_delay(watch.times(), pair_at)
    chat = Driven(as_person(person, driven_argv(derm, slug, cwd)))
    t["attempts"], t["second"] = [], {"ds": None, "da": None, "driver": False}
    try:
        t["chat"], ok = up(chat)
        print(f"the chat for the renewal: start at {rel(t['chat']['start'], t0)}; derm's line at "
              f"{rel(t['chat']['line_at'], t0)}: {t['chat']['said'][:300]}; answered initialize: {ok}")
        if ok:
            chat.send({"method": "initialized"})
            for n in range(1, ATTEMPTS + 1):
                a = attempt(derm, person, slug, chat, delay, 10 + n)
                t["attempts"].append(a)
                shown, why = overlap(watch.times(), a)
                print(f"attempt {n}, the send {a['delay']:.3f} s after the check's start: check {rel(a['cs'], t0)} to "
                      f"{rel(a['ce'], t0)}, exit {a['check'][0]}; driver sent {rel(a['ds'], t0)}, answered "
                      f"{rel(a['da'], t0)}, got an account: {a['driver']}; {why}")
                if shown or a["check"][0] != 0 or not a["driver"]:
                    break
                delay = stagger(a, watch.times())
            sec = t["second"]
            sec["ds"] = chat.send({"id": 99, "method": "account/read", "params": {"refreshToken": True}})
            r, sec["da"] = chat.wait_for(99, LIMIT)
            sec["driver"] = account_of(r)
            print(f"second account/read on the same chat: sent {rel(sec['ds'], t0)}, answered {rel(sec['da'], t0)}, "
                  f"got an account: {sec['driver']}; rewrites inside: "
                  f"{[rel(x, t0) for x in inside(watch.times(), sec['ds'], sec['da'] or sec['ds'])]}")
    finally:
        chat.end()
    t["last"] = check(derm, person, slug)
    print(f"last check: exit {t['last'][0]}")
    time.sleep(5 * POLL)
    t["rewrites"] = watch.times()
    print(f"auth.json rewritten (root's lstat poll every {POLL} s) at: {[rel(x, t0) for x in t['rewrites']]}")
    for e in records(person, t0):
        d = e.get("detail") or {}
        print(f"record signin.plan at {rel(e['at'] / 1000, t0)}: chat {e.get('chatId')}, passed {d.get('passed')}, "
              f"plan {d.get('plan')}")
    t["after"] = listing(folder)
    print(f"sign-in folder before: {t['before']}; after: {t['after']}")


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
