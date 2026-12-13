"""Step planpair (goal G4 v3): condition 4 of Tony's C47 lift (13 Dec 22:45
PST), "a VM run with two driven Codex starts at the same moment on one account
shows the forced renewals don't race or sign the account out", and the build
review's M-1 case: a plan check while a running chat's own driver asks Codex
to renew. No model turn.

It needs a test-only build of the lift (opt/g4-c47-lift-2 on): a driven Codex
start on an account then runs derm's plan check, and Codex's app-server
starts after it. As root, first `derm agents policy box --write`, which pins
root's file to the sign-in (its own check). Then, as the person:

1. Two `derm run codex --boundary none --account box -- app-server` at once.
   Each must say the plan OpenAI named (derm's line) and answer the
   driver's `initialize`. derm runs the two checks one at a time (its flock
   on the sign-in folder); Codex's own renewals are not ordered by it.
2. One driven chat up; its driver sends `account/read` with
   `refreshToken: true` while `derm agents plan box` runs. The driver must get
   an account back, and the check must pass.
3. `derm agents plan box` once more: the account is still signed in.

Root reads the sign-in folder's names and sizes (lstat, never content) before
and after. PASS: all of the above, and the folder still holds a non-empty
auth.json and no `.auth-*` file Codex left half-saved. FAIL: a check refused,
a driver got no account, the last check refused (signed out), or a torn
folder. NOT SETTLED: anything else.

`judge` is pure; tests/auto/test_steps_planpair.py gives it forged runs.
"""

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


def driven_argv(derm, slug, cwd):
    return [derm, "run", "codex", "--boundary", "none", "--account", slug, "--cwd", cwd, "--", "app-server"]


def judge(t):
    """(word, why) from what the step saw."""
    for n, s in enumerate(t["pair"]):
        which = ("first", "second")[n]
        if not s["said"].startswith(SAID):
            return "FAIL", f"the {which} of the two starts did not pass its plan check: {s['said'][:300]}"
        if not s["answered"]:
            return "NOT SETTLED", f"the {which} of the two starts passed its check but Codex did not answer initialize"
    rc, text = t["renew"]["check"]
    if rc != 0 or CHECKED not in text:
        return "FAIL", "the check during the chat's own renewal did not pass: " + text.strip()[-300:]
    if not t["renew"]["driver"]:
        return "FAIL", "the chat's own renewal (account/read, refreshToken: true) gave its driver no account"
    rc, text = t["last"]
    if rc != 0 or CHECKED not in text:
        return "FAIL", "the last check refused: the account may be signed out: " + text.strip()[-300:]
    after = dict(t["after"])
    if after.get("auth.json", 0) <= 0:
        return "FAIL", f"the sign-in folder holds no non-empty auth.json after: {sorted(after)}"
    if any(n.startswith(".auth-") for n in after):
        return "FAIL", f"a half-saved file was left in the sign-in folder: {sorted(after)}"
    return "PASS", "two driven starts at once, a check during a chat's own renewal, and a last check all passed"


def listing(folder):
    """Names and sizes, by lstat, never content."""
    out = []
    for n in sorted(os.listdir(folder)):
        out.append((n, os.lstat(os.path.join(folder, n)).st_size))
    return out


def as_person(person, argv):
    uid = pwd.getpwnam(person).pw_uid
    return ["/usr/sbin/runuser", "-u", person, "--", "/usr/bin/env", "-i", f"HOME=/home/{person}",
            "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8", f"XDG_RUNTIME_DIR=/run/user/{uid}", *argv]


class Driven:
    """One driven chat: derm's line, its stderr kept, JSON-RPC on stdio."""

    def __init__(self, argv):
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  start_new_session=True)
        self.err = []
        threading.Thread(target=self._err, daemon=True).start()
        self.buf = b""

    def _err(self):
        for line in self.p.stderr:
            self.err.append(line.decode("utf-8", "replace").rstrip())

    def send(self, m):
        self.p.stdin.write(json.dumps(m).encode() + b"\n")
        self.p.stdin.flush()

    def wait_for(self, rid, secs):
        """The response to request `rid`, or None."""
        end = time.time() + secs
        while time.time() < end:
            if b"\n" not in self.buf:
                r, _, _ = select.select([self.p.stdout], [], [], 0.5)
                if not r:
                    if self.p.poll() is not None:
                        return None
                    continue
                chunk = os.read(self.p.stdout.fileno(), 65536)
                if not chunk:
                    return None
                self.buf += chunk
                continue
            line, self.buf = self.buf.split(b"\n", 1)
            try:
                v = json.loads(line)
            except ValueError:
                continue
            if v.get("id") == rid and "method" not in v:
                return v
        return None

    def said(self):
        return next((x for x in self.err if x.startswith(SAID)), next((x for x in self.err[-3:]), ""))

    def end(self):
        try:
            self.p.stdin.close()
        except OSError:
            pass
        try:
            self.p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(self.p.pid, signal.SIGKILL)
            self.p.wait()


INIT = {"id": 1, "method": "initialize", "params": {"clientInfo": {"name": "derm-planpair", "title": None, "version": "0"}}}


def check(derm, person, slug):
    p = subprocess.run(as_person(person, [derm, "agents", "plan", slug]), stdin=subprocess.DEVNULL, capture_output=True,
                       text=True, timeout=LIMIT, check=False)
    return p.returncode, p.stdout + p.stderr


def main(derm, person, slug, cwd, folder):
    t = {"before": listing(folder)}
    w = subprocess.run([derm, "agents", "policy", slug, "--write"], capture_output=True, text=True, timeout=LIMIT,
                       check=False)
    print(f"policy --write: exit {w.returncode}; " + " | ".join(w.stdout.splitlines()[-3:])[:600])
    chats = [Driven(as_person(person, driven_argv(derm, slug, cwd))) for _ in range(2)]
    try:
        for c in chats:
            c.send(INIT)
        answers = [c.wait_for(1, LIMIT) for c in chats]
        t["pair"] = [{"said": c.said(), "answered": a is not None and "result" in a} for c, a in zip(chats, answers, strict=True)]
    finally:
        for c in chats:
            c.end()
    for n, s in enumerate(t["pair"], 1):
        print(f"start {n}: {s['said'][:300]}; answered initialize: {s['answered']}")
    one = Driven(as_person(person, driven_argv(derm, slug, cwd)))
    try:
        one.send(INIT)
        up = one.wait_for(1, LIMIT)
        got = {}
        th = threading.Thread(target=lambda: got.update(check=check(derm, person, slug)))
        if up is not None:
            one.send({"method": "initialized"})
            one.send({"id": 2, "method": "account/read", "params": {"refreshToken": True}})
            th.start()
            r = one.wait_for(2, LIMIT)
            th.join(LIMIT)
        else:
            r = None
            got["check"] = (None, "the chat did not start: " + one.said())
        acct = (r or {}).get("result", {}).get("account") if isinstance((r or {}).get("result"), dict) else None
        t["renew"] = {"driver": isinstance(acct, dict), "check": got.get("check", (None, "no check ran"))}
    finally:
        one.end()
    print(f"during the chat's own renewal: driver got an account: {t['renew']['driver']}; "
          f"check exit {t['renew']['check'][0]}")
    t["last"] = check(derm, person, slug)
    print(f"last check: exit {t['last'][0]}")
    t["after"] = listing(folder)
    print(f"sign-in folder before: {t['before']}; after: {t['after']}")
    word, why = judge(t)
    print(f"{word}: {why}")
    return 0 if word == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
