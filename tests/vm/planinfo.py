"""Step planinfo (goal G4): does a harness say which plan its sign-in has, and
does it need the network for that? No model turn.

As the account, at the installed versions: `claude auth status --json`, and
Codex's `account/read` over `codex app-server`. Each runs in a network of its own
with loopback alone, so nothing it does can renew or end the sign-in. There the
kernel's counters tell whether it tried to send anything, and a stand-in for the
resolver, which knows no name, tells whether it asked for a sign-in host.

The answer stays in memory. Printed: key names that look like a schema's, the
plan where it is one of PLANS, counts and times. No other value, no text of the
program's, and of an error only its type.
"""

import contextlib
import json
import os
import pwd
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

PATH = "/usr/local/bin:/usr/bin:/bin"
LIMIT = 30
# The programs a limit ended, in this process.
killed = []
PLANS = {
    # Claude Code's plans, and Codex 0.167.2's PlanType (protocol/src/account.rs).
    "free", "pro", "max", "team", "enterprise",
    "go", "plus", "prolite", "promax", "self_serve_business_prolite", "self_serve_business_usage_based", "business", "ent26",
    "enterprise_cbp_automation", "enterprise_cbp_usage_based", "edu", "edu_plus", "edu_pro", "sci", "sci_plus", "unknown",
}  # fmt: skip
PLAN_KEYS = {"subscriptionType", "planType"}
IN = {"account", "workspaceRouting"}  # Codex's (app-server-protocol/src/protocol/v2/account.rs)
SCHEMA = re.compile(r"[a-z]{1,20}([A-Z][a-z]{0,20}){0,5}")
# crates/derm-cli/src/agents/harness.rs: where each renews its sign-in.
HOSTS = {"platform.claude.com": "renews the sign-in", "auth.openai.com": "renews the sign-in", "api.anthropic.com": "",
         "chatgpt.com": "", "api.openai.com": ""}
COUNTED = {"Tcp:ActiveOpens", "Udp:OutDatagrams", "Ip:OutNoRoutes", "Udp6OutDatagrams", "Ip6OutNoRoutes"}
VARLINK = ("/run/systemd/resolve/io.systemd.Resolve", "/run/systemd/resolve/io.systemd.Resolve.Monitor")


class Told(Exception):
    """An error whose text is this file's own."""


def said(v, at=""):
    """The lines for an answer: each key's path, and a plan by a fixed word.
    Another object can be a map whose keys are names, so only IN is opened."""
    for k in sorted(v):
        name = at + (k if SCHEMA.fullmatch(k) else "(a key that is no plain name)")
        if k in PLAN_KEYS:
            word = v[k] if isinstance(v[k], str) and v[k] in PLANS else "null" if v[k] is None else "another value"
            yield f"{name} = {word}"
        elif isinstance(v[k], dict) and k in IN:
            yield name
            yield from said(v[k], name + ".")
        else:
            yield name + (", an object or a list, not opened" if isinstance(v[k], (dict, list)) else "")


def counters():
    out = {}
    with open("/proc/self/net/snmp", encoding="ascii") as f:
        rows = [x.split() for x in f]
    for names, values in zip(rows[::2], rows[1::2], strict=True):
        out.update({names[0] + n: int(x) for n, x in zip(names[1:], values[1:], strict=True)})
    with contextlib.suppress(FileNotFoundError), open("/proc/self/net/snmp6", encoding="ascii") as f:
        out.update({x.split()[0]: int(x.split()[1]) for x in f})
    return {k: v for k, v in out.items() if k in COUNTED}


def question(packet):
    """The name a DNS query asks for, and where its question ends."""
    i, parts = 12, []
    while packet[i]:
        parts.append(packet[i + 1:i + 1 + packet[i]].decode("ascii", "replace"))
        i += 1 + packet[i]
    return ".".join(parts).lower(), i + 5


def resolver(asked):
    """Answers every query on loopback with "no such name"."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.53", 53))

    def serve():
        while True:
            q, who = s.recvfrom(4096)
            with contextlib.suppress(Exception):
                name, end = question(q)
                asked.append(name)
                s.sendto(q[:2] + b"\x81\x83" + q[4:6] + bytes(6) + q[12:end], who)

    threading.Thread(target=serve, daemon=True).start()


def own_network():
    """In this process's own network and mount namespaces (`unshare`)."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True, capture_output=True)
    subprocess.run(["mount", "-t", "tmpfs", "none", "/mnt"], check=True, capture_output=True)
    for name, text in (("resolv.conf", "nameserver 127.0.0.53\n"), ("hosts", "127.0.0.1 localhost\n")):
        with open("/mnt/" + name, "w", encoding="ascii") as f:
            f.write(text)
        subprocess.run(["mount", "--bind", "/mnt/" + name, os.path.realpath("/etc/" + name)], check=True, capture_output=True)
    # glibc may ask systemd-resolved by these, which would leave this network.
    for p in VARLINK:
        if os.path.exists(p):
            subprocess.run(["mount", "--bind", "/dev/null", p], check=True, capture_output=True)
    with contextlib.suppress(OSError), socket.create_connection(("192.0.2.1", 443), 3):
        raise Told("this network is not closed")


def start(user, home, env, argv):
    who = pwd.getpwnam(user)
    words = ["setpriv", f"--reuid={who.pw_uid}", f"--regid={who.pw_gid}", "--clear-groups", "--no-new-privs", "--", "env", "-i",
             f"HOME={home}", f"PATH={PATH}", "LANG=C.UTF-8", *(f"{k}={v}" for k, v in env.items()), *argv]
    return subprocess.Popen(words, cwd=home, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            start_new_session=True)


def kill(p):
    with contextlib.suppress(ProcessLookupError):
        os.killpg(p.pid, signal.SIGKILL)


def end(p):
    kill(p)
    p.wait()
    for f in (p.stdin, p.stdout):
        with contextlib.suppress(OSError):
            f.close()


def claude(user, home, store, more=None, words=(), limit=None):
    env = {"CLAUDE_SECURESTORAGE_CONFIG_DIR": store, "DISABLE_AUTOUPDATER": "1", "DISABLE_UPDATES": "1", **(more or {})}
    p = start(user, home, env, ["claude", *words, "auth", "status", "--json"])
    try:
        out = p.communicate(timeout=limit or LIMIT)[0]
    except subprocess.TimeoutExpired:
        killed.append("claude")
        raise
    finally:
        end(p)
    return json.loads(out), p.returncode == 0


def codex(user, home, store, more=None, refresh=False, limit=None):
    """CODEX_HOME is a folder of its own, with the links a derm chat has, so
    Codex's state does not go into the sign-in volume."""
    for n in ("auth.json", "auth.lock"):
        os.symlink(f"{store}/{n}", f"{home}/{n}")
    off = [x for k in ("check_for_update_on_startup", "features.plugins", "features.apps", "analytics.enabled")
           for x in ("-c", k + "=false")]
    p = start(user, home, {"CODEX_HOME": home, **(more or {})}, ["codex", "app-server", *off])
    stop = threading.Timer(limit or LIMIT, lambda: (killed.append("codex"), kill(p)))
    stop.start()
    try:
        info = {"clientInfo": {"name": "derm-planinfo", "title": None, "version": "0"}}
        for m in ({"id": 1, "method": "initialize", "params": info}, {"method": "initialized"},
                  {"id": 2, "method": "account/read", "params": {"refreshToken": refresh}}):
            p.stdin.write(json.dumps(m).encode() + b"\n")
        p.stdin.flush()
        for line in p.stdout:
            v = json.loads(line)
            if v.get("id") == 2 and "method" not in v:
                if "result" not in v:
                    raise Told("account/read gave an error")
                return v["result"], isinstance(v["result"].get("account"), dict)
        raise Told("no answer to account/read")
    finally:
        stop.cancel()
        end(p)


ASK = {"claude-code": ("claude", claude), "codex": ("codex", codex)}


def on_term():
    """Review P-2: the step's timeout sends SIGTERM. It becomes an exit, so every
    `finally` ends the programs started as the account (their own sessions)."""
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))


def inside(harness, user, store):
    on_term()
    program, ask = ASK[harness]
    own_network()
    asked = []
    resolver(asked)
    # The control: the counters and the resolver do see a try.
    before = counters()
    with contextlib.suppress(OSError):
        socket.getaddrinfo("control.invalid", 443)
    with contextlib.suppress(OSError):
        socket.create_connection(("192.0.2.1", 443), 3)
    moved = [k for k, n in counters().items() if n > before[k]]
    if "Ip:OutNoRoutes" not in moved or "control.invalid" not in asked:
        raise Told("the control was not seen, so no answer about the network would count")
    home = tempfile.mkdtemp(prefix="planinfo-", dir="/var/tmp")
    try:
        os.chown(home, pwd.getpwnam(user).pw_uid, pwd.getpwnam(user).pw_gid)
        p = start(user, home, {}, [program, "--version"])
        try:
            version = re.search(rb"\d{1,3}\.\d{1,3}\.\d{1,4}", p.communicate(timeout=LIMIT)[0])
        finally:
            end(p)
        print(f"{harness} {version[0].decode() if version else '(version not read)'}, with no network:")
        del asked[:]
        signed_in = measure(lambda: ask(user, home, store), asked)
    finally:
        shutil.rmtree(home)
    if not signed_in:
        raise Told("it says there is no sign-in, so a missing plan shows nothing")


def measure(ask, asked, count=True):
    """The answer's lines, then, on every path (review P-1), the time, the
    counters that moved and the names asked for. Without `count`, no counters:
    outside a network of its own they count the whole machine."""
    before, t, how = counters() if count else {}, time.monotonic(), "no answer"
    try:
        answer, signed_in = ask()
        how = "answered"
        for line in said(answer):
            print(f"    key {line}")
        return signed_in
    finally:
        print(f"    {how} after {time.monotonic() - t:.1f} s")
        if count:
            tried = {k: n - before[k] for k, n in counters().items() if n > before[k]}
            print("    network: " + (", ".join(f"{k} {n}" for k, n in sorted(tried.items())) if tried else "it tried nothing"))
        for name in sorted({n if n in HOSTS else "another name" for n in asked}):
            print(f"    asked for {name}" + (f": it wants to reach the host that {HOSTS[name]}" if HOSTS.get(name) else ""))
        sys.stdout.flush()


def fail_unsigned():
    raise Told("it says there is no sign-in, so a missing plan shows nothing")


def safely(f, *a):
    try:
        f(*a)
    except Told as e:
        print(f"FAIL: {e}")
    except BaseException as e:  # its text can hold the answer
        print(f"FAIL: {type(e).__name__}")
    else:
        return 0
    return 1


def main(user, stores):
    me, bad = os.path.abspath(__file__), 0
    for h in ASK:
        if not stat.S_ISDIR(os.stat(f"{stores}/{h}").st_mode):
            raise Told("no sign-in store")
        sys.stdout.flush()
        words = ["unshare", "--net", "--mount", "--propagation", "private", "--", sys.executable, "-I", me, "inside", h]
        inner = subprocess.Popen([*words, user, f"{stores}/{h}"], stderr=subprocess.DEVNULL)
        # Review P-2: the step's SIGTERM goes on to the inner run, which ends its own.
        signal.signal(signal.SIGTERM, lambda *_, inner=inner: (inner.terminate(), inner.wait(20), sys.exit(143)))
        bad |= inner.wait()
    if bad:
        raise Told("not every harness answered as signed in")
    print("PASS: both answered")


if __name__ == "__main__":
    sys.exit(safely(inside, *sys.argv[2:]) if sys.argv[1] == "inside" else safely(main, *sys.argv[1:]))
