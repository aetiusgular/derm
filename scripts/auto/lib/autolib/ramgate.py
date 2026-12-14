"""The RAM gate before a VM start (Tony's yes, 13 Dec 2026; research note
vm2_research.md sections 1.6 and 4, vm2_status.md decision 3).

A MemAvailable floor does not see model weights llama.cpp maps with mmap:
the kernel counts those pages as reclaimable, so a VM start would push the
model out (I, the note's 1.6). So the worker asks llama-swap what is loaded,
at the endpoint it already calls (/running), and starts no VM while a model
named in the root-owned config list `vm_blocking_models` is loaded (default
the Flash-Next entry, `qwen-flashnext`: its id on the rig, test_qwen_pin.py).
It keeps a MemAvailable floor, `vm_mem_floor_gib` (20 GiB), for everything
else.

/running at llama-swap v266 (read in its source): GET, behind its API-key
middleware (internal/server/server.go:358, :411), answers
`{"running": [{"model", "state", "cmd", "proxy", "ttl", "name",
"description"}]}` as application/json, one entry per local process that is
not stopped or shut down (internal/server/api.go:327-367,
internal/router/base.go:374-386), so a state is starting, ready or stopping
(internal/process/process.go:14-20). Every one of those holds or is taking
its memory, so each counts as loaded.

A live but wrong answer is never read as "nothing loaded": another status
(an API key's 401 too), another type, a body too long, another shape,
another key or state. Each is a refusal with its reason, and the VM waits.

No answer at all (refused, or timed out) is llama-swap stopped (review round
28, RG-10). Then /proc is read as recover.gpu_users reads it, and the start
goes on only if no llama-server's command line names a blocking model, and
MemAvailable clears the floor. The scan fails closed: a /proc that does not
show pid 1 (hidepid hides other users' processes), a process whose name or
command line cannot be read, or a llama-server with none, is a refusal. It
sees a model only if its id is on llama-server's command line (llama-swap
passes the entry's cmd, which names a model file unless it says --alias
<id>): scripts/auto/README.md has the install check.

Ids match whatever their case and surrounding space (round 28, the nit).
"""

import json
import os
import socket
import urllib.error
import urllib.request

from .common import journal

V266_KEYS = {"model", "state", "cmd", "proxy", "ttl", "name", "description"}
STATES = {"starting", "ready", "stopping"}
MAX_BODY = 1 << 20
WHY_MAX = 150  # "derm test VM not started: " + this fits the alerter's 200
TIMEOUT = 5


class GateError(Exception):
    pass


class GateDown(GateError):
    """No answer at all: refused, or timed out."""


def _no_answer(err):
    return isinstance(err, (ConnectionRefusedError, TimeoutError, socket.timeout))


def _short(s):
    s = " ".join(str(s).split())
    return s if len(s) <= 60 else s[:57] + "..."


def parse_running(body):
    """[(model, state)] from /running's answer, or GateError naming what is
    not v266's shape."""
    try:
        d = json.loads(body)
    except ValueError:
        raise GateError("its answer is not JSON") from None
    if not isinstance(d, dict) or set(d) != {"running"}:
        raise GateError("its answer is not {\"running\": [...]} (keys: %s)" % _short(
            ",".join(sorted(map(str, d))) if isinstance(d, dict) else type(d).__name__))
    if not isinstance(d["running"], list):
        raise GateError("its \"running\" is not a list")
    out = []
    for e in d["running"]:
        if not isinstance(e, dict):
            raise GateError("an entry of \"running\" is not an object")
        extra = set(e) - V266_KEYS
        if extra or not {"model", "state"} <= set(e):
            raise GateError("an entry has keys this does not know or lacks model/state (%s)" % _short(
                ",".join(sorted(map(str, extra or {"model", "state"} - set(e))))))
        if not isinstance(e["model"], str) or not e["model"]:
            raise GateError("an entry's model is not a name")
        if e["state"] not in STATES:
            raise GateError("an entry's state is %s, not starting, ready or stopping" % _short(e["state"]))
        out.append((e["model"], e["state"]))
    return out


def fetch_running(url, timeout=None):
    """/running's body; GateDown when nothing answers (refused, or timed out
    before an answer), GateError for any other failure or a wrong answer."""
    try:
        r = urllib.request.urlopen(url.rstrip("/") + "/running", timeout=timeout or TIMEOUT)
    except urllib.error.HTTPError as e:
        raise GateError("it answered HTTP %d" % e.code) from None
    except urllib.error.URLError as e:
        if _no_answer(e.reason):
            raise GateDown("it did not answer (%s)" % _short(e.reason)) from None
        raise GateError("it could not be asked (%s)" % _short(e.reason)) from None
    except OSError as e:
        if _no_answer(e):
            raise GateDown("it did not answer (%s)" % _short(e)) from None
        raise GateError("it could not be asked (%s)" % _short(e)) from None
    except ValueError as e:
        raise GateError("it could not be asked (%s)" % _short(e)) from None
    with r:
        if r.status != 200:
            raise GateError("it answered HTTP %d" % r.status)
        if r.headers.get_content_type() != "application/json":
            raise GateError("its answer is %s, not application/json" % _short(r.headers.get_content_type()))
        try:
            body = r.read(MAX_BODY + 1)
        except OSError as e:
            raise GateError("its answer broke off (%s)" % _short(e)) from None
    if len(body) > MAX_BODY:
        raise GateError("its answer is over %d bytes" % MAX_BODY)
    return body


def _norm(name):
    return name.strip().lower()


def scan_llama(proc, blocking):
    """With llama-swap not answering: why a llama-server may hold a blocking
    model, or None. `blocking` is normalized (_norm). Fails closed."""
    try:
        pids = os.listdir(proc)
    except OSError as e:
        return "the process list (/proc) at %s cannot be read (%s)" % (proc, e.strerror)
    if "1" not in pids:
        return "the process list (/proc) does not show pid 1: other users' processes may be hidden"
    for pid in sorted((p for p in pids if p.isdigit()), key=int):
        d = os.path.join(proc, pid)
        try:
            with open(os.path.join(d, "comm"), "rb") as f:
                comm = f.read().decode("utf-8", "replace").strip()
            with open(os.path.join(d, "cmdline"), "rb") as f:
                raw = f.read()
        except (FileNotFoundError, ProcessLookupError):
            continue  # it ended meanwhile
        except OSError:
            return "process %s's name or command line cannot be read (/proc)" % pid
        argv = [a.decode("utf-8", "replace") for a in raw.split(b"\0") if a]
        if comm != "llama-server" and not (argv and os.path.basename(argv[0]) == "llama-server"):
            continue
        if not argv:
            return "llama-server (pid %s) shows no command line (/proc)" % pid
        line = _norm(" ".join(argv))
        hits = [b for b in blocking if b in line]
        if hits:
            return "llama-server (pid %s) names %s" % (pid, ", ".join(hits))
    return None


def mem_available_gib(path="/proc/meminfo"):
    """MemAvailable in GiB; /proc/meminfo's "kB" are KiB (fs/proc/meminfo.c,
    show_val_kb)."""
    try:
        with open(path) as f:
            lines = f.read().splitlines()
    except OSError as e:
        raise GateError("%s cannot be read (%s)" % (path, e.strerror)) from None
    for line in lines:
        f = line.split()
        if f[:1] == ["MemAvailable:"]:
            if len(f) != 3 or f[2] != "kB" or not f[1].isdigit():
                raise GateError("%s's MemAvailable line is not \"<n> kB\"" % path)
            return int(f[1]) / (1024 * 1024)
    raise GateError("%s has no MemAvailable line" % path)


def refusal(cfg):
    """Why no VM may start now, in one line of at most WHY_MAX characters,
    or None."""
    why = _refusal(cfg)
    if why is None:
        return None
    why = " ".join(why.split())
    return why if len(why) <= WHY_MAX else why[: WHY_MAX - 3] + "..."


def _refusal(cfg):
    blocking = cfg.get("vm_blocking_models")
    if not isinstance(blocking, list) or not blocking or not all(isinstance(m, str) and _norm(m) for m in blocking):
        return "the config's vm_blocking_models is not a list of model names"
    blocking = [_norm(m) for m in blocking]
    floor = cfg.get("vm_mem_floor_gib")
    if not isinstance(floor, (int, float)) or isinstance(floor, bool) or floor <= 0:
        return "the config's vm_mem_floor_gib is not a number of GiB"
    try:
        loaded = parse_running(fetch_running(cfg["vm_llama_url"]))
    except GateDown as e:
        why = scan_llama(cfg.get("proc", "/proc"), blocking)
        if why:
            return "llama-swap's /running did not answer, and %s" % why
        loaded = []
        journal("ram gate: llama-swap's /running %s; no llama-server names %s" % (e, ", ".join(blocking)))
    except GateError as e:
        return "llama-swap's /running cannot be read: %s" % e
    held = ["%s (%s)" % (m.strip(), s) for m, s in loaded if _norm(m) in blocking]
    if held:
        return "llama-swap has %s loaded; no VM starts while it is" % ", ".join(held)
    try:
        avail = mem_available_gib(cfg.get("meminfo", "/proc/meminfo"))
    except GateError as e:
        return str(e)
    if avail < floor:
        return "MemAvailable is %.1f GiB, under the %g GiB floor" % (avail, floor)
    return None
