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

Anything else is not read as "nothing loaded": no answer, another status,
another type, a body too long, another shape, another key or state, or no
MemAvailable line. Each is a refusal with its reason, and the VM waits.
"""

import json
import urllib.error
import urllib.request

V266_KEYS = {"model", "state", "cmd", "proxy", "ttl", "name", "description"}
STATES = {"starting", "ready", "stopping"}
MAX_BODY = 1 << 20
WHY_MAX = 150  # "derm test VM not started: " + this fits the alerter's 200


class GateError(Exception):
    pass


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


def fetch_running(url, timeout=5):
    try:
        with urllib.request.urlopen(url.rstrip("/") + "/running", timeout=timeout) as r:
            if r.status != 200:
                raise GateError("it answered HTTP %d" % r.status)
            if r.headers.get_content_type() != "application/json":
                raise GateError("its answer is %s, not application/json" % _short(r.headers.get_content_type()))
            body = r.read(MAX_BODY + 1)
    except urllib.error.HTTPError as e:
        raise GateError("it answered HTTP %d" % e.code) from None
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise GateError("it did not answer (%s)" % _short(getattr(e, "reason", e))) from None
    if len(body) > MAX_BODY:
        raise GateError("its answer is over %d bytes" % MAX_BODY)
    return body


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
    if not isinstance(blocking, list) or not blocking or not all(isinstance(m, str) and m for m in blocking):
        return "the config's vm_blocking_models is not a list of model names"
    floor = cfg.get("vm_mem_floor_gib")
    if not isinstance(floor, (int, float)) or isinstance(floor, bool) or floor <= 0:
        return "the config's vm_mem_floor_gib is not a number of GiB"
    try:
        loaded = parse_running(fetch_running(cfg["vm_llama_url"]))
    except GateError as e:
        return "llama-swap's /running cannot be read: %s" % e
    held = ["%s (%s)" % (m, s) for m, s in loaded if m in blocking]
    if held:
        return "llama-swap has %s loaded; no VM starts while it is" % ", ".join(held)
    try:
        avail = mem_available_gib(cfg.get("meminfo", "/proc/meminfo"))
    except GateError as e:
        return str(e)
    if avail < floor:
        return "MemAvailable is %.1f GiB, under the %g GiB floor" % (avail, floor)
    return None
