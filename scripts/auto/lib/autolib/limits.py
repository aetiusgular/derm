"""auto-limits (plan 3.10): a usage limit holds work, is probed every 15
minutes, and starts again by itself once it has reset.

Each harness's message is read from its source at its pin (note CI F5, F7;
tests/auto/standins/limits/README.md). The VM runs in UTC, so a reset time a
harness prints is UTC; one in another zone, or one that cannot be read, is
`unknown`, and then the probe runs every 15 minutes. A known reset is waited
for first, since whether a refused turn counts against a limit was not found
(note CI F9)."""

import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .common import (PushError, commit_push, iso, journal, load_cfg, local_time, parse_iso, read_json,  # noqa: F401
                     sync, write_json)
from .common import now as clock

KINDS = ("driver", "claude-code", "codex")
EVERY = timedelta(minutes=15)
LONG = timedelta(hours=12)
UTC = timezone.utc
MONTHS = {m: i + 1 for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"])}

# Claude Code 2.1.322 (its binary's strings): `You've hit your ${name}${suffix}`,
# where the name is one of A_e's (5-hour, weekly, Opus, Sonnet, Fable, usage
# credit, usage, session), `fast limit`, a bare `limit`, `monthly spend limit`,
# `channel's monthly spend limit`, `org's monthly usage limit` or `team's shared
# budget`, and the suffix may hold ` · resets <time> (<zone>)`, or ` · your
# <name> resets <time>`. Also `You're out of usage credits`, `You're out of extra
# usage` and `Your org is out of usage`. A spend limit holds work like any other
# (3.10): no turn can pass until it lifts, and no code is at fault.
CC_RE = re.compile(r"(?:You've hit your (?:[A-Za-z0-9'’-]+ ){0,3}(?:limit|budget)\b"
                   r"|You're out of (?:usage credits|extra usage)|Your org is out of usage)[^\n]*")
CC_RESET = re.compile(r"\bresets (?P<t>[^\u00b7\n]+?)\s*(?:\u00b7|$)")
# Codex 0.167.2: `You’ve hit your usage limit...` (U+2019), `...try again at <t>.`;
# its workspace texts `Your workspace is out of credits.` and `You hit your
# spend cap set ...` (its binary's strings).
CX_RE = re.compile(r"(?:You[’']ve hit your usage limit|Your workspace is out of credits|You hit your spend cap)[^\n]*")
CX_AT = re.compile(r"[Tt]ry again at (?P<t>[^\n]+?)\.\s*$")
CX_JSON = re.compile(r'"type"\s*:\s*"usage_limit_reached"')
CX_RESETS_AT = re.compile(r'"resets_at"\s*:\s*(\d{9,11})')


@dataclass
class Hit:
    kind: str
    reset: datetime | None
    line: str


def _clock(s):
    """`3pm`, `3:30pm`, `3:05 PM` -> (hour, minute)."""
    m = re.fullmatch(r"(\d{1,2})(?::(\d{2}))?\s*([ap])\.?m\.?", s.strip(), re.I)
    if not m:
        return None
    h, mi, ap = int(m.group(1)), int(m.group(2) or 0), m.group(3).lower()
    if not 1 <= h <= 12 or mi > 59:
        return None
    return (h % 12 + (12 if ap == "p" else 0), mi)


def _date_time(s, t):
    """`Dec 5, 3pm`, `Dec 5, 2027, 3pm` (Claude Code) or `Dec 4th, 2026 3:05 PM`
    (Codex) -> an aware UTC datetime, or None."""
    m = re.fullmatch(r"([A-Za-z]{3})\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(?:(\d{4}),?\s+)?(.+)", s.strip())
    if not m:
        return None
    mon = MONTHS.get(m.group(1).lower())
    hm = _clock(m.group(4))
    if not mon or not hm:
        return None
    year = int(m.group(3)) if m.group(3) else t.year
    try:
        dt = datetime(year, mon, int(m.group(2)), hm[0], hm[1], tzinfo=UTC)
    except ValueError:
        return None
    if not m.group(3) and dt < t - timedelta(days=180):
        dt = dt.replace(year=year + 1)
    return dt


def parse_reset(s, t):
    """A reset time in a harness's own words, read as UTC; None when it is in
    another zone or cannot be read."""
    s = s.strip()
    z = re.search(r"\(([^)]*)\)\s*$", s)
    if z:
        if z.group(1).strip() not in ("UTC", "Etc/UTC", "GMT", "Etc/GMT", "Universal", "Zulu"):
            return None
        s = s[:z.start()].strip()
    hm = _clock(s)
    if hm:
        dt = t.replace(hour=hm[0], minute=hm[1], second=0, microsecond=0)
        if dt <= t:
            dt += timedelta(days=1)
        return dt
    return _date_time(s, t)


MAX_RESET = timedelta(days=32)  # a monthly spend limit resets within a month


def _cap(reset, t):
    """A reset further out than a monthly limit can be is read as unknown, so
    text in a log cannot hold work for months (the review's finding 6b)."""
    return reset if reset and reset - t <= MAX_RESET else None


def detect(kind, text, t):
    """A usage limit of `kind` in a harness's output, or None."""
    hit = _detect(kind, text, t)
    if hit:
        hit.reset = _cap(hit.reset, t)
    return hit


def _detect(kind, text, t):
    if kind == "claude-code":
        m = CC_RE.search(text)
        if not m:
            return None
        r = CC_RESET.search(m.group(0))
        return Hit(kind, parse_reset(r.group("t"), t) if r else None, m.group(0).strip())
    if kind == "codex":
        m = CX_RE.search(text)
        if m:
            at = CX_AT.search(m.group(0))
            return Hit(kind, parse_reset(at.group("t"), t) if at else None, m.group(0).strip())
        if CX_JSON.search(text):
            r = CX_RESETS_AT.search(text)
            reset = datetime.fromtimestamp(int(r.group(1)), UTC) if r else None
            return Hit(kind, reset, "usage_limit_reached")
        return None
    raise ValueError("no limit message for " + kind)


class Store:
    """Open limits on the rig: {kind: {seen, reset, next, probes, alerted}}."""

    def __init__(self, path):
        self.path = Path(path)
        self.data = read_json(self.path, {}) or {}
        self._touched, self._cleared = set(), set()

    def _save(self):
        """The watcher and the worker both keep a Store; each save writes only
        the kinds this one changed over what the file holds now, so neither
        loses the other's (the review's finding 13)."""
        disk = read_json(self.path, {}) or {}
        for k in self._touched:
            if k in self.data:
                disk[k] = self.data[k]
        for k in self._cleared:
            disk.pop(k, None)
        for k, v in disk.items():
            if k not in self._touched:
                self.data[k] = v
        write_json(self.path, disk)

    def set(self, kind, key, value):
        self.data[kind][key] = value
        self._touched.add(kind)
        self._save()

    def kinds(self):
        return sorted(self.data)

    def get(self, kind):
        return self.data.get(kind)

    def open(self, kind, reset, t):
        if kind not in KINDS:
            raise ValueError(kind)
        rec = self.data.get(kind)
        if rec:
            if reset and (not rec.get("reset") or parse_iso(rec["reset"]) < reset):
                rec["reset"] = iso(reset)
                rec["next"] = iso(max(reset, t))
        else:
            first = reset if reset else t + EVERY
            self.data[kind] = {"seen": iso(t), "reset": iso(reset) if reset else None,
                               "next": iso(first), "probes": 0, "alerted": False}
        self._touched.add(kind)
        self._cleared.discard(kind)
        self._save()

    def due(self, t):
        return sorted(k for k, r in self.data.items() if parse_iso(r["next"]) <= t)

    def probe_failed(self, kind, t, reset):
        rec = self.data[kind]
        rec["probes"] += 1
        nxt = t + EVERY
        if reset and reset > nxt:
            rec["reset"] = iso(reset)
            nxt = reset
        rec["next"] = iso(nxt)
        self._touched.add(kind)
        self._save()

    def clear(self, kind):
        rec = self.data.pop(kind)
        self._touched.discard(kind)
        self._cleared.add(kind)
        self._save()
        return rec

    def wait_items(self):
        return ["limit:%s:%s" % (k, r["reset"] or "unknown") for k, r in sorted(self.data.items())]


def _queue(repo):
    return Path(repo) / "queue"


def _load(p):
    """A queue file as a dict, or None: one file no one can read stops no
    hold or release (the re-review's RR-14)."""
    try:
        req = json.loads(p.read_text())
    except (OSError, ValueError):
        return None
    return req if isinstance(req, dict) and isinstance(req.get("harnesses", []), list) else None


def hold(repo, kind):
    """Moves every queued request that has a `kind` turn to queue/held/,
    unchanged; returns their ids in order."""
    q = _queue(repo)
    held = q / "held"
    held.mkdir(exist_ok=True)
    moved = []
    for p in sorted(q.glob("*.json")):
        req = _load(p)
        if req and kind in req.get("harnesses", []):
            p.rename(held / p.name)
            moved.append(req["id"])
    return moved


def release(repo, kind, still_open=()):
    """Moves back every held request that needs `kind` and no other open
    limit; returns their ids in their old order (ids sort by time)."""
    q = _queue(repo)
    back = []
    for p in sorted((q / "held").glob("*.json")):
        req = _load(p)
        if not req:
            continue
        hs = req.get("harnesses", [])
        if kind in hs and not any(k in hs for k in still_open):
            p.rename(q / p.name)
            back.append(req["id"])
    return back


def check(cfg, store, probe, now=None, paused=(), alert=None):
    """One limit check: probe what is due, clear what passes, release held
    work, alert once past 12 hours and once when that clears. Returns
    {"cleared": [...], "probed": [...]}; the caller's fire rules run next in
    the same check. The two halves are check_store and release_held."""
    out = check_store(cfg, store, probe, now=now, paused=paused, alert=alert)
    release_held(cfg, store)
    return out


def check_store(cfg, store, probe, now=None, paused=(), alert=None, driver=True):
    """The half that reads and writes limits.json alone: the 12-hour alerts,
    each due probe's result, clear or fail. With `driver` false (the watcher's
    sync failed, review W16-1) the driver is not probed: its probe reads the
    clone's heartbeat and fires. The VM probes' results still count, so a
    probe main ran is never thrown away and not repeated every check."""
    t = now or clock()
    out = {"cleared": [], "probed": []}
    for kind in store.kinds():
        rec = store.get(kind)
        held_for = t - parse_iso(rec["seen"])
        if held_for > LONG and not rec.get("alerted") and alert:
            alert("limit-" + kind, "%s usage limit since %s; reset %s"
                  % (kind, local_time(cfg, rec["seen"]), local_time(cfg, rec["reset"])))
            store.set(kind, "alerted", True)
    vm_probed = False
    for kind in store.due(t):
        if kind == "driver" and (not driver or "driver" in paused):
            continue
        # One VM probe per check: each restores and starts the VM, and two
        # would not fit the watcher's run (the re-review's finding 2). The
        # others stay due for the next check.
        if kind != "driver" and vm_probed:
            continue
        ok = probe(kind)
        if ok is None:
            continue  # not probed in this check: its slot stays free (the third review's finding 3)
        if kind != "driver":
            vm_probed = True
        out["probed"].append(kind)
        if ok:
            rec = store.clear(kind)
            out["cleared"].append(kind)
            minutes = int((t - parse_iso(rec["seen"])).total_seconds() // 60)
            line = {"kind": kind, "seen": rec["seen"], "cleared": iso(t), "heldMinutes": minutes,
                    "probes": rec["probes"] + 1}
            log = Path(cfg["root"]) / "limits.log"
            with open(log, "a") as f:
                f.write(json.dumps(line, sort_keys=True) + "\n")
            journal("limit cleared: %s after %d min" % (kind, minutes))
            if rec.get("alerted") and alert:
                alert("limit-" + kind + "-cleared", "%s usage limit cleared after %d h" % (kind, minutes // 60),
                      clear=True)
        else:
            store.probe_failed(kind, t, None)
    return out


def release_held(cfg, store):
    """The half that reads and writes the clone: held work whose limits are
    all closed goes back to the queue. Run only when GitHub was reachable."""
    # Every check releases held work whose limits are all closed, not only on
    # the check that cleared one, so a release whose commit was lost (a push
    # that failed, a commit set aside) is made again (the second re-review's
    # R3-6). Work waiting for Qwen stays held: worker.release_qwen moves it.
    held = Path(cfg["results"]) / "queue" / "held"
    if held.is_dir() and any(held.glob("*.json")):
        repo = Path(cfg["results"])
        try:
            sync(repo, cfg)
        except RuntimeError:
            pass
        moved = []
        for kind in KINDS:
            if kind not in store.kinds():
                moved += release(repo, kind, still_open=list(store.kinds()) + ["qwen"])
        if moved:
            try:
                commit_push(repo, cfg, "limits: release " + ", ".join(moved))
            except PushError as e:
                journal("limits: release kept for the next push: %s" % e)
