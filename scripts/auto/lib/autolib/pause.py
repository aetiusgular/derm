"""auto-pause and auto-resume (plan 3.8, planned downtime):
`auto-pause rig "gaming until 23:00"`, `auto-pause mac "travel until Fri"`,
`auto-pause driver "my own Claude work until 18:00"`. A pause needs an end
time and ends by itself; `auto-resume <part>` ends it early. The watcher
copies pauses into heartbeat/ at its next check."""

import re
from datetime import timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from .common import iso, now, parse_iso, write_json

PARTS = ("rig", "mac", "driver")
DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]


def _end(reason, tz, t):
    m = re.search(r"\buntil\s+(.+)$", reason.strip(), re.I)
    if not m:
        raise ValueError('a pause needs an end: "<reason> until 23:00" or "until Fri"')
    what = m.group(1).strip().lower()
    local = t.astimezone(ZoneInfo(tz))
    hm = re.fullmatch(r"(\d{1,2}):(\d{2})", what)
    if hm:
        end = local.replace(hour=int(hm.group(1)), minute=int(hm.group(2)), second=0)
        if end <= local:
            end += timedelta(days=1)
        return end
    for i, d in enumerate(DAYS):
        if what.startswith(d):
            ahead = (i - local.weekday()) % 7 or 7
            return (local + timedelta(days=ahead)).replace(hour=0, minute=0, second=0)
    raise ValueError("cannot read the end time %r" % what)


def folder(cfg):
    """/var/lib/derm-auto-pause on the rig (group derm-auto-ctl, so Tony can
    pause without root); <root>/pause where the config names none."""
    return Path(cfg.get("pause_dir") or Path(cfg["root"]) / "pause")


folder_of = folder


def set_pause(folder, part, reason, tz="America/Los_Angeles"):
    if part not in PARTS:
        raise ValueError("part must be one of " + ", ".join(PARTS))
    if any(c in reason for c in "\r\n") or len(reason) > 120:
        raise ValueError("the reason is one short line")
    t = now()
    end = _end(reason, tz, t)
    write_json(Path(folder) / (part + ".json"), {"part": part, "reason": reason, "from": iso(t),
                                                 "until": iso(end.astimezone(ZoneInfo("UTC")))})
    return end


def resume(folder, part):
    if part not in PARTS:
        raise ValueError("part must be one of " + ", ".join(PARTS))
    p = Path(folder) / (part + ".json")
    if p.exists():
        p.unlink()


def _read(path):
    """A pause file, read without following a link or waiting on a FIFO, at
    most 4 KiB (root reads these in a folder Tony's group writes; the
    re-review's RR-16). Missing: None. Anything else unreadable: a marker that
    counts as a pause."""
    import os
    import stat
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError:
        return {"until": None}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 4096:
            return {"until": None}
        import json
        try:
            return json.loads(os.read(fd, 4097))
        except ValueError:
            return {"until": None}
    finally:
        os.close(fd)


def active(folder, t=None):
    t = t or now()
    out = []
    for part in PARTS:
        rec = _read(Path(folder) / (part + ".json"))
        try:
            if rec and parse_iso(rec["until"]) > t:
                out.append(part)
        except (KeyError, TypeError, ValueError):
            out.append(part)  # a pause file no one can read counts as a pause (fails safe)
    return out


def records(folder, t=None):
    t = t or now()
    return {p: _read(Path(folder) / (p + ".json")) for p in active(folder, t)}


def main(argv, resume_cmd=False):
    import sys
    from .common import load_cfg
    cfg = load_cfg()
    folder = folder_of(cfg)
    if resume_cmd:
        if len(argv) != 1:
            print("usage: auto-resume rig|mac|driver", file=sys.stderr)
            return 2
        resume(folder, argv[0])
        if argv[0] == "rig":
            from .recover import BootLog
            try:
                BootLog(Path(cfg.get("root_state", "/var/lib/derm-auto-root"))).resume()
            except PermissionError:
                print("the boot-loop guard is root's: sudo auto-resume rig clears it", file=sys.stderr)
        print("resumed " + argv[0])
        return 0
    if len(argv) != 2:
        print('usage: auto-pause rig|mac|driver "<reason> until <HH:MM|day>"', file=sys.stderr)
        return 2
    try:
        end = set_pause(folder, argv[0], argv[1], cfg.get("tz", "America/Los_Angeles"))
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2
    print("paused %s until %s" % (argv[0], end.strftime("%a %H:%M %Z")))
    return 0
