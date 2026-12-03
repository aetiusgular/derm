"""auto-budget (plan 3.7 row 10, AC-7): counts per UTC day against the caps.
Over a cap the watcher holds fires and the worker holds runs, and say so."""

import fcntl
import os
from pathlib import Path

from .common import load_cfg, now, read_json, write_json  # noqa: F401

CAPS = {"fires": "fires_per_day", "jev_usd": "jev_usd_per_day", "test_turns": "test_turns_per_day"}


class Budget:
    def __init__(self, cfg):
        self.caps = cfg.get("budget", {})
        self.path = Path(cfg["root"]) / "budget.json"
        self.day = now().strftime("%Y-%m-%d")
        data = read_json(self.path, {})
        self.counts = data.get("counts", {}) if data.get("day") == self.day else {}

    def used(self, what):
        return self.counts.get(what, 0)

    def allow(self, what, amount=1):
        cap = self.caps.get(CAPS[what])
        if cap is None:
            return True
        return self.used(what) + amount <= cap + 1e-9

    def add(self, what, amount=1):
        """Adds to what the file holds now, under its own lock, on today's
        date as it is now, so two writers lose no count and an object made
        before midnight does not write yesterday over today (the reviews' 13
        and RR-13)."""
        lock = os.open(str(self.path) + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.day = now().strftime("%Y-%m-%d")
            data = read_json(self.path, {}) or {}
            counts = data.get("counts", {}) if data.get("day") == self.day else {}
            counts[what] = counts.get(what, 0) + amount
            self.counts = counts
            write_json(self.path, {"day": self.day, "counts": counts})
        finally:
            os.close(lock)

    def summary(self):
        return {k: {"used": round(self.used(k), 4), "cap": self.caps.get(v)} for k, v in CAPS.items()}
