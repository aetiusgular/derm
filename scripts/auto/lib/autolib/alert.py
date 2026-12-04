"""auto-alert (plan 3.7 row 20): one line to Tony's phone through ntfy, on a
topic of derm's own. Tony's ntfy is ntfy.sh with a topic name and no token
(note CI F13, F14), so derm's topic is a long random name kept as a secret.
At most one alert per problem per 6 hours, and one when it clears; priority
`default`, or `high` for a boot loop: below the GPU watchdog's `urgent` kill
alert. The line is scrubbed before it leaves."""

import os
import urllib.error
import urllib.request
from datetime import timedelta
from pathlib import Path

from .common import iso, known_secrets, load_cfg, now, parse_iso, read_json, read_secret, write_json  # noqa: F401
from .scrub import scrub_text

EVERY = timedelta(hours=6)
PRIORITIES = ("min", "low", "default", "high")


class Alerter:
    def __init__(self, cfg):
        self.cfg = cfg
        # Root (auto-recover, the boot unit) keeps its own alert state in its
        # own folder, never in one derm-auto can write (the review's 4a).
        folder = cfg.get("root_state", "/var/lib/derm-auto-root") if os.geteuid() == 0 else cfg["root"]
        self.path = Path(folder) / "alerts.json"
        self.store = read_json(self.path, {})

    def _post(self, line, priority, title):
        topic = read_secret(self.cfg, "ntfy-topic", required=False)
        if not topic:
            return False
        line, _ = scrub_text(line, known_secrets(self.cfg))
        req = urllib.request.Request(
            self.cfg["ntfy_base"].rstrip("/") + "/" + topic, data=line.encode(), method="POST",
            headers={"Title": title, "Priority": priority, "Tags": "derm"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return 200 <= r.status < 300
        except (urllib.error.URLError, OSError):
            return False

    @staticmethod
    def _check(line, priority):
        if any(c in line for c in "\r\n") or len(line) > 200:
            raise ValueError("an alert is one line of at most 200 characters")
        if priority not in PRIORITIES:
            raise ValueError("priority must be below the watchdog's urgent")

    def send(self, key, line, priority="default"):
        self._check(line, priority)
        t = now()
        rec = self.store.get(key, {})
        last = rec.get("sent")
        if last and t - parse_iso(last) < EVERY:
            # Told already: None, so root's outbox does not keep it as an
            # alert that could not leave (the fifth network-cut drill).
            return None
        if not self._post(line, priority, "derm"):
            return False
        self.store[key] = {"sent": iso(t), "open": True}
        write_json(self.path, self.store)
        return True

    def clear(self, key, line):
        self._check(line, "default")
        rec = self.store.get(key)
        if not rec or not rec.get("open"):
            return False
        if not self._post(line, "low", "derm: cleared"):
            return False
        rec["open"] = False
        rec["cleared"] = iso(now())
        write_json(self.path, self.store)
        return True


def send(key, line, priority="default", clear=False):
    a = Alerter(load_cfg())
    return a.clear(key, line) if clear else a.send(key, line, priority)
