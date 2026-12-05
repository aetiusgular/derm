"""Tony, 4 Dec 18:35: "yes to both" to two changes offered at 18:31: the
watcher every 5 minutes instead of 15, and alert times in Pacific instead of
UTC.

The watcher's cadence is its timer's OnUnitActiveSec (systemd.timer(5):
"relative to when the unit the timer unit is activating was last
activated"). An alert's clock time is shown in the config's `tz`, the key
auto-pause already reads (pause.py, default America/Los_Angeles), with the
zone's own abbreviation (%Z from ZoneInfo's tzname: PST or PDT), so a line
read in March is never an hour off. The 12-hour clock is %I with its zero
stripped, not glibc's %-I (a platform extension, not in Python's portable
set)."""

import json
import os
from datetime import datetime, timedelta, timezone

from helpers import AutoCase, REPO
from autolib import common, limits, watch
from standins.http import FireServer

UNITS = REPO / "scripts" / "auto" / "units"


class WatcherEveryFiveMinutes(AutoCase):
    def test_the_timer_runs_the_check_every_5_minutes(self):
        timer = (UNITS / "derm-auto-watch.timer").read_text()
        self.assertIn("OnUnitActiveSec=5min\n", timer)
        self.assertNotIn("15min", timer)
        self.assertIn("5-minute check", timer)

    def test_the_service_names_the_same_cadence(self):
        svc = (UNITS / "derm-auto-watch.service").read_text()
        self.assertIn("5-minute check", svc)
        self.assertNotIn("15-minute", svc)


class LocalTime(AutoCase):
    def test_a_winter_time_reads_in_pacific_standard_time(self):
        self.assertEqual(common.local_time({}, "2026-12-05T02:31:06Z"), "6:31 PM PST")

    def test_a_summer_time_reads_in_pacific_daylight_time(self):
        self.assertEqual(common.local_time({}, "2027-07-01T13:40:00Z"), "6:40 AM PDT")

    def test_the_config_zone_is_used(self):
        self.assertEqual(common.local_time({"tz": "UTC"}, "2026-12-05T02:31:06Z"), "2:31 AM UTC")

    def test_noon_and_midnight(self):
        self.assertEqual(common.local_time({}, "2026-12-04T20:00:00Z"), "12:00 PM PST")
        self.assertEqual(common.local_time({}, "2026-12-05T08:05:00Z"), "12:05 AM PST")

    def test_a_time_that_cannot_be_read_is_shown_as_it_is(self):
        self.assertEqual(common.local_time({}, "unknown"), "unknown")
        self.assertEqual(common.local_time({}, None), "unknown")


class AlertLinesInPacific(AutoCase):
    def run_watch(self):
        sent = []
        with FireServer() as srv:
            self.secret("fire-token", srv.token)
            self.write_cfg(fire_url=srv.url + "/v1/claude_code/routines/{trigger}/fire", ci_api="")
            watch.run_check(watch.load_cfg(), health=lambda cfg: [], probe=lambda k: False,
                            alert=lambda key, line, **kw: sent.append(line) or True)
        return sent

    def test_the_reboot_line_says_when_the_rig_came_back_in_pacific(self):
        rs = self.tmp / "rootstate"
        rs.mkdir()
        (rs / "boot-report.json").write_text(json.dumps(
            {"bootId": "b10", "at": "2026-12-04T18:58:17Z", "unplanned": False,
             "cause": "auto-recover: network", "prevTail": []}))
        os.chmod(rs / "boot-report.json", 0o644)
        self.write_cfg(root_state=str(rs))
        boots = [s for s in self.run_watch() if "rebooted" in s]
        self.assertEqual(boots, ["rig rebooted by itself (auto-recover: network); back 10:58 AM PST"])

    def test_the_unpushed_line_says_since_when_in_pacific(self):
        self.set_now(datetime(2026, 12, 5, 4, 0, tzinfo=timezone.utc))
        (self.tmp / "var" / "unpushed.json").write_text(json.dumps({"since": "2026-12-05T02:31:06Z"}))
        lines = [s for s in self.run_watch() if "not pushed" in s]
        self.assertEqual(lines, ["derm results: commits on the rig not pushed since 6:31 PM PST"])

    def test_the_long_limit_line_gives_both_times_in_pacific(self):
        t = datetime(2026, 12, 5, 4, 0, tzinfo=timezone.utc)
        store = limits.Store(self.tmp / "var" / "limits.json")
        store.open("codex", t + timedelta(hours=2), t - timedelta(hours=13))
        sent = []
        limits.check(common.load_cfg(), store, lambda k: False, now=t,
                     alert=lambda key, line, **kw: sent.append(line) or True)
        self.assertEqual(sent, ["codex usage limit since 7:00 AM PST; reset 10:00 PM PST"])

    def test_a_long_limit_with_no_known_reset_says_unknown(self):
        t = datetime(2026, 12, 5, 4, 0, tzinfo=timezone.utc)
        store = limits.Store(self.tmp / "var" / "limits.json")
        store.open("codex", None, t - timedelta(hours=13))
        sent = []
        limits.check(common.load_cfg(), store, lambda k: False, now=t,
                     alert=lambda key, line, **kw: sent.append(line) or True)
        self.assertEqual(sent, ["codex usage limit since 7:00 AM PST; reset unknown"])
