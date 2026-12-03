"""auto-limits (plan 3.10): a usage limit holds work, is probed every 15
minutes, and starts again by itself. Each harness's message comes from its
source at its pin (standins/limits/README.md; note CI F5, F7)."""

import json
import unittest
from datetime import datetime, timedelta, timezone

from helpers import AutoCase, LIMITS, git
from autolib import limits, watch
from standins.http import FireServer

UTC = timezone.utc
NOW = datetime(2026, 12, 4, 10, 0, 0, tzinfo=UTC)


def msg(name):
    return (LIMITS / name).read_text()


class Detect(unittest.TestCase):
    def test_claude_codes_messages_and_resets(self):
        cases = {
            "claude-code-5h.txt": datetime(2026, 12, 4, 15, 0, tzinfo=UTC),
            "claude-code-weekly.txt": datetime(2026, 12, 5, 15, 0, tzinfo=UTC),
            "claude-code-opus.txt": datetime(2026, 12, 4, 15, 30, tzinfo=UTC),
            "claude-code-nodate.txt": None,
            # The separate research review (3 Dec): the other texts 2.1.322 prints.
            "claude-code-bare.txt": datetime(2026, 12, 4, 15, 0, tzinfo=UTC),
            "claude-code-fast.txt": datetime(2026, 12, 4, 15, 30, tzinfo=UTC),
            "claude-code-monthly-spend.txt": datetime(2027, 1, 1, 0, 0, tzinfo=UTC),
            "claude-code-team-budget.txt": None,
            "claude-code-credits.txt": None,
            "claude-code-extra.txt": None,
        }
        for name, reset in cases.items():
            hit = limits.detect("claude-code", "some output\n" + msg(name) + "more", NOW)
            self.assertIsNotNone(hit, name)
            self.assertEqual(hit.reset, reset, name)

    def test_codexs_messages_and_resets(self):
        cases = {
            "codex-pro-today.txt": datetime(2026, 12, 4, 15, 5, tzinfo=UTC),
            "codex-plus-later-day.txt": datetime(2026, 12, 4, 15, 5, tzinfo=UTC),
            "codex-nodate.txt": None,
            "codex-api-json.txt": datetime(2026, 12, 3, 16, 0, tzinfo=UTC),
            "codex-workspace-credits.txt": None,
            "codex-spend-cap.txt": None,
        }
        for name, reset in cases.items():
            hit = limits.detect("codex", msg(name), NOW)
            self.assertIsNotNone(hit, name)
            self.assertEqual(hit.reset, reset, name)

    def test_a_time_earlier_today_is_tomorrow(self):
        hit = limits.detect("claude-code", "You've hit your 5-hour limit · resets 9am (UTC)", NOW)
        self.assertEqual(hit.reset, datetime(2026, 12, 5, 9, 0, tzinfo=UTC))

    def test_a_reset_in_another_zone_is_unknown(self):
        hit = limits.detect("claude-code", "You've hit your 5-hour limit · resets 3pm (America/Los_Angeles)", NOW)
        self.assertIsNotNone(hit)
        self.assertIsNone(hit.reset)

    def test_other_text_is_not_a_limit(self):
        for text in ["You've hit your stride", "rate limit exceeded on the mirror",
                     "Server is temporarily limiting requests (not your usage limit)",
                     "You've hit your target", "the rate limit is fine"]:
            self.assertIsNone(limits.detect("claude-code", text, NOW), text)
            self.assertIsNone(limits.detect("codex", text, NOW), text)

    def test_a_message_of_one_harness_does_not_open_the_others(self):
        self.assertIsNone(limits.detect("codex", msg("claude-code-5h.txt"), NOW))
        self.assertIsNone(limits.detect("claude-code", msg("codex-pro-today.txt"), NOW))


class Store(AutoCase):
    def setUp(self):
        super().setUp()
        self.store = limits.Store(self.tmp / "var" / "limits.json")

    def test_a_known_reset_waits_for_it_then_probes_every_15_minutes(self):
        self.store.open("claude-code", NOW + timedelta(hours=2), NOW)
        self.assertEqual(self.store.due(NOW + timedelta(minutes=15)), [])
        self.assertEqual(self.store.due(NOW + timedelta(hours=2)), ["claude-code"])
        self.store.probe_failed("claude-code", NOW + timedelta(hours=2), None)
        self.assertEqual(self.store.due(NOW + timedelta(hours=2, minutes=14)), [])
        self.assertEqual(self.store.due(NOW + timedelta(hours=2, minutes=15)), ["claude-code"])

    def test_an_unknown_reset_probes_every_15_minutes(self):
        self.store.open("codex", None, NOW)
        self.assertEqual(self.store.due(NOW + timedelta(minutes=14)), [])
        self.assertEqual(self.store.due(NOW + timedelta(minutes=15)), ["codex"])

    def test_a_reset_already_past_at_the_next_check_probes_at_once(self):
        self.store.open("claude-code", NOW - timedelta(minutes=1), NOW - timedelta(hours=1))
        self.assertEqual(self.store.due(NOW), ["claude-code"])

    def test_the_wait_items_name_kind_and_reset(self):
        self.store.open("claude-code", datetime(2026, 12, 4, 15, 0, tzinfo=UTC), NOW)
        self.store.open("driver", None, NOW)
        self.assertEqual(sorted(self.store.wait_items()),
                         ["limit:claude-code:2026-12-04T15:00:00Z", "limit:driver:unknown"])

    def test_opening_twice_keeps_the_first_seen_time(self):
        self.store.open("codex", None, NOW)
        self.store.open("codex", None, NOW + timedelta(hours=1))
        self.assertEqual(self.store.get("codex")["seen"], "2026-12-04T10:00:00Z")


class Queue(AutoCase):
    def write_req(self, rid, harnesses):
        p = self.results / "queue" / (rid + ".json")
        p.write_text(json.dumps({"id": rid, "commit": "a" * 40, "branch": "integration/acct-p2",
                                 "suiteRef": "b" * 40, "suiteBranch": "auto/setup",
                                 "steps": ["r02"], "harnesses": harnesses}))
        git(self.results, "add", "-A")
        git(self.results, "commit", "-qm", "req " + rid)

    def test_held_requests_go_back_in_their_old_order(self):
        self.write_req("r-20261204-0001", ["claude-code"])
        self.write_req("r-20261204-0002", ["pi"])
        self.write_req("r-20261204-0003", ["claude-code", "codex"])
        moved = limits.hold(self.results, "claude-code")
        self.assertEqual(moved, ["r-20261204-0001", "r-20261204-0003"])
        self.assertTrue((self.results / "queue" / "r-20261204-0002.json").exists())
        self.assertTrue((self.results / "queue" / "held" / "r-20261204-0003.json").exists())
        back = limits.release(self.results, "claude-code")
        self.assertEqual(back, ["r-20261204-0001", "r-20261204-0003"])
        self.assertEqual(sorted(p.name for p in (self.results / "queue").glob("r-*.json")),
                         ["r-20261204-0001.json", "r-20261204-0002.json", "r-20261204-0003.json"])

    def test_a_request_held_by_two_limits_stays_held_until_both_clear(self):
        self.write_req("r-20261204-0003", ["claude-code", "codex"])
        limits.hold(self.results, "claude-code")
        limits.hold(self.results, "codex")
        self.assertEqual(limits.release(self.results, "claude-code", still_open=["codex"]), [])
        self.assertEqual(limits.release(self.results, "codex", still_open=[]), ["r-20261204-0003"])


class Check(AutoCase):
    """The whole check with stand-ins: a probe that fails changes nothing; one
    that passes clears, releases and lets the watcher fire in the same check."""

    def setUp(self):
        super().setUp()
        self.store = limits.Store(self.tmp / "var" / "limits.json")

    def test_a_failing_probe_leaves_the_item_and_the_queue_as_they_were(self):
        self.store.open("claude-code", None, NOW - timedelta(minutes=20))
        (self.results / "queue" / "held" / "r-1.json").write_text(json.dumps({"id": "r-1", "harnesses": ["claude-code"]}))
        # Committed, as every queue file on the rig is: the check's sync
        # discards what is not (the second re-review's R3-6).
        git(self.results, "add", "-A")
        git(self.results, "commit", "-qm", "held")
        git(self.results, "push", "-q")
        before = sorted(str(p) for p in (self.results / "queue").rglob("*.json"))
        out = limits.check(watch.load_cfg(), self.store, probe=lambda kind: False, now=NOW, alert=lambda *a, **k: None)
        self.assertEqual(out["cleared"], [])
        self.assertEqual(self.store.kinds(), ["claude-code"])
        self.assertEqual(sorted(str(p) for p in (self.results / "queue").rglob("*.json")), before)

    def test_a_passing_probe_clears_and_the_driver_fires_in_the_same_check(self):
        s = {"step": "A0", "status": "waiting", "updated": "2026-12-04T09:00:00Z", "session": "", "next": "A1",
             "waitsFor": ["limit:claude-code:unknown"], "note": ""}
        (self.results / "state.json").write_text(json.dumps(s))
        git(self.results, "commit", "-qam", "waiting")
        git(self.results, "push", "-q")
        self.store.open("claude-code", None, NOW - timedelta(minutes=20))
        with FireServer() as srv:
            self.secret("fire-token", srv.token)
            self.write_cfg(fire_url=srv.url + "/v1/claude_code/routines/{trigger}/fire", ci_api="")
            watch.run_check(watch.load_cfg(), health=lambda cfg: [], probe=lambda kind: True)
            self.assertEqual(len(srv.requests), 1)
        self.assertEqual(limits.Store(self.tmp / "var" / "limits.json").kinds(), [])
        self.assertEqual(json.loads(self.remote_file("state.json"))["waitsFor"], [])

    def test_a_paused_driver_is_not_probed(self):
        self.store.open("driver", None, NOW - timedelta(hours=1))
        probed = []
        limits.check(watch.load_cfg(), self.store, probe=lambda k: probed.append(k) or True, now=NOW,
                     paused=["driver"], alert=lambda *a, **k: None)
        self.assertEqual(probed, [])

    def test_twelve_hours_and_a_minute_bring_exactly_one_alert_and_one_when_it_clears(self):
        self.store.open("codex", None, NOW)
        sent = []
        t = NOW
        while t <= NOW + timedelta(hours=13):
            limits.check(watch.load_cfg(), self.store, probe=lambda k: False, now=t,
                         alert=lambda key, line, **kw: sent.append((key, line)))
            t += timedelta(minutes=15)
        self.assertEqual([k for k, _ in sent], ["limit-codex"])
        limits.check(watch.load_cfg(), self.store, probe=lambda k: True, now=t,
                     alert=lambda key, line, **kw: sent.append((key, line)))
        self.assertEqual([k for k, _ in sent], ["limit-codex", "limit-codex-cleared"])

    def test_a_limit_under_12_hours_alerts_nothing(self):
        self.store.open("codex", None, NOW)
        sent = []
        limits.check(watch.load_cfg(), self.store, probe=lambda k: True, now=NOW + timedelta(hours=11),
                     alert=lambda key, line, **kw: sent.append(key))
        self.assertEqual(sent, [])

    def test_the_digest_line_records_how_long_it_held(self):
        self.store.open("claude-code", None, NOW)
        limits.check(watch.load_cfg(), self.store, probe=lambda k: True, now=NOW + timedelta(hours=3),
                     alert=lambda *a, **k: None)
        log = (self.tmp / "var" / "limits.log").read_text().strip().splitlines()
        self.assertEqual(json.loads(log[-1])["heldMinutes"], 180)


if __name__ == "__main__":
    unittest.main()
