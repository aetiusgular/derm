"""The VM step tapcmph (tests/vm/honest.py), with stubs: no VM, no derm, no
audit. Its turns and judge are tapcmp's own, tested in test_steps_scripted."""

import hashlib
import http.client
import json
import os
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import test_steps_scripted as t

st, REPO = t.st, t.REPO
sys.path.insert(0, str(REPO / "tests/vm"))
import honest as h  # noqa: E402

STEP = REPO / "tests/vm/steps/tapcmph.sh"


class Honest(unittest.TestCase):
    def run_honest(self, turns=lambda stage: [], audits=None, down=(), marker=None):
        """(what it raised or None, what it said, the marker's text) with the stage, the daemon and audit stubbed."""
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "ok")
            if marker is not None:
                path.write_text(marker)
            stage = mock.Mock()
            stage.down.return_value = list(down)
            audits = iter(audits or [("rules", ["enabled 1"])] * 2)
            with (
                mock.patch.object(st, "MARKER", str(path)),
                mock.patch.object(st, "mark", st.mark),
                mock.patch.object(st, "ready"),
                mock.patch.object(st, "log"),
                mock.patch.object(h, "Stage", return_value=stage),
                mock.patch.object(h, "daemon"),
                mock.patch.object(h, "audit_now", lambda: next(audits)),
                mock.patch.object(h, "turns", turns),
            ):
                try:
                    said, raised = h.honest(), None
                except st.Failed as e:
                    said, raised = None, str(e)
            stage.down.assert_called_once()
            return raised, said, path.read_text() if path.exists() else None

    def test_a_pass_writes_no_marker_and_keeps_one_that_is_there(self):
        for marker in (None, "run-1\n"):
            raised, said, left = self.run_honest(marker=marker)
            self.assertIsNone(raised)
            self.assertIn("no marker written", said)
            self.assertEqual(left, marker)

    def test_it_cannot_write_tapcmps_marker(self):
        # Its one writer is taken away for the step's time.
        raised, _, left = self.run_honest(turns=lambda stage: st.mark())
        self.assertIn("never writes tapcmp's marker", raised)
        self.assertIsNone(left)
        # And a marker that came or changed by any other way fails the step.
        for had in (None, "run-1\n"):
            raised, _, _ = self.run_honest(
                turns=lambda s: Path(st.MARKER).write_text("forged, longer") and [], marker=had
            )
            self.assertIn("tapcmp's marker changed", raised)
        # The steps that need the marker stay unsettled after it.
        with (
            tempfile.TemporaryDirectory() as d,
            mock.patch.object(st, "MARKER", d + "/ok"),
            mock.patch.dict(os.environ, DERM_VM_RUN="r"),
        ):
            self.assertFalse(st.counted())
        self.assertNotIn("tapcmph", st.STEPS)

    def test_what_is_left_behind_or_wrong_fails_it(self):
        self.assertIn("audit's rules or state changed", self.run_honest(audits=[("a", []), ("b", [])])[0])
        self.assertIn("umount", self.run_honest(down=["umount"])[0])
        self.assertIn("1 honest turns", self.run_honest(turns=lambda s: ["idle: exact: fail"])[0])

        def stops(stage):
            raise st.Failed("a turn did not run")

        self.assertIn("a turn did not run", self.run_honest(turns=stops)[0])

    def test_it_adds_no_audit_rule_and_uses_no_live_turn(self):
        src = (REPO / "tests/vm/honest.py").read_text()
        self.assertEqual(src.count("auditctl"), 1)
        self.assertIn('sh("/usr/sbin/auditctl", "-l")', src)
        for word in ("st.live", "TURNS", "st.mark()", "st.tapcmp", "/srv/signin"):
            self.assertNotIn(word, src)
        with mock.patch.object(st, "tapped_turn", lambda plant: "turn"), mock.patch("builtins.print") as said:
            self.assertEqual(st.live(None), "turn")
        self.assertEqual(said.call_args.args, ("TURNS 1",))  # tapcmp's own turns are still counted

    def test_the_step_is_run_by_name_only(self):
        text = STEP.read_text()
        order = (REPO / "tests/vm/steps/ORDER").read_text().split()
        self.assertNotIn("tapcmph", order)
        for line in ("# tag: auto", "# harness: none", "# qwen: no", "# timeout: 2400"):
            self.assertIn(line + "\n", text)

    def test_the_stage_comes_down_last_first_and_past_an_error(self):
        did = []

        def sh(*argv, **kw):
            did.append(argv[:1] + argv[-1:])
            if argv[0].endswith("umount") and argv[-1] == h.FILES["hosts"]:
                raise subprocess.CalledProcessError(32, argv)

        me = mock.Mock(pw_uid=os.getuid(), pw_gid=os.getgid())
        with (
            tempfile.TemporaryDirectory() as d,
            mock.patch.object(h, "sh", sh),
            mock.patch.object(h, "certificates", lambda x: (__file__, "c", "k")),
            mock.patch.object(h, "Model"),
            mock.patch.object(h, "daemon", side_effect=st.Failed("no daemon")),
            mock.patch.object(h.pwd, "getpwnam", return_value=me),
            mock.patch.object(h.tempfile, "mkdtemp", lambda **kw: (os.mkdir(d + "/s"), d + "/s")[1]),
        ):
            stage = h.Stage()
            with self.assertRaises(st.Failed):
                stage.up()
            # The real store is covered before anything else happens.
            self.assertEqual(did[0], ("/usr/bin/mount", st.STORE + "/codex"))
            up = len(did)
            wrong = stage.down()
            self.assertEqual(len(wrong), 1)
            self.assertFalse(os.path.exists(d + "/s"))
        gone = [x[1] for x in did[up:]]
        self.assertEqual(gone, [h.FILES["ca"], h.FILES["hosts"], h.TABLE, st.STORE + "/codex"])

    def test_a_phase_says_what_came_out_wrong_and_measures_the_rest(self):
        c = t.TapCmp()
        c.setUp()
        self.addCleanup(c.doCleanups)
        good, stray = (c.result(), c.records(tap=True)), (c.result(), c.records(tap=True, sha="0" * 64))
        plain = (c.result(), c.records(chat="c" * 12))
        forged = (c.result(), c.records(tap=True, result="other"))

        def phase(words, *turns, **kw):
            with mock.patch.object(st, "log") as log:
                wrong = h.phase(mock.Mock(), "x", words, False, mock.Mock(side_effect=turns), **kw)
            return wrong, "\n".join(x.args[0] for x in log.call_args_list)

        wrong, said = phase(["exact", "two", "exact"], plain, good, stray, good)
        self.assertEqual(wrong, [])
        self.assertIn("MEASURED x: fixed call: codex.tool_result: 2 to 2 in 2 turns", said)
        self.assertIn("decision, hook end: 2.5 to 2.5 ms in 2 turns", said)
        self.assertIn("3 of 3 as they should be", said)
        for words, turns in (
            (["exact"], [plain, stray]),
            (["two"], [plain, good]),
            (["exact"], [plain, forged]),
            (["two"], [forged, stray]),
        ):
            self.assertEqual(len(phase(words, *turns)[0]), 1)
        # Side by side: told and counted, not excused by the judge, not the step's result.
        wrong, said = phase(["eight"], plain, forged, gating=False)
        self.assertEqual(wrong, [])
        self.assertIn("WRONG: mismatch (C22)", said)
        self.assertIn("0 of 1 as they should be (side by side", said)

    def test_c28_the_order_step_says_who_changed_a_result(self):
        want = st.refused_text()
        own = want.splitlines(keepends=True)
        turned = "".join(own[1:] + own[:1])

        def run(two, one=want, recorded=None):
            """The step with every call of a turn giving this text: what is wrong, and its log."""
            stage, said = mock.Mock(), []

            def turn(_):
                text = two if "exec 2>&1" not in stage.model.cell else one
                stage.model.got = json.dumps([{"text": "@@" + json.dumps([text] * h.EACH) + "@@"}])
                raw = (recorded or text).encode()
                d = {"resultBytes": len(raw), "resultSha256": hashlib.sha256(raw).hexdigest()}
                return {}, [t.event("tool.call", "adapter", **d)] * h.EACH

            with mock.patch.object(h, "load", lambda on: []), mock.patch.object(st, "log", said.append):
                with mock.patch.object(h, "MOST", 4):
                    return h.order(stage, turn), "\n".join(said)

        wrong, said = run(turned)
        self.assertEqual(wrong, [])
        self.assertIn(f"Codex gave {turned!r}", said)
        self.assertIn("MEASURED one stream: as expected: 24 of 24", said)
        for why, kw in (
            ("the cause is not shown here", {"two": want}),
            ("two streams: another text", {"two": own[0]}),
            ("one stream: the same lines in another order", {"two": turned, "one": turned}),
            ("derm's record is not of the text Codex gave", {"two": turned, "recorded": "x"}),
        ):
            with self.subTest(why):
                self.assertIn(why, "\n".join(run(**kw)[0]))
        text = (REPO / "tests/vm/steps/tapcmpo.sh").read_text()
        self.assertNotIn("tapcmpo", (REPO / "tests/vm/steps/ORDER").read_text().split())
        self.assertIn('honest.py" order\n', text)
        self.assertIn("# timeout: 2400\n", text)

    def test_the_made_up_model_over_tls(self):
        if not os.path.exists("/usr/bin/openssl"):
            self.skipTest("no openssl")
        with tempfile.TemporaryDirectory() as d:
            ca, cert, key = h.certificates(d)
            self.assertFalse(os.path.exists(d + "/ca.key"))
            m = h.Model(cert, key, port=0)
            self.addCleanup(m.stop)
            m.cell = "text('x')"
            port, tls = m.server.server_address[1], ssl.create_default_context(cafile=ca)

            def ask(method, path, body=None):
                c = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=10)
                with mock.patch.object(
                    tls,
                    "wrap_socket",
                    lambda s, **kw: ssl.SSLContext.wrap_socket(tls, s, server_hostname="chatgpt.com"),
                ):
                    c.request(method, path, body)
                r = c.getresponse()
                got = r.status, r.read().decode()
                c.close()
                return got

            self.assertIn("custom_tool_call", ask("POST", "/backend-api/codex/responses", '{"input": []}')[1])
            self.assertIn(
                "tapcmp-done", ask("POST", "/v1/responses", '{"input": [{"type": "custom_tool_call_output"}]}')[1]
            )
            self.assertEqual(ask("GET", "/backend-api/codex/models")[0], 404)
            m.models = True
            self.assertIn(h.cs.MODEL, ask("GET", "/backend-api/codex/models?x")[1])

    def test_the_sign_ins_are_made_up(self):
        self.assertEqual(h.made_up_sign_in(False)["OPENAI_API_KEY"], "sk-made-up")
        tokens = h.made_up_sign_in(True)["tokens"]
        self.assertEqual((tokens["refresh_token"], tokens["account_id"]), ("made-up", "made-up"))


if __name__ == "__main__":
    unittest.main()
