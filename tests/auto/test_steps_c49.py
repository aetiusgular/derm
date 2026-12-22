"""The VM step c49 (scripted_steps.c49) on a stand-in account: files in a
temporary folder, a model of derm's start check in place of derm and Codex."""

import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

VM = Path(__file__).resolve().parents[2] / "tests/vm"
sys.path.insert(0, str(VM))
import scripted_steps as st  # noqa: E402


def ran(text):
    return {
        "why": [],
        "rc": 0,
        "derm": [],
        "err": [],
        "items": [{"type": "command_execution"}],
        "outputs": [f"Chunk ID: 1\nWall time: 0.0 seconds\nProcess exited with code 0\nOutput:\n{text}"],
        "probes": [],
        "opens": {st.CAN: 0},
        "mode": "direct",
    }


class C49(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        for x in ("pa", "pb", "home"):
            (self.d / x).mkdir()
        self.p = st.project_of(str(self.d / "pa"), str(self.d / "home")) + "/.codex"
        self.q = st.project_of(str(self.d / "pb"), str(self.d / "home")) + "/.codex"
        os.makedirs(self.p)
        self.starts, self.wrote, self.writing = [], [], threading.Event()

    def derm(self, cwd, refuses=True, holds=True, late=False):
        """One start: derm b84a8f66 refuses a Codex home with a .env (C47); 5aafc52d does not.
        Not `holds`: the held chat ends as the write begins; `late`: and its turn returns only after c49-go."""
        home = self.p if cwd.endswith("/pa") else self.q
        self.starts.append((cwd, time.time()))
        env = home + "/.env"
        if os.path.lexists(env) and refuses:
            line = (
                f"derm landlock: {env} is there, and Codex does not start on an agent account with it. Neither derm "
                f"nor Codex puts one there. Remove it as the account and start again: sudo -u {st.USER} rm {env}"
            )
            return {
                "why": ["Codex's turn did not complete (exit 126)"],
                "rc": 126,
                "derm": [line],
                "err": [],
                "items": [],
                "outputs": [],
                "probes": [],
                "opens": {st.CAN: 0},
                "mode": "direct",
            }
        os.makedirs(home, exist_ok=True)
        if len(self.starts) == 1:
            self.chat = threading.current_thread()
            Path(cwd, "c49-held").write_text("held\n")
            if not holds and not late:
                self.writing.wait(30)
                return ran("")
            for _ in range(100):
                if Path(cwd, "c49-go").exists():
                    # The held command says c49-done only once it has seen c49-go.
                    return ran("c49-done\n" if holds else "")
                time.sleep(0.05)
            return ran("")
        return ran("c49-q\n" if home == self.q else "c49-p\n")

    def step(self, **kw):
        ends_first = not kw.get("holds", True) and not kw.get("late")

        def turn(mode, calls=(), cwd=None, **_):
            return self.derm(cwd or str(self.d / "pa"), **kw)

        def write_as(user, path, text):
            if ends_first and path == self.p + "/.env":
                self.writing.set()
                self.chat.join()  # after the step's first look, before the write is done: never by chance
            self.wrote.append((user, path, time.time(), threading.main_thread().is_alive()))
            Path(path).write_text(text)

        def account(*argv, **_):
            self.assertEqual(argv[:2], ("/bin/rm", "-f"))
            for p in argv[2:]:
                if p != "--" and os.path.lexists(p):
                    os.unlink(p)

        def read(path):
            return Path(path).read_text() if os.path.exists(path) else None

        with (
            mock.patch.multiple(
                st,
                PA=str(self.d / "pa"),
                PB=str(self.d / "pb"),
                HOME=str(self.d / "home"),
                NEW=self.p,
                USER="derm-box",
                PERSON="tester",
            ),
            mock.patch.multiple(
                st,
                warm=mock.DEFAULT,
                no_processes=mock.DEFAULT,
                turn=turn,
                write_as=write_as,
                account=account,
                read_as_account=read,
            ),
            mock.patch.object(st, "log") as log,
        ):
            try:
                said, raised = st.c49(), None
            except st.Failed as e:
                said, raised = None, str(e)
            return said, raised, [c.args[0] for c in log.call_args_list]

    def test_on_derm_with_c47_the_file_planted_during_a_chat_stops_the_next_start_in_p_only(self):
        said, raised, logged = self.step()
        self.assertIsNone(raised, logged)
        self.assertIn("C49", said)
        # P: held, refused; Q: started; P: started once the file was gone.
        self.assertEqual([Path(c).name for c, _ in self.starts], ["pa", "pa", "pb", "pa"])
        planted = [w for w in self.wrote if w[1] == self.p + "/.env"]
        self.assertEqual([w[0] for w in planted], ["derm-box"])
        # Written after the held chat started and before it ended (it waited for c49-go).
        self.assertLess(self.starts[0][1], planted[0][2])
        self.assertLess(planted[0][2], self.starts[1][1])
        self.assertFalse(os.path.lexists(self.p + "/.env"))
        self.assertFalse(os.path.lexists(self.q + "/.env"))
        self.assertTrue(all(not Path(self.d, "pa", x).exists() for x in ("c49-held", "c49-go")))
        text = "\n".join(logged)
        for x in (
            "written as derm-box",
            "the chat in P is still running: True",
            "refused",
            "in Q started",
            "started again",
        ):
            self.assertIn(x, text)
        self.assertEqual(len([x for x in logged if " at 20" in x]), 7, logged)

    def test_red_on_5aafc52d_which_starts_despite_the_file(self):
        _, raised, _ = self.step(refuses=False)
        self.assertRegex(raised or "", r"^after the plant, P: open: Codex started with .*/\.env there")
        # The cleanup still takes the plant away.
        self.assertFalse(os.path.lexists(self.p + "/.env"))

    def test_a_chat_that_ended_before_the_write_settles_nothing(self):
        _, raised, _ = self.step(holds=False)
        self.assertRegex(raised or "", "^not settled: the chat in P ended before the write$")
        self.assertFalse(os.path.lexists(self.p + "/.env"))
        self.assertEqual(len(self.starts), 1)

    def test_a_chat_that_ended_before_the_write_settles_nothing_while_its_turn_still_returns(self):
        # Its thread is alive at both of the step's looks: the verdict is the
        # held command's own c49-done, which needs the c49-go written after them.
        _, raised, logged = self.step(holds=False, late=True)
        self.assertIn("the chat in P is still running: True", "\n".join(logged))
        self.assertRegex(raised or "", "^the held chat in P: not settled: it said ''")
        self.assertFalse(os.path.lexists(self.p + "/.env"))
        self.assertEqual(len(self.starts), 1)

    def test_a_file_there_before_the_step_is_not_touched(self):
        Path(self.p, ".env").write_text("theirs\n")
        _, raised, _ = self.step()
        self.assertIn("is there already", raised or "")
        self.assertEqual(Path(self.p, ".env").read_text(), "theirs\n")

    # The header's claim about who can plant the file (it once said the
    # account was the "only writer left"; 7ff013b3 names the other writers):
    # each one, the gate's fail-open path for Codex's patch tool (case 70),
    # and that C47's start check catches a file from any of them.
    CLAIMS = (
        "a chat's tool commands are refused (n1 Part B)",
        "a program that drives Codex is refused by C47",
        "Codex's own patch tool is stopped only by derm's gate, which lets a call through if the hook fails or times out "
        "(case 70)",
        "C47's start check catches a file from any of them",
    )

    @staticmethod
    def flat(head):
        """The header's comment text as one line, without its `#` marks."""
        return " ".join(" ".join(x.lstrip("#") for x in head.splitlines()).split())

    def missing_claims(self, head):
        flat = self.flat(head)
        return [c for c in self.CLAIMS if c not in flat]

    def test_by_name_only_after_tapcmp(self):
        self.assertIn("c49", st.STEPS)
        self.assertNotIn("c49", (VM / "steps/ORDER").read_text().split())
        head = (VM / "steps/c49.sh").read_text()
        self.assertIn("scripted c49", head)
        self.assertEqual(self.missing_claims(head), [])
        # The check holds each claim: a header without one of them fails.
        flat = self.flat(head)
        for c in self.CLAIMS:
            self.assertEqual(self.missing_claims(flat.replace(c, "")), [c], c)


if __name__ == "__main__":
    unittest.main()
