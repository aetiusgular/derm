"""Tony's call C40 (7 Dec 2026): the sign-in volume only where a step needs it,
T4's build without root, the rotation, the upgrade; and setup items S-1 to
S-4 (auto_setup_todo.md)."""

import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path
from unittest import mock

from helpers import REPO
from test_steps_a1b import Step
from test_tony import TonyBase
from test_worker import FakeVm, WorkerBase

from autolib import tony, vmhelper, worker

VM = REPO / "tests/vm"
sys.path.insert(0, str(VM))
import old_signin  # noqa: E402

STEPS = VM / "steps"


def code(path):
    text = path.read_text().replace("\\\n", " ")
    return "\n".join(x for x in text.splitlines() if not x.lstrip().startswith("#"))


def header(path, key):
    m = re.search(rf"(?m)^# {key}: *(.*)$", path.read_text())
    return m and m[1]


class StepFiles(unittest.TestCase):
    def test_each_step_says_whether_it_needs_the_sign_in(self):
        for f in sorted(STEPS.glob("*.sh")):
            # r05q's Pi chat is on Qwen and opens no sign-in. si1probe starts
            # derm's sign-in verbs where no sign-in is stored (its own test).
            want = header(f, "harness") != "none" and f.stem not in ("r05q", "si1probe")
            self.assertEqual(header(f, "signin"), "yes" if want else "no", f.stem)
            if not want and f.stem != "si1probe":
                self.assertNotRegex(code(f), r"\bturn (claude-code|codex|pi) |scripted |agents log(in|out)", f.stem)

    def test_si1probe_runs_derms_sign_in_verbs_only_where_no_sign_in_is_stored(self):
        """Its logout and login would end or replace the stored sign-ins, so it
        refuses a VM with the volume, a bound store and a stored sign-in, all
        before the first verb."""
        text = code(STEPS / "si1probe.sh")
        first = text.index("agents status")
        for line in (r"^\[ -e /srv/signin \] && needs ", r'^mountpoint -q "\$STORE/claude-code" && needs ',
                     r'^as_account test -e "\$STORE/claude-code/\.credentials\.json" && fail '):
            m = re.search(line, text, re.M)
            self.assertTrue(m and m.start() < first, line)
        self.assertNotRegex(text, r"\bturn (claude-code|codex|pi) |scripted ")

    def test_the_worker_reads_it_within_the_headers_first_lines(self):
        for f in STEPS.glob("*.sh"):
            self.assertTrue(any(x.startswith("# signin: ") for x in f.read_text().splitlines()[:12]), f.stem)


DEVICES = r"""#!/usr/bin/python3
import json, sys
d, args = %r, sys.argv[1:]
open(d + "/log", "a").write(json.dumps(args) + "\n")
have = open(d + "/have").read().split()
if args[:3] == ["config", "device", "list"]:
    print("\n".join(["root", *have]))
elif args[:3] == ["config", "device", "remove"] and not %r:
    open(d + "/have", "w").write("")
elif args[:3] == ["config", "device", "add"]:
    open(d + "/have", "w").write("signin")
"""


class Volume(unittest.TestCase):
    def start(self, have, signin, stuck=False):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "have").write_text(have)
            Path(d, "incus").write_text(DEVICES % (d, stuck))
            Path(d, "incus").chmod(0o755)
            h = vmhelper.Helper({"vm": "derm-vm"}, incus=d + "/incus", egress_class=d + "/class")
            with self.assertRaises(RuntimeError) if stuck else contextlib.nullcontext():
                h.start(signin=signin)
            calls = [json.loads(x) for x in Path(d, "log").read_text().splitlines()]
            cls = Path(d, "class").read_text() if Path(d, "class").exists() else None
            return [" ".join(c) for c in calls if c[:3] != ["config", "device", "list"]], cls

    def test_the_volume_goes_before_the_start_and_comes_back(self):
        off, cls = self.start("signin", False)
        self.assertEqual(off[:2], ["config device remove derm-vm signin", "start derm-vm"])
        self.assertEqual(cls, "no-signin\n")
        on, cls = self.start("", True)
        self.assertEqual(on[0], "config device add derm-vm signin disk pool=derm source=signin path=/srv/signin")
        self.assertEqual((on[1], cls), ("start derm-vm", "signin\n"))
        self.assertEqual(self.start("signin", True)[0][0], "start derm-vm")

    def test_a_volume_that_stays_stops_the_start(self):
        self.assertEqual(self.start("signin", False, stuck=True), (["config device remove derm-vm signin"], None))

    def test_the_verb(self):
        self.assertEqual(vmhelper.parse(["start"]), ("start", {"signin": True}))
        self.assertEqual(vmhelper.parse(["start", "--no-signin"]), ("start", {"signin": False}))
        with self.assertRaises(vmhelper.Refused):
            vmhelper.parse(["start", "--no-signin", "x"])


class WorkerVolume(WorkerBase):
    def test_no_volume_only_when_every_step_says_no(self):
        said = {"a": "no", "b": "yes", "c": None}
        with unittest.mock.patch.object(worker, "_step_header", lambda cfg, ref, st, key: said[st]):
            for steps, want in ((["a"], False), (["a", "b"], True), (["a", "c"], True), (["c"], True)):
                self.assertIs(worker.needs_signin({}, "x", steps), want, steps)

    def test_a_request_starts_the_vm_with_it_or_without(self):
        class Vm(FakeVm):
            def start(self, signin=True):
                self.calls.append(("start", signin))

        real = worker._step_header
        for rid, says in (("r-20261204-0001", "no"), ("r-20261204-0002", "yes")):
            self.req(rid)
            vm = Vm()
            with unittest.mock.patch.object(
                worker,
                "_step_header",
                lambda cfg, ref, st, key, says=says: says if key == "signin" else real(cfg, ref, st, key),
            ):
                worker.run_once(worker.load_cfg(), vm)
            self.assertIn(("start", says == "yes"), vm.calls)


class CannotRun(TonyBase):
    """S-4: a step its own log calls not written, or that needs something, is
    not offered again until its file changes."""

    W = {"status": "done", "branch": "b", "steps": {"r08": {"result": "tony"}, "r07": {"result": "tony"}}}

    def offered(self, log, result="fail", now="1" * 40):
        repo = self.tmp / "rr"
        t = {
            "id": "t-20261206-1654",
            "status": "done",
            "tony": True,
            "commit": "c" * 40,
            "suiteRef": "1" * 40,
            "finished": "2026-12-06T16:55:00Z",
            "steps": {"r08": {"result": result}},
        }
        w = dict(self.W, id="r-20261207-0000", commit="d" * 40, suiteRef=now, finished="2026-12-07T00:00:00Z")
        for r in (t, w):
            (repo / "results" / r["id"] / "steps").mkdir(parents=True, exist_ok=True)
            (repo / "results" / r["id"] / "result.json").write_text(json.dumps(r))
        (repo / "results" / t["id"] / "steps/r08.log").write_text(log)
        return [e["step"] for e in tony.waiting(tony.load_results(repo))]

    def test_from_the_results_alone(self):
        unwritten = "[16:55:16] FAIL: not written: P2B-8's read decides the step (acctP2_fix.md R8)\n"
        self.assertEqual(self.offered(unwritten), ["r07"])
        self.assertEqual(self.offered("[16:55:16] NEEDS: x\n", "needs"), ["r07"])
        self.assertEqual(self.offered("[16:55:16] FAIL: no asked no\n"), ["r07", "r08"])
        self.assertEqual(self.offered(unwritten, now="2" * 40), ["r07", "r08"])

    def test_from_the_steps_file(self):
        files = {
            ("a" * 40, "r08"): b'x\nfail "not written: y"\n',
            ("b" * 40, "r08"): b"written\n",
            ("c" * 40, "r08"): b"written\n",
            ("d" * 40, "r08"): b'needs "not written: y"\n',
        }
        s = tony.Steps({})
        s._show = lambda ref, step: files.get((ref, step))
        self.assertTrue(s("r08", "a" * 40, None))
        self.assertTrue(s("r08", "d" * 40, None))
        self.assertFalse(s("r08", "b" * 40, None))
        self.assertTrue(s("r08", "b" * 40, "c" * 40))  # the same file could not run the last time
        self.assertFalse(s("r08", "b" * 40, "a" * 40))

    def test_the_unwritten_steps_say_needs_to_the_worker(self):
        for name in ("r08", "ba02", "n01", "n02", "r05"):
            with tempfile.TemporaryDirectory() as d:
                r = Step(
                    d, name, "need_a4() { :; }\nneeds() { exit 78; }\ntony_only() { exit 77; }\nSTORE=/nowhere\n"
                ).run()
                self.assertEqual(r.returncode, 78, name + r.stdout)


class R09(unittest.TestCase):
    REAL = """derm-box ("derm VM test"): claude-code no sign-in file, codex no sign-in file
  claude-code mode ask (set); last renewal: none in derm's records of the last 30 days; claude auth status: not signed in
  codex mode auto (set); last renewal: none in derm's records of the last 30 days; codex login status: not signed in
"""

    def run_r09(self, text):
        with tempfile.TemporaryDirectory() as d:
            return Step(d, "r09", 'tony_only() { :; }\nas_person() { printf "%s" "$T_TEXT"; }\n').run(T_TEXT=text)

    def test_s3_the_recorded_status_of_t_20261206_1654_passes(self):
        r = self.run_r09(self.REAL)
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_s3_a_time_passes_only_with_what_derm_did_not_read(self):
        a, b = (
            "none in derm's records of the last 30 days; claude",
            "2026-12-03 08:08:01 UTC, a connection derm admitted",
        )
        seen = " to the sign-in host (signin.connect; whether the vendor renewed is not read); claude"
        self.assertEqual(self.run_r09(self.REAL.replace(a, b + seen)).returncode, 0)
        r = self.run_r09(self.REAL.replace(a, "2026-12-03 08:08:01 UTC (derm's signin.connect record); claude"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("claims a renewal", r.stdout)
        self.assertEqual(self.run_r09("nothing\n").returncode, 1)


class R07(unittest.TestCase):
    """S-2: the clock makes a renewal due for the turn and goes back after."""

    PRE = """tony_only() { :; }
date() { if [ "$1" = -s ]; then echo "SET $2" >>"$T_D/clock"
  elif [ "$1" = +%s ]; then echo 1000000; else command date "$@"; fi; }
cut() { echo 50; }
systemctl() { :; }
as_person() { :; }
records_mark() { echo 0; }
turn() { echo "TURN" >>"$T_D/clock"; }
records_since() { printf '%s\\n' "$T_LINES"; }
"""

    def run_r07(self, *details):
        rec = "\n".join(
            json.dumps({"event": {"kind": "signin.connect", "detail": d}}, sort_keys=True) for d in details
        )
        with tempfile.TemporaryDirectory() as d:
            r = Step(d, "r07", self.PRE).run(T_D=d, T_LINES=rec)
            return r, Path(d, "clock").read_text().split("\n")[:-1]

    def test_a_no_and_a_quiet_no_pass_whatever_the_order_of_the_keys(self):
        no = {"asked": True, "answer": "no", "verdict": "refused"}
        quiet = dict(no, asked=False)
        r, clock = self.run_r07(no, quiet)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(clock, ["SET @1032400", "TURN", "SET @1000000"])

    def test_the_failures_say_which_card_and_the_clock_goes_back(self):
        for details, why in (
            ((), "no renewal was tried"),
            (({"asked": False, "answer": "no"},), "no asked no"),
            (({"asked": True, "answer": "no"},), "no quiet no"),
        ):
            r, clock = self.run_r07(*details)
            self.assertEqual(r.returncode, 1)
            self.assertIn(why, r.stdout)
            self.assertEqual(clock[-1], "SET @1000000")


class ApproverWait(unittest.TestCase):
    """S-1: run-suite.sh starts an `approver: yes` step once derm has recorded
    the approver, and never without it."""

    def suite(self, connected, tony_run="1"):
        with tempfile.TemporaryDirectory() as d:
            vm = Path(d, "vm")
            (vm / "steps").mkdir(parents=True)
            for f in ("lib.sh", "provision.sh", "store_watch.py"):
                shutil.copy(VM / f, vm / f)
            text = (VM / "run-suite.sh").read_text()
            for a, b in (("! setup >", "! true >"), ("trap teardown EXIT", ":"), ("/usr/local/bin/$b", d + "/$b")):
                text = text.replace(a, b)
            stub = (
                'records() { [ ! -e %s/came ] || echo \'{"kind":"approver","summary":"approver connected: derm (pid 9)"}\'; }\n'
                "pgrep() { :; }\nsleep() { %s; }\n" % (d, f"touch {d}/came" if connected else ":")
            )
            (vm / "run-suite.sh").write_text(text.replace("approver_up() {", stub + "approver_up() {"))
            for f in ("build.py", "net_report.py"):
                (vm / f).write_text("")
            (vm / "steps/r07.sh").write_text(
                f"# tag: tony\n# approver: yes\ntest -e {d}/came && echo after || echo before\n"
            )
            subprocess.run(
                ["bash", str(vm / "run-suite.sh"), "--src", d, "--out", d + "/out", "r07"],
                check=True,
                stdout=subprocess.DEVNULL,
                env=dict(os.environ, DERM_VM_TONY=tony_run, APPROVER_TRIES="3"),
            )
            return Path(d, "out/steps/r07.log").read_text().splitlines()[0]

    def test_s1(self):
        self.assertEqual(self.suite(True), "after")
        self.assertIn("the step did not start", self.suite(False))
        self.assertEqual(self.suite(False, tony_run="0"), "before")  # the worker's run: the step itself says 77


class SignIn(unittest.TestCase):
    """T4 (signin.sh), by its text: it runs on the rig alone."""

    def test_the_build_is_without_root_and_before_the_volume(self):
        c = code(VM / "signin.sh")
        self.assertNotRegex(c, r"cargo (build|test)")
        self.assertNotIn("target/debug", c)
        order = [
            "snapshot restore",
            "volume off",
            "\nup\n",
            "build.py build /root/derm-src /root/derm-bin",
            "agent-user/install.sh",
            "volume on",
            "mountpoint -q /srv/signin",
            "mount --bind",
        ]
        at = [c.index(x, c.index('echo "1. Restore')) for x in order]
        self.assertEqual(at, sorted(at))


class Provider:
    """A provider whose refresh tokens work once, and a harness on it."""

    def __init__(self, kind, live, net=True, revokes=True, code="refresh_token_invalidated", version=None):
        self.kind, self.live, self.net, self.revokes, self.code, self.n = kind, live, net, revokes, code, 0
        self.version = version or old_signin.KINDS[kind]["pin"]

    def __call__(self, o, argv):
        path = f"{o.home}/{o.k['file']}"
        if "--version" in argv:
            return 0, self.version
        d = json.loads(Path(path).read_text())
        refresh = old_signin.tokens(self.kind, d)[0]
        if "logout" in argv:
            if self.revokes and refresh == self.live:
                self.live = None
            os.unlink(path)
            return 0, ""
        if self.kind == "claude-code":
            due = d["claudeAiOauth"]["expiresAt"] < time.time() * 1000
        else:
            due = d["tokens"]["access_token"].endswith(".x")
        if not due:
            return 0, "derm-old-ok\n"
        if not self.net:
            return 1, "error: 401? /login network " + refresh
        if refresh != self.live:
            if self.kind == "claude-code":
                d["claudeAiOauth"].update(refreshToken="", accessToken="", expiresAt=0)
                Path(path).write_text(json.dumps(d))
            why = {
                "refresh_token_invalidated": " because your refresh token was revoked",
                "refresh_token_expired": " because your refresh token has expired",
            }.get(self.code, "")
            return 1, f"Your access token could not be refreshed{why}. Please log out and sign in again."
        self.n += 1
        self.live = f"R{self.n}"
        Path(path).write_text(json.dumps(signin(self.kind, self.live, f"A{self.n}")))
        return 0, "derm-old-ok\n"


def signin(kind, refresh, access):
    if kind == "claude-code":
        return {
            "claudeAiOauth": {
                "refreshToken": refresh,
                "accessToken": access,
                "expiresAt": int(time.time() * 1000) + 10**7,
            }
        }
    return {"tokens": {"refresh_token": refresh, "access_token": access}}


class OldSignIn(unittest.TestCase):
    """old_signin.py: only the provider's own answer is a verdict."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        me = mock.Mock(pw_uid=os.getuid(), pw_gid=os.getgid())
        for p in (
            mock.patch.object(old_signin, "TOP", str(self.d / "old")),
            mock.patch.object(old_signin, "STORE", str(self.d / "signin")),
            mock.patch.object(old_signin, "ROOT", (os.getuid(), os.getgid())),
            mock.patch.object(old_signin.pwd, "getpwnam", return_value=me),
            mock.patch.object(old_signin.os.path, "ismount", return_value=True),
        ):
            p.start()
            self.addCleanup(p.stop)

    def store(self, kind, data=None):
        f = self.d / "signin" / kind / old_signin.KINDS[kind]["file"]
        f.parent.mkdir(parents=True, exist_ok=True)
        if data is not None:
            f.write_text(json.dumps(data))
        return f

    def do(self, provider, *verbs):
        out, rcs = io.StringIO(), []
        with (
            mock.patch.object(old_signin.Old, "harness", lambda o, argv: provider(o, argv)),
            contextlib.redirect_stdout(out),
        ):
            rcs = [old_signin.main([v, provider.kind]) for v in verbs]
        self.assertNotRegex(out.getvalue(), r"\b[RA]\d\b")
        return rcs

    def test_an_ended_sign_in(self):
        for kind in old_signin.KINDS:
            with self.subTest(kind):
                self.store(kind, signin(kind, "R0", "A0"))
                self.assertEqual(
                    self.do(Provider(kind, "R0"), "keep", "renew", "logout", "check", "check"), [0, 4, 0, 5, 5]
                )

    def test_m1_a_renewed_copy_is_the_one_asked_about_next(self):
        for kind in old_signin.KINDS:
            with self.subTest(kind):
                self.store(kind, signin(kind, "R0", "A0"))
                p = Provider(kind, "R0", revokes=False)
                self.assertEqual(self.do(p, "keep", "renew", "logout", "check", "check"), [0, 4, 0, 4, 4])
                # The last live one is in the store too: a stop loses nothing.
                self.assertEqual(old_signin.tokens(kind, json.loads(self.store(kind).read_text()))[0], p.live)
                p.revokes = True
                self.assertEqual(self.do(p, "logout", "check"), [0, 5])

    def test_m2_a_network_fault_an_expiry_and_another_version_are_not_known(self):
        for kind in old_signin.KINDS:
            self.store(kind, signin(kind, "R0", "A0"))
            for kw in ({"net": False}, {"version": "9.9.9"}):
                with self.subTest(kind, kw=kw):
                    self.assertEqual(self.do(Provider(kind, None, **kw), "keep", "check"), [0, 6])
        for code in ("refresh_token_expired", "refresh_token_reused", "invalid_grant"):
            self.assertEqual(self.do(Provider("codex", None, code=code), "check"), [6], code)

    def test_h1_nothing_stored_is_its_own_word_and_every_fault_another(self):
        for kind in old_signin.KINDS:
            p = Provider(kind, None)
            self.store(kind)
            self.assertEqual(self.do(p, "keep"), [10])
            if kind == "claude-code":
                self.store(kind, {"claudeAiOauth": {"refreshToken": "", "accessToken": "", "expiresAt": 0}})
                self.assertEqual(self.do(p, "keep"), [11])
            for bad in ({}, {"OPENAI_API_KEY": "x"}):
                self.store(kind, bad)
                self.assertEqual(self.do(p, "keep"), [1])
            self.store(kind).write_text("{")
            self.assertEqual(self.do(p, "keep"), [1])
        with mock.patch.object(old_signin.os.path, "ismount", return_value=False):
            self.assertEqual(self.do(p, "keep"), [1])

    def test_the_new_sign_in_is_another_one_and_works(self):
        for kind in old_signin.KINDS:
            self.store(kind, signin(kind, "R0", "A0"))
            p = Provider(kind, "R0")
            self.assertEqual(self.do(p, "keep", "new"), [0, 1])
            self.store(kind, signin(kind, "R9", "A9"))
            self.assertEqual(self.do(p, "new", "drop"), [0, 0])
            self.assertEqual(list((self.d / "old").glob("kept*")), [])


class Rotation(unittest.TestCase):
    """signin.sh's own rotation over a stand-in old_signin.py: `codes` are its
    exit codes in turn, `answers` what Tony types."""

    def rotate(self, codes, answers=""):
        text = (VM / "signin.sh").read_text()
        body = text[text.index("old() { incus exec") : text.index('echo "5. Stop $VM')]
        with tempfile.TemporaryDirectory() as d:
            Path(d, "codes").write_text("\n".join(map(str, codes)) + "\n")
            pre = f"""set -euo pipefail
VM=v STORE=/s PERSON=p PERSON_UID=1 uid=1 ROTATE=1 HARNESSES=(claude-code codex)
END=0 ENDED_DIR={d}/ended ENDED_PY={REPO}/scripts/auto/lib/autolib/ended.py ENDED_ONES="" NOT_ENDED=""
incus() {{
  case "$*" in
  *old_signin.py*) local rc; echo "${{*: -2:1}} ${{*: -1}}" >>{d}/did
    rc="$(sed -n 1p {d}/codes)"; sed -i 1d {d}/codes; return "${{rc:-0}}" ;;
  *"agents login"*) echo "LOGIN $h" >>{d}/did ;;
  esac
}}
"""
            p = subprocess.run(["bash", "-c", pre + body], input=answers, capture_output=True, text=True, timeout=30)
            return p.returncode, Path(d, "did").read_text().splitlines(), p.stdout

    GOOD = [0, 4, 0, 5, 0, 0]

    def test_each_one_is_finished_before_the_next(self):
        rc, did, out = self.rotate(self.GOOD * 2)
        self.assertEqual(rc, 0, out)
        one = ["keep {}", "renew {}", "logout {}", "check {}", "LOGIN {}", "new {}", "drop {}"]
        self.assertEqual(did, [x.format(h) for h in ("claude-code", "codex") for x in one])

    def test_h1_a_copy_or_a_check_that_fails_stops_before_any_new_sign_in(self):
        for codes in ([1], [255], [0, 6], [0, 1], [0, 255]):
            rc, did, out = self.rotate(codes)
            self.assertEqual(rc, 1, codes)
            self.assertFalse([x for x in did if x.startswith(("LOGIN", "logout")) or "codex" in x], codes)
            self.assertIn("NOT KNOWN whether", out)

    GIVE_UP = "give up the old claude-code sign-in unproven\n"

    def test_not_ended_says_which_and_goes_on_only_on_the_words(self):
        for code, word in ((4, "STILL WORKS"), (6, "NOT KNOWN"), (255, "NOT KNOWN")):
            for answers in ("", "stop\n", "go\n", "yes\n", "give up the old codex sign-in unproven\n"):
                rc, did, out = self.rotate([0, 4, 0, code], answers)
                self.assertEqual((rc, did[-1]), (1, "check claude-code"), answers)
                self.assertIn(word, out)
                self.assertNotIn("ENDED", out)
        _, did, _ = self.rotate([0, 4, 0, 6, 0, 0, *self.GOOD], self.GIVE_UP)
        self.assertEqual(did[3:5], ["check claude-code", "LOGIN claude-code"])
        # R3: where the first renewal has no clear answer, the same words go on.
        _, did, _ = self.rotate([0, 6, 0, 0, *self.GOOD], self.GIVE_UP)
        self.assertEqual(did[1:3], ["renew claude-code", "LOGIN claude-code"])

    def test_r1_a_refusal_is_ended_only_after_this_runs_renewal_and_logout(self):
        for codes, answers in (
            ([11], ""),  # a file Claude Code emptied
            ([0, 5], ""),  # somebody else renewed it first, or an answer was lost in an earlier run
            ([0, 4, 1, 5], ""),  # the logout failed
            ([0, 4, 0, 6, 0, 5], "again\n"),  # an answer lost after the logout
            ([0, 4, 0, 4, 1, 5], "again\n"),
        ):
            rc, did, out = self.rotate(codes, answers)
            self.assertEqual(rc, 1, codes)
            self.assertNotIn("ENDED", out, codes)
            self.assertIn("copied and renewed elsewhere could still work", out, codes)
            self.assertNotIn("LOGIN claude-code", did, codes)
        # Renewed after the logout: the newest one is held, so once more is enough.
        _, did, out = self.rotate([0, 4, 0, 4, 0, 5, 0, 0, *self.GOOD], "again\n")
        self.assertEqual(did[2:7], ["logout claude-code", "check claude-code"] * 2 + ["LOGIN claude-code"])
        self.assertIn("claude-code: ENDED", out)

    def test_the_cost_comes_before_the_way(self):
        _, _, out = self.rotate([0, 5])
        cost = out.index("it signs that Anthropic account out everywhere")
        self.assertLess(cost, out.index("claude.ai in a browser"))
        self.assertIn(
            "If the test sign-in belongs to the account you\n   use yourself, that is this rig, the Mac, the phone",
            out,
        )
        _, _, out = self.rotate([*self.GOOD, 0, 5])
        self.assertLess(out.index("it signs that ChatGPT account out everywhere"), out.index("chatgpt.com, in"))
        self.assertNotIn("codex: ENDED", out)

    def test_a_new_sign_in_that_does_not_work_stops_before_the_next(self):
        rc, did, _ = self.rotate([0, 4, 0, 5, 1], "stop\n")
        self.assertEqual((rc, did[-1]), (1, "new claude-code"))


class NetReport(unittest.TestCase):
    def test_new_names_once_each_and_nothing_else(self):
        sys.path.insert(0, str(VM))
        self.addCleanup(sys.path.remove, str(VM))
        import net_report

        text = "3 blocked a.example (DNS)\n4 blocked b.example:443\n5 blocked b.example:443\n6 rm -rf x\n5 end\n"
        self.assertEqual(net_report.lines(text, 3), (["NET blocked b.example:443 (2 times)"], 5))
        self.assertEqual(net_report.lines("1 would block c:443\n1 end\n", 9), (["NET would block c:443"], 1))


class Upgrade(unittest.TestCase):
    def test_over_an_install_and_back(self):
        with tempfile.TemporaryDirectory() as d:
            src, p = Path(d, "src"), d + "/rig"
            shutil.copytree(REPO / "scripts/auto", src / "scripts/auto", ignore=shutil.ignore_patterns("__pycache__"))
            shutil.copytree(VM, src / "tests/vm", ignore=shutil.ignore_patterns("__pycache__"))

            def git(*a):
                return subprocess.run(
                    ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(src), *a],
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.strip()

            def up(*a):
                cmd = ["bash", str(src / "scripts/auto/rig-upgrade.sh"), "--prefix=" + p, *a]
                return subprocess.run(cmd, capture_output=True, text=True, env=dict(os.environ, DPKG=d + "/dpkg"))

            dpkg = Path(d, "dpkg")
            dpkg.write_text("#!/bin/sh\necho install ok installed\n")
            dpkg.chmod(0o755)

            git("init", "-q")
            git("add", "-A")
            git("commit", "-qm", "old")
            old = git("rev-parse", "HEAD")
            subprocess.run(
                ["bash", str(src / "scripts/auto/rig-setup.sh"), "--only", "host", "--no-system", "--prefix=" + p],
                check=True,
                capture_output=True,
            )
            topic = Path(p, "etc/derm-auto/secrets/ntfy-topic").read_text()
            (src / "tests/vm/new.sh").write_text("new\n")
            git("add", "-A")
            git("commit", "-qm", "new")
            r = up("--dry-run")
            self.assertIn("     vm/new.sh\n", r.stdout, r.stderr)
            self.assertIn("installs and upgrades no package", r.stdout)
            lib = Path(p, "usr/local/lib/derm-auto")
            self.assertFalse((lib / "vm/new.sh").exists())
            r = up()
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertTrue((lib / "vm/new.sh").exists())
            self.assertNotIn(topic.strip(), r.stdout + r.stderr)
            self.assertEqual(Path(p, "etc/derm-auto/egress-mode").read_text(), "log\n")
            undo = next(Path(p, "var/lib/derm-auto-root").glob("backup-*/undo.sh"))
            names = subprocess.run(
                ["tar", "-tzf", str(undo.parent / "files.tgz")], capture_output=True, text=True
            ).stdout
            self.assertNotIn("secrets", names)
            r = subprocess.run(["bash", str(undo)], capture_output=True, text=True)
            self.assertEqual((r.returncode, r.stdout), (0, f"back at {old}\n"), r.stderr)
            self.assertFalse((lib / "vm/new.sh").exists())
            # M4: a missing package is Tony's to decide on.
            dpkg.write_text('#!/bin/sh\n[ "$4" = nftables ] || echo install ok installed\n')
            r = up()
            self.assertEqual(r.returncode, 1)
            self.assertTrue(r.stderr.endswith("  sudo apt-get install nftables\n"), r.stderr)
            dpkg.write_text("#!/bin/sh\necho install ok installed\n")
            # L3: a second upgrade's undo keeps the filter's mode.
            self.assertEqual(up().returncode, 0)
            Path(p, "etc/derm-auto/egress-mode").write_text("on\n")
            self.assertEqual(up().returncode, 0)
            undo = max(Path(p, "var/lib/derm-auto-root").glob("backup-*/undo.sh"))
            self.assertEqual(subprocess.run(["bash", str(undo)], capture_output=True).returncode, 0)
            self.assertEqual(Path(p, "etc/derm-auto/egress-mode").read_text(), "on\n")
            # A file changed by hand: nothing is replaced.
            with open(lib / "vm/lib.sh", "a") as f:
                f.write("# by hand\n")
            r = up()
            self.assertEqual(r.returncode, 1)
            self.assertIn("stopped, nothing changed", r.stderr)


if __name__ == "__main__":
    unittest.main()
