"""Tony's call C40 (7 Dec 2026): the sign-in volume only where a step needs it,
T4's build without root, the rotation, the upgrade; and setup items S-1 to
S-4 (auto_setup_todo.md)."""

import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from helpers import REPO
from test_steps_a1b import Step
from test_tony import TonyBase
from test_worker import FakeVm, WorkerBase

from autolib import tony, vmhelper, worker

VM = REPO / "tests/vm"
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
            # r05q's Pi chat is on Qwen and opens no sign-in.
            want = header(f, "harness") != "none" and f.stem != "r05q"
            self.assertEqual(header(f, "signin"), "yes" if want else "no", f.stem)
            if not want:
                self.assertNotRegex(code(f), r"\bturn (claude-code|codex|pi) |scripted |agents log(in|out)", f.stem)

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

    def test_the_old_sign_in_ends_before_the_new_one_is_made(self):
        c = code(VM / "signin.sh")
        body = c[c.index("end_old() {") :]
        self.assertLess(body.index('old-signin.sh keep "$h"'), body.index('agents logout "$h"'))
        self.assertLess(body.index('agents logout "$h"'), body.index('old-signin.sh check "$h"'))
        self.assertLess(c.index('|| end_old "$h"'), c.index('derm agents login "$h"'))


class OldSignIn(unittest.TestCase):
    """old-signin.sh's verdicts, the harness a stand-in."""

    def check(self, kind, now, later):
        with tempfile.TemporaryDirectory() as d:
            text = (VM / "old-signin.sh").read_text()
            for a, b in (
                ("/var/lib/derm-old", d + "/old"),
                ("/usr/sbin/runuser", "runuser_"),
                ("/srv/signin", d + "/signin"),
            ):
                self.assertIn(a, text)
                text = text.replace(a, b)
            Path(d, "signin", kind).mkdir(parents=True)
            for f in ("auth.json", ".credentials.json"):
                Path(d, "signin", kind, f).write_text("SECRET-TOKEN")
            pre = f"""
runuser_() {{ case "$*" in *logout*) touch {d}/out;;
  *) if [ -e {d}/ahead ]; then echo "$T_LATER"; else echo "$T_NOW"; fi;; esac; }}
date() {{ case "$1" in -s) if [ -e {d}/ahead ]; then rm {d}/ahead; else touch {d}/ahead; fi;; *) command date "$@";; esac; }}
id() {{ :; }}
systemctl() {{ :; }}
install() {{ local a=() x; while [ $# -gt 0 ];
  do case "$1" in -o|-g) shift 2;; *) a+=("$1"); shift;; esac; done; command install "${{a[@]}}"; }}
"""
            env = dict(os.environ, T_NOW=now, T_LATER=later)
            p = [
                subprocess.run(["bash", "-c", pre + text, "x", v, kind], env=env, capture_output=True, text=True)
                for v in ("keep", "check")
            ][1]
            self.assertNotIn("SECRET", p.stdout + p.stderr)
            self.assertFalse(Path(d, "ahead").exists(), "the clock stayed ahead")
            self.assertFalse(Path(d, "old/run").exists())
            return p.returncode, p.stdout.splitlines()[0], Path(d, "out").exists()

    def test_the_verdicts(self):
        login = "Not logged in · Please run /login SECRET"
        self.assertEqual(
            self.check("claude-code", "derm-old-ok", login),
            (0, "claude-code, the old sign-in: its renewal is refused; its last access token is accepted", False),
        )
        dead = "Your access token could not be refreshed. Please log out and sign in again."
        self.assertEqual(self.check("codex", dead, dead)[0], 0)
        self.assertEqual(self.check("codex", "Reply with exactly: derm-old-ok\nerror: network", "dns error")[0], 3)
        rc, _, out = self.check("claude-code", "derm-old-ok", "derm-old-ok")
        self.assertEqual((rc, out), (1, True))  # a renewal that worked is signed out again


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
                return subprocess.run(
                    ["bash", str(src / "scripts/auto/rig-upgrade.sh"), "--prefix=" + p, *a],
                    capture_output=True,
                    text=True,
                )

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
            self.assertIn("     vm/new.sh\ndry run: nothing changed", r.stdout, r.stderr)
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
            # A file changed by hand: nothing is replaced.
            with open(lib / "vm/lib.sh", "a") as f:
                f.write("# by hand\n")
            r = up()
            self.assertEqual(r.returncode, 1)
            self.assertIn("stopped, nothing changed", r.stderr)


if __name__ == "__main__":
    unittest.main()
