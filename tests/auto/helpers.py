"""Shared set-up for the auto scripts' tests: a temporary root, a config that
points every path and program there, and a results repository with a bare
remote, so nothing touches the real machine or the network."""

import atexit
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from datetime import datetime, timezone
from pathlib import Path

# Review round 18, TG-1: the guard holds for every test the suite imports, an
# AutoCase or not, however the suite is started. Git refuses all but local
# paths (git(1), GIT_ALLOW_PROTOCOL), and load_cfg refuses a config naming a
# real host (common.RealHostError). A value set by the caller stays.
os.environ.setdefault("GIT_ALLOW_PROTOCOL", "file")
os.environ.setdefault("DERM_AUTO_TEST", "1")

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO / "scripts" / "auto" / "lib"))
STANDIN_BIN = HERE / "standins" / "bin"
LIMITS = HERE / "standins" / "limits"

from autolib import ramgate, vmhelper  # noqa: E402
from autolib.common import DEFAULTS as _DEFAULTS  # noqa: E402

# The DEFAULTS that name a place to connect to, but the results remote: each a
# local dead end in AutoCase (review round 17, section 3).
URL_KEYS = sorted(k for k, v in _DEFAULTS.items()
                  if isinstance(v, str) and ("://" in v or v.startswith("git@")) and k != "results_remote")

# auto-egress's class file, which each start of the VM writes: never /run's.
vmhelper.EGRESS_CLASS = str(Path(tempfile.mkdtemp(prefix="derm-auto-test-")) / "class")
atexit.register(shutil.rmtree, str(Path(vmhelper.EGRESS_CLASS).parent), ignore_errors=True)


class GitError(subprocess.CalledProcessError):
    """A failed git, with git's own words (review round 31, RG-20)."""

    def __str__(self):
        return "%s\ngit said: %s" % (super().__str__(), (self.stderr or "").strip() or "(nothing)")


def git(cwd, *args):
    p = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if p.returncode:
        raise GitError(p.returncode, p.args, p.stdout, p.stderr)
    return p.stdout


class AutoCase(unittest.TestCase):
    """A temporary install: config at <tmp>/etc/config.json, state at <tmp>/var."""

    now = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
    # The RAM gate before a VM start (ramgate.py) is open in a test unless it
    # says "real": its own tests give it a stand-in llama-swap and meminfo.
    RAM_GATE = "open"

    def setUp(self):
        if self.RAM_GATE == "open":
            p = mock.patch.object(ramgate, "refusal", lambda cfg: None)
            p.start()
            self.addCleanup(p.stop)
        # Git refuses ssh and https outright, whatever a test forgets; and
        # load_cfg refuses a config naming a real host (common.RealHostError).
        # Set first, and undone by addCleanup, which runs even when a setUp
        # (this one or a subclass's) fails after it (review round 18, TG-1).
        # No global or system git config either, as autolib/agent.py's own git
        # (agent.py:286-287): a session's may sign every commit through a
        # signer of its own (review round 31, RG-20).
        was = {k: os.environ.get(k) for k in ("GIT_ALLOW_PROTOCOL", "DERM_AUTO_TEST", "GIT_CONFIG_GLOBAL",
                                               "GIT_CONFIG_NOSYSTEM")}
        self.addCleanup(self._restore_env, was)
        os.environ["GIT_ALLOW_PROTOCOL"] = "file"
        os.environ["DERM_AUTO_TEST"] = "1"
        os.environ["GIT_CONFIG_GLOBAL"] = "/dev/null"
        os.environ["GIT_CONFIG_NOSYSTEM"] = "1"
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        # A program path with nothing at it, inside the case's own folder. Never
        # /nonexistent: on some hosts it is a folder, and running a folder is
        # EACCES, not ENOENT (review round 19).
        self.absent = str(self.tmp / "absent")
        (self.tmp / "etc" / "secrets").mkdir(parents=True)
        (self.tmp / "var").mkdir()
        # Results repository: a bare remote and the worker's clone.
        remote = self.tmp / "remote.git"
        git(self.tmp, "init", "-q", "--bare", "-b", "main", str(remote))
        seed = self.tmp / "seed"
        git(self.tmp, "init", "-q", "-b", "main", str(seed))
        for k, v in (("user.name", "t"), ("user.email", "t@example.invalid")):
            git(seed, "config", k, v)
        (seed / "queue" / "held").mkdir(parents=True)
        (seed / "queue" / ".keep").write_text("")
        (seed / "queue" / "held" / ".keep").write_text("")
        (seed / "state.json").write_text(json.dumps(
            {"step": "A0", "status": "done", "updated": "2026-12-04T09:00:00Z", "session": "",
             "next": "A1", "waitsFor": [], "note": "seed"}) + "\n")
        git(seed, "add", "-A")
        git(seed, "commit", "-q", "-m", "seed")
        git(seed, "remote", "add", "origin", str(remote))
        git(seed, "push", "-q", "origin", "main")
        self.results = self.tmp / "var" / "results"
        git(self.tmp, "clone", "-q", str(remote), str(self.results))
        for k, v in (("user.name", "derm-auto"), ("user.email", "derm-auto@example.invalid")):
            git(self.results, "config", k, v)
        self.remote = remote
        self.cfg = {
            "root": str(self.tmp / "var"),
            "results": str(self.results),
            "secrets": str(self.tmp / "etc" / "secrets"),
            "results_branch": "main",
            "push": True,
            "trigger_id": "trig_01STANDIN",
            # Review round 21: recover.act's programs are stand-ins unless a
            # test names its own, so no test restarts, reboots or kills
            # anything on the host it runs on.
            "bins": {"systemctl": str(STANDIN_BIN / "systemctl"), "pkill": str(STANDIN_BIN / "pkill")},
            "root_state": str(self.tmp / "var-root"),
            "net_marker": str(self.tmp / "net.ok"),
            # The VM's kernel as rig-setup records it; the rig's own by default.
            "vm_kernel_file": str(self.tmp / "vm-kernel"),
            # Tony's GPU watchdog log, clear by default (3.8 row 10).
            "vram_log": str(self.tmp / "vram-watchdog.log"),
            "gpu_reread_s": 0,
            "dpkg_lock": str(self.tmp / "no-dpkg-lock"),
            # Review round 17: no test reaches a real host. The case's own
            # bare remote, and every other URL of DEFAULTS a local dead end
            # (nothing listens on port 9); a test that needs one sets its
            # stand-in's.
            "results_remote": str(remote),
            **{k: "http://127.0.0.1:9/" for k in URL_KEYS},
        }
        (self.tmp / "vm-kernel").write_text(os.uname().release + "\n")
        (self.tmp / "vram-watchdog.log").write_text("2026-12-04T01:00:00-08:00 vram=40 core,power=30,100.0\n")
        (self.tmp / "var-root").mkdir()
        (self.tmp / "net.ok").write_text("")
        self.cfg_path = self.tmp / "etc" / "config.json"
        self.cfg_path.write_text(json.dumps(self.cfg))
        os.environ["DERM_AUTO_CONFIG"] = str(self.cfg_path)
        os.environ["DERM_AUTO_NOW"] = self.now.strftime("%Y-%m-%dT%H:%M:%SZ")

    @staticmethod
    def _restore_env(was):
        os.environ.pop("DERM_AUTO_CONFIG", None)
        os.environ.pop("DERM_AUTO_NOW", None)
        for k, v in was.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def set_now(self, dt):
        self.now = dt
        os.environ["DERM_AUTO_NOW"] = dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    def write_cfg(self, **kw):
        # A test's own bins add to the stand-ins and never drop them (review
        # round 22, BI-1); every other key is replaced whole.
        if "bins" in kw:
            kw["bins"] = {**self.cfg.get("bins", {}), **kw["bins"]}
        self.cfg.update(kw)
        self.cfg_path.write_text(json.dumps(self.cfg))

    def secret(self, name, value):
        p = self.tmp / "etc" / "secrets" / name
        p.write_text(value + "\n")
        p.chmod(0o600)
        return p

    def remote_file(self, path):
        """A file as the remote holds it (a fresh clone), or None."""
        c = self.tmp / ("peek%d" % len(list(self.tmp.glob("peek*"))))
        git(self.tmp, "clone", "-q", str(self.remote), str(c))
        p = c / path
        return p.read_text() if p.exists() else None
