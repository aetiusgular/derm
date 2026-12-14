"""The guard that keeps tests off real hosts (review round 17, section 3):
tests/auto runs on the rig, where the deploy key can push to
derm-vm-results. Three walls, each proved with a stand-in; nothing here
contacts a real host, and no test is run without the guard to show it red.

1. AutoCase points results_remote at its own bare remote and every URL key
   of DEFAULTS at http://127.0.0.1:9/ (nothing listens on port 9).
2. AutoCase exports GIT_ALLOW_PROTOCOL=file: git refuses ssh and https
   before it connects.
3. Under DERM_AUTO_TEST=1, which AutoCase sets, load_cfg refuses a value
   that names github.com, anthropic.com, openai.com, ntfy.sh or openrouter.ai.
"""

import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from helpers import AutoCase, git
from autolib import common

REAL = ("github.com", "anthropic.com", "openai.com", "ntfy.sh", "openrouter.ai")
# The DEFAULTS that name a place to connect to, as the guard must cover them.
URL_KEYS = sorted(k for k, v in common.DEFAULTS.items()
                  if isinstance(v, str) and ("://" in v or v.startswith("git@")) and k != "results_remote")


class Guard(AutoCase):
    def test_1_every_url_key_is_a_local_dead_end_and_the_remote_is_the_cases_own(self):
        cfg = common.load_cfg()
        self.assertEqual(cfg["results_remote"], str(self.remote))
        self.assertTrue(URL_KEYS)
        for k in URL_KEYS:
            with self.subTest(key=k):
                self.assertEqual(cfg[k], "http://127.0.0.1:9/")

    def test_1_a_test_that_loses_its_clone_clones_the_cases_remote_not_the_default(self):
        # A stand-in for the real remote: the default results_remote now
        # names a bare repository with a commit of its own. Without the case's
        # own results_remote, ensure_results would clone it.
        real = self.tmp / "standin-real.git"
        git(self.tmp, "init", "-q", "--bare", "-b", "main", str(real))
        seed = self.tmp / "standin-seed"
        git(self.tmp, "init", "-q", "-b", "main", str(seed))
        for k, v in (("user.name", "r"), ("user.email", "r@example.invalid")):
            git(seed, "config", k, v)
        (seed / "REAL").write_text("the real remote\n")
        git(seed, "add", "-A")
        git(seed, "commit", "-qm", "the real remote")
        git(seed, "push", "-q", str(real), "main")
        shutil.move(str(self.results), str(self.tmp / "moved-clone"))
        with mock.patch.dict(common.DEFAULTS, {"results_remote": str(real)}):
            common.ensure_results(common.load_cfg())
        self.assertFalse((self.results / "REAL").exists())
        self.assertIn("seed", git(self.results, "log", "--format=%s"))

    def test_2_git_refuses_every_transport_but_local_files(self):
        self.assertEqual(os.environ.get("GIT_ALLOW_PROTOCOL"), "file")
        for url in ("ssh://127.0.0.1:9/x.git", "https://127.0.0.1:9/x.git", "git@127.0.0.1:x.git"):
            with self.subTest(url=url):
                p = subprocess.run(["git", "clone", "-q", url, str(self.tmp / "nope")], capture_output=True,
                                   text=True, timeout=30, check=False)
                self.assertNotEqual(p.returncode, 0)
                self.assertIn("not allowed", p.stderr)

    def test_3_load_cfg_refuses_a_real_host_under_derm_auto_test(self):
        self.assertEqual(os.environ.get("DERM_AUTO_TEST"), "1")
        for host in REAL:
            for key, value in (("results_remote", "git@%s:aetiusgular/derm-vm-results.git" % host),
                               ("fire_url", "https://api.%s/v1/x" % host), ("bins", {"x": "https://%s/y" % host})):
                with self.subTest(host=host, key=key):
                    self.write_cfg(**{key: value})
                    with self.assertRaises(common.RealHostError):
                        common.load_cfg()
            self.write_cfg(results_remote=str(self.remote), fire_url="http://127.0.0.1:9/", bins={})

    def test_3_a_url_key_a_test_forgot_falls_back_to_a_default_and_is_refused(self):
        cfg = json.loads(self.cfg_path.read_text())
        cfg.pop("ntfy_base")
        self.cfg_path.write_text(json.dumps(cfg))
        with self.assertRaises(common.RealHostError) as e:
            common.load_cfg()
        self.assertIn("ntfy_base", str(e.exception))

    def test_3_outside_tests_the_defaults_load_as_they_are(self):
        with mock.patch.dict(os.environ, {"DERM_AUTO_TEST": "", "DERM_AUTO_CONFIG": str(self.tmp / "none.json")}):
            self.assertIn("github.com", common.load_cfg()["results_remote"])


class HostPrograms(AutoCase):
    """Review round 22, BI-1: the programs that restart, reboot or kill on
    the host (systemctl, pkill, reboot) are never the host's in a test. A
    test's own `bins` adds to AutoCase's stand-ins and never drops them, and
    under DERM_AUTO_TEST=1 load_cfg refuses such a program outside
    tests/auto/standins or a temp folder of the test's own; bin_path refuses
    the bare name, which is the host's."""

    STANDINS = Path(__file__).resolve().parent / "standins" / "bin"

    def test_write_cfg_adds_to_the_stand_ins_and_never_drops_them(self):
        self.write_cfg(bins={"nft": str(self.tmp / "nft")})
        for cfg in (self.cfg, common.load_cfg()):
            self.assertEqual(cfg["bins"], {"systemctl": str(self.STANDINS / "systemctl"),
                                           "pkill": str(self.STANDINS / "pkill"), "nft": str(self.tmp / "nft")})
        self.write_cfg(bins={"systemctl": str(self.tmp / "own-systemctl")})
        self.assertEqual(common.load_cfg()["bins"]["systemctl"], str(self.tmp / "own-systemctl"))
        self.assertEqual(common.load_cfg()["bins"]["nft"], str(self.tmp / "nft"))

    def test_load_cfg_refuses_a_host_program_for_systemctl_pkill_or_reboot(self):
        shared = Path(self.tmp.parent) / "not-this-tests"
        for name, path in (("systemctl", "/usr/bin/systemctl"), ("pkill", "/usr/bin/pkill"), ("reboot", "/sbin/reboot"),
                           ("systemctl", "systemctl"), ("pkill", "../standins/bin/pkill"),
                           ("systemctl", str(self.STANDINS / ".." / ".." / ".." / ".." / "usr/bin/systemctl")),
                           ("systemctl", str(shared / "systemctl"))):
            with self.subTest(name=name, path=path):
                self.cfg["bins"] = dict(self.cfg["bins"], **{name: path})
                self.cfg_path.write_text(json.dumps(self.cfg))
                with self.assertRaises(common.RealHostError) as e:
                    common.load_cfg()
                self.assertIn(name, str(e.exception))
                self.cfg["bins"].pop(name)
        self.cfg_path.write_text(json.dumps(self.cfg))
        common.load_cfg()  # the stand-ins and the test's own folder pass

    def test_a_folder_in_the_temp_dir_that_is_not_the_tests_own_is_refused(self):
        import tempfile
        shared = Path(tempfile.mkdtemp())
        self.addCleanup(shared.rmdir)
        shared.chmod(0o755)  # mkdtemp makes it 0700, the creator's alone; this one is not
        self.write_cfg(bins={"pkill": str(shared / "pkill")})
        with self.assertRaises(common.RealHostError):
            common.load_cfg()

    def test_bin_path_refuses_the_bare_name_under_test_and_not_on_the_rig(self):
        for name in ("systemctl", "pkill", "reboot"):
            with self.subTest(name):
                with self.assertRaises(common.RealHostError):
                    common.bin_path({"bins": {}}, name)
        self.assertEqual(common.bin_path({"bins": {}}, "nft"), "nft")
        with mock.patch.dict(os.environ, {"DERM_AUTO_TEST": "0"}):
            self.assertEqual(common.bin_path({"bins": {}}, "systemctl"), "systemctl")
            self.cfg["bins"]["systemctl"] = "/usr/bin/systemctl"
            self.cfg_path.write_text(json.dumps(self.cfg))
            self.assertEqual(common.load_cfg()["bins"]["systemctl"], "/usr/bin/systemctl")


class WholeSuite(unittest.TestCase):
    """Review TG-1: the guard's variables hold for the whole suite, not only
    inside AutoCase, and a failed setUp still restores them."""

    REPO = Path(__file__).resolve().parents[2]

    def test_tg1_importing_helpers_sets_both_for_every_test(self):
        env = {k: v for k, v in os.environ.items() if k not in ("GIT_ALLOW_PROTOCOL", "DERM_AUTO_TEST")}
        code = ("import os, sys; sys.path.insert(0, %r); import helpers; "
                "print(os.environ.get('GIT_ALLOW_PROTOCOL'), os.environ.get('DERM_AUTO_TEST'))" % str(Path(__file__).parent))
        p = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(p.stdout.split(), ["file", "1"], p.stderr)

    def test_tg1_ci_and_the_readme_run_tests_auto_with_both(self):
        ci = (self.REPO / ".github/workflows/ci.yml").read_text()
        runs = [x.strip() for x in ci.splitlines() if "unittest discover -s tests/auto" in x]
        self.assertEqual(len(runs), 3, runs)
        for r in runs:
            self.assertIn("GIT_ALLOW_PROTOCOL=file DERM_AUTO_TEST=1 ", r)
        readme = (self.REPO / "scripts/auto/README.md").read_text()
        self.assertIn("GIT_ALLOW_PROTOCOL=file DERM_AUTO_TEST=1 python3 -m unittest discover -s tests/auto -t tests/auto",
                      readme)

    def test_tg1_a_subclass_whose_setup_fails_still_restores_the_environment(self):
        class Bad(AutoCase):
            def setUp(self):
                super().setUp()
                raise RuntimeError("a subclass's own setUp failed")

            def test_x(self):
                pass

        # "before" values that still let AutoCase's own git work on local files.
        with mock.patch.dict(os.environ, {"GIT_ALLOW_PROTOCOL": "file:ext", "DERM_AUTO_TEST": "0"}):
            result = unittest.TestResult()
            Bad("test_x").run(result)
            self.assertEqual(len(result.errors), 1)
            self.assertIn("a subclass's own setUp failed", result.errors[0][1])
            self.assertEqual((os.environ["GIT_ALLOW_PROTOCOL"], os.environ["DERM_AUTO_TEST"]), ("file:ext", "0"))
            self.assertNotIn("DERM_AUTO_CONFIG", os.environ)


if __name__ == "__main__":
    unittest.main()
