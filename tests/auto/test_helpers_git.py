"""The test helpers' git (review round 31, RG-20). The builder's one failed
run of test_ramgate was `git commit -q -m seed` exiting 128 in AutoCase's
setUp: the tests read the session's global git config, which signs every
commit through the session's signer, and a signer that fails makes git exit
128. Tests now read no global or system git config, as autolib/agent.py's
own git does (agent.py:286-287), and a failed git keeps its stderr."""

import os
import subprocess
import unittest
from unittest import mock

from helpers import AutoCase, git


class HelpersGit(AutoCase):
    def test_rg20_no_global_or_system_git_config_is_read(self):
        # A global config that signs through a signer that fails, as a
        # session's could: a commit must not read it.
        home = self.tmp / "home"
        home.mkdir()
        (home / ".gitconfig").write_text('[commit]\n\tgpgsign = true\n[gpg]\n\tformat = ssh\n'
                                         '[gpg "ssh"]\n\tprogram = /bin/false\n')
        with mock.patch.dict(os.environ, {"HOME": str(home), "XDG_CONFIG_HOME": str(home / "xdg")}):
            r = self.tmp / "r"
            git(self.tmp, "init", "-q", "-b", "main", str(r))
            git(r, "config", "user.name", "t")
            git(r, "config", "user.email", "t@example.invalid")
            (r / "f").write_text("x\n")
            git(r, "add", "f")
            git(r, "commit", "-q", "-m", "x")
            self.assertEqual(git(r, "log", "--format=%G?").strip(), "N")
        self.assertEqual(os.environ.get("GIT_CONFIG_GLOBAL"), "/dev/null")
        self.assertEqual(os.environ.get("GIT_CONFIG_NOSYSTEM"), "1")

    def test_rg20_a_failed_git_keeps_its_stderr(self):
        with self.assertRaises(subprocess.CalledProcessError) as cm:
            git(self.tmp, "rev-parse", "--verify", "no-such-ref")
        self.assertIn("fatal:", str(cm.exception))
        self.assertIn("rev-parse", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
