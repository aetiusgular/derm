"""A0's suite findings (r-20261205-0258; plans/parallel/auto_A1_fix.md): one
red test per finding fixed in tests/vm/steps, named by the finding. Each
failed on 090f240 before its fix."""

import json
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from helpers import REPO

STEPS = REPO / "tests" / "vm" / "steps"
# derm's registry, as `derm project add` writes it (crates/derm-cli/src/project/mod.rs,
# `Entry { id, folder, name, added }`; contracts/projects.md 1.2).
FIXTURE = REPO / "contracts" / "fixtures" / "project" / "projects.json"

# r-20261205-0258 r04, the fg ps of the Codex chat (argv cut; pid and forest
# marks dropped): the helper's line holds " TMPDIR=" and " codex".
FG_PS = """\
S+   /usr/local/bin/derm landlock -- /usr/lib/cargo/bin/coreutils/env HOME=/var/lib/derm/agents/box/projects/2c/home TMPDIR=/var/lib/derm/agents/box/projects/2c/tmp derm-harness codex
S+   /usr/bin/bwrap --unshare-user --die-with-parent --bind / / --dev /dev
Sl+  /usr/local/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex -c model_provider="derm-tap"
S    /usr/local/bin/derm-daemon project-mcp
Ss   /usr/local/bin/derm landlock -- /usr/lib/cargo/bin/coreutils/env HOME=/x TMPDIR=/y codex
"""
STOPPED_PS = FG_PS.replace("Sl+  /usr/local/lib", "Tl+  /usr/local/lib").replace("S+   /usr/local/bin/derm", "T+   /usr/local/bin/derm")


def harness_stats(ps_text, binary):
    """Runs r04.sh's own `harness_stats` against a ps that prints `ps_text`."""
    text = (STEPS / "r04.sh").read_text()
    m = re.search(r"^harness_stats\(\) \{\n.*?^\}\n", text, re.S | re.M)
    if not m:
        return None
    with tempfile.TemporaryDirectory() as d:
        ps = Path(d) / "ps"
        (Path(d) / "out").write_text(ps_text)
        ps.write_text('#!/bin/sh\ncat "%s/out"\n' % d)
        ps.chmod(ps.stat().st_mode | stat.S_IXUSR)
        env = dict(os.environ, PATH=d + ":" + os.environ["PATH"], ACCOUNT_USER="derm-box")
        r = subprocess.run(["bash", "-c", m.group(0) + 'harness_stats "$1"', "bash", binary],
                           env=env, capture_output=True, text=True, check=True)
        return r.stdout.split()


class FA02RegistryFolder(unittest.TestCase):
    def test_f_a0_2_and_5_steps_read_the_registrys_folder_field(self):
        self.assertIn("folder", json.loads(FIXTURE.read_text())["projects"][0])
        for s in sorted(STEPS.glob("*.sh")):
            text = s.read_text()
            if "projects.json" not in text:
                continue
            self.assertNotRegex(text, r"""\[["']path["']\]""", s.name)
        for s in ("r03", "ba03"):
            self.assertIn('["folder"]', (STEPS / (s + ".sh")).read_text(), s)


class FA03StatColumn(unittest.TestCase):
    def test_f_a0_3_r04_reads_the_harness_stat_column_only(self):
        self.assertEqual(harness_stats(FG_PS, "codex"), ["Sl+"])
        self.assertEqual(harness_stats(STOPPED_PS, "codex"), ["Tl+"])
        self.assertEqual(harness_stats(FG_PS, "claude"), [])

    def test_f_a0_3_r04_has_no_whole_line_grep_for_a_stop(self):
        text = (STEPS / "r04.sh").read_text()
        self.assertNotIn('grep -q " T"', text)
        self.assertNotIn('grep -qv " T"', text)


class FA04SetgidAgents(unittest.TestCase):
    def test_f_a0_4_r10_gives_srv_agents_the_group_before_the_uninstall(self):
        text = (STEPS / "r10.sh").read_text()
        give = text.find('chgrp "$gid" /srv/agents &&')
        self.assertNotEqual(give, -1)
        self.assertIn("chmod g+s /srv/agents", text)
        self.assertLess(give, text.find("uninstall.sh"))
        # The step's assertions stay as they were.
        self.assertIn('grep -q "/srv/agents/v-test" || fail "v-test not named"', text)
        self.assertIn('grep -q "find /srv/agents/v-test -gid $gid" || fail "no find line for v-test"', text)


if __name__ == "__main__":
    unittest.main()
