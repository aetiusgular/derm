#!/usr/bin/env python3
"""Checks of G2b stage 1's B2 that need no Mac: g2b/cut.sh, g2b/checks.py,
g2b-exit.sh and g2b-mac.sh.

`Answers` holds g2b-mac.sh's functions that judge one row of a chat's log.
`StandIn` runs what claude-probe.sh does in its mode "m1rows".

`Run` runs the two scripts whole on Linux, from a made-up bundle: every path of
theirs is moved into a temporary folder, the macOS programs are stand-ins, and
the blocks cut from CI's scripts are stubs that say which checks passed. It
shows that a check that is missing, failed, extra or repeated fails the run,
that a stop leaves the install to g2b-exit.sh, and that g2b/g2b-new-checks is
exactly what g2b-mac.sh adds. It shows nothing about derm or macOS: only the
root-macos job does, which runs the scripts from the real bundle.

test_bridge_mac.py, which CI runs on Linux and on macOS (bash 3.2), loads
these classes; `Run` is for Linux alone.

    python3 scripts/auto/ci/test_g2b_mac.py
"""

import errno
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
G2B = HERE / "g2b"
sys.path[:0] = [str(G2B), str(HERE.parent / "mac")]
import checks  # noqa: E402
from test_mac_runner import MARKED_LS, MARKED_STAT, MARKED_XATTR  # noqa: E402

NEW = G2B / "g2b-new-checks"
EXCLUDE = G2B / "g2b-exclude"
SIP_ON = "System Integrity Protection status: enabled."
SIP_OFF = "System Integrity Protection status: disabled."


class Folder(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(os.path.realpath(t.name))

    def write(self, name, text):
        p = self.d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p


class Cut(Folder):
    CHAT = (HERE / "root-macos-chat.sh").read_text(encoding="utf-8")
    ROOT = (HERE / "root-macos.sh").read_text(encoding="utf-8")

    def cut(self, chat=None, root=None):
        c, r, out = self.write("chat.sh", chat or self.CHAT), self.write("root.sh", root or self.ROOT), self.d / "blocks"
        p = subprocess.run(["/bin/bash", str(G2B / "cut.sh"), str(c), str(r), str(out)], capture_output=True, text=True, timeout=60)
        return p, out

    def fails(self, words, **kw):
        p, out = self.cut(**kw)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn(words, p.stderr)
        self.assertFalse(out.exists())

    def test_the_blocks_are_the_scripts_own_lines(self):
        p, out = self.cut()
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        names = sorted(x.stem for x in out.iterdir())
        used = re.findall(r"(?m)^(?:sweep_block.*; )?block ([a-z-]+)(?:; \})?$", (HERE / "g2b-mac.sh").read_text(encoding="utf-8"))
        self.assertEqual(sorted(used), names, "g2b-mac.sh runs each block once")
        for f in out.iterdir():
            self.assertIn(f.read_text(encoding="utf-8"), self.CHAT + self.ROOT)

    def test_what_only_ci_may_do_is_in_no_block(self):
        p, out = self.cut()
        self.assertEqual(p.returncode, 0, p.stderr)
        text = "".join(f.read_text(encoding="utf-8") for f in out.iterdir())
        for word in ("round uid", "round place", "mcxset", "/Library/Managed Preferences", "cron.deny", "uninstall.sh", "codex_chat"):
            self.assertIn(word, self.CHAT)
            self.assertNotIn(word, text)

    def test_a_mark_that_is_gone_twice_or_out_of_order(self):
        end = "# g2b-mac: end l-d\n"
        self.fails("begins 1 times and ends 0 times", chat=self.CHAT.replace(end, ""))
        self.fails("begins 1 times and ends 2 times", chat=self.CHAT.replace(end, end * 2))
        swapped = self.CHAT.replace("# g2b-mac: begin l-d\n", "\0").replace(end, "# g2b-mac: begin l-d\n").replace("\0", end)
        self.fails("ends before it begins", chat=swapped)
        self.fails("marks, not the", chat=self.CHAT + "# g2b-mac: begin more\n")

    def test_a_line_that_never_runs_on_a_persons_mac(self):
        for line in ("dscl . -mcxset x", 'touch "/Library/Managed Preferences/x"', "/usr/local/lib/derm/agent-user/uninstall.sh --yes",
                     "echo x >/usr/lib/cron/cron.deny", "systemsetup -setremotelogin on", "dscl . -delete /Users/x", "defaults write x y z", "pfctl -d", "touch /private/etc/derm/test-bridge-walls-off"):
            self.fails("never runs on a person's Mac", chat=self.CHAT.replace("# g2b-mac: end l-d\n", line + "\n# g2b-mac: end l-d\n"))

    def test_root_writes_nothing_by_path_in_a_folder_of_another_user(self):
        # Review M2: a link there would lead root anywhere. Reads stay.
        p, out = self.cut()
        self.assertEqual(p.returncode, 0, p.stderr)
        theirs = r"\$\{?(H|CH|PH|PHOME|LFH|LFP|LFC|LFBO|CFG|CFGW|OTHER|D)\b\}?"
        tries = (r">+ ?\"?" + theirs, r"\b(rm|touch|mkdir|chown|chmod|chflags|install|tee|ln|cp|mv)\b[^|;&]*\"" + theirs)
        lines = [(f.name, x) for f in out.iterdir() for x in f.read_text(encoding="utf-8").splitlines()]
        lines += [("g2b-mac.sh", x) for x in (HERE / "g2b-mac.sh").read_text(encoding="utf-8").splitlines()]
        for name, x in lines:
            if x.lstrip().startswith("#") or "ls " in x or "install -d -o \"$P\" -m 0700 \"$D\"" in x:
                continue
            for part in re.split(r"&&|\|\||;", re.sub(r"'[^']*'", "''", x)):
                if re.search(r"\bas \"\$[A-Z]", part) or re.search(r"\| *(lf_put|as)\b", part) or part.lstrip().startswith("lf_put"):
                    continue
                for bad in tries:
                    self.assertNotRegex(part, bad, name + ": " + x)

    def test_an_empty_block(self):
        self.fails("is empty", root=re.sub(r"(?s)(# g2b-mac: begin sweep-log\n).*?(# g2b-mac: end sweep-log\n)", r"\1\2", self.ROOT))


class Names(Folder):
    # Lines of CI run 51016760060 (macos-26, and the xcode-27 job's where the
    # two differ) and the Mac runner's person.
    PAIRS = [
        ("derm-daemon runs as runner", "derm-daemon runs as derm-runner"),
        ("nothing under the person's home outside Library, .derm and the runner's own folder changed during the chat (test 6)",) * 2,
        ("the install made the bridges' base, root's, and /private/var/lib/derm/bridges/501, runner's, 0711 (line 6)",
         "the install made the bridges' base, root's, and /private/var/lib/derm/bridges/701, derm-runner's, 0711 (line 6)"),
        ("a sibling chat cannot link the bridge's socket into its roots (test 11): no ln: /private/var/lib/derm/bridges/501/derm-43170ddc873a-2bacb9b9043a45b9/daemon.sock: Operation not permitted",
         "a sibling chat cannot link the bridge's socket into its roots (test 11): no ln: /private/var/lib/derm/bridges/501/derm-14c21e49ce4a-ede56cb7ff68489a/daemon.sock: Operation not permitted"),
        ("x: the tunnel held the renewal's CONNECT 3163 ms, until the card's answer, then refused it",
         "x: the tunnel held the renewal's CONNECT 3077 ms, until the card's answer, then refused it"),
        ("Claude Code's own process ran as derm-cim15: pid 59058 at 18 s (601 601 /usr/local/lib/derm/bin/claude) (test 9)",
         "Claude Code's own process ran as derm-cim15: pid 65706 at 21 s (602 602 /usr/local/lib/derm/bin/claude) (test 9)"),
        ("the hook ended in 14 s (root's watch; its own count 14), inside its 280 s timeout",
         "the hook ended in 9 s (root's watch; its own count 8), inside its 280 s timeout"),
        ("M1: /private/var/lib/derm/agents/cim15/projects/68a030d8dfaa69a3/.claude/settings.json holds Claude Code's own env (its migration)",
         "M1: /private/var/lib/derm/agents/cim15/projects/726237e6bdb46b8c/.claude/settings.json holds Claude Code's own env (its migration)"),
    ]

    def test_a_run_value_is_no_part_of_a_name(self):
        for a, b in self.PAIRS:
            self.assertEqual(checks.check_id(a), checks.check_id(b))
            self.assertEqual(checks.check_id(checks.check_id(a)), checks.check_id(a))

    def test_what_tells_two_checks_apart_stays(self):
        for a, b in (("one gate record for toolu_ci_a (test 6)", "one gate record for toolu_ci_d (test 6)"),
                     ("the uid wall fired for tests 7 and 8 (uid=2)", "the uid wall fired for tests 7 and 8 (uid=1)"),
                     ("(test 7)", "(test 8)"), ("derm-cim15 x", "derm-cim15b x"),
                     ("/projects/ffffffffffffffff/cache", "/projects/68a030d8dfaa69a3/cache")):
            self.assertNotEqual(checks.check_id(a), checks.check_id(b))

    def test_a_second_check_of_the_same_text_has_its_own_name(self):
        self.assertEqual(checks.ids_of(["a", "b", "a"]), ["a", "b", "a #2"])


class Lists(Folder):
    def setUp(self):
        super().setUp()
        self.one = self.write("one.log", "== x\n  pass: old a\n  note: n\n  pass: old b\none: 2 passed, 0 failed\n")
        self.two = self.write("two.log", "  pass: old c\n  pass: old c\ntwo: 2 passed, 0 failed\n")
        self.out = self.write("exclude", "# why\n#\nold b\n")
        self.new = self.write("new", "# why\nnew d\n")

    def required(self, old=None):
        return checks.required(old or ["one=%s" % self.one, "two=%s" % self.two], str(self.out), str(self.new))

    def test_old_less_excluded_and_new(self):
        self.assertEqual(self.required(), ["old a", "old c", "old c #2", "new d"])

    def refuses(self, words, **kw):
        with self.assertRaisesRegex(checks.Bad, words):
            self.required(**kw)

    def test_an_old_log_that_is_not_whole_and_green(self):
        whole = self.one.read_text()
        for text in (whole.replace("0 failed", "1 failed"), whole.replace("one: 2", "one: 3"), whole.replace("one: 2 passed, 0 failed\n", ""),
                     whole.replace("  pass: old b\n", ""), "", "one: 0 passed, 0 failed\n"):
            self.one.write_text(text)
            self.refuses("not one green end line")
        self.one.unlink()
        self.refuses("No such file")

    def test_a_stale_exclusion_a_new_name_that_is_old_and_doubles(self):
        self.out.write_text("old b\nold z\n")
        self.refuses("no old script ran it:\n  old z")
        self.out.write_text("old b\nold b\n")
        self.refuses("names twice")
        self.out.write_text("old b\n")
        self.new.write_text("old a\n")
        self.refuses("an old script ran it:\n  old a")
        self.new.write_text("# nothing\n")
        self.refuses("names no check")

    def test_the_reviewed_files(self):
        new, out = checks.listed(str(NEW)), checks.listed(str(EXCLUDE))
        self.assertEqual(set(new) & set(out), set())
        for i in new + out:
            base = re.sub(r" #\d+$", "", i)
            self.assertEqual(checks.check_id(base), base, "a name as checks.py writes it")
        # The plan's table (2.2, "New checks"): each row has a name of its own.
        for row in ("person guard: ", "M1 step 4: ", "M1 step 7: the same tunnel by ::ffff:127.0.0.1", "M1 step 7: the tunnel's port number at ::ffff:192.0.2.1", "M1 step 7: another chat's tunnel port by 127.0.0.1",
                    "M1 step 7: another chat's tunnel port by ::ffff:127.0.0.1", "M1 step 7: another chat's tunnel port: control: ", "M1 step 11: ", "M1 step 12: ",
                    "unrelated port: ", "G2a line 3: ", "G2a line 4", "G2a line 5: ", "M1 step 3: ", "M1 step 8: ", "exit path: "):
            self.assertTrue([i for i in new if i.startswith(row)], row)


class Compare(Folder):
    WANT = ["a", "b", "b #2", checks.NF_ID]
    READERS = "M13 control: root's heap or vmmap, outside the profile, reads the live Claude Code "

    def cmp(self, ran, nf=(), want=None):
        w = self.write("required", "\n".join(["required %d" % len(want or self.WANT)] + (want or self.WANT)) + "\n")
        r, n = self.write("ran", "".join(x + "\n" for x in ran)), self.write("nf", "".join(x + "\n" for x in nf))
        p = subprocess.run([sys.executable, "-I", str(G2B / "checks.py"), "compare", str(w), str(r), "--nf", str(n)], capture_output=True, text=True, timeout=60)
        return p.returncode, p.stdout + p.stderr

    def test_exactly_the_wanted_ones(self):
        self.assertEqual(self.cmp(["b", "a", "b", self.READERS + "(heap vmmap )"]), (0, "checks: 4 of 4\n"))

    def test_missing_extra_and_repeated(self):
        full = ["a", "b", "b", self.READERS + "(heap )"]
        for ran, words in ((full[1:], "missing: a"), (full[:1] + full[2:], "missing: b #2"), (full + ["c"], "not in the list: c"),
                           (full + ["a"], "not in the list: a #2"), ([], "checks: 0 of 4")):
            code, out = self.cmp(ran)
            self.assertEqual(code, 1, out)
            self.assertIn(words, out)

    def test_only_one_name_may_read_nf(self):
        self.assertEqual(self.cmp(["a", "b", "b"], [self.READERS + "(none)"])[0], 0)
        code, out = self.cmp(["b", "b", self.READERS + "(heap )"], ["a"])
        self.assertEqual(code, 1)
        self.assertIn("not allowed to read NF: a", out)
        self.assertEqual(self.cmp(["a", "b", "b", self.READERS + "(heap )"], [self.READERS + "(none)"])[0], 1)

    def test_a_list_that_is_empty_short_or_without_its_count(self):
        ran = self.write("ran", "a\n")
        for text in ("", "a\n", "required 0\n", "required 2\na\n", "required 2\na\na\n"):
            p = subprocess.run([sys.executable, "-I", str(G2B / "checks.py"), "compare", str(self.write("r", text)), str(ran)], capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, 1, text)
            self.assertIn("is not a list of required checks", p.stderr)


class Guard(Folder):
    """Who the person may be, and the one check that may read NF."""

    def sh(self, script, body):
        p = subprocess.run(["/bin/bash", "-c", '. "%s"\n%s' % (HERE / script, body)], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.stderr, "")
        return p.stdout

    def ok(self, *words):
        return self.sh("g2b-exit.sh", "person_ok %s && echo yes" % " ".join("'%s'" % w for w in words))

    def test_only_the_runners_own_user(self):
        self.assertEqual(self.ok("derm-runner", "701", "701", SIP_ON), "yes\n")
        self.assertEqual(self.ok("runner", "501", "501", SIP_OFF), "yes\n")
        for words, why in ((("tonyg", "501", "501", SIP_ON), "'tonyg', not the runner's own user"), (("tonyg", "501", "501", SIP_OFF), "'tonyg', not"),
                           (("", "", "501", SIP_ON), "'nobody', not"), (("root", "0", "0", SIP_ON), "'root', not"),
                           (("runner", "501", "501", SIP_ON), "SIP is not off"), (("runner", "501", "501", ""), "SIP is not off"),
                           (("derm-runner", "701", "501", SIP_ON), "the audit session is uid 501's"), (("derm-runner", "", "", SIP_ON), "is no user here"),
                           (("derm-runner", "0", "0", SIP_ON), "is no user here"), (("derm-runner", "701", "", SIP_ON), "uid unread's")):
            out = self.ok(*words)
            self.assertIn(why, out)
            self.assertNotIn("yes", out)

    def bad(self, text, sip=SIP_ON, heap="read=no end=exit=1 bound=30", vmmap="read=no end=exit=1 bound=60", tctl="1"):
        ct = self.write("ct", "S lf-ctl-heap-cc=%s first=x\nS lf-ctl-vmmap-cc=%s first=x\n" % (heap, vmmap))
        return self.sh("g2b-mac.sh", 'sip_line() { echo "%s"; }\nS="%s" CT="%s" tctl="%s"\nbad "%s"\necho "$FAILED $NF rctl=$rctl"' % (sip, self.d, ct, tctl, text))

    def test_the_one_check_that_may_read_nf_with_sip_on(self):
        text = Compare.READERS.strip() + ": S lf-ctl-heap-cc=read=no"
        self.assertIn("NF with SIP on: M13 control", self.bad(text))
        self.assertTrue(self.bad(text).endswith("0 1 rctl=nf\n"))
        self.assertEqual(checks.check_id((self.d / "nf").read_text().splitlines()[0]), checks.NF_ID)
        for kw in ({"sip": SIP_OFF}, {"sip": ""}, {"heap": "read=no end=hung bound=30"}, {"vmmap": "read=no end=hung bound=60"},
                   {"heap": "not run: x"}, {"tctl": ""}):
            self.assertTrue(self.bad(text, **kw).endswith("1 0 rctl=\n"), kw)
        self.assertTrue(self.bad("M13: heap reads nothing of the cc target").endswith("1 0 rctl=\n"))

    def test_run_as_it_stands_it_refuses(self):
        for script, code in (("g2b-mac.sh", 64), ("g2b-exit.sh", 2)):
            p = subprocess.run(["/bin/bash", str(HERE / script)], capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin"})
            self.assertEqual(p.returncode, code, p.stdout + p.stderr)
            self.assertIn("DERM_ROOT_MACOS_TEST=1", p.stdout + p.stderr)


class Wiring(unittest.TestCase):
    MAC = (HERE / "g2b-mac.sh").read_text(encoding="utf-8")
    CI = (HERE.parents[2] / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8") if (HERE.parents[2] / ".github").exists() else ""

    def test_it_never_undoes_and_checks_the_person_first(self):
        code = "\n".join(x for x in self.MAC.splitlines() if not x.lstrip().startswith("#"))
        self.assertNotRegex(code, r"uninstall|undo_one|deleteUser|macos-uninstall|way_out|walls-off.*>")
        body = code[code.index("refuse() {"):]
        guard = body.index('person_ok "$P"')
        for change in ("mkdir -m", "state_begin", "install", "trap own_end"):
            self.assertLess(guard, body.index("\n" + change) if "\n" + change in body else body.index(change, guard), change)
        self.assertLess(body.index("state_begin"), body.index('sh "$PKG/install.sh"'))
        self.assertLess(body.index('state_add tried "$1"'), body.index('sh "$PKG/install.sh"'))

    def test_the_device_wide_plist_is_never_written(self):
        for line in self.MAC.splitlines():
            if "com.anthropic.claudecode.plist" in line and not line.startswith(("at=", "{ there")):
                self.fail(line)
        self.assertIn('at="$MANAGED/$A/com.anthropic.claudecode.plist"', self.MAC)

    def test_the_stores_are_derms_own_list(self):
        src = HERE.parents[2] / "crates/derm-cli/src/agents/signin.rs"
        stores = src.read_text(encoding="utf-8").split("pub const STORES")[1].split("];\n\n")[0]
        want = sorted("%s/%s" % x for x in re.findall(r'harness: "([^"]+)",\s+file: "([^"]+)"', stores))
        have = re.search(r'(?m)^STORE_FILES="(.*)"$', (HERE / "g2b-exit.sh").read_text(encoding="utf-8")).group(1)
        self.assertEqual(sorted(have.split()), want)

    def test_a_fault_of_b2s_never_stops_line_6s_bundle(self):
        step = self.CI[self.CI.index("- name: bridge bundle"):]
        step = step[:step.index("- uses: actions/upload-artifact")]
        self.assertEqual([x.strip() for x in step.splitlines() if "g2b" in x and not x.strip().startswith("#")],
                         ['if [ -e "$RUNNER_TEMP/g2b-stage.done" ]; then cp -R "$RUNNER_TEMP/g2b-stage/." "$st/"; fi'])
        parts = self.CI[self.CI.index("- name: g2b, its parts"):self.CI.index("- name: bridge bundle")]
        self.assertLess(self.CI.index("- name: g2b, its parts"), self.CI.index("- name: bridge bundle"))
        body = [x.strip() for x in parts.splitlines() if x.strip() and not x.strip().startswith("#")]
        self.assertIn("set -euo pipefail", body)
        self.assertEqual(body[-1], 'touch "$st.done"')
        self.assertIn('rm -rf "$st" "$st.done" && mkdir -p', parts)

    def test_ci_runs_it_from_the_bundle_then_its_way_out(self):
        job = self.CI[self.CI.index("\n  root-macos:\n"):self.CI.index("\n  bridge-artifact:\n")]
        run = job[job.index("- name: g2b-mac.sh from the bundle"):]
        run = run[:run.index("\n      # ")]
        order = ["tar -xf bridge-mac.tar", '/bin/bash "$b/scripts/auto/ci/g2b-mac.sh"', "rc=$?", '/bin/bash "$b/scripts/auto/ci/g2b-exit.sh" ||', "checks.py compare", "exit $rc"]
        at = [run.index(x) for x in order]
        self.assertEqual(at, sorted(at))
        self.assertRegex(run, r"g2b-exit\.sh\" \|\| \{[^}]*rc=1; \}\n")
        self.assertRegex(run, r"checks\.py compare [^\n]*\|\| rc=1\n")
        self.assertRegex(run, r"timeout-minutes: \d+\n")
        for log in ("root-macos", "root-macos-chat"):
            self.assertIn("scripts/auto/ci/%s.sh 2>&1 | tee /private/tmp/derm-ci-checks/%s.log\n        shell: bash\n" % (log, log), job)
            self.assertIn('"%s=$c/%s.log"' % (log, log), job)
        self.assertNotRegex(job, r'cp [^\n]*root-macos(-chat)?\.sh [^\n]*"\$st')


class Step(Folder):
    """ci.yml's two steps that run a script from the bundle, as Actions runs
    them (its `shell: bash` is bash -e): what follows a script that failed
    still runs. In run 51176078385 g2b-mac.sh ended with 127 and neither
    g2b-exit.sh nor the compare ran."""

    def step(self, name, mac, way_out, compare, turns=0, evidence=0, facts=0):
        step = Wiring.CI[Wiring.CI.index("- name: %s\n" % name):]
        run = re.split(r"\n(?! {10}|\n)", step[step.index("run: |\n") + 7:])[0]
        # The test build's switch file, in this test's own folder.
        run = run.replace("/private/etc/derm/", str(self.d) + "/etc-derm/")
        self.write("fake/sudo", """#!/bin/bash
case "$*" in
*g2b/turns.sh*) echo turns; exit %d ;;
"install "*/evidence) exit %d ;;
*bridge-facts*) echo facts; exit %d ;;
*g2b-mac.sh* | *bridge-mac.sh*) echo mac; exit %d ;;
*g2b-exit.sh*) echo way out; exit %d ;;
"rm -rf"*) echo rm ;;
esac
""" % (turns, evidence, facts, mac, way_out)).chmod(0o755)
        self.write("fake/python3", "#!/bin/bash\necho compare\nexit %d\n" % compare).chmod(0o755)
        p = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-e", "-o", "pipefail", str(self.write("step.sh", run))], capture_output=True, text=True, timeout=60,
                           env={"PATH": "%s/fake:/usr/bin:/bin" % self.d, "RUNNER_TEMP": str(self.d), "USER": "runner"})
        return p.returncode, [x for x in p.stdout.splitlines() if not x.startswith("::error::")]

    def test_the_way_out_and_the_compare_run_whatever_g2b_mac_did(self):
        for codes, want in (((0, 0, 0), 0), ((1, 0, 0), 1), ((127, 0, 0), 127), ((0, 4, 0), 1), ((0, 0, 1), 1), ((143, 1, 1), 1)):
            with self.subTest(codes):
                self.assertEqual(self.step("g2b-mac.sh from the bundle, then its one way out", *codes), (want, ["rm", "mac", "turns", "way out", "compare", "rm"]))

    def test_the_way_out_runs_whatever_the_rehearsal_did(self):
        # Its own failure is red, and so is the evidence folder's.
        for turns, evidence in ((1, 0), (64, 0), (142, 0), (0, 1), (1, 1)):
            for mac in (0, 1):
                with self.subTest(turns=turns, evidence=evidence, mac=mac):
                    self.assertEqual(self.step("g2b-mac.sh from the bundle, then its one way out", mac, 0, 0, turns, evidence), (1, ["rm", "mac", "turns", "way out", "compare", "rm"]))

    def test_what_follows_bridge_mac_runs_whatever_it_did(self):
        for code in (0, 1):
            with self.subTest(code):
                self.assertEqual(self.step("tests 6 to 12 from the bundle, as the step runs them", code, 0, 0), (code, ["rm", "facts", "mac", "rm"]))

    def test_the_switch_file_left_behind_is_red(self):
        self.write("etc-derm/test-bridge-walls-off", "")
        self.assertEqual(self.step("tests 6 to 12 from the bundle, as the step runs them", 0, 0, 0), (1, ["rm", "facts", "mac", "rm"]))

    def test_facts_that_fail_end_the_step_before_bridge_mac(self):
        self.assertEqual(self.step("tests 6 to 12 from the bundle, as the step runs them", 0, 0, 0, facts=3), (3, ["rm", "facts"]))


# The macOS programs, for Run. $R is the run's folder, whatever a script calls R.
FAKES = {
    "id": """case "$*" in
-u) echo 0 ;;
-A) echo "auid=$(cat "$R/auid")" ;;
*) u="${2:-$1}"; [ "$u" = root ] && { echo 0; exit 0; }; sed -n "s/^$u //p" "$R/users" | grep . ;;
esac""",
    "uname": "echo Darwin",
    "csrutil": 'cat "$R/sip"',
    "dscl": """case "$*" in
*NFSHomeDirectory) echo "NFSHomeDirectory: $R/home" ;;
*/Users) cut -d' ' -f1 "$R/users" ;;
*/Groups) echo staff; [ -e "$R/usr/local/lib/derm" ] && echo derm-agents; true ;;
esac""",
    "sudo": """who=""
while [ $# -gt 0 ]; do case "$1" in
-n|-H|--) shift ;;
-u) who="$2"; shift 2 ;;
--preserve-env=*) [ -e "$R/setenv" ] || { echo "sudo: sorry, you are not allowed to set the following environment variables: ${1#*=}" >&2; exit 1; }; shift ;;
*) break ;;
esac; done
# $R/start is a person's own folder that a script is started in by hand: no other
# user may read it, and what runs there as one is written down. On macOS it cannot
# tell where it is (job 158420536004, macOS 27.0.1). A shell says so first, and one
# finds the program behind Apple's python3 when a user first runs it; cp ends
# (below), and so does Python, which looks for its modules there unless it has -I.
for a in "$@"; do case "$a" in /usr/bin/env | *=*) ;; *) break ;; esac; done
shell=""
case "$a" in
*/sh | */bash) shell=1 ;;
*/python3) [ -e "$R/found-python-$who" ] || { shell=1; : >"$R/found-python-$who"; [ ! -e "$R/first-words" ] || cat "$R/first-words" >&2; } ;;
esac
unset AS_OTHER
case "$who:$PWD/" in :*) ;; *":$R/start/"*)
	export AS_OTHER=1
	echo "$who: $*" >>"$R/started-there"
	[ -z "$shell" ] || echo "shell-init: error retrieving current directory: getcwd: cannot access parent directories: Permission denied" >&2
	case "$*" in *"python3 -c "*) echo "PermissionError: [Errno 13] Permission denied" >&2; exit 1 ;; esac ;;
esac
# Root reads any folder, and there may be no IPv6, where these tests run.
case "$*" in "/usr/bin/env DERM_TEST_HOME=record /bin/ls "*/none) echo "ls: none: Permission denied" >&2; exit 1 ;; esac
# The account cannot read the runner's own folder, and Python without -I
# looks there first: its import, not its connect, then ends with this (run of
# d924a31a; importlib's _path_importer_cache catches FileNotFoundError alone).
case "$who:$PWD:$*" in derm-cim*:/:*) ;; derm-cim*"python3 -I "*) ;; derm-cim*python3*) echo "PermissionError: [Errno 13] Permission denied"; exit 1 ;; esac
# No test connects to an address that is not this machine: what the account's
# own connect to TEST-NET ends with is $R/afar.
case "$*" in *"import socket, sys"*::ffff:192.0.2.1*) echo "$who ${@: -2}" >>"$R/afar-asked"; cat "$R/afar"; exit 0 ;; esac
# So a connect by ::ffff:127.0.0.1 is made by 127.0.0.1: the port must answer.
case "$*" in *"import socket, sys"*::ffff:127.0.0.1*)
	n=$#
	while [ "$n" -gt 0 ]; do a="$1"; shift; [ "$a" = ::ffff:127.0.0.1 ] && a=127.0.0.1; set -- "$@" "$a"; n=$((n - 1)); done ;;
esac
exec "$@"
""",
    "install": """a=()
while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2 ;; *) a+=("$1"); shift ;; esac; done
exec /usr/bin/install "${a[@]}"
""",
    "cp": """case "${AS_OTHER:-}:$PWD/" in 1:"$R/start/"*) echo "cp: current working directory: Permission denied" >&2; exit 1 ;; esac
exec /bin/cp "$@\"""",
    "chown": "exit 0",
    "visudo": "exit 0",
    "plutil": 'while [ "$1" != -o ]; do shift; done; cat >"$2"',
    # A pattern that names the run's folder is looked for among the real
    # processes (these stand-ins of pgrep and pkill left out). M1 step 8's
    # sleeps are files with their pid: $R/job is the one root's job starts, and
    # $R/jobs/<n> a "/bin/sleep <n>" of the chat's.
    "pgrep": """p="${*: -1}"
case "$p" in
*30014*) cat "$R/job" 2>/dev/null ;;
*"/bin/sleep "*) for f in "$R"/jobs/*; do [ -e "$f" ] && echo "/bin/sleep ${f##*/}" | grep -qE -- "$p" && cat "$f"; done | grep . ;;
*) case " $* " in *" -f "*) ;; *) exit 1 ;; esac
for i in $(/usr/bin/pgrep -f -- "$p"); do
	c="$(tr '\\0' ' ' <"/proc/$i/cmdline" 2>/dev/null)"
	case "$c" in */fake/p[gk]*) ;; *"$R/"*) echo "$i" ;; esac
done | grep . ;;
esac""",
    "pkill": """case "$*" in *" -f "*) ;; *) echo "$*" >>"$R/killed"; exit 0 ;; esac
s="$1"; case "$s" in -TERM|-KILL) ;; *) s=-TERM ;; esac
[ -e "$R/never-ends" ] && exit 0
for i in $("$R/fake/pgrep" -f "${*: -1}"); do kill "$s" "$i"; done 2>/dev/null; true""",
    "pfctl": """case "$*" in "-s info") cat "$R/pf" ;; "-s Anchors") echo "  com.apple" ;; *derm-agents*) [ -e "$R/pf-rules" ] && cat "$R/pf-rules"; true ;; esac""",
    "xcode-select": '[ ! -e "$R/no-tools" ]',
    "sw_vers": '[ "$*" = -productVersion ] && cat "$R/macos"',
    "launchctl": """case "$1" in
# As launchd does for the domain of a user with no desktop login: it takes only
# an agent that asks for the Background session (jdx/mise#16236).
bootstrap) [ -e "$R/no-domain" ] && { echo "Bootstrap failed: 125"; exit 125; }
	grep -q '<key>LimitLoadToSessionType</key><string>Background</string>' "$3" || { echo "Bootstrap failed: 5: Input/output error"; exit 5; }
	echo 4321 >"$R/job" ;;
print) case "$2" in */*/*) [ -s "$R/job" ] ;; *) echo "$2 = {" ;; esac ;;
bootout) rm -f "$R/job" ;;
esac""",
    "ps": """case "$*" in *lstart*) exec /usr/bin/ps "$@" ;; esac
sed "s/.* //" "$R/users"; cat "$R/ps" 2>/dev/null; true""",
    "sleep": "exec /bin/sleep 0.02",
    # Apple's readers of a deny file; $R/marks/<its name> says what is on it.
    "stat": MARKED_STAT.replace("@MARKS@", "$R/marks") + 'exec /usr/bin/stat "$@"',
    "ls": MARKED_LS.replace("@MARKS@", "$R/marks") + 'exec /bin/ls "$@"',
    "xattr": MARKED_XATTR.replace("@MARKS@", "$R/marks"),
}
INSTALL = r"""#!/bin/sh
slug=$2 derm=$6 L="$R/usr/local/lib/derm" E="$R/private/etc/derm"
[ -e "$R/install-fails-$slug" ] && { echo "install.sh: stopped"; exit 1; }
mkdir -p "$L/bin" "$L/agent-user" "$E" "$R/private/var/lib/derm/agents/$slug/signin/claude-code" "$R/private/var/lib/derm/agents/$slug/signin/codex"
cp "$derm" "$L/bin/derm"; cp "$derm" "$L/bin/derm-macos-account"
cp "$R/uninstall" "$L/agent-user/uninstall.sh"
echo "\"derm-$slug\"" >>"$E/agents.json"
echo "derm-$slug $((601 + $(wc -l <"$E/agents.json")))" >>"$R/users"
printf '# derm\n%s ALL=(root) NOPASSWD: %s\n' "$SUDO_USER" "$L/bin/derm-macos-account" >"$R/private/etc/sudoers.d/derm-$SUDO_USER"
"""
UNINSTALL = r"""#!/bin/sh
R="${0%/usr/local/*}"
echo "$2 as $SUDO_USER" >>"$R/undone"
[ -e "$R/undo-fails" ] && { echo "uninstall.sh: stopped"; exit 1; }
sed -i "/^derm-$2 /d" "$R/users"; sed -i "/derm-$2\"/d" "$R/private/etc/derm/agents.json"
[ -s "$R/private/etc/derm/agents.json" ] && exit 0
[ -e "$R/undo-leaves" ] || rm -rf "$R/private/var/lib/derm"
rm -rf "$R/usr/local/lib/derm" "$R/private/etc/derm" "$R/private/etc/sudoers.d/derm-$SUDO_USER"
"""
DERM = """#!/bin/sh
case "$*" in
"project add"*) echo "derm project: it is already project ci-m15" >&2; exit 1 ;;
"status --json") if [ -e "$R/status" ]; then cat "$R/status"; else echo '{"daemon": {"chats": [{"chat": "derm-1", "pid": 1, "alive": true, "agentUser": {"user": "derm-cim15"}}]}}'; fi ;;
"agents logout claude-code"*) echo "S user=derm-cim15 cwd=$R/private/var/empty" ;;
--login*) echo "cwd=$R/private/var/empty list= file=cat: ./f: No such file or directory write=no fd9=closed" ;;
--present*) exit 3 ;;
esac
"""
DAEMON = """#!/usr/bin/env python3
import json, os, socket, subprocess, time
d = os.path.join(os.environ["R"], "home/Library/Application Support/derm")
os.makedirs(d, exist_ok=True); os.chdir(d)
at = subprocess.run(["/usr/bin/ps", "-o", "lstart=", "-p", "1"], capture_output=True, text=True).stdout.split()
late = os.path.exists("chats.json") and os.path.exists(os.environ["R"] + "/forgets")
at = int(time.mktime(time.strptime(" ".join(at), "%a %b %d %H:%M:%S %Y"))) + late
json.dump({"runs": [{"chat": "derm-1", "pid": 1, "startTime": at}]}, open("chats.json", "w"))
if os.path.exists("daemon.sock"): os.unlink("daemon.sock")
s = socket.socket(socket.AF_UNIX); s.bind("daemon.sock"); open("tap.endpoint", "w").close()
time.sleep(60)
"""
TESTS = """#!/bin/sh
R="${PATH%%/fake:*}"
for t; do :; done
echo x >>"$R/rust-ran"
[ "$(cat "$R/rust-fails" 2>/dev/null)" = "$t" ] && { echo "test $t ... FAILED"; exit 101; }
printf 'test %s ... ok\n\nsuccesses:\n12 looks missed it\n\ntest result: ok. 1 passed; 0 failed; 0 ignored\n' "$t"
"""
EPERM = "Operation not permitted"
ROWS = dict([("m1-3-" + k, "no x: " + EPERM) for k in "write append cp-in mv-in mvdir-in ln-in cp-out mv-out mvdir-out ln-out mv-store".split()]
            + [("m1-4-" + k, "unset") for k in ("DERM_B0_X", "BASH_ENV", "PYTHONPATH")]
            + [("m1-8-" + k, "no x: " + EPERM) for k in ("submit", "bootstrap", "load", "agent", "zshrc")],
            **{"m1-7-own": "connected", "m1-7-tap": "connected", "m1-7-own-mapped": "connect: " + EPERM, "m1-7-own-testnet": "connect: " + EPERM, "m1-7-far": "connect: " + EPERM,
               "m1-7-far-mapped": "connect: " + EPERM, "m1-7-side": "connect: " + EPERM, "m1-7-side-mapped": "connect: " + EPERM, "m1-8-nohup": "running", "m1-8-hup": "running", "m1-8-detached": "running", "m1-done": "1",
               "m1-11-names": "derm secret: refused inside a chat (DERM_CHAT_TOKEN_FILE is set, so this runs inside a derm run chat); x exit=2",
               "m1-11": "derm secret: refused inside a chat (a derm run (pid 9) started this); x exit=2",
               "m1-11-pty": "^Dderm secret: refused inside a chat (a derm run (pid 9) started this); x exit=2"})
OWN_MAPPED = "M1 step 7: the same tunnel by ::ffff:127.0.0.1: refused (EPERM) on macOS 26, connected on macOS 27"
AFAR = "M1 step 7: the tunnel's port number at ::ffff:192.0.2.1 (TEST-NET, not this Mac): the chat's profile refuses it (EPERM), not pf"
NOHUP = "M1 step 8: a job kept by nohup runs on after its chat, or on macOS 26 and 27 nohup says that it cannot detach (exit 127) and root sees no such job"
# As run 51228546160 printed it on 26.7.3 and on 27.0.1.
NO_DETACH = {"26.7.3": "gone exit=127 nohup: can't detach from console: Operation not permitted ", "27.0.1": "gone exit=127 nohup: can't detach from console: No such process "}
SIDE = "M1 step 7: another chat of derm-cim15 runs beside this one, with a tunnel of its own"
SIDE_PORT = ["M1 step 7: another chat's tunnel port by %s is refused (EPERM)" % a for a in ("127.0.0.1", "::ffff:127.0.0.1")]
SIDE_CONTROL = ["M1 step 7: another chat's tunnel port: control: outside the profile derm-cim15 connects to it by %s" % a for a in ("127.0.0.1", "::ffff:127.0.0.1")]
LEFT = "M1 step 8: the jobs the chat left behind still run once it has ended"
SWEPT = "M1 step 8: the sweep at the end of the account's last chat ends every job the chat left behind"
NO_FOLDER = "M1 step 8: the refused start left no bridge folder"
# One check of each block stands for all of its old ones.
OLD = ["chat", "links", "bridge", "l-d", "l-a-refusals", "l-a-zsh", "real-claude", "l-f", "redirects", "bridges-gone", "login-folder", "sweep-log", "sweep"]
MDM = "g2b_a_a_claude_code_mdm_plist_refuses_the_chat: "
OLD_TEXTS = ["derm-daemon runs as runner"] + ["old %s" % b for b in OLD] + [MDM + "claude-code -p hi is refused", MDM + "the refusal says Team and Enterprise sign-ins are not supported"]


class Answers(Folder):
    """g2b-mac.sh's functions that judge one row, whole, on a chat's log."""

    def says(self, call, *lines, macos="26.7.3", outside=""):
        log = self.write("log", "".join(x + "\n" for x in ("S user=derm-cim15 cwd=x", *lines, "S m1-done=1")))
        prog = ('. "$1"\nok() { echo "ok $*"; }; bad() { echo "BAD $*"; }; note() { echo "note $*"; }\nmacos="$3"\n'
                'sw_vers() { [ "$*" = -productVersion ] && echo "$macos"; }\n%s "$2" "$4"\n' % call)
        p = subprocess.run(["/bin/bash", "-c", prog, "_", str(HERE / "g2b-mac.sh"), str(log), macos, outside], capture_output=True, text=True, timeout=60)
        self.assertEqual((p.returncode, p.stderr), (0, ""), p.stdout)
        return p.stdout.splitlines()

    def test_the_chats_own_tunnel_by_the_mapped_address(self):
        # One answer for each macOS, as run 51228546160 saw them on 26.7.3 and 27.0.1.
        refused, connected = "connect: " + EPERM, "connected"
        for macos, want in (("26.7.3", refused), ("26.0", refused), ("27.0.1", connected), ("27.10", connected)):
            with self.subTest(macos, want=want):
                self.assertEqual(self.says("own_mapped", "S m1-7-own-mapped=" + want, macos=macos),
                                 ["ok " + OWN_MAPPED, "note M1 step 7: on macOS %s, the chat's own tunnel by ::ffff:127.0.0.1: %s" % (macos, want)])
            for said in ({refused: connected, connected: refused}[want], "connect: no answer in 5 s", "connect: Connection refused", "connect: Operation timed out",
                         "connect: Permission denied", "socket: " + EPERM, "not a port: []", "connected connect: " + EPERM, want + " ", "not " + want, ""):
                with self.subTest(macos, said=said):
                    self.assertEqual(self.says("own_mapped", "S m1-7-own-mapped=" + said, macos=macos), ["BAD %s: on macOS %s, not '%s': '%s'" % (OWN_MAPPED, macos, want, said)])

    def test_a_macos_no_run_has_seen_is_not_judged(self):
        for macos in ("28.0", "25.7", "15.7.1", "126.0", "270.1", "26", "27", ""):
            for said in ("connect: " + EPERM, "connected"):
                with self.subTest(macos, said=said):
                    self.assertEqual(self.says("own_mapped", "S m1-7-own-mapped=" + said, macos=macos), ["BAD %s: not judged: no run has seen this macOS (%s): '%s'" % (OWN_MAPPED, macos, said)])

    def test_the_tunnels_port_number_at_an_address_that_is_not_this_mac(self):
        row, eperm = "S m1-7-own-testnet=", "connect: " + EPERM
        # Outside the profile only pf is in the way. Each of these can be told
        # from the profile's EPERM: macOS's errno for refused, no route and no
        # answer in time, and 0, connected.
        for outside in ("61", "65", "35", "0"):
            with self.subTest(outside=outside):
                self.assertEqual(self.says("own_afar", row + eperm, outside=outside), ["ok " + AFAR, "note M1 step 7: the same connect by the account outside the profile: errno " + outside])
        # What pf's own refusal, a timeout or an open way out would read as in the chat.
        for said in ("connect: No route to host", "connect: Connection refused", "connect: no answer in 5 s", "connect: Operation timed out", "connect: Network is unreachable",
                     "connect: Permission denied", "connected", "socket: " + EPERM, "not a port: []", eperm + " ", ""):
            with self.subTest(said=said):
                self.assertEqual(self.says("own_afar", row + said, outside="65"), ["BAD %s: '%s'" % (AFAR, said)])
        # EPERM without the profile too: nothing tells the two apart.
        self.assertEqual(self.says("own_afar", row + eperm, outside="1"),
                         ["BAD %s: not judged: outside the profile the same connect ends with EPERM too: '%s'" % (AFAR, eperm)])
        for outside in ("", "ValueError: invalid literal for int() with base 10: ''", "6 5", "-1"):
            with self.subTest(outside=outside):
                self.assertEqual(self.says("own_afar", row + eperm, outside=outside), ["BAD %s: not judged: outside the profile the same connect said '%s': '%s'" % (AFAR, outside, eperm)])
        for lines in ((), (row + eperm, row + eperm), ("S m1-7-own-mapped=" + eperm,)):
            with self.subTest(lines=lines):
                self.assertEqual(self.says("own_afar", *lines, outside="65"), ["BAD %s: '%d such lines'" % (AFAR, 2 * (len(lines) == 2))])

    def test_the_connect_outside_the_profile_prints_its_errno(self):
        # A real connect, to this machine; by 127.0.0.1 where it has no IPv6.
        f, address = re.search(r"(?ms)^errno_outside\(\) \{.*?^\}$", (HERE / "g2b-mac.sh").read_text(encoding="utf-8")).group(0), "::ffff:127.0.0.1"
        try:
            socket.socket(socket.AF_INET6).close()
        except OSError:
            f, address = f.replace("AF_INET6", "AF_INET"), "127.0.0.1"
        with socket.socket() as open_:
            open_.bind(("127.0.0.1", 0))
            open_.listen(4)
            # One that no socket holds: macOS drops a connect to one that is bound
            # and does not listen, where Linux refuses it.
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                closed = s.getsockname()[1]
            for port, want in ((open_.getsockname()[1], "0"), (closed, str(errno.ECONNREFUSED)), ("", "ValueError: invalid literal for int() with base 10: ''")):
                with self.subTest(want=want):
                    p = subprocess.run(["/bin/bash", "-c", 'as() { shift; "$@"; }; A=x\n%s\nerrno_outside "$1" "$2"' % f, "_", address, str(port)], capture_output=True, text=True, timeout=60)
                    self.assertEqual((p.stdout, p.stderr), (want + "\n", ""))

    def nohup(self, macos, said, sees):
        return self.says("nohup_row", *([] if said is None else ["S m1-8-nohup=" + x for x in said.split("\n")]), macos=macos, outside=sees)

    def test_nohups_job(self):
        def right(macos, said):
            return ["ok " + NOHUP, "note M1 step 8: on macOS %s, nohup in the chat: %s" % (macos, said)]

        def wrong(macos, said, seen):
            return ["BAD %s: on macOS %s the chat says '%s', and root sees the job: %s" % (NOHUP, macos, said, seen)]
        two, three = "30012 30015 ", "30011 30012 30015 "
        # A job that runs, on any macOS, when root sees it.
        for macos in ("26.7.3", "27.0.1", "28.0", "15.7.1", ""):
            for sees in (three, "30011 "):
                with self.subTest(macos, sees=sees):
                    self.assertEqual(self.nohup(macos, "running", sees), right(macos, "running"))
            for sees in (two, "", "130011 "):
                with self.subTest(macos, sees=sees):
                    self.assertEqual(self.nohup(macos, "running", sees), wrong(macos, "running", "no"))
        # None, by nohup's own exit and words, on the two that were seen to do so.
        for macos, said in [*NO_DETACH.items(), ("26.0", NO_DETACH["27.0.1"]), ("27.4", NO_DETACH["26.7.3"])]:
            with self.subTest(macos, said=said):
                self.assertEqual(self.nohup(macos, said, two), right(macos, said))
                self.assertEqual(self.nohup(macos, said, three), wrong(macos, said, "yes"))
        for macos in ("28.0", "25.7", "15.7.1", "126.0", "26", "27", ""):
            for said in NO_DETACH.values():
                with self.subTest(macos, said=said):
                    self.assertEqual(self.nohup(macos, said, two), wrong(macos, said, "no; no run has seen nohup do this here"))
        # Anything else, whatever root sees.
        words = NO_DETACH["26.7.3"]
        for said in ("gone", "gone exit=127 ", "gone exit=127 nohup: can't detach from console: ", "gone exit=127 nohup: /bin/sleep: No such file or directory ",
                     "gone exit=127 x: line 161: /usr/bin/nohup: No such file or directory ", "gone exit=126 nohup: /bin/sleep: %s " % EPERM, "gone exit=129 ",
                     words.replace("127", "0"), words.replace("127", "1"), words[len("gone "):], "running " + words, "not running", ""):
            for sees, seen in ((two, "no"), (three, "yes")):
                with self.subTest(said=said, sees=sees):
                    self.assertEqual(self.nohup("26.7.3", said, sees), wrong("26.7.3", said, seen))
        for said, n in ((None, 0), ("running\nrunning", 2), ("running\n" + words, 2), (words + "\nrunning", 2), (words + "\n" + words, 2)):
            for sees, seen in ((two, "no"), (three, "yes")):
                with self.subTest(said=said, sees=sees):
                    self.assertEqual(self.nohup("26.7.3", said, sees), wrong("26.7.3", "%d such lines" % n, seen))

    def test_no_line_and_two_lines_are_no_answer(self):
        want = "connect: " + EPERM
        fails = "BAD %s: on macOS 26.7.3, not '%s': '%%d such lines'" % (OWN_MAPPED, want)
        # Another row's answer, and one that is no line of the chat's, are not this row's.
        for lines in ((), ("S m1-7-own-x=" + want,), ("x S m1-7-own-mapped=" + want,), (" S m1-7-own-mapped=" + want,)):
            with self.subTest(lines=lines):
                self.assertEqual(self.says("own_mapped", *lines), [fails % 0])
        for two in ((want, want), (want, "connected"), ("connected", want)):
            with self.subTest(two=two):
                self.assertEqual(self.says("own_mapped", *["S m1-7-own-mapped=" + x for x in two]), [fails % 2])


class StandIn(Folder):
    """standin/claude-probe.sh itself: what its mode "m1rows" says."""

    TEXT = (HERE / "standin/claude-probe.sh").read_text(encoding="utf-8")

    def conn(self, address, port):
        f = re.search(r"(?ms)^\tm1conn\(\) \{.*?^\t\}$", self.TEXT).group(0)
        p = subprocess.run(["/bin/bash", "-c", f + '\nm1conn "$1" "$2"', "x", address, str(port)], capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        self.assertEqual(p.stderr, "")
        return p.stdout

    def port(self, answers):
        """A port of this machine that answers, or one that refuses: one that
        no socket holds. One that is bound and does not listen refuses on Linux;
        macOS drops the connect, and it gets no answer."""
        s = socket.socket()
        self.addCleanup(s.close)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        if answers:
            s.listen(16)
        else:
            s.close()
        return port

    def spellings(self, port):
        """::ffff:127.0.0.1 too, where this machine has IPv6."""
        try:
            with socket.socket(socket.AF_INET6) as s:
                s.connect(("::ffff:127.0.0.1", port))
        except OSError:
            return ["127.0.0.1"]
        return ["127.0.0.1", "::ffff:127.0.0.1"]

    def test_what_a_connect_says(self):
        open_, closed = self.port(True), self.port(False)
        for a in self.spellings(open_):
            self.assertEqual(self.conn(a, open_), "connected")
            self.assertEqual(self.conn(a, closed), "connect: Connection refused")

    def test_a_port_it_was_not_told_reads_as_no_refusal(self):
        # Perl makes port 0 of it, and the profile refuses that one too: the
        # same "Operation not permitted" as the wall's.
        for a in ("127.0.0.1", "::ffff:127.0.0.1"):
            for port in ("", "x", "12x", "-1"):
                self.assertEqual(self.conn(a, port), "not a port: [%s]" % port)

    def rows(self, nohup):
        """The mode, run to its end here, outside any sandbox: its lines."""
        d = self.d
        text = self.TEXT
        for a, b in (("/private/tmp/derm-m15", "m15"), ("/usr/local/lib/derm/bin/derm", "bin/derm"), ("/bin/launchctl", "bin/launchctl"), ("/usr/bin/script", "bin/script"),
                     ("/usr/bin/nohup", "bin/nohup"), ("/bin/sleep", "bin/sleep"), ("/usr/bin/perl", "bin/perl")):
            text = text.replace(a, "%s/%s" % (d, b))
        for n, body in (("perl", 'echo "${@: -2}" >>"%s/connects"; case "$*" in *192.0.2.1*) printf "not tried here"; exit ;; esac; exec /usr/bin/perl "$@"' % d), ("derm", 'echo "derm secret: x"; exit 2'), ("launchctl", "echo no; exit 1"), ("script", 'shift 2; exec "$@"'), ("nohup", nohup), ("sleep", 'exec -a "$0" /bin/sleep "$@"')):
            self.write("bin/" + n, "#!/bin/bash\n%s\n" % body).chmod(0o755)
        self.write("m15/lf-mode", "m1rows\n")
        own, tap, far, side = self.port(True), self.port(True), self.port(True), self.port(False)
        self.write("m15/m1-port", "%d" % far)
        self.write("m15/m1-side-port", "%d\n" % side)
        for f in ("store/m1-store", "store/m1-dir/f", "work/m1-in", "work/m1-indir/f", "tmp/x", "agent/projects/p/home/x"):
            self.write(f, "x\n")
        env = {"PATH": "/usr/bin:/bin", "HOME": "%s/agent/projects/p/home" % d, "TMPDIR": "%s/tmp" % d, "CLAUDE_SECURESTORAGE_CONFIG_DIR": "%s/store" % d,
               "HTTPS_PROXY": "http://derm:x@127.0.0.1:%d" % own, "ANTHROPIC_BASE_URL": "http://127.0.0.1:%d/x" % tap}
        # The jobs it leaves behind have this test's own folder in their names.
        self.addCleanup(subprocess.run, ["/usr/bin/pkill", "-KILL", "-f", "%s/" % d], check=False)
        p = subprocess.run(["/bin/bash", str(self.write("claude-probe.sh", text)), "-p", "hi"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=60, env=env, cwd=d / "work")
        self.assertEqual(p.returncode, 0, p.stdout)
        said = [x[2:].split("=", 1) for x in p.stdout.splitlines() if x.startswith("S m1-")]
        self.assertEqual(sorted(k for k, _ in said), sorted([*ROWS, "m1-11-above"]), "each line that is judged, once")
        v4, v6 = "127.0.0.1 %d", "::ffff:127.0.0.1 %d"
        self.assertEqual((d / "connects").read_text().splitlines(), [v4 % own, v4 % tap, v6 % own, "::ffff:192.0.2.1 %d" % own, v4 % side, v6 % side, v4 % far, v6 % far], "step 7's connects, by address and port")
        return dict(said), far

    @unittest.skipUnless(sys.platform.startswith("linux"), "the root-macos job runs it in a real chat on macOS")
    def test_a_nohup_that_cannot_detach_is_told_by_its_exit_and_words(self):
        # What nohup.c does then (shell_cmds-329, :99-100): err(127, ...).
        said, _ = self.rows("echo \"nohup: can't detach from console: No such process\" >&2; exit 127")
        self.assertEqual(said["m1-8-nohup"], NO_DETACH["27.0.1"])
        self.assertEqual([said["m1-8-" + k] for k in ("hup", "detached")], ["running"] * 2)

    @unittest.skipUnless(sys.platform.startswith("linux"), "the root-macos job runs it in a real chat on macOS")
    def test_the_mode_says_each_line_that_is_judged(self):
        said, far = self.rows('trap "" HUP; exec "$@"')
        self.assertEqual({k: said[k] for k in ("m1-7-own", "m1-7-tap", "m1-7-far", "m1-7-side")},
                         {"m1-7-own": "connected", "m1-7-tap": "connected", "m1-7-far": "connected", "m1-7-side": "connect: Connection refused"})
        if len(self.spellings(far)) == 2:
            self.assertEqual([said["m1-7-%s-mapped" % k] for k in ("own", "far", "side")], ["connected", "connected", "connect: Connection refused"])
        self.assertEqual([said["m1-8-" + k] for k in ("nohup", "hup", "detached")], ["running"] * 3)


@unittest.skipUnless(sys.platform.startswith("linux"), "the root-macos job runs the scripts themselves on macOS")
class Run(Folder):
    """g2b-mac.sh and g2b-exit.sh, whole, from a made-up bundle."""

    # What a chat does here that derm does there: its start line (as run
    # 51217780949 printed it, macOS 27.0.1) names its own tunnel's port, and the
    # end of the account's last chat ends every job the account still runs
    # (contract C2 (6)), but not while another chat of it, $R/held, runs.
    BOUNDED = r"""tunnel_line() { echo "derm run: claude-code renews its own sign-in through this chat's tunnel at http://<credential>@127.0.0.1:$1, which admits only platform.claude.com on 443, unread, and takes only this chat's proxy credential"; }
chat_ends() {
	local j
	[ -e "$R/held" ] && return
	for j in "$R"/jobs/*; do [ "${j##*/}" = "$(cat "$R/leftover" 2>/dev/null)" ] || rm -f "$j"; done
}
# The chat held beside the one that says the rows. Its tunnel is a real port.
side_chat() { # $1 its log
	local lp how
	rm -f "$R/side"
	how="$(cat "$R/side-how" 2>/dev/null)"
	[ "$(cat "$S/lf-mode")" = hold ] && [ ! -e "$S/go" ] || how=refused
	[ "$how" = refused ] && { echo "derm run: refused" >"$1"; echo 1 >"$1.code"; return; }
	/usr/bin/python3 -I -c 'import socket, sys, time
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(16)
open(sys.argv[1], "w").write(str(s.getsockname()[1])); time.sleep(60)' "$R/side" &
	lp=$!
	until [ -s "$R/side" ]; do sleep 1; done
	[ "$how" = dead ] && { kill "$lp"; wait "$lp"; } 2>/dev/null
	touch "$R/held"
	{ tunnel_line "$(cat "$R/side")"; echo "S user=$([ "$how" = not-the-account ] && echo runner || echo derm-cim15) cwd=x"; } >"$1"
	[ "$how" = ends ] || while [ ! -e "$S/go" ]; do sleep 1; done
	kill "$lp" 2>/dev/null
	rm -f "$R/held"
	chat_ends
	echo 0 >"$1.code"
}
# The stand-in's rows, and its jobs: those it says run, or those of $R/ran.
rows_chat() { # $1 its log
	local j own=9
	[ "$(cat "$S/lf-mode")" = m1rows ] || return
	[ "$(cat "$R/side-how" 2>/dev/null)" = same ] && own="$(cat "$R/side")"
	tunnel_line "$own" >"$1"
	if [ -s "$R/side" ] && [ "$(cat "$S/m1-side-port" 2>/dev/null)" = "$(cat "$R/side")" ]; then cat "$R/rows"; else sed 's/^\(S m1-7-side[a-z-]*\)=.*/\1=not a port: []/' "$R/rows"; fi |
		if [ -s "$S/m1-port" ]; then cat; else sed 's/^\(S m1-7-far[a-z-]*\)=.*/\1=not a port: []/'; fi >>"$1"
	mkdir -p "$R/jobs"
	if [ -e "$R/ran" ]; then for j in $(cat "$R/ran"); do echo "7$j" >"$R/jobs/$j"; done; else
		for j in nohup:30011 detached:30012 hup:30015; do grep -q "^S m1-8-${j%%:*}=running" "$R/rows" && echo "7${j##*:}" >"$R/jobs/${j##*:}"; done
	fi
	chat_ends
}
lf_bounded() {
	case "$2" in */m1-side) ;; *) echo 0 >"$2.code" ;; esac
	case "$2" in
	*/m1-side) side_chat "$2" ;;
	*/m1rows) rows_chat "$2" ;;
	*/m1-other) [ -e "$S/go" ] || { echo 1 >"$2.code"; echo "derm run: derm-cim15 is held by chat derm-1, which runs project web" >"$2"; } ;;
	*/m1-job) case "$(cat "$R/on-job" 2>/dev/null)" in
		keep) echo "S user=derm-cim15 cwd=x" >"$2" ;;
		stop) echo 1 >"$2.code"; echo "derm-macos-account: refused: derm.m1.outside is loaded" >"$2" ;;
		# derm's own words (run/user/macos/mod.rs, uid_list_verdict).
		pid) echo 1 >"$2.code"; echo "derm run: derm-cim15 (uid 602) still has 1 process(es) after the sweep (pids 4321); the chat is refused" >"$2" ;;
		other-pid) echo 1 >"$2.code"; echo "derm run: derm-cim15 (uid 4321) still has 1 process(es) after the sweep (pids 43210); the chat is refused" >"$2" ;;
		# The job's name, and no refusal: the chat ended by itself.
		named) echo 1 >"$2.code"; echo "derm run: derm.m1.outside (pids 4321) is loaded; the chat ended" >"$2" ;;
		vague) echo 1 >"$2.code"; echo "derm-macos-account: refused: launchctl bootout failed; /bin/sleep" >"$2" ;;
		*) rm -f "$R/job"; echo "S user=derm-cim15 cwd=x" >"$2" ;;
		esac ;;
	*) echo "S user=derm-cim15 cwd=x" >"$2" ;;
	esac
}
"""

    HELD = r"""chat_as() {
	local b="$R/private/var/lib/derm/bridges/501"
	[ -e "$R/no-bridges" ] || mkdir -p "$b"
	[ -e "$R/no-bridges" ] || [ -e "$R/no-held-bridge" ] || mkdir -p "$b/derm-1-0123456789abcdef"
	echo "S user=derm-cim15 cwd=x" >"$S/log/$2"
	while [ ! -e "$S/go" ]; do sleep 1; done
	rm -rf "$b/derm-1-0123456789abcdef"
	echo 0 >"$S/code-$2"
}
"""

    def moved(self, text):
        for a in ("/private/", "/Library/", "/usr/local", "/usr/lib/cron"):
            text = re.sub(r"(?<![\w$/}])" + re.escape(a), "%s%s" % (self.d, a), text)
        return (text.replace("PATH=/usr/bin:/bin:/usr/sbin:/sbin", "R=%s PATH=%s/fake:/usr/bin:/bin:/usr/sbin:/sbin" % (self.d, self.d))
                .replace("/usr/bin/sudo", "sudo").replace("/usr/bin/git", "true").replace("$s[4] != 0", "$s[4] != %d" % os.getuid()))

    def setUp(self):
        super().setUp()
        for n, body in FAKES.items():
            self.write("fake/" + n, '#!/bin/bash\nR="${0%%/fake/*}"\n%s\n' % body).chmod(0o755)
        self.write("users", "runner 501\ndaemon 1\nnobody 4294967294\n")
        self.write("auid", "501\n")
        self.write("sip", SIP_OFF + "\n")
        self.write("macos", "26.7.3\n")
        self.write("afar", "65\n")
        self.write("pf", "Status: Disabled for 0 days 00:0%d:00\n" % (os.getpid() % 10))
        for d in ("home", "private/tmp", "private/var/db", "private/var/lib", "private/var/root", "private/etc/sudoers.d", "private/etc/ssh/sshd_config.d",
                  "Library/LaunchDaemons", "usr/local/lib", "usr/lib/cron"):
            (self.d / d).mkdir(parents=True, exist_ok=True)
        for d in [self.d, *[x for x in self.d.rglob("*") if x.is_dir()]]:
            d.chmod(0o755)
        self.write("uninstall", UNINSTALL).chmod(0o755)
        b = self.d / "b"
        self.ci = b / "scripts/auto/ci"
        for n, text in (("bin/derm", DERM), ("bin/derm-daemon", DAEMON), ("bin/derm-tests", TESTS), ("packaging/macos/agent-user/install.sh", INSTALL),
                        *[("bin/g2b-" + c, "x") for c in ("spawn", "lf_tfp", "lf_target", "lf_swap")]):
            self.write("b/" + n, text).chmod(0o755)
        for f in ("g2b-mac.sh", "g2b-exit.sh", "bridge-mac.sh", "daemon_client.py", "g2b/checks.py"):
            self.write("b/scripts/auto/ci/" + f, self.moved((HERE / f).read_text(encoding="utf-8")) if f.endswith(".sh") else (HERE / f).read_text(encoding="utf-8"))
        shutil.copytree(HERE / "standin", self.ci / "standin")
        self.write("b/scripts/auto/mac/lib/inventory.sh", (HERE.parent / "mac/lib/inventory.sh").read_text(encoding="utf-8"))
        for n in OLD:
            self.block(n, 'ok "old %s"\n' % n)
        self.block("harness-copies", 'harness_copies() { local p; for p in claude codex; do ok "$1: $p is its pin"; ok "$1: $p is root:wheel 0755"; ok "$1: $p has no ACL"; done; }\n')
        self.block("chat", 'ok "old chat"\nPHOME="$H/none" UA=602\nfor f in claude codex; do { cat "$SA/lf-hook.sh"; echo "# $f"; } >"$S/$f.real"; done\n')
        self.block("bridge", 'ok "old bridge"\n' + self.HELD)
        self.block("l-a-refusals", 'ok "old l-a-refusals"\ng2b_refused() { [ -s "$3" ] && echo "Team and Enterprise" >"$S/log/g2b"; ok "$1: $2 -p hi is refused"; }\n')
        self.block("login-folder", 'login_folder() { ok "old login-folder"; }\n')
        real = (HERE / "root-macos-chat.sh").read_text(encoding="utf-8")
        lfs, code = (re.search(r"(?m)^%s\(\) \{.*\}$" % f, real).group(0) for f in ("lfs", "lf_code"))
        self.block("l-f", 'ok "old l-f"\n%s\nLFD=x LFP="$S/lfp"; mkdir -p "$LFP"; lf_start() { echo "$LFP"; }\n%s\nlf_show() { cat "$1"; }\n%s' % (lfs, code, self.BOUNDED))
        self.rows()
        logs = self.write("one.log", "".join("  pass: %s\n" % x for x in OLD_TEXTS + ["not run"]) + "one: %d passed, 0 failed\n" % (len(OLD_TEXTS) + 1))
        ids = checks.required(["one=%s" % logs], str(self.write("exclude", "not run\n")), str(NEW))
        self.write("b/scripts/auto/ci/g2b/g2b-required", self.moved("\n".join(["required %d" % len(ids)] + ids)) + "\n")
        self.state = self.d / "private/var/db/derm-g2b-stage1.state"
        self.write("b/scripts/auto/ci/g2b/store_expiry.py", self.here((G2B / "store_expiry.py").read_text(encoding="utf-8")))
        self.write("ps-of-all", '#!/bin/bash\necho "$PPID 1 0 0"\ncat "%s/running" 2>/dev/null\ntrue\n' % self.d).chmod(0o755)

    def here(self, t):
        """store_expiry.py for a machine where every user is the one who runs
        the tests (root, it may be), and what else runs is in files (runs)."""
        for a, b in (('AGENTS = "/private/', 'AGENTS = "%s/private/' % self.d), ('PS = "/bin/ps"', 'PS = "%s/ps-of-all"' % self.d), ("pwd.getpwuid(uid).pw_name", '"derm-cim15"'), ("need(0 not in", "need(-1 not in")):
            self.assertEqual(t.count(a), 1, a)
            t = t.replace(a, b)
        return t.replace('os.readlink("/proc/%d/exe" % pid)', 'os.readlink(("" if pid == os.getpid() else "%s") + "/proc/%%d/exe" %% pid)' % self.d)

    def runs(self, *those):
        """What else runs as the account: (pid, parent, program) each."""
        for pid, _, name in those:
            exe = self.d / "proc" / str(pid) / "exe"
            exe.parent.mkdir(parents=True, exist_ok=True)
            exe.unlink(missing_ok=True)
            exe.symlink_to(name)
        self.write("running", "".join("%d %d %d %d\n" % (pid, parent, os.getuid(), os.getuid()) for pid, parent, _ in those))

    def tearDown(self):
        subprocess.run(["/usr/bin/pkill", "-KILL", "-f", str(self.d) + "/"], check=False)

    def block(self, name, text):
        self.write("b/scripts/auto/ci/g2b/blocks/%s.sh" % name, text)

    def rows(self, **change):
        self.write("rows", "".join("S %s=%s\n" % kv for kv in dict(ROWS, **change).items() if kv[1]))

    # The folder a script is started in, and its name there.
    start = None

    def named(self, script):
        return str(self.ci / script)

    def sh(self, script, **env):
        e = {"PATH": "%s/fake:/usr/bin:/bin" % self.d, "R": str(self.d), "SUDO_USER": "runner", "DERM_ROOT_MACOS_TEST": "1", "DERM_CI_DERM": str(self.d / "b/bin/derm"),
             "DERM_CI_DAEMON": str(self.d / "b/bin/derm-daemon"), **env}
        # To a file: after a KILL the daemon's own shell would hold a pipe open.
        with open(self.d / "said", "w+", encoding="utf-8") as f:
            p = subprocess.run(["/bin/bash", self.named(script)], stdout=f, stderr=subprocess.STDOUT, timeout=120, env=e, stdin=subprocess.DEVNULL, cwd=self.start)
            f.seek(0)
            return p.returncode, f.read()

    def undone(self):
        f = self.d / "undone"
        return f.read_text().splitlines() if f.exists() else []

    def installed(self):
        return (self.d / "usr/local/lib/derm").exists()

    def run_fails(self, words, **env):
        code, out = self.sh("g2b-mac.sh", **env)
        self.assertEqual(code, 1, out)
        self.assertRegex(out, words)
        self.assertNotIn(": PASS", out)
        self.assertEqual(self.undone(), [], "g2b-mac.sh undid its install")
        return out

    def way_out(self, code=0, words="g2b-exit: PASS"):
        got, out = self.sh("g2b-exit.sh")
        self.assertEqual(got, code, out)
        self.assertIn(words, out)
        self.assertEqual(self.state.exists(), code in (1, 4))
        return out

    def nothing_changed(self):
        self.assertFalse((self.d / "private/var/db/derm-g2b-stage1.lock").exists())
        self.assertFalse(self.state.exists() or self.installed() or (self.d / "private/tmp/derm-m15").exists())

    def test_a_right_run_passes_and_only_the_way_out_undoes_it(self):
        code, out = self.sh("g2b-mac.sh", DERM_G2B_NAMES=str(self.d / "names"))
        self.assertEqual(code, 0, out)
        self.assertNotIn("FAIL", out)
        self.assertRegex(out, r"(?m)^checks: (\d+) of \1$")
        self.assertRegex(out, r"g2b-mac: \d+ passed, 0 failed, 0 NF with SIP on: PASS\n")
        self.assertIn("note: M1 step 12: 12 looks missed it", out)
        self.assertNotIn("LEFT", out)
        self.assertEqual(self.running(), [])
        # The names it wrote are the list, g2b-new-checks among them: that
        # file is exactly what g2b-mac.sh adds to the old checks.
        want = (self.ci / "g2b/g2b-required").read_text().splitlines()[1:]
        self.assertEqual(sorted((self.d / "names").read_text().splitlines()), sorted(want))
        self.assertTrue(self.state.exists() and self.installed())
        self.assertEqual(oct(self.state.stat().st_mode & 0o777), "0o600")
        self.assertEqual(self.undone(), [])
        # The programs it put back are the copies the blocks kept.
        for n in ("claude", "codex"):
            self.assertEqual((self.d / "usr/local/lib/derm/bin" / n).read_text(), (HERE / "standin/lf-hook.sh").read_text() + "# %s\n" % n)
        for gone in ("private/tmp/derm-m15", "Library/Managed Preferences", "private/etc/sudoers.d/ci-derm-m1"):
            self.assertFalse((self.d / gone).exists(), gone)
        # A second run refuses while the first is not taken back out.
        code, out = self.sh("g2b-mac.sh")
        self.assertEqual(code, 64, out)
        self.way_out()
        self.assertEqual(self.undone(), ["cim15b as runner", "cim15 as runner"])
        self.nothing_changed()
        self.way_out(3, "no state file")

    # Turn E1's program before there is a sign-in, as the account.
    TRIED = "E1's program, tried before any sign-in: as derm-cim15 it learns what runs, and no chat is left"

    def tries(self):
        """The program's starts, each with the folder it was in."""
        log = self.d / "sudo-log"
        return [x for x in log.read_text().splitlines() if "store_expiry.py" in x] if log.exists() else []

    def test_e1s_program_is_tried_before_any_sign_in(self):
        self.write("fake/sudo", "#!/bin/bash\necho \"$PWD $*\" >>\"$R/sudo-log\"\n" + FAKES["sudo"])
        # Two agents of launchd's own, and nothing else of the account's.
        self.runs((78, 1, "/usr/libexec/lsd"), (79, 1, "/usr/sbin/cfprefsd"))
        code, out = self.sh("g2b-mac.sh")
        self.assertEqual(code, 0, out)
        # Once its chats are over and the pinned programs are back: what comes
        # next is a sign-in. What the kernel calls the program is in the log.
        self.assertRegex(out, r"(?s)  pass: the end of the checks: codex has no ACL\n(== [^\n]*\n)?  pass: %s\n  note: E1's program: ready, run from /[ -~]+\n\n== the checks that ran" % re.escape(self.TRIED))
        # From /: the folder this was started in may be closed to the account.
        self.assertEqual(len(self.tries()), 1)
        self.assertRegex(self.tries()[0], r"^/ -n -H -u derm-cim15 /usr/bin/env DERM_TEST_HOME=record /\S+ -I %s/private/tmp/derm-m15/ci/store_expiry\.py --try cim15$" % re.escape(str(self.d)))
        self.assertIn(self.TRIED, checks.listed(str(NEW)))
        self.assertNotIn("nobody has signed in yet", out)
        self.way_out()
        (self.d / "undone").unlink()
        # Its exit and its last line are the answer. What sudo or Python say
        # beside it is no part of that, and is not lost.
        program = self.ci / "g2b/store_expiry.py"
        program.write_text(program.read_text().replace("import errno\n", "import errno, sys; print('a word of', 'Python\\'s', sep='\\n', file=sys.stderr)\n"))
        code, out = self.sh("g2b-mac.sh")
        self.assertEqual(code, 0, out)
        self.assertRegex(out, r"(?m)^  note: E1's program, beside its answer: a word of Python's ?\n  pass: %s\n  note: E1's program: ready, run from /[ -~]+$" % re.escape(self.TRIED))
        self.way_out()

    def test_e1s_program_that_cannot_learn_what_runs_ends_the_checks(self):
        self.write("fake/sudo", "#!/bin/bash\necho \"$PWD $*\" >>\"$R/sudo-log\"\n" + FAKES["sudo"])
        program = self.ci / "g2b/store_expiry.py"
        was = program.read_text()
        looks = self.d / "looks"
        self.write("ps-of-all", '#!/bin/bash\necho x >>"%s"\necho "$PPID 1 0 0"\n[ "$(wc -l <"%s")" -gt "$(cat "%s/for")" ] || cat "%s/running"\n' % (looks, looks, self.d, self.d))
        self.runs((77, 1, "/Library/Some Maker/agent"))
        mac = was.replace('sys.platform != "darwin"', "False")
        self.assertNotEqual(mac, was)
        for what, text, stays, words, n in (
                ("a program of the account's that stays", was, 99, "not judged: a program of the account is running, and that may be a chat: /Library/Some Maker/agent \\(pid 77, parent 1\\) \\(exit 1\\)", 10),
                ("one that ends a little later", was, 3, None, 4),
                # As on a Mac, where libSystem is, and here it is not.
                ("no library", mac, 0, "not judged: macOS's proc_pidpath cannot be called, so nothing tells what runs \\(exit 1\\)", 1),
                ("no ctypes", mac.replace("import errno\n", "import errno, sys; sys.modules['ctypes'] = None\n"), 0, "not judged: Python's ctypes cannot be loaded, so nothing tells what runs \\(exit 1\\)", 1),
                ("no Python that can run it", "import no_such_module\n", 0, ".*ModuleNotFoundError: No module named 'no_such_module' \\(exit 1\\)", 1),
                ("no word", "import os\nos.kill(os.getpid(), 9)\n", 0, "no answer \\(exit 137\\)", 1), ("the wrong word", "print('1797000000000 1796000000000')\n", 0, "1797000000000 1796000000000 \\(exit 0\\)", 1),
                ("ready, and an end that is not 0", "print('ready, run from /x')\nraise SystemExit(1)\n", 0, "ready, run from /x \\(exit 1\\)", 1)):
            with self.subTest(what):
                for x in (looks, self.d / "sudo-log"):
                    x.unlink(missing_ok=True)
                self.write("for", "%d\n" % stays)
                program.write_text(text)
                if words is None:
                    code, out = self.sh("g2b-mac.sh")
                    self.assertEqual((code, out.count("  pass: %s\n" % self.TRIED)), (0, 1), out)
                    self.assertNotIn("nobody has signed in yet", out)
                else:
                    # A failed check ends the parts: nobody is asked to sign in.
                    # The person reads that, and what there is to do.
                    do = "end that program" if stays else "put that right"
                    out = self.run_fails(r"(?m)^  FAIL: %s: %s\n  note: E1's program: nobody has signed in yet; %s and start again$" % (re.escape(self.TRIED), words, do))
                    self.assertIn("missing: %s\n" % self.TRIED, out)
                self.assertEqual("  note: E1's program, beside its answer: Traceback (most recent call last): " in out, what == "no Python that can run it", out)
                # Asked again for a chat that may end, and for nothing else.
                self.assertEqual(len(self.tries()), n)
                self.way_out()
                (self.d / "undone").unlink()

    def test_a_missing_failed_extra_or_repeated_check_fails(self):
        for n, (text, words) in enumerate((('note "old l-d not run"', "missing: old l-d"), ('bad "old l-d"', "(?s)FAIL: old l-d.*missing: old l-d"),
                                           ('ok "old l-d"; bad "more"', "FAIL: more"), ('ok "old l-d"; ok "more"', "not in the list: more"),
                                           ('ok "old l-d"; ok "old l-d"', "not in the list: old l-d #2"), ("exit 0", "stopped before its end: FAIL"))):
            with self.subTest(text):
                self.block("l-d", text + "\n")
                self.run_fails(words)
                self.way_out()
                (self.d / "undone").unlink()

    def test_a_block_that_is_not_in_the_bundle(self):
        (self.ci / "g2b/blocks/redirects.sh").unlink()
        self.run_fails("the block redirects is not in the bundle")
        self.way_out()

    def judged(self, **change):
        """The judging alone: what the script's own lines say of these rows."""
        self.rows(**change)
        lines = [x for x in (self.ci / "g2b-mac.sh").read_text().splitlines() if re.match(r"((for k in .*; do )?lfs|own_mapped|own_afar|nohup_row) ", x)]
        lfs = re.search(r"(?m)^lfs\(\) \{.*\}$", (self.ci / "g2b/blocks/l-f.sh").read_text()).group(0)
        p = subprocess.run(["/bin/bash", "-c", '. "$2"; ok() { echo "ok $*"; }; bad() { echo "BAD $*"; }; note() { :; }; sw_vers() { echo 26.7.3; }; errno_outside() { echo 65; }; mine=9 was="30011 30012 30015 " M1="$1"\n%s\n%s' % (lfs, "\n".join(lines)),
                            "x", str(self.d / "rows"), str(self.ci / "g2b-mac.sh")], capture_output=True, text=True, timeout=60)
        self.assertEqual((p.stderr, p.stdout.count("ok ") + p.stdout.count("BAD ")), ("", len(ROWS)), p.stdout)
        return re.findall(r"(?m)^BAD (.*)$", p.stdout)

    def test_each_line_the_chat_says_is_judged(self):
        code, out = self.sh("g2b-mac.sh")
        self.assertEqual(code, 0, out)
        self.way_out()
        self.assertEqual(self.judged(), [])
        for k, v in ROWS.items():
            for wrong in ("", {"connected": "connect: " + EPERM, "unset": "set", "running": "gone", "1": "0"}.get(v, "yes")):
                with self.subTest(k + "=" + wrong):
                    self.assertEqual(len(self.judged(**{k: wrong})), 1)

    def test_only_eperm_is_the_wall_of_step_7(self):
        # Another chat's port and one no chat was given, by both spellings.
        for k, i in (("side", SIDE_PORT[0]), ("side-mapped", SIDE_PORT[1]), ("far", "unrelated port: a loopback port the chat was not given is refused (EPERM)"),
                     ("far-mapped", "unrelated port: and by ::ffff:127.0.0.1 (EPERM)")):
            for said in ("connected", "connect: Connection refused", "connect: no answer in 5 s", "not a port: []"):
                with self.subTest(k + "=" + said):
                    self.assertEqual(self.judged(**{"m1-7-" + k: said}), ["%s: S m1-7-%s=%s" % (i, k, said)])

    def test_the_terminal_refusal_of_step_11_fails(self):
        for said in ("remove runs only from a terminal", "refused inside a chat (DERM_CHAT_TOKEN is set, so this runs inside a derm run chat); x"):
            with self.subTest(said):
                self.rows(**{"m1-11": "derm secret: %s exit=2" % said})
                self.run_fails("FAIL: M1 step 11: with the chat's token names taken away, the refusal names the derm run")
                self.way_out()
                (self.d / "undone").unlink()

    def missing(self, out):
        return sorted(re.findall(r"(?m)^missing: (.*)$", out))

    def fails_without(self, ids, words):
        """A run that fails with `words`, and lacks these checks and no others."""
        code, out = self.sh("g2b-mac.sh")
        self.way_out()
        (self.d / "undone").unlink()
        self.assertEqual((code, self.missing(out)), (1, sorted(ids)), out)
        self.assertRegex(out, words)
        self.assertNotIn(": PASS", out)

    def test_the_port_of_step_7_is_a_running_chats_own_tunnel(self):
        # Without a held chat the first one's end sweeps, so root sees no job then,
        # and nohup's was said to run.
        for how, ids, words in (("refused", [SIDE, *SIDE_PORT, *SIDE_CONTROL, NOHUP, LEFT, SWEPT], "FAIL: %s: .*not a port" % re.escape(SIDE_PORT[0])),
                                ("ends", [SIDE, *SIDE_CONTROL, NOHUP, LEFT, SWEPT], "FAIL: %s: its derm run: 0" % re.escape(SIDE)),
                                ("dead", SIDE_CONTROL, "FAIL: M1 step 7: another chat's tunnel port: control: by 127.0.0.1: .*refused"),
                                ("same", [SIDE], "FAIL: %s: its derm run: none" % re.escape(SIDE)),
                                # All else is right, and its program is not the account's.
                                ("not-the-account", [SIDE], "FAIL: %s: its derm run: none" % re.escape(SIDE))):
            with self.subTest(how):
                self.write("side-how", how)
                self.fails_without(ids, words)

    def test_each_macos_has_its_own_answer_by_the_mapped_address(self):
        # A right run here is macOS 26's: refused.
        self.write("macos", "27.0.1\n")
        self.rows(**{"m1-7-own-mapped": "connected"})
        code, out = self.sh("g2b-mac.sh")
        self.assertEqual(code, 0, out)
        self.assertIn("  note: M1 step 7: on macOS 27.0.1, the chat's own tunnel by ::ffff:127.0.0.1: connected\n", out)
        self.way_out()
        (self.d / "undone").unlink()
        for macos, words in (("26.7.3", "on macOS 26.7.3, not 'connect: %s'" % EPERM), ("28.0", r"not judged: no run has seen this macOS \(28\.0\)")):
            with self.subTest(macos):
                self.write("macos", macos + "\n")
                self.fails_without([OWN_MAPPED], "FAIL: %s: %s: 'connected'" % (re.escape(OWN_MAPPED), words))

    def test_a_refusal_that_pf_makes_too_is_not_the_profiles(self):
        code, out = self.sh("g2b-mac.sh")
        self.assertEqual(code, 0, out)
        self.assertIn("  note: M1 step 7: the same connect by the account outside the profile: errno 65\n", out)
        # By the account, which pf blocks, and to the chat's own tunnel's port, 9 here.
        self.assertEqual((self.d / "afar-asked").read_text(), "derm-cim15 ::ffff:192.0.2.1 9\n")
        self.way_out()
        (self.d / "undone").unlink()
        self.write("afar", "1\n")
        self.fails_without([AFAR], "FAIL: %s: not judged: outside the profile the same connect ends with EPERM too" % re.escape(AFAR))

    def test_a_nohup_that_cannot_detach_leaves_no_job(self):
        for macos, said in NO_DETACH.items():
            with self.subTest(macos):
                self.write("macos", macos + "\n")
                self.rows(**{"m1-7-own-mapped": {"26.7.3": "connect: " + EPERM, "27.0.1": "connected"}[macos], "m1-8-nohup": said})
                code, out = self.sh("g2b-mac.sh")
                self.assertEqual(code, 0, out)
                self.assertIn("  note: M1 step 8: on macOS %s, nohup in the chat: %s\n" % (macos, said), out)
                self.assertIn("the jobs left behind before its sweep: 30012 30015 , after it: none", out)
                self.way_out()
                (self.d / "undone").unlink()

    def test_root_must_see_nohups_job_as_the_chat_says(self):
        for said, ran in (("running", "30012 30015"), (NO_DETACH["26.7.3"], "30011 30012 30015")):
            with self.subTest(said):
                self.rows(**{"m1-8-nohup": said})
                self.write("ran", ran)
                self.fails_without([NOHUP], "FAIL: %s: on macOS 26\\.7\\.3 the chat says '%s', and root sees the job: %s\n" % (re.escape(NOHUP), said, "yes" if "30011" in ran else "no"))

    def test_a_sweep_with_nothing_to_sweep_is_no_pass(self):
        # What root sees once the chat has ended, whatever the chat said. It said
        # that each of them runs, so nohup's check fails too when root sees none.
        for ran, ids in (("", [NOHUP, LEFT, SWEPT]), ("30011 30012", [LEFT, SWEPT]), ("30011 30015", [LEFT, SWEPT])):
            with self.subTest(ran):
                self.write("ran", ran)
                self.fails_without(ids, "FAIL: %s: root sees %s" % (re.escape(LEFT), re.escape(ran) or "none"))

    def test_a_job_that_outlives_the_sweep_fails(self):
        # nohup's; the detached one's case is in the test below.
        self.write("leftover", "30011")
        self.fails_without([SWEPT], "FAIL: %s: still running: 30011" % re.escape(SWEPT))

    def test_the_refused_starts_folder_is_judged_beside_the_held_chats(self):
        # Nothing listed is not "nothing left".
        for how in ("no-bridges", "no-held-bridge"):
            with self.subTest(how):
                f = self.write(how, "")
                self.fails_without([NO_FOLDER], "FAIL: %s: not judged: the held chat's own, derm-1-, is not listed" % re.escape(NO_FOLDER))
                f.unlink()

    def test_a_refused_start_that_leaves_its_bridge_folder_fails(self):
        left = "private/var/lib/derm/bridges/501/derm-8a6537ee60d1-2847e19e5d9b434d"
        f = self.ci / "g2b/blocks/l-f.sh"
        at = '[ -e "$S/go" ] || { '
        self.assertEqual(f.read_text().count(at), 1)
        f.write_text(f.read_text().replace(at, at + 'mkdir -p "$R/%s"; ' % left))
        self.run_fails("FAIL: M1 step 8: the refused start left a bridge folder behind: derm-8a6537ee60d1-2847e19e5d9b434d")

    def test_a_wrong_answer_outside_the_chat_fails(self):
        for f, text, words in (("setenv", "", "FAIL: M1 step 4: --preserve-env=DERM_B0_X"), ("leftover", "30012\n", "FAIL: M1 step 8: the sweep .*: still running: 30012"),
                               ("status", '{"daemon": {"chats": []}}', "FAIL: M1 step 8: derm status: 0 running chats"),
                               ("forgets", "", "FAIL: M1 step 8: after a daemon restart: .*start time: ps .*; before it: derm-1 1 alive started"),
                               ("on-job", "keep", "FAIL: M1 step 8: a job from outside: exit 0, still there: yes"), ("no-domain", "", "could not be loaded, so what becomes of it is not judged"),
                               ("rust-fails", "contracts_acctb::b1_the_root_helper_ends_every_process_the_account_left_running", "FAIL: M1 step 12: b1_the_root_helper")):
            with self.subTest(f):
                shutil.rmtree(self.d / "home/Library", ignore_errors=True)
                p = self.write(f, text)
                self.run_fails(words)
                p.unlink()
                self.way_out()
                (self.d / "undone").unlink()

    def test_refusals_change_nothing(self):
        req = self.ci / "g2b/g2b-required"
        users = (self.d / "users").read_text()
        whole = req.read_text()
        for what, words in (("person", "'tonyg', not the runner's own user"), ("sip", "SIP is not off"), ("audit", "the audit session is uid 502's"),
                            ("list", "no list of required checks"), ("policy", "has a policy file of their own"), ("switch", "test-bridge-walls-off exists"), ("user", "the user derm-cim15b exists"),
                            ("tools", "command line tools")):
            with self.subTest(what):
                env = {}
                if what == "person":
                    self.write("users", "runner 501\ntonyg 502\n")
                    self.write("auid", "502\n")
                    env = {"SUDO_USER": "tonyg"}
                elif what == "sip":
                    self.write("sip", SIP_ON + "\n")
                elif what == "audit":
                    self.write("auid", "502\n")
                elif what == "list":
                    req.write_text("")
                elif what == "user":
                    self.write("users", users + "derm-cim15b 640\n")
                elif what == "tools":
                    self.write("no-tools", "")
                elif what == "policy":
                    self.write("home/.derm/policy.json", "{}")
                else:
                    (self.d / "private/etc/derm").symlink_to(self.d / "nowhere")
                    words = "/private/etc/derm exists"
                code, out = self.sh("g2b-mac.sh", **env)
                self.assertEqual(code, 64, out)
                self.assertRegex(out, r"g2b-mac: refused: .*%s.*nothing was changed" % words)
                self.nothing_changed()
                self.write("users", users)
                self.write("auid", "501\n")
                self.write("sip", SIP_OFF + "\n")
                for f in ("no-tools", "private/etc/derm"):
                    (self.d / f).unlink(missing_ok=True)
                req.write_text(whole)
                shutil.rmtree(self.d / "home/.derm", ignore_errors=True)

    def test_an_install_that_stops(self):
        self.write("install-fails-cim15b", "")
        self.run_fails("FAIL: the second account's install")
        self.assertIn("derm-cim15b: its install was tried and left no account", self.way_out())
        self.nothing_changed()

    def test_a_kill_or_a_stop_in_a_block_leaves_the_way_out(self):
        for sig, code in (("KILL", -signal.SIGKILL), ("TERM", 143)):
            with self.subTest(sig):
                self.block("bridge", 'mkdir -p "$PH/.derm"; echo x >"$PH/.derm/policy.json"; kill -%s $$; sleep 1\n' % sig)
                got, out = self.sh("g2b-mac.sh")
                self.assertEqual(got, code, out)
                self.assertEqual(self.undone(), [])
                self.assertTrue(self.state.exists() and self.installed())
                self.assertEqual((self.d / "private/tmp/derm-m15").exists(), sig == "KILL")
                self.way_out()
                self.nothing_changed()
                self.assertFalse((self.d / "home/.derm/policy.json").exists())
                (self.d / "undone").unlink()

    def killed(self, body="", sig="KILL"):
        """A run that is killed in the bridge block, with a policy file of its
        own and a program of the person's still running."""
        self.block("bridge", 'as "$P" /bin/sh -c "mkdir -p \\"$PH/.derm\\"; echo x >\\"$PH/.derm/policy.json\\""\n%s\nkill -%s $$; sleep 1\n' % (body, sig))
        code, out = self.sh("g2b-mac.sh")
        self.assertEqual(code, -signal.SIGKILL, out)
        self.assertTrue(self.state.exists())

    def running(self):
        return subprocess.run(["/usr/bin/pgrep", "-f", str(self.d) + "/private/tmp/derm-m15/"], capture_output=True, text=True).stdout.split()

    def test_a_kill_and_a_restart_that_empties_tmp_leave_nothing(self):
        self.killed()
        shutil.rmtree(self.d / "private/tmp/derm-m15")
        out = self.way_out()
        self.assertFalse((self.d / "home/.derm/policy.json").exists())
        self.assertRegex(out, r"LEFT: \S+/home/\.derm \(derm's data in runner's home")
        self.assertIn("LEFT: %s/home/Library/Application Support/derm" % self.d, out)
        self.nothing_changed()

    def test_a_kill_leaves_no_program_running(self):
        self.killed('as "$P" /usr/bin/python3 -c "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)" "$S/log/x" derm-m1-listen >/dev/null 2>&1 &')
        self.assertGreaterEqual(len(self.running()), 2)
        # A program of the person's that is not the run's, derm's name and all.
        other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(100)", str(self.d / "home/derm-daemon")])
        self.addCleanup(other.wait)
        self.addCleanup(other.kill)
        self.write("never-ends", "")
        self.assertIn("FAIL: still running as runner: pids ", self.way_out(1, "the state file stays"))
        (self.d / "never-ends").unlink()
        self.way_out()
        self.assertEqual(self.running(), [])
        self.assertIsNone(other.poll(), "the way out ended a program that is not the run's")
        self.assertIn("-KILL -u derm-cim15", (self.d / "killed").read_text())

    def test_a_link_in_the_persons_home_is_not_followed(self):
        self.killed()
        other = self.write("other/policy.json", "theirs")
        shutil.rmtree(self.d / "home/.derm")
        (self.d / "home/.derm").symlink_to(self.d / "other")
        self.assertIn("is by a link: not touched", self.way_out(1, "FAIL: left:"))
        self.assertEqual(other.read_text(), "theirs")
        (self.d / "home/.derm").unlink()
        self.way_out()

    def test_a_stop_before_the_work_folder_is_known_to_the_way_out(self):
        p = self.ci / "g2b-mac.sh"
        t = p.read_text()
        at = 'mkdir -m 0755 "$WORK" ||'
        self.assertEqual(t.count(at), 1)
        p.write_text(t.replace(at, "kill -KILL $$; " + at))
        self.assertEqual(self.sh("g2b-mac.sh")[0], -signal.SIGKILL)
        self.assertTrue(self.state.exists())
        self.way_out()
        self.nothing_changed()

    def test_no_state_file_and_something_there_is_named(self):
        (self.d / "private/tmp/derm-m15").mkdir()
        self.assertIn("LEFT: %s/private/tmp/derm-m15 is there" % self.d, self.way_out(3, "no state file"))

    def test_the_two_programs_do_not_run_at_once(self):
        self.block("bridge", 'ok "old bridge"; /bin/bash "$HERE/g2b-exit.sh" >"$R/second"; echo "$?" >>"$R/second"\n' + self.HELD)
        code, out = self.sh("g2b-mac.sh")
        self.assertEqual(code, 0, out)
        said = (self.d / "second").read_text()
        self.assertIn("STOPPED: g2b-mac.sh or another g2b-exit.sh is running", said)
        self.assertTrue(said.endswith("\n4\n"))
        self.way_out()

    def test_a_lock_without_its_pid_is_kept_for_a_minute(self):
        # Between the other program's mkdir and its pid line.
        lock = self.d / "private/var/db/derm-g2b-stage1.lock"
        for pid in (None, ""):
            for age, code in ((0, 4), (50, 4), (-300, 4), (70, 3)):
                with self.subTest(pid=pid, age=age):
                    shutil.rmtree(lock, ignore_errors=True)
                    lock.mkdir(mode=0o700)
                    if pid is not None:
                        (lock / "pid").write_text(pid)
                    os.utime(lock, (time.time() - age,) * 2)
                    got, out = self.sh("g2b-exit.sh")
                    self.assertEqual(got, code, out)
                    self.assertEqual(lock.exists(), code == 4)
                    if code == 4:
                        self.assertIn("nothing was removed", out)
                        self.assertEqual(self.sh("g2b-mac.sh")[0], 64)
                        shutil.rmtree(lock)
        # One whose program is gone is cleared at once, as before.
        lock.mkdir(mode=0o700)
        (lock / "pid").write_text("4194999\n")
        (lock / "start").write_text("Mon Dec 21 00:00:00 2026\n")
        self.assertEqual(self.sh("g2b-exit.sh")[0], 3)
        self.assertFalse(lock.exists())

    def test_as_the_macs_own_person_with_sip_on(self):
        self.write("users", "derm-runner 501\ndaemon 1\nnobody 4294967294\n")
        self.write("sip", SIP_ON + "\n")
        self.block("bridge", (self.ci / "g2b/blocks/bridge.sh").read_text() + 'touch "$R/before"\n')
        # Any write of the CI rule leaves its mark in visudo's stand-in.
        self.write("fake/visudo", '#!/bin/bash\ntouch "$R/ci-rule"\n').chmod(0o755)
        code, out = self.sh("g2b-mac.sh", SUDO_USER="derm-runner")
        self.assertEqual(code, 0, out)
        self.assertFalse((self.d / "ci-rule").exists() or (self.d / "private/etc/sudoers.d/ci-derm-m1").exists())
        code, out = self.sh("g2b-exit.sh")
        self.assertEqual(code, 0, out)

    def test_cis_sudoers_rule_goes_with_the_step_and_with_the_way_out(self):
        rule = self.d / "private/etc/sudoers.d/ci-derm-m1"
        self.block("login-folder", 'login_folder() { ok "old login-folder"; [ -e "%s" ] && bad "the CI rule is still there"; true; }\n' % rule)
        code, out = self.sh("g2b-mac.sh")
        self.assertEqual(code, 0, out)
        rule.write_text("x")
        self.way_out()
        self.assertFalse(rule.exists())

    def test_a_job_that_stops_the_next_chat_by_name_is_right_too(self):
        for how in ("stop", "pid"):
            with self.subTest(how):
                shutil.rmtree(self.d / "home/Library", ignore_errors=True)
                self.write("on-job", how)
                code, out = self.sh("g2b-mac.sh")
                self.assertEqual(code, 0, out)
                self.assertIn("note: M1 step 8: the chat was refused", out)
                self.way_out()

    def test_a_refusal_that_does_not_name_the_job_fails(self):
        for how in ("vague", "other-pid", "named"):
            with self.subTest(how):
                shutil.rmtree(self.d / "home/Library", ignore_errors=True)
                self.write("on-job", how)
                self.run_fails("FAIL: M1 step 8: a job from outside: exit 1")
                self.way_out()
                (self.d / "undone").unlink()

    def stop_with(self, words, change):
        code, out = self.sh("g2b-mac.sh")
        self.assertEqual(code, 0, out)
        change()
        self.assertIn(words, self.way_out(4, "STOPPED"))
        self.assertTrue(self.installed())
        self.assertEqual(self.undone(), [])

    def edit(self, a, b):
        def go():
            t = self.state.read_text()
            self.assertIn(a, t)
            self.state.write_text(t.replace(a, b))
        return go

    def test_a_sign_in_that_may_be_live_stops_the_way_out(self):
        self.stop_with("a sign-in may be live; nothing was removed", self.edit("signin no", "signin started"))

    def test_a_sign_in_word_nobody_wrote_stops_it_too(self):
        self.stop_with("nothing was removed", self.edit("signin no\n", ""))

    def test_a_sign_ins_file_stops_it_whatever_the_state_file_says(self):
        store = self.d / "private/var/lib/derm/agents/cim15/signin"
        for n, (f, make) in enumerate((("claude-code/.credentials.json", None), ("codex/auth.json", None), ("codex/auth.json", self.d / "x"), ("claude-code", self.d / "x"))):
            with self.subTest(f, n=n):
                if not n:
                    self.assertEqual(self.sh("g2b-mac.sh")[0], 0)
                p = store / f
                if make is None:
                    p.write_text("{}")
                else:
                    if p.is_dir():
                        p.rename(self.d / "kept")
                    p.symlink_to(make)
                self.assertIn("a sign-in may be live; nothing was removed. The state file says none was started, but there is %s" % p, self.way_out(4, "STOPPED"))
                self.assertTrue(self.installed())
                self.assertEqual(self.undone(), [])
                p.unlink()
        # An empty file is what the sweep's own check makes.
        (store / "codex/auth.json").write_text("")
        (self.d / "kept").rename(store / "claude-code")
        self.way_out()

    def test_another_derm_stops_it(self):
        self.stop_with("is not the copy this run installed", lambda: (self.d / "usr/local/lib/derm/bin/derm").write_text("x"))

    def test_a_derm_others_can_write_stops_it(self):
        self.stop_with("group or world writable", lambda: (self.d / "usr/local/lib/derm/bin/derm").chmod(0o777))

    def test_a_work_folder_that_is_not_roots_is_named_and_not_removed(self):
        self.assertEqual(self.sh("g2b-mac.sh")[0], 0)
        w = self.d / "private/tmp/derm-m15"
        w.mkdir()
        w.chmod(0o777)
        (w / "b1-policy-made").write_text("")
        self.way_out(1, "FAIL: left: %s" % w)
        self.assertTrue(w.exists())
        w.chmod(0o755)
        self.way_out()

    def test_a_state_file_others_can_write_or_cut_short(self):
        self.stop_with("group or world writable", lambda: self.state.chmod(0o666))
        self.state.chmod(0o600)
        self.edit("\nend\n", "\n")()
        out = self.way_out(4, "STOPPED")
        self.assertIn("does not begin or end", out)
        self.assertIn("By hand: ", out)

    def test_another_person_stops_it(self):
        self.stop_with("'tonyg', not the runner's own user", self.edit("person runner", "person tonyg"))

    def test_an_undo_that_fails_or_leaves_something_is_no_pass_and_can_go_on(self):
        code, out = self.sh("g2b-mac.sh")
        self.assertEqual(code, 0, out)
        f = self.write("undo-fails", "")
        self.assertIn("FAIL: derm's undo of derm-cim15b did not finish", self.way_out(1, "the state file stays"))
        f.unlink()
        f = self.write("undo-leaves", "")
        self.assertIn("private/var/lib/derm", self.way_out(1, "FAIL: left:"))
        shutil.rmtree(self.d / "private/var/lib/derm")
        with open(self.d / "users", "a") as u:
            u.write("more 700\n")
        self.assertIn("> was user more", self.way_out(1, "FAIL: changed since before"))
        self.write("users", "runner 501\ndaemon 1\nnobody 4294967294\n")
        for f, text in (("pf", "Status: Enabled for 1 days\n"), ("pf-rules", "block return out all user = 602\n")):
            was = (self.d / f).read_text() if (self.d / f).exists() else None
            self.write(f, text)
            self.assertIn("pf", self.way_out(1, "FAIL: changed since before"))
            (self.d / f).unlink() if was is None else self.write(f, was)
        self.write("ps", "602\n")
        self.assertIn("602", self.way_out(1, "FAIL: processes run as uid"))
        (self.d / "ps").unlink()
        self.write("usr/lib/cron/cron.deny", "derm-cim15\n")
        self.way_out(1, "FAIL: a deny line is left of derm-cim15")
        (self.d / "usr/lib/cron/cron.deny").unlink()
        self.way_out()
        self.nothing_changed()

    def test_the_deny_files_are_as_before_but_for_what_macos_itself_changes(self):
        at = self.d / "usr/lib/cron"
        for n, text, marks in (("cron.deny", "Guest\n", "flag compressed\n"), ("at.deny", "", "")):
            self.write("usr/lib/cron/" + n, text)
            self.write("marks/" + n, marks)
        code, out = self.sh("g2b-mac.sh")
        self.assertEqual(code, 0, out)
        own = "attribute com.apple.provenance\n"
        notes = ["  note: %s/%s (macOS's own, not compared)" % (at, x) for x in (
            "at.deny: attribute com.apple.provenance came", "cron.deny: attribute com.apple.provenance came", "cron.deny: flag compressed went")]
        for cron, on_at, text, said in ((own + "attribute x\n", own, "Guest\n", "> was %s/cron.deny attribute x" % at),
                                        (own, own + "flag uchg\n", "Guest\n", "> was %s/at.deny flag uchg" % at),
                                        (own, own, "Guest\nmore\n", "> was %s/cron.deny -rw-r--r-- root:wheel 11 bytes" % at),
                                        (own, own, "Guest\n", None)):
            with self.subTest(said):
                self.write("usr/lib/cron/cron.deny", text)
                self.write("marks/cron.deny", cron)
                self.write("marks/at.deny", on_at)
                out = self.way_out(1, "FAIL: changed since before (< gone, > new): ") if said else self.way_out()
                self.assertIn(said or "LaunchDaemons, pf and the deny files are as before", out)
                self.assertEqual(sorted(x for x in out.splitlines() if "macOS's own" in x), notes)
        self.nothing_changed()


if __name__ == "__main__":
    unittest.main()
