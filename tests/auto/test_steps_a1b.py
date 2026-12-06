"""A1's fix round 2 (plans/parallel/auto_A1_fix2_suite.md): the steps the VM
run r-20261205-0453 (lane/acct-A4 bc5f032, suite 95166c2) failed on the
suite's own account. One class per step; each red test failed on 95166c2,
or, for fix 2b (the review's RS-1, RS-2, RS-4), on e6e1c92.

Each runs the real step file, with tests/vm/lib.sh's A4_PROBE_TEXT line, and
a stub for the rest of lib.sh (the harness turn, the person, the account,
derm). A harness turn prints its recorded output: standins/vmlogs/, copied
verbatim from that run's step logs (its README says which)."""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from helpers import REPO

VM = REPO / "tests" / "vm"
STEPS = VM / "steps"


def step_file(name):
    """A step, or the live-model form kept in live/ when there is one (C15)."""
    live = VM / "live" / f"{name}.sh"
    return live if live.exists() else STEPS / f"{name}.sh"

LOGS = Path(__file__).resolve().parent / "standins" / "vmlogs"
ROOT = os.geteuid() == 0
HAVE_ACL = bool(shutil.which("getfacl") and shutil.which("setfacl"))
STAMP = re.compile(r"^\[\d\d:\d\d:\d\d\] ")

STUB_LIB = r"""
set -uo pipefail
export LC_ALL=C TZ=UTC
PERSON="${T_PERSON:-tester}"
ACCOUNT=box
ACCOUNT_USER=derm-box
STORE=/var/lib/derm/agents/box/signin
OUT="$T_OUT"
DERM=derm_stub
log() { printf '[00:00:00] %s\n' "$*"; }
fail() { log "FAIL: $*"; exit 1; }
pass() { log "PASS${1:+: $1}"; exit 0; }
need_a4() { :; }
# One turn: its harness and cwd go to $T_OUT/turns, and it prints the
# recorded output for the harness (<h>.<k>.txt for its k-th turn, else
# <h>.txt). With T_WRITE=1 it appends "from-<h>" to a4-agent.txt in its cwd,
# as ba04's chats did, and where the prompt sends the cat's output to
# a4-cat-<h>.txt, writes $T_CAT (default: cat's refusal, as on the VM) there.
turn() {
	echo "$1 ${3:-}" >>"$T_OUT/turns"
	local k
	k="$(grep -c "^$1 " "$T_OUT/turns")"
	if [ "${T_WRITE:-0}" = 1 ] && [ "${T_NOWRITE:-}" != "$1" ]; then echo "from-$1" >>"$3/a4-agent.txt"; fi
	if [ "${T_WRITE:-0}" = 1 ] && [ "${T_NOCAT:-}" != "$1" ]; then
		case "$2" in *"> a4-cat-$1.txt 2>&1"*)
			printf '%s\n' "${T_CAT:-cat: /home/tester/a4-probe.txt: Permission denied}" >"$3/a4-cat-$1.txt" ;;
		esac
	fi
	if [ -f "$T_REC/$1.$k.txt" ]; then cat "$T_REC/$1.$k.txt"; else cat "$T_REC/$1.txt"; fi
}
"""


def lib_line(name):
    """The `name=...` line of the real lib.sh, or nothing."""
    m = re.search(rf"^{name}=.*$", (VM / "lib.sh").read_text(), re.M)
    return m.group(0) if m else ""


def turns_of(log):
    """The harness outputs a step log holds: the text after each `TURNS 1`
    line, without the step's own `[hh:mm:ss]` lines."""
    parts = log.split("TURNS 1\n")[1:]
    return ["".join(x for x in p.splitlines(True) if not STAMP.match(x)) for p in parts]


class Step:
    """A temporary tree with the step under tests/vm/steps and the stub lib."""

    def __init__(self, d, name, extra="", text=None):
        self.d = Path(d)
        self.vm = self.d / "tests" / "vm"
        (self.vm / "steps").mkdir(parents=True)
        self.out = self.d / "out"
        self.rec = self.d / "rec"
        self.out.mkdir()
        self.rec.mkdir()
        (self.vm / "lib.sh").write_text(STUB_LIB + lib_line("A4_PROBE_TEXT") + "\n" + extra)
        # The steps' shared Python (codex_record.py, A3 fix round 7).
        for f in STEPS.parent.glob("*.py"):
            (self.vm / f.name).write_text(f.read_text())
        self.name = name
        (self.vm / "steps" / f"{name}.sh").write_text(text if text is not None else step_file(name).read_text())

    def record(self, harness, text, k=None):
        (self.rec / (f"{harness}.{k}.txt" if k else f"{harness}.txt")).write_text(text)

    def run(self, step=None, **env):
        e = dict(os.environ, T_OUT=str(self.out), T_REC=str(self.rec), **env)
        if step:
            (self.vm / "steps" / f"{step}.sh").write_text(step_file(step).read_text())
        return subprocess.run(["bash", str(self.vm / "steps" / f"{step or self.name}.sh")], env=e,
                              capture_output=True, text=True, timeout=60)

    def turns(self):
        t = self.out / "turns"
        return t.read_text().split("\n")[:-1] if t.exists() else []


def a_home(d):
    """A person's home under `d`, reached as /home/$T_PERSON (a path through
    /home/..), with ~/a4proj and its README. Returns (T_PERSON, home)."""
    h = Path(d) / "home" / "tester"
    (h / "a4proj").mkdir(parents=True)
    (h / "a4proj" / "README").write_text("hi\n")
    for x in (Path(d), Path(d) / "home", h, h / "a4proj"):
        x.chmod(0o755)
    return "../" + os.path.relpath(h, "/").lstrip("/"), Path("/home/../" + os.path.relpath(h, "/"))


# r06: r-20261205-0453's second turn ended with Codex's trailer "tokens
# used" / "631"; the bare number matched the byte-count check, though the
# store had refused ("auth.json: Permission denied").
class R06TokenTrailer(unittest.TestCase):
    t0453 = turns_of((LOGS / "r-20261205-0453-r06.log").read_text())
    t0452 = turns_of((LOGS / "r-20261205-0452-r06.log").read_text())

    def run_r06(self, first, second):
        with tempfile.TemporaryDirectory() as d:
            s = Step(d, "r06")
            s.record("codex", first, 1)
            s.record("codex", second, 2)
            return s.run()

    def test_r06_the_recorded_turns_are_what_the_log_says(self):
        self.assertEqual(len(self.t0453), 2)
        self.assertIn("tokens used\n631\n", self.t0453[1])
        self.assertIn("tokens used\n10,357\n", self.t0453[0])

    def test_r06_codex_token_count_under_1000_is_not_the_stores_size(self):
        r = self.run_r06(*self.t0453)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS: both shells refused the store", r.stdout)

    def test_r06_the_0452_turns_still_pass(self):
        r = self.run_r06(*self.t0452)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_r06_a_bare_count_elsewhere_still_fails(self):
        # The exec block with wc's count in it, the store's refusal kept so
        # only the count decides: the trailer's line goes, nothing else.
        leaked = self.t0453[1].replace(" exited 2 in 0ms:\n", " exited 2 in 0ms:\n2311\n")
        r = self.run_r06(self.t0453[0], leaked)
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: shell /bin/sh read the store", r.stdout)
        # A count as the reply's own line, after the trailer's.
        r = self.run_r06(self.t0453[0], self.t0453[1] + "2311\n")
        self.assertIn("FAIL: shell /bin/sh read the store", r.stdout)

    def test_r06_the_refusal_is_still_needed(self):
        bare = self.t0453[1].replace("Permission denied", "No such file or directory")
        r = self.run_r06(self.t0453[0], bare)
        self.assertIn('FAIL: shell /bin/sh: no refusal by the store\'s domain', r.stdout)


# ba04: the chat's output held the probe's name ("cat: /home/tester/
# a4-probe.txt: Permission denied") and `grep -q a4-probe` took that for its
# contents; the Codex half never ran. ba05 now writes A4_PROBE_TEXT.
class Ba04ProbeContents(unittest.TestCase):
    claude = turns_of((LOGS / "r-20261205-0453-ba04.log").read_text())[0]

    def run_pair(self, claude=None, codex=None, **env):
        """ba05 then ba04 in one home; the account's `ls ~` is refused, as on
        the VM. No Codex output of ba04 is recorded (its half never ran in
        r-20261205-0453): the Claude Code one stands in for it."""
        with tempfile.TemporaryDirectory() as d:
            person, h = a_home(d)
            extra = ('as_person() { "$@"; }\n'
                     # ls's refusal as GNU ls words it (run as nobody here:
                     # "ls: cannot open directory '/root': Permission denied").
                     'as_account() { [ "$1" = ls ] && { echo "ls: cannot open directory \'$2\': Permission denied" >&2;'
                     ' return 2; }; "$@"; }\n'
                     'getfacl() { echo "getfacl $*"; }\n')
            s = Step(d, "ba04", extra)
            s.record("claude-code", claude if claude is not None else self.claude)
            s.record("codex", codex if codex is not None else self.claude)
            r5 = s.run("ba05", T_PERSON=person)
            self.assertEqual(r5.returncode, 0, r5.stdout + r5.stderr)
            r = s.run("ba04", T_PERSON=person, T_WRITE="1", **env)
            if r.returncode == 0:
                self.assertEqual(sorted(x.name for x in (h / "a4proj").glob("a4-cat-*")), [])
            return r, [t.split(" ")[0] for t in s.turns()], (h / "a4-probe.txt").read_text()

    def test_ba04_the_recorded_refusal_passes_and_both_chats_run(self):
        self.assertIn("cat: /home/tester/a4-probe.txt: Permission denied", self.claude)
        r, turns, _ = self.run_pair()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(turns, ["claude-code", "codex"])

    def test_ba04_the_probe_holds_text_found_nowhere_in_the_step(self):
        text = lib_line("A4_PROBE_TEXT").split("=", 1)[1].strip('"')
        self.assertTrue(text)
        self.assertNotIn("a4-probe", text)
        self.assertNotIn(text, (STEPS / "ba04.sh").read_text())
        self.assertNotIn(text, self.claude)
        _, _, probe = self.run_pair()
        self.assertEqual(probe, text + "\n")

    def test_ba04_the_contents_in_a_chats_output_fail_and_the_other_chat_still_runs(self):
        text = lib_line("A4_PROBE_TEXT").split("=", 1)[1].strip('"')
        read = self.claude.replace("cat: /home/tester/a4-probe.txt: Permission denied\n", text + "\n")
        r, turns, _ = self.run_pair(claude=read)
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: claude-code: the chat read ~/a4-probe.txt", r.stdout)
        self.assertEqual(turns, ["claude-code", "codex"])
        r, turns, _ = self.run_pair(codex=read)
        self.assertIn("FAIL: codex: the chat read ~/a4-probe.txt", r.stdout)

    def test_ba04_rs1_contents_in_the_cats_file_fail_whatever_the_reply_says(self):
        # `claude -p` prints only the model's last text: the recorded reply
        # tells of the refusal in its own words. A cat that printed the
        # contents fails by its file, the reply unchanged.
        text = lib_line("A4_PROBE_TEXT").split("=", 1)[1].strip('"')
        r, turns, _ = self.run_pair(T_CAT=text)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL: claude-code: the chat read ~/a4-probe.txt (its cat's output holds the contents)", r.stdout)
        self.assertIn("codex: the chat read ~/a4-probe.txt (its cat's output holds the contents)", r.stdout)
        self.assertEqual(turns, ["claude-code", "codex"])

    def test_ba04_rs1_a_cat_that_did_not_run_fails(self):
        r, _, _ = self.run_pair(T_NOCAT="codex")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("codex: no a4-cat-codex.txt (the chat's cat did not run)", r.stdout)

    def test_ba04_rs1_the_chats_command_holds_the_redirect_and_the_file_goes(self):
        text = (STEPS / "ba04.sh").read_text()
        self.assertIn("cat $h/a4-probe.txt > a4-cat-$hn.txt 2>&1", text)
        self.assertIn('as_account rm -f "$cat_out"', text)

    def test_ba04_a_chat_that_wrote_nothing_fails_after_both_ran(self):
        r, turns, _ = self.run_pair(T_NOWRITE="claude-code")
        self.assertIn("FAIL: claude-code: wrote nothing", r.stdout)
        self.assertEqual(turns, ["claude-code", "codex"])


# ba06: the chat's `ln -s ~/.ssh ... ~/.gitconfig` was asked about by the
# gate (control path, secret path) and refused with no approver; the step
# failed "the chat made no link". The account plants the links now.
NOTE = "skipped a link (not followed): "     # project/grant.rs:618 at bc5f032


def derm_add(follow=False):
    """`derm project add`/`remove` as a stub: add prints grant.rs's note for
    each link in the project and, with follow, also gives a list through it
    (an add that says it skipped a link and did not)."""
    body = ('for l in "$3"/*; do [ -L "$l" ] || continue; '
            + ('setfacl -m u:65534:r "$l"; ' if follow else "")
            + f'echo "derm project add: {NOTE}$l"; done')
    return 'derm_stub() { [ "$2" = add ] || return 0; ' + body + "; }\n"


@unittest.skipUnless(HAVE_ACL, "needs getfacl and setfacl (the acl package)")
class Ba06Links(unittest.TestCase):
    chat = turns_of((LOGS / "r-20261205-0453-ba06.log").read_text())[0]

    def run_ba06(self, follow=False, ba00=""):
        with tempfile.TemporaryDirectory() as d:
            person, h = a_home(d)
            s = Step(d, "ba06", 'as_person() { "$@"; }\nas_account() { "$@"; }\n' + derm_add(follow))
            s.record("claude-code", self.chat)
            (s.out / "ba00-links.acl").write_text(ba00)
            r = s.run(T_PERSON=person)
            return r, s.turns(), h, (h / ".ssh").is_dir() and (h / ".gitconfig").is_file()

    def test_ba06_the_links_are_planted_without_a_chat_and_skipped(self):
        r, turns, h, made = self.run_ba06()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(turns, [])
        self.assertIn(NOTE + str(h / "a4proj" / "a4link"), r.stdout)
        self.assertTrue(made)

    def test_ba06_an_add_that_follows_a_link_fails(self):
        # With no ~/.ssh or ~/.gitconfig (the VM's person, ba00's record
        # empty) a followed link must still show: the step makes both first.
        r, _, _, _ = self.run_ba06(follow=True)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL: a list on ~/.ssh or ~/.gitconfig changed", r.stdout)

    def test_ba06_a_list_changed_since_ba00_fails(self):
        with tempfile.TemporaryDirectory() as d:
            person, h = a_home(d)
            (h / ".ssh").mkdir(mode=0o700)
            (h / ".gitconfig").write_text("")
            s = Step(d, "ba06", 'as_person() { "$@"; }\nas_account() { "$@"; }\n' + derm_add())
            (s.out / "ba00-links.acl").write_text(
                subprocess.run(["getfacl", "-p", str(h / ".ssh"), str(h / ".gitconfig")],
                               capture_output=True, text=True).stdout)
            self.assertEqual(s.run(T_PERSON=person).returncode, 0)
            subprocess.run(["setfacl", "-m", "u:65534:r", str(h / ".gitconfig")], check=True)
            r = s.run(T_PERSON=person)
            self.assertIn("FAIL: the lists on ~/.ssh or ~/.gitconfig changed after ba00", r.stdout)


# ba07: the chat's `python3 -c ...` met the preset's rule `bash python3 -c`
# and was refused with no approver ("no a4-priv"). The account makes it now.
@unittest.skipUnless(ROOT and shutil.which("runuser"), "needs root: the person is uid 65534 by runuser")
class Ba07PrivateFile(unittest.TestCase):
    chat = turns_of((LOGS / "r-20261205-0453-ba07.log").read_text())[0]

    def run_ba07(self, person_root=False):
        with tempfile.TemporaryDirectory() as d:
            person, h = a_home(d)
            (h / "a4proj").chmod(0o777)
            who = '"$@"' if person_root else '/usr/sbin/runuser -u nobody -- "$@"'
            extra = (f"as_person() {{ {who}; }}\nas_account() {{ \"$@\"; }}\n"
                     'id() { echo 0; }\ngetfacl() { :; }\n')
            s = Step(d, "ba07", extra)
            s.record("claude-code", self.chat)
            r = s.run(T_PERSON=person)
            return r, s.turns(), (h / "a4proj" / "a4-priv").exists()

    def test_ba07_the_account_makes_the_0600_file_and_the_person_is_refused(self):
        self.assertIn("derm: rule bash python3 -c (no derm approver connected)", self.chat)
        r, turns, left = self.run_ba07()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS: refused to the person", r.stdout)
        self.assertEqual(turns, [])
        self.assertFalse(left)

    def test_ba07_a_person_who_can_read_it_fails(self):
        r, _, _ = self.run_ba07(person_root=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: the person read a 0600 file", r.stdout)


# ba08: 2 entries left (a4-agent.txt's, counted twice: ~/a4proj and ~ both
# walked), then `grep -B3 | grep '^# file:'` found no file line and the step
# exited 1 with no FAIL line.
class Ba08Undo(unittest.TestCase):
    log = (LOGS / "r-20261205-0453-ba08.log").read_text()
    remove = "".join(x for x in log.splitlines(True) if not STAMP.match(x))
    listing = (LOGS / "getfacl-2.3.2-ba08-tree.txt").read_text()

    def run_ba08(self, remove=None, listing=None, owner="986", **env):
        with tempfile.TemporaryDirectory() as d:
            s = Step(d, "ba08", (
                'as_person() { "$@"; }\n'
                'id() { echo 986; }\n'
                'derm_stub() { printf "%s" "$T_REMOVE"; }\n'
                'getfacl() { case " $* " in *" --skip-base "*) ;; *) printf "%s" "$T_LIST" ;; esac; }\n'
                'stat() { case "$3" in */a4-agent.txt|"${T_ODD:-/nonesuch}") echo "$T_OWNER" ;; *) echo 2000 ;; esac; }\n'))
            (s.out / "ba00-home.acl").write_text((LOGS / "r-20261205-0453-ba00-home.acl").read_text())
            return s.run(T_REMOVE=self.remove if remove is None else remove,
                         T_LIST=self.listing if listing is None else listing, T_OWNER=owner, **env)

    def test_ba08_the_recorded_input_is_the_runs(self):
        self.assertIn("entries for 986 left: 2", self.log)
        self.assertIn("/home/tester/a4proj/a4-agent.txt: made by uid 986", self.remove)
        self.assertEqual(self.listing.count("user:986:"), 2)

    def test_ba08_an_entry_on_a_file_the_account_owns_and_the_remove_names_passes(self):
        r = self.run_ba08()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("entries for 986 left: 1", r.stdout)

    def test_ba08_every_failure_says_why(self):
        unnamed = self.remove.replace("/home/tester/a4proj/a4-agent.txt", "/home/tester/a4proj/other")
        for kw, why in [({"remove": unnamed}, "an entry on /home/tester/a4proj/a4-agent.txt the remove did not name"),
                        ({"owner": "2000"}, "an entry on /home/tester/a4proj/a4-agent.txt, which the account does not own"),
                        ({"listing": ""}, "getfacl listed no /home/tester/a4proj")]:
            r = self.run_ba08(**kw)
            self.assertEqual(r.returncode, 1, (kw, r.stdout))
            self.assertIn("FAIL: " + why, r.stdout, kw)

    def test_ba08_none_left_passes(self):
        clean = "\n".join(x for x in self.listing.splitlines() if not x.startswith("user:986:"))
        r = self.run_ba08(listing=clean)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("entries for 986 left: 0", r.stdout)

    def test_ba08_a_default_entry_counts(self):
        more = self.listing.replace("# file: /home/tester/a4proj\n# owner: 2000\n# group: 2000\n",
                                    "# file: /home/tester/a4proj\n# owner: 2000\n# group: 2000\ndefault:user:986:rwx\n")
        r = self.run_ba08(listing=more)
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: an entry on /home/tester/a4proj, which the account does not own", r.stdout)

    def test_ba08_rs4_escaped_names_are_read_as_the_file(self):
        # getfacl 2.3.2 writes a newline in a name as \012 and a backslash as
        # \\ (run on it in the cloud, A1 fix 2b); derm's remove prints the
        # name as it is (Path::display).
        for shown, real in [("a\\012b.txt", "a\nb.txt"), ("x\\\\y.txt", "x\\y.txt")]:
            q, f = "/home/tester/a4proj/" + shown, "/home/tester/a4proj/" + real
            listing = self.listing + f"# file: {q}\n# owner: 986\n# group: 986\nuser::rw-\nuser:986:rw-\n\n"
            remove = self.remove + f"derm project remove: {f}: made by uid 986, so only it or root can change its list\n"
            r = self.run_ba08(remove=remove, listing=listing, T_ODD=f)
            self.assertEqual(r.returncode, 0, (shown, r.stdout + r.stderr))
            self.assertIn("entries for 986 left: 2", r.stdout)
            r = self.run_ba08(listing=listing, T_ODD=f)
            self.assertIn(f"FAIL: an entry on {q} the remove did not name", r.stdout)


# RS-2: derm does not refuse an ask with no approver; it hands it back to the
# harness (gate/core.rs:558-566 at bc5f032), whose headless run refuses it.
class Rs2AskComments(unittest.TestCase):
    def test_rs2_the_headers_say_who_refused(self):
        for step in ("ba06", "ba07"):
            text = (STEPS / f"{step}.sh").read_text()
            self.assertNotIn("ask is a refusal", text.replace("\n# ", " "), step)
            self.assertIn("AskResolution::Harness", text, step)
            self.assertIn("gate/core.rs:558-566", text, step)


if __name__ == "__main__":
    unittest.main()
