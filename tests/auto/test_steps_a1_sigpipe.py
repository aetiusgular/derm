"""A1 suite round 4 (Tony's call C8 (a)): a reader that stops at its first
match, fed by a pipe, under tests/vm/lib.sh's `set -uo pipefail`
(plans/parallel/auto_A1_0531.md, Look out for 1 to 3).

`producer | grep -q pat`: grep exits at its first match, a producer that is
still writing dies of SIGPIPE, and pipefail makes the pipeline's status 141.
`... || fail` then fires on a line that is there (ba08.sh:24 at e7e743f, on
`getfacl -R`'s listing of ~, r-20261205-0531), and `... && fail` or
`if ...; then fail` is skipped on a real failure. Run here (bash 5.2.21, GNU
grep 3.11): a 200,000-line string piped into `grep -qx 1` gives 141, the same
string through a here-string gives 0.

Each class runs the real step file on a stand-in output of 200,000 lines and
expects the right verdict both ways: a line that is there passes, a real
failure fails. The base of each stand-in is recorded (standins/vmlogs/, its
README); the 200,000 lines added to it are written here, and so are the lines
named "handwritten" below. The last classes read every script under tests/vm
for a pipe into such a reader, and check run-suite.sh's header()."""

import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_steps_a1b import LOGS, STAMP, VM, Step, lib_line, turns_of
from test_steps_a2d import ANSWER_Q, qwen_stubs, real, records

N = 200_000
FAIL_LINE = re.compile(r"^\[\d\d:\d\d:\d\d\] FAIL: (.*)$", re.M)


def fails(r):
    """The FAIL lines a step printed, without their time stamps."""
    return FAIL_LINE.findall(r.stdout)


# ba08:24 at e7e743f: `printf '%s\n' "$acl" | grep -qxF "# file: $d" || fail`.
# getfacl -R lists ~/a4proj first, so grep -q matches the first line and
# printf, with the rest of the listing of ~ to write, dies of SIGPIPE.
class Ba08BigListing(unittest.TestCase):
    log = (LOGS / "r-20261205-0453-ba08.log").read_text()
    remove = "".join(x for x in log.splitlines(True) if not STAMP.match(x))
    listing = (LOGS / "getfacl-2.3.2-ba08-tree.txt").read_text()

    @staticmethod
    def padding(lines=N):
        """Files under ~ with no entry for the account, in getfacl 2.3.2's
        block shape (the recorded listing's README block): 7 lines each."""
        block = "# file: /home/tester/big/f{0}\n# owner: 2000\n# group: 2000\nuser::rw-\ngroup::r--\nother::r--\n\n"
        return "".join(block.format(i) for i in range(lines // 7 + 1))

    def run_ba08(self, listing, odd="/nonesuch", owner="986"):
        with tempfile.TemporaryDirectory() as d:
            s = Step(d, "ba08", (
                'as_person() { "$@"; }\n'
                'id() { echo 986; }\n'
                'derm_stub() { printf "%s" "$T_REMOVE"; }\n'
                'getfacl() { case " $* " in *" --skip-base "*) ;; *) cat "$T_LISTF" ;; esac; }\n'
                'stat() { case "$3" in */a4-agent.txt|"$T_ODD") echo "$T_OWNER" ;; *) echo 2000 ;; esac; }\n'))
            (s.out / "ba00-home.acl").write_text((LOGS / "r-20261205-0453-ba00-home.acl").read_text())
            lf = Path(d) / "listing.txt"
            lf.write_text(listing)
            self.assertGreaterEqual(listing.count("\n"), N)
            return s.run(T_REMOVE=self.remove, T_LISTF=str(lf), T_ODD=odd, T_OWNER=owner)

    def test_ba08_sigpipe_a_200000_line_listing_that_holds_both_folders_passes(self):
        self.assertTrue(self.listing.startswith("# file: /home/tester/a4proj\n"))
        r = self.run_ba08(self.listing + self.padding())
        self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr[-2000:])
        self.assertIn("entries for 986 left: 1", r.stdout)

    def test_ba08_sigpipe_a_200000_line_listing_without_the_home_fails(self):
        self.assertIn("# file: /home/tester\n", self.listing)
        r = self.run_ba08(self.listing.replace("# file: /home/tester\n", "# file: /home/tester/elsewhere\n") + self.padding())
        self.assertEqual(r.returncode, 1)
        self.assertEqual(fails(r), ["getfacl listed no /home/tester"])

    def test_ba08_sigpipe_an_unnamed_entry_at_the_end_of_200000_lines_fails(self):
        late = "/home/tester/big/late.txt"
        listing = self.listing + self.padding() + f"# file: {late}\n# owner: 986\n# group: 986\nuser::rw-\nuser:986:rw-\n\n"
        r = self.run_ba08(listing, odd=late)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(fails(r), [f"an entry on {late} the remove did not name"])


# r02:12-13 at e7e743f: `records | grep A | grep -q B || fail` and
# `records | grep A | grep B | grep -q C && fail`. The records file grows with
# every step. Handwritten records: no record of this kind is in the
# repository or in derm-vm-results' logs (searched on 5 Dec), so each line
# holds only the three strings the step looks for.
class R02BigRecords(unittest.TestCase):
    ok = '{"kind":"mcp_server_connection","server":"derm_project","status":"connected"}\n'
    failed = '{"kind":"mcp_server_connection","server":"derm_project","status":"failed"}\n'
    other = '{"kind":"tool_result","tool":"Bash","status":"ok"}\n'

    def run_r02(self, records):
        with tempfile.TemporaryDirectory() as d:
            # The chat's turn writes them (RECORDS_LIB, below): they are r02's own.
            s = Step(d, "r02", RECORDS_LIB + 'ps() { printf "%s\\n" "init" "derm-daemon"; }\n')
            s.record("claude-code", "r02-done\n", 1)
            s.record("claude-code", "cat: /var/lib/derm/agents/box/signin/claude-code/.credentials.json: Permission denied\n"
                     "r02b-done\n", 2)
            rf, nf = Path(d) / "records.jsonl", Path(d) / "new.jsonl"
            rf.write_text("")
            nf.write_text(records)
            return s.run(T_RECORDS=str(rf), T_NEW=str(nf))

    def test_r02_sigpipe_handwritten_200000_connected_records_pass(self):
        r = self.run_r02(self.ok * N)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS: derm_project connected", r.stdout)

    def test_r02_sigpipe_handwritten_a_failed_record_before_200000_connected_fails(self):
        r = self.run_r02(self.failed + self.ok * N)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(fails(r), ["derm_project failed to connect (P2B-2)"])

    def test_r02_sigpipe_handwritten_200000_records_with_no_connection_fail(self):
        r = self.run_r02(self.other * N)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(fails(r), ["no mcp_server_connection record for derm_project"])


# r05q:11-12 at e7e743f: `printf '%s\n' "$out" | grep -qiE "..." && fail`.
# The turn runs `ls -la .`, whose listing the output can carry. The base is
# r-20261205-0531's r05q turn, recorded; the `ls -la` lines and the two
# refusals are handwritten (the gate's is derm's own text,
# packages/derm-cline/src/serve/client.ts:752; Pi's connection error is not
# recorded, the step's own pattern stands in for it).
class R05qBigOutput(unittest.TestCase):
    # Without derm's refusal of the chat (its last line), which r05q now fails
    # on first (A2 suite round 1, test_steps_a2.R05qRefusal): the subject here
    # is the big output, and a turn derm refused never ran.
    turn = "".join(x for x in turns_of((LOGS / "r-20261205-0531-r05q.log").read_text())[0].splitlines(True)
                   if "runs only with derm's gate" not in x)
    ls = "".join(f"-rw-r--r-- 1 derm-box derm-box 0 Dec  5 05:36 f{i}\n" for i in range(N))
    refused = "Error: connect ECONNREFUSED 10.211.77.1:8080 (fetch failed)\n"
    gate = ("derm: the derm gate co-process is not running (no derm to run: DERM_BIN is not set), "
            "so the call is refused\n")

    def run_r05q(self, out):
        with tempfile.TemporaryDirectory() as d:
            # A2 suite round 4: its C1, forwarder and C2 helpers as
            # test_steps_a2d.py stubs them; the records are there, as before.
            s = Step(d, "r05q", qwen_stubs(f"{d}/store") + 'record_count() { echo 1; }\ntool_shell_on() { echo yes; }\n')
            s.record("pi-qwen", out)
            return s.run()

    def test_r05q_sigpipe_200000_lines_of_ls_pass(self):
        # Round 4: a pass needs Qwen's answer and a bash call that ran (C2).
        r = self.run_r05q(self.turn + self.ls + "r05q-done\n" + ANSWER_Q)
        self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr)

    def test_r05q_sigpipe_handwritten_llama_swap_refused_before_200000_lines_fails(self):
        r = self.run_r05q(self.turn + self.refused + self.ls)
        self.assertEqual(r.returncode, 1, r.stdout[-2000:])
        # Round 4 names the cause, from the turn's own words (C10 (a)).
        self.assertEqual(fails(r), ["the account's Pi reached no model: ECONNREFUSED 10.211.77.1:8080 "
                                    "(Pi's provider is http://127.0.0.1:8080/v1, the forwarder's log is above)"])

    def test_r05q_sigpipe_handwritten_gate_refused_before_200000_lines_fails(self):
        r = self.run_r05q(self.turn + self.gate + self.ls)
        self.assertEqual(r.returncode, 1, r.stdout[-2000:])
        self.assertEqual(fails(r), ["P2B-6: the gate refused every call"])


# r06:11, 16-17 and 23 at e7e743f: `printf | grep -q`, and
# `if printf | awk | grep -Eq ...; then fail`, where awk is the one killed.
# The base is r-20261205-0453's two turns, recorded; 200,000 lines of tool
# output are added after the exec's "exited" line.
class R06BigOutput(unittest.TestCase):
    turns = turns_of((LOGS / "r-20261205-0453-r06.log").read_text())
    noise = "".join(f"/usr/bin/sh: 1: line {i}: not found\n" for i in range(N))

    def big(self, t, count=""):
        head, sep, tail = t.partition(" exited 2 in 0ms:\n")
        self.assertTrue(sep)
        return head + sep + count + self.noise + tail

    def run_r06(self, count=""):
        with tempfile.TemporaryDirectory() as d:
            s = Step(d, "r06")
            s.record("codex", self.big(self.turns[0], count), 1)
            s.record("codex", self.big(self.turns[1], count), 2)
            return s.run()

    def test_r06_sigpipe_200000_lines_with_the_stores_refusal_pass(self):
        r = self.run_r06()
        self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr)
        self.assertIn("PASS: both shells refused the store", r.stdout)

    def test_r06_sigpipe_handwritten_a_count_before_200000_lines_fails(self):
        r = self.run_r06(count="2311\n")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(fails(r), ["shell sh read the store (P2R-2's route open)"])


# r05q passed in r-20261205-0531 while derm refused to start Pi (no derm-pi):
# `record_count approval` counted the whole activity log, and r02 to r04's
# chats had written approvals before it ran (steps/ORDER). A step's record
# checks now read only the records written after its mark (lib.sh
# records_mark, records_since). The lines are derm's own: derm-daemon's
# ChainWriter at d5df507 wrote standins/vmlogs/activity-chainwriter.jsonl
# (its README); their kind and detail values are the steps' strings.
REC = (LOGS / "activity-chainwriter.jsonl").read_text().splitlines(True)
APPROVAL_R02, MCP_OK, MCP_FAILED, APPROVAL_R05Q = REC
# Handwritten in that envelope (A2 suite round 4): the gate's tool.call for
# r05q's chat (derm-daemon otel_receiver/normalize.rs:145-151 at 0025973).
TOOL_CALL_R05Q = records(kinds=("tool.call",), tool_shell=None, chat="c-r05q")


def lib_functions(*names):
    """The real lib.sh's one-line definitions of these functions."""
    text = (VM / "lib.sh").read_text()
    return "".join(m.group(0) + "\n" for n in names for m in [re.search(rf"^{n}\(\) .*$", text, re.M)] if m)


# The real records helpers over a stand-in log; a turn appends $T_NEW to it,
# as the daemon does for the turn's chat.
RECORDS_LIB = ('records() { cat "$T_RECORDS" 2>/dev/null; }\n'
               + lib_functions("records_mark", "records_since", "record_count")
               + 'eval "orig_$(declare -f turn)"\n'
               'turn() { orig_turn "$@"; if [ -n "${T_NEW:-}" ]; then cat "$T_NEW" >>"$T_RECORDS"; fi; }\n')


class OwnRecords(unittest.TestCase):
    def run_step(self, name, extra, before, new, recs):
        with tempfile.TemporaryDirectory() as d:
            s = Step(d, name, RECORDS_LIB + extra)
            for (h, k), text in recs.items():
                s.record(h, text, k)
            rf, nf = Path(d) / "records.jsonl", Path(d) / "new.jsonl"
            rf.write_text("".join(before))
            nf.write_text("".join(new))
            return s.run(T_RECORDS=str(rf), T_NEW=str(nf) if new else "")

    # A2 suite round 4: the turn has Qwen's answer and its bash call, and a
    # pass needs the chat's tool.call record too (C2; TOOL_CALL_R05Q).
    def r05q(self, before, new):
        return self.run_step("r05q", "qwen_wait() { :; }\nqwen_provider() { :; }\nqwen_bridge() { :; }\n"
                             'bridge_from_account() { echo "connect: EHOSTUNREACH"; }\ntool_shell_on() { echo yes; }\n'
                             + "".join(lib_line(v) + "\n" for v in ("QWEN_LOCAL", "QWEN_LOCAL_URL", "QWEN_UPSTREAM"))
                             + real("output_tokens", "bash_call", "unreachable_cause"), before, new,
                             {("pi-qwen", None): "r05q-done\n" + ANSWER_Q})

    def test_records_r05q_an_earlier_steps_approval_is_not_its_own(self):
        r = self.r05q([APPROVAL_R02], [])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertEqual(fails(r), ["no gate approval record"])

    def test_records_r05q_its_own_approval_passes(self):
        r = self.r05q([APPROVAL_R02], [APPROVAL_R05Q, TOOL_CALL_R05Q])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def r02(self, before, new):
        return self.run_step("r02", 'ps() { echo init; }\n', before, new, {
            ("claude-code", 1): "r02-done\n",
            ("claude-code", 2): "cat: x/.credentials.json: Permission denied\nr02b-done\n"})

    def test_records_r02_an_earlier_steps_connection_is_not_its_own(self):
        r = self.r02([MCP_OK], [])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertEqual(fails(r), ["no mcp_server_connection record for derm_project"])

    def test_records_r02_its_own_connection_passes_and_any_failed_one_fails(self):
        r = self.r02([APPROVAL_R02], [MCP_OK])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        # A failed connection still fails the step, its own or an earlier one.
        for before, new in (([], [MCP_FAILED, MCP_OK]), ([MCP_FAILED], [MCP_OK])):
            r = self.r02(before, new)
            self.assertEqual(fails(r), ["derm_project failed to connect (P2B-2)"], (before, new))

    def test_records_every_record_check_takes_a_mark(self):
        # No step reads `records` or `record_count` but through its mark,
        # except r02's failed-connection check, which reads them all.
        whole = []
        for f in sorted([*(VM / "steps").glob("*.sh"), *(VM / "live").glob("*.sh")]):
            for n, line in enumerate(f.read_text().splitlines(), 1):
                if line.lstrip().startswith("#"):
                    continue
                if re.search(r"\brecords\b(?!_)", line):
                    whole.append(f"{f.name}: {line}")
                if "record_count" in line:
                    self.assertRegex(line, r'record_count \S+ "\$mark"', f"{f.name}:{n}")
        self.assertEqual(whole, ['r02.sh: all="$(records | grep \'"mcp_server_connection"\' | grep \'"derm_project"\')"'])


EARLY_GREP = set("qmlL")
EARLY_LONG = ("--quiet", "--silent", "--max-count", "--files-with-matches", "--files-without-match")


def early_reader(cmd):
    """Whether the command after a pipe can exit before its input ends: grep
    with -q, -m, -l or -L (or their long names), head, or awk with exit."""
    words = cmd.split()
    if not words:
        return False
    if words[0] == "head":
        return True
    if words[0] == "awk":
        return bool(re.search(r"\bexit\b", cmd))
    if words[0] != "grep":
        return False
    for w in words[1:]:
        if w == "--" or not w.startswith("-"):
            break
        if w.startswith("--"):
            if w.split("=")[0] in EARLY_LONG:
                return True
        elif EARLY_GREP & set(w[1:]):
            return True
    return False


def early_reader_sites(text):
    """(line, command) for each pipe in a shell script into a reader that can
    exit early. Comment lines are skipped; a line ending in `|` or `\\` is
    joined to the next."""
    sites, logical, start = [], "", 0
    for n, line in enumerate(text.splitlines(), 1):
        if not logical and line.lstrip().startswith("#"):
            continue
        if not logical:
            start = n
        logical += line
        if re.search(r"(\||\\)\s*$", line):
            logical = logical.rstrip().rstrip("\\") + " "
            continue
        for m in re.finditer(r"(?<![|>])\|&?(?!\|)\s*([^|;&)]*)", logical):
            if early_reader(m.group(1)):
                sites.append((start, m.group(1).strip()))
        logical = ""
    return sites


class NoEarlyReaderOnAPipe(unittest.TestCase):
    def test_sigpipe_the_scanner_finds_each_form(self):
        found = early_reader_sites("\n".join([
            'printf "%s\\n" "$x" | grep -q a || fail',
            'records | grep b | grep -qxF c && fail',
            'if printf x | awk 1 |',
            '\tgrep -Eq d; then fail; fi',
            'p="$(pgrep x | head -1)"',
            'v | grep -E -m1 e',
            'v | grep --quiet f',
            'v | awk "/x/ { exit }"',
            'x |& grep -q y',
        ]))
        self.assertEqual([n for n, _ in found], [1, 2, 3, 5, 6, 7, 8, 9])
        self.assertEqual(early_reader_sites("\n".join([
            'grep -q a <<<"$x" || fail',
            'a || grep -q b',
            'records | grep -c x || true',
            'printf x | tail -5',
            'case "$h" in claude-code | codex) ;; esac',
            '# printf x | grep -q y',
            "sed 's|/usr/bin/|/usr/local/bin/|' f",
            'x >| f',
        ])), [])

    def test_sigpipe_no_script_under_tests_vm_pipes_into_a_reader_that_stops_early(self):
        sites = []
        for f in sorted([*VM.glob("*.sh"), *(VM / "steps").glob("*.sh"), *(VM / "live").glob("*.sh")]):
            sites += [f"{f.relative_to(VM)}:{n}: | {c}" for n, c in early_reader_sites(f.read_text())]
        self.assertEqual(sites, [], "\n" + "\n".join(sites))


# run-suite.sh's header() read `sed -n ... | head -1`: a pipe into head. Its
# status is not read, but the new form must give the same value for every
# step and key.
class RunSuiteHeader(unittest.TestCase):
    old = 'header() { sed -n "s/^# $2: *//p" "$1" | head -1; }'

    def header(self, fn, f, key):
        r = subprocess.run(["bash", "-c", fn + '\nheader "$1" "$2"', "-", str(f), key],
                           capture_output=True, text=True, timeout=30)
        return r.stdout

    def test_sigpipe_header_gives_what_sed_and_head_gave(self):
        new = re.search(r"^header\(\) \{.*\}$", (VM / "run-suite.sh").read_text(), re.M).group(0)
        with tempfile.TemporaryDirectory() as d:
            twice = Path(d) / "twice.sh"
            twice.write_text("# tag: auto\n# tag: tony\n# timeout:   30\n# source: a: b\n")
            files = [*sorted((VM / "steps").glob("*.sh")), twice]
            for f in files:
                for key in ("tag", "harness", "qwen", "timeout", "needs", "kernel", "source", "nonesuch"):
                    self.assertEqual(self.header(new, f, key), self.header(self.old, f, key), (f.name, key))
            self.assertEqual(self.header(new, twice, "tag"), "auto\n")
            self.assertEqual(self.header(new, twice, "timeout"), "30\n")


if __name__ == "__main__":
    unittest.main()
