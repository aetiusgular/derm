#!/usr/bin/env python3
"""Linux-runnable checks of bridge-mac.sh's record and clean-up (G2a line 6,
fix round 2; status doc g2a_bridge_fix2.md).

Run m-20261219-0142 on Tony's Mac stopped at `FAIL: install.sh` and the
record kept no reason: the script printed install.sh's tail as bare lines,
which the Mac runner's step drops (it keeps only `  pass|FAIL|note|LEFT: `,
`== ` and `bridge-mac: ` lines). And its clean-up ran derm's undo only when
the account existed, so a stop before the account left derm's root copies
and 100-derm.conf with no undo even tried.

These tests source bridge-mac.sh (sourced, it defines its functions and
returns before any check or change) in bash with stand-ins defined as shell
functions, and run its helpers and its EXIT trap's clean-up. Nothing runs as
root on purpose and nothing outside a temporary folder is touched.

    python3 scripts/auto/ci/test_bridge_mac.py
"""

import base64
import json
import os
import random
import re
import string
import subprocess
import tempfile
import unittest
from pathlib import Path

# The runs a person starts by hand (by-hand.sh), by the same CI steps.
from test_by_hand import BridgeByHand, BridgeStops, ByHandItself, DaemonStart, Job, RunByHand, StartFolder, TurnsByHand  # noqa: F401
# G2b stage 1, B1: root-macos-chat.sh's checks, run by the same CI steps.
from test_lf_seam import card, otel, record  # noqa: F401
from test_lf_seam import Effects, Judge, LfModel, PolicyTurn, Script, Tail, ToolsTurn  # noqa: F401
# G2b stage 1, B2: g2b-mac.sh, its way out and its list of checks, likewise.
# Its Wiring has another name here, as this file has one of its own.
from test_g2b_mac import Answers, Compare, Cut, Guard, Lists, Names, Run, StandIn, Step  # noqa: F401
from test_g2b_mac import Wiring as G2bWiring  # noqa: F401
from test_g2b_turns import Expiry, Judged, Parts, Turns  # noqa: F401  (B3, B3x and B4: the turns, E1's program and the judge)

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "bridge-mac.sh"

# Stand-ins that look like what must never reach the record.
GH_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
PAT = "github_pat_" + "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz"
ANT = "sk-ant-" + "api03-abcdefghijklmnopqrstuvwxyz0123456789"
PF_TOKEN = "9941715821290441041"
URL_SECRET = "s3cr3tpass"


# Round 3's scrub (505637ff), verbatim: the fuzz holds this round to it.
ROUND3_SCRUB = r"""scrub() {
	sed -E \
		-e 's/^/ /' \
		-e 's#(://)[^/@ ]*@#\1<credential>@#g' \
		-e 's/(Bearer|bearer|BEARER)[ :]+[^ ]+/\1 <redacted>/g' \
		-e 's/(Basic|basic|BASIC)[ ]+[^ ]+/\1 <redacted>/g' \
		-e "s/([Tt]oken|TOKEN|[Pp]assword|PASSWORD|[Ss]ecret|SECRET)[\"']?([ ]*[=:][ ]*)[\"']?[^ \"']+/\\1\\2<redacted>/g" \
		-e 's/(gh[pousr]_|github_pat_|sk-ant-)[A-Za-z0-9_-]+/<redacted>/g' \
		-e 's#([^A-Za-z0-9_+/=.-])[A-Za-z0-9_+=-][A-Za-z0-9_+/=-]{31,}#\1<redacted>#g' \
		-e 's/[A-Za-z0-9_+=-]{32,}/<redacted>/g' \
		-e 's/[0-9]{12,}/<number>/g' \
		-e 's/^ //'
}
"""


def bash(body, env=None):
    """Sources bridge-mac.sh, then runs `body`, in a fresh bash."""
    prog = f'source "{SCRIPT}" || exit 97\n{body}\n'
    e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"}
    e.update(env or {})
    return subprocess.run(
        ["/bin/bash", "-c", prog], capture_output=True, text=True, env=e, timeout=60
    )


class Sourced(unittest.TestCase):
    def test_sourcing_changes_nothing_and_returns_before_the_checks(self):
        # Sourced with none of the variables a run needs: a run would stop
        # ("set DERM_ROOT_MACOS_TEST=1", exit 2); sourced, it returns 0.
        p = bash('echo "after"')
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(p.stdout, "after\n")
        self.assertNotIn("DERM_ROOT_MACOS_TEST", p.stderr)

    def test_run_directly_it_still_refuses_without_its_switch(self):
        p = subprocess.run(
            ["/bin/bash", str(SCRIPT)],
            capture_output=True,
            text=True,
            env={"PATH": "/usr/bin:/bin"},
            timeout=60,
        )
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("set DERM_ROOT_MACOS_TEST=1", p.stderr)


class Notes(unittest.TestCase):
    """(a) install.sh's and the undo's tails reach the record as note lines,
    cut, with nothing token-like."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)

    def notes(self, label, text, n=None):
        f = self.d / "out"
        f.write_bytes(text.encode() if isinstance(text, str) else text)
        arg = f" {n}" if n is not None else ""
        p = bash(f'notes_of "{label}" "{f}"{arg}')
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def test_install_out_tail_becomes_note_lines_the_step_keeps(self):
        out = self.notes(
            "install",
            "== 3. system extensions (contract C4: one may answer DNS in front of pf)\n"
            "0 extension(s)\n"
            "== 4. the account derm-cim15, by derm's root copy\n"
            "   $ /usr/local/lib/derm/bin/derm agents macos-install --account cim15 --subscription CI\n"
            "derm agents: /usr/lib/cron/tabs/derm-cim15 could not be read: Operation not permitted (os error 1); "
            "so derm cannot tell whether derm-cim15 has a crontab\n"
            "install.sh: the root copy's 'agents macos-install' stopped (above); undo with: "
            "sudo /usr/local/lib/derm/agent-user/uninstall.sh --account cim15\n",
        )
        lines = out.splitlines()
        self.assertTrue(lines)
        # The step's own filter (steps/g2a-bridge line 303) keeps every one.
        keep = re.compile(r"^(  (pass|FAIL|note|LEFT): |== |bridge-mac: )")
        for line in lines:
            self.assertTrue(line.startswith("  note: install: "), line)
            self.assertRegex(line, keep)
        self.assertIn("Operation not permitted", out)
        self.assertIn("/usr/lib/cron/tabs/derm-cim15", out)
        self.assertIn("uninstall.sh --account cim15", out)
        self.assertIn("== 4. the account derm-cim15", out)

    def test_only_the_tail_and_each_line_cut(self):
        text = "".join(f"line {i} " + "x" * 600 + "\n" for i in range(40))
        lines = self.notes("install", text, 12).splitlines()
        self.assertEqual(len(lines), 12)
        self.assertTrue(lines[0].startswith("  note: install: line 28 "), lines[0])
        self.assertTrue(lines[-1].startswith("  note: install: line 39 "), lines[-1])
        for line in lines:
            self.assertLessEqual(len(line), 340, line)

    def test_the_default_is_twelve_lines(self):
        text = "".join(f"l{i}\n" for i in range(30))
        self.assertEqual(len(self.notes("install", text).splitlines()), 12)

    def test_nothing_token_like_reaches_the_record(self):
        text = (
            f"curl: Authorization: Bearer {GH_TOKEN}\n"
            f"token={PAT}\n"
            f"key {ANT} here\n"
            f"pf token {PF_TOKEN} kept\n"
            f"proxy http://derm:{URL_SECRET}@127.0.0.1:4711/ up\n"
            "password: hunter2hunter2\n"
            "a sha256 " + "a" * 64 + " read back\n"
        )
        out = self.notes("undo", text)
        for secret in (GH_TOKEN, PAT, ANT, PF_TOKEN, URL_SECRET, "hunter2hunter2", "a" * 64):
            self.assertNotIn(secret, out)
        # What is not a secret stays readable.
        self.assertIn("127.0.0.1:4711", out)
        self.assertIn("kept", out)
        self.assertEqual(len(out.splitlines()), 7)
        for line in out.splitlines():
            self.assertTrue(line.startswith("  note: undo: "), line)

    def test_review_l2_json_values_basic_auth_and_slashed_base64_are_redacted(self):
        # Fix round 3, review L2: a quote after the key, `Authorization:
        # Basic`, and base64 that `/` breaks into runs under 32 characters.
        b64 = "dGhpcyBpcyBhIHNlY3JldA/aGVsbG8gd29ybGQgdGhpcw/c29tZXRoaW5nZWxzZQ=="
        text = (
            '{"token":"abcd1234secretvalue"}\n'
            "{'password': 'pa55word99x'}\n"
            '"secret" = "s3cr3tvalue77"\n'
            "curl: Authorization: Basic dXNlcjpwYXNz\n"
            f"key {b64} end\n"
            "undo with: sudo /usr/local/lib/derm/agent-user/uninstall.sh --account cim15\n"
        )
        out = self.notes("install", text)
        for secret in (
            "abcd1234secretvalue",
            "pa55word99x",
            "s3cr3tvalue77",
            "dXNlcjpwYXNz",
            "dGhpcyBpcyBhIHNlY3JldA",
            "aGVsbG8gd29ybGQgdGhpcw",
            "c29tZXRoaW5nZWxzZQ",
        ):
            self.assertNotIn(secret, out)
        # A long absolute path is not a secret and stays readable.
        self.assertIn("sudo /usr/local/lib/derm/agent-user/uninstall.sh --account cim15", out)
        self.assertIn(" end", out)
        self.assertEqual(len(out.splitlines()), 6)

    def test_round4_l1_key_equals_path_and_long_relative_paths_stay_readable(self):
        # Fix round 4, review L1: the slashed-base64 rule ran through "=" and
        # "-", so `HOME=/abs/path`, `=/abs/path` and relative paths of 32 or
        # more characters were redacted. They are not secrets.
        text = (
            "env HOME=/private/var/lib/derm/agents/cim15 x\n"
            "=/usr/local/lib/derm/agent-user/uninstall.sh --account cim15\n"
            "packaging/macos/agent-user/install.sh: line 12: stop\n"
            "see crates/derm-agents/src/macos/root_cmd.rs:497 here\n"
            "DERM_LIB=/usr/local/lib/derm/agent-user/bin y\n"
        )
        out = self.notes("install", text)
        self.assertNotIn("<redacted>", out)
        self.assertIn("env HOME=/private/var/lib/derm/agents/cim15 x", out)
        self.assertIn("=/usr/local/lib/derm/agent-user/uninstall.sh --account cim15", out)
        self.assertIn("packaging/macos/agent-user/install.sh: line 12: stop", out)
        self.assertIn("see crates/derm-agents/src/macos/root_cmd.rs:497 here", out)
        self.assertIn("DERM_LIB=/usr/local/lib/derm/agent-user/bin y", out)
        self.assertEqual(len(out.splitlines()), 5)

    def test_round4_l1_slashed_base64_after_a_key_or_with_padding_is_still_redacted(self):
        # The narrower rule must still catch slashed base64 wherever it
        # stands: after `KEY=`, after a colon, in quotes, padded, at a line's
        # start, and with "+".
        b64 = "dGhpcyBpcyBhIHNlY3JldA/aGVsbG8gd29ybGQgdGhpcw/c29tZXRoaW5nZWxzZQ=="
        b64p = "Zm9vK2Jhcg+cXV4/YmF6cXV4eA/cXV1eHh4eXl5enp6MTIz/NDU2Nzg5MA="
        text = (
            f"AUTHKEY={b64} end\n"
            f"x: {b64p} end\n"
            f"'{b64}'\n"
            f"{b64}\n"
            f"cfg=\"{b64p}\" end\n"
        )
        out = self.notes("install", text)
        for piece in (
            "dGhpcyBpcyBhIHNlY3JldA",
            "aGVsbG8gd29ybGQgdGhpcw",
            "c29tZXRoaW5nZWxzZQ",
            "Zm9vK2Jhcg",
            "YmF6cXV4eA",
            "cXV1eHh4eXl5enp6MTIz",
            "NDU2Nzg5MA",
        ):
            self.assertNotIn(piece, out)
        self.assertIn("AUTHKEY=", out)
        self.assertEqual(out.count("<redacted>"), 5, out)
        self.assertEqual(len(out.splitlines()), 5)

    def test_round4_i5_a_quoted_value_with_a_space_is_redacted_whole(self):
        # Fix round 4, review I5: `password='abc def'` kept "def".
        text = (
            "password='alpha bravo charlie'\n"
            '{"token": "delta echo foxtrot"} done\n'
            "SECRET = 'golf hotel' kept\n"
        )
        out = self.notes("install", text)
        for word in ("alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"):
            self.assertNotIn(word, out)
        self.assertIn("done", out)
        self.assertIn("kept", out)
        self.assertEqual(len(out.splitlines()), 3)

    def scrub(self, text):
        """scrub alone, on `text`, by the script's own function."""
        f = self.d / "in"
        f.write_bytes(text.encode() if isinstance(text, str) else text)
        p = bash(f'scrub <"{f}"')
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def test_round5_f1_a_base64url_tail_after_32_letters_and_digits_goes_too(self):
        # Fix round 5, review F1: the slashed rule stopped at "-" or "_"
        # after 32 or more letters and digits, and what followed was left.
        run = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
        rng = random.Random(51)
        while True:  # a real 32-byte urlsafe key whose first 32 are alnum
            key = base64.urlsafe_b64encode(bytes(rng.getrandbits(8) for _ in range(32))).decode()
            if re.fullmatch(r"[A-Za-z0-9]{32}.*[-_].*", key):
                break
        text = (
            f"KEY={run}-tail_tail2\n"
            f"x: {run}-tail_tail2\n"
            f"{run}_tail-tail2 end\n"
            f"AUTHKEY={key}\n"
            f"x: {key}\n"
        )
        out = self.notes("install", text)
        self.assertNotIn("tail", out)
        for i in range(len(key) - 7):
            self.assertNotIn(key[i : i + 8], out)
        self.assertIn("AUTHKEY=", out)
        self.assertIn(" end", out)
        self.assertEqual(out.count("<redacted>"), 5, out)

    def test_round5_f2_key_equals_slash_base64_is_redacted_plain_paths_stay(self):
        # Fix round 5, review F2: KEY=/<base64> (1 standard base64 value in
        # 64 starts with "/", JPEG data with "/9j/") leaked whole in round 4.
        # The driver's choice: a "/"-run of 32 or more stays readable only
        # when every segment is a plain path word (at most one capital, at
        # its start; letters, digits, "-" and "_"; under 32), so a path like
        # HOME=/private/var/lib/derm/agents/cim15 stays and base64 does not.
        aws = "/K7MDENG/bPxRfiCYEXAMPLEKEYwJalrXUtnFEMI"
        jpeg = "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEx"
        long_seg = "/usr/local/" + "a" * 40 + "/bin"
        camel = "/Library/Developer/CommandLineTools/usr/bin"
        text = (
            f"AWS_SECRET_ACCESS_KEY={aws} end\n"
            f"AUTHKEY={jpeg}\n"
            f"CFG={jpeg} end\n"
            f"DIR={long_seg} end\n"
            f"TOOLS={camel} end\n"
            "env HOME=/private/var/lib/derm/agents/cim15 x\n"
            "DERM_STATE_DIR=/private/var/lib/derm/agents/cim15/state y\n"
            "/Users/runner/work/derm/derm/target/release/derm built\n"
        )
        out = self.notes("install", text)
        for piece in ("K7MDENG", "bPxRfiCYEXAMPLE", "4AAQSkZJRg", "2wBDAAgGBgcG", "a" * 32, "CommandLineTools"):
            self.assertNotIn(piece, out)
        self.assertIn("AWS_SECRET_ACCESS_KEY=<redacted> end", out)
        self.assertIn("DIR=<redacted> end", out)
        self.assertIn("TOOLS=<redacted> end", out)
        self.assertIn("env HOME=/private/var/lib/derm/agents/cim15 x", out)
        self.assertIn("DERM_STATE_DIR=/private/var/lib/derm/agents/cim15/state y", out)
        self.assertIn("/Users/runner/work/derm/derm/target/release/derm built", out)
        self.assertEqual(len(out.splitlines()), 8)

    def test_round5_f3_a_token_mixing_slash_dash_and_underscore_goes_whole(self):
        # Review F3: a token of A-Za-z0-9+/-_ leaked from the first "-"/"_".
        tok = "Ab3/dE_fG7-hIj/KlM_nO1-pQr/StU_vW9-xYz/AbC_dE5-fGh"
        rt = "1//0gLm3kQx7Yb2NcR9sT4vW-L9IrAbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMn_OpQrStUvWx"
        out = self.notes("install", f"x: {tok} end\nrefresh {rt}\n")
        for i in range(len(tok) - 7):
            self.assertNotIn(tok[i : i + 8], out)
        for i in range(len(rt) - 7):
            self.assertNotIn(rt[i : i + 8], out)
        self.assertIn(" end", out)

    def test_round5_f4_f5_escaped_quotes_auth_token_api_key_short_jwt_and_pass_option(self):
        # Review F4 and F5: each of these kept its secret in round 4.
        text = (
            'password="xray\\"yank zulu wolf" kept1\n'
            "Authorization: token abcdef0123456789abcdef\n"
            '"api_key": "AbCdEf0123456789xyzXYZ" kept2\n'
            "X-Api-Key: Zq81wqPLk2ns0aA9 kept3\n"
            "jwt eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.c2lnbmF0dXJlc2lnbmF0 kept4\n"
            "--pass 'a b c' --github-token=Zx9Yw8Vu7 kept5\n"
            "monkey=banana --keychain /Library/Keychains/System.keychain\n"
        )
        out = self.notes("install", text)
        for secret in (
            "xray", "yank", "zulu", "wolf",
            "abcdef0123456789abcdef",
            "AbCdEf0123456789xyzXYZ",
            "Zq81wqPLk2ns0aA9",
            "eyJhbGciOiJub25lIn0", "eyJzdWIiOiJ4In0", "c2lnbmF0dXJlc2lnbmF0",
            "a b c", "Zx9Yw8Vu7",
        ):
            self.assertNotIn(secret, out)
        for word in ("kept1", "kept2", "kept3", "kept4", "kept5"):
            self.assertIn(word, out)
        # Not a secret: a word that only ends in "key", and an option that
        # only starts with it.
        self.assertIn("monkey=banana --keychain /Library/Keychains/System.keychain", out)
        self.assertEqual(len(out.splitlines()), 7)

    def test_round5_scrub_alone_ignores_its_own_marks_in_the_input(self):
        # scrub marks long runs with \001 and \002 while it works. Stray ones
        # in its input (notes_of strips them first; scrub alone does not
        # rely on that) neither keep a secret nor reach the record.
        sec = "Qm9vYmFyQmF6UXV4/MTIzNDU2Nzg5MEFCQ0RFRg+aGlqa2xtbm9w"
        out = self.scrub(f"a \x01{sec}\x02 b\n\x02x: {sec}\x01\n\x01/usr/local/lib/derm/agent-user/bin\x02\n")
        for i in range(len(sec) - 7):
            self.assertNotIn(sec[i : i + 8], out)
        self.assertNotIn("\x01", out)
        self.assertNotIn("\x02", out)
        self.assertIn("/usr/local/lib/derm/agent-user/bin", out)

    def test_round5_fuzz_no_secret_round_3_redacted_leaks(self):
        # Fix round 5, the driver's rule: no secret that round 3 (505637ff)
        # redacted may leak. Fixed-seed random secrets in standard base64,
        # base64url, hex and a mixed A-Za-z0-9+/-_ alphabet, at five
        # lengths, in eight contexts, through round 3's scrub (kept below,
        # verbatim) and this one. A secret leaks when 12 or more of its
        # characters in a row survive (the reviewer's fuzz measure). Every
        # case round 3 kept closed must stay closed.
        rng = random.Random(20261219)
        mix = string.ascii_letters + string.digits + "+/-_"

        def gen(kind, n):
            b = bytes(rng.getrandbits(8) for _ in range(n))
            if kind == "b64":
                return base64.b64encode(b).decode()
            if kind == "b64url":
                return base64.urlsafe_b64encode(b).decode().rstrip("=")
            if kind == "hex":
                return b.hex()
            return "".join(rng.choice(mix) for _ in range(n * 4 // 3))

        contexts = ["KEY={}", "AUTHKEY={}", "x: {}", 'x: "{}"', "'{}'", "{}", "KEY=/{}", "--opt {}"]
        cases = []
        for kind in ("b64", "b64url", "hex", "mixed"):
            for ctx in contexts:
                for n in (24, 30, 33, 48, 64):
                    for _ in range(8):
                        s = gen(kind, n)
                        cases.append((kind, ctx, s, ctx.format(s)))
        text = "".join(c[3] + "\n" for c in cases)
        now = self.scrub(text).split("\n")
        e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"}
        r3 = subprocess.run(
            ["/bin/bash", "-c", ROUND3_SCRUB + "\nscrub"],
            input=text, capture_output=True, text=True, env=e, timeout=60,
        )
        self.assertEqual(r3.returncode, 0, r3.stderr)
        then = r3.stdout.split("\n")
        self.assertEqual(len(now), len(cases) + 1)
        self.assertEqual(len(then), len(cases) + 1)

        def leaked(s, o):
            return any(s[i : i + 12] in o for i in range(len(s) - 11))

        worse = []
        for i, (kind, ctx, s, line) in enumerate(cases):
            if leaked(s, now[i]) and not leaked(s, then[i]):
                worse.append(f"{kind} {ctx!r}: {line!r} -> {now[i]!r}")
        self.assertEqual(worse, [], f"{len(worse)} of {len(cases)} leak now but not in round 3:\n" + "\n".join(worse[:10]))

    def test_round6_b1_a_secret_right_before_a_path_is_redacted(self):
        # Fix round 6, review B1: round 5 took any identifier of up to 31
        # characters before "=" as a key name, so a padded base64 value or a
        # short token sitting right before "=/path" or "/path" leaked whole
        # (round 3 redacted each). The review's inputs, verbatim.
        cases = [
            ("x: {}/a/b", "Jhin9D75P2TC4kAPYWj561ioZQI="),
            ("{}/usr/local/bin", "OQoYLF8ImtBm1yzKfmwTvjFQRg=="),
            ("{}=/usr/local/lib", "d1284d07db03c8533ff0"),
            ("x: {}/var/db/x", "AbCdEfGhIjKlMnOpQrStUv=="),
        ]
        out = self.scrub("".join(c.format(s) + "\n" for c, s in cases))
        for _, s in cases:
            core = s.rstrip("=")
            for i in range(len(core) - 7):
                self.assertNotIn(core[i : i + 8], out, s)
        self.assertEqual(len(out.splitlines()), 4, out)

    def test_round6_b1_an_all_caps_token_before_eq_path_is_redacted_keys_stay(self):
        # The review's residual: an all-caps token of 31 characters or fewer
        # right before "=/path" (uppercase hex, base32) still passed as a
        # key name. A key name the record needs is words of capitals joined
        # by "_", a word holding at most 3 digits in a row, no digit before
        # a capital inside one word, and no word over 16 characters; any
        # other "KEY" before "=" in a marked run takes the run whole.
        hex_up = "D1284D07DB03C8533FF0"
        b32 = "MZXW6YTBOI2GK3TJNZXXEZLG"
        hex_up24 = "7F3A9C0D1E2B4F5A6C7D8E9F"
        up_alnum = "QWERTYUIOPASDFGHJKLZXCV1"
        text = (
            f"{hex_up}=/usr/local/lib\n"
            f"{b32}=/usr/local/lib\n"
            f"{hex_up24}=/x/y/z/w\n"
            f"{up_alnum}=/usr/local/lib\n"
            "env HOME=/private/var/lib/derm/agents/cim15 x\n"
            "DERM_STATE_DIR=/private/var/lib/derm/agents/cim15/state y\n"
            "X509_CERT_FILE=/private/etc/ssl/cert.pem\n"
            "DYLD_FALLBACK_LIBRARY_PATH=/usr/local/lib/derm\n"
        )
        out = self.scrub(text)
        for s in (hex_up, b32, hex_up24, up_alnum):
            for i in range(len(s) - 7):
                self.assertNotIn(s[i : i + 8], out, s)
        self.assertIn("env HOME=/private/var/lib/derm/agents/cim15 x", out)
        self.assertIn("DERM_STATE_DIR=/private/var/lib/derm/agents/cim15/state y", out)
        self.assertIn("X509_CERT_FILE=/private/etc/ssl/cert.pem", out)
        self.assertIn("DYLD_FALLBACK_LIBRARY_PATH=/usr/local/lib/derm", out)
        self.assertEqual(len(out.splitlines()), 8, out)

    def test_round6_accepted_residuals_are_pinned(self):
        # Accepted, in writing, and pinned here so a change shows:
        # (1) Residual of B1: a token shaped like an env-var name (capitals,
        #     at most 3 digits in a row, no digit before a capital in one
        #     "_"-word, every word 16 or fewer) right before "=/path" stays
        #     readable; it cannot be told from HOME= or DERM_STATE_DIR=.
        #     Rate, fixed seed: 16-char base32 tokens before
        #     "=/usr/local/lib/derm/agents" leak about 5% (all-letters ones),
        #     uppercase hex of 16 never; round 3 redacted every one.
        # (2) Review B2 (accepted by the driver): a secret shaped like a
        #     plain path (lowercase, digits, "-", "_", at most a leading
        #     capital, each "/"-word under 32) stays readable, e.g.
        #     HOME=/private/var/<lowercase hex of 31 or fewer>/x. Round 3
        #     redacted these only because it redacted every 32+ path.
        rng = random.Random(606)
        b32 = [base64.b32encode(bytes(rng.getrandbits(8) for _ in range(10))).decode() for _ in range(2000)]
        hexu = [bytes(rng.getrandbits(8) for _ in range(8)).hex().upper() for _ in range(2000)]
        out = self.scrub("".join(s + "=/usr/local/lib/derm/agents\n" for s in b32 + hexu)).split("\n")
        kept_b32 = sum(1 for s, o in zip(b32, out) if s[:8] in o)
        kept_hex = sum(1 for s, o in zip(hexu, out[2000:]) if s[:8] in o)
        self.assertEqual(kept_hex, 0)
        self.assertLessEqual(kept_b32, 2000 * 7 // 100, kept_b32)
        for s, o in zip(b32, out):
            if s[:8] in o:
                self.assertRegex(s, r"^[A-Z]+[2-7]{0,3}$")
        hx = "4e4f0d49668bc8516b44"
        self.assertIn(f"HOME=/private/var/{hx}/x", self.scrub(f"HOME=/private/var/{hx}/x\n"))

    def test_round6_fuzz_next_to_a_path_no_secret_round_3_redacted_leaks(self):
        # Fix round 6: the reviewer's 19 secret kinds, 9 lengths and 51
        # contexts (with "next to a path": before "=/", before "/", after
        # "/"), every kind in every context at a fixed seed, through round
        # 3's scrub and this one. A secret leaks when 12 of its characters
        # in a row survive (8 under 24). Every case this round leaks must
        # leak in round 3 too, except the two accepted residuals pinned
        # above: a plain-path-shaped secret (B2) and an env-var-shaped
        # all-caps token of 16 or fewer before "=/".
        rng = random.Random(20261220)
        low, up, dig = string.ascii_lowercase, string.ascii_uppercase, string.digits
        alnum = string.ascii_letters + dig

        def rb(n):
            return bytes(rng.getrandbits(8) for _ in range(n))

        def pick(al, n):
            return "".join(rng.choice(al) for _ in range(n))

        def gen(kind, n):
            if kind == "b64": return base64.b64encode(rb(n)).decode()
            if kind == "b64np": return base64.b64encode(rb(n)).decode().rstrip("=")
            if kind == "b64url": return base64.urlsafe_b64encode(rb(n)).decode().rstrip("=")
            if kind == "b64urlpad": return base64.urlsafe_b64encode(rb(n)).decode()
            if kind == "hex": return rb(n).hex()
            if kind == "HEX": return rb(n).hex().upper()
            if kind == "b32": return base64.b32encode(rb(n)).decode()
            if kind == "b32low": return base64.b32encode(rb(n)).decode().rstrip("=").lower()
            if kind == "lowalnum": return pick(low + dig, n * 4 // 3)
            if kind == "alnum": return pick(alnum, n * 4 // 3)
            if kind == "mixed": return pick(alnum + "+/-_", n * 4 // 3)
            if kind == "uuid": return "-".join(rb(k).hex() for k in (4, 2, 2, 2, 6))
            if kind == "aws": return "AKIA" + pick(up + dig, 16) + "/" + base64.b64encode(rb(30)).decode()
            if kind == "slack": return "xoxb-" + pick(dig, 12) + "-" + pick(dig, 13) + "-" + pick(alnum, 24)
            if kind == "stripe": return "sk_live_" + pick(alnum, 24 + n % 76)
            if kind == "gapi": return "AIza" + pick(alnum + "-_", 35)
            if kind == "lowslash": return "/".join(pick(low + dig, rng.randint(20, 31)) for _ in range(max(2, n // 16)))
            if kind == "capslash": return "/".join(pick(up, 1) + pick(low + dig, rng.randint(10, 30)) for _ in range(max(2, n // 16)))
            return base64.b64encode(rb(rng.choice([16, 19, 20, 22]))).decode()  # b64pad_slash

        kinds = ["b64", "b64np", "b64url", "b64urlpad", "hex", "HEX", "b32", "b32low", "lowalnum", "alnum",
                 "mixed", "uuid", "aws", "slack", "stripe", "gapi", "lowslash", "capslash", "b64pad_slash"]
        contexts = [
            "{}", "KEY={}", "AUTHKEY={}", "x: {}", 'x: "{}"', "'{}'", "--opt {}", "KEY=/{}",
            "{}/usr/local/bin", "/usr/local/{}", "/usr/{}/bin", "HOME=/private/var/{}/x", "{}=/x",
            "{}=/usr/local/lib", "x: {}/a/b", "{}/", "KEY={}/var/db", "x: {}/var/db/x",
            "PATH=/usr/bin:{}", "{}.plist", "com.derm.{}", "x.{}", "({})", "[{}]", "{},", "<{}>", "{};",
            "\u00e9{}", "\u2192 {}", "\u00fc/{}", "{}\u00e9", "\t{}", "{}\r", "\x01{}\x02", "\x02{}\x01", "{}\x01x",
            "A" * 250 + " {}", "q" * 290 + " {}", "{}" + " pad" * 2000, "https://h.example.com/a/{}",
            "url=https://x/{}", "Authorization: Token {}", "api-key: {}", "X-API-KEY={}", "client_secret: {}",
            "--password {}", "env -i FOO={} sh", '{{"token":"{}"}}', "{}\\", '\\"{}\\"', 'x="a\\"{}"',
            "#{}", "@{}", "%{}", "~/{}",
        ]
        cases = []
        for kind in kinds:
            for ctx in contexts:
                for n in (10, 16, 20, 24, 30, 33, 48, 64, 128) * 3:
                    s = gen(kind, n)
                    cases.append((kind, ctx, s, ctx.replace("{{", "{").replace("}}", "}").replace("{}", s, 1)))
        text = "".join(c[3].replace("\n", " ") + "\n" for c in cases)
        now = self.scrub(text).split("\n")
        e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"}
        r3 = subprocess.run(
            ["/bin/bash", "-c", ROUND3_SCRUB + "\nscrub"],
            input=text.encode(), capture_output=True, env=e, timeout=60,
        )
        self.assertEqual(r3.returncode, 0, r3.stderr)
        then = r3.stdout.decode("utf-8", "replace").split("\n")
        self.assertEqual(len(now), len(cases) + 1)
        self.assertEqual(len(then), len(cases) + 1)

        def leaked(s, o):
            k = 12 if len(s) >= 24 else 8
            return any(s[i : i + k] in o for i in range(len(s) - k + 1))

        plain = re.compile(r"[A-Z]?[a-z0-9_-]{0,30}")
        envname = re.compile(r"[A-Z_][A-Z0-9_]{0,15}")
        notname = re.compile(r"[0-9][A-Z0-9]*[A-Z]|[0-9]{4}|[A-Z0-9]{17}")
        worse, accepted = [], 0
        for i, (kind, ctx, s, line) in enumerate(cases):
            if leaked(s, now[i]) and not leaked(s, then[i]):
                if all(plain.fullmatch(w) for w in s.split("/")) or (
                    "{}=/" in ctx and envname.fullmatch(s) and not notname.search(s)
                ):
                    accepted += 1
                    continue
                worse.append(f"{kind} {ctx!r}: {line[:120]!r} -> {now[i][:160]!r}")
        self.assertEqual(worse, [], f"{len(worse)} of {len(cases)} leak now but not in round 3 ({accepted} accepted):\n" + "\n".join(worse[:12]))

    def test_control_characters_go(self):
        out = self.notes("install", b"a\x1b[31mred\x07\x00b\r\nnext\n")
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)
        self.assertNotIn("\r", out)
        self.assertIn("  note: install: a[31mredb\n", out)
        self.assertIn("  note: install: next\n", out)

    def test_an_empty_or_missing_output_says_so(self):
        self.assertEqual(self.notes("install", ""), "  note: install: (no output)\n")
        p = bash(f'notes_of install "{self.d}/none"')
        self.assertEqual(p.stdout, "  note: install: (no output)\n")


# The stand-ins every clean-up test uses: `id` answers for the accounts as
# the test says, pkill does nothing, and derm's undo is a fake that logs its
# arguments and answers as derm's does with no registry.
STUBS = r"""
id() {
	case "$1" in
		-A) printf 'auid=%s\nmask.success=0x00000000\nasid=100004\ntermid_addr.port=0x0000c350\ntermid_addr.addr[0]=0x0a000001\nflags=0x6000\n' "$T_AUID"; return 0 ;;
		-u) [ "$2" = "$P" ] && { echo "$T_PUID"; return 0; }; return 1 ;;
	esac
	case " $T_ACCOUNTS " in *" $1 "*) echo "uid=601($1)"; return 0 ;; esac
	return 1
}
pkill() { echo "pkill $*" >>"$T_LOG"; }
"""

UNDO = """#!/bin/sh
echo "undo $*" >>"{log}"
echo "== 0. this copy and derm's root copy, with the root helper, against /private/etc/derm/install.sha256"
echo "== 1. the account derm-$2, and with the last account derm's root files, by derm's root copy"
echo "derm agents: no registry at /private/etc/derm/agents.json: derm knows no account to remove"
echo "uninstall.sh: the root copy's 'agents macos-uninstall' did not finish (above); run this again" >&2
exit {code}
"""


class Cleanup(unittest.TestCase):
    """(b) the EXIT trap runs derm's own undo after an install was tried,
    whether or not the account exists, and records why it stopped."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        self.lib = self.d / "lib"
        (self.lib / "agent-user").mkdir(parents=True)
        self.log = self.d / "log"
        self.log.write_text("")
        self.s = self.d / "s"
        self.s.mkdir()
        self.glog = self.d / "glog"
        self.glog.write_text("")

    def undo(self, code=1):
        u = self.lib / "agent-user/uninstall.sh"
        u.write_text(UNDO.format(log=self.log, code=code))
        u.chmod(0o755)

    def cleanup(self, tried_a, tried_b, accounts="", daemon="", gate="yes", extra=""):
        # Fix round 3 (review L1): the clean-up runs derm's undo only when
        # /usr/local, /usr/local/lib, $LIB, $LIB/agent-user and the program
        # are each root's alone (root_alone). This folder is the test's, not
        # root's, so these tests answer for root_alone with a stand-in that
        # logs what it was asked (gate="yes" or "no"); gate="" keeps the
        # script's own check.
        stub = ""
        if gate:
            stub = 'root_alone() { echo "root_alone $*" >>"$T_GLOG"; [ "$T_GATE" = yes ] || { echo "$1 is not root\'s (owner uid 501)"; return 1; }; }\n'
        body = (
            STUBS
            + stub
            + f'LIB="{self.lib}" SLUG=cim15 A=derm-cim15 P=derm-runner S="{self.s}"\n'
            + f'SWITCH="{self.d}/switch" DAEMON="{daemon}"\n'
            + f"TRIED_A={tried_a} TRIED_B={tried_b}\n"
            + extra
            + "cleanup\n"
        )
        p = bash(
            body,
            {
                "T_LOG": str(self.log),
                "T_ACCOUNTS": accounts,
                "T_AUID": "502",
                "T_PUID": "502",
                "T_GLOG": str(self.glog),
                "T_GATE": gate,
            },
        )
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout, self.log.read_text()

    def test_a_tried_install_whose_account_is_not_there_still_gets_derms_undo(self):
        self.undo(code=1)
        out, log = self.cleanup(tried_a=1, tried_b=0)
        self.assertEqual(log, "undo --account cim15 --yes\n")
        self.assertIn("  LEFT: the undo failed\n", out)
        # Why, in the record: derm's undo's own words, as notes.
        self.assertIn("  note: the undo: derm agents: no registry at /private/etc/derm/agents.json", out)
        self.assertIn("  note: the undo: uninstall.sh: the root copy's 'agents macos-uninstall' did not finish", out)
        self.assertIn(f"  LEFT: {self.lib}\n", out)
        self.assertFalse(self.s.exists())

    def test_both_tried_both_undone_second_account_first(self):
        self.undo(code=0)
        out, log = self.cleanup(tried_a=1, tried_b=1)
        self.assertEqual(log, "undo --account cim15b --yes\nundo --account cim15 --yes\n")
        self.assertNotIn("failed", out)

    def test_nothing_tried_and_no_account_runs_no_undo(self):
        # The refusal checks' exits, before any install: nothing of derm's
        # to undo, and no undo note.
        self.undo(code=1)
        out, log = self.cleanup(tried_a=0, tried_b=0)
        self.assertEqual(log, "")
        self.assertNotIn("undo", out)

    def test_an_account_that_is_there_is_undone_as_before(self):
        self.undo(code=0)
        out, log = self.cleanup(tried_a=0, tried_b=0, accounts="derm-cim15 derm-cim15b")
        self.assertEqual(log, "undo --account cim15b --yes\nundo --account cim15 --yes\n")

    def test_no_undo_program_means_no_undo_and_no_failure_claimed(self):
        out, log = self.cleanup(tried_a=1, tried_b=1)
        self.assertEqual(log, "")
        self.assertNotIn("undo failed", out)

    def test_the_words_of_an_undo_that_macos_refused_are_whole_in_the_record(self):
        """G2a line 2's undo keeps itself for a second run and gives the command:
        the step's reader has no other place to read it (uninstall.sh; root_cmd.rs)."""
        said = [
            "derm agents: /usr/lib/cron/cron.deny may still name derm-cim15: /usr/lib/cron/cron.deny.derm-tmp: Operation not permitted (os error 1)",
            "derm agents: /usr/lib/cron/at.deny may still name derm-cim15: /usr/lib/cron/at.deny.derm-tmp: Operation not permitted (os error 1)",
            'derm agents: "Operation not permitted" to root is macOS refusing: the file is locked (ls -lO shows uchg or schg; sudo chflags nouchg,noschg <file> takes it off), or this terminal has no Full Disk Access (System Settings, Privacy & Security)',
            "derm agents: 2 step(s) failed; derm-cim15 stays in the registry, and derm's root copy stays for the next run. Once what is named above is mended, this finishes: sudo /usr/local/lib/derm/agent-user/uninstall.sh --account cim15",
            "uninstall.sh: the root copy's 'agents macos-uninstall' did not finish (above)",
            "uninstall.sh: derm's root copy and its records are there, so once that is mended this finishes: sudo /usr/local/lib/derm/agent-user/uninstall.sh --account cim15",
        ]
        self.undo()
        u = self.lib / "agent-user/uninstall.sh"
        u.write_text("#!/bin/sh\ncat <<'EOF'\n%s\nEOF\nexit 1\n" % "\n".join(said))
        out, _ = self.cleanup(tried_a=1, tried_b=0)
        self.assertIn("  LEFT: the undo failed\n" + "".join(f"  note: the undo: {x}\n" for x in said), out)

    def test_the_second_accounts_undo_failing_is_said_apart(self):
        self.undo(code=1)
        out, _ = self.cleanup(tried_a=0, tried_b=1)
        self.assertIn("  LEFT: the second account's undo failed\n", out)
        self.assertIn("  note: the second account's undo: derm agents: no registry", out)


    # Fix round 3, review L1: the undo runs as root, so the clean-up first
    # checks that nobody but root could have put it there.
    def test_review_l1_the_undo_runs_only_when_root_alone_passes_for_all_five(self):
        self.undo(code=0)
        out, log = self.cleanup(tried_a=1, tried_b=1)
        u = f"{self.lib}/agent-user"
        self.assertEqual(
            self.glog.read_text(),
            f"root_alone /usr/local /usr/local/lib {self.lib} {u} {u}/uninstall.sh\n",
        )
        self.assertEqual(log, "undo --account cim15b --yes\nundo --account cim15 --yes\n")

    def test_review_l1_a_folder_or_program_not_roots_alone_means_no_undo_and_a_left_line(self):
        self.undo(code=0)
        out, log = self.cleanup(tried_a=1, tried_b=1, gate="no")
        self.assertEqual(log, "")
        self.assertIn("  LEFT: derm's undo was not run: /usr/local is not root's (owner uid 501)\n", out)
        self.assertIn(f"  LEFT: {self.lib}\n", out)

    def test_review_l1_a_planted_stand_in_not_roots_is_not_run_by_the_real_check(self):
        # The script's own root_alone, no stand-in for it: the program here
        # is not root's (as root, it is given to uid 65534; as anyone else,
        # it is theirs), so the clean-up must not run it.
        self.undo(code=0)
        prog = self.lib / "agent-user/uninstall.sh"
        if os.geteuid() == 0:
            os.chown(prog, 65534, 65534)
        out, log = self.cleanup(tried_a=1, tried_b=0, gate="")
        self.assertEqual(log, "")
        self.assertIn("  LEFT: derm's undo was not run: ", out)
        self.assertNotIn("failed", out)

    def test_review_l1_nothing_to_undo_asks_nothing(self):
        self.undo(code=0)
        out, log = self.cleanup(tried_a=0, tried_b=0)
        self.assertEqual(self.glog.read_text(), "")
        self.assertNotIn("LEFT: derm's undo", out)

    def test_review_l3_the_link_goes_only_when_it_names_this_runs_folder(self):
        ln = self.d / "derm-m15"
        os.symlink(self.s, ln)
        out, _ = self.cleanup(tried_a=0, tried_b=0, extra=f'SL="{ln}"\n')
        self.assertFalse(os.path.lexists(ln))
        self.assertFalse(self.s.exists())
        other = self.d / "elsewhere"
        other.mkdir()
        self.s.mkdir()
        os.symlink(other, ln)
        out, _ = self.cleanup(tried_a=0, tried_b=0, extra=f'SL="{ln}"\n')
        self.assertTrue(os.path.islink(ln))
        self.assertIn(f"  LEFT: {ln}\n", out)

    def test_review_l3_no_folder_yet_removes_nothing(self):
        # The trap is set before mktemp: S is still empty.
        p = bash(STUBS + f'LIB="{self.lib}" SLUG=cim15 A=derm-cim15 P=derm-runner S="" SL=""\n'
                 + f'SWITCH="{self.d}/switch" DAEMON="" TRIED_A=0 TRIED_B=0\ncd "{self.d}" && cleanup\n',
                 {"T_LOG": str(self.log), "T_ACCOUNTS": ""})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertTrue(self.s.exists())
        self.assertTrue(self.lib.exists())


class RootAlone(unittest.TestCase):
    """Fix round 3, review L1: root_alone, the clean-up's own check, as
    install.sh's check_one: there, not a link, a folder or a regular file,
    uid 0, no group or world write bit."""

    def run_it(self, *paths):
        p = bash("root_alone " + " ".join(f'"{x}"' for x in paths))
        return p.returncode, p.stdout + p.stderr

    def test_root_folders_and_a_root_program_pass(self):
        # Not /usr/bin/env: a link on Ubuntu 26.04, whose coreutils are uutils'
        # (package coreutils-from-uutils), and root_alone refuses links.
        code, out = self.run_it("/usr", "/usr/bin", "/bin/bash")
        self.assertEqual(code, 0, out)

    def test_what_is_not_roots_alone_is_refused_and_named(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "prog"
            f.write_text("#!/bin/sh\n")
            f.chmod(0o755)
            if os.geteuid() == 0:
                os.chown(f, 65534, 65534)
            code, out = self.run_it("/usr", str(f))
            self.assertNotEqual(code, 0)
            self.assertIn(f"{f} is not root's", out)
            ln = Path(d) / "link"
            os.symlink("/usr/bin/env", ln)
            code, out = self.run_it(str(ln))
            self.assertNotEqual(code, 0)
            self.assertIn(f"{ln} is a link", out)
            code, out = self.run_it(f"{d}/none")
            self.assertNotEqual(code, 0)
            self.assertIn(f"{d}/none", out)

    def test_a_group_or_world_writable_one_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            for mode in (0o775, 0o757, 0o1777):
                g = Path(d) / f"w{mode:o}"
                g.mkdir()
                g.chmod(mode)
                code, out = self.run_it(str(g))
                self.assertNotEqual(code, 0, out)
                # As root the folder is root's, so the mode is the reason.
                if os.geteuid() == 0:
                    self.assertIn(f"{g} is group or world writable", out)


class GateRecords(unittest.TestCase):
    """The bridge round's "one gate record for <call>" (this script's and
    root-macos-chat.sh's), on records of the daemon's own shape."""

    def judged(self, script, *records):
        text = (HERE / script).read_text(encoding="utf-8")
        loop = re.search(r"(?ms)^for id in toolu_ci_a toolu_ci_d toolu_ci_n; do\n.*?^done$", text).group(0)
        ids = ("toolu_ci_a", "toolu_ci_d", "toolu_ci_n")
        tail = "\n".join(['{"ok":true}'] + [json.dumps(x) for x in [*(record(i, "bash", "allow", "x") for i in ids[1:]), *records]])
        p = subprocess.run(["/bin/bash", "-u", "-c", 'ok() { echo "ok $*"; }; bad() { echo "BAD $*"; }\nTAIL="$(cat)"\n' + loop],
                           input=tail, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.stderr, "")
        self.assertIn("ok one gate record for toolu_ci_d (test 6)\nok one gate record for toolu_ci_n (test 6)\n", p.stdout)
        return p.stdout.splitlines()[0]

    def test_only_the_gates_own_record_counts(self):
        good = record("toolu_ci_a", "bash", "allow", "x")
        forged = record("toolu_ci_a", "bash", "allow", "x")
        forged["event"]["source"] = "otel"
        # The post hook's record of the same call, with the same call id
        # (derm-cli's hook/claude_format/mod.rs, tool_call_event).
        ran = record("toolu_ci_a", "bash", "allow", "x")
        ran["event"]["kind"] = "tool.call"
        for script in ("bridge-mac.sh", "root-macos-chat.sh"):
            with self.subTest(script):
                right = "ok one gate record for toolu_ci_a (test 6)"
                self.assertEqual(self.judged(script, good), right)
                self.assertEqual(self.judged(script, good, otel("toolu_ci_a"), card("toolu_ci_a"), ran), right)
                for records, sources in (((forged,), "otel"), ((ran,), "none"), ((), "none"), ((good, good), "adapter adapter"), ((good, forged), "adapter otel"),
                                         ((otel("toolu_ci_a"),), "none"), ((card("toolu_ci_a"),), "none")):
                    self.assertIn("BAD toolu_ci_a: not one gate record (source adapter) but: %s; " % sources, self.judged(script, *records))


class AfterUndo(unittest.TestCase):
    """G2a line 2: what the last account's undo must have taken out, asked once
    it has ended (undo_took_all)."""

    OK = "the undo took the accounts' cron and at lines and derm's SSH file out (line 2)"

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(os.path.realpath(t.name))
        self.cron, self.at, self.ssh = self.d / "cron.deny", self.d / "at.deny", self.d / "100-derm.conf"

    def asked(self, cron="Guest\n", at=""):
        for f, text in ((self.cron, cron), (self.at, at)):
            f.unlink(missing_ok=True)
            if text is not None:
                f.write_text(text)
        return self.ask()

    def ask(self):
        p = bash(f'A=derm-cim15 CRON="{self.d}" SSHD="{self.ssh}" PASSED=0 FAILED=0\nundo_took_all\necho "$PASSED $FAILED"\n')
        self.assertEqual((p.returncode, p.stderr), (0, ""), p.stdout)
        return p.stdout

    def test_nothing_of_the_accounts_is_a_pass(self):
        for cron, at in (("Guest\n", ""), (None, None), ("", ""), ("derm-cim15x\nxderm-cim15\n#derm-cim15\nderm-cim1\nderm-cim15 b\n", "derm-cim15bb\n")):
            with self.subTest(cron=cron, at=at):
                self.assertEqual(self.asked(cron, at), f"  pass: {self.OK}\n1 0\n")

    def test_each_thing_that_is_left_is_a_fail_and_named(self):
        def fail(*left):
            return "  FAIL: after the undo derm's own is left in or at: " + " ".join(map(str, left)) + "\n0 1\n"
        for name in ("derm-cim15", "derm-cim15b"):
            with self.subTest(name):
                self.assertEqual(self.asked(cron=f"Guest\n{name}\n"), fail(self.cron))
                self.assertEqual(self.asked(at=f"{name}\nx\n"), fail(self.at))
        self.ssh.write_text("DenyGroups derm-agents\n")
        self.assertEqual(self.asked(), fail(self.ssh))
        self.assertEqual(self.asked("derm-cim15\n", "derm-cim15b\n"), fail(self.cron, self.at, self.ssh))
        self.ssh.unlink()
        self.ssh.symlink_to(self.d / "none")
        self.assertEqual(self.asked(), fail(self.ssh))

    @unittest.skipIf(os.geteuid() == 0, "root reads any file")
    def test_a_file_it_cannot_read_is_no_pass(self):
        self.asked()
        self.at.chmod(0)
        self.assertEqual(self.ask(), f"  FAIL: after the undo derm's own is left in or at: {self.at} (not read)\n0 1\n")
        # Nor is one that it may not even look up.
        self.d.chmod(0)
        self.addCleanup(self.d.chmod, 0o700)
        self.assertEqual(self.ask(), f"  FAIL: after the undo derm's own is left in or at: {self.cron} (not read) {self.at} (not read) {self.ssh}\n0 1\n")
        self.d.chmod(0o700)

    def test_it_is_asked_once_after_both_undos(self):
        t = SCRIPT.read_text()
        self.assertEqual(len(re.findall(r"(?m)^undo_took_all$", t)), 1)
        body = t[t.index("trap cleanup EXIT"):]
        at = [body.index(x) for x in ('--account "${SLUG}b" --yes >"$S/undo-b.out"', '--account "$SLUG" --yes >"$S/undo.out"', "\nundo_took_all\n", "\ncounts\n")]
        self.assertEqual(at, sorted(at))


class Before(unittest.TestCase):
    """What the record says before the first real install: the two things
    derm's root copy refuses on before any change that a run over SSH can
    differ in (fix 2 triage, causes 1 and 2), read only."""

    def test_audit_user_and_cron_reads_are_noted_without_the_terminal_address(self):
        with tempfile.TemporaryDirectory() as d:
            body = (
                STUBS
                + "P=derm-runner A=derm-cim15\n"
                + f'CRON="{d}/cron"\n'
                + 'mkdir -p "$CRON/jobs"\n'
                + f'SUDOERS_D="{d}/sudoers.d"\n'
                + 'mkdir -p "$SUDOERS_D" && : >"$SUDOERS_D/derm-runner" && : >"$SUDOERS_D/derm-derm-runner.derm-new" && : >"$SUDOERS_D/other"\n'
                + "before_install\n"
            )
            p = bash(body, {"T_AUID": "4294967295", "T_PUID": "502", "T_LOG": f"{d}/log", "T_ACCOUNTS": ""})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        out = p.stdout
        self.assertIn("  note: before the install: the audit user id here is 4294967295; derm-runner is uid 502", out)
        self.assertIn("  note: before the install: lstat ", out)
        self.assertIn("tabs/derm-cim15: No such file or directory", out)
        self.assertIn("  note: before the install: read ", out)
        # Cause 1 of the triage (root_cmd.rs other_rules): a derm-* file in
        # sudoers.d that is not derm-<person> refuses the install; names only.
        self.assertIn(
            "  note: before the install: derm-* files in sudoers.d: derm-derm-runner.derm-new derm-runner "
            "(derm's root copy refuses an install while one is there that is not derm-derm-runner)",
            out,
        )
        self.assertNotIn(" other", out)
        self.assertNotIn("0x0a000001", out)
        self.assertNotIn("termid", out)
        for line in out.splitlines():
            self.assertTrue(line.startswith("  note: before the install: "), line)


class Wiring(unittest.TestCase):
    """The run's own lines use the helpers (read from the script's text)."""

    def setUp(self):
        self.text = SCRIPT.read_text()

    def test_every_install_and_undo_output_goes_through_notes_of(self):
        for label, out in (
            ("install", "install.out"),
            ("the second account's install", "install-b.out"),
            ("the second account's undo", "undo-b.out"),
            ("the undo", "undo.out"),
        ):
            self.assertRegex(self.text, re.escape(f'notes_of "{label}" "$S/{out}"'))
        # No bare tail of an output: the step would drop it.
        self.assertNotRegex(self.text, r'(?m)^[^#]*\btail -[0-9]+ "\$S/(install|undo)')

    def test_each_install_is_marked_tried_before_it_runs_and_untried_after_its_undo(self):
        t = self.text
        self.assertLess(t.index("TRIED_A=1"), t.index('sh "$PKG/install.sh" --account "$SLUG" --subscription CI --derm "$DERM_CI_DERM" ${HCARGS'))
        self.assertLess(t.index("TRIED_B=1"), t.index('sh "$PKG/install.sh" --account "${SLUG}b"'))
        self.assertRegex(t, r'uninstall\.sh" --account "\$\{SLUG\}b" --yes >"\$S/undo-b\.out" 2>&1 && TRIED_B=0')
        self.assertRegex(t, r'uninstall\.sh" --account "\$SLUG" --yes >"\$S/undo\.out" 2>&1 && TRIED_A=0')

    def test_review_l3_the_work_folder_is_mktemps_not_a_fixed_name(self):
        t = self.text
        # No fixed $S under /private/tmp that another local user could make first.
        self.assertEqual(re.findall(r"(?m)^[^#\n]*\bS=/private/tmp/derm-m15\b.*$", t), [])
        self.assertEqual(
            len(re.findall(r'(?m)^S="\$\(/usr/bin/mktemp -d /private/tmp/derm-m15\.XXXXXX\)"', t)), 1
        )
        # The stand-in's fixed name is only a link root makes to it, by one
        # symlink(2) that fails if anything is there, after the trap is set.
        self.assertLess(t.index("trap cleanup EXIT"), t.index('S="$(/usr/bin/mktemp -d'))
        self.assertLess(t.index('S="$(/usr/bin/mktemp -d'), t.index("symlink($ARGV[0], $ARGV[1])"))
        self.assertEqual(len(re.findall(r"(?m)^SL=/private/tmp/derm-m15$", t)), 1)

    def test_round4_i4_the_macos_helpers_step_shows_which_tools_it_used(self):
        # Fix round 4, review I4: the log must show where sed, tr, head and
        # cut resolve from, and that sed is not GNU's (BSD sed has no
        # --version, so that line errors there; `|| true` keeps the step on).
        ci = (HERE.parents[2] / ".github" / "workflows" / "ci.yml").read_text()
        m = re.search(
            r"(?ms)^      - name: bridge-mac\.sh's helpers on macOS \(bash 3\.2, BSD tools\)\n(.*?)(?=^      - |^  [A-Za-z#])",
            ci,
        )
        self.assertIsNotNone(m)
        step = m.group(1)
        run = step[step.index("run: |"):]
        self.assertIn("command -v sed tr head cut", run)
        self.assertIn("sed --version 2>&1 | head -1 || true", run)
        self.assertLess(run.index("command -v sed tr head cut"), run.index("python3 scripts/auto/ci/test_bridge_mac.py"))
        # Whether a reverse lookup of 127.0.0.1 is slow here (macOS CI of
        # e5458361), asked first, and never waited for without an end.
        self.assertLess(run.index("socket.getfqdn("), run.index("python3 scripts/auto/ci/test_bridge_mac.py"))
        self.assertRegex(run, r"daemon=True.*\n(.*\n)*.*\.join\(60\)\n(.*\n)*.*os\._exit\(0\)")
        self.assertLess(run.index("sed --version"), run.index("python3 scripts/auto/ci/test_bridge_mac.py"))
        self.assertIn("if: ${{ !cancelled() }}", step)

    def test_the_log_folder_is_roots_and_root_opens_its_files(self):
        # Review round 2, R2-3: in a folder of the person's, a link would lead
        # root's redirects anywhere.
        made = [x for x in self.text.splitlines() if re.match(r"\s*install -d .*\$S/log", x)]
        self.assertEqual(made, ['install -d -m 0755 "$S/log"'])
        self.assertNotRegex(self.text, r"chown[^\n]*\$S")
        # No program of the person's is given a file there to open itself.
        for x in self.text.splitlines():
            if 'as "$P"' in x and "$S/log/" in x:
                self.assertRegex(x, r'>+ ?"\$S/log/[^"]*" 2>&1', x)
                self.assertNotRegex(re.sub(r'>+ ?"\$S/log/[^"]*"', "", x), r"\$S/log", x)

    def test_the_audit_and_cron_notes_come_before_the_first_real_install(self):
        t = self.text
        self.assertLess(t.index("\nbefore_install\n"), t.index('echo "== one real account chat (M1-4)"'))


if __name__ == "__main__":
    unittest.main()
