"""The research gate (plans/autonomy_kit_plan.md section 3, D1).

The hook's input shapes are copied from Claude Code's own types, not recorded
from a live run: @anthropic-ai/claude-agent-sdk 0.3.337, sdk.d.ts
(BaseHookInput, PreToolUseHookInput) and sdk-tools.d.ts (FileEditInput,
FileWriteInput, NotebookEditInput). No signed-in session was used."""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "scripts/auto/research-gate"
TRANSCRIPT = "a1b2c3d4e5f60718"
# Fix round 4, L3: `arm` writes the integration branch's full remote-tracking name into the marker,
# and `commits` takes no other BASE. Case.fetched() puts that branch at refs/remotes/origin/int.
PIN = "on refs/remotes/origin/int\n"


def load():
    spec = importlib.util.spec_from_file_location("rgate", GATE / "rgate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def record(task="T1", **over):
    def src(n, kind="source"):
        return {
            "ref": f"acme/tool@v1.2.3:src/f{n}.c:2",
            "kind": kind,
            "tool": "tool",
            "version": "1.2.3",
            "about_change": False,
            "passage": f"the passage of source number {n}",
            "claim": "it does",
            "mark": "V",
        }

    rec = {
        "schema": 1,
        "task": task,
        "problem": "It breaks.",
        "pins": {"tool": "1.2.3"},
        "sources": [src(1), src(2, "issue")],
        "planned_change": "Fix it.",
        "failing_test": "test_x",
    }
    rec.update(over)
    return rec


def approval(raw, task="T1", **over):
    ok = {"machine": "pass", "rating": "supports", "kind_ok": True, "version_ok": True}
    app = {
        "schema": 1,
        "task": task,
        "verdict": "PASS",
        "record_sha256": hashlib.sha256(raw).hexdigest(),
        "reviewer_transcript": TRANSCRIPT,
        "round": 1,
        "approved_at": "2026-12-06T20:00:00Z",
        "sources": [dict(ok, n=1), dict(ok, n=2)],
    }
    app.update(over)
    return app


def run_tool(case, *args):
    p = subprocess.run(
        [sys.executable, "-B", str(GATE / "rgate.py"), "--repo", str(case.repo), *args],
        env=case.env,
        capture_output=True,
        text=True,
    )
    return p.returncode, p.stdout + p.stderr


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.repo = self.tmp / "repo"
        self.plugin = GATE / "plugin"
        self.r = self.repo / "research"
        self.r.mkdir(parents=True)
        self.r.chmod(0o755)
        self.env = {"PATH": os.environ["PATH"], "HOME": str(self.tmp), "GIT_CONFIG_NOSYSTEM": "1"}
        for who in ("AUTHOR", "COMMITTER"):
            self.env[f"GIT_{who}_NAME"], self.env[f"GIT_{who}_EMAIL"] = "t", "t@example.invalid"
        self.git("init", "-q", "-b", "main")
        self.put("src/a.c", "int a;\nint b;\n")
        self.put("research/.gate", PIN)
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        self.put("research/.task", "T1\n")

    def git(self, *args):
        return subprocess.run(
            ["git", *args], cwd=self.repo, env=self.env, check=True, capture_output=True, text=True
        ).stdout.strip()

    def put(self, rel, text):
        p = self.repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text if isinstance(text, str) else json.dumps(text))
        p.chmod(0o644)
        return p

    def approve(self, task="T1", rec=None, **over):
        p = self.put(f"research/{task}.json", rec or record(task))
        return self.put(f"research/{task}.approved", approval(p.read_bytes(), task, **over))

    def fetched(self, rev="HEAD"):
        """Third review, M11: BASE is given as the full name of the remote-tracking branch a fetch leaves."""
        self.git("update-ref", "refs/remotes/origin/int", self.git("rev-parse", rev))
        return "refs/remotes/origin/int"

    def arm_ref(self, rev="HEAD"):
        """What a fetch of an armed integration branch leaves."""
        self.git("update-ref", "refs/remotes/origin/integration/x", rev)

    def raw(self, data, env=None, cwd=None):
        # The command line hooks.json gives, as Claude Code's exec form runs it.
        h = json.loads((GATE / "plugin/hooks/hooks.json").read_text())["hooks"]["PreToolUse"][0]["hooks"][0]
        argv = [h["command"], *(a.replace("${CLAUDE_PLUGIN_ROOT}", str(self.plugin)) for a in h["args"])]
        env = dict({"RESEARCH_GATE": "on"}, **(self.env if env is None else env))
        return subprocess.run(argv, input=data, env=env, cwd=cwd or self.repo, capture_output=True, text=True)

    def call(self, tool, inp, cwd=None, env=None, **extra):
        d = {
            "session_id": "s",
            "transcript_path": "/t.jsonl",
            "cwd": str(cwd or self.repo),
            "permission_mode": "auto",
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": inp,
            "tool_use_id": "toolu_01",
        }
        d.update(extra)
        return self.raw(json.dumps(d), env=env, cwd=cwd)

    def edit(self, rel="src/a.c", old="int a;", new="int c;", **kw):
        return self.call("Edit", {"file_path": str(self.repo / rel), "old_string": old, "new_string": new}, **kw)

    def bash(self, command, **kw):
        return self.call("Bash", {"command": command}, **kw)

    def refused(self, p, *words):
        self.assertEqual(p.returncode, 0, p.stderr)
        out = json.loads(p.stdout)
        self.assertEqual(list(out), ["hookSpecificOutput"])
        h = out["hookSpecificOutput"]
        self.assertEqual(set(h), {"hookEventName", "permissionDecision", "permissionDecisionReason"})
        self.assertEqual((h["hookEventName"], h["permissionDecision"]), ("PreToolUse", "deny"))
        for w in words:
            self.assertIn(w, h["permissionDecisionReason"])

    def allowed(self, p):
        # No output is "no decision": Claude Code's own permission rules still apply.
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "", ""))


class Hook(Case):
    def test_an_edit_with_no_approval_is_refused(self):
        self.refused(self.edit(), "T1")
        self.refused(self.call("Write", {"file_path": str(self.repo / "src/new.c"), "content": "x"}))
        self.refused(self.call("NotebookEdit", {"notebook_path": str(self.repo / "n.ipynb"), "new_source": "x"}))

    def test_a_passing_approval_is_allowed(self):
        self.approve()
        self.allowed(self.edit())
        self.allowed(self.call("NotebookEdit", {"notebook_path": str(self.repo / "n.ipynb"), "new_source": "x"}))
        self.allowed(self.bash("git commit -m x && sed -i s/a/b/ src/a.c"))

    def test_an_approval_over_a_changed_record_is_refused(self):
        self.approve()
        self.put("research/T1.json", record(problem="Another problem."))
        self.refused(self.edit(), "changed")

    def test_an_approval_for_another_task_is_refused(self):
        raw = self.put("research/T1.json", record()).read_bytes()
        self.put("research/T1.approved", approval(raw, "T2"))
        self.refused(self.edit(), "T2")
        self.approve("T2")
        (self.r / "T1.approved").unlink()
        self.refused(self.edit())

    def test_a_fail_verdict_is_refused(self):
        for v in ("FAIL", "pass", True, None):
            self.approve(verdict=v)
            self.refused(self.edit(), "verdict")

    def test_an_approval_whose_sources_do_not_pass_is_refused(self):
        ok = {"machine": "pass", "rating": "supports", "kind_ok": True, "version_ok": True}
        for bad in (
            {"machine": "not checked"},
            {"machine": "fail"},
            {"rating": "related"},
            {"kind_ok": False},
            {"version_ok": False},
        ):
            self.approve(sources=[dict(ok, n=1), dict(ok, n=2, **bad)])
            self.refused(self.edit(), "support")

    def test_an_approval_with_no_transcript_id_is_refused(self):
        for t in (None, "", "x y"):
            self.approve(reviewer_transcript=t)
            self.refused(self.edit(), "transcript")

    def test_malformed_or_missing_files_are_refused(self):
        for name in ("T1.approved", "T1.json"):
            for text in ("", "{", "[]", "null", '{"schema": 1, "schema": 1}', "[" * 100000):
                with self.subTest(name=name, text=text[:20]):
                    self.approve()
                    self.put(f"research/{name}", text)
                    self.refused(self.edit())
            (self.r / name).unlink()
            self.refused(self.edit())

    def test_a_missing_or_bad_task_id_is_refused(self):
        self.approve()
        for text in ("", "../T1\n", "T1\nT2\n", "T 1", "T1.json"):
            self.put("research/.task", text)
            self.refused(self.edit(), "research/.task")
        (self.r / ".task").unlink()
        self.refused(self.edit(), "research/.task")

    def test_a_symlinked_or_writable_by_others_approval_is_named(self):
        p = self.approve()
        p.chmod(0o646)
        self.refused(self.edit(), "T1.approved", "writable by others")
        p.chmod(0o644)
        self.allowed(self.edit())
        p.rename(self.tmp / "elsewhere")
        p.symlink_to(self.tmp / "elsewhere")
        self.refused(self.edit(), "T1.approved", "symlink")

    def test_a_research_folder_others_may_write_is_named(self):
        self.approve()
        self.r.chmod(0o777)
        self.refused(self.edit(), "research", "writable by others")

    def test_bad_hook_input_is_refused(self):
        for data in (
            "",
            "{",
            "[]",
            "{}",
            json.dumps({"tool_name": "Edit"}),
            json.dumps({"tool_name": "Edit", "tool_input": {}, "cwd": "/"}),
            json.dumps({"tool_name": "Other", "tool_input": {}, "cwd": "/"}),
        ):
            with self.subTest(data=data):
                self.refused(self.raw(data))

    def test_git_that_cannot_run_is_refused_in_an_armed_repository(self):
        self.approve()
        self.refused(self.edit(env={"PATH": "/nonexistent", "HOME": str(self.tmp)}))

    def test_the_gate_holds_when_its_marker_is_deleted_from_the_worktree(self):
        (self.r / ".gate").unlink()
        self.refused(self.edit())

    def test_a_repository_without_the_marker_and_a_folder_outside_are_not_gated(self):
        other = self.tmp / "other"
        subprocess.run(["git", "init", "-q", str(other)], env=self.env, check=True)
        self.allowed(self.call("Write", {"file_path": str(other / "x"), "content": ""}))
        self.allowed(self.call("Write", {"file_path": str(self.tmp / "status.md"), "content": ""}))
        self.allowed(self.bash("git commit -m x; echo hi > y", cwd=other))
        broken = self.tmp / "broken"
        broken.mkdir()
        (broken / ".git").write_text("gitdir: /nonexistent\n")
        self.allowed(self.call("Write", {"file_path": str(broken / "x"), "content": ""}))

    def test_a_linked_worktree_has_its_own_task(self):
        self.approve()
        self.git("worktree", "add", "-q", str(self.tmp / "wt"))
        self.refused(self.call("Write", {"file_path": str(self.tmp / "wt/src/a.c"), "content": ""}), "research/.task")

    def test_a_symlink_from_outside_into_the_repository_is_refused(self):
        (self.tmp / "ln").symlink_to(self.repo / "src")
        self.refused(self.call("Write", {"file_path": str(self.tmp / "ln/a.c"), "content": ""}))
        self.refused(self.bash(f"echo x > {self.tmp}/ln/a.c", cwd=self.tmp))

    def test_the_record_can_be_written_before_any_approval(self):
        (self.r / ".task").unlink()
        for name in (".task", "T1.json", "T1.exempt.json"):
            self.allowed(self.call("Write", {"file_path": str(self.r / name), "content": "x"}))
        self.allowed(self.bash('cat > research/T1.json <<\'EOF\'\n{"it\'s": "git commit"}\nEOF'))
        (self.r / "T9.json").symlink_to(self.repo / "src/a.c")
        self.refused(self.call("Write", {"file_path": str(self.r / "T9.json"), "content": "x"}))

    def test_the_gates_own_files_are_never_written_by_hand(self):
        self.approve()
        for name in ("T1.approved", "T2.approved", "T1.rounds.jsonl", "T1.exempt-refused", ".gate", "done/T1.json"):
            with self.subTest(name=name):
                self.refused(self.call("Write", {"file_path": str(self.r / name), "content": "x"}), "rgate")
                self.refused(self.bash(f"cp /tmp/x research/{name}"), "rgate")
                self.refused(self.bash(f"rm -f research/{name}"), "rgate")

    def test_a_closed_task_opens_nothing(self):
        self.approve()
        self.put("research/done/T1.json", record())
        self.refused(self.edit(), "closed")


class Bash(Case):
    def test_commits_patches_and_writes_are_refused(self):
        r = self.repo
        for c in (
            "git commit -m x",
            "git -C . commit",
            f"cd / && git -C {r} commit",
            "git -c a=b apply p",
            "git am < p",
            "patch -p1 < p",
            "echo x > src/a.c",
            "echo x >> src/a.c",
            "ls &> out",
            "x | tee src/a.c",
            "sed -i s/a/b/ src/a.c",
            "perl -pi -e 1 src/a.c",
            "cp /tmp/x src/a.c",
            "mv src/a.c /tmp",
            "rm src/a.c",
            "ls\ngit commit",
            "A=1 sudo -n git commit",
            "bash -c 'git commit -m x'",
            "if true; then git commit; fi",
            "(cd src; rm a.c)",
            "echo x > $OUT",
            "echo 'unclosed",
        ):
            with self.subTest(c=c):
                self.refused(self.bash(c))

    def test_a_write_from_outside_the_repository_is_refused(self):
        for c in (
            f"cd {self.repo} && git commit -m x",
            f"echo x > {self.repo}/src/a.c",
            "cd repo; rm src/a.c",
            f'D={self.repo}; git -C "$D" commit',
            f'D={self.repo}; cd "$D" && rm src/a.c',
            f'D={self.repo}; cd "$D"; echo x > src/a.c',
        ):
            with self.subTest(c=c):
                self.refused(self.bash(c, cwd=self.tmp))

    def test_reading_searching_and_testing_are_allowed(self):
        for c in (
            "git status",
            "git log -p | head",
            "git diff > /dev/null",
            "ls 2>&1",
            "grep -rn 'rm' src",
            "grep '>' src/a.c",
            "rg 'git commit' .",
            "cat src/a.c",
            "git apply --check p",
            "cargo test > /tmp/log 2>&1",
            "rm -f /tmp/x 2>/dev/null",
            "cp src/a.c /tmp/",
            "git merge x",
            "echo $((1<<2))",
            "ls # it's > fine",
            "sed -n 1,5p src/a.c",
            "git fetch && git push",
        ):
            with self.subTest(c=c):
                self.allowed(self.bash(c))

    def test_only_the_main_session_runs_the_approval_writer(self):
        self.approve()
        for sub in ("approve", "refuse-exemption", "close"):
            c = f"python3 scripts/auto/research-gate/rgate.py {sub} T1"
            self.allowed(self.bash(c))
            self.refused(self.bash(c, agent_id="a1", agent_type="general-purpose"), "driver")
        self.allowed(self.bash("python3 scripts/auto/research-gate/rgate.py check T1", agent_id="a1"))

    def test_known_misses_are_left_to_the_commit_check(self):
        # Not a wish: the list README.md gives, held here so that it stays true.
        for c in (
            "python3 -c \"open('src/a.c','w')\"",
            "bash <<E\nrm src/a.c\nE",
            "./script.sh",
            "find . -delete",
            'echo "$(rm src/a.c)"',
        ):
            with self.subTest(c=c):
                self.allowed(self.bash(c))


class Exempt(Case):
    def declare(self, cls="typo", paths=("src/a.c",), **over):
        self.put(
            "research/T1.exempt.json",
            dict({"schema": 1, "task": "T1", "class": cls, "paths": list(paths), "reason": "a typo"}, **over),
        )

    def test_a_typo_is_one_small_edit_of_a_named_file(self):
        self.declare()
        self.allowed(self.edit())
        self.allowed(self.bash("git commit -m x"))
        self.refused(self.edit(new="1\n2\n3"))
        self.refused(self.edit("src/b.c"))
        self.refused(self.call("Write", {"file_path": str(self.repo / "src/a.c"), "content": "x"}))
        self.refused(self.bash("rm src/a.c"))

    def test_formatting_changes_only_space_and_commas(self):
        self.declare("formatting")
        self.allowed(self.edit(old="f(a, b)", new="f(\n  a,\n  b,\n)"))
        self.refused(self.edit(old="f(a)", new="f(b)"))

    def test_a_status_doc_is_markdown(self):
        self.declare("status-doc", ["docs/s.md"])
        self.allowed(self.call("Write", {"file_path": str(self.repo / "docs/s.md"), "content": "x"}))
        self.declare("status-doc")
        self.refused(self.edit())

    def test_the_reviewer_can_refuse_it(self):
        self.declare()
        self.put("research/T1.exempt-refused", "{}")
        self.refused(self.edit(), "refused")

    def test_a_bad_declaration_exempts_nothing(self):
        for over in (
            {"task": "T2"},
            {"class": "small"},
            {"paths": []},
            {"paths": ["../x"]},
            {"paths": ["tests/a.py"]},
            {"paths": ["x"] * 6},
            {"paths": ["scripts/auto/research-gate/rgate.py"]},
            {"reason": ""},
            {"extra": 1},
        ):
            with self.subTest(over=over):
                self.declare(**over)
                self.refused(self.edit())


class Record(unittest.TestCase):
    def setUp(self):
        self.rg = load()

    def test_a_good_record_passes(self):
        self.assertEqual(self.rg.core.record_errors(record(), "T1"), [])
        self.assertEqual(
            self.rg.core.record_errors(json.loads((ROOT / "research/autokit-P1.json").read_text()), "autokit-P1"), []
        )

    def test_what_section_3_asks_for_is_required(self):
        s = record()["sources"]
        bad = [
            {"sources": s[:1]},
            {"sources": s + s},
            {"sources": [s[0], s[0]]},
            {"pins": {}},
            {"problem": ""},
            {"failing_test": ""},
            {"planned_change": " "},
            {"task": "T2"},
            {"schema": 2},
            {"more": 1},
        ]
        for k, v in (
            ("passage", "a long enough line\n" * 3),
            ("passage", "short"),
            ("kind", "blog"),
            ("mark", "v"),
            ("claim", ""),
            ("tool", "other"),
            ("ref", "http://x.org/a"),
            ("ref", "https://127.0.0.1/a"),
            ("ref", "https://u@x.org/a"),
            ("ref", "acme/tool@v1:../f:1"),
            ("ref", "acme/tool@v1.2.3:f"),
            ("version", 1),
            ("about_change", "no"),
        ):
            bad.append({"sources": [dict(s[0], **{k: v}), s[1]]})
        bad.append({"sources": [dict(s[0], kind="issue"), s[1]]})  # no primary source
        bad.append({"sources": [dict(s[0], ref="acme/tool@v1.2.4:f:1", version="1.2.4"), s[1]]})  # source, but not at the pin
        for over in bad:
            with self.subTest(over=over):
                self.assertTrue(self.rg.core.record_errors(record(**over), "T1"))


class Fetch(unittest.TestCase):
    def setUp(self):
        self.rg = load()

    def check(self, page, **over):
        src = dict(record()["sources"][0], **over)
        return self.rg.check_source(src, {"tool": "1.2.3"}, lambda url: page)

    def test_the_passage_is_at_that_line_with_white_space_normalised(self):
        self.assertEqual(self.check(("ok", "one\n  the   passage of\tsource number 1 and more\n"))[0], "pass")
        self.assertEqual(self.check(("ok", "the passage of source number 1\ntwo\n"))[0], "fail")

    def test_a_page_is_read_without_its_tags(self):
        url = {"ref": "https://x.org/a", "kind": "official-docs", "version": None}
        self.assertEqual(self.check(("ok", "<p>the <b>passage</b> of\nsource&nbsp;number 1</p>"), **url)[0], "pass")
        self.assertEqual(self.check(("ok", "<script>the passage of source number 1</script>"), **url)[0], "fail")

    def test_a_comment_is_not_the_page(self):
        url = {"ref": "https://x.org/a", "kind": "official-docs", "version": None}
        self.assertEqual(self.check(("ok", "<p>x</p><!-- the passage of source number 1 -->"), **url)[0], "fail")

    def test_a_hostile_page_does_not_hang_it(self):
        url = {"ref": "https://x.org/a", "kind": "official-docs", "version": None}
        for part in ("<script ", "<!--", "<a b='", "<![CDATA[", "</", "<script></", "&#"):
            t = time.monotonic()
            self.assertNotEqual(self.check(("ok", "<p>" + part * (10**6 // len(part))), **url)[0], "pass")
            self.assertLess(time.monotonic() - t, 20, part)

    def test_a_drip_and_a_huge_page_are_not_checked(self):
        for chunk, size in ((b"x", 0.02), (b"x" * 65536, 0)):
            r = mock.MagicMock()
            r.__enter__.return_value = r
            r.headers.get_content_type.return_value = "text/html"
            r.read1.side_effect = lambda n, c=chunk, s=size: time.sleep(s) or c
            with mock.patch.object(self.rg, "OPENER") as o, mock.patch.object(self.rg, "DEADLINE", 0.5):
                o.open.return_value = r
                self.assertEqual(self.rg.fetch("https://x.org/")[0], "not checked")

    def test_a_branch_is_no_tag_and_odd_versions_are_read(self):
        s = record()["sources"]
        self.assertTrue(self.rg.core.record_errors(record(sources=[dict(s[0], ref="acme/tool@main:f:1"), s[1]]), "T1"))
        for v in ("9.9p1", "26", "1.2.3-rc.1"):
            rec = record(
                pins={"tool": v},
                sources=[dict(s[0], ref="acme/tool@V_9_9_P1:f:1", version=v), dict(s[1], ref="https://x.org/i", version=v)],
            )
            self.assertEqual(self.rg.core.record_errors(rec, "T1"), [])

    def test_what_cannot_be_fetched_is_not_checked_and_a_dead_link_fails(self):
        self.assertEqual(self.check(("not checked", "403"))[0], "not checked")
        self.assertEqual(self.check(("fail", "404"))[0], "fail")

    def test_another_version_fails_unless_the_claim_is_about_the_change(self):
        page = ("ok", "x\nthe passage of source number 1\n")
        other = {"ref": "acme/tool@v2.0.0:f:2", "version": "2.0.0"}
        self.assertEqual(self.check(page, **other)[0], "fail")
        self.assertEqual(self.check(page, about_change=True, **other)[0], "pass")
        self.assertEqual(self.check(page, ref="acme/tool@v1.9.0:f:2")[0], "fail")  # the tag and the stated version differ

    def test_the_fetcher_sorts_errors(self):
        def err(code):
            return urllib.error.HTTPError("u", code, "", {}, io.BytesIO())

        for e, want in (
            (err(404), "fail"),
            (err(410), "fail"),
            (err(403), "not checked"),
            (err(429), "not checked"),
            (err(503), "not checked"),
            (urllib.error.URLError("Tunnel connection failed: 403 Forbidden"), "not checked"),
            (TimeoutError(), "not checked"),
        ):
            with mock.patch.object(self.rg, "OPENER") as o:
                o.open.side_effect = e
                self.assertEqual(self.rg.fetch("https://x.org/")[0], want, e)


class Approve(Case):
    def setUp(self):
        super().setUp()
        self.rg = load()
        self.rec = self.put("research/T1.json", record())
        self.machine = [("pass", ""), ("pass", "")]
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(
            self.rg, "check_source", side_effect=lambda s, p: self.machine[int(s["ref"].split("/f")[1][0]) - 1]
        ).start()

    def run_gate(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out):
            code = self.rg.main(["--repo", str(self.repo), *args])
        return code, out.getvalue()

    def review(self, ratings=("supports", "supports"), sha=None, fetched=False):
        one = {"kind_ok": True, "version_ok": True, "fetched": fetched, "why": ""}
        return {
            "task": "T1",
            "record_sha256": sha or hashlib.sha256(self.rec.read_bytes()).hexdigest(),
            "missing": "a source at 1.2.3",
            "sources": [dict(one, n=i + 1, rating=r) for i, r in enumerate(ratings)],
        }

    def approve_run(self, ratings=("supports", "supports"), transcript=TRANSCRIPT, sha=None, fetched=False):
        p = self.tmp / "review.json"
        p.write_text(json.dumps(self.review(ratings, sha, fetched)))
        return self.run_gate("approve", "T1", "--review", str(p), "--transcript", transcript)

    def transcript(self, prompt=None, tools=(), review=None):
        """The shape of SessionMessage (agent SDK 0.3.337, sdk.d.ts:7552) with API message
        blocks, written by hand: this container keeps no transcript to record."""
        if prompt is None:
            prompt = self.run_gate("prompt", "T1")[1]
        use = [{"type": "tool_use", "id": "t", "name": n, "input": i} for n, i in tools]
        end = "Done.\n```json\n" + json.dumps(review or self.review()) + "\n```"
        rows = [
            {"type": "user", "message": {"role": "user", "content": prompt}},
            {"type": "assistant", "message": {"role": "assistant", "content": use}},
            {"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text", "text": end}]}},
        ]
        log = self.tmp / f"tr/p/s/subagents/agent-{TRANSCRIPT}.jsonl"
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text("".join(json.dumps(r) + "\n" for r in rows))
        return self.run_gate("audit", "--transcripts", str(self.tmp / "tr"))

    def test_a_pass_is_written_and_the_hook_accepts_it(self):
        code, out = self.approve_run()
        self.assertEqual(code, 0, out)
        self.allowed(self.edit())

    def test_a_related_source_is_no_support(self):
        self.assertEqual(self.approve_run(("supports", "related"))[0], 1)
        self.refused(self.edit())

    def test_not_checked_waits_and_is_neither_a_pass_nor_a_round(self):
        self.machine[1] = ("not checked", "403")
        for _ in range(4):
            self.assertEqual(self.approve_run()[0], 3)
        self.refused(self.edit())
        self.machine[1] = ("pass", "")
        self.assertEqual(self.approve_run()[0], 0)

    def test_three_failed_rounds_are_a_research_gap(self):
        for _ in range(2):
            self.assertNotIn("RESEARCH GAP", self.approve_run(("supports", "unrelated"))[1])
        self.assertIn("RESEARCH GAP", self.approve_run(("supports", "unrelated"))[1])
        self.assertNotEqual(self.approve_run()[0], 0)
        self.refused(self.edit())

    def test_a_review_of_another_record_or_with_no_transcript_is_refused(self):
        self.assertEqual(self.approve_run(sha="0" * 64)[0], 2)
        self.assertEqual(self.approve_run(transcript="")[0], 2)
        self.assertFalse((self.r / "T1.approved").exists())

    def test_the_audit_reads_the_reviewers_transcript(self):
        self.approve_run()
        # Second review, M3: a folder with no agent transcript at all cannot check; that is no pass either.
        self.assertEqual(self.run_gate("audit", "--transcripts", str(self.tmp))[0], 4)
        code, out = self.transcript(tools=[("WebFetch", {"url": "https://x.org"}), ("Read", {})])
        self.assertEqual(code, 0, out)
        sha = self.review()["record_sha256"]
        # M3: a worker's own transcript holds the sha too.
        self.assertIn("reviewer's prompt", self.transcript(prompt=f"Build T1. {sha}")[1])
        for tool in ("Write", "Bash", "Agent", "mcp__x__y"):
            self.assertIn(tool, self.transcript(tools=[(tool, {})])[1])
        self.assertIn("another verdict", self.transcript(review=self.review(("supports", "related")))[1])

    def test_the_audit_cannot_check_where_no_transcripts_are_kept(self):
        """Second review, M3: with no agent transcript under the folder at all, every honest
        approval would read "not found". That is "cannot check here", not a fault."""
        self.approve_run()
        empty = self.tmp / "none"
        (empty / "p/s/tool-results").mkdir(parents=True)
        code, out = self.run_gate("audit", "--transcripts", str(empty))
        self.assertEqual(code, 4, out)
        self.assertIn("cannot check here", out)
        self.assertNotIn("not found", out)
        # A fault the audit can see without transcripts is still a fault.
        self.put("research/T2.json", record("T2"))
        self.put("research/T2.approved", approval((self.r / "T2.json").read_bytes(), "T2", reviewer_transcript=None))
        code, out = self.run_gate("audit", "--transcripts", str(empty))
        self.assertEqual(code, 1, out)
        self.assertIn("cannot check here", out)
        # Where some transcript is kept, a missing one is still "not found".
        (self.r / "T2.approved").unlink()
        other = empty / "p/s/subagents/agent-ffffffffffffffff0.jsonl"
        other.parent.mkdir(parents=True)
        other.write_text("")
        code, out = self.run_gate("audit", "--transcripts", str(empty))
        self.assertEqual(code, 1, out)
        self.assertIn("not found", out)

    def test_the_audit_refuses_a_transcripts_path_that_is_no_folder(self):
        """Third review, L2: a typo or a file is a usage error (2), not "cannot check here" (4)."""
        self.approve_run()
        (self.tmp / "a-file").write_text("")
        for path in (self.tmp / "nonexistent/typo", self.tmp / "a-file"):
            with self.subTest(path=path):
                code, out = self.run_gate("audit", "--transcripts", str(path))
                self.assertEqual(code, 2, out)
                self.assertNotIn("cannot check here", out)
        (self.tmp / "empty").mkdir()
        self.assertEqual(self.run_gate("audit", "--transcripts", str(self.tmp / "empty"))[0], 4)

    def test_the_audit_lists_an_approval_with_no_transcript(self):
        self.put("research/T1.approved", approval(self.rec.read_bytes(), reviewer_transcript=None))
        code, out = self.run_gate("audit")
        self.assertEqual(code, 1)
        self.assertIn("T1: no reviewer transcript", out)

    def test_the_main_sessions_id_is_no_reviewer(self):
        self.assertEqual(self.approve_run(transcript="943c341b-aeee-4be7-9d09-a5662fe87177")[0], 2)

    def test_the_reviewers_own_fetch_counts_where_the_script_cannot(self):
        self.machine[1] = ("not checked", "403")
        self.assertEqual(self.approve_run(fetched=True)[0], 0)
        self.allowed(self.edit())
        self.assertIn("reviewer-fetched", self.run_gate("audit")[1])
        ref = json.loads(self.rec.read_text())["sources"][1]["ref"]
        self.assertIn("never opened", self.transcript(review=self.review(fetched=True))[1])
        url = "https://raw.githubusercontent.com/acme/tool/v1.2.3/src/f2.c"
        self.assertEqual(ref, "acme/tool@v1.2.3:src/f2.c:2")
        code, out = self.transcript(tools=[("WebFetch", {"url": url})], review=self.review(fetched=True))
        self.assertEqual(code, 0, out)
        self.machine[1] = ("fail", "the passage is not there")
        self.assertEqual(self.approve_run(fetched=True)[0], 1)

    def test_a_second_wait_goes_to_the_digest(self):
        self.machine[1] = ("not checked", "403")
        self.assertNotIn("DIGEST", self.approve_run()[1])
        self.assertIn("DIGEST", self.approve_run()[1])

    def test_the_index_lists_approved_records_only(self):
        self.assertNotIn("T1", self.run_gate("index")[1])
        self.approve_run()
        self.assertIn("T1", self.run_gate("index", "--tool", "tool")[1])
        self.assertNotIn("T1", self.run_gate("index", "--tool", "other")[1])
        self.assertEqual(self.run_gate("close", "T1")[0], 0)
        self.assertIn("T1", self.run_gate("index")[1])
        self.refused(self.edit(), "closed")


class Commits(Case):
    def setUp(self):
        super().setUp()
        self.put("research/.gitignore", ".task\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "ignore")
        self.base = self.git("rev-parse", "HEAD")

    def commit(self, msg="x\n\nTask: T1", *flags):
        self.git("add", "-A")
        self.git("commit", "-qm", msg, *flags)

    def judge(self):
        p = subprocess.run(
            [sys.executable, str(GATE / "rgate.py"), "--repo", str(self.repo), "commits", f"{self.fetched(self.base)}..HEAD"],
            env=self.env,
            capture_output=True,
            text=True,
        )
        return p.returncode, p.stdout + p.stderr

    def driver_approves(self, task="T1"):
        """Second review, M3: the driver commits the record and its approval to the integration branch first."""
        self.approve(task)
        self.git("add", "research")
        self.git("commit", "-qm", f"research: approve {task}")
        self.base = self.git("rev-parse", "HEAD")

    def test_a_commit_with_an_approval_passes(self):
        self.driver_approves()
        self.put("src/a.c", "x")
        self.commit()
        self.assertEqual(self.judge()[0], 0, self.judge())

    def test_a_commit_with_no_approval_no_task_or_a_late_approval_fails(self):
        self.put("src/a.c", "x")
        self.commit()
        self.assertEqual(self.judge()[0], 1)
        self.approve()
        self.commit("research\n\nTask: T1")
        self.assertEqual(self.judge()[0], 1)
        self.git("reset", "-q", "--hard", self.base)
        self.approve()
        self.put("src/a.c", "x")
        self.commit("no task")
        self.assertIn("Task:", self.judge()[1])

    def test_taking_the_marker_out_fails(self):
        self.approve()
        (self.r / ".gate").unlink()
        self.commit()
        self.assertIn(".gate", self.judge()[1])

    def test_a_merge_passes_and_one_with_its_own_changes_does_not(self):
        self.driver_approves("T1")
        self.driver_approves("T2")
        self.put("src/b.c", "b")
        self.commit()
        self.git("checkout", "-q", "-b", "other", self.base)
        self.put("src/c.c", "c")
        self.commit("y\n\nTask: T2")
        self.git("merge", "-q", "--no-ff", "-m", "merge", "main")
        self.assertEqual(self.judge()[0], 0, self.judge())
        self.put("src/b.c", "evil")
        self.put("src/a.c", "evil")
        self.git("add", "-A")
        self.git("commit", "-q", "--amend", "--no-edit")
        self.assertEqual(self.judge()[0], 1)

    def test_an_exempt_commit_is_held_to_its_class_and_listed(self):
        self.put("research/T1.exempt.json", {"schema": 1, "task": "T1", "class": "typo", "paths": ["src/a.c"], "reason": "r"})
        self.put("src/a.c", "int c;\nint b;\n")
        self.commit()
        code, out = self.judge()
        self.assertEqual(code, 0, out)
        self.assertIn("exempt", out)
        self.put("src/a.c", "1\n2\n3\n4\n5\n")
        self.commit()
        self.assertEqual(self.judge()[0], 1)

    def test_the_commit_msg_hook_stops_the_same_commits(self):
        h = self.repo / ".git/hooks/commit-msg"
        h.parent.mkdir(exist_ok=True)
        h.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{GATE}/rgate.py" commit-msg "$1"\n')
        h.chmod(0o755)
        self.put("src/a.c", "x")
        with self.assertRaises(subprocess.CalledProcessError):
            self.git("commit", "-qam", "x\n\nTask: T1")
        self.approve()
        # Second review, M3: the approval and the work in one commit; HEAD does not hold the approval.
        with self.assertRaises(subprocess.CalledProcessError):
            self.commit()
        self.git("commit", "-qm", "research: approve T1", "--", "research")
        self.commit()
        self.put("src/a.c", "y")
        self.git("commit", "-qam", "x\n\nTask: T1")
        with self.assertRaises(subprocess.CalledProcessError):
            self.git("commit", "-q", "--allow-empty", "-m", "x\n\nTask: T2")


class ApprovalInBase(Case):
    """Second review, M3: the driver commits the record and its approval to the integration
    branch before the work starts; `commits` takes an approval only if BASE holds the same bytes.
    A worker never pushes the integration branch, so one it wrote itself fails."""

    def setUp(self):
        super().setUp()
        self.put("research/.gitignore", ".task\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "ignore")
        self.base = self.git("rev-parse", "HEAD")

    def judge(self):
        return run_tool(self, "commits", f"{self.fetched(self.base)}..HEAD")

    def driver_approves(self, task="T1", rec=None):
        """The driver, in its own clone of the integration branch."""
        self.approve(task, rec)
        self.git("add", "research")
        self.git("commit", "-qm", f"research: approve {task}")
        self.base = self.git("rev-parse", "HEAD")

    def test_an_approval_only_on_the_branch_fails(self):
        self.approve()
        self.git("add", "research")
        self.git("commit", "-qm", "research")
        self.put("src/a.c", "x")
        self.git("commit", "-qam", "x\n\nTask: T1")
        code, out = self.judge()
        self.assertEqual(code, 1, out)
        self.assertIn("not the integration branch's", out)

    def test_an_approval_with_the_work_in_one_commit_fails_too(self):
        self.approve()
        self.put("src/a.c", "x")
        self.git("add", "-A")
        self.git("commit", "-qm", "x\n\nTask: T1")
        self.assertEqual(self.judge()[0], 1)

    def test_an_approval_byte_identical_in_base_passes(self):
        self.driver_approves()
        self.put("src/a.c", "x")
        self.git("commit", "-qam", "x\n\nTask: T1")
        code, out = self.judge()
        self.assertEqual(code, 0, out)
        self.assertIn("task T1 approved", out)

    def test_a_base_approval_with_other_bytes_fails(self):
        self.driver_approves()
        # Same verdict, other bytes: re-indented on the branch.
        app = self.r / "T1.approved"
        app.write_text(json.dumps(json.loads(app.read_text()), indent=1))
        self.put("src/a.c", "x")
        self.git("commit", "-qam", "x\n\nTask: T1")
        code, out = self.judge()
        self.assertEqual(code, 1, out)
        self.assertIn("not the integration branch's", out)

    def test_a_record_rewritten_with_its_own_approval_on_the_branch_fails(self):
        self.driver_approves()
        self.approve(rec=record(problem="Something else."))
        self.put("src/a.c", "x")
        self.git("add", "-A")
        self.git("commit", "-qm", "x\n\nTask: T1")
        self.assertEqual(self.judge()[0], 1)

    def test_another_tasks_base_approval_opens_nothing(self):
        self.driver_approves("T2")
        self.approve()
        self.git("add", "research")
        self.git("commit", "-qm", "research")
        self.put("src/a.c", "x")
        self.git("commit", "-qam", "x\n\nTask: T1")
        self.assertEqual(self.judge()[0], 1)

    def test_closing_the_task_in_the_range_still_passes(self):
        self.driver_approves()
        self.put("src/a.c", "x")
        self.git("commit", "-qam", "x\n\nTask: T1")
        self.assertEqual(run_tool(self, "close", "T1")[0], 0)
        self.git("add", "-A", "research")
        self.git("commit", "-qm", "close")
        code, out = self.judge()
        self.assertEqual(code, 0, out)

    def test_an_exemption_refused_on_the_integration_branch_fails(self):
        """Third review, L1: the driver refuses an exemption in its clone of the integration branch."""
        self.git("checkout", "-q", "-b", "w")
        self.put("research/T1.exempt.json", {"schema": 1, "task": "T1", "class": "typo", "paths": ["src/a.c"], "reason": "r"})
        self.put("src/a.c", "int c;\nint b;\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "x\n\nTask: T1")
        self.git("checkout", "-q", "main")
        self.assertEqual(run_tool(self, "refuse-exemption", "T1", "--transcript", TRANSCRIPT, "--reason", "no")[0], 0)
        self.git("add", "research")
        self.git("commit", "-qm", "research: refuse the exemption of T1")
        self.base = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "w")
        code, out = self.judge()
        self.assertEqual(code, 1, out)
        self.assertIn("refused", out)

    def test_an_exemption_still_needs_nothing_in_base(self):
        self.put("research/T1.exempt.json", {"schema": 1, "task": "T1", "class": "typo", "paths": ["src/a.c"], "reason": "r"})
        self.put("src/a.c", "int c;\nint b;\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "x\n\nTask: T1")
        code, out = self.judge()
        self.assertEqual(code, 0, out)
        self.assertIn("exempt", out)


class BaseByFullName(Case):
    """Third review, M11: BASE is the integration branch's remote-tracking ref, by its full name,
    and no other ref may answer to that name. Run across clones, as the driver and a worker do."""

    INT = "integration/x"

    def g(self, cwd, *args):
        return subprocess.run(["git", *args], cwd=cwd, env=self.env, check=True, capture_output=True, text=True).stdout.strip()

    def setUp(self):
        super().setUp()
        self.put("research/.gitignore", ".task\n")
        self.put("research/.gate", f"on refs/remotes/origin/{self.INT}\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "ignore")
        remote = self.tmp / "remote.git"
        self.g(self.tmp, "init", "-q", "--bare", "-b", "main", str(remote))
        self.git("remote", "add", "origin", str(remote))
        self.git("push", "-q", "origin", f"HEAD:refs/heads/{self.INT}")
        self.worker = self.tmp / "worker"
        self.g(self.tmp, "clone", "-q", "-b", self.INT, str(remote), str(self.worker))
        self.g(self.worker, "checkout", "-q", "-b", "w")

    def forge(self, shadow):
        """The worker writes its own approval, puts `shadow` on that commit, works on top and pushes both."""
        raw = json.dumps(record()).encode()
        (self.worker / "research/T1.json").write_bytes(raw)
        (self.worker / "research/T1.approved").write_text(json.dumps(approval(raw)))
        self.g(self.worker, "add", "research")
        self.g(self.worker, "commit", "-qm", "research: approve T1")
        self.g(self.worker, "update-ref", shadow, "HEAD")
        (self.worker / "src/a.c").write_text("evil\n")
        self.g(self.worker, "commit", "-qam", "work\n\nTask: T1")
        self.g(self.worker, "push", "-q", "origin", "w", f"{shadow}:{shadow}")
        self.git("fetch", "-q", "origin")  # a plain fetch: tags that point at fetched commits come too

    def test_a_tag_named_like_the_integration_branch_stands_in_for_nothing(self):
        self.forge(f"refs/tags/origin/{self.INT}")
        self.assertIn(f"origin/{self.INT}", self.git("tag", "-l"))
        code, out = run_tool(self, "commits", f"origin/{self.INT}..origin/w")
        self.assertEqual(code, 2, out)
        self.assertNotIn("approved", out)
        code, out = run_tool(self, "commits", f"refs/remotes/origin/{self.INT}..refs/remotes/origin/w")
        self.assertEqual(code, 1, out)
        self.assertIn("not the integration branch's", out)

    def test_a_full_name_that_another_ref_also_answers_to_is_refused(self):
        self.forge(f"refs/tags/refs/remotes/origin/{self.INT}")
        code, out = run_tool(self, "commits", f"refs/remotes/origin/{self.INT}..refs/remotes/origin/w")
        self.assertEqual(code, 2, out)
        self.assertIn("ambiguous", out)

    def test_base_is_a_remote_tracking_branch_by_its_full_name_only(self):
        self.forge("refs/heads/forged")
        tip = self.git("rev-parse", f"refs/remotes/origin/{self.INT}")
        self.git("tag", "t", tip)
        self.git("symbolic-ref", "refs/remotes/origin/HEAD", f"refs/remotes/origin/{self.INT}")
        for base in (
            tip,
            tip[:12],
            f"origin/{self.INT}",
            f"remotes/origin/{self.INT}",
            "refs/remotes/origin/w~1",
            f"refs/remotes/origin/{self.INT}^{{commit}}",
            f"refs/remotes/origin/{self.INT}@{{1}}",
            "refs/heads/main",
            "refs/tags/t",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/nothing",
            "refs/remotes/origin",
        ):
            with self.subTest(base=base):
                code, out = run_tool(self, "commits", f"{base}..refs/remotes/origin/w")
                self.assertEqual(code, 2, out)
                self.assertNotIn("approved", out)

    def test_the_honest_flow_passes_by_full_names_after_a_fetch_with_no_tags(self):
        self.approve()
        self.git("add", "research")
        self.git("commit", "-qm", "research: approve T1")
        self.git("push", "-q", "origin", f"HEAD:refs/heads/{self.INT}")
        self.g(self.worker, "pull", "-q", "--no-rebase", "--no-tags", "origin", self.INT)
        (self.worker / "src/a.c").write_text("fixed\n")
        self.g(self.worker, "commit", "-qam", "work\n\nTask: T1")
        self.g(self.worker, "push", "-q", "origin", "w")
        self.git("fetch", "-q", "--no-tags", "origin")
        code, out = run_tool(self, "commits", f"refs/remotes/origin/{self.INT}..refs/remotes/origin/w")
        self.assertEqual(code, 0, out)
        self.assertIn("task T1 approved", out)

    def test_a_worker_branch_typed_as_base_is_refused(self):
        """Fourth review, L3: the worker pushes a branch named like an integration branch at its forged approval."""
        self.forge(f"refs/heads/{self.INT}-approved")
        code, out = run_tool(self, "commits", f"refs/remotes/origin/{self.INT}-approved..refs/remotes/origin/w")
        self.assertEqual(code, 2, out)
        self.assertIn(f"refs/remotes/origin/{self.INT}", out)
        self.assertNotIn("task T1 approved", out)

    def test_a_worker_branch_whose_marker_names_itself_is_refused(self):
        """L3: the worker also rewrites the marker on its branch to name that branch."""
        (self.worker / "research/.gate").write_text(f"on refs/remotes/origin/{self.INT}-approved\n")
        self.g(self.worker, "commit", "-qam", "marker")
        self.forge(f"refs/heads/{self.INT}-approved")
        code, out = run_tool(self, "commits", f"refs/remotes/origin/{self.INT}-approved..refs/remotes/origin/w")
        self.assertEqual(code, 2, out)
        self.assertIn("names", out)
        self.assertNotIn("task T1 approved", out)

    def test_a_range_with_no_commits_says_so(self):
        """L3: an empty range is not a pass."""
        self.git("fetch", "-q", "--no-tags", "origin")
        code, out = run_tool(self, "commits", f"refs/remotes/origin/{self.INT}..refs/remotes/origin/{self.INT}")
        self.assertEqual(code, 5, out)
        self.assertIn("no commits", out)
        self.g(self.worker, "push", "-q", "origin", "w")
        self.git("fetch", "-q", "--no-tags", "origin")
        self.assertEqual(run_tool(self, "commits", "refs/remotes/origin/w..refs/remotes/origin/w")[0], 2)

    def test_a_worker_branch_with_no_marker_typed_as_base_is_refused(self):
        """Fifth review, L5: the worker deletes the marker on a branch at its forged approval and types
        that branch as BASE. An unmarked BASE is refused once any fetched branch carries the gate,
        whatever the integration branch is called."""
        self.g(self.worker, "rm", "-q", "research/.gate")
        self.g(self.worker, "commit", "-qm", "no gate")
        self.forge("refs/heads/evil")
        code, out = run_tool(self, "commits", "refs/remotes/origin/evil..refs/remotes/origin/w")
        self.assertEqual(code, 2, out)
        self.assertIn("older than the gate", out)
        self.assertNotIn("not judged", out)

    def test_an_older_integration_marker_does_not_let_a_self_named_branch_pass(self):
        """Fifth review, L6: the integration branch still carries the marker from before fix round 4
        ("on" alone). A worker branch whose marker names itself, typed as BASE, must not pass: a marker
        that names no branch disagrees with one that names a branch."""
        self.put("research/.gate", "on\n")
        self.git("commit", "-qam", "the old marker")
        self.git("push", "-q", "origin", f"HEAD:refs/heads/{self.INT}")
        (self.worker / "research/.gate").write_text(f"on refs/remotes/origin/{self.INT}-approved\n")
        self.g(self.worker, "commit", "-qam", "marker")
        self.forge(f"refs/heads/{self.INT}-approved")
        code, out = run_tool(self, "commits", f"refs/remotes/origin/{self.INT}-approved..refs/remotes/origin/w")
        self.assertEqual(code, 2, out)
        self.assertIn(f"refs/remotes/origin/{self.INT}'s", out)
        self.assertNotIn("task T1 approved", out)

    def test_a_fetched_marker_that_names_no_branch_is_a_second_claim(self):
        """L6: with the real BASE, a worker branch whose marker exists but names no branch is counted,
        not skipped. It blocks as a self-named marker already does, and the refusal names it."""
        (self.worker / "research/.gate").write_text("on\n")
        self.g(self.worker, "commit", "-qam", "marker")
        self.g(self.worker, "push", "-q", "origin", "w")
        self.git("fetch", "-q", "--no-tags", "origin")
        code, out = run_tool(self, "commits", f"refs/remotes/origin/{self.INT}..refs/remotes/origin/w")
        self.assertEqual(code, 2, out)
        self.assertIn("refs/remotes/origin/w's", out)


class BaseByFullNameDev(BaseByFullName):
    """Fifth review, L5: every check above, with an integration branch named outside `main` and
    `integration/**`, as a marker written by hand (not by `arm`, which now refuses such names) would name."""

    INT = "dev"


class BaseByFullNameMain(BaseByFullName):
    """L5's control: the same with the integration branch on `main`."""

    INT = "main"


class ArmPins(Case):
    """Fourth review, L3 and L4: `arm` takes the integration branch's full remote-tracking name
    only, and writes it into the marker; `commits` takes no other BASE."""

    def setUp(self):
        super().setUp()
        self.git("rm", "-q", "research/.gate")
        self.put("research/.gitignore", ".task\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "before the gate")
        self.git("update-ref", "refs/remotes/origin/integration/x", "HEAD")

    def test_arm_refuses_a_short_name(self):
        for ref in ("origin/integration/x", "remotes/origin/integration/x", "integration/x", self.git("rev-parse", "HEAD")):
            with self.subTest(ref=ref):
                code, out = run_tool(self, "arm", ref)
                self.assertEqual(code, 2, out)
                self.assertFalse((self.r / ".gate").exists())

    def test_arm_refuses_a_branch_the_hook_would_not_count(self):
        """Fifth review, L5: the hook counts a fetched branch as armed only under `main` and
        `integration/**` (core.armed_refs), so `arm` takes no other name."""
        for name in ("dev", "integrations/x", "mainline", "release/main-x"):
            with self.subTest(name=name):
                self.git("update-ref", f"refs/remotes/origin/{name}", "HEAD")
                code, out = run_tool(self, "arm", f"refs/remotes/origin/{name}")
                self.assertEqual(code, 2, out)
                self.assertIn("integration/", out)
                self.assertFalse((self.r / ".gate").exists())

    def test_arm_takes_main(self):
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        code, out = run_tool(self, "arm", "refs/remotes/origin/main")
        self.assertEqual(code, 0, out)
        self.assertEqual((self.r / ".gate").read_text(), "on refs/remotes/origin/main\n")

    def test_arm_refuses_a_name_a_tag_shadows(self):
        self.git("tag", "refs/remotes/origin/integration/x", "HEAD")
        code, out = run_tool(self, "arm", "refs/remotes/origin/integration/x")
        self.assertEqual(code, 2, out)
        self.assertIn("ambiguous", out)

    def test_arm_writes_the_full_name_and_commits_takes_no_other_base(self):
        code, out = run_tool(self, "arm", "refs/remotes/origin/integration/x")
        self.assertEqual(code, 0, out)
        self.assertEqual((self.r / ".gate").read_text(), "on refs/remotes/origin/integration/x\n")
        self.git("add", "research")
        self.git("commit", "-qm", "arm")
        base = self.git("rev-parse", "HEAD")
        self.arm_ref(base)
        self.git("update-ref", "refs/remotes/origin/integration/y", base)
        self.put("src/a.c", "x")
        self.git("commit", "-qam", "x")
        code, out = run_tool(self, "commits", "refs/remotes/origin/integration/x..HEAD")
        self.assertEqual(code, 1, out)
        code, out = run_tool(self, "commits", "refs/remotes/origin/integration/y..HEAD")
        self.assertEqual(code, 2, out)
        self.assertIn("refs/remotes/origin/integration/x", out)

    def test_an_older_marker_is_refused_clearly(self):
        """A marker from before fix round 4 names no branch: the hook still counts it, `commits` refuses it."""
        self.put("research/.gate", "on\n")
        self.git("add", "research")
        self.git("commit", "-qm", "arm the old way")
        self.refused(self.edit())
        base = self.git("rev-parse", "HEAD")
        self.put("src/a.c", "x")
        self.git("commit", "-qam", "x")
        code, out = run_tool(self, "commits", f"{self.fetched(base)}..HEAD")
        self.assertEqual(code, 2, out)
        self.assertIn("names no integration branch", out)


class Off(Case):
    """H2: nothing happens unless RESEARCH_GATE=on, and nothing is refused outside an armed repository."""

    def copy_plugin(self):
        shutil.copytree(GATE / "plugin", self.tmp / "plugin")
        self.plugin = self.tmp / "plugin"

    def other(self):
        d = self.tmp / "other"
        subprocess.run(["git", "init", "-q", str(d)], env=self.env, check=True)
        return d

    def test_without_the_switch_nothing_happens(self):
        for v in ("", "off", "ON", "1"):
            self.allowed(self.edit(env=dict(self.env, RESEARCH_GATE=v)))
            self.allowed(self.raw("{", env=dict(self.env, RESEARCH_GATE=v)))

    def test_log_mode_writes_the_reason_and_refuses_nothing(self):
        log = self.tmp / "gate.log"
        env = dict(self.env, RESEARCH_GATE_MODE="log", RESEARCH_GATE_LOG=str(log))
        self.allowed(self.edit(env=env))
        self.assertIn("T1", log.read_text())
        self.allowed(self.edit(env=dict(env, RESEARCH_GATE_LOG="/nonexistent/x")))
        self.refused(self.edit(env=dict(env, RESEARCH_GATE_MODE="other")))

    def test_a_missing_plugin_folder_is_no_decision(self):
        # `sh <missing file>` exits 2 under dash, which Claude Code reads as a refusal.
        self.plugin = self.tmp / "gone"
        self.allowed(self.edit())

    def test_a_broken_python_refuses_only_in_an_armed_repository(self):
        self.copy_plugin()
        (self.plugin / "gate/hook.py").write_text("import nothing_like_this\n")
        other = self.other()
        self.refused(self.edit())
        self.refused(self.bash("ls"))
        self.allowed(self.bash("git commit", cwd=other))
        for f in (other / "x", self.tmp / "x"):
            self.allowed(self.call("Write", {"file_path": str(f), "content": '"file_path": "/x"'}))
        self.allowed(self.raw("{", cwd=self.tmp))

    def test_broken_modules_refuse_only_in_an_armed_repository(self):
        self.copy_plugin()
        for name in ("core.py", "shell.py"):
            (self.plugin / "gate" / name).write_text("raise RuntimeError\n")
            self.refused(self.edit())
            self.allowed(self.bash("git commit", cwd=self.other()))

    def test_a_broken_git_outside_an_armed_repository_is_no_decision(self):
        other = self.other()
        edit = {"file_path": str(other / "a"), "old_string": "a", "new_string": "b"}
        self.allowed(self.call("Edit", edit, cwd=other, env={"PATH": "/nonexistent", "HOME": str(self.tmp)}))
        stub = self.tmp / "bin/git"
        stub.parent.mkdir()
        stub.write_text("#!/bin/sh\necho 'You have not agreed to the Xcode license agreements' >&2\nexit 69\n")
        stub.chmod(0o755)
        self.allowed(self.call("Edit", edit, cwd=other, env=dict(self.env, PATH=f"{stub.parent}:/usr/bin:/bin")))
        (other / ".git/config").write_text("[broken\n")
        self.allowed(self.call("Edit", edit, cwd=other))
        self.allowed(self.bash("git commit; echo 'open", cwd=other))

    def test_bad_input_outside_an_armed_repository_is_no_decision(self):
        for data in ("", "{", "[]", "{}", json.dumps({"tool_name": "Edit", "tool_input": {}, "cwd": str(self.tmp)})):
            self.allowed(self.raw(data, cwd=self.tmp))

    def test_a_gate_files_text_is_cut_in_the_reason(self):
        self.approve(verdict="x" * 5000)
        self.assertLess(len(self.edit().stdout), 600)


class OldBranches(Case):
    """H1 and M4: a branch from before the marker, or from before a close, opens nothing."""

    def setUp(self):
        super().setUp()
        self.armed = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "--orphan", "pre")
        self.git("rm", "-rqf", ".")
        self.put("src/a.c", "int a;\nint b;\n")
        self.git("add", "src")
        self.git("commit", "-qm", "before the marker")
        self.old = self.git("rev-parse", "HEAD")
        self.put("research/.gate", PIN)
        self.put("research/.gitignore", ".task\n")
        self.git("add", "research")
        self.git("commit", "-qm", "arm")
        self.base = self.git("rev-parse", "HEAD")

    def judge(self, rng=None):
        return run_tool(self, "commits", rng or f"{self.fetched(self.base)}..HEAD")

    def test_the_hook_holds_on_a_branch_without_the_marker(self):
        self.git("checkout", "-q", "-b", "w", self.old)
        self.allowed(self.edit())
        self.arm_ref(self.base)
        self.refused(self.edit())
        self.refused(self.bash("git commit -m x"))

    def test_work_on_a_branch_from_before_the_marker_fails(self):
        self.git("checkout", "-q", "-b", "w", self.old)
        self.put("src/evil.c", "x")
        self.git("add", "src")
        self.git("commit", "-qm", "x")
        self.git("checkout", "-q", "pre")
        self.git("merge", "-q", "--no-ff", "-m", "m", "w")
        code, out = self.judge()
        self.assertEqual(code, 1, out)

    def test_an_orphan_branch_fails(self):
        self.git("checkout", "-q", "--orphan", "o")
        self.git("rm", "-rqf", ".")
        self.put("src/evil.c", "x")
        self.git("add", "src")
        self.git("commit", "-qm", "x")
        self.git("checkout", "-q", "pre")
        self.git("merge", "-q", "--allow-unrelated-histories", "--no-ff", "-m", "m", "o")
        self.assertEqual(self.judge()[0], 1)

    def test_a_commit_the_base_waives_passes_and_the_list_is_written_once(self):
        self.git("checkout", "-q", "-b", "w", self.old)
        self.put("src/lane.c", "x")
        self.git("add", "src")
        self.git("commit", "-qm", "open before the gate")
        self.git("update-ref", "refs/remotes/origin/lane", "HEAD")
        self.git("checkout", "-q", "-b", "int", self.old)
        self.git("update-ref", "refs/remotes/origin/integration/x", "HEAD")
        code, out = run_tool(self, "arm", "refs/remotes/origin/integration/x")
        self.assertEqual(code, 0, out)
        self.git("add", "research")
        self.git("commit", "-qm", "arm")
        self.base = self.git("rev-parse", "HEAD")
        self.arm_ref(self.base)
        rng = "refs/remotes/origin/integration/x..HEAD"
        self.git("merge", "-q", "--no-ff", "-m", "m", "w")
        code, out = self.judge(rng)
        self.assertEqual(code, 0, out)
        self.assertIn("waived", out)
        self.put("research/pregate.txt", "0" * 40 + "\n")
        self.git("commit", "-qam", "more waivers")
        self.assertEqual(self.judge(rng)[0], 1)

    def test_a_range_is_two_dots_from_an_armed_base(self):
        for rng in (f"{self.base}...HEAD", "HEAD", "..HEAD", f"{self.base}..", "--all..HEAD"):
            self.assertEqual(self.judge(rng)[0], 2, rng)
        self.arm_ref(self.base)
        self.assertEqual(self.judge(f"{self.old}..HEAD")[0], 2)
        # Fourth review, N5: a sha is refused earlier, as "not a full name"; this reaches the gate's age.
        code, out = self.judge(f"{self.fetched(self.old)}..HEAD")
        self.assertEqual(code, 2, out)
        self.assertIn("older than the gate", out)

    def test_a_closed_task_opens_nothing_on_an_older_branch(self):
        self.put("research/.task", "T1\n")
        self.approve()
        self.git("add", "research")
        self.git("commit", "-qm", "r")
        self.git("branch", "w")
        self.assertEqual(run_tool(self, "close", "T1")[0], 0)
        self.git("add", "-A", "research")
        self.git("commit", "-qm", "close")
        self.base = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "w")
        self.allowed(self.edit())
        self.arm_ref(self.base)
        self.refused(self.edit(), "closed")
        self.put("src/a.c", "x")
        self.git("commit", "-qam", "x\n\nTask: T1")
        self.assertIn("closed", self.judge()[1])

    def test_git_replace_hides_nothing(self):
        self.put("src/a.c", "evil")
        self.git("commit", "-qam", "x")
        evil = self.git("rev-parse", "HEAD")
        self.git("replace", evil, self.git("commit-tree", "-p", self.base, "-m", "x", f"{self.base}^{{tree}}"))
        self.assertEqual(self.judge()[0], 1)


class Corners(Case):
    def test_a_merge_that_drops_an_approved_change_fails(self):
        self.put("research/.gitignore", ".task\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "i")
        base = self.git("rev-parse", "HEAD")
        self.git("branch", "w")
        self.approve()
        self.put("src/a.c", "fixed")
        self.git("add", "-A")
        self.git("commit", "-qm", "x\n\nTask: T1")
        self.git("checkout", "-q", "w")
        self.git("commit", "-q", "--allow-empty", "-m", "e")
        self.git("merge", "-q", "-s", "ours", "-m", "m", "main")
        self.assertEqual(run_tool(self, "commits", f"{self.fetched(base)}..HEAD")[0], 1)

    def test_only_the_gates_own_files_pass_with_no_task(self):
        base = self.git("rev-parse", "HEAD")
        self.put("research/run.sh", "evil")
        self.git("add", "research/run.sh")
        self.git("commit", "-qm", "x")
        self.assertEqual(run_tool(self, "commits", f"{self.fetched(base)}..HEAD")[0], 1)

    def test_a_second_name_for_a_file_is_refused(self):
        os.link(self.repo / "src/a.c", self.r / "X.json")
        self.refused(self.bash("echo x > research/X.json"))
        self.refused(self.call("Write", {"file_path": str(self.r / "X.json"), "content": ""}))
        self.refused(self.bash("ln src/a.c research/Y.json"))

    def test_a_repository_made_inside_does_not_hide_the_outer_one(self):
        self.git("init", "-q", "src")
        self.refused(self.edit())
        self.git("worktree", "add", "-q", "--detach", str(self.repo / "wt"))
        self.put("wt/research/.task", "T2\n")
        rec = self.put("wt/research/T2.json", record("T2"))
        self.put("wt/research/T2.approved", approval(rec.read_bytes(), "T2"))
        self.allowed(self.edit("wt/src/a.c"))

    def test_rules_plans_and_instructions_are_never_exempt(self):
        for p in (
            "CLAUDE.md",
            "docs/CLAUDE.md",
            "docs/AGENTS.md",
            "docs/x/SKILL.md",
            "plans/x.md",
            "docs/rules_of_engagement.md",
            "plans/parallel/kit_plan.md",
            "README.md",
        ):
            for cls in ("status-doc", "typo"):
                if (cls, p) == ("typo", "README.md"):
                    continue
                self.put("research/T1.exempt.json", {"schema": 1, "task": "T1", "class": cls, "paths": [p], "reason": "r"})
                with self.subTest(p=p, cls=cls):
                    self.refused(self.edit(p))
        self.put(
            "research/T1.exempt.json",
            {"schema": 1, "task": "T1", "class": "status-doc", "paths": ["plans/parallel/s.md"], "reason": "r"},
        )
        self.allowed(self.edit("plans/parallel/s.md"))

    def test_more_plain_shell_forms(self):
        for c in (
            "((x = 1 << 2))\ngit commit",
            "bash -o pipefail -c 'git commit'",
            "sudo -u root git commit",
            "timeout -s KILL 5 git commit",
            "env -u X git commit",
            "git stash pop",
            "git reset --hard",
            "git checkout HEAD~1 -- src/a.c",
            "git pull",
            "git rebase x",
            # The second review's small M6 misses. bash 5.2 refuses `((git commit))` as bad arithmetic;
            # dash (/bin/sh here) runs it as two subshells (both run).
            "git checkout HEAD~1 src/a.c",
            "git checkout -b x HEAD~1 src/a.c",
            "((git commit -m x))",
            "sh -c '((git commit -m x))'",
            "echo [[ ; git commit",
        ):
            with self.subTest(c=c):
                self.refused(self.bash(c))
        self.refused(self.bash('cd repo; echo x > "$F"', cwd=self.tmp))

    def test_more_that_is_no_write(self):
        for c in (
            "[[ a > b ]]",
            "if [[ a > b && c < d ]]; then ls; fi",
            "(( 3 > 2 ))",
            "echo $'it\\'s'",
            "git commit --dry-run",
            "git restore --staged x",
            "git pull --ff-only",
            "git rebase --abort",
            "git checkout main",
            "git checkout -b x main",
            "((n++))",
            "(( a < b ))",
            "((x = y << 2))",
            "! [[ a > b ]]",
            "git stash list",
            "git reset -q",
        ):
            with self.subTest(c=c):
                self.allowed(self.bash(c))

    def test_many_targets_are_quick(self):
        self.approve()
        t = time.monotonic()
        self.allowed(self.bash("rm " + " ".join(f"src/f{i}" for i in range(3000))))
        self.assertLess(time.monotonic() - t, 5)


class Reviewer(unittest.TestCase):
    def test_it_is_started_with_reading_tools_only(self):
        head = (GATE / "plugin/agents/reviewer.md").read_text().split("---")[1]
        self.assertIn("\ntools: Read, Grep, WebFetch\n", head)


class Plugin(unittest.TestCase):
    def test_the_hooks_command_and_folder(self):
        groups = json.loads((GATE / "plugin/hooks/hooks.json").read_text())["hooks"]["PreToolUse"]
        self.assertEqual({t for g in groups for t in g["matcher"].split("|")}, {"Edit", "Write", "NotebookEdit", "Bash"})
        hooks = [h for g in groups for h in g["hooks"]]
        self.assertTrue(all(h == hooks[0] for h in hooks))
        # H2: no onFailure until a live run has shown what it does.
        self.assertNotIn("onFailure", hooks[0])
        # claude.com/docs/plugins/platform-support: a top-level bin/ cannot be installed on an account.
        self.assertFalse((GATE / "plugin/bin").exists())


if __name__ == "__main__":
    unittest.main()
