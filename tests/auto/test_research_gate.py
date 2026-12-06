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
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "scripts/auto/research-gate"
HOOK = GATE / "plugin/gate/hook.py"
TRANSCRIPT = "a1b2c3d4e5f60718"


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


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.repo = self.tmp / "repo"
        self.r = self.repo / "research"
        self.r.mkdir(parents=True)
        self.r.chmod(0o755)
        self.env = {"PATH": os.environ["PATH"], "HOME": str(self.tmp), "GIT_CONFIG_NOSYSTEM": "1"}
        for who in ("AUTHOR", "COMMITTER"):
            self.env[f"GIT_{who}_NAME"], self.env[f"GIT_{who}_EMAIL"] = "t", "t@example.invalid"
        self.git("init", "-q", "-b", "main")
        self.put("src/a.c", "int a;\nint b;\n")
        self.put("research/.gate", "on\n")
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

    def raw(self, data, env=None):
        return subprocess.run(
            [sys.executable, "-I", "-B", str(HOOK)], input=data, env=env or self.env, capture_output=True, text=True
        )

    def call(self, tool, inp, cwd=None, **extra):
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
        return self.raw(json.dumps(d))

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

    def test_git_that_cannot_run_is_refused(self):
        (self.r / ".gate").unlink()
        d = {
            "cwd": str(self.repo),
            "hook_event_name": "PreToolUse",
            "tool_name": "Edit",
            "tool_input": {"file_path": str(self.repo / "src/a.c"), "old_string": "a", "new_string": "b"},
        }
        self.refused(self.raw(json.dumps(d), env={"PATH": "/nonexistent", "HOME": str(self.tmp)}))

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

    def approve_run(self, ratings=("supports", "supports"), transcript=TRANSCRIPT, sha=None):
        rv = {
            "task": "T1",
            "record_sha256": sha or hashlib.sha256(self.rec.read_bytes()).hexdigest(),
            "missing": "a source at 1.2.3",
            "sources": [{"n": i + 1, "rating": r, "kind_ok": True, "version_ok": True, "why": ""} for i, r in enumerate(ratings)],
        }
        p = self.tmp / "review.json"
        p.write_text(json.dumps(rv))
        return self.run_gate("approve", "T1", "--review", str(p), "--transcript", transcript)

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

    def test_the_audit_lists_an_approval_with_no_transcript(self):
        self.approve_run()
        t = self.tmp / "tr"
        t.mkdir()
        log = t / f"agent-{TRANSCRIPT}.jsonl"
        log.write_text(hashlib.sha256(self.rec.read_bytes()).hexdigest())
        self.assertEqual(self.run_gate("audit", "--transcripts", str(t))[0], 0)
        log.write_text("another review")
        self.assertIn("never names this record", self.run_gate("audit", "--transcripts", str(t))[1])
        log.unlink()
        self.assertIn("not found", self.run_gate("audit", "--transcripts", str(t))[1])
        self.put("research/T1.approved", approval(self.rec.read_bytes(), reviewer_transcript=None))
        code, out = self.run_gate("audit")
        self.assertEqual(code, 1)
        self.assertIn("T1: no reviewer transcript", out)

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
            [sys.executable, str(GATE / "rgate.py"), "--repo", str(self.repo), "commits", f"{self.base}..HEAD"],
            env=self.env,
            capture_output=True,
            text=True,
        )
        return p.returncode, p.stdout + p.stderr

    def test_a_commit_with_an_approval_passes(self):
        self.approve()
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
        self.approve()
        self.put("src/b.c", "b")
        self.commit()
        self.git("checkout", "-q", "-b", "other", self.base)
        self.approve("T2")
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
        self.commit()
        self.put("src/a.c", "y")
        self.git("commit", "-qam", "x\n\nTask: T1")
        with self.assertRaises(subprocess.CalledProcessError):
            self.git("commit", "-q", "--allow-empty", "-m", "x\n\nTask: T2")


class Plugin(unittest.TestCase):
    def test_the_hook_fails_closed_and_the_plugin_can_be_uploaded(self):
        groups = json.loads((GATE / "plugin/hooks/hooks.json").read_text())["hooks"]["PreToolUse"]
        self.assertEqual({t for g in groups for t in g["matcher"].split("|")}, {"Edit", "Write", "NotebookEdit", "Bash"})
        for g in groups:
            for h in g["hooks"]:
                self.assertEqual((h["type"], h["onFailure"]), ("command", "block"))
                self.assertEqual(h["args"][-1], "${CLAUDE_PLUGIN_ROOT}/gate/hook.py")
        # claude.com/docs/plugins/platform-support: a top-level bin/ cannot be installed on an account.
        self.assertFalse((GATE / "plugin/bin").exists())


if __name__ == "__main__":
    unittest.main()
