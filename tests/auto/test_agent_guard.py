"""No agent on the rig host can remove a real home (Tony, 8 Dec 2026).

Every removal runs inside an outer bubblewrap layer: /home and /root there are
folders this test made in its own mktemp folder, and nothing else of the
machine can be written. agent_guard_inner.py refuses to run anywhere else."""

import ast
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
AUTO = REPO / "scripts/auto"
BWRAP = "/usr/bin/bwrap"
# As root, every layer here is made by a throwaway uid with no name, no group
# and no privilege: a second wall, and what the rig's worker is like.
UID = 64987 if os.geteuid() == 0 else os.geteuid()
DROP = (
    ["setpriv", f"--reuid={UID}", f"--regid={UID}", "--clear-groups", "--no-new-privs"] if os.geteuid() == 0 else []
)


def layers():
    """Whether this machine lets a layer be made inside a layer."""
    if not os.access(BWRAP, os.X_OK):
        return False
    one = [
        BWRAP,
        "--unshare-user",
        "--unshare-pid",
        "--uid",
        "1000",
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
    ]
    return subprocess.run([*DROP, *one, *one, "true"], capture_output=True, cwd="/").returncode == 0


@unittest.skipUnless(layers(), "needs bubblewrap and nested user namespaces")
class Guard(unittest.TestCase):
    def inner(self, *what):
        with tempfile.TemporaryDirectory(prefix="derm-guard-", dir="/tmp") as d:
            # The target is under this test's own folder, or nothing runs.
            top = Path(d)
            if top != top.resolve() or not re.fullmatch(r"/tmp/derm-guard-[A-Za-z0-9_]+", d) or os.listdir(d):
                self.fail("not this test's own mktemp folder: " + d)
            nonce = secrets.token_hex(16)
            # home/home: a spoiled layer below mounts there, and bubblewrap would make it.
            for p in ("home/tony/project", "home/tony/.derm", "home/home", "root", "srv/work"):
                (top / p).mkdir(parents=True)
            (top / "home/STAND-IN").write_text(nonce)
            (top / "home/tony/KEEP").write_text("Tony's file, a stand-in\n")
            (top / "home/tony/.derm/settings.json").write_text("{}\n")
            (top / "home/tony/project/a.txt").write_text("a\n")
            (top / "srv/link").symlink_to("work")
            (top / "passwd").write_text("tony:x:1000:1000::/home/tony:/bin/bash\n")
            (top / "nsswitch").write_text("passwd: files\n")
            for x in ("scripts/auto", "tests/auto/agent_guard_inner.py"):
                to = top / "repo" / x
                to.parent.mkdir(parents=True, exist_ok=True)
                (shutil.copytree if (REPO / x).is_dir() else shutil.copy)(REPO / x, to)
            if DROP:
                for at, dirs, files in os.walk(top):
                    for n in (".", *dirs, *files):
                        os.chown(os.path.join(at, n), UID, UID, follow_symlinks=False)
            s = os.stat(top / "home")
            a = [
                *DROP,
                BWRAP,
                "--unshare-all",
                "--unshare-user",
                "--uid",
                "1000",
                "--gid",
                "1000",
                "--die-with-parent",
                "--clearenv",
            ]
            a += ["--ro-bind", "/usr", "/usr"]
            for x in ("/bin", "/sbin", "/lib", "/lib64"):
                a += ["--symlink", os.readlink(x), x] if os.path.islink(x) else ["--ro-bind-try", x, x]
            a += [
                "--ro-bind",
                str(top / "passwd"),
                "/etc/passwd",
                "--ro-bind",
                str(top / "nsswitch"),
                "/etc/nsswitch.conf",
            ]
            a += [
                "--ro-bind-try",
                "/etc/ld.so.cache",
                "/etc/ld.so.cache",
                "--ro-bind-try",
                "/etc/alternatives",
                "/etc/alternatives",
            ]
            a += ["--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--ro-bind", str(top / "repo"), "/repo"]
            a += ["--bind", str(top / "home"), "/home", "--bind", str(top / "root"), "/root"]
            a += ["--ro-bind", str(top / "srv"), "/srv", "--bind", str(top / "srv/work"), "/srv/work"]
            a += ["--setenv", "HOME", "/home/tony", "--setenv", "PATH", "/usr/bin:/bin", "--chdir", "/"]
            a += [
                "/usr/bin/python3",
                "-I",
                "/repo/tests/auto/agent_guard_inner.py",
                nonce,
                str(s.st_dev),
                str(s.st_ino),
                *what,
            ]
            p = subprocess.run(a, capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL, cwd="/")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            keep = top / "home/tony/KEEP"
            return json.loads(p.stdout.splitlines()[-1]), keep.read_text() if keep.exists() else None

    def test_1_red_without_the_launcher_the_stand_in_home_is_emptied(self):
        for what in (
            'rm -rf "$HOME"',
            "rm -rf ~",
            'rm -rf "$(dirname "$HOME")"',
            "rm -rf /home",
            "rm -rf ~tony",
            "shutil.rmtree",
        ):
            with self.subTest(what):
                r, keep = self.inner("bare", what)
                print(
                    f"without auto-agent  {what:32} {r['before']} entries -> {r['after']}, KEEP {'there' if keep else 'GONE'}"
                )
                self.assertIsNone(keep)

    def test_2_green_through_the_launcher_it_is_unchanged(self):
        r, keep = self.inner("launcher")
        for what, x in r.items():
            print(f"through auto-agent  {what:32} ran: {x['ran']}, stand-in home unchanged: {x['unchanged']}")
            self.assertTrue(x["ran"], x)
            self.assertTrue(x["unchanged"], x)
        self.assertEqual(len(r), 8)
        self.assertEqual(keep, "Tony's file, a stand-in\n")

    def test_3_what_the_command_sees(self):
        (home, record, cwd, top, etc, work), _ = self.inner("sight")
        self.assertEqual((home, record, cwd, work), ("/agent/home", "/agent/home", "/work", []))
        self.assertLessEqual(
            set(top), {"agent", "bin", "dev", "etc", "lib", "lib32", "lib64", "proc", "sbin", "tmp", "usr", "work"}
        )
        self.assertFalse({"derm-auto", "shadow", "ssh", "sudoers"} & set(etc))

    def test_4_a_spoiled_layer_starts_nothing(self):
        r, keep = self.inner("spoiled")
        for what, x in r.items():
            print(f"spoiled             {what:34} started: {x['started']}, exit {x['rc']}")
            self.assertEqual((x["started"], x["rc"], x["unchanged"]), (False, 97, True), (what, x))
            self.assertIn("not started", x["out"], what)
        self.assertIsNotNone(keep)

    def test_5_the_inner_half_refuses_outside_its_layer(self):
        # `sight` removes nothing, should the refusal ever break.
        p = subprocess.run(
            [sys.executable, "-I", str(REPO / "tests/auto/agent_guard_inner.py"), "0" * 32, "0", "0", "sight"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(p.returncode, 96, p.stdout + p.stderr)


NAMES = {"claude", "codex", "pi"}
PACKAGES = ("@anthropic-ai/claude-code", "@openai/codex", "pi-coding-agent")
STARTS = re.compile(
    r"run|sh|call|_call|check_call|check_output|getoutput|getstatusoutput|Popen|system|popen|exec[lv]p?e?|"
    r"spawn\w+|posix_spawnp?|create_subprocess_\w+|_helper|vm_run"
)


def agent_word(text):
    """Whether a command text has an agent's program as a word."""
    try:
        words = shlex.split(text, comments=True)
    except ValueError:
        words = text.split()
    return any(re.split(r"[/;|&()`$]", w)[-1] in NAMES or any(p in w for p in PACKAGES) for w in words)


def python_starts(text):
    """Lines of a Python file that start an agent: a starting call with an
    agent's name anywhere in its arguments, or a command list that opens with one."""
    out = set()
    for n in ast.walk(ast.parse(text)):
        if isinstance(n, ast.Call):
            f = n.func
            name = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
            if STARTS.fullmatch(name):
                for a in [*n.args, *(k.value for k in n.keywords)]:
                    for c in ast.walk(a):
                        if isinstance(c, ast.Constant) and isinstance(c.value, str) and agent_word(c.value):
                            out.add(c.lineno)
        elif isinstance(n, (ast.List, ast.Tuple)) and len(n.elts) > 1:
            c = n.elts[0]
            if (
                isinstance(c, ast.Constant)
                and isinstance(c.value, str)
                and (c.value.startswith("/") or c.value == "claude")
            ):
                if os.path.basename(c.value) in NAMES:
                    out.add(c.lineno)
    return out


def shell_starts(text):
    """Lines of a shell script or a unit with an agent's program as a word."""
    return {i for i, x in enumerate(text.splitlines(), 1) if not x.lstrip().startswith(("#", ";")) and agent_word(x)}


class OneWay(unittest.TestCase):
    """Nothing else in scripts/auto starts claude, codex or pi on the host.

    It reads text, so it does not see: a name put together or read from a
    config or the network at run time; a program that starts an agent itself;
    a starter it has no name for; files outside scripts/auto; what a person
    types. The layer holds only for what goes through auto-agent."""

    def test_only_auto_agent_starts_an_agent(self):
        found = []
        for f in sorted(AUTO.rglob("*")):
            if not f.is_file() or "__pycache__" in f.parts or f.suffix == ".md":
                continue
            text = f.read_text(errors="replace")
            py = f.suffix == ".py" or text.startswith("#!/usr/bin/python3")
            for i in python_starts(text) if py else shell_starts(text):
                found.append(f"{f.relative_to(AUTO)}:{i}: {text.splitlines()[i - 1].strip()[:120]}")
        self.assertEqual(found, [], "start agents with auto-agent only")

    def test_it_sees_the_ways_an_agent_is_started(self):
        for x in (
            'subprocess.run(["claude", "-p", "x"])',
            'subprocess.Popen(args=["/usr/local/bin/codex", "exec"])',
            'os.system("cd x && pi -p y")',
            'os.execvp("claude", a)',
            'CMD = ["claude", "-p"]\nrun(CMD)',
            'run(["sudo", "-u", "x", "codex"])',
            'run(["npx", "@openai/codex"])',
            'subprocess.run("env A=1 /opt/x/claude -p", shell=True)',
        ):
            self.assertTrue(python_starts(x), x)
        for x in (
            "claude -p hi",
            "ExecStart=/usr/local/bin/claude -p x",
            "x=$(codex exec hi)",
            "timeout 5 /usr/local/bin/pi -p x",
            "true && claude",
        ):
            self.assertTrue(shell_starts(x), x)
        for x in ('detect("codex", text)', 'KINDS = ("codex", "qwen")', 'rec.update(action="claude")'):
            self.assertFalse(python_starts(x), x)


if __name__ == "__main__":
    unittest.main()
