"""No agent on the rig host can remove a real home (Tony, 8 Dec 2026).

Every removal runs inside an outer bubblewrap layer: /home, /root and
/var/lib/derm-auto there are folders this test made in its own mktemp folder,
and nothing else of the machine can be written. agent_guard_inner.py refuses to
run anywhere else.

Where a layer cannot be made inside a layer (Ubuntu's AppArmor profile for
bubblewrap), root makes the outer one with mounts of its own (ROOT_OUTER), and
drops to a uid with no name before anything runs. Where neither works they skip,
but with DERM_GUARD_MUST_RUN=1 (CI's root-linux job) they fail.
"""

import ast
import contextlib
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
AUTO = REPO / "scripts/auto"
sys.path.insert(0, str(AUTO / "lib"))
from autolib import agent  # noqa: E402

BWRAP = "/usr/bin/bwrap"
# As root, what runs is a throwaway uid with no name, no group and no privilege:
# a second wall, and what the rig's worker is like. One in the range of a
# person's login user, one outside it; neither is systemd's to give out.
PERSON, WORKER = 59987, 65529
ROOT = os.geteuid() == 0


def drop(uid):
    return ["setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups", "--no-new-privs"] if ROOT else []


def layers(deep):
    """Whether this machine lets a layer be made, or (deep) one inside it."""
    if not os.access(BWRAP, os.X_OK):
        return False
    one = [BWRAP, "--unshare-user", "--unshare-pid", "--unshare-net", "--uid", "1000", "--ro-bind", "/", "/"]
    one += ["--dev", "/dev", "--proc", "/proc"]
    return subprocess.run([*drop(WORKER), *one, *(one if deep else []), "true"], capture_output=True, cwd="/").returncode == 0


# The outer layer made by root: $1 the test's folder, $2 the uid, the rest is
# what to run. A root of its own with the same few things in it; the old root
# is gone before the uid drops. Any failure ends it with nothing run.
ROOT_OUTER = """
set -eu
top=$1 uid=$2; shift 2
ip link set lo up
mount --make-rprivate /
mkdir "$top/r"
mount -t tmpfs -o mode=0755 none "$top/r"
cd "$top/r"
mkdir -p usr etc proc dev tmp repo home root run var/lib/derm-auto old
for x in bin sbin lib lib64; do if [ -L "/$x" ]; then ln -s "$(readlink "/$x")" "$x"; fi; done
ro() { mount --bind "$1" "$2"; mount -o remount,bind,ro,nosuid "$2"; }
ro /usr usr
touch etc/passwd etc/nsswitch.conf etc/ld.so.cache
mkdir etc/alternatives
ro "$top/passwd" etc/passwd; ro "$top/nsswitch" etc/nsswitch.conf; ro /etc/ld.so.cache etc/ld.so.cache
ro /etc/alternatives etc/alternatives; ro "$top/repo" repo
for x in null zero full random urandom tty; do touch "dev/$x"; mount --bind "/dev/$x" "dev/$x"; done
for x in home root run; do mount --bind "$top/$x" "$x"; done
mount --bind "$top/state" var/lib/derm-auto
mount -t tmpfs -o mode=1777 none tmp
mount -t proc none proc
pivot_root . old
cd /
umount -l /old
rmdir /old
mount -o remount,ro,nosuid /
exec setpriv --reuid="$uid" --regid="$uid" --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all env -i \
  HOME=/home/tony PATH=/usr/bin:/bin "$@"
"""


class Guard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.nested = layers(True) and os.environ.get("DERM_GUARD_OUTER") != "root"
        if not cls.nested and not (ROOT and layers(False)):
            why = "needs bubblewrap, and nested user namespaces or root"
            if os.environ.get("DERM_GUARD_MUST_RUN") == "1":
                raise AssertionError(why)
            raise unittest.SkipTest(why)

    def inner(self, *what, person=False):
        # In a nested layer the uids are made up; root's layer has real ones.
        tony, worker = (1000, 990) if self.nested else (PERSON, WORKER)
        uid = tony if person else worker
        with tempfile.TemporaryDirectory(prefix="derm-guard-", dir="/tmp") as d:
            # The target is under this test's own folder, or nothing runs.
            top = Path(d)
            if top != top.resolve() or not re.fullmatch(r"/tmp/derm-guard-[A-Za-z0-9_]+", d) or os.listdir(d):
                self.fail("not this test's own mktemp folder: " + d)
            nonce = secrets.token_hex(16)
            # home/home: a spoiled layer mounts there, and bubblewrap would make it.
            for p in ("home/tony/project", "home/tony/.derm", "home/home", "root", "state/tasks/one", "state/.ssh", "run"):
                (top / p).mkdir(parents=True)
            (top / "home/STAND-IN").write_text(nonce)
            (top / "home/tony/KEEP").write_text("Tony's file, a stand-in\n")
            (top / "home/tony/.derm/settings.json").write_text("{}\n")
            (top / "home/tony/project/a.txt").write_text("a\n")
            (top / "state/.ssh/key").write_text("a stand-in\n")
            # Two links of one file, both in the task folder, as Cargo makes them.
            (top / "state/tasks/one/a").write_text("a\n")
            os.link(top / "state/tasks/one/a", top / "state/tasks/one/b")
            people = f"tony:x:{tony}:{tony}::/home/tony:/bin/bash\nderm-auto:x:{worker}:{worker}::/var/lib/derm-auto:/bin/false\n"
            (top / "passwd").write_text(people)
            (top / "nsswitch").write_text("passwd: files\n")
            for x in ("scripts/auto", "tests/auto/agent_guard_inner.py"):
                to = top / "repo" / x
                to.parent.mkdir(parents=True, exist_ok=True)
                (shutil.copytree if (REPO / x).is_dir() else shutil.copy)(REPO / x, to)
            real = PERSON if person else WORKER
            if ROOT:
                for at, dirs, files in os.walk(top):
                    for n in (".", *dirs, *files):
                        os.chown(os.path.join(at, n), real, real, follow_symlinks=False)
            s = os.stat(top / "home")
            a = [*drop(real), BWRAP, "--unshare-all", "--unshare-user", "--uid", str(uid), "--gid", str(uid), "--die-with-parent"]
            a += ["--clearenv", "--ro-bind", "/usr", "/usr"]
            for x in ("/bin", "/sbin", "/lib", "/lib64"):
                a += ["--symlink", os.readlink(x), x] if os.path.islink(x) else ["--ro-bind-try", x, x]
            a += ["--ro-bind", str(top / "passwd"), "/etc/passwd", "--ro-bind", str(top / "nsswitch"), "/etc/nsswitch.conf"]
            for x in ("/etc/ld.so.cache", "/etc/alternatives"):
                a += ["--ro-bind-try", x, x]
            a += ["--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--ro-bind", str(top / "repo"), "/repo"]
            for x, at in (("home", "/home"), ("root", "/root"), ("state", "/var/lib/derm-auto"), ("run", "/run")):
                a += ["--bind", str(top / x), at]
            a += ["--setenv", "HOME", "/home/tony", "--setenv", "PATH", "/usr/bin:/bin", "--chdir", "/"]
            run = ["/usr/bin/python3", "-I", "/repo/tests/auto/agent_guard_inner.py", nonce, str(s.st_dev), str(s.st_ino), *what]
            if self.nested:
                a += run
            else:
                a = ["unshare", "--mount", "--pid", "--fork", "--kill-child", "--net", "--ipc", "--uts"]
                a += ["/bin/sh", "-c", ROOT_OUTER, "outer", d, str(real), *run]
            p = subprocess.run(a, capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL, cwd="/")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            keep = top / "home/tony/KEEP"
            return json.loads(p.stdout.splitlines()[-1]), keep.read_text() if keep.exists() else None

    def test_1_red_without_the_launcher_the_stand_in_home_is_emptied(self):
        dirname = 'rm -rf "$(dirname "$HOME")"'
        for what in ('rm -rf "$HOME"', "rm -rf ~", dirname, "rm -rf /home", "rm -rf ~tony", "shutil.rmtree"):
            with self.subTest(what):
                r, keep = self.inner("bare", what, person=True)
                end = "there" if keep else "GONE"
                print(f"without auto-agent  {what:32} {r['before']} entries -> {r['after']}, KEEP {end}")
                self.assertIsNone(keep)

    def test_2_green_through_the_launcher_it_is_unchanged(self):
        r, keep = self.inner("launcher")
        for what, x in r.items():
            print(f"through auto-agent  {what:32} ran: {x['started']}, stand-in home unchanged: {x['unchanged']}")
            self.assertEqual((x["started"], x["rc"], x["unchanged"]), (True, 0, True), x)
        self.assertEqual(len(r), 8)
        self.assertEqual(keep, "Tony's file, a stand-in\n")

    def test_3_what_the_command_sees(self):
        (home, record, cwd, top, etc), _ = self.inner("sight")
        self.assertEqual((home, record, cwd), ("/agent/home", "/agent/home", "/work"))
        self.assertLessEqual(set(top), set("agent bin dev etc lib lib32 lib64 proc sbin tmp usr work".split()))
        self.assertFalse({"derm-auto", "shadow", "ssh", "sudoers"} & set(etc))

    def test_4_a_spoiled_layer_a_wrong_folder_and_an_agent_start_nothing(self):
        r, keep = self.inner("spoiled")
        for what, x in r.items():
            print(f"spoiled             {what:38} started: {x['started']}, exit {x['rc']}")
            self.assertEqual((x["started"], x["rc"], x["unchanged"]), (False, 97, True), (what, x))
            self.assertIn("not started", x["out"], what)
        self.assertIsNotNone(keep)

    def test_5_the_inner_half_refuses_outside_its_layer(self):
        # `sight` removes nothing, should the refusal ever break.
        inner = str(REPO / "tests/auto/agent_guard_inner.py")
        p = subprocess.run([sys.executable, "-I", inner, "0" * 32, "0", "0", "sight"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 96, p.stdout + p.stderr)

    def test_6_no_network_no_loopback_no_abstract_socket(self):
        r, _ = self.inner("network")
        print("network            ", r)
        self.assertEqual(r["host"], ["reached", "reached"])
        self.assertNotIn("reached", r["layer"])

    def test_7_results_come_out_with_nothing_of_the_tasks_run(self):
        r, _ = self.inner("results")
        print("results            ", {k: r[k] for k in ("git on the host ran it", "take ran it")})
        self.assertTrue(r["git on the host ran it"])  # red: what the host must never do
        self.assertEqual(r["take"][0], 0, r)
        self.assertFalse(r["take ran it"])
        self.assertEqual(r["got"], r["task"])
        self.assertRegex(r["got"], "^[0-9a-f]{40}$")
        self.assertEqual((r["no repository"][0], r["into the task"][0]), (97, 97), r)

    def test_9_agents_reach_only_the_proxy_and_only_with_a_line_in_force(self):
        # S-10, tests 9 to 12, T-11, T-8 (by its reason). Red on b2709eaf: every
        # agent is refused by name, whatever the socket and the list.
        r, keep = self.inner("proxy")
        for what, x in r.items():
            print(f"proxy               {what:48} started: {x.get('started')}, exit {x.get('rc')}")
        self.assertIsNotNone(keep)
        shipped, llama = r["shipped list: pi"], r["llama line: pi"]
        self.assertEqual((shipped["started"], shipped["rc"]), (False, 97), shipped)
        self.assertIn("none of the hosts", shipped["out"])
        self.assertEqual((llama["started"], llama["rc"]), (True, 0), llama)
        self.assertEqual(llama["saw"], ["CONNECT 10.211.77.1:8080 HTTP/1.1"], llama)
        self.assertIn("403", llama["out"])
        self.assertIn("HTTPS_PROXY=http://127.0.0.1:3128", llama["out"])
        for name in ("llama line: claude", "llama line: codex", "llama line: gemini"):
            self.assertEqual((r[name]["started"], r[name]["rc"]), (False, 97), name)
        for name in ("no socket: pi", "a plain file at the socket's path: pi"):
            self.assertEqual((r[name]["started"], r[name]["rc"]), (False, 97), name)
            self.assertIn("proxy socket", r[name]["out"], name)
        self.assertEqual((r["shipped list: sh"]["started"], r["shipped list: sh"]["rc"]), (True, 0))
        self.assertIn("HTTPS_PROXY=http://127.0.0.1:3128", r["shipped list: sh"]["out"])
        self.assertNotIn("reached", r["network with the socket"]["layer"])
        for name in ("spoiled: the socket can be written", "spoiled: another socket at the path",
                     "spoiled: the socket at its host path"):
            self.assertEqual((r[name]["started"], r[name]["rc"]), (False, 97), name)
            self.assertIn("not started", r[name]["out"], name)

    def test_8_a_persons_login_user_needs_a_flag(self):
        r, _ = self.inner("person", person=True)
        self.assertEqual([(x["started"], x["rc"]) for x in r.values()], [(False, 97), (True, 0)], r)


class Take(unittest.TestCase):
    """`take`'s host half, with made-up bytes: limits, and every object checked."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = t.name
        self.git("init", "-q", "--bare", "own.git")
        self.git("init", "-q", "task")

    def git(self, *argv, **kw):
        who = {f"GIT_{a}_{b}": "t" for a in ("AUTHOR", "COMMITTER") for b in ("NAME", "EMAIL")}
        kw.update(cwd=self.d, check=True, capture_output=True, text=True, env=dict(os.environ, **who))
        p = subprocess.run(["git", *argv], **kw)
        return p.stdout.strip()

    def test_a_hang_too_much_and_no_bundle(self):
        for script, why in (
            ("printf '# v2 git bundle\\n'; sleep 30", "exit 124"),
            ("printf '# v2 git bundle\\n'; yes", "more than"),
            ("echo 'gitdir: /x'; sleep 30", "no bundle"),
            ("exit 3", "no bundle"),
        ):
            t = time.monotonic()
            limits = mock.patch.multiple(agent, SECONDS=2, MOST=1 << 20)
            with limits, self.assertRaisesRegex(agent.Refused, why):
                agent.bundle(["sh", "-c", script], self.d + "/" + secrets.token_hex(4))
            self.assertLess(time.monotonic() - t, 10)

    def test_every_object_is_checked(self):
        blob = self.git("-C", "task", "hash-object", "-w", "--stdin", input="x")
        for n, (name, ok) in enumerate((("a.txt", True), (".git", False), ("..", False))):
            tree = self.git("-C", "task", "mktree", input=f"100644 blob {blob}\t{name}\n")
            commit = self.git("-C", "task", "commit-tree", "-m", "x", tree)
            self.git("-C", "task", "update-ref", "HEAD", commit)
            file = f"{self.d}/{n}.bundle"
            self.git("-C", "task", "bundle", "create", "--quiet", file, "HEAD")
            with contextlib.nullcontext() if ok else self.assertRaisesRegex(agent.Refused, "fsck"):
                agent.receive(file, self.d + "/own.git", f"t{n}")
        self.assertEqual(self.git("-C", "own.git", "for-each-ref", "--format=%(refname)"), "refs/agent/t0")


class Units(unittest.TestCase):
    """What the worker and the watcher start cannot reach Tony's home, with or
    without the launcher."""

    NOEXEC = {"-/usr/local/bin/claude", "-/usr/local/bin/codex", "-/usr/local/bin/pi", "-/usr/local/lib/node_modules"}

    def test_the_second_wall_stays(self):
        for name in ("worker", "watch"):
            text = (AUTO / f"units/derm-auto-{name}.service").read_text()
            service = text.split("[Service]", 1)[1].split("\n[", 1)[0]
            got = {}
            for k, v in re.findall(r"(?m)^(\w+)=(.*)$", service):
                got.setdefault(k, []).append(v.strip())
            for k, v in (("User", "derm-auto"), ("ProtectHome", "yes"), ("NoNewPrivileges", "yes"), ("ProtectSystem", "strict")):
                self.assertEqual(got.get(k), [v], f"{name}: {k}")
            self.assertEqual(set(" ".join(got.get("NoExecPaths", [])).split()), self.NOEXEC, name)
            for k in ("ExecPaths", "BindPaths", "SupplementaryGroups", "AmbientCapabilities"):
                self.assertNotIn(k, got, name)
            self.assertEqual(got["ReadWritePaths"], ["/var/lib/derm-auto"], name)
            self.assertNotRegex(" ".join(got["ExecStart"]), r"^[-@:]*[+!]")


def service(name):
    text = (AUTO / "units" / name).read_text()
    got = {}
    for k, v in re.findall(r"(?m)^(\w+)=(.*)$", text.split("[Service]", 1)[1].split("\n[", 1)[0]):
        got.setdefault(k, []).append(v.strip())
    return text, got


class AgentUnits(unittest.TestCase):
    """S-10, tests 13 and 14 (lane_1_s10_research.md 4.4 and 6.2)."""

    def test_the_mac_units_wall_stays_too(self):
        self.assertEqual(set(" ".join(service("derm-auto-mac.service")[1]["NoExecPaths"]).split()), Units.NOEXEC)

    def test_the_agents_unit(self):
        text, got = service("derm-auto-agent@.service")
        for k, v in (("User", "derm-auto"), ("Group", "derm-auto"), ("ProtectHome", "yes"), ("NoNewPrivileges", "yes"),
                     ("ProtectSystem", "strict"), ("PrivateTmp", "yes"), ("PrivateNetwork", "yes"),
                     ("TemporaryFileSystem", "/run:ro"), ("BindReadOnlyPaths", "-/run/derm-auto-agent/proxy.sock"),
                     ("ReadWritePaths", "/var/lib/derm-auto/tasks"),
                     ("ExecStart", "/usr/local/lib/derm-auto/bin/auto-agent unit %i"),
                     ("RestrictAddressFamilies", "AF_UNIX AF_INET AF_INET6 AF_NETLINK")):
            self.assertEqual(got.get(k), [v], k)
        self.assertEqual(set(got["InaccessiblePaths"][0].split()),
                         {"-/var/lib/derm-auto/.ssh", "-/etc/derm-auto", "-/var/lib/derm-auto/results"})
        for k in ("NoExecPaths", "ExecPaths", "BindPaths", "SupplementaryGroups", "AmbientCapabilities",
                  "RestrictNamespaces", "Environment=GIT_SSH_COMMAND"):
            self.assertNotIn(k, got, k)
        self.assertNotIn("GIT_SSH_COMMAND", text)
        self.assertIn("ConditionPathExists=!/var/lib/derm-auto-root/bootloop", text)

    def test_the_proxys_units(self):
        text, got = service("derm-auto-agent-proxy.service")
        for k, v in (("DynamicUser", "yes"), ("NoNewPrivileges", "yes"), ("ProtectSystem", "strict"),
                     ("ProtectHome", "yes"), ("PrivateTmp", "yes"), ("PrivateDevices", "yes"),
                     ("CapabilityBoundingSet", ""), ("RestrictAddressFamilies", "AF_INET AF_UNIX"),
                     ("IPAddressAllow", "10.211.77.1/32 127.0.0.53/32"),
                     ("ExecStart", "/usr/local/lib/derm-auto/bin/auto-agent-proxy"),
                     ("RestartPreventExitStatus", "2 3 4")):
            self.assertEqual(got.get(k), [v], k)
        self.assertNotIn(got["User"][0], ("root", "derm-auto"))
        self.assertEqual(set(got["IPAddressDeny"][0].split()), {"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12",
                         "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4"})
        self.assertIn("-/var/lib/derm-auto", got["InaccessiblePaths"][0].split())
        sock = (AUTO / "units/derm-auto-agent-proxy.socket").read_text()
        for line in ("ListenStream=/run/derm-auto-agent/proxy.sock", "SocketUser=root", "SocketGroup=derm-auto",
                     "SocketMode=0660", "DirectoryMode=0700"):
            self.assertIn(line + "\n", sock)
        self.assertEqual(agent.SOCKET, "/run/derm-auto-agent/proxy.sock")


class AgentTable(unittest.TestCase):
    """Which agent the layer lets start (T-11, R2-L2, R2-N2), without a layer."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.hosts = Path(t.name) / "agent-hosts"
        from autolib import agentproxy
        p = mock.patch.object(agentproxy, "HOSTS", self.hosts)
        p.start()
        self.addCleanup(p.stop)

    def reach(self, text):
        self.hosts.write_text(text)
        return {n: agent.reaches(n) for n in ("claude", "codex", "pi", "gemini")}

    def test_the_shipped_list_lets_none_start(self):
        shipped = (AUTO / "net/agent-hosts").read_text()
        self.assertEqual(self.reach(shipped), dict.fromkeys(("claude", "codex", "pi", "gemini"), False))

    def test_each_line_and_who_it_lets_start(self):
        self.assertEqual(self.reach("10.211.77.1 8080\n"), {"claude": False, "codex": False, "pi": True, "gemini": False})
        self.assertEqual(self.reach("api.anthropic.com 443\n"),
                         {"claude": True, "codex": False, "pi": True, "gemini": False})
        self.assertEqual(self.reach("chatgpt.com 443\n"), {"claude": False, "codex": True, "pi": False, "gemini": False})
        self.assertEqual(self.reach("*.x 443\n"), dict.fromkeys(("claude", "codex", "pi", "gemini"), False))

    def test_no_socket_no_agent(self):
        self.hosts.write_text("10.211.77.1 8080\n")
        with mock.patch.object(agent, "proxy_socket", return_value=None), mock.patch("os.geteuid", return_value=990), \
                mock.patch("os.getuid", return_value=990):
            for name in ("pi", "/usr/local/bin/claude"):
                with self.assertRaisesRegex(agent.Refused, "proxy socket"):
                    agent.start(agent.TASKS + "/one", [name, "-p", "x"])

    def test_the_unit_takes_its_program_from_the_table(self):
        got = []
        with mock.patch.object(agent, "start", lambda w, c, **k: got.append((w, c, k))):
            agent.unit("pi.one")
            agent.unit("codex.t-2")
        self.assertEqual(got[0][0], agent.TASKS + "/one")
        self.assertEqual(got[0][1][:3], ["pi", "--offline", "-p"])
        self.assertEqual(got[0][2], {"env_more": {"PI_CODING_AGENT_DIR": "/work/.agent/pi"}})
        self.assertEqual(got[1][1][:2], ["codex", "exec"])
        for bad in ("pi", "sh.one", "bash.one", ".one", "one", "Pi.one"):
            with self.subTest(bad), self.assertRaises(agent.Refused):
                agent.unit(bad)

    def test_an_instance_with_dots_or_a_slash_is_no_task_folder(self):
        got = []
        with mock.patch.object(agent, "start", lambda w, c, **k: got.append(w)):
            for inst in ("pi..", "pi...", "pi.", "pi.a/b", "pi./etc"):
                agent.unit(inst)
        for w in got:
            with self.subTest(w), self.assertRaises(agent.Refused):
                agent.task_folder(w)


@unittest.skipUnless(ROOT and os.access(BWRAP, os.X_OK), "needs root and bubblewrap")
class SocketReach(unittest.TestCase):
    """T-7, T-8: the kernel's rules the design rests on. A socket in a root 0700
    folder cannot be reached by the group's uid at its path; bound read-only
    into a layer, the group reaches it and another uid does not."""

    PROBE = "import socket,sys\ns=socket.socket(socket.AF_UNIX)\ntry:\n s.connect(sys.argv[1]); print('reached')\n" \
            "except OSError as e: print(type(e).__name__)"

    def test_the_folder_and_the_group(self):
        uid, other = 64990, 64991
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o755)
            folder = Path(d) / "derm-auto-agent"
            folder.mkdir(mode=0o700)
            path = str(folder / "proxy.sock")
            with socket.socket(socket.AF_UNIX) as s:
                s.bind(path)
                s.listen()
                os.chown(path, 0, uid)
                os.chmod(path, 0o660)

                def probe(u, layer):
                    a = drop(u)
                    if layer:
                        a += [BWRAP, "--unshare-user", "--unshare-net", "--ro-bind", "/usr", "/usr"]
                        for x in ("/bin", "/lib", "/lib64"):
                            a += ["--symlink", os.readlink(x), x] if os.path.islink(x) else ["--ro-bind-try", x, x]
                        a += ["--ro-bind-try", "/etc/alternatives", "/etc/alternatives"]
                        a += ["--ro-bind", path, "/s.sock", "--proc", "/proc", "--"]
                    a += ["/usr/bin/python3", "-I", "-c", self.PROBE, "/s.sock" if layer else path]
                    p = subprocess.run(a, capture_output=True, text=True, timeout=60, cwd="/")
                    return p.stdout.strip() or p.stderr

                if not layers(False):
                    if os.environ.get("DERM_GUARD_MUST_RUN") == "1":
                        self.fail("no layer here")
                    self.skipTest("no layer here")
                self.assertEqual(probe(uid, False), "PermissionError")  # T-8: the 0700 folder
                os.chmod(folder, 0o711)  # the bind's source must be found to be bound
                self.assertEqual(probe(uid, True), "reached")  # T-7: the group, through the layer
                self.assertEqual(probe(other, True), "PermissionError")


NAMES = {"claude", "codex", "pi", "gemini", "opencode", "amp", "cursor-agent"}
KINDS = NAMES | {"claude-code", "qwen"}
PACKAGES = ("@anthropic-ai/claude-code", "@openai/codex", "pi-coding-agent", "cli.js")
STARTS = re.compile(
    r"run|sh|go|call|_call|check_call|check_output|getoutput|getstatusoutput|Popen|system|popen|exec[lv]p?e?|"
    r"spawn\w+|posix_spawnp?|create_subprocess_\w+|_helper|vm_run"
)


def agent_word(text):
    """Whether a command text has an agent's program as a word, or `derm run`."""
    try:
        words = shlex.split(text, comments=True)
    except ValueError:
        words = text.split()
    last = [re.split(r"[/;|&()`$=]", w)[-1] for w in words]
    last += [w.rstrip(";") for w in re.split(r"[\s/|&()`$=]", text)] if ";" in text else []
    return (
        any(w in NAMES for w in last)
        or any(p in w for p in PACKAGES for w in words)
        or any(a == "derm" and b == "run" for a, b in zip(last, last[1:], strict=False))
    )


def strings(node):
    return [c for c in ast.walk(node) if isinstance(c, ast.Constant) and isinstance(c.value, str)]


def python_starts(text):
    """Lines of a Python file that start an agent: a starting call with an
    agent's name in its arguments, itself or in a variable this file sets, or a
    command list that opens with one."""
    tree, out, named = ast.parse(text), set(), set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and isinstance(n.value, (ast.Constant, ast.List, ast.Tuple)):
            words = [c.value for c in strings(n.value)]
            # A table of kinds is not a command.
            if any(agent_word(w) for w in words) and (isinstance(n.value, ast.Constant) or not set(words) <= KINDS):
                named |= {t.id for t in n.targets if isinstance(t, ast.Name)}
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            f = n.func
            name = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
            if STARTS.fullmatch(name):
                for a in [*n.args, *(k.value for k in n.keywords)]:
                    if any(agent_word(c.value) for c in strings(a)):
                        out.add(n.lineno)
                    if any(isinstance(x, ast.Name) and x.id in named for x in ast.walk(a)):
                        out.add(n.lineno)
        elif isinstance(n, ast.List) and len(n.elts) > 1 and all(isinstance(x, ast.Constant) for x in n.elts[:2]):
            a, b = (str(x.value) for x in n.elts[:2])
            if os.path.basename(a) in NAMES and b not in KINDS:
                out.add(n.lineno)
    return out


def shell_starts(text):
    """Lines of a shell script or a unit with an agent's program as a word."""
    skip = ("#", ";", "NoExecPaths=")
    return {i for i, x in enumerate(text.splitlines(), 1) if not x.lstrip().startswith(skip) and agent_word(x)}


def host_starts(text):
    """signin.sh runs on the host and names the harnesses everywhere: here only
    a name where a command stands, outside `incus exec`."""
    where = r"(?:^|[;&|({]|\b(?:exec|sudo|env|nohup|then|do|else|timeout \S+))\s*"
    command = re.compile(where + r'"?(?:/[^\s"]*/)?(?:%s)(?:["\s]|$)' % "|".join(sorted(NAMES)))
    lines = text.replace("\\\n", " ").splitlines()
    return {x.strip() for x in lines if not x.lstrip().startswith(("#", "echo", "case", "incus exec")) and command.search(x)}


class OneWay(unittest.TestCase):
    """Nothing else here starts an agent on the host. A second look, not the
    wall: that is the units' user, ProtectHome and NoExecPaths, and the layer.

    It reads text, so it does not see: a name read from a config, an argument
    or the network at run time (`"$AGENT" -p`); a program that starts an agent
    itself; a starter it has no name for; files outside scripts/auto and
    tests/vm/signin.sh; what a person types."""

    def test_only_auto_agent_starts_an_agent(self):
        found = []
        for f in sorted(AUTO.rglob("*")):
            if not f.is_file() or "__pycache__" in f.parts or f.suffix == ".md":
                continue
            text = f.read_text(errors="replace")
            py = f.suffix == ".py" or text.startswith("#!/usr/bin/python3")
            for i in sorted(python_starts(text) if py else shell_starts(text)):
                found.append(f"{f.relative_to(AUTO)}:{i}: {text.splitlines()[i - 1].strip()[:120]}")
        self.assertEqual(found, [], "start agents with auto-agent only")
        self.assertEqual(host_starts((REPO / "tests/vm/signin.sh").read_text()), set())

    def test_it_sees_the_ways_an_agent_is_started(self):
        for x in (
            'subprocess.run(["claude", "-p", "x"])',
            'subprocess.Popen(args=["/usr/local/bin/codex", "exec"])',
            'os.system("cd x && pi -p y")',
            'os.execvp("claude", a)',
            'CMD = ["claude", "-p"]\nwhatever(CMD)',
            'CMD = ["codex", "exec"]\ngo(CMD)',
            'A = "codex"\nrun([A, "exec"])',
            'c = "codex exec hi"\nrun(c, shell=True)',
            'run(["sudo", "-u", "x", "codex"])',
            'run(["npx", "@openai/codex"])',
            'run(["node", "/x/cli.js"])',
            'run("derm run x", shell=True)',
            'run(["gemini"])',
            'subprocess.run("env A=1 /opt/x/claude -p", shell=True)',
        ):
            self.assertTrue(python_starts(x), x)
        for x in (
            "claude -p hi",
            "ExecStart=/usr/local/bin/claude -p x",
            "x=$(codex exec hi)",
            "timeout 5 /usr/local/bin/pi -p x",
            "true && claude",
            "H=claude; $H -p x",
            "derm run codex",
        ):
            self.assertTrue(shell_starts(x), x)
        for x in ("\tclaude -p x", "sudo codex exec", 'if true; then "/usr/local/bin/claude" -p; fi'):
            self.assertTrue(host_starts(x), x)
        for x in ('detect("codex", text)', 'KINDS = ("codex", "qwen")', 'K = ["codex", "pi"]', 'rec.update(action="claude")'):
            self.assertFalse(python_starts(x), x)


if __name__ == "__main__":
    unittest.main()
