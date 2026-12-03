"""auto-vm: the root helper that is derm-auto's only way to the test VM
(plans/parallel/auto_setup.md, Look out for 2, option (c), Tony's call of
3 Dec 13:39). derm-auto is not in incus-admin, whose members have "full
control over Incus", which is root on the host in effect (the review's
finding 3). sudo lets derm-auto run this file as root with only the verbs below
(scripts/auto/conf/sudoers-derm-auto-vm.in); this file checks them again.

    auto-vm status
    auto-vm restore clean|clean-prev
    auto-vm start
    auto-vm stop
    auto-vm run-suite <step>... [--timeout <seconds>]
    auto-vm probe claude-code|codex

Rules it keeps (case 37):
- Root opens no file derm-auto can write. run-suite takes the build and the
  suite as a tar on stdin and pipes it, unread, into the VM, where it is
  extracted; it writes the VM's output as a tar on stdout, which the worker
  (derm-auto) extracts itself. probe pushes only the root-owned probe.sh.
- Its own config is /etc/derm-auto/config.json (root's); no environment
  variable, argument or file of derm-auto's names a program or a path.
- Programs by absolute path, with a PATH of its own; one root lock per call,
  so two calls never act on the VM at once.
- The VM's name, a step and a snapshot are checked against fixed patterns.
"""

import fcntl
import io
import json
import os
import re
import subprocess
import sys
import time

ROOT_CONFIG = "/etc/derm-auto/config.json"
INCUS = "/usr/bin/incus"
SUITE_DIR = "/usr/local/lib/derm-auto/vm"
LOCK = "/run/derm-auto-vm.lock"
PATH = "/usr/sbin:/usr/bin:/sbin:/bin"

VM_NAME = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
STEP = re.compile(r"^[a-z0-9][a-z0-9_-]{0,40}$")
SNAPS = ("clean", "clean-prev")
PROBES = ("claude-code", "codex")
MAX_TIMEOUT = 6 * 3600
MAX_STEPS = 200


class Refused(Exception):
    pass


def parse(argv):
    """The verb and its arguments, or Refused. The same set the sudoers
    file names, checked again here."""
    if not argv:
        raise Refused("no verb")
    verb, rest = argv[0], argv[1:]
    if verb in ("status", "start", "stop"):
        if rest:
            raise Refused("%s takes no arguments" % verb)
        return verb, {}
    if verb == "restore":
        if len(rest) != 1 or rest[0] not in SNAPS:
            raise Refused("restore takes one of: " + ", ".join(SNAPS))
        return verb, {"snap": rest[0]}
    if verb == "probe":
        if len(rest) != 1 or rest[0] not in PROBES:
            raise Refused("probe takes one of: " + ", ".join(PROBES))
        return verb, {"kind": rest[0]}
    if verb == "run-suite":
        steps, timeout = [], 4 * 3600
        i = 0
        while i < len(rest):
            a = rest[i]
            if a == "--timeout" and i + 1 < len(rest) and rest[i + 1].isdigit():
                timeout = int(rest[i + 1])
                i += 2
                continue
            if not STEP.match(a):
                raise Refused("not a step: %r" % a[:60])
            steps.append(a)
            i += 1
        if not steps or len(steps) > MAX_STEPS:
            raise Refused("run-suite takes 1 to %d steps" % MAX_STEPS)
        if not 60 <= timeout <= MAX_TIMEOUT:
            raise Refused("timeout out of range")
        return verb, {"steps": steps, "timeout": timeout}
    raise Refused("unknown verb %r" % verb[:40])


def vm_name(cfg):
    name = cfg.get("vm", "derm-vm")
    if not isinstance(name, str) or not VM_NAME.match(name):
        raise Refused("bad VM name in the config")
    return name


class Helper:
    def __init__(self, cfg, incus=INCUS, suite_dir=SUITE_DIR, out=None, err=None, stdin=None):
        self.vm = vm_name(cfg)
        self.incus = incus
        self.suite_dir = suite_dir
        self.out = out if out is not None else sys.stdout.buffer
        self.err = err if err is not None else sys.stderr.buffer
        self.stdin = stdin if stdin is not None else sys.stdin.buffer
        self.env = {"PATH": PATH, "LANG": "C.UTF-8", "HOME": "/root"}

    @staticmethod
    def _fd(f):
        """A stream with a file descriptor is handed to the child as is (the
        tars stream through, never held in memory); one without (a test's
        BytesIO) gets a pipe copied into it."""
        try:
            f.fileno()
            return f, None
        except (AttributeError, OSError, io.UnsupportedOperation):
            return subprocess.PIPE, f

    def _call(self, args, timeout=600, stdin=None, stdout=None, check=True):
        out, out_copy = self._fd(stdout if stdout is not None else self.err)
        err, err_copy = self._fd(self.err)
        sin, data = subprocess.DEVNULL, None
        if stdin is not None:
            sin, sin_copy = self._fd(stdin)
            if sin_copy is not None:
                data = sin_copy.read()
        io_args = {"input": data} if data is not None else {"stdin": sin}
        p = subprocess.run([self.incus, *args], stdout=out, stderr=err, env=self.env, timeout=timeout, **io_args)
        if out_copy is not None and p.stdout:
            out_copy.write(p.stdout)
        if err_copy is not None and p.stderr:
            err_copy.write(p.stderr)
        if check and p.returncode != 0:
            raise RuntimeError("incus %s exited %d" % (args[0], p.returncode))
        return p.returncode

    def status(self):
        p = subprocess.run([self.incus, "list", self.vm, "--format", "json"], stdin=subprocess.DEVNULL,
                           capture_output=True, env=self.env, timeout=60)
        if p.returncode != 0:
            raise RuntimeError("incus list exited %d" % p.returncode)
        rows = json.loads(p.stdout or b"[]")
        st = next((r.get("status", "?") for r in rows if r.get("name") == self.vm), "missing")
        self.out.write((st + "\n").encode())
        return 0

    def stop(self):
        self._call(["stop", self.vm, "--force"], timeout=180, check=False)
        return 0

    def restore(self, snap):
        self.stop()
        self._call(["snapshot", "restore", self.vm, snap], timeout=900)
        return 0

    def start(self):
        self._call(["start", self.vm], timeout=300)
        for _ in range(90):
            if self._call(["exec", self.vm, "--", "true"], timeout=20, check=False) == 0:
                return 0
            time.sleep(2)
        raise RuntimeError("the VM's agent did not answer")

    def run_suite(self, steps, timeout):
        # The build and the suite: derm-auto's tar, piped unread into the VM.
        self._call(["exec", self.vm, "--", "rm", "-rf", "/root/derm-src", "/root/derm-suite", "/root/out"],
                   timeout=300)
        self._call(["exec", self.vm, "--", "tar", "-x", "--no-same-owner", "-C", "/root"], timeout=1800,
                   stdin=self.stdin)
        # The suite's own output goes to stderr: stdout carries only the tar.
        rc = self._call(["exec", self.vm, "--env", "TZ=UTC", "--", "/bin/bash",
                         "/root/derm-suite/tests/vm/run-suite.sh", "--src", "/root/derm-src", "--out", "/root/out",
                         *steps], timeout=timeout, check=False)
        self.err.write(("auto-vm: run-suite.sh exited %d\n" % rc).encode())
        self._call(["exec", self.vm, "--", "tar", "-c", "-C", "/root/out", "."], timeout=1800, stdout=self.out)
        return 0

    def probe(self, kind):
        src = os.path.join(self.suite_dir, "probe.sh")
        st = os.lstat(src)
        if not os.path.isfile(src) or os.path.islink(src) or st.st_uid != 0 or st.st_mode & 0o022:
            raise Refused("%s is not a root-owned file only root can write" % src)
        self._call(["file", "push", src, "%s/root/probe.sh" % self.vm], timeout=120)
        return self._call(["exec", self.vm, "--env", "TZ=UTC", "--", "/bin/bash", "/root/probe.sh", kind],
                          timeout=600, stdout=self.out, check=False)

    def do(self, verb, args):
        return {"status": self.status, "stop": self.stop, "start": self.start,
                "restore": lambda: self.restore(args["snap"]),
                "run-suite": lambda: self.run_suite(args["steps"], args["timeout"]),
                "probe": lambda: self.probe(args["kind"])}[verb]()


def load_root_cfg(path=ROOT_CONFIG):
    """Root's config, from root's file only; never an environment variable."""
    st = os.stat(path)
    if st.st_uid != 0 or st.st_mode & 0o022:
        raise Refused("%s must be root's and writable by root only" % path)
    with open(path) as f:
        return json.load(f)


def main(argv):
    os.environ.clear()
    os.environ.update({"PATH": PATH, "LANG": "C.UTF-8"})
    try:
        verb, args = parse(argv)
        if os.geteuid() != 0:
            raise Refused("run through sudo, as root")
        cfg = load_root_cfg()
        fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            return Helper(cfg).do(verb, args)
        finally:
            os.close(fd)
    except Refused as e:
        sys.stderr.write("auto-vm: refused: %s\n" % e)
        return 2
    except (RuntimeError, OSError, subprocess.TimeoutExpired, ValueError) as e:
        sys.stderr.write("auto-vm: %s\n" % e)
        return 1
