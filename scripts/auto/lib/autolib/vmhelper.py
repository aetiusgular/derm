"""auto-vm: the root helper that is derm-auto's only way to the test VM
(plans/parallel/auto_setup.md, Look out for 2, option (c), Tony's call of
3 Dec 13:39). derm-auto is not in incus-admin, whose members have "full
control over Incus", which is root on the host in effect (the review's
finding 3).

It runs as a socket-activated root service, one instance per connection
(units/derm-auto-vm.socket, Accept=yes; derm-auto-vm@.service), on
/run/derm-auto-vm.sock, mode 0660, group derm-auto. Not sudo: under sudo the
helper inherited the calling unit's read-only file system, and derm-auto's
units had to give up NoNewPrivileges, which opened every setuid program on
the host to derm-auto (the helper review's findings 1 and 2).

The verbs:

    status
    restore clean|clean-prev
    start [--no-signin]
    stop
    run-suite <step>... [--timeout <seconds>]
    probe claude-code|codex

The protocol: the client sends one JSON line, {"argv": [...]}, then, for
run-suite only, the build and the suite as a tar, then closes its side. The
helper answers in frames of one type byte and a 4-byte big-endian length:
b"o" output bytes (run-suite's output tar, status's line, probe's output),
b"e" log text, b"x" the exit code as text, last.

Rules it keeps (case 37):
- Root opens no file derm-auto can write: the tar it is sent is piped, unread,
  into the VM; the tar it sends back comes from the VM. probe pushes only the
  root-owned probe.sh.
- Its config is root's file; the peer must be derm-auto or root (SO_PEERCRED);
  programs by absolute path with an environment of its own; every child in
  its own process group, killed on a timeout, on a dropped connection or on
  any error; byte caps on what goes in and out; one root lock per call, with
  a deadline.
"""

import fcntl
import io
import json
import os
import pwd
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

ROOT_CONFIG = "/etc/derm-auto/config.json"
INCUS = "/usr/bin/incus"
SUITE_DIR = "/usr/local/lib/derm-auto/vm"
LOCK = "/run/derm-auto-vm.lock"
STATE = "/var/lib/derm-auto-root"
EGRESS_CLASS = "/run/derm-auto-egress.class"  # read by auto-egress
# The sign-in volume, as rig-setup.sh attaches it.
SIGNIN = ["signin", "disk", "pool=derm", "source=signin", "path=/srv/signin"]
PATH = "/usr/sbin:/usr/bin:/sbin:/bin"

VM_NAME = re.compile(r"[a-z][a-z0-9-]{0,30}")
STEP = re.compile(r"[a-z0-9][a-z0-9_-]{0,40}")
SNAPS = ("clean", "clean-prev")
PROBES = ("claude-code", "codex")
MAX_TIMEOUT = 4 * 3600      # the suite's own run; the worker's default
MAX_STEPS = 200
MAX_LINE = 64 * 1024
MAX_IN = 4 * 1024 ** 3       # the build and the suite
MAX_OUT = 4 * 1024 ** 3      # the VM's output tar
MAX_ERR = 16 * 1024 ** 2     # log text passed back
# Every caller that changes the VM (the worker's run, the watcher's limit
# probe) already holds derm-auto's own worker lock, so a busy VM lock means a
# stuck instance: wait briefly, then fail and let the next cycle retry.
LOCK_WAIT = 120
REQ_TIMEOUT = 30            # for the request line
SEND_TIMEOUT = 60           # for every send and for the build coming in; the
                            # client sends and reads without pause
TERM_GRACE = 10             # SIGTERM, then SIGKILL
KILL_WAIT = 10              # after SIGKILL
JOIN_WAIT = 10              # each of a call's up to three stream threads
MAX_FRAME = 1 << 20         # FrameSink's chunk; the client refuses more
# Each incus step's own timeout (Helper below), in one place for budget().
T_STOP, T_RESTORE, T_START, T_READY = 180, 900, 300, 240
T_CLEAN, T_TAR_IN, T_TAR_OUT = 300, 1800, 1800
T_LIST, T_PUSH, T_PROBE, T_DEVICE = 60, 120, 600, 60


def budget(verb, timeout=MAX_TIMEOUT):
    """The most seconds one call of `verb` can take in the helper, lock wait
    and kill grace included; the units' timeouts are checked against it
    (test_vmhelper.Round1)."""
    steps = {
        "status": [T_LIST],
        "stop": [T_STOP],
        "restore": [T_STOP, T_RESTORE],
        "start": [T_DEVICE, T_DEVICE, T_DEVICE, T_START, T_READY + 20],
        "probe": [T_PUSH, T_PROBE],
        "run-suite": [T_CLEAN, T_TAR_IN, timeout, T_TAR_OUT, T_STOP],
    }[verb]
    lock = 0 if verb == "status" else LOCK_WAIT
    per_step = TERM_GRACE + KILL_WAIT + 3 * JOIN_WAIT
    # The request line, then the error and exit frames: each write waits up
    # to SEND_TIMEOUT for the send lock and again for the send.
    frames = REQ_TIMEOUT + 2 * 2 * SEND_TIMEOUT
    if verb == "run-suite":
        frames += 2 * SEND_TIMEOUT  # the suite's exit-code line
    return lock + sum(steps) + per_step * len(steps) + frames


class Refused(Exception):
    pass


def parse(argv):
    """The verb and its arguments, or Refused."""
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise Refused("no verb")
    verb, rest = argv[0], argv[1:]
    if verb == "start" and rest in ([], ["--no-signin"]):
        return verb, {"signin": not rest}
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
            if not STEP.fullmatch(a):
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
    if not isinstance(name, str) or not VM_NAME.fullmatch(name):
        raise Refused("bad VM name in the config")
    return name


class Capped:
    """A sink that takes at most `cap` bytes; past it, `over` is set."""

    def __init__(self, sink, cap):
        self.sink, self.cap, self.n, self.over = sink, cap, 0, False

    def write(self, b):
        if self.n + len(b) > self.cap:
            self.over = True
            b = b[:max(0, self.cap - self.n)]
        self.n += len(b)
        if b:
            self.sink.write(b)


class Helper:
    def __init__(self, cfg, incus=INCUS, suite_dir=SUITE_DIR, out=None, err=None, stdin=None, state=STATE,
                 gone=None, egress_class=None):
        self.vm = vm_name(cfg)
        self.egress_class = egress_class or EGRESS_CLASS
        self.incus = incus
        self.suite_dir = suite_dir
        self.out = out if out is not None else io.BytesIO()
        self.err = err if err is not None else io.BytesIO()
        self.stdin = stdin
        # True once the caller has hung up: every call then ends at once (the
        # re-review's finding 3), so a dead worker never holds the VM.
        self.gone = gone or (lambda: False)
        self.env = {"PATH": PATH, "LANG": "C.UTF-8", "HOME": state, "INCUS_CONF": os.path.join(state, "incus")}

    def _call(self, args, timeout=600, stdin=None, out=None, out_cap=MAX_OUT, check=True, err=None):
        """incus with args, in its own process group, its streams pumped with
        caps; killed with its group on a timeout, a cap or an error. Its
        stderr goes to `err`, else to the caller's."""
        p = subprocess.Popen([self.incus, *args], stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.env, start_new_session=True)
        sink_out = Capped(out if out is not None else self.err, out_cap)
        sink_err = Capped(err if err is not None else self.err, MAX_ERR)
        errs = []

        def pump(src, sink):
            try:
                while True:
                    b = src.read1(65536) if hasattr(src, "read1") else src.read(65536)
                    if not b:
                        break
                    sink.write(b)
                    if getattr(sink, "over", False):
                        break
            except Exception as e:  # noqa: BLE001 - reported below, the child is killed
                errs.append(e)

        def feed():
            sink = Capped(p.stdin, MAX_IN)
            try:
                while True:
                    b = stdin.read(65536)
                    if not b:
                        break
                    sink.write(b)
                    if sink.over:
                        errs.append(RuntimeError("input over %d bytes" % MAX_IN))
                        break
            except Exception as e:  # noqa: BLE001
                errs.append(e)
            finally:
                try:
                    p.stdin.close()
                except OSError:
                    pass

        threads = [threading.Thread(target=pump, args=(p.stdout, sink_out), daemon=True),
                   threading.Thread(target=pump, args=(p.stderr, sink_err), daemon=True)]
        if stdin is not None:
            threads.append(threading.Thread(target=feed, daemon=True))
        for th in threads:
            th.start()
        deadline = time.monotonic() + timeout
        try:
            while p.poll() is None:
                if self.gone():
                    raise RuntimeError("incus %s: the caller left" % args[0])
                if time.monotonic() > deadline or sink_out.over or sink_err.over or errs:
                    raise RuntimeError("incus %s: %s" % (args[0], "timed out" if time.monotonic() > deadline else
                                                         "output over its cap" if sink_out.over else
                                                         "log over its cap" if sink_err.over else errs[0]))
                time.sleep(0.05)
        except BaseException:
            _kill_group(p)
            raise
        for th in threads:
            th.join(timeout=JOIN_WAIT)
        if any(th.is_alive() for th in threads):
            # A stream still being sent could follow the exit frame and be
            # lost (the third review's finding 7).
            raise RuntimeError("incus %s: a stream did not finish" % args[0])
        if sink_out.over or sink_err.over:
            raise RuntimeError("incus %s: output over its cap" % args[0])
        if errs:
            # A stream that failed after the child had already exited.
            raise RuntimeError("incus %s: %s" % (args[0], errs[0]))
        if check and p.returncode != 0:
            raise RuntimeError("incus %s exited %d" % (args[0], p.returncode))
        return p.returncode

    def status(self):
        buf = io.BytesIO()
        self._call(["list", self.vm, "--format", "json"], timeout=T_LIST, out=buf, out_cap=MAX_LINE * 16)
        rows = json.loads(buf.getvalue() or b"[]")
        st = next((r.get("status", "?") for r in rows if r.get("name") == self.vm), "missing")
        self.out.write((st + "\n").encode())
        return 0

    def stop(self):
        """May fail on purpose (a VM already stopped): incus's own words then go
        out marked as allowed, not as a bare error (Tony's sitting, 19 Dec)."""
        said, rc = io.BytesIO(), None
        try:
            rc = self._call(["stop", self.vm, "--force"], timeout=T_STOP, check=False, err=said)
        finally:
            # Also when the stop raised (its time limit, a cap, the caller
            # gone): incus's words go out, marked, before the error (R2).
            mark = (b"auto-vm: incus stop (did not finish): " if rc is None else
                    b"auto-vm: incus stop (exit %d; allowed to fail, as when the VM is not running): " % rc)
            lines = said.getvalue().splitlines()
            if lines:
                try:
                    self.err.write(b"".join(mark + x + b"\n" for x in lines))
                except OSError:
                    pass  # the caller has gone
        return 0

    def restore(self, snap):
        self.stop()
        self._call(["snapshot", "restore", self.vm, snap], timeout=T_RESTORE)
        return 0

    def devices(self):
        buf = io.BytesIO()
        self._call(["config", "device", "list", self.vm], timeout=T_DEVICE, out=buf, out_cap=MAX_LINE)
        return buf.getvalue().decode("utf-8", "replace").split()

    def start(self, signin=True):
        """The stopped VM, with the sign-in volume or without it. A restore
        puts the snapshot's own devices back (incus 6.0.5, driver_qemu.go
        Restore: Devices from the source), so each start says which. A volume
        that does not go stops the start."""
        if signin != ("signin" in self.devices()):
            self._call(["config", "device", "add", self.vm, *SIGNIN] if signin else
                       ["config", "device", "remove", self.vm, "signin"], timeout=T_DEVICE)
            if signin != ("signin" in self.devices()):
                raise RuntimeError("the sign-in volume is %s" % ("not attached" if signin else "still attached"))
        fd = os.open(self.egress_class, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
        with open(fd, "w") as f:
            os.fchmod(fd, 0o644)
            f.write("signin\n" if signin else "no-signin\n")
        self._call(["start", self.vm], timeout=T_START)
        end = time.monotonic() + T_READY
        while time.monotonic() < end:
            if self._call(["exec", self.vm, "--", "true"], timeout=20, check=False) == 0:
                return 0
            time.sleep(2)
        raise RuntimeError("the VM's agent did not answer")

    def run_suite(self, steps, timeout):
        try:
            self._call(["exec", self.vm, "--", "rm", "-rf", "/root/derm-src", "/root/derm-suite", "/root/out"],
                       timeout=T_CLEAN)
            self._call(["exec", self.vm, "--", "tar", "-x", "--no-same-owner", "-C", "/root"], timeout=T_TAR_IN,
                       stdin=self.stdin)
            # The suite's own output is log text; only the output tar is output.
            rc = self._call(["exec", self.vm, "--env", "TZ=UTC", "--", "/bin/bash",
                             "/root/derm-suite/tests/vm/run-suite.sh", "--src", "/root/derm-src", "--out",
                             "/root/out", *steps], timeout=timeout, check=False, out_cap=MAX_ERR)
            self.err.write(("auto-vm: run-suite.sh exited %d\n" % rc).encode())
            # GNU format: no pax header, so nothing in the guest's tar can
            # change a size or carry a sparse map (the third review's finding 1).
            self._call(["exec", self.vm, "--", "tar", "-c", "--format=gnu", "-C", "/root/out", "."],
                       timeout=T_TAR_OUT, out=self.out)
        except BaseException:
            # After a failure the stop logs nowhere, so a caller that has gone
            # cannot cut it short, and its own failure never hides the first.
            self.err = io.BytesIO()
            self.gone = lambda: False
            raise
        finally:
            # Every suite ends with the VM stopped before the lock goes, so a
            # guest never runs on after its run (the third review's finding 9).
            try:
                self.stop()
            except Exception as e:  # noqa: BLE001 - a run's own result or error stands
                sys.stderr.write("auto-vm: stop after the suite: %s\n" % e)
        return 0

    def probe(self, kind):
        src = os.path.join(self.suite_dir, "probe.sh")
        st = os.lstat(src)
        if not os.path.isfile(src) or os.path.islink(src) or st.st_uid != 0 or st.st_mode & 0o022:
            raise Refused("%s is not a root-owned file only root can write" % src)
        self._call(["file", "push", src, "%s/root/probe.sh" % self.vm], timeout=T_PUSH)
        return self._call(["exec", self.vm, "--env", "TZ=UTC", "--", "/bin/bash", "/root/probe.sh", kind],
                          timeout=T_PROBE, out=self.out, out_cap=MAX_ERR, check=False)

    def do(self, verb, args):
        return {"status": self.status, "stop": self.stop, "start": lambda: self.start(**args),
                "restore": lambda: self.restore(args["snap"]),
                "run-suite": lambda: self.run_suite(args["steps"], args["timeout"]),
                "probe": lambda: self.probe(args["kind"])}[verb]()


def _kill_group(p):
    """SIGTERM to the child's group first: incus forwards it to the command
    in the guest (incus 6.0.5 cmd/incus/exec_unix.go), which SIGKILL cannot.
    Then SIGKILL to what is left."""
    for sig, wait in ((signal.SIGTERM, TERM_GRACE), (signal.SIGKILL, KILL_WAIT)):
        try:
            os.killpg(p.pid, sig)
        except OSError:
            return
        try:
            p.wait(timeout=wait)
            return
        except subprocess.TimeoutExpired:
            pass


# ---- the socket protocol -----------------------------------------------------

def frame(kind, data):
    return kind + struct.pack(">I", len(data)) + data


class FrameSink:
    """Frames of one kind on a connection. Sinks of one connection share a
    lock, so two streams' frames never interleave (the re-review's finding 5)."""

    def __init__(self, conn, kind, lock=None):
        self.conn, self.kind = conn, kind
        self.lock = lock or threading.Lock()

    def write(self, b):
        for i in range(0, len(b), MAX_FRAME):
            data = frame(self.kind, b[i:i + MAX_FRAME])
            if not self.lock.acquire(timeout=SEND_TIMEOUT):
                raise OSError("auto-vm: the connection is stuck")
            try:
                self.conn.sendall(data)
            finally:
                self.lock.release()


def read_frames(conn, out, err, deadline=None):
    """Client side: frames into `out` and `err`; returns the exit code. The
    deadline is hard: every read waits only for what is left of it."""
    f = conn.makefile("rb")
    while True:
        if deadline:
            left = deadline - time.monotonic()
            if left <= 0:
                raise RuntimeError("auto-vm: no answer before the deadline")
            conn.settimeout(max(1.0, left))
        try:
            head = f.read(5)
        except TimeoutError:
            raise RuntimeError("auto-vm: no answer before the deadline") from None
        if len(head) < 5:
            raise RuntimeError("auto-vm closed the connection before its exit code")
        kind, n = head[:1], struct.unpack(">I", head[1:])[0]
        if n > MAX_FRAME:
            raise RuntimeError("auto-vm: a frame over %d bytes" % MAX_FRAME)
        data = f.read(n)
        if len(data) < n:
            raise RuntimeError("auto-vm: a frame was cut")
        if kind == b"o":
            out.write(data)
        elif kind == b"e":
            err.write(data)
        elif kind == b"x":
            return int(data or b"1")
        else:
            raise RuntimeError("auto-vm: unknown frame %r" % kind)


def peer_uid(conn):
    data = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", data)[1]


def serve(conn, cfg, allowed_uids, lock=LOCK, **helper_kw):
    """One connection: check the peer, read the request, run it under the
    lock, send its frames and its exit code."""
    sends = threading.Lock()
    err = FrameSink(conn, b"e", sends)
    hup = select.poll()
    hup.register(conn.fileno(), select.POLLHUP | select.POLLERR)

    def gone():
        return bool(hup.poll(0))
    rc = 1
    try:
        uid = peer_uid(conn)
        if uid not in allowed_uids:
            raise Refused("uid %d may not use the VM" % uid)
        line = _read_line(conn, time.monotonic() + REQ_TIMEOUT)
        f = conn.makefile("rb")
        req = json.loads(line)
        verb, args = parse(req.get("argv") if isinstance(req, dict) else None)
        conn.settimeout(SEND_TIMEOUT)
        h = Helper(cfg, out=FrameSink(conn, b"o", sends), err=err, stdin=f if verb == "run-suite" else None,
                   gone=gone, **helper_kw)
        if verb == "status":
            # incus list only reads: no lock, so the health check answers
            # while a suite runs (the helper review's round 1, finding 1).
            rc = h.do(verb, args)
        else:
            fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                _take_lock(fd, gone)
                rc = h.do(verb, args)
            finally:
                os.close(fd)
    except Refused as e:
        rc = 2
        _say(err, "auto-vm: refused: %s\n" % e)
    except (RuntimeError, OSError, ValueError) as e:
        rc = 1
        _say(err, "auto-vm: %s\n" % e)
    try:
        FrameSink(conn, b"x", sends).write(str(rc).encode())
    except OSError:
        pass
    return rc


def _read_line(conn, end):
    """The request line, by an absolute deadline: a caller that sends a byte
    at a time cannot hold the instance (the re-review's finding 6). One byte
    per read, so nothing past the line is taken from the build."""
    buf = bytearray()
    while True:
        left = end - time.monotonic()
        if left <= 0:
            raise Refused("no request line within %d s" % REQ_TIMEOUT)
        conn.settimeout(left)
        b = conn.recv(1)
        if not b:
            raise Refused("no request line")
        buf += b
        if b == b"\n":
            return bytes(buf)
        if len(buf) >= MAX_LINE:
            raise Refused("request line over %d bytes" % MAX_LINE)


def _take_lock(fd, gone):
    """The VM's lock within LOCK_WAIT; gives up as soon as the caller has
    gone (its socket hangs up: the caller shut its writing side already, so
    end of input says nothing)."""
    end = time.monotonic() + LOCK_WAIT
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            pass
        if gone():
            raise RuntimeError("the caller left while the VM was busy")
        if time.monotonic() > end:
            raise RuntimeError("the VM is busy (lock held %d s)" % LOCK_WAIT)
        time.sleep(0.5)


def _say(sink, text):
    try:
        sink.write(text.encode())
    except OSError:
        pass


def load_root_cfg(path=ROOT_CONFIG):
    """Root's config, from root's file only; never an environment variable."""
    st = os.stat(path)
    if st.st_uid != 0 or st.st_mode & 0o022:
        raise Refused("%s must be root's and writable by root only" % path)
    with open(path) as f:
        return json.load(f)


def main(argv):
    """Run by derm-auto-vm@.service with the connection as fd 3 (systemd's
    socket passing, LISTEN_FDS; systemd.socket(5): Accept=yes passes only the
    connection socket)."""
    fds = int(os.environ.get("LISTEN_FDS", "0")) if os.environ.get("LISTEN_PID") == str(os.getpid()) else 0
    os.environ.clear()
    os.environ.update({"PATH": PATH, "LANG": "C.UTF-8"})
    for s in (signal.SIGTSTP, signal.SIGTTIN, signal.SIGTTOU, signal.SIGPIPE):
        signal.signal(s, signal.SIG_IGN)
    if argv != ["--socket"] or fds < 1 or os.geteuid() != 0:
        sys.stderr.write("auto-vm: run by derm-auto-vm.socket only\n")
        return 2
    conn = socket.socket(fileno=3)
    try:
        cfg = load_root_cfg()
        user = cfg.get("user", "derm-auto")
        allowed = {0, pwd.getpwnam(user).pw_uid}
    except (Refused, OSError, KeyError, ValueError) as e:
        conn.sendall(frame(b"e", ("auto-vm: %s\n" % e).encode()) + frame(b"x", b"1"))
        return 1
    return serve(conn, cfg, allowed)
