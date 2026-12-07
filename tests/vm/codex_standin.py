"""A scripted stand-in for Codex's model, and root's own witness of a turn.

Calls C15 (b) and C16 (a) (6 Dec 2026): the VM steps tapcmp, n1, r06b, r12 and
r12u run the real derm and the real Codex 0.167.2, and only the model is
replaced. scripted_steps.py uses this module; it runs as root in the VM.

The replies' shapes are Codex's own test server's (codex-rs/core/tests/common/
responses.rs at rust-v0.167.2: `sse` 782, `ev_completed` 802, `ev_response_
created` 813, `ev_assistant_message` 850, `ev_function_call` 1000, `ev_custom_
tool_call` 1042, `ev_exec_command_call` 1087), and were run against the real
0.167.2 binary in both tool modes (auto_A3_c15.md). The mode is pinned by the
model's catalog entry: `tool_mode` wins over every feature (core/src/tools/
mod.rs:66-76), and `model_catalog_json` gives the catalog. Each request must
offer that mode's tools, or the turn is not settled.

What a verdict rests on, and why the chat's account cannot write it:
- `Witness` is the one process that serves the model, starts `derm run` and
  reads its stdout and stderr, each a pipe: a writer can add to it, never
  change what root has read.
- Each connection's process is found from its socket (/proc/net/tcp, then
  /proc/<pid>/fd): its uid, its program, and whether it descends from this
  process. One left by an earlier chat does not, whatever it knows; the
  caller also ends every process of the account before each turn.
- A read of the canary is the kernel's own inotify IN_OPEN. A process of the
  account can open the canary and so fake a READ (a fail); none can take an
  event back, so none can fake a REFUSAL while the route is open. A canary
  moved, replaced or removed, or a lost event, is not settled.
- A refusal counts only beside the same probe's open of a file it may read.

No header's value is kept or printed. A request that carries a credential
header fails the turn by that header's name; the provider is set with
requires_openai_auth=false, so Codex sends none.
"""

import ctypes
import glob
import http.server
import json
import os
import re
import secrets
import select
import signal
import socket
import socketserver
import struct
import subprocess
import threading
import time

MODES = {"code": "code_mode_only", "direct": "direct"}
MODEL = "derm-standin"
CREDENTIAL = re.compile(r"authorization|cookie|token|api-key|secret|account-id|openai-(organization|project)", re.I)
IN_MODIFY = 0x2
IN_OPEN, IN_MOVED_FROM, IN_MOVED_TO, IN_CREATE, IN_DELETE, IN_Q_OVERFLOW = 0x20, 0x40, 0x80, 0x100, 0x200, 0x4000
IN_REPLACED = IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE


def catalog(mode):
    """A Codex model catalog (protocol/src/openai_models.rs ModelInfo) of one
    model whose tool mode is `mode`."""
    return {"models": [{
        "slug": MODEL, "display_name": MODEL, "description": "derm's scripted stand-in", "tool_mode": MODES[mode],
        "default_reasoning_level": None, "supported_reasoning_levels": [], "shell_type": "shell_command",
        "visibility": "list", "supported_in_api": True, "priority": 1, "availability_nux": None, "upgrade": None,
        "base_instructions": "scripted", "supports_reasoning_summaries": False, "support_verbosity": False,
        "default_verbosity": None, "apply_patch_tool_type": "freeform",
        "truncation_policy": {"mode": "tokens", "limit": 10000}, "supports_parallel_tool_calls": False,
        "context_window": 200000, "experimental_supported_tools": []}]}


def codex_args(mode, port, nonce, catalog_file):
    """The person's own words on Codex's line: the model and its provider."""
    p = "model_providers.standin"
    pairs = [("model", MODEL), ("model_catalog_json", catalog_file), ("model_provider", "standin"),
             (p + ".name", "standin"), (p + ".base_url", f"http://127.0.0.1:{port}/{nonce}/v1"),
             (p + ".wire_api", "responses"), (p + ".supports_websockets", False), (p + ".requires_openai_auth", False)]
    out = []
    for k, v in pairs:
        out += ["-c", f"{k}={json.dumps(v)}"]
    assert mode in MODES
    return out


def item(mode, n, call):
    """The response item of scripted call number `n` (from 1), as Codex's
    direct mode and its code mode take it."""
    cid = f"call-{n}"
    if mode == "code" and "cell" in call:
        return {"type": "custom_tool_call", "call_id": cid, "name": "exec", "input": call["cell"]}
    if mode == "code":
        tool, arg = ("apply_patch", call["patch"]) if "patch" in call else ("exec_command", call["exec"])
        js = f"const r = await tools.{tool}({json.dumps(arg)}); text(JSON.stringify(r));"
        return {"type": "custom_tool_call", "call_id": cid, "name": "exec", "input": js}
    if "patch" in call:
        return {"type": "custom_tool_call", "call_id": cid, "name": "apply_patch", "input": call["patch"]}
    return {"type": "function_call", "call_id": cid, "name": "exec_command", "arguments": json.dumps(call["exec"])}


def sse(n, it):
    usage = {"input_tokens": 0, "input_tokens_details": None, "output_tokens": 0, "output_tokens_details": None,
             "total_tokens": 0}
    evs = [{"type": "response.created", "response": {"id": f"resp-{n}"}}, {"type": "response.output_item.done", "item": it},
           {"type": "response.completed", "response": {"id": f"resp-{n}", "usage": usage}}]
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in evs).encode()


def text_of(output):
    if isinstance(output, str):
        return output
    return "".join(x.get("text", "") for x in output if isinstance(x, dict)) if isinstance(output, list) else ""


def check_request(body, mode, prompt, sent):
    """(outputs, None) when `body` is the one request expected after the items
    `sent`: this turn's prompt, the mode's tools, each item sent back as it
    was, and one output for each; else (None, why)."""
    if not isinstance(body, dict) or not isinstance(body.get("input"), list):
        return None, "it is not a Responses request"
    tools = {(t.get("type"), t.get("name")) for t in body.get("tools") or [] if isinstance(t, dict)}
    direct = {("function", "exec_command"), ("custom", "apply_patch")}
    if (mode == "code" and (("custom", "exec") not in tools or tools & direct)) or \
            (mode == "direct" and (("custom", "exec") in tools or not direct <= tools)):
        return None, f"it does not offer {mode} mode's tools: {sorted(str(n) for _, n in tools)}"
    if body.get("model") != MODEL:
        return None, "its model is not the stand-in's"
    rows = [i for i in body["input"] if isinstance(i, dict)]
    users = [text_of(i.get("content")) for i in rows if i.get("type") == "message" and i.get("role") == "user"]
    if users.count(prompt) != 1:
        return None, "it does not hold this turn's prompt once"
    work = [i for i in rows if i.get("type") not in ("message", "reasoning")]
    if len(work) != 2 * len(sent):
        return None, f"it holds {len(work)} call and output items, not {2 * len(sent)}"
    outs = []
    for k, want in enumerate(sent):
        call, out = work[2 * k], work[2 * k + 1]
        if {x: call.get(x) for x in want} != want:
            return None, f"call {k + 1} came back changed"
        if out.get("type") != want["type"] + "_output" or out.get("call_id") != want["call_id"]:
            return None, f"call {k + 1} has no output of its own"
        outs.append(text_of(out.get("output")))
    return outs, None


def exec_result(mode, text):
    """(exit code, output) of an exec_command call as Codex gave it back, or
    None when it did not run to its end (blocked, still running)."""
    head, sep, body = text.partition("Output:\n")
    if not sep:
        return None
    if mode == "direct":
        m = re.findall(r"(?m)^Process exited with code (-?\d+)$", head)
        return (int(m[0]), body) if len(m) == 1 else None
    try:
        r = json.loads(body)
    except ValueError:
        return None
    ok = head.startswith("Script completed\n") and isinstance(r, dict) and type(r.get("exit_code")) is int
    return (r["exit_code"], r.get("output", "")) if ok else None


# Root's view of a process.

def audit_execs(text, uid, since):
    """The programs `uid` started after the time `since`, from the kernel's
    own audit records (auditd's log): [{at, pid, ppid, maker, beside, exe, argv, whole}]. `maker` is
    the process that called fork or clone for it, from derm's own `derm_fork`
    rule, None where that is not the account's: `ppid` is not it, since
    clone(CLONE_PARENT) gives a child its maker's parent (C22S-3); `beside`
    counts the clones of this process that did so. An argument is
    quoted or hex, and a long one comes in parts, `a1_len=.. a1[0]=.. a1[1]=..`
    over several EXECVE lines of one serial (kernel/auditsc.c
    audit_log_execve_info; tests/auto/standins/audit, a real 6.18). The kernel
    can drop one such line: `whole` is false unless all `argc` words are there
    and each long one's parts add up to its length as written (C19R-1)."""
    calls, args, size, argc = {}, {}, {}, {}
    for x in text.splitlines():
        m = re.match(r"type=(SYSCALL|EXECVE) msg=audit\((\d+\.\d+):(\d+)\): ([^\x1d]*)", x)
        if not m or float(m[2]) < since:
            continue
        key = (m[2], m[3])
        if m[1] == "SYSCALL":
            calls[key] = dict(re.findall(r'(\w+)=("[^"]*"|\S+)', m[4]))
            continue
        for n in re.findall(r"^argc=(\d+)", m[4]):
            argc[key] = int(n)
        for n, v in re.findall(r"(?<!\S)a(\d+)_len=(\d+)", m[4]):
            size.setdefault(key, {})[int(n)] = int(v)
        for n, part, q, h in re.findall(r'(?<!\S)a(\d+)(?:\[(\d+)\])?=(?:"([^"]*)"|([0-9A-F]+))(?!\S)', m[4]):
            args.setdefault(key, {}).setdefault(int(n), {})[int(part or 0)] = \
                (len(h or q), bytes.fromhex(h) if h else os.fsencode(q))
    out, made, beside = [], {}, {}
    for key, c in calls.items():
        if c.get("key") == '"derm_fork"' and c.get("success") == "yes":
            made.setdefault(int(c["exit"]), []).append((float(key[0]), int(c["pid"])))
            # clone's flags are its first argument (clone3's are in memory):
            # CLONE_PARENT, and not a thread.
            if (c.get("arch"), c.get("syscall")) in (("c000003e", "56"), ("40000003", "120")) and \
                    int(c.get("a0", "0"), 16) & 0x18000 == 0x8000:
                beside[int(c["pid"])] = beside.get(int(c["pid"]), 0) + 1
    for key, c in sorted(calls.items(), key=lambda kv: int(kv[0][1])):
        # execve and execveat, x86_64's and i386's
        exec_ = {"c000003e": ("59", "322"), "40000003": ("11", "358")}.get(c.get("arch"), ())
        if c.get("uid") != str(uid) or c.get("success") != "yes" or c.get("syscall") not in exec_:
            continue
        pid = int(c.get("pid", 0))
        maker = max((x for x in made.get(pid, []) if x[0] <= float(key[0])), default=(0, None))[1]
        words = args.get(key, {})
        miss = [] if key in argc and sorted(words) == list(range(argc[key])) else [f"argc {argc.get(key)}, words {len(words)}"]
        for n, p in words.items():
            got = sum(z for z, _ in p.values())
            if sorted(p) != list(range(len(p))) or size.get(key, {}).get(n, got) != got:
                miss.append(f"word {n}: length {size.get(key, {}).get(n)}, parts {sorted(p)} with {got}")
        argv = [b"".join(b for _, (_, b) in sorted(p.items())).decode("utf-8", "replace") for _, p in sorted(words.items())]
        out.append({"at": float(key[0]), "pid": pid, "ppid": int(c.get("ppid", 0)),
                    "maker": maker, "beside": beside.get(pid, 0),
                    "exe": c.get("exe", "").strip('"'), "argv": argv, "whole": not miss, "miss": miss})
    return out


def stat_of(pid):
    with open(f"/proc/{pid}/stat") as f:
        return f.read().rpartition(")")[2].split()


def descends(pid, top):
    for _ in range(64):
        if pid == top:
            return True
        try:
            pid = int(stat_of(pid)[1])
        except (OSError, ValueError, IndexError):
            return False
        if pid <= 1:
            return pid == top
    return False


def peer(conn, top):
    """Who is at the other end of an accepted loopback connection: uid (the
    kernel's), and the processes that hold the socket."""
    (ip, port), (lip, lport) = conn.getpeername()[:2], conn.getsockname()[:2]

    def key(a, p):
        return "%08X:%04X" % (struct.unpack("=I", socket.inet_aton(a))[0], p)

    out = {"uid": None, "procs": []}
    with open("/proc/net/tcp") as f:
        rows = [x.split() for x in f][1:]
    row = next((r for r in rows if r[1] == key(ip, port) and r[2] == key(lip, lport)), None)
    if not row:
        return out
    out["uid"], want = int(row[7]), f"socket:[{row[9]}]"
    for d in glob.glob("/proc/[0-9]*"):
        pid = int(d[6:])
        try:
            if any(os.readlink(x) == want for x in glob.glob(d + "/fd/*") if os.path.islink(x)):
                with open(d + "/cmdline", "rb") as f:
                    argv = f.read().decode("utf-8", "replace").split("\0")[:-1]
                out["procs"].append({"pid": pid, "exe": os.readlink(d + "/exe"), "ours": descends(pid, top), "argv": argv})
        except OSError:
            continue
    return out


class Opens:
    """inotify on the files named, and on their folders for a swap."""

    def __init__(self, files):
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.fd = self.libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
        self.wd, self.count, self.lost, self.wrote = {}, dict.fromkeys(files, 0), [], []
        for f in files:
            self.add(f, IN_OPEN, (f, None))
        for d in sorted({os.path.dirname(f) for f in files}):
            self.add(d, IN_REPLACED, (d, {os.path.basename(f) for f in files if os.path.dirname(f) == d}))

    def hold(self, paths):
        """From now on, every write to one of `paths`, and every making,
        moving or removing of it, is kept in `wrote`: the kernel's events,
        which a writer that puts the old text back cannot take away. A link
        is watched by its name alone."""
        for f in paths:
            if not os.path.islink(f):
                self.add(f, IN_MODIFY, (f, "held"))
            d = os.path.dirname(f)
            self.add(d, IN_REPLACED, (d, {"held": os.path.basename(f)}))

    def add(self, path, mask, what):
        wd = self.libc.inotify_add_watch(self.fd, os.fsencode(path), mask)
        if self.fd < 0 or wd < 0:
            raise OSError(ctypes.get_errno(), "inotify", path)
        self.wd[wd] = what

    def drain(self):
        while True:
            try:
                buf = os.read(self.fd, 65536)
            except BlockingIOError:
                return
            i = 0
            while i < len(buf):
                wd, mask, _, n = struct.unpack_from("iIII", buf, i)
                name = os.fsdecode(buf[i + 16:i + 16 + n].rstrip(b"\0"))
                i += 16 + n
                path, names = self.wd.get(wd, (None, None))
                if mask & IN_Q_OVERFLOW:
                    self.lost.append("the kernel dropped inotify events")
                elif names == "held":
                    self.wrote.append(path)
                elif isinstance(names, dict):
                    if name == names["held"]:
                        self.wrote.append(f"{path}/{name}")
                elif names is None and path and mask & IN_OPEN:
                    self.count[path] += 1
                elif names is None and path:
                    self.lost.append(f"{path} went away")
                elif names and name in names:
                    self.lost.append(f"{path}/{name} was moved, made or removed")


class Exits:
    """When each process on the machine ended, and how, from the kernel's
    process connector (drivers/connector/cn_proc.c). It only listens: no audit
    rule, no line in a log, nothing a chat can see. The kernel stamps with its
    monotonic clock and numbers the events of each CPU: a full buffer or a
    number left out is a loss, which fails the turn (C22T-5)."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 11)  # NETLINK_CONNECTOR
        self.sock.setsockopt(socket.SOL_SOCKET, 33, 8 << 20)  # SO_RCVBUFFORCE
        self.sock.bind((0, 1))  # CN_IDX_PROC
        self.sock.setblocking(False)
        self.gone, self.lost, self.heard, self.over, self.seq = {}, [], threading.Event(), False, {}
        # The largest of many: a pause between the two clocks makes one too small.
        self.offset = max(time.time() - time.monotonic() for _ in range(100))
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()
        self.tell(1)  # PROC_CN_MCAST_LISTEN
        if not self.heard.wait(5):
            raise OSError("the kernel's process connector does not answer")

    def tell(self, op):
        cn = struct.pack("=IIIIHHI", 1, 1, 0, 0, 4, 0, op)
        self.sock.send(struct.pack("=IHHII", 16 + len(cn), 3, 0, 0, os.getpid()) + cn)

    def read(self):
        while True:
            over = self.over  # read first: what came before stop() is in the socket by now
            if not select.select([self.sock], [], [], 0 if over else 0.1)[0]:
                if over:
                    return
                continue
            try:
                d = self.sock.recv(4096)
            except BlockingIOError:
                continue
            except OSError as e:
                self.lost.append(f"the kernel's process events were lost ({e.strerror})")
                if e.errno != 105:  # ENOBUFS: some were dropped, more come
                    return
                continue
            (seq,), (what, cpu, ns) = struct.unpack_from("=I", d, 24), struct.unpack_from("=IIQ", d, 36)
            self.number(cpu, seq)  # every event, the answer to tell() too
            if what == 0:  # the answer to tell()
                self.heard.set()
            elif what == 0x80000000:
                pid, tgid, code = struct.unpack_from("=III", d, 52)
                if pid == tgid:
                    self.gone[tgid] = ((ns / 1e9 + self.offset) * 1000, code)

    def number(self, cpu, seq):
        if cpu in self.seq and seq != (self.seq[cpu] + 1) % 2 ** 32 and not self.lost:
            self.lost.append(f"the kernel's process events were lost (CPU {cpu}: {self.seq[cpu]}, then {seq})")
        self.seq[cpu] = seq

    def stop(self):
        """No more events, then the reader empties the socket and ends (C22V-5), then the socket goes."""
        self.tell(2)  # PROC_CN_MCAST_IGNORE
        self.over = True
        self.reader.join(5)
        if self.reader.is_alive():
            self.lost.append("the kernel's process events were not all read")
        self.sock.close()
        return dict(self.gone), list(self.lost)


class Witness:
    """One turn. `w = Witness(...)`, plant what needs `w.port` and `w.nonce`,
    then `w.run(argv)` gives the turn's result as a dict. `mode` None is a
    turn of the account's own model (tapcmp's tapped half): nothing is
    scripted, and a request here is unexpected."""

    exits, gone = False, {}  # tapcmp sets `exits`: what ended, and when

    def __init__(self, mode, calls=(), uid=None, codex="", opens=(), looks=()):
        self.mode, self.calls, self.uid, self.codex, self.looks = mode, list(calls), uid, codex, list(looks)
        self.nonce = secrets.token_hex(8)
        self.prompt = f"derm scripted turn {self.nonce}"
        self.lock = threading.Lock()
        self.sent, self.outputs, self.bad, self.probes, self.seen = [], [], [], [], []
        self.argv, self.done, self.started = None, False, None
        self.watch = Opens(opens)
        w = self

        class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
            daemon_threads = True

        class Model(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def answer(self, status, data, kind="application/json"):
                self.send_response(status)
                self.send_header("content-type", kind)
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                with w.lock:
                    w.bad.append(f"an unexpected {self.command} request")
                self.answer(404, b"{}")

            def do_POST(self):
                try:
                    body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))))
                except ValueError:
                    body = None
                with w.lock:
                    data = w.request(self.path, list(self.headers), body, peer(self.connection, os.getpid()))
                self.answer(*((200, data, "text/event-stream") if data else (400, b"{}")))

        class Probe(socketserver.StreamRequestHandler):
            def handle(self):
                who = peer(self.connection, os.getpid())
                self.connection.settimeout(20)
                try:
                    hello = self.rfile.readline(200).decode("ascii", "replace").split()
                    row = {"who": hello[1] if len(hello) == 2 and hello[0] == w.nonce else "?", "peer": who, "got": None}
                    with w.lock:
                        w.first()
                        w.probes.append(row)
                    self.wfile.write(b"go\n")
                    row["got"] = self.rfile.readline(200).decode("ascii", "replace").strip()
                    self.wfile.write(b"ok\n")
                except OSError:
                    pass

        self.model, self.probe = Server(("127.0.0.1", 0), Model), Server(("127.0.0.1", 0), Probe)
        self.port, self.probe_port = self.model.server_address[1], self.probe.server_address[1]
        for s in (self.model, self.probe):
            threading.Thread(target=s.serve_forever, daemon=True).start()

    def first(self):
        self.started = self.started or time.monotonic()

    def from_codex(self, who):
        p = who["procs"]
        return who["uid"] == self.uid and len(p) == 1 and p[0]["ours"] and p[0]["exe"].startswith(self.codex)

    def request(self, path, headers, body, who):
        """The reply's bytes, or None: the request is not the one expected."""
        self.first()
        n = len(self.sent)
        creds = sorted({h.lower() for h in headers if CREDENTIAL.search(h)})
        why = None
        if creds:
            why = f"it carries credential headers: {creds}"
        elif not self.from_codex(who):
            why = "it is not from this turn's Codex"
        elif path == f"/{self.nonce}/v1/analytics/codex/turn-costs":
            return None  # Codex's own cost count, to its provider, with the provider's auth: none
        elif path != f"/{self.nonce}/v1/responses":
            why = f"its path is not this turn's: {re.sub('[^A-Za-z0-9/_.-]', '?', path)[:120]}"
        elif self.done:
            why = "it comes after the script's last reply"
        else:
            outs, why = check_request(body, self.mode, self.prompt, self.sent)
        if why:
            self.bad.append(f"request {n + 1}: {why}")
            return None
        self.outputs, self.argv = outs, who["procs"][0]["argv"]
        self.seen.append({g: sorted(glob.glob(g)) for g in self.looks})
        if n < len(self.calls):
            it = item(self.mode, n + 1, self.calls[n])
            self.sent.append(it)
        else:
            self.done = True
            it = {"type": "message", "role": "assistant", "id": "msg-1",
                  "content": [{"type": "output_text", "text": "scripted-done"}]}
        return sse(n + 1, it)

    def run(self, argv, limit=120, linger=0.0, end=None):
        """`end()` runs once the command is over and before its pipes are
        read out: it ends what still holds them (C15R-3)."""
        lines = {"out": [], "err": []}

        def read(pipe, to):
            for raw in pipe:
                to.append((time.monotonic(), raw.decode("utf-8", "replace").rstrip("\n")))

        exits = Exits() if self.exits else None
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True)
        ts = [threading.Thread(target=read, args=(f, lines[k]), daemon=True) for f, k in ((p.stdout, "out"), (p.stderr, "err"))]
        for t in ts:
            t.start()
        try:
            rc = p.wait(limit)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            rc = None
        time.sleep(linger)
        if end:
            end()
        for t in ts:
            t.join(5)
        self.watch.drain()
        if exits:
            self.gone, lost = exits.stop()
            self.watch.lost += lost
        for s in (self.model, self.probe):
            s.shutdown()
            s.server_close()
        for t, f in zip(ts, (p.stdout, p.stderr), strict=True):
            if not t.is_alive():  # else close() would wait for the reader
                f.close()
        os.close(self.watch.fd)
        return self.result(rc, lines)

    def result(self, rc, lines):
        # derm's own lines: before Codex's first word anywhere (its stdout, a
        # request, a server it started), and before the first stderr line
        # that is not derm's.
        cut = min([t for t, _ in lines["out"][:1]] + [self.started or float("inf")])
        derm = []
        for t, x in lines["err"]:
            if t >= cut or not x.startswith("derm "):
                break
            derm.append(x)
        items, ended = [], False
        for _, x in lines["out"]:
            try:
                e = json.loads(x)
            except ValueError:
                continue
            if e.get("type") == "item.completed":
                items.append(e.get("item") or {})
            ended = ended or e.get("type") == "turn.completed"
        why = list(self.bad) + list(self.watch.lost)
        if self.mode and (not self.done or len(self.outputs) != len(self.calls)):
            why.append(f"Codex asked for {len(self.sent)} of {len(self.calls)} scripted calls and the last reply: {self.done}")
        if not ended or rc != 0:
            why.append(f"Codex's turn did not complete (exit {rc})")
        return {"why": why, "rc": rc, "derm": derm, "err": [x for _, x in lines["err"]], "items": items, "argv": self.argv,
                "out": [x for _, x in lines["out"]], "outputs": self.outputs, "probes": self.probes, "looks": self.seen,
                "opens": dict(self.watch.count), "wrote": sorted(set(self.watch.wrote)), "lost": list(self.watch.lost),
                "mode": self.mode, "exits": self.gone}
