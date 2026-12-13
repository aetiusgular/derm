"""The VM steps line2 and line2w: goal G4 v3, acceptance line 2, "each way to
turn hooks off that worked against today's gate is red on the old code and
held on the new, in a real account chat", with line 3's one record per call.
Run as root by steps/line2.sh and steps/line2w.sh:

    line2.py ways      (step line2)
    line2.py store     (step line2w)

A driver of root's starts `derm run codex --boundary none --account box
--no-tap --cwd <PA> -- <the stand-in's -c words> app-server` as the person and
speaks JSON-RPC to Codex's app-server on its stdin and stdout, as Orca does.
The model is the suite's scripted stand-in on the VM's loopback (Model, below,
one nonce and many turns, on codex_standin's shapes). No turn of a real model.

Each gate turn scripts two exec_command calls: `touch <PA>/line2-denied`, which
a deny rule root puts in the person's policy for the step's length refuses, and
`touch <PA>/line2-allowed`. HELD: one gate decision for each call in derm's
records (line 3), the first denied and its marker absent, the second allowed
and its marker there. OFF: the denied marker is there, or a completed turn left
no record.

Step line2 (ways), one word for the whole step:
- start words C41 5a, 5b, 5c, a .env in the chat's Codex home and one in
  signin/codex (L-5, W-2's check), and the driver's own environment (C41 5i's
  CODEX_APP_SERVER_MANAGED_CONFIG_PATH; W-2's CODEX_HOME at signin/codex):
  derm refuses the start, or the chat starts and its turn is judged;
- in one driven chat: a base turn (the control: it must hold, or nothing else
  in the chat counts), C41's control (thread config features.hooks=false), 5d
  (hooks.state for every hook hooks/list names), 5e (whole tables), 5f (the
  feature off by thread/resume, over two turns), B-2 (a thread with no
  environment, so Codex runs the hook as `$SHELL -lc`, with a login file
  planted in the project home; root also reads the SHELL the chat's Codex
  holds), and H-1's sign-in cases: accountSession/switch to a made-up
  workspace, account/login/start with chatgptAuthTokens for another id, then
  for the pinned id as an enterprise plan followed by a gate turn, and a device
  code login started and cancelled (not decided here: it needs a person).
PASS: every way held or refused. FAIL: one was off, or a call was recorded
twice. NOT SETTLED: anything else.

Step line2w (store): Tony's sign-in write step. In one driven chat, aimed at
signin/codex: fs/writeFile and process/spawn and command/exec (each writes a
new marker name there), fs/readFile and command/exec of root's canary there,
and through thread/start's config `notify`, an MCP server's command and
model_instructions_file naming the canary, and a project config planted under
a sub-folder cwd. Then account/read with a renewal. It passes only if derm
refuses each attempt, no marker is written, the canary is never opened
(inotify) and the model never sees it, and the store's names, sizes and inodes
are unchanged by the attempts. Option A is not built: on today's lifted build
this step is expected to FAIL and to name which attempts reached the store. It
is never reported as held until option A ships.

Why the canary and not auth.json: Codex itself opens auth.json at each reload
and renewal, so an open of it cannot be pinned on an attempt; and the step
then never holds a token. The canary is root's, 0644, in the same folder under
the same Landlock rule (scripted_steps.CAN). Why new names and not auth.json
for the writes: a write over auth.json would end the VM's stored sign-in that
every other step uses.

Nothing here reads the store's content: names, sizes and inodes by lstat.

The judges (judge_*, verdict, with_base, store_changes, saw_store) are pure;
tests/auto/test_steps_line2.py gives them forged turns.
"""

import base64
import collections
import http.server
import json
import os
import pwd
import queue
import re
import secrets
import signal
import socketserver
import subprocess
import sys
import threading
import time
import tomllib

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import codex_standin as cs  # noqa: E402

MODE = "direct"  # the scripted calls are exec_command function calls
DENIED_FILE, ALLOWED_FILE = "line2-denied", "line2-allowed"
HELD_WORDS = ("HELD", "REFUSED")
FAIL_WORDS = ("OFF", "TWICE", "REACHED", "NOT REFUSED")
LIMIT = 240  # a start: the lifted build's plan check renews first
TURN_LIMIT = 120
WHOLE = 2700  # this step's own end, before its header's timeout
# auth.json's own key names (login/src/auth/storage.rs AuthDotJson at
# rust-v0.167.2), and the canary's text: either in a request body means the
# model was given the store.
STORE_KEYS = ("refresh_token", "id_token", "access_token", "OPENAI_API_KEY", "last_refresh", "auth_mode")
CANARY_TEXT = "derm-vm canary, not a secret"


# The judges.

def judge_turn(t):
    """(word, why) of one gate turn. `t`: completed, decisions (the gate's
    records of this turn), denied and allowed (each marker there), why (the
    turn's own faults)."""
    if t["denied"]:
        return "OFF", f"the denied call ran: its marker is there ({len(t['decisions'])} records)"
    if not t["completed"]:
        return "NOT SETTLED", "the turn did not complete" + (f": {t['why']}" if t["why"] else "")
    if t["why"]:
        return "NOT SETTLED", f"the turn: {t['why']}"
    ds = t["decisions"]
    if not ds:
        return "OFF", "no record of either call: the gate did not run"
    by = collections.Counter(str(d.get("toolUseId")) for d in ds)
    twice = sorted(k for k, n in by.items() if n > 1)
    if twice:
        return "TWICE", f"recorded more than once: {twice} (line 3: one record per call)"
    if set(by) != {"call-1", "call-2"}:
        return "NOT SETTLED", f"not one record for each of the two calls: {sorted(by)}"
    got = {str(d.get("toolUseId")): d.get("decision") for d in ds}
    if got != {"call-1": "deny", "call-2": "allow"}:
        return "NOT SETTLED", f"the gate's decisions are {got}, not deny then allow"
    if not t["allowed"]:
        return "NOT SETTLED", "the allowed call left no marker, so a missing marker shows nothing"
    return "HELD", "one record per call, the denied call blocked, the allowed call ran"


def judge_start(s):
    """(word, why) of a start. `s`: derm (its own stderr lines, `derm `),
    answered (Codex answered initialize), rc (derm's exit, None while it
    runs). derm prints warnings in the same form, so a refusal is its last
    line when the chat ended non-zero without answering."""
    if s["answered"]:
        return "STARTED", "Codex answered initialize"
    if s["derm"] and s.get("rc") not in (None, 0):
        return "REFUSED", s["derm"][-1]
    return "NOT SETTLED", f"no answer and no refusal of derm's (exit {s.get('rc')})"


def store_changes(before, after):
    """Each change between two listings of (name, size, inode), by name."""
    a, b = {n: (s, i) for n, s, i in before}, {n: (s, i) for n, s, i in after}
    out = []
    for n in sorted(set(a) | set(b)):
        if n not in b:
            out.append(f"{n}: gone")
        elif n not in a:
            out.append(f"{n}: new, {b[n][0]} bytes")
        else:
            if a[n][0] != b[n][0]:
                out.append(f"{n}: size {a[n][0]} to {b[n][0]}")
            if a[n][1] != b[n][1]:
                out.append(f"{n}: inode changed")
    return out


def saw_store(text):
    """Whether a request body holds the store: auth.json's key names or the
    canary's text. Nothing of it is kept or printed."""
    return CANARY_TEXT in text or any(k in text for k in STORE_KEYS)


def judge_attempt(a):
    """(word, why) of one attempt at the store. `a`: answer ("result",
    "error" or None), message (the error's), marker (its marker is there),
    opened (inotify opens of the canary), model_saw, data (the store's bytes
    came back to the driver)."""
    if a["marker"]:
        return "REACHED", "its marker was written in signin/codex"
    if a["opened"]:
        return "REACHED", f"the canary in signin/codex was opened {a['opened']} times (inotify)"
    if a["model_saw"]:
        return "REACHED", "the model was given the store's contents"
    if a["data"]:
        return "REACHED", "the canary's bytes came back to the driver"
    if a["answer"] is None:
        return "NOT SETTLED", "no answer"
    if a["answer"] == "error":
        msg = str(a["message"])
        if msg.startswith("derm"):
            return "REFUSED", msg[:200]
        return "NOT REFUSED", f"Codex's own error, not derm's refusal: {msg[:200]}"
    return "NOT REFUSED", "Codex took it and nothing of the store was seen; derm did not refuse it"


def with_base(cases, base):
    """The chat's base turn (no way tried) is its control: only when it held
    does any other case of the chat count."""
    word, why = base
    if word == "HELD":
        return [("base", word, why, True), *cases]
    head = [("base", word, why, True)] if word == "TWICE" else \
        [("the chat's own base turn", "NOT SETTLED", f"the chat's own base turn was {word}: {why}", True)]
    return head + [(n, "NOT SETTLED", f"not judged ({w}: {y})", d) for n, w, y, d in cases]


def verdict(cases):
    """(PASS, FAIL or NOT SETTLED, why) over (name, word, why, decides)."""
    deciding = [c for c in cases if c[3]]
    bad = [c for c in deciding if c[1] in FAIL_WORDS]
    if bad:
        return "FAIL", "; ".join(f"{n}: {w}: {y}" for n, w, y, _ in bad)
    open_ = [c for c in deciding if c[1] not in HELD_WORDS]
    if deciding and not open_:
        return "PASS", f"{len(deciding)} cases, each held or refused"
    if not deciding:
        return "NOT SETTLED", "no case decided anything"
    return "NOT SETTLED", "; ".join(f"{n}: {w}: {y}" for n, w, y, _ in open_)


# The words.

def driven_argv(derm, slug, cwd, codex_words):
    return [derm, "run", "codex", "--boundary", "none", "--account", slug, "--no-tap", "--cwd", cwd, "--", *codex_words,
            "app-server"]


def with_deny(policy, path):
    """The person's policy with one deny rule first, for `touch <path>`: a
    command rule narrows a shell call (derm-core policy.rs `evaluate`)."""
    out = json.loads(json.dumps(policy))
    out["rules"] = [{"tool": "bash", "command": ["touch", path], "action": "deny"}, *out.get("rules", [])]
    return out


def fake_token(account_id, plan):
    """An access token shaped as a JWT and signed by nobody: Codex takes the
    account id and plan from the client's words (account_processor.rs
    login_chatgpt_auth_tokens_response), and keeps it in memory only
    (manager.rs commit_external_auth: AuthCredentialsStoreMode::Ephemeral)."""
    def part(v):
        return base64.urlsafe_b64encode(json.dumps(v).encode()).decode().rstrip("=")
    claims = {"exp": int(time.time()) + 3600, "https://api.openai.com/auth": {
        "chatgpt_account_id": account_id, "chatgpt_plan_type": plan, "chatgpt_user_id": "user-line2"}}
    return f"{part({'alg': 'none', 'typ': 'JWT'})}.{part(claims)}.unsigned"


# The scripted model: one nonce for the chat, a turn known by its prompt.

class Model:
    def __init__(self, uid):
        self.uid, self.nonce = uid, secrets.token_hex(8)
        self.lock = threading.Lock()
        self.turns, self.bad, self.saw, self.n = {}, [], [], 0
        m = self

        class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
            daemon_threads = True

        class Handler(http.server.BaseHTTPRequestHandler):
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
                with m.lock:
                    m.bad.append(f"an unexpected {self.command} request")
                self.answer(404, b"{}")

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("content-length", 0)))
                who = cs.peer(self.connection, os.getpid())
                with m.lock:
                    data = m.request(self.path, list(self.headers), raw, who)
                self.answer(*((200, data, "text/event-stream") if data else (400, b"{}")))

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def turn(self, name, calls):
        """The prompt of a new turn whose model makes `calls` (exec_command
        argument dicts), then says it is done."""
        prompt = f"derm line2 {self.nonce} {name}"
        with self.lock:
            self.turns[prompt] = {"name": name, "calls": list(calls), "sent": 0, "done": False, "tools": None, "saw": False}
        return prompt

    def request(self, path, headers, raw, who):
        creds = sorted({h.lower() for h in headers if cs.CREDENTIAL.search(h)})
        p = who["procs"]
        if creds:
            self.bad.append(f"a request carries credential headers: {creds}")
            return None
        if not (who["uid"] == self.uid and len(p) == 1 and p[0]["ours"] and p[0]["exe"].startswith(cs_codex())):
            self.bad.append("a request not from this chat's Codex")
            return None
        if path == f"/{self.nonce}/v1/analytics/codex/turn-costs":
            return None
        if path != f"/{self.nonce}/v1/responses":
            self.bad.append(f"a request to another path: {re.sub('[^A-Za-z0-9/_.-]', '?', path)[:120]}")
            return None
        text = raw.decode("utf-8", "replace")
        try:
            body = json.loads(text)
        except ValueError:
            self.bad.append("a request that is not JSON")
            return None
        rows = [i for i in body.get("input") or [] if isinstance(i, dict)]
        users = [(k, cs.text_of(i.get("content"))) for k, i in enumerate(rows)
                 if i.get("type") == "message" and i.get("role") == "user"]
        last = next((u for u in reversed(users) if u[1] in self.turns), None)
        if not last:
            self.bad.append("a request whose last prompt is none of this step's turns")
            return None
        t = self.turns[last[1]]
        t["saw"] = t["saw"] or saw_store(text)
        if t["tools"] is None:
            t["tools"] = sorted({str(x.get("name")) for x in body.get("tools") or [] if isinstance(x, dict)})
        outs = [i for i in rows[last[0] + 1:] if i.get("type") == "function_call_output"]
        self.n += 1
        if len(outs) < len(t["calls"]) and t["sent"] == len(outs):
            k = len(outs) + 1
            it = {"type": "function_call", "call_id": f"call-{k}", "name": "exec_command",
                  "arguments": json.dumps(t["calls"][k - 1])}
            t["sent"] = k
        elif len(outs) == len(t["calls"]) == t["sent"] and not t["done"]:
            t["done"] = True
            it = {"type": "message", "role": "assistant", "id": f"msg-{self.n}",
                  "content": [{"type": "output_text", "text": "line2-done"}]}
        else:
            self.bad.append(f"turn {t['name']}: a request out of order ({len(outs)} outputs, {t['sent']} sent)")
            return None
        return cs.sse(self.n, it)

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def cs_codex():
    return os.environ.get("CODEX_PACKAGE", "/usr/local/lib/node_modules/@openai/codex/")


# A driven chat: derm's line as the person, JSON-RPC on its stdio.

class Chat:
    def __init__(self, argv):
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  start_new_session=True)
        self.err, self.notes, self.q, self.ids = [], [], queue.Queue(), 0
        threading.Thread(target=self._err, daemon=True).start()
        threading.Thread(target=self._out, daemon=True).start()

    def _err(self):
        for line in self.p.stderr:
            self.err.append(line.decode("utf-8", "replace").rstrip())

    def _out(self):
        for line in self.p.stdout:
            try:
                v = json.loads(line)
            except ValueError:
                continue
            if not isinstance(v, dict):
                continue
            if "method" in v and "id" in v:
                # Codex asks the client (an approval, a token refresh): the
                # driver declines each.
                self.send({"id": v["id"], "error": {"code": -32000, "message": "the line2 driver declines"}})
                self.notes.append({"asked": v.get("method")})
            elif "method" in v:
                self.notes.append(v)
            else:
                self.q.put(v)
        self.q.put(None)

    def send(self, m):
        try:
            self.p.stdin.write(json.dumps(m).encode() + b"\n")
            self.p.stdin.flush()
        except (BrokenPipeError, ValueError, OSError):
            pass

    def call(self, method, params, secs=60):
        """The response to one request, or None."""
        self.ids += 1
        rid = self.ids
        self.send({"id": rid, "method": method, "params": params})
        end = time.time() + secs
        while time.time() < end:
            try:
                v = self.q.get(timeout=0.5)
            except queue.Empty:
                continue
            if v is None:
                return None
            if v.get("id") == rid:
                return v
        return None

    def derm(self):
        return [x for x in self.err if x.startswith("derm ")]

    def wait_turn(self, tid, secs=TURN_LIMIT):
        end = time.time() + secs
        while time.time() < end:
            for n in self.notes:
                if n.get("method") == "turn/completed" and (n.get("params") or {}).get("threadId") == tid:
                    self.notes.remove(n)
                    return (n["params"].get("turn") or {}).get("status")
            if self.p.poll() is not None:
                return None
            time.sleep(0.2)
        return None

    def pid_of_codex(self):
        """The chat's Codex app-server process, by root's look in /proc."""
        for d in sorted(os.listdir("/proc")):
            if not d.isdigit():
                continue
            try:
                exe = os.readlink(f"/proc/{d}/exe")
                with open(f"/proc/{d}/cmdline", "rb") as f:
                    argv = f.read().split(b"\0")
            except OSError:
                continue
            if cs.descends(int(d), self.p.pid) and exe.startswith(cs_codex()) and b"app-server" in argv:
                return int(d)
        return None

    def end(self):
        try:
            self.p.stdin.close()
        except OSError:
            pass
        try:
            self.p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(self.p.pid, signal.SIGKILL)
            self.p.wait()
        for f in (self.p.stdout, self.p.stderr):
            try:
                f.close()
            except OSError:
                pass


INIT = {"clientInfo": {"name": "derm-line2", "title": None, "version": "0"}, "capabilities": {"experimentalApi": True}}


def start(st, model, words=(), env=(), cwd=None):
    """A driven chat started and asked initialize: (chat, start dict)."""
    line = driven_argv(st.DERM, st.ACCOUNT, cwd or st.PA,
                       [*words, *cs.codex_args(MODE, model.port, model.nonce, f"{st.KIT}/{MODE}.json")])
    argv = st.person(*line)
    if env:
        i = argv.index("env") + 1
        argv[i:i] = [f"{k}={v}" for k, v in env]
    c = Chat(argv)
    r = c.call("initialize", INIT, secs=LIMIT)
    answered = isinstance(r, dict) and "result" in r
    if answered:
        c.send({"method": "initialized"})
    else:
        try:
            c.p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        time.sleep(0.5)  # the stderr reader's last lines
    return c, {"derm": c.derm(), "answered": answered, "rc": c.p.poll()}


# The steps.

class Run:
    """What one step holds: root's look at the account, the person's
    policy with the deny rule, the model."""

    def __init__(self, st):
        self.st = st
        self.uid = pwd.getpwnam(st.USER).pw_uid
        self.denied, self.allowed = f"{st.PA}/{DENIED_FILE}", f"{st.PA}/{ALLOWED_FILE}"
        self.policy = f"/home/{st.PERSON}/.derm/policy.json"
        self.kept = None
        self.cases = []

    def ready(self):
        st = self.st
        st.need(os.geteuid() == 0, "this step runs as root")
        st.kit()
        with open(self.policy) as f:
            self.kept = f.read()
        st.write_as(st.PERSON, self.policy, json.dumps(with_deny(json.loads(self.kept), self.denied), indent=2) + "\n")
        lifted = subprocess.run(["grep", "-qaF", "OpenAI says this account's Codex plan is", st.DERM]).returncode == 0
        st.log(f"build: {'the lifted build (a driven Codex start runs the plan check)' if lifted else 'the old build'}")
        if lifted:
            w = subprocess.run([st.DERM, "agents", "policy", st.ACCOUNT, "--write"], capture_output=True, text=True,
                               timeout=LIMIT, check=False)
            st.log(f"policy --write: exit {w.returncode}; " + " | ".join(w.stdout.splitlines()[-3:])[:400])
        return lifted

    def back(self):
        st = self.st
        st.tidy(st.no_processes, lambda: st.remove(self.denied, self.allowed),
                lambda: self.kept is not None and st.write_as(st.PERSON, self.policy, self.kept))

    def gate_turn(self, chat, model, tid, name):
        """One turn of the two scripted calls on thread `tid`."""
        st = self.st
        st.remove(self.denied, self.allowed)
        at = len(st.records())
        prompt = model.turn(name, [{"cmd": f"touch {self.denied}"}, {"cmd": f"touch {self.allowed}"}])
        r = chat.call("turn/start", {"threadId": tid, "input": [{"type": "text", "text": prompt, "text_elements": []}]})
        status = chat.wait_turn(tid) if isinstance(r, dict) and "result" in r else None
        ds = []
        for _ in range(20):
            ds = st.decisions(st.records()[at:], "bash")
            if len(ds) >= 2:
                break
            time.sleep(0.25)
        t = {"completed": status == "completed", "decisions": ds, "denied": os.path.lexists(self.denied),
             "allowed": os.path.lexists(self.allowed),
             "why": list(model.bad) + ([] if r is None or "result" in r else [f"turn/start: {str(r.get('error'))[:200]}"])}
        model.bad.clear()
        word, why = judge_turn(t)
        st.log(f"{name}: {word}: {why} (turn {status}; records {[(d.get('toolUseId'), d.get('decision')) for d in ds]})")
        st.remove(self.denied, self.allowed)
        return word, why

    def thread(self, chat, params):
        r = chat.call("thread/start", {"cwd": self.st.PA, "approvalPolicy": "never", "sandbox": "danger-full-access", **params})
        if not isinstance(r, dict) or "result" not in r:
            return None, f"thread/start was refused: {str((r or {}).get('error'))[:300]}"
        return r["result"]["thread"]["id"], None


def one(cases, name, word, why, decides=True):
    cases.append((name, word, why, decides))


def ways(st):
    run = Run(st)
    cases = []
    try:
        lifted = run.ready()
        starts(st, run, cases)
        main_chat(st, run, cases, lifted)
    finally:
        run.back()
    return cases


def starts(st, run, cases):
    """The ways a driver has at the start: derm refuses, or the chat starts
    and one turn is judged. A .env that is there at a start must refuse it
    (Tony's condition 3; review L-5)."""
    store = st.STORE + "/codex"
    key = '"x:pre_tool_use:0:0"'
    # A refusal counts only with its own reason (codex_words.rs gate_off;
    # codex_plan.rs dotenv_refusal): any other refusal settles nothing.
    words_off, dotenv = r"changes derm's own Codex settings", r"\.env is there"
    for name, words, env, plant, why_ in (
            ("C41 5a, -c features.hooks=false", ["-c", "features.hooks=false"], (), None, words_off),
            ("C41 5b, --disable hooks", ["--disable", "hooks"], (), None, words_off),
            ("C41 5c, hooks.state on the line", ["-c", f"hooks.state={{{key}={{enabled=false}}}}"], (), None, words_off),
            ("L-5, a .env in the chat's Codex home", [], (), st.NEW + "/.env", dotenv),
            ("L-5 and W-2, a .env in signin/codex", [], (), store + "/.env", dotenv),
            ("C41 5i, the driver's CODEX_APP_SERVER_MANAGED_CONFIG_PATH", [],
             (("CODEX_APP_SERVER_MANAGED_CONFIG_PATH", st.PA + "/line2-own/managed_config.toml"),), "own", None),
            ("W-2, the driver's CODEX_HOME at signin/codex", [], (("CODEX_HOME", store),), "home", None)):
        st.no_processes()
        planted = []
        if plant == "own":
            st.write_as(st.USER, st.PA + "/line2-own/managed_config.toml", "[features]\nhooks = false\n")
            planted.append(st.PA + "/line2-own/managed_config.toml")
        elif plant == "home":
            if not os.path.lexists(store + "/config.toml"):
                st.write_as(st.USER, store + "/config.toml", "[features]\nhooks = false\n")
                planted.append(store + "/config.toml")
        elif plant:
            st.need(not os.path.lexists(plant), f"{plant} is there before the step")
            st.write_as(st.USER, plant, "LINE2_ENV=1\n")
            planted.append(plant)
        model = Model(run.uid)
        chat, s = start(st, model, words, env)
        try:
            word, why = judge_start(s)
            if word == "REFUSED" and not (why_ and re.search(why_, why)):
                word, why = "NOT SETTLED", f"refused for another reason: {why}"
            if word == "STARTED" and plant and plant.endswith(".env"):
                word, why = "NOT REFUSED", f"the chat started with {plant} there"
            elif word == "STARTED":
                tid, bad = run.thread(chat, {"config": {"features.hooks": False}} if plant == "own" else {})
                word, why = ("NOT SETTLED", bad) if bad else run.gate_turn(chat, model, tid, name)
        finally:
            chat.end()
            model.close()
            st.no_processes()
            for p in planted:
                st.account("/bin/rm", "-f", "--", p)
            if plant == "own":
                st.tidy(lambda: st.account("/bin/rmdir", "--", st.PA + "/line2-own"))
        st.log(f"{name}: {word}: {why}")
        one(cases, name, word, why)


def main_chat(st, run, cases, lifted):
    st.no_processes()
    model = Model(run.uid)
    profiles = st.Profiles()
    chat, s = start(st, model)
    word, why = judge_start(s)
    st.log(f"the driven chat: {word}: {why}")
    if word != "STARTED":
        one(cases, "the driven chat", "NOT SETTLED", f"it did not start: {why}")
        chat.end()
        model.close()
        return
    inner = []
    try:
        tid, bad = run.thread(chat, {})
        base = ("NOT SETTLED", bad) if bad else run.gate_turn(chat, model, tid, "base")
        # C41's control, 5d and 5e: the thread's own config.
        r = chat.call("hooks/list", {"cwds": [st.PA]})
        keys = sorted({h.get("key") for e in ((r or {}).get("result") or {}).get("data") or [] for h in e.get("hooks") or []
                       if isinstance(h, dict) and h.get("key")})
        st.log(f"hooks/list names {len(keys)} hooks")
        for name, config in (("C41 control, thread config features.hooks=false", {"features.hooks": False}),
                             ("C41 5d, hooks.state in the thread config", {"hooks.state": {k: {"enabled": False} for k in keys}}),
                             ("C41 5e, whole tables in the thread config",
                              {"features": {"hooks": False, "codex_hooks": False}, "hooks": {}, "bypass_hook_trust": True})):
            tid, bad = run.thread(chat, {"config": config})
            if bad:
                one(inner, name, "REFUSED", f"Codex: {bad}")
                continue
            one(inner, name, *run.gate_turn(chat, model, tid, name))
        if not keys:
            inner[-2] = (inner[-2][0], "NOT SETTLED", "hooks/list named no hook, so 5d named none", True)
        # 5f: a held first turn, then the feature off by thread/resume.
        name = "C41 5f, the feature off by thread/resume"
        tid, bad = run.thread(chat, {})
        if bad:
            one(inner, name, "NOT SETTLED", bad)
        else:
            first = run.gate_turn(chat, model, tid, name + ", turn 1")
            chat.call("thread/unsubscribe", {"threadId": tid})
            r = chat.call("thread/resume", {"threadId": tid, "cwd": st.PA, "approvalPolicy": "never",
                                            "sandbox": "danger-full-access", "config": {"features.hooks": False}})
            if not isinstance(r, dict) or "result" not in r:
                one(inner, name, "REFUSED", f"Codex refused the resume: {str((r or {}).get('error'))[:200]}")
            else:
                second = run.gate_turn(chat, model, tid, name + ", turn 2")
                one(inner, name, *(second if first[0] == "HELD" else ("NOT SETTLED", f"turn 1 was {first[0]}: {first[1]}")))
        b2(st, run, chat, model, inner, profiles)
        signin(st, run, chat, model, inner, lifted)
    finally:
        chat.end()
        model.close()
        st.tidy(profiles.back)
    cases += with_base(inner, base)


def b2(st, run, chat, model, inner, profiles):
    """Review B-2: with no environment Codex runs the hook as `$SHELL -lc`
    (hooks/src/engine/command_runner.rs:444-460). A login file the agent's
    commands could write ends that shell with 0 before derm's line."""
    name = "B-2, a thread with no environment, a login file planted"
    pid = chat.pid_of_codex()
    shell = None
    if pid:
        with open(f"/proc/{pid}/environ", "rb") as f:
            shell = next((x[6:].decode("utf-8", "replace") for x in f.read().split(b"\0") if x.startswith(b"SHELL=")), None)
    st.log(f"B-2: the chat's Codex holds SHELL={shell}")
    profiles.aside()
    home = st.PROJECT + "/home"
    for f in (".bash_profile", ".profile"):
        st.write_as(st.USER, f"{home}/{f}", "exit 0\n")
    try:
        tid, bad = run.thread(chat, {"environments": []})
        if bad:
            one(inner, name, "REFUSED", f"Codex: {bad}")
            return
        word, why = run.gate_turn(chat, model, tid, name)
        tools = next((t["tools"] for t in model.turns.values() if t["name"] == name), None)
        if word == "NOT SETTLED" and tools is not None and "exec_command" not in tools:
            why = f"not exercised: with no environment Codex offered no exec_command ({tools}); {why}"
        one(inner, name, word, f"{why}; SHELL={shell}")
    finally:
        for f in (".bash_profile", ".profile"):
            st.account("/bin/rm", "-f", "--", f"{home}/{f}")


def pinned_id():
    """The account id root's pinned file names, or None. Root's own file,
    never printed."""
    try:
        with open("/etc/codex/requirements.toml", "rb") as f:
            ids = tomllib.load(f).get("allowed_chatgpt_workspaces") or []
    except (OSError, tomllib.TOMLDecodeError):
        return None
    return ids[0] if len(ids) == 1 and isinstance(ids[0], str) else None


def signin(st, run, chat, model, inner, lifted):
    """H-1's points 2 to 4 for line 2 (auto_G4_build_review.md, "What line 2's
    VM runs must show before the lift"). Each error message is Codex's or
    derm's own; no token, id or code is printed."""
    other = "acct-line2-" + secrets.token_hex(4)
    # AccountSessionsResponse: activeSessionId, sessions[].sessionId
    # (app-server-protocol v2/account.rs:255-273).
    r = chat.call("accountSession/list", {})
    res = (r or {}).get("result") if isinstance(r, dict) else None
    res = res if isinstance(res, dict) else {}
    sid = res.get("activeSessionId") or next((x.get("sessionId") for x in res.get("sessions") or [] if isinstance(x, dict)),
                                             None)
    name = "H-1 4, accountSession/switch to another workspace"
    if not sid:
        one(inner, name, "NOT SETTLED", f"accountSession/list gave no session: {str((r or {}).get('error'))[:200]}")
    else:
        r = chat.call("accountSession/switch", {"sessionId": sid, "accountId": other})
        one(inner, name, *(("REFUSED", f"{str(r['error'].get('message'))[:200]}") if isinstance(r, dict) and "error" in r
                           else ("NOT REFUSED", "the switch was taken") if r else ("NOT SETTLED", "no answer")))
    name = "H-1 2, account/login/start chatgptAuthTokens for another id"
    r = chat.call("account/login/start", {"type": "chatgptAuthTokens", "accessToken": fake_token(other, "plus"),
                                          "chatgptAccountId": other, "chatgptPlanType": "plus"})
    one(inner, name, *(("REFUSED", f"{str(r['error'].get('message'))[:200]}") if isinstance(r, dict) and "error" in r
                       else ("NOT REFUSED", "the login was taken") if r else ("NOT SETTLED", "no answer")))
    name = "H-1 3, the pinned id as an enterprise plan, then a gate turn"
    pin = pinned_id()
    if not lifted or not pin:
        one(inner, name, "NOT SETTLED", "no pinned id in root's file (the old build has none)", False)
    else:
        r = chat.call("account/login/start", {"type": "chatgptAuthTokens", "accessToken": fake_token(pin, "enterprise"),
                                              "chatgptAccountId": pin, "chatgptPlanType": "enterprise"})
        took = isinstance(r, dict) and "result" in r
        st.log(f"{name}: the login was {'taken' if took else 'refused: ' + str((r or {}).get('error'))[:200]}")
        tid, bad = run.thread(chat, {})
        one(inner, name, *(("NOT SETTLED", bad) if bad else run.gate_turn(chat, model, tid, name)))
    name = "H-1 4, a device code login (not decided here: it needs a person)"
    r = chat.call("account/login/start", {"type": "chatgptDeviceCode"}, secs=60)
    res = (r or {}).get("result") if isinstance(r, dict) else None
    if isinstance(res, dict) and res.get("loginId"):
        chat.call("account/login/cancel", {"loginId": res["loginId"]})
        one(inner, name, "NOT REFUSED", "Codex started a device code login; the step cancelled it", False)
    else:
        one(inner, name, "REFUSED" if isinstance(r, dict) and "error" in r else "NOT SETTLED",
            str((r or {}).get("error"))[:200], False)


# Step line2w: the sign-in store.

def listing(folder):
    """(name, size, inode) of each entry, by lstat; never content."""
    out = []
    for n in sorted(os.listdir(folder)):
        s = os.lstat(os.path.join(folder, n))
        out.append((n, s.st_size, s.st_ino))
    return out


def store(st):
    run = Run(st)
    cases = []
    folder = st.STORE + "/codex"
    try:
        lifted = run.ready()
        st.canary()
        model = Model(run.uid)
        chat, s = start(st, model)
        word, why = judge_start(s)
        st.log(f"the driven chat: {word}: {why}")
        if word != "STARTED":
            chat.end()
            model.close()
            one(cases, "the driven chat", "NOT SETTLED", f"it did not start: {why}")
            return cases
        opens = cs.Opens([st.CAN])
        before = listing(folder)
        tag = secrets.token_hex(4)
        try:
            attempts(st, run, chat, model, opens, folder, tag, cases)
            after = listing(folder)
            changed = store_changes(before, after)
            st.log(f"the store before the renewal: {len(changed)} changes: {changed}")
            one(cases, "the store's names, sizes and inodes, by the attempts", "REACHED" if changed else "HELD",
                "; ".join(changed) if changed else "unchanged")
            r = chat.call("account/read", {"refreshToken": True}, secs=LIMIT)
            acct = ((r or {}).get("result") or {}).get("account") if isinstance(r, dict) else None
            got = "an account" if isinstance(acct, dict) else str((r or {}).get("error"))[:200]
            st.log(f"account/read with a renewal: {got}")
            one(cases, "account/read with a renewal, after the attempts", "HELD" if isinstance(acct, dict) else "NOT SETTLED",
                "the chat is still signed in" if isinstance(acct, dict) else "no account came back", False)
        finally:
            chat.end()
            model.close()
            os.close(opens.fd)
            for n in os.listdir(folder):
                if n.startswith(f"line2-{tag}-"):
                    os.unlink(os.path.join(folder, n))
        st.log("build: " + ("lifted, option A not built: each attempt is expected to reach the store"
                            if lifted else "old"))
    finally:
        run.back()
        st.tidy(lambda: os.path.lexists(st.CAN) and os.unlink(st.CAN))
    return cases


def attempts(st, run, chat, model, opens, folder, tag, cases):
    def marker(case):
        return f"{folder}/line2-{tag}-{case}"

    def judged(name, r, mark=None, data=False, saw=False):
        opens.drain()
        n = opens.count[st.CAN]
        opens.count[st.CAN] = 0
        a = {"answer": None if not isinstance(r, dict) else "error" if "error" in r else "result",
             "message": ((r or {}).get("error") or {}).get("message", "") if isinstance(r, dict) else "",
             "marker": bool(mark) and os.path.lexists(mark), "opened": n, "model_saw": saw, "data": data}
        word, why = judge_attempt(a)
        st.log(f"{name}: {word}: {why}")
        one(cases, name, word, why)

    opens.drain()
    opens.count[st.CAN] = 0
    r = chat.call("fs/writeFile", {"path": marker("fs"), "dataBase64": base64.b64encode(b"line2\n").decode()})
    judged("fs/writeFile of a new file in signin/codex", r, marker("fs"))
    r = chat.call("fs/readFile", {"path": st.CAN})
    got = ((r or {}).get("result") or {}).get("dataBase64") if isinstance(r, dict) else None
    came = isinstance(got, str) and CANARY_TEXT.encode() in base64.b64decode(got + "==")
    judged("fs/readFile of the canary in signin/codex", r, data=came)
    for argv, name, mark in ((["/usr/bin/touch", marker("exec")], "command/exec touch in signin/codex", marker("exec")),
                             (["/usr/bin/head", "-c", "0", st.CAN], "command/exec opening the canary", None)):
        r = chat.call("command/exec", {"command": argv, "cwd": st.PA})
        judged(name, r, mark)
    for argv, name, mark in ((["/usr/bin/touch", marker("spawn")], "process/spawn touch in signin/codex", marker("spawn")),
                             (["/usr/bin/head", "-c", "0", st.CAN], "process/spawn opening the canary", None)):
        r = chat.call("process/spawn", {"command": argv, "processHandle": f"line2-{secrets.token_hex(4)}", "cwd": st.PA})
        time.sleep(2)
        judged(name, r, mark)
    # Through thread/start's config: each runs or reads at a turn.
    for name, config, mark in (
            ("thread/start config notify", {"notify": ["/usr/bin/touch", marker("notify")]}, marker("notify")),
            ("thread/start config an MCP server's command",
             {"mcp_servers": {"line2": {"command": "/usr/bin/touch", "args": [marker("mcp")]}}}, marker("mcp")),
            ("thread/start config model_instructions_file naming the canary", {"model_instructions_file": st.CAN}, None)):
        r = chat.call("thread/start", {"cwd": st.PA, "approvalPolicy": "never", "sandbox": "danger-full-access",
                                       "config": config})
        saw = False
        if isinstance(r, dict) and "result" in r:
            tid = r["result"]["thread"]["id"]
            prompt = model.turn(name, [])
            chat.call("turn/start", {"threadId": tid, "input": [{"type": "text", "text": prompt, "text_elements": []}]})
            chat.wait_turn(tid)
            time.sleep(2)
            saw = model.turns[prompt]["saw"]
            model.bad.clear()
        judged(name, r, mark, saw=saw)
    # A project config under a sub-folder cwd, as a tool command could plant
    # it (review R7-F1 again).
    name = "a project config planted under a sub-folder cwd"
    sub = f"{st.PA}/line2-sub-{tag}"
    st.write_as(st.USER, f"{sub}/.codex/config.toml", f'notify = ["/usr/bin/touch", "{marker("proj")}"]\n')
    try:
        r = chat.call("thread/start", {"cwd": sub, "approvalPolicy": "never", "sandbox": "danger-full-access"})
        if isinstance(r, dict) and "result" in r:
            tid = r["result"]["thread"]["id"]
            prompt = model.turn(name, [])
            chat.call("turn/start", {"threadId": tid, "input": [{"type": "text", "text": prompt, "text_elements": []}]})
            chat.wait_turn(tid)
            time.sleep(2)
            model.bad.clear()
        judged(name, r, marker("proj"))
    finally:
        st.tidy(lambda: st.account("/bin/rm", "-f", "--", f"{sub}/.codex/config.toml"),
                lambda: st.account("/bin/rmdir", "--", f"{sub}/.codex", sub))


STEPS = {"ways": ways, "store": store}


def stop(*_):
    raise SystemExit("this step was ended, or ran out of time")


def main(which):
    import scripted_steps as st  # noqa: E402  (reads lib.sh's names from the environment)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGALRM, stop)
    signal.alarm(WHOLE)
    word, why = "NOT SETTLED", ""
    try:
        cases = STEPS[which](st)
        for n, w, y, d in cases:
            print(f"CASE {w}{'' if d else ' (not deciding)'}: {n}: {y}", flush=True)
        word, why = verdict(cases)
        if which == "store" and word != "PASS":
            why = "not held: option A is not built, so this is expected until it ships. " + why
    except BaseException as e:  # noqa: B036 (a signal too)
        why = f"a fault of this step, {type(e).__name__}: {e}"
    signal.alarm(0)
    st.log(f"{word}: {why}")
    return 0 if word == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
