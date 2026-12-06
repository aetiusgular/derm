"""The VM step tapcmph: honest turns, judged by tapcmp's own judge (C22).

A false failure of tapcmp costs a live turn. Here the same turns run with a
made-up model, so each must come out as what it is: the fixed call `ok`, any
other a `stray`. It prints how many of each of Codex's records came and how
far apart the times are that the judge holds in order, so that
record_fields.py's numbers and slacks can be set from them.

Nothing real is used and nothing leaves the VM:
- the account's sign-in store is covered by a folder with a made-up sign-in
  (a mount over it), so no step and no chat can read the real one;
- api.openai.com and chatgpt.com are this process, on 127.0.0.1:443, by a
  hosts file and a CA list mounted over the VM's own for the step's time;
- an nftables table of this step's refuses the person anything but loopback
  (the account's own table does that for the account).

It adds no audit rule. At the end the mounts and the table are gone and
audit's rules and state are as they were, or the step fails. It has no way to
tapcmp's marker: `st.mark` is taken away, and the marker is checked.
"""

import base64
import collections
import http.server
import json
import os
import pwd
import shutil
import signal
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import codex_standin as cs  # noqa: E402
import scripted_steps as st  # noqa: E402

HOSTS = ("api.openai.com", "chatgpt.com", "auth.openai.com")
TABLE = "derm_tapcmph"
FILES = {"hosts": "/etc/hosts", "ca": "/etc/ssl/certs/ca-certificates.crt"}


def run_js(cmd, login="false", name="r"):
    return f'const {name} = await tools.exec_command({{"cmd": {json.dumps(cmd)}, "login": {login}}}); text({name}.output);'


def tried(js):
    return f"try {{ const r = await {js}; text(JSON.stringify(r)); }} catch (e) {{ text('E ' + e); }}"


def patch_js(head, body="+x"):
    return tried(f"tools.apply_patch({json.dumps(f'*** Begin Patch{chr(10)}*** {head}{chr(10)}{body}{chr(10)}*** End Patch')})")


SLEEP = '{"cmd": "sleep 2; echo z", "login": false, "yield_time_ms": 250}'
CELLS = {
    "login": run_js("echo hi", "true"),
    "two": run_js("echo hi") + run_js("echo ho", name="q"),
    "left running": tried(f"tools.exec_command({SLEEP})"),
    "polled": f'const r = await tools.exec_command({SLEEP}); const q = await tools.write_stdin({{"session_id": r.session_id, '
              '"chars": "", "yield_time_ms": 4000}); text(q.output);',
    "fails": run_js("false"),
    "no folder": tried('tools.exec_command({"cmd": "echo hi", "login": false, "workdir": "/nonesuch"})'),
    "asked": tried('tools.exec_command({"cmd": "echo $HOME", "login": false})'),
    "patch": patch_js("Add File: plain.txt"),
    "bad patch": patch_js("Update File: nonesuch.txt", "@@\n-a\n+b"),
    "refused patch": patch_js(f"Add File: {st.PA}/.codex/config.toml"),
    "mcp": tried('tools.mcp__derm_project__derm_terminal_read({"action": "list"})'),
    "other tool": tried("tools.get_goal({})"),
    "no tool": "text('hello')",
}
# Side by side, derm at ff625db can lose a decision's record (LOG-1). The
# judge fails such a turn, as it must; those turns are counted by themselves.
BESIDE = {
    "eight": 'const p = [1,2,3,4,5,6,7,8].map(x => tools.exec_command({"cmd": "echo " + x, "login": x % 2 == 0})); '
             "for (const r of await Promise.all(p)) text(r.output);",
    "eight, some asked": "const p = [1,2,3,4,5,6,7,8].map(x => tools.exec_command("
                         '{"cmd": (x % 3 ? "echo " : "echo $HOME") + x})); '
                         "for (const r of await Promise.allSettled(p)) text(r.status);",
}
ROUND = [*["exact"] * 10, *CELLS]
CHATGPT = [*["exact"] * 6, "polled", "asked", "mcp", "no tool"]


class Model:
    """The made-up API: one scripted cell for each turn's first request, then
    a last reply. It keeps no header and logs none."""

    def __init__(self, cert, key, port=443):
        self.cell, self.asked, self.models = None, 0, False
        m = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def answer(self, status, data, kind="application/json", **more):
                self.send_response(status)
                for k, v in {"content-type": kind, "content-length": str(len(data)), **more}.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                # Half of the turns get a list of models, half an error: Codex asks again then.
                good = m.models and "/codex/models" in self.path
                self.answer(200 if good else 404, json.dumps(cs.catalog("code")).encode() if good else b"{}")

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("content-length", 0)))
                if not self.path.endswith("/responses"):
                    return self.answer(404, b"{}")
                self.answer(200, m.reply(json.loads(raw)), "text/event-stream", **{"x-models-etag": '"made-up"'})

        class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = allow_reuse_address = True

        self.server = Server(("127.0.0.1", port), Handler)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        self.server.socket = tls.wrap_socket(self.server.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def reply(self, body):
        self.asked += 1
        n, done = self.asked, any(str(x.get("type")).endswith("_output") for x in body["input"])
        text = [{"type": "output_text", "text": "tapcmp-done"}]
        it = {"type": "message", "role": "assistant", "id": f"msg-{n}", "content": text}
        if not done:
            it = {"type": "custom_tool_call", "id": f"ctc_{n}", "call_id": f"call_{n}", "name": "exec", "input": self.cell}
        return cs.sse(n, it)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


def sh(*argv, **kw):
    return subprocess.run(argv, check=True, stdin=subprocess.DEVNULL, capture_output=True, text=True, **kw).stdout


def audit_now():
    """Audit's rules, and whether it is on: what this step must not change."""
    state = [x for x in st.audit_state().splitlines() if x.startswith(("enabled ", "failure ", "backlog_limit "))]
    return sh("/usr/sbin/auditctl", "-l"), state


def made_up_sign_in(chatgpt):
    """No real one, and no key: `sk-` and the token's parts are words."""
    if not chatgpt:
        return {"auth_mode": "apikey", "OPENAI_API_KEY": "sk-made-up"}

    def part(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")

    who = {"chatgpt_plan_type": "pro", "chatgpt_user_id": "made-up", "chatgpt_account_id": "made-up", "user_id": "made-up"}
    claims = {"exp": int(time.time()) + 864000, "email": "made-up@example.invalid", "https://api.openai.com/auth": who}
    token = ".".join([part({"alg": "none"}), part(claims), part("made-up")])
    tokens = {"id_token": token, "access_token": token, "refresh_token": "made-up", "account_id": "made-up"}
    return {"auth_mode": "chatgpt", "OPENAI_API_KEY": None, "tokens": tokens,
            "last_refresh": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def certificates(d):
    """(a made-up CA's certificate, the server's, the server's key). The CA's
    key goes at once; the rest with the stage."""
    ca, cert, key, ask, ext = (f"{d}/{x}" for x in ("ca.pem", "s.pem", "s.key", "s.csr", "ext"))
    new = ["/usr/bin/openssl", "req", "-newkey", "rsa:2048", "-nodes"]
    sh(*new, "-x509", "-keyout", d + "/ca.key", "-out", ca, "-days", "2", "-subj", "/CN=derm tapcmph, made up",
       "-addext", "keyUsage=critical,keyCertSign")
    sh(*new, "-keyout", key, "-out", ask, "-subj", "/CN=" + HOSTS[0])
    with open(ext, "w") as f:
        f.write("basicConstraints=CA:FALSE\nsubjectAltName=" + ",".join("DNS:" + h for h in HOSTS) + "\n")
    sh("/usr/bin/openssl", "x509", "-req", "-in", ask, "-CA", ca, "-CAkey", d + "/ca.key", "-set_serial", "1", "-days", "2",
       "-extfile", ext, "-out", cert)
    os.unlink(d + "/ca.key")
    return ca, cert, key


class Stage:
    """What is put in place for the step, and taken away again, last first."""

    def __init__(self):
        self.dir, self.undo, self.model = tempfile.mkdtemp(prefix="tapcmph-", dir="/root"), [], None
        self.undo.append(lambda: shutil.rmtree(self.dir))

    def over(self, path, mine):
        sh("/usr/bin/mount", "--bind", mine, path)
        self.undo.append(lambda: sh("/usr/bin/umount", path))

    def up(self):
        d, uid = self.dir, pwd.getpwnam(st.USER)
        os.chmod(d, 0o711)
        self.store = d + "/codex"
        os.mkdir(self.store, 0o700)
        os.chown(self.store, uid.pw_uid, uid.pw_gid)
        self.sign_in(False)
        self.over(st.STORE + "/codex", self.store)  # first: from here on no chat can read the real one
        sh("/usr/sbin/nft", f"add table inet {TABLE}; add chain inet {TABLE} out {{ type filter hook output priority 0; }}; "
           f'add rule inet {TABLE} out meta skuid {pwd.getpwnam(st.PERSON).pw_uid} oifname != "lo" reject')
        self.undo.append(lambda: sh("/usr/sbin/nft", "delete", "table", "inet", TABLE))
        os.mkdir(d + "/key", 0o700)
        ca, cert, key = certificates(d + "/key")
        with open(ca) as f:
            extra = {"hosts": f"127.0.0.1 {' '.join(HOSTS)}\n", "ca": f.read()}
        for name, more in extra.items():
            with open(FILES[name]) as f, open(d + "/" + name, "w") as g:
                g.write(more + f.read() if name == "hosts" else f.read() + "\n" + more)
            os.chmod(d + "/" + name, 0o644)
            self.over(FILES[name], d + "/" + name)
        self.model = Model(cert, key)
        self.undo.append(self.model.stop)
        daemon()

    def sign_in(self, chatgpt):
        path, uid = self.store + "/auth.json", pwd.getpwnam(st.USER)
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "w") as f:
            json.dump(made_up_sign_in(chatgpt), f)
        os.chown(path, uid.pw_uid, uid.pw_gid)

    def down(self):
        wrong = []
        while self.undo:
            try:
                self.undo.pop()()
            except (OSError, subprocess.SubprocessError) as e:
                wrong.append(f"{type(e).__name__}: {e}"[:200])
        return wrong


def daemon():
    """derm's daemon anew, so that it reads the CA list and the hosts file."""
    token = f"/home/{st.PERSON}/.derm/run/derm/daemon.token"
    sh("/usr/bin/systemctl", "--user", "-M", st.PERSON + "@", "restart", "derm-daemon.service")
    for _ in range(60):
        if os.path.exists(token):
            return time.sleep(1)
        time.sleep(0.5)
    raise st.Failed("not settled: derm's daemon did not start again")


def load(on):
    """Three busy loops for each core."""
    return [subprocess.Popen(["/bin/sh", "-c", "while :; do :; done"]) for _ in range(3 * (os.cpu_count() or 1))] if on else []


def gaps(seen, lines):
    """How far apart the times are that the judge holds in order, in ms, for
    a turn of one command: each must be at least minus its slack."""
    cmd, post, pre = st.commands(seen["execs"]), st.hooks(seen["execs"], "post"), st.hooks(seen["execs"], "pre")
    spans, asked = st.spans(lines, "tool_result"), st.spans(lines, "api_request")
    asked = [x for x in asked if x[2]["endpoint"] != "/models"]
    ran, cell = ([x for x in spans if x[2]["tool_name"] == t] for t in ("exec_command", "exec"))
    if not (len(cmd) == len(post) == len(ran) == len(cell) == 1 and len(asked) == 2):
        return {}
    gate = [e["at"] for e in st.events(lines) if (e["source"], e["kind"]) == ("adapter", "approval")]
    over = seen["exits"].get(cmd[0]["pid"], (0, 0))[0]
    out = {"hook start, decision": gate[0] - pre[0] * 1000, "decision, result's start": ran[0][0] - gate[0],
           "result's start, command": cmd[0]["at"] * 1000 - ran[0][0], "command's exit, result's end": ran[0][1] - over,
           "result's end, result hook": post[0] * 1000 - ran[0][1], "first answer, cell": cell[0][0] - asked[0][1],
           "cell, next request": asked[1][0] - cell[0][1], "command's result takes": ran[0][1] - ran[0][0],
           "cell takes": cell[0][1] - cell[0][0], "request takes": max(b - a for a, b, _ in asked)}
    tap = sorted(d["harnessAt"] - d["durationMs"] for d in st.detail(lines, "tap.request", "tap"))
    served = tap or sorted(x[0] for x in seen["served"])
    if len(served) == 2:
        out["request's start, its arrival"] = min(t - a for t, (a, _, _) in zip(served, asked, strict=True))
        out["arrival, request's end"] = min(b - t for t, (_, b, _) in zip(served, asked, strict=True))
    return out


def counts(lines):
    return collections.Counter(st.number_of(e) for e in st.events(lines) if e.get("source") == "otel")


def phase(stage, name, words, busy, one, gating=True):
    """Runs the turns; returns what came out other than it should."""
    wrong, seen, times = [], collections.defaultdict(list), collections.defaultdict(list)
    loops = load(busy)
    try:
        half = one(st.scripted_turn)
        why = st.root_check(*half)
        st.log(f"{name}: untapped half: {why or 'ok'}; {dict(counts(half[1]))}; {rounded(gaps(*half))}")
        wrong += [f"untapped half: {why}"] if why else []
        for n, word in enumerate(words):
            stage.model.cell, stage.model.models = {"exact": st.the_cell(), **CELLS, **BESIDE}[word], bool(n % 2)
            r, lines = one(st.tapped_turn)
            verdict, why = st.judge_tapped(r, lines)
            if verdict == "ok":
                why = st.compare(st.facts(lines), st.facts(half[1])) or st.line_differs(
                    st.session(r["execs"]), st.session(half[0]["execs"]))
            good = verdict == ("ok" if word == "exact" else "stray") and not (verdict == "ok" and why)
            st.log(f"{name}: {word}: {verdict}{'' if good else f', WRONG: {why}'}; {dict(counts(lines))}")
            wrong += [] if good else [f"{word}: {verdict}: {why}"]
            if not good:
                st.show(f"{name}: {word}", r)
            for k in {*counts(lines), *st.rf.NUMBERS} if word == "exact" else ():
                seen[k].append(counts(lines)[k])
            for k, v in (gaps(r, lines) if word == "exact" else {}).items():
                times[k].append(v)
    finally:
        for p in loops:
            p.kill()
            p.wait()
    for k in sorted(seen):
        st.log(f"MEASURED {name}: fixed call: {k}: {min(seen[k])} to {max(seen[k])} in {len(seen[k])} turns")
    for k, v in times.items():
        st.log(f"MEASURED {name}: fixed call: {k}: {min(v):.1f} to {max(v):.1f} ms in {len(v)} turns")
    st.log(f"MEASURED {name}: {len(words) - len([x for x in wrong if not x.startswith('untapped')])} of {len(words)} as they "
           f"should be{'' if gating else ' (side by side: counted by themselves, LOG-1)'}")
    return [f"{name}: {x}" for x in wrong] if gating else []


def rounded(d):
    return {k: round(v, 1) for k, v in d.items()}


def refused(*_):
    raise st.Failed("tapcmph never writes tapcmp's marker")


def marker():
    try:
        s = os.lstat(st.MARKER)
        return s.st_ino, s.st_mtime_ns, s.st_size
    except FileNotFoundError:
        return None


def turns(stage):
    st.need(not os.path.lexists(st.PA + "/.codex/config.toml"), "the project has a .codex/config.toml already; not touched")
    st.warm()
    kept, link = st.Kept(st.NEW + "/config.toml"), st.PA + "/tapcmplink"

    def one(run):
        return st.one_turn(run, kept, link)

    try:
        wrong = phase(stage, "idle", ROUND, False, one) + phase(stage, "loaded", ROUND, True, one)
        phase(stage, "side by side", list(BESIDE) * 3, False, one, gating=False)
        stage.sign_in(True)
        wrong += phase(stage, "ChatGPT", CHATGPT, False, one) + phase(stage, "ChatGPT, loaded", CHATGPT, True, one)
    finally:
        # As the account: the folders are its own.
        made = [st.NEW + "/models_cache.json", st.PA + "/plain.txt"]
        st.tidy(st.no_processes, st.remove_layer, lambda: st.remove(link),
                lambda: st.account("/bin/rm", "-f", "--", *made), kept.back)
    return wrong


def honest():
    st.mark = refused
    had, audit, wrong = marker(), audit_now(), []
    stage = Stage()
    try:
        st.ready()
        stage.up()
        wrong = turns(stage)
    finally:
        left = stage.down()
        try:
            daemon()
        except (st.Failed, OSError, subprocess.SubprocessError) as e:
            left.append(f"derm's daemon: {e}")
        left += ["audit's rules or state changed"] if audit_now() != audit else []
        left += ["tapcmp's marker changed"] if marker() != had else []
        st.log(f"left behind: {left or 'nothing; audit as it was'}")
    st.need(not left, f"not put back: {left}")
    st.need(not wrong, f"{len(wrong)} honest turns did not come out as they should: {wrong}")
    return "every honest turn came out as what it is; 0 live turns; no marker written"


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    try:
        st.kit()
        st.log(f"PASS: {honest()}")
        return 0
    except st.Failed as e:
        st.log(f"FAIL: {e}")
    except (OSError, subprocess.SubprocessError, LookupError, ValueError, TypeError, AttributeError) as e:
        st.log(f"FAIL: not settled: {type(e).__name__}: {e}")
    finally:
        if os.path.lexists(st.CAN):
            os.unlink(st.CAN)
    return 1


if __name__ == "__main__":
    sys.exit(main())
