#!/usr/bin/python3
"""G2b P-C's loopback stand-in model for Pi 1.6.0 (PiD section 3.4, T4 and
T6). CI only, never on a person's Mac.

Rules section 9 item 12's exception, named here, as lf_model.py's: this is
hand-written, not recorded from a service. Its shape is the one Pi 1.6.0's
own "openai-completions" stream reader takes (read in the npm tarball of
@earendil-works/pi-coding-agent 1.6.0, dist/bundle/chunks/chunk-P5VHIEWH.js:
SSE "data:" lines of chat.completion.chunk objects whose choices[0].delta
carries content or tool_calls, a finish_reason, then "data: [DONE]"; the
bash tool takes {"command": ...}, bashSchema in the same bundle). It
decides nothing about a model; it only gives Pi's own bash tool the
commands a check names, and writes down what each returned.

  pc_model.py <port file> <commands file> <log file>

Listens on 127.0.0.1, on a port the system picks, written to <port file>.
A request gets the next command of <commands file> (one per line) as a
bash tool call, counted by the "tool" messages the request already holds;
after the last command it gets the text "done". Each tool message it is
sent is appended to <log file> as one JSON line. No key is written down.
A tool result holding "T1 who pid=N" also logs {"who": N, "who_args": ...},
N's arguments by /bin/ps (root-macos-pi.sh's T1; pc_model_test.sh).
"""

import json
import re
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT_FILE, COMMANDS_FILE, LOG_FILE = sys.argv[1:4]
with open(COMMANDS_FILE, encoding="utf-8") as f:
    COMMANDS = [line.rstrip("\n") for line in f if line.strip()]
LOCK = threading.Lock()


def chunk(delta, finish=None):
    return {
        "id": "pc-1",
        "object": "chat.completion.chunk",
        "created": 0,
        "model": "pc-model",
        "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            body = {}
        tools = [m for m in body.get("messages") or [] if m.get("role") == "tool"]
        with LOCK, open(LOG_FILE, "a", encoding="utf-8") as log:
            if tools:
                c = tools[-1].get("content")
                if isinstance(c, list):
                    c = "".join(p.get("text", "") for p in c if isinstance(p, dict))
                log.write(json.dumps({"n": len(tools), "result": c}) + "\n")
                # Fix round 6 (review M1): "T1 who pid=N" from Pi's bash
                # tool names its parent, Pi's node, which is alive now (it
                # sent this request). Its arguments are read here, outside
                # the chat's sandbox, where /bin/ps works (inside it printed
                # nothing: set-uid ps, no kern.procargs2). ps writes to a
                # pipe, so the width is unlimited (adv_cmds ps.c:486).
                m = re.search(r"T1 who pid=([0-9]+)", c if isinstance(c, str) else "")
                if m:
                    try:
                        args = subprocess.run(
                            ["/bin/ps", "-ww", "-o", "args=", "-p", m.group(1)],
                            capture_output=True, text=True, timeout=20,
                        ).stdout.strip()
                    except (OSError, subprocess.SubprocessError):
                        args = ""
                    log.write(json.dumps({"who": m.group(1), "who_args": args}) + "\n")
        k = len(tools)
        if k < len(COMMANDS):
            events = [
                chunk({"role": "assistant", "content": None, "tool_calls": [{
                    "index": 0, "id": "call_%d" % k, "type": "function",
                    "function": {"name": "bash", "arguments": json.dumps({"command": COMMANDS[k]})},
                }]}),
                chunk({}, "tool_calls"),
            ]
        else:
            events = [chunk({"role": "assistant", "content": "done"}), chunk({}, "stop")]
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        for e in events:
            self.wfile.write(b"data: " + json.dumps(e).encode() + b"\n\n")
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()


srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(PORT_FILE + ".tmp", "w", encoding="utf-8") as f:
    f.write(str(srv.server_address[1]))
import os
os.replace(PORT_FILE + ".tmp", PORT_FILE)
srv.serve_forever()
