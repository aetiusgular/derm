#!/usr/bin/python3
"""G2b L-F's loopback stand-in model (design g2b_settings_port_design.md
section 4, the test seam). CI's, and g2b-mac.sh's on the Mac (plan
g2b_stage1_eval_plan.md 2.4); nothing else runs it on a person's Mac.

Rules section 9 item 12's exception, named here: this is hand-written from
the Messages API's public streaming shape (message_start, content_block_*,
message_delta, message_stop; tool_use with input_json_delta), not recorded
from the service. It decides nothing about a model; it only gives Claude
Code's own Bash tool the commands a check names, and writes down what each
command returned.

  lf_model.py <port file> <commands file> <log file> [<call id prefix>]

Listens on 127.0.0.1, on a port the system picks, written to <port file>.
A request that offers a tool named Bash gets the next command of
<commands file> (one per line) as a Bash tool call, counted by the
tool_result blocks the request already holds; every other request, and
every request after the last command, gets the text "done". Each
tool_result it is sent is appended to <log file> as one JSON line. The key
a chat sends is a dummy and is never written down.

G2b stage 1, B1: a line of <commands file> that is a JSON object with
"tool" and "input" is a call of that tool with that input, made only when
the request offers the tool. Each request is appended to <log file> too, as
{"request", "offered", "sent", "missing"}: the tool names it offered, the id
of the call it was answered with, and the step's tool when it was not
offered (the turn then ends, so that call has no result). Call ids are the
prefix (toolu_lf when none is given) and the step's number.
"""

import json
import socketserver
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT_FILE, COMMANDS_FILE, LOG_FILE = sys.argv[1:4]
ID_PREFIX = sys.argv[4] if len(sys.argv) > 4 else "toolu_lf"


def step_of(n, line):
    """(tool, input) of the commands file's line n."""
    try:
        v = json.loads(line)
    except ValueError:
        v = None
    if isinstance(v, dict) and isinstance(v.get("tool"), str) and isinstance(v.get("input"), dict):
        return v["tool"], v["input"]
    return "Bash", {"command": line, "description": "L-F step %d" % n}


with open(COMMANDS_FILE, encoding="utf-8") as f:
    STEPS = [step_of(n, line) for n, line in enumerate(x.rstrip("\n") for x in f if x.strip())]
LOCK = threading.Lock()
REQUESTS = 0


def results_of(messages):
    out = []
    for m in messages or []:
        content = m.get("content")
        if m.get("role") != "user" or not isinstance(content, list):
            continue
        for block in content:
            if isinstance(block, dict) and block.get("type") == "tool_result":
                c = block.get("content")
                if isinstance(c, list):
                    c = "".join(b.get("text", "") for b in c if isinstance(b, dict))
                out.append({"id": block.get("tool_use_id"), "is_error": block.get("is_error", False), "text": c})
    return out


def sse(event, data):
    return ("event: %s\ndata: %s\n\n" % (event, json.dumps(data))).encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply_json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.reply_json(404, {"type": "error", "error": {"type": "not_found_error", "message": "stand-in"}})

    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        try:
            req = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            req = {}
        path = self.path.split("?")[0]
        if path.endswith("/count_tokens"):
            self.reply_json(200, {"input_tokens": 1})
            return
        if not path.endswith("/v1/messages"):
            self.do_GET()
            return
        model = req.get("model", "stand-in")
        results = results_of(req.get("messages"))
        tools = [t.get("name") for t in req.get("tools") or [] if isinstance(t, dict)]
        step = len(results)
        tool, tool_input = STEPS[step] if step < len(STEPS) else (None, None)
        call = tool is not None and tool in tools
        call_id = "%s%d" % (ID_PREFIX, step)
        global REQUESTS
        with LOCK:
            REQUESTS += 1
            with open(LOG_FILE, "a", encoding="utf-8") as log:
                for i, r in enumerate(results):
                    log.write(json.dumps({"step": i, **r}) + "\n")
                log.write(json.dumps({"request": REQUESTS, "offered": tools, "sent": call_id if call else None,
                                      "missing": tool if tools and tool and not call else None}) + "\n")
        if call:
            block = {"type": "tool_use", "id": call_id, "name": tool, "input": {}}
            delta = {"type": "input_json_delta", "partial_json": json.dumps(tool_input)}
            stop = "tool_use"
        else:
            block = {"type": "text", "text": ""}
            delta = {"type": "text_delta", "text": "done"}
            stop = "end_turn"
        if not req.get("stream"):
            content = dict(block)
            if block["type"] == "tool_use":
                content["input"] = json.loads(delta["partial_json"])
            else:
                content["text"] = "done"
            self.reply_json(200, {"id": "msg_lf", "type": "message", "role": "assistant", "model": model,
                                  "content": [content], "stop_reason": stop, "stop_sequence": None,
                                  "usage": {"input_tokens": 1, "output_tokens": 1}})
            return
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("cache-control", "no-cache")
        self.end_headers()
        self.wfile.write(sse("message_start", {"type": "message_start", "message": {
            "id": "msg_lf", "type": "message", "role": "assistant", "model": model, "content": [],
            "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}}}))
        self.wfile.write(sse("content_block_start", {"type": "content_block_start", "index": 0, "content_block": block}))
        self.wfile.write(sse("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": delta}))
        self.wfile.write(sse("content_block_stop", {"type": "content_block_stop", "index": 0}))
        self.wfile.write(sse("message_delta", {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
                                               "usage": {"output_tokens": 1}}))
        self.wfile.write(sse("message_stop", {"type": "message_stop"}))
        self.wfile.flush()


class Server(ThreadingHTTPServer):
    def server_bind(self):
        # As http.server's, less its socket.getfqdn(host): a reverse lookup of
        # 127.0.0.1, which nothing here reads. That it was why run 51176078385
        # had no port is not shown: the next run's took 0.0 s.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


server = Server(("127.0.0.1", 0), Handler)
with open(PORT_FILE, "w", encoding="utf-8") as f:
    f.write(str(server.server_address[1]))
server.serve_forever()
