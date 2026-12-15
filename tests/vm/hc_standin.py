"""hc_standin: a scripted Anthropic Messages API on the VM's loopback, for
steps/hcprobe.sh's `writesh` case (review M3 of docs/home_collision_review.md).

HAND-WRITTEN from the public Messages API streaming shape (message_start,
content_block_*, message_delta, message_stop), not recorded from the
service; rule 12's exception, named here. It decides nothing about a model:
it only drives Claude Code 2.1.322 through two fixed tool calls, so derm's
gate decides each one as it would for a model's.

  python3 -I hc_standin.py <port> <log> <file path> <file text> [<command>]

Each POST /v1/messages answers by how many tool results the request holds:
  0: Write {file_path: <script path>, content: <script text>}
  1: Bash {command: <command>, by default "sh <file path>"}
With "-" as the file path: 0 results, Bash {command: <command>}; then the end.
  2 or more: end_turn text.
The log gets one line per request: the count and whether a key was sent
(never the key). No content is logged.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT, LOG, PATH, TEXT = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
# Round 4: the Bash call's command, when it is not `sh <path>`.
CMD = sys.argv[5] if len(sys.argv) > 5 else f"sh {PATH}"


def results(body):
    n = 0
    for m in body.get("messages", []):
        c = m.get("content")
        if isinstance(c, list):
            n += sum(1 for x in c if isinstance(x, dict) and x.get("type") == "tool_result")
    return n


def results_said(body):
    """Each tool result's error flag and its first 160 characters, with no
    '@' and only printable characters: what the gate or the tool answered."""
    out = []
    for m in body.get("messages", []):
        c = m.get("content")
        if not isinstance(c, list):
            continue
        for x in c:
            if isinstance(x, dict) and x.get("type") == "tool_result":
                t = x.get("content")
                if isinstance(t, list):
                    t = " ".join(str(y.get("text", "")) for y in t if isinstance(y, dict))
                t = "".join(ch if ch.isprintable() and ch != "@" else " " for ch in str(t))[:160]
                out.append(f"error={int(bool(x.get('is_error')))} said={t!r}")
    return out


def events(model, block, stop):
    start = {"type": "message_start", "message": {"id": "msg_hc", "type": "message", "role": "assistant",
             "model": model, "content": [], "stop_reason": None, "stop_sequence": None,
             "usage": {"input_tokens": 1, "output_tokens": 1}}}
    out = [("message_start", start)]
    if block[0] == "tool":
        name, inp = block[1], block[2]
        out += [("content_block_start", {"type": "content_block_start", "index": 0,
                 "content_block": {"type": "tool_use", "id": f"toolu_hc_{name}", "name": name, "input": {}}}),
                ("content_block_delta", {"type": "content_block_delta", "index": 0,
                 "delta": {"type": "input_json_delta", "partial_json": json.dumps(inp)}})]
    else:
        out += [("content_block_start", {"type": "content_block_start", "index": 0,
                 "content_block": {"type": "text", "text": ""}}),
                ("content_block_delta", {"type": "content_block_delta", "index": 0,
                 "delta": {"type": "text_delta", "text": "done"}})]
    out += [("content_block_stop", {"type": "content_block_stop", "index": 0}),
            ("message_delta", {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
             "usage": {"output_tokens": 1}}),
            ("message_stop", {"type": "message_stop"})]
    return out


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("content-length", "0") or 0)
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            body = {}
        path = self.path.split("?")[0]
        if not path.endswith("/v1/messages"):
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"input_tokens": 1}')
            return
        r = results(body)
        tools = [t.get("name") for t in body.get("tools", []) if isinstance(t, dict)]
        with open(LOG, "a") as f:
            f.write(f"request results={r} tools={int('Write' in tools and 'Bash' in tools)} "
                    f"key={int(bool(self.headers.get('x-api-key')))}\n")
            if r and r == len(results_said(body)):
                f.write(f"result {r}: {results_said(body)[-1]}\n")
        model = body.get("model", "m")
        if "Write" not in tools:
            ev = events(model, ("text",), "end_turn")
        elif PATH == "-":
            # Bash alone (0.2.1 review H-1's rcfile): one Bash call, then the end.
            ev = (events(model, ("tool", "Bash", {"command": CMD, "description": "run it"}), "tool_use")
                  if r == 0 else events(model, ("text",), "end_turn"))
        elif r == 0:
            ev = events(model, ("tool", "Write", {"file_path": PATH, "content": TEXT}), "tool_use")
        elif r == 1:
            ev = events(model, ("tool", "Bash", {"command": CMD, "description": "run it"}), "tool_use")
        else:
            ev = events(model, ("text",), "end_turn")
        if body.get("stream"):
            self.send_response(200)
            self.send_header("content-type", "text/event-stream")
            self.end_headers()
            for name, data in ev:
                self.wfile.write(f"event: {name}\ndata: {json.dumps(data)}\n\n".encode())
        else:
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"id": "msg_hc", "type": "message", "role": "assistant", "model": model,
                                         "content": [{"type": "text", "text": "done"}], "stop_reason": "end_turn",
                                         "usage": {"input_tokens": 1, "output_tokens": 1}}).encode())


ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
