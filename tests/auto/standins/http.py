"""Stand-in HTTP servers for the auto scripts' tests (rules section 9, item 12).

Each stand-in follows its service's own reference, at the version read on
3 Dec 2026 (research-notes/CI_autonomous_setup.md):

- FireServer: Anthropic's routines `/fire` endpoint
  (platform.claude.com/docs/en/api/claude-code/routines-fire; note CI F1, F2).
- DecisionsServer: OpenRouter's Decisions API for `typesafe/jev-1.14`
  (openrouter.ai/docs/guides/features/decisions; note CI F16).
- NtfyServer: ntfy.sh publishing (docs.ntfy.sh/publish; note CI F13 to F15).
- LlamaServer: llama-swap's OpenAI-compatible chat endpoint and `/running`
  (llama-swap v266; shape I: not recorded from the real server here).

Nothing here is recorded from a live call: the shapes are copied from the
references above, and each test that uses one says so in its name.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _Base:
    def __init__(self):
        self.requests = []
        self.replies = []  # (status, headers dict, body bytes|dict) popped in order
        self.default = (200, {}, {})
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _reply(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                outer.requests.append(
                    {"method": self.command, "path": self.path,
                     "headers": {k.lower(): v for k, v in self.headers.items()},
                     "body": body})
                status, headers, out = outer.answer(self.command, self.path, self.headers, body)
                if isinstance(out, (dict, list)):
                    out = json.dumps(out).encode()
                    headers = dict(headers)
                    headers.setdefault("Content-Type", "application/json")
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            do_GET = _reply
            do_POST = _reply
            do_PUT = _reply

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def answer(self, method, path, headers, body):
        if self.replies:
            return self.replies.pop(0)
        return self.default

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()


class FireServer(_Base):
    """POST /v1/claude_code/routines/{trig_...}/fire (note CI F1, F2)."""

    def __init__(self, token="sk-ant-oat01-standin"):
        super().__init__()
        self.token = token

    def answer(self, method, path, headers, body):
        if self.replies:
            return self.replies.pop(0)
        if method != "POST" or not path.startswith("/v1/claude_code/routines/trig_") or not path.endswith("/fire"):
            return 404, {}, {"type": "error", "error": {"type": "not_found_error", "message": "The routine does not exist."}}
        if headers.get("Authorization") != "Bearer " + self.token:
            return 401, {}, {"type": "error", "error": {"type": "authentication_error", "message": "bad token"}}
        if not headers.get("anthropic-version"):
            return 400, {}, {"type": "error", "error": {"type": "invalid_request_error", "message": "anthropic-version"}}
        if body:
            if headers.get("Content-Type") != "application/json":
                return 400, {}, {"type": "error", "error": {"type": "invalid_request_error", "message": "content-type"}}
            text = json.loads(body).get("text", "")
            if len(text) > 65536:
                return 400, {}, {"type": "error", "error": {"type": "invalid_request_error",
                                                             "message": "text exceeds 65,536 characters"}}
        n = len(self.requests)
        return 200, {}, {"type": "routine_fire", "claude_code_session_id": "session_standin%02d" % n,
                         "claude_code_session_url": "https://claude.ai/code/session_standin%02d" % n}


class DecisionsServer(_Base):
    """POST /api/alpha/decisions (note CI F16). `answers` maps a question to P(true)."""

    def __init__(self, key="sk-or-v1-standin"):
        super().__init__()
        self.key = key
        self.p = {}

    def answer(self, method, path, headers, body):
        if self.replies:
            return self.replies.pop(0)
        if path != "/api/alpha/decisions" or method != "POST":
            return 404, {}, {"error": {"message": "not found"}}
        if headers.get("Authorization") != "Bearer " + self.key:
            return 401, {}, {"error": {"message": "No auth credentials found", "code": 401}}
        req = json.loads(body)
        answers = {}
        for name, q in req.get("questions", {}).items():
            if q.get("type") != "noul":
                answers[name] = {"type": "refusal"}
                continue
            p = self.p.get(name, 0.5)
            if p is None:
                answers[name] = {"type": "refusal"}
            else:
                answers[name] = {"type": "noul", "noul": p, "confidence": max(p, 1 - p)}
        return 200, {}, {"id": "gen-dec-standin", "model": req.get("model"), "provider": "TypeSafe",
                         "answers": answers,
                         "usage": {"input_tokens": 1000, "output_tokens": 0, "cost": 0.000042,
                                   "input_tokens_details": {"cached_tokens": 0}}}


class NtfyServer(_Base):
    """POST /<topic> on ntfy.sh (note CI F13 to F15)."""

    def answer(self, method, path, headers, body):
        if self.replies:
            return self.replies.pop(0)
        return 200, {}, {"id": "standin", "event": "message",
                         "topic": path.strip("/"),
                         "message": body.decode("utf-8", "replace")}

    def messages(self):
        return [{"topic": r["path"].strip("/"), "title": r["headers"].get("title"),
                 "priority": r["headers"].get("priority"), "message": r["body"].decode()}
                for r in self.requests]


class LlamaServer(_Base):
    """llama-swap: GET /running, POST /v1/chat/completions (shape I)."""

    def __init__(self):
        super().__init__()
        self.running = [{"model": "qwen27b-q4", "state": "ready"}]
        self.p_yes = 0.5
        # Qwen 3.8 reasons first unless its chat template is told not to
        # (the rig, 3 Dec 23:22: content "", reasoning_content "We need to
        # respond" for a 4-token reply). True: answer as it did there.
        self.thinks = False
        # Qwen4-35B-A3B opens with markdown even with reasoning off (the rig,
        # 5 Dec 11:20): tokens "**", "Yes", ".**"; the first token's own
        # Yes and No are a ~3% tail that can point the wrong way. True: answer
        # as it did there, one token per max_tokens.
        self.markdown = False

    def answer(self, method, path, headers, body):
        if self.replies:
            return self.replies.pop(0)
        if path == "/running":
            return 200, {}, {"running": self.running}
        if path == "/v1/chat/completions":
            import math
            req = json.loads(body or b"{}")
            off = (req.get("chat_template_kwargs") or {}).get("enable_thinking") is False
            if self.thinks and not off:
                return 200, {}, {"choices": [{"finish_reason": "length", "message": {
                    "role": "assistant", "content": "", "reasoning_content": "We"},
                    "logprobs": {"content": [{"token": "We", "top_logprobs": [
                        {"token": "We", "logprob": -0.1}, {"token": "The", "logprob": -2.5}]}]}}]}
            ly, ln = math.log(max(self.p_yes, 1e-9)), math.log(max(1 - self.p_yes, 1e-9))
            if self.markdown:
                word = "Yes" if self.p_yes >= 0.5 else "No"
                toks = [{"token": "**", "top_logprobs": [
                            {"token": "**", "logprob": -0.05}, {"token": "No", "logprob": -3.85},
                            {"token": "#", "logprob": -4.09}, {"token": "Yes", "logprob": -4.87}]},
                        {"token": word, "top_logprobs": [
                            {"token": "Yes", "logprob": ly}, {"token": "No", "logprob": ln}]},
                        {"token": ".**", "top_logprobs": [{"token": ".**", "logprob": -0.01}]}]
                toks = toks[:max(1, int(req.get("max_tokens") or 1))]
                return 200, {}, {"choices": [{"message": {"content": "".join(t["token"] for t in toks)},
                                              "logprobs": {"content": toks}}]}
            return 200, {}, {"choices": [{"message": {"content": "yes" if self.p_yes >= 0.5 else "no"},
                                          "logprobs": {"content": [{"token": "yes", "top_logprobs": [
                                              {"token": "yes", "logprob": ly}, {"token": "no", "logprob": ln}]}]}}]}
        return 404, {}, {}
