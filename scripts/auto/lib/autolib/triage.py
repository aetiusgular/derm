"""auto-triage (plan 3.7 rows 6 and 13): sorts a failed VM step.

Order: the usage-limit signatures of each harness first (to 3.10, never to
Jev), then a table of known signatures, then Jev with two fixed yes/no
questions, the log only in `state`. Only "environment" in the top band in
live mode earns one automatic rerun; everything else goes to Claude. When Jev
cannot answer, Qwen answers the same questions in shadow only."""

import hashlib
import json
import math
import re
import urllib.request
from dataclasses import dataclass

from . import jev, labels, limits
from .budget import Budget
from .common import load_cfg, now  # noqa: F401

STATE_CAP = 16000

QUESTIONS = {
    "outside_cause": {
        "type": "noul",
        "instructions": ("Did the step fail because something outside the code under test was "
                         "unavailable: network, a sign-in, a rate limit, disk, a missing package?"),
    },
    "before_code_ran": {
        "type": "noul",
        "instructions": "Did the step fail before the code under test ran?",
    },
}

ENV = [
    r"Could not resolve host", r"Temporary failure in name resolution", r"No space left on device",
    r"E: Unable to locate package", r"Connection reset by peer", r"TLS handshake timeout",
    r"Network is unreachable", r"Connection timed out", r"apt-get: .*Could not get lock",
    r"The requested URL returned error: 50[234]", r"HTTP 50[234]",
]
SIGNIN = [
    r"Please run /login", r"Not logged in", r"refresh token was revoked", r"invalid_grant",
    r"Your access token could not be refreshed", r"Failed to refresh token",
]


@dataclass
class Verdict:
    verdict: str | None  # limit | env | signin | None
    kind: str | None = None
    signature: str | None = None
    reset: object = None


def classify(text, harnesses):
    t = now()
    for kind in ("claude-code", "codex"):
        hit = limits.detect(kind, text, t)
        if hit:
            return Verdict("limit", kind, hit.line, hit.reset)
    for pat in SIGNIN:
        if re.search(pat, text):
            return Verdict("signin", signature=pat)
    for pat in ENV:
        if re.search(pat, text):
            return Verdict("env", signature=pat)
    return Verdict(None)


def jev_request(model, log_tail, screen):
    """The body for Jev: fixed questions; the scrubbed log only in `state`."""
    state = "LOG TAIL:\n" + log_tail[-(STATE_CAP // 2):] + "\nLAST SCREEN:\n" + screen[-(STATE_CAP // 2 - 40):]
    return {"model": model, "state": state[:STATE_CAP], "questions": json.loads(json.dumps(QUESTIONS))}


def _qwen(cfg, body):
    """Qwen's P(yes) per question from its token probabilities (llama-swap's
    OpenAI-compatible endpoint; shape I). None when it cannot answer."""
    out = {}
    for name, q in body["questions"].items():
        # Qwen 3.8 reasons first unless its chat template is told not to; the
        # one token read here would be reasoning (the rig, 3 Dec 23:22). With
        # enable_thinking false it answered "Yes" at logprob -0.05 (23:26).
        # Qwen4-35B-A3B opens with markdown even so ("**", "Yes", ".**"; the
        # rig, 5 Dec 11:20): its first token's Yes and No were a ~3% tail.
        # Three tokens are asked for and the first that is not markdown read.
        req = {"model": cfg["qwen_model"], "max_tokens": 3, "logprobs": True, "top_logprobs": 5,
               "temperature": 0, "chat_template_kwargs": {"enable_thinking": False},
               "messages": [{"role": "system", "content": "Answer yes or no. " + q["instructions"]},
                            {"role": "user", "content": body["state"]}]}
        r = urllib.request.Request(cfg["llama_url"].rstrip("/") + "/v1/chat/completions",
                                   data=json.dumps(req).encode(), method="POST",
                                   headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r, timeout=120) as resp:
                d = json.loads(resp.read())
            toks = d["choices"][0]["logprobs"]["content"]
            top = next(t["top_logprobs"] for t in toks if t["token"].strip("*#_` \n"))
        except Exception:
            return None
        py = sum(math.exp(x["logprob"]) for x in top if x["token"].strip().lower() == "yes")
        pn = sum(math.exp(x["logprob"]) for x in top if x["token"].strip().lower() == "no")
        # Yes and No must be most of that token's mass, not a tail renormalized.
        if py + pn < 0.5:
            return None
        out[name] = py / (py + pn)
    return out


def triage_step(cfg, step, text, screen, attempt, harnesses, repo=None, sink=None, ask=True):
    """`sink`: a list that takes the Jev rows instead of the results tree, for
    a caller that writes them under its lock after its sync (the second
    re-review's R3-1). `ask` False: signatures only, no model (the worker's
    triage time is spent)."""
    from pathlib import Path
    repo = Path(repo or cfg["results"])
    v = classify(text + "\n" + screen, harnesses)
    rec = {"step": step, "attempt": attempt, "verdict": v.verdict, "source": "signature" if v.verdict else None}
    if v.verdict == "limit":
        rec.update(kind=v.kind, reset=v.reset.strftime("%Y-%m-%dT%H:%M:%SZ") if v.reset else None,
                   action="hold", signature=v.signature)
        return rec
    if v.verdict == "signin":
        rec.update(action="tony", signature=v.signature)
        return rec
    if v.verdict == "env":
        rec.update(action="rerun" if attempt == 1 else "claude", signature=v.signature)
        return rec
    if not ask:
        rec["action"] = "claude"
        rec["jev"] = {"error": "time"}
        return rec
    mode = labels.get_mode(repo)
    body = jev_request(cfg["jev_model"], text, screen)
    state_hash = hashlib.sha256(body["state"].encode()).hexdigest()
    rec["action"] = "claude"
    b = Budget(cfg)
    if not b.allow("jev_usd", 0.001):
        rec["jev"] = {"error": "budget"}
        return rec
    try:
        out = jev.ask(cfg, body)
    except (jev.JevError, Exception) as e:
        rec["jev"] = {"error": str(e)}
        q = _qwen(cfg, body)
        if q is not None:
            rec["standin"] = {"model": cfg["qwen_model"], "mode": "shadow",
                              "answers": {k: round(p, 4) for k, p in q.items()}}
        return rec
    cost = (out.get("usage") or {}).get("cost") or 0
    b.add("jev_usd", float(cost))
    answers = {}
    for name in QUESTIONS:
        p = jev.noul(out, name)
        row = {"id": "%s-%s" % (out.get("id", "gen"), name), "question": name, "stateHash": state_hash,
               "model": out.get("model"), "mode": mode, "step": step}
        if p is None:
            row.update(pick=None, p=None, band=None)
        else:
            row.update(pick="yes" if p >= 0.5 else "no", p=round(p, 4), band=labels.band(p))
        if sink is not None:
            sink.append(row)
        else:
            labels.record(repo, row)
        answers[name] = row
    oc = answers["outside_cause"]
    rec["source"] = "jev"
    rec["jev"] = {"pick": oc["pick"], "p": oc["p"], "band": oc["band"], "mode": mode,
                  "before_code_ran": answers["before_code_ran"]["pick"], "ids": [a["id"] for a in answers.values()]}
    if oc["pick"] is None:
        rec["jev"] = {"error": "refusal", "mode": mode}
        return rec
    rec["verdict"] = "env" if oc["pick"] == "yes" else None
    if mode == "live" and oc["pick"] == "yes" and oc["band"] == "top" and attempt == 1:
        rec["action"] = "rerun"
    return rec
