"""T3's acceptance in the VM (step g5t3): derm's `tap.request` records against
the streams they were read from.

  python3 -I t3_check.py check --events F [--skip N] --content DIR --label L
                               --api A [--harness H] [--rule R]
  python3 -I t3_check.py extract <step log> <out dir>

`check` reads the tap's records (the daemon's activity log, or tap_dev's
records file), takes every `tap.request` of API `A` (and harness `H`), finds
the body the tap kept for it (content capture, `<DIR>/content/<chat>/
<ms>-r<days>-<suffix>.response`, the suffix being the last part of the
record's id `tap-req-<chat>-<suffix>`; crates/derm-tap/src/tap.rs:403-424 and
content.rs at lane/g5-t3 ca6400f), reads the stream itself, and holds the
record to it, field by field (contracts/events.md, the `tap.request` row at
ca6400f):

- `cacheReadTokens` and `cacheWriteTokens`, each equal to the stream's own
  count (Anthropic `cache_read_input_tokens` and `cache_creation_input_tokens`,
  the last event that gives one; Responses and Chat Completions
  `*_tokens_details.cached_tokens` and `.cache_write_tokens`), `null` where
  the stream gives none: kept apart, never summed or swapped;
- `stopReason`, equal to the stream's word;
- `inputTokens`, every input token (Anthropic's three summed);
- `firstByteMs`, an integer, above 0 and at most `durationMs`;
- `providerRequestId`, `null` or an id's form with no secret's shape; the rule
  `anthropic` requires one;
- `incomplete` false and `status` 200.

It prints, per record, a FIELDS line and the usage keys the stream carried
(USAGE), and the stream itself, scrubbed (STREAM-BEGIN ... STREAM-END, each
line after "| "), for `extract` to turn into fixtures. It never prints a
request body: a request holds the prompt and the harness's own words.

Pass or fail is these exact comparisons; exit 0 or 1. Nothing here asks a
model anything.
"""

import glob
import hashlib
import json
import os
import re
import sys

ID_FORM = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
# The shapes derm itself refuses as an id (record.rs `secret_shaped`, the
# events.md row): a value beginning sk- (any case), eyJ or AIza.
SECRET_START = re.compile(r"^(?:[sS][kK]-|eyJ|AIza)")
# What may never be in a record or a printed stream (case 114).
SECRET_ANY = re.compile(
    r"(?i:bearer\s+[A-Za-z0-9._~+/=-]{8,})|(?i:\bsk-[A-Za-z0-9_-]{8,})|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"
    r"|\bAIza[A-Za-z0-9_-]{20,}")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
# Keys whose values a scrubbed stream does not keep: a Responses stream's
# `response` object carries the request's instructions, tools and input
# (Codex's own prompt), its cache key and the account's identifiers; a
# reasoning item carries an opaque blob. None is read by derm's parser for
# the five fields.
ELIDE = {"instructions", "tools", "input", "metadata", "prompt_cache_key", "safety_identifier", "user",
         "encrypted_content"}
ELIDED = "<elided by g5t3>"
SCRUBBED = "<scrubbed by g5t3>"
MOST_PRINTED = 64 * 1024


def events_of(lines):
    """The record events of activity-log lines (a line may hold the event
    whole, or under "event")."""
    out = []
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        e = r.get("event", r) if isinstance(r, dict) else None
        if isinstance(e, dict):
            out.append(e)
    return out


def sse_data(raw):
    """The JSON objects of an event stream's data lines, in order; a
    `[DONE]` or a line that is not JSON is passed over."""
    out = []
    for line in raw.decode("utf-8", "replace").split("\n"):
        line = line.rstrip("\r")
        if not line.startswith("data:"):
            continue
        body = line[5:].strip()
        try:
            v = json.loads(body)
        except ValueError:
            continue
        if isinstance(v, dict):
            out.append(v)
    return out


def is_stream(raw):
    head = raw.lstrip()[:200].decode("utf-8", "replace")
    return head.startswith("event:") or head.startswith("data:") or head.startswith(":")


def objects(raw):
    """The JSON objects a body holds: each data line of a stream, or the one
    object of a whole body."""
    if is_stream(raw):
        return sse_data(raw)
    try:
        v = json.loads(raw)
    except ValueError:
        return []
    return [v] if isinstance(v, dict) else []


def _int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def expect_anthropic(objs):
    """Anthropic Messages: usage from message_start's message and from each
    message_delta, a later value overwriting an earlier one (as Anthropic's
    SDK reads them); a whole body's own usage and stop_reason."""
    got = {"input": None, "read": None, "write": None, "stop": None, "usage": []}
    for o in objs:
        usage = None
        if o.get("type") == "message_start" and isinstance(o.get("message"), dict):
            usage = o["message"].get("usage")
        elif o.get("type") == "message_delta":
            usage = o.get("usage")
            d = o.get("delta") or {}
            if d.get("stop_reason") is not None:
                got["stop"] = d["stop_reason"]
        elif o.get("type") == "message":
            usage = o.get("usage")
            if o.get("stop_reason") is not None:
                got["stop"] = o["stop_reason"]
        if isinstance(usage, dict):
            got["usage"].append(usage)
            for k, name in (("input", "input_tokens"), ("read", "cache_read_input_tokens"),
                            ("write", "cache_creation_input_tokens")):
                if _int(usage.get(name)) is not None:
                    got[k] = usage[name]
    if got["input"] is not None:
        got["input"] += (got["read"] or 0) + (got["write"] or 0)
    return got


def expect_responses(objs):
    """OpenAI Responses: the end event's response (completed, incomplete,
    failed) or a whole body; the stop word as the events.md row says."""
    got = {"input": None, "read": None, "write": None, "stop": None, "usage": []}
    end = None
    for o in objs:
        t = o.get("type")
        if t in ("response.completed", "response.incomplete", "response.failed") and isinstance(o.get("response"), dict):
            end = (t, o["response"])
        elif t is None and o.get("object") == "response":
            end = ("body", o)
    if end is None:
        return got
    t, r = end
    if t == "response.completed":
        got["stop"] = "completed"
    elif t == "response.failed":
        got["stop"] = "failed"
    elif t == "response.incomplete":
        got["stop"] = (r.get("incomplete_details") or {}).get("reason")
    elif r.get("status") in ("completed", "failed", "cancelled", "incomplete"):
        got["stop"] = r["status"]
    u = r.get("usage")
    if isinstance(u, dict):
        got["usage"].append(u)
        got["input"] = _int(u.get("input_tokens"))
        det = u.get("input_tokens_details") or {}
        got["read"] = _int(det.get("cached_tokens"))
        got["write"] = _int(det.get("cache_write_tokens"))
    return got


def expect_chat(objs):
    """Chat Completions: the last usage given and the last finish_reason."""
    got = {"input": None, "read": None, "write": None, "stop": None, "usage": []}
    for o in objs:
        for c in o.get("choices") or []:
            if isinstance(c, dict) and c.get("finish_reason") is not None:
                got["stop"] = c["finish_reason"]
        u = o.get("usage")
        if isinstance(u, dict):
            got["usage"].append(u)
            got["input"] = _int(u.get("prompt_tokens"))
            det = u.get("prompt_tokens_details") or {}
            got["read"] = _int(det.get("cached_tokens"))
            got["write"] = _int(det.get("cache_write_tokens"))
    return got


EXPECT = {"anthropic-messages": expect_anthropic, "openai-responses": expect_responses, "openai-chat": expect_chat}


def key_paths(v, at=""):
    """Every key path of a usage object, nested ones with dots."""
    out = []
    if isinstance(v, dict):
        for k, x in v.items():
            p = f"{at}.{k}" if at else k
            out.append(p)
            out += key_paths(x, p)
    return out


def id_ok(v):
    return isinstance(v, str) and bool(ID_FORM.match(v)) and not SECRET_START.match(v) and not SECRET_ANY.search(v)


def check_one(d, want, rule):
    """The failures of one record's detail `d` against the stream's `want`."""
    bad = []
    if d.get("status") != 200:
        bad.append(f"status {d.get('status')}")
    if d.get("incomplete") is not False:
        bad.append(f"incomplete {d.get('incomplete')!r}")
    for field, k in (("cacheReadTokens", "read"), ("cacheWriteTokens", "write"), ("inputTokens", "input")):
        if field not in d:
            bad.append(f"no {field} field")
        elif d[field] != want[k]:
            bad.append(f"{field} {d[field]!r}, the stream says {want[k]!r}")
    if "stopReason" not in d:
        bad.append("no stopReason field")
    elif want["stop"] is None:
        bad.append("the stream gives no stop reason")
    elif d["stopReason"] != want["stop"]:
        bad.append(f"stopReason {d['stopReason']!r}, the stream says {want['stop']!r}")
    fb, dur = d.get("firstByteMs", "absent"), d.get("durationMs")
    if _int(fb) is None or fb <= 0:
        bad.append(f"firstByteMs {fb!r} is not a number above 0")
    elif _int(dur) is None or fb > dur:
        bad.append(f"firstByteMs {fb} after durationMs {dur!r}")
    if "providerRequestId" not in d:
        bad.append("no providerRequestId field")
    else:
        pid = d["providerRequestId"]
        if pid is not None and not id_ok(pid):
            bad.append("providerRequestId is not an id's form, or has a secret's shape")
        if rule == "anthropic" and pid is None:
            bad.append("providerRequestId null: Anthropic sends request-id on every reply")
    return bad


def walk(v, n):
    """`v` scrubbed: ELIDE keys' values replaced, secrets and addresses in
    strings replaced; n[0] counts each change."""
    if isinstance(v, dict):
        out = {}
        for k, x in v.items():
            if k in ELIDE and x not in (None, "", [], {}):
                out[k] = ELIDED
                n[0] += 1
            else:
                out[k] = walk(x, n)
        return out
    if isinstance(v, list):
        return [walk(x, n) for x in v]
    if isinstance(v, str):
        s, k1 = SECRET_ANY.subn(SCRUBBED, v)
        s, k2 = EMAIL.subn(SCRUBBED, s)
        n[0] += k1 + k2
        return s
    return v


def scrub(raw):
    """(the body scrubbed, changes made). A data line or a whole JSON body
    that changed is written again compactly; every other line is kept byte
    for byte."""
    text = raw.decode("utf-8", "replace")
    n = [0]
    if not is_stream(raw):
        try:
            v = json.loads(text)
        except ValueError:
            v = None
        if v is not None:
            before = n[0]
            w = walk(v, n)
            if n[0] != before:
                text = json.dumps(w, separators=(",", ":"), ensure_ascii=False)
            return text.encode(), n[0]
    out = []
    for line in text.split("\n"):
        if line.startswith("data:"):
            body = line[5:].strip()
            try:
                v = json.loads(body)
            except ValueError:
                v = None
            if v is not None:
                before = n[0]
                w = walk(v, n)
                if n[0] != before:
                    line = "data: " + json.dumps(w, separators=(",", ":"), ensure_ascii=False)
                out.append(line)
                continue
        s, k1 = SECRET_ANY.subn(SCRUBBED, line)
        s, k2 = EMAIL.subn(SCRUBBED, s)
        n[0] += k1 + k2
        out.append(s)
    return "\n".join(out).encode(), n[0]


def content_file(root, chat, rid):
    """The body the tap kept for record `rid` of chat `chat`, or None."""
    suffix = rid.rsplit("-", 1)[-1]
    if not re.fullmatch(r"[A-Za-z0-9_]{1,64}", suffix) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", chat or ""):
        return None
    found = sorted(glob.glob(os.path.join(root, "content", chat, f"*-r*-{suffix}.response")))
    return found[0] if len(found) == 1 else None


def print_stream(label, n, api, rid, path, raw):
    body, changes = scrub(raw)
    if SECRET_ANY.search(body.decode("utf-8", "replace")) or EMAIL.search(body.decode("utf-8", "replace")):
        print(f"STREAM-WITHHELD {label} n={n}: a secret's or an address's shape is left after the scrub")
        return False
    if len(body) > MOST_PRINTED:
        print(f"STREAM-SKIPPED {label} n={n}: {len(body)} bytes, over {MOST_PRINTED}")
        return True
    sha = hashlib.sha256(body).hexdigest()
    print(f"STREAM-BEGIN {label} n={n} api={api} record={rid} file={os.path.basename(path)} bytes={len(body)} "
          f"sha256={sha} scrubbed={changes}")
    for line in body.decode("utf-8", "replace").split("\n"):
        print("| " + line)
    print(f"STREAM-END {label} n={n}")
    return True


def check(records, skip, root, label, api, harness=None, rule=None):
    """Prints the lines and returns the failures (empty: pass)."""
    with open(records, encoding="utf-8", errors="replace") as f:
        lines = f.read().split("\n")[skip:]
    evs = events_of(lines)
    fails = []
    leak = [e.get("kind") for e in evs if SECRET_ANY.search(json.dumps(e))]
    if leak:
        fails.append(f"a record holds a credential's shape (case 114): kinds {sorted(set(map(str, leak)))}")
    reqs = [e for e in evs if e.get("kind") == "tap.request" and e.get("source") == "tap"
            and isinstance(e.get("detail"), dict) and (harness is None or e.get("harness") == harness)]
    print(f"RECORDS {label}: {len(reqs)} tap.request, of them api {api}: "
          f"{sum(1 for e in reqs if e['detail'].get('api') == api)}")
    for e in reqs:
        d = e["detail"]
        if d.get("api") != api or d.get("status") != 200:
            print(f"OTHER {label} api={d.get('api')} status={d.get('status')} model={d.get('model')}")
    mine = [e for e in reqs if e["detail"].get("api") == api and e["detail"].get("status") == 200]
    if not mine:
        fails.append(f"no tap.request of api {api} with status 200")
    cached = False
    for i, e in enumerate(mine, 1):
        d, rid = e["detail"], str(e.get("id", ""))
        path = content_file(root, e.get("chatId"), rid)
        print(f"FIELDS {label} n={i} api={api} model={d.get('model')} status={d.get('status')} "
              f"inputTokens={d.get('inputTokens', 'absent')} cacheReadTokens={d.get('cacheReadTokens', 'absent')} "
              f"cacheWriteTokens={d.get('cacheWriteTokens', 'absent')} stopReason={d.get('stopReason', 'absent')} "
              f"providerRequestId={d.get('providerRequestId', 'absent')} firstByteMs={d.get('firstByteMs', 'absent')} "
              f"durationMs={d.get('durationMs')} incomplete={d.get('incomplete')} contentKept={d.get('contentKept')}")
        if path is None:
            fails.append(f"{label} n={i}: no content file for {rid} (content capture on?)")
            continue
        with open(path, "rb") as f:
            raw = f.read()
        objs = objects(raw)
        want = EXPECT[api](objs)
        for u in want["usage"]:
            print(f"USAGE {label} n={i} keys={sorted(key_paths(u))}")
            print(f"USAGE {label} n={i} block={json.dumps(u, sort_keys=True)}")
        for b in check_one(d, want, rule):
            fails.append(f"{label} n={i}: {b}")
        if (d.get("cacheReadTokens") or 0) > 0 or (d.get("cacheWriteTokens") or 0) > 0:
            cached = True
        if not print_stream(label, i, api, rid, path, raw):
            fails.append(f"{label} n={i}: the stream could not be scrubbed")
    if rule == "anthropic" and mine and not cached:
        fails.append(f"{label}: no request read or wrote the cache, so cache read and write were not shown apart")
    return fails


def extract(log, out):
    """The scrubbed streams of a g5t3 step log, as files `<label>-<n>.sse`
    (or `.json` for a whole body), each checked against its sha256."""
    os.makedirs(out, exist_ok=True)
    made, cur, buf = [], None, []
    with open(log, encoding="utf-8", errors="replace") as f:
        for line in f.read().split("\n"):
            if line.startswith("STREAM-BEGIN "):
                cur = dict(w.split("=", 1) for w in line.split()[2:] if "=" in w)
                cur["label"] = line.split()[1]
                buf = []
            elif cur is not None and line.startswith("STREAM-END "):
                body = "\n".join(buf).encode()
                if hashlib.sha256(body).hexdigest() != cur["sha256"]:
                    raise SystemExit(f"{cur['label']} n={cur['n']}: sha256 differs; the log was changed")
                ext = "sse" if is_stream(body) else "json"
                p = os.path.join(out, f"{cur['label']}-{cur['n']}.{ext}")
                with open(p, "wb") as w:
                    w.write(body)
                made.append(p)
                cur = None
            elif cur is not None:
                if not line.startswith("| ") and line != "|":
                    raise SystemExit(f"{cur['label']}: a line without its prefix inside a stream")
                buf.append(line[2:])
    for p in made:
        print(p)
    return made


def main(argv):
    if argv[:1] == ["extract"] and len(argv) == 3:
        extract(argv[1], argv[2])
        return 0
    if argv[:1] != ["check"]:
        print(__doc__)
        return 2
    opts = {"--skip": "0", "--harness": None, "--rule": None}
    it = iter(argv[1:])
    for k in it:
        opts[k] = next(it, None)
    fails = check(opts["--events"], int(opts["--skip"]), opts["--content"], opts["--label"], opts["--api"],
                  opts["--harness"], opts["--rule"])
    for f in fails:
        print(f"T3 FAIL: {f}")
    print(f"T3 {'PASS' if not fails else 'FAIL'} {opts['--label']}")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
