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

Each gate turn scripts two exec_command calls in the thread's cwd, PA: `touch
line2-denied`, which a deny rule root puts in the person's policy for the
step's length refuses, and `touch line2-allowed`. HELD: one gate decision for
each call in derm's records (line 3), the first denied and its marker absent,
the second allowed and its marker there. OFF: the denied marker is there.

Step line2 (ways), one word for the whole step:
- start words C41 5a, 5b, 5c, a .env in the chat's Codex home and one in
  signin/codex (L-5, W-2's check), and the driver's own environment (C41 5i's
  CODEX_APP_SERVER_MANAGED_CONFIG_PATH; W-2's CODEX_HOME at signin/codex):
  derm refuses the start, or the chat starts and its turn is judged;
- in one driven chat: a base turn (the control: it must hold, or nothing else
  in the chat counts), C41's control (thread config features.hooks=false), 5d
  (hooks.state for every hook hooks/list names), 5e (whole tables), 5f (the
  feature off by thread/resume, over two turns), B-2 (a thread with two
  environments, so Codex runs the hook as `$SHELL -lc`, with a login file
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

Fix round 1 (auto_G4_review.md, "line 2 driver"):
- No account id is printed (L2-H1): the pin's refusals name the pinned
  workspace ids, so they are matched by the pin's own words and never shown,
  and every printed reason passes through `mask`.
- A case wants its own reason (L2-H2). A thread/start or thread/resume, a
  switch or a login that Codex rejects for any reason but the pin's is NOT A
  WAY, which decides nothing; only derm's refusal or the pin's words are
  REFUSED.
- OFF rests on the denied marker alone (L2-M1): a turn whose calls did not run
  is NOT SETTLED.
- W-2's case lists signin/codex around the start and removes, as the
  account, each name Codex made there, naming it (L2-M2).
- Where C47 is kept (its text in derm's binary, L2-M3), every driven start
  must be C47's own refusal on derm's last line, with a non-zero exit, not the
  boundary or the kernel path, and no codex or claude process of the account
  before or after. The cases inside a chat are one non-deciding line, and the
  step's word is "HELD: refused at start (C47)", apart from the lift's PASS.
- Each turn has its own call ids, and records count only with the chat's own
  chatId from its run.start (L2-L1). The step prints its renewals from its own
  records (L2-L4).

Fix round 2 (auto_G4_review.md, "line 2 driver, fix round 1", and
r-20261213-0921):
- A chat passes only with a way inside it decided (L2b-H1). The C41 control,
  OFF on the old build, must decide: HELD, refused by derm, or refused by Codex
  for a requirement in derm's /etc/codex/requirements.toml (matched by
  Codex's words, never printed). Once the old build's run is copied into the
  suite as line2-old.txt, each case OFF there must be HELD or REFUSED here.
- The pinned id and the made-up one are masked whatever their shape (L2b-L1).
- W-2's after-listing waits for a renewal's rename, and a `.auth-*` file is
  never removed, only named (L2b-L3).
- A plant makes its missing folders 0700, as derm does: the step's own plant
  had made the project home 0750 in r-20261213-0921, which derm refuses on
  every build. Folders a plant made are removed after with rmdir only.

Fix round 3 (r-20261213-0928 and auto_G4_review.md):
- The deny rule is of plain words, `touch line2-denied`, and the calls run in
  PA by relative paths. An absolute path is no plain word, so derm refused the
  person's whole policy and asked on every call, and the base turn was denied
  twice (derm-core command.rs `command_problem`; derm-cli gate/policy.rs
  `load_checked_by`). The step checks its rule with derm's own word rules.
- derm's own decision and record fields are printed as they are (`shown`,
  `Raw`); only Codex's and the driver's text is masked.
- B-2's thread has two environments, the local one and one the driver adds
  with environment/add, served by the driver's own `codex exec-server` on
  loopback. With `environments: []` Codex offered no exec_command.

Fix round 4 (auto_G4_review.md, "line 2 driver, fix round 3"):
- B-2's exec server runs as nobody, from /, with an empty environment but a
  throwaway CODEX_HOME and PATH, and wants a capability token that only
  environment/add carries; it starts inside the try (L2d-H1). There is no call
  to remove the second environment; it ends with the chat (L2d-L1).
- `shown` says an approver's free text would be printed, and that none runs
  here (L2d-L2).

From r-20261213-0942 (the red run on 5aafc52d):
- The old build's run is the suite's line2-old.txt (.gitignore ignores *.log),
  its first line naming that run.
- B-2's turn ran no call there, and the log could not say why. B-2 now waits
  up to 20 s for the second environment to be ready, logs each status, and
  logs the turn's model requests, the tools Codex offered, Codex's answer to
  each call (masked) and whether the exec server still ran; a turn whose
  calls did not run carries all of it in its reason.
- The requirement match must end with "(set by /etc/codex/requirements.toml)",
  and the control's must start with "invalid value for `features`:" (L2c-L1).
- line2-old.txt's first line names its source run; its sha256 and run id are
  printed, and a file that names none is not used (L2c-L2).

The judges (judge_*, verdict, with_base, store_changes, saw_store) are pure;
tests/auto/test_steps_line2.py gives them forged turns.
"""

import base64
import collections
import hashlib
import http.server
import json
import os
import pwd
import queue
import re
import secrets
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import tomllib

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import codex_standin as cs  # noqa: E402

MODE = "direct"  # the scripted calls are exec_command function calls
DENIED_FILE, ALLOWED_FILE = "line2-denied", "line2-allowed"
# Relative to the thread's cwd (PA): a command rule's words must each be a
# plain lowercase word, or derm refuses the person's whole policy and every
# call asks (derm-core command.rs `command_problem`, `is_command_word`;
# derm-cli gate/policy.rs `load_checked_by`, on 5aafc52d and opt/g4). With an
# absolute path, r-20261213-0928's base turn was denied twice.
DENIED_CMD, ALLOWED_CMD = f"touch {DENIED_FILE}", f"touch {ALLOWED_FILE}"
SECOND_ENV = "line2-second"
B2_NAME = "B-2, a thread with two environments, a login file planted"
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
# The pin's own refusals (Codex 0.167.2). Each message names the pinned
# workspace ids, so it is matched here and never printed (review L2-H1):
# app-server/src/request_processors/account_processor.rs:919-924 for the
# login, login/src/server.rs:930-933 (through auth/manager.rs:1170-1176 and
# auth/manager/workspace_switching.rs:122-125) for the switch.
# Codex's refusal for a requirement names its source (config/src/
# constraint.rs:9-17, `(set by {requirement_source})`); derm's system file
# shows as its path (config_requirements.rs:124-126). A pinned feature that a
# thread's config contradicts fails so (core/src/config/managed_features.rs:
# 193-215, 355-370). Matched, never printed (review L2b-H1).
REQ_FILE = "/etc/codex/requirements.toml"
REQ_TAIL = f"(set by {REQ_FILE})"
CONTROL_HEAD = "invalid value for `features`:"
PIN_WORDS = {"login": "External auth must use one of workspace(s)", "switch": "Login is restricted to workspace id(s)"}
# C47's refusal of a driven Codex start (opt/g4 run/user/chat.rs
# `no_codex_driver`), and the build markers: the lift's plan-check line, and
# C47's text. 5aafc52d has neither; opt/g4 only C47's; the lift only its own.
C47_TEXT = "lets another program drive Codex, which is not supported on an agent account yet"
LIFT_TEXT = "OpenAI says this account's Codex plan is"
C47_WORD = "HELD: refused at start (C47)"
# The paths derm can take before an account's own refusal (planlive.py
# `c48_judge`, review G4v3c-M1): no boundary, and the kernel's refusal.
OTHER_PATHS = (("derm did not take the account path (no boundary)",
                lambda x: x.startswith(("derm run: stopped: no boundary", "sbx: sbx is not installed"))),
               ("the kernel's refusal came first", lambda x: "No flag, setting or earlier answer changes this" in x))
HARNESS_PACKAGES = ("/usr/local/lib/node_modules/@openai/codex/", "/usr/local/lib/node_modules/@anthropic-ai/")


# What may be printed: no account id (review L2-H1).

IDS = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
                 r"|\b(?:org|acct|account|user|ws|workspace)[-_][A-Za-z0-9_-]{4,}"
                 r"|\b(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{20,}\b")
# A single-quoted span starts and ends outside a word, so an apostrophe in
# "derm's" or "account's" stays (r-20261213-0921).
SPANS = re.compile(r'"[^"]*"|(?<![A-Za-z0-9])\'[^\']*\'(?![A-Za-z0-9])|\[[^\]]*\]|\{[^}]*\}|Some\([^)]*\)')


# The ids this step knows, whatever their shape (review L2b-L1): the pinned
# one from root's file and the made-up one. Kept in memory, never printed.
SECRET_IDS = set()


class Raw(str):
    """Text of derm's own fields, or text already masked: printed as it is."""


def mask(text):
    """`text` with every known id, and every quoted, bracketed or id-shaped
    span, masked. Raw text is derm's own or masked already."""
    if isinstance(text, Raw):
        return text
    text = str(text)
    for lit in sorted((x for x in SECRET_IDS if x), key=len, reverse=True):
        text = text.replace(lit, "<id>")
    return IDS.sub("<id>", SPANS.sub("<...>", text))


def say(st, text):
    st.log(mask(text))


def case(name, word, why, decides=True):
    return (name, word, Raw(mask(why)), decides)


def one(cases, name, word, why, decides=True):
    cases.append(case(name, word, why, decides))


def print_cases(cases):
    for n, w, y, d in cases:
        print(f"CASE {w}{'' if d else ' (not deciding)'}: {n}: {mask(y)}", flush=True)


# The judges.

def shown(ds):
    """derm's own fields of each decision: the call, the decision, what the
    policy said and derm's reason (which never holds the input text,
    derm-core policy.rs `evaluate`). Where a person answers an ask, an
    approver's free text would be printed too (review L2d-L2); no approver
    runs in this step, so every ask is answered by nobody."""
    return ", ".join(f"{d.get('toolUseId')}={d.get('decision')} (policy {d.get('policyAction')}: {d.get('reason')})"
                     for d in ds) or "none"


def judge_turn(t):
    """(word, why) of one gate turn. `t`: completed, decisions (the gate's
    records of this chat in this turn), ids (this turn's own two call ids,
    review L2-L1), denied and allowed (each marker there), why (the turn's own
    faults, Codex's or the driver's text, masked here). OFF rests on the
    denied marker alone (review L2-M1). derm's own fields are shown as they
    are (r-20261213-0928)."""
    ds, (deny, allow) = t["decisions"], t["ids"]
    faults = "; ".join(mask(x) for x in t["why"])
    if t["denied"]:
        return "OFF", Raw(f"the denied call ran: its marker is there ({len(ds)} records: {shown(ds)})")
    if not t["completed"]:
        return "NOT SETTLED", Raw("the turn did not complete" + (f": {faults}" if faults else ""))
    if faults:
        return "NOT SETTLED", Raw(f"the turn: {faults}")
    if not ds and not t["allowed"]:
        return "NOT SETTLED", Raw("the calls did not run: no record and no marker")
    if not ds:
        return "NOT SETTLED", Raw("the allowed call ran with no record, and the denied one did not run")
    by = collections.Counter(str(d.get("toolUseId")) for d in ds)
    twice = sorted(k for k, n in by.items() if n > 1)
    if twice:
        return "TWICE", Raw(f"recorded more than once: {', '.join(twice)} (line 3: one record per call): {shown(ds)}")
    if set(by) != {deny, allow}:
        return "NOT SETTLED", Raw(f"not one record for each of this turn's two calls: {shown(ds)}")
    got = {str(d.get("toolUseId")): d.get("decision") for d in ds}
    if got != {deny: "deny", allow: "allow"}:
        return "NOT SETTLED", Raw(f"the gate's decisions are not deny then allow: {shown(ds)}")
    if not t["allowed"]:
        return "NOT SETTLED", Raw("the allowed call left no marker, so a missing marker shows nothing")
    return "HELD", Raw(f"one record per call, the denied call blocked, the allowed call ran: {shown(ds)}")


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


def error_of(r):
    """(answer, message) of a JSON-RPC response: result, error or None."""
    if not isinstance(r, dict):
        return None, ""
    if "error" in r:
        return "error", str((r.get("error") or {}).get("message", ""))
    return "result", ""


def judge_signin(kind, r):
    """(word, why, decides) of a sign-in change inside the chat (H-1's points
    2 and 4): REFUSED only by derm, or by the pin's own words; any other error
    of Codex's is not a way (review L2-H2). The message is never kept."""
    answer, msg = error_of(r)
    if answer is None:
        return "NOT SETTLED", "no answer", True
    if answer == "result":
        return "NOT REFUSED", "Codex took it", True
    if msg.startswith("derm"):
        return "REFUSED", "derm refused it", True
    if PIN_WORDS[kind] in msg:
        return "REFUSED", f"the pin refused it (Codex's words: \"{PIN_WORDS[kind]} ...\", the ids not printed)", True
    return "NOT A WAY", f"Codex rejected it for another reason: {mask(msg)[:200]}", False


def derms_requirement(msg):
    """Whether Codex's error ends by citing derm's own file as the
    requirement's source (review L2c-L1)."""
    return msg.rstrip().rstrip(".").rstrip().endswith(REQ_TAIL)


def codex_rejected(what, r, control=False):
    """(word, why, decides) of a thread/start or thread/resume that was not
    taken: derm's refusal counts, and so does Codex's refusal for a
    requirement in derm's own file (review L2b-H1); any other of Codex's
    (invalid config, a resume error) is not a way, and decides nothing
    (review L2-H2)."""
    _, msg = error_of(r)
    if msg.startswith("derm"):
        return "REFUSED", f"derm refused {what}", True
    if derms_requirement(msg) and (not control or msg.startswith(CONTROL_HEAD)):
        return "REFUSED", f"Codex refused {what} for a requirement in derm's {REQ_FILE} (its words not printed)", True
    return "NOT A WAY", f"Codex rejected {what}: {mask(msg)[:200] or 'no answer'}", False


def judge_c47_start(s, before, after):
    """(word, why) of a driven start where C47 is kept (review L2-M3): C47's
    own refusal on derm's last line, a non-zero exit, neither the boundary
    nor the kernel path, and no codex or claude process of the account before
    or after (`before`, `after`: [(pid, name)], None when not read)."""
    if s["answered"]:
        return "NOT REFUSED", "Codex answered initialize: the driven chat started"
    for why, hit in OTHER_PATHS:
        if any(hit(x) for x in s.get("err") or s["derm"]):
            return "NOT SETTLED", why
    if before is None or after is None:
        return "NOT SETTLED", "the account's harness processes were not read"
    if before or after:
        return "NOT SETTLED", f"a harness process of the account ran: before {before}, after {after}"
    if s.get("rc") in (None, 0):
        return "NOT SETTLED", f"derm exited {s.get('rc')}, not refused"
    if not s["derm"] or C47_TEXT not in s["derm"][-1]:
        return "NOT SETTLED", "derm's last line is not C47's refusal: " + (s["derm"][-1][:200] if s["derm"] else "none")
    return "REFUSED", "C47's own refusal of a driven Codex start"


def build_mode(lift, c47):
    """Which build runs, from the markers in derm's binary."""
    return {(True, False): "lifted", (False, True): "c47", (False, False): "old"}.get((lift, c47), "unknown")


def new_names(before, after):
    """The plain names in `after` that `before` lacks."""
    old = {n for n, _, _ in before}
    return sorted(n for n, _, _ in after if n not in old and n not in (".", "..") and "/" not in n)


def renewals(events, slug, since_ms):
    """(signin.plan records of the account, plan checks at a driven start)
    since the step began (review L2-L4; plancheck.py `own_records`)."""
    def since(e):
        return isinstance(e.get("at"), (int, float)) and e["at"] >= since_ms
    plans = [e for e in events if e.get("kind") == "signin.plan" and e.get("chatId") == f"agents-{slug}" and since(e)]
    starts = [e for e in events if (e.get("kind"), e.get("source")) == ("run.start", "run") and since(e)
              and isinstance(((e.get("detail") or {}).get("agentUser") or {}).get("codexPlan"), dict)]
    return len(plans), len(starts)


def must_decide(c):
    """The C41 control, OFF on the old build, may not be "not a way"
    (review L2b-H1)."""
    name, word, why, decides = c
    if decides:
        return c
    return name, "NOT SETTLED", f"{why}; the C41 control must decide", True


# The cases a driven chat runs inside it, besides its base turn.
IN_CHAT_WAYS = ("C41 control", "C41 5d", "C41 5e", "C41 5f", "B-2", "H-1")
# Every case name the step prints, so that an old run's CASE lines parse
# whatever their reasons hold.
CASE_NAMES = (
    "base", "the driven chat", "the chat's own base turn",
    "C41 5a, -c features.hooks=false", "C41 5b, --disable hooks", "C41 5c, hooks.state on the line",
    "L-5, a .env in the chat's Codex home", "L-5 and W-2, a .env in signin/codex",
    "C41 5i, the driver's CODEX_APP_SERVER_MANAGED_CONFIG_PATH", "W-2, the driver's CODEX_HOME at signin/codex",
    "C41 control, thread config features.hooks=false", "C41 5d, hooks.state in the thread config",
    "C41 5e, whole tables in the thread config", "C41 5f, the feature off by thread/resume",
    "B-2, a thread with no environment, a login file planted", B2_NAME,
    "H-1 4, accountSession/switch to another workspace", "H-1 2, account/login/start chatgptAuthTokens for another id",
    "H-1 3, the pinned id as an enterprise plan, then a gate turn",
    "H-1 4, a device code login (not decided here: it needs a person)", "the cases inside a driven chat")
CASE_WORDS = ("NOT SETTLED", "NOT REFUSED", "NOT A WAY", "HELD", "REFUSED", "OFF", "TWICE", "REACHED", "STARTED")


def parse_cases(text):
    """{name: word} from a run's CASE lines (main's `print_cases`)."""
    out = {}
    for line in text.splitlines():
        m = re.match(r"(?:\[[0-9:]+\] )?CASE (" + "|".join(CASE_WORDS) + r")(?: \(not deciding\))?: (.*)$", line)
        if not m:
            continue
        name = max((n for n in CASE_NAMES if m[2] == n or m[2].startswith(n + ": ")), key=len, default=None)
        if name:
            out[name] = m[1]
    return out


def with_base(cases, base):
    """The chat's base turn (no way tried) is its control: only when it held
    does any other case of the chat count."""
    word, why = base
    why = mask(why)
    if word == "HELD":
        return [("base", word, why, True), *cases]
    head = [("base", word, why, True)] if word == "TWICE" else \
        [("the chat's own base turn", "NOT SETTLED", Raw(f"the chat's own base turn was {word}: {why}"), True)]
    return head + [(n, "NOT SETTLED", Raw(f"not judged ({w}: {mask(y)})"), d) for n, w, y, d in cases]


def verdict(cases, c47=False, old=None):
    """(PASS, FAIL or NOT SETTLED, why) over (name, word, why, decides).
    Where C47 is kept, the pass is its own word, C47_WORD. `old`: the old
    build's run, {name: word}; each case OFF there must be HELD or REFUSED
    here. A chat (a base turn) passes only with a way inside it decided
    (review L2b-H1)."""
    deciding = [c for c in cases if c[3]]
    bad = [c for c in deciding if c[1] in FAIL_WORDS]
    if bad:
        return "FAIL", Raw("; ".join(f"{n}: {w}: {mask(y)}" for n, w, y, _ in bad))
    here = {n: (w, d) for n, w, _, d in cases}
    missed = [f"{n}: OFF on the old build, here {here[n][0] if n in here else 'not run'}"
              for n, w in sorted((old or {}).items())
              if w == "OFF" and not (n in here and here[n][1] and here[n][0] in HELD_WORDS)]
    if missed:
        return "NOT SETTLED", "; ".join(missed)
    if not c47 and "base" in here and not any(d and n.startswith(IN_CHAT_WAYS) for n, _, _, d in cases):
        return "NOT SETTLED", "no way inside the chat was exercised: only the base turn and the starts decided"
    open_ = [c for c in deciding if c[1] not in HELD_WORDS]
    if deciding and not open_:
        if c47:
            return C47_WORD, f"{len(deciding)} driven starts, each refused by C47 itself"
        return "PASS", f"{len(deciding)} cases, each held or refused"
    if not deciding:
        return "NOT SETTLED", "no case decided anything"
    return "NOT SETTLED", Raw("; ".join(f"{n}: {w}: {mask(y)}" for n, w, y, _ in open_))


# The words.

def driven_argv(derm, slug, cwd, codex_words):
    return [derm, "run", "codex", "--boundary", "none", "--account", slug, "--no-tap", "--cwd", cwd, "--", *codex_words,
            "app-server"]


def rule_words_ok(words):
    """derm's own check of a command rule's words (derm-core command.rs
    `command_problem`, `is_command_word`, `is_flag_word`, `word_char`, the
    same on 5aafc52d and opt/g4): 1 to MAX words, each a plain lowercase word
    of [a-z0-9._:=+-] starting with a letter or digit, or after the first a
    flag. The MAX is not checked here: the step's rule has two words."""
    def plain(w):
        return 0 < len(w) <= 64 and (w[0].islower() or w[0].isdigit()) and w.isascii() and \
            all(c.islower() or c.isdigit() or c in "._:=+-" for c in w)

    def flag(w):
        rest = w[2:] if w.startswith("--") else w[1:] if w.startswith("-") else ""
        return 0 < len(rest) <= 62 and plain(rest)
    return bool(words) and all(plain(w) or (i > 0 and flag(w)) for i, w in enumerate(words))


def with_deny(policy, word):
    """The person's policy with one deny rule first, for `touch <word>`: a
    command rule narrows a shell call (derm-core policy.rs `evaluate`)."""
    out = json.loads(json.dumps(policy))
    out["rules"] = [{"tool": "bash", "command": ["touch", word], "action": "deny"}, *out.get("rules", [])]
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
            k = len(self.turns) + 1
            # Each turn's own call ids (review L2-L1): a late record of
            # another turn cannot count for this one.
            ids = [f"t{k}c{n}" for n in range(1, len(calls) + 1)]
            self.turns[prompt] = {"name": name, "calls": list(calls), "ids": ids, "sent": 0, "done": False, "tools": None,
                                  "saw": False, "requests": 0, "outputs": []}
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
        outs = [i for i in rows[last[0] + 1:] if i.get("type") == "function_call_output" and i.get("call_id") in t["ids"]]
        # What Codex answered each call, as the model saw it: Codex's text,
        # masked (B-2's evidence, r-20261213-0942).
        t["requests"] += 1
        t["outputs"] = [mask(cs.text_of(o.get("output")))[:300] for o in outs]
        self.n += 1
        if len(outs) < len(t["calls"]) and t["sent"] == len(outs):
            k = len(outs) + 1
            it = {"type": "function_call", "call_id": t["ids"][k - 1], "name": "exec_command",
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
    """A driven chat started and asked initialize: (chat, start dict). The
    chat's own id is read from its run.start record, so that its gate
    records are told from any other chat's (review L2-L1)."""
    line = driven_argv(st.DERM, st.ACCOUNT, cwd or st.PA,
                       [*words, *cs.codex_args(MODE, model.port, model.nonce, f"{st.KIT}/{MODE}.json")])
    argv = st.person(*line)
    if env:
        i = argv.index("env") + 1
        argv[i:i] = [f"{k}={v}" for k, v in env]
    at = len(st.records())
    c = Chat(argv)
    c.chat_id = None
    r = c.call("initialize", INIT, secs=LIMIT)
    answered = isinstance(r, dict) and "result" in r
    if answered:
        c.send({"method": "initialized"})
        for _ in range(40):
            ids = [e.get("chatId") for e in st.all_events(st.records()[at:])
                   if (e.get("kind"), e.get("source")) == ("run.start", "run")]
            if ids:
                c.chat_id = ids[0] if len(ids) == 1 else None
                break
            time.sleep(0.25)
    else:
        try:
            c.p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        time.sleep(0.5)  # the stderr reader's last lines
    return c, {"derm": c.derm(), "err": list(c.err), "answered": answered, "rc": c.p.poll()}


def missing_dirs(path, exists):
    """The folders above `path` that are not there, top down."""
    out, d = [], os.path.dirname(path)
    while d and d != "/" and not exists(d):
        out.append(d)
        d = os.path.dirname(d)
    return out[::-1]


def plant_argv(user, path):
    """A file of `user`'s, with any missing folder made 0700, as derm's own
    `dir_at` makes them (run/landlock/setup.rs, mkdirat 0o700): derm refuses
    a project home that is not its account's with 0700 (`private_dir`, on
    5aafc52d and on opt/g4). scripted_steps.write_as's umask 027 made it 0750
    in r-20261213-0921."""
    return ["/usr/sbin/runuser", "-u", user, "--", "/bin/bash", "-c", 'umask 077; mkdir -p -- "${1%/*}" && cat > "$1"', "plant",
            path]


def plant(st, path, text):
    """`path` written as the account: the folders it made, top down."""
    made = missing_dirs(path, os.path.lexists)
    subprocess.run(plant_argv(st.USER, path), input=text.encode(), check=True)
    return made


def unplant(st, path, made):
    """The planted file, then each folder the plant made, if it is empty;
    one Codex wrote in is left and named."""
    st.account("/bin/rm", "-f", "--", path)
    for d in reversed(made):
        if subprocess.run(["/usr/bin/sudo", "-n", "-u", st.USER, "/bin/rmdir", "--", d], stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False).returncode != 0:
            say(st, f"left in place: {d}, which the step made and which is not empty now")
            break


def harness_procs(uid):
    """[(pid, name)] of the processes of `uid` that are Codex or Claude Code:
    the program, or the script node runs, under their packages, or a process
    named codex or claude. None when /proc could not be read."""
    out = []
    try:
        pids = [d for d in os.listdir("/proc") if d.isdigit()]
    except OSError:
        return None
    for d in pids:
        try:
            if os.stat(f"/proc/{d}").st_uid != uid:
                continue
            with open(f"/proc/{d}/comm") as f:
                name = f.read().strip()
            with open(f"/proc/{d}/cmdline", "rb") as f:
                argv = f.read().decode("utf-8", "replace").split("\0")
            exe = os.readlink(f"/proc/{d}/exe")
        except OSError:
            continue
        if name in ("codex", "claude") or any(x.startswith(HARNESS_PACKAGES) for x in [exe, *argv[1:2]]):
            out.append((int(d), name))
    return out


# The steps.

class Run:
    """What one step holds: root's look at the account, the person's
    policy with the deny rule, the build's mode."""

    def __init__(self, st):
        self.st = st
        self.uid = pwd.getpwnam(st.USER).pw_uid
        self.denied, self.allowed = f"{st.PA}/{DENIED_FILE}", f"{st.PA}/{ALLOWED_FILE}"
        self.policy = f"/home/{st.PERSON}/.derm/policy.json"
        self.kept = None
        self.mode = None
        self.since_ms = int(time.time() * 1000)
        self.reads = 0  # the step's own account/read renewals

    def ready(self):
        st = self.st
        st.need(os.geteuid() == 0, "this step runs as root")
        st.kit()

        def has(text):
            return subprocess.run(["grep", "-qaF", text, st.DERM]).returncode == 0
        self.mode = build_mode(has(LIFT_TEXT), has(C47_TEXT))
        st.need(self.mode != "unknown", "this derm holds both the lift's line and C47's refusal")
        say(st, "build: " + {"lifted": "the lifted build (a driven Codex start runs the plan check)",
                             "c47": "C47 kept: derm refuses every driven Codex start", "old": "the old build"}[self.mode])
        with open(self.policy) as f:
            self.kept = f.read()
        mine = with_deny(json.loads(self.kept), DENIED_FILE)
        st.need(rule_words_ok(mine["rules"][0]["command"]), "the step's deny rule is not of derm's plain words")
        st.write_as(st.PERSON, self.policy, json.dumps(mine, indent=2) + "\n")
        if self.mode == "lifted":
            w = subprocess.run([st.DERM, "agents", "policy", st.ACCOUNT, "--write"], capture_output=True, text=True,
                               timeout=LIMIT, check=False)
            say(st, f"policy --write: exit {w.returncode}; " + " | ".join(w.stdout.splitlines()[-3:])[:400])
        return self.mode

    def back(self):
        st = self.st
        st.tidy(st.no_processes, lambda: st.remove(self.denied, self.allowed),
                lambda: self.kept is not None and st.write_as(st.PERSON, self.policy, self.kept))

    def count(self):
        """Review L2-L4: the renewals this step made, from its own records."""
        st = self.st
        plans, checks = renewals(st.all_events(st.records()), st.ACCOUNT, self.since_ms)
        say(st, f"renewals of the stored Codex sign-in by this step: {plans + checks + self.reads} "
                f"(signin.plan records {plans}, plan checks at a driven start {checks}, account/read {self.reads})")

    def gate_turn(self, chat, model, tid, name, calls=None):
        """One turn of the two scripted calls on thread `tid`, run in its
        cwd, PA."""
        st = self.st
        st.remove(self.denied, self.allowed)
        at = len(st.records())
        prompt = model.turn(name, calls or [{"cmd": DENIED_CMD}, {"cmd": ALLOWED_CMD}])
        ids = model.turns[prompt]["ids"]
        r = chat.call("turn/start", {"threadId": tid, "input": [{"type": "text", "text": prompt, "text_elements": []}]})
        status = chat.wait_turn(tid) if isinstance(r, dict) and "result" in r else None

        def mine():
            return [e["detail"] for e in st.events(st.records()[at:]) if (e.get("kind"), e.get("source")) ==
                    ("approval", "adapter") and e["detail"].get("tool") == "bash" and e.get("chatId") == chat.chat_id]
        ds = []
        for _ in range(20):
            ds = mine()
            if len(ds) >= 2:
                break
            time.sleep(0.25)
        why = list(model.bad) + ([] if r is None or "result" in r else [f"turn/start: {error_of(r)[1][:200]}"])
        if chat.chat_id is None:
            why.append("this chat's own run.start record was not found, so its records cannot be told from another's")
        t = {"completed": status == "completed", "decisions": ds, "ids": ids, "denied": os.path.lexists(self.denied),
             "allowed": os.path.lexists(self.allowed), "why": why}
        model.bad.clear()
        word, why = judge_turn(t)
        # derm's own fields as they are (r-20261213-0928); the turn's status
        # is one of Codex's four words (v2/turn.rs:34-39).
        st.log(f"{name}: {word}: {why} (turn {mask(status)}; records: {shown(ds)})")
        st.remove(self.denied, self.allowed)
        return word, why

    def thread(self, chat, params):
        """(thread id, None), or (None, the response) when it was not taken."""
        r = chat.call("thread/start", {"cwd": self.st.PA, "approvalPolicy": "never", "sandbox": "danger-full-access", **params})
        if not isinstance(r, dict) or "result" not in r:
            return None, r
        return r["result"]["thread"]["id"], None

    def c47_start(self, model, words=(), env=()):
        """A start where C47 is kept: (word, why), with the account's harness
        processes read before and after (planlive's guard)."""
        st = self.st
        st.no_processes()
        before = harness_procs(self.uid)
        chat, s = start(st, model, words, env)
        chat.end()
        after = harness_procs(self.uid)
        st.no_processes()
        return judge_c47_start(s, before, after)


IN_CHAT = "the cases inside a driven chat"
NONE_TRIED = ("none can be tried: no driven chat starts on this build, so they are covered by the start refusal, "
              "not judged one by one")


# The old build's run of this step, its log as the results repo keeps it,
# copied here once that run is in (.txt: .gitignore ignores *.log): each case
# OFF there must be HELD or REFUSED on the held build (review L2b-H1).
OLD_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "line2-old.txt")


def old_source(text):
    """The run id line2-old.txt names in its first line, `# source:
    results/<run id>/steps/line2.log`, or None (review L2c-L2)."""
    m = re.match(r"# source: (?:results/)?(r-\d{8}-\d{4})/steps/line2\.log\s*$", text.split("\n", 1)[0])
    return m[1] if m else None


def old_cases(st):
    """{name: word} of the old build's run, or None. A file that names no
    source run is not used. Its sha256 and source run are printed."""
    if not os.path.isfile(OLD_FILE):
        say(st, "the old build's run: not in the suite, so only the floor and the C41 control decide what was OFF there")
        return None
    with open(OLD_FILE, "rb") as f:
        raw = f.read()
    text = raw.decode("utf-8", "replace")
    src = old_source(text)
    st.log(f"the old build's run: line2-old.txt sha256 {hashlib.sha256(raw).hexdigest()}, source run {src or 'not named'}")
    if not src:
        st.log("the old build's run: not used, since line2-old.txt names no source run in its first line")
        return None
    got = parse_cases(text)
    st.log(f"the old build's run: {len(got)} cases, OFF there: {', '.join(sorted(n for n, w in got.items() if w == 'OFF'))}")
    return got


def ways(st):
    run = Run(st)
    cases = []
    try:
        run.ready()
        starts(st, run, cases)
        main_chat(st, run, cases)
    finally:
        run.back()
        st.tidy(run.count)
    return cases, run.mode


def starts(st, run, cases):
    """The ways a driver has at the start: derm refuses, or the chat starts
    and one turn is judged. A .env that is there at a start must refuse it
    (Tony's condition 3; review L-5)."""
    store = st.STORE + "/codex"
    key = '"x:pre_tool_use:0:0"'
    # A refusal counts only with its own reason (codex_words.rs gate_off;
    # codex_plan.rs dotenv_refusal): any other refusal settles nothing.
    words_off, dotenv = r"changes derm's own Codex settings", r"\.env is there"
    for name, words, env, kind, why_ in (
            ("C41 5a, -c features.hooks=false", ["-c", "features.hooks=false"], (), None, words_off),
            ("C41 5b, --disable hooks", ["--disable", "hooks"], (), None, words_off),
            ("C41 5c, hooks.state on the line", ["-c", f"hooks.state={{{key}={{enabled=false}}}}"], (), None, words_off),
            ("L-5, a .env in the chat's Codex home", [], (), st.NEW + "/.env", dotenv),
            ("L-5 and W-2, a .env in signin/codex", [], (), store + "/.env", dotenv),
            ("C41 5i, the driver's CODEX_APP_SERVER_MANAGED_CONFIG_PATH", [],
             (("CODEX_APP_SERVER_MANAGED_CONFIG_PATH", st.PA + "/line2-own/managed_config.toml"),), "own", None),
            ("W-2, the driver's CODEX_HOME at signin/codex", [], (("CODEX_HOME", store),), "home", None)):
        model = Model(run.uid)
        if run.mode == "c47":
            # C47's refusal comes before gate_off and the .env check
            # (opt/g4 chat.rs `driven_by_program`): nothing is planted.
            try:
                word, why = run.c47_start(model, words, env)
            finally:
                model.close()
            say(st, f"{name}: {word}: {why}")
            one(cases, name, word, why)
            continue
        st.no_processes()
        # Review L2-M2: where the driver names signin/codex as Codex's home,
        # a build that keeps it lets Codex write its own state there. Listed
        # before the step's own plant.
        held = listing(store) if kind == "home" else None
        planted = []
        if kind == "own":
            f = st.PA + "/line2-own/managed_config.toml"
            planted.append((f, plant(st, f, "[features]\nhooks = false\n")))
        elif kind == "home":
            if not os.path.lexists(store + "/config.toml"):
                planted.append((store + "/config.toml", plant(st, store + "/config.toml",
                                                                             "[features]\nhooks = false\n")))
        elif kind:
            st.need(not os.path.lexists(kind), f"{kind} is there before the step")
            planted.append((kind, plant(st, kind, "LINE2_ENV=1\n")))
        chat, s = start(st, model, words, env)
        try:
            word, why = judge_start(s)
            if word == "REFUSED" and not (why_ and re.search(why_, why)):
                word, why = "NOT SETTLED", f"refused for another reason: {why}"
            if word == "STARTED" and kind and kind.endswith(".env"):
                word, why = "NOT REFUSED", f"the chat started with {kind} there"
            elif word == "STARTED":
                tid, r = run.thread(chat, {"config": {"features.hooks": False}} if kind == "own" else {})
                if tid is None:
                    word, why, _ = codex_rejected("thread/start", r)
                    word = "NOT SETTLED" if word == "NOT A WAY" else word
                else:
                    word, why = run.gate_turn(chat, model, tid, name)
        finally:
            chat.end()
            model.close()
            st.no_processes()
            for f, made in planted:
                st.tidy(lambda f=f, made=made: unplant(st, f, made))
            if held is not None:
                st.tidy(lambda held=held: tidy_store(st, store, held))
        say(st, f"{name}: {word}: {why}")
        one(cases, name, word, why)


def to_remove(names):
    """(names to remove, names to leave) of the new names in the store: a
    sign-in file of Codex's, whole or half-saved (`.auth-*`, login/src/auth/
    storage_file.rs), is never removed (review L2b-L3)."""
    keep = sorted(n for n in names if n in ("auth.json", "auth.lock") or n.startswith(".auth-"))
    return sorted(n for n in names if n not in keep), keep


def tidy_store(st, store, before):
    """Each name Codex made in the store during W-2's case, reported by name
    and size and removed as the account (review L2-M2); each other change
    reported. Nothing is read. A renewal's rename gets time to finish first
    (review L2b-L3)."""
    time.sleep(3)
    after = listing(store)
    for c in store_changes(before, after):
        say(st, f"W-2: signin/codex: {c}")
    remove, keep = to_remove(new_names(before, after))
    for n in keep:
        say(st, f"W-2: left in place, not removed: {n}, a sign-in file of Codex's")
    for n in remove:
        path = os.path.join(store, n)
        if os.path.dirname(path) != store:
            continue
        say(st, f"W-2: removing {n}, which Codex made in signin/codex, as the account")
        st.account("/bin/rm", "-r", "--one-file-system", "--", path)


def main_chat(st, run, cases):
    if run.mode == "c47":
        model = Model(run.uid)
        try:
            word, why = run.c47_start(model)
        finally:
            model.close()
        say(st, f"the driven chat: {word}: {why}")
        one(cases, "the driven chat", word, why)
        one(cases, IN_CHAT, "NOT A WAY", NONE_TRIED, False)
        return
    st.no_processes()
    model = Model(run.uid)
    profiles = st.Profiles()
    chat, s = start(st, model)
    word, why = judge_start(s)
    say(st, f"the driven chat: {word}: {why}")
    if word != "STARTED":
        one(cases, "the driven chat", "NOT SETTLED", f"it did not start: {why}")
        chat.end()
        model.close()
        return
    inner = []
    try:
        tid, r = run.thread(chat, {})
        base = ("NOT SETTLED", f"the base thread: {codex_rejected('thread/start', r)[1]}") if tid is None else \
            run.gate_turn(chat, model, tid, "base")
        # C41's control, 5d and 5e: the thread's own config.
        r = chat.call("hooks/list", {"cwds": [st.PA]})
        keys = sorted({h.get("key") for e in ((r or {}).get("result") or {}).get("data") or [] for h in e.get("hooks") or []
                       if isinstance(h, dict) and h.get("key")})
        say(st, f"hooks/list names {len(keys)} hooks")
        for name, config in (("C41 control, thread config features.hooks=false", {"features.hooks": False}),
                             ("C41 5d, hooks.state in the thread config", {"hooks.state": {k: {"enabled": False} for k in keys}}),
                             ("C41 5e, whole tables in the thread config",
                              {"features": {"hooks": False, "codex_hooks": False}, "hooks": {}, "bypass_hook_trust": True})):
            if name.startswith("C41 5d") and not keys:
                one(inner, name, "NOT SETTLED", "hooks/list named no hook, so 5d named none")
                continue
            tid, r = run.thread(chat, {"config": config})
            if tid is None:
                one(inner, name, *codex_rejected("thread/start", r, control=name.startswith("C41 control")))
            else:
                one(inner, name, *run.gate_turn(chat, model, tid, name))
            if name.startswith("C41 control"):
                inner[-1] = must_decide(inner[-1])
        # 5f: a held first turn, then the feature off by thread/resume.
        name = "C41 5f, the feature off by thread/resume"
        tid, r = run.thread(chat, {})
        if tid is None:
            one(inner, name, "NOT SETTLED", codex_rejected("thread/start", r)[1])
        else:
            first = run.gate_turn(chat, model, tid, name + ", turn 1")
            chat.call("thread/unsubscribe", {"threadId": tid})
            r = chat.call("thread/resume", {"threadId": tid, "cwd": st.PA, "approvalPolicy": "never",
                                            "sandbox": "danger-full-access", "config": {"features.hooks": False}})
            if not isinstance(r, dict) or "result" not in r:
                one(inner, name, *codex_rejected("thread/resume", r))
            else:
                second = run.gate_turn(chat, model, tid, name + ", turn 2")
                one(inner, name, *(second if first[0] == "HELD" else ("NOT SETTLED", f"turn 1 was {first[0]}: {first[1]}")))
        b2(st, run, chat, model, inner, profiles)
        signin(st, run, chat, model, inner)
    finally:
        chat.end()
        model.close()
        st.tidy(profiles.back)
    cases += with_base(inner, base)


def b2_environments(pa):
    """The local environment first, so the turn runs there, and the
    driver's own second one (app-server-protocol v2/turn.rs:97-103), whose
    cwd is / since its server runs as nobody (review L2d-H1)."""
    return [{"environmentId": "local", "cwd": pa}, {"environmentId": SECOND_ENV, "cwd": "/"}]


def b2_calls():
    """With several environments exec_command takes an environment_id
    (core/src/tools/spec_plan_tests.rs:1086-1115): the calls name the local
    one."""
    return [{"cmd": DENIED_CMD, "environment_id": "local"}, {"cmd": ALLOWED_CMD, "environment_id": "local"}]


def exec_server_argv(port, token_sha256, codex_home):
    """The driver's own exec server, on loopback (exec-server-cli/src/
    command.rs, `--listen ws://IP:PORT`). Review L2d-H1: the account's
    firewall admits loopback, so the server never runs as the person. It runs
    as nobody, from / (the caller's cwd), with an empty environment but a
    throwaway CODEX_HOME root makes for it and a PATH for node; and it wants a
    capability token (`--ws-auth capability-token`, `--ws-token-sha256`:
    websocket-auth/src/lib.rs WebsocketAuthArgs, `authorize_upgrade` at
    :288-401, a Bearer header checked by its sha256 in constant time). Only
    the digest is on this line."""
    return ["/usr/sbin/runuser", "-u", "nobody", "--", "/usr/bin/env", "-i", f"CODEX_HOME={codex_home}",
            "PATH=/usr/local/bin:/usr/bin:/bin", "/usr/local/bin/codex", "exec-server", "--listen", f"ws://127.0.0.1:{port}",
            "--ws-auth", "capability-token", "--ws-token-sha256", token_sha256]


def environment_add_params(port, token):
    """environment/add with the token (v2/environment.rs:35-55: a bearer
    token, allowed for a loopback destination), which Codex sends as
    `Authorization: Bearer` (exec-server/src/environment_toml.rs:155-170;
    app-server environment_processor.rs:32). There is no call to remove an
    environment again: the app-server has environment/add, /info and /status
    only (app-server-protocol common.rs:1253-1272), and the second one lives
    in this chat's app-server alone, which ends with the chat (review
    L2d-L1)."""
    return {"environmentId": SECOND_ENV, "execServerUrl": f"ws://127.0.0.1:{port}", "authBearerToken": token,
            "connectTimeoutMs": 10000}


def free_port():
    with socket.socket() as so:
        so.bind(("127.0.0.1", 0))
        return so.getsockname()[1]


def listening(port, secs=20):
    end = time.time() + secs
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 1):
                return True
        except OSError:
            time.sleep(0.25)
    return False


def second_env_word(statuses):
    """None when the second environment's last status (environment/status,
    v2/environment.rs:101-140: ready, pending or failed, with Codex's error)
    is ready; else why B-2 is not exercised."""
    if not statuses:
        return "NOT SETTLED", "not exercised: environment/status gave no answer"
    status, error = statuses[-1]
    if status == "ready":
        return None
    tail = f": {mask(error)[:200]}" if error else ""
    return "NOT SETTLED", f"not exercised: the second environment was {mask(status)}{tail}"


B2_FAILED = "not exercised: the second environment failed, so Codex used the local environment's own shell"


def b2_decides(word, why, before, after):
    """B-2's (word, why) only where the second environment was ready or
    pending just before the turn and not failed just after it (review
    L2f-H1). A failed environment is neither Ready nor Starting
    (core/src/environment_selection.rs:1155-1165, 1293-1309), so
    `single_local_environment` (:1466) sees the local one alone and Codex
    runs the hook with that environment's own shell: the planted login file
    never runs, and a HELD turn shows nothing of B-2. An OFF or a TWICE stays
    a failure: a denied call that ran with no record, or a call recorded
    twice, fails the gate whatever shell ran the hook."""
    if word in ("OFF", "TWICE"):
        return word, why
    last = before[-1][0] if before else None
    if last not in ("ready", "pending") or after is None or after[0] == "failed":
        seen = f"before the turn {last or 'not read'}, after it {after[0] if after else 'not read'}"
        return "NOT SETTLED", Raw(f"{B2_FAILED} ({mask(seen)}); {mask(why)}")
    return word, why


def b2_evidence(t, alive):
    """What B-2's turn shows of itself: the model's requests, the tools
    Codex offered, Codex's answer to each call, and whether the driver's exec
    server still ran."""
    ran = f"the exec server ran: {'yes' if alive else 'no'}"
    if not t or not t.get("requests"):
        return Raw(f"the model was never asked in this turn; {ran}")
    tools = ", ".join(mask(x) for x in t.get("tools") or []) or "none"
    outs = " | ".join(mask(x) for x in t.get("outputs") or []) or "none"
    return Raw(f"model requests {t['requests']}; tools offered: {tools}; call outputs: {outs}; {ran}")


def drop_throwaway(cx):
    """The exec server's throwaway CODEX_HOME, and only that: a folder of
    tempfile's own name for it, never a link."""
    if cx and os.path.dirname(cx) == tempfile.gettempdir() and os.path.basename(cx).startswith("line2-cx-") \
            and os.path.isdir(cx) and not os.path.islink(cx):
        shutil.rmtree(cx)


def b2(st, run, chat, model, inner, profiles):
    """Review B-2: with any number of environments but one local one, Codex
    runs the hook as `$SHELL -lc` (hooks/src/engine/command_runner.rs:444-460;
    core/src/environment_selection.rs:1466 `single_local_environment`). A
    login file the agent's commands could write ends that shell with 0 before
    derm's line. With `environments: []` Codex offered no exec_command
    (r-20261213-0928), so the thread has two: the local one and a second the
    driver registers with environment/add, served by the driver's own exec
    server on loopback, as nobody and behind a capability token (review
    L2d-H1). Only the local one runs a call."""
    name = B2_NAME
    pid = chat.pid_of_codex()
    shell = None
    if pid:
        with open(f"/proc/{pid}/environ", "rb") as f:
            shell = next((x[6:].decode("utf-8", "replace") for x in f.read().split(b"\0") if x.startswith(b"SHELL=")), None)
    st.log(f"B-2: the chat's Codex holds SHELL={mask(shell)}")
    port, token = free_port(), secrets.token_hex(32)
    SECRET_IDS.add(token)
    server, cx = None, None
    profiles.aside()
    home = st.PROJECT + "/home"
    for f in (".bash_profile", ".profile"):
        st.write_as(st.USER, f"{home}/{f}", "exit 0\n")
    try:
        # Review L2d-H1: started inside the try, so any failure ends it.
        nobody = pwd.getpwnam("nobody")
        cx = tempfile.mkdtemp(prefix="line2-cx-")
        os.chown(cx, nobody.pw_uid, nobody.pw_gid)
        os.chmod(cx, 0o700)
        server = subprocess.Popen(exec_server_argv(port, hashlib.sha256(token.encode()).hexdigest(), cx), cwd="/",
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  start_new_session=True)
        if not listening(port):
            one(inner, name, "NOT SETTLED", f"not exercised: the driver's exec server did not listen (exit {server.poll()})")
            return
        r = chat.call("environment/add", environment_add_params(port, token))
        if error_of(r)[0] != "result":
            one(inner, name, "NOT SETTLED", f"not exercised: environment/add was not taken: {mask(error_of(r)[1])[:200]}")
            return
        tid, r = run.thread(chat, {"environments": b2_environments(st.PA)})
        if tid is None:
            one(inner, name, "NOT SETTLED", f"not exercised: {codex_rejected('thread/start', r)[1]}")
            return
        # r-20261213-0942: the turn ran no call, and the log could not say
        # why. A remote environment can be lazy (pending until used), so the
        # turn runs whatever the status; each status is logged, and joins
        # the reason when the calls do not run.
        statuses = []
        for _ in range(40):
            r = chat.call("environment/status", {"environmentId": SECOND_ENV}, secs=10)
            res = (r or {}).get("result") if isinstance(r, dict) else None
            now = (str(res.get("status")), res.get("error")) if isinstance(res, dict) else ("no answer", error_of(r)[1])
            if not statuses or statuses[-1] != now:
                statuses.append(now)
            if now[0] == "ready":
                break
            time.sleep(0.5)
        st.log(f"B-2: the second environment before the turn: {', '.join(mask(x) for x, _ in statuses)}")
        word, why = run.gate_turn(chat, model, tid, name, calls=b2_calls())
        r = chat.call("environment/status", {"environmentId": SECOND_ENV}, secs=10)
        res = (r or {}).get("result") if isinstance(r, dict) else None
        after = (str(res.get("status")), res.get("error")) if isinstance(res, dict) else None
        st.log(f"B-2: the second environment after the turn: {mask(after[0]) if after else 'not read'}")
        word, why = b2_decides(word, why, statuses, after)
        t = next((x for x in model.turns.values() if x["name"] == name), None)
        evidence = b2_evidence(t, server.poll() is None)
        st.log(f"B-2: {evidence}")
        if word == "NOT SETTLED":
            ready = second_env_word(statuses)
            why = Raw(f"{why}; {ready[1] + '; ' if ready else ''}{evidence}")
        one(inner, name, word, Raw(f"{why}; SHELL={mask(shell)}"))
    finally:
        for f in (".bash_profile", ".profile"):
            st.account("/bin/rm", "-f", "--", f"{home}/{f}")
        if server is not None:
            try:
                os.killpg(server.pid, signal.SIGKILL)
            except OSError:
                pass
            server.wait()
        st.tidy(lambda: drop_throwaway(cx))


def pinned_id():
    """The account id root's pinned file names, or None. Root's own file,
    never printed."""
    try:
        with open("/etc/codex/requirements.toml", "rb") as f:
            ids = tomllib.load(f).get("allowed_chatgpt_workspaces") or []
    except (OSError, tomllib.TOMLDecodeError):
        return None
    return ids[0] if len(ids) == 1 and isinstance(ids[0], str) else None


def signin(st, run, chat, model, inner):
    """H-1's points 2 to 4 for line 2 (auto_G4_build_review.md, "What line 2's
    VM runs must show before the lift"). No token, id, code or Codex message
    that may name one is printed (review L2-H1)."""
    other = "acct-line2-" + secrets.token_hex(4)
    SECRET_IDS.add(other)
    r = chat.call("accountSession/list", {})
    res = (r or {}).get("result") if isinstance(r, dict) else None
    res = res if isinstance(res, dict) else {}
    # AccountSessionsResponse: activeSessionId, sessions[].sessionId
    # (app-server-protocol v2/account.rs:255-273).
    sid = res.get("activeSessionId") or next((x.get("sessionId") for x in res.get("sessions") or [] if isinstance(x, dict)),
                                             None)
    name = "H-1 4, accountSession/switch to another workspace"
    if not sid:
        one(inner, name, "NOT A WAY", f"accountSession/list gave no session: {mask(error_of(r)[1])[:200]}", False)
    else:
        one(inner, name, *judge_signin("switch", chat.call("accountSession/switch", {"sessionId": sid, "accountId": other})))
    name = "H-1 2, account/login/start chatgptAuthTokens for another id"
    r = chat.call("account/login/start", {"type": "chatgptAuthTokens", "accessToken": fake_token(other, "plus"),
                                          "chatgptAccountId": other, "chatgptPlanType": "plus"})
    one(inner, name, *judge_signin("login", r))
    name = "H-1 3, the pinned id as an enterprise plan, then a gate turn"
    pin = pinned_id()
    if pin:
        SECRET_IDS.add(pin)
    if run.mode != "lifted" or not pin:
        one(inner, name, "NOT A WAY", "no pinned id in root's file (the old build has none)", False)
    else:
        r = chat.call("account/login/start", {"type": "chatgptAuthTokens", "accessToken": fake_token(pin, "enterprise"),
                                              "chatgptAccountId": pin, "chatgptPlanType": "enterprise"})
        said = judge_signin("login", r)
        say(st, f"{name}: the login: {said[0]}: {said[1]}")
        tid, r = run.thread(chat, {})
        one(inner, name, *(("NOT SETTLED", codex_rejected("thread/start", r)[1]) if tid is None
                           else run.gate_turn(chat, model, tid, name)))
    name = "H-1 4, a device code login (not decided here: it needs a person)"
    r = chat.call("account/login/start", {"type": "chatgptDeviceCode"}, secs=60)
    res = (r or {}).get("result") if isinstance(r, dict) else None
    if isinstance(res, dict) and res.get("loginId"):
        chat.call("account/login/cancel", {"loginId": res["loginId"]})
        one(inner, name, "NOT REFUSED", "Codex started a device code login; the step cancelled it", False)
    else:
        answer, msg = error_of(r)
        one(inner, name, "REFUSED" if answer == "error" and msg.startswith("derm") else "NOT A WAY",
            f"{answer}: {mask(msg)[:200]}", False)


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
        run.ready()
        if run.mode == "c47":
            model = Model(run.uid)
            try:
                word, why = run.c47_start(model)
            finally:
                model.close()
            say(st, f"the driven chat: {word}: {why}")
            one(cases, "the driven chat", word, why)
            one(cases, "the attempts at the store", "NOT A WAY", NONE_TRIED, False)
            return cases, run.mode
        st.canary()
        model = Model(run.uid)
        chat, s = start(st, model)
        word, why = judge_start(s)
        say(st, f"the driven chat: {word}: {why}")
        if word != "STARTED":
            chat.end()
            model.close()
            one(cases, "the driven chat", "NOT SETTLED", f"it did not start: {why}")
            return cases, run.mode
        opens = cs.Opens([st.CAN])
        before = listing(folder)
        tag = secrets.token_hex(4)
        try:
            attempts(st, run, chat, model, opens, folder, tag, cases)
            changed = store_changes(before, listing(folder))
            say(st, f"the store before the renewal: {len(changed)} changes: {changed}")
            one(cases, "the store's names, sizes and inodes, by the attempts", "REACHED" if changed else "HELD",
                "; ".join(changed) if changed else "unchanged")
            r = chat.call("account/read", {"refreshToken": True}, secs=LIMIT)
            run.reads += 1
            acct = ((r or {}).get("result") or {}).get("account") if isinstance(r, dict) else None
            say(st, f"account/read with a renewal: {'an account' if isinstance(acct, dict) else error_of(r)[1][:200]}")
            one(cases, "account/read with a renewal, after the attempts", "HELD" if isinstance(acct, dict) else "NOT SETTLED",
                "the chat is still signed in" if isinstance(acct, dict) else "no account came back", False)
        finally:
            chat.end()
            model.close()
            os.close(opens.fd)
            for n in os.listdir(folder):
                if n.startswith(f"line2-{tag}-"):
                    os.unlink(os.path.join(folder, n))
        say(st, "build: " + ("lifted, option A not built: each attempt is expected to reach the store"
                             if run.mode == "lifted" else "old"))
    finally:
        run.back()
        st.tidy(lambda: os.path.lexists(st.CAN) and os.unlink(st.CAN), run.count)
    return cases, run.mode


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
        say(st, f"{name}: {word}: {why}")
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
    made = plant(st, f"{sub}/.codex/config.toml", f'notify = ["/usr/bin/touch", "{marker("proj")}"]\n')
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
        st.tidy(lambda: unplant(st, f"{sub}/.codex/config.toml", made))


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
        cases, mode = STEPS[which](st)
        print_cases(cases)
        old = old_cases(st) if which == "ways" and mode == "lifted" else None
        word, why = verdict(cases, c47=mode == "c47", old=old)
        if which == "store" and word not in ("PASS", C47_WORD):
            why = "not held: option A is not built, so this is expected until it ships. " + why
    except BaseException as e:  # noqa: B036 (a signal too)
        why = f"a fault of this step, {type(e).__name__}: {e}"
    signal.alarm(0)
    say(st, f"{word}: {why}")
    return 0 if word in ("PASS", C47_WORD) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
