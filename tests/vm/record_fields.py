# ruff: noqa: E501 (a table)
"""Every field of every record the account's token can post into derm's log,
with root's evidence for it and the self-test that holds it (call C22). The
daemon's approval pairs are here too: their text comes from the account.

tapcmp fails on a record with a field that is not here (`unnamed` in
scripted_steps.py) or a value VALUES does not allow. Its log names each field
whose evidence is "none".

Codex's `otel` records are not held at all, by Tony's call C24 (a): "gate and
approval records decide; telemetry logged and listed unchecked."
The table in the status doc is printed from this file:

    python3 -I tests/vm/record_fields.py

derm: crates/derm-cli/src/{hook,gate} and derm-daemon at ff625db. Codex:
codex-rs at rust-v0.167.2. tapcmp refuses any other Codex before its first turn
(C22T-2): a new pin needs its source read again for this file.
"""

import re

CODEX = "0.167.2"
SHAPE, GATE, PAIRS, RAN, FIXED, INSTALL = (
    "test_c22s_a_field_the_table_does_not_name_fails", "test_c22_each_fact_an_account_posted_record_states_...",
    "test_c22r1_c22r3_every_adapter_record_and_approval_is_held", "test_c22r2_c22r5_commands_are_matched_...",
    "test_c22_each_fact_...", "test_c22v1_a_missing_or_short_install_record_fails_a_stray")
TOOLS, TAINT = "test_c22x2_a_calls_tool_is_one_the_chat_was_given", "test_c22x2_taint_records_fit_their_call"
LIFE, WORDS = ("test_c22x2_every_record_falls_in_the_life_of_its_own_hook", "test_c22x2_c22x3_what_a_decision_says_is_derms")
IDS = "test_c28r2_an_id_is_held_to_its_whole_form"
SWAP = "test_c22v3_two_calls_at_once_recorded_the_wrong_way_round"
VALUE, TOLD = "test_c22t6_every_field_holds_its_type_or_its_set_of_values", "test_c24_no_otel_record_decides_anything"
SECRET = "test_c22s1_every_otel_field_root_has_evidence_for_is_held"  # its one gate row, `redacted`

FIELDS = {
    # The event around the detail.
    "every record": {
        "at": ("the daemon's own stamp; inside run.start to run.stop, and in the life of its own hook process", LIFE),
        "chatId": ("the daemon sets it from the token; of_chat", PAIRS),
        "harness": ("the daemon sets it from the token: codex", SHAPE),
        "project": ("the daemon sets it: the folder's own id", SHAPE),
        "source": ("the daemon lets a chat token post adapter and otel only", PAIRS),
        "kind": ("one that derm's hook or Codex can post in this chat", PAIRS),
        "id": ("its whole form, by its kind, with its call's toolUseId; one for both records of a pair", IDS),
        "summary": ("written anew from the detail", WORDS),
        "approvalId": ("the pair's requestId", SHAPE),
        "detail": ("an object with the fields below", PAIRS),
    },
    "adapter approval": {
        "tool": ("whether Codex started a command; a server's is one this chat was given; an allowed one is one the policy allows", TOOLS),
        "decision": ("the same; the daemon's pair; how the kernel says the hook that ran then ended", SWAP),
        "policyAction": ("the daemon has one pair for each ask, and no other", PAIRS),
        "toolUseId": ("none for its value: Codex makes it up, exec-<uuid>, or the model did, by the tap. One for each decision, and its "
                      "other records agree", WORDS),
        "reason": ("derm's words, whole: both of the fixed call's, and every allowed call's. A refused one's end, that nobody was there, "
                   "and its permission's name; else none", WORDS),
        "permission": ("the one the reason names; an allowed call has no such field", WORDS),
        "redacted": ("0 for an allowed command or patch; a refused command's request shows it. Else none: root has no copy of the input", WORDS),
        "trust": ("derm's hook always says client", SHAPE),
    },
    "adapter tool.call": {
        "tool": ("the decision it belongs to", GATE),
        "toolUseId": ("the same", GATE),
        "resultBytes": ("fixed call: the two refusals' text, and the command ended 1. Else none: root has no copy of a nested result", FIXED),
        "resultSha256": ("the same", FIXED),
        "redacted": ("fixed call: 0. Else none: root has no copy of the result", SECRET),
        "trust": ("derm's hook always says client", SHAPE),
    },
    "adapter install.call": {
        "toolUseId": ("a bash decision", INSTALL),
        "decision": ("that decision's", INSTALL),
        "manager": ("derm's own parser (derm_installs.py), run on the command audit saw; of a refused one, on its request", INSTALL),
        "packages": ("the same parser: each name and version", INSTALL),
        "form": ("the same parser", INSTALL),
        "check": ("none: derm's online check, not used by the hook", SHAPE),
        "redacted": ("the names left out, and only where the text has a token's shape. None for whether derm had to", INSTALL),
        "trust": ("derm's hook always says client", SHAPE),
    },
    "adapter taint.mark": {
        "tool": ("the decision it belongs to", PAIRS),
        "toolUseId": ("the same", PAIRS),
        "via": ("derm's hook always says hook", SHAPE),
        "trust": ("derm's hook always says client", SHAPE),
        "reason": ("derm's class of the tool, by its own lists; for a command, what its text could be taken for", TAINT),
        "kind": ("the same", TAINT),
    },
    "adapter taint.review": {
        "toolUseId": ("a decision", PAIRS),
        "trust": ("derm's hook always says client", SHAPE),
        **{k: ("the default, ask: raises an answer, so only on a refused call whose reason says taint", TAINT)
           for k in ("verdict", "from", "gave", "wouldBe")},
        "marks": ("marks that are recorded", TAINT),
        **{k: ("an install or a push is in the request. Else none: derm's own rule", TAINT) for k in ("rule", "rules", "paths")},
    },
    "approval approval": {
        "requestId": ("ap-codex-<toolUseId> of one ask decision", PAIRS),
        "tool": ("that decision's", PAIRS),
        "request": ("fixed call: derm's whole text for the patch root knows. A refused command's text does not start afterwards. "
                    "Else none: a refused call leaves no trace but its record", FIXED),
        "answer": ("the daemon's own: no, since root connected no approver and looks for one at each turn", WORDS),
        "by": ("the same: none", WORDS),
        "timeoutSeconds": ("60, in the policy root installs for the person (presets/workspace-write.json:32)", VALUE),
    },
    "a package of install.call": {
        "name": ("the command's text", INSTALL),
        "version": ("the same", INSTALL),
        "ecosystem": ("derm's word for the manager's registry", WORDS),
        "inLockfile": ("null: the hook reads no lockfile", VALUE),
    },
    "otel": {"every kind, every field": ("none is checked, by Tony's call C24 (a): logged by kind and count", TOLD)},
}

# Fields derm writes only where there is something to say; the others are always there.
AT_TIMES = ("permission", "wouldBe", "paths", "answer", "by")

# The fixed call alone (C32): what each field of its five gate and approval
# records is held to, in each half on its own. The self-test changes every one
# alone, and alike in both halves; only what begins with "none" may get by.
FIXED_CALL = {
    "every record": {
        "at": "bound: in the life of its own hook process, by audit's start and the kernel's end; the five in order. None: where in it",
        "chatId": "exact: the one chat that root started",
        "harness": "exact: codex",
        "project": "exact: the project folder's id",
        "source": "exact: the list of the five",
        "kind": "exact: the list of the five",
        "id": "exact: its call's id and derm's word for the record; the pair has one. None: the nonce, which derm makes up",
        "summary": "exact: built from the detail",
        "approvalId": "exact: the pair's requestId; absent elsewhere",
        "detail": "exact: these fields and no other",
    },
    "adapter approval": {
        "tool": "exact: bash, then apply_patch",
        "decision": "exact: allow, then deny, as the two hooks ended",
        "policyAction": "exact: allow, then ask",
        "toolUseId": "exact form, exec-<uuid>, one for each call, the same in all its records. None: the uuid, which Codex makes up",
        "reason": "exact: both whole, the second's end from derm's source",
        "permission": "exact: absent, then files-that-run-later",
        "redacted": "exact: 0",
        "trust": "exact: client",
    },
    "adapter tool.call": {
        "tool": "exact: bash",
        "toolUseId": "exact: the first decision's",
        "resultBytes": "exact: the text of the refusals inotify saw",
        "resultSha256": "exact: the same",
        "redacted": "exact: 0",
        "trust": "exact: client",
    },
    "approval approval": {
        "requestId": "exact: ap-codex- and the second decision's toolUseId",
        "tool": "exact: apply_patch",
        "request": "exact: derm's text for the patch root wrote, cut as derm cuts it",
        "answer": "exact: absent, then no",
        "by": "exact: absent, then none",
        "timeoutSeconds": "exact: 60, the preset's",
    },
}

# What is not seen of records that are there, missing or exchanged. A stray
# with one of these is run again; it can never pass.
LIMITS = {
    "two calls at once, one allowed and one refused, recorded the wrong way round: both records fall inside both hooks' times, both "
    "hooks have the same command line, and the command starts after both have ended. Only the hook's input names its call, and root "
    "does not see it. It can hide a denied call that ran in a stray, in theory; in the fixed call, no": SWAP,
    "a refused call's missing install record: where the request does not show that the name is no new line's command, past the "
    "request's cut, where derm left a value out, or with no request": INSTALL,
    "a call that is no command: which of those tools it was, its input and what it did; and a refused call's text but for its own "
    "request": TOOLS,
    "what a result held, but for the fixed call's: its size, its hash and its secrets": SECRET,
    "a refused command's missing taint mark, where its request is no plain fetch; a command that ran, and of which root cannot "
    "tell, fails (C22Y-1)": TAINT,
}

# What a field may hold, by its name: a type, or the values, or a pattern.
# derm: policy.rs, gate/taint.
TEXT, COUNT = str, int
PERMISSIONS = ("project-folder", "other-folders", "secrets", "files-that-run-later", "network", "running-downloaded-code",
               "computer-use", "derm-itself")  # derm-core/src/policy.rs:164
VALUES = {
    "redacted": COUNT, "resultBytes": COUNT, "resultSha256": r"[0-9a-f]{64}", "reason": TEXT, "permission": PERMISSIONS,
    "policyAction": ("allow", "ask", "deny"), "decision": ("allow", "deny"), "toolUseId": r"[\w.:-]{1,128}", "tool": TEXT,
    "manager": ("npm", "pnpm", "yarn", "bun", "pip", "uv", "poetry", "pdm", "pipx", "cargo", "go"), "form": ("add", "run"),
    "packages": list, "check": (None,), "name": TEXT, "version": (None, TEXT), "ecosystem": TEXT, "inLockfile": (None,),
    "via": ("hook",), "kind": ("web", "mcp", "secret", "unknown-tool"), "verdict": ("ask", "deny", "record"), "from": TEXT,
    "gave": ("allow", "ask", "deny"), "wouldBe": ("ask",),
    "rule": ("new-host", "protected-write", "install", "push", "session-written-code", "named-in-result"),
    "rules": list, "marks": list, "paths": list, "timeoutSeconds": (60,), "request": TEXT, "requestId": TEXT,
    "answer": ("yes", "no"), "by": TEXT, "trust": ("client",),
}


def allowed(field, value):
    """Whether VALUES lets the field hold this; a field it leaves out is text."""
    want = VALUES.get(field, TEXT)
    for w in want if isinstance(want, tuple) else (want,):
        if isinstance(w, type):
            if type(value) is w and (w is not str or len(value) <= 2001) and (w is not int or value >= 0):
                return True
        elif isinstance(want, tuple):
            if type(value) is type(w) and value == w:
                return True
        elif isinstance(value, str) and re.fullmatch(w, value):
            return True
    return False


def unchecked():
    """One line for each group: the fields root has no evidence for, at least in a stray attempt."""
    out = []
    for group, fields in FIELDS.items():
        no = [k for k, (why, _) in fields.items() if re.search(r"\bnone\b", why, re.I)]
        if no:
            out.append(f"{group}: {', '.join(no)}")
    return out + list(LIMITS)


def holds(field):
    """VALUES, as a table's cell."""
    v = VALUES.get(field, TEXT)
    words = [getattr(x, "__name__", str(x)) for x in (v if isinstance(v, tuple) else (v,))]
    return "`" + ", ".join(words).replace("|", "/") + "`"


if __name__ == "__main__":
    print("| Record | Field | Root's evidence | May hold | Held by |\n|---|---|---|---|---|")
    for group, fields in FIELDS.items():
        for field, (why, test) in fields.items():
            print(f"| {group} | `{field}` | {why} | {holds(field) if group != 'every record' else 'as named'} | `{test}` |")
    print("\nThe fixed call:\n\n| Record | Field | Held to |\n|---|---|---|")
    for group, how in FIXED_CALL.items():
        for field, what in how.items():
            print(f"| {group} | `{field}` | {what} |")
    print("\nNot seen:\n")
    for what, test in LIMITS.items():
        print(f"- {what} (`{test}`)")
