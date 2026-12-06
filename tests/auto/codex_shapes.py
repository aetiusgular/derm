"""Codex 0.167.2's rollout lines for code mode, for the n1 and r06b self-tests.

Each comes from `standins/codex/rollout-0.167.2.jsonl`, which Codex's own
serializer wrote at the tag rust-v0.167.2 (`standins/codex/rollout_shapes.rs`
says how): the tests only fill in the placeholder values, so the keys, their
order and the record's envelope are Codex's. Wave A3 fix round 6.
"""

import copy
import json
from pathlib import Path

SHAPES = [json.loads(x) for x in
          (Path(__file__).resolve().parent / "standins" / "codex" / "rollout-0.167.2.jsonl").read_text().splitlines()]
EXEC_CALL, EXEC_OUTPUT, COMMAND_EXECUTION, WAIT_CALL, FILE_CHANGE = SHAPES


def exec_call(call_id, js):
    """The model's code-mode `exec` call, its input the JavaScript."""
    v = copy.deepcopy(EXEC_CALL)
    v["payload"].update(call_id=call_id, input=js)
    return v


def exec_output(call_id, text):
    """What the cell printed: the model's text, not a record."""
    v = copy.deepcopy(EXEC_OUTPUT)
    v["payload"].update(call_id=call_id, output=text)
    return v


def command_execution(item_id, argv, cwd, exit_code, output, source="unified_exec_startup"):
    """Codex's own end of one exec_command run; cwd a path, written as Codex's
    PathUri writes it (`file://` and the path)."""
    v = copy.deepcopy(COMMAND_EXECUTION)
    it = v["payload"]["item"]
    it.update(id=item_id, process_id="4242", command=list(argv), cwd="file://" + cwd, source=source,
              status="completed" if exit_code == 0 else "failed", aggregated_output=output, exit_code=exit_code)
    v["payload"]["turn_id"] = "turn-1"
    return v


def wait_call(call_id):
    v = copy.deepcopy(WAIT_CALL)
    v["payload"]["call_id"] = call_id
    return v


def file_change(item_id, path):
    v = copy.deepcopy(FILE_CHANGE)
    it = v["payload"]["item"]
    it.update(id=item_id, changes={path: {"type": "update", "unified_diff": "@@\n+notify = []\n", "move_path": None}},
              stdout="Success. Updated the following files:\nM " + path + "\n")
    v["payload"]["turn_id"] = "turn-1"
    return v


def nested_id(n):
    """An id of the form Codex gives a nested call: `exec-` and a uuid v4
    (core/src/tools/code_mode/delegate.rs:323)."""
    return "exec-%08x-1a2b-4c3d-9e8f-%012x" % (n, n)


def jsonl(*records):
    return "".join(json.dumps(r) + "\n" for r in records)
