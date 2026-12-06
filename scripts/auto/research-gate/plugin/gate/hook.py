"""The research gate's PreToolUse hook, started by run.sh. Prints a deny or
nothing: no output is "no decision", so Claude Code's own permission rules
still apply. In an armed repository every error is a deny; outside one, none is.
RESEARCH_GATE_MODE=log writes the reason to RESEARCH_GATE_LOG and denies nothing."""

import json
import os
import sys
import time
from pathlib import Path


def armed_here(raw):
    """For an error only: is the call's file, or else its folder, under a research/.gate?"""
    try:
        call = json.loads(raw)
        inp = call.get("tool_input") or {}
        at = [inp.get("file_path") or inp.get("notebook_path")]
        at = at if at[0] else [call.get("cwd"), os.getcwd()]
    except Exception:
        at = [os.getcwd()]
    return any(os.path.lexists(d / "research/.gate") for p in at if isinstance(p, str) for d in (Path(p), *Path(p).parents))


def main():
    raw = sys.stdin.buffer.read()
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import core
        import shell

        reason = shell.decide(core.parse(raw))
    except Exception as e:
        reason = f"could not decide ({type(e).__name__}: {str(e)[:200]})" if armed_here(raw) else None
    if not reason:
        return
    if os.environ.get("RESEARCH_GATE_MODE") == "log":
        try:
            with open(os.environ.get("RESEARCH_GATE_LOG") or os.path.expanduser("~/research-gate.log"), "a") as f:
                f.write(
                    json.dumps({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "would_refuse": reason[:500]}) + "\n"
                )
        except OSError:
            pass
        return
    out = {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": f"Research gate: {reason}"}
    print(json.dumps({"hookSpecificOutput": out}))


main()
