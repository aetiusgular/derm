"""The research gate's PreToolUse hook. Prints a deny or nothing: no output is
"no decision", so Claude Code's own permission rules still apply. Every error
is a deny; what cannot even start is refused by `onFailure: "block"`."""

import json
import sys
from pathlib import Path


def main():
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import core
        import shell

        reason = shell.decide(core.parse(sys.stdin.buffer.read()))
    except Exception as e:  # noqa: BLE001 - fail closed
        reason = f"the research gate could not decide ({type(e).__name__}: {e})"
    if reason:
        print(
            json.dumps(
                {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": f"Research gate: {reason}",
                    }
                }
            )
        )


main()
