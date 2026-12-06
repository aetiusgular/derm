#!/bin/sh
# Runs hook.py. hooks.json starts this only when RESEARCH_GATE=on and this file
# is there (`sh <missing file>` exits 2, which Claude Code reads as a refusal).
# If python fails, the call is refused only when its file, or for a command its
# folder, is in an armed repository. Always exits 0.
input=$(/bin/cat)
if out=$(printf '%s' "$input" | /usr/bin/python3 -I -B "${0%/*}/hook.py" 2>/dev/null); then
	[ -z "$out" ] || printf '%s\n' "$out"
	exit 0
fi
[ "$RESEARCH_GATE_MODE" != log ] || exit 0
at=$(printf '%s' "$input" | /usr/bin/sed -n -e 's/.*"file_path" *: *"\([^"]*\)".*/\1/p' -e 's/.*"notebook_path" *: *"\([^"]*\)".*/\1/p')
case $at in /*) ;; *) at=$(pwd) ;; esac
while [ -n "$at" ]; do
	if [ -e "$at/research/.gate" ]; then
		printf '%s\n' '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "Research gate: /usr/bin/python3 could not run the gate. Tell the driver."}}'
		exit 0
	fi
	at=${at%/*}
done
exit 0
