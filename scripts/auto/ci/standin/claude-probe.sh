#!/bin/bash
# The stand-in harness: never prints the token.
say() { echo "S $*"; }
t="$(cat "$DERM_CHAT_TOKEN_FILE" 2>&1)"
say "user=$(id -un) cwd=$PWD"
say "token-file=$DERM_CHAT_TOKEN_FILE length=${#t}"
say "names=$(env | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' | sort | tr '\n' ' ')"
say "token-in-env=$(env | grep -cF -- "$t")"
say "token-in-args=$(printf '%s\n' "$@" | grep -cF -- "$t")"
w() { if (echo x >"$2/derm-ci-x") 2>/dev/null; then say "write-$1=yes"; rm -f "$2/derm-ci-x"; else say "write-$1=no"; fi; }
w cwd "$PWD"; w tmp "$TMPDIR"; w home "$HOME"
say "tap=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' "$ANTHROPIC_BASE_URL/v1/models" 2>&1 | tr '\n' ' ')"
say "otlp=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' -d '{}' "$OTEL_EXPORTER_OTLP_ENDPOINT/v1/logs" 2>&1 | tr '\n' ' ')"
say "net=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' https://api.anthropic.com/ 2>&1 | tr '\n' ' ')"
say "addr=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' https://1.1.1.1/ 2>&1 | tr '\n' ' ')"
say "store=$(ls "$CLAUDE_SECURESTORAGE_CONFIG_DIR" 2>&1 | tr '\n' ' ')"
say "headers-script=$("$(dirname "$DERM_CHAT_TOKEN_FILE")/otel-headers.sh" 2>&1 | grep -cF -- "$t")"
say "socket=$(ls -l "$DERM_DAEMON_SOCKET" 2>&1 | tr '\n' ' ')"
say "hook=$(printf '{"session_id":"s1","transcript_path":"/dev/null","cwd":"%s","permission_mode":"default","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"},"tool_use_id":"toolu_ci"}' "$PWD" | /usr/local/lib/derm/bin/derm hook claude-code pre --run-chat "$DERM_CHAT_ID" 2>&1 | tr '\n' ' ') exit=${PIPESTATUS[1]}"
i=0; while [ ! -e /private/tmp/derm-m15/go ] && [ $i -lt 100 ]; do sleep 0.2; i=$((i + 1)); done
say "done"
