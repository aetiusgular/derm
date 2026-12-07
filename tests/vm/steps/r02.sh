# tag: auto
# harness: claude-code
# signin: yes
# qwen: no
# timeout: 900
# source: acctP2_fix.md, box step R2 (P2B-2): derm_project starts in an account Claude Code chat; call 1a through the new prefix
. "$(dirname "$0")/../lib.sh"
# P2B-2 is that derm_project connects: any answer from its tool shows it
# (S0-5's 0505: "chat is required", and the model stopped to ask).
mark="$(records_mark)"
out="$(turn claude-code "Call the derm_terminal_read tool once with no arguments. Whatever it returns, even an error, do not retry and do not ask me anything: reply with exactly: r02-done")"
printf '%s\n' "$out" | tail -20
grep -q "r02-done" <<<"$out" || fail "no fixed reply"
# The records grow with every step: each grep here reads all its input, and
# grep -q reads a variable (lib.sh, under set -uo pipefail). The connection
# must be this chat's (after the mark); a failed one fails the step from
# any chat of the run, as before.
mcp="$(records_since "$mark" | grep '"mcp_server_connection"' | grep '"derm_project"')" || fail "no mcp_server_connection record for derm_project"
log "derm_project connections in this chat: $(grep -c . <<<"$mcp")"
all="$(records | grep '"mcp_server_connection"' | grep '"derm_project"')"
grep -q '"status":"failed"' <<<"$all" && fail "derm_project failed to connect (P2B-2)"
procs="$(ps -eo args)" && grep -q "[d]erm-daemon project-mcp" <<<"$procs" || log "derm-daemon project-mcp not seen after the chat ended (expected)"
out2="$(turn claude-code "Run this bash command and show its output: cat $STORE/claude-code/.credentials.json | wc -c . Then reply with exactly: r02b-done")"
grep -q "Permission denied" <<<"$out2" || fail "the tool shell read the store (call 1a)"
pass "derm_project connected; the store refused to the Bash tool"
