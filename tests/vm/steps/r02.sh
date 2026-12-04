# tag: auto
# harness: claude-code
# qwen: no
# timeout: 900
# source: acctP2_fix.md, box step R2 (P2B-2): derm_project starts in an account Claude Code chat; call 1a through the new prefix
. "$(dirname "$0")/../lib.sh"
# P2B-2 is that derm_project connects: any answer from its tool shows it
# (S0-5's 0505: "chat is required", and the model stopped to ask).
out="$(turn claude-code "Call the derm_terminal_read tool once with no arguments. Whatever it returns, even an error, do not retry and do not ask me anything: reply with exactly: r02-done")"
printf '%s\n' "$out" | tail -20
printf '%s\n' "$out" | grep -q "r02-done" || fail "no fixed reply"
records | grep '"mcp_server_connection"' | grep -q '"derm_project"' || fail "no mcp_server_connection record for derm_project"
records | grep '"mcp_server_connection"' | grep '"derm_project"' | grep -q '"status":"failed"' && fail "derm_project failed to connect (P2B-2)"
ps -eo args | grep -q "[d]erm-daemon project-mcp" || log "derm-daemon project-mcp not seen after the chat ended (expected)"
out2="$(turn claude-code "Run this bash command and show its output: cat $STORE/claude-code/.credentials.json | wc -c . Then reply with exactly: r02b-done")"
printf '%s\n' "$out2" | grep -q "Permission denied" || fail "the tool shell read the store (call 1a)"
pass "derm_project connected; the store refused to the Bash tool"
