# tag: auto
# harness: claude-code,codex
# qwen: no
# timeout: 300
# source: goal G4, the plan check's route B (docs auto_G4_plan.md): does each harness ask its vendor for the plan, with the network open only to the named hosts, no model turn
#
# By name only, never in ORDER. 0 live turns. Codex's refresh may rewrite its
# stored sign-in, so the step says `harness:` and the volume's listing shows it.
# ../planlive.py says what it prints.
. "$(dirname "$0")/../lib.sh"
exec python3 -I "$VM_DIR/planlive.py" "$ACCOUNT_USER" "$STORE"
