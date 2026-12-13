# tag: auto
# harness: claude-code,codex
# qwen: no
# timeout: 420
# source: goal G4, the plan check's route B (docs auto_G4_plan.md): does each harness ask its vendor for the plan, through the hosts an account chat's tunnel admits, no model turn
#
# Claude Code's plan fetch goes to api.anthropic.com, which derm's account
# tunnel does not admit: its verdict is at most "route B needs api.anthropic.com",
# which is Tony's call. Each harness gets "route B", "route B needs <hosts>" or
# "not settled"; ../planlive.py says when.
#
# A pass shows whether each harness asks its vendor, and which hosts; it
# shows nothing about derm's own tunnel (a stand-in keeps its rules).
# "Asked the vendor" means a vendor host sent bytes back through the tunnel;
# it does not show the plan was requested.
# The account's table rejects DNS to loopback too, so a program that resolves
# before it uses the proxy reads as "asked nothing"; the step prints that
# rule's reject count for every agent account, where root can read it.
#
# The step must run alone, with no other process using the test store.
#
# By name only, never in ORDER. 0 live turns. Codex's refresh may rewrite its
# stored sign-in, so the step says `harness:` and the volume's listing shows it.
# ../planlive.py says what it prints.
. "$(dirname "$0")/../lib.sh"
exec python3 -I "$VM_DIR/planlive.py" "$ACCOUNT_USER" "$STORE" "$DERM_SRC/crates/derm-cli/src/run/harness.rs"
