# tag: auto
# harness: claude-code,codex
# qwen: no
# timeout: 420
# source: goal G4, the plan check's route B (docs auto_G4_plan.md): does each harness ask its vendor for the plan, through the hosts an account chat's tunnel admits, no model turn
#
# A pass shows whether each harness asks its vendor, and which hosts; it
# shows nothing about derm's own tunnel (a stand-in keeps its rules). Names
# still go through the system's resolver, as lookups only. The last line is
# "route B" or "route A needed".
# "Asked the vendor" means a vendor host sent bytes back through the tunnel;
# it does not show the plan was requested.
# The account's table rejects DNS to loopback too, so a program that resolves
# before it uses the proxy reads as "asked nothing"; the step prints that
# rule's reject count where root can read it.
#
# By name only, never in ORDER. 0 live turns. Codex's refresh may rewrite its
# stored sign-in, so the step says `harness:` and the volume's listing shows it.
# ../planlive.py says what it prints.
. "$(dirname "$0")/../lib.sh"
exec python3 -I "$VM_DIR/planlive.py" "$ACCOUNT_USER" "$STORE" "$DERM_SRC/crates/derm-cli/src/run/harness.rs"
