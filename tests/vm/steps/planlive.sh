# tag: auto
# harness: claude-code,codex
# qwen: no
# timeout: 420
# source: goal G4, the plan check's route B (docs auto_G4_plan.md): does Codex ask its vendor for the plan, through the hosts an account chat's tunnel admits, and is a driven Claude Code chat refused (C48), no model turn
#
# Claude Code's plan fetch goes to api.anthropic.com, which derm's account
# tunnel does not admit, and it does not follow derm's tap (C52). G4 v3 (Tony's
# C52 ruling): driven Claude Code chats on accounts stay refused (C48) and no
# Claude Code plan check is built. So Claude Code's part is derm's
# own driven line on the account (`derm run claude-code --boundary none --account box -- -p
# --input-format stream-json`, as the person, no input): it passes on C48's
# refusal, exit 1, with no Claude Code process of the account. Codex gets
# "route B", "route B needs <hosts>" or "not settled"; ../planlive.py says when.
# C48's line is matched as derm prints it from opt/g4-b-main b0bb9bc2 on (no
# "yet", and the cost of a chat without an account, G4 v6): against an older
# build the Claude Code part reads NOT SETTLED, "derm's refusal is not C48's
# refusal" (review G4L-L2).
#
# The line is held to derm's own run::args test (read from the build's
# args.rs). A derm build without C48 would launch a driven Claude Code as the
# account, with stdin /dev/null, so most likely no model turn (I); the step
# then says "not settled". Its process looks come before and after derm runs,
# so they may miss a process that started and ended in between.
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
exec python3 -I "$VM_DIR/planlive.py" "$ACCOUNT_USER" "$STORE" "$DERM_SRC/crates/derm-cli/src/run/harness.rs" \
    "$DERM" "$PERSON" "$ACCOUNT" "$PA"
