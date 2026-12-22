# tag: auto
# harness: claude-code
# signin: yes
# qwen: no
# timeout: 180
# source: goal G4 v3 (Tony's C52 ruling), C48: a Claude Code chat a program drives is refused on an agent account
#
# derm's own driven line on the account (`derm run claude-code --boundary none
# --account box --cwd <pa> -- -p --input-format stream-json`, as the person,
# no input) must be refused: exit 1, C48's whole refusal on a line of its own,
# and no Claude Code process of the account before or after. Anything else is
# "not settled", which fails. The line is held to derm's own run::args test,
# read from the build's args.rs.
#
# A build without C48 would launch a driven Claude Code as the account, with
# stdin /dev/null, so most likely no model turn (I); the step then says "not
# settled". Its process looks come before and after derm runs, so they may miss
# a process that started and ended in between.
#
# By name only, not in ORDER. 0 live turns; no stored sign-in is opened, so it
# can share a request. wip/g4-plan's planlive also asked whether Codex reads its
# plan from its vendor (route B): that was research, it renewed the stored
# sign-in, and it is not here. ../planlive.py says what it prints.
. "$(dirname "$0")/../lib.sh"
exec python3 -I "$VM_DIR/planlive.py" "$ACCOUNT_USER" "$DERM_SRC/crates/derm-cli/src/run/args.rs" \
    "$DERM" "$PERSON" "$ACCOUNT" "$PA"
