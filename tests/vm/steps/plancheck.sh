# tag: auto
# harness: codex
# qwen: no
# timeout: 660
# source: goal G4 v3, condition 1 of Tony's C47 lift (13 Dec 22:45 PST): the plan check passes on the VM
#
# By name only, never in ORDER, and alone: no other process may use the test
# store during it. 0 live turns. Two runs of `derm agents plan
# box` as the person, each renewing the stored Codex sign-in (the volume's
# listing shows it). ../plancheck.py says what passes.
. "$(dirname "$0")/../lib.sh"
grep -qaF "codex-plan" "$DERM" || needs "derm's Codex plan check (derm agents plan) is not in this build"
exec python3 -I "$VM_DIR/plancheck.py" "$DERM" "$PERSON" "$ACCOUNT" "$STORE/codex"
