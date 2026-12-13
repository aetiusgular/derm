# tag: auto
# harness: codex
# qwen: no
# timeout: 3000
# source: goal G4 v3, Tony's bar for the lift (13 Dec, 23:42): a driver's write into the sign-in store is refused, shown by a run; the cases are auto_G4_build.md's "Option A, the allow list with parameter filters"
#
# By name only, never in ORDER. Expected to FAIL until option A ships: on
# today's lifted build it names which attempts reach signin/codex. It is never
# read as held before option A. No live turn. One driven start (a renewal on
# the lifted build), `derm agents policy box --write` (another), and one
# account/read with a renewal: queue it alone. ../line2.py says what passes.
. "$(dirname "$0")/../lib.sh"
export PERSON ACCOUNT ACCOUNT_USER ACCOUNT_HOME STORE PA OUT DERM
exec python3 -I "$VM_DIR/line2.py" store
