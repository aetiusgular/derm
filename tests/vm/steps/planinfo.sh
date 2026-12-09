# tag: auto
# harness: none
# qwen: no
# timeout: 300
# source: goal G4, line 5: does a harness say which plan its sign-in has, with no network and no model turn
#
# By name only, never in ORDER. 0 live turns. `harness: none`, so a change to the
# sign-in volume shows as not meant. ../planinfo.py says what it prints.
. "$(dirname "$0")/../lib.sh"
exec python3 -I "$VM_DIR/planinfo.py" "$ACCOUNT_USER" "$STORE"
