# tag: auto
# harness: none
# signin: no
# qwen: no
# timeout: 2400
# source: call C28 (a): why an honest fixed call under load was recorded with another result (run r-20261207-0047)
#
# By name only, never in ORDER, with no other step than tapcmph in its request.
# The same made-up model, sign-in and limits as tapcmph: 0 live turns, no
# marker. ../honest.py `order` says how.
. "$(dirname "$0")/../lib.sh"
export PERSON ACCOUNT ACCOUNT_USER ACCOUNT_HOME STORE PA OUT DERM
exec python3 -I "$VM_DIR/honest.py" order
