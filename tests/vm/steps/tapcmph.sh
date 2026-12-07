# tag: auto
# harness: none
# signin: no
# qwen: no
# timeout: 2400
# source: call C22, fix round 3: honest turns for tapcmp's judge, with a made-up model and made-up sign-ins
#
# By name only, never in ORDER, and alone in its request: Codex keeps a list of
# models from the made-up server. 0 live turns. It writes no tapcmp marker, so
# no other step counts by it. ../honest.py says how.
. "$(dirname "$0")/../lib.sh"
export PERSON ACCOUNT ACCOUNT_USER ACCOUNT_HOME STORE PA OUT DERM
exec python3 -I "$VM_DIR/honest.py"
