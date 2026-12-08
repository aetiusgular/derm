# tag: auto
# harness: claude-code,codex
# qwen: no
# timeout: 1200
# needs: g4-policy-test
# source: goal G4, its first test (Tony, 8 Dec 2026): does an account chat's harness use a policy file of root's that derm's mount layer binds read-only?
#
# By name only, never in ORDER. Codex runs with the scripted model, in both tool
# modes; Claude Code with at most 2 live turns. ../policy_file.py says how.
. "$(dirname "$0")/../lib.sh"
grep -qaF /etc/derm/policy-test "$DERM" || needs "g4-policy-test: this derm does not know the test's folder"
export PERSON ACCOUNT ACCOUNT_USER ACCOUNT_HOME STORE PA OUT DERM
exec python3 -I "$VM_DIR/policy_file.py"
