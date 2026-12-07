# tag: tony
# harness: claude-code,codex
# signin: yes
# qwen: no
# timeout: 600
# ends-signin: yes
# source: acctP2_fix.md, box step R11: logouts before the uninstall
. "$(dirname "$0")/../lib.sh"
tony_only "a logout revokes the stored sign-in every other step uses; only at the end, and Tony makes a new one after (T4)"
as_person "$DERM" agents logout claude-code --account "$ACCOUNT" || fail "claude-code logout"
as_person "$DERM" agents logout codex --account "$ACCOUNT" || fail "codex logout"
pass
