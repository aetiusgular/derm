# tag: auto
# harness: codex
# qwen: no
# timeout: 1500
# source: goal G4 v3, condition 4 of Tony's C47 lift (13 Dec 22:45 PST), and the build review's M-1 (a check during a chat's own renewal)
#
# By name only, never in ORDER, and only on a test-only build of the lift.
# 0 live turns: the driven chats are only started and asked account/read.
# Every plan check and every account/read renews the stored Codex sign-in:
# at most 12 here (policy --write, the pair, the chat's start, two in each of
# at most 3 attempts at M-1's overlap, the second read, the last check). Root
# polls auth.json by lstat. ../planpair.py says what passes.
. "$(dirname "$0")/../lib.sh"
grep -qaF "OpenAI says this account's Codex plan is" "$DERM" || needs "the C47 lift (a driven Codex start on an account) is not in this build"
exec python3 -I "$VM_DIR/planpair.py" "$DERM" "$PERSON" "$ACCOUNT" "$PA" "$STORE/codex"
