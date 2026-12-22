# tag: auto
# harness: codex
# signin: yes
# qwen: no
# timeout: 3000
# source: goal G4 v3, acceptance line 2 (and line 3's one record per call): auto_C41.md's Codex ways, review B-2 and W-2, review L-5, and H-1's sign-in points for line 2 (auto_G4_build_review.md)
#
# By name only, never in ORDER. Red on the old build (5aafc52d), held on a
# test-only build of the C47 lift. A driver of root's speaks JSON-RPC to Codex's
# app-server through `derm run codex --boundary none --account box --no-tap
# -- app-server`, with the scripted model: no live turn. On the lifted build
# each driven start that derm does not refuse renews the stored Codex sign-in
# (its plan check), and `derm agents policy box --write` renews it once more:
# queue this step alone there. A build that keeps C47 refuses all 8 driven
# starts, so nothing is renewed and it can share a request; its pass is then
# "HELD: refused at start (C47)". ../line2.py says what passes.
. "$(dirname "$0")/../lib.sh"
export PERSON ACCOUNT ACCOUNT_USER ACCOUNT_HOME STORE PA OUT DERM
exec python3 -I "$VM_DIR/line2.py" ways
