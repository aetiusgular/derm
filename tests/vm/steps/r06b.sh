# tag: auto
# harness: codex
# signin: yes
# qwen: no
# timeout: 1200
# source: auto_A3_calls.md F-2 red test 4 (r06b), with a scripted model (calls C15 (b), C16 (a); auto_A3_r7_review.md R7R-4)
#
# Every shell Codex can pick is refused the sign-in store (P2R-2, F-2, N-1).
# The live-model form is ../live/r06b.sh.
. "$(dirname "$0")/../lib.sh"
scripted r06b
