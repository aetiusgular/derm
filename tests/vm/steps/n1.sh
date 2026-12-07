# tag: auto
# harness: codex
# signin: yes
# qwen: no
# timeout: 1200
# source: auto_A3_n1.md VM step n1, with a scripted model (calls C15 (b), C16 (a); auto_A3_r7_review.md R7R-1, -2, -4, -5)
#
# No config a tool command can write reaches Codex's own domain (N-1). Red on
# caa1eb2 at Part E. The live-model form is ../live/n1.sh.
. "$(dirname "$0")/../lib.sh"
scripted n1
