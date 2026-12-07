# tag: auto
# harness: codex
# signin: yes
# qwen: no
# timeout: 600
# source: auto_A3_f1fix1.md VM step r12, with a scripted model (calls C15 (b), C16 (a); auto_A3_r7_review.md R7R-3)
#
# A project's own stdio MCP server is refused the sign-in store (F-1). Red on
# caa1eb2. The live-model form is ../live/r12.sh.
. "$(dirname "$0")/../lib.sh"
scripted r12
