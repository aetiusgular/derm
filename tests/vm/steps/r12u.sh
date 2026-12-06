# tag: auto
# harness: codex
# qwen: no
# timeout: 600
# source: auto_A3_r7.md R7-F1: r12 in a project Codex does not trust yet, with a scripted model
#
# Red until R7-F1 is fixed (624b7a7 read the store, r-20261206-1746).
. "$(dirname "$0")/../lib.sh"
scripted r12u
