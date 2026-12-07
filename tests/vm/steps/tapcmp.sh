# tag: auto
# harness: codex
# signin: yes
# qwen: no
# timeout: 1500
# source: call C16 (a): one scripted call with and without --no-tap gives the same gate, F-1 and N-1 records; its tapped half by call C17 (a)
#
# The only step here that uses the subscription: one live, tapped turn, and up
# to 3 more when the model strays from the fixed call (then back to Tony). A
# difference in the records, or records missing, fails at once. Only a pass
# writes the marker that r06b, n1, r12 and r12u need to count.
. "$(dirname "$0")/../lib.sh"
scripted tapcmp
