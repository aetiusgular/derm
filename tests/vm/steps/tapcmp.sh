# tag: auto
# harness: codex
# qwen: no
# timeout: 900
# source: call C16 (a): one scripted call with and without --no-tap gives the same gate, F-1 and N-1 records
#
# Red until Tony settles the tapped half: derm has no setting that sends a
# tapped Codex to the stand-in (../scripted_steps.py TAPPED). It logs the
# untapped half, and one normal tapped turn that does not gate.
. "$(dirname "$0")/../lib.sh"
scripted tapcmp
