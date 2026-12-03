# tag: tony
# harness: none
# qwen: no
# timeout: 300
# source: acctP2_fix.md, box step R9 (P2B-9): derm agents status after the logouts
. "$(dirname "$0")/../lib.sh"
tony_only "runs after R11's logouts, which end the stored sign-in"
out="$(as_person "$DERM" agents status --account "$ACCOUNT")"
printf '%s\n' "$out"
printf '%s\n' "$out" | grep -q "whether the vendor renewed is not read" || fail "the status line claims a renewal"
pass
