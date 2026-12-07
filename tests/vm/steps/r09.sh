# tag: tony
# harness: none
# signin: no
# qwen: no
# timeout: 300
# after: r11
# source: acctP2_fix.md, box step R9 (P2B-9): derm agents status after the logouts
. "$(dirname "$0")/../lib.sh"
tony_only "runs after R11's logouts, which end the stored sign-in"
out="$(as_person "$DERM" agents status --account "$ACCOUNT")"
printf '%s\n' "$out"
# One "last renewal" for each harness: none that derm saw (the VM is new
# at each run, t-20261206-1654), or a time that says what derm did not read.
[ "$(grep -c "last renewal: " <<<"$out")" = 2 ] || fail "not one last renewal line for each harness"
grep "last renewal: " <<<"$out" | grep -vE "last renewal: none in derm|whether the vendor renewed is not read" &&
	fail "the status line claims a renewal"
pass
