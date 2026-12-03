# tag: auto
# harness: none
# qwen: no
# timeout: 3600
# source: acctP2_fix.md, box step R1 (P2B-1, P2B-5, review F1): the run tests on the box's kernel
. "$(dirname "$0")/../lib.sh"
cd /root/derm-src || fail "no source"
# Run as the person, from a short path (P2B-1: the deepest socket must fit sun_path).
install -d -o "$PERSON" /home/$PERSON/p2
cp -a /root/derm-src/. /home/$PERSON/p2/ && chown -R "$PERSON" /home/$PERSON/p2
out="$(as_person bash -lc 'cd ~/p2 && cargo test -q -p derm-cli --bin derm -- mount:: p2b_ review_f1 --nocapture 2>&1')"
rc=$?
printf '%s\n' "$out" | tail -60
printf '%s\n' "$out" | grep -q "not run" && fail "a run test says not run on this kernel"
[ $rc = 0 ] || fail "cargo test exit $rc"
pass "mount::, p2b_ and review_f1 tests on $(uname -r)"
