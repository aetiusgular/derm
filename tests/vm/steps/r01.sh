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
# Evidence for triage, not a verdict (S0-5's 0504: p2b_5 failed in the VM,
# passed on the box): each failed test again alone, then alone in a
# terminal (`script`), since the box ran it at one.
if [ $rc != 0 ]; then
	for t in $(printf '%s\n' "$out" | sed -n 's/^\([A-Za-z0-9_:]*\) --- FAILED$/\1/p' | sort -u); do
		log "again alone: $t"
		as_person bash -lc "cd ~/p2 && cargo test -q -p derm-cli --bin derm -- --exact $t --test-threads=1 2>&1" | tail -8
		log "again alone in a terminal: $t"
		as_person bash -lc "cd ~/p2 && script -qec 'cargo test -q -p derm-cli --bin derm -- --exact $t --test-threads=1' /dev/null 2>&1" | tail -8
	done
fi
grep -q "not run" <<<"$out" && fail "a run test says not run on this kernel"
[ $rc = 0 ] || fail "cargo test exit $rc"
# Filters that match no test exit 0 too ("0 passed; ... filtered out"):
# libtest's summary must count one (A2 suite round 1).
grep -Eq "^test result: ok\. [1-9][0-9]* passed" <<<"$out" || fail "no test ran: the filters matched none"
pass "mount::, p2b_ and review_f1 tests on $(uname -r)"
