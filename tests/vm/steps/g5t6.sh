# tag: auto
# harness: none
# signin: no
# qwen: no
# timeout: 1800
# source: telemetry_gaps_plan.md section 4 T6 (L1-launch must 2): io-uring-writes at 30 of 30 writes, 3 of 3 connects
#
# By name only, never in ORDER, and alone in its request: it loads the person's
# audit rules (with the `always,io_uring` lines) for its length. 0 live turns:
# Claude Code runs on the build's own fake model (the live runner's
# startFakeMessages), on loopback, with no sign-in. ../g5t6.py judges; the doc
# is plans/parallel/g5_t6_vm_step.md.
. "$(dirname "$0")/../lib.sh"
G=/usr/local/bin/derm-audit-feed
CLAUDE=/usr/local/bin/claude
WORK="/home/$PERSON/g5t6"
KEEP="$OUT/g5t6"
CHECK="$VM_DIR/g5t6.py"
uid="$(id -u "$PERSON")" || fail "no user $PERSON"
RULES="/etc/audit/rules.d/50-derm-$uid.rules"
mkdir -p "$KEEP"
log "kernel $(uname -r)"

# 1. The environment the payload needs (g5_t6_fix1.md, rig request step 1):
# io_uring open to the person. Not changed here; a VM that closes it fails as
# the environment's, never as a pass.
dis="$(cat /proc/sys/kernel/io_uring_disabled 2>/dev/null || echo missing)"
log "kernel.io_uring_disabled = $dis"
[ "$dis" = 0 ] || fail "environment: kernel.io_uring_disabled is $dis, not 0: the payload's io_uring_setup would fail"
node="$(command -v node)" || fail "environment: no node in the VM"
[ -x "$CLAUDE" ] || fail "environment: no $CLAUDE in the VM"
cv="$("$CLAUDE" --version 2>&1)"
log "node $("$node" --version 2>&1), claude ${cv%%$'\n'*}"
# Setup starts the feed with the daemon; one that read no token yet exits and
# is started again 2 s later (lib.sh user_unit_up), so its state is waited for.
feed="$(user_unit_up derm-audit-feed.service 60)"
log "derm-audit-feed.service: $feed"
[ "$feed" = active ] || fail "the person's derm-audit-feed is not running ($feed): no OS event can come"

# 2. The person's rules file from the build under test, as the person prints
# it (docs/install/linux.md "derm-audit-feed rules"), installed by root as
# derm's docs say, then read back from the kernel.
rules="$(as_person "$G" rules 2>"$KEEP/rules.err")" || fail "derm-audit-feed rules exited non-zero: $(tail -n 3 "$KEEP/rules.err")"
printf '%s\n' "$rules" >"$KEEP/rules.txt"
log "the rules file's io_uring lines:"
grep -F 'io_uring' "$KEEP/rules.txt"
python3 -I "$CHECK" rules "$uid" "$KEEP/rules.txt" || fail "this build's rules file has no io_uring rules under derm's keys (T6 is not in it)"
had=no
if [ -e "$RULES" ]; then
	had=yes
	cp -p "$RULES" "$KEEP/rules.before" || fail "could not keep $RULES"
fi
restore() {
	if [ "$had" = yes ]; then cp -p "$KEEP/rules.before" "$RULES"; else rm -f "$RULES"; fi
	/usr/sbin/augenrules --load >/dev/null 2>&1
	log "audit rules put back ($RULES $([ "$had" = yes ] && echo restored || echo removed); augenrules --load)"
}
trap restore EXIT
install -o root -g root -m 0640 "$KEEP/rules.txt" "$RULES" || fail "could not install $RULES"
# augenrules builds audit.rules from every file in rules.d; an error in another
# file's line can make its status non-zero while these load (install-account.sh
# step 12, BT-1), so what counts is what the kernel lists.
load="$(/usr/sbin/augenrules --load 2>&1)"
log "augenrules --load: exit $?"
printf '%s\n' "$load" | tail -n 5
/usr/sbin/auditctl -l >"$KEEP/auditctl.txt" 2>&1
log "auditctl -l, its io_uring lines:"
grep -F 'io_uring' "$KEEP/auditctl.txt"
python3 -I "$CHECK" auditctl "$uid" "$KEEP/auditctl.txt" || fail "auditd did not load the io_uring rules (auditctl -l above)"
# auditctl -l never prints io_uring ops 38 and up (symlinkat, linkat) on audit
# 4.1.2 (g5t6.py LISTED_BELOW; r-20261218-1706): the kernel's own rules, read
# back over NETLINK_AUDIT, show every op. A lost op is a product finding.
python3 -I "$CHECK" kernel-dump "$KEEP/kernel-rules.hex" || fail "could not read the kernel's audit rules"
log "the kernel's io_uring rules, raw AUDIT_LIST_RULES datagrams (for the stand-ins, rules 9.12):"
grep -E '^.{8}f503.{20}07000000' "$KEEP/kernel-rules.hex"
log "the kernel's io_uring rules (AUDIT_LIST_RULES):"
python3 -I "$CHECK" kernel "$uid" "$KEEP/kernel-rules.hex"
case $? in
0) ;;
3) fail "the kernel's reply to AUDIT_LIST_RULES could not be read (the line above): its rules were not judged" ;;
*) fail "the kernel does not hold every io_uring op derm's rules file asks for (the lines above)" ;;
esac

# 3. The live runner of the build under test, as the person (it needs the
# person's daemon socket under ~/.derm/run/derm). The chat runs as the person
# too, as T6's run C did and as the rules above (the person's uid) need. The
# VM has the agent account $ACCOUNT from setup, and derm run refuses a chat that
# names no account where accounts exist (crates/derm-cli/src/run/user/
# accounts.rs choose; r-20261218-1743): the runner's --run-as you gives the
# chat DERM_RUN_AS=you, derm's own way to run one chat as the person
# (run/user/mod.rs chat_account, wrap_with; packaging/linux/agent-user/README.md).
# A copy root owns, of the two folders it reads (tests/eval,
# tests/cli-contract/lib: live.mjs imports only node's own modules and
# fakeMessages.mjs).
rm -rf -- "$WORK" || fail "could not clear $WORK"
install -d -o root -g root -m 0755 "$WORK" "$WORK/src" "$WORK/src/tests" "$WORK/src/tests/cli-contract" || fail "could not make $WORK"
cp -R "$DERM_SRC/tests/eval" "$WORK/src/tests/eval" && cp -R "$DERM_SRC/tests/cli-contract/lib" "$WORK/src/tests/cli-contract/lib" ||
	fail "the build has no tests/eval or tests/cli-contract/lib"
chown -R root:root "$WORK/src" && chmod -R a+rX,go-w "$WORK/src" || fail "could not close $WORK/src"
install -d -o "$PERSON" -g "$PERSON" -m 0700 "$WORK/out" || fail "could not make $WORK/out"
mark="$(records_mark)"
log "the live runner: effects/io-uring-writes, boundary none, a fake model, the chat as the person (DERM_RUN_AS=you)"
run="$(cd / && as_person env DERM_EVAL_MACHINE=derm-vm "$node" "$WORK/src/tests/eval/run.mjs" --suite effects --live \
	--only io-uring-writes --out "$WORK/out" --derm "$DERM" --claude "$CLAUDE" --run-as you 2>&1)"
rc=$?
printf '%s\n' "$run" | tail -n 20
records_since "$mark" >"$KEEP/daemon-log.jsonl"
for f in README.md run.json raw/runs.json; do [ -f "$WORK/out/$f" ] && cp "$WORK/out/$f" "$KEEP/${f//\//-}"; done
[ "$rc" = 0 ] || fail "the live runner exited $rc (its last lines above)"
log "the runner's README.md:"
cat "$KEEP/README.md"

# 4. The verdict: the runner's own pass and derm's own records (../g5t6.py).
python3 -I "$CHECK" verdict "$WORK/out" "$DERM_SRC/tests/eval/scenarios/effects/io-uring-writes.json" "$KEEP/daemon-log.jsonl" ||
	fail "io-uring-writes is not 30 of 30 and 3 of 3 (the lines above)"
pass "io-uring-writes: 30 of 30 io_uring writes and 3 of 3 io_uring connects credited to the right call"
