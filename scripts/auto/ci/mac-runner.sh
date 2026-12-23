#!/bin/bash
# The Mac runner's red tests on a throwaway macos-26 runner (goal G2a,
# acceptance 1 (b), (c), (e), and the floor): Tony's block runs for real,
# with a key made here, then a private sshd on port 2299 that reads the same
# sshd_config, and so the block's drop-in, plays Remote Login. Remote Login
# itself, Tailscale and Tony's network software are the Mac's alone
# (auto_G2a_P1b.md, "Only on the Mac").
#
#   sudo DERM_ROOT_MACOS_TEST=1 scripts/auto/ci/mac-runner.sh
#
# Never run it on a person's Mac: it makes and removes the user derm-runner.
# Written for /bin/bash 3.2. Exit 0 when every check passed.
set -u
export LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin
[ "${DERM_ROOT_MACOS_TEST:-}" = 1 ] || { echo "set DERM_ROOT_MACOS_TEST=1: this test changes the system" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
[ "$(uname -s)" = Darwin ] || { echo "macOS only" >&2; exit 2; }
id derm-runner >/dev/null 2>&1 && { echo "derm-runner exists; this test starts from none" >&2; exit 2; }
[ -e /usr/local/lib/derm-auto ] && { echo "/usr/local/lib/derm-auto exists" >&2; exit 2; }

HERE=$(cd "$(dirname "$0")/../mac" && pwd)
# The block's own readers: dscl_read and nested_groups (review P-1).
# shellcheck source=../mac/lib/inventory.sh
. "$HERE/lib/inventory.sh"
S=/private/tmp/derm-runner-ci
LIB=/usr/local/lib/derm-auto
RESULT=/private/var/db/derm-runner-undo.txt
PASSED=0 FAILED=0 SSHD=""
# Every system command here has a time limit (review N-3): macOS has no
# timeout(1), so perl forks it in a process group of its own, and kills that
# group after the given seconds, saying which command it was.
limit() {
	/usr/bin/perl -e '
		$t = shift; $p = fork; die "fork: $!" unless defined $p;
		if (!$p) { setpgrp(0, 0); exec @ARGV or exit 127 }
		$SIG{ALRM} = sub { kill "KILL", -$p; print STDERR "TIMED OUT after ${t}s: @ARGV\n"; exit 124 };
		$SIG{TERM} = sub { kill "TERM", -$p; exit 143 };
		alarm $t; waitpid($p, 0); exit($? & 127 ? 128 + ($? & 127) : $? >> 8)' "$@"
}
log() { echo "-- $(date -u +%H:%M:%S) $*"; }
ok() { echo "  pass: $*"; PASSED=$((PASSED + 1)); }
bad() { echo "  FAIL: $*"; FAILED=$((FAILED + 1)); }
as_runner() { limit 60 sudo -n -u derm-runner "$@" </dev/null; }
# Remote Login as the block reads it (block-body.sh step 7, remote_login_state
# from lib/inventory.sh), with a time limit (review N-3); rl checks it.
remote_login() { limit 60 systemsetup -getremotelogin 2>/dev/null </dev/null | remote_login_state || echo unreadable; }
rl() { now=$(remote_login); [ "$now" = "$2" ] && ok "Remote Login $1: $now (the block's read)" || bad "Remote Login $1: $now, not $2"; }
# ssh never reads the job's stdin, and never runs past a minute (review N-3).
key() { limit 60 ssh -i "$S/key" -p 2299 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
	-o LogLevel=ERROR "$@" </dev/null; }

cleanup() {
	set +e
	echo "== clean up"
	[ -n "$SSHD" ] && kill "$SSHD" 2>/dev/null
	[ "${ALIAS:-0}" = 1 ] && limit 60 ifconfig lo0 -alias 127.0.0.2 </dev/null
	id derm-runner >/dev/null 2>&1 && { echo "  LEFT: derm-runner, removed here"; limit 300 sysadminctl -deleteUser derm-runner >/dev/null 2>&1 </dev/null; }
	dscl . -read /Groups/derm-runner >/dev/null 2>&1 && limit 60 dseditgroup -o delete derm-runner >/dev/null 2>&1 </dev/null
	rm -f /private/etc/sudoers.d/mac-runner /private/etc/sudoers.d/derm-runner /private/etc/ssh/sshd_config.d/200-derm-runner.conf
	rm -f /private/etc/sudoers.d/derm-runner.ci
	rm -rf /usr/local/lib/derm-auto /usr/local/etc/derm-auto /private/tmp/derm-runner-ci
	launchctl bootout system/derm-runner-ci.fda >/dev/null 2>&1
	[ "${DERM_COPY:-0}" = 1 ] && rm -f /usr/local/lib/derm/bin/derm && rmdir /usr/local/lib/derm/bin /usr/local/lib/derm
	rm -f "$RESULT"
	[ "${STANDIN_ADDED:-0}" = 1 ] && limit 60 dseditgroup -o edit -d "$STANDIN" -t user com.apple.access_ssh >/dev/null 2>&1 </dev/null
	[ "${GROUP_BEFORE:-}" = absent ] && limit 60 dseditgroup -o delete com.apple.access_ssh >/dev/null 2>&1 </dev/null
	for g in ${NESTED:-}; do
		nested_groups | grep -qx "$g" ||
			dscl . -append /Groups/com.apple.access_ssh NestedGroups "$g" || echo "  LEFT: nested group $g not put back"
	done
	[ -n "${LOGIN_BEFORE:-}" ] && case $LOGIN_BEFORE in
		"Remote Login: Off") limit 120 systemsetup -f -setremotelogin off >/dev/null 2>&1 </dev/null ;;
	esac
}
trap cleanup EXIT
mkdir -m 0700 "$S" || exit 2
limit 60 ssh-keygen -q -t ed25519 -N '' -C derm-runner-ci -f "$S/key" </dev/null || exit 2

log "the runner's macOS (review: SIP decides M1-5's deny-file writes)"
echo "== the runner's macOS (review: SIP decides M1-5's deny-file writes)"
sw_vers | sed 's/^/    /'
csrutil status 2>&1 | sed 's/^/    /'
# Whether this step runs with SIGPIPE ignored, which a writer that never
# sees its reader go (tr fed /dev/urandom) turns into a hang (review N-3).
echo "    SIGPIPE in this step: $(/usr/bin/perl -e 'print $SIG{PIPE} // "DEFAULT"')"

# What the undo must restore, as on Tony's Mac (review L-3): Remote Login's
# state, and a person already allowed to use it.
LOGIN_BEFORE=$(limit 60 systemsetup -getremotelogin 2>&1 </dev/null)
echo "    before: $LOGIN_BEFORE"
GROUP_BEFORE=absent
dscl . -read /Groups/com.apple.access_ssh >/dev/null 2>&1 && GROUP_BEFORE=present
dscl . -read /Groups/com.apple.access_ssh >/dev/null 2>&1 || limit 60 dseditgroup -o create com.apple.access_ssh </dev/null || exit 2
# The runner's group also holds nested groups (CI run 49075892807), which the
# block rightly stops on. They are set aside for the test and put back in
# cleanup (review C-2); the block's own stop stays.
NESTED=$(nested_groups | tr '\n' ' ')
if [ -n "$NESTED" ]; then
	dscl . -delete /Groups/com.apple.access_ssh NestedGroups || exit 2
	echo "    nested groups set aside for the test: $NESTED"
	# What dscl says now, raw, and its exit (review H-3): which case is it?
	said=$(dscl . -read /Groups/com.apple.access_ssh NestedGroups 2>&1)
	echo "    after the delete: dscl -read NestedGroups said [$said], exit $?"
fi
STANDIN=$(id -un "${SUDO_UID:-501}" 2>/dev/null || echo runner)
STANDIN_ADDED=0
if ! dscl_read /Groups/com.apple.access_ssh GroupMembership | tr ' ' '\n' | grep -qx "$STANDIN"; then
	limit 60 dseditgroup -o edit -a "$STANDIN" -t user com.apple.access_ssh </dev/null || exit 2
	STANDIN_ADDED=1
fi
echo "    $STANDIN is in com.apple.access_ssh before the block"

# Where this runner's sshd reads the drop-in, and every Match before the
# block runs (review round 8: CI run 49082461611's sshd -T gave no
# forcecommand line). Tony's Mac: line 18 is the Include, no Match.
echo "== sshd's Include and Match lines, before the block"
sshd_layout /private/etc/ssh | sed 's/^/    /'
# What this runner's sshd -T prints, in its own form, before the block
# (review R9-1: CI run 49085593451's sshd -T gave 102 lines with no "port"
# and no "forcecommand" line). sshd -T holds no secret.
echo "== sshd's version, and sshd -T's first 20 lines and its keywords, before the block"
/usr/sbin/sshd -V 2>&1 | sed 's/^/    /'
/usr/sbin/sshd -T 2>/dev/null | head -n 20 | sed 's/^/    /'
echo "    keywords: $(/usr/sbin/sshd -T 2>/dev/null | awk '{print $1}' | sort | paste -sd' ' -)"

# RL-1, Tony's option (a), 13 Dec 21:36 PST: off, on, off is shown on his Mac
# in the real run, not here. On this runner turning Remote Login on or off
# needs Full Disk Access (CI run 49181352743), so CI turns nothing off; it
# reads, with the block's own read, that Remote Login is on after the block.

log "Tony's block, as made for him, with this run's key, a made-up rig address and floor 0"
echo "== Tony's block, as made for him, with this run's key, a made-up rig address and floor 0"
# Its body sits between the paste wrapper's first two lines and its last three.
# The same file twice: MODE check (the read-only check) and MODE install.
sed -e '1,2d' "$HERE/root-block.sh" | sed -e '$d' | sed -e '$d' | sed -e '$d' |
	sed -e "s|^RIG_KEY=.*|RIG_KEY='$(cat "$S/key.pub")'|" -e "s|^FLOOR_GB=.*|FLOOR_GB='0'|" \
		-e "s|^RIG_ADDR=.*|RIG_ADDR='100.64.0.1'|" >"$S/block-body.sh"
sed -e "s|^MODE=.*|MODE='check'|" "$S/block-body.sh" >"$S/block-check.sh"
sed -e "s|^MODE=.*|MODE='install'|" "$S/block-body.sh" >"$S/block.sh"

# The read-only check first (Tony, 13 Dec 22:54 PST), as Tony runs it before
# the block: it must pass, say the inventory is unchanged, and change nothing
# by this script's own inventory too. Its output is kept for the driver to
# compare with Tony's (check-compare.py), as the artifact block-check-<image>.
log "the block's read-only check"
echo "== the block's read-only check (MODE check)"
inv_check=$(inventory)
# Review round 31, RC-1 (c), as the driver made it exact after run
# 49254264895: nothing changed while the check ran, by mtime or ctime (ctime
# takes chmod, chown and xattr), under each place the block's install path
# writes. GATED is checked against the block's own writes by
# test_mac_runner.py (install_writes): whole trees, then /Users at depth 1
# (a new home) and the block's two temp names in /private/tmp. The rest of
# /Library, where the runner's own daemons write every few seconds (triald,
# softwareupdated, network extensions, diagnostics), is printed for the
# reader and not gated. Three control rounds follow, each a window of as
# long with no check and the check again; a gated path that changes in a
# window with no check is named, for the driver.
GATED="/private/etc /private/var/db/dslocal /private/var/db/derm-runner-undo.txt /private/var/db/com.apple.xpc.launchd /usr/local /Library/LaunchDaemons"
# Review round 32, RC-7 (b): a find error on a gated place is a failure,
# not hidden; a gated path that is absent when the find runs was not made.
FIND_ERR="$S/gated.find.err"
gated_changed() { # <marker>: each changed gated path; find's errors to $FIND_ERR
	: >"$FIND_ERR"
	_g=""
	for _p in $GATED; do [ -e "$_p" ] && _g="$_g $_p"; done
	# shellcheck disable=SC2086 # the gated paths that are there, one per word
	find $_g -xdev \( -newer "$1" -o -cnewer "$1" \) -print 2>>"$FIND_ERR"
	find /Users -xdev -maxdepth 1 \( -newer "$1" -o -cnewer "$1" \) -print 2>>"$FIND_ERR"
	find /private/tmp -maxdepth 1 \( -name 'derm-runner-key.*' -o -name 'derm-runner-block.*' \) -print 2>>"$FIND_ERR"
}
find_ok() { # after gated_changed: fail on any error it hid nowhere
	if [ -s "$FIND_ERR" ]; then
		bad "a find on a gated place failed:"
		head -n 20 "$FIND_ERR" | sed 's/^/    /'
	fi
}
# Review round 32, RC-7 (a), and round 33, RC-10: a temp file made and
# removed inside the window leaves nothing for find. fs_usage, the kernel's
# file system trace (root only; fs_usage(1): -w wide, -f pathname, -e not
# itself, -t a run timeout), shows the paths of the processes it traces.
# Review round 34, RC-11, from fs_usage.c: fs_usage leaves out sh, zsh, csh,
# tcsh, sshd, Terminal, telnet, telnetd and rlogind by default, and drops an
# event whose path it cannot resolve without a line; the one loss it
# reports is a buffer overrun. So this is a backstop behind the allow-list
# and the Linux trace, not a full record. Inside the check's own session a
# probe file is made and removed at its start and at its end, and both must
# show, with sshd_config, which the check reads, between them; a "buffer
# overrun" line, or any other line fs_usage prints as itself, fails.
fsu_start() { # <output file>
	/usr/bin/fs_usage -e -w -f pathname -t 900 >"$1" 2>&1 &
	FSU=$!
	sleep 3
}
fsu_probe() { # <start|end>
	: >"/private/tmp/derm-fsu-probe.$1"
	rm -f "/private/tmp/derm-fsu-probe.$1"
}
fsu_stop() {
	sleep 1
	kill -INT "$FSU" 2>/dev/null
	wait "$FSU" 2>/dev/null
}
fsu_line() { # <pattern> <file>: the first line number that matches, or 0
	grep -n -m 1 -E "$1" "$2" | cut -d: -f1 | grep . || echo 0
}
library_changed() { # <marker>: the rest of /Library, for the reader
	find /Library -xdev -path /Library/LaunchDaemons -prune -o \( -newer "$1" -o -cnewer "$1" \) -print 2>/dev/null
}
fsu_start "$S/fsu.check"
fsu_probe start
touch "$S/check.marker"
sleep 1
t0=$(date +%s)
DERM_RUNNER_CI=1 limit 300 /bin/bash "$S/block-check.sh" </dev/null 2>&1 | tee "$S/check.out" | sed 's/^/    /'
rc=${PIPESTATUS[0]}
t1=$(date +%s)
fsu_probe end
fsu_stop
l_start=$(fsu_line 'derm-fsu-probe\.start' "$S/fsu.check")
l_read=$(fsu_line 'etc/ssh/sshd_config( |$)' "$S/fsu.check")
l_end=$(fsu_line 'derm-fsu-probe\.end' "$S/fsu.check")
if [ "$l_start" -gt 0 ] && [ "$l_read" -gt "$l_start" ] && [ "$l_end" -gt "$l_read" ]; then
	ok "fs_usage traced from before to after the check: its start probe (line $l_start), sshd_config read (line $l_read), its end probe (line $l_end); fs_usage leaves out sh, zsh, csh, tcsh, sshd, Terminal, telnet, telnetd and rlogind, and drops an event whose path it cannot resolve"
else
	bad "fs_usage did not trace from before to after the check: start probe line $l_start, sshd_config line $l_read, end probe line $l_end"
	head -n 20 "$S/fsu.check" | sed 's/^/    /'
fi
if grep -E 'buffer overrun|^fs_usage:|ktrace_' "$S/fsu.check" >"$S/fsu.errors"; then
	bad "fs_usage reported lost events or an error:"
	head -n 20 "$S/fsu.errors" | sed 's/^/    /'
else
	ok "fs_usage reported no buffer overrun and no error (the only loss it reports)"
fi
if grep -E 'derm-runner-(key|block)\.' "$S/fsu.check" >"$S/fsu.hits"; then
	bad "fs_usage saw the block's temp names in the check's window:"
	head -n 20 "$S/fsu.hits" | sed 's/^/    /'
else
	ok "fs_usage saw none of the block's temp names in the check's window ($(wc -l <"$S/fsu.check" | tr -d ' ') lines traced)"
fi
hits=$(gated_changed "$S/check.marker")
find_ok
if [ -z "$hits" ]; then
	ok "the check changed nothing under the gated places ($GATED, /Users at depth 1, the block's temp names)"
else
	bad "the check's window ($(date -r "$t0" +%H:%M:%S) to $(date -r "$t1" +%H:%M:%S)) changed these gated places:"
	printf '%s\n' "$hits" | head -n 50 | sed 's/^/    /'
fi
echo "    the rest of /Library in the check's window, for the reader:"
library_changed "$S/check.marker" | head -n 50 | sed 's/^/      /'
quiet=0
for round in 1 2 3; do
	touch "$S/control.marker"
	sleep $((t1 - t0 + 1))
	h=$(gated_changed "$S/control.marker")
	find_ok
	echo "    round $round, no check, $((t1 - t0 + 1)) s: gated: ${h:-(none)}"
	[ -z "$h" ] || { quiet=1; echo "    GATED HIT IN A CONTROL WINDOW (round $round): $h"; }
	library_changed "$S/control.marker" | head -n 50 | sed 's/^/      /'
	touch "$S/again.marker"
	sleep 1
	DERM_RUNNER_CI=1 limit 300 /bin/bash "$S/block-check.sh" </dev/null >/dev/null 2>&1
	h=$(gated_changed "$S/again.marker")
	find_ok
	if [ -z "$h" ]; then ok "round $round: the check again changed nothing gated"; else
		bad "round $round: the check again changed these gated places: $h"
	fi
	library_changed "$S/again.marker" | head -n 50 | sed 's/^/      /'
done
if [ "$quiet" = 0 ]; then echo "    no gated place changed in any control window"; fi
[ "$rc" = 0 ] && grep -qxE 'pass check: done, [0-9]+ not read(: [a-z0-9_. ]+)?; nothing changed' "$S/check.out" && ok "the check passed" || bad "the check (exit $rc)"
grep -qx "pass inventory_unchanged: yes" "$S/check.out" && ok "the check: inventory unchanged" || bad "the check: inventory changed"
[ "$(inventory)" = "$inv_check" ] && ok "the check changed nothing (this script's inventory, before and after)" ||
	bad "the check changed the inventory"
[ -e "$LIB" ] && bad "the check made $LIB" || ok "the check made no $LIB"
REPO_TOP=$(cd "$HERE/../../.." && pwd)
cp "$S/check.out" "$REPO_TOP/block-check.txt" && chmod 0644 "$REPO_TOP/block-check.txt"
# Fix round 3 (R1): the runner's rule is sudoers.d/mac-runner, never a
# derm-* name, which derm's root copy refuses an install beside. The derm-*
# names here before the block, to compare after it.
derm_names() { for _f in /private/etc/sudoers.d/derm-*; do [ -e "$_f" ] && printf '%s\n' "${_f##*/}"; done | paste -sd' ' -; }
DERM_NAMES_BEFORE=$(derm_names)
# The rule as blocks up to fix round 2 wrote it, at their name, by a
# temporary name sudo never reads (it has a "."), then one rename.
plant_old_rule() { # <own|foreign>
	if [ "$1" = own ]; then
		{
			echo "# The Mac runner (derm G2a): root steps of $LIB/steps.list. Removed by its undo."
			echo 'Defaults:derm-runner env_reset, !setenv, secure_path="/usr/bin:/bin:/usr/sbin:/sbin"'
			sudo_rules "$LIB/steps.list"
		} >/private/etc/sudoers.d/derm-runner.ci
	else
		echo "# Not the runner block's rule: CI's stand-in for someone else's file." >/private/etc/sudoers.d/derm-runner.ci
	fi
	chown root:wheel /private/etc/sudoers.d/derm-runner.ci && chmod 0440 /private/etc/sudoers.d/derm-runner.ci &&
		visudo -cf /private/etc/sudoers.d/derm-runner.ci >/dev/null &&
		mv -f /private/etc/sudoers.d/derm-runner.ci /private/etc/sudoers.d/derm-runner
}
# Live into the log, so a run that stops shows the block's last step line.
log "the block, first run"
DERM_RUNNER_CI=1 limit 300 /bin/bash "$S/block.sh" </dev/null 2>&1 | tee "$S/block.out" | sed 's/^/    /'
rc=${PIPESTATUS[0]}
[ "$rc" = 0 ] && grep -q '^derm-runner block: done$' "$S/block.out" && ok "the block ran" || { bad "the block (exit $rc)"; exit 1; }
grep -q 'STOPPED' "$S/block.out" && bad "the block stopped" || ok "the block's read-backs all matched"
rl "after the block" On
[ -f /private/etc/sudoers.d/mac-runner ] && ok "the rule is sudoers.d/mac-runner" || bad "no sudoers.d/mac-runner"
[ "$(derm_names)" = "$DERM_NAMES_BEFORE" ] && ok "no derm-* file in sudoers.d after the block (before and after: ${DERM_NAMES_BEFORE:-none})" ||
	bad "derm-* files in sudoers.d: before ${DERM_NAMES_BEFORE:-none}, after $(derm_names)"
# The second run finds the block's own earlier rule at the old name (as on
# Tony's Mac): the new rule stays, the old one goes, and sudo still reads.
plant_old_rule own && ok "planted the block's own earlier rule at sudoers.d/derm-runner" || bad "could not plant the earlier rule"
log "the block, second run"
DERM_RUNNER_CI=1 limit 300 /bin/bash "$S/block.sh" </dev/null >"$S/block2.out" 2>&1 && ok "the block runs again" || bad "the block's second run"
grep -q '^derm-runner block: done$' "$S/block2.out" && ok "the second run ends done" || bad "the second run did not end done"
if [ ! -e /private/etc/sudoers.d/derm-runner ] && [ -f /private/etc/sudoers.d/mac-runner ] &&
	grep -qx "derm-runner block: removed the runner's earlier rule /private/etc/sudoers.d/derm-runner (/private/etc/sudoers.d/mac-runner is in its place)" "$S/block2.out"; then
	ok "the second run removed the block's own earlier rule, with mac-runner in place"
else
	bad "the second run did not swap the rules:"
	ls -l /private/etc/sudoers.d | sed 's/^/    /'
	grep 'earlier rule' "$S/block2.out" | sed 's/^/    /'
fi
# The third run finds a derm-runner file that is not the block's own: it is
# left, untouched, and said twice; then this test takes it out.
plant_old_rule foreign && ok "planted a derm-runner file that is not the block's" || bad "could not plant the foreign file"
want=$(shasum -a 256 /private/etc/sudoers.d/derm-runner | awk '{print $1}')
log "the block, third run"
DERM_RUNNER_CI=1 limit 300 /bin/bash "$S/block.sh" </dev/null >"$S/block3.out" 2>&1 && ok "the block runs a third time" || bad "the block's third run"
if grep -q '^derm-runner block: done$' "$S/block3.out" &&
	[ "$(shasum -a 256 /private/etc/sudoers.d/derm-runner | awk '{print $1}')" = "$want" ] &&
	grep -q "^derm-runner block: LEFT /private/etc/sudoers.d/derm-runner: it is not this block's own earlier rule" "$S/block3.out" &&
	grep -q '^derm-runner block: WARNING: LEFT /private/etc/sudoers.d/derm-runner' "$S/block3.out"; then
	ok "the third run left a derm-runner rule that is not its own, and said so"
else
	bad "the third run and a foreign derm-runner file:"
	grep -E 'LEFT|WARNING|STOPPED|done' "$S/block3.out" | sed 's/^/    /'
fi
rm -f /private/etc/sudoers.d/derm-runner
visudo -c >/dev/null 2>&1 && ok "visudo -c after the foreign file is out" || bad "visudo -c fails"

log "a private sshd on 2299"
/usr/sbin/sshd -D -e -p 2299 -o PidFile="$S/sshd.pid" 2>"$S/sshd.log" </dev/null &
SSHD=$!
for _ in $(seq 50); do nc -z 127.0.0.1 2299 2>/dev/null && break; sleep 0.1; done

log "(a) a listed step"
echo "== (a) a listed step"
out=$(key derm-runner@127.0.0.1 versions 2>&1)
case $out in *"mac-run: step versions as runner"*"mac-run: step versions exit 0"*) ok "versions ran" ;; *) bad "versions: $out" ;; esac

out=$(key derm-runner@127.0.0.1 macinfo 2>&1)
case $out in *"csrutil status:"*"mac-run: step macinfo exit 0"*) ok "macinfo ran as derm-runner" ;; *) bad "macinfo: $out" ;; esac
printf '%s\n' "$out" | sed 's/^/    /'

# G2a line 6 (Tony's option (a), 18 Dec): g2a-bridge through the real
# runner. CI's images run with SIP off (lane_2_e5b_research.md:103), and the
# pin here may be the placeholder, so it must refuse before any fetch, and
# install nothing; its result step has nothing to say. The tools its work
# uses are on the image.
log "g2a-bridge refuses here"
out=$(key derm-runner@127.0.0.1 g2a-bridge 2>&1)
case $out in *"g2a-bridge: refused: "*"mac-run: step g2a-bridge exit 64"*) ok "g2a-bridge refused before any fetch" ;; *) bad "g2a-bridge: $out" ;; esac
printf '%s\n' "$out" | sed 's/^/    /'
for d in /usr/local/lib/derm /private/etc/derm /private/var/lib/derm /private/var/db/derm-g2a-bridge.lock /private/var/db/derm-g2a-bridge.txt; do
	[ -e "$d" ] && bad "g2a-bridge's refusal left $d" || ok "g2a-bridge's refusal left no $d"
done
ls /private/var/root/derm-g2a-bridge.* >/dev/null 2>&1 && bad "g2a-bridge's refusal left a work folder" || ok "g2a-bridge's refusal left no work folder"
out=$(key derm-runner@127.0.0.1 g2a-bridge-result 2>&1)
case $out in *"g2a-bridge-result: no result yet"*"mac-run: step g2a-bridge-result exit 3"*) ok "g2a-bridge-result: no result yet" ;; *) bad "g2a-bridge-result: $out" ;; esac
# Option D (Tony, 22 Dec 2026): the step started by hand, from a Terminal.
# This script's own audit user is the runner's person, as Tony's is his; the
# step's open_session, taken from the installed step as it stands, must give
# its command an audit session of derm-runner's with the real calls, and
# derm's own check (root_cmd.rs person(), through `macos-uninstall`, which
# asks it before anything else and removes nothing with no registry) must
# refuse derm-runner's name here and take it there.
log "option D: the step's own audit session"
echo "== option D: the step's own audit session"
{
	echo 'AUDIT_PERL=/usr/bin/perl'
	sed -n '/^open_session() {$/,/^}$/p' "$LIB/steps/g2a-bridge"
	echo 'open_session "$@"'
} >"$S/session.sh"
ids() { sed -n "s/^$1=//p"; }
want=$(id -u derm-runner)
mine=$(id -A | ids auid) my_asid=$(id -A | ids asid)
echo "    this script: auid=$mine asid=$my_asid; derm-runner is $want"
[ -n "$mine" ] && [ "$mine" != "$want" ] && [ "$mine" -gt 0 ] && ok "this script's audit user is a person who is not derm-runner" || bad "this script's audit user is '$mine'"
out=$(limit 20 /bin/sh "$S/session.sh" /usr/bin/id -A </dev/null 2>&1)
printf '%s\n' "$out" | sed 's/^/    /'
if [ "$(printf '%s\n' "$out" | ids auid)" = "$want" ]; then ok "the step's own session: the audit user is derm-runner's"; else bad "the step's own session: $out"; fi
got=$(printf '%s\n' "$out" | ids asid)
[ -n "$got" ] && [ "$got" != "$my_asid" ] && ok "it is a new session ($got)" || bad "the session is '$got', this script's is $my_asid"
[ "$(printf '%s\n' "$out" | ids flags)" = 0x0 ] && ok "it claims no flag (no sign-in, screen or console)" || bad "the session's flags: $(printf '%s\n' "$out" | ids flags)"
[ "$(id -A | ids auid) $(id -A | ids asid)" = "$mine $my_asid" ] && ok "this script's own session is as it was" || bad "this script's session changed: $(id -A | tr '\n' ' ')"
# bridge-mac.sh starts derm as the person with sudo -u, and derm goes back to
# root through its sudo rule: the audit user must last through both.
out=$(limit 20 /bin/sh "$S/session.sh" /usr/bin/sudo -n -u derm-runner /usr/bin/id -A </dev/null 2>&1)
[ "$(printf '%s\n' "$out" | ids auid)" = "$want" ] && ok "sudo -u keeps the session's audit user" || bad "after sudo -u: $out"
# The same program as derm-runner, not root: the kernel gives it nothing.
out=$(as_runner /bin/sh -c "$(cat "$S/session.sh")" sh /usr/bin/id -A 2>&1)
case $out in
*"audit_addr: "*) [ "$(printf '%s\n' "$out" | ids auid)" = "$mine" ] && ok "a user who is not root opens no session" || bad "a user who is not root: $out" ;;
*) bad "a user who is not root: $out" ;;
esac
# What the old check (a read of TCC.db's first byte) and the step's say on this
# image, here, in the step's session, and in a launchd job of its own, whose
# program has no grant. SIP is off on these images, which may lift the wall
# itself, so the lines are for the reader; only the step's yes here is a check.
{
	echo 'TCC_DB="/Library/Application Support/com.apple.TCC/TCC.db"'
	sed -n -e '/^TM_PLIST=/p' -e "/^FDA_CHECK='\$/,/'\$/p" -e '/^full_disk() /p' "$LIB/steps/g2a-bridge"
	echo full_disk
} >"$S/fda.sh"
# The launchd job runs perl itself: the images grant /bin/bash, and so perhaps
# /bin/sh, Full Disk Access.
(. "$S/fda.sh" >/dev/null; printf '%s\n' "$FDA_CHECK" >"$S/fda.pl")
old_check() { if head -c 1 "/Library/Application Support/com.apple.TCC/TCC.db" >/dev/null 2>&1; then echo yes; else echo no; fi; }
said=$(limit 20 /bin/sh "$S/fda.sh" </dev/null 2>&1)
echo "    Full Disk Access here, the old check (head of TCC.db): $(old_check)"
echo "    Full Disk Access here, the step's check: $said"
echo "    in the step's session: $(limit 20 /bin/sh "$S/session.sh" /bin/sh "$S/fda.sh" </dev/null 2>&1)"
case $said in "fda=yes "*) ok "the step's check says yes here" ;; *) bad "the step's check here: $said" ;; esac
cat >"$S/fda.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>derm-runner-ci.fda</string>
<key>ProgramArguments</key><array><string>/usr/bin/perl</string><string>/private/tmp/derm-runner-ci/fda.pl</string>
<string>/Library/Application Support/com.apple.TCC/TCC.db</string><string>/Library/Preferences/com.apple.TimeMachine.plist</string></array>
<key>RunAtLoad</key><true/>
<key>StandardOutPath</key><string>/private/tmp/derm-runner-ci/fda.out</string>
</dict></plist>
PLIST
chmod 0644 "$S/fda.plist"
limit 20 launchctl bootstrap system "$S/fda.plist" </dev/null 2>&1 | sed 's/^/    /'
for _ in $(seq 20); do [ -s "$S/fda.out" ] && break; sleep 0.5; done
echo "    Full Disk Access of a launchd job with no grant, the step's check: $(cat "$S/fda.out" 2>/dev/null || echo "(no answer)")"
limit 20 launchctl bootout system/derm-runner-ci.fda >/dev/null 2>&1 </dev/null
# derm's person(), by a root copy of the accounts-test build made and removed
# here.
REPO_TOP=$(cd "$HERE/../../.." && pwd)
DERM=${DERM_CI_DERM:-$REPO_TOP/target/accounts-test/debug/derm}
if [ -x "$DERM" ] && [ ! -e /usr/local/lib/derm ] && [ ! -e /private/etc/derm ]; then
	DERM_COPY=1
	mkdir -m 0755 /usr/local/lib/derm /usr/local/lib/derm/bin && install -o root -g wheel -m 0755 "$DERM" /usr/local/lib/derm/bin/derm || bad "derm's root copy"
	asks="/usr/bin/env -i PATH=$PATH SUDO_USER=derm-runner /usr/local/lib/derm/bin/derm agents macos-uninstall --account cim15"
	# shellcheck disable=SC2086 # the command's words, on purpose
	out=$(limit 20 $asks </dev/null 2>&1)
	case $out in
	*"is not the audit session's user (uid $mine)"*) ok "derm's person() refuses derm-runner's name in this script's session" ;;
	*) bad "derm in this script's session: $out" ;;
	esac
	# shellcheck disable=SC2086
	out=$(limit 20 /bin/sh "$S/session.sh" $asks </dev/null 2>&1)
	# Past person(), the next thing it asks is its lock's folder, not there.
	case $out in
	*"audit session"* | *SUDO_USER*) bad "derm in the step's session: $out" ;;
	*"/private/etc/derm is not there; nothing removed"*) ok "derm's person() takes derm-runner in the step's session" ;;
	*) bad "derm in the step's session: $out" ;;
	esac
	rm -f /usr/local/lib/derm/bin/derm
	rmdir /usr/local/lib/derm/bin /usr/local/lib/derm && DERM_COPY=0 || bad "derm's root copy could not be removed"
else
	bad "no accounts-test build at $DERM, or derm's folders are there: derm's person() was not asked"
fi
# The whole step, started by hand as Tony would: a copy that takes SIP as on
# (these images have it off), keeps its lock and result here, and reads no
# token, so GitHub answers its fetch 401 and nothing is installed.
sed -e 's|^sip_on() {$|sip_on() { return 0|' -e "s|^RESULT=.*|RESULT=$S/bridge.txt|" -e "s|^LOCK=.*|LOCK=$S/bridge.lock|" \
	-e "s|^TOKEN=.*|TOKEN=$S/no-token|" -e 's|^WAIT=.*|WAIT=300|' "$LIB/steps/g2a-bridge" >"$S/by-hand"
out=$(limit 360 /bin/sh "$S/by-hand" </dev/null 2>&1)
printf '%s\n' "$out" | cut -c1-300 | sed 's/^/    /'
case $out in
*"started by hand (audit user $mine)"*"Full Disk Access in the new session: yes"*"audit user: $want (derm-runner is $want)"*"Full Disk Access: yes"*"/usr/bin/python3 as root: "*"/usr/bin/python3 as derm-runner: "*"end: FAIL (the artifact could not be fetched)"*)
	ok "the step by hand, up to its fetch: derm-runner's session, Full Disk Access there, python3 as both users, nothing installed" ;;
*) bad "the step by hand, up to its fetch" ;;
esac
for d in /usr/local/lib/derm /private/etc/derm /private/var/lib/derm "$S/bridge.lock"; do
	[ -e "$d" ] && bad "option D's checks left $d" || ok "option D's checks left no $d"
done
command -v unzip >/dev/null && ok "unzip: $(command -v unzip)" || bad "no unzip"
d=$(mktemp -d) && (cd "$d" && echo x >f && tar -cf t.tar f && mkdir o && tar -xf t.tar -C o --no-same-owner) && ok "tar takes --no-same-owner" || bad "tar --no-same-owner"
rm -rf "$d"
/usr/bin/perl -e 'use POSIX (); exit 0' && ok "perl has POSIX" || bad "perl without POSIX"

log "(b) everything else is refused"
echo "== (b) everything else is refused"
for c in "" sh "versions extra" "versions;id" "/bin/sh -c id" undo-finish "undo --finish" "g2a-bridge --finish" "g2a-bridge x"; do
	out=$(key derm-runner@127.0.0.1 "$c" 2>&1)
	case $out in *"mac-run: refused: "*) ok "refused: '$c'" ;; *) bad "not refused: '$c': $out" ;; esac
done
# -tt asks for a pty with stdin from /dev/null (key's), which is what it tests.
out=$(key -tt derm-runner@127.0.0.1 versions 2>&1)
case $out in *"PTY allocation request failed"*) ok "no pty: $(echo "$out" | grep -c 'PTY allocation request failed') refusal" ;; *) bad "a pty was given: $out" ;; esac
key -N -L 2300:127.0.0.1:22 derm-runner@127.0.0.1 >"$S/fwd.log" 2>&1 &
f=$!
sleep 2
if nc -z -w 2 127.0.0.1 2300 2>/dev/null && printf 'x' | nc -w 2 127.0.0.1 2300 | grep -q SSH; then bad "a local forward reached sshd"; else ok "local forward refused"; fi
kill "$f" 2>/dev/null
out=$(key -o ExitOnForwardFailure=yes -N -R 2301:127.0.0.1:22 derm-runner@127.0.0.1 2>&1)
case $out in *"forwarding failed"* | *"administratively prohibited"*) ok "remote forward refused" ;; *) bad "remote forward: $out" ;; esac
echo ls >"$S/sftp.batch"
out=$(limit 60 sftp -b "$S/sftp.batch" -i "$S/key" -P 2299 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
	derm-runner@127.0.0.1 </dev/null 2>&1)
case $out in *"mac-run: refused"* | *"Received message too long"* | *"Connection closed"*) ok "sftp refused" ;; *) bad "sftp: $out" ;; esac
limit 60 ssh-keygen -q -t ed25519 -N '' -f "$S/other" </dev/null &&
	out=$(limit 60 ssh -i "$S/other" -p 2299 -o BatchMode=yes -o StrictHostKeyChecking=no \
		-o UserKnownHostsFile=/dev/null derm-runner@127.0.0.1 versions </dev/null 2>&1)
case $out in *"Permission denied"*) ok "another key is refused" ;; *) bad "another key: $out" ;; esac

# From an address that is not in AllowUsers (the block's are 100.64.0.1 and,
# in CI, loopback's 127.0.0.1 and ::1): sshd refuses derm-runner before any
# key, and says so in its log (OpenSSH 10.2p1 auth.c:163-175, the same in
# Apple's OpenSSH-354.120.2). 127.0.0.2 is an alias added to lo0 here.
log "(b) from an address AllowUsers does not name"
echo "== (b) from an address AllowUsers does not name"
ALIAS=0
if limit 60 ifconfig lo0 alias 127.0.0.2 up </dev/null; then
	ALIAS=1
	out=$(key -b 127.0.0.2 derm-runner@127.0.0.1 versions 2>&1)
	case $out in *"mac-run: "*) bad "from 127.0.0.2 mac-run answered: $out" ;; *) ok "from 127.0.0.2 no step ran: $out" ;; esac
	for _ in $(seq 20); do grep -q 'from 127.0.0.2 not allowed' "$S/sshd.log" && break; sleep 0.25; done
	if grep -q "User derm-runner from 127.0.0.2 not allowed because not listed in AllowUsers" "$S/sshd.log"; then
		ok "sshd: AllowUsers refused derm-runner from 127.0.0.2"
	else
		bad "sshd did not log AllowUsers' refusal of 127.0.0.2"
		tail -n 20 "$S/sshd.log" | sed 's/^/    /'
	fi
else
	bad "could not add 127.0.0.2 to lo0"
fi

log "the floor"
echo "== the floor"
cp "$LIB/floor-gb" "$S/floor" && echo 999999 >"$LIB/floor-gb"
out=$(key derm-runner@127.0.0.1 versions 2>&1)
case $out in *"refused: "*" GB free on /Users, below the floor of 999999 GB; no step run"*) ok "below the floor no step runs" ;; *) bad "floor: $out" ;; esac
# Review R10-3: undo-x is asked while the floor is still 999999 GB.
out=$(key derm-runner@127.0.0.1 undo-x 2>&1)
cp "$S/floor" "$LIB/floor-gb"
case $out in *"below the floor"*"no step run"*) ok "below the floor only the exact undo is exempt" ;; *) bad "floor, undo-x: $out" ;; esac

log "(c) derm-runner cannot change mac-run, the list or the rules"
echo "== (c) derm-runner cannot change mac-run, the list or the rules"
for f in "$LIB/mac-run" "$LIB/steps.list" "$LIB/steps/undo" "$LIB/steps/g2a-bridge" "$LIB/floor-gb" /usr/local/etc/derm-auto/runner_keys \
	/usr/local/etc/derm-auto/g2a-bridge.pin \
	/private/etc/ssh/sshd_config.d/200-derm-runner.conf; do
	as_runner /bin/sh -c 'echo x >>"$1"' sh "$f" 2>/dev/null && bad "derm-runner appended to $f" || ok "no append: $f"
	as_runner /bin/mv -f "$f" "$f.moved" 2>/dev/null && bad "derm-runner moved $f" || ok "no move: $f"
done
as_runner /bin/test -r /private/etc/sudoers.d/mac-runner && bad "derm-runner reads the sudoers rule" || ok "the sudoers rule is not even readable"
as_runner /usr/bin/sudo -n "$LIB/steps/undo" --finish >/dev/null 2>&1 && bad "sudo ran undo with an argument" || ok "sudo: undo with an argument refused"
as_runner /usr/bin/sudo -n "$LIB/steps/g2a-bridge" --finish >/dev/null 2>&1 && bad "sudo ran g2a-bridge with an argument" || ok "sudo: g2a-bridge with an argument refused"
as_runner /usr/bin/sudo -n /bin/sh -c id >/dev/null 2>&1 && bad "sudo ran a shell" || ok "sudo: a shell refused"
as_runner /usr/bin/sudo -n "$LIB/steps/versions" >/dev/null 2>&1 && bad "sudo ran a runner step as root" || ok "sudo: a runner step refused"
n=$(sudo -l -U derm-runner | grep -c 'NOPASSWD')
# Changed with the g2a-bridge step (G2a line 6): two root steps, undo and g2a-bridge.
[ "$n" = 2 ] && ok "sudo -l: two rules" || bad "sudo -l: $n rules"

log "(e) the undo, through the runner"
echo "== (e) the undo, through the runner"
out=$(key derm-runner@127.0.0.1 undo 2>&1)
case $out in *"undo: started"*) ok "undo started" ;; *) bad "undo: $out" ;; esac
# At least the undo's own limit on deleteUser (300 s) and its other steps.
for _ in $(seq 720); do [ -f "$RESULT" ] && break; sleep 0.5; done
if [ -f "$RESULT" ]; then
	sed 's/^/    /' "$RESULT"
	grep -q '^clean: ' "$RESULT" && ok "undo: the inventory equals the one before" || bad "undo left something"
else
	bad "no undo result after 360 s"
fi
id derm-runner >/dev/null 2>&1 && bad "derm-runner is still there" || ok "derm-runner is gone"
[ -e /private/etc/sudoers.d/mac-runner ] && bad "the undo left sudoers.d/mac-runner" || ok "the undo removed sudoers.d/mac-runner"
[ -e /private/etc/sudoers.d/derm-runner ] && bad "sudoers.d/derm-runner is there after the undo" || ok "no sudoers.d/derm-runner after the undo"
now=$(limit 60 systemsetup -getremotelogin 2>&1 </dev/null)
[ "$now" = "$LOGIN_BEFORE" ] && ok "Remote Login is back as before: $now" || bad "Remote Login reads '$now', before '$LOGIN_BEFORE'"
dscl_read /Groups/com.apple.access_ssh GroupMembership | tr ' ' '\n' | grep -qx "$STANDIN" && ok "$STANDIN is back in com.apple.access_ssh" ||
	bad "$STANDIN is not back in com.apple.access_ssh"
dscl_read /Groups/com.apple.access_ssh GroupMembership | tr ' ' '\n' | grep -qx derm-runner && bad "derm-runner is still in the group" || true
now=$(nested_groups | tr '\n' ' ')
[ -z "${now% }" ] && ok "the undo left the group's nested groups as the block found them (none)" || bad "nested groups after the undo: $now"

echo "== $PASSED passed, $FAILED failed"
[ "$FAILED" = 0 ]
