#!/bin/bash
# Probe for P4A-R1-T (plans/parallel/auto_A2B_p5c.md): on a throwaway
# macos-26 runner, what process lineage does Endpoint Security (eslogger)
# show for `sudo -n -- <command>` started by an unprivileged parent, as
# `derm run` starts an agent-account chat? The collector's tree
# (macos/activity-collector/src/tree.rs) adds a child only from a `fork` it
# ingests after the parent is registered, so what decides attribution is
# which pid forks the command (sudo itself, or a pty monitor sudo forked)
# and how soon after sudo's exec that fork comes, against eslogger's
# delivery delay.
#
#   sudo DERM_PROBE=1 /bin/bash scripts/auto/ci/probe-sudo-lineage.sh
#
# A probe: it exits 0 whatever it finds, and prints eslogger's refusal (no
# Full Disk Access, not root) instead of failing. It makes one throwaway
# account and removes it at the end (a trap). Never run it on a person's
# Mac. Written for /bin/bash 3.2. Prints no environment and no argv.
set -u
export LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin
[ "${DERM_PROBE:-}" = 1 ] || { echo "set DERM_PROBE=1: this probe changes the system" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "probe: not root, nothing run"; exit 0; }
[ "$(uname -s)" = Darwin ] || { echo "probe: macOS only, nothing run"; exit 0; }

P=derm-probe PU=621
W=/private/tmp/derm-probe
RU="${SUDO_USER:-}"
ESPID="" ES2=""
HERE="$(cd "$(dirname "$0")" && pwd)"

cleanup() {
	set +e
	echo "== clean up"
	[ -n "$ES2" ] && kill -TERM "$ES2" >/dev/null 2>&1
	if [ -n "$ESPID" ]; then
		pkill -TERM -P "$ESPID" >/dev/null 2>&1
		kill -TERM "$ESPID" >/dev/null 2>&1
	fi
	id "$P" >/dev/null 2>&1 && sysadminctl -deleteUser "$P" >/dev/null 2>&1
	id "$P" >/dev/null 2>&1 && echo "  LEFT: $P"
	rm -rf "$W"
	[ -e "$W" ] && echo "  LEFT: $W"
}
trap cleanup EXIT

[ -n "$RU" ] && [ "$RU" != root ] || { echo "probe: run through sudo from the runner's user; nothing run"; exit 0; }
id "$P" >/dev/null 2>&1 && { echo "probe: $P exists; nothing run"; exit 0; }

echo "== system"
sw_vers
ls -l /usr/bin/sudo /usr/bin/eslogger 2>&1
sudo -V 2>&1 | head -3
echo "-- sudo -V (as root), pty lines:"
sudo -V 2>&1 | grep -i -E "pty|pseudo" | head -10
echo "-- use_pty in /etc/sudoers and sudoers.d:"
grep -h -n -i "use_pty" /private/etc/sudoers /private/etc/sudoers.d/* 2>/dev/null || echo "  (none)"
echo "-- runner user: $RU uid $(id -u "$RU"); this shell's session: $(ps -o sess= -p $$ 2>/dev/null)"
echo "-- man eslogger (lines on muting, sessions, Full Disk Access, drops):"
man eslogger 2>/dev/null | col -b | grep -n -i -E "mute|session|full disk|tcc|drop|seq_num|own|itself|suppress" | head -40 | sed 's/^/  /'
echo "-- man eslogger, whole page:"
man eslogger 2>/dev/null | col -b | sed 's/^/  | /' | head -200

install -d -o root -g wheel -m 0755 "$W"
sysadminctl -addUser "$P" -UID "$PU" -password "$(openssl rand -hex 16)" -home "/Users/$P" -shell /usr/bin/false >/dev/null 2>&1
id "$P" >/dev/null 2>&1 && echo "-- account $P uid $(id -u "$P")" || echo "-- account $P not made; the account cases will be refused"

echo "== eslogger fork exec exit (as root), each line stamped when read"
# perl reads eslogger and stamps each line with the wall time it was read,
# so the delay between an event's own time and its delivery shows.
# Runs 2 and 3 (f545e42, 06ffac8) saw no event from any process in the
# job's own session (the no-pty cases, their parent shells) while the pty
# cases, which `script` puts in a new session, showed; global_seq_num had
# gaps just there. So eslogger starts here in a session of its own (perl
# forks, the child calls setsid and execs eslogger), as the collector's
# eslogger runs under launchd, outside any person's session. The man page
# is printed below, for what it says.
/usr/bin/perl -MTime::HiRes=time -MPOSIX=setsid -e '
	$| = 1;
	my $pid = open(my $es, "-|") // die "fork: $!\n";
	if ($pid == 0) { setsid() or die "setsid: $!\n"; exec("/usr/bin/eslogger", "fork", "exec", "exit") or die "exec: $!\n"; }
	while (<$es>) { printf "%.6f %s", time, $_ }
	close $es; print STDERR "eslogger ended: $?\n";
' >"$W/es.ts" 2>"$W/es.err" &
ESPID=$!
# A second client straight into a file, in the job's session as runs 2
# and 3 had it, as the cross-check of the session reading.
/usr/bin/eslogger fork exec exit >"$W/es.raw" 2>"$W/es2.err" &
ES2=$!
sleep 3
if ! kill -0 "$ESPID" 2>/dev/null; then
	echo "PROBE: eslogger did not stay up. Its stderr:"
	sed 's/^/  /' "$W/es.err" | head -20
	exit 0
fi
if [ ! -s "$W/es.ts" ]; then
	echo "PROBE: eslogger running but no event in 3 s. stderr so far:"
	sed 's/^/  /' "$W/es.err" | head -20
fi

# One case: the runner's user (the person) starts a shell that prints its
# pid, then starts the command, as `derm run` spawns `sudo` (fork, exec).
: >"$W/cases"
run_case() {
	local name="$1"
	shift
	local out start
	start="$(/usr/bin/perl -MTime::HiRes=time -e 'printf "%.3f", time')"
	echo "  [$name] start $start"
	out="$(sudo -n -u "$RU" /usr/bin/perl -e 'alarm 20; exec @ARGV' /bin/bash -c 'echo "PARENT $$"; "$@" </dev/null >/dev/null 2>&1; echo "RC $?"' bash "$@" 2>&1)"
	echo "  [$name] $(echo "$out" | tr '\n' ' ')"
	local parent
	parent="$(echo "$out" | sed -n 's/^PARENT \([0-9][0-9]*\)$/\1/p' | head -1)"
	[ -n "$parent" ] && echo "$name $parent $start" >>"$W/cases"
	sleep 0.5
}

echo "== cases"
for i in 1 2 3; do
	run_case "nopty-root-$i" /usr/bin/sudo -n -- /bin/sleep 0.3
	run_case "nopty-account-$i" /usr/bin/sudo -n -u "$P" -- /bin/sleep 0.3
	run_case "pty-root-$i" /usr/bin/script -q /dev/null /usr/bin/sudo -n -- /bin/sleep 0.3
	run_case "pty-account-$i" /usr/bin/script -q /dev/null /usr/bin/sudo -n -u "$P" -- /bin/sleep 0.3
done
echo "-- cases ended at $(/usr/bin/perl -MTime::HiRes=time -e 'printf "%.3f", time')"
# Run 1 (74a425c) read 387 lines and none of the cases': eslogger's stdout
# into a pipe may be held in a buffer that SIGTERM throws away. So: some
# filler activity to push it, then SIGINT, then wait up to 10 s.
for i in $(seq 1 400); do /usr/bin/true; done
sleep 3
pkill -INT -P "$ESPID" >/dev/null 2>&1
n=0
while kill -0 "$ESPID" 2>/dev/null && [ "$n" -lt 20 ]; do sleep 0.5; n=$((n + 1)); done
kill -TERM "$ESPID" >/dev/null 2>&1
wait "$ESPID" 2>/dev/null
ESPID=""
kill -INT "$ES2" >/dev/null 2>&1
sleep 2
kill -TERM "$ES2" >/dev/null 2>&1
wait "$ES2" 2>/dev/null
echo "-- second client (file): $(wc -l <"$W/es.raw" | tr -d ' ') lines; sudo execs: $(grep -c '"path":"/usr/bin/sudo"' "$W/es.raw"); /usr/bin/true lines: $(grep -c '/usr/bin/true' "$W/es.raw"); stderr: $(tail -2 "$W/es2.err" | tr '\n' ' ')"
echo "-- eslogger stderr (last lines):"
tail -5 "$W/es.err" | sed 's/^/  /'
echo "-- lines read: $(wc -l <"$W/es.ts" | tr -d ' ')"

echo "== lineage"
if [ -x /usr/bin/python3 ] && /usr/bin/python3 -c 'import json' >/dev/null 2>&1; then
	/usr/bin/perl -e 'alarm 120; exec @ARGV' /usr/bin/python3 -I "$HERE/probe-sudo-lineage.py" "$W/es.ts" "$W/cases" || echo "PROBE: analysis failed ($?)"
else
	echo "PROBE: no python3 on the runner; no analysis (raw lines carry argv, so they are not printed)"
fi
exit 0
