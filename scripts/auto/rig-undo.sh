#!/bin/bash
# Undoes scripts/auto/rig-setup.sh, from what it recorded in /etc/derm-auto/undo/.
#
#   sudo bash scripts/auto/rig-undo.sh --dry-run   # prints every step
#   sudo bash scripts/auto/rig-undo.sh
#
# Order: derm's timers and units off; the watchdog drop-in out and PID 1
# re-executed (it stops petting and closes the device), then the module
# unloaded; the sysctl values put back as they were; the host rules (nft
# table, DOCKER-USER, the UFW rules setup added); the VM, its volume, the ACL,
# the bridge and the pool, each only if setup made it; the files; the user
# derm-auto (its home holds the results clone and the deploy key) and the
# group; packages setup installed, last. It deletes the secrets in
# /etc/derm-auto/secrets: revoke the fire token (T6), the OpenRouter key (T8)
# and the deploy key (T3) at their sites as well.
set -uo pipefail
export LC_ALL=C

DRY=0
PREFIX=""
SYSTEM=1
for a in "$@"; do
	case "$a" in
	--dry-run) DRY=1 ;;
	--prefix=*) PREFIX="${a#--prefix=}" ;;
	--no-system) SYSTEM=0 ;;
	*) echo "unknown argument: $a" >&2; exit 2 ;;
	esac
done
LIB="$PREFIX/usr/local/lib/derm-auto"
ETC="$PREFIX/etc/derm-auto"
UNDO="$ETC/undo"
UNITS="$PREFIX/etc/systemd/system"

INCUS=/usr/bin/incus
# Tests only: a stand-in Incus under a prefix, which the rig never passes.
TEST_INCUS=0
if [ -n "$PREFIX" ] && [ -n "${DERM_AUTO_TEST_INCUS:-}" ]; then INCUS="$DERM_AUTO_TEST_INCUS"; TEST_INCUS=1; fi
ENDED_PY="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/lib/autolib/ended.py"
ENDED="$PREFIX/var/lib/derm-auto-root/ended"

say() { printf '== %s\n' "$*"; }
run() {
	printf '+ %s\n' "$*"
	[ "$DRY" = 1 ] && return 0
	"$@" || printf '  (failed, continuing: %s)\n' "$*"
}
sys() { [ "$SYSTEM" = 1 ] && run "$@" || printf '  (skipped, --no-system) %s\n' "$*"; }
lines() { [ -f "$UNDO/$1" ] && cat "$UNDO/$1"; }

if [ "$SYSTEM" = 1 ] && [ "$DRY" = 0 ]; then
	[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 2; }
fi

# The sign-in volume's sign-ins, before anything is removed (research note
# vm2_research.md section 7; reviews R2-2, R3-1, R3-4, R3-5). Deleting the
# volume leaves its sign-ins valid at the vendors, so each harness with a store
# on it needs the ENDED record `signin.sh --end` writes (root's, 0600, bound to
# the store file as it is now), or Tony's typed sentence for that harness, read
# only from the terminal: no flag, variable or pipe can give it. A refusal here
# is a plain exit, never through run (which goes on after a failure), so the
# rig is left as it was. The volume's files are where Incus keeps a custom
# volume of the default project (v6.0.5: storage/drivers/utils.go:248-254,
# project/project.go:16, :57-58).
if [ "$SYSTEM" = 1 ] || [ "$TEST_INCUS" = 1 ]; then
	vms=$(lines incus | awk '$1 == "vm" { print $2 }')
	while read -r _ pool name; do
		folder="$PREFIX/var/lib/incus/storage-pools/$pool/custom/default_$name"
		say "0. the sign-ins on volume $pool/$name, before anything is removed"
		# shellcheck disable=SC2086
		out=$(/usr/bin/python3 -I "$ENDED_PY" check "$ENDED" "$name" "$pool" "$folder" $vms)
		rc=$?
		printf '%s\n' "$out" | sed 's/^/   /'
		case $rc in
		0) continue ;;
		3) ;;
		*) echo "rig-undo: the check of $name failed (exit $rc); nothing removed" >&2; exit 1 ;;
		esac
		for h in $(printf '%s\n' "$out" | sed -n 's/^missing \([a-z-]*\):.*/\1/p'); do
			sentence="give up the old $h sign-in unproven"
			if [ "$DRY" = 1 ]; then
				echo "   would refuse unless typed at the terminal: $sentence"
				continue
			fi
			if ! { exec 3<>/dev/tty; } 2>/dev/null; then
				echo "rig-undo: $h's sign-in on $name is not shown ENDED, and there is no terminal to ask; nothing removed." >&2
				echo "  End it first: sudo /usr/local/lib/derm-auto/vm/signin.sh --end" >&2
				exit 1
			fi
			printf '%s\n' "rig-undo: $h's sign-in on $name is not shown ENDED; deleting the volume leaves it valid at the vendor." \
				"  To delete it anyway, as the old $h sign-in unproven, type it for $h:" "  $sentence" >&3
			printf '> ' >&3
			answer=""
			IFS= read -r answer <&3
			exec 3>&-
			if [ "$answer" != "$sentence" ]; then
				echo "rig-undo: not the sentence for $h; nothing removed." >&2
				exit 1
			fi
			/usr/bin/python3 -I "$ENDED_PY" unproven "$ENDED" "$name" "$h" || { echo "rig-undo: could not write $h's answer; nothing removed" >&2; exit 1; }
			echo "   $h: given up unproven, by the sentence typed at the terminal"
		done
	done < <(lines incus | grep '^volume ')
fi

say "1. timers and units"
for u in derm-auto-watch.timer derm-auto-worker.timer derm-auto-mac.timer derm-auto-recover.timer derm-auto-boot.service \
	derm-auto-net.service derm-auto-egress.service derm-auto-watchdog.service derm-auto-vm.socket \
	derm-auto-agent-proxy.socket; do
	sys /usr/bin/systemctl disable --now "$u"
done
# What already runs: a helper instance, a worker, a watcher or a Mac run mid-run.
# The units every version has stop on a line of their own; a newer unit this
# rig does not know is nothing to stop (review B-L2).
stop_known() {
	local u
	for u in "$@"; do
		if [ "$SYSTEM" = 0 ] || /usr/bin/systemctl cat "$u" >/dev/null 2>&1; then
			sys /usr/bin/systemctl stop "$u"
		else
			printf '  (not on this rig, nothing to stop) %s\n' "$u"
		fi
	done
}
sys /usr/bin/systemctl stop 'derm-auto-vm@*.service' derm-auto-worker.service derm-auto-watch.service
stop_known derm-auto-mac.service 'derm-auto-agent@*.service' derm-auto-agent-proxy.service
# And the VM itself, before the host's rules for it go (step 3).
if [ "$SYSTEM" = 1 ] && [ -x /usr/bin/incus ] && /usr/bin/incus info derm-vm >/dev/null 2>&1; then
	run /usr/bin/incus stop --force derm-vm
fi
run rm -f "$PREFIX/etc/sudoers.d/derm-auto-vm"

say "2. watchdog and sysctls"
run rm -f "$PREFIX/etc/systemd/system.conf.d/20-derm-watchdog.conf" "$PREFIX/etc/sysctl.d/90-derm-recover.conf"
sys /usr/bin/systemctl daemon-reexec
sys /usr/sbin/modprobe -r sp5100_tco
if [ -f "$UNDO/sysctl.previous" ]; then
	while IFS=' = ' read -r k v; do
		[ -n "$k" ] && sys /usr/sbin/sysctl -w "$k=$v"
	done <"$UNDO/sysctl.previous"
fi

say "3. host rules"
if [ "$SYSTEM" = 1 ]; then
	run /usr/local/lib/derm-auto/net/net-down.sh
	lines ufw | while read -r rule; do
		# shellcheck disable=SC2086
		run /usr/sbin/ufw delete $rule
	done
fi

say "4. Incus: what setup made"
if [ "$SYSTEM" = 1 ] || [ "$TEST_INCUS" = 1 ]; then
	lines incus | grep '^vm ' | while read -r _ name; do run "$INCUS" delete --force "$name"; done
	lines incus | grep '^volume ' | while read -r _ pool name; do run "$INCUS" storage volume delete "$pool" "$name"; done
	lines incus | grep '^acl ' | while read -r _ name; do
		run "$INCUS" network unset dermvm security.acls
		run "$INCUS" network acl delete "$name"
	done
	lines incus | grep '^network ' | while read -r _ name; do run "$INCUS" network delete "$name"; done
	lines incus | grep '^storage ' | while read -r _ name; do run "$INCUS" storage delete "$name"; done
fi

say "5. files"
for u in "$UNITS"/derm-auto-*; do [ -e "$u" ] && run rm -f "$u"; done
sys /usr/bin/systemctl daemon-reload
for c in auto-watch auto-worker auto-pause auto-resume auto-health auto-limits auto-labels auto-state \
	auto-tony auto-agent; do
	[ -L "$PREFIX/usr/local/bin/$c" ] && run rm -f "$PREFIX/usr/local/bin/$c"
done
run rm -rf "$LIB" "$PREFIX/var/lib/derm-auto-root" "$PREFIX/var/lib/derm-auto-pause"

say "6. user and groups"
if [ "$SYSTEM" = 1 ]; then
	lines person-groups | while read -r p; do run /usr/bin/gpasswd -d "$p" derm-auto-ctl; done
	lines users | while read -r u; do run /usr/sbin/userdel --remove "$u"; done
	lines groups | while read -r g; do run /usr/sbin/groupdel "$g"; done
fi
run rm -rf "$PREFIX/var/lib/derm-auto"

say "7. packages setup installed"
if [ "$SYSTEM" = 1 ] && [ -f "$UNDO/packages" ]; then
	# shellcheck disable=SC2046
	run /usr/bin/apt-get remove -y -q $(cat "$UNDO/packages")
fi
run rm -rf "$ETC"
# Written files reach the disk before "done": a crash seconds after an
# install left every file it wrote at 0 bytes (S0-5, 4 Dec 00:02).
run /usr/bin/sync
say "done. Revoke at their sites: the fire token (T6), the OpenRouter key (T8), the deploy key (T3), and the test account's Claude, ChatGPT and Pi sign-ins that were in the deleted signin volume (T4: sign out the sessions on each account's page)."
