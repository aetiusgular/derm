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

say "1. timers and units"
for u in derm-auto-watch.timer derm-auto-worker.timer derm-auto-mac.timer derm-auto-recover.timer derm-auto-boot.service \
	derm-auto-net.service derm-auto-egress.service derm-auto-watchdog.service derm-auto-vm.socket \
	derm-auto-agent-proxy.socket; do
	sys /usr/bin/systemctl disable --now "$u"
done
# What already runs: a helper instance, a worker, a watcher or a Mac run mid-run.
sys /usr/bin/systemctl stop 'derm-auto-vm@*.service' derm-auto-worker.service derm-auto-watch.service \
	derm-auto-mac.service 'derm-auto-agent@*.service' derm-auto-agent-proxy.service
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
if [ "$SYSTEM" = 1 ]; then
	lines incus | grep '^vm ' | while read -r _ name; do run /usr/bin/incus delete --force "$name"; done
	lines incus | grep '^volume ' | while read -r _ pool name; do run /usr/bin/incus storage volume delete "$pool" "$name"; done
	lines incus | grep '^acl ' | while read -r _ name; do
		run /usr/bin/incus network unset dermvm security.acls
		run /usr/bin/incus network acl delete "$name"
	done
	lines incus | grep '^network ' | while read -r _ name; do run /usr/bin/incus network delete "$name"; done
	lines incus | grep '^storage ' | while read -r _ name; do run /usr/bin/incus storage delete "$name"; done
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
