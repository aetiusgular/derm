#!/bin/bash
# derm's autonomous loop on the rig: install (plans/autonomous_build_plan.md
# 4.1 T2; research-notes/CI_autonomous_setup.md). Tony reads this whole file
# and runs it as root on the rig, once:
#
#   sudo bash scripts/auto/rig-setup.sh --dry-run    # prints every step, changes nothing
#   sudo bash scripts/auto/rig-setup.sh              # host, then the VM
#   sudo bash scripts/auto/rig-setup.sh --only host  # or --only vm
#   ... --no-packages                                # no apt at all (rig-upgrade.sh): the packages must be there
#   sudo bash scripts/auto/rig-setup.sh --rebuild-vm # deletes and rebuilds the VM and its snapshots
#   sudo bash scripts/auto/rig-setup.sh --start      # T7: the watcher's and worker's timers on
#   sudo bash scripts/auto/rig-setup.sh --stop       # "auto, stop": those timers off
#
# Its undo is scripts/auto/rig-undo.sh, which reads what this script recorded
# in /etc/derm-auto/undo/. What it does, in order:
#   1. apt: incus (6.0.5 in Ubuntu 26.04), util-linux-extra (wdctl), nftables
#   2. the user derm-auto (system, no login, NOT in incus-admin) and the group
#      derm-auto-ctl (derm-auto and opone: auto-pause without root)
#   3. folders: /var/lib/derm-auto (derm-auto, 0750), /var/lib/derm-auto-pause
#      (root:derm-auto-ctl, 2770), /var/lib/derm-auto-root (root, 0755),
#      /etc/derm-auto (root, 0755), /etc/derm-auto/secrets (root:derm-auto, 0750)
#   4. root-owned copies of the scripts in /usr/local/lib/derm-auto, hashed
#   5. /etc/derm-auto/config.json; a random ntfy topic in secrets/ntfy-topic
#   6. the results repository's deploy key (for T3) and GitHub's host keys
#      from https://api.github.com/meta
#   7. Incus: a storage pool `derm` (dir), the bridge `dermvm`
#      (10.211.77.1/24, NAT, no IPv6), the ACL `derm-vm`, the volume `signin`
#   8. host rules: derm's nftables table and DOCKER-USER accepts (a unit), and
#      UFW rules for DHCP, DNS and port 8080 from dermvm
#   9. self-recovery (3.9): the watchdog drop-in, the sysctl file, the module
#      loader, the recover timer and the boot record
#  10. the units, enabled; the watcher's and worker's timers stay off until --start;
#      the agents' proxy socket on (S-10: its list, net/agent-hosts, ships with
#      no line in force)
#  11. the VM: Ubuntu 26.04 with the host's kernel, the pinned harnesses,
#      Rust 1.97.0, TZ=UTC; snapshots `clean` and `clean-prev` (derm is built
#      inside the VM at each run, from the commit under test)
#
# derm-auto reaches the VM only through the root helper auto-vm, a socket-
# activated root service with fixed verbs (derm-auto-vm.socket, step 10;
# Tony's call of 3 Dec 13:39): incus-admin would give it full control of
# Incus, which is root on this host in effect (the review's finding 3).
#
# Nothing here prints a secret. Every program is named by its absolute path.
set -euo pipefail
export LC_ALL=C

DRY=0
ONLY=all
REBUILD=0
APT=1
ACTION=install
PREFIX=""   # tests only: install files under a prefix
SYSTEM=1    # tests only: 0 skips every system command
for a in "$@"; do
	case "$a" in
	--dry-run) DRY=1 ;;
	--only) ;;
	host | vm) ONLY="$a" ;;
	--rebuild-vm) REBUILD=1 ONLY=vm ;;
	--start) ACTION=start ;;
	--stop) ACTION=stop ;;
	--prefix=*) PREFIX="${a#--prefix=}" ;;
	--no-system) SYSTEM=0 ;;
	--no-packages) APT=0 ;;
	*) echo "unknown argument: $a" >&2; exit 2 ;;
	esac
done

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
LIB="$PREFIX/usr/local/lib/derm-auto"
ETC="$PREFIX/etc/derm-auto"
VAR="$PREFIX/var/lib/derm-auto"
VARP="$PREFIX/var/lib/derm-auto-pause"
VARR="$PREFIX/var/lib/derm-auto-root"
UNITS="$PREFIX/etc/systemd/system"
UNDO="$ETC/undo"
PERSON="${DERM_AUTO_PERSON:-opone}"
VM=derm-vm
POOL=derm
NET=dermvm
HOST_KERNEL="$(uname -r)"
PINS_CLAUDE=2.1.322
PINS_CODEX=0.167.2
PINS_PI=1.6.0

say() { printf '== %s\n' "$*"; }
run() {
	printf '+ %s\n' "$*"
	[ "$DRY" = 1 ] && return 0
	"$@"
}
# A failed system command stops the setup; it is never shown as skipped (the
# review's finding 17).
sys() {
	if [ "$SYSTEM" = 1 ]; then
		run "$@"
	else
		printf '  (skipped, --no-system) %s\n' "$*"
	fi
}
# Root makes, gives away or opens nothing inside /var/lib/derm-auto: that user
# could have put a link there, and root would act on what it points at (review
# R2-1). What has to be done there is done as that user, who can harm only
# what is its own.
as_auto() {
	if [ "$SYSTEM" = 1 ]; then run /usr/sbin/runuser -u derm-auto -- "$@"; else run "$@"; fi
}
# Incus by absolute path (case 37). Tests stand it in only for a dry run, which
# acts on nothing (the review's finding 2).
INCUS=/usr/bin/incus
if [ "$DRY" = 1 ] && [ -n "${DERM_AUTO_TEST_INCUS:-}" ]; then INCUS="$DERM_AUTO_TEST_INCUS"; fi
record() { [ "$DRY" = 1 ] || printf '%s\n' "$2" >>"$UNDO/$1"; }

if [ "$SYSTEM" = 1 ] && [ "$DRY" = 0 ]; then
	[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 2; }
	. /etc/os-release
	[ "$VERSION_ID" = 26.04 ] || { echo "this is written for Ubuntu 26.04; found $VERSION_ID" >&2; exit 2; }
fi

if [ "$ACTION" != install ]; then
	for t in derm-auto-watch.timer derm-auto-worker.timer derm-auto-mac.timer; do
		if [ "$ACTION" = start ]; then sys /usr/bin/systemctl enable --now "$t"; else sys /usr/bin/systemctl disable --now "$t"; fi
	done
	if [ "$ACTION" = stop ]; then
		# One that only waits to be started again after a failure would start
		# again with its timer off (review AM-2): stop it too.
		for s in derm-auto-watch.service derm-auto-worker.service derm-auto-mac.service; do
			if [ "$(/usr/bin/systemctl show -p SubState --value "$s" 2>/dev/null)" = auto-restart ]; then
				sys /usr/bin/systemctl stop "$s"
			fi
		done
	fi
	exit 0
fi

host() {
	say "1. packages"
	[ "$DRY" = 1 ] || mkdir -p "$UNDO"
	if [ "$APT" = 0 ]; then
		echo "  left alone (--no-packages)"
	elif [ "$SYSTEM" = 1 ]; then
		for p in incus util-linux-extra nftables bubblewrap; do
			if ! /usr/bin/dpkg-query -W -f '${Status}' "$p" 2>/dev/null | grep -q "install ok installed"; then
				record packages "$p"
			fi
		done
		run /usr/bin/apt-get update -q
		run /usr/bin/apt-get install -y -q incus util-linux-extra nftables bubblewrap
	fi

	say "2. user derm-auto, group derm-auto-ctl"
	if [ "$SYSTEM" = 1 ]; then
		if ! /usr/bin/getent group derm-auto-ctl >/dev/null; then
			run /usr/sbin/groupadd --system derm-auto-ctl
			record groups derm-auto-ctl
		fi
		if ! /usr/bin/id derm-auto >/dev/null 2>&1; then
			run /usr/sbin/useradd --system --home-dir /var/lib/derm-auto --no-create-home \
				--shell /usr/sbin/nologin --user-group --groups derm-auto-ctl derm-auto
			record users derm-auto
		fi
		# An earlier install put derm-auto in incus-admin: take it out, with its
		# timers stopped and their runs ended, so no running process keeps the
		# group (the helper review's finding 6).
		if /usr/bin/id -nG derm-auto 2>/dev/null | tr ' ' '\n' | grep -qx incus-admin; then
			trap resume_worker EXIT
			pause_worker
			run /usr/bin/gpasswd -d derm-auto incus-admin
		fi
		# The sudo rule of af9cf48, if that version was ever installed.
		run rm -f "$PREFIX/etc/sudoers.d/derm-auto-vm"
		if ! /usr/bin/id -nG "$PERSON" | tr ' ' '\n' | grep -qx derm-auto-ctl; then
			run /usr/sbin/usermod -aG derm-auto-ctl "$PERSON"
			record person-groups "$PERSON"
		fi
	fi

	say "3. folders"
	run install -d -m 0755 "$LIB" "$ETC" "$VARR" "$UNDO"
	run install -d -m 0750 "$VAR"
	run install -d -m 2770 "$VARP"
	run install -d -m 0750 "$ETC/secrets"
	if [ "$SYSTEM" = 1 ]; then
		run chown derm-auto:derm-auto "$VAR"
		run chown root:derm-auto-ctl "$VARP"
		run chown root:derm-auto "$ETC/secrets"
	fi
	as_auto /usr/bin/mkdir -p -m 0700 "$VAR/tasks" # auto-agent's task folders, one each

	# The copies and units below replace what a running worker, watcher or
	# helper uses: both timers stop and a run in progress ends first (S0-5,
	# 3 Dec 18:48), and they start again after step 10.
	trap resume_worker EXIT
	pause_worker
	say "4. root-owned copies, hashed"
	run rm -rf "$LIB/bin" "$LIB/lib" "$LIB/net" "$LIB/vm"
	run install -d -m 0755 "$LIB/bin" "$LIB/lib/autolib" "$LIB/net" "$LIB/vm"
	for f in "$SRC"/scripts/auto/bin/auto-*; do run install -m 0755 "$f" "$LIB/bin/"; done
	for f in "$SRC"/scripts/auto/lib/autolib/*.py; do run install -m 0644 "$f" "$LIB/lib/autolib/"; done
	run install -m 0644 "$SRC/scripts/auto/net/derm_auto.nft" "$SRC/scripts/auto/net/derm_egress.nft" \
		"$SRC/scripts/auto/net/egress-hosts" "$SRC/scripts/auto/net/agent-hosts" "$LIB/net/"
	run install -m 0755 "$SRC/scripts/auto/net/net-up.sh" "$SRC/scripts/auto/net/net-down.sh" "$LIB/net/"
	for f in "$SRC"/tests/vm/*; do
		case "$f" in *.sh) m=0755 ;; *) m=0644 ;; esac
		[ -f "$f" ] && run install -m "$m" "$f" "$LIB/vm/"
	done
	if [ "$DRY" = 0 ]; then
		(cd "$LIB" && find . -type f -print0 | sort -z | xargs -0 sha256sum) >"$ETC/install.sha256"
		git -C "$SRC" rev-parse HEAD >"$ETC/install.commit" 2>/dev/null || true
	fi
	# derm-auto reaches the VM through the root helper's socket
	# (derm-auto-vm.socket, step 10); its incus client state is root's.
	run install -d -m 0700 "$VARR/incus"

	run install -d -m 0755 "$PREFIX/usr/local/bin"
	for c in auto-watch auto-worker auto-pause auto-resume auto-health auto-limits auto-labels auto-state \
		auto-tony auto-agent; do
		run ln -sfn "/usr/local/lib/derm-auto/bin/$c" "$PREFIX/usr/local/bin/$c"
	done

	say "5. config and derm's ntfy topic"
	if [ "$DRY" = 0 ] && [ ! -e "$ETC/config.json" ]; then
		cat >"$ETC/config.json" <<-JSON
		{
		 "root": "/var/lib/derm-auto",
		 "root_state": "/var/lib/derm-auto-root",
		 "pause_dir": "/var/lib/derm-auto-pause",
		 "results": "/var/lib/derm-auto/results",
		 "results_remote": "git@github.com:aetiusgular/derm-vm-results.git",
		 "secrets": "/etc/derm-auto/secrets",
		 "trigger_id": "",
		 "vm": "$VM",
		 "vm_kernel_file": "/etc/derm-auto/vm-kernel",
		 "suite_dir": "/usr/local/lib/derm-auto/vm",
		 "bins": {"incus": "$INCUS", "tailscale": "/usr/bin/tailscale", "nvidia-smi": "/usr/bin/nvidia-smi",
		          "nmcli": "/usr/bin/nmcli", "systemctl": "/usr/bin/systemctl", "journalctl": "/usr/bin/journalctl",
		          "loginctl": "/usr/bin/loginctl"}
		}
		JSON
		chmod 0644 "$ETC/config.json"
	fi
	if [ "$DRY" = 0 ] && [ ! -e "$ETC/secrets/ntfy-topic" ]; then
		# 32 random bytes as 43 URL-safe characters: ntfy.sh has no token on
		# its free tier, so the name is the secret (note CI F13, F14).
		printf 'derm-%s\n' "$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')" >"$ETC/secrets/ntfy-topic"
		chmod 0640 "$ETC/secrets/ntfy-topic"
		[ "$SYSTEM" = 1 ] && chown root:derm-auto "$ETC/secrets/ntfy-topic"
		echo "  derm's ntfy topic written to /etc/derm-auto/secrets/ntfy-topic (not printed; T9 reads it)"
	fi

	# The VM's outbound filter starts in log-only mode: it blocks nothing until
	# Tony has read what it would block (sudo net-up.sh on; C40).
	if [ "$DRY" = 0 ] && [ ! -e "$ETC/egress-mode" ]; then
		echo log >"$ETC/egress-mode"
		chmod 0644 "$ETC/egress-mode"
	fi

	say "6. deploy key for derm-vm-results (T3) and GitHub's host keys"
	if [ "$SYSTEM" = 1 ]; then
		as_auto /usr/bin/mkdir -p -m 0700 "$VAR/.ssh"
		if [ "$DRY" = 0 ] && ! as_auto /usr/bin/test -e "$VAR/.ssh/derm-vm-results" >/dev/null; then
			as_auto /usr/bin/ssh-keygen -q -t ed25519 -N '' \
				-C "derm-vm-results worker on $(hostname)" -f "$VAR/.ssh/derm-vm-results"
		fi
		if [ "$DRY" = 0 ]; then
			/usr/bin/curl -fsS https://api.github.com/meta | /usr/bin/python3 -I -c \
				'import json,sys; [print("github.com " + k) for k in json.load(sys.stdin)["ssh_keys"]]' \
				>"$ETC/known_hosts.new"
			# Whole or not at all: a fetch that fails leaves the old one.
			as_auto /bin/sh -c 'umask 022; cat >"$1.new" && mv -fT "$1.new" "$1"' sh "$VAR/.ssh/known_hosts" <"$ETC/known_hosts.new" >/dev/null
			rm -f "$ETC/known_hosts.new"
			echo "  T3: add this public key to aetiusgular/derm-vm-results as a deploy key with write access:"
			as_auto /usr/bin/sed 's/^/    /' "$VAR/.ssh/derm-vm-results.pub"
		fi
	fi

	say "7. Incus: pool, bridge, ACL, sign-in volume"
	if [ "$SYSTEM" = 1 ]; then
		if ! "$INCUS" storage show "$POOL" >/dev/null 2>&1; then
			run "$INCUS" storage create "$POOL" dir
			record incus "storage $POOL"
		fi
		if ! "$INCUS" network show "$NET" >/dev/null 2>&1; then
			run "$INCUS" network create "$NET" ipv4.address=10.211.77.1/24 ipv4.nat=true ipv6.address=none
			record incus "network $NET"
		fi
		if ! "$INCUS" network acl show derm-vm >/dev/null 2>&1; then
			run "$INCUS" network acl create derm-vm
			record incus "acl derm-vm"
			run "$INCUS" network acl rule add derm-vm egress action=allow protocol=tcp \
				destination=10.211.77.1/32 destination_port=8080
			run "$INCUS" network acl rule add derm-vm egress action=allow protocol=udp \
				destination=10.211.77.1/32 destination_port=53
			run "$INCUS" network acl rule add derm-vm egress action=allow protocol=tcp \
				destination=10.211.77.1/32 destination_port=53
			# Incus checks drop, then reject, then allow, so a reject of 10.0.0.0/8
			# would beat the allow of llama-swap's port above (Incus docs, network
			# ACLs, "rule evaluation order"; the review's finding 9). The reject
			# names 10.0.0.0/8 without the bridge's own 10.211.77.0/24, in CIDR
			# blocks (the re-review's RR-7), as a second layer under derm's
			# nftables table (net/derm_auto.nft), which drops the LAN, the tailnet
			# and the host's other services ahead of every other table.
			run "$INCUS" network set "$NET" security.acls=derm-vm \
				security.acls.default.egress.action=allow security.acls.default.ingress.action=drop
		fi
		# The reject is added whenever it is missing, so an ACL made by an
		# earlier run gets it too (the second re-review's R3-9).
		if ! "$INCUS" network acl show derm-vm 2>/dev/null | grep -q "action: reject"; then
			run "$INCUS" network acl rule add derm-vm egress action=reject \
				destination=10.0.0.0/9,10.128.0.0/10,10.192.0.0/12,10.208.0.0/15,10.210.0.0/16,10.211.0.0/18,10.211.64.0/21,10.211.72.0/22,10.211.76.0/24,10.211.78.0/23,10.211.80.0/20,10.211.96.0/19,10.211.128.0/17,10.212.0.0/14,10.216.0.0/13,10.224.0.0/11,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,169.254.0.0/16
		fi
		if ! "$INCUS" storage volume show "$POOL" signin >/dev/null 2>&1; then
			run "$INCUS" storage volume create "$POOL" signin size=1GiB
			record incus "volume $POOL signin"
		fi
	fi

	say "8. host rules for the VM's bridge"
	run install -d -m 0755 "$UNITS"
	run install -m 0644 "$SRC/scripts/auto/units/derm-auto-net.service" "$UNITS/"
	if [ "$SYSTEM" = 1 ] && /usr/sbin/ufw status | grep -q "Status: active"; then
		out_if="$(/usr/sbin/ip route show default | awk '{for(i=1;i<NF;i++) if($i=="dev") {print $(i+1); exit}}')"
		for rule in "allow in on $NET to any port 67 proto udp" \
			"allow in on $NET to 10.211.77.1 port 53" \
			"allow in on $NET to 10.211.77.1 port 8080 proto tcp" \
			"allow in on $NET to 10.211.77.1 port 1053" \
			"allow in on $NET to 10.211.77.1 port 1054 proto tcp" \
			"allow in on $NET to 10.211.77.1 port 1443 proto tcp" \
			"route allow in on $NET out on $out_if"; do
			# Recorded for the undo only when ufw added it: a rule Tony already had
			# stays his (the review's finding 20).
			if [ "$DRY" = 1 ]; then
				printf '+ /usr/sbin/ufw %s\n' "$rule"
				continue
			fi
			# shellcheck disable=SC2086
			out="$(/usr/sbin/ufw $rule 2>&1)" || { echo "$out"; exit 1; }
			echo "  $out"
			case "$out" in *"Rule added"* | *"Rules updated"*) record ufw "$rule" ;; esac
		done
	fi

	say "9. self-recovery (3.9)"
	PREV="$UNDO/sysctl.previous"
	if [ "$SYSTEM" = 1 ] && [ "$DRY" = 0 ] && [ ! -e "$PREV" ]; then
		for k in kernel.panic kernel.panic_on_oops kernel.softlockup_panic kernel.hardlockup_panic \
			kernel.hung_task_timeout_secs kernel.hung_task_panic; do
			printf '%s = %s\n' "$k" "$(/usr/sbin/sysctl -n "$k")" >>"$PREV"
		done
	fi
	run install -d -m 0755 "$PREFIX/etc/systemd/system.conf.d" "$PREFIX/etc/sysctl.d"
	run install -m 0644 "$SRC/scripts/auto/conf/20-derm-watchdog.conf" "$PREFIX/etc/systemd/system.conf.d/"
	run install -m 0644 "$SRC/scripts/auto/conf/90-derm-recover.conf" "$PREFIX/etc/sysctl.d/"
	sys /usr/sbin/sysctl -p /etc/sysctl.d/90-derm-recover.conf

	say "10. units"
	for u in "$SRC"/scripts/auto/units/*; do run install -m 0644 "$u" "$UNITS/"; done
	sys /usr/bin/systemctl daemon-reload
	sys /usr/bin/systemctl enable --now derm-auto-net.service derm-auto-watchdog.service
	# Both again, for this install's rules and filter: a oneshot that is already
	# up is not run again by --now.
	sys /usr/bin/systemctl enable derm-auto-egress.service
	sys /usr/bin/systemctl restart derm-auto-egress.service derm-auto-net.service
	sys /usr/bin/systemctl enable derm-auto-boot.service
	sys /usr/bin/systemctl enable --now derm-auto-recover.timer
	# The root helper: one root instance per connection, group derm-auto only.
	sys /usr/bin/systemctl enable --now derm-auto-vm.socket
	# The agents' proxy (S-10): its socket on; the service starts at the first
	# connection, and again here so it reads this install's list.
	sys /usr/bin/systemctl enable --now derm-auto-agent-proxy.socket
	sys /usr/bin/systemctl try-restart derm-auto-agent-proxy.service
	# PID 1 reads [Manager] settings when it re-executes (systemd-system.conf(5)).
	sys /usr/bin/systemctl daemon-reexec
	if [ "$SYSTEM" = 1 ] && [ "$DRY" = 0 ]; then
		echo "  the chipset watchdog, as the driver saw it:"
		/usr/bin/journalctl -k -b --no-pager -o cat | grep -i sp5100 | tail -5 | sed 's/^/    /' || true
		/usr/bin/wdctl 2>&1 | sed 's/^/    /' || echo "    no watchdog device: layer 1 is absent (see the lines above)"
	fi
	resume_worker
}

# The worker's timer is stopped while the VM changes, and its last run waited
# for, so no suite runs during a rebuild (the review's finding 2). No lock file
# of derm-auto's is opened as root (case 37).
# The worker and the watcher (whose limit probe restores the VM) are both
# stopped. A oneshot unit reads `activating` while it runs, which
# `is-active` does not count, so ActiveState is read (systemd.service(5); the
# re-review's RR-4).
TIMERS_WAS=""
unit_busy() {
	# A unit waiting to be started again after a failure (Restart=on-failure,
	# SubState auto-restart) runs nothing (S0-5, 4 Dec 00:26: a crash loop
	# held --only host forever).
	[ "$(/usr/bin/systemctl show -p SubState --value "$1" 2>/dev/null)" = auto-restart ] && return 1
	case "$(/usr/bin/systemctl show -p ActiveState --value "$1" 2>/dev/null)" in
	active | activating | deactivating | reloading) return 0 ;;
	*) return 1 ;;
	esac
}
pause_worker() {
	[ "$SYSTEM" = 1 ] || return 0
	for t in derm-auto-worker.timer derm-auto-watch.timer derm-auto-mac.timer; do
		if /usr/bin/systemctl is-active --quiet "$t" 2>/dev/null; then
			run /usr/bin/systemctl stop "$t"
			TIMERS_WAS="$TIMERS_WAS $t"
		fi
	done
	local s
	for s in derm-auto-worker.service derm-auto-watch.service derm-auto-mac.service; do
		# One waiting to restart would start again mid-copy: stop it.
		if [ "$(/usr/bin/systemctl show -p SubState --value "$s" 2>/dev/null)" = auto-restart ]; then
			run /usr/bin/systemctl stop "$s"
		fi
	done
	if [ "$DRY" = 0 ] && { unit_busy derm-auto-worker.service || unit_busy derm-auto-watch.service ||
		unit_busy derm-auto-mac.service || agents_busy; }; then
		echo "  waiting for the worker's, the watcher's, the Mac runner's or an agent's run to end (a suite can take hours)"
		while unit_busy derm-auto-worker.service || unit_busy derm-auto-watch.service ||
			unit_busy derm-auto-mac.service || agents_busy; do sleep 10; done
	fi
}
# An agent running in derm-auto-agent@.service (S-10): its files are copied
# from under it too.
agents_busy() {
	[ -n "$(/usr/bin/systemctl list-units --plain --no-legend --state=active,activating,deactivating \
		'derm-auto-agent@*.service' 2>/dev/null)" ]
}
resume_worker() {
	local t
	for t in $TIMERS_WAS; do run /usr/bin/systemctl start "$t"; done
	TIMERS_WAS=""
	return 0
}

vm() {
	say "11. the test VM ($VM)"
	[ "$SYSTEM" = 1 ] || { [ "$DRY" = 1 ] && [ -n "${DERM_AUTO_TEST_INCUS:-}" ]; } || { echo "  (skipped, --no-system)"; return 0; }
	BUILT=0
	# The trap first, so a stop that fails or a Ctrl-C in the wait still
	# starts the timers again (the second re-review's R3-8).
	trap resume_worker EXIT
	pause_worker
	# A VM left half-built (provisioning failed) has no `clean`: stop here
	# rather than report done (the re-review's RR-5).
	if [ "$REBUILD" = 0 ] && "$INCUS" info "$VM" >/dev/null 2>&1 &&
		! "$INCUS" snapshot show "$VM" clean >/dev/null 2>&1; then
		echo "  $VM exists without its clean snapshot (half-built): run rig-setup.sh --rebuild-vm" >&2
		echo "  the worker's and watcher's timers stay stopped until then" >&2
		TIMERS_WAS=""
		exit 1
	fi
	if [ "$REBUILD" = 1 ] && "$INCUS" info "$VM" >/dev/null 2>&1; then
		run "$INCUS" delete --force "$VM"
	fi
	if [ "$REBUILD" = 1 ] || ! "$INCUS" info "$VM" >/dev/null 2>&1; then
		BUILT=1
		run "$INCUS" init images:ubuntu/26.04 "$VM" --vm --storage "$POOL" --network "$NET" \
			-c limits.cpu=8 -c limits.memory=16GiB -c boot.autostart=true \
			-d root,size=40GiB
		grep -qx "vm $VM" "$UNDO/incus" 2>/dev/null || record incus "vm $VM"
		# Provisioned without the sign-in volume, so with the wider list of
		# hosts (net/egress-hosts, no-signin).
		[ "$DRY" = 1 ] || echo no-signin >/run/derm-auto-egress.class
		run "$INCUS" start "$VM"
		[ "$DRY" = 1 ] || for _ in $(seq 90); do "$INCUS" exec "$VM" -- true 2>/dev/null && break; sleep 2; done
		run "$INCUS" file push "$SRC/tests/vm/provision.sh" "$VM/root/provision.sh"
		run "$INCUS" exec "$VM" --env "HOST_KERNEL=$HOST_KERNEL" --env "PIN_CLAUDE=$PINS_CLAUDE" \
			--env "PIN_CODEX=$PINS_CODEX" --env "PIN_PI=$PINS_PI" -- /bin/bash /root/provision.sh
		run "$INCUS" restart "$VM"
		[ "$DRY" = 1 ] || for _ in $(seq 90); do "$INCUS" exec "$VM" -- true 2>/dev/null && break; sleep 2; done
		run "$INCUS" exec "$VM" -- /bin/bash -c 'test "$(uname -r)" = "'"$HOST_KERNEL"'"'
		# The kernel the VM now runs, for auto-health's check against the rig's
		# own (Tony, 3 Dec 16:15): a rig kernel update holds kernel steps and
		# alerts once until --rebuild-vm.
		if [ "$DRY" = 1 ]; then
			printf '+ record %s in %s\n' "$HOST_KERNEL" "$ETC/vm-kernel"
		else
			printf '%s\n' "$HOST_KERNEL" >"$ETC/vm-kernel"
			chmod 0644 "$ETC/vm-kernel"
		fi
		run "$INCUS" stop "$VM"
		run "$INCUS" config device add "$VM" signin disk pool="$POOL" source=signin path=/srv/signin
	fi
	# Snapshots only of a VM built in this run (the review's finding 2): a
	# re-run never turns a VM a suite left dirty into `clean`, and a dry run
	# changes nothing.
	if [ "$BUILT" = 1 ]; then
		run "$INCUS" snapshot create "$VM" clean
		run "$INCUS" snapshot create "$VM" clean-prev
	else
		echo "  $VM exists: its snapshots are left as they are (--rebuild-vm builds it again)"
	fi
	resume_worker
}

case "$ONLY" in
all) host; vm ;;
host) host ;;
vm) vm ;;
esac
# Written files reach the disk before "done": a crash seconds after an
# install left every file it wrote at 0 bytes (S0-5, 4 Dec 00:02).
run /usr/bin/sync
say "done. Undo: sudo bash $SRC/scripts/auto/rig-undo.sh"
