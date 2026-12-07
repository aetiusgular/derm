#!/bin/bash
# T4 (plans/autonomous_build_plan.md 4.1): Tony makes the test account's own
# subscription sign-ins in the test VM, once. Run on the rig, as root, in
# Tony's own terminal; a browser step per harness. No API keys (revision 9).
#
#   sudo /usr/local/lib/derm-auto/vm/signin.sh [--rotate] [--commit <full sha>] <derm branch> [claude-code] [codex] [pi]
#
# --commit builds that commit, which must be on the branch, and not its head.
# --rotate ends the stored sign-in first: the harness's own logout, which asks
# the vendor to revoke it, then a check that the vendor refuses the old one
# (old-signin.sh). A plain T4 writes over the old sign-in and leaves it valid
# at the vendor, so an old one can only be ended before that.
#
# What it does:
#   1. Restores the VM's clean snapshot and starts it without the sign-in
#      volume.
#   2. Copies derm at the branch's head into the VM (from the worker's
#      mirror, fetched as derm-auto), builds it as a user that has nothing (build.py,
#      as run-suite.sh does), installs derm, derm-daemon and
#      derm-audit-feed root-owned in /usr/local/bin, then runs its agent-user
#      install.sh: the same order as run-suite.sh, so the account derm-box gets
#      its audit rules (the installer needs a root-owned derm-audit-feed) and
#      the uid every suite run gets (a clean snapshot makes the same account
#      the same way each time). Then it stops the VM, attaches the volume and
#      starts it again.
#   3. For each harness, makes /srv/signin/<harness> owned by that uid, mode
#      0700, binds it on the account's store (/var/lib/derm/agents/box/signin/
#      <harness>, as run-suite.sh does) and runs derm's own sign-in as the
#      account's owner: `derm agents login <harness> --account box`. derm
#      opens its sign-in tunnel (a loopback proxy that admits only the
#      harness's sign-in hosts on 443) and runs the harness's own sign-in as
#      the account through it, into the store. The account's table stays as
#      it is: the account reaches nothing but loopback (crates/derm-cli/src/
#      agents/mod.rs `login`, tunnel.rs, signin.rs). derm knows claude-code
#      and codex (agents/harness.rs); Pi has no sign-in route at this derm, so
#      Pi is not signed in and its steps wait (78).
#   4. Prints each store's file names, sizes and modes, never content.
#   5. Stops the VM and restores clean. /srv/signin is a custom volume
#      attached without `dependent`, so the restore keeps it (note CI F20).
#
# Undo: sign out in each harness (tests/vm/steps/r11.sh, Tony's), then
#   sudo incus exec derm-vm -- rm -rf /srv/signin/claude-code /srv/signin/codex /srv/signin/pi
# and revoke the sessions on each vendor's account page.
set -euo pipefail
export LC_ALL=C
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 2; }
ROTATE=0
COMMIT=""
while :; do
	case "${1:-}" in
	--rotate) ROTATE=1; shift ;;
	--commit) COMMIT="${2:-}"; [[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || { echo "--commit takes a full sha" >&2; exit 2; }; shift 2 ;;
	*) break ;;
	esac
done
BRANCH="${1:?usage: signin.sh [--rotate] [--commit <sha>] <derm branch> [claude-code] [codex] [pi]}"
shift
VMDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
HARNESSES=("$@")
[ ${#HARNESSES[@]} -gt 0 ] || HARNESSES=(claude-code codex)
PERSON=tester
STORE=/var/lib/derm/agents/box/signin
CFG=/etc/derm-auto/config.json
VM="$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1])).get("vm","derm-vm"))' "$CFG")"
URL="$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1])).get("derm_url","https://github.com/aetiusgular/derm"))' "$CFG")"
MIRROR=/var/lib/derm-auto/mirror.git
[[ "$BRANCH" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]{0,100}$ && "$BRANCH" != *..* ]] || { echo "bad branch" >&2; exit 2; }
for h in "${HARNESSES[@]}"; do
	case "$h" in claude-code | codex | pi) ;; *) echo "no such harness: $h" >&2; exit 2 ;; esac
done
# No suite runs while this does: the worker's timer is stopped and its last
# run waited for, and started again on the way out. Root opens no file of
# derm-auto's (case 37; the review's finding 5).
# The watcher too: its limit probe restores the VM. A oneshot unit reads
# `activating` while it runs, so ActiveState is read (the re-review's RR-4).
incus() { /usr/bin/incus "$@"; }
WAS=""
for t in derm-auto-worker.timer derm-auto-watch.timer; do
	if /usr/bin/systemctl is-active --quiet "$t"; then
		WAS="$WAS $t"
		/usr/bin/systemctl stop "$t"
	fi
done
restart_timers() { for t in $WAS; do /usr/bin/systemctl start "$t"; done; }
trap restart_timers EXIT
busy() {
	case "$(/usr/bin/systemctl show -p ActiveState --value "$1")" in
	active | activating | deactivating | reloading) return 0 ;;
	*) return 1 ;;
	esac
}
while busy derm-auto-worker.service || busy derm-auto-watch.service; do
	echo "   waiting for the worker's or the watcher's run to end"
	sleep 15
done

# The VM with the sign-in volume, or without it; the outbound filter's class
# stays the strict one, which the build's crates are in.
volume() {
	local has=0
	grep -qx signin <<<"$(incus config device list "$VM")" && has=1
	case "$1$has" in
	on0) incus config device add "$VM" signin disk pool=derm source=signin path=/srv/signin ;;
	off1) incus config device remove "$VM" signin ;;
	esac
	has=0
	grep -qx signin <<<"$(incus config device list "$VM")" && has=1
	case "$1$has" in on1 | off0) ;; *) echo "the sign-in volume is not $1: stopped" >&2; exit 1 ;; esac
}
up() {
	incus start "$VM"
	for _ in $(seq 60); do incus exec "$VM" -- true 2>/dev/null && return 0; sleep 2; done
	echo "the VM's agent did not answer" >&2
	exit 1
}
printf 'signin\n' >/run/derm-auto-egress.class

echo "1. Restore $VM to clean and start it without the sign-in volume."
incus stop "$VM" --force 2>/dev/null || true
incus snapshot restore "$VM" clean
volume off
up

echo "2. derm at $BRANCH, built in the VM, and the account."
[ -d "$MIRROR" ] || sudo -u derm-auto git init -q --bare "$MIRROR"
sudo -u derm-auto git -C "$MIRROR" fetch -q --no-tags "$URL" "+refs/heads/$BRANCH:refs/check/$BRANCH"
# git runs as the mirror's owner, never as root on a repository another user
# can write (git refuses it anyway: "dubious ownership").
if [ -z "$COMMIT" ]; then
	COMMIT="$(sudo -u derm-auto git -C "$MIRROR" rev-parse "refs/check/$BRANCH")"
elif ! sudo -u derm-auto git -C "$MIRROR" merge-base --is-ancestor "$COMMIT" "refs/check/$BRANCH"; then
	echo "$COMMIT is not on $BRANCH" >&2
	exit 1
fi
echo "   at $COMMIT"
incus exec "$VM" -- rm -rf /root/derm-src
incus exec "$VM" -- install -d -m 0700 /root/derm-src
sudo -u derm-auto git -C "$MIRROR" archive --format=tar "$COMMIT" | incus exec "$VM" -- tar -x --no-same-owner -C /root/derm-src
echo "   building derm (cargo, a few minutes)"
incus file push "$VMDIR/build.py" "$VM/root/build.py"
incus exec "$VM" -- python3 -I /root/build.py build /root/derm-src /root/derm-bin
# As run-suite.sh: root-owned programs only root can change, before the
# installer, which needs derm-audit-feed for the account's audit rules.
incus exec "$VM" -- /bin/bash -c 'for b in derm derm-daemon derm-audit-feed; do install -m 0755 "/root/derm-bin/$b" "/usr/local/bin/$b"; done'
incus exec "$VM" -- /root/derm-src/packaging/linux/agent-user/install.sh --account box --subscription "derm VM test" --owner "$PERSON" --yes
uid="$(incus exec "$VM" -- id -u derm-box)"
echo "   derm-box is uid $uid"
PERSON_UID="$(incus exec "$VM" -- id -u "$PERSON")"
echo "   the VM again, now with the sign-in volume"
incus exec "$VM" -- sync
incus stop "$VM" --timeout 120 || incus stop "$VM" --force
volume on
up
incus exec "$VM" -- mountpoint -q /srv/signin || { echo "/srv/signin is not mounted in the VM: stopped" >&2; exit 1; }
[ "$(incus exec "$VM" -- id -u derm-box)" = "$uid" ] || { echo "derm-box changed its uid: stopped" >&2; exit 1; }
incus file push "$VMDIR/old-signin.sh" "$VM/root/old-signin.sh"

# As the owner; the sign-in tunnel's own loopback credential is not shown.
agents() {
	incus exec "$VM" -- runuser -u "$PERSON" -- env HOME="/home/$PERSON" PATH=/usr/local/bin:/usr/bin:/bin \
		XDG_RUNTIME_DIR="/run/user/$PERSON_UID" /usr/local/bin/derm agents "$@" 2>&1 | sed -E 's|//[^/@ ]*@|//|g'
}
# The old sign-in ended at the vendor, and shown to be.
end_old() {
	local h="$1" rc answer
	incus exec "$VM" -- /bin/bash /root/old-signin.sh keep "$h" || return 0
	agents logout "$h" --account box || { echo "   $h: the logout did not finish: stopped before a new sign-in" >&2; exit 1; }
	while :; do
		rc=0
		incus exec "$VM" -- /bin/bash /root/old-signin.sh check "$h" || rc=$?
		[ "$rc" != 0 ] || return 0
		echo "   $h: the old sign-in is not shown to be ended."
		case "$h" in
		claude-code)
			echo "   In a browser, signed in as the test account: claude.ai, your initials, Settings, Account, \"Log out of all"
			echo "   devices\". It ends every Claude sign-in of that account, Claude Code's too." ;;
		codex)
			echo "   OpenAI has no page that ends a Codex sign-in: Codex's own logout, run above, is the one way." ;;
		esac
		read -r -p "   Enter: check again. go: sign in anew all the same. " answer
		[ "$answer" != go ] || return 0
	done
}

for h in "${HARNESSES[@]}"; do
	echo
	if [ "$h" = pi ]; then
		echo "3. pi: no sign-in route for Pi on an account at this derm (derm agents login knows claude-code"
		echo "   and codex). Not signed in; r05 (tony) and r05r wait (78) until derm has one."
		continue
	fi
	s="/srv/signin/$h"
	echo "3. $h: store $s, through derm's sign-in tunnel"
	incus exec "$VM" -- install -d -o "$uid" -g "$uid" -m 0700 "$s"
	incus exec "$VM" -- mount --bind "$s" "$STORE/$h"
	[ "$ROTATE" = 0 ] || end_old "$h"
	# The owner at a terminal: derm refuses a sign-in without one.
	incus exec -t "$VM" -- runuser -u "$PERSON" -- env HOME="/home/$PERSON" PATH=/usr/local/bin:/usr/bin:/bin \
		XDG_RUNTIME_DIR="/run/user/$PERSON_UID" \
		/usr/local/bin/derm agents login "$h" --account box || echo "   $h: the sign-in did not finish"
	incus exec "$VM" -- umount "$STORE/$h"
	echo "4. $h: what the store holds (names, sizes, modes only)"
	incus exec "$VM" -- find "$s" -maxdepth 2 -printf '   %M %u %s %P\n'
done

echo
incus exec "$VM" -- /bin/bash /root/old-signin.sh drop
incus exec "$VM" -- sync
echo "5. Stop $VM and restore clean; /srv/signin stays."
incus stop "$VM" --force
incus snapshot restore "$VM" clean
echo "Done. The probe: sudo -u derm-auto auto-worker probe claude-code (and codex)."
