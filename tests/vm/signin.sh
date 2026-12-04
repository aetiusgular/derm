#!/bin/bash
# T4 (plans/autonomous_build_plan.md 4.1): Tony makes the test account's own
# subscription sign-ins in the test VM, once. Run on the rig, as root, in
# Tony's own terminal; a browser step per harness. No API keys (revision 9).
#
#   sudo /usr/local/lib/derm-auto/vm/signin.sh <derm branch> [claude-code] [codex] [pi]
#
# What it does:
#   1. Restores the VM's clean snapshot and starts it.
#   2. Copies derm at the branch's head into the VM (from the worker's
#      mirror, fetched as derm-auto), builds it, installs derm, derm-daemon and
#      derm-audit-feed root-owned in /usr/local/bin, then runs its agent-user
#      install.sh: the same order as run-suite.sh, so the account derm-box gets
#      its audit rules (the installer needs a root-owned derm-audit-feed) and
#      the uid every suite run gets (a clean snapshot makes the same account
#      the same way each time).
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
BRANCH="${1:?usage: signin.sh <derm branch> [claude-code] [codex] [pi]}"
shift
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

echo "1. Restore $VM to clean and start it."
incus stop "$VM" --force 2>/dev/null || true
incus snapshot restore "$VM" clean
incus start "$VM"
for _ in $(seq 60); do incus exec "$VM" -- true 2>/dev/null && break; sleep 2; done

echo "2. derm at $BRANCH, built in the VM, and the account."
[ -d "$MIRROR" ] || sudo -u derm-auto git init -q --bare "$MIRROR"
sudo -u derm-auto git -C "$MIRROR" fetch -q --no-tags "$URL" "+refs/heads/$BRANCH:refs/check/$BRANCH"
# git runs as the mirror's owner, never as root on a repository another user
# can write (git refuses it anyway: "dubious ownership").
echo "   at $(sudo -u derm-auto git -C "$MIRROR" rev-parse "refs/check/$BRANCH")"
incus exec "$VM" -- rm -rf /root/derm-src
incus exec "$VM" -- install -d -m 0700 /root/derm-src
sudo -u derm-auto git -C "$MIRROR" archive --format=tar "refs/check/$BRANCH" | incus exec "$VM" -- tar -x --no-same-owner -C /root/derm-src
echo "   building derm (cargo, a few minutes)"
incus exec "$VM" -- /bin/bash -c 'cd /root/derm-src && cargo build --locked -q -p derm-cli -p derm-daemon -p derm-audit-linux'
# As run-suite.sh: root-owned programs only root can change, before the
# installer, which needs derm-audit-feed for the account's audit rules.
incus exec "$VM" -- /bin/bash -c 'for b in derm derm-daemon derm-audit-feed; do install -m 0755 "/root/derm-src/target/debug/$b" "/usr/local/bin/$b"; done'
incus exec "$VM" -- /root/derm-src/packaging/linux/agent-user/install.sh --account box --subscription "derm VM test" --owner "$PERSON" --yes
uid="$(incus exec "$VM" -- id -u derm-box)"
echo "   derm-box is uid $uid"
PERSON_UID="$(incus exec "$VM" -- id -u "$PERSON")"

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
	# The owner at a terminal: derm refuses a sign-in without one.
	incus exec -t "$VM" -- runuser -u "$PERSON" -- env HOME="/home/$PERSON" PATH=/usr/local/bin:/usr/bin:/bin \
		XDG_RUNTIME_DIR="/run/user/$PERSON_UID" \
		/usr/local/bin/derm agents login "$h" --account box || echo "   $h: the sign-in did not finish"
	incus exec "$VM" -- umount "$STORE/$h"
	echo "4. $h: what the store holds (names, sizes, modes only)"
	incus exec "$VM" -- find "$s" -maxdepth 2 -printf '   %M %u %s %P\n'
done

echo
echo "5. Stop $VM and restore clean; /srv/signin stays."
incus stop "$VM" --force
incus snapshot restore "$VM" clean
echo "Done. The probe: sudo -u derm-auto auto-worker probe claude-code (and codex)."
