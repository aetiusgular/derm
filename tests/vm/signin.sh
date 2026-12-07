#!/bin/bash
# T4 (plans/autonomous_build_plan.md 4.1): Tony makes the test account's own
# subscription sign-ins in the test VM, once. Run on the rig, as root, in
# Tony's own terminal; a browser step per harness. No API keys (revision 9).
#
#   sudo /usr/local/lib/derm-auto/vm/signin.sh [--rotate] [--commit <full sha>] <derm branch> [claude-code] [codex] [pi]
#
# --commit builds that commit, which must be on the branch, and not its head.
# --rotate ends each stored sign-in first: the harness's own logout, which asks
# the provider to revoke it, then the provider's own refusal of the old one
# (old_signin.py). Anything else stops it before a new sign-in is made. One
# harness is finished before the next starts. A plain T4 writes over the old sign-in and leaves it valid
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
# An auto-tony run holds the VM by a lock on its marker (tony.py).
if [ -e /run/derm-auto-tony.json ] && ! flock -n -s /run/derm-auto-tony.json true; then
	echo "an auto-tony run has the VM: run this when it has ended" >&2
	exit 1
fi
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
incus file push "$VMDIR/old_signin.py" "$VM/root/old_signin.py"

old() { incus exec "$VM" -- python3 -I /root/old_signin.py "$@"; }
# Nothing is lost by a stop: the store holds the old sign-in as it last was.
quit() {
	echo
	echo "   STOPPED: $1"
	echo "   $h was not signed in anew, and nothing after it was touched. The stored $h sign-in is still there: run"
	echo "   this again to go on, or tell the lead."
	incus exec "$VM" -- sync
	incus stop "$VM" --force
	incus snapshot restore "$VM" clean
	exit 1
}
# What a person can do at the provider (sources: plans, auto_C40.md).
at_provider() {
	case "$1" in
	claude-code)
		echo "   You can end it at Anthropic: claude.ai in a browser, signed in as the test account, your initials, Settings,"
		echo "   Account, \"Log out of all devices\". That ends EVERY Claude sign-in of the account, Claude Code's too. If the"
		echo "   test account is your own, that is also your own Claude everywhere." ;;
	codex)
		echo "   OpenAI has no page for a single Codex sign-in, and says its sessions page leaves the Codex CLI out. What you can"
		echo "   do: chatgpt.com, signed in as the test account, Settings, Security and login, Active sessions, \"Log out all\""
		echo "   (up to 30 minutes), change the password, then OpenAI support. Whether these end a Codex sign-in is not known:"
		echo "   \"again\" below asks OpenAI. They sign that account out everywhere, you too if it is your own." ;;
	esac
}
# The old sign-in ended at its provider, and shown to be, before a new one is
# made: a new one is written over the old, the last copy anyone can sign out.
end_old() {
	local rc=0 answer say
	old keep "$h" || rc=$?
	case "$rc" in
	0) ;;
	10) echo "   $h: no sign-in is stored, so there is none to end"; return 0 ;;
	*) quit "the old $h sign-in could not be kept (exit $rc). It is NOT KNOWN whether it still works; take it that it does." ;;
	esac
	echo "   $h: asking the provider to renew the old sign-in, to show that the check works"
	rc=0; old renew "$h" || rc=$?
	case "$rc" in
	4) echo "   $h: it still works" ;;
	5) echo "   $h: ENDED. The provider itself refuses to renew it; it was ended before this run"; return 0 ;;
	*) at_provider "$h"; quit "the old $h sign-in cannot be checked (exit $rc), so it was not signed out. It is NOT KNOWN whether it still works." ;;
	esac
	while :; do
		rc=0; old logout "$h" || rc=$?
		[ "$rc" = 0 ] || echo "   $h: its own logout did not finish (exit $rc)"
		rc=0; old check "$h" || rc=$?
		case "$rc" in
		5)
			echo "   $h: ENDED. The provider renewed it before the logout and itself refuses to now."
			echo "   A token it gave out before can work until that expires (Claude Code's: 8 hours)."
			return 0 ;;
		4) say="the old $h sign-in STILL WORKS: the provider renewed it after the logout." ;;
		*) say="it is NOT KNOWN whether the old $h sign-in still works: no clear answer from the provider (exit $rc)." ;;
		esac
		echo "   $h: $say"
		at_provider "$h"
		echo "   again: sign it out and ask the provider once more.   stop: leave it stored and stop here."
		echo "   Or, to write over it without proof: give up the old $h sign-in unproven"
		read -r -p "   > " answer || quit "$say"
		case "$answer" in
		again) ;;
		"give up the old $h sign-in unproven") return 0 ;;
		stop) quit "$say" ;;
		*) echo "   not one of the three: asking the provider once more" ;;
		esac
	done
}
login() {
	# The owner at a terminal: derm refuses a sign-in without one.
	incus exec -t "$VM" -- runuser -u "$PERSON" -- env HOME="/home/$PERSON" PATH=/usr/local/bin:/usr/bin:/bin \
		XDG_RUNTIME_DIR="/run/user/$PERSON_UID" \
		/usr/local/bin/derm agents login "$h" --account box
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
	if [ "$ROTATE" = 1 ]; then
		end_old
		# This one is done, the new sign-in seen to work, before the next starts.
		until login && old new "$h"; do
			echo "   $h: the new sign-in did not finish, or no turn ran on it."
			read -r -p "   Enter: sign in again. stop: stop here. " answer || answer=stop
			[ "$answer" != stop ] || { echo "   STOPPED: $h has no new sign-in that works; run T4 again" >&2; exit 1; }
		done
		old drop "$h"
		echo "   $h: the new sign-in works"
	else
		login || echo "   $h: the sign-in did not finish"
	fi
	incus exec "$VM" -- umount "$STORE/$h"
	echo "4. $h: what the store holds (names, sizes, modes only)"
	incus exec "$VM" -- find "$s" -maxdepth 2 -printf '   %M %u %s %P\n'
done

echo
incus exec "$VM" -- sync
echo "5. Stop $VM and restore clean; /srv/signin stays."
incus stop "$VM" --force
incus snapshot restore "$VM" clean
echo "Done. The probe: sudo -u derm-auto auto-worker probe claude-code (and codex)."
