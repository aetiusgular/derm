#!/bin/bash
# T4 (plans/autonomous_build_plan.md 4.1): Tony makes the test account's own
# subscription sign-ins in the test VM, once. Run on the rig, as root, in
# Tony's own terminal; a browser step per harness. No API keys (revision 9).
#
#   sudo /usr/local/lib/derm-auto/vm/signin.sh <derm branch> [claude-code] [codex] [pi]
#
# What it does:
#   1. Restores the VM's clean snapshot and starts it.
#   2. Copies derm's packaging/ at the branch's head into the VM (from the
#      worker's mirror, fetched as derm-auto) and runs its agent-user
#      install.sh, so the account derm-box exists with the uid every suite run
#      gets (a clean snapshot makes the same account the same way each time).
#   3. For each harness, makes /srv/signin/<harness> owned by that uid, mode
#      0700, and starts the harness's own sign-in as derm-box, pointed at it:
#        Claude Code: CLAUDE_SECURESTORAGE_CONFIG_DIR (P-B1), then /login, then /exit
#        Codex:       CODEX_HOME, `codex login --device-auth` (V: the flag is in 0.167.2's `codex login --help`; the device flow needs no callback to the VM's localhost)
#        Pi:          PI_CODING_AGENT_DIR (Pi 1.6.0 docs/configuration.md:9), then `pi auth login anthropic`
#                     (docs/cli.md): Tony's Claude subscription, for tony steps only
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
[ ${#HARNESSES[@]} -gt 0 ] || HARNESSES=(claude-code codex pi)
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

echo "2. derm's packaging at $BRANCH, and the account."
[ -d "$MIRROR" ] || sudo -u derm-auto git init -q --bare "$MIRROR"
sudo -u derm-auto git -C "$MIRROR" fetch -q --no-tags "$URL" "+refs/heads/$BRANCH:refs/check/$BRANCH"
# git runs as the mirror's owner, never as root on a repository another user
# can write (git refuses it anyway: "dubious ownership").
echo "   at $(sudo -u derm-auto git -C "$MIRROR" rev-parse "refs/check/$BRANCH")"
incus exec "$VM" -- install -d -m 0700 /root/derm-src
sudo -u derm-auto git -C "$MIRROR" archive --format=tar "refs/check/$BRANCH" packaging | incus exec "$VM" -- tar -x -C /root/derm-src
incus exec "$VM" -- /root/derm-src/packaging/linux/agent-user/install.sh --account box --subscription "derm VM test" --owner tester --yes
uid="$(incus exec "$VM" -- id -u derm-box)"
echo "   derm-box is uid $uid"

for h in "${HARNESSES[@]}"; do
	s="/srv/signin/$h"
	echo
	echo "3. $h: store $s"
	incus exec "$VM" -- install -d -o "$uid" -g "$uid" -m 0700 "$s"
	tmp="$(incus exec "$VM" -- runuser -u derm-box -- mktemp -d /tmp/signin.XXXXXX)"
	case "$h" in
	claude-code)
		echo "   Claude Code starts. Type /login, choose the subscription, finish in the browser, then /exit."
		incus exec -t "$VM" -- runuser -u derm-box -- env HOME="$tmp" CLAUDE_SECURESTORAGE_CONFIG_DIR="$s" /usr/local/bin/claude
		;;
	codex)
		echo "   Codex's device sign-in starts: open the URL it prints, enter the code, finish in the browser."
		incus exec -t "$VM" -- runuser -u derm-box -- env HOME="$tmp" CODEX_HOME="$s" /usr/local/bin/codex login --device-auth
		;;
	pi)
		# Pinned to `anthropic`, "Anthropic (Claude Pro/Max)", a subscription in Pi 1.6.0
		# (dist/bundle/chunks/anthropic.js; docs/cli.md, `pi auth login <provider>`). So Pi's
		# sign-in serves tony steps only (r05); Pi's auto turns run on Qwen (plan 3.7 row 12).
		echo "   Pi's sign-in to Anthropic (Claude Pro/Max) starts. Choose \"Copy code login (headless)\","
		echo "   open the URL it prints, sign in, paste the code back."
		incus exec -t "$VM" -- runuser -u derm-box -- env HOME="$tmp" PI_CODING_AGENT_DIR="$s" \
			/usr/local/bin/pi auth login anthropic
		;;
	esac
	incus exec "$VM" -- rm -rf "$tmp"
	echo "4. $h: what the store holds (names, sizes, modes only)"
	incus exec "$VM" -- find "$s" -maxdepth 2 -printf '   %M %u %s %P\n'
done

echo
echo "5. Stop $VM and restore clean; /srv/signin stays."
incus stop "$VM" --force
incus snapshot restore "$VM" clean
echo "Done. The probe: sudo -u derm-auto auto-worker probe claude-code (and codex)."
