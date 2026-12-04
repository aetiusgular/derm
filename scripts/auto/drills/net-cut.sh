#!/bin/bash
# Drill (plan 3.9, layer 4): cut the rig's network, as a dead Wi-Fi would,
# and let auto-recover act on it. Run with sudo:
#   sudo bash scripts/auto/drills/net-cut.sh            reboot expected at ~30 min
#   sudo bash scripts/auto/drills/net-cut.sh --paused   auto-pause rig first: an alert, no reboot
# The cut starts 2 minutes after this returns (time to close SSH and Orca)
# and is lifted 40 minutes after it starts, whatever happens: by a reboot
# (the table lives in memory only) or by the undo timer. Undo by hand:
#   sudo nft delete table inet derm_drill; sudo systemctl stop derm-drill-cut.timer derm-drill-undo.timer
# Why not `nmcli radio wifi off`: NetworkManager keeps the radio's state
# across a reboot (I), so the reboot would not bring the network back.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
PAUSED=0
[ "${1:-}" = "--paused" ] && PAUSED=1
DELAY=120
UNDO=$((40 * 60))
NFT=/usr/sbin/nft
if "$NFT" list table inet derm_drill >/dev/null 2>&1; then
	echo "a drill's cut is already in place; undo it first" >&2
	exit 1
fi
RULES=/run/derm-drill-cut.nft
cat >"$RULES" <<'NFT'
table inet derm_drill {
	chain out {
		type filter hook output priority -300; policy drop;
		oifname "lo" accept
		oifname "dermvm" accept
	}
	chain in {
		type filter hook input priority -300; policy drop;
		iifname "lo" accept
		iifname "dermvm" accept
	}
}
NFT
"$NFT" -c -f "$RULES"
# The undo first, so a cut is never left without one.
systemd-run --quiet --unit=derm-drill-undo --on-active=$((DELAY + UNDO)) \
	/bin/sh -c "$NFT delete table inet derm_drill; rm -f $RULES"
if [ "$PAUSED" = 1 ]; then
	/usr/local/bin/auto-pause rig "drill: network cut while paused until $(date -d "+45 min" +%H:%M)"
fi
systemd-run --quiet --unit=derm-drill-cut --on-active=$DELAY "$NFT" -f "$RULES"
echo "cut at $(date -d "+$DELAY sec" +%H:%M:%S); lifted by $(date -d "+$((DELAY + UNDO)) sec" +%H:%M:%S) at the latest"
if [ "$PAUSED" = 1 ]; then
	echo "paused: expect no reboot; the held alert reaches your phone once the network is back; then: sudo auto-resume rig"
else
	echo "expect: NetworkManager restarted at ~10 min, tailscaled at ~15, a reboot at ~30, an ntfy alert after it"
fi
echo "now close this SSH session and Orca's"
