#!/bin/bash
# Drill (plan 3.8 row 8): the VM's `clean` snapshot is gone. Run with sudo:
#   sudo bash scripts/auto/drills/clean-gone.sh
# Renames `clean` to `clean-drill` (renamed back on any exit), queues one run
# of r06 and waits for it: the worker should take `clean-prev` and send one
# ntfy alert. Then `clean` comes back and a second run sends the clearing
# alert. About 10 minutes. Undo by hand if it is stopped mid-way:
#   sudo incus snapshot rename derm-vm clean-drill clean
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
. "$(dirname "$0")/lib.sh"
INCUS=/usr/bin/incus
VM=derm-vm
snaps="$("$INCUS" query "/1.0/instances/$VM/snapshots")"
grep -q '/snapshots/clean-prev"' <<<"$snaps" || { echo "no clean-prev: not running the drill" >&2; exit 1; }
grep -q '/snapshots/clean"' <<<"$snaps" || { echo "no clean snapshot to hide" >&2; exit 1; }
back() { "$INCUS" snapshot rename "$VM" clean-drill clean 2>/dev/null && echo "clean is back" || true; }
trap back EXIT
"$INCUS" snapshot rename "$VM" clean clean-drill
echo "clean hidden as clean-drill"
id1="r-$(date -u +%Y%m%d)-$(date -u +%H%M)"
queue "$id1" r06
wait_result "$id1" 20
back
trap - EXIT
id2="r-$(date -u +%Y%m%d)-$(date -u +%H%M)"
queue "$id2" r06
wait_result "$id2" 20
echo "expect two ntfy alerts: 'snapshot clean would not restore; running on clean-prev', then 'clean restores again'"
