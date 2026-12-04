#!/bin/bash
# Drill (plan 3.8 row 4): the driver will not start because the fire token is
# bad. Run with sudo:
#   sudo bash scripts/auto/drills/bad-token.sh
# Moves the real token aside (put back on any exit), writes an invalid one,
# sets a test transition and runs the watcher three times: each fire fails
# (expect http 401), and the third sends one ntfy alert, "derm driver will
# not start: 3 failed fires, status 401". Then the token, state.json and the
# watcher's failure count are put back. About 2 minutes.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
. "$(dirname "$0")/lib.sh"
SECRETS="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["secrets"])' "$CFG")"
ROOT="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["root"])' "$CFG")"
TOKEN="$SECRETS/fire-token"
UNDO=/etc/derm-auto/undo
[ -f "$TOKEN" ] || { echo "no fire token at $TOKEN (T6 first)" >&2; exit 1; }
[ ! -e "$UNDO/fire-token" ] || { echo "$UNDO/fire-token exists: an earlier drill did not finish; put it back first" >&2; exit 1; }
as_auto git -C "$RESULTS" pull -q
SAVED=/etc/derm-auto/undo/state-before-drill.json
install -m 0644 "$RESULTS/state.json" "$SAVED"
back() {
	if [ -f "$UNDO/fire-token" ]; then
		mv -f "$UNDO/fire-token" "$TOKEN"
		echo "real token put back"
	fi
	mapfile -t pairs < <(python3 -I -c 'import json,sys
s = json.load(open(sys.argv[1]))
for k in ("step", "status", "note"):
    print("%s=%s" % (k, s.get(k) or ""))
print("next=%s" % (s.get("next") or "null"))
print("waitsFor=%s" % ",".join(s.get("waitsFor", [])))' "$SAVED")
	as_auto /usr/local/bin/auto-state --repo "$RESULTS" set "${pairs[@]}" --message "drill: state as before" &&
		echo "state.json put back"
	as_auto python3 -I -c 'import json,os,sys
p = sys.argv[1]
d = json.load(open(p))
d.pop("fails", None)
json.dump(d, open(p + ".tmp", "w"), indent=1)
os.replace(p + ".tmp", p)' "$ROOT/watch.json" && echo "the watcher's failure count cleared"
}
trap back EXIT
mv "$TOKEN" "$UNDO/fire-token"
install -m 0640 -o root -g derm-auto /dev/null "$TOKEN"
printf 'sk-ant-drill-invalid\n' >"$TOKEN"
as_auto /usr/local/bin/auto-state --repo "$RESULTS" set step=s0-6-badtoken status=done next=s0-6-check waitsFor= \
	"note=drill: a fire with a bad token" --message "drill: a fire with a bad token"
for i in 1 2 3; do
	since="$(date '+%Y-%m-%d %H:%M:%S')"
	systemctl start derm-auto-watch.service
	echo "check $i: $(journalctl -u derm-auto-watch.service --since "$since" --no-pager -o cat | grep -E "fire failed|fired|no fire" | tail -1)"
done
echo "expect one ntfy alert: 'derm driver will not start: 3 failed fires, status 401'"
