#!/bin/bash
# Runs steps of the box test suite inside the test VM, as root.
#   run-suite.sh --src /root/derm-src --out /root/out <step> ...
# Writes <out>/steps/<step>.log and <out>/result.json:
#   {"steps": {"<step>": {"rc": n, "turns": n, "tag": "auto|tony"}}}
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
SRC=/root/derm-src
OUT=/root/out
STEPS=()
while [ $# -gt 0 ]; do
	case "$1" in
	--src) SRC="$2"; shift 2 ;;
	--out) OUT="$2"; shift 2 ;;
	-*) echo "unknown option $1" >&2; exit 2 ;;
	*) STEPS+=("$1"); shift ;;
	esac
done
export DERM_VM_OUT="$OUT"
# shellcheck source=lib.sh
. "$HERE/lib.sh"
mkdir -p "$OUT/steps"

header() { sed -n "s/^# $2: *//p" "$1" | head -1; }

write_result() {
	python3 -I - "$OUT" "$@" <<'PY'
import json, sys
out = sys.argv[1]
res = {}
for item in sys.argv[2:]:
    name, rc, turns, tag = item.split(":")
    res[name] = {"rc": int(rc), "turns": int(turns), "tag": tag}
json.dump({"steps": res}, open(out + "/result.json", "w"), indent=1)
PY
}

# 1. Build and install the build under test (the P2 box test's step 0).
log "build at $(git -C "$SRC" rev-parse --short HEAD 2>/dev/null || echo '(no git)')"
if ! (cd "$SRC" && cargo build --locked -q -p derm-cli -p derm-daemon -p derm-audit-linux) >"$OUT/build.log" 2>&1; then
	items=()
	for s in "${STEPS[@]}"; do
		{ echo "build failed:"; tail -40 "$OUT/build.log"; } >"$OUT/steps/$s.log"
		items+=("$s:1:0:auto")
	done
	write_result "${items[@]}"
	exit 0
fi
for b in derm derm-daemon derm-audit-feed; do install -m 0755 "$SRC/target/debug/$b" "/usr/local/bin/$b"; done

# 2. Setup (R0): the account, the projects, the sign-in store, the daemon.
setup() {
	"$SRC/packaging/linux/agent-user/install.sh" --account "$ACCOUNT" --subscription "derm VM test" --owner "$PERSON" --yes || return 1
	install -d -o "$PERSON" -g derm-agents -m 2770 "$PA" "$PB"
	as_person "$DERM" project add "$PA" && as_person "$DERM" project add "$PB" || return 1
	local uid
	uid="$(id -u "$ACCOUNT_USER")" || return 1
	for h in claude-code codex pi; do
		[ -d "/srv/signin/$h" ] || continue
		# signin.sh (T4) made the store as derm-box in a clean VM; a clean VM
		# gives the account the same uid each run. Refuse if it did not.
		[ "$(stat -c %u "/srv/signin/$h")" = "$uid" ] ||
			{ echo "/srv/signin/$h is uid $(stat -c %u "/srv/signin/$h"), $ACCOUNT_USER is $uid: run T4 again"; return 1; }
		mount --bind "/srv/signin/$h" "$STORE/$h" || return 1
	done
	as_person mkdir -p /home/$PERSON/.local/share/derm
	as_person bash -c 'nohup /usr/local/bin/derm-daemon >/home/tester/daemon.log 2>&1 &'
	sleep 2
	for h in claude-code codex pi; do as_person "$DERM" signin mode "$h" auto >/dev/null || return 1; done
}
teardown() {
	for h in claude-code codex pi; do mountpoint -q "$STORE/$h" && umount "$STORE/$h"; done
	pkill -u "$PERSON" -f derm-daemon || true
}
trap teardown EXIT
if ! setup >"$OUT/setup.log" 2>&1; then
	items=()
	for s in "${STEPS[@]}"; do
		{ echo "setup (R0) failed:"; tail -40 "$OUT/setup.log"; } >"$OUT/steps/$s.log"
		items+=("$s:1:0:auto")
	done
	write_result "${items[@]}"
	exit 0
fi

# 3. The steps.
items=()
for s in "${STEPS[@]}"; do
	f="$HERE/steps/$s.sh"
	if [ ! -f "$f" ]; then
		echo "no such step: $s" >"$OUT/steps/$s.log"
		items+=("$s:1:0:auto")
		continue
	fi
	tag="$(header "$f" tag)"
	timeout="$(header "$f" timeout)"
	log "step $s ($tag)"
	timeout --kill-after=30 "${timeout:-900}" bash "$f" >"$OUT/steps/$s.log" 2>&1
	rc=$?
	turns="$(grep -c '^TURNS ' "$OUT/steps/$s.log" || true)"
	items+=("$s:$rc:${turns:-0}:${tag:-auto}")
done
write_result "${items[@]}"
