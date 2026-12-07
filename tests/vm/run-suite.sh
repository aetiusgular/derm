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
export DERM_VM_OUT="$OUT" DERM_VM_SRC="$SRC"
# shellcheck source=lib.sh
. "$HERE/lib.sh"
mkdir -p "$OUT/steps"
# This run's own name: tapcmp's marker holds it, so a marker of another run
# counts for nothing (call C16).
rm -f "$OUT/.tapcmp-ok"
DERM_VM_RUN="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
export DERM_VM_RUN

header() { sed -n "/^# $2: */{s///p;q}" "$1"; }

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

# A request whose every step says `setup: none` (gate, gate-suite) gets no
# build, no agent account and no sign-in store.
SETUP=0
for s in "${STEPS[@]}"; do
	[ "$(header "$HERE/steps/$s.sh" setup 2>/dev/null)" = none ] || SETUP=1
done

# The sign-in volume outlives the VM's restore. Every change to it is put down
# in store.log beside what ran since the last look: names, sizes, modes and
# times only (store_watch.py).
WATCH="$(mktemp -d)" || exit 1
watch() { python3 -I "$HERE/store_watch.py" /srv/signin "$WATCH/last" "$1" "$2" >>"$OUT/store.log" 2>&1; }
# The names the rig's outbound filter blocked go with them (net_report.py).
net() { python3 -I "$HERE/net_report.py" "$WATCH/net" 2>/dev/null; }
net
# The looks since the last step's, as the end of a step's log: the runner
# publishes that and not store.log. Verdicts and counts, no file's name.
store_lines() {
	[ -z "$(tail -c1 "$1")" ] || echo >>"$1"
	cat "$WATCH/last.sum" "$WATCH/net.sum" >>"$1" 2>/dev/null
}
# A process that a step left behind still holds the step's log open and can
# write to it. So what counts after the step is a copy that only root has
# opened: the log's size at this moment, its last 64 MiB at most (a writer
# can make it grow without end).
seal() {
	rm -f "$2" && (umask 077 && python3 -I - "$1" "$2") <<'PY'
import os, sys
MOST = 64 << 20
with open(sys.argv[1], "rb") as r, open(sys.argv[2], "xb") as w:
    size = os.fstat(r.fileno()).st_size
    if size > MOST:
        r.seek(size - MOST)
        w.write(b"(the last 64 MiB)\n")
    w.write(r.read(min(size, MOST)))
PY
}
if ! watch start yes; then
	items=()
	for s in "${STEPS[@]}"; do
		echo "the first look at the sign-in volume failed (store.log): nothing was built or run" >"$OUT/steps/$s.log"
		store_lines "$OUT/steps/$s.log"
		items+=("$s:1:0:auto")
	done
	write_result "${items[@]}"
	exit 0
fi

# 1. Build and install the build under test (the P2 box test's step 0). The
# crates' build scripts run as a user that has nothing, the volume off; root
# takes the three binaries alone (build.py). "$SRC" stays root's own export
# of the commit: every script, unit and package below comes from it.
BIN=/root/derm-bin
build() {
	python3 -I "$HERE/build.py" build "$SRC" "$BIN" || return 1
	watch "the build" no || { echo "the sign-in volume changed during the build, or could not be read (store.log)"; return 1; }
}
[ "$SETUP" = 0 ] || log "build at $(git -C "$SRC" rev-parse --short HEAD 2>/dev/null || echo '(no git)')"
if [ "$SETUP" = 1 ] && ! build >"$OUT/build.log" 2>&1; then
	net >"$WATCH/net.sum"
	items=()
	for s in "${STEPS[@]}"; do
		{ echo "build failed:"; tail -40 "$OUT/build.log"; } >"$OUT/steps/$s.log"
		store_lines "$OUT/steps/$s.log"
		items+=("$s:1:0:auto")
	done
	write_result "${items[@]}"
	exit 0
fi
[ "$SETUP" = 0 ] || for b in derm derm-daemon derm-audit-feed; do install -m 0755 "$BIN/$b" "/usr/local/bin/$b"; done

# 2. Setup (R0): the account, the projects, the sign-in store, the daemon.
setup() {
	# The harnesses' packages root's alone (A1's F-A1-6): provision.sh does
	# this since A1's round 2; a `clean` snapshot provisioned before it needs
	# it here, idempotently. This call can go once the VM is rebuilt
	# (rig-setup.sh --rebuild-vm). A subshell: provision.sh sets -e.
	# shellcheck source=provision.sh
	(. "$HERE/provision.sh" && harness_packages_root) || return 1
	"$SRC/packaging/linux/agent-user/install.sh" --account "$ACCOUNT" --subscription "derm VM test" --owner "$PERSON" --yes || return 1
	# derm's Pi package, root-owned, from the commit under test, with derm's
	# own install line: without it derm refuses every Pi chat on the account
	# (A2 suite round 1, r-20261205-1725 r05q). After install.sh, which makes
	# /usr/local/lib/derm root's 0755. The uninstall steps leave it: the
	# uninstaller only rmdirs /usr/local/lib/derm, which fails while this is
	# in it (uninstall-account.sh:294 at c9197fd).
	# shellcheck source=provision.sh
	(. "$HERE/provision.sh" && derm_pi_package "$SRC") || return 1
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
	# The person's policy, as `derm init` writes it where there is none: the
	# default preset's `policy` (setup/presets.rs `policy_text`), the
	# person's, 0600. With none, derm's gate asks on every call and, with no
	# approver connected, refuses it (S0-5's 0504); on the box the person had
	# one (acctP_box_test2_steps.md step 2).
	as_person mkdir -p "/home/$PERSON/.derm" || return 1
	local pol
	pol="$(mktemp)" || return 1
	python3 -I -c 'import json,sys;print(json.dumps(json.load(open(sys.argv[1]))["policy"],indent=2,ensure_ascii=False))' "$SRC/crates/derm-cli/src/setup/presets/workspace-write.json" >"$pol" || return 1
	install -m 0600 -o "$PERSON" -g "$PERSON" "$pol" "/home/$PERSON/.derm/policy.json" || return 1
	rm -f "$pol"
	# derm-daemon and derm-audit-feed as the person's user services, from
	# derm's own units at the commit under test (packaging/deb), as the person
	# ran both on the box. `derm-daemon` serves only with --foreground, which
	# the unit passes (S0-5, 18:49: a bare start printed its usage and left).
	local ud="/home/$PERSON/.config/systemd/user"
	as_person mkdir -p "/home/$PERSON/.local/share/derm" "$ud"
	sed 's|/usr/bin/|/usr/local/bin/|' "$SRC/packaging/deb/derm-daemon.service" >"$ud/derm-daemon.service" || return 1
	sed 's|/usr/bin/|/usr/local/bin/|' "$SRC/packaging/deb/derm-audit-feed.service" >"$ud/derm-audit-feed.service" || return 1
	chown "$PERSON": "$ud/derm-daemon.service" "$ud/derm-audit-feed.service"
	systemctl --user -M "$PERSON@" daemon-reload || return 1
	systemctl --user -M "$PERSON@" start derm-daemon.service derm-audit-feed.service || return 1
	# The token sits beside the socket, $HOME/.derm/run/derm on Linux
	# (derm_core::runtime::socket_path).
	for _ in $(seq 30); do [ -e "/home/$PERSON/.derm/run/derm/daemon.token" ] && break; sleep 1; done
	if ! [ -e "/home/$PERSON/.derm/run/derm/daemon.token" ]; then
		echo "derm-daemon did not start:"
		journalctl _SYSTEMD_USER_UNIT=derm-daemon.service -n 20 --no-pager
		return 1
	fi
	for h in claude-code codex pi; do as_person "$DERM" signin mode "$h" auto >/dev/null || return 1; done
}
teardown() {
	for h in claude-code codex pi; do mountpoint -q "$STORE/$h" && umount "$STORE/$h"; done
	systemctl --user -M "$PERSON@" stop derm-audit-feed.service derm-daemon.service || true
}
[ "$SETUP" = 0 ] || trap teardown EXIT
if [ "$SETUP" = 1 ] && ! setup >"$OUT/setup.log" 2>&1; then
	watch "the setup" no
	net >"$WATCH/net.sum"
	items=()
	for s in "${STEPS[@]}"; do
		{ echo "setup (R0) failed:"; tail -40 "$OUT/setup.log"; } >"$OUT/steps/$s.log"
		store_lines "$OUT/steps/$s.log"
		items+=("$s:1:0:auto")
	done
	write_result "${items[@]}"
	exit 0
fi
[ "$SETUP" = 0 ] || watch "the setup" no

# An `approver: yes` step starts once derm's daemon has recorded Tony's
# approver and it still runs (S-1: r07 ended in the second it began, before
# the approver reached the daemon, t-20261206-1749).
approver_up() {
	local i got
	for i in $(seq "${APPROVER_TRIES:-900}"); do
		got="$(records | grep '"kind":"approver"')"
		if grep -q "approver connected: " <<<"$got" && pgrep -u "$PERSON" -f "derm watch --approve" >/dev/null; then
			log "the approver is connected"
			return 0
		fi
		[ "$i" != 1 ] || log "waiting for your approver: in a second terminal, sudo auto-tony approver"
		sleep 2
	done
	return 1
}
# 3. The steps.
items=()
left=0
for s in "${STEPS[@]}"; do
	f="$HERE/steps/$s.sh"
	if [ ! -f "$f" ]; then
		echo "no such step: $s" >"$OUT/steps/$s.log"
		items+=("$s:1:0:auto")
		continue
	fi
	if [ "$left" = 1 ]; then
		echo "not run: a process of the build user could not be ended" >"$OUT/steps/$s.log"
		items+=("$s:1:0:auto")
		continue
	fi
	if [ "${DERM_VM_TONY:-0}" = 1 ] && [ "$(header "$f" approver)" = yes ] && ! approver_up; then
		echo "FAIL: no approver came within 30 minutes: the step did not start (sudo auto-tony approver, in a second terminal)" >"$OUT/steps/$s.log"
		items+=("$s:1:0:tony")
		continue
	fi
	tag="$(header "$f" tag)"
	timeout="$(header "$f" timeout)"
	log "step $s ($tag)"
	timeout --kill-after=30 "${timeout:-900}" bash "$f" >"$OUT/steps/$s.log" 2>&1
	rc=$?
	new="$OUT/steps/.$s.new"
	seal "$OUT/steps/$s.log" "$new" || { rc=1; echo "the step's log could not be copied" >>"$new"; }
	# r01 runs commands as the build user: none lives on beside a later step,
	# also when the step ran out of time.
	[ "$SETUP" = 0 ] || python3 -I "$HERE/build.py" end >>"$new" 2>&1 || left=1
	# A live turn renews its sign-in and writes its session. Another step is
	# not meant to change the volume; derm's daemon may renew during it, so
	# this is a line to read, not yet a failed step.
	meant=yes
	[ "$(header "$f" harness)" != none ] || meant=no
	watch "step $s" "$meant"
	turns="$(grep -c '^TURNS ' "$new" || true)"
	items+=("$s:$rc:${turns:-0}:${tag:-auto}")
	net >>"$WATCH/net.sum"
	store_lines "$new"
	: >"$WATCH/net.sum"
	mv -f "$new" "$OUT/steps/$s.log"
	: >"$WATCH/last.sum"
done
write_result "${items[@]}"
