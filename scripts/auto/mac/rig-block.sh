#!/bin/bash
# Tony's one rig block for the Mac runner (goal G2a, acceptance 1; research
# note auto_G2a_P1b_rig.md). Run as root on the rig, from its checkout, twice:
#
#   1. sudo bash scripts/auto/mac/rig-block.sh
#      Makes derm-auto's runner key once and prints the Mac block's two
#      inputs: RIG_KEY (the key's public line) and RIG_ADDR (the rig's
#      tailnet IPv4). Then paste the Mac block on the Mac with them.
#   2. On the Mac, after its block: `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`
#      (the SHA256:... word) and the Mac's tailnet IPv4. Then:
#      sudo bash scripts/auto/mac/rig-block.sh <mac 100.x> <SHA256:...>
#      Pins the Mac's host key in root's /etc/derm-auto/mac only if the key
#      the Mac answers with has that fingerprint (ssh-keyscan.1, SECURITY),
#      writes mac.json (allowUndo false), and runs the read-only step
#      `versions` once as derm-auto with the worker's own ssh line.
#
# Running it again changes nothing that is already as it should be. It prints
# public keys, fingerprints and addresses only; no private key, no secret.
# Undo: sudo rm -f /var/lib/derm-auto/.ssh/mac-runner /var/lib/derm-auto/.ssh/mac-runner.pub
#       /etc/derm-auto/mac/known_hosts /etc/derm-auto/mac/mac.json; sudo rmdir /etc/derm-auto/mac
main() {
	set -u
	export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
	umask 022
	t=""
	# A stop also removes the block's temporary files, by name.
	stop() {
		if [ -n "$t" ]; then
			rm -f -- "$t/raw" "$t/scan" "$t/mac.json"
			rmdir -- "$t"
		fi
		echo "derm rig block: STOPPED: $*" >&2
		exit 1
	}
	VAR=/var/lib/derm-auto
	KEY=/var/lib/derm-auto/.ssh/mac-runner
	PINS=/etc/derm-auto/mac
	MAC_ADDR=${1-}
	MAC_FP=${2-}
	[ $# -le 2 ] || stop "two inputs at most: the Mac's tailnet IPv4 and its host key's SHA256 fingerprint"
	if [ -n "$MAC_ADDR" ] || [ -n "$MAC_FP" ]; then
		[ -n "$MAC_ADDR" ] && [ -n "$MAC_FP" ] || stop "give both the Mac's address and its fingerprint, or neither"
		echo "$MAC_ADDR" | grep -Eqx '100\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})' ||
			stop "the Mac's address is not one tailnet IPv4 (100.64.0.0/10, written out)"
		o2=$(echo "$MAC_ADDR" | cut -d. -f2) o3=$(echo "$MAC_ADDR" | cut -d. -f3) o4=$(echo "$MAC_ADDR" | cut -d. -f4)
		[ "$o2" -ge 64 ] && [ "$o2" -le 127 ] && [ "$o3" -le 255 ] && [ "$o4" -le 255 ] ||
			stop "the Mac's address is not in 100.64.0.0/10"
		echo "$MAC_FP" | grep -Eqx 'SHA256:[A-Za-z0-9+/]{43}' ||
			stop "the fingerprint is not ssh-keygen -lf's SHA256:... word"
	fi
	# For test_mac_rig.py only: stop after the input checks.
	if [ "${DERM_RIG_INPUTS_ONLY:-}" = 1 ]; then
		echo "derm rig block: inputs ok; nothing changed"
		exit 0
	fi
	[ "$(id -u)" = 0 ] || stop "run it as root (sudo)"
	id derm-auto >/dev/null 2>&1 || stop "no derm-auto user: run scripts/auto/rig-setup.sh first"

	echo "== 1. derm-auto's runner key"
	[ -d "$VAR/.ssh" ] || install -d -m 0700 -o derm-auto -g derm-auto "$VAR/.ssh"
	[ -e "$KEY" ] || runuser -u derm-auto -- /usr/bin/ssh-keygen -q -t ed25519 -N '' -C "derm mac runner on $(hostname)" -f "$KEY"
	# derm-auto owns its .ssh, so root reads nothing there through a link, and
	# prints the public line as derm-auto (review of af42b748).
	[ ! -L "$VAR/.ssh" ] && [ ! -L "$KEY" ] && [ ! -L "$KEY.pub" ] ||
		stop "$VAR/.ssh, $KEY or $KEY.pub is a link"
	[ "$(stat -c '%U %a' "$KEY")" = "derm-auto 600" ] || stop "$KEY is not derm-auto's alone (0600)"
	echo "RIG_KEY for the Mac block:"
	runuser -u derm-auto -- /bin/cat "$KEY.pub" || stop "cannot read $KEY.pub"
	echo "RIG_ADDR for the Mac block:"
	tailscale ip -4 || stop "tailscale ip -4 gave no address"
	if [ -z "$MAC_ADDR" ]; then
		echo "Next: paste the Mac block with these two lines. Then run this again with the Mac's tailnet IPv4 and"
		echo "the SHA256:... word of: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub (on the Mac)."
		echo "derm rig block: done (part 1)"
		exit 0
	fi

	echo "== 2. the Mac's host key, pinned only if it is the one read on the Mac"
	t=$(mktemp -d) || stop "mktemp"
	ssh-keyscan -4 -t ed25519 -T 10 "$MAC_ADDR" 2>/dev/null >"$t/raw"
	# OpenSSH 9.8 and later print the server's banner as a comment line on
	# stdout, "# <addr>:22 SSH-2.0-OpenSSH_10.5" (ssh-keyscan.c, fprintf(stdout,
	# ...) under !quiet; stderr before 9.8). Tony's rig, 14 Dec: "gave 2 host
	# key lines". Comment lines go before the count; the pin is the rest.
	grep -v '^#' "$t/raw" >"$t/scan"
	n=$(grep -c '' "$t/scan")
	if [ "$n" != 1 ] || ! grep -Eqx "$MAC_ADDR ssh-ed25519 [A-Za-z0-9+/]+={0,2}" "$t/scan"; then
		stop "the Mac at $MAC_ADDR gave $n host key lines, not one ed25519 key (Remote Login on? the Mac block run?)"
	fi
	fp=$(ssh-keygen -lf "$t/scan" | awk '{print $2}')
	echo "the Mac answered with $fp"
	[ "$fp" = "$MAC_FP" ] || stop "the Mac answered with $fp, not the $MAC_FP read on it; nothing pinned"
	install -d -m 0755 -o root -g root "$PINS" || stop "cannot make $PINS"
	install -m 0644 -o root -g root "$t/scan" "$PINS/known_hosts" || stop "cannot write $PINS/known_hosts"
	printf '{"addr": "%s", "user": "derm-runner", "allowUndo": false}\n' "$MAC_ADDR" >"$t/mac.json" || stop "cannot write mac.json"
	install -m 0644 -o root -g root "$t/mac.json" "$PINS/mac.json" || stop "cannot write $PINS/mac.json"
	rm -f -- "$t/raw" "$t/scan" "$t/mac.json"
	rmdir -- "$t"
	t=""
	echo "pinned: $PINS/known_hosts and $PINS/mac.json (allowUndo false)"

	echo "== 3. one read-only step, as the worker runs it"
	out=$(runuser -u derm-auto -- timeout 120 /usr/bin/ssh -F none -4 -T -i "$KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$PINS/known_hosts" -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 -o UpdateHostKeys=no -o CheckHostIP=no -o ConnectTimeout=20 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 -o ClearAllForwardings=yes -o ForwardAgent=no -o ForwardX11=no -o ControlMaster=no -o ControlPath=none -o PermitLocalCommand=no -o LogLevel=ERROR "derm-runner@$MAC_ADDR" versions </dev/null 2>&1)
	rc=$?
	printf '%s\n' "$out" | sed 's/^/    /'
	[ "$rc" = 0 ] && printf '%s\n' "$out" | grep -q '^mac-run: step versions exit 0$' ||
		stop "the step versions did not pass from the rig (exit $rc)"
	echo "derm rig block: done. The rig reaches the Mac runner; queue Mac steps in derm-vm-results' queue/mac/."
}
main "$@"
