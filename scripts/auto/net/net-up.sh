#!/bin/bash
# Loads derm's table and Docker's DOCKER-USER accepts for the VM's bridge
# (Incus docs, "Prevent connectivity issues with Incus and Docker"; note CI
# F19). Idempotent. Run by derm-auto-net.service as root.
#
#   net-up.sh              loads the tables in the mode of /etc/derm-auto/egress-mode
#   net-up.sh on|log|off   writes the mode first (Tony's: sudo)
# on: the VM reaches only net/egress-hosts. log: it reaches what it did, and
# auto-egress puts down what `on` would block. off: no filter, as before C40.
# No mode file, or another word in it, is `on`.
set -euo pipefail
NFT=/usr/sbin/nft
IPT=/usr/sbin/iptables
NET=/usr/local/lib/derm-auto/net
MODE=/etc/derm-auto/egress-mode
case "${1:-}" in
"") ;;
on | log | off) printf '%s\n' "$1" >"$MODE"; chmod 0644 "$MODE" ;;
*) echo "usage: net-up.sh [on|log|off]" >&2; exit 2 ;;
esac
# One load each: the kernel takes a file whole or not at all, so there is no
# moment without the table.
load() { { printf 'table inet %s\ndelete table inet %s\n' "$1" "$1"; cat; } | "$NFT" -f -; }
mode="$(cat "$MODE" 2>/dev/null || true)"
case "$mode" in
off) "$NFT" delete table inet derm_egress 2>/dev/null || true ;;
log) sed 's/@MODE@/limit rate 10\/minute log prefix "derm-egress "/' "$NET/derm_egress.nft" | load derm_egress ;;
*) mode=on; sed 's/@MODE@/reject with icmpx admin-prohibited/' "$NET/derm_egress.nft" | load derm_egress ;;
esac
load derm_auto <"$NET/derm_auto.nft"
echo "the VM's way out: $mode"
if "$IPT" -L DOCKER-USER -n >/dev/null 2>&1; then
	"$IPT" -C DOCKER-USER -i dermvm -j ACCEPT 2>/dev/null || "$IPT" -I DOCKER-USER -i dermvm -j ACCEPT
	"$IPT" -C DOCKER-USER -o dermvm -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null ||
		"$IPT" -I DOCKER-USER -o dermvm -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
fi
# The worker starts no VM without this mark (the review's finding 8).
install -m 0644 /dev/null /run/derm-auto-net.ok
