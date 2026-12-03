#!/bin/bash
# Loads derm's table and Docker's DOCKER-USER accepts for the VM's bridge
# (Incus docs, "Prevent connectivity issues with Incus and Docker"; note CI
# F19). Idempotent. Run by derm-auto-net.service as root.
set -euo pipefail
NFT=/usr/sbin/nft
IPT=/usr/sbin/iptables
"$NFT" delete table inet derm_auto 2>/dev/null || true
"$NFT" -f /usr/local/lib/derm-auto/net/derm_auto.nft
if "$IPT" -L DOCKER-USER -n >/dev/null 2>&1; then
	"$IPT" -C DOCKER-USER -i dermvm -j ACCEPT 2>/dev/null || "$IPT" -I DOCKER-USER -i dermvm -j ACCEPT
	"$IPT" -C DOCKER-USER -o dermvm -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null ||
		"$IPT" -I DOCKER-USER -o dermvm -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
fi
# The worker starts no VM without this mark (the review's finding 8).
install -m 0644 /dev/null /run/derm-auto-net.ok
