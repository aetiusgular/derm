#!/bin/bash
# Undoes net-up.sh.
set -uo pipefail
/usr/sbin/nft delete table inet derm_auto 2>/dev/null
/usr/sbin/nft delete table inet derm_egress 2>/dev/null
while /usr/sbin/iptables -D DOCKER-USER -i dermvm -j ACCEPT 2>/dev/null; do :; done
while /usr/sbin/iptables -D DOCKER-USER -o dermvm -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; do :; done
rm -f /run/derm-auto-net.ok
exit 0
