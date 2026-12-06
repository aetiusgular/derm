#!/bin/bash
# Temporary (M1-2): a pf-blocked connect by uid, IPv4 and IPv6, on a throwaway
# runner. Root only.
set -u
[ "${DERM_ROOT_MACOS_TEST:-}" = 1 ] && [ "$(id -u)" = 0 ] || exit 2
sw_vers; uname -v; systemextensionsctl list; ifconfig -l; netstat -rn -f inet6 | head -20
P=/private/tmp/m13-probe; U=nobody
cc -Wall -o $P "$(dirname "$0")/m13-probe.c" || exit 1
chmod 755 $P
ifconfig feth7 create; ifconfig feth8 create; ifconfig feth7 peer feth8; ifconfig feth8 up
ifconfig feth7 inet6 fd13::1/64 up; ifconfig feth7 inet 10.213.0.1/24
sleep 3
route -n add -inet6 2606:4700:4700::1111 fd13::2
ifconfig feth7; route -n get -inet6 2606:4700:4700::1111
run() { echo "  $*"; sudo -n -u $U $P "$@"; }
cnt() { pfctl -a com.apple/m13 -vs rules 2>/dev/null | grep -E '^block|Packets' ; }
go() {
	echo "== $1"
	run 1.1.1.1 443 1 0; run 2606:4700:4700::1111 443 1 0
	cnt
	run 1.1.1.1 443 200 0; run 2606:4700:4700::1111 443 200 0
	run 1.1.1.1 443 20 20000; run 2606:4700:4700::1111 443 20 20000
	run fd13::2 443 20 0; run ::1 8801 50 0; run 127.0.0.1 8801 50 0
}
pfctl -s rules 2>/dev/null | grep -q 'anchor "com.apple/\*"' || pfctl -f /etc/pf.conf 2>/dev/null
i=8801
for m in rst close half hold; do $P serve ::1 $i $m & $P serve 127.0.0.1 $i $m & i=$((i + 1)); done
sleep 1
echo "== no pf: listeners (8801 rst, 8802 close, 8803 half-closed, 8804 no close); then 20 ms later"
for i in 8801 8802 8803 8804 8899; do for a in ::1 127.0.0.1; do run $a $i 300 0; run $a $i 20 20000; done; done
TOKEN="$(pfctl -E 2>&1 | sed -n 's/^Token : //p')"
echo "block return out quick proto { tcp udp } all user $U" | pfctl -a com.apple/m13 -f - 2>/dev/null
go "block return, lo0 too"
printf 'pass out quick on lo0 all user %s\nblock return out quick proto { tcp udp } all user %s\n' $U $U | pfctl -a com.apple/m13 -f - 2>/dev/null
go "derm's shape: lo0 passes, block return"
echo "block drop out quick proto { tcp udp } all user $U" | pfctl -a com.apple/m13 -f - 2>/dev/null
go "block drop"
pfctl -a com.apple/m13 -F all 2>/dev/null; pfctl -X "$TOKEN" 2>/dev/null
kill $(jobs -p); exit 0
