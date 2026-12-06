#!/bin/bash
# Temporary: R1/R2's reads on a throwaway macos-26 runner, as root.
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
[ "$DERM_ROOT_MACOS_TEST" = 1 ] && [ "$(id -u)" = 0 ] || exit 2
r() { local s e c; s=$(perl -MTime::HiRes=time -e 'print time'); "$@" >/tmp/o 2>/tmp/e; c=$?; e=$(perl -MTime::HiRes=time -e 'print time'); printf '$ %s -> exit %s, %.0f ms\n' "$*" "$c" "$(echo "($e-$s)*1000" | bc)"; sed 's/^/  out| /' /tmp/o | head -"${N:-40}"; sed 's/^/  err| /' /tmp/e | head -12; }
L=io.github.aetiusgular.derm.agents-pf PL=/Library/LaunchDaemons/io.github.aetiusgular.derm.agents-pf.plist TK=/private/var/db/derm/pf.token AN=com.apple/derm-agents
cat >/tmp/anchor <<E2
pass out quick proto { tcp, udp } from any to { 127.0.0.0/8, ::1 } user { 601, 602 }
pass out quick proto { tcp, udp } from any to { 127.0.0.0/8, ::1 } group = 601
block return out quick proto { tcp, udp } from any to any user { 601, 602 }
block return out quick proto { tcp, udp } from any to any group = 601
E2
echo "== boot state"; r pfctl -s rules; N=4 r pfctl -s info; r pfctl -s References; r pfctl -a $AN -s rules; cat /etc/pf.conf | grep -v '^#'
mkdir -p /private/var/db/derm; cp /tmp/anchor /private/var/db/derm/anchor
cat >$PL <<E2
<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>Label</key><string>$L</string><key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string><string>umask 077; /sbin/pfctl -a $AN -f /private/var/db/derm/anchor &amp;&amp; /sbin/pfctl -E &gt; $TK 2&gt;&amp;1</string></array><key>RunAtLoad</key><true/></dict></plist>
E2
echo "== the group exists for the group rule"; dseditgroup -o create -i 601 derm-agents
N=3 r launchctl print system/$L; r launchctl bootstrap system $PL; sleep 1; r launchctl bootstrap system $PL; N=3 r launchctl print system/$L
r cat $TK; r pfctl -s rules; N=4 r pfctl -s info; r pfctl -s References; r pfctl -a $AN -s rules
echo "== kickstart"; r launchctl kickstart -k system/$L; sleep 1; r cat $TK; r pfctl -s References
echo "== -d"; r pfctl -d; N=4 r pfctl -s info; r pfctl -s References; T=$(sed -n 's/^Token : //p' $TK); r pfctl -X "$T"; r pfctl -X 1
r launchctl kickstart -k system/$L; sleep 1; N=2 r pfctl -s info; r pfctl -s References
echo "== -F rules on main"; r pfctl -F rules; r pfctl -s rules; r pfctl -a $AN -s rules; N=2 r pfctl -s info; r pfctl -s References
echo "== -F all on main"; r pfctl -F all; r pfctl -a $AN -s rules; r pfctl -s References; r pfctl -f /etc/pf.conf; r pfctl -s rules; r pfctl -a $AN -s rules; r pfctl -s References
echo "== a user"; sysadminctl -addUser derm-pz -UID 601 -GID 601 -shell /usr/bin/false -home /private/var/lib/pz -password "$(openssl rand -hex 16)" >/dev/null 2>&1
r pwpolicy -u derm-pz -disableuser; r pwpolicy -u derm-pz -authentication-allowed; N=300 r dscl . -list /Groups; grep access_ /tmp/o
for g in $(grep '^com.apple.access_' /tmp/o); do r dsmemberutil checkmembership -U derm-pz -G "$g"; done
r id derm-pz; r dscl . -read /Users/derm-pz UserShell; r dsmemberutil checkmembership -U derm-pz -G com.apple.access_nosuch
r pwpolicy -u derm-pz -enableuser; r dsmemberutil checkmembership -U derm-pz -G com.apple.access_disabled; r id derm-pz
sysadminctl -deleteUser derm-pz >/dev/null 2>&1; dseditgroup -o delete derm-agents; launchctl bootout system/$L; rm -rf $PL /private/var/db/derm
