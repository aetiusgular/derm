#!/bin/bash
# A new version of derm's host part over an installed one, with a way back
# (Tony's call C40). Tony runs it as root from a clone at a pinned commit:
#
#   sudo bash scripts/auto/rig-upgrade.sh --dry-run      # checks and says what would change; changes nothing
#   sudo bash scripts/auto/rig-upgrade.sh
#   sudo bash /var/lib/derm-auto-root/backup-<time>/undo.sh
#
#   1. The installed files are the ones the last install wrote (its hashes);
#      a file changed by hand stops it.
#   2. A backup in /var/lib/derm-auto-root/backup-<time>, root's alone: the
#      scripts, the units, the config. Not the secrets, the sign-in volume,
#      the VM or its snapshots, which an upgrade leaves alone.
#   3. rig-setup.sh --only host --no-packages. It waits for a running suite to
#      end. No package is installed or upgraded: one that is missing stops step
#      1, with the apt line for Tony to decide on.
# Run it in tmux: if it is cut off in step 3, run the undo first, then this.
#   4. Looks: the hashes, the outbound filter's service and its mode.
# It prints no secret.
set -euo pipefail
export LC_ALL=C
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
P="" # tests only: a prefix, with no system command run
DRY=0
for a in "$@"; do
	case "$a" in
	--dry-run) DRY=1 ;;
	--prefix=?*) P="${a#--prefix=}" ;;
	*) echo "unknown argument: $a" >&2; exit 2 ;;
	esac
done
[ -n "$P" ] || [ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 2; }
LIB="$P/usr/local/lib/derm-auto"
ETC="$P/etc/derm-auto"
UNITS="$P/etc/systemd/system"
check() { (cd "$LIB" && sha256sum -c --strict --quiet "$ETC/install.sha256"); }

DQ=/usr/bin/dpkg-query
[ -z "$P" ] || DQ="${DPKG:-$DQ}"
missing=""
for p in incus util-linux-extra nftables bubblewrap; do
	grep -qx "install ok installed" <<<"$("$DQ" -W -f '${Status}\n' "$p" 2>/dev/null)" || missing="$missing $p"
done
[ -z "$missing" ] || { printf 'missing:%s. Stopped, nothing changed. If you want it:\n  sudo apt-get install%s\n' "$missing" "$missing" >&2; exit 1; }
# An auto-tony run holds the VM by a lock on its marker (tony.py).
if [ -z "$P" ] && [ -e /run/derm-auto-tony.json ] && ! flock -n -s /run/derm-auto-tony.json true; then
	echo "an auto-tony run has the VM: run this when it has ended" >&2
	exit 1
fi
new="$(git -C "$SRC" rev-parse HEAD)"
[ -z "$(git -C "$SRC" status --porcelain)" ] || { echo "this clone has changes of its own: stopped" >&2; exit 1; }
echo "1. installed: $(cat "$ETC/install.commit"); this clone: $new"
check || { echo "an installed file is not the one its install wrote (above): stopped, nothing changed" >&2; exit 1; }
echo "   every installed file is as its install left it"
echo "   files that change or are new:"
for f in "$SRC"/scripts/auto/bin/auto-* "$SRC"/scripts/auto/lib/autolib/*.py "$SRC"/scripts/auto/net/* "$SRC"/tests/vm/*; do
	[ -f "$f" ] || continue
	case "$f" in
	*/bin/*) t="bin/${f##*/}" ;;
	*/autolib/*) t="lib/autolib/${f##*/}" ;;
	*/net/*) t="net/${f##*/}" ;;
	*) t="vm/${f##*/}" ;;
	esac
	cmp -s "$f" "$LIB/$t" || echo "     $t"
done
for f in "$SRC"/scripts/auto/units/*; do cmp -s "$f" "$UNITS/${f##*/}" || echo "     ${f##*/}"; done
cat <<'LIST'
   besides the files, the install:
     stops and starts the worker's, watcher's and Mac runner's timers; waits for their run to end
     reloads systemd and re-executes PID 1 (daemon-reexec); services keep running
     sets the kernel values of 90-derm-recover.conf again (sysctl -p)
     fetches GitHub's public host keys again (known_hosts of derm-auto)
     adds three UFW rules, from the VM's bridge only: ports 1053, 1054, 1443
     loads derm's two nftables tables and starts derm-auto-egress (log only)
     installs and upgrades no package
   the undo takes back the files, the tables, the service and the UFW rules, not the rest
LIST
[ "$DRY" = 0 ] || { echo "dry run: nothing changed"; exit 0; }

b="$P/var/lib/derm-auto-root/backup-$(date -u +%Y%m%d-%H%M%S)"
install -d -m 0700 "$b"
(cd "$P/" && printf '%s\n' usr/local/lib/derm-auto etc/derm-auto/{install.sha256,install.commit,config.json} \
	etc/systemd/system/derm-auto-* etc/derm-auto/egress-mod[e] | grep -v '\[' | tar -czf "$b/files.tgz" -T -)
cat >"$b/undo.sh" <<UNDO
#!/bin/bash
# Puts derm's host part back to $(cat "$ETC/install.commit").
set -euo pipefail
sys() { [ -n "$P" ] || "\$@"; }
[ -n "$P" ] || [ "\$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 2; }
tar -tzf "$b/files.tgz" >/dev/null
was=""
for t in derm-auto-worker.timer derm-auto-watch.timer derm-auto-mac.timer; do
	if sys systemctl is-active --quiet "\$t" && [ -z "$P" ]; then was="\$was \$t"; systemctl stop "\$t"; fi
done
# One that only waits to be started again after a failure runs nothing.
busy() { case "\$(systemctl show -p ActiveState --value "\$1"):\$(systemctl show -p SubState --value "\$1")" in *:auto-restart | inactive:* | failed:*) return 1 ;; esac; }
while [ -z "$P" ] && { busy derm-auto-worker.service || busy derm-auto-watch.service || busy derm-auto-mac.service; }; do
	echo "waiting for the worker's, the watcher's or the Mac runner's run to end"; sleep 10
done
sys systemctl disable --now derm-auto-egress.service || true
sys /usr/sbin/nft delete table inet derm_egress 2>/dev/null || true
rm -f "$UNITS"/derm-auto-* "$ETC/egress-mode"
rm -rf "$LIB"
tar -C "$P/" -xzf "$b/files.tgz"
[ -e "$LIB/bin/auto-agent" ] || rm -f "$P/usr/local/bin/auto-agent" # its link
sys systemctl daemon-reload
if [ -e "$UNITS/derm-auto-egress.service" ]; then # the version before had the filter too
	sys systemctl enable --now derm-auto-egress.service
	sys systemctl restart derm-auto-net.service
else
	sys systemctl restart derm-auto-net.service
	for r in "port 1053" "port 1054 proto tcp" "port 1443 proto tcp"; do sys /usr/sbin/ufw delete allow in on dermvm to 10.211.77.1 \$r >/dev/null 2>&1 || true; done
fi
for t in \$was; do systemctl start "\$t"; done
sync
(cd "$LIB" && sha256sum -c --strict --quiet "$ETC/install.sha256") && echo "back at \$(cat "$ETC/install.commit")"
UNDO
chmod 0700 "$b/undo.sh"
sync
echo "2. backup: $b"
echo "   to undo: sudo bash $b/undo.sh"
echo "3. the install"
if [ -n "$P" ]; then bash "$SRC/scripts/auto/rig-setup.sh" --only host --no-packages --no-system --prefix="$P" >/dev/null; else bash "$SRC/scripts/auto/rig-setup.sh" --only host --no-packages; fi
echo "4. after it"
check && [ "$(cat "$ETC/install.commit")" = "$new" ] && echo "   installed: $new, every file as written"
echo "   the VM's way out: $(cat "$ETC/egress-mode")"
[ -n "$P" ] || systemctl is-active derm-auto-egress.service derm-auto-net.service derm-auto-vm.socket
echo "   to undo: sudo bash $b/undo.sh"
