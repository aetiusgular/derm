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
#   3. rig-setup.sh --only host. It waits for a running suite to end.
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
[ "$DRY" = 0 ] || { echo "dry run: nothing changed"; exit 0; }

b="$P/var/lib/derm-auto-root/backup-$(date -u +%Y%m%d-%H%M%S)"
install -d -m 0700 "$b"
(cd "$P/" && printf '%s\n' usr/local/lib/derm-auto etc/derm-auto/{install.sha256,install.commit,config.json} \
	etc/systemd/system/derm-auto-* | tar -czf "$b/files.tgz" -T -)
cat >"$b/undo.sh" <<UNDO
#!/bin/bash
# Puts derm's host part back to $(cat "$ETC/install.commit").
set -euo pipefail
sys() { [ -n "$P" ] || "\$@"; }
[ -n "$P" ] || [ "\$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 2; }
tar -tzf "$b/files.tgz" >/dev/null
was=""
for t in derm-auto-worker.timer derm-auto-watch.timer; do
	if sys systemctl is-active --quiet "\$t" && [ -z "$P" ]; then was="\$was \$t"; systemctl stop "\$t"; fi
done
while [ -z "$P" ] && systemctl show -p ActiveState --value derm-auto-worker.service derm-auto-watch.service | grep -qE '^(active|activating|deactivating|reloading)\$'; do
	echo "waiting for the worker's or the watcher's run to end"; sleep 10
done
sys systemctl disable --now derm-auto-egress.service || true
sys /usr/sbin/nft delete table inet derm_egress 2>/dev/null || true
rm -f "$UNITS"/derm-auto-*
rm -rf "$LIB"
tar -C "$P/" -xzf "$b/files.tgz"
rm -f "$ETC/egress-mode"
sys systemctl daemon-reload
sys systemctl restart derm-auto-net.service
for r in "port 1053" "port 1054 proto tcp" "port 1443 proto tcp"; do sys /usr/sbin/ufw delete allow in on dermvm to 10.211.77.1 \$r >/dev/null 2>&1 || true; done
for t in \$was; do systemctl start "\$t"; done
sync
(cd "$LIB" && sha256sum -c --strict --quiet "$ETC/install.sha256") && echo "back at \$(cat "$ETC/install.commit")"
UNDO
chmod 0700 "$b/undo.sh"
sync
echo "2. backup: $b"
echo "   to undo: sudo bash $b/undo.sh"
echo "3. the install"
if [ -n "$P" ]; then bash "$SRC/scripts/auto/rig-setup.sh" --only host --no-system --prefix="$P" >/dev/null; else bash "$SRC/scripts/auto/rig-setup.sh" --only host; fi
echo "4. after it"
check && [ "$(cat "$ETC/install.commit")" = "$new" ] && echo "   installed: $new, every file as written"
echo "   the VM's way out: $(cat "$ETC/egress-mode")"
[ -n "$P" ] || systemctl is-active derm-auto-egress.service derm-auto-net.service derm-auto-vm.socket
echo "   to undo: sudo bash $b/undo.sh"
