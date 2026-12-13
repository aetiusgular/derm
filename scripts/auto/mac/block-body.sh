# ---- Tony: edit the first two lines, nothing else -------------------------
RIG_KEY='PASTE-THE-RIG-PUBLIC-KEY-LINE-HERE'
RIG_ADDR='PASTE-THE-RIG-TAILNET-ADDRESS'
FLOOR_GB='23'
# ------------------------------------------------------------------------
# The Mac runner's one-time root block (goal G2a, acceptance 1; research
# note auto_G2a_P1b.md). Run as root, once; running it again changes nothing
# that is already as it should be. It makes the non-admin user derm-runner,
# installs root-owned mac-run, its step list and programs, writes the rig's
# public key with the forced command into a root-owned key file, a sudoers
# rule for the listed root programs alone, an sshd rule for derm-runner alone,
# and lets derm-runner (and only derm-runner) use Remote Login. It takes an
# inventory before it changes anything; the runner's "undo" step removes all
# of it and compares. No password or secret is printed: derm-runner's password
# is random, goes to sysadminctl on stdin, and is kept nowhere.
set -u
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
umask 022
R=derm-runner HOME_R=/Users/derm-runner
LIB=/usr/local/lib/derm-auto ETC=/usr/local/etc/derm-auto
KEYS=/usr/local/etc/derm-auto/runner_keys
DROPIN=/private/etc/ssh/sshd_config.d/200-derm-runner.conf
SUDOERS=/private/etc/sudoers.d/derm-runner
MARK="derm runner (rig)"
# CI only (scripts/auto/ci/mac-runner.sh, on a throwaway runner): no Remote
# Login change, the key also from loopback, the access group made if absent.
CI=0
[ "${DERM_RUNNER_CI:-}" = 1 ] && [ "${DERM_ROOT_MACOS_TEST:-}" = 1 ] && CI=1

stop() { echo "derm-runner block: STOPPED: $*" >&2; exit 1; }
# The inputs first, before anything is read or changed.
case $FLOOR_GB in '' | *[!0-9]*) stop "FLOOR_GB is not a whole number of GB" ;; esac
case $RIG_KEY in
*'
'*) stop "RIG_KEY is more than one line" ;;
ssh-ed25519\ * | sk-ssh-ed25519@openssh.com\ *) ;;
*) stop "RIG_KEY is not an ed25519 public key line" ;;
esac
# RIG_ADDR: the rig's own tailnet address, one, from `tailscale ip -4` on the
# rig (Tony, 12 Dec 21:52): an IPv4 in 100.64.0.0/10 or an IPv6 in
# fd7a:115c:a1e0::/48 (tailscale.com/kb/1105). No range, no list.
addr_ok=0
case $RIG_ADDR in
100.*.*.*)
	case $RIG_ADDR in *[!0-9.]* | *..* | *.) ;; *)
		o2=$(echo "$RIG_ADDR" | cut -d. -f2) o3=$(echo "$RIG_ADDR" | cut -d. -f3) o4=$(echo "$RIG_ADDR" | cut -d. -f4)
		[ "$(echo "$RIG_ADDR" | tr -cd . | wc -c)" -eq 3 ] && [ "$o2" -ge 64 ] && [ "$o2" -le 127 ] &&
			[ "$o3" -le 255 ] && [ "$o4" -le 255 ] && addr_ok=1 ;;
	esac ;;
fd7a:115c:a1e0:*)
	case $RIG_ADDR in *[!0-9a-f:]* | *::*) ;; *) [ "$(echo "$RIG_ADDR" | tr -cd : | wc -c)" -eq 7 ] && addr_ok=1 ;; esac ;;
esac
[ "$addr_ok" = 1 ] || stop "RIG_ADDR is not one tailnet address of the rig (100.64.0.0/10 or fd7a:115c:a1e0::/48, written out)"
[ "$(id -u)" = 0 ] || stop "run it as root (sudo)"
[ "$(uname -s)" = Darwin ] || stop "macOS only"
case $(sw_vers -productVersion) in 26.*) ;; *) stop "written for macOS 26, this is $(sw_vers -productVersion)" ;; esac
kt=$(mktemp /private/tmp/derm-runner-key.XXXXXX) || stop "mktemp"
printf '%s\n' "$RIG_KEY" >"$kt"
fp=$(ssh-keygen -l -f "$kt" 2>/dev/null) || { rm -f -- "$kt"; stop "ssh-keygen does not read RIG_KEY as a public key"; }
rm -f -- "$kt"

# 1. The inventory before anything changes; kept from the first run only.
#@INVENTORY@
first=0
if [ ! -f /usr/local/lib/derm-auto/inventory.before ]; then
	first=1
	BEFORE=$(inventory) || stop "the inventory failed"
	if dscl . -read /Groups/com.apple.access_ssh >/dev/null 2>&1; then
		SSH_BEFORE=$(dscl . -read /Groups/com.apple.access_ssh GroupMembership 2>/dev/null | sed -n 's/^GroupMembership://p')
		dscl . -read /Groups/com.apple.access_ssh NestedGroups >/dev/null 2>&1 &&
			stop "Remote Login allows a group (NestedGroups); set Only these users to people in System Settings, then run this again"
	else
		SSH_BEFORE=absent
	fi
	LOGIN_BEFORE=$(systemsetup -getremotelogin 2>&1 </dev/null)
fi

# 2. The files: root:wheel, 0755 programs, 0644 lists.
install -d -o root -g wheel -m 0755 "$LIB" "$LIB/steps" "$LIB/lib" "$ETC"
t=$(mktemp -d /private/tmp/derm-runner-block.XXXXXX) || stop "mktemp"
#@FILES@
install -o root -g wheel -m 0755 "$t/mac-run" "$LIB/mac-run"
install -o root -g wheel -m 0644 "$t/steps.list" "$LIB/steps.list"
install -o root -g wheel -m 0755 "$t/versions" "$LIB/steps/versions"
install -o root -g wheel -m 0755 "$t/undo" "$LIB/steps/undo"
install -o root -g wheel -m 0644 "$t/inventory.sh" "$LIB/lib/inventory.sh"
printf '%s\n' "$FLOOR_GB" >"$t/floor-gb"
install -o root -g wheel -m 0644 "$t/floor-gb" "$LIB/floor-gb"
for f in mac-run steps.list versions undo inventory.sh floor-gb; do rm -f -- "${t:?}/$f"; done
rmdir -- "$t"
if [ "$first" = 1 ]; then
	printf '%s\n' "$BEFORE" >"$LIB/inventory.before"
	printf '%s\n' "$SSH_BEFORE" >"$LIB/access_ssh.before"
	printf '%s\n' "$LOGIN_BEFORE" >"$LIB/remotelogin.before"
	chmod 0644 "$LIB/inventory.before" "$LIB/access_ssh.before" "$LIB/remotelogin.before"
fi

# 3. The group and the user: a free id under 500 (hidden from the login
# window), its own group, not admin, shell /bin/sh, a random password on
# stdin that nobody keeps (M1-1: sysadminctl exits 0 when it made nothing,
# so dscl decides).
if ! dscl . -read "/Users/$R" >/dev/null 2>&1; then
	id=""
	for n in $(seq 499 -1 400); do
		dscl . -list /Users UniqueID | awk -v n="$n" '$2 == n {f=1} END {exit !f}' && continue
		dscl . -list /Groups PrimaryGroupID | awk -v n="$n" '$2 == n {f=1} END {exit !f}' && continue
		id=$n
		break
	done
	[ -n "$id" ] || stop "no free id from 400 to 499"
	dscl . -read "/Groups/$R" >/dev/null 2>&1 || dseditgroup -o create -i "$id" "$R" || stop "dseditgroup -o create $R"
	gid=$(dscl . -read "/Groups/$R" PrimaryGroupID | awk '{print $2}')
	pw=$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 40)
	printf '%s\n' "$pw" | sysadminctl -addUser "$R" -fullName "$MARK" -UID "$id" -GID "$gid" -shell /bin/sh \
		-home "$HOME_R" -password - >/dev/null 2>&1
	pw=""
	createhomedir -c -u "$R" >/dev/null 2>&1 </dev/null
	dscl . -create "/Users/$R" IsHidden 1
fi
for kv in "RealName=$MARK" "UserShell=/bin/sh" "NFSHomeDirectory=$HOME_R"; do
	k=${kv%%=*} v=${kv#*=}
	got=$(dscl . -read "/Users/$R" "$k" 2>/dev/null | sed -e "s/^$k:[[:space:]]*//" -e '/^$/d' | paste -sd' ' -)
	[ "$got" = "$v" ] || stop "derm-runner's $k is \"$got\", not \"$v\" (sysadminctl's exit says nothing: M1-1)"
done
dseditgroup -o checkmember -m "$R" admin >/dev/null 2>&1 && stop "derm-runner is an admin"
[ -d "$HOME_R" ] || stop "no home $HOME_R"
chown "$R:$R" "$HOME_R" && chmod 0700 "$HOME_R"

# 4. The rig's key, root's file, forced to mac-run; from the rig's own
# tailnet address alone (Tony, 12 Dec 21:52).
from="$RIG_ADDR"
[ "$CI" = 1 ] && from="$from,127.0.0.1,::1"
printf 'restrict,from="%s",command="%s" %s\n' "$from" "$LIB/mac-run" "$RIG_KEY" >"$KEYS.new"
chown root:wheel "$KEYS.new" && chmod 0644 "$KEYS.new" && mv -f "$KEYS.new" "$KEYS"

# 5. sshd: for derm-runner alone, keys from that file, mac-run whatever is
# asked, no password, no terminal, no forwarding, no ~/.ssh/rc.
cat >"$DROPIN.new" <<'DROPIN_EOF'
# The Mac runner (derm G2a). Removed by the runner's undo step.
Match User derm-runner
	AuthorizedKeysFile /usr/local/etc/derm-auto/runner_keys
	ForceCommand /usr/local/lib/derm-auto/mac-run
	AuthenticationMethods publickey
	PasswordAuthentication no
	KbdInteractiveAuthentication no
	DisableForwarding yes
	PermitTTY no
	PermitUserRC no
	PermitTunnel no
	ExposeAuthInfo no
DROPIN_EOF
chown root:wheel "$DROPIN.new" && chmod 0644 "$DROPIN.new" && mv -f "$DROPIN.new" "$DROPIN"
sshd -t || stop "sshd -t refuses the configuration"

# 6. sudo: each root step's program, with no arguments (""), never a shell.
{
	echo "# The Mac runner (derm G2a): root steps of $LIB/steps.list. Removed by its undo."
	echo "Defaults:$R env_reset, !setenv, secure_path=\"/usr/bin:/bin:/usr/sbin:/sbin\""
	awk '$2 == "root" && NF == 3 && $1 !~ /^#/ {print "derm-runner ALL=(root) NOPASSWD: " $3 " \"\""}' "$LIB/steps.list"
} >"$SUDOERS.new"
visudo -cf "$SUDOERS.new" >/dev/null || { rm -f -- "$SUDOERS.new"; stop "visudo -cf refuses the rule"; }
chown root:wheel "$SUDOERS.new" && chmod 0440 "$SUDOERS.new" && mv -f "$SUDOERS.new" "$SUDOERS"
visudo -c >/dev/null || stop "visudo -c fails"

# 7. Remote Login: derm-runner the only member, then on.
if ! dscl . -read /Groups/com.apple.access_ssh >/dev/null 2>&1; then
	[ "$CI" = 1 ] || stop "no com.apple.access_ssh group: in System Settings, Sharing, Remote Login, choose Only these users, then run this again"
	dseditgroup -o create com.apple.access_ssh || stop "dseditgroup -o create com.apple.access_ssh"
fi
dseditgroup -o edit -a "$R" -t user com.apple.access_ssh || stop "could not add $R to com.apple.access_ssh"
for m in $(dscl . -read /Groups/com.apple.access_ssh GroupMembership 2>/dev/null | sed -n 's/^GroupMembership://p'); do
	[ "$m" = "$R" ] || dseditgroup -o edit -d "$m" -t user com.apple.access_ssh || stop "could not take $m out of com.apple.access_ssh"
done
if [ "$CI" != 1 ]; then
	systemsetup -getremotelogin 2>&1 </dev/null | grep -q ': On' || systemsetup -setremotelogin on </dev/null >/dev/null 2>&1
	systemsetup -getremotelogin 2>&1 </dev/null | grep -q ': On' ||
		stop "Remote Login is still off: turn it on in System Settings, General, Sharing (Only these users: derm-runner), then run this again"
fi

# 8. Read back. Prints names, ids, modes and hashes; no secret.
echo "== derm-runner"
id "$R"
dscl . -read "/Users/$R" UniqueID PrimaryGroupID UserShell NFSHomeDirectory IsHidden
echo "admin: $(dseditgroup -o checkmember -m "$R" admin 2>&1 | head -1)"
echo "== root's files"
for f in "$LIB/mac-run" "$LIB/steps.list" "$LIB/steps/versions" "$LIB/steps/undo" "$LIB/lib/inventory.sh" "$LIB/floor-gb" "$KEYS" "$DROPIN" "$SUDOERS"; do
	printf '%s %s %s\n' "$(stat -f '%Sp %Su:%Sg' "$f")" "$(shasum -a 256 "$f" | awk '{print $1}')" "$f"
done
echo "== what derm-runner can write among them and their folders (expect none)"
for f in "$LIB/mac-run" "$LIB/steps.list" "$LIB/steps/versions" "$LIB/steps/undo" "$LIB/lib" "$LIB/steps" "$LIB" "$KEYS" "$ETC" \
	/usr/local/etc /usr/local/lib /usr/local /usr / "$DROPIN" /private/etc/ssh/sshd_config.d "$SUDOERS" /private/etc/sudoers.d; do
	sudo -n -u "$R" /bin/test -w "$f" && echo "WRITABLE by $R: $f"
done
echo "== the key: $fp"
sed -e 's/ ssh-ed25519 .*//' -e 's/ sk-ssh-ed25519@openssh.com .*//' "$KEYS"
echo "== sshd for derm-runner"
sshd -T -C "user=$R,host=rig,addr=100.100.100.100" 2>/dev/null |
	grep -iE '^(forcecommand|authorizedkeysfile|authenticationmethods|passwordauthentication|kbdinteractiveauthentication|disableforwarding|permittty|permituserrc|permittunnel) '
echo "== sudo for derm-runner"
sudo -l -U "$R" | sed -n '/may run/,$p'
echo "== Remote Login: $(systemsetup -getremotelogin 2>&1 </dev/null); members: $(dscl . -read /Groups/com.apple.access_ssh GroupMembership 2>/dev/null | sed 's/^GroupMembership: //')"
echo "== floor $(cat "$LIB/floor-gb") GB; free on /Users: $(df -Pk /Users | awk 'NR == 2 {printf "%d GB", $4 / 1048576}')"
echo "After the runner's undo step, read its result with: cat /private/var/db/derm-runner-undo.txt"
echo "derm-runner block: done"
