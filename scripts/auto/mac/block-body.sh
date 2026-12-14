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
# All of it is one function, called by the last line alone: a paste cut off
# before its end runs nothing (review R-3).
main() {
set -u
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
umask 022
R=derm-runner HOME_R=/Users/derm-runner
LIB=/usr/local/lib/derm-auto ETC=/usr/local/etc/derm-auto
KEYS=/usr/local/etc/derm-auto/runner_keys
DROPIN=/private/etc/ssh/sshd_config.d/200-derm-runner.conf
SUDOERS=/private/etc/sudoers.d/derm-runner
MARK="derm runner (rig)"
# CI only (scripts/auto/ci/mac-runner.sh, on a throwaway runner): the key and
# sshd's AllowUsers also take loopback, and the access group is made if absent.
CI=0
[ "${DERM_RUNNER_CI:-}" = 1 ] && [ "${DERM_ROOT_MACOS_TEST:-}" = 1 ] && CI=1

# Review P-4: once step 2 has installed the undo and written its records,
# a stop names the exact command that removes what this run made. The block
# does not run it itself: Tony decides, as with every root change here, and
# the undo restores what the records say, whatever stopped the block.
# Review R9-2: a stop inside step 2, before the undo is in place, names what
# step 2 made so far: the parent folders it made, root's two folders, and the
# block's temporary folder, each with what it holds. Steps 1 and 2a only read.
made_parents=""
in_step2=0
undo_ready=0
stop() {
	echo "derm-runner block: STOPPED: $*" >&2
	if [ "$undo_ready" = 1 ]; then
		echo "derm-runner block: to remove what this run made, run: sudo $LIB/steps/undo" >&2
		echo "derm-runner block: then, once it is there, read its result with: cat /private/var/db/derm-runner-undo.txt" >&2
	elif [ "$in_step2" = 1 ]; then
		echo "derm-runner block: step 2 stopped before the undo was in place. It left these, by name:" >&2
		{
			for p in $made_parents; do [ -e "$p" ] && printf '%s\n' "$p"; done
			for p in "$LIB" "$ETC" "${t:-}"; do [ -n "$p" ] && [ -e "$p" ] && find "$p" 2>/dev/null; done
		} | sort -u | sed 's/^/  /' >&2
		echo "derm-runner block: This run made no user, sshd rule, sudo rule or Remote Login change." >&2
	fi
	exit 1
}
# One line before each step, so a run that stops names where (review N-3).
step() { echo "derm-runner block: $(date -u +%H:%M:%S) step $*"; }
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
	# No octet with a leading zero, which some parsers read as octal (review N-2).
	case $RIG_ADDR in *[!0-9.]* | *..* | *. | 0* | *.0[0-9]*) ;; *)
		o2=$(echo "$RIG_ADDR" | cut -d. -f2) o3=$(echo "$RIG_ADDR" | cut -d. -f3) o4=$(echo "$RIG_ADDR" | cut -d. -f4)
		[ "$(echo "$RIG_ADDR" | tr -cd . | wc -c)" -eq 3 ] && [ "$o2" -ge 64 ] && [ "$o2" -le 127 ] &&
			[ "$o3" -le 255 ] && [ "$o4" -le 255 ] && addr_ok=1 ;;
	esac ;;
fd7a:115c:a1e0:*)
	case $RIG_ADDR in *[!0-9a-f:]* | *::*) ;; *) [ "$(echo "$RIG_ADDR" | tr -cd : | wc -c)" -eq 7 ] && addr_ok=1 ;; esac ;;
esac
[ "$addr_ok" = 1 ] || stop "RIG_ADDR is not one tailnet address of the rig (100.64.0.0/10 or fd7a:115c:a1e0::/48, written out)"
# For test_mac_runner.py only: stop here, after the input checks, before
# anything is read or changed (review N-1).
if [ "${DERM_RUNNER_INPUTS_ONLY:-}" = 1 ]; then
	echo "derm-runner block: inputs ok; nothing changed"
	exit 0
fi
[ "$(id -u)" = 0 ] || stop "run it as root (sudo)"
[ "$(uname -s)" = Darwin ] || stop "macOS only"
case $(sw_vers -productVersion) in 26.* | 27.*) ;; *) stop "written for macOS 26 and 27, this is $(sw_vers -productVersion)" ;; esac
kt=$(mktemp /private/tmp/derm-runner-key.XXXXXX) || stop "mktemp"
printf '%s\n' "$RIG_KEY" >"$kt"
fp=$(ssh-keygen -l -f "$kt" 2>/dev/null) || { rm -f -- "$kt"; stop "ssh-keygen does not read RIG_KEY as a public key"; }
rm -f -- "$kt"

# 1. The inventory before anything changes; kept from the first run only.
#@INVENTORY@
step "1: the inventory before"
first=0
if [ ! -f /usr/local/lib/derm-auto/inventory.before ]; then
	first=1
	BEFORE=$(inventory) || stop "the inventory failed"
	if dscl . -read /Groups/com.apple.access_ssh >/dev/null 2>&1; then
		SSH_BEFORE=$(dscl_read /Groups/com.apple.access_ssh GroupMembership | tr '\n' ' ')
		# By the value, not dscl's exit (review H-3).
		[ -n "$(nested_groups)" ] &&
			stop "Remote Login allows a group (NestedGroups); set Only these users to people in System Settings, then run this again"
	else
		SSH_BEFORE=absent
	fi
	# Exactly On or Off, or the block stops (review H-1).
	LOGIN_BEFORE=$(systemsetup -getremotelogin 2>/dev/null </dev/null | remote_login_state) ||
		stop "systemsetup -getremotelogin does not answer \"Remote Login: On\" or \"Remote Login: Off\"; nothing changed. If it asks for Full Disk Access, grant it to your terminal app in System Settings, Privacy & Security, Full Disk Access, then run this again"
fi

# 2a. Every folder from / down to each install path must be root's alone
# before anything goes in it (review H-2): owner root, no group or other
# write, no ACL that allows. On Tony's Mac /usr/local and /usr/local/lib are
# root:wheel 0755 (acctB0_runs.md B0-2).
step "2a: root's folders"
for p in "$LIB" "$ETC" /private/etc/ssh/sshd_config.d /private/etc/sudoers.d; do
	bad=$(root_only "$p") || stop "$bad is not root's alone (owner, group or other write, or an ACL); nothing installed"
done
# Review R10-2: a second run has the first run's undo and records before
# step 2, and root's folders are root's alone (2a), so a stop names the undo.
# Review R11-1: 2a does not look inside them, so the undo and the lib it
# sources as root must be root's alone too.
[ -f "$LIB/inventory.before" ] && root_only "$LIB/steps/undo" >/dev/null &&
	root_only "$LIB/lib/inventory.sh" >/dev/null && undo_ready=1

# 2. The files: root:wheel, 0755 programs, 0644 lists.
step "2: the files"
in_step2=1
# The folders above that install -d makes, if any, for the undo (review L-4).
made_parents=""
for p in /usr/local /usr/local/lib /usr/local/etc; do [ -e "$p" ] || made_parents="$made_parents $p"; done
install -d -o root -g wheel -m 0755 "$LIB" "$LIB/steps" "$LIB/lib" "$ETC"
[ -f "$LIB/parents.made" ] || printf '%s\n' $made_parents >"$LIB/parents.made"
t=$(mktemp -d /private/tmp/derm-runner-block.XXXXXX) || stop "mktemp"
#@FILES@
install -o root -g wheel -m 0755 "$t/mac-run" "$LIB/mac-run"
install -o root -g wheel -m 0644 "$t/steps.list" "$LIB/steps.list"
install -o root -g wheel -m 0755 "$t/versions" "$LIB/steps/versions"
install -o root -g wheel -m 0755 "$t/undo" "$LIB/steps/undo"
install -o root -g wheel -m 0755 "$t/macinfo" "$LIB/steps/macinfo"
install -o root -g wheel -m 0644 "$t/inventory.sh" "$LIB/lib/inventory.sh"
printf '%s\n' "$FLOOR_GB" >"$t/floor-gb"
install -o root -g wheel -m 0644 "$t/floor-gb" "$LIB/floor-gb"
for f in mac-run:mac-run steps.list:steps.list versions:steps/versions undo:steps/undo macinfo:steps/macinfo \
	inventory.sh:lib/inventory.sh \
	floor-gb:floor-gb; do
	# Review R11-1: a file that differs may be the undo itself; no undo is offered.
	cmp -s "$t/${f%%:*}" "$LIB/${f#*:}" || {
		undo_ready=0
		stop "installed $f differs from the block's copy"
	}
done
for f in mac-run steps.list versions undo macinfo inventory.sh floor-gb; do rm -f -- "${t:?}/$f"; done
rmdir -- "$t"
if [ "$first" = 1 ]; then
	printf '%s\n' "$BEFORE" >"$LIB/inventory.before"
	printf '%s\n' "$SSH_BEFORE" >"$LIB/access_ssh.before"
	printf '%s\n' "$LOGIN_BEFORE" >"$LIB/remotelogin.before"
	chmod 0644 "$LIB/inventory.before" "$LIB/access_ssh.before" "$LIB/remotelogin.before"
fi
# The undo and its records are in place (this run's or the first run's).
[ -f "$LIB/inventory.before" ] && undo_ready=1

# 3. The group and the user: a free id from 510 to 599, above the system's
# range (review L-8) and below derm's agent accounts, hidden from the login
# window by IsHidden; its own group, not admin, shell /bin/sh, a password on
# stdin that nobody keeps (M1-1: sysadminctl exits 0 when it made nothing,
# so dscl decides).
step "3: the group and the user"
if ! dscl . -read "/Users/$R" >/dev/null 2>&1; then
	id=""
	for n in $(seq 510 599); do
		dscl . -list /Users UniqueID | awk -v n="$n" '$2 == n {f=1} END {exit !f}' && continue
		dscl . -list /Groups PrimaryGroupID | awk -v n="$n" '$2 == n {f=1} END {exit !f}' && continue
		id=$n
		break
	done
	[ -n "$id" ] || stop "no free id from 510 to 599"
	dscl . -read "/Groups/$R" >/dev/null 2>&1 || dseditgroup -o create -i "$id" "$R" || stop "dseditgroup -o create $R"
	gid=$(dscl_read "/Groups/$R" PrimaryGroupID)
	dscl . -list /Groups | sort >"$LIB/groups.before.tmp"
	pw=$(random_password) || stop "no random password"
	printf '%s\n' "$pw" | lim 300 sysadminctl -addUser "$R" -fullName "$MARK" -UID "$id" -GID "$gid" -shell /bin/sh \
		-home "$HOME_R" -password - >/dev/null 2>&1
	pw=""
	lim 120 createhomedir -c -u "$R" >/dev/null 2>&1 </dev/null
	dscl . -create "/Users/$R" IsHidden 1
	# Groups that came with the user (a share point's, I), for the undo.
	dscl . -list /Groups | sort | comm -13 "$LIB/groups.before.tmp" - | grep -vx "$R" >"$LIB/groups.made"
	rm -f -- "$LIB/groups.before.tmp"
fi
for kv in "RealName=$MARK" "UserShell=/bin/sh" "NFSHomeDirectory=$HOME_R"; do
	k=${kv%%=*} v=${kv#*=}
	got=$(dscl_read "/Users/$R" "$k" | paste -sd' ' -)
	[ "$got" = "$v" ] || stop "derm-runner's $k is \"$got\", not \"$v\" (sysadminctl's exit says nothing: M1-1)"
done
# By the group list, not dseditgroup's exit code (its meaning is not read).
id -Gn "$R" | tr ' ' '\n' | grep -qx admin && stop "derm-runner is an admin"
[ -d "$HOME_R" ] || stop "no home $HOME_R"
chown "$R:$R" "$HOME_R" && chmod 0700 "$HOME_R"

# 4. The rig's key, root's file, forced to mac-run; from the rig's own
# tailnet address alone (Tony, 12 Dec 21:52).
step "4: the rig's key"
from="$RIG_ADDR"
[ "$CI" = 1 ] && from="$from,127.0.0.1,::1"
printf 'restrict,from="%s",command="%s" %s\n' "$from" "$LIB/mac-run" "$RIG_KEY" >"$KEYS.new"
chown root:wheel "$KEYS.new" && chmod 0644 "$KEYS.new" && mv -f "$KEYS.new" "$KEYS"

# 5. sshd: for derm-runner alone, keys from that file, mac-run whatever is
# asked, no password, no terminal, no forwarding, no ~/.ssh/rc.
# AllowUsers (review M-2): sshd lets no one in but derm-runner, from the
# rig's address; every other account is refused by sshd itself, whatever
# Remote Login's group says (sshd_config.5:164-185).
step "5: sshd"
allow="derm-runner@$RIG_ADDR"
[ "$CI" = 1 ] && allow="$allow derm-runner@127.0.0.1 derm-runner@::1"
{
	echo "# The Mac runner (derm G2a). Removed by the runner's undo step."
	printf 'AllowUsers %s\n' "$allow"
	cat <<'DROPIN_EOF'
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
} >"$DROPIN.new"
chown root:wheel "$DROPIN.new" && chmod 0644 "$DROPIN.new" && mv -f "$DROPIN.new" "$DROPIN"
# sshd -t and -T need host keys, which macOS makes only when Remote Login
# first runs (I). ssh-keygen -A makes those that are missing (ssh-keygen.1,
# -A); the undo removes the ones made here.
if [ ! -f "$LIB/hostkeys.made" ]; then
	keys_before=$(ls /private/etc/ssh/ssh_host_*_key 2>/dev/null)
	lim 120 ssh-keygen -A >/dev/null 2>&1 </dev/null || stop "ssh-keygen -A failed"
	for k in /private/etc/ssh/ssh_host_*_key; do
		printf '%s\n' "$keys_before" | grep -qx "$k" || printf '%s\n%s.pub\n' "$k" "$k"
	done >"$LIB/hostkeys.made"
fi
sshd -t || stop "sshd -t refuses the configuration"

# 6. sudo: each root step's program by its digest, with no arguments (""),
# never a shell.
step "6: sudo"
{
	echo "# The Mac runner (derm G2a): root steps of $LIB/steps.list. Removed by its undo."
	echo "Defaults:$R env_reset, !setenv, secure_path=\"/usr/bin:/bin:/usr/sbin:/sbin\""
	# Each program pinned by its sha256 (review H-2; sudoers(5) Digest_Spec).
	sudo_rules "$LIB/steps.list" || stop "no digest for a root step"
} >"$SUDOERS.new"
visudo -cf "$SUDOERS.new" >/dev/null || { rm -f -- "$SUDOERS.new"; stop "visudo -cf refuses the rule"; }
chown root:wheel "$SUDOERS.new" && chmod 0440 "$SUDOERS.new" && mv -f "$SUDOERS.new" "$SUDOERS"
visudo -c >/dev/null || stop "visudo -c fails"

# 7. Remote Login: derm-runner the only member, then on.
step "7: Remote Login"
if ! dscl . -read /Groups/com.apple.access_ssh >/dev/null 2>&1; then
	[ "$CI" = 1 ] || stop "no com.apple.access_ssh group: in System Settings, Sharing, Remote Login, choose Only these users, then run this again"
	dseditgroup -o create com.apple.access_ssh || stop "dseditgroup -o create com.apple.access_ssh"
fi
dseditgroup -o edit -a "$R" -t user com.apple.access_ssh || stop "could not add $R to com.apple.access_ssh"
for m in $(dscl_read /Groups/com.apple.access_ssh GroupMembership); do
	[ "$m" = "$R" ] || dseditgroup -o edit -d "$m" -t user com.apple.access_ssh || stop "could not take $m out of com.apple.access_ssh"
done
now=$(systemsetup -getremotelogin 2>/dev/null </dev/null | remote_login_state) || now=unreadable
[ "$now" = On ] || lim 120 systemsetup -f -setremotelogin on >/dev/null 2>&1 </dev/null

# 8. Read back. Each value is compared with what it must be, and any
# difference stops the block (review M-3). Prints names, ids, modes and
# hashes; no secret.
step "8: read back"
echo "== derm-runner"
id "$R"
dscl . -read "/Users/$R" UniqueID PrimaryGroupID UserShell NFSHomeDirectory IsHidden
echo "== root's files"
for f in "$LIB/mac-run" "$LIB/steps.list" "$LIB/steps/versions" "$LIB/steps/undo" "$LIB/steps/macinfo" "$LIB/lib/inventory.sh" "$LIB/floor-gb" "$KEYS" "$DROPIN" "$SUDOERS"; do
	printf '%s %s %s\n' "$(stat -f '%Sp %Su:%Sg' "$f")" "$(shasum -a 256 "$f" | awk '{print $1}')" "$f"
	bad=$(root_only "$f") || stop "$bad is not root's alone"
done
for f in "$LIB/mac-run" "$LIB/steps.list" "$LIB/steps/versions" "$LIB/steps/undo" "$LIB/steps/macinfo" "$LIB/lib" "$LIB/steps" "$LIB" "$KEYS" "$ETC" \
	/usr/local/etc /usr/local/lib /usr/local /usr / "$DROPIN" /private/etc/ssh/sshd_config.d "$SUDOERS" /private/etc/sudoers.d; do
	sudo -n -u "$R" /bin/test -w "$f" && stop "derm-runner can write $f"
done
echo "== the key: $fp"
sed -e 's/ ssh-ed25519 .*//' -e 's/ sk-ssh-ed25519@openssh.com .*//' "$KEYS"
# Where sshd reads the drop-in, and every Match (review round 8): on Tony's
# Mac sshd_config's line 18 is the Include and the folder holds Apple's
# 100-macos.conf alone, with no Match (Tony, 13 Dec).
echo "== sshd's Include and Match lines"
sshd_layout /private/etc/ssh
# sshd's own answer for derm-runner from the rig's address, and from a wrong
# one (lib: sshd_readback).
echo "== sshd for derm-runner"
sshd_readback "$R" "$RIG_ADDR" "$LIB/mac-run" "$KEYS" "$allow" ||
	stop "sshd's answer for derm-runner is not the drop-in's (the lines above)"
echo "== sudo for derm-runner"
rules=$(sudo -l -U "$R" | sed -n '/may run/,$p' | grep -c 'NOPASSWD')
want=$(awk '$1 !~ /^#/ && NF == 3 && $2 == "root"' "$LIB/steps.list" | wc -l | tr -d ' ')
[ "$rules" = "$want" ] || stop "sudo -l -U derm-runner shows $rules NOPASSWD rules, not $want"
sudo -l -U "$R" | sed -n '/may run/,$p'
echo "== Remote Login"
m=$(dscl_read /Groups/com.apple.access_ssh GroupMembership | paste -sd' ' -)
[ "$m" = "$R" ] || stop "com.apple.access_ssh holds \"$m\", not derm-runner alone"
[ -n "$(nested_groups)" ] && stop "com.apple.access_ssh holds a group: $(nested_groups | paste -sd' ' -)"
now=$(systemsetup -getremotelogin 2>/dev/null </dev/null | remote_login_state) || now=unreadable
[ "$now" = On ] ||
	stop "Remote Login reads $now: turn it on in System Settings, General, Sharing (Only these users: derm-runner), then run this again"
echo "Remote Login: On; members: $m"
echo "== floor $(cat "$LIB/floor-gb") GB; free on /Users: $(df -Pk /Users | awk 'NR == 2 {printf "%d GB", $4 / 1048576}')"
echo "While the runner exists, no account but derm-runner, from the rig's address $RIG_ADDR, can log in to this Mac over SSH."
echo "After the runner's undo step, read its result with: cat /private/var/db/derm-runner-undo.txt"
echo "derm-runner block: done"
}
main "$@"
