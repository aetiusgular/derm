f=$(mktemp /private/tmp/derm-runner-block.XXXXXX) && cat >"$f" <<'DERM_RUNNER_BLOCK'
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
# shellcheck shell=sh
# The Mac runner's inventory (goal G2a, acceptance 1 (e)): everything the
# one-time root block can add or change, as names, ids, modes and hashes.
# No file's content, no password and no key leaves this: a key file is listed
# by its sha256 only. Sourced by the block (before it changes anything) and by
# the undo (after it removed everything); the two lists must be equal.
# For /bin/sh and /bin/bash 3.2; macOS only; run as root.
inventory() {
	printf '== users\n'
	dscl . -list /Users UniqueID | awk '{print $1, $2}' | sort
	printf '== groups\n'
	dscl . -list /Groups PrimaryGroupID | awk '{print $1, $2}' | sort
	printf '== remote login members\n'
	if dscl . -read /Groups/com.apple.access_ssh >/dev/null 2>&1; then
		dscl . -read /Groups/com.apple.access_ssh GroupMembership NestedGroups 2>/dev/null | tr ' ' '\n' |
			grep -v -e '^$' -e ':$' | sort
	else
		printf 'no com.apple.access_ssh group\n'
	fi
	printf '== remote login\n'
	systemsetup -getremotelogin 2>&1 </dev/null
	printf '== share points\n'
	sharing -l 2>/dev/null </dev/null | sed -n 's/^name:[[:space:]]*//p' | sort
	for d in /private/etc/sudoers.d /private/etc/ssh/sshd_config.d /usr/local/lib/derm-auto /usr/local/etc/derm-auto \
		/Library/LaunchDaemons /Users; do
		printf '== %s\n' "$d"
		if [ -d "$d" ]; then
			# Names, owner, mode; a file's sha256 only in the config folders.
			depth=3
			case $d in /Users | /Library/LaunchDaemons) depth=1 ;; esac
			# Never into a person's home: /Users is read one level deep.
			find "$d" -maxdepth "$depth" 2>/dev/null | sort | while IFS= read -r p; do
				m=$(stat -f '%Sp %Su:%Sg' "$p" 2>/dev/null)
				case $d:$p in
				/private/etc/*:* | /usr/local/*:*)
					[ -f "$p" ] && m="$m $(shasum -a 256 "$p" | awk '{print $1}')" ;;
				esac
				printf '%s %s\n' "$p" "$m"
			done
		else
			printf 'absent\n'
		fi
	done
	printf '== sshd_config\n'
	shasum -a 256 /private/etc/ssh/sshd_config | awk '{print $1}'
}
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
cat >"$t/mac-run" <<'DERM_EOF'
#!/bin/sh
# mac-run: the Mac runner's forced command (goal G2a, acceptance 1;
# autonomy_kit_plan.md section 11; research note auto_G2a_P1b.md).
#
# sshd starts this for the rig's key, as derm-runner, through derm-runner's
# login shell with -c (OpenSSH 10.2p1 session.c:1659-1663). It reads one step
# name from SSH_ORIGINAL_COMMAND (session.c:636-644, 1134-1136), refuses
# anything else, checks the free space first, and runs the step's fixed
# program from the root-owned list, with no arguments and an environment it
# builds itself. A root step goes through sudo, which the sudoers rule allows
# for that program alone, with no arguments ("" in sudoers(5)).
#
# Installed by Tony's one-time root block, root:wheel 0755, with the list and
# the programs. Nothing here takes a path, a word or a variable from the
# caller but the one step name, which must match ^[a-z][a-z0-9-]{0,31}$.
# Prints the step's own output, its program's sha256 and its exit code;
# nothing else leaves the Mac.

# Constants. scripts/auto/mac/test_mac_runner.py rewrites these lines, and
# only these, in a copy of its own.
ROOT=/usr/local/lib/derm-auto
OWNER=0
TOP=/
SPACE=/Users
SUDO=/usr/bin/sudo
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 077

say() { printf 'mac-run: %s\n' "$*"; }
refuse() { say "refused: $*"; exit 64; }

# What root alone may change: owned by OWNER, no write for group or others,
# no ACL. Each folder above it too, up to /.
held() {
	f=$1
	while :; do
		# shellcheck disable=SC2046 # the words of ls's line, on purpose
		set -- $(ls -ldn -- "$f" 2>/dev/null) || return 1
		[ $# -ge 3 ] || return 1
		case $1 in
		?????w* | ????????w* | ??????????+*) return 1 ;;
		esac
		[ "$3" = "$OWNER" ] || return 1
		# macOS: an ACL that allows anything is not root's alone (ls -e).
		if [ "$(uname -s)" = Darwin ] && ls -lden -- "$f" | sed 1d | grep -q ' allow '; then
			return 1
		fi
		[ "$f" = "$TOP" ] || [ "$f" = / ] && return 0
		f=$(dirname -- "$f")
	done
}

# 1. The free-space floor, first, before anything else is read or run.
held "$ROOT/floor-gb" || refuse "$ROOT/floor-gb is not root's alone"
floor=$(sed -n '1{/^[0-9][0-9]*$/p;}' "$ROOT/floor-gb")
[ -n "$floor" ] || refuse "$ROOT/floor-gb holds no whole number of GB"
free_kb=$(df -Pk "$SPACE" 2>/dev/null | awk 'NR == 2 {print $4}')
case $free_kb in '' | *[!0-9]*) refuse "the free space on $SPACE could not be read" ;; esac
free_gb=$((free_kb / 1048576))
if [ "$free_kb" -lt $((floor * 1048576)) ]; then
	# The undo alone runs below the floor: it frees space (Tony, 12 Dec
	# 21:52). The exact name only; it is checked again below like any other.
	if [ "${SSH_ORIGINAL_COMMAND-}" = undo ]; then
		say "$free_gb GB free on $SPACE, below the floor of $floor GB; undo runs all the same"
	else
		say "refused: $free_gb GB free on $SPACE, below the floor of $floor GB; no step run"
		exit 75
	fi
fi

# 2. The step name: one word, nothing else.
want=${SSH_ORIGINAL_COMMAND-}
[ -n "$want" ] || refuse "no step named; ask for one step by name"
[ "${#want}" -le 32 ] || refuse "a step name has at most 32 characters"
case $want in
*[!a-z0-9-]* | [!a-z]*) refuse "a step is one name of a-z, 0-9 and -, with nothing after it" ;;
esac

# No terminal: the key's no-pty and sshd's PermitTTY no refuse one already.
if [ -t 0 ] || [ -t 1 ] || [ -t 2 ]; then refuse "a terminal; ask without -t"; fi

# 3. The list: "<name> <runner|root> <program>", root's alone.
list=$ROOT/steps.list
held "$list" || refuse "$list is not root's alone"
line=$(awk -v w="$want" '$1 == w && NF == 3 {print; n++} END {exit n == 1 ? 0 : 1}' "$list") ||
	refuse "no step $want on the list"
# shellcheck disable=SC2086 # the list's three words
set -- $line
as=$2 prog=$3
case $prog in *..* | *//*) refuse "step $want's program path is not plain" ;; esac
case $prog in "$ROOT"/steps/*) ;; *) refuse "step $want's program is outside $ROOT/steps" ;; esac
held "$prog" || refuse "step $want's program is not root's alone"
[ -x "$prog" ] || refuse "step $want's program cannot be run"
sum=$(shasum -a 256 -- "$prog" | awk '{print $1}')

say "step $want as $as, program sha256 $sum, $free_gb GB free (floor $floor)"
env='HOME=/var/empty LANG=C LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin'
case $as in
runner) /usr/bin/env -i $env "$prog" </dev/null 2>&1 ;;
root) /usr/bin/env -i $env "$SUDO" -n "$prog" </dev/null 2>&1 ;;
*) refuse "step $want names no user it runs as" ;;
esac
rc=$?
say "step $want exit $rc"
exit "$rc"
DERM_EOF
cat >"$t/steps.list" <<'DERM_EOF'
# The Mac runner's steps: <name> <runner|root> <program>. Root-owned; a
# change is class C and Tony's (goal G2a, Bounds). Every root step also has
# its own line in the sudoers rule, with no arguments.
versions runner /usr/local/lib/derm-auto/steps/versions
undo root /usr/local/lib/derm-auto/steps/undo
DERM_EOF
cat >"$t/versions" <<'DERM_EOF'
#!/bin/sh
# Step "versions", read-only, as derm-runner: the versions the runner's
# steps depend on, and the free space. No file is written.
for c in "sw_vers" "uname -m" "ssh -V" "git --version" "df -Pk /Users"; do
	printf '%s:\n' "$c"
	$c 2>&1 | sed 's/^/  /'
done
printf 'sudo -V:\n'
sudo -V 2>&1 | sed -n '1p' | sed 's/^/  /'
DERM_EOF
cat >"$t/undo" <<'DERM_EOF'
#!/bin/sh
# Step "undo", as root (sudo, no arguments): removes everything Tony's
# one-time block added, then compares the inventory with the one the block
# took before it changed anything (goal G2a, acceptance 1 (e)).
#
# Removing derm-runner ends this very SSH session (sysadminctl -deleteUser
# kills the account's processes; acctB0_runs2.md:268), so the work runs in a
# root process of its own after the session's answer. Its result is the one
# file it leaves: /private/var/db/derm-runner-undo.txt (root, 0644), which
# names every difference from the inventory before, or says "clean". The
# research note says why, and how the result is read back (auto_G2a_P1b.md).
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH LC_ALL=C
umask 022
LIB=/usr/local/lib/derm-auto
RESULT=/private/var/db/derm-runner-undo.txt

[ "$(id -u)" = 0 ] || { echo "undo: run as root" >&2; exit 2; }
for f in "$LIB/inventory.before" "$LIB/access_ssh.before" "$LIB/remotelogin.before" "$LIB/lib/inventory.sh"; do
	[ -f "$f" ] || { echo "undo: $f is missing; nothing removed" >&2; exit 3; }
done

if [ "${1-}" != --finish ]; then
	# Copy this program out of the folder it removes, and start it detached.
	t=$(mktemp /private/tmp/derm-runner-undo.XXXXXX) || exit 4
	cat "$0" >"$t" && chmod 0700 "$t"
	(trap '' HUP PIPE; exec /bin/sh "$t" --finish) </dev/null >/dev/null 2>&1 &
	echo "undo: started (process $!); it removes derm-runner, which ends this connection"
	echo "undo: its result goes to $RESULT"
	exit 0
fi

# --finish: read what the undo needs into memory, then remove.
. "$LIB/lib/inventory.sh"
before=$(cat "$LIB/inventory.before")
ssh_before=$(cat "$LIB/access_ssh.before")
login_before=$(cat "$LIB/remotelogin.before")
left=""
note() { left="$left
LEFT: $*"; }
sleep 2

rm -f /private/etc/sudoers.d/derm-runner
visudo -c >/dev/null 2>&1 || note "visudo -c fails after the rule's removal"
rm -f /private/etc/ssh/sshd_config.d/200-derm-runner.conf
rm -rf /usr/local/etc/derm-auto

# Remote Login: back as it was (the block recorded "On" or "Off").
case $login_before in
*Off*)
	yes yes 2>/dev/null | systemsetup -setremotelogin off >/dev/null 2>&1
	systemsetup -getremotelogin 2>/dev/null </dev/null | grep -q 'Off' || note "Remote Login is not Off as before" ;;
esac

# Who may use Remote Login: back to the members before.
if [ "$ssh_before" = absent ]; then
	dseditgroup -o delete com.apple.access_ssh >/dev/null 2>&1
else
	dseditgroup -o edit -d derm-runner -t user com.apple.access_ssh >/dev/null 2>&1
	for m in $ssh_before; do
		dseditgroup -o edit -a "$m" -t user com.apple.access_ssh >/dev/null 2>&1 || note "could not add $m back to com.apple.access_ssh"
	done
fi

# The account, its home (the checkout and builds), its group.
sysadminctl -deleteUser derm-runner -secure >/dev/null 2>&1
dscl . -read /Users/derm-runner >/dev/null 2>&1 && note "the user derm-runner is still there"
dseditgroup -o delete derm-runner >/dev/null 2>&1
dscl . -read /Groups/derm-runner >/dev/null 2>&1 && note "the group derm-runner is still there"
rm -rf /usr/local/lib/derm-auto

after=$(inventory)
{
	echo "derm-runner undo, $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
	if [ "$before" = "$after" ] && [ -z "$left" ]; then
		echo "clean: the inventory equals the one before the block"
	else
		printf '%s\n' "$left" | sed '/^$/d'
		printf '%s\n' "$before" >/private/tmp/derm-runner-undo.a
		printf '%s\n' "$after" >/private/tmp/derm-runner-undo.b
		diff /private/tmp/derm-runner-undo.a /private/tmp/derm-runner-undo.b | sed 's/^/diff /'
		rm -f /private/tmp/derm-runner-undo.a /private/tmp/derm-runner-undo.b
	fi
} >"$RESULT"
chmod 0644 "$RESULT"
rm -f "$0"
DERM_EOF
cat >"$t/inventory.sh" <<'DERM_EOF'
# shellcheck shell=sh
# The Mac runner's inventory (goal G2a, acceptance 1 (e)): everything the
# one-time root block can add or change, as names, ids, modes and hashes.
# No file's content, no password and no key leaves this: a key file is listed
# by its sha256 only. Sourced by the block (before it changes anything) and by
# the undo (after it removed everything); the two lists must be equal.
# For /bin/sh and /bin/bash 3.2; macOS only; run as root.
inventory() {
	printf '== users\n'
	dscl . -list /Users UniqueID | awk '{print $1, $2}' | sort
	printf '== groups\n'
	dscl . -list /Groups PrimaryGroupID | awk '{print $1, $2}' | sort
	printf '== remote login members\n'
	if dscl . -read /Groups/com.apple.access_ssh >/dev/null 2>&1; then
		dscl . -read /Groups/com.apple.access_ssh GroupMembership NestedGroups 2>/dev/null | tr ' ' '\n' |
			grep -v -e '^$' -e ':$' | sort
	else
		printf 'no com.apple.access_ssh group\n'
	fi
	printf '== remote login\n'
	systemsetup -getremotelogin 2>&1 </dev/null
	printf '== share points\n'
	sharing -l 2>/dev/null </dev/null | sed -n 's/^name:[[:space:]]*//p' | sort
	for d in /private/etc/sudoers.d /private/etc/ssh/sshd_config.d /usr/local/lib/derm-auto /usr/local/etc/derm-auto \
		/Library/LaunchDaemons /Users; do
		printf '== %s\n' "$d"
		if [ -d "$d" ]; then
			# Names, owner, mode; a file's sha256 only in the config folders.
			depth=3
			case $d in /Users | /Library/LaunchDaemons) depth=1 ;; esac
			# Never into a person's home: /Users is read one level deep.
			find "$d" -maxdepth "$depth" 2>/dev/null | sort | while IFS= read -r p; do
				m=$(stat -f '%Sp %Su:%Sg' "$p" 2>/dev/null)
				case $d:$p in
				/private/etc/*:* | /usr/local/*:*)
					[ -f "$p" ] && m="$m $(shasum -a 256 "$p" | awk '{print $1}')" ;;
				esac
				printf '%s %s\n' "$p" "$m"
			done
		else
			printf 'absent\n'
		fi
	done
	printf '== sshd_config\n'
	shasum -a 256 /private/etc/ssh/sshd_config | awk '{print $1}'
}
DERM_EOF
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
DERM_RUNNER_BLOCK
sudo /bin/bash "$f" </dev/null; rm -f -- "$f"
