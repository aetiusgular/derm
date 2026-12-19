# ---- Tony: edit the four lines below (MODE, RIG_KEY, RIG_ADDR, FLOOR_GB), nothing else
MODE='PICK: check or install'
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
# MODE (Tony, 13 Dec 22:54 PST): "check" runs the read-only check, which
# reads every value the block parses before it writes, prints each one, and
# changes nothing; "install" runs the block. Anything else stops, so a paste
# with MODE not set runs neither.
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
# The runner's sudo rule (fix round 3, R1): a name outside derm's derm-*
# names in sudoers.d, which derm's root copy refuses an install beside unless
# it is derm-<person> (root_cmd.rs other_rules); run m-20261219-0142 stopped
# there on the old name. No "." and no trailing "~": sudo's includedir skips
# those names (sudoers(5); sudo's toke.l, read_dir_files). Blocks up to fix
# round 2 wrote the rule at OLD_SUDOERS; step 6 takes that file out only
# when it is their own (runner_old_rule), after the new one is in place.
SUDOERS=/private/etc/sudoers.d/mac-runner
OLD_SUDOERS=/private/etc/sudoers.d/derm-runner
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
# The shared functions (lib/inventory.sh), here so the check has them too.
#@INVENTORY@

# The read-only check, MODE='check' (Tony, 13 Dec 22:54 PST, with two
# conditions). It runs only reads, the ones the block parses before it writes:
# no file, no temp file, no account, group, rule or setting is changed, and
# the inventory is taken before and after and must be the same (condition 1).
# Each value it read is one line, "pass key: value" or "stop key: value [the
# block would stop: <the block's own stop text>]", in a fixed order with fixed
# keys: names, ids, modes, sha256 sums and parsed settings, never a key, a
# password or a file's content (condition 2). check-compare.py compares two.
# A read the check cannot make without writing is "skip key: why" (the
# driver, on 84b59d32), and the last line counts the skipped reads.
ck_stop="" ck_skipped=""
ck() { # <pass|stop|skip> <key> <value> [the block's stop text]
	if [ "$1" = stop ]; then
		printf 'stop %s: %s [the block would stop: %s]\n' "$2" "${3:-(none)}" "$4"
		[ -n "$ck_stop" ] || ck_stop=$4
	elif [ "$1" = skip ]; then
		printf 'skip %s: %s\n' "$2" "$3"
		ck_skipped="${ck_skipped:+$ck_skipped }$2"
	else
		printf 'pass %s: %s\n' "$2" "${3:-(none)}"
	fi
}
ck_lines() { # <key>: one pass line for each line of stdin that is not blank,
	# without its leading blanks, so each value starts with what was read.
	_n=0
	while IFS= read -r _l; do
		_l=${_l#"${_l%%[![:space:]]*}"}
		[ -n "$_l" ] || continue
		printf 'pass %s: %s\n' "$1" "$_l"
		_n=$((_n + 1))
	done
	[ "$_n" -gt 0 ] || printf 'pass %s: (none)\n' "$1"
}
check_only() {
	# Review round 31's nit: the paste's own outer sudo writes Tony's sudo
	# timestamp and its log line before main runs, in either mode.
	echo "derm-runner check: read-only; nothing the block reads or installs is changed (the paste's own sudo still writes your sudo timestamp and a log line, as any sudo does)"
	ck pass mode check
	if [ "$(id -u)" = 0 ]; then ck pass uid 0; else ck stop uid "$(id -u)" "run it as root (sudo)"; fi
	if [ "$(uname -s)" = Darwin ]; then ck pass os Darwin; else
		ck stop os "$(uname -s)" "macOS only"
		echo "stop check: STOPPED: $ck_stop"
		echo "derm-runner check: STOPPED: $ck_stop" >&2
		return 1
	fi
	_v=$(sw_vers -productVersion)
	case $_v in 26.* | 27.*) ck pass macos_version "$_v" ;; *) ck stop macos_version "$_v" "written for macOS 26 and 27, this is $_v" ;; esac
	ck pass macos_build "$(sw_vers -buildVersion)"
	ck pass darwin_release "$(uname -r)"
	ck pass arch "$(uname -m)"
	# From stdin: no temp file (ssh-keygen.c do_fingerprint, "-" is stdin).
	# Its size, its SHA256 fingerprint and its type: no key, no comment.
	_fp=$(printf '%s\n' "$RIG_KEY" | ssh-keygen -l -f - 2>/dev/null) &&
		ck pass rig_key "$(printf '%s\n' "$_fp" | awk '{print $1, $2, $NF}')" ||
		ck stop rig_key unreadable "ssh-keygen does not read RIG_KEY as a public key"
	ck pass rig_addr "$RIG_ADDR"
	ck pass floor_gb "$FLOOR_GB"
	for _t in perl sysadminctl dseditgroup dscl systemsetup createhomedir sharing ssh-keygen sshd visudo sudo shasum stat df; do
		_w=$(command -v "$_t") && ck pass tool "$_t $_w" || ck stop tool "$_t absent" "$_t is not there"
	done
	if lim 10 /usr/bin/true; then ck pass lim "perl's time limit runs"; else ck stop lim "does not run" "perl's time limit (lim) does not run"; fi
	# The perl lim runs, /usr/bin/perl, not one earlier on a PATH (Tony's
	# 27.2.1: v5.34.1). lim uses only core functions: fork, setpgrp, exec,
	# alarm, kill, waitpid and %SIG (perlfunc, Perl 5.34.1).
	_pv=$(/usr/bin/perl -v 2>/dev/null | sed -n 's/.*(\(v[0-9][0-9.]*\)).*/\1/p' | head -n 1)
	ck pass perl_version "${_pv:-unreadable}"
	_before=$(inventory) || ck stop inventory failed "the inventory failed"
	ck pass inventory_before_sha256 "$(printf '%s\n' "$_before" | shasum -a 256 | awk '{print $1}')"
	printf '%s\n' "$_before" | ck_lines inventory
	# Step 1's reads, and step 3's choice of an id.
	if dscl . -read "/Users/$R" >/dev/null 2>&1; then
		ck pass derm_runner "present, uid $(dscl_read "/Users/$R" UniqueID)"
	else
		ck pass derm_runner absent
		_ids=$( { dscl . -list /Users UniqueID; dscl . -list /Groups PrimaryGroupID; } | awk '{print $2}')
		_id=""
		for _n in $(seq 510 599); do
			printf '%s\n' "$_ids" | grep -qx "$_n" && continue
			_id=$_n
			break
		done
		if [ -n "$_id" ]; then ck pass free_id "$_id"; else ck stop free_id none "no free id from 510 to 599"; fi
	fi
	if dscl . -read /Groups/com.apple.access_ssh >/dev/null 2>&1; then
		ck pass access_ssh_group present
		dscl_read /Groups/com.apple.access_ssh GroupMembership | tr ' ' '\n' | ck_lines access_ssh_member
		_ng=$(nested_groups | paste -sd' ' -)
		if [ -z "$_ng" ]; then ck pass access_ssh_nested none; else
			ck stop access_ssh_nested "$_ng" "Remote Login allows a group (NestedGroups); set Only these users to people in System Settings, then run this again"
		fi
	elif [ "$CI" = 1 ]; then
		ck pass access_ssh_group "absent (CI makes it)"
	else
		ck stop access_ssh_group absent "no com.apple.access_ssh group: in System Settings, Sharing, Remote Login, choose Only these users, then run this again"
	fi
	# Exactly On or Off; anything else is Full Disk Access's message or worse.
	if _rl=$(systemsetup -getremotelogin 2>/dev/null </dev/null | remote_login_state); then
		ck pass remote_login "$_rl"
	else
		ck stop remote_login unreadable "systemsetup -getremotelogin does not answer \"Remote Login: On\" or \"Remote Login: Off\"; nothing changed. If it asks for Full Disk Access, grant it to your terminal app in System Settings, Privacy & Security, Full Disk Access, then run this again"
	fi
	# Step 2a's folders, and the folders above them.
	for _p in / /usr /usr/local /usr/local/lib /usr/local/etc "$LIB" "$ETC" /private/etc/ssh /private/etc/ssh/sshd_config.d /private/etc/sudoers.d; do
		if [ -e "$_p" ]; then ck pass folder "$_p $(stat -f '%Sp %Su:%Sg' "$_p")"; else ck pass folder "$_p absent"; fi
	done
	for _p in "$LIB" "$ETC" /private/etc/ssh/sshd_config.d /private/etc/sudoers.d; do
		if _bad=$(root_only "$_p"); then ck pass root_only "$_p"; else
			ck stop root_only "$_p ($_bad)" "$_bad is not root's alone (owner, group or other write, or an ACL); nothing installed"
		fi
	done
	# sshd: its version, where it reads the drop-in, its host keys, and its
	# answer for the admin running this from the rig's address, by the
	# readers the read-back uses (sshd_t, sshd_key).
	ck pass sshd_version "$(sshd -V 2>&1 | head -n 1)"
	# Apple's stock file has one sum on 26.7.3 and 27.0.1 (review round 31).
	if [ -f /private/etc/ssh/sshd_config ]; then
		ck pass sshd_config_sha256 "$(shasum -a 256 /private/etc/ssh/sshd_config | awk '{print $1}')"
	else
		ck pass sshd_config_sha256 absent
	fi
	sshd_layout /private/etc/ssh | ck_lines sshd_layout
	host_key_names /private/etc/ssh | ck_lines host_key
	_adm=${SUDO_USER:-root}
	_kws="port allowusers forcecommand authorizedkeysfile authenticationmethods passwordauthentication
		kbdinteractiveauthentication disableforwarding permittty permituserrc permittunnel usepam"
	# With no host key, sshd -t and -T exit before they print (OpenSSH
	# 10.3p1 sshd.c:1670-1673), and the check writes no key to get past it.
	if [ -z "$(host_key_names /private/etc/ssh)" ]; then
		ck skip sshd_t "not read: no host keys yet; the block makes them in step 5 with ssh-keygen -A and reads sshd back in step 8"
	elif ! sshd -t >/dev/null 2>&1; then
		ck stop sshd_t "sshd -t fails" "sshd -t refuses the configuration"
	elif _T=$(sshd_t "$_adm" "$RIG_ADDR"); then
		ck pass sshd_t "user=$_adm,host=$RIG_ADDR,addr=$RIG_ADDR"
		ck pass sshd_t.keyword_case "$(printf '%s\n' "$_T" | awk 'NR == 1 {print ($1 ~ /^[a-z]+$/) ? "lower" : "mixed"}')"
		for _k in $_kws; do
			ck pass "sshd_t.$_k" "$(printf '%s\n' "$_T" | sshd_key "$_k" | sed 's/^[^ ]* *//' | paste -sd'|' -)"
		done
	else
		printf '%s\n' "$_T" | ck_lines sshd_t.said
		ck stop sshd_t "no configuration" "sshd's answer for derm-runner is not the drop-in's (the lines above)"
	fi
	# Review round 31, RC-4: sshd -G -T -C, for the same spec, always. -G
	# prints the configuration before host keys are loaded (OpenSSH 10.3p1
	# sshd.c:1566-1567, before :1670-1673), so on a Mac with no host keys it
	# alone shows sshd's keyword case and values. -C needs -T, -G or not
	# (sshd.c:1506-1508; CI run 49246108006: -G -C gave nothing on 27.0.1).
	# It writes nothing. It is not what the block reads: step 8 reads -T.
	_spec="user=$_adm,host=$RIG_ADDR,addr=$RIG_ADDR"
	_G=$(sshd -G -T -C "$_spec" 2>/dev/null)
	if [ -n "$(printf '%s\n' "$_G" | sshd_key port)" ]; then
		ck pass sshd_g "$_spec (sshd -G -T: parsed without host keys; not what the block reads)"
		ck pass sshd_g.keyword_case "$(printf '%s\n' "$_G" | awk 'NR == 1 {print ($1 ~ /^[a-z]+$/) ? "lower" : "mixed"}')"
		for _k in $_kws; do
			ck pass "sshd_g.$_k" "$(printf '%s\n' "$_G" | sshd_key "$_k" | sed 's/^[^ ]* *//' | paste -sd'|' -)"
		done
	else
		ck skip sshd_g "sshd -G -T -C did not answer with a configuration; not what the block reads"
	fi
	# sudo: its version, the current files as visudo reads them, and what
	# the admin running this may run (rules, not secrets).
	ck pass sudo_version "$(sudo -V | head -n 1)"
	if _vc=$(visudo -c 2>&1); then printf '%s\n' "$_vc" | ck_lines visudo_c; else
		printf '%s\n' "$_vc" | ck_lines visudo_c.said
		ck stop visudo_c fails "visudo -c fails"
	fi
	# The runner's rule and its earlier name (fix round 3, R1): what step 6
	# will do with each. Names and the verdict only, never the rule's text.
	if [ -e "$SUDOERS" ]; then ck pass sudoers_rule "$SUDOERS present"; else ck pass sudoers_rule "$SUDOERS absent"; fi
	if [ -e "$OLD_SUDOERS" ] || [ -L "$OLD_SUDOERS" ]; then
		if runner_old_rule "$OLD_SUDOERS"; then
			ck pass sudoers_old "$OLD_SUDOERS present, the block's own earlier rule: the install removes it once $SUDOERS is in place"
		else
			ck pass sudoers_old "$OLD_SUDOERS present, NOT the block's own earlier rule: the install leaves it, and derm's install refuses while it is there"
		fi
	else
		ck pass sudoers_old "$OLD_SUDOERS absent"
	fi
	ck pass admin "$_adm"
	sudo -l -U "$_adm" 2>/dev/null | sed -n '/may run/,$p' | sed 1d | sed 's/^[[:space:]]*//' | ck_lines sudo_l_admin
	# mac-run refuses every step below the floor.
	_free=$(df -Pk /Users | awk 'NR == 2 {printf "%d", $4 / 1048576}')
	if [ "${_free:-0}" -ge "$FLOOR_GB" ]; then ck pass free_gb "$_free"; else
		ck stop free_gb "$_free" "free on /Users is $_free GB, below FLOOR_GB $FLOOR_GB: mac-run would run no step"
	fi
	# Condition 1: nothing changed, by the inventory itself.
	_after=$(inventory) || ck stop inventory failed "the inventory failed"
	ck pass inventory_after_sha256 "$(printf '%s\n' "$_after" | shasum -a 256 | awk '{print $1}')"
	if [ "$_before" = "$_after" ]; then ck pass inventory_unchanged yes; else ck stop inventory_unchanged no changed; fi
	if [ -n "$ck_stop" ]; then
		echo "stop check: STOPPED: $ck_stop"
		echo "derm-runner check: STOPPED: $ck_stop" >&2
		return 1
	fi
	# shellcheck disable=SC2086 # one word per skipped key, on purpose
	set -- $ck_skipped
	echo "pass check: done, $# not read${ck_skipped:+: $ck_skipped}; nothing changed"
	return 0
}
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
# MODE, Tony's third line: the check exits here, before any line that writes.
case $MODE in
'check') CHECK=1 ;;
'install') CHECK=0 ;;
*) stop "MODE is \"$MODE\": set it to check for the read-only check, or to install for the block" ;;
esac
[ "$CHECK" = 1 ] && { check_only; exit $?; }
[ "$(id -u)" = 0 ] || stop "run it as root (sudo)"
[ "$(uname -s)" = Darwin ] || stop "macOS only"
case $(sw_vers -productVersion) in 26.* | 27.*) ;; *) stop "written for macOS 26 and 27, this is $(sw_vers -productVersion)" ;; esac
kt=$(mktemp /private/tmp/derm-runner-key.XXXXXX) || stop "mktemp"
printf '%s\n' "$RIG_KEY" >"$kt"
fp=$(ssh-keygen -l -f "$kt" 2>/dev/null) || { rm -f -- "$kt"; stop "ssh-keygen does not read RIG_KEY as a public key"; }
rm -f -- "$kt"

# G2a line 6: a pin still at its placeholder (all zeros, before the CI run
# that makes the artifact) is never installed on a person's Mac.
#@PINCOMMIT@
case $PIN_COMMIT in
0000000000000000000000000000000000000000) [ "$CI" = 1 ] || stop "the g2a-bridge pin is still its placeholder; this block is not the one to run" ;;
esac

# 1. The inventory before anything changes; kept from the first run only.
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
install -o root -g wheel -m 0755 "$t/g2a-bridge" "$LIB/steps/g2a-bridge"
install -o root -g wheel -m 0755 "$t/g2a-bridge-result" "$LIB/steps/g2a-bridge-result"
# G2a line 6 (Tony, 18 Dec): root's pin of the one artifact g2a-bridge runs.
install -o root -g wheel -m 0644 "$t/g2a-bridge.pin" "$ETC/g2a-bridge.pin"
install -o root -g wheel -m 0644 "$t/inventory.sh" "$LIB/lib/inventory.sh"
printf '%s\n' "$FLOOR_GB" >"$t/floor-gb"
install -o root -g wheel -m 0644 "$t/floor-gb" "$LIB/floor-gb"
for f in mac-run:mac-run steps.list:steps.list versions:steps/versions undo:steps/undo macinfo:steps/macinfo \
	g2a-bridge:steps/g2a-bridge g2a-bridge-result:steps/g2a-bridge-result inventory.sh:lib/inventory.sh \
	floor-gb:floor-gb; do
	# Review R11-1: a file that differs may be the undo itself; no undo is offered.
	cmp -s "$t/${f%%:*}" "$LIB/${f#*:}" || {
		undo_ready=0
		stop "installed $f differs from the block's copy"
	}
done
cmp -s "$t/g2a-bridge.pin" "$ETC/g2a-bridge.pin" || {
	undo_ready=0
	stop "installed g2a-bridge.pin differs from the block's copy"
}
for f in mac-run steps.list versions undo macinfo g2a-bridge g2a-bridge-result g2a-bridge.pin inventory.sh floor-gb; do rm -f -- "${t:?}/$f"; done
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
# never a shell. Fix round 3 (R1): the rule is written to a temporary name
# with a "." (sudo never reads it), checked with visudo -cf, moved into place
# in one rename, and only then is the earlier name taken out, and only when
# it is the block's own earlier rule. So there is never a moment with no
# rule, and a rule visudo refuses never replaces a working one.
step "6: sudo"
{
	echo "# The Mac runner (derm G2a): root steps of $LIB/steps.list. Removed by its undo."
	echo "Defaults:$R env_reset, !setenv, secure_path=\"/usr/bin:/bin:/usr/sbin:/sbin\""
	# Each program pinned by its sha256 (review H-2; sudoers(5) Digest_Spec).
	sudo_rules "$LIB/steps.list" || stop "no digest for a root step"
} >"$SUDOERS.new"
visudo -cf "$SUDOERS.new" >/dev/null || { rm -f -- "$SUDOERS.new"; stop "visudo -cf refuses the rule"; }
# A failed chown, chmod or mv stops here, before the earlier rule is
# touched (fix round 4, review L1).
chown root:wheel "$SUDOERS.new" && chmod 0440 "$SUDOERS.new" && mv -f "$SUDOERS.new" "$SUDOERS" ||
	{ rm -f -- "$SUDOERS.new"; stop "the rule could not be put in place"; }
visudo -c >/dev/null || stop "visudo -c fails"
old_rule=absent
if [ -e "$OLD_SUDOERS" ] || [ -L "$OLD_SUDOERS" ]; then
	if runner_old_rule "$OLD_SUDOERS"; then
		rm -f -- "$OLD_SUDOERS"
		visudo -c >/dev/null || stop "visudo -c fails after the earlier rule's removal"
		old_rule=removed
		echo "derm-runner block: removed the runner's earlier rule $OLD_SUDOERS ($SUDOERS is in its place)"
	else
		old_rule=left
		echo "derm-runner block: LEFT $OLD_SUDOERS: it is not this block's own earlier rule, so the block does not touch it. derm's install refuses while it is there. Read it with: sudo cat $OLD_SUDOERS, and tell the driver."
	fi
fi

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
# The setter's exit status and first line are kept for step 8's stop: on
# Tony's 27.2.1 it did not take, and its words were thrown away (2.7w).
now=$(systemsetup -getremotelogin 2>/dev/null </dev/null | remote_login_state) || now=unreadable
setter="not run: Remote Login read On"
if [ "$now" != On ]; then
	said=$(lim 120 systemsetup -f -setremotelogin on 2>&1 </dev/null)
	setter="exit $?: $(printf '%s\n' "$said" | sed -n 1p)"
fi

# 8. Read back. Each value is compared with what it must be, and any
# difference stops the block (review M-3). Prints names, ids, modes and
# hashes; no secret.
step "8: read back"
echo "== derm-runner"
id "$R"
dscl . -read "/Users/$R" UniqueID PrimaryGroupID UserShell NFSHomeDirectory IsHidden
echo "== root's files"
for f in "$LIB/mac-run" "$LIB/steps.list" "$LIB/steps/versions" "$LIB/steps/undo" "$LIB/steps/macinfo" "$LIB/steps/g2a-bridge" \
	"$LIB/steps/g2a-bridge-result" "$LIB/lib/inventory.sh" "$LIB/floor-gb" "$ETC/g2a-bridge.pin" "$KEYS" "$DROPIN" "$SUDOERS"; do
	printf '%s %s %s\n' "$(stat -f '%Sp %Su:%Sg' "$f")" "$(shasum -a 256 "$f" | awk '{print $1}')" "$f"
	bad=$(root_only "$f") || stop "$bad is not root's alone"
done
for f in "$LIB/mac-run" "$LIB/steps.list" "$LIB/steps/versions" "$LIB/steps/undo" "$LIB/steps/macinfo" "$LIB/steps/g2a-bridge" \
	"$LIB/steps/g2a-bridge-result" "$ETC/g2a-bridge.pin" "$LIB/lib" "$LIB/steps" "$LIB" "$KEYS" "$ETC" \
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
	stop "Remote Login reads $now: turn it on in System Settings, General, Sharing (Only these users: derm-runner; Allow full disk access for remote users: off), then run this again. Step 7's systemsetup -setremotelogin on: $setter"
echo "Remote Login: On; members: $m"
echo "== floor $(cat "$LIB/floor-gb") GB; free on /Users: $(df -Pk /Users | awk 'NR == 2 {printf "%d GB", $4 / 1048576}')"
[ "$old_rule" = left ] && echo "derm-runner block: WARNING: LEFT $OLD_SUDOERS, not this block's own earlier rule; derm's install refuses while it is there. Tell the driver."
echo "While the runner exists, no account but derm-runner, from the rig's address $RIG_ADDR, can log in to this Mac over SSH."
echo "After the runner's undo step, read its result with: cat /private/var/db/derm-runner-undo.txt"
echo "derm-runner block: done"
}
main "$@"
