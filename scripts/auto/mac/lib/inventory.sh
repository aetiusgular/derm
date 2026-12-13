# shellcheck shell=sh
# The Mac runner's shared functions (goal G2a, acceptance 1; research note
# auto_G2a_P1b.md): the inventory, Remote Login's state, the root-only check
# and the sudoers rules. Sourced by the block (embedded in it) and by the
# undo; test_mac_runner.py runs the pure ones on Linux too.
# For /bin/sh and /bin/bash 3.2. No file's content, no password and no key
# leaves any of these: names, ids, modes and sha256 sums only.

# A time limit for a system command that could wait on something no one
# sees (review N-3): perl forks it into a process group of its own and kills
# the group after the given seconds, saying which command it was. macOS has
# no timeout(1); perl ships with it (/usr/bin/perl). Exit 124 on a timeout.
lim() {
	/usr/bin/perl -e '
		$t = shift; $p = fork; die "fork: $!" unless defined $p;
		if (!$p) { setpgrp(0, 0); exec @ARGV or exit 127 }
		$SIG{ALRM} = sub { kill "KILL", -$p; print STDERR "TIMED OUT after ${t}s: @ARGV\n"; exit 124 };
		$SIG{TERM} = sub { kill "TERM", -$p; exit 143 };
		alarm $t; waitpid($p, 0); exit($? & 127 ? 128 + ($? & 127) : $? >> 8)' "$@"
}

# Remote Login's state from `systemsetup -getremotelogin` on stdin: prints On
# or Off for exactly "Remote Login: On" or "Remote Login: Off" and nothing
# else; anything other (a Full Disk Access message, an empty answer, a second
# line) fails, and the caller stops (review H-1).
remote_login_state() {
	_rl=$(cat)
	case $_rl in
	'Remote Login: On') echo On ;;
	'Remote Login: Off') echo Off ;;
	*) return 1 ;;
	esac
}

# Whether `path` and every folder above it to / belong to root alone: owner
# uid 0, no write for group or others, no ACL that allows anything (macOS
# `ls -e`), and no symbolic link anywhere on the way (review R-1: a link is
# refused, never judged by its own mode). A part that does not exist yet is
# skipped: its parent decides. Prints the first part that fails (review H-2).
root_only() {
	_p=$1
	while :; do
		if [ -L "$_p" ]; then
			echo "$_p"
			return 1
		fi
		if [ -e "$_p" ]; then
			# shellcheck disable=SC2046 # the words of ls's line, on purpose
			set -- $(ls -ldn -- "$_p" 2>/dev/null)
			if [ $# -lt 3 ] || [ "$3" != 0 ]; then
				echo "$_p"
				return 1
			fi
			case $1 in ?????w* | ????????w* | ??????????+*)
				echo "$_p"
				return 1
				;;
			esac
			if [ "$(uname -s)" = Darwin ] && ls -lden -- "$_p" | sed 1d | grep -q ' allow '; then
				echo "$_p"
				return 1
			fi
		fi
		[ "$_p" = / ] && return 0
		_p=$(dirname -- "$_p")
	done
}

# The nested groups Remote Login's group holds, one line each, by value
# alone (review H-3): dscl's exit is not the answer. CI run 49077245930 read
# the attribute with exit 0 after deleting it, and what macOS 26's dscl
# prints for a missing attribute is NF in source. "No such key", an empty
# value or no line at all is none. A value on the next line, indented, is
# dscl's form for values with white space (derm apply.rs:1082-1084, V by run).
nested_groups() {
	dscl_read /Groups/com.apple.access_ssh NestedGroups
}

# One attribute of a record, as its values (review P-1): dscl prints
# "Key: value" on one line, or, for a value with white space, "Key:" and the
# value on the next line, indented (CI run 49081454986: RealName). Both come
# out the same here, without the indent. "No such key", an empty value, a
# failed read and no line at all give nothing (review H-3: dscl's exit is 0
# for a missing key). Several values on one line stay on that line.
dscl_read() {
	dscl . -read "$1" "$2" 2>/dev/null | awk -v k="$2" '
		index($0, k ":") == 1 { f = 1; v = substr($0, length(k) + 2); sub(/^[[:space:]]+/, "", v); if (v != "") print v; next }
		f && /^[[:space:]]/ { sub(/^[[:space:]]+/, ""); if ($0 != "") print; next }
		{ f = 0 }'
}

# A password of 40 letters and digits for sysadminctl's stdin, from a fixed
# amount of /dev/urandom (review N-3). Apple's tr -d looks for a write error
# only once its input ends (text_cmds tr/tr.c, the -d loop, then
# ferror(stdout)); fed /dev/urandom itself with SIGPIPE ignored, as a CI step
# may run, it never ends. 1024 bytes give about 248 letters and digits.
random_password() {
	_pw=$(head -c 1024 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9' | head -c 40)
	[ "${#_pw}" -eq 40 ] || return 1
	printf '%s\n' "$_pw"
	_pw=""
}

# The sudoers lines for the root steps of a step list: each program by its
# sha256 (sudoers(5) Digest_Spec, sudo 1.9.17p2) and with no arguments ("").
sudo_rules() {
	awk '$1 !~ /^#/ && NF == 3 && $2 == "root" {print $3}' "$1" | while IFS= read -r _prog; do
		_sum=$(shasum -a 256 -- "$_prog" | awk '{print $1}')
		case $_sum in [0-9a-f]*) ;; *) return 1 ;; esac
		printf 'derm-runner ALL=(root) NOPASSWD: sha256:%s %s ""\n' "$_sum" "$_prog"
	done
}

inventory() {
	printf '== users\n'
	dscl . -list /Users UniqueID | awk '{print $1, $2}' | sort
	printf '== groups\n'
	dscl . -list /Groups PrimaryGroupID | awk '{print $1, $2}' | sort
	printf '== remote login members\n'
	if dscl . -read /Groups/com.apple.access_ssh >/dev/null 2>&1; then
		{ dscl_read /Groups/com.apple.access_ssh GroupMembership; nested_groups; } | tr ' ' '\n' | grep -v '^$' | sort
	else
		printf 'no com.apple.access_ssh group\n'
	fi
	printf '== remote login\n'
	systemsetup -getremotelogin 2>/dev/null </dev/null | remote_login_state || printf 'unreadable\n'
	printf '== share points\n'
	lim 60 sharing -l 2>/dev/null </dev/null | sed -n 's/^name:[[:space:]]*//p' | sort
	# The folders above what the block installs, which it may make (review L-4).
	printf '== parents\n'
	for d in /usr/local /usr/local/lib /usr/local/etc /private/etc/ssh/sshd_config.d /private/etc/sudoers.d; do
		if [ -d "$d" ]; then printf '%s %s\n' "$d" "$(stat -f '%Sp %Su:%Sg' "$d")"; else printf '%s absent\n' "$d"; fi
	done
	for d in /private/etc/sudoers.d /private/etc/ssh/sshd_config.d /usr/local/lib/derm-auto /usr/local/etc/derm-auto \
		/Library/LaunchDaemons /Users; do
		printf '== %s\n' "$d"
		if [ -d "$d" ]; then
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
