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

# Whether a file is the runner block's own earlier sudo rule, as blocks up to
# fix round 2 wrote it at /private/etc/sudoers.d/derm-runner (fix round 3,
# R1): a regular file, not a link, root's alone up to / (root_only), and line
# by line exactly the block's form: its comment, its Defaults line, then one
# or more lines, each granting derm-runner one program in the runner's
# root-owned steps folder by its sha256, with no arguments. Nothing else, not
# a blank. The digests are not compared: they change with each program.
# Prints nothing; exit 0 only for that form.
runner_old_rule() {
	[ -f "$1" ] && [ ! -L "$1" ] || return 1
	root_only "$1" >/dev/null || return 1
	awk '
		NR == 1 { if ($0 != "# The Mac runner (derm G2a): root steps of /usr/local/lib/derm-auto/steps.list. Removed by its undo.") bad = 1; next }
		NR == 2 { if ($0 != "Defaults:derm-runner env_reset, !setenv, secure_path=\"/usr/bin:/bin:/usr/sbin:/sbin\"") bad = 1; next }
		NF == 6 && $1 == "derm-runner" && $2 == "ALL=(root)" && $3 == "NOPASSWD:" && length($4) == 71 && $6 == "\"\"" &&
			$4 ~ /^sha256:[0-9a-f]+$/ && $5 ~ /^\/usr\/local\/lib\/derm-auto\/steps\/[a-z0-9-]+$/ &&
			$0 == $1 " " $2 " " $3 " " $4 " " $5 " " $6 { next }
		{ bad = 1 }
		END { exit (bad || NR < 3) }' "$1"
}

# The Include and Match lines of sshd's own files, each with its file and
# line (review round 8): where the drop-in is read, and any Match that could
# come before its own. sshd takes keywords in any case and "Keyword=value"
# (OpenSSH 10.2p1 servconf.c, strdelim); a commented line is none. No other
# line, so no other keyword's value, is printed.
sshd_layout() {
	for _f in "$1/sshd_config" "$1"/sshd_config.d/*; do
		[ -f "$_f" ] || continue
		awk -v f="$_f" '
			{ k = tolower($1); sub(/=.*/, "", k) }
			k == "include" || k == "match" { sub(/^[[:space:]]+/, ""); print f ":" FNR ": " $0 }' "$_f"
	done
}

# The names of sshd's host keys (review P-5): ssh-keygen -A may make them
# and the undo removes those, so the inventory lists them. Names only.
host_key_names() {
	for _k in "$1"/ssh_host_*; do
		[ -e "$_k" ] && printf '%s\n' "$_k"
	done
	return 0
}

# sshd's own answer for one connection, by sshd -T -C (OpenSSH 10.2p1
# sshd.8:96-121): the user, and the address as addr and as host, since with
# UseDNS no (the default, sshd_config.5 UseDNS) sshd takes the address for
# the host name (auth.c:663-668). laddr and lport feed only Match
# LocalAddress and LocalPort, which a test spec without them leaves
# unmatched (servconf.c match_cfg_line); no file here has either.
# The keyword's case: OpenSSH 10.2p1 prints keywords in lower case
# (servconf.c keywords[]; Apple's OpenSSH-354.120.2 the same). Later ones
# print mixed case, "Port 22", "ForceCommand none": the keyword table built
# from the names in servconf.h (upstream bebc855, first in 10.4), and the
# dump's own printf literals such as "Port %d" (f6acdce6, first in 10.5). sshd reads
# keywords in any case (servconf.c parse_token, strcasecmp), so these
# readers take either; values are compared exactly (review round 9).
# sshd_key <keyword>: sshd -T's lines (stdin) for that keyword, the keyword
# written in lower case, the value as printed.
sshd_key() {
	awk -v k="$1" 'tolower($1) == k { sub(/^[^[:space:]]+/, k); print }'
}
# Prints sshd's lines; when sshd gives no configuration (any exit but 0, or
# no Port line: dump_config prints it first, servconf.c), prints what it said
# instead: its exit, its stderr, its first 20 lines as printed and the first
# word of every line, sorted (sshd -T holds no secret: keywords, paths and
# algorithm names), and what it says with no -C; and fails (review R9-1).
sshd_t() {
	_spec="user=$1,host=$2,addr=$2"
	_out=$(sshd -T -C "$_spec" 2>/dev/null)
	_rc=$?
	if [ "$_rc" = 0 ] && [ -n "$(printf '%s\n' "$_out" | sshd_key port)" ]; then
		printf '%s\n' "$_out"
		return 0
	fi
	echo "STOP: sshd -T -C $_spec: exit $_rc, $(printf '%s' "$_out" | grep -c '') lines, no configuration this check reads"
	sshd -T -C "$_spec" 2>&1 >/dev/null | head -n 10 | sed 's/^/  sshd said: /'
	echo "sshd -T's first 20 lines, as printed:"
	printf '%s\n' "$_out" | head -n 20
	echo "sshd -T's keywords: $(printf '%s\n' "$_out" | awk 'NF {print $1}' | sort | paste -sd' ' -)"
	_out=$(sshd -T 2>/dev/null)
	echo "  sshd -T alone: exit $?, $(printf '%s' "$_out" | grep -c '') lines, $(printf '%s\n' "$_out" | sshd_key forcecommand)"
	return 1
}

# The read-back of sshd for derm-runner (review M-3, round 8):
#   sshd_readback <user> <rig address> <forced command> <key file> <AllowUsers entries>
# From the rig's address, each value must be exactly the drop-in's and
# AllowUsers exactly the entries given. From a wrong address (192.0.2.1,
# RFC 5737, never a rig's) the forced command still holds, since the Match
# is by user alone, and AllowUsers, whose entries are literal user@address
# pairs, has none it could match, so sshd refuses the user there before any
# key is read (sshd_config.5:164-185; auth.c:163-175). Prints each line it
# checked; a line "STOP: ..." says what differs, and it fails.
sshd_readback() {
	_u=$1 _a=$2 _fc=$3 _kf=$4 _allow=$5 _wrong=192.0.2.1
	# shellcheck disable=SC2086 # the entries, one word each, on purpose
	_want=$(printf '%s\n' $_allow | sort | paste -sd' ' -)
	for _from in "$_a" "$_wrong"; do
		if ! _T=$(sshd_t "$_u" "$_from"); then
			printf '%s\n' "$_T"
			return 1
		fi
		for _kv in "forcecommand $_fc" "authorizedkeysfile $_kf" "authenticationmethods publickey" \
			"passwordauthentication no" "kbdinteractiveauthentication no" "disableforwarding yes" "permittty no" \
			"permituserrc no" "permittunnel no"; do
			_got=$(printf '%s\n' "$_T" | sshd_key "${_kv%% *}" | paste -sd'|' -)
			if [ "$_got" != "$_kv" ]; then
				echo "STOP: sshd for $_u from $_from: ${_kv%% *} is \"$_got\", not \"$_kv\""
				return 1
			fi
			[ "$_from" = "$_a" ] && echo "$_got"
		done
		_got=$(printf '%s\n' "$_T" | sshd_key allowusers | awk '{print $2}' | sort | paste -sd' ' -)
		if [ "$_got" != "$_want" ]; then
			echo "STOP: sshd for $_u from $_from: allowusers is \"$_got\", not \"$_want\""
			return 1
		fi
		[ "$_from" = "$_a" ] && echo "allowusers $_got"
	done
	for _e in $_want; do
		case ${_e#"$_u"@} in
		"$_e" | '' | *[!0-9a-f.:]*)
			echo "STOP: the AllowUsers entry $_e is not one address for $_u"
			return 1
			;;
		"$_wrong")
			echo "STOP: AllowUsers lets $_u in from $_wrong"
			return 1
			;;
		esac
	done
	echo "from $_wrong: AllowUsers refuses $_u (it names $_want alone); forcecommand $_fc holds there too"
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
	printf '== ssh host keys\n'
	host_key_names /private/etc/ssh
	printf '== sshd_config\n'
	shasum -a 256 /private/etc/ssh/sshd_config | awk '{print $1}'
}

# Cron's and at's deny files, given by path: for each a line with its mode,
# owner, group, size, flags and sha256, then one for every flag, extended
# attribute (its size and sha256) and entry of its access list. The flags' number
# is there for those that have no name, less the 32 of compressed; the attribute
# that same_lists lets off goes by its name alone.
deny_files() {
	for _f in "$@"; do
		{ _s=$(stat -f '%Sp %Su:%Sg %z %f %Sf' "$_f") && _h=$(shasum -a 256 <"$_f") && _x=$(ls -lde@ "$_f"); } 2>/dev/null || _s=""
		# shellcheck disable=SC2086 # stat's five words, on purpose
		set -- $_s
		[ $# = 5 ] && [ "$4" -ge 0 ] 2>/dev/null || {
			# Absent only when that is why the lookup failed.
			/usr/bin/perl -e 'exit(lstat($ARGV[0]) || !$!{ENOENT})' "$_f" && _s=absent || _s="not read"
			printf '%s %s\n' "$_f" "$_s"
			continue
		}
		printf '%s %s %s %s bytes, flags %s, sha256 %s\n' "$_f" "$1" "$2" "$3" "$(($4 & -33))" "${_h%% *}"
		# ls: the file's line, a tab before each attribute, then the access list.
		printf '%s\n%s\n' "$5" "$_x" | LC_ALL=C awk '
			NR == 1 { n = split($0, w, ","); for (i = 1; i <= n; i++) if (w[i] != "-") print "flag " w[i]; next }
			NR == 2 { next }
			sub(/^\t/, "") { sub(/\t[^\t]*$/, ""); print "attribute " $0; next }
			{ sub(/^ */, ""); print "access " $0 }' | while IFS= read -r _l; do
			case $_l in
			'attribute com.apple.provenance') ;;
			attribute*)
				_v=$(xattr -px "${_l#attribute }" "$_f") && _l="$_l $(printf %s "$_v" | /usr/bin/perl -MDigest::SHA=sha256_hex -e '
					$_ = pack "H*", join "", map { split } <STDIN>; print length($_), " bytes, sha256 ", sha256_hex($_)')" || _l="$_l not read"
				;;
			esac
			printf '%s\n' "$_l"
		done | LC_ALL=C tr -c ' -~\n' '?' | LC_ALL=C sort | sed "s|^|$_f |"
	done
}

# Whether two such lists, files, are the same; prints what came or went. Of a
# deny file two things, by these names and no others, are a note: macOS itself
# changes them in a file that is written (why: DenyFiles, test_mac_runner.py).
same_lists() { # <before> <after>
	_bad=0
	grep -q . "$1" && grep -q . "$2" || {
		echo "diff: a list is empty"
		return 1
	}
	cmp -s "$1" "$2" || diff "$1" "$2" | LC_ALL=C awk '
		!/^[<>] / { next }
		{ seen = 1; what = substr($0, length($1 $2) + 3) }
		$2 ~ /\/(cron|at)\.deny$/ && (what == "flag compressed" || what == "attribute com.apple.provenance") {
			print "note: " $2 ": " what ($1 == "<" ? " went" : " came") " (macOS\047s own, not compared)"
			next
		}
		{ print "diff " $0; bad = 1 }
		END { exit (bad || !seen) }' || _bad=1
	# Not read twice is not the same.
	grep -hE '^/.* not read$' "$1" "$2" && _bad=1
	return "$_bad"
}
