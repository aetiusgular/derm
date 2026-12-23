derm_runner_block() {
/bin/cat <<'DERM_RUNNER_BLOCK'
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
PIN_COMMIT='5b35b6b0e840515fa217e8451aac7d0394499b9c'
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
SELF=/usr/local/lib/derm-auto/mac-run
OWNER=0
TOP=/
SPACE=/Users
SUDO=/usr/bin/sudo
PATH=/usr/bin:/bin:/usr/sbin:/sbin
# The client's LANG and LC_* (AcceptEnv) never shape a pattern here (review L-1).
LC_ALL=C
export PATH LC_ALL
umask 077

say() { printf 'mac-run: %s\n' "$*"; }
refuse() { say "refused: $*"; exit 64; }

# What root alone may change: owned by OWNER, no write for group or others,
# no ACL, not a link. Each folder above it too, up to /.
held() {
	f=$1
	while :; do
		# A link anywhere on the way is refused, not judged (review R-1).
		[ -L "$f" ] && return 1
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

# Itself and its folders: a mac-run in a folder someone else can write could
# have been replaced, so it fails closed (review H-2; sudoers pins the root
# programs by digest, which a replaced mac-run cannot change).
held "$SELF" || refuse "mac-run's own folders are not root's alone"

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
macinfo runner /usr/local/lib/derm-auto/steps/macinfo
g2a-bridge root /usr/local/lib/derm-auto/steps/g2a-bridge
g2a-bridge-result runner /usr/local/lib/derm-auto/steps/g2a-bridge-result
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
# The sudo rule's name, and the name blocks up to fix round 2 gave it
# (fix round 3, R1; block-body.sh says why).
SUDOERS=/private/etc/sudoers.d/mac-runner
OLD_SUDOERS=/private/etc/sudoers.d/derm-runner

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
# What the block made beside its own files (none may be missing: older
# blocks did not record them, so absent means none).
hostkeys=$(cat "$LIB/hostkeys.made" 2>/dev/null)
parents=$(cat "$LIB/parents.made" 2>/dev/null)
groups=$(cat "$LIB/groups.made" 2>/dev/null)
left=""
note() { left="$left
LEFT: $*"; }
sleep 2

# The runner's sudo rule: its own name, and the earlier name only when that
# file is the block's own earlier rule (runner_old_rule); anything else there
# is not the runner's and stays, named.
rm -f -- "$SUDOERS"
if [ -e "$OLD_SUDOERS" ] || [ -L "$OLD_SUDOERS" ]; then
	if runner_old_rule "$OLD_SUDOERS"; then
		rm -f -- "$OLD_SUDOERS"
	else
		note "$OLD_SUDOERS is not the runner's own earlier rule; left as it is"
	fi
fi
visudo -c >/dev/null 2>&1 || note "visudo -c fails after the rule's removal"
rm -f /private/etc/ssh/sshd_config.d/200-derm-runner.conf
rm -rf /usr/local/etc/derm-auto

# Remote Login: back exactly as it was. The block recorded "On" or "Off"
# and stopped on anything else (review H-1); -f answers systemsetup's
# question so nothing waits on a terminal. Setting it "Requires Full Disk
# Access privileges" (systemsetup(8)), which a run over SSH does not have,
# and on Tony's 27.2.1 the block's own setter did not take (2.7w). So when
# it is not back, the result says which state it is in, names the switch,
# and keeps systemsetup's first line.
case $login_before in
On | Off)
	want=$(echo "$login_before" | tr A-Z a-z)
	said=$(lim 120 systemsetup -f -setremotelogin "$want" 2>&1 </dev/null | sed -n 1p)
	now=$(systemsetup -getremotelogin 2>/dev/null </dev/null | remote_login_state) || now=unreadable
	if [ "$now" != "$login_before" ]; then
		case $now in
		On) is="is still On" ;;
		Off) is="is Off" ;;
		*) is="reads neither On nor Off" ;;
		esac
		note "Remote Login $is; it was $login_before before the block. Turn it $want by hand: System Settings, General, Sharing, Remote Login $want. systemsetup said: ${said:-nothing}"
	fi ;;
*) note "Remote Login's state before is not On or Off ($login_before); left as it is" ;;
esac

# Who may use Remote Login: back to the members before. Review round 36,
# B2-1: with no com.apple.access_ssh group every account may log in over
# SSH ("All users"), so the group goes only when Remote Login reads Off;
# otherwise it stays, without derm-runner, and the result says why.
# Review round 37, B2-2: each take-out of derm-runner is checked by reading
# the group's members back, by value.
runner_out() {
	dseditgroup -o edit -d derm-runner -t user com.apple.access_ssh >/dev/null 2>&1
	for _m in $(dscl_read /Groups/com.apple.access_ssh GroupMembership); do
		[ "$_m" = derm-runner ] && { note "derm-runner is still in com.apple.access_ssh"; return 1; }
	done
	return 0
}
if [ "$ssh_before" = absent ]; then
	rl=$(systemsetup -getremotelogin 2>/dev/null </dev/null | remote_login_state) || rl=unreadable
	if [ "$rl" = Off ]; then
		dseditgroup -o delete com.apple.access_ssh >/dev/null 2>&1
	else
		runner_out && w=", without derm-runner" || w=""
		note "com.apple.access_ssh kept$w: Remote Login reads $rl, and without the group every account could log in over SSH; turn Remote Login off, then delete the group in System Settings if you want"
	fi
else
	runner_out
	for m in $ssh_before; do
		dseditgroup -o edit -a "$m" -t user com.apple.access_ssh >/dev/null 2>&1 || note "could not add $m back to com.apple.access_ssh"
	done
fi

# The account, its home (the checkout and builds), its group.
# Plain -deleteUser removes the user and its home (V: root-macos.sh
# "sysadminctl -deleteUser (step 19)", green on CI). The secure option is not used: an
# SSD does no targeted overwrite (Apple engineer, developer.apple.com/forums
# thread 831372), and the home holds builds, no secret.
lim 300 sysadminctl -deleteUser derm-runner >/dev/null 2>&1 </dev/null
dscl . -read /Users/derm-runner >/dev/null 2>&1 && note "the user derm-runner is still there"
dseditgroup -o delete derm-runner >/dev/null 2>&1
dscl . -read /Groups/derm-runner >/dev/null 2>&1 && note "the group derm-runner is still there"
for g in $groups; do
	dscl . -read "/Groups/$g" >/dev/null 2>&1 || continue
	case $g in
	com.apple.sharepoint.group.*) lim 60 dseditgroup -o delete "$g" >/dev/null 2>&1 </dev/null || note "the group $g is still there" ;;
	*) note "the group $g came with derm-runner and is left: not a share point's" ;;
	esac
done
for k in $hostkeys; do
	case $k in /private/etc/ssh/ssh_host_*) rm -f -- "$k" ;; esac
done
rm -rf /usr/local/lib/derm-auto
# The g2a-bridge step's result, and its lock if a run stopped without its end.
rm -f /private/var/db/derm-g2a-bridge.txt /private/var/db/derm-g2a-bridge.txt.part
rm -rf /private/var/db/derm-g2a-bridge.lock
# The parents install -d made, deepest first, only if empty.
for p in $(printf '%s\n' $parents | sort -r); do
	case $p in /usr/local | /usr/local/lib | /usr/local/etc) rmdir -- "$p" 2>/dev/null || note "$p is not empty" ;; esac
done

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
cat >"$t/macinfo" <<'DERM_EOF'
#!/bin/sh
# Step "macinfo", read-only, as derm-runner, no arguments (review R-5): what
# macOS itself protects around the cron and at deny files, for G2a line 2
# (M1-5). SIP's state, and the flags ls -O shows (`restricted` is SIP's) on
# /usr/lib/cron, which links to /private/var/at, that folder and its two deny
# files. Names, modes and flags only; no file's content is read, and nothing
# is written. Full Disk Access is not asked for: a refusal shows in the
# output as itself (I: none expected; read on its first run).
for c in "csrutil status" "ls -lOd /usr/lib/cron /private/var/at" "ls -lO /private/var/at/" \
	"ls -lO /private/var/at/cron.deny /private/var/at/at.deny"; do
	printf '%s:\n' "$c"
	$c 2>&1 | sed 's/^/  /'
done
exit 0
DERM_EOF
cat >"$t/g2a-bridge" <<'DERM_EOF'
#!/bin/sh
# Step "g2a-bridge", as root (sudo, no arguments): G2a line 6, the daemon
# bridge, on this Mac with SIP on (goal G2a, acceptance line 6; Tony's
# option (a), 18 Dec 2026). Status doc: g2a_bridge_step.md.
#
# What it runs is fixed by root's pin alone, which Tony's block writes
# (/usr/local/etc/derm-auto/g2a-bridge.pin): one artifact of a macOS CI run
# of opone111/derm, by its id, its size and its sha256, and the commit that
# built it. A request names only the step; it carries no path, binary,
# commit or sha (mac-run takes one name; sudoers gives this program no
# argument).
#
# The work, in a root process of its own (so a dropped SSH session cannot
# stop it halfway through an install), with its result in one file,
# /private/var/db/derm-g2a-bridge.txt (root, 0644), which the runner step
# "g2a-bridge-result" prints:
#   1. checks before anything is fetched: root's pin, SIP enabled, no test
#      switch file (/private/etc/derm/test-bridge-walls-off: this step never
#      writes it, and stops if it is there), no derm installed, nothing of an
#      earlier run in derm-runner's home, no run going, and a /usr/bin/python3
#      that runs, as root and as derm-runner;
#   2. the inventory before (the runner's, and derm's places);
#   3. the artifact, fetched over HTTPS with root's read token if Tony put
#      one there (GitHub answers 401 with none), checked against the pin's
#      size and sha256 before anything in it is read;
#   4. the kernel facts the bridge's placement rests on (bridge-facts, from
#      the artifact; lane_2_g2a_code.md N3); if either gives less, no test
#      runs (the bridge would refuse every hook);
#   5. tests 6 to 12 (the artifact's scripts/auto/ci/bridge-mac.sh, base
#      round only), with derm-runner as the person; that script installs
#      two derm accounts and removes them in every case;
#   6. the inventory after, compared with the one before (same_lists: of the
#      two deny files, what macOS itself changes is a note). The tests'
#      verdict and the inventory are said apart; PASS needs both. What
#      derm's own undo leaves (M1-5, G2a line 2) is named as LEFT and never
#      touched here.
# Nothing secret leaves: pass, FAIL and note lines, names, sums and exit
# codes only.
#
# Two ways to start it, told apart by the kernel's audit user alone (id -A):
#   - by mac-run over SSH: sshd made the session, its audit user is
#     derm-runner's (OpenSSH audit-bsm.c, bsm_audit_session_setup), and the
#     step runs in it, as it always has;
#   - by hand, with sudo, from a Terminal at the Mac (Tony's option D, 22 Dec
#     2026: macOS lets root make and delete accounts there, and not over SSH,
#     g2a_m0700_research.md). The audit user is then the person at the Mac,
#     and derm's root copy refuses derm-runner's name (root_cmd.rs person()).
#     So the work gets a new audit session of derm-runner's, by the call sshd
#     makes, and before anything starts the step checks what mac-run would
#     (the free-space floor) and that Full Disk Access is there in the new
#     session. derm's own check is not changed.
# Either way the work stops before any fetch without Full Disk Access.

# Constants. scripts/auto/mac/test_mac_runner.py rewrites these lines, and
# only these, in a copy of its own.
LIB=/usr/local/lib/derm-auto
PIN=/usr/local/etc/derm-auto/g2a-bridge.pin
RESULT=/private/var/db/derm-g2a-bridge.txt
LOCK=/private/var/db/derm-g2a-bridge.lock
WORKTOP=/private/var/root
TMPTOP=/private/tmp
SWITCH=/private/etc/derm/test-bridge-walls-off
TOKEN=/usr/local/etc/derm-auto/g2a-bridge.read-token
AT=/private/var/at
DERM_SSHD=/private/etc/ssh/sshd_config.d/100-derm.conf
DERM_DIRS="/usr/local/lib/derm /private/etc/derm /private/var/lib/derm"
PERSON=derm-runner
AUDIT_PERL=/usr/bin/perl
PYTHON=/usr/bin/python3
PYTHON_LIMIT=120
TCC_DB="/Library/Application Support/com.apple.TCC/TCC.db"
TM_PLIST=/Library/Preferences/com.apple.TimeMachine.plist
SPACE=/Users
API=https://api.github.com
ROOT_UID=0
WAIT=780
TEST_LIMIT=3000
GRACE=300
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH LC_ALL=C
umask 022

# First of all out of the folder it was started in: by hand a person's own, as a
# home is, and over SSH derm-runner's. The accounts may read neither, nor
# derm-runner the first, and a program that is started there as one of them cannot
# tell where it is: a shell says so in the middle of an answer, cp and python3 end
# (job 158420536004, macOS 27.0.1). / is a folder that every user may read, where
# only root could plant a module for python3, and that is there to the end; launchd
# starts its jobs there too. sudo, launchctl and sandbox-exec are given whole paths,
# and each chat is started in its own project's folder.
case $0 in /*) me=$0 ;; *) me=$PWD/$0 ;; esac
cd / || exit 1

say() { printf 'g2a-bridge: %s\n' "$*"; }
refuse() { # before the fetch only; in the work it is the record's last line
	why="refused: $*; nothing fetched, installed or changed"
	say "$why"
	exit 64
}

[ "$(id -u)" = "$ROOT_UID" ] || refuse "run as root (through mac-run's sudo rule)"
. "$LIB/lib/inventory.sh" || refuse "the runner's lib is missing"

# The pin, exactly five lines in this order; root's alone.
read_pin() {
	bad=$(root_only "$PIN") || refuse "$bad is not root's alone"
	[ -f "$PIN" ] || refuse "no pin at $PIN (Tony's block writes it)"
	[ "$(grep -c '' "$PIN")" = 5 ] || refuse "the pin is not five lines"
	pin_repo=$(sed -n '1s/^repo \([A-Za-z0-9_.-][A-Za-z0-9_.-]*\/[A-Za-z0-9_.-][A-Za-z0-9_.-]*\)$/\1/p' "$PIN")
	pin_commit=$(sed -n '2s/^commit \([0-9a-f]\{40\}\)$/\1/p' "$PIN")
	pin_artifact=$(sed -n '3s/^artifact \([1-9][0-9]\{0,19\}\)$/\1/p' "$PIN")
	pin_bytes=$(sed -n '4s/^bytes \([1-9][0-9]\{0,11\}\)$/\1/p' "$PIN")
	pin_sha=$(sed -n '5s/^sha256 \([0-9a-f]\{64\}\)$/\1/p' "$PIN")
	for v in repo commit artifact bytes sha; do
		eval "[ -n \"\$pin_$v\" ]" || refuse "the pin's $v line is not its shape"
	done
	case $pin_repo in *..*) refuse "the pin's repo line is not its shape" ;; esac
}

# Root's read token, if Tony put one there: GitHub answers 401 to an
# artifact fetch with no credential, even for a public repository (CI run
# 50319835872, bridge-artifact: V). Tony's own fine-grained token, read
# access to Actions of this repository alone; root's alone, 0600 or 0400,
# one word on one line. It goes to curl only as a header from a file in the
# step's 0700 work folder; it is never an argument and never printed.
read_token() {
	tok=""
	{ [ -e "$TOKEN" ] || [ -L "$TOKEN" ]; } || return 0
	bad=$(root_only "$TOKEN") || refuse "$bad is not root's alone"
	case $(stat -f %Lp "$TOKEN") in 600 | 400) ;; *) refuse "$TOKEN is readable by others (its mode must be 0600)" ;; esac
	[ "$(grep -c '' "$TOKEN")" = 1 ] || refuse "the read token is not one word on one line"
	tok=$(sed -n '1{/^[A-Za-z0-9_]\{1,255\}$/p;}' "$TOKEN")
	[ -n "$tok" ] || refuse "the read token is not one word on one line"
}

# SIP on, by csrutil's own first line (CI's images say "...: disabled.",
# lane_2_e5b_research.md:103; anything but enabled refuses).
sip_on() {
	csrutil status 2>/dev/null | sed -n 1p | grep -qxE 'System Integrity Protection status: enabled\.?'
}

# The audit user of this process, or nothing: Apple's id -A prints it as a
# signed number, and -1 (nobody's sign-in) is not taken.
audit_user() { id -A 2>/dev/null | sed -n 's/^auid=\([0-9][0-9]*\)$/\1/p' | sed -n 1p; }

# Whether this process has Full Disk Access: "fda=yes", "fda=no" or
# "fda=unknown", and what each open said. macOS has no call for it; Apple's
# advice is to try. Two files of the system's that only it opens, each opened
# and closed, never read:
#   - the system's privacy database. If it opens, that is a yes, and nothing
#     else is: macOS 27's release notes say "Apps can no longer access the
#     local TCC database directly". On 27.0 that is the person's own database,
#     which moved; the system's still opens with the grant (reported, not
#     shown on 27.2.1). So a refusal there is not a no;
#   - Time Machine's settings. If they are refused, that is a no.
# Anything else is unknown: the step then stops with that word.
FDA_CHECK='
	my @said = map { my $f; open($f, "<", $_) ? do { close $f; "opened" } : $! + 0 == 1 || $! + 0 == 13 ? "refused" : "error " . ($! + 0) } @ARGV;
	my $fda = $said[0] eq "opened" ? "yes" : $said[1] eq "refused" ? "no" : "unknown";
	print "fda=$fda (TCC.db $said[0], com.apple.TimeMachine.plist $said[1])\n"'
full_disk() { /usr/bin/perl -e "$FDA_CHECK" "$TCC_DB" "$TM_PLIST" 2>/dev/null; }

# Whether python3 runs, as root and as derm-runner: the tests call it as each. It
# is Apple's stub for the one in the developer tools, and runs no Python when there
# are none, or when nobody has accepted their licence since an Xcode update. So it
# is asked for its version, from /, which both can read, and in the session that the
# tests get. xcode-select goes first: with no tools the stub asks for them on the
# screen. A user's first call looks for the real one, which takes some seconds. -B:
# it leaves no compiled file in a home.
python_runs() {
	for u in root "$PERSON"; do
		set -- /usr/bin/env -i PATH="$PATH" LC_ALL=C
		[ "$u" = root ] || set -- "$@" sudo -n -H -u "$u"
		said=$("$@" xcode-select -p </dev/null 2>&1) &&
			said=$(lim "$PYTHON_LIMIT" "$@" "$PYTHON" -I -B -c 'import sys; print("version=%d.%d.%d" % sys.version_info[:3])' </dev/null 2>&1)
		rc=$?
		v=$(printf '%s\n' "$said" | sed -n 's/^version=\([0-9.]*\)$/\1/p')
		if [ "$rc" != 0 ] || [ -z "$v" ]; then
			said=$(printf '%s' "$said" | tr -s '[:cntrl:] ' ' ' | sed 's/^ //' | cut -c1-400)
			refuse "$PYTHON does not run as $u: exit $rc, $said (after an Xcode update: sudo xcodebuild -license; with no developer tools: xcode-select --install)"
		fi
		log "$PYTHON as $u: $v"
	done
}

# Whether a run is going: the lock names its process, $p.
run_going() {
	p=$(cat "$LOCK/pid" 2>/dev/null)
	case $p in '' | *[!0-9]*) return 1 ;; esac
	kill -0 "$p" 2>/dev/null
}

# What a run that was killed may have left, and this one would take for its own:
# derm's state in derm-runner's home, where a policy answers a hook in the place of
# the tests' approver and an old socket passes for the new daemon's; the tests' own
# link, at which they stop; a daemon that still answers. In CI that home is always
# new. Section 6 takes out what its own run made; an earlier one's goes by hand.
nothing_earlier() {
	ph=$(dscl_read "/Users/$PERSON" NFSHomeDirectory)
	case $ph in /?*) ;; *) refuse "no home of $PERSON's" ;; esac
	left=""
	for d in "$ph/.derm" "$ph/.config/derm" "$ph/Library/Application Support/derm" "$TMPTOP/derm-m15"; do
		{ [ -e "$d" ] || [ -L "$d" ]; } && left="$left '$d'"
	done
	[ -z "$left" ] || refuse "an earlier run left$left, and this one would use it (to take it out: sudo rm -rf$left)"
	p=$(pgrep -u "$PERSON" -x derm-daemon 2>&1)
	[ $? = 1 ] || refuse "derm-daemon still runs as $PERSON, from an earlier run ($(printf '%s' "$p" | tr '\n' ' ')), and would answer in the new one's place (to end it: sudo pkill -u $PERSON -x derm-daemon)"
}

# open_session <command> [args]: runs the command in a new audit session, and
# a process session, of its own. The audit user is derm-runner's and can be
# nobody else's: the name is in the program, not an argument. setaudit_addr
# (358; xnu bsd/kern/syscalls.master) takes root and nothing less. A session's
# audit user cannot be changed once set, so this asks for a new session
# (AU_ASSIGN_ASID, -1), which ends with its last process; this shell's own
# stays as it is. The struct is xnu's auditinfo_addr (bsd/bsm/audit.h): auid,
# the two masks (this process's own, read by getaudit_addr, 357), a terminal
# id with no address (AU_IPv4, 4), the session, and no session flag, so it
# claims no sign-in, screen or console. When the kernel refuses, the command
# still runs and finds the old audit user: each caller here checks it.
open_session() {
	exec "$AUDIT_PERL" -e '
		use POSIX ();
		my $uid = getpwnam("derm-runner");
		my $now = "\0" x 48;
		if (!$uid) { print STDERR "no user derm-runner\n" }
		elsif (syscall(357, $now, 48) != 0) { print STDERR "getaudit_addr: $!\n" }
		else {
			my @mask = unpack("x4 L2", $now);
			my $new = pack("L L2 l L L4 l Q", $uid, @mask, 0, 4, 0, 0, 0, 0, -1, 0);
			syscall(358, $new, 48) == 0 or print STDERR "setaudit_addr: $!\n";
		}
		POSIX::setsid(); $SIG{HUP} = "IGNORE"; exec @ARGV or exit 127' "$@"
}

# By hand only: mac-run's floor (its own words and file), then a look from
# inside a new session, before a lock, a fetch or an install.
by_hand() {
	bad=$(root_only "$LIB/floor-gb") || refuse "$bad is not root's alone"
	floor=$(sed -n '1{/^[0-9][0-9]*$/p;}' "$LIB/floor-gb" 2>/dev/null)
	[ -n "$floor" ] || refuse "$LIB/floor-gb holds no whole number of GB"
	free_kb=$(df -Pk "$SPACE" 2>/dev/null | awk 'NR == 2 {print $4}')
	case $free_kb in '' | *[!0-9]*) refuse "the free space on $SPACE could not be read" ;; esac
	free_gb=$((free_kb / 1048576))
	[ "$free_kb" -ge $((floor * 1048576)) ] || refuse "$free_gb GB free on $SPACE, below the floor of $floor GB"
	say "started by hand (audit user $au), $free_gb GB free (floor $floor); the work runs in an audit session of $PERSON's"
	seen=$(open_session /bin/sh -c 'id -A | grep "^auid="; exec /usr/bin/perl -e "$1" "$2" "$3"' sh "$FDA_CHECK" "$TCC_DB" "$TM_PLIST" 2>&1)
	printf '%s\n' "$seen" | grep -qx "auid=$pu" || refuse "no audit session of $PERSON's: $(printf '%s' "$seen" | tr '\n' ' ')"
	why_fda=$(printf '%s\n' "$seen" | sed -n 's/^fda=[a-z]* //p')
	case $seen in
	*"fda=yes "*) say "Full Disk Access in the new session: yes $why_fda" ;;
	*"fda=no "*)
		say "Full Disk Access in the new session: no $why_fda"
		refuse "no Full Disk Access, so macOS would not let derm make or delete its accounts (System Settings, Privacy & Security, Full Disk Access: Terminal on, then open Terminal again)"
		;;
	*)
		say "Full Disk Access in the new session: unknown $why_fda"
		refuse "Full Disk Access is unknown: this check could not tell, which does not mean it is off; send these lines to the driver"
		;;
	esac
}

# Like lib/inventory.sh's lim, for the tests alone (review L1): at the
# limit the tests' process group gets TERM first, so bridge-mac.sh's EXIT
# trap runs derm's own undo (both accounts' uninstall.sh), and KILL only
# if it still runs GRACE seconds later. Exit 124 on a timeout.
lim_grace() {
	/usr/bin/perl -e '
		use POSIX ":sys_wait_h";
		$t = shift; $g = shift; $p = fork; die "fork: $!" unless defined $p;
		if (!$p) { setpgrp(0, 0); exec @ARGV or exit 127 }
		$SIG{TERM} = sub { kill "TERM", -$p; exit 143 };
		$end = time + $t; $stage = 0;
		while (1) {
			$r = waitpid($p, WNOHANG);
			last if $r == $p || $r < 0;
			if ($stage == 0 && time >= $end) {
				print STDERR "TIMED OUT after ${t}s: TERM sent to the tests, so their own undo runs; KILL after ${g}s more\n";
				kill "TERM", -$p; $stage = 1; $end = time + $g;
			} elsif ($stage == 1 && time >= $end) {
				print STDERR "still running ${g}s after TERM: KILL sent\n";
				kill "KILL", -$p; $stage = 2;
			}
			select(undef, undef, undef, 0.2);
		}
		exit 124 if $stage;
		exit($? & 127 ? 128 + ($? & 127) : $? >> 8)' "$@"
}

# derm's places beside the runner's inventory: what an install and its undo
# touch (install.sh steps 1 to 4: root copies, sshd, cron and at deny lines,
# pf and its LaunchDaemon, sudoers; the bridges' base).
derm_inventory() {
	inventory
	printf '== derm places\n'
	for d in $DERM_DIRS "$DERM_SSHD" "$SWITCH"; do
		if [ -e "$d" ] || [ -L "$d" ]; then printf '%s present\n' "$d"; else printf '%s absent\n' "$d"; fi
	done
	printf '== cron and at\n'
	deny_files "$AT/cron.deny" "$AT/at.deny"
	ls -1 "$AT/tabs" "$AT/jobs" 2>&1 | sed 's/^/listing: /'
	printf '== pf\n'
	[ -f /private/etc/pf.conf ] && printf '/private/etc/pf.conf %s\n' "$(shasum -a 256 /private/etc/pf.conf | awk '{print $1}')"
	ls -1 /private/etc/pf.anchors 2>&1 | sed 's/^/pf.anchors: /'
	lim 30 pfctl -s info 2>/dev/null </dev/null | sed -n 's/^\(Status: [A-Za-z]*\).*/\1/p'
	lim 30 pfctl -s Anchors 2>/dev/null </dev/null | sed 's/^ */anchor: /'
}

if [ "$#" = 0 ]; then
	# 1. The checks, here, so a refusal is the step's own answer.
	read_pin
	read_token
	tok=""
	sip_on || refuse "SIP is not enabled (csrutil status: $(csrutil status 2>&1 | sed -n 1p)); line 6 counts only with SIP on"
	{ [ -e "$SWITCH" ] || [ -L "$SWITCH" ]; } && refuse "the test build's switch file $SWITCH is there; this step never runs with it (lane_2_g2a_code.md N2)"
	# First, so that nothing of a run that is going is taken for an earlier one's.
	run_going && refuse "a run is going (process $p); ask for g2a-bridge-result"
	for d in $DERM_DIRS; do
		{ [ -e "$d" ] || [ -L "$d" ]; } && refuse "$d is there: derm is installed on this Mac, and this step starts from none"
	done
	pu=$(id -u "$PERSON" 2>/dev/null) || refuse "no user $PERSON"
	nothing_earlier
	# Who started it: the kernel's word, no variable a caller could set.
	au=$(audit_user)
	case $au in
	"$pu") hand=no ;;
	'' | 0 | 4294967295) refuse "the audit user (${au:-unread}) is nobody's sign-in: start it with sudo from your own Terminal at the Mac, or through mac-run" ;;
	*) hand=yes && by_hand ;;
	esac
	if ! mkdir "$LOCK" 2>/dev/null; then
		run_going && refuse "a run is going (process $p); ask for g2a-bridge-result"
		rm -f "$LOCK/pid" && rmdir "$LOCK" && mkdir "$LOCK" || refuse "$LOCK is left and cannot be cleared"
		say "a run that stopped without its end left $LOCK; cleared"
	fi
	# 2. The work in its own session, from a copy outside the runner's folder.
	t=$(mktemp "$TMPTOP/derm-g2a-bridge.XXXXXX") && cat "$me" >"$t" && chmod 0700 "$t" || { rm -f "$t"; rmdir "$LOCK"; refuse "no copy of this step for the work ($me)"; }
	rm -f "$RESULT" "$RESULT.part"
	if [ "$hand" = yes ]; then
		open_session /bin/sh "$t" --finish </dev/null >/dev/null 2>&1 &
	else
		/usr/bin/perl -e 'use POSIX (); POSIX::setsid(); $SIG{HUP} = "IGNORE"; exec @ARGV or exit 127' \
			/bin/sh "$t" --finish </dev/null >/dev/null 2>&1 &
	fi
	printf '%s\n' "$!" >"$LOCK/pid"
	say "started (process $!): pin commit $pin_commit, artifact $pin_artifact"
	say "its result goes to $RESULT; this step waits up to $WAIT s for it, and g2a-bridge-result reads it later"
	[ "$hand" = no ] || say "leave this Terminal open until the end; Ctrl-C stops the waiting, not the work"
	n=0
	while [ "$n" -lt "$WAIT" ]; do
		[ -f "$RESULT" ] && break
		sleep 5
		n=$((n + 5))
	done
	if [ -f "$RESULT" ]; then
		cat "$RESULT"
		tail -n 1 "$RESULT" | grep -q '^g2a-bridge: end: PASS' && exit 0
		exit 1
	fi
	say "still running after $WAIT s; ask for g2a-bridge-result"
	exit 3
fi

# --finish is the copy's own word, from the start above: the program in the
# runner's folder takes none (sudoers gives it none either).
case $0 in "$TMPTOP"/derm-g2a-bridge.*) ;; *) refuse "no argument is taken" ;; esac
[ "$#" = 1 ] && [ "$1" = --finish ] || refuse "no argument is taken"

# --finish: the work. Every line goes to the result's part file; the result
# appears whole, by rename, at the end.
OUT=$RESULT.part
: >"$OUT" && chmod 0644 "$OUT"
log() { printf '%s\n' "$*" >>"$OUT"; }
W=""
verdict=FAIL why=""
finish() {
	[ -n "$W" ] && [ -d "$W" ] && rm -rf "${W:?}"
	log "g2a-bridge: end: $verdict${why:+ ($why)}"
	chmod 0644 "$OUT"
	mv -f "$OUT" "$RESULT"
	rm -f "$LOCK/pid"
	rmdir "$LOCK" 2>/dev/null
	rm -f "$0"
}
trap finish EXIT
trap 'why="stopped by a signal"; exit 1' HUP INT TERM

log "derm g2a-bridge, $(date -u '+%Y-%m-%dT%H:%M:%SZ'), $(sw_vers -productVersion 2>/dev/null) $(sw_vers -buildVersion 2>/dev/null) $(uname -m)"
# derm's root copy asks the same (root_cmd.rs person()); here, before a fetch.
au=$(audit_user) pu=$(id -u "$PERSON" 2>/dev/null)
log "audit user: ${au:-unread} ($PERSON is ${pu:-unread})"
seen=$(full_disk)
case $seen in "fda=yes "*) fda=yes ;; "fda=no "*) fda=no ;; *) fda=unknown ;; esac
log "Full Disk Access: $fda"
log "Full Disk Access, by: ${seen#fda=* }"
[ -n "$pu" ] && [ "$au" = "$pu" ] || { why="the audit user is ${au:-unread}, not $PERSON's ${pu:-unread}"; exit 1; }
# However it was started: a run that cannot delete its accounts must not make
# them (m-20261219-0700 left derm-cim15 that way).
case $fda in
yes) ;;
no) why="no Full Disk Access, so derm could not remove its accounts" && exit 1 ;;
*) why="Full Disk Access is unknown, so derm might not be able to remove its accounts" && exit 1 ;;
esac
read_pin
read_token
log "pin: repo $pin_repo, commit $pin_commit, artifact $pin_artifact, $pin_bytes bytes, sha256 $pin_sha"
log "SIP: $(csrutil status 2>&1 | sed -n 1p)"
sip_on || { why="SIP is not enabled"; exit 1; }
{ [ -e "$SWITCH" ] || [ -L "$SWITCH" ]; } && { why="the switch file is there"; exit 1; }
python_runs
before=$(derm_inventory)
log "inventory before: sha256 $(printf '%s\n' "$before" | shasum -a 256 | awk '{print $1}')"
PH=$(dscl_read "/Users/$PERSON" NFSHomeDirectory)
listing() { sudo -n -u "$PERSON" /usr/bin/find "$PH" -maxdepth 4 -mindepth 1 2>/dev/null | sort; }
home_before=$(listing)
# For M1-5 below: what derm's undo may leave, and whether it was there
# before (read only).
sshd_before=no
{ [ -e "$DERM_SSHD" ] || [ -L "$DERM_SSHD" ]; } && sshd_before=yes
deny_before=$(cat "$AT/cron.deny" "$AT/at.deny" 2>/dev/null)

# 3. The artifact: root's read token if there is one, HTTPS only, at most
# the pinned size.
W=$(mktemp -d "$WORKTOP/derm-g2a-bridge.XXXXXX") || { why="mktemp"; exit 1; }
chmod 0700 "$W"
url="$API/repos/$pin_repo/actions/artifacts/$pin_artifact/zip"
# The header file (curl -H @file): since curl 7.58.0 a custom
# Authorization header goes to the first host alone unless
# --location-trusted, not to the storage host GitHub redirects to (V:
# curl.se/docs/CVE-2018-1000007.html; the storage URL is signed and needs
# none). curl's version line goes in the record (review L3).
log "fetch: $(/usr/bin/env -i PATH="$PATH" curl --version 2>&1 | sed -n 1p | cut -c1-200)"
if [ -n "$tok" ]; then
	(umask 077 && printf 'Authorization: Bearer %s\n' "$tok" >"$W/h")
	tok=""
	log "fetch: with root's read token"
	code=$(lim 900 /usr/bin/env -i PATH="$PATH" curl -q --proto =https --proto-redir =https --location --max-redirs 3 \
		--silent --show-error --max-filesize "$pin_bytes" --header @"$W/h" --output "$W/a.zip" --write-out '%{http_code}' \
		"$url" 2>"$W/curl.err")
	rc=$?
	rm -f "$W/h"
else
	log "fetch: with no credential (GitHub answered 401 to that in CI run 50319835872; root's read token goes in $TOKEN)"
	code=$(lim 900 /usr/bin/env -i PATH="$PATH" curl -q --proto =https --proto-redir =https --location --max-redirs 3 \
		--silent --show-error --max-filesize "$pin_bytes" --output "$W/a.zip" --write-out '%{http_code}' "$url" 2>"$W/curl.err")
	rc=$?
fi
log "fetch: $url: exit $rc, http $code$( [ -s "$W/curl.err" ] && printf ', curl said: %s' "$(head -c 300 "$W/curl.err" | tr '\n' ' ')")"
[ "$rc" = 0 ] && [ "$code" = 200 ] || { why="the artifact could not be fetched"; exit 1; }
got_bytes=$(wc -c <"$W/a.zip" | tr -d ' ')
got_sha=$(shasum -a 256 "$W/a.zip" | awk '{print $1}')
log "fetched: $got_bytes bytes, sha256 $got_sha"
[ "$got_bytes" = "$pin_bytes" ] && [ "$got_sha" = "$pin_sha" ] || { why="the artifact is not its pin"; exit 1; }
mkdir -m 0700 "$W/z" "$W/b" || { why="mkdir"; exit 1; }
lim 300 unzip -q "$W/a.zip" -d "$W/z" >>"$OUT" 2>&1 || { why="unzip"; exit 1; }
[ "$(find "$W/z" -mindepth 1)" = "$W/z/bridge-mac.tar" ] || { why="the artifact holds other than bridge-mac.tar"; exit 1; }
lim 300 tar -xf "$W/z/bridge-mac.tar" -C "$W/b" --no-same-owner >>"$OUT" 2>&1 || { why="tar"; exit 1; }
chown -R root:wheel "$W/b"
B=$W/b
[ "$(sed -n 's/^commit \([0-9a-f]\{40\}\)$/\1/p' "$B/MANIFEST" 2>/dev/null)" = "$pin_commit" ] || { why="the artifact's MANIFEST does not name the pin's commit"; exit 1; }
for f in bin/derm bin/derm-daemon bin/bridge-facts scripts/auto/ci/bridge-mac.sh; do
	[ -f "$B/$f" ] && [ ! -L "$B/$f" ] || { why="the artifact has no $f"; exit 1; }
done
log "artifact: commit $pin_commit; $(sed -n 's/^built \(.*\)$/built \1/p' "$B/MANIFEST" | head -n 1)"

# 4. The kernel facts, as the person against another user's process.
log "== N3: the kernel facts the bridge's placement rests on"
lim 60 "$B/bin/bridge-facts" "$PERSON" nobody </dev/null 2>&1 | head -n 40 >"$W/facts"
frc=$(sed -n 's/^facts: exit \([0-9]*\)$/\1/p' "$W/facts" | tail -n 1)
cat "$W/facts" >>"$OUT"
if [ "$frc" != 0 ]; then
	why="the kernel facts are not as the bridge needs (N3); no test ran, as the bridge would refuse every hook"
	exit 1
fi

# 5. Tests 6 to 12. The script undoes its own install in every case.
log "== tests 6 to 12 (bridge-mac.sh, base round; no switch file)"
lim_grace "$TEST_LIMIT" "$GRACE" /usr/bin/env -i PATH="$PATH" LC_ALL=C SUDO_USER="$PERSON" DERM_ROOT_MACOS_TEST=1 \
	DERM_CI_DERM="$B/bin/derm" DERM_CI_DAEMON="$B/bin/derm-daemon" \
	/bin/bash "$B/scripts/auto/ci/bridge-mac.sh" </dev/null >"$W/tests" 2>"$W/tests.lim"
trc=$?
grep -E '^(  (pass|FAIL|note|LEFT): |== |bridge-mac: )' "$W/tests" | cut -c1-400 >>"$OUT"
grep -E '^(TIMED OUT after|still running )' "$W/tests.lim" | cut -c1-200 >>"$OUT"
log "tests: exit $trc"
counts=$(sed -n 's/^bridge-mac: \([0-9]*\) passed, \([0-9]*\) failed$/\1 \2/p' "$W/tests" | tail -n 1)
{ [ -e "$SWITCH" ] || [ -L "$SWITCH" ]; } && log "LEFT: the switch file $SWITCH is there after the tests"

# M1-5 (auto_M1.md items 10 and 87; G2a line 2): an undo that macOS refuses may
# leave 100-derm.conf and an account's cron and at deny lines. They stay off
# the runner (G2a line 2 v2; review F1): the step only reads them, names each
# one that was not there before as LEFT, and leaves the rest to Tony: derm's own
# undo again, which stays when it stops, or by hand, as on 6 Dec, once it is
# gone. The inventory compare then fails.
m15=no
if [ "$sshd_before" = no ] && { [ -e "$DERM_SSHD" ] || [ -L "$DERM_SSHD" ]; }; then
	log "LEFT (M1-5, by derm's own undo; the step does not touch it): $DERM_SSHD"
	m15=yes
fi
for f in cron.deny at.deny; do
	for a in derm-cim15 derm-cim15b; do
		[ -f "$AT/$f" ] || continue
		printf '%s\n' "$deny_before" | grep -qx "$a" && continue
		grep -qx "$a" "$AT/$f" || continue
		log "LEFT (M1-5, by derm's own undo; the step does not touch it): $a in $AT/$f"
		m15=yes
	done
done
if [ -e "${DERM_DIRS%% *}/agent-user/uninstall.sh" ]; then
	log "LEFT: derm and its undo, so take nothing of it out by hand: mend what the undo names above, then run the command it gives"
elif [ "$m15" = yes ]; then
	log "M1-5: Tony takes these out by hand, as on 6 Dec (auto_M1.md item 87): the file $DERM_SSHD, and the accounts' lines in $AT/cron.deny and $AT/at.deny"
fi

# 6. The person's derm state, then the inventory after.
for d in "$PH/Library/Application Support/derm" "$PH/.derm" "$PH/.config/derm"; do
	printf '%s\n' "$home_before" | grep -qxF "$d" && continue
	[ -e "$d" ] && sudo -n -u "$PERSON" /bin/rm -rf "$d"
done
# The person's home is the runner's own (its undo removes it whole): a
# change there is a note, not the verdict, since macOS itself writes a
# user's Library (I); the inventory below is the verdict.
home_after=$(listing)
if [ "$home_before" != "$home_after" ]; then
	printf '%s\n' "$home_before" >"$W/h.a"
	printf '%s\n' "$home_after" >"$W/h.b"
	diff "$W/h.a" "$W/h.b" | sed -n 's/^\([<>]\) /note: the person'"'"'s home \1 /p' | head -n 40 >>"$OUT"
fi
after=$(derm_inventory)
same=no
printf '%s\n' "$before" >"$W/i.a" && printf '%s\n' "$after" >"$W/i.b" && same_lists "$W/i.a" "$W/i.b" >"$W/i.d" && same=yes
head -n 80 "$W/i.d" >>"$OUT"
[ "$same" = yes ] || [ -s "$W/i.d" ] || log "diff: the two lists could not be written down and compared"
np=${counts% *} nf=${counts#* }
# Review F1: the tests' verdict and the inventory, apart; PASS needs both.
if [ "$trc" = 0 ] && [ "$nf" = 0 ] && [ "$np" -gt 0 ] 2>/dev/null; then
	tests="tests 6 to 12: PASS, $np passed, 0 failed, exit 0"
elif [ -n "$counts" ]; then
	tests="tests 6 to 12: FAIL, $np passed, $nf failed, exit $trc"
else
	tests="tests 6 to 12: FAIL, they ended with no count of their checks, exit $trc"
fi
log "$tests"
if [ "$same" = yes ]; then
	inv="inventory: equal"
	but=""
	grep -q '^note: ' "$W/i.d" && but=", but for what the notes above say of the deny files"
	log "inventory: equal to the one before$but"
else
	inv="inventory: NOT equal"
	log "inventory: NOT equal to the one before (the diff lines above; LEFT lines name what derm's undo left)"
fi
why="$tests; $inv"
case $tests in *": PASS, "*) [ "$same" = yes ] && verdict=PASS ;; esac
exit 0
DERM_EOF
cat >"$t/g2a-bridge-result" <<'DERM_EOF'
#!/bin/sh
# Step "g2a-bridge-result", read-only, as derm-runner, no arguments: the
# result of the last g2a-bridge run (root's file, 0644), or how far a run
# that is going has got. Exit 0 for a PASS, 1 for a FAIL, 3 for none yet or
# a run going. Nothing is written.
RESULT=/private/var/db/derm-g2a-bridge.txt
LOCK=/private/var/db/derm-g2a-bridge.lock
if [ -d "$LOCK" ]; then
	echo "g2a-bridge-result: a run is going; its lines so far:"
	[ -f "$RESULT.part" ] && tail -n 60 "$RESULT.part"
	exit 3
fi
if [ ! -f "$RESULT" ]; then
	echo "g2a-bridge-result: no result yet"
	exit 3
fi
cat "$RESULT"
tail -n 1 "$RESULT" | grep -q '^g2a-bridge: end: PASS' && exit 0
exit 1
DERM_EOF
cat >"$t/g2a-bridge.pin" <<'DERM_EOF'
repo opone111/derm
commit 5b35b6b0e840515fa217e8451aac7d0394499b9c
artifact 17656601477
bytes 34499378
sha256 e0d8b415a12b0f6d5188f8c49ada30a5d598777821e8813a7a280739dda2cdc0
DERM_EOF
cat >"$t/inventory.sh" <<'DERM_EOF'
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
DERM_EOF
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
DERM_RUNNER_BLOCK
}
b=$(derm_runner_block) && [ -n "$b" ] && /usr/bin/sudo /bin/bash -c "$b" </dev/null; unset -f derm_runner_block; unset b
