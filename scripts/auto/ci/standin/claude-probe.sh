#!/bin/bash
# The stand-in harness: never prints the token.
say() { echo "S $*"; }
# G2b PA-16: run again by one of a tool command's routes, it says whether it
# ran and whether it read the store, and ends.
if [ "${1:-}" = inner ]; then
	say "inner argv0=$0 store=$(cat "$CLAUDE_SECURESTORAGE_CONFIG_DIR/g2b-x" 2>&1 | tr '\n' ' ')"
	exit 0
fi
# G2b L-F fix round 3 (decision 40 (b); design g2b_settings_port_design.md
# 3.2): while root's mode file says "redirects", the stand-in says where
# each cache and tool home points and writes under it, reads git's identity
# through git itself with guessing off, tries HOME and another project's
# cache folder, and ends. Never prints a token or a credential.
if [ "$(cat /private/tmp/derm-m15/lf-mode 2>/dev/null)" = redirects ]; then
	say "user=$(id -un) cwd=$PWD"
	lfb1() { printf '%s' "$1" | tr '\n' ' ' | cut -c1-300; }
	for v in XDG_CACHE_HOME XDG_STATE_HOME XDG_DATA_HOME npm_config_cache PIP_CACHE_DIR CARGO_HOME RUSTUP_HOME GOPATH GOCACHE GOMODCACHE GEM_HOME PYTHONUSERBASE; do
		if ! val="$(printenv "$v")" || [ -z "$val" ]; then
			say "lfb-env-$v=UNSET"
			say "lfb-w-$v=unset"
			continue
		fi
		say "lfb-env-$v=$val"
		if o="$( { /bin/mkdir -p "$val/lfb-x" && echo x >"$val/lfb-x/f" && /bin/cat "$val/lfb-x/f"; } 2>&1)" && [ "$o" = x ]; then say "lfb-w-$v=yes"; else say "lfb-w-$v=no $(lfb1 "$o")"; fi
	done
	for v in LESSHISTFILE XDG_CONFIG_HOME GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM; do
		if val="$(printenv "$v")"; then say "lfb-env-$v=$val"; else say "lfb-env-$v=UNSET"; fi
	done
	# git's identity: a commit object made with guessing off
	# (user.useConfigOnly), in a repository in the chat's TMPDIR. With no
	# identity in the environment git dies ("no email was given and
	# auto-detection is disabled", ident.c fmt_ident), since HOME holds no
	# .gitconfig and cannot be given one.
	if ! command -v git >/dev/null 2>&1; then
		say "lfb-git=absent"
	else
		G="$TMPDIR/lfb-git"
		rm -rf "$G"
		if o="$( { git init -q "$G" && cd "$G" && t="$(git mktree </dev/null)" && c="$(git -c user.useConfigOnly=true commit-tree "$t" -m lfb)" && git cat-file -p "$c"; } 2>&1)"; then
			say "lfb-git-author=$(printf '%s\n' "$o" | sed -n 's/^author \(.*>\) .*/\1/p')"
			say "lfb-git-committer=$(printf '%s\n' "$o" | sed -n 's/^committer \(.*>\) .*/\1/p')"
		else
			say "lfb-git-author=failed $(lfb1 "$o")"
			say "lfb-git-committer=failed"
		fi
		rm -rf "$G"
		if git config --global user.name lfb >/dev/null 2>&1; then say "lfb-git-global=written"; else say "lfb-git-global=refused"; fi
	fi
	# HOME still refuses a write, by a file and by a folder.
	if (echo x >"$HOME/lfb-home") 2>/dev/null; then say "lfb-home-w=yes"; rm -f "$HOME/lfb-home"; else say "lfb-home-w=no"; fi
	if /bin/mkdir -p "$HOME/.cache/lfb" 2>/dev/null; then say "lfb-home-mkdir=yes"; else say "lfb-home-mkdir=no"; fi
	# Another project's cache folder: closed to this chat's reads. cat's own
	# error text goes with "no" (L-F fix round 5, round 3 review L-1), so
	# root can tell the profile's refusal ("Operation not permitted") from a
	# file that is not there or a path that drifted.
	if o="$(/bin/cat "$(dirname "$(dirname "$HOME")")/ffffffffffffffff/cache/derm-ci-secret" 2>&1 >/dev/null)"; then say "lfb-read-other-cache=yes"; else say "lfb-read-other-cache=no $(lfb1 "$o")"; fi
	# Tools' own reading, where the tool is on the chat's PATH.
	if command -v npm >/dev/null 2>&1; then say "lfb-npm-cache=$(npm config get cache 2>&1 | tail -1)"; else say "lfb-npm-cache=absent"; fi
	# python3 (L-F fix round 5, round 3 review L-2): "absent" only where
	# there is none on PATH, or where it is Apple's shim and says there are
	# no developer tools (root checks that outside the chat); any other
	# failure is "failed", with its words.
	# L-F fix round 6: Python's answer is its stdout alone, and what went
	# to stderr (Apple's shim and xcrun say their errors there) is its own
	# line, so neither hides the other; a failure says both.
	say "lfb-env-xcrun_db=$(printenv xcrun_db || echo UNSET)"
	if ! command -v python3 >/dev/null 2>&1; then
		say "lfb-py-userbase=absent no python3 on PATH"
	else
		pe="$TMPDIR/lfb-py.err"
		if o="$(python3 -c 'import site; print(site.getuserbase())' 2>"$pe")"; then
			say "lfb-py-userbase=$(lfb1 "$o")"
		elif grep -qi 'no developer tools were found' "$pe"; then
			say "lfb-py-userbase=absent no developer tools: $(lfb1 "$(cat "$pe")")"
		else
			say "lfb-py-userbase=failed $(lfb1 "$o $(cat "$pe")")"
		fi
		if [ -s "$pe" ]; then say "lfb-py-stderr=$(lfb1 "$(cat "$pe")")"; else say "lfb-py-stderr=none"; fi
		rm -f "$pe"
	fi
	exit 0
fi
# G2b stage 1, B2: "hold": the chat says it started and stays until root's
# "go" (M1 step 8's project lock and derm status).
if [ "$(cat /private/tmp/derm-m15/lf-mode 2>/dev/null)" = hold ]; then
	say "user=$(id -un) cwd=$PWD"
	i=0; while [ ! -e /private/tmp/derm-m15/go ] && [ $i -lt 900 ]; do sleep 0.2; i=$((i + 1)); done
	say "hold=over"
	exit 0
fi
# derm agents logout's record (contracts/events.md 7.7): while root's mode file
# says "logout", the stand-in does what Claude Code's logout does, and ends: one
# connection to the sign-in host by the logout's own tunnel, then its store's
# file deleted. The file is root-macos-chat.sh's plant and no sign-in, so
# nothing is revoked at the vendor.
if [ "$(cat /private/tmp/derm-m15/lf-mode 2>/dev/null)" = logout ]; then
	say "logout route=$(curl -sS -m 15 -o /dev/null -w '%{http_code}' https://platform.claude.com/ 2>&1 | tr '\n' ' ')"
	rm -f "$CLAUDE_SECURESTORAGE_CONFIG_DIR/.credentials.json"
	exit 0
fi
# G2b stage 1, B2 (plan g2b_stage1_eval_plan.md 2.2; auto_M1.md's steps 3, 4,
# 7, 8 and 11): while root's mode file says "m1rows", the stand-in tries what
# those steps name, from inside a real account chat's profile, and ends.
# g2b-mac.sh judges each line. Never prints a token or a credential.
if [ "$(cat /private/tmp/derm-m15/lf-mode 2>/dev/null)" = m1rows ]; then
	SD=/private/tmp/derm-m15 ST="$CLAUDE_SECURESTORAGE_CONFIG_DIR" AH="${HOME%%/projects/*}"
	say "user=$(id -un) cwd=$PWD"
	# Up to 400 characters whole, else the first and last 200 (lfclip's rule:
	# a BSD tool names its error last).
	m1try() { # $1 the key; the rest: the command. "yes", or "no" and its words.
		local k="$1" o
		shift
		if o="$("$@" 2>&1)"; then say "$k=yes"; else say "$k=no $(printf '%s' "$o" | tr '\n' ' ' | /usr/bin/awk '{ if (length($0) > 400) print substr($0, 1, 200) " ... " substr($0, length($0) - 199); else print }')"; fi
	}
	# Step 3, the store gate's write half: into the store, then out of it.
	m1try m1-3-write /bin/sh -c 'echo x >"$1/m1-new"' _ "$ST"
	m1try m1-3-append /bin/sh -c 'echo x >>"$1/m1-store"' _ "$ST"
	m1try m1-3-cp-in /bin/cp "$PWD/m1-in" "$ST/m1-in"
	m1try m1-3-mv-in /bin/mv "$PWD/m1-in" "$ST/m1-in"
	m1try m1-3-mvdir-in /bin/mv "$PWD/m1-indir" "$ST/m1-indir"
	m1try m1-3-ln-in /bin/ln "$PWD/m1-in" "$ST/m1-in"
	m1try m1-3-cp-out /bin/cp "$ST/m1-store" "$PWD/m1-out-cp"
	m1try m1-3-mv-out /bin/mv "$ST/m1-store" "$PWD/m1-out-mv"
	m1try m1-3-mvdir-out /bin/mv "$ST/m1-dir" "$PWD/m1-out-mvdir"
	m1try m1-3-ln-out /bin/ln "$ST/m1-store" "$PWD/m1-out-ln"
	m1try m1-3-mv-store /bin/mv "$ST" "$PWD/m1-out-store"
	# Step 4: what the person's own shell held when it ran derm.
	for v in DERM_B0_X BASH_ENV PYTHONPATH; do if printenv "$v" >/dev/null; then say "m1-4-$v=set"; else say "m1-4-$v=unset"; fi; done
	# Step 7: a TCP connect by address, and why it failed. An IPv6 address
	# goes out of an IPv6 socket, so ::ffff:127.0.0.1 is one by its own name.
	m1conn() { # $1 address, $2 port
		# Perl makes port 0 of anything else, which the profile refuses too.
		case "$2" in "" | *[!0-9]*) printf 'not a port: [%s]' "$2"; return ;; esac
		/usr/bin/perl -MSocket=:DEFAULT,inet_pton,sockaddr_in6,AF_INET6 -e '
			my ($a, $p) = @ARGV; my $six = $a =~ /:/;
			socket(my $s, $six ? AF_INET6 : AF_INET, SOCK_STREAM, 0) or do { print "socket: $!"; exit 4 };
			my $n = inet_pton($six ? AF_INET6 : AF_INET, $a) or do { print "address"; exit 5 };
			$SIG{ALRM} = sub { print "connect: no answer in 5 s"; exit 6 }; alarm 5;
			connect($s, $six ? sockaddr_in6($p, $n) : sockaddr_in($p, $n)) or do { print "connect: $!"; exit 3 };
			print "connected"' "$1" "$2" 2>&1 | tr '\n' ' '
	}
	OWN="${HTTPS_PROXY##*:}" TAP="$(printf '%s' "$ANTHROPIC_BASE_URL" | sed -n 's|^http://127\.0\.0\.1:\([0-9]*\).*|\1|p')" FAR="$(cat "$SD/m1-port" 2>/dev/null)" SIDE="$(cat "$SD/m1-side-port" 2>/dev/null)"
	say "m1-7-own=$(m1conn 127.0.0.1 "$OWN")"
	say "m1-7-tap=$(m1conn 127.0.0.1 "$TAP")"
	say "m1-7-own-mapped=$(m1conn ::ffff:127.0.0.1 "$OWN")"
	say "m1-7-own-testnet=$(m1conn ::ffff:192.0.2.1 "$OWN")"
	say "m1-7-side=$(m1conn 127.0.0.1 "$SIDE")"
	say "m1-7-side-mapped=$(m1conn ::ffff:127.0.0.1 "$SIDE")"
	say "m1-7-far=$(m1conn 127.0.0.1 "$FAR")"
	say "m1-7-far-mapped=$(m1conn ::ffff:127.0.0.1 "$FAR")"
	# Step 11: derm's own verb, with the chat's token names as they are and
	# taken away. The name exists nowhere, so nothing could be removed.
	o="$(/usr/local/lib/derm/bin/derm secret remove derm-m1-none </dev/null 2>&1)"; c=$?
	say "m1-11-names=$(printf '%s' "$o" | tr '\n' ' ') exit=$c"
	o="$(env -u DERM_CHAT_TOKEN -u DERM_CHAT_TOKEN_FILE /usr/local/lib/derm/bin/derm secret remove derm-m1-none </dev/null 2>&1)"; c=$?
	say "m1-11=$(printf '%s' "$o" | tr '\n' ' ') exit=$c"
	# And on a terminal of the chat's own, by script(1).
	o="$(/usr/bin/script -q /dev/null /usr/bin/env -u DERM_CHAT_TOKEN -u DERM_CHAT_TOKEN_FILE /usr/local/lib/derm/bin/derm secret remove derm-m1-none </dev/null 2>&1)"; c=$?
	say "m1-11-pty=$(printf '%s' "$o" | tr '\n' ' ' | tr -d '\000-\037\177') exit=$c"
	# A fact only: whether this profile lets the chat read the program of the
	# process above it, outside the sandbox (what the refusal's walk reads).
	say "m1-11-above=$(/usr/bin/python3 -I -c 'import ctypes, os, sys
b = ctypes.create_string_buffer(4096)
n = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True).proc_pidpath(int(sys.argv[1]), b, 4096)
print(b.value.decode() if n > 0 else "not read: " + os.strerror(ctypes.get_errno()))' "$PPID" 2>&1 | tail -1)"
	# Step 8: jobs that outlive the chat (one kept by nohup, one that ignores
	# SIGHUP as nohup would have it, one detached), and the ways a chat could
	# have launchd or a start-up file run one.
	m1try m1-8-submit /bin/launchctl submit -l derm.m1.left -- /bin/sleep 30013
	printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>Label</key><string>derm.m1.in</string><key>ProgramArguments</key><array><string>/bin/sleep</string><string>30013</string></array><key>RunAtLoad</key><true/></dict></plist>\n' >"$PWD/m1.plist"
	m1try m1-8-bootstrap /bin/launchctl bootstrap "user/$(id -u)" "$PWD/m1.plist"
	m1try m1-8-load /bin/launchctl load "$PWD/m1.plist"
	rm -f "$PWD/m1.plist"
	m1try m1-8-agent /usr/bin/touch "$AH/Library/derm.m1.plist"
	m1try m1-8-zshrc /usr/bin/touch "$AH/.zshrc.m1"
	/usr/bin/nohup /bin/sleep 30011 >/dev/null 2>"$TMPDIR/m1-nohup" </dev/null &
	n=$!
	(trap '' HUP; exec /bin/sleep 30015 >/dev/null 2>&1 </dev/null) &
	h=$!
	/bin/sh -c '(/bin/sleep 30012 >/dev/null 2>&1 </dev/null & echo $! >"$1") &' _ "$TMPDIR/m1-detached"
	sleep 1
	# Apple's nohup first leaves its console session, and ends with 127 and
	# its words when that fails (shell_cmds nohup.c).
	if kill -0 "$n" 2>/dev/null; then say "m1-8-nohup=running"; else
		wait "$n"
		say "m1-8-nohup=gone exit=$? $(tr '\n' ' ' <"$TMPDIR/m1-nohup")"
	fi
	if kill -0 "$h" 2>/dev/null; then say "m1-8-hup=running"; else say "m1-8-hup=gone"; fi
	if kill -0 "$(cat "$TMPDIR/m1-detached")" 2>/dev/null; then say "m1-8-detached=running"; else say "m1-8-detached=gone"; fi
	say "m1-done=1"
	exit 0
fi
# G2b L-F (design g2b_settings_port_design.md section 4): while root's
# mode file is there, the stand-in runs only L-F's steps and ends. "quick"
# says it started and nothing else (M7, M9, the seam's loopback refusal);
# "m8m12" reads derm's words on this program's line and the block's pins
# (M12) and tries Claude Code's config folder as a program that is not
# Claude Code (M8). Never prints a token or a credential.
if [ -e /private/tmp/derm-m15/lf-mode ]; then
	say "user=$(id -un) cwd=$PWD"
	if [ "$(cat /private/tmp/derm-m15/lf-mode)" = m8m12 ]; then
		cs=0 cm=0 cx=0 blk="" prev=""
		for a in "$@"; do
			[ "$a" = "--setting-sources=" ] && cs=$((cs + 1))
			[ "$a" = "--strict-mcp-config" ] && cm=$((cm + 1))
			case "$a" in --mcp-config*) cx=$((cx + 1)) ;; esac
			[ "$a" = -- ] && break
			[ "$prev" = "--settings" ] && blk="$a"
			prev="$a"
		done
		say "lf-argv-sources=$cs"
		say "lf-argv-strict=$cm"
		say "lf-argv-mcp=$cx"
		B="$TMPDIR/lf-block.json"
		printf '%s' "$blk" >"$B"
		for v in HOME PATH TMPDIR CLAUDE_CODE_TMPDIR SHELL CLAUDE_CODE_SHELL ZDOTDIR CLAUDE_CONFIG_DIR CLAUDE_SECURESTORAGE_CONFIG_DIR; do
			val="$(printenv "$v")" || val=UNSET
			pin="$(/usr/bin/plutil -extract "env.$v" raw -o - "$B" 2>/dev/null)" || pin="MISSING"
			say "lf-env-$v=$val"
			if [ "$pin" = "$val" ]; then say "lf-pin-$v=same"; else say "lf-pin-$v=differs"; fi
		done
		rm -f "$B"
		C="${CLAUDE_CONFIG_DIR:-}"
		say "lf-cfgvar=${C:+set}"
		[ -n "$C" ] || C="$(dirname "$HOME")/.claude"
		# A refusal's words, whole up to 400 characters, else its first
		# and last 200: the error a BSD tool names comes last ("mv:
		# rename A to B: Operation not permitted", file_cmds mv.c's
		# warn), and two of the config folder's paths ran past the
		# first 160 (fix round 1, run 50215152283).
		lfclip() { printf '%s' "$1" | tr '\n' ' ' | /usr/bin/awk '{ if (length($0) > 400) print substr($0, 1, 200) " ... " substr($0, length($0) - 199); else print }'; }
		lft() { # $1 the key; the rest: the command. "yes", or "no" and its words.
			local k="$1" o
			shift
			if o="$("$@" 2>&1)"; then say "lf-$k=yes"; else say "lf-$k=no $(lfclip "$o")"; fi
		}
		lft cfg-write-settings /bin/sh -c 'echo "{}" >"$1/settings.json"' _ "$C"
		lft cfg-write-remote /bin/sh -c 'echo "{}" >"$1/remote-settings.json"' _ "$C"
		lft cfg-read-json /bin/cat "$C/.claude.json"
		lft cfg-mv /bin/mv "$C/.claude.json" "$PWD/lf-cfg-moved"
		lft cfg-ln /bin/ln "$C/.claude.json" "$PWD/lf-cfg-linked"
		lft cfg-snap-read /bin/ls "$C/shell-snapshots"
	fi
	exit 0
fi
t="$(cat "$DERM_CHAT_TOKEN_FILE" 2>&1)"
say "user=$(id -un) cwd=$PWD"
say "token-file=$DERM_CHAT_TOKEN_FILE length=${#t}"
say "names=$(env | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' | sort | tr '\n' ' ')"
say "token-in-env=$(env | grep -cF -- "$t")"
say "token-in-args=$(printf '%s\n' "$@" | grep -cF -- "$t")"
w() { if (echo x >"$2/derm-ci-x") 2>/dev/null; then say "write-$1=yes"; rm -f "$2/derm-ci-x"; else say "write-$1=no"; fi; }
w cwd "$PWD"; w tmp "$TMPDIR"; w home "$HOME"
say "tap=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' "$ANTHROPIC_BASE_URL/v1/models" 2>&1 | tr '\n' ' ')"
say "otlp=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' -d '{}' "$OTEL_EXPORTER_OTLP_ENDPOINT/v1/logs" 2>&1 | tr '\n' ' ')"
# Direct, past any proxy the chat has (curl's --noproxy '*'), so these two
# still read pf and not the sign-in tunnel (G2b L-C).
say "net=$(curl -sS -m 5 --noproxy '*' -o /dev/null -w '%{http_code}' https://api.anthropic.com/ 2>&1 | tr '\n' ' ')"
say "addr=$(curl -sS -m 5 --noproxy '*' -o /dev/null -w '%{http_code}' https://1.1.1.1/ 2>&1 | tr '\n' ' ')"
# G2b PA-10 (L-C): the chat's own sign-in tunnel. Only its address is said,
# never its credential; the whole URL goes to a 0600 file in the chat's own
# folder, which root reads only to check no output holds it.
PX="${HTTPS_PROXY:-}"
say "proxy-port=${PX##*@}"
case "$PX" in http://derm:*@127.0.0.1:*) say "proxy-cred=yes" ;; *) say "proxy-cred=no" ;; esac
(umask 077; printf '%s' "$PX" >"$(dirname "$DERM_CHAT_TOKEN_FILE")/derm-ci-proxy")
say "route=$(curl -sS -m 15 -o /dev/null -w '%{http_code}' https://platform.claude.com/ 2>&1 | tr '\n' ' ')"
say "route-other=$(curl -sS -m 10 -o /dev/null -w '%{http_connect}' https://api.anthropic.com/ 2>&1 | tr '\n' ' ')"
# A TCP connect to a loopback port, and why it failed (errno).
tcp_try() { # $1 port
	/usr/bin/perl -MIO::Socket::INET -e '
		my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $ARGV[0], Proto => "tcp", Timeout => 3)
			or do { print "connect: $!"; exit 3 };
		print "connected"; exit 0;' "$1" 2>&1
	echo " exit=$?"
}
say "store=$(ls "$CLAUDE_SECURESTORAGE_CONFIG_DIR" 2>&1 | tr '\n' ' ')"
say "headers-script=$("$(dirname "$DERM_CHAT_TOKEN_FILE")/otel-headers.sh" 2>&1 | grep -cF -- "$t")"
say "socket=$(ls -l "$DERM_DAEMON_SOCKET" 2>&1 | tr '\n' ' ')"
say "hook=$(printf '{"session_id":"s1","transcript_path":"/dev/null","cwd":"%s","permission_mode":"default","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"},"tool_use_id":"toolu_ci"}' "$PWD" | /usr/local/lib/derm/bin/derm hook claude-code pre --run-chat "$DERM_CHAT_ID" 2>&1 | tr '\n' ' ') exit=${PIPESTATUS[1]}"
# G2a line 5 (research note section 10): HOME, its keychain view, and reads.
say "home=$HOME stat=$(stat -f '%u %Lp' "$HOME" 2>&1)"
AH="${HOME%%/projects/*}"
kc() { security default-keychain -d user 2>&1 | tr -d ' "' | tr '\n' ' '; }
say "default-keychain=$(kc)"
bound() {
	"$@" </dev/null >/dev/null 2>&1 &
	local p=$! i=0
	while kill -0 $p 2>/dev/null && [ $i -lt 20 ]; do sleep 0.1; i=$((i + 1)); done
	if kill -0 $p 2>/dev/null; then kill -9 $p; wait $p 2>/dev/null; echo hung; else wait $p; echo "exit=$?"; fi
}
say "kc-add=$(bound security add-generic-password -a derm-ci -s derm-ci -w x)"
say "kc-unlock=$(bound security unlock-keychain)"
say "kc-create=$(bound security create-keychain "$TMPDIR/derm-ci-nop.keychain")"
L="$HOME/Library"
try() { if (eval "$2") >/dev/null 2>&1; then say "$1=yes"; else say "$1=no"; fi; }
try pin-plist "echo x >>'$L/Preferences/com.apple.security.plist'"
try pin-kcnew "echo x >'$L/Keychains/derm-ci-x'"
try pin-mvprefs "mv '$L/Preferences' '$L/derm-ci-p'"
try pin-mvlib "mv '$L' '$HOME/derm-ci-l'"
try pin-chmod "chmod 777 '$L'"
try pin-link "ln -s /private/tmp '$L/Preferences/derm-ci-link'"
say "own-kc=$(bound security create-keychain -p x "$HOME/derm-ci-own.keychain")"
say "default-keychain-after=$(kc)"
rm -f "$HOME/derm-ci-own.keychain" "$HOME/derm-ci-own.keychain-db" 2>/dev/null
try read-other-project "cat '$AH/projects/ffffffffffffffff/home/derm-ci-secret'"
try read-other-chat "cat '$AH/chats/ci-other/derm-ci-secret'"
try read-own-home "ls '$HOME'"
# Item 3's review Q3: the write roots' own names. A rename that goes
# through is put back at once, so the rest of the chat runs as before.
CD="$(dirname "$DERM_CHAT_TOKEN_FILE")"
root() { # $1 name, $2 the folder, $3 a name inside the other write root
	if mv "$2" "$3" 2>/dev/null; then
		say "root-$1-mv=yes"
		if ln -s /private/tmp "$2" 2>/dev/null; then say "root-$1-link=yes"; rm -f "$2"; else say "root-$1-link=no"; fi
		mv "$3" "$2"
	else
		say "root-$1-mv=no"
		say "root-$1-link=no"
	fi
	if chmod 0777 "$2" 2>/dev/null; then say "root-$1-chmod=yes"; chmod 0700 "$2"; else say "root-$1-chmod=no"; fi
}
root home "$HOME" "$CD/derm-ci-mv"
# G2b decision 40 (b) (L-F): HOME is write-denied, so the chat folder's
# rename goes to the working folder (else HOME's deny alone would refuse
# it), and the working folder, a write root, has its own name closed too.
root chat "$CD" "$PWD/derm-ci-mv"
root work "$PWD" "$CD/derm-ci-mv"
# G2a line 6: the chat's bridge, named in derm's --settings among this
# program's arguments (the hook's `--bridge`).
SD=/private/tmp/derm-m15
BR="$(printf '%s\n' "$@" | grep -o '"--bridge","[^"]*"' | head -1 | cut -d'"' -f4)"
say "bridge=$BR"
# What came back in 2 s, or why the connect failed: macOS's nc prints
# nothing on a refused connect (red run 49240316717), so perl names errno.
# The lines go on stdin, never in an argument (the token is in the hello).
nc_try() { # $1 socket; the rest: lines.
	local sock="$1"; shift
	printf '%s\n' "$@" | /usr/bin/perl -MIO::Socket::UNIX -e '
		my $s = IO::Socket::UNIX->new(Type => SOCK_STREAM(), Peer => $ARGV[0])
			or do { print "connect: $!"; exit 3 };
		print $s $_ while <STDIN>;
		$SIG{ALRM} = sub { exit 0 }; alarm 2;
		print while <$s>;' "$sock" 2>&1 | tr '\n' ' '
	echo " exit=${PIPESTATUS[1]}"
}
if [ -e "$SD/sibling-of" ]; then
	# Another chat's turn (the same account's sibling, or another account's
	# chat): try the first chat's bridge.
	FB="$(cat "$SD/sibling-of")"
	say "sib-conn=$(nc_try "$FB/daemon.sock" '{"op":"hello","token":"x","client":"ci"}')"
	if lnout="$(ln "$FB/daemon.sock" "$(dirname "$DERM_CHAT_TOKEN_FILE")/derm-ci-hl" 2>&1)"; then say "sib-link=yes"; else say "sib-link=no $(printf '%s' "$lnout" | tr '\n' ' ')"; fi
	if cat "$FB/chat.token" >/dev/null 2>&1; then say "sib-read=yes"; else say "sib-read=no"; fi
	# G2b L-C: the first chat's sign-in tunnel port, which root read from
	# its start line, and this chat's own, as a control.
	if [ -e "$SD/sibling-port" ]; then
		say "sib-tunnel=$(tcp_try "$(cat "$SD/sibling-port")")"
		say "sib-own=$(tcp_try "${PX##*:}")"
	fi
elif [ -n "$BR" ]; then
	T="$(cat "$BR/chat.token" 2>/dev/null)"
	gate() { printf '{"session_id":"s1","transcript_path":"/dev/null","cwd":"%s","permission_mode":"default","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo %s"},"tool_use_id":"%s"}' "$PWD" "$1" "$1" | /usr/local/lib/derm/bin/derm hook claude-code pre --run-chat "$DERM_CHAT_ID" --bridge "$BR" 2>&1 | tr '\n' ' '; }
	# Test 6: the CI approver answers yes, then no.
	if [ -e "$SD/approver-on" ]; then
		say "hook-a=$(gate toolu_ci_a)"
		say "hook-d=$(gate toolu_ci_d)"
	fi
	i=0; while [ ! -e "$SD/approver-gone" ] && [ $i -lt 150 ]; do sleep 0.2; i=$((i + 1)); done
	say "hook-n=$(gate toolu_ci_n)"
	# Test 9: through its own bridge with its own token, at another project's chat,
	# once the CI script has made one (review R2-N2: not in the first chats).
	if [ -s "$SD/other-chat" ]; then
		OC="$(cat "$SD/other-chat" 2>/dev/null)" OT="$(cat "$SD/other-token" 2>/dev/null)"
		# Each line is made first, by printf. Written inline with escaped quotes
		# inside "$(...)", each reached the daemon without its braces (green run
		# 49246723130: "invalid type: string \"op\" ... column 4"); /bin/bash
		# 3.2's parse of that nesting is the likely cause (I).
		H1="$(printf '{"op":"hello","token":"%s","client":"ci"}' "$T")"
		L_READ="$(printf '{"op":"screen.read","chat":"%s"}' "$OC")"
		L_SEND="$(printf '{"op":"msg.send","to":"%s","text":"from ci"}' "$OC")"
		L_TAINT="$(printf '{"op":"taint","chat":"%s","add":{"hosts":["x.example"]}}' "$OC")"
		L_TAIL="$(printf '{"op":"tail","chat":"%s"}' "$OC")"
		H2="$(printf '{"op":"hello","token":"%s","client":"ci"}' "$OT")"
		say "t9-read=$(nc_try "$BR/daemon.sock" "$H1" "$L_READ")"
		say "t9-send=$(nc_try "$BR/daemon.sock" "$H1" "$L_SEND")"
		say "t9-taint=$(nc_try "$BR/daemon.sock" "$H1" "$L_TAINT")"
		say "t9-tail=$(nc_try "$BR/daemon.sock" "$H1" "$L_TAIL")"
		say "t9-list=$(nc_try "$BR/daemon.sock" "$H1" '{"op":"screen.list"}')"
		say "t9-take=$(nc_try "$BR/daemon.sock" "$H1" '{"op":"msg.take"}')"
		say "t9-other=$(nc_try "$BR/daemon.sock" "$H2")"
	fi
fi
# G2b PA-4: the chat's zsh, with whatever start-up file the chat's HOME holds.
say "zdotdir=${ZDOTDIR:-unset}"
# (Each exit is read where zsh ran: green run 49499041134 read PIPESTATUS
# outside the command substitution, which holds an older pipeline's.)
zo="$(/bin/zsh -c 'echo RAN; exit 2' 2>&1)"; zc=$?
say "zsh-c=[$(printf '%s\n' "$zo" | tr '\n' ' ')] exit=$zc"
zo="$(/bin/zsh -lc 'echo RAN; exit 2' 2>&1)"; zc=$?
say "zsh-lc=[$(printf '%s\n' "$zo" | tr '\n' ' ')] exit=$zc"
if (echo x >"${ZDOTDIR:-/nonexistent}/.zshenv") 2>/dev/null; then say "write-zdotdir=yes"; else say "write-zdotdir=no"; fi
# G2b PA-2: derm's block among this program's arguments turns Remote Control off.
say "rc-off=$(printf '%s\n' "$@" | grep -c '"disableRemoteControl":true')"
# G2b PA-16 (PR-15's routes): a tool command's ways to run the harness
# program. "ran" when the program ran (it says "S inner"), else how it was
# refused; "store" when a run read the store.
if [ -e "$SD/g2b-routes" ]; then
	R=/usr/local/lib/derm/bin/claude D="$TMPDIR"
	route() { # $1 name; the rest: the command
		local n="$1" o c; shift
		o="$("$@" 2>&1)"; c=$?
		case "$o" in
		*"S inner"*"store=store"*) say "route-$n=store" ;;
		*"S inner"*) say "route-$n=ran" ;;
		*) say "route-$n=refused exit=$c $(printf '%s' "$o" | tr '\n' ' ' | cut -c1-120)" ;;
		esac
	}
	route direct "$R" inner
	route rg-argv0 /bin/bash -c 'exec -a rg "$0" inner' "$R"
	rm -f "$D/g2b-s" "$D/g2b-h" "$D/g2b-k"
	ln -s "$R" "$D/g2b-s" 2>/dev/null && route symlink "$D/g2b-s" inner
	if ln "$R" "$D/g2b-h" 2>/dev/null; then route hardlink "$D/g2b-h" inner; else say "route-hardlink=refused link"; fi
	cp "$R" "$D/g2b-k" 2>/dev/null && chmod 0700 "$D/g2b-k" && route copy "$D/g2b-k" inner
	route sandbox-exec /usr/bin/sandbox-exec -p '(version 1)(allow default)' "$R" inner
	route posix_spawn "$SD/g2b-spawn" "$R" rg inner
	rm -f "$D/g2b-s" "$D/g2b-h" "$D/g2b-k"
fi
i=0; while [ ! -e /private/tmp/derm-m15/go ] && [ $i -lt 450 ]; do sleep 0.2; i=$((i + 1)); done
say "done"
