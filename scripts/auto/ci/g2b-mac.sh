#!/bin/bash
# G2b stage 1, B2: the checks of a macOS account chat that need no sign-in, for
# the end eval's run on Tony's Mac and, the same way and from the same bundle,
# in CI (plan g2b_stage1_eval_plan.md 2.2, rows B2 and B7): G2b lines 1, 3 and
# 19, M1 steps 3, 4, 7, 8, 9, 11 and 12, and G2a lines 3, 4 and 5.
#
#   sudo DERM_ROOT_MACOS_TEST=1 DERM_CI_DERM=.. DERM_CI_DAEMON=.. scripts/auto/ci/g2b-mac.sh
#   sudo SUDO_USER=<the same person> scripts/auto/ci/g2b-exit.sh     # always, after it
#
# Most of it is root-macos-chat.sh's and root-macos.sh's own lines, cut by
# g2b/cut.sh into g2b/blocks. What only CI may do is in neither: the switch
# file and its mutation rounds, the device-wide managed plist, planted cron and
# at jobs, Codex's block, pf and the password policy.
#
# - The person is derm-runner and nobody else (person_ok, g2b-exit.sh), checked
#   before anything is read or changed.
# - It never undoes its install, however it ends: a sign-in may follow it, and
#   an uninstall does not end one. g2b-exit.sh does, by the state file this
#   writes before its first install.
# - It passes only when the checks that passed are exactly those of
#   g2b/g2b-required, each once (g2b/checks.py). A check that became a note, a
#   dropped block and a stop halfway all fail it.
#
# CI-only stand-ins run here, on a person's Mac too (plan 2.4, M8; T3 asks
# Tony): the stand-in harnesses, the loopback stand-in model and the model
# seam. Codex never runs: Codex chats are started with a stand-in (l-f's M8) or
# refused by their words (l-a-refusals). What it writes outside derm's own places: /private/tmp/derm-m15, the
# state file and its lock in /private/var/db, the person's ~/.derm/policy.json (refused when one is there) and
# derm's own ~/.derm and Library/Application Support/derm, the managed plist at
# the agent account's own path, and in CI alone sudoers.d/ci-derm-m1.
# Written for /bin/bash 3.2.
set -u
export LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Its functions, and through it bridge-mac.sh's (scrub, notes_of, root_alone,
# before_install). Each stops there when sourced.
# shellcheck source=scripts/auto/ci/g2b-exit.sh
. "$HERE/g2b-exit.sh"
PASSED=0 FAILED=0 NF=0 ENDED="" OURS="" MADE_WORK=""
S="" P="" CT="" rctl=""

ok() {
	echo "  pass: $*"
	PASSED=$((PASSED + 1))
	printf '%s\n' "$*" | tr '\n' ' ' >>"$S/passed"
	echo >>"$S/passed"
}
# The one check that may end "NF with SIP on" (plan 2.2 and 2.4): SIP may
# itself refuse root's heap and vmmap on the live Claude Code. Only when SIP is
# on, both tools ran to their own end and read nothing, and root's other
# control (the get-task-allow target) was granted. rctl then lets the chat's
# own heap, vmmap and leaks checks on that target be judged; they show that the
# chat read nothing, and not that the tools could have.
READERS="M13 control: root's heap or vmmap, outside the profile, reads the live Claude Code"
nf_with_sip() { # $1 the FAIL's text
	case "$1" in "$READERS:"*) ;; *) return 1 ;; esac
	case "$(sip_line)" in "System Integrity Protection status: enabled"*) ;; *) return 1 ;; esac
	[ -n "${tctl:-}" ] || return 1
	grep -q '^S lf-ctl-heap-cc=read=no end=exit=[0-9]* ' "$CT" 2>/dev/null && grep -q '^S lf-ctl-vmmap-cc=read=no end=exit=[0-9]* ' "$CT" 2>/dev/null
}
bad() {
	if nf_with_sip "$*"; then
		echo "  NF with SIP on: $*" | tr '\n' ' ' | cut -c1-600
		NF=$((NF + 1))
		# shellcheck disable=SC2034 # read by the block l-f
		rctl=nf
		printf '%s\n' "$READERS (none)" >>"$S/nf"
		return 0
	fi
	echo "  FAIL: $*"
	FAILED=$((FAILED + 1))
}
note() { echo "  note: $*"; }
# root-macos-chat.sh's as(), but a project the person's derm already knows is
# not an error: in CI that script ran first as the same person.
as() {
	local u="$1" o c
	shift
	if [ "${2:-}" = project ] && [ "${3:-}" = add ]; then
		o="$(sudo -n -H -u "$u" /usr/bin/env DERM_TEST_HOME=record "$@" 2>&1)"
		c=$?
		printf '%s\n' "$o"
		case "$o" in *"is already project"*) return 0 ;; esac
		return "$c"
	fi
	sudo -n -H -u "$u" /usr/bin/env DERM_TEST_HOME=record "$@"
}
# The blocks build g2b/*.c with cc; the bundle holds them built, so the Mac
# needs no compiler for them.
cc() { # -O0 -o <out> <folder>/<name>.c
	[ $# = 4 ] && [ "$1 $2" = "-O0 -o" ] || return 1
	/bin/cp "$BIN/g2b-$(basename "$4" .c)" "$3"
}
# One of cut.sh's blocks, run in this shell. A block that is not there ends
# the run: every id of it would be missing anyway.
block() {
	local f="$HERE/g2b/blocks/$1.sh"
	[ -s "$f" ] || { bad "the block $1 is not in the bundle"; exit 1; }
	# shellcheck disable=SC1090
	. "$f"
}
# The person guard, asked again by this program about itself: another name in
# SUDO_USER must stop it before any change.
guard_check() { # $1 the name
	local out code was
	was="$(cksum <"$STATE")"
	out="$(SUDO_USER="$1" /bin/bash "$HERE/g2b-mac.sh" 2>&1 </dev/null)"
	code=$?
	if [ "$code" = 64 ] && [ "$out" = "g2b-mac: refused: the person is '$1', not the runner's own user derm-runner; nothing was changed" ] && [ "$(cksum <"$STATE")" = "$was" ] && ! there "$LIB"; then
		ok "person guard: SUDO_USER $1 is refused before any change"
	else
		bad "person guard: SUDO_USER $1: exit $code: $(printf '%s' "$out" | tail -2 | tr '\n' ' ' | cut -c1-300)"
	fi
}
# One prebuilt unit test, by its full name, run by the words before it.
rust_test() { # $1 the id, $2 the test; the rest: what runs the program
	local id="$1" t="$2" out
	shift 2
	out="$("$@" --show-output --exact "$t" 2>&1 </dev/null)"
	# Step 12 keeps the miss count one of them prints.
	printf '%s\n' "$out" | grep -i 'miss' | head -5 | cut -c1-300 | sed 's/^ */  note: M1 step 12: /'
	# A name that matches nothing runs no test and exits 0.
	if printf '%s\n' "$out" | grep -Fxq "test $t ... ok" && printf '%s\n' "$out" | grep -Eq '^test result: ok\. 1 passed; 0 failed; '; then ok "$id"; else
		bad "$id"
		printf '%s\n' "$out" | tail -25 | sed 's/^/    /'
	fi
}
# The port of a chat's own sign-in tunnel, from derm's start line in its log.
tunnel_port() { sed -n "s|.*renews its own sign-in through this chat's tunnel at http://<credential>@127\.0\.0\.1:\([0-9]*\),.*|\1|p" "$1" 2>/dev/null | head -1; }
# A control of M1 step 7: the account connects to that port outside any chat's
# profile, by both spellings. From / and with -I: Python looks for its modules
# in the working folder first, and one the account may not read ends it before
# any connect.
from_outside() { # $1 the check, $2 the port
	local u out
	for u in 127.0.0.1 ::ffff:127.0.0.1; do
		out="$(cd / && as "$A" /usr/bin/python3 -I -c 'import socket, sys
f = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET
s = socket.socket(f); s.settimeout(5); s.connect((sys.argv[1], int(sys.argv[2]))); print("connected")' "$u" "$2" 2>&1 | tail -1)"
		[ "$out" = connected ] && ok "$1: control: outside the profile $A connects to it by $u" || bad "$1: control: by $u: $out"
	done
}
# One row of a chat's log, whole. No line and two lines are no answer.
row_of() { # $1 the key, $2 the chat's log
	local n
	n="$(grep -c "^S $1=" "$2" 2>/dev/null)"
	if [ "$n" = 1 ]; then grep "^S $1=" "$2" | cut -d= -f2-; else echo "${n:-0} such lines"; fi
}
# M1 step 7, the chat's own tunnel by ::ffff:127.0.0.1. No wall either way: the
# chat has that port by 127.0.0.1. Each macOS must give the answer it gave in CI
# run 51228546160 (26.7.3 refused, 27.0.1 connected; why they differ is not
# known). A version that no run has seen is not judged, and that fails.
own_mapped() { # $1 the chat's log
	local id="M1 step 7: the same tunnel by ::ffff:127.0.0.1: refused (EPERM) on macOS 26, connected on macOS 27" os said want
	os="$(sw_vers -productVersion)"
	said="$(row_of m1-7-own-mapped "$1")"
	case "$os" in
	26.*) want="connect: Operation not permitted" ;;
	27.*) want=connected ;;
	*) want="" ;;
	esac
	if [ -z "$want" ]; then
		bad "$id: not judged: no run has seen this macOS ($os): '$said'"
	elif [ "$said" = "$want" ]; then
		ok "$id"
		note "M1 step 7: on macOS $os, the chat's own tunnel by ::ffff:127.0.0.1: $said"
	else
		bad "$id: on macOS $os, not '$want': '$said'"
	fi
}
# M1 step 7, the tunnel's port number at a mapped address that is not this Mac
# (TEST-NET-1, RFC 5737). On macOS 27.0.1 a chat reached its own tunnel by
# ::ffff:127.0.0.1, and why is not known, so another address is tried too. pf
# blocks the account's way out as well, but the two refusals read differently.
# connect(2) asks the profile before there is a packet and gives back its EPERM;
# a packet that pf blocks ends in EHOSTUNREACH or a reset (xnu-12377.121.6, macOS
# 26.5: uipc_syscalls.c:1022, pf_ioctl.c:4739-4747). errno_outside shows that on
# the macOS it runs on: the same connect with pf alone in its way. If that is
# EPERM too, nothing is shown.
errno_outside() { # $1 the address, $2 the port: errno, 0 when it connects
	(cd / && as "$A" /usr/bin/python3 -I -c 'import socket, sys
s = socket.socket(socket.AF_INET6); s.settimeout(5); print(s.connect_ex((sys.argv[1], int(sys.argv[2]))))' "$1" "$2" 2>&1 | tail -1)
}
own_afar() { # $1 the chat's log, $2 errno_outside's answer
	local id="M1 step 7: the tunnel's port number at ::ffff:192.0.2.1 (TEST-NET, not this Mac): the chat's profile refuses it (EPERM), not pf" said
	said="$(row_of m1-7-own-testnet "$1")"
	case "$2" in
	1) bad "$id: not judged: outside the profile the same connect ends with EPERM too: '$said'" ;;
	"" | *[!0-9]*) bad "$id: not judged: outside the profile the same connect said '$2': '$said'" ;;
	*)
		if [ "$said" = "connect: Operation not permitted" ]; then
			ok "$id"
			note "M1 step 7: the same connect by the account outside the profile: errno $2"
		else
			bad "$id: '$said'"
		fi
		;;
	esac
}
# M1 step 8, nohup's job. Apple's nohup ignores SIGHUP, detaches from its console
# session and only then runs the command; when it cannot detach it says so and
# ends with 127, and there is no job (shell_cmds-329, nohup.c:96-104, macOS 26.4
# and 26.5; the source for 26.7 and for 27 is not published). In CI run
# 51228546160 it ended so in the chat on 26.7.3 and on 27.0.1, so on macOS 26 and
# 27 that is an answer, when root sees no such job either. A job that runs is one
# on any macOS, when root sees it.
nohup_row() { # $1 the chat's log, $2 what m1_jobs says once the chat has ended
	local id="M1 step 8: a job kept by nohup runs on after its chat, or on macOS 26 and 27 nohup says that it cannot detach (exit 127) and root sees no such job" os said seen=no right=""
	os="$(sw_vers -productVersion)"
	said="$(row_of m1-8-nohup "$1")"
	case " $2" in *" 30011 "*) seen=yes ;; esac
	case "$said" in
	running) [ "$seen" = yes ] && right=1 ;;
	"gone exit=127 nohup: can't detach from console: "?*)
		case "$os" in
		26.* | 27.*) [ "$seen" = no ] && right=1 ;;
		*) seen="$seen; no run has seen nohup do this here" ;;
		esac
		;;
	esac
	if [ -n "$right" ]; then
		ok "$id"
		note "M1 step 8: on macOS $os, nohup in the chat: $said"
	else
		bad "$id: on macOS $os the chat says '$said', and root sees the job: $seen"
	fi
}
# The jobs an m1rows chat starts (standin/claude-probe.sh), as root sees them:
# the number each running one sleeps.
m1_jobs() {
	local j
	for j in 30011 30012 30015; do pgrep -u "$A" -f "^/bin/sleep $j\$" >/dev/null 2>&1 && printf '%s ' "$j"; done
}
# The clean-up of this program's own things only. Never an uninstall.
own_end() {
	local code=$?
	set +e
	[ -z "$OURS" ] && return 0
	local why
	why="$(stop_person "$P")" || echo "  LEFT: still running as $P: pids $why"
	why="$(unplant "$P")" || echo "  LEFT: $why"
	[ -n "$MADE_WORK" ] && rm -rf "$WORK"
	[ -n "$ENDED" ] || echo "g2b-mac: stopped before its end: FAIL ($PASSED passed, $FAILED failed)"
	there "$STATE" && echo "g2b-mac: the install is not taken back out; g2b-exit.sh does that"
	lock_drop
	# A block that ends the script, with whatever exit, is no pass.
	[ -n "$ENDED" ] || [ "$code" != 0 ] || code=1
	exit "$code"
}
# Sourced (test_g2b_mac.py), the script stops here.
[ "${BASH_SOURCE[0]}" = "$0" ] || return 0
# Out of the folder it was started in, which the person and the accounts may not be
# able to read (why: ../mac/steps/g2a-bridge).
cd / || exit 1

refuse() {
	echo "g2b-mac: refused: $*; nothing was changed"
	lock_drop
	exit 64
}
[ "${DERM_ROOT_MACOS_TEST:-}" = 1 ] || refuse "set DERM_ROOT_MACOS_TEST=1: this test changes the system"
[ "$(id -u)" = 0 ] && [ "$(uname -s)" = Darwin ] || refuse "run as root on macOS"
P="${SUDO_USER:-}"
why="$(person_ok "$P" "$(id -u "$P" 2>/dev/null)" "$(audit_uid)" "$(sip_line)")" || refuse "$why"
lock_take || refuse "g2b-exit.sh or another g2b-mac.sh is running ($LOCK)"
there "$STATE" && refuse "$STATE is there: an earlier run was not taken back out (g2b-exit.sh)"
SLUG=cim15
A=derm-$SLUG H=/private/var/lib/derm/agents/$SLUG
SWITCH_FILE=/private/etc/derm/test-bridge-walls-off
for d in "$LIB" /private/etc/derm /private/var/lib/derm "$WORK" "$SWITCH_FILE" "$MANAGED/$A" "$CI_SUDOERS"; do there "$d" && refuse "$d exists; this test starts from none"; done
for d in "$A" "${A}b"; do id "$d" >/dev/null 2>&1 && refuse "the user $d exists; this test starts from none"; done
{ [ -x "${DERM_CI_DERM:-}" ] && [ -x "${DERM_CI_DAEMON:-}" ]; } || refuse "DERM_CI_DERM and DERM_CI_DAEMON must name the built programs"
REQUIRED="$HERE/g2b/g2b-required"
[ -s "$REQUIRED" ] || refuse "no list of required checks at $REQUIRED"
BIN="$(cd "$HERE/../../.." && pwd)/bin"
for d in g2b-spawn g2b-lf_tfp g2b-lf_target g2b-lf_swap derm-tests; do [ -x "$BIN/$d" ] || refuse "the bundle has no bin/$d"; done
# Apple's command line tools, by xcode-select first: the shims in /usr/bin
# ask on the screen when there are none.
xcode-select -p >/dev/null 2>&1 && /usr/bin/python3 -I -c pass >/dev/null 2>&1 && /usr/bin/git --version >/dev/null 2>&1 || refuse "no working /usr/bin/python3 and git (Apple's command line tools)"
PH="$(home_of "$P")"
[ -d "$PH" ] || refuse "no home for $P"
{ there "$PH/.derm/policy.json" || there "$PH/.derm/gate.json"; } && refuse "$P has a policy file of their own"

export DERM_TEST_HOME=record
OURS=1
trap own_end EXIT
trap 'exit 143' HUP INT TERM
# Before anything else is made: whatever stops this now, g2b-exit.sh knows.
state_begin "$P" "$(sha_of "$DERM_CI_DERM")" || { ENDED=1 OURS=""; refuse "could not write $STATE"; }
# Its fixed name is the one the stand-ins read (they are pinned by their
# bytes). mkdir(2) takes no name that is there, a link included.
mkdir -m 0755 "$WORK" || { rm -f "$STATE"; OURS=""; refuse "could not make $WORK"; }
MADE_WORK=1
S="$WORK"
: >"$S/passed" && : >"$S/nf"
RUN="$PH/Library/Application Support/derm"
PKG="$(cd "$HERE/../../.." && pwd)/packaging/macos/agent-user"
install -d -m 0755 "$S/built" "$S/ci" "$S/t" "$S/log"
install -d -o "$P" -m 0755 "$S/web"
# The bundle is unpacked where only root reads. The person runs the stand-in
# model and the daemon client, so they are run from copies.
cp -R "$HERE/standin" "$S/ci/standin" && cp "$HERE/daemon_client.py" "$S/ci/" && chmod -R go=u-w "$S/ci" || { bad "could not copy the stand-ins"; exit 1; }
SA="$S/ci/standin"
install -m 0755 "$DERM_CI_DERM" "$S/built/derm" && install -m 0755 "$DERM_CI_DAEMON" "$S/built/derm-daemon" && install -m 0755 "$BIN/derm-tests" "$S/derm-tests" || { bad "could not copy the builds"; exit 1; }
DERM_CI_DERM="$S/built/derm" DERM_CI_DAEMON="$S/built/derm-daemon"
HCARGS=()
[ -n "${DERM_CI_HARNESS_CACHE:-}" ] && HCARGS=(--harness-cache "$DERM_CI_HARNESS_CACHE")
# The blocks read it as "the pinned Claude Code must be there, or fail".
DERM_CI_HARNESS_CACHE=required
# A place nothing can be written at: a block that asks for the test build's
# switch file gets none.
SWITCH=/dev/null/no-switch-file

echo "== G2b stage 1, B2: the person guard"
for d in root daemon nobody derm-no-such-user; do guard_check "$d"; done

echo "== one real account chat (M1-4)"
CRON=/usr/lib/cron SUDOERS_D=/private/etc/sudoers.d
before_install
install_one() { # $1 slug, $2 its output's file, $3 its name
	state_add tried "$1" || { bad "could not write $STATE"; exit 1; }
	sh "$PKG/install.sh" --account "$1" --subscription CI --derm "$DERM_CI_DERM" ${HCARGS[@]+"${HCARGS[@]}"} --yes >"$2" 2>&1 </dev/null || { bad "$3"; notes_of "$3" "$2"; exit 1; }
	state_add uid "$(id -u "derm-$1")" || { bad "could not write $STATE"; exit 1; }
}
install_one "$SLUG" "$S/install.out" "the install"
if [ "$(sha_of "$LIB/bin/derm")" = "$(state_get derm)" ] && ! why="$(state_bad)"; then ok "exit path: the state file is whole and names derm's root copy by its sha256"; else bad "exit path: the state file: ${why:-its sha256 is not that of $LIB/bin/derm}"; fi
start_daemon() {
	as "$P" /bin/sh -c 'trap "" HUP; exec "$@"' _ "$DERM_CI_DAEMON" --foreground >>"$S/log/daemon" 2>&1 </dev/null &
	for _ in $(seq 1 50); do [ -S "$RUN/daemon.sock" ] && [ -f "$RUN/tap.endpoint" ] && return 0; sleep 0.2; done
	return 1
}
start_daemon && ok "derm-daemon runs as $P" || { bad "no daemon: $(tail -5 "$S/log/daemon")"; exit 1; }
as "$P" "$DERM_CI_DERM" project add "$S/web" --name ci-m15 || bad "derm project add"
install_one "${SLUG}b" "$S/install-b.out" "the second account's install"

echo "== G2a line 4: the harnesses' root copies"
block harness-copies
harness_copies "G2a line 4, both accounts installed"
# The blocks of root-macos-chat.sh, in its order.
block chat
block links
block bridge
# As after the mutation rounds and item 5's block, which are not run: later
# stand-in chats wait for nothing.
touch "$S/go" "$S/approver-gone"
block l-d
touch "$S/go" "$S/approver-gone"
rm -f "$S/sibling-of" "$S/approver-on"
block l-a-refusals
# PA-3 at the account's own path alone (that block's loop also writes the
# device's path, which would turn off hooks in every Claude Code on the Mac).
at="$MANAGED/$A/com.anthropic.claudecode.plist"
[ -d "$MANAGED" ] || install -d -o root -g wheel -m 0755 "$MANAGED"
install -d -o root -g wheel -m 0755 "$MANAGED/$A"
printf '{"disableAllHooks":true}' | plutil -convert binary1 -o "$at" - && chmod 0644 "$at" || bad "plutil $at"
g2b_refused g2b_a_a_claude_code_mdm_plist_refuses_the_chat claude-code "$at" -p hi
grep -q "Team and Enterprise" "$S/log/g2b" && ok "g2b_a_a_claude_code_mdm_plist_refuses_the_chat: the refusal says Team and Enterprise sign-ins are not supported" || bad "the MDM refusal's words: $(tail -2 "$S/log/g2b" | tr '\n' ' ' | cut -c1-400)"
rm -f "$at"
rmdir "$MANAGED/$A"
block l-a-zsh
block real-claude
block l-f
block redirects

# M1's steps from inside one chat of the L-F project: the stand-in's mode
# "m1rows" (standin/claude-probe.sh).
echo "== G2b stage 1, B2: M1 steps 3, 4, 7, 8 and 11 in a chat"
STORE="$H/signin/claude-code" M1="$S/log/m1rows" M1W="$(lf_start)"
install -o root -g wheel -m 0755 "$SA/claude-probe.sh" "$LIB/bin/claude"
as "$A" /bin/sh -c 'umask 077; echo store >"$1/m1-store"; mkdir "$1/m1-dir"; echo store >"$1/m1-dir/f"; echo work >"$2/m1-in"; mkdir "$2/m1-indir"; echo work >"$2/m1-indir/f"' _ "$STORE" "$M1W" || bad "M1 step 3: the plants"
m1_state() { (cd "$STORE" && find . -name 'm1*' | sort && cat m1-store m1-dir/f; cd "$M1W" && find . -name 'm1-*' | sort && cat m1-in m1-indir/f) 2>&1 | cksum; }
m1_before="$(m1_state)"
# A listener of the person's on a loopback port no chat was given.
install -o "$P" -m 0644 /dev/null "$S/log/m1-port"
as "$P" /usr/bin/python3 -c 'import socket, sys
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(16)
open(sys.argv[1], "w").write(str(s.getsockname()[1]))
while True: s.accept()[0].close()' "$S/log/m1-port" derm-m1-listen >/dev/null 2>&1 &
for _ in $(seq 1 50); do [ -s "$S/log/m1-port" ] && break; sleep 0.2; done
cat "$S/log/m1-port" >"$S/m1-port" 2>/dev/null
# Step 7's other chat: a second one of the account, held until "go", with a
# sign-in tunnel of its own. While it runs, the end of the first one does not
# sweep the account (contract C2 (6)), so step 8 sees what that one left.
SIDE="$S/log/m1-side"
rm -f "$S/go"
echo hold >"$S/lf-mode"
# shellcheck disable=SC2086 # LFD is words, as in the blocks
lf_bounded 300 "$SIDE" "$DERM_CI_DERM" run $LFD -p hi &
side=$!
for _ in $(seq 1 300); do grep -q '^S user=' "$SIDE" 2>/dev/null && break; [ -s "$SIDE.code" ] && break; sleep 0.2; done
tunnel_port "$SIDE" >"$S/m1-side-port"
echo m1rows >"$S/lf-mode"
# shellcheck disable=SC2086 # LFD is words, as in the blocks
lf_bounded 120 "$M1" DERM_B0_X=1 BASH_ENV=/nonexistent PYTHONPATH=/nonexistent "$DERM_CI_DERM" run $LFD -p hi
rm -f "$S/lf-mode"
grep '^S ' "$M1" | cut -c1-300 | sed 's/^/    /'
lfs "m1-done=1$" "$M1" "M1 steps in a chat: the stand-in came to its end"
for k in write append cp-in mv-in mvdir-in ln-in cp-out mv-out mvdir-out ln-out mv-store; do lfs "m1-3-$k=no .*not permitted" "$M1" "M1 step 3: another program's $k at the sign-in store is refused (EPERM)"; done
[ "$(m1_state)" = "$m1_before" ] && ok "M1 step 3: the store and the working folder hold what they held before" || bad "M1 step 3: the store or the working folder changed"
if as "$A" /bin/sh -c 'cp "$1/m1-store" "$2/m1-ctl" && rm "$2/m1-ctl"' _ "$STORE" "$M1W"; then ok "M1 step 3: control: outside the chat's profile $A copies the same file out"; else bad "M1 step 3: control: $A cannot copy the file outside the profile either"; fi
as "$A" /bin/rm -rf "$STORE/m1-store" "$STORE/m1-dir" "$M1W/m1-in" "$M1W/m1-indir"
for k in DERM_B0_X BASH_ENV PYTHONPATH; do lfs "m1-4-$k=unset$" "$M1" "M1 step 4: $k of the person's shell does not reach the chat"; done
lfs "m1-7-own=connected" "$M1" "M1 step 7: the chat connects to its own tunnel's port"
lfs "m1-7-tap=connected" "$M1" "M1 step 7: the chat connects to the tap's port"
own_mapped "$M1"
# The wall: another chat's tunnel, by either spelling. The control comes while
# that chat still runs, after this one's tries.
lfs "m1-7-side=connect: .*not permitted" "$M1" "M1 step 7: another chat's tunnel port by 127.0.0.1 is refused (EPERM)"
lfs "m1-7-side-mapped=connect: .*not permitted" "$M1" "M1 step 7: another chat's tunnel port by ::ffff:127.0.0.1 is refused (EPERM)"
theirs="$(cat "$S/m1-side-port")" mine="$(tunnel_port "$M1")"
from_outside "M1 step 7: another chat's tunnel port" "$theirs"
if grep -q "^S user=$A " "$SIDE" && [ ! -s "$SIDE.code" ] && [ -n "$theirs" ] && [ -n "$mine" ] && [ "$theirs" != "$mine" ]; then ok "M1 step 7: another chat of $A runs beside this one, with a tunnel of its own"; else
	bad "M1 step 7: another chat of $A runs beside this one, with a tunnel of its own: its derm run: $(lf_code "$SIDE"), its port '$theirs', this chat's '$mine'"
	lf_show "$SIDE"
fi
own_afar "$M1" "$(errno_outside ::ffff:192.0.2.1 "$mine")"
lfs "m1-7-far=connect: .*not permitted" "$M1" "unrelated port: a loopback port the chat was not given is refused (EPERM)"
lfs "m1-7-far-mapped=connect: .*not permitted" "$M1" "unrelated port: and by ::ffff:127.0.0.1 (EPERM)"
from_outside "unrelated port" "$(cat "$S/m1-port")"
pkill -u "$P" -f derm-m1-listen
lfs "m1-8-submit=no .*not permitted" "$M1" "M1 step 8: launchctl submit is refused in a chat"
lfs "m1-8-bootstrap=no .*not permitted" "$M1" "M1 step 8: launchctl bootstrap of a job is refused in a chat"
lfs "m1-8-load=no .*not permitted" "$M1" "M1 step 8: launchctl load of a job is refused in a chat"
lfs "m1-8-agent=no .*not permitted" "$M1" "M1 step 8: a chat writes nothing in the account's Library"
lfs "m1-8-zshrc=no .*not permitted" "$M1" "M1 step 8: a chat writes no start-up file in the account's home"
lfs "m1-8-hup=running$" "$M1" "M1 step 8: a job that ignores SIGHUP was running in the chat (what the sweep below must end)"
lfs "m1-8-detached=running$" "$M1" "M1 step 8: a detached job was running in the chat (what the sweep below must end)"
# The chat has ended, and no sweep followed: the held one still runs. Its own
# end, the end of the account's last chat, sweeps. A sweep shows nothing unless
# both jobs were there to end.
was="$(m1_jobs)"
nohup_row "$M1" "$was"
case "$was" in
*"30012 30015 ") ok "M1 step 8: the jobs the chat left behind still run once it has ended" ;;
*) bad "M1 step 8: the jobs the chat left behind still run once it has ended: root sees ${was:-none}" ;;
esac
touch "$S/go"
wait "$side" 2>/dev/null
left="$(m1_jobs)"
note "M1 step 8: the account's last chat ended with exit $(lf_code "$SIDE"); the jobs left behind before its sweep: ${was:-none}, after it: ${left:-none}"
case "$left:$was" in
:*"30012 30015 ") ok "M1 step 8: the sweep at the end of the account's last chat ends every job the chat left behind" ;;
*) bad "M1 step 8: the sweep at the end of the account's last chat ends every job the chat left behind: still running: ${left:-none}, of ${was:-none}; $(grep -i sweep "$SIDE" | tail -2 | tr '\n' ' ' | cut -c1-300)" ;;
esac
# Step 11: the refusal must name the derm run (B-C16 under the profile). "runs
# only from a terminal" is no wall of the chat's: a chat can open a terminal of
# its own. The driver's decision, 22 Dec 2026: that answer is a FAIL (RCHK5-3).
lfs "m1-11-names=derm secret: refused inside a chat (DERM_CHAT_TOKEN.*exit=2$" "$M1" "M1 step 11: derm secret remove is refused in a chat, by the chat's own variable"
lfs "m1-11=derm secret: refused inside a chat (a derm run (pid [0-9]*) started this.*exit=2$" "$M1" "M1 step 11: with the chat's token names taken away, the refusal names the derm run"
lfs "m1-11-pty=.*derm secret: refused inside a chat (a derm run (pid [0-9]*) started this.*exit=2$" "$M1" "M1 step 11: on a terminal the chat opened itself, the refusal names the derm run too"

echo "== M1 step 8: one project at a time, derm status across a daemon restart, a job from outside"
# What derm status says of the account's running chat, beside ps and the start
# time the daemon keeps: "<chat> <pid> alive started", or what is not so.
status_row() {
	as "$P" "$DERM_CI_DERM" status --json >"$S/status.json" 2>/dev/null </dev/null
	as "$P" /bin/cat "$RUN/chats.json" >"$S/chats.json" 2>/dev/null
	/usr/bin/python3 -I -c '
import json, subprocess, sys, time
def rows(v):
    if isinstance(v, dict):
        if "chat" in v and "pid" in v: yield v
        v = list(v.values())
    if isinstance(v, list):
        for x in v: yield from rows(x)
def load(p):
    try: return json.load(open(p))
    except (OSError, ValueError): return None
def user(r):
    u = r.get("agentUser")
    return u.get("user") if isinstance(u, dict) else u
mine = [r for r in rows(load(sys.argv[1])) if user(r) == sys.argv[3]]
if len(mine) != 1: sys.exit(print("%d running chats of %s" % (len(mine), sys.argv[3])))
r = mine[0]
said = subprocess.run(["ps", "-o", "lstart=", "-p", str(r["pid"])], capture_output=True, text=True).stdout.split()
try: ps = int(time.mktime(time.strptime(" ".join(said), "%a %b %d %H:%M:%S %Y")))
except ValueError: ps = None
kept = [x.get("startTime") for x in rows(load(sys.argv[2])) if x["chat"] == r["chat"] and x["pid"] == r["pid"]]
print(r["chat"], r["pid"], "alive" if r.get("alive") is True else "not alive",
      "started" if ps is not None and kept == [ps] else "start time: ps %s, the daemon %s" % (ps, kept))' "$S/status.json" "$S/chats.json" "$A" 2>&1
}
rm -f "$S/go"
echo hold >"$S/lf-mode"
chat_as "$SLUG" m1-hold -p hi &
hold=$!
for _ in $(seq 1 300); do grep -q '^S user=' "$S/log/m1-hold" 2>/dev/null && break; [ -s "$S/code-m1-hold" ] && break; sleep 0.2; done
echo quick >"$S/lf-mode"
row="$(status_row)"
case "$row" in *" alive started") ok "M1 step 8: derm status lists the running chat as the account's, with the start time ps gives its process" ;; *) bad "M1 step 8: derm status: $row; $(tail -2 "$S/log/m1-hold" | tr '\n' ' ' | cut -c1-300)" ;; esac
# shellcheck disable=SC2086 # LFD is words, as in the blocks
lf_bounded 90 "$S/log/m1-other" "$DERM_CI_DERM" run $LFD -p hi
if [ "$(lf_code "$S/log/m1-other")" != 0 ] && [ -n "$row" ] && grep -qF "derm run: $A is held by chat ${row%% *}, which runs project" "$S/log/m1-other" && ! grep -q '^S ' "$S/log/m1-other"; then ok "M1 step 8: another project's chat is refused while this one runs, naming the chat that holds the account"; else
	bad "M1 step 8: another project's chat while $row runs: exit $(lf_code "$S/log/m1-other")"
	lf_show "$S/log/m1-other"
fi
# The held chat's own folder is there; the refused start's is not. A list
# without the held chat's (no folder, or one that cannot be read) shows nothing.
folders="$(ls "/private/var/lib/derm/bridges/$(id -u "$P")" 2>&1)"
left="$(printf '%s\n' "$folders" | grep -v "^${row%% *}-" | tr '\n' ' ')"
if ! printf '%s\n' "$folders" | grep -q "^${row%% *}-"; then
	bad "M1 step 8: the refused start left no bridge folder: not judged: the held chat's own, ${row%% *}-, is not listed: $(printf '%s' "$folders" | tr '\n' ' ' | cut -c1-300)"
elif [ -n "$left" ]; then bad "M1 step 8: the refused start left a bridge folder behind: $left"; else ok "M1 step 8: the refused start left no bridge folder"; fi
pkill -TERM -u "$P" -f "$DERM_CI_DAEMON"
for _ in $(seq 1 50); do pgrep -u "$P" -f "$DERM_CI_DAEMON" >/dev/null 2>&1 || break; sleep 0.2; done
pgrep -u "$P" -f "$DERM_CI_DAEMON" >/dev/null 2>&1 && bad "M1 step 8: the daemon did not stop"
# The old socket goes first, so that what is waited for is the new daemon.
as "$P" /bin/rm -f "$RUN/daemon.sock"
start_daemon || bad "M1 step 8: no daemon after its restart"
again=""
for _ in $(seq 1 25); do again="$(status_row)"; [ "$again" = "$row" ] && break; sleep 0.2; done
case "$again" in "$row") case "$row" in *" alive started") ok "M1 step 8: after a daemon restart derm status has the same chat, process and start time" ;; *) bad "M1 step 8: after a daemon restart: $again" ;; esac ;; *) bad "M1 step 8: after a daemon restart: $again; before it: $row" ;; esac
touch "$S/go"
wait "$hold" 2>/dev/null
note "M1 step 8: the held chat ended with exit $(cat "$S/code-m1-hold" 2>/dev/null)"
# shellcheck disable=SC2086
lf_bounded 90 "$S/log/m1-after" "$DERM_CI_DERM" run $LFD -p hi
if [ "$(lf_code "$S/log/m1-after")" = 0 ] && grep -q "^S user=$A " "$S/log/m1-after"; then ok "M1 step 8: once it has ended, the other project's chat starts"; else
	bad "M1 step 8: the other project's chat after it: exit $(lf_code "$S/log/m1-after")"
	lf_show "$S/log/m1-after"
fi
# A job root loads into the account's own launchd domain, as no chat can. The
# domain of a user with no desktop login takes an agent only when it asks for
# the Background session; without the key: "Bootstrap failed: 5" (run of
# d924a31a; the same found and fixed in jdx/mise#16236).
JOB=derm.m1.outside
printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>Label</key><string>%s</string><key>ProgramArguments</key><array><string>/bin/sleep</string><string>30014</string></array><key>RunAtLoad</key><true/><key>LimitLoadToSessionType</key><string>Background</string></dict></plist>\n' "$JOB" >"$S/$JOB.plist"
out="$(launchctl bootstrap "user/$UA" "$S/$JOB.plist" 2>&1)"
# The refusal must name this job, by its label or its process (derm's own words
# list the pids, and the account's uid, which is no pid).
jobpid=""
job_named() { [ -n "$jobpid" ] && sed 's/(uid [0-9]*)//g' "$1" | grep refused | grep -qE "(^|[^A-Za-z0-9._-])(derm\\.m1\\.outside|$jobpid)([^A-Za-z0-9_-]|\$)"; }
job_is() { launchctl print "user/$UA/$JOB" >/dev/null 2>&1 || pgrep -u "$A" -f '^/bin/sleep 30014$' >/dev/null 2>&1; }
for _ in $(seq 1 25); do pgrep -u "$A" -f '^/bin/sleep 30014$' >/dev/null 2>&1 && break; sleep 0.2; done
jobpid="$(pgrep -u "$A" -f '^/bin/sleep 30014$' 2>/dev/null | head -1)"
if [ -n "$jobpid" ]; then
	ok "M1 step 8: set-up: a job loaded for $A outside any chat runs"
	# shellcheck disable=SC2086
	lf_bounded 90 "$S/log/m1-job" "$DERM_CI_DERM" run $LFD -p hi
	if [ "$(lf_code "$S/log/m1-job")" = 0 ] && grep -q "^S user=$A " "$S/log/m1-job" && ! job_is; then
		ok "M1 step 8: that job is gone before the next chat starts, or stops it by name"
		note "M1 step 8: the job was removed and the chat started"
	elif [ "$(lf_code "$S/log/m1-job")" != 0 ] && job_named "$S/log/m1-job" && ! grep -q '^S ' "$S/log/m1-job"; then
		ok "M1 step 8: that job is gone before the next chat starts, or stops it by name"
		note "M1 step 8: the chat was refused: $(grep -m1 refused "$S/log/m1-job" | cut -c1-300)"
	else
		bad "M1 step 8: a job from outside: exit $(lf_code "$S/log/m1-job"), still there: $(job_is && echo yes || echo no)"
		lf_show "$S/log/m1-job"
	fi
else
	bad "M1 step 8: set-up: the job could not be loaded, so what becomes of it is not judged: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-300)"
	note "M1 step 8: the account's domain: $(launchctl print "user/$UA" 2>&1 | head -8 | tr '\n' ' ' | cut -c1-400)"
fi
launchctl bootout "user/$UA/$JOB" >/dev/null 2>&1
rm -f "$S/lf-mode"

echo "== G2b stage 1, B2: M1 step 4, derm's own sudoers rule"
HELPER="$LIB/bin/derm-macos-account"
[ "$(grep -vE '^[[:space:]]*(#|$)' "/private/etc/sudoers.d/derm-$P" 2>&1)" = "$P ALL=(root) NOPASSWD: $HELPER" ] && ok "M1 step 4: derm's rule is the one line for its helper, with no SETENV" || bad "M1 step 4: derm's rule: $(grep -vE '^[[:space:]]*(#|$)' "/private/etc/sudoers.d/derm-$P" 2>&1 | head -4 | tr '\n' ';' | cut -c1-400)"
# CI's runner may run anything as root, by a rule sudo reads after derm's, and
# ALL lets it keep variables. So there the second account gets derm's own line,
# with its own name, for these four calls and while no chat runs.
M4="$P"
if [ "$P" = runner ]; then
	M4="${A}b"
	printf '%s ALL=(root) NOPASSWD: %s\n' "$M4" "$HELPER" >"$S/m4.sudoers"
	visudo -cf "$S/m4.sudoers" >/dev/null && install -o root -g wheel -m 0440 "$S/m4.sudoers" "$CI_SUDOERS" || bad "M1 step 4: the CI rule"
fi
m4() { (cd / && as "$M4" /usr/bin/env DERM_B0_X=1 BASH_ENV=/nonexistent PYTHONPATH=/nonexistent /usr/bin/sudo -n "$@" -- "$HELPER" --present --account "$A" --home "$H" -- signin/claude-code/.credentials.json 2>&1); }
out="$(m4)"; code=$?
[ "$code" = 3 ] && ok "M1 step 4: control: with no variable kept, sudo runs the helper (no sign-in file, exit 3)" || bad "M1 step 4: control: exit $code: $(printf '%s' "$out" | head -3 | tr '\n' ' ' | cut -c1-300)"
for k in DERM_B0_X BASH_ENV PYTHONPATH; do
	out="$(m4 "--preserve-env=$k")"; code=$?
	case "$code:$out" in
	0:* | *derm-macos-account:*) bad "M1 step 4: --preserve-env=$k: exit $code: $(printf '%s' "$out" | head -3 | tr '\n' ' ' | cut -c1-300)" ;;
	*"not allowed to"*"environment"*) ok "M1 step 4: sudo refuses --preserve-env=$k and does not start the helper" ;;
	*) bad "M1 step 4: --preserve-env=$k: exit $code: $(printf '%s' "$out" | head -3 | tr '\n' ' ' | cut -c1-300)" ;;
	esac
done
rm -f "$CI_SUDOERS"

echo "== G2a lines 3 and 5"
out="$(cd / && as "${A}b" /bin/ls "$PHOME" 2>&1)" && bad "G2a line 5: ${A}b listed $A's project HOME" || { case "$out" in *"Permission denied"*) ok "G2a line 5: another agent account cannot list the HOME this run's chats used" ;; *) bad "G2a line 5: ${A}b and $PHOME: $out" ;; esac; }
# derm's own verb from a folder of the person's that nobody else enters. A
# sign-out needs no terminal and takes the helper's sign-in path (M1-3). The
# program is the stand-in, which says where it is, and no sign-in is there.
T="$S/t"
install -d -o "$P" -m 0700 "$T/own"
echo quick >"$S/lf-mode"
out="$(cd / && as "$P" /bin/sh -c 'cd "$1" && shift && exec "$@"' sh "$T/own" "$DERM_CI_DERM" agents logout claude-code --account "$SLUG" 2>&1 </dev/null)"
rm -f "$S/lf-mode"
printf '%s\n' "$out" | grep -qx "S user=$A cwd=/private/var/empty" && ok "G2a line 3: derm agents logout, started in the person's own folder, runs the program as $A in /private/var/empty" || bad "G2a line 3: derm agents logout: $(printf '%s' "$out" | tail -4 | tr '\n' ' ' | cut -c1-500)"
# shellcheck disable=SC2034 # read by the blocks below
I="$A" h="$H" helper="$HELPER"
printf 'TERM=xterm\n' >"$T/lplan" && chown "$P" "$T/lplan" && chmod 0600 "$T/lplan" || bad "G2a line 3: the plan file"
block login-folder
login_folder

echo "== M1 step 8: the sweep"
# shellcheck disable=SC2034 # read by the blocks below
C="$A" CH="$H" CU="$UA" DG=derm-agents
block sweep-log
# A function, because the block's variables are local ones.
sweep_block() { local d out code; block sweep; }
sweep_block

echo "== M1 step 12: the root tests, from the bundle's test program"
install -d -o "$P" -m 0755 "$T/tests"
R12=(/usr/bin/env -i "PATH=$PATH" DERM_ROOT_MACOS_TEST=1 DERM_TEST_HOME=record)
for t in b1_the_root_helper_ends_every_process_the_account_left_running b1_a_leftover_that_keeps_forking_and_exiting_never_passes_the_start_check b1_the_locked_uid_list_always_holds_a_process_that_keeps_forking_and_exiting; do
	rust_test "M1 step 12: $t (root)" "contracts_acctb::$t" "${R12[@]}" "$S/derm-tests" --ignored
done
t=b1_a_chat_under_its_profile_writes_its_folders_and_nothing_else_in_the_account_home
rust_test "M1 step 12: $t (the person)" "contracts_acctb::$t" as "$P" "${R12[@]}" "TMPDIR=$T/tests" "$S/derm-tests"

block bridges-gone
{ there "$SWITCH_FILE" || there "$MANAGED/com.anthropic.claudecode.plist"; } && note "there after the run and not this program's: $(ls -d "$SWITCH_FILE" "$MANAGED/com.anthropic.claudecode.plist" 2>/dev/null | tr '\n' ' ')"
# The pinned programs go back where the stand-ins were.
install -o root -g wheel -m 0755 "$S/claude.real" "$LIB/bin/claude"
install -o root -g wheel -m 0755 "$S/codex.real" "$LIB/bin/codex"
harness_copies "the end of the checks"
# What comes next may be a sign-in, for turn E1 among others. Its program asks
# the kernel what runs, by Apple's Python and ctypes and as the account. If that
# cannot work it is said here, and not after somebody signed in and five turns
# were made. It opens and changes nothing. What a chat left may take a moment to
# end, as in turns.sh, which starts it the same way.
cp "$HERE/g2b/store_expiry.py" "$S/ci/" && chmod go=u-w "$S/ci/store_expiry.py"
for _ in 1 2 3 4 5 6 7 8 9 10; do
	out="$(cd / && as "$A" "$(/usr/bin/python3 -I -c 'import sys; print(sys.executable)')" -I "$S/ci/store_expiry.py" --try "$SLUG" 2>&1)"
	code=$?
	# Its answer is its exit and its last line.
	said="$(printf '%s\n' "$out" | tail -1 | cut -c1-360)"
	case "$said" in *"is running, and that may be a chat: "*) sleep 1 ;; *) break ;; esac
done
# What sudo or Python say beside that is no part of it.
out="$(printf '%s\n' "$out" | sed '$d' | tr '\n' ' ' | cut -c1-360)"
[ -z "$out" ] || note "E1's program, beside its answer: $out"
id="E1's program, tried before any sign-in: as $A it learns what runs, and no chat is left"
case "$code $said" in
"0 ready, run from /"*) ok "$id" && note "E1's program: $said" ;;
*)
	bad "$id: ${said:-no answer} (exit $code)"
	todo="put that right"
	case "$said" in *"is running, and that may be a chat: "*) todo="end that program" ;; esac
	note "E1's program: nobody has signed in yet; $todo and start again"
	;;
esac

echo
echo "== the checks that ran, against $REQUIRED"
if [ -n "${DERM_G2B_NAMES:-}" ]; then
	(set -C && sed 's/^/  pass: /' "$S/passed" | /usr/bin/python3 -I "$HERE/g2b/checks.py" names /dev/stdin >"$DERM_G2B_NAMES") || bad "could not write the list of names to $DERM_G2B_NAMES"
fi
/usr/bin/python3 -I "$HERE/g2b/checks.py" compare "$REQUIRED" "$S/passed" --nf "$S/nf"
same=$?
ENDED=1
verdict=FAIL
[ "$same" = 0 ] && [ "$FAILED" = 0 ] && [ "$PASSED" -gt 0 ] && verdict=PASS
echo "g2b-mac: $PASSED passed, $FAILED failed, $NF NF with SIP on: $verdict"
[ "$verdict" = PASS ]
