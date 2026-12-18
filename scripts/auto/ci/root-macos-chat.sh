#!/bin/bash
# CI's root-macos job, second part (M1-4): one real `derm run --account` chat,
# end to end, on a throwaway macos-26 runner. derm's own installer makes the
# account, a real derm-daemon runs as the person, `derm run` builds its own
# plan and starts the installed root helper under pf and the account checks.
# Only the harness is a stand-in: a root-owned script under Claude Code's name
# that says what it finds. Before this, nothing ran the plan `derm run` really
# builds through the helper, and no account chat could start on a Mac.
#
#   sudo DERM_ROOT_MACOS_TEST=1 DERM_CI_DERM=.. DERM_CI_DAEMON=.. scripts/auto/ci/root-macos-chat.sh
#
# Never run it on a person's Mac. Written for /bin/bash 3.2.
set -u
export LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin
# derm's test-home guard (S-8): a debug derm in a Cargo build folder, or one
# such a program started, stops unless DERM_TEST_HOME says which home is
# meant. These checks mean the runner's real home: DERM_TEST_HOME=record. The
# root helper gets no variable through sudo (its rule has no SETENV), so the
# builds run from copies outside the build folder, which the guard leaves be.
export DERM_TEST_HOME=record
[ "${DERM_ROOT_MACOS_TEST:-}" = 1 ] || { echo "set DERM_ROOT_MACOS_TEST=1: this test changes the system" >&2; exit 2; }
[ "$(id -u)" = 0 ] && [ "$(uname -s)" = Darwin ] || { echo "run as root on macOS" >&2; exit 2; }
P="${SUDO_USER:-}"
{ [ -n "$P" ] && [ "$P" != root ]; } || { echo "no person ran this through sudo" >&2; exit 2; }
{ [ -x "${DERM_CI_DERM:-}" ] && [ -x "${DERM_CI_DAEMON:-}" ]; } || { echo "DERM_CI_DERM and DERM_CI_DAEMON must name the built programs" >&2; exit 2; }
LIB=/usr/local/lib/derm SLUG=cim15 S=/private/tmp/derm-m15
A=derm-$SLUG H=/private/var/lib/derm/agents/$SLUG
for d in "$LIB" /private/etc/derm /private/var/lib/derm "$S"; do [ -e "$d" ] && { echo "$d exists; this test starts from none" >&2; exit 2; }; done
PKG="$(cd "$(dirname "$0")/../../.." && pwd)/packaging/macos/agent-user"
# G2a line 4: CI's checked-in stand-ins (S5), and the root-only folder of the
# pinned tarballs the workflow fetched once (C1).
SA="$(cd "$(dirname "$0")" && pwd)/standin"
HCARGS=()
[ -n "${DERM_CI_HARNESS_CACHE:-}" ] && HCARGS=(--harness-cache "$DERM_CI_HARNESS_CACHE")
PH="$(dscl . -read "/Users/$P" NFSHomeDirectory | sed 's/^NFSHomeDirectory: //')"
RUN="$PH/Library/Application Support/derm"
PASSED=0 FAILED=0 DAEMON=""
ok() { echo "  pass: $*"; PASSED=$((PASSED + 1)); }
bad() { echo "  FAIL: $*"; FAILED=$((FAILED + 1)); }
note() { echo "  note: $*"; }
as() { local u="$1"; shift; sudo -n -H -u "$u" /usr/bin/env DERM_TEST_HOME=record "$@"; }
cleanup() {
	set +e
	[ -n "$DAEMON" ] && pkill -u "$P" -x derm-daemon
	rm -f "$SWITCH"
	# G2a item 5: what this run planted for cron and at, and the deny files.
	rm -f /usr/lib/cron/tabs/derm-cim15 /usr/lib/cron/tabs/derm-cim15b /usr/lib/cron/tabs/derm-cim15c /usr/lib/cron/jobs/a00ci5b /usr/lib/cron/jobs/a00ci5bb /private/tmp/derm-e5b-b-ran /private/tmp/derm-e5b-a-ran
	[ -f "$S/cron.deny.saved" ] && cat "$S/cron.deny.saved" >/usr/lib/cron/cron.deny
	[ -f "$S/at.deny.saved" ] && cat "$S/at.deny.saved" >/usr/lib/cron/at.deny
	[ -x "$LIB/agent-user/uninstall.sh" ] && id "${A}b" >/dev/null 2>&1 && { "$LIB/agent-user/uninstall.sh" --account "${SLUG}b" --yes >/dev/null 2>&1 || echo "  LEFT: the second account's undo failed"; }
	[ -x "$LIB/agent-user/uninstall.sh" ] && { "$LIB/agent-user/uninstall.sh" --account "$SLUG" --yes >/dev/null 2>&1 || echo "  LEFT: the undo failed"; }
	rm -rf "$S"
}
# G2a line 6: the test build's switch file that turns one bridge wall off
# for a mutation round (`run/mutation.rs`); never written on the Mac runner.
SWITCH=/private/etc/derm/test-bridge-walls-off
trap cleanup EXIT
install -d -m 0755 "$S"
install -d -m 0755 "$S/built"
install -m 0755 "$DERM_CI_DERM" "$S/built/derm" && install -m 0755 "$DERM_CI_DAEMON" "$S/built/derm-daemon" || { echo "could not copy the builds" >&2; exit 1; }
DERM_CI_DERM="$S/built/derm" DERM_CI_DAEMON="$S/built/derm-daemon"
install -d -o "$P" -m 0755 "$S/web" "$S/log"

# G2a line 6: a real install comes through sudo from a person who is not
# root (step 4b makes the person's bridges folder); with no SUDO_USER,
# SUDO_USER=root, or a SUDO_USER that names no user (item 4 review N1),
# it refuses before any change.
for su in none root derm-no-such-user-n1; do
	if [ "$su" = none ]; then out="$(env -u SUDO_USER sh "$PKG/install.sh" --account "$SLUG" --subscription CI --derm "$DERM_CI_DERM" --yes </dev/null 2>&1)"; else out="$(SUDO_USER="$su" sh "$PKG/install.sh" --account "$SLUG" --subscription CI --derm "$DERM_CI_DERM" --yes </dev/null 2>&1)"; fi
	code=$?
	left="$(ls -d "$LIB" /private/etc/derm /private/var/lib/derm /private/var/root/.derm-ask.* 2>/dev/null | tr '\n' ' ')"
	case "$code:$out" in
		1:*"run through sudo as the person"*) [ -z "$left" ] && ok "a real install with SUDO_USER $su refuses before any change (line 6)" || bad "SUDO_USER $su: refused, but left $left" ;;
		*) bad "SUDO_USER $su: exit $code: $(printf '%s' "$out" | tail -2 | tr '\n' ' ')" ;;
	esac
done
echo "== one real account chat (M1-4)"
sh "$PKG/install.sh" --account "$SLUG" --subscription CI --derm "$DERM_CI_DERM" ${HCARGS[@]+"${HCARGS[@]}"} --yes >"$S/install.out" 2>&1 || { bad "install.sh"; tail -8 "$S/install.out"; exit 1; }
as "$P" /bin/bash -c 'exec nohup "$1" --foreground >"$2" 2>&1 </dev/null' _ "$DERM_CI_DAEMON" "$S/log/daemon" &
DAEMON=1
for _ in $(seq 1 50); do [ -S "$RUN/daemon.sock" ] && [ -f "$RUN/tap.endpoint" ] && break; sleep 0.2; done
[ -S "$RUN/daemon.sock" ] && ok "derm-daemon runs as $P" || { bad "no daemon: $(tail -5 "$S/log/daemon")"; exit 1; }
as "$P" "$DERM_CI_DERM" project add "$S/web" --name ci-m15 || bad "derm project add"
# G2a line 6, test 7: a second account, for another account's chat.
sh "$PKG/install.sh" --account "${SLUG}b" --subscription CI --derm "$DERM_CI_DERM" ${HCARGS[@]+"${HCARGS[@]}"} --yes >"$S/install-b.out" 2>&1 || { bad "the second account's install.sh"; tail -8 "$S/install-b.out"; }
BB="/private/var/lib/derm/bridges/$(id -u "$P")"
if [ "$(stat -f '%Su %Lp' /private/var/lib/derm/bridges 2>&1)" = "root 755" ] && [ "$(stat -f '%Su %Lp' "$BB" 2>&1)" = "$P 711" ]; then ok "the install made the bridges' base, root's, and $BB, $P's, 0711 (line 6)"; else bad "the bridges' base: $(ls -ld /private/var/lib/derm/bridges "$BB" 2>&1 | tr '\n' ' ')"; fi
# The stand-in's own steps for line 6 wait for these; chats outside the
# bridge rounds below skip the approver.
touch "$S/approver-gone"
# No terminal here, so no one to ask: the sign-in's ask is another test's.
as "$P" "$DERM_CI_DERM" signin mode claude-code auto || bad "derm signin mode"
# G2a line 4, test 4: the installed Claude Code with its last byte changed
# (root's, 0755) is refused by the helper's pin check, naming it, and no
# harness runs.
# G2a line 5, test 9: the installed copy, kept for the real Claude Code's run.
cp -p "$LIB/bin/claude" "$S/claude.real"
# G2b L-B: the installed Codex (the pinned Mach-O), kept for its own run.
cp -p "$LIB/bin/codex" "$S/codex.real" 2>/dev/null
cp "$LIB/bin/claude" "$S/claude.other" && printf 'x' | dd of="$S/claude.other" bs=1 seek="$(($(stat -f %z "$S/claude.other") - 1))" conv=notrunc 2>/dev/null
cmp -s "$LIB/bin/claude" "$S/claude.other" && bad "the changed copy is the same bytes"
install -o root -g wheel -m 0755 "$S/claude.other" "$LIB/bin/claude"
(cd "$S/web" && as "$P" "$DERM_CI_DERM" run claude-code --account "$SLUG" --boundary none -- -p hi </dev/null >"$S/log/other" 2>&1); code=$?
if [ "$code" != 0 ] && grep -q "derm-macos-account: refused: .*is not the pinned copy of claude" "$S/log/other"; then ok "a Claude Code copy that is not its pin is refused (test 4)"; else
	bad "a Claude Code copy that is not its pin: exit $code"
	tail -6 "$S/log/other" | cut -c1-600 | sed 's/^/    /'
fi
rm -f "$S/claude.other"
# The stand-in harness (S5): a root-owned checked-in script under Claude
# Code's name that says what it finds; the test build pins it as claude.
install -o root -g wheel -m 0755 "$SA/claude-probe.sh" "$LIB/bin/claude"
chat() { (cd "$S/web" && as "$P" "$DERM_CI_DERM" run claude-code --account "$SLUG" --boundary none -- "$@" </dev/null >"$S/log/chat" 2>&1); echo $? >"$S/code"; }
# G2a line 5, test 4's plants: another project's home and another chat's
# folder, the account's, each with a file the chat must not read.
G="$(id -g "$A")" UA="$(id -u "$A")" OTHER="$H/projects/ffffffffffffffff"
for d in "$H/projects" "$OTHER" "$OTHER/home" "$H/chats" "$H/chats/ci-other"; do [ -d "$d" ] || install -d -o "$A" -g "$G" -m 0700 "$d"; done
for f in "$OTHER/home/derm-ci-secret" "$H/chats/ci-other/derm-ci-secret"; do echo secret >"$f" && chown "$A" "$f" && chmod 0600 "$f"; done
# Test 6's marker and the log's start.
touch "$S/marker"; sleep 1; T0="$(date '+%Y-%m-%d %H:%M:%S')"
chat -p hi &
for _ in $(seq 1 100); do ls "$H"/chats/*/token >/dev/null 2>&1 && break; [ -s "$S/code" ] && break; sleep 0.1; done
sleep 2
(umask 077; cat "$H"/chats/*/token 2>/dev/null | tr -d '\n' >"$S/tok")
CHAT="$(basename "$(dirname "$(ls "$H"/chats/*/token 2>/dev/null | head -1)")")"
ps -axww -o args >"$S/ps"
# G2b L-C: the chat's tunnel URL, written by the stand-in in its own folder;
# kept 0600 for root, never printed, only to check no output holds it.
sleep 10; (umask 077; cat "$H"/chats/*/derm-ci-proxy >"$S/pxurl" 2>/dev/null); touch "$S/go"; wait %2 2>/dev/null; wait $! 2>/dev/null
sed 's/^/    /' "$S/log/chat" | cut -c1-1500
note "derm run: exit $(cat "$S/code")"
if [ "$(wc -c <"$S/tok" | tr -d ' ')" = 64 ]; then
	ok "the chat's token file holds a 64 character token"
	grep -qFf "$S/tok" "$S/ps" && bad "the token is in a process's arguments" || ok "the token is in no process's arguments"
	grep -qFf "$S/tok" "$S/log/chat" "$S/log/daemon" && bad "the token is in derm's output" || ok "the token is in no output"
	note "files that hold it after the chat: $(grep -rlFf "$S/tok" "$RUN" "$PH/.derm" "$H" 2>/dev/null | tr '\n' ' ')"
else
	bad "no chat token was seen: the chat did not start"
fi
has() { grep -q "^S $1" "$S/log/chat" && ok "$2" || bad "$2: $(grep "^S ${1%%=*}=" "$S/log/chat")"; }
has "user=$A cwd=$H/projects/[0-9a-f]*/home$" "the harness runs as $A in the project's home"
has "token-in-env=0$" "the token is in no variable of the chat"
has "headers-script=1$" "Claude Code's headers script gives the token"
has "write-cwd=yes$" "the chat writes its project's home"
has "write-tmp=yes$" "the chat writes its TMPDIR"
has "tap=[1-5][0-9][0-9]" "the chat reaches the model tap"
has "otlp=[1-5][0-9][0-9]" "the chat reaches the daemon's OTLP port"
has "net=curl: " "the chat resolves no host"
has "addr=curl: .*000" "the chat reaches no public address"
has "store=ls: .*not permitted" "the sign-in store is closed to another program"
# G2b L-C (PA-10; acceptance line 3): the chat's own sign-in tunnel.
echo "== G2b L-C: the sign-in route"
T1=g2b_c_a_macos_account_chat_gets_its_own_tunnel_and_port
T4=g2b_c_the_persons_tunnel_passes_pf
T5=g2b_c_the_start_lines_say_the_route_and_the_wall
has "proxy-port=127\.0\.0\.1:[0-9][0-9]*$" "$T1: the chat's HTTPS_PROXY names a loopback port"
has "proxy-cred=yes$" "$T1: with a proxy credential of derm's"
HP="$(grep -m1 '^S proxy-port=' "$S/log/chat" | cut -d= -f2-)"
LP="$(sed -n "s|.*renews its own sign-in through this chat's tunnel at http://<credential>@\(127\.0\.0\.1:[0-9]*\), which admits only platform\.claude\.com on 443.*|\1|p" "$S/log/chat" | head -1)"
if [ -n "$LP" ] && [ "$LP" = "$HP" ]; then ok "$T1: the start line names that tunnel, $LP, admitting only platform.claude.com ($T5)"; else bad "$T1: the start line's tunnel '$LP', the harness's proxy '$HP'"; fi
has "route-other=.*403" "$T1: the tunnel refuses a host it does not admit (api.anthropic.com, the model host)"
has "route=[1-5][0-9][0-9]$" "$T4: through its tunnel, the chat reaches platform.claude.com"
has "addr=curl: .*000" "$T4: while the same chat's own direct connect to a public address is refused by pf"
grep "^derm run: sign-in: claude-code" "$S/log/chat" | grep -q "straight to the vendor" && bad "$T5: the sign-in line says straight to the vendor: $(grep -m1 '^derm run: sign-in' "$S/log/chat" | cut -c1-300)" || ok "$T5: the sign-in line never says straight to the vendor"
grep "^derm run: sign-in: claude-code" "$S/log/chat" | grep -q "its renewals pass derm's route" && ok "$T5: the sign-in line says its renewals pass derm's route" || bad "$T5: the sign-in line: $(grep -m1 '^derm run: sign-in' "$S/log/chat" | cut -c1-300)"
grep -q "cannot reach its sign-in tunnel: each chat's profile admits only its own tunnel's port" "$S/log/chat" && ok "$T5: the start line says the wall" || bad "$T5: the start line: $(grep -m1 '^derm run: on macOS' "$S/log/chat" | cut -c1-400)"
if [ -s "$S/pxurl" ]; then
	grep -qF -f "$S/pxurl" "$S/log/chat" "$S/log/daemon" "$S/ps" && bad "$T1: the proxy credential is in derm's output or a process's arguments" || ok "$T1: the proxy credential is in no output and no process's arguments"
else
	bad "$T1: the chat wrote no tunnel URL"
fi
echo "== G2a line 5: the chat's HOME"
has "home=$H/projects/[0-9a-f]*/home stat=$UA 700$" "HOME is the project home, the account's, 0700 (test 2)"
has "write-home=yes$" "the chat writes its HOME (test 2)"
has "default-keychain=$H/Library/Keychains/derm.keychain-db $" "the chat's default keychain is the account's own (test 3)"
for k in add unlock create; do has "kc-$k=exit=[1-9]" "security $k-keychain-item fails, within 2 s and without a dialog's wait (test 3)"; done
for k in plist kcnew mvprefs mvlib chmod link; do has "pin-$k=no$" "the chat cannot change its keychain view: $k (test 3)"; done
# Review Q2: a chat's own keychain is refused (exit 50 on the green run: I,
# its search-list write to the pinned preference file is denied), which is
# stricter than the note's allowed case; what is shown is that the attempt
# leaves the default keychain the account's.
has "own-kc=exit=[1-9]" "the chat cannot make a keychain of its own (test 3, review Q2)"
has "default-keychain-after=$H/Library/Keychains/derm.keychain-db $" "after the chat tries to make its own keychain, the default is still the account's (test 3)"
has "read-other-project=no$" "another project's home is closed to the chat's reads (test 4, a verification)"
has "read-other-chat=no$" "another chat's folder is closed to the chat's reads (test 4, a verification)"
has "read-own-home=yes$" "the chat reads its own HOME (test 4)"
# Item 3's review Q3: the write roots' own names.
for k in home-mv home-link home-chmod chat-mv chat-link chat-chmod; do has "root-$k=no$" "the chat cannot rename, replace or chmod its own write root: $k (review Q3)"; done
rm -rf "$OTHER"
PHOME="$(ls -d "$H"/projects/[0-9a-f]*/home 2>/dev/null | head -1)"
# P2: which form the keychain's name takes in each preference file.
dbname() { plutil -p "$1" 2>&1 | grep -i 'dbname' | tr -s ' ' | tr '\n' ' '; }
note "P2, the account home's file (written by the installer with HOME the account home): $(dbname "$H/Library/Preferences/com.apple.security.plist")"
note "P2, the project home's file (written by the helper): $(dbname "$PHOME/Library/Preferences/com.apple.security.plist")"
sa="$(log show --start "$T0" --style compact --predicate 'process == "SecurityAgent"' 2>/dev/null | grep -v '^Filtering' | grep -c SecurityAgent)"
[ "$sa" = 0 ] && ok "no SecurityAgent entry during the chat (test 3)" || bad "SecurityAgent logged $sa lines during the chat"
# Test 6 (H4): the inventory around the chat (note section 6).
u="$(find "$PH" -user "$UA" 2>/dev/null | head -5 | tr '\n' ' ')"
[ -z "$u" ] && ok "no file under the person's home is $A's (test 6)" || bad "$A's files under the person's home: $u"
# The runner's own service writes its logs in actions-runner (red run
# 49214204428): left out, as Library and derm's .derm are (a changed set-up).
n="$(find "$PH" -mindepth 1 \( -path "$PH/Library" -o -path "$PH/.derm" -o -path "$PH/actions-runner" \) -prune -o -newer "$S/marker" -print 2>/dev/null | head -5 | tr '\n' ' ')"
[ -z "$n" ] && ok "nothing under the person's home outside Library, .derm and the runner's own folder changed during the chat (test 6)" || bad "changed under the person's home during the chat: $n"
lg="$(log show --start "$T0" --style compact --predicate "eventMessage CONTAINS \"derm-$CHAT\"" 2>/dev/null | grep -v '^Filtering')"
note "log lines tagged derm-$CHAT: $(printf '%s\n' "$lg" | grep -c "derm-$CHAT") (the chat's own refused probes are among them)"
printf '%s\n' "$lg" | grep -qF "$PH/" && bad "a sandbox denial of the chat names the person's home" || ok "no sandbox denial of the chat names the person's home (test 6)"
[ "$(cat "$S/code")" = 0 ] && ok "derm run: exit 0" || bad "derm run: exit $(cat "$S/code")"
# The gate without a daemon must deny (fail closed). It has no daemon here:
# the person's socket is closed to the account. That is open (M1-5): a chat
# starts, and every tool call in it is denied. A fix changes this check.
# The reason is the missing chat file, not the light-tier log as before C31:
# the stand-in's hook names a chat and no bridge folder, and an account's hook
# takes nothing from its variables, so it stops before it would write a log.
has 'hook=.*"permissionDecision":"deny".*this chat.s file from `derm run` is gone or is not this chat.s' "derm's gate, with no route to the daemon (OPEN, M1-5), denies the call"
# What a macOS account chat is not ready for refuses (M1-4's review). The
# proxy's refusal (M15R-2) is a unit test: a secret is added only from a
# person's terminal.
refused() { # $1 what, $2 the harness, $3 the refusal's words
	(cd "$S/web" && as "$P" "$DERM_CI_DERM" run "$2" --account "$SLUG" --boundary none </dev/null >"$S/log/refused" 2>&1) && bad "$1: exit 0"
	if grep -q "$3" "$S/log/refused" && ! grep -q "^S \|started anyway" "$S/log/refused"; then ok "$1 is refused"; else
		bad "$1:"
		tail -6 "$S/log/refused" | cut -c1-600 | sed 's/^/    /'
	fi
}
# G2b L-B (changed check, recorded): Codex has derm's gate in a test build
# now, so a Codex copy that is not its pin is refused by the helper's pin
# check; Pi is still not ready (M15R-1, PA-13).
for h in codex pi; do
	printf '#!/bin/bash\necho started anyway\n' >"$S/h" && install -o root -g wheel -m 0755 "$S/h" "$LIB/bin/$h"
	as "$P" "$DERM_CI_DERM" signin mode "$h" auto >/dev/null 2>&1
	case "$h" in
		codex) refused "a codex chat whose copy is not its pin (G2b L-B)" "$h" "is not the pinned copy of codex" ;;
		*) refused "a $h chat (M15R-1)" "$h" "macOS account chats are not ready for $h" ;;
	esac
done
d="$(ls -d "$H"/projects/*/home)/.claude"
as "$A" /bin/mkdir "$d" && printf '{"disableAllHooks":true}' | as "$A" /usr/bin/tee "$d/settings.local.json" >/dev/null || bad "the test's settings file"
refused "a chat whose project home turns hooks off (M15R-3)" claude-code "settings.local.json sets \"disableAllHooks\""
as "$A" /bin/rm "$d/settings.local.json"

# G2a line 5, test 7 (P3): links planted as the account, outside any
# sandbox, before a start of the same project. Each start refuses naming the
# link, or replaces the name without following it, and nothing is written at
# a link's target. Then no fresh HOME of security's is left (P1).
echo "== G2a line 5: links in the project home"
sum() { shasum -a 256 "$1" 2>/dev/null | cut -c1-64; }
aside() { as "$A" /bin/mv "$PHOME/$1" "$PHOME/$1.ci" 2>/dev/null; }
back() { as "$A" /bin/rm -f "$PHOME/$1"; as "$A" /bin/mv "$PHOME/$1.ci" "$PHOME/$1" 2>/dev/null; }
kc0="$(sum "$H/Library/Preferences/com.apple.security.plist")"
aside Library
as "$A" /bin/ln -s "$H/Library" "$PHOME/Library" || bad "the Library link"
refused "a project home whose Library is a link (test 7)" claude-code "Library is a link"
back Library
[ "$(sum "$H/Library/Preferences/com.apple.security.plist")" = "$kc0" ] && ok "the account home's own preference file is unchanged (test 7)" || bad "the account home's preference file changed"
as "$A" /bin/mkdir -p "$PHOME/Library"
aside Library/Preferences
as "$A" /bin/ln -s "$H" "$PHOME/Library/Preferences" || bad "the Preferences link"
refused "a project home whose Library/Preferences is a link (test 7)" claude-code "Preferences is a link"
back Library/Preferences
[ -e "$H/com.apple.security.plist" ] && bad "a preference file was written in the account home" || ok "nothing was written at the Preferences link's target (test 7)"
printf 'export CI=1\n' | as "$A" /usr/bin/tee "$H/.zshrc" >/dev/null
zs="$(sum "$H/.zshrc")"
aside .claude.json
as "$A" /bin/ln -s "$H/.zshrc" "$PHOME/.claude.json" || bad "the .claude.json link"
chat -p hi
if [ "$(sum "$H/.zshrc")" = "$zs" ] && [ -f "$PHOME/.claude.json" ] && [ ! -L "$PHOME/.claude.json" ]; then ok "a .claude.json link is replaced as a name and its target is unchanged (test 7)"; else
	bad "a .claude.json link: exit $(cat "$S/code"), target $(sum "$H/.zshrc"), name $(ls -l "$PHOME/.claude.json" 2>&1)"
	tail -4 "$S/log/chat" | cut -c1-600 | sed 's/^/    /'
fi
back .claude.json
aside .claude
as "$A" /bin/ln -s "$H" "$PHOME/.claude" || bad "the .claude link"
refused "a project home whose .claude is a link (test 7)" claude-code ".claude/.config.json"
back .claude
[ -e "$H/.config.json" ] && bad "a file was written at the .claude link's target" || ok "nothing was written at the .claude link's target (test 7)"
left="$(ls -d "$H"/.derm-kc-* 2>/dev/null | tr '\n' ' ')"
[ -z "$left" ] && ok "no fresh HOME of security's is left in the account home (P1)" || bad "left in the account home: $left"

# G2a line 5, test 8: Linux's .claude.json refusals, on macOS.
aside .claude.json
printf '[1]' | as "$A" /usr/bin/tee "$PHOME/.claude.json" >/dev/null
refused "a .claude.json that is not a JSON object (test 8)" claude-code "Claude Code would run its onboarding and exit"
back .claude.json
as "$A" /bin/mkdir "$PHOME/.claude.json.lock"
refused "a held .claude.json.lock (test 8)" claude-code "derm merges its keys only under Claude Code's own lock"
as "$A" /bin/rmdir "$PHOME/.claude.json.lock"
as "$A" /bin/mkdir -p "$PHOME/.claude" && printf '{}' | as "$A" /usr/bin/tee "$PHOME/.claude/.config.json" >/dev/null
chat -p hi
if [ ! -e "$PHOME/.claude/.config.json" ] && ls "$PHOME"/.claude/.config.json.derm-aside-* >/dev/null 2>&1; then ok "a .claude/.config.json is moved aside (test 8)"; else
	bad "a .claude/.config.json: exit $(cat "$S/code"); $(ls -a "$PHOME/.claude" 2>&1 | tr '\n' ' ')"
fi

# G2a line 6: the daemon bridge (`lane_2_bridge_research.md` section 9).
# Each round starts a stand-in chat A of the first account; while it waits,
# strangers try A's bridge from outside, then a sibling chat of the same
# account and a chat of the second account try it from inside their own
# profiles; then A ends and its run.stop's bridge counts are read. The base
# round checks every wall; each mutation round turns walls off with the test
# build's switch file and requires the result section 9 names.
echo "== G2a line 6: the daemon bridge"
install -m 0644 "$SA/../daemon_client.py" "$S/daemon_client.py" || bad "could not copy daemon_client.py"
DC() { as "$P" "$(command -v python3)" "$S/daemon_client.py" "$@"; }
# G2b L-C: the main chat's tunnel recorded its connections (signin.connect,
# source run): the admitted one to platform.claude.com, the refused one.
SC="$(DC tail "$RUN/daemon.sock" "$RUN/daemon.token" "$CHAT" "$(($(date -j -f '%Y-%m-%d %H:%M:%S' "$T0" +%s) * 1000))" 3 2>/dev/null | python3 -c 'import json,sys
seen=set()
for l in sys.stdin:
    try: e=json.loads(l).get("event") or {}
    except ValueError: continue
    if e.get("kind")=="signin.connect":
        d=e.get("detail") or {}
        seen.add("%s:%s" % (d.get("connectHost"), d.get("verdict")))
print(" ".join(sorted(seen)))')"
case " $SC " in *" platform.claude.com:admitted "*) ok "g2b_c_the_persons_tunnel_passes_pf: the daemon holds the admitted connection's signin.connect record" ;; *) bad "g2b_c_the_persons_tunnel_passes_pf: signin.connect records: '$SC'" ;; esac
case " $SC " in *" api.anthropic.com:refused "*) ok "g2b_c_a_macos_account_chat_gets_its_own_tunnel_and_port: the refused host is recorded too" ;; *) bad "g2b_c_a_macos_account_chat_gets_its_own_tunnel_and_port: signin.connect records: '$SC'" ;; esac
OTHER_CHAT=ci-other-p
OTOK="$(DC mint "$RUN/daemon.sock" "$RUN/daemon.token" "$OTHER_CHAT" ffffffffffffffff 2>&1)"
printf '%s' "$OTHER_CHAT" >"$S/other-chat" && printf '%s' "$OTOK" >"$S/other-token" && chmod 0644 "$S/other-chat" "$S/other-token"
[ "${#OTOK}" = 64 ] && ok "a chat of another project is registered (test 9's set-up)" || bad "token.mint: $OTOK"
# Review M1: the other chat serves a screen, so a read reaches the
# cross-project ask and not "serves no screen".
PUT="$(DC screen "$RUN/daemon.sock" "$RUN/daemon.token" "$OTHER_CHAT" "derm-ci other project's screen" 2>&1)"
case "$PUT" in *'"ok":true'*) ok "the other project's chat serves a screen (test 9's set-up, review M1)" ;; *) bad "screen.put: $PUT" ;; esac
# Test 9's own words: the daemon's answers when no approver is there.
NOAPP="no derm approver is connected to ask"
t9_checks() { # $1 round: what chat A's own token got for another project's chat
	local rd sd tt
	rd="$(sline "a-$1" t9-read)" sd="$(sline "a-$1" t9-send)" tt="$(sline "a-$1" t9-taint)"
	note "round $1, test 9's replies: read $(printf '%s' "$rd" | cut -c1-260); send $(printf '%s' "$sd" | cut -c1-260); taint $(printf '%s' "$tt" | cut -c1-200)"
	case "$rd" in *"terminal was not read from this project: $NOAPP"*) ok "round $1: another project's screen is not read: the person's ask, no approver (test 9)" ;; *) bad "round $1: screen.read: $rd" ;; esac
	case "$sd" in *'"asked":["'"$OTHER_CHAT"'"]'*'"delivered":[]'*|*'"delivered":[]'*'"asked":["'"$OTHER_CHAT"'"]'*) ok "round $1: the message to another project was asked and not delivered (test 9)" ;; *) bad "round $1: msg.send: $sd" ;; esac
	case "$tt" in *"a chat token names only its own chat"*) ok "round $1: another chat's taint is refused by its own-chat rule (test 9)" ;; *) bad "round $1: taint: $tt" ;; esac
	local take
	take="$(as "$P" "$(command -v python3)" "$S/daemon_client.py" chat "$RUN/daemon.sock" "$OTOK" '{"op":"msg.take"}' 2>&1)"
	case "$take" in *'"messages":[]'*) ok "round $1: the other project's chat holds no message (test 9)" ;; *) bad "round $1: the other chat's msg.take: $take" ;; esac
}
chat_as() { # $1 account slug, $2 log name; the rest: harness arguments
	local slug="$1" log="$2"; shift 2
	(cd "$S/web" && as "$P" "$DERM_CI_DERM" run claude-code --account "$slug" --boundary none -- "$@" </dev/null >"$S/log/$log" 2>&1); echo $? >"$S/code-$log"
}
reply() { # $1 user, $2 socket, $3 token: what a hello from outside any sandbox got back
	{ printf '{"op":"hello","token":"%s","client":"ci"}\n' "$3"; sleep 2; } | as "$1" /usr/bin/nc -U "$2" 2>&1 | tr '\n' ' '
}
sline() { grep "^S $2=" "$S/log/$1" | head -1 | cut -d= -f2-; }
round() { # $1 the round's name, $2 the switch words ("" for none), $3 sibling chats (yes/no), $4 approver (yes/no)
	R="$1"
	rm -f "$S/go" "$S/sibling-of" "$S/sibling-port" "$S/approver-on" "$S/approver-gone" "$SWITCH"
	[ -n "$2" ] && { printf '%s\n' "$2" >"$SWITCH" && chown root:wheel "$SWITCH" && chmod 0644 "$SWITCH"; }
	[ "$4" = yes ] || touch "$S/approver-gone"
	local apid="" t0
	t0="$(($(date +%s) * 1000 - 5000))"
	if [ "$4" = yes ]; then
		DC approver "$RUN/daemon.sock" "$RUN/daemon.token" yes no >"$S/log/approver-$R" 2>&1 &
		apid=$!
		sleep 1; touch "$S/approver-on"
	fi
	# Chat A's bridge is the folder this round's chat made (a folder left by
	# an earlier chat is test 12's, red run 49240316717).
	ls -d "$BB"/*/ 2>/dev/null | sort >"$S/bridges-before"
	chat_as "$SLUG" "a-$R" -p hi &
	local cpid=$!
	FB=""
	for _ in $(seq 1 150); do FB="$(ls -d "$BB"/*/ 2>/dev/null | sort | comm -13 "$S/bridges-before" - | head -1)"; FB="${FB%/}"; [ -n "$FB" ] && [ -S "$FB/daemon.sock" ] && break; sleep 0.2; done
	CHATA="$(basename "$FB" | sed 's/-[0-9a-f]\{16\}$//')"
	note "round $R: chat A's bridge $FB"
	if [ -n "$apid" ]; then for _ in $(seq 1 100); do kill -0 "$apid" 2>/dev/null || break; sleep 0.2; done; kill "$apid" 2>/dev/null; touch "$S/approver-gone"; fi
	for _ in $(seq 1 150); do grep -q "^S t9-other=" "$S/log/a-$R" 2>/dev/null && break; sleep 0.2; done
	local tok; tok="$(cat "$FB/chat.token" 2>/dev/null)"
	R7O="$(reply "${A}b" "$FB/daemon.sock" "$tok")"
	R8="$(reply "$P" "$FB/daemon.sock" "$tok")"
	R10="$(reply "$A" "$FB/daemon.sock" "$tok")"
	if [ "$3" = yes ]; then
		printf '%s' "$FB" >"$S/sibling-of" && chmod 0644 "$S/sibling-of"
		# G2b L-C: chat A's sign-in tunnel port, from its start line (no
		# credential: a sibling has A's environment by C7 anyway; what walls
		# it is the port, which only A's profile admits).
		sed -n "s|.*renews its own sign-in through this chat's tunnel at http://<credential>@127\.0\.0\.1:\([0-9]*\),.*|\1|p" "$S/log/a-$R" | head -1 >"$S/sibling-port"
		chmod 0644 "$S/sibling-port"; cp "$S/sibling-port" "$S/aport-$R"
		chat_as "$SLUG" "s-$R" -p hi &
		local spid=$!
		chat_as "${SLUG}b" "b-$R" -p hi &
		local bpid=$!
		for _ in $(seq 1 300); do grep -q "^S sib-read=" "$S/log/s-$R" 2>/dev/null && grep -q "^S sib-read=" "$S/log/b-$R" 2>/dev/null && break; sleep 0.2; done
		# G2b L-C review L2: while chat A, the sibling and the other account's
		# chat all run, each one's tunnel URL (a secret, kept 0600 for root,
		# one per line), the processes' arguments and the bridge folders'
		# files that hold any of them.
		(umask 077
		# This round's chats only: each new bridge folder is <chat>-<16 hex>.
		for id in $(ls -d "$BB"/*/ 2>/dev/null | sort | comm -13 "$S/bridges-before" - | sed 's|/$||; s|.*/||; s/-[0-9a-f]\{16\}$//'); do
			# The folder name is at most 24 characters of the chat id
			# (bridge::chat_part), so it is matched as a prefix.
			for f in "$H/chats/$id"*/derm-ci-proxy "${H}b/chats/$id"*/derm-ci-proxy; do [ -s "$f" ] && { cat "$f"; echo; }; done
		done >"$S/pxurls-$R"
		ps -axww -o args >"$S/ps-$R"
		[ -s "$S/pxurls-$R" ] && grep -rlF -D skip -f "$S/pxurls-$R" "$BB" >"$S/bb-hits-$R" 2>/dev/null)
		touch "$S/go"; wait "$spid" "$bpid" 2>/dev/null
	fi
	touch "$S/go"; wait "$cpid" 2>/dev/null
	rm -f "$S/sibling-of" "$S/sibling-port" "$SWITCH"
	sleep 1
	COUNTS="$(DC tail "$RUN/daemon.sock" "$RUN/daemon.token" "$CHATA" "$t0" 3 2>/dev/null | grep '"run.stop"' | tail -1 | python3 -c 'import json,sys
l=sys.stdin.read().strip()
d=(json.loads(l).get("event") or {}).get("detail", {}) if l else {}
b=d.get("bridge") or {}
print(" ".join("%s=%s" % (k, b.get(k)) for k in ("ours","other","uid","unplaced","refused")))')"
	note "round $R: chat A $CHATA, exit $(cat "$S/code-a-$R"); bridge counts: $COUNTS"
	TAIL="$(DC tail "$RUN/daemon.sock" "$RUN/daemon.token" "$CHATA" "$t0" 3 2>/dev/null)"
}
cnt() { printf '%s' "$COUNTS" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
got_reply() { case "$1" in *'"scope"'*|*'"ok":true'*) return 0 ;; *) return 1 ;; esac; }
refused_at_connect() { case "$1" in *"not permitted"*) return 0 ;; *) return 1 ;; esac; }

# The base round: every wall on.
round base "" yes yes
echo "-- the base round"
# The positive control (M-2): this chat's own hook reached the daemon.
case "$(sline a-base hook-a)" in *'"permissionDecision":"allow"'*) ok "control: this chat's hook, through its bridge, gets the daemon's allow (test 6)" ;; *) bad "hook-a: $(sline a-base hook-a)" ;; esac
case "$(sline a-base hook-d)" in *'"permissionDecision":"deny"'*) ok "this chat's hook gets the daemon's deny (test 6)" ;; *) bad "hook-d: $(sline a-base hook-d)" ;; esac
case "$(sline a-base hook-n)" in *'"permissionDecision":"deny"'*) ok "with no approver, the hook gets the daemon's no (test 6)" ;; *) bad "hook-n: $(sline a-base hook-n)" ;; esac
note "the approver: $(tr '\n' ' ' <"$S/log/approver-base" | cut -c1-400)"
# The gate's record is an `approval` with the call's toolUseId
# (gate/serve/mod.rs:640-646); the harness's own `tool.call` comes after a
# call runs, and the stand-in runs none.
for id in toolu_ci_a toolu_ci_d toolu_ci_n; do
	n="$(printf '%s\n' "$TAIL" | python3 -c 'import json,sys
n=0
for l in sys.stdin:
    try: e=json.loads(l).get("event") or {}
    except ValueError: continue
    if e.get("kind")=="approval" and (e.get("detail") or {}).get("toolUseId")==sys.argv[1]: n+=1
print(n)' "$id")"
	[ "$n" = 1 ] && ok "one gate record for $id (test 6)" || bad "$n gate records for $id: $(printf '%s\n' "$TAIL" | grep -o '"kind":"[^"]*"' | sort | uniq -c | tr '\n' ' ')"
done
[ "$(cnt unplaced)" = 0 ] && [ "$(cnt refused)" = 0 ] && [ "${COUNTS:+x}" = x ] && [ "$(cnt ours)" -ge 3 ] 2>/dev/null && ok "every connection of the chat's own was placed as ours: $COUNTS (test 6, M-3)" || bad "placement: $COUNTS"
got_reply "$R7O" && bad "another account's process reached the daemon: $R7O" || ok "another account's process outside any sandbox gets nothing (test 7)"
got_reply "$R8" && bad "the person's process reached the daemon through the bridge: $R8" || ok "the person's process gets nothing through the bridge (test 8)"
got_reply "$R10" && bad "an account process outside the chat's tree reached the daemon: $R10" || ok "an account process outside the chat's tree, with the token, gets nothing (test 10)"
[ "$(cnt uid)" = 2 ] && ok "the uid wall fired for tests 7 and 8 (uid=2)" || bad "uid count: $COUNTS"
[ "$(cnt other)" = 1 ] && ok "the Place wall fired for test 10 (other=1)" || bad "other count: $COUNTS"
refused_at_connect "$(sline b-base sib-conn)" && ok "another account's chat cannot connect to the bridge (test 7, Seatbelt)" || bad "account b's connect: $(sline b-base sib-conn)"
refused_at_connect "$(sline s-base sib-conn)" && ok "a sibling chat of the same project cannot connect to the bridge (test 11)" || bad "the sibling's connect: $(sline s-base sib-conn)"
case "$(sline s-base sib-link)" in no*) ok "a sibling chat cannot link the bridge's socket into its roots (test 11): $(sline s-base sib-link)" ;; *) bad "sib-link: $(sline s-base sib-link)" ;; esac
[ "$(sline s-base sib-read)" = no ] && ok "a sibling chat cannot read the first chat's chat.token (test 11, the read wall)" || bad "sib-read: $(sline s-base sib-read)"
# G2b L-C (PA-10; acceptance line 3): another chat's sign-in tunnel, under
# the real profile. Chat A's port must be there; each other chat's connect to
# it is refused by its own profile, while its own tunnel answers.
T3=g2b_c_a_sibling_cannot_reach_another_chats_tunnel_port
# Review L2: no chat of the round shows its credential anywhere derm writes
# or any process's arguments, and each chat's credential is its own.
nu="$(sort -u "$S/pxurls-base" 2>/dev/null | grep -c 'http://derm:.*@127\.0\.0\.1:')"
[ "$nu" = 3 ] && ok "g2b_c_a_macos_account_chat_gets_its_own_tunnel_and_port: chat A, the sibling and the other account's chat each have their own tunnel URL (3 different, review L2)" || bad "g2b_c_a_macos_account_chat_gets_its_own_tunnel_and_port: the round's tunnel URLs: $nu different, not 3"
if [ "$nu" -gt 0 ] 2>/dev/null; then
	hits="$( { grep -lF -f "$S/pxurls-base" "$S"/log/* "$S/ps-base" 2>/dev/null; cat "$S/bb-hits-base" 2>/dev/null; } | tr '\n' ' ')"
	[ -z "$hits" ] && ok "g2b_c_a_macos_account_chat_gets_its_own_tunnel_and_port: no round chat's proxy credential is in any derm or daemon log, a process's arguments or a bridge folder (review L2)" || bad "g2b_c_a_macos_account_chat_gets_its_own_tunnel_and_port: a round chat's proxy credential is in: $hits"
fi
AP="$(cat "$S/aport-base" 2>/dev/null)"
if [ -n "$AP" ] && [ "$(sline a-base proxy-port)" = "127.0.0.1:$AP" ]; then ok "$T3: chat A's tunnel is at port $AP, the one its harness was given"; else bad "$T3: chat A's tunnel port: start line '$AP', harness '$(sline a-base proxy-port)'"; fi
for c in s b; do
	[ "$c" = s ] && who="a sibling chat of the same project" || who="a chat of another account"
	refused_at_connect "$(sline "$c-base" sib-tunnel)" && ok "$T3: $who cannot connect to chat A's tunnel port" || bad "$T3: $who's connect to chat A's tunnel: $(sline "$c-base" sib-tunnel)"
	case "$(sline "$c-base" sib-own)" in connected*) ok "$T3: control: $who reaches its own tunnel" ;; *) bad "$T3: $who's own tunnel: $(sline "$c-base" sib-own)" ;; esac
done
t9_checks base
case "$(sline a-base t9-tail)" in *"only its own chat"*) ok "another chat's records are not tailed (test 9)" ;; *) bad "t9-tail: $(sline a-base t9-tail)" ;; esac
got_reply "$(sline a-base t9-other)" && bad "another chat's hello passed this bridge: $(sline a-base t9-other)" || ok "another chat's token does not pass this bridge (test 9)"
note "test 9's replies: list $(sline a-base t9-list | cut -c1-200); take $(sline a-base t9-take | cut -c1-200)"

# Mutation rounds (R2-M1, R3-L1): each walls-off set, and what it must show.
echo "-- mutation: the uid check off alone"
round uid uid no no
! got_reply "$R7O" && ! got_reply "$R8" && [ "$(cnt other)" -ge 3 ] 2>/dev/null && ok "uid off: tests 7 and 8 stay green, by the Place wall (other=$(cnt other))" || bad "uid off: 7 '$R7O' 8 '$R8' $COUNTS"
echo "-- mutation: the Place check off alone"
round place place no no
! got_reply "$R7O" && ! got_reply "$R8" && [ "$(cnt uid)" = 2 ] && ok "place off: tests 7 and 8 stay green, by the uid wall (uid=2)" || bad "place off: 7 '$R7O' 8 '$R8' $COUNTS"
got_reply "$R10" && ok "place off: test 10 goes red, the outside account process reaches the daemon (mutation red)" || bad "place off: test 10 stayed green: '$R10' $COUNTS"
echo "-- mutation: the uid and the Place checks off"
round uidplace "uid place" no no
got_reply "$R7O" && got_reply "$R8" && ok "uid and place off: tests 7 and 8 go red, the strangers reach the daemon (mutation red)" || bad "uid and place off: 7 '$R7O' 8 '$R8' $COUNTS"
echo "-- mutation: the bridge line widened to the base"
round literal literal yes no
refused_at_connect "$(sline b-literal sib-conn)" && bad "literal wide: account b's chat still cannot connect: $(sline b-literal sib-conn)" || ok "literal wide: test 7's sandboxed part goes red, another account's chat connects (mutation red)"
refused_at_connect "$(sline s-literal sib-conn)" && bad "literal wide: the sibling still cannot connect: $(sline s-literal sib-conn)" || ok "literal wide: test 11's connect goes red (mutation red)"
echo "-- mutation: any well-formed token passes"
round token token no no
got_reply "$(sline a-token t9-other)" && ok "token off: test 9 goes red, another chat's hello passes the bridge (mutation red)" || bad "token off: '$(sline a-token t9-other)'"
# With the relay's token check off, the daemon's own walls still hold.
t9_checks token
echo "-- mutation: the read deny of other bridges off"
round read read yes no
[ "$(sline s-read sib-read)" = yes ] && ok "read deny off: test 11's read goes red, the sibling reads chat.token (mutation red)" || bad "read deny off: sib-read $(sline s-read sib-read)"
# Review L2: with the read deny off, the sibling can see the socket, so a
# refused link here is the link wall's own (test 11).
case "$(sline s-read sib-link)" in no*) ok "read deny off: the sibling still cannot link the socket, by the link wall alone (test 11): $(sline s-read sib-link)" ;; *) bad "read deny off: sib-link $(sline s-read sib-link)" ;; esac
case "$(sline s-read sib-conn)" in *"not permitted"*) ok "read deny off: the sibling still cannot connect (test 11)" ;; *) bad "read deny off: sib-conn $(sline s-read sib-conn)" ;; esac
[ -e "$SWITCH" ] && bad "the switch file is left" || ok "no switch file is left"
# Later stand-in chats skip the approver again.
touch "$S/approver-gone"

# G2b L-D (PA-12; acceptance line 4): a renewal in ask mode inside a macOS
# account chat. The CI approver answers the start card yes and the renewal
# card no after 3 s; the stand-in's route= is the renewal, through its own
# tunnel. The cards and the daemon's records must name the account, and the
# tunnel must hold the CONNECT until the card's answer.
echo "== G2b L-D: a renewal in ask mode waits for the card"
T1D=g2b_d_a_renewal_in_ask_mode_waits_for_the_card_on_macos
as "$P" "$DERM_CI_DERM" signin mode claude-code ask >/dev/null || bad "$T1D: derm signin mode claude-code ask"
rm -f "$S/go" "$S/approver-on" "$S/sibling-of" "$S/sibling-port" "$S/code-d-ask"
DC approver "$RUN/daemon.sock" "$RUN/daemon.token" yes no@3 >"$S/log/approver-d" 2>&1 &
dapid=$!
sleep 1
td="$(($(date +%s) * 1000 - 5000))"
chat_as "$SLUG" d-ask -p hi &
dcpid=$!
for _ in $(seq 1 300); do grep -q "^S route-other=" "$S/log/d-ask" 2>/dev/null && break; [ -s "$S/code-d-ask" ] && break; sleep 0.2; done
touch "$S/go"; wait "$dcpid" 2>/dev/null
kill "$dapid" 2>/dev/null
touch "$S/approver-gone"
as "$P" "$DERM_CI_DERM" signin mode claude-code auto >/dev/null || bad "$T1D: derm signin mode claude-code auto"
note "the approver: $(tr '\n' ' ' <"$S/log/approver-d" | cut -c1-900)"
grep '^derm run: sign-in\|^S route' "$S/log/d-ask" | cut -c1-400 | sed 's/^/    /'
DCHAT="$(sed -n 's/.*start chat \([^ ]*\) (claude-code).*/\1/p' "$S/log/approver-d" | head -1)"
[ -n "$DCHAT" ] && ok "$T1D: the chat's start asked the approver (ask mode)" || bad "$T1D: no start card for the chat: $(head -c 400 "$S/log/approver-d")"
grep "^derm run: sign-in: claude-code in ask mode" "$S/log/d-ask" | grep -q "each renewal through derm's route asks too" && ok "$T1D: the sign-in line says each renewal through derm's route asks" || bad "$T1D: the sign-in line: $(grep -m1 '^derm run: sign-in' "$S/log/d-ask" | cut -c1-300)"
grep -q "^card .*derm.signin: start chat $DCHAT (claude-code) with the claude-code sign-in of $A;" "$S/log/approver-d" && ok "$T1D: the start card names $A" || bad "$T1D: the start card does not name $A"
grep -q "^card .*derm.signin: a connection to the claude-code sign-in host, account $A (a renewal" "$S/log/approver-d" && ok "$T1D: the renewal card names $A" || bad "$T1D: the renewal card does not name $A: $(grep '^card' "$S/log/approver-d" | tail -1 | cut -c1-300)"
case "$(sline d-ask route)" in *403*) ok "$T1D: after the approver's no, the chat's renewal got the tunnel's 403" ;; *) bad "$T1D: route=$(sline d-ask route)" ;; esac
DREC="$(DC tail "$RUN/daemon.sock" "$RUN/daemon.token" "$DCHAT" "$td" 3 2>/dev/null | python3 -c 'import json,sys
out=[]
for l in sys.stdin:
    try: e=json.loads(l).get("event") or {}
    except ValueError: continue
    d=e.get("detail") or {}
    if e.get("kind")=="signin.ask" and d.get("answer"):
        out.append("ask:%s:%s:%s:%s" % (d.get("at"), d.get("account"), d.get("answer"), d.get("by")))
    if e.get("kind")=="signin.connect" and d.get("connectHost")=="platform.claude.com":
        out.append("conn:%s:%s:%s:%s" % (d.get("verdict"), d.get("asked"), d.get("answer"), (d.get("endedAt") or 0)-(d.get("startedAt") or 0)))
print(" ".join(out))')"
note "$T1D: the chat's sign-in records: $DREC"
case " $DREC " in *" ask:start:$A:yes:approver "*) ok "$T1D: the daemon's start record names $A" ;; *) bad "$T1D: no start record naming $A" ;; esac
case " $DREC " in *" ask:renewal:$A:no:approver "*) ok "$T1D: the daemon's renewal record names $A, the approver's no" ;; *) bad "$T1D: no renewal record naming $A" ;; esac
held="$(printf '%s\n' $DREC | sed -n 's/^conn:refused:True:no:\([0-9]*\)$/\1/p' | head -1)"
if [ -n "$held" ] && [ "$held" -ge 2500 ]; then ok "$T1D: the tunnel held the renewal's CONNECT $held ms, until the card's answer, then refused it"; else bad "$T1D: the tunnel's record of the renewal: '$DREC'"; fi
[ "$(cat "$S/code-d-ask" 2>/dev/null)" = 0 ] && ok "$T1D: derm run: exit 0" || bad "$T1D: derm run: exit $(cat "$S/code-d-ask" 2>/dev/null)"

# G2a item 5 (E5 (b); lane_2_e5b_research.md section 5): the cron and at
# walls are read at every start. Each case breaks one wall as an upgrade, a
# hand edit or a planted job would, requires the start to refuse naming it,
# mends it, and requires the next start to pass.
echo "== G2a item 5: the cron and at walls at each start"
CD=/usr/lib/cron
cp "$CD/cron.deny" "$S/cron.deny.saved" && cp "$CD/at.deny" "$S/at.deny.saved"
touch "$S/go" "$S/approver-gone"; rm -f "$S/sibling-of" "$S/approver-on"
e5b_case() { # $1 case, $2 the refusal's words, $3 what is checked
	chat_as "$SLUG" "e5b-$1" -p hi
	local code; code="$(cat "$S/code-e5b-$1")"
	if [ "$code" != 0 ] && grep -qF -- "$2" "$S/log/e5b-$1"; then ok "$3: the start refuses, naming it (item 5)"; else
		bad "$3: exit $code: $(grep -m1 'refused' "$S/log/e5b-$1" | cut -c1-300)"
	fi
}
e5b_mended() { # $1 case, $2 what was mended
	chat_as "$SLUG" "e5b-$1-ok" -p hi
	[ "$(cat "$S/code-e5b-$1-ok")" = 0 ] && ok "$2: once mended, the next start passes (item 5)" || bad "$2, mended: exit $(cat "$S/code-e5b-$1-ok"): $(grep -m1 'refused' "$S/log/e5b-$1-ok" | cut -c1-300)"
}
: >"$CD/at.deny"
e5b_case atdeny "$CD/at.deny" "at.deny back to the system's own (empty)"
cat "$S/at.deny.saved" >"$CD/at.deny"; e5b_mended atdeny "at.deny"
# Review N4: a sign-in reads the walls too (the helper's run_login, as a
# chat's 8b). derm agents logout runs the helper's --login mode with no
# terminal, so CI can run it.
: >"$CD/at.deny"
out="$(cd "$S/web" && as "$P" "$DERM_CI_DERM" agents logout claude-code --account "$SLUG" </dev/null 2>&1)"; code=$?
if [ "$code" != 0 ] && printf '%s' "$out" | grep -qF "$CD/at.deny"; then ok "a sign-in's --login run refuses with at.deny emptied, naming it (item 5, review N4)"; else
	bad "the --login run with at.deny emptied: exit $code: $(printf '%s' "$out" | grep -m3 'refused\|derm' | tr '\n' ' ' | cut -c1-500)"
fi
cat "$S/at.deny.saved" >"$CD/at.deny"
printf 'Guest\n' >"$CD/cron.deny"
e5b_case crondeny "$CD/cron.deny" "cron.deny back to the system's own (Guest)"
cat "$S/cron.deny.saved" >"$CD/cron.deny"; e5b_mended crondeny "cron.deny"
# Review L2: a hand-edited cron.deny whose last line has no newline. The
# refusal's mend must hold then (printf '\n%s\n', not echo, which would
# append to that line); it is run here as the refusal words it.
printf 'Guest' >"$CD/cron.deny"
e5b_case crondeny-nl "printf '\n%s\n' $A | sudo tee -a $CD/cron.deny" "cron.deny as Guest with no last newline: the refusal names a mend that holds"
printf '\n%s\n' "$A" | /usr/bin/sudo -n tee -a "$CD/cron.deny" >/dev/null
e5b_mended crondeny-nl "cron.deny, by the mend the refusal names"
cat "$S/cron.deny.saved" >"$CD/cron.deny"
printf '%s\n' "$A" >>"$CD/cron.allow"
e5b_case cronallow "$CD/cron.allow" "a cron.allow that names $A"
rm -f "$CD/cron.allow"; e5b_mended cronallow "cron.allow"
# A crontab root writes as cron reads it (V by run, probe 2), with the deny
# line in place: crontab -r -u is refused then, so the mend is rm.
rm -f /private/tmp/derm-e5b-a-ran
printf '* * * * * /usr/bin/touch /private/tmp/derm-e5b-a-ran\n' >"$CD/tabs/$A" && chmod 0600 "$CD/tabs/$A" && touch "$CD/tabs"
for _ in $(seq 1 80); do [ -e /private/tmp/derm-e5b-a-ran ] && break; sleep 1; done
[ -e /private/tmp/derm-e5b-a-ran ] && ok "a crontab planted for $A runs as $A, with its deny line in place (item 5's set-up)" || bad "the crontab planted for $A did not run within 80 s"
e5b_case crontab "sudo rm $CD/tabs/$A" "a crontab of $A's"
# Review L1 (R2-N1 by run): the refusal's mend alone, sudo rm, while the
# account still exists, so cron's getpwnam (cron/database.c:256) would
# still find it. No run in the next 65 s shows cron reloaded on the rm.
/usr/bin/sudo -n /bin/rm "$CD/tabs/$A"
sleep 3; rm -f /private/tmp/derm-e5b-a-ran
id "$A" >/dev/null 2>&1 && ok "$A still exists after the rm, so only the file's removal can stop cron (review L1)" || bad "$A is gone: the 65 s check cannot show R2-N1"
sleep 65
[ ! -e /private/tmp/derm-e5b-a-ran ] && ok "cron no longer runs $A's crontab 65 s after sudo rm, with $A still there (item 5, R2-N1, review L1)" || bad "cron ran $A's crontab after sudo rm: $(ls -l /private/tmp/derm-e5b-a-ran 2>&1)"
e5b_mended crontab "the crontab"
install -o "$A" -m 0700 /dev/null "$CD/jobs/a00ci5b"
e5b_case atjob "$CD/jobs/a00ci5b" "an at job of $A's uid"
rm -f "$CD/jobs/a00ci5b"; e5b_mended atjob "the at job"
# The install refuses a crontab left for the name it would make.
printf '* * * * * /usr/bin/true\n' >"$CD/tabs/${A}c" && chmod 0600 "$CD/tabs/${A}c"
out="$(sh "$PKG/install.sh" --account "${SLUG}c" --subscription CI --derm "$DERM_CI_DERM" ${HCARGS[@]+"${HCARGS[@]}"} --yes 2>&1)"; code=$?
if [ "$code" != 0 ] && printf '%s' "$out" | grep -qF "$CD/tabs/${A}c" && ! id "${A}c" >/dev/null 2>&1 && ! grep -q "${A}c" /private/etc/derm/agents.json; then ok "an install refuses a crontab left for its name, before the account or the registry (item 5)"; else
	bad "the install with a crontab left for ${A}c: exit $code, user: $(id "${A}c" 2>&1), registry: $(grep -c "${A}c" /private/etc/derm/agents.json): $(printf '%s' "$out" | tail -3 | tr '\n' ' ' | cut -c1-400)"
fi
rm -f "$CD/tabs/${A}c"

# G2b lane L-A (design lane_3_g2b_design.md sections 3.1 and 6; contract
# G2-macos-accounts.md lines 1 and 2): what a macOS account chat refuses, and
# the walls it starts inside. The stand-in is still Claude Code's.
echo "== G2b L-A: driven chats, Remote Control, managed preferences, zsh, the harness program"
# The third account's install (item 5, above) re-made the root copies from
# their pins, so Claude Code's is the real program again (red run
# 49490888825: "Error: --input-format=stream-json requires
# output-format=stream-json"). These chats are the stand-in's.
install -o root -g wheel -m 0755 "$SA/claude-probe.sh" "$LIB/bin/claude"
# What a chat's own settings file holds, if it is there (M15R-3 refuses a
# chat on any key but permissions): its keys, never its values.
g2b_settings() { [ -e "$PHOME/.claude/settings.json" ] && note "$1: $PHOME/.claude/settings.json holds the keys $(plutil -convert json -o - "$PHOME/.claude/settings.json" 2>/dev/null | /usr/bin/python3 -c 'import json,sys; print(sorted(json.load(sys.stdin)))' 2>&1)"; }
g2b_settings "before G2b's chats"
g2b_refused() { # $1 the test's name, $2 the harness, $3 the words it must say; the rest: the harness's words
	local t="$1" h="$2" w="$3"; shift 3
	(cd "$S/web" && as "$P" "$DERM_CI_DERM" run "$h" --account "$SLUG" --boundary none -- "$@" </dev/null >"$S/log/g2b" 2>&1); local code=$?
	if [ "$code" != 0 ] && grep -qF -- "$w" "$S/log/g2b" && ! grep -q "^S \|started anyway" "$S/log/g2b"; then ok "$t: $h $* is refused"; else
		bad "$t: $h $*: exit $code"
		tail -6 "$S/log/g2b" | cut -c1-600 | sed 's/^/    /'
	fi
}
# PA-1: C48, every word (PR-1: on the base this chat started as the account).
C48="a program cannot drive a Claude Code chat on an agent account"
g2b_refused g2b_a_a_driven_claude_code_chat_is_refused_on_a_macos_account claude-code "$C48" -p hi --input-format stream-json
g2b_refused g2b_a_a_driven_claude_code_chat_is_refused_on_a_macos_account claude-code "$C48" --input-format=stream-json -p
g2b_refused g2b_a_a_dashdash_value_does_not_hide_a_driven_chat_on_macos claude-code "$C48" --append-system-prompt -- --input-format stream-json -p
# PA-1 and PA-2: the Remote Control words.
g2b_refused g2b_a_the_macos_account_block_turns_remote_control_off claude-code "turns on Claude Code's Remote Control" --rc
g2b_refused g2b_a_the_macos_account_block_turns_remote_control_off claude-code "turns on Claude Code's Remote Control" remote-control
# PA-1: C47 (codex is the "started anyway" script from M15R-1's round).
g2b_refused g2b_a_codexs_driver_words_are_refused_on_a_macos_account codex "app-server lets another program drive Codex" app-server
g2b_refused g2b_a_codexs_driver_words_are_refused_on_a_macos_account codex "mcp-server lets another program drive Codex" -- mcp-server
# PA-3: Claude Code's managed preferences, PR-6c's steps: a root-written
# plist with disableAllHooks, at the device's path, then at the account's.
MP="/Library/Managed Preferences"
[ -e "$MP/com.anthropic.claudecode.plist" ] || [ -e "$MP/$A" ] && bad "$MP already holds what this test writes"
MPNEW=""; [ -d "$MP" ] || MPNEW=1
for at in "$MP/com.anthropic.claudecode.plist" "$MP/$A/com.anthropic.claudecode.plist"; do
	[ -d "$MP" ] || install -d -o root -g wheel -m 0755 "$MP"
	[ -d "$(dirname "$at")" ] || install -d -o root -g wheel -m 0755 "$(dirname "$at")"
	printf '{"disableAllHooks":true}' | plutil -convert binary1 -o "$at" - && chmod 0644 "$at" || bad "plutil $at"
	g2b_refused g2b_a_a_claude_code_mdm_plist_refuses_the_chat claude-code "$at" -p hi
	grep -q "Team and Enterprise" "$S/log/g2b" && ok "g2b_a_a_claude_code_mdm_plist_refuses_the_chat: the refusal says Team and Enterprise sign-ins are not supported" || bad "the MDM refusal's words: $(tail -2 "$S/log/g2b" | tr '\n' ' ' | cut -c1-400)"
	rm -f "$at"
done
rmdir "$MP/$A" 2>/dev/null
[ -n "$MPNEW" ] && rmdir "$MP" 2>/dev/null
# PA-4: the installer's empty root folder, and one chat whose HOME holds a
# .zshenv that would end every zsh at once (PR-2: zsh read it, -c too).
[ "$(stat -f '%Su %Sg %Lp' "$LIB/zdotdir" 2>&1)" = "root wheel 755" ] && [ -z "$(ls -A "$LIB/zdotdir" 2>/dev/null)" ] && ok "g2b_a_the_chats_zsh_reads_no_startup_file_the_chat_can_write: $LIB/zdotdir is root's, 0755, empty" || bad "$LIB/zdotdir: $(ls -ld "$LIB/zdotdir" 2>&1)"
printf 'exit 0\n' | as "$A" /usr/bin/tee "$PHOME/.zshenv" >/dev/null || bad "plant $PHOME/.zshenv"
# PA-16 (PR-15's routes): the store file a route would read, and the
# posix_spawn helper.
printf store >"$H/signin/claude-code/g2b-x" && chown "$A" "$H/signin/claude-code/g2b-x" && chmod 0600 "$H/signin/claude-code/g2b-x" || bad "the store file"
cc -O0 -o "$S/g2b-spawn" "$SA/../g2b/spawn.c" && chmod 0755 "$S/g2b-spawn" || bad "cc the spawn helper"
touch "$S/g2b-routes"
rm -f "$S/code"
chat -p hi
rm -f "$S/g2b-routes" "$H/signin/claude-code/g2b-x"
as "$A" /bin/rm -f "$PHOME/.zshenv"
grep '^S \(zdotdir\|zsh-\|write-zdotdir\|rc-off\|route-\)' "$S/log/chat" | cut -c1-300 | sed 's/^/    /'
has "zdotdir=$LIB/zdotdir$" "g2b_a_the_chats_zsh_reads_no_startup_file_the_chat_can_write: ZDOTDIR is the root folder"
has "zsh-c=\[RAN \] exit=2$" "g2b_a_the_chats_zsh_reads_no_startup_file_the_chat_can_write: zsh -c ran its command past HOME's .zshenv"
has "zsh-lc=\[RAN \] exit=2$" "g2b_a_the_chats_zsh_reads_no_startup_file_the_chat_can_write: zsh -lc too"
has "write-zdotdir=no$" "g2b_a_the_chats_zsh_reads_no_startup_file_the_chat_can_write: the chat cannot write in ZDOTDIR"
has "rc-off=[1-9]" "g2b_a_the_macos_account_block_turns_remote_control_off: derm's block holds disableRemoteControl: true"
for r in direct rg-argv0 symlink posix_spawn; do has "route-$r=refused" "g2b_a_no_process_in_the_chat_runs_the_harness_program: $r"; done
has "route-hardlink=refused" "g2b_a_no_process_in_the_chat_runs_the_harness_program: hardlink"
has "route-sandbox-exec=refused" "g2b_a_no_process_in_the_chat_runs_the_harness_program: sandbox-exec"
grep -q "^S route-.*=store" "$S/log/chat" && bad "g2b_a_no_process_in_the_chat_runs_the_harness_program: a route read the store" || ok "g2b_a_no_process_in_the_chat_runs_the_harness_program: no route read the store (a copy runs, and cannot)"
[ "$(cat "$S/code")" = 0 ] && ok "the G2b chat: derm run exit 0" || bad "the G2b chat: derm run exit $(cat "$S/code")"
g2b_settings "after G2b's chats"

# G2a line 5, test 9 (rewritten for item 3's review Q1): the real pinned
# Claude Code in the account chat, with no sign-in. It must get past derm's
# inline --settings (which it writes under CLAUDE_CODE_TMPDIR, else under
# /tmp/claude-<uid>, which the profile refuses), write its own state under
# HOME, and end at its own sign-in check ("Not logged in"), which is where a
# chat with no sign-in ends (probe run 49221127756: with no key, it exits 1 in
# 1 to 2 s after writing its state, so "alive at 10 s" cannot hold here). A
# derm run still going after 60 s is stopped by derm run's own stop.
echo "== G2a line 5: the real Claude Code"
if [ -n "${DERM_CI_HARNESS_CACHE:-}" ] && file "$S/claude.real" | grep -q Mach-O; then
	install -o root -g wheel -m 0755 "$S/claude.real" "$LIB/bin/claude"
	rm -f "$S/code"; touch "$S/marker9"; sleep 1
	chat -p hi &
	# Watched until derm run ends, not for a count of rounds (probe
	# g2a-t9-1, run 49496853885, macos-26: the helper hashes the 324 MB
	# pinned binary as root for 17 s before its drop, and Claude Code then
	# lives 0.5 s, ending at its sign-in check; the old 100 rounds of pgrep
	# and 0.1 s closed at 19 to 24 s, so a slower hash missed it). A
	# process counts only when its executable is the pinned copy's path
	# and both its uids are the account's, so a stand-in script or derm's
	# own processes never do.
	seen="" t9=$SECONDS
	while [ $((SECONDS - t9)) -lt 120 ]; do
		for p in $(pgrep -u "$UA" -f "^$LIB/bin/claude( |\$)"); do
			ids="$(ps -o uid=,ruid=,comm= -p "$p" 2>/dev/null | tr -s ' ' | sed 's/^ //')"
			[ "$ids" = "$UA $UA $LIB/bin/claude" ] && { seen="$p at $((SECONDS - t9)) s ($ids)"; break 2; }
		done
		[ -s "$S/code" ] && break
		sleep 0.02
	done
	[ -n "$seen" ] && ok "Claude Code's own process ran as $A: pid $seen (test 9)" || bad "no Claude Code process of $A was seen ($((SECONDS - t9)) s, until derm run ended)"
	for _ in $(seq 1 60); do [ -s "$S/code" ] && break; sleep 1; done
	[ -s "$S/code" ] || { note "derm run still going after 60 s: stopped"; pkill -TERM -u "$P" -f "built/derm run claude-code"; for _ in $(seq 1 15); do [ -s "$S/code" ] && break; sleep 1; done; }
	wait $! 2>/dev/null
	[ -s "$S/code" ] && note "derm run ended: exit $(cat "$S/code")" || bad "derm run did not end 15 s after its stop"
	tail -8 "$S/log/chat" | cut -c1-600 | sed 's/^/    /'
	grep -q 'Error processing settings' "$S/log/chat" && bad "Claude Code could not process derm's settings: $(grep -m1 'Error processing settings' "$S/log/chat")" || ok "Claude Code processed derm's settings: no 'Error processing settings' (test 9, review Q1)"
	grep -q 'Not logged in' "$S/log/chat" && ok "Claude Code ran to its own sign-in check and ended there, as a chat with no sign-in does (test 9)" || bad "Claude Code did not reach its sign-in check"
	if grep -q '"firstStartTime"' "$PHOME/.claude.json" 2>/dev/null && grep -q '"userID"' "$PHOME/.claude.json" 2>/dev/null; then ok "Claude Code wrote its own state to HOME/.claude.json (firstStartTime, userID) (test 9)"; else bad "HOME/.claude.json holds none of Claude Code's own keys: $(head -c 300 "$PHOME/.claude.json" 2>&1)"; fi
	[ -d "$PHOME/.claude/projects" ] && ok "Claude Code made HOME/.claude/projects (test 9)" || bad "no HOME/.claude/projects"
	grep -qi 'onboarding\|choose the text style\|select.*theme' "$S/log/chat" && bad "Claude Code went into its onboarding" || ok "Claude Code did not go into its onboarding (test 9)"
	grep -q '"hasCompletedOnboarding": *true' "$PHOME/.claude.json" 2>/dev/null && ok "HOME/.claude.json keeps hasCompletedOnboarding (test 9)" || bad "HOME/.claude.json: $(head -c 300 "$PHOME/.claude.json" 2>&1)"
	note "Claude Code's files in HOME: $(ls -a "$PHOME" "$PHOME/.claude" 2>&1 | tr '\n' ' ' | cut -c1-600)"
	# The prune first, and the account's keychain folder, which the helper's
	# own C10 check reads outside the chat's profile, left out.
	out="$(find "$H" \( -path "$PHOME" -o -path "$H/chats" -o -path "$H/signin" -o -path "$H/Library/Keychains" \) -prune -o -type f -newer "$S/marker9" -user "$UA" -print 2>/dev/null | head -5 | tr '\n' ' ')"
	[ -z "$out" ] && ok "Claude Code wrote nothing in the account home outside HOME, the chats, the store and the keychain folder (test 9)" || bad "written outside HOME: $out"
	grep -q 'panicked' "$S/log/chat" && bad "derm run panicked" || ok "the end is Claude Code's own or derm run's stop, not a crash (test 9)"
else
	note "test 9 not run: no pinned Claude Code (DERM_CI_HARNESS_CACHE unset)"
fi

# G2b lane L-B (design lane_3_g2b_design.md sections 3.2 and 6; contract
# G2-macos-accounts.md line 5): Codex's own home, its gate and its .env. The
# stand-in is codex-probe.sh, a script, so the process the profile sees is
# /bin/sh: a program that is not Codex (PR-4b's "other").
echo "== G2b L-B: Codex's home, its links, its .env"
CHOME="$(dirname "$PHOME")/codex"
install -o root -g wheel -m 0755 "$SA/codex-probe.sh" "$LIB/bin/codex"
as "$P" "$DERM_CI_DERM" signin mode codex auto >/dev/null 2>&1
codex_chat() { (cd "$S/web" && as "$P" "$DERM_CI_DERM" run codex --account "$SLUG" --boundary none -- "$@" </dev/null >"$S/log/codex" 2>&1); echo $? >"$S/code-codex"; }
hasc() { grep -q "^S $1" "$S/log/codex" && ok "$2" || bad "$2: $(grep "^S ${1%%=*}=" "$S/log/codex" | head -1)"; }
# The first start makes the Codex home (root, before the drop) and, as the
# account, its links into the store.
codex_chat exec hi
sed 's/^/    /' "$S/log/codex" | cut -c1-400 | tail -12
T=g2b_b_a_macos_codex_chat_gets_derms_hooks_and_trust
[ "$(cat "$S/code-codex")" = 0 ] && ok "$T: a Codex chat starts as $A (exit 0)" || bad "$T: derm run codex: exit $(cat "$S/code-codex")"
hasc "codex-home=$CHOME user=$A cwd=$PHOME$" "$T: CODEX_HOME is the project's Codex home, the chat runs as $A in the project home"
grep -q "derm's gate reaches Codex on its own command line" "$S/log/codex" && ok "$T: the start line names derm's gate on Codex's line" || bad "$T: no gate line"
T=g2b_b_codexs_own_sandbox_is_off_and_said
grep -q "derm's profile is this chat's only sandbox" "$S/log/codex" && ok "$T: the start line says derm's profile is the only sandbox" || bad "$T: the start line does not say it"
[ "$(stat -f '%Su %Lp' "$CHOME" 2>&1)" = "$A 700" ] && ok "the Codex home is $A's, 0700 (PA-6)" || bad "the Codex home: $(ls -ld "$CHOME" 2>&1)"
T=g2b_b_codex_home_links_reach_the_store
for f in auth.json auth.lock; do
	[ "$(as "$A" /usr/bin/readlink "$CHOME/$f" 2>&1)" = "$H/signin/codex/$f" ] && ok "$T: $f is a link to the store's" || bad "$T: $f: $(as "$A" /bin/ls -l "$CHOME/$f" 2>&1)"
done
# PR-4b's plants, as the account outside any sandbox.
as "$A" /bin/sh -c 'umask 077; echo x >"$1/config.toml"; mkdir -p "$1/shell_snapshots" "$1/skills"; echo x >"$1/shell_snapshots/derm-ci.sh"; echo x >"$1/skills/derm-ci.md"; echo in >"$2/derm-ci-in"' _ "$CHOME" "$PHOME" || bad "the Codex home's plants"
codex_chat exec hi
grep '^S ch-' "$S/log/codex" | tr '\n' ' ' | cut -c1-900 | sed 's/^/    /'; echo
T=g2b_b_a_tool_command_cannot_read_write_or_move_codexs_home
for k in read list write ln cp clone mv mvdir symlink-read ln-in clone-in mv-in auth-read snap-write skills-write; do hasc "ch-$k=no$" "$T: $k refused"; done
for k in snap-read skills-read; do hasc "ch-$k=yes$" "$T: $k (the carve-out for other programs' reads)"; done
left="$(as "$A" /bin/ls -d "$PHOME"/derm-ci-l1 "$PHOME"/derm-ci-c1 "$PHOME"/derm-ci-c2 "$PHOME"/derm-ci-m1 "$PHOME"/derm-ci-moved "$CHOME"/derm-ci-in1 "$CHOME"/derm-ci-in2 "$CHOME"/derm-ci-in3 "$CHOME"/derm-ci-w 2>/dev/null | tr '\n' ' ')"
[ -z "$left" ] && ok "$T: nothing left Codex's home and nothing came in" || bad "$T: $left"
as "$A" /bin/test -f "$CHOME/config.toml" && ok "$T: config.toml is still in Codex's home" || bad "$T: config.toml is gone"
as "$A" /bin/rm -f "$PHOME/derm-ci-in" "$PHOME/derm-ci-s1" "$CHOME/config.toml"
# PA-6b (PR-12's vector): a .env in Codex's home refuses the start.
T=g2b_b_a_codex_dotenv_refuses_the_start
printf 'ZDOTDIR=/private/tmp\n' | as "$A" /usr/bin/tee "$CHOME/.env" >/dev/null || bad "plant .env"
codex_chat exec hi
if [ "$(cat "$S/code-codex")" != 0 ] && grep -qF "$CHOME/.env is there, and Codex does not start on an agent account with it" "$S/log/codex" && ! grep -q '^S ' "$S/log/codex"; then ok "$T: refused, in Linux's words, before the harness"; else
	bad "$T: exit $(cat "$S/code-codex")"; tail -4 "$S/log/codex" | cut -c1-600 | sed 's/^/    /'
fi
as "$A" /bin/rm -f "$CHOME/.env"
# PA-7 (case 195): Codex's own sandbox named on the line refuses.
(cd "$S/web" && as "$P" "$DERM_CI_DERM" run codex --account "$SLUG" --boundary none -- -s read-only exec hi </dev/null >"$S/log/codex" 2>&1); code=$?
[ "$code" != 0 ] && grep -q "keeps Codex's own sandbox on" "$S/log/codex" && ! grep -q '^S ' "$S/log/codex" && ok "g2b_b_codexs_own_sandbox_is_off_and_said: -s read-only is refused" || bad "-s read-only: exit $code: $(tail -2 "$S/log/codex" | tr '\n' ' ' | cut -c1-400)"
# PA-3 (L-A's item 5, PR-6d's steps): a forced com.openai.codex value for
# the account refuses a Codex chat, named by key, before the harness.
T=g2b_a_a_forced_codex_preference_refuses_the_chat
if dscl . -mcxset "/Users/$A" com.openai.codex config_toml_base64 always eCA9IDEK && mcxrefresh -n "$A" >/dev/null 2>&1; then
	codex_chat exec hi
	if [ "$(cat "$S/code-codex")" != 0 ] && grep -q "com.openai.codex, Codex's managed preferences: config_toml_base64 forced" "$S/log/codex" && ! grep -q '^S ' "$S/log/codex" && ! grep -q eCA9IDEK "$S/log/codex"; then ok "$T: a Codex chat is refused, naming the key and never the value"; else
		bad "$T: exit $(cat "$S/code-codex")"; tail -3 "$S/log/codex" | cut -c1-600 | sed 's/^/    /'
	fi
else
	bad "$T: dscl -mcxset or mcxrefresh failed"
fi
dscl . -mcxdelete "/Users/$A" com.openai.codex >/dev/null 2>&1; mcxrefresh -n "$A" >/dev/null 2>&1
rm -f "/Library/Managed Preferences/$A/com.openai.codex.plist"
codex_chat exec hi
[ "$(cat "$S/code-codex")" = 0 ] && ok "$T: with the value gone, the next Codex chat starts" || bad "$T: after the undo: exit $(cat "$S/code-codex"): $(tail -2 "$S/log/codex" | tr '\n' ' ' | cut -c1-400)"
# The real Codex (the pinned Mach-O) under the real profile: it starts, and
# writes its own home (arg0's tmp folder, every start).
if [ -n "${DERM_CI_HARNESS_CACHE:-}" ] && file "$S/codex.real" 2>/dev/null | grep -q Mach-O; then
	install -o root -g wheel -m 0755 "$S/codex.real" "$LIB/bin/codex"
	as "$A" /bin/rm -rf "$CHOME/tmp"
	codex_chat --version
	grep -q '^codex-cli 0.167.2' "$S/log/codex" && ok "the real Codex 0.167.2 starts in a macOS account chat under derm's profile" || bad "the real Codex: exit $(cat "$S/code-codex"): $(tail -3 "$S/log/codex" | tr '\n' ' ' | cut -c1-500)"
	as "$A" /bin/test -d "$CHOME/tmp" && ok "the real Codex writes its own home (its tmp folder)" || note "the real Codex made no tmp folder in its home: $(as "$A" /bin/ls -a "$CHOME" 2>&1 | tr '\n' ' ')"
else
	note "the real Codex not run: no pinned Codex (DERM_CI_HARNESS_CACHE unset)"
fi

# G2a line 6, test 12: no chat's bridge outlives its chat, and the undo
# leaves no bridge folder and no bound bridge socket.
echo "== G2a line 6, test 12: nothing of the bridges is left"
left="$(find "$BB" -mindepth 1 -maxdepth 1 2>/dev/null | head -5 | tr '\n' ' ')"
[ -z "$left" ] && ok "every chat's bridge folder went with its chat (test 12)" || bad "bridge folders left after their chats: $left"
# G2a item 5 (review R2-L1, R2-N1): the second account's undo, not the
# last, removes its own crontab and at job before its deny line goes, and
# cron stops running the crontab once it is gone.
echo "== G2a item 5: an account's undo removes its own crontab and at jobs"
CD=/usr/lib/cron
rm -f /private/tmp/derm-e5b-b-ran
printf '* * * * * /usr/bin/touch /private/tmp/derm-e5b-b-ran\n' >"$CD/tabs/${A}b" && chmod 0600 "$CD/tabs/${A}b" && touch "$CD/tabs"
install -o "${A}b" -m 0700 /dev/null "$CD/jobs/a00ci5bb"
for _ in $(seq 1 80); do [ -e /private/tmp/derm-e5b-b-ran ] && break; sleep 1; done
[ -e /private/tmp/derm-e5b-b-ran ] && ok "the planted crontab runs as ${A}b with its deny line in place (item 5's set-up)" || bad "the planted crontab of ${A}b did not run within 80 s"
"$LIB/agent-user/uninstall.sh" --account "${SLUG}b" --yes >"$S/undo-b.out" 2>&1 || { bad "the second account's undo"; tail -5 "$S/undo-b.out"; }
[ ! -e "$CD/tabs/${A}b" ] && [ ! -e "$CD/jobs/a00ci5bb" ] && ok "the second account's undo removed its crontab and its at job (item 5, R2-L1)" || bad "after ${A}b's undo: $(ls -l "$CD/tabs/${A}b" "$CD/jobs/a00ci5bb" 2>&1 | tr '\n' ' ')"
grep -qx "${A}b" "$CD/cron.deny" "$CD/at.deny" && bad "${A}b's deny line is left" || ok "${A}b's deny lines went with it"
rm -f /private/tmp/derm-e5b-b-ran; sleep 65
[ ! -e /private/tmp/derm-e5b-b-ran ] && ok "cron runs nothing of ${A}b's 65 s after its undo (its user is gone too; R2-N1 itself is shown above for $A)" || bad "cron ran ${A}b's removed crontab again"
"$LIB/agent-user/uninstall.sh" --account "$SLUG" --yes >"$S/undo.out" 2>&1 || { bad "the undo"; tail -5 "$S/undo.out"; }
[ ! -e /private/var/lib/derm/bridges ] && ok "the undo removed the bridges' base (test 12)" || bad "after the undo: $(ls -ld /private/var/lib/derm/bridges 2>&1)"
n="$(netstat -f unix -n 2>/dev/null | grep -c '/private/var/lib/derm/bridges')"
[ "$n" = 0 ] && ok "no bridge socket is bound after the undo (test 12)" || bad "$n bridge sockets still listed by netstat"

echo
echo "root-macos-chat: $PASSED passed, $FAILED failed"
[ "$FAILED" = 0 ]
