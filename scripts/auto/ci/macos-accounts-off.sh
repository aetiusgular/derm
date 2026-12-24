#!/bin/bash
# CI's root-macos job: macOS agent accounts are off (Tony's C18 (b), 6 Dec
# 2026; goal G1 line 5, derm-vm-results goals/derm). A default build of derm
# refuses, before any change, to install one, sign one in or start a chat on
# one, and never runs that chat as the person instead. What removes or reads
# an account keeps working.
#
#   sudo DERM_ROOT_MACOS_TEST=1 DERM_CI_DERM=<default build> DERM_CI_DERM_TEST=<macos-accounts-test build> scripts/auto/ci/macos-accounts-off.sh
#
# G2b L-E (PA-13): the off-check is a check of the readiness table each
# build prints (`derm agents macos-ready`). While the default build lifts
# nothing, every check below is the off-check as before. With a stage lifted
# (G2b line 10, Tony's yes, `LIFTED` in agents/macos/off.rs), the default
# build gets past the table for each harness it lifts, each check naming
# what stops it next, with no account and with one it installed itself, and
# refuses DERM_RUN_AS=you beside --account for it in Linux's words (C34 (a),
# fix 2); refuses every other harness with the words above and
# its stage, with no account and with one it installed itself (the path a
# person's Mac takes after the lift), the root helper against the real
# pinned copies included; and refuses CI's echo stand-in by its hash. The
# old checks that a lift makes false by design run only while nothing is
# lifted. The lifted half is I until the lift's own CI run.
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
{ [ -x "${DERM_CI_DERM:-}" ] && [ -x "${DERM_CI_DERM_TEST:-}" ]; } || { echo "DERM_CI_DERM and DERM_CI_DERM_TEST must name the built programs" >&2; exit 2; }
OFF="macOS agent accounts are not ready (goal G2); Linux is"
LIB=/usr/local/lib/derm REG=/private/etc/derm SLUG=cioff S=/private/tmp/derm-off
A=derm-$SLUG H=/private/var/lib/derm/agents/$SLUG
for d in "$LIB" "$REG" /private/var/lib/derm "$S"; do [ -e "$d" ] && { echo "$d exists; this test starts from none" >&2; exit 2; }; done
PKG="$(cd "$(dirname "$0")/../../.." && pwd)/packaging/macos/agent-user"
# G2a line 4: CI's echo stand-in (S5), and the root-only folder of the pinned
# tarballs the workflow fetched once (C1).
SA="$(cd "$(dirname "$0")" && pwd)/standin"
HCARGS=()
[ -n "${DERM_CI_HARNESS_CACHE:-}" ] && HCARGS=(--harness-cache "$DERM_CI_HARNESS_CACHE")
PH="$(dscl . -read "/Users/$P" NFSHomeDirectory | sed 's/^NFSHomeDirectory: //')"
SET="$PH/.derm/settings.json"
PASSED=0 FAILED=0
ok() { echo "  pass: $*"; PASSED=$((PASSED + 1)); }
bad() { echo "  FAIL: $*"; FAILED=$((FAILED + 1)); }
undo() { [ -x "$LIB/agent-user/uninstall.sh" ] && "$LIB/agent-user/uninstall.sh" --account "$SLUG" --yes 2>&1; }
cleanup() {
	set +e
	undo >/dev/null
	rm -f "$SET"
	[ -f "$S/settings.before" ] && install -o "$P" -m 0600 "$S/settings.before" "$SET"
	rm -rf "$S"
}
install -d -m 0755 "$S" "$S/bin" "$S/built"
install -m 0755 "$DERM_CI_DERM" "$S/built/derm" && install -m 0755 "$DERM_CI_DERM_TEST" "$S/built/derm-test" || { echo "could not copy the builds" >&2; exit 1; }
DERM_CI_DERM="$S/built/derm" DERM_CI_DERM_TEST="$S/built/derm-test"
# G2a line 6: the bridge walls' mutation switch (`run/mutation.rs`) is in
# the macos-accounts-test build only; a default build never reads it.
if ! grep -qaF test-bridge-walls-off "$DERM_CI_DERM" && grep -qaF test-bridge-walls-off "$DERM_CI_DERM_TEST"; then ok "the default build holds no bridge mutation switch; the test build does (line 6)"; else
	bad "the mutation switch's path: default build $(grep -caF test-bridge-walls-off "$DERM_CI_DERM"), test build $(grep -caF test-bridge-walls-off "$DERM_CI_DERM_TEST")"
fi
# G2b L-E (PA-13): each build's readiness table, a line per stage. Pi is off
# in both (stage 3, its own lift); the test build opens Claude Code and
# Codex; the default build opens only what it lifts.
TAB_D="$("$DERM_CI_DERM" agents macos-ready 2>&1)" TAB_T="$("$DERM_CI_DERM_TEST" agents macos-ready 2>&1)"
on() { printf '%s\n' "$1" | grep -q "^$2: stage [0-9], on"; }
stages() { printf '%s\n' "$1" | grep -c '^[a-z-]*: stage [0-9], o[nf]'; }
if [ "$(stages "$TAB_D")" = 3 ] && [ "$(stages "$TAB_T")" = 3 ]; then ok "both builds print the readiness table, three stages (PA-13)"; else
	bad "the readiness tables: default: $(printf '%s' "$TAB_D" | tr '\n' ';' | cut -c1-300); test: $(printf '%s' "$TAB_T" | tr '\n' ';' | cut -c1-300)"
fi
printf '%s\n' "$TAB_D" | grep -q '^pi: stage 3, off' && printf '%s\n' "$TAB_T" | grep -q '^pi: stage 3, off' && ok "Pi is stage 3 and off in both builds (PA-13)" || bad "Pi's line: default: $(printf '%s\n' "$TAB_D" | grep '^pi:'); test: $(printf '%s\n' "$TAB_T" | grep '^pi:')"
on "$TAB_T" claude-code && on "$TAB_T" codex && ok "the test build opens Claude Code and Codex" || bad "the test build's table: $(printf '%s' "$TAB_T" | tr '\n' ';')"
LIFTED=""
for h in claude-code codex; do on "$TAB_D" "$h" && LIFTED="$LIFTED $h"; done
echo "  note: the default build lifts:${LIFTED:- nothing} (G2b line 10)"
lifted() { case " $LIFTED " in *" $1 "*) true ;; *) false ;; esac; }
install -d -o "$P" -m 0755 "$S/web" "$S/log"
[ -f "$SET" ] && cp "$SET" "$S/settings.before"
trap cleanup EXIT
# The person's harnesses: each says that it ran, and as whom.
for h in claude codex pi other; do printf '#!/bin/bash\nid -un >>%s/log/ran\n' "$S" >"$S/bin/$h" && chmod 0755 "$S/bin/$h"; done
derm() { (cd "$S/web" && sudo -n -H -u "$P" /usr/bin/env DERM_TEST_HOME=record PATH="$S/bin:$PATH" "$@" </dev/null 2>&1); }
# The sign-ins in auto mode, so that nothing but the refusal stops a chat.
settings() { printf '{"version":1,"signin":{"claude-code":"auto","codex":"auto"}%s}' "$1" >"$S/set" && install -d -o "$P" -m 0700 "$PH/.derm" && install -o "$P" -m 0600 "$S/set" "$SET"; }
system_now() {
	dscl . -list /Users UniqueID; dscl . -list /Groups PrimaryGroupID
	ls -lR "$LIB" "$REG" /private/var/lib/derm /private/var/db/derm 2>&1
	ls -l /private/etc/sudoers.d /private/etc/ssh/sshd_config.d /Library/LaunchDaemons /usr/lib/cron 2>&1
	pfctl -a com.apple/derm-agents -s rules 2>/dev/null
}
# $1 what, $2 the exit code wanted ("" for any but 0), $3 and $4 words the
# refusal holds ("" for none), then the command. Not exit 0 (exit $2 if
# named), nothing ran as the person, nothing on the system changed, $3 and
# $4 said. Fix 2 (review R-1): `refused` without OFF, for a lifted build's
# refusals that are not the table's.
refused_by() {
	local what="$1" want="$2" w1="$3" more="$4" out code; shift 4
	rm -f "$S/log/ran"; system_now >"$S/before"
	out="$("$@" 2>&1)"; code=$?
	system_now >"$S/after"
	if [ "$code" != 0 ] && { [ -z "$want" ] || [ "$code" = "$want" ]; } && [ ! -e "$S/log/ran" ] && cmp -s "$S/before" "$S/after" && case "$out" in *"$w1"*) true ;; *) false ;; esac && case "$out" in *"$more"*) true ;; *) false ;; esac; then ok "$what: refused"; else
		bad "$what: exit $code, ran as: $(cat "$S/log/ran" 2>/dev/null | tr '\n' ' '), system changed: $(cmp -s "$S/before" "$S/after" && echo no || echo yes)${more:+, wanted: $more}"
		printf '%s\n' "$out" | tail -3 | cut -c1-400 | sed 's/^/    /'
	fi
}
# $1 what, $2 words the refusal holds besides OFF ("" for none), then the
# command. Refused with OFF and $2, not exit 0, nothing ran, nothing on the
# system changed.
refused() { local what="$1" more="$2"; shift 2; refused_by "$what" "" "$OFF" "$more" "$@"; }
# Fix 2 (review R-4): $1 whose install; its undo leaves no account, no
# $LIB and no $REG.
undone() {
	local out
	out="$(undo)" && ! dscl . -read "/Users/$A" >/dev/null 2>&1 && [ ! -e "$LIB" ] && [ ! -e "$REG" ] && ok "$1: its undo leaves nothing" || bad "$1: its undo: $(printf '%s' "$out" | tail -5 | tr '\n' ';')"
}
# $1 what, then the command: refused with OFF (the base's check).
off() { local what="$1"; shift; refused "$what" "" "$@"; }
# G2b PA-13: what a default build's refusal of harness $1 says after OFF
# (`off::Build::not_ready`).
staged() {
	case "$1" in
	claude-code) echo "claude-code is G2b stage 1, which this build has not lifted" ;;
	codex) echo "codex is G2b stage 2, which this build has not lifted" ;;
	pi) echo "it is G2b stage 3, its own lift" ;;
	*) echo "" ;;
	esac
}
D="$DERM_CI_DERM"
printf 'DERM_CHAT_TOKEN=ci-not-a-token-0123456789abcdef\n' >"$S/cplan" && printf 'TERM=xterm\n' >"$S/lplan" && chown "$P" "$S/cplan" "$S/lplan" && chmod 0600 "$S/cplan" "$S/lplan"
helper() { derm /usr/bin/sudo -n -- "$LIB/bin/derm-macos-account" "$@"; }
runs() { # the spellings of an account chat, $1 where, $2 "account" when one is there
	off "$1: --account, claude-code" derm "$D" run claude-code --account "$SLUG" --boundary none
	off "$1: --account=, claude-code" derm "$D" run claude-code "--account=$SLUG" --boundary none
	off "$1: --account first" derm "$D" run --account "$SLUG" --boundary none claude-code
	off "$1: --account, codex" derm "$D" run codex --account "$SLUG" --boundary none
	off "$1: --account, pi --ungated" derm "$D" run pi --account "$SLUG" --boundary none --ungated
	off "$1: --account, another program" derm "$D" run --account "$SLUG" --boundary none -- other
	off "$1: --account, no --boundary" derm "$D" run claude-code --account "$SLUG"
	off "$1: --account, srt" derm "$D" run claude-code --account "$SLUG" --boundary srt
	off "$1: --account, --no-daemon" derm "$D" run claude-code --account "$SLUG" --boundary none --no-daemon
	off "$1: --account, --dry-run" derm "$D" run claude-code --account "$SLUG" --boundary none --dry-run
	off "$1: --account, DERM_RUN_AS=you" derm DERM_RUN_AS=you "$D" run claude-code --account "$SLUG" --boundary none --no-daemon
	settings ",\"agents\":{\"default\":\"$SLUG\"}"
	off "$1: agents.default" derm "$D" run claude-code --boundary none --no-daemon
	off "$1: agents.default, --dry-run" derm "$D" run codex --boundary none --no-daemon --dry-run
	settings ',"agents":{"default":7}'
	# With no account here the refusal is about the file, so it has no OFF.
	if [ "${2:-}" = account ]; then
		refused_by "$1: an agents.default derm cannot read" 1 "$OFF" "so derm cannot tell whether it names an account, and derm does not run that chat as you instead. Remove what names the account (sudo /usr/local/lib/derm/agent-user/uninstall.sh --account" derm "$D" run claude-code --boundary none --no-daemon
	else
		refused_by "$1: an agents.default derm cannot read" 1 "$SET has " "derm cannot tell whether that file names an agent account" derm "$D" run claude-code --boundary none --no-daemon
	fi
	settings ""
}

# G2b L-E: $1 what, $2 the words that stop it, then the command: what a
# default build with a lifted stage says that is not the table's refusal.
# Nothing ran as the person, nothing on the system changed, no OFF, and $2
# (fix 1, review B F-5: any other outcome, such as an account that is not
# there where one should be, fails).
opened() {
	local what="$1" want="$2" out code; shift 2
	rm -f "$S/log/ran"; system_now >"$S/before"
	out="$("$@" 2>&1)"; code=$?
	system_now >"$S/after"
	if [ ! -e "$S/log/ran" ] && cmp -s "$S/before" "$S/after" && case "$out" in *"$OFF"*) false ;; *) true ;; esac && case "$out" in *"$want"*) true ;; *) false ;; esac; then ok "$what: past the table, exit $code: $want"; else
		bad "$what: exit $code, ran as: $(cat "$S/log/ran" 2>/dev/null | tr '\n' ' '), system changed: $(cmp -s "$S/before" "$S/after" && echo no || echo yes), wanted: $want"
		printf '%s\n' "$out" | tail -3 | cut -c1-400 | sed 's/^/    /'
	fi
}
# The default build with a lifted stage, with no account here (I until the
# lift's own CI run): each harness it lifts gets past the table to what
# stops it next (no such account; a sign-in with no terminal); each other
# is refused with its stage; `agents add --print` prints its plan.
lifted_checks() {
	echo "== the default build lifts:$LIFTED (G2b line 10)"
	settings ""
	for h in claude-code codex pi; do
		if lifted "$h"; then
			# C34 (a), on macOS too since fix 2 (N-1): DERM_RUN_AS=you beside
			# --account, in Linux's words (`run_as_you_beside`, run/user/mod.rs).
			opened "$h: --account, no account here" "no agent accounts are set up here" derm "$D" run "$h" --account "$SLUG" --boundary none --no-daemon
			refused_by "$h: --account, DERM_RUN_AS=you" "" "" "DERM_RUN_AS=you runs a chat as you, and --account $SLUG names an agent account; leave one out" derm DERM_RUN_AS=you "$D" run "$h" --account "$SLUG" --boundary none --no-daemon
			opened "$h: derm agents login, no terminal" "a sign-in needs you at a terminal" derm "$D" agents login "$h" --account "$SLUG"
		else
			refused "$h: --account" "$(staged "$h")" derm "$D" run "$h" --account "$SLUG" --boundary none --no-daemon
			refused "$h: --account, --dry-run" "$(staged "$h")" derm "$D" run "$h" --account "$SLUG" --boundary none --no-daemon --dry-run
			refused "$h: derm agents login" "$(staged "$h")" derm "$D" agents login "$h" --account "$SLUG"
		fi
	done
	off "another program: --account" derm "$D" run --account "$SLUG" --boundary none -- other
	opened "derm agents add --print" "derm-$SLUG for the subscription" derm "$D" agents add "$SLUG" --subscription CI --print
}
# Fix 1 (review B F-1, F-5): the default build with a lifted stage installs
# an account itself, as a person's Mac does after the lift (its ask answered
# by the table, `macos-install`, `macos-harness-take` with the real pins
# only). With it here: no account named is not a chat as the person; each
# harness the build lifts gets past the table at `--account` and
# `agents.default` to what stops it next with no daemon (fix 2, review R-2),
# and `DERM_RUN_AS=you` beside `--account` is refused in Linux's words, not
# run as the person (fix 2, N-1); each harness the build does not lift is
# refused with its stage at `--account`, `DERM_RUN_AS=you` and
# `agents.default`; and the root helper, the default build's own, refuses
# its chat start (and Codex's sign-in) against the real pinned copies the
# install put in: the pin passes, then the table. Its own undo, checked
# (fix 2, review R-4). I until the lift's own CI run.
lifted_account() {
	local h prog
	echo "== the default build that lifts:$LIFTED installs an account (the person's path after the lift)"
	settings ""
	if sh "$PKG/install.sh" --account "$SLUG" --subscription CI --derm "$D" ${HCARGS[@]+"${HCARGS[@]}"} --yes >"$S/install-d.out" 2>&1; then ok "the default build's install: exit 0"; else
		bad "the default build's install"; tail -6 "$S/install-d.out"; undo >/dev/null; return
	fi
	opened "an account is here: no --account, no default" "this machine has agent accounts" derm "$D" run claude-code --boundary none --no-daemon
	for h in claude-code codex pi; do
		if lifted "$h"; then
			# wrap's stop after the table with --no-daemon (run/user/macos/wire.rs).
			opened "an account is here, $h: --account" "runs one project's chats at a time" derm "$D" run "$h" --account "$SLUG" --boundary none --no-daemon
			refused_by "an account is here, $h: --account, DERM_RUN_AS=you" "" "" "DERM_RUN_AS=you runs a chat as you, and --account $SLUG names an agent account; leave one out" derm DERM_RUN_AS=you "$D" run "$h" --account "$SLUG" --boundary none --no-daemon
			settings ",\"agents\":{\"default\":\"$SLUG\"}"
			opened "an account is here, $h: agents.default" "runs one project's chats at a time" derm "$D" run "$h" --boundary none --no-daemon
			settings ""
			continue
		fi
		refused "an account is here, $h: --account" "$(staged "$h")" derm "$D" run "$h" --account "$SLUG" --boundary none --no-daemon
		refused "an account is here, $h: --account, DERM_RUN_AS=you" "$(staged "$h")" derm DERM_RUN_AS=you "$D" run "$h" --account "$SLUG" --boundary none --no-daemon
		settings ",\"agents\":{\"default\":\"$SLUG\"}"
		refused "an account is here, $h: agents.default" "$(staged "$h")" derm "$D" run "$h" --boundary none --no-daemon
		settings ""
	done
	for h in claude-code codex; do
		lifted "$h" && continue
		case "$h" in claude-code) prog="$LIB/bin/claude" ;; *) prog="$LIB/bin/codex" ;; esac
		refused "the helper's chat start, $h, its real pinned copy" "$(staged "$h")" helper --account "$A" --home "$H" --chat c1 --chat-dir "$H/chats/c1" --store "$H/signin/$h" --plan "$S/cplan" -- "$prog" x
	done
	lifted codex || refused "the helper's sign-in, codex, its real pinned copy" "$(staged codex)" helper --login --account "$A" --home "$H" --store "$H/signin/codex" --plan "$S/lplan" -- "$LIB/bin/codex" login --device-auth
	undone "the default build's own install"
}

echo "== macOS agent accounts are off (G1 line 5)"
rm -f "$S/log/ran"; settings ""
derm "$D" run claude-code --boundary none --no-daemon >"$S/control"
[ "$(cat "$S/log/ran" 2>/dev/null)" = "$P" ] && ok "control: a chat with no account still runs as the person" || { bad "control: no chat ran"; tail -4 "$S/control" | cut -c1-400; }
if [ -n "$LIFTED" ]; then lifted_checks; lifted_account; else
runs "no account here"
off "derm agents add" derm "$D" agents add "$SLUG" --subscription CI
off "derm agents add --print" derm "$D" agents add "$SLUG" --subscription CI --print
off "derm agents login" derm "$D" agents login codex --account "$SLUG"
off "derm agents login pi" derm "$D" agents login pi --account "$SLUG"
off "derm agents macos-install, as root" "$D" agents macos-install --account "$SLUG" --subscription CI
off "install.sh with a default build" sh "$PKG/install.sh" --account "$SLUG" --subscription CI --derm "$D" --yes
fi
undo >/dev/null

# An account a test build made (as derm-m1 on Tony's Mac).
sh "$PKG/install.sh" --account "$SLUG" --subscription CI --derm "$DERM_CI_DERM_TEST" ${HCARGS[@]+"${HCARGS[@]}"} --yes >"$S/install.out" 2>&1 && ok "a test build's install: exit 0" || { bad "a test build's install"; tail -6 "$S/install.out"; }
# G2b L-E: with a lifted stage these are lifted_checks' (I until the lift).
if [ -z "$LIFTED" ]; then
runs "an account is here" account
off "an account is here: no --account, no default" derm "$D" run claude-code --boundary none --no-daemon
off "install.sh over it with a default build" sh "$PKG/install.sh" --account "$SLUG" --subscription CI --derm "$D" --yes
fi
# The default build as the root copies too: what it still does there.
for f in derm derm-macos-account; do install -o root -g wheel -m 0755 "$D" "$LIB/bin/$f"; done
shasum -a 256 "$LIB/bin/derm" "$LIB/bin/derm-macos-account" "$LIB/agent-user/uninstall.sh" >"$REG/install.sha256"
# G2a line 4 (S2 a; N6 the order): first the real pinned codex, which the
# test build's install put there, signs out through the default build's
# helper (the sign-out stays reachable); then CI's echo stand-in, which only
# the test build pins, goes over it.
out="$(helper --login --account "$A" --home "$H" --store "$H/signin/codex" --plan "$S/lplan" -- "$LIB/bin/codex" logout 2>&1)"; code=$?
echo "  note: the default build's sign-out of the real pinned codex: exit $code: $(printf '%s' "$out" | tr '\n' ';' | cut -c1-300)"
case "$out" in *"derm-macos-account: refused"*) bad "the default build refused the real pinned codex's sign-out" ;; esac
install -o root -g wheel -m 0755 "$SA/codex-echo.sh" "$LIB/bin/codex"
# Fix 1 (review B F-1): with a stage lifted the helper does not refuse
# before its steps, and its pin check comes first: a default build has no
# stand-in table, so it refuses CI's stand-in by its hash, before the table
# (lifted_account holds the table to the real pinned copies).
if [ -z "$LIFTED" ]; then
off "the helper's chat start" helper --account "$A" --home "$H" --chat c1 --chat-dir "$H/chats/c1" --store "$H/signin/codex" --plan "$S/cplan" -- "$LIB/bin/codex" x
off "the helper's sign-in" helper --login --account "$A" --home "$H" --store "$H/signin/codex" --plan "$S/lplan" -- "$LIB/bin/codex" login --device-auth
else
	# Fix 2 (review R-1): through refused_by, so nothing ran as the person
	# and nothing on the system changed, as `off` checks while nothing is
	# lifted; the sign-in too.
	refused_by "the lifted default build: the helper's chat start of CI's stand-in, by its hash, before the table" 1 "derm-macos-account: refused: " "is not the pinned copy of codex" helper --account "$A" --home "$H" --chat c1 --chat-dir "$H/chats/c1" --store "$H/signin/codex" --plan "$S/cplan" -- "$LIB/bin/codex" x
	refused_by "the lifted default build: the helper's sign-in of CI's stand-in, by its hash, before the table" 1 "derm-macos-account: refused: " "is not the pinned copy of codex" helper --login --account "$A" --home "$H" --store "$H/signin/codex" --plan "$S/lplan" -- "$LIB/bin/codex" login --device-auth
fi
# Changed assertion (G2a line 4, S2 a), recorded: this was "the helper's
# sign-out runs" (the stand-in printed "logout"). The helper now checks a
# harness's pin before every run as the account, a sign-out included, and a
# default build has no stand-in table: the stand-in the test build accepts
# (root-macos.sh) is refused here by its hash. The sign-out's reach is the
# real codex's line above.
out="$(helper --login --account "$A" --home "$H" --store "$H/signin/codex" --plan "$S/lplan" -- "$LIB/bin/codex" logout 2>&1)"; code=$?
case "$code:$out" in
1:*"derm-macos-account: refused: "*"is not the pinned copy of codex"*) ok "the default build refuses CI's stand-in at sign-out by its hash" ;;
*) bad "the default build's sign-out of CI's stand-in: exit $code: $out" ;;
esac
out="$(helper --sweep-only --account "$A" --home "$H")" && ok "--sweep-only: exit 0" || bad "--sweep-only: $out"
out="$(derm "$D" agents list)" && case "$out" in *"$A"*) true ;; *) false ;; esac && ok "derm agents list names the account" || bad "agents list: $out"
out="$(derm /usr/bin/sudo -n "$LIB/bin/derm" agents check 2>&1; "$LIB/bin/derm" agents check 2>&1)"
case "$out" in *"$OFF"*) bad "agents check: $out" ;; *"$A: blocked"* | *"$A: REFUSED: inconclusive"*) ok "derm agents check still checks (the runner has no IPv6)" ;; *) bad "agents check: $out" ;; esac
out="$(undo)" && ! dscl . -read "/Users/$A" >/dev/null 2>&1 && [ ! -e "$LIB" ] && [ ! -e "$REG" ] && ok "the undo, run by a default build, leaves nothing" || bad "the undo: $(printf '%s' "$out" | tail -5)"

echo
echo "macos-accounts-off: $PASSED passed, $FAILED failed"
[ "$FAILED" = 0 ]
