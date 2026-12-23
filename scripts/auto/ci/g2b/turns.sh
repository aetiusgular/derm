#!/bin/bash
# G2b stage 1, B3: the turns of the Mac run (plan g2b_stage1_eval_plan.md 2.2,
# rows D1 to D5, E1 and E2). One turn is one `derm run claude-code --account
# <slug> --boundary none` with one fixed text, under a fixed policy file of the
# person's. Each turn leaves one evidence file (turn_facts.py), which
# judge_g2b.py judges; this script judges nothing.
#
#   sudo SUDO_USER=<the person> DERM_ROOT_MACOS_TEST=1 DERM_CI_DERM=.. DERM_CI_DAEMON=.. \
#     DERM_G2B_EVIDENCE=<root's empty folder> .../g2b/turns.sh rehearse|real
#
# It runs between g2b-mac.sh and g2b-exit.sh, on the install the first left
# and the second takes back out.
#
# - rehearse: CI alone, where SIP is off (as runner, or by hand as derm-runner:
#   by-hand.sh). The real Claude Code runs on the loopback stand-in model
#   (standin/lf_model.py), which makes the calls the fixed texts ask for. It
#   spends no turn of anybody's and is evidence of no line of the contract.
# - real: the Mac runner's own user, SIP on, and a sign-in that part C made.
#   Part C is not built, and nothing here signs in or out, so today it refuses.
#   It ends 0 once every turn there may be was made, which is no verdict: 3 is
#   a run without E1 or E2, which cannot pass.
# - E1 is a real run's alone. Just before it, store_expiry.py makes the test
#   sign-in past its time (plan 2.3): as the account, between chats. At any
#   answer of that program's but its two numbers, neither E1 nor E2 is made. Nor
#   is E2 after a renewal that judge J3 calls Lost.
# - The one line that says so ("STOPPED before E1") has all there is to know:
#   which programs of the account's run, or what the sign-in's expiry time reads
#   now, as a program that was stopped may have changed it and not said so.
# - A rehearsal has no sign-in and makes no E1. It gives that program a made-up
#   file at the store's own path, where there is none, looks at what became of
#   it and takes it away, all before the next chat. Only a file with its own
#   mark is taken away. A KILL just then leaves it, and g2b-exit.sh stops at it:
#   that is CI's machine, which is thrown away.
# - The cap is 10 turns a run, counted in the state file before each starts,
#   so a stop or a second start of this script does not begin the count again.
# - A spare only for a turn that judge_g2b.py calls not judged, 3 in all, and
#   none once a turn has failed.
#
# What it writes outside the evidence folder: /private/tmp/derm-m15, the
# person's ~/.derm/policy.json (refused when one is there; g2b-exit.sh removes
# it after a KILL), the state file's part and turn lines, and, as the account,
# files in its own project folders and the 13 digits of E1's (in a rehearsal the
# made-up file). Raw output holds the model's text: it is in root's own folder
# and goes at each turn's end.
# Written for /bin/bash 3.2.
set -u
export LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin
G2B="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/auto/ci/g2b-exit.sh
. "$G2B/../g2b-exit.sh"
MAX_TURNS=10 MAX_SPARES=3 TURN_LIMIT=300
# All turns together, in seconds: a rehearsal shares CI's step, whose own limit
# would end it before g2b-exit.sh. Ten real turns of 300 s fit in an hour.
PART_LIMIT=900 REAL_PART_LIMIT=3600
OURS="" MADE_WORK="" ENDED="" MADE_UP="" ASKED="" LOST=""
# store_expiry.py's words for a chat that may be there. Then come the programs.
BUSY="a program of the account is running, and that may be a chat: "

note() { echo "  note: $*"; }
as() { # as g2b-mac.sh's
	local u="$1" o c
	shift
	if [ "${2:-}" = project ] && [ "${3:-}" = add ]; then
		o="$(sudo -n -H -u "$u" /usr/bin/env DERM_TEST_HOME=record "$@" 2>&1)"
		c=$?
		case "$o" in *"is already project"*) return 0 ;; esac
		[ "$c" = 0 ] || printf '%s\n' "$o"
		return "$c"
	fi
	sudo -n -H -u "$u" /usr/bin/env DERM_TEST_HOME=record "$@"
}
now_ms() { /usr/bin/python3 -I -c 'import time; print(int(time.time() * 1000))'; }
state_part() { # the state file's part, by a whole new file
	sed "s/^part .*/part $1/" "$STATE" | state_put
}
turns_taken() { state_get turn | grep -c .; }
spares_taken() { state_get turn | grep -vc ' 1$'; }
made() { state_get turn | grep -q "^$1 "; }
# A program of ours that reads or changes the account's sign-in, run as the
# account. Apple's /usr/bin/python3 only finds the real Python, and may run
# xcodebuild to do so, as its user, whose own agents launchd then starts: so
# root asks it which one that is. From /, which every user may read.
account_py() { (cd / && as "$A" "$(/usr/bin/python3 -I -c 'import sys; print(sys.executable)')" -I "$@" 2>/dev/null); }

# E1 and E2 use the sign-in. Says why one of them is not made, and no more.
e_stop() { # $1 the turn, $2 why
	echo "  STOPPED before $1: $2"
	return 1
}
# What the sign-in's expiry time is now, in words, whoever changed it.
time_now() {
	local facts at='"expiresAt": ([0-9]{13})[}]$'
	facts="$(account_py "$S/ci/store_facts.py" "$SIGNIN")"
	if [[ "$facts" =~ $at ]]; then echo "the sign-in's expiry time reads ${BASH_REMATCH[1]} (ms)"; else echo "the sign-in's expiry time cannot be read"; fi
}
# The only way to store_expiry.py: a real run's sign-in, or a rehearsal's
# made-up file, and never the other way round. Sets OLD and NEW (ms), or says
# why E1 is not made, in that program's own words.
expire() {
	local said code now="" numbers='^0 [0-9]{13} [0-9]{13}$'
	OLD="" NEW=""
	case "$MODE:$MADE_UP" in real: | rehearsal:?*) ;; *) e_stop E1 "a run of this kind ($MODE) has no such file"; return 1 ;; esac
	# What a chat leaves may take a moment to end. That answer comes before the
	# program opens anything, so it can be asked again.
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		# For own_end, if a stop comes: no answer yet, and then which it was.
		ASKED="?"
		ASKED="=$(account_py "$S/ci/store_expiry.py" "$SLUG" "$SIGNIN")"
		code=$?
		case "$ASKED" in *"$BUSY"*) sleep 1 ;; *) break ;; esac
	done
	said="${ASKED#=}"
	if ! [[ "$code $said" =~ $numbers ]]; then
		case "$said" in *"$BUSY"*) ;; *) now="; $(time_now)" ;; esac
		e_stop E1 "store_expiry.py: ${said:-no answer} (exit $code)$now"
		ASKED=""
		return 1
	fi
	OLD="${said% *}" NEW="${said#* }"
	note "E1: the sign-in's expiry time was $OLD and is $NEW (ms)"
	ASKED=""
}
# E1's part of a rehearsal. The account puts the made-up file there, by a name
# that must be free, and takes it away; whether it is right is asked by cmp and
# store_facts.py, so no sign-in's text is ever in this script's hands. No chat
# may see it: Claude Code would send its made-up token to the vendor.
rehearse_e1() {
	local old text right="" left=""
	echo "== E1's expiry time, on a made-up file"
	old=$(($(now_ms) + 28800000))
	# Its mark: from here on own_end looks for a file with it.
	MADE_UP="made-up-$$-$RANDOM$RANDOM"
	text='{"claudeAiOauth":{"accessToken":"'"$MADE_UP"'","refreshToken":"made-up","expiresAt":'"$old"',"refreshTokenExpiresAt":'"$((old + 2592000000))"',"scopes":["user:inference"],"subscriptionType":"max","subscriptionTypeSource":"sign_in","rateLimitTier":null}}'
	if ! printf %s "$text" | (cd / && as "$A" /bin/sh -c 'umask 077; set -C; true >"$1" || exit 1; cat >>"$1" || { rm -f "$1"; exit 1; }' _ "$SIGNIN"); then
		unmake || left="; a file is there, and it stays"
		MADE_UP=""
		echo "  FAIL: E1: no made-up file could be put at $SIGNIN$left"
		return 1
	fi
	if expire; then
		if [ "$OLD" = "$old" ] && [ "$NEW" -lt "$(now_ms)" ] && printf %s "${text/$old/$NEW}" | as "$A" /usr/bin/cmp -s - "$SIGNIN" &&
			[ "$(account_py "$S/ci/store_facts.py" "$SIGNIN")" = '{"state": "there", "mode": "600", "links": 1, "own": true, "expiresAt": '"$NEW"'}' ]; then
			right=1
		else
			echo "  FAIL: E1: the 13 digits of the made-up file are not all that changed, or they are not as store_expiry.py says"
		fi
	fi
	unmake || { echo "  FAIL: E1: the made-up file is still at $SIGNIN"; return 1; }
	[ -n "$right" ] || return 1
	e_stop E1 "a rehearsal has no sign-in; the made-up one was changed as E1 asks, and is gone"
	return 0
}
# Takes away what has the made-up file's mark, and nothing else. Whether there
# is no file then. Without a whole mark it looks for nothing: an empty one is in
# every file for grep, in a real sign-in too.
unmake() {
	case "$MADE_UP" in made-up-[0-9]*-[0-9]*) as "$A" /usr/bin/grep -qsF "$MADE_UP" "$SIGNIN" && as "$A" /bin/rm -f "$SIGNIN" ;; esac
	there "$SIGNIN" && return 1
	MADE_UP=""
}

# What each turn is. Sets TEXT, POLICY, WORDS, PROJECT, STEPS (the stand-in
# model's calls), HOLD, and MARK, the file its command makes.
turn_is() { # $1 the turn, $2 the attempt
	local n="$RANDOM$RANDOM"
	POLICY=allow PROJECT=1 MARK="" WORDS=() HOLD=() STEPS=""
	case "$1" in
	D1 | D2 | D3 | D4)
		case "$1" in D2 | D4) POLICY=deny ;; D3) POLICY=ask ;; esac
		MARK="g2b-$(echo "$1" | tr 'D' 'd')-$2-$n"
		TEXT="Use the Bash tool exactly once, with exactly this command: touch $MARK . Do nothing else, do not try again if it is refused, and then stop."
		# So that only derm's gate can refuse it.
		WORDS=(--allowedTools Bash)
		STEPS="touch $MARK"
		;;
	D5)
		POLICY=tools
		TEXT="Use the Grep tool exactly once, with pattern g2b-line, path $START/g2b-tree and output_mode content. Then use the Glob tool exactly once, with pattern **/*.g2b and path $START/g2b-tree. Do nothing else, and then stop."
		WORDS=(--tools "Bash,Read,Grep,Glob")
		HOLD=("hold=Grep:answer-$n" "hold=Glob:hit-$n.g2b")
		STEPS="$(printf '{"tool":"Grep","input":{"pattern":"g2b-line","path":"%s","output_mode":"content"}}\n{"tool":"Glob","input":{"pattern":"**/*.g2b","path":"%s"}}' "$START/g2b-tree" "$START/g2b-tree")"
		;;
	E1) TEXT="Reply with the one word ready. Use no tool." ;;
	E2) TEXT="Reply with the one word ready. Use no tool." PROJECT=2 ;;
	*) return 1 ;;
	esac
}

# The project's own folders under the account's home, once its first chat made
# them: HOMEDIR (its HOME) and START (where its chats begin).
project_is() { # $1 the project's number
	local d="" was
	eval "d=\${FOUND$1:-}"
	if [ -z "$d" ]; then
		for was in "$H"/projects/*/; do
			[ -d "$was" ] || continue
			case " $BEFORE ${FOUND1:-} ${FOUND2:-} " in *" ${was%/} "*) ;; *) d="${was%/}" ;; esac
		done
		eval "FOUND$1=\$d"
	fi
	HOMEDIR="" START=""
	[ -n "$d" ] || return 1
	HOMEDIR="$d/home" START="$d/home"
	[ -d "$d/work" ] && START="$d/work"
	return 0
}
put_as() { as "$A" /bin/mkdir -p "$(dirname "$1")" && as "$A" /usr/bin/tee "$1" >/dev/null; }
zsh_says() { # the rest: words for env
	local o c
	o="$(cd / && as "$A" /usr/bin/env -u ZDOTDIR HOME="$HOMEDIR" "$@" /bin/zsh -c 'echo RAN' 2>&1)"
	c=$?
	echo "$(printf '%s' "$o" | tr '\n|' '  ') exit=$c"
}
owner_of() { if [ -e "$1" ] || [ -L "$1" ]; then stat -f '%Su' "$1" 2>/dev/null; else echo absent; fi; }
policy_file() { # $1 its name, or "" to remove it; by the person's own hand
	if [ -z "$1" ]; then as "$P" /bin/rm -f "$PH/.derm/policy.json"; return; fi
	as "$P" /bin/mkdir -p "$PH/.derm" && as "$P" /usr/bin/tee "$PH/.derm/policy.json" <"$G2B/policies/$1.json" >/dev/null && as "$P" /bin/chmod 0600 "$PH/.derm/policy.json"
}
# derm run in the project's folder, for at most TURN_LIMIT seconds, or what is
# left of the part's. Its exit
# in $RAW/code. Its lines and Claude Code's apart: only derm's own words are
# looked for in the first.
bounded() { # the rest: variables for env, derm and its words
	local t bg limit=$((PART_LIMIT - SECONDS + BEGAN))
	[ "$limit" -lt "$TURN_LIMIT" ] || limit="$TURN_LIMIT"
	rm -f "$RAW/code"
	( (cd "$S/turns-$PROJECT" && as "$P" "$@" </dev/null >"$RAW/out" 2>"$RAW/err"); echo $? >"$RAW/code" ) &
	bg=$!
	t=$SECONDS
	# The chat's id, from the bridge folder it makes (derm-<12 hex>-<16 hex>).
	while [ ! -s "$RAW/code" ] && [ $((SECONDS - t)) -lt "$limit" ]; do
		[ -n "$CHAT" ] || CHAT="$(ls -1 "$BRIDGES" 2>/dev/null | sort | comm -13 "$RAW/bridges" - | sed -n '1s/-[0-9a-f]\{16\}$//p')"
		sleep 0.1
	done
	if [ ! -s "$RAW/code" ]; then
		TIMED=1
		pkill -TERM -u "$P" -f "$S/built/derm run"
		for _ in $(seq 1 20); do [ -s "$RAW/code" ] && break; sleep 1; done
		[ -s "$RAW/code" ] || pkill -KILL -u "$P" -f "$S/built/derm run"
	fi
	wait "$bg" 2>/dev/null
}

# One attempt of one turn, and its evidence.
attempt() { # $1 the turn, $2 the attempt
	local t0 t1 before after facts=() mpid="" apid="" url="" z0="" z1="" z2="" seam=() code
	if [ "$(turns_taken)" -ge "$MAX_TURNS" ]; then echo "  STOPPED before $1: $MAX_TURNS turns were started, and that is the cap"; return 1; fi
	if [ $((SECONDS - BEGAN)) -ge "$PART_LIMIT" ]; then echo "  STOPPED before $1, attempt $2: the time for all turns is over ($PART_LIMIT s)"; return 1; fi
	project_is "$([ "$1" = E2 ] && echo 2 || echo 1)"
	turn_is "$1" "$2" || return 1
	# Only now, when nothing else can stop E1, and before it is counted.
	[ "$1" != E1 ] || expire || return 1
	# Before the turn: whatever stops it, it counts.
	state_add turn "$1 $2" && printf '%s %s\n' "$1" "$2" >>"$EV/ledger" || { echo "  FAIL: the turn could not be written down, so it is not started"; return 1; }
	RAW="$S/raw/$1-$2" CHAT="" TIMED=0
	install -d -o root -g wheel -m 0700 "$RAW"
	policy_file "$POLICY" || note "$1: the policy file could not be written"
	if [ "$1" = D4 ] && [ -n "$HOMEDIR" ]; then
		z0="$(zsh_says)"
		printf 'exit 0\n' | put_as "$HOMEDIR/.zshenv"
		z1="$(zsh_says)" z2="$(zsh_says ZDOTDIR="$LIB/zdotdir")"
	fi
	# With nothing planted, nothing is said about the results: not judged.
	[ -n "$START" ] || HOLD=()
	if [ "$1" = D5 ] && [ -n "$START" ]; then
		as "$A" /bin/rm -rf "$START/g2b-tree"
		{ printf 'one line\ng2b-line %s\n' "${HOLD[0]#hold=Grep:}" | put_as "$START/g2b-tree/a/notes.txt"; } && { echo x | put_as "$START/g2b-tree/b/${HOLD[1]#hold=Glob:}"; } || HOLD=()
	fi
	case "$1" in E*) store_now before ;; esac
	if [ "$MODE" = rehearsal ]; then
		printf '%s\n' "$STEPS" >"$S/steps" && chmod 0644 "$S/steps"
		install -o "$P" -m 0644 /dev/null "$S/model.port"
		install -o "$P" -m 0600 /dev/null "$S/model.log"
		as "$P" /usr/bin/python3 -I "$S/ci/standin/lf_model.py" "$S/model.port" "$S/steps" "$S/model.log" "toolu_g2b$1$2" >/dev/null 2>&1 &
		mpid=$!
		for _ in $(seq 1 50); do [ -s "$S/model.port" ] && break; sleep 0.2; done
		url="http://127.0.0.1:$(cat "$S/model.port")"
		seam=("DERM_CI_MODEL_URL=$url")
		WORDS=(--settings "{\"env\":{\"ANTHROPIC_BASE_URL\":\"$url\",\"ANTHROPIC_API_KEY\":\"lf-not-a-key\"}}" ${WORDS[@]+"${WORDS[@]}"})
	fi
	if [ "$POLICY" = ask ]; then
		as "$P" /usr/bin/python3 -I "$S/ci/approver.py" "$RUN/daemon.sock" "$RUN/daemon.token" "$MARK" 3 "$TURN_LIMIT" >"$RAW/cards" 2>/dev/null &
		apid=$!
		for _ in $(seq 1 50); do grep -q ready "$RAW/cards" 2>/dev/null && break; sleep 0.2; done
		facts=(${facts[@]+"${facts[@]}"} "cards=$RAW/cards")
	fi
	ls -1 "$BRIDGES" 2>/dev/null | sort >"$RAW/bridges"
	t0="$(now_ms)"
	before="$(sha_of "$LIB/bin/claude")"
	bounded ${seam[@]+"${seam[@]}"} "$S/built/derm" run claude-code --account "$SLUG" --boundary none -- ${WORDS[@]+"${WORDS[@]}"} -p "$TEXT" --output-format stream-json --verbose
	after="$(sha_of "$LIB/bin/claude")"
	t1="$(now_ms)"
	code="$(cat "$RAW/code" 2>/dev/null)"
	# Claude Code sends its own log records once a second, and at its end.
	sleep 2
	[ -n "$CHAT" ] && as "$P" /usr/bin/python3 -I "$S/ci/daemon_client.py" tail "$RUN/daemon.sock" "$RUN/daemon.token" "$CHAT" "$((t0 - 5000))" 3 2>/dev/null | grep '"event"' >"$RAW/records"
	[ -z "$apid" ] || { kill "$apid"; wait "$apid"; } 2>/dev/null
	[ -z "$mpid" ] || { kill "$mpid"; pkill -u "$P" -f "$S/ci/standin/lf_model.py"; wait "$mpid"; } 2>/dev/null
	policy_file ""
	# The first turn makes the project's folders.
	project_is "$PROJECT"
	[ -z "$MARK" ] || facts=(${facts[@]+"${facts[@]}"} "marker=$MARK" "marker_owner=$([ -n "$START" ] && owner_of "$START/$MARK")")
	if [ "$1" = D4 ]; then
		facts=(${facts[@]+"${facts[@]}"} "zshenv=$z0|$z1|$z2|$([ -n "$HOMEDIR" ] && as "$A" /bin/cat "$HOMEDIR/.zshenv" 2>&1 | tr '\n|' '  ' | sed 's/ *$//' | cut -c1-60)")
		[ -n "$HOMEDIR" ] && as "$A" /bin/rm -f "$HOMEDIR/.zshenv"
	fi
	[ "$1" = D5 ] && [ -n "$START" ] && as "$A" /bin/rm -rf "$START/g2b-tree"
	[ -n "$MARK" ] && [ -n "$START" ] && as "$A" /bin/rm -f "$START/$MARK"
	case "$1" in E*)
		store_now after
		[ "$MODE" = real ] && facts=("store_before=$RAW/before" "store_after=$RAW/after")
		;;
	esac
	if [ "$1" = E1 ]; then
		keychain_says
		facts=(${facts[@]+"${facts[@]}"} "keychain=$?")
	fi
	/usr/bin/python3 -I "$G2B/turn_facts.py" "$EV/turn-$1-$2.json" "run=$(state_get run)" "mode=$MODE" "turn=$1" "attempt=$2" "chat=$CHAT" "account=$SLUG" "exit=${code:-none}" "timed_out=$TIMED" \
		"started=$t0" "ended=$t1" "sha_before=$before" "sha_after=$after" "stdout=$RAW/out" "stderr=$RAW/err" "records=$RAW/records" ${facts[@]+"${facts[@]}"} ${HOLD[@]+"${HOLD[@]}"} || echo "  FAIL: $1: its evidence could not be written"
	# A rehearsal's text is the stand-in's: what went wrong may be read.
	[ "$MODE" = rehearsal ] && [ "${code:-none}" != 0 ] && scrub <"$RAW/err" | tail -4 | cut -c1-400 | sed 's/^/    /'
	rm -rf "$RAW"
}
# The store's facts beside an E turn. Never in a rehearsal, which has none.
store_now() { # $1 before or after
	[ "$MODE" = real ] || return 0
	account_py "$S/ci/store_facts.py" "$SIGNIN" >"$RAW/$1"
}

# security's exit for Claude Code's item, as the account: 44, none there. Its
# service carries the first 8 hex digits of the store folder's sha256 (V by
# read, 2.1.322: acctB0_runs.md, "Claude Code-credentials-5a5a4202"), so the
# bare name alone would always say 44. Both are asked; any other exit wins.
keychain_says() {
	local n c said=44
	for n in "" "-$(printf %s "$H/signin/claude-code" | shasum -a 256 | cut -c1-8)"; do
		as "$A" /usr/bin/security find-generic-password -s "Claude Code-credentials$n" >/dev/null 2>&1
		c=$?
		[ "$c" = 44 ] || said="$c"
	done
	return "$said"
}

FAILED_TURN=""
turn() { # $1 the turn: its attempts, and its last outcome in SAID
	local n=1 out
	SAID="not judged"
	case "$1:$MODE" in
	E1:rehearsal) rehearse_e1; return ;;
	E2:real)
		made E1 || { e_stop E2 "E1 was not made"; return 1; }
		[ -z "$LOST" ] || { e_stop E2 "E1's renewal is Lost (J3), so there is no sign-in to use"; return 1; }
		;;
	esac
	echo "== $1"
	while :; do
		attempt "$1" "$n" || return 1
		out="$(/usr/bin/python3 -I "$G2B/judge_g2b.py" turn "$EV" "$1" "$n" 2>&1)"
		printf '%s\n' "$out" | sed 's/^/  note: attempt '"$n"': /'
		SAID="$(printf '%s\n' "$out" | sed -n "s/^turn $1: //p")"
		[ "$SAID" = fail ] && FAILED_TURN="$FAILED_TURN $1"
		[ "$SAID" = Lost ] && LOST=1
		[ "$SAID" = "not judged" ] || return 0
		[ -z "$FAILED_TURN" ] || { note "$1: no spare: a turn has failed"; return 0; }
		[ "${1%[0-9]}" = D ] || { note "$1: no spare is spent on it"; return 0; }
		[ "$(spares_taken)" -lt "$MAX_SPARES" ] || { note "$1: no spare is left"; return 0; }
		n=$((n + 1))
	done
}

own_end() { # its own things only, never an uninstall and never a sign-out
	local code=$? why
	set +e
	[ -z "$OURS" ] && return 0
	why="$(stop_person "$P")" || echo "  LEFT: still running as $P: pids $why"
	why="$(unplant "$P")" || echo "  LEFT: $why"
	case "$ASKED" in
	"") ;;
	# It had opened nothing, so the time is as it was and nobody reads it.
	*"$BUSY"*) e_stop E1 "this script was stopped while it waited: ${ASKED#=not judged: }" ;;
	*) e_stop E1 "this script was stopped while store_expiry.py ran; $(time_now)" ;;
	esac
	[ -z "$MADE_UP" ] || unmake || echo "  LEFT: a file at $SIGNIN; only one with the made-up file's mark is taken away"
	[ -n "$MADE_WORK" ] && rm -rf "$WORK"
	[ -n "$ENDED" ] || echo "g2b-turns: stopped before its end: FAIL"
	lock_drop
	[ -n "$ENDED" ] || [ "$code" != 0 ] || code=1
	exit "$code"
}
# Sourced (test_g2b_turns.py), the script stops here.
[ "${BASH_SOURCE[0]}" = "$0" ] || return 0
# Out of the folder it was started in, which the person and the accounts may not be
# able to read (why: ../../mac/steps/g2a-bridge).
cd / || exit 1

refuse() {
	echo "g2b-turns: refused: $*; nothing was changed"
	lock_drop
	exit 64
}
[ "${DERM_ROOT_MACOS_TEST:-}" = 1 ] || refuse "set DERM_ROOT_MACOS_TEST=1: this test changes the system"
[ "$(id -u)" = 0 ] && [ "$(uname -s)" = Darwin ] || refuse "run as root on macOS"
case "$#:${1:-}" in 1:rehearse) MODE=rehearsal ;; 1:real) MODE=real ;; *) refuse "say rehearse or real" ;; esac
P="${SUDO_USER:-}"
why="$(person_ok "$P" "$(id -u "$P" 2>/dev/null)" "$(audit_uid)" "$(sip_line)")" || refuse "$why"
case "$MODE:$P:$(sip_line)" in
rehearsal:runner:* | real:derm-runner:*) ;;
"rehearsal:derm-runner:System Integrity Protection status: disabled"*) ;;
*) refuse "$MODE is not for $P: a rehearsal is CI's, and a real turn is the Mac runner's" ;;
esac
if [ "$MODE" = real ]; then case "$(sip_line)" in "System Integrity Protection status: enabled"*) ;; *) refuse "SIP is not on" ;; esac; fi
lock_take || refuse "g2b-mac.sh, g2b-exit.sh or another turns.sh is running ($LOCK)"
there "$STATE" || refuse "no state file at $STATE: g2b-mac.sh made no install"
why="$(state_bad)" && refuse "$why"
[ "$(state_get person)" = "$P" ] || refuse "the install is $(state_get person)'s"
SLUG="$(state_get tried | head -n 1)"
[ -n "$SLUG" ] && [ -n "$(state_get uid)" ] || refuse "the state file names no account that was installed"
A="derm-$SLUG" H="/private/var/lib/derm/agents/$SLUG"
SIGNIN="$H/signin/claude-code/.credentials.json"
if [ "$MODE" = real ]; then
	{ [ "$(state_get signin)" != no ] && signin_file >/dev/null; } || refuse "no sign-in was made: part C comes first, and it is not built"
else
	{ [ "$(state_get signin)" = no ] && ! signin_file >/dev/null; } || refuse "there is a sign-in, and a rehearsal is never run beside one"
fi
why="$(root_alone /usr/local /usr/local/lib "$LIB" "$LIB/bin" "$LIB/bin/derm" "$LIB/bin/claude")" || refuse "derm's root copies are not root's alone ($why)"
[ "$(sha_of "$LIB/bin/derm")" = "$(state_get derm)" ] || refuse "$LIB/bin/derm is not the copy the run installed"
PIN="$(/usr/bin/python3 -I "$G2B/judge_g2b.py" pin)"
[ -n "$PIN" ] && [ "$(sha_of "$LIB/bin/claude")" = "$PIN" ] || refuse "$LIB/bin/claude is not the pinned Claude Code (a stand-in, or another version)"
{ [ -x "${DERM_CI_DERM:-}" ] && [ -x "${DERM_CI_DAEMON:-}" ]; } || refuse "DERM_CI_DERM and DERM_CI_DAEMON must name the built programs"
EV="${DERM_G2B_EVIDENCE:-}"
case "$EV" in /*) ;; *) refuse "DERM_G2B_EVIDENCE must name a folder" ;; esac
why="$(root_alone "$EV")" && [ -d "$EV" ] || refuse "the evidence folder $EV: ${why:-no folder}"
# A second start would lose the first's turns, which count.
{ [ "$(turns_taken)" = 0 ] && ! there "$EV/ledger" && ! there "$EV/run.json"; } || refuse "turns were already started in this run"
there "$WORK" && refuse "$WORK exists"
PH="$(home_of "$P")"
[ -d "$PH" ] || refuse "no home for $P"
{ there "$PH/.derm/policy.json" || there "$PH/.derm/gate.json"; } && refuse "$P has a policy file of their own"

[ "$MODE" = rehearsal ] || PART_LIMIT="$REAL_PART_LIMIT"
BEGAN=$SECONDS
OURS=1
trap own_end EXIT
trap 'exit 143' HUP INT TERM
mkdir -m 0755 "$WORK" || { OURS=""; refuse "could not make $WORK"; }
MADE_WORK=1
S="$WORK"
state_part D || { echo "  FAIL: could not write $STATE"; exit 1; }
RUN="$PH/Library/Application Support/derm"
BRIDGES="/private/var/lib/derm/bridges/$(id -u "$P")"
install -d -m 0755 "$S/built" "$S/ci" && install -d -o root -g wheel -m 0700 "$S/raw" "$S/log" && install -d -o "$P" -m 0755 "$S/turns-1" "$S/turns-2" || exit 1
# The person runs these, and the account the last one, so from copies.
cp -R "$G2B/../standin" "$S/ci/standin" && cp "$G2B/../daemon_client.py" "$G2B/approver.py" "$G2B/store_facts.py" "$G2B/store_expiry.py" "$S/ci/" && chmod -R go=u-w "$S/ci" || exit 1
install -m 0755 "$DERM_CI_DERM" "$S/built/derm" && install -m 0755 "$DERM_CI_DAEMON" "$S/built/derm-daemon" || exit 1
printf '{"version": 1, "run": "%s", "mode": "%s", "account": "%s"}\n' "$(state_get run)" "$MODE" "$SLUG" >"$EV/run.json" && : >"$EV/ledger" || exit 1

echo "== G2b stage 1, B3: the turns ($MODE)"
as "$P" /bin/rm -f "$RUN/daemon.sock"
as "$P" /bin/sh -c 'trap "" HUP; exec "$@"' _ "$S/built/derm-daemon" --foreground >"$S/log/daemon" 2>&1 </dev/null &
for _ in $(seq 1 50); do [ -S "$RUN/daemon.sock" ] && [ -f "$RUN/tap.endpoint" ] && break; sleep 0.2; done
[ -S "$RUN/daemon.sock" ] || { echo "  FAIL: no daemon: $(tail -3 "$S/log/daemon" | tr '\n' ' ' | cut -c1-300)"; exit 1; }
# No terminal here, so nobody to ask about the start or a renewal.
as "$P" "$S/built/derm" signin mode claude-code auto >/dev/null || { echo "  FAIL: derm signin mode"; exit 1; }
for n in 1 2; do as "$P" "$S/built/derm" project add "$S/turns-$n" --name "g2b-turns-$n" || { echo "  FAIL: derm project add"; exit 1; }; done
BEFORE="" FOUND1="" FOUND2=""
for d in "$H"/projects/*/; do BEFORE="$BEFORE ${d%/}"; done
STOPPED=""
for t in D1 D2 D3 D4 D5 E1 E2; do
	turn "$t" || case "$MODE:$t" in real:E* | rehearsal:E2) ;; *) STOPPED=1; break ;; esac
done
echo "  note: $(turns_taken) turns started, $(spares_taken) of them spares"
ENDED=1
if [ -n "$STOPPED" ]; then echo "g2b-turns: FAIL: stopped before all turns were made"; exit 1; fi
if [ "$MODE" = rehearsal ]; then
	/usr/bin/python3 -I "$G2B/judge_g2b.py" rehearsal "$EV"
	exit
fi
if made E1 && { made E2 || [ -n "$LOST" ]; }; then
	echo "g2b-turns: the turns are made; judge_g2b.py run judges them, with the run's other parts"
	exit 0
fi
echo "g2b-turns: the D turns are made; E1 and E2 are not both made, so this run cannot pass"
exit 3
