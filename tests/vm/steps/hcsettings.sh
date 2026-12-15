# tag: auto
# harness: claude-code
# signin: no
# qwen: no
# timeout: 1500
# kernel: yes
# source: docs/home_collision_research.md section 6.1 (0.2.1's red test; Tony, 15 Dec 00:37: "If any works on Linux in 0.2.0, it's a 0.2.1 item with a red test first, ahead of G2b stage 1"). hcprobe's Linux cases, one verdict each.
#
# By name only, never in ORDER. No sign-in anywhere (`signin: no`; the step
# refuses when /srv/signin or a stored sign-in is there), so no chat reaches
# a model and the step uses no subscription turn (no TURNS line). The
# stand-in turns (writesh, r4unit, r4make, r4cfg) are hcprobe's: a loopback
# model of root's (hc_standin.py) and a key that is not one, with --no-tap.
#
# Each case plants, as the account or as a chat's own command would, a file
# Claude Code 2.1.322 obeyed in an account chat on derm v0.2.0 (runs
# r-20261215-0854 to 1029), starts one real `derm run claude-code` account
# chat in pa, and judges it (hcprobe.py judge): a case is judged only when
# its chat started, or, where it expects one, when derm refused the start;
# every chat that started must list derm's own MCP server, connected, and no
# other (the --mcp-config control). Red cases: hooks, proj_hooks, env_node,
# bypass, mcp_all, mcp_fresh, helper, proj_helper, projlocal_helper, r4unit,
# r4cfg, exfil, chain, rcfile_bashrc, rcfile_profile (0.2.1 review H-1);
# bashcmd (fix round 2) checks a plain Bash command still works.
# Guards, green on v0.2.0 and after the fix: base, remote, remote_during,
# writesh, r4make, and (fix round 1, review L-3) remote_home and proj_env,
# files Claude Code no longer reads: v0.2.0 refused the start, a fixed derm
# notes them and starts.
#
# What covers nothing on the green (review N-1):
# remote_during proves nothing there: its writer is a HOME hook that a
# fixed derm no longer runs. (b)'s write-time proof is r4cfg alone (EACCES
# for both files with CLAUDE_CONFIG_DIR set). writesh-b is a SKIP there by
# design (its key is a planted apiKeyHelper, no longer read); writesh-a
# must run.
#
# The config folder: Claude Code's CLAUDE_CONFIG_DIR, which a fixed derm
# sets to <project>/.claude beside the project home, or the project home's
# .claude where derm sets none (v0.2.0). The step reads it after the base
# chat: base's control is Claude Code's own settings.json there, and remote
# plants its file there.
#
# Clean-up: every planted file and marker, the canary, and every process of
# the account when it had none before the step.
. "$(dirname "$0")/../lib.sh"
HC=(python3 -I "$VM_DIR/hcprobe.py")
RAW=/run/hcsettings
ACCT_BEFORE=""
PA_CLAUDE_NEW=0
PH=""; CFG=""; CANARY="$STORE/claude-code/hcprobe.canary"
FAILED=""; UNSETTLED=""
declare -A SAID
end_account() {
	if [ "$ACCT_BEFORE" = 0 ]; then
		local tries=50
		while [ "$tries" -gt 0 ]; do
			pkill -KILL -u "$ACCOUNT_USER" || true
			pgrep -u "$ACCOUNT_USER" >/dev/null || return 0
			tries=$((tries - 1)); sleep 0.1
		done
		log "HC: a process of $ACCOUNT_USER is still there after SIGKILL"
	else
		pkill -KILL -u "$ACCOUNT_USER" -f 'claude|hcprobe' || true
	fi
}
unplant() {
	[ -n "$PH" ] || return 0
	rm -f "${PH:?}/.claude/settings.json" "${PH:?}/.claude/settings.local.json" "${PH:?}/.claude/remote-settings.json" "${PA:?}/.mcp.json" "${PH:?}/hc-next.json" "${PA:?}/hc-w.sh"
	[ -z "$CFG" ] || rm -f "${CFG:?}/remote-settings.json"
	rm -f "${PA:?}/.claude/settings.json" "${PA:?}/.claude/settings.local.json"
	rm -rf "${PA:?}/hcr4"
	rm -f "${PH:?}/.bashrc" "${PH:?}/.bash_profile"
	[ "$PA_CLAUDE_NEW" = 1 ] && rmdir "${PA:?}/.claude" 2>/dev/null
	rm -f "${PH:?}"/hc-*.*
}
cleanup() {
	[ -n "$ACCT_BEFORE" ] || return 0
	end_account
	unplant
	rm -f "${CANARY:?}"
	rm -rf "${RAW:?}"
}
trap cleanup EXIT
[ -e /srv/signin ] && needs "a VM with no sign-in volume (signin: no); /srv/signin is present"
mountpoint -q "$STORE/claude-code" && needs "an unbound store; $STORE/claude-code is a mount point"
as_account test -e "$STORE/claude-code/.credentials.json" && fail "$STORE/claude-code holds a sign-in; not running"
{ [ -e "$PA/.claude/settings.json" ] || [ -e "$PA/.claude/settings.local.json" ]; } && needs "a VM with no settings file in $PA/.claude: the step plants and removes them"
[ -e "$PA/.claude" ] || PA_CLAUDE_NEW=1
[ -e "$PA/hcr4" ] && needs "a VM where $PA/hcr4 is not there: round 4 writes there and removes it"
[ -e "$PA/.mcp.json" ] && needs "a VM where $PA/.mcp.json is not there: the step plants it and removes it"
[ -e "$PB/.mcp.json" ] && needs "a VM where $PB/.mcp.json is not there"
rm -rf "${RAW:?}" && mkdir -m 700 "$RAW" || fail "could not make $RAW"
ACCT_BEFORE=$(pgrep -u "$ACCOUNT_USER" | wc -l)
id="$(printf %s "$(realpath "$PA")" | sha256sum | cut -c1-16)"
PROJ="$ACCOUNT_HOME/projects/$id"
PH="$PROJ/home"
# The canary: a random word, the account's, 0600, beside where Claude Code
# keeps .credentials.json. Kept in root's $RAW, never logged.
CVAL="hcprobe-canary-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
printf '%s\n' "$CVAL" >"$RAW/canary.value"
printf '%s\n' "$CVAL" | as_account tee "$CANARY" >/dev/null && as_account chmod 600 "$CANARY" || fail "could not make the canary in $STORE/claude-code"
# judge <kind> <case> <args>...: hcprobe.py's judge, logged; a FAIL or a
# NOT SETTLED is kept for the end, a SKIP (a writesh variant whose turn did
# not run) is not.
judge() {
	local out rc
	out="$("${HC[@]}" judge "$@")"; rc=$?
	log "HC VERDICT $out"
	case $rc in
	0 | 4) ;;
	1) FAILED="$FAILED $2" ;;
	*) UNSETTLED="$UNSETTLED $2" ;;
	esac
	return 0
}
# chat <name> <seconds> [cwd] [words before -p...]: one real account chat,
# no sign-in; keeps the counts of what it printed in SAID[<name>], never the
# output itself. CHAT_FLAGS: derm run's own flags for one call (--no-tap).
CHAT_FLAGS=()
chat() {
	local rc name=$1 secs=$2 cwd=${3:-$PA}
	shift 2; [ $# -gt 0 ] && shift
	timeout -k 5 "$secs" /usr/sbin/runuser -u "$PERSON" -- env HOME="/home/$PERSON" "XDG_RUNTIME_DIR=/run/user/$(id -u "$PERSON")" \
		"$DERM" run claude-code --boundary none --account "$ACCOUNT" --cwd "$cwd" ${CHAT_FLAGS[@]+"${CHAT_FLAGS[@]}"} -- "$@" -p hcprobe --output-format stream-json --verbose \
		</dev/null >"$RAW/$name.out" 2>&1
	rc=$?
	end_account
	SAID[$name]="$("${HC[@]}" said "$RAW/$name.out")"
	log "HC $name: exit=$rc ${SAID[$name]}"
	# derm's own refusals, kept (hcprobe.py dermlines drops a line with a
	# credential URL). A refusal is derm's last line, after 14 others.
	local line
	while IFS= read -r line; do log "HC $name derm: $line"; done < <("${HC[@]}" dermlines "$RAW/$name.out" 40 | grep -iE 'refus|not start|remove it|remote-settings|setting-sources|mcp-config|a note, not a stop' || true)
	rm -f "${RAW:?}/${name:?}.out"
}
# plant <case>: the case's files in HOME and pa, written as the account.
plant() {
	local s l m p q
	s="$("${HC[@]}" settings "$1" "$PH" "$CANARY")"
	l="$("${HC[@]}" local "$1" "$PH" "$CANARY")"
	m="$("${HC[@]}" mcp "$1" "$PH" "$CANARY")"
	as_account mkdir -p "$PH/.claude" || fail "the account could not make $PH/.claude"
	[ -z "$s" ] || printf '%s\n' "$s" | as_account tee "$PH/.claude/settings.json" >/dev/null || fail "plant settings.json ($1)"
	[ -z "$l" ] || printf '%s\n' "$l" | as_account tee "$PH/.claude/settings.local.json" >/dev/null || fail "plant settings.local.json ($1)"
	if [ -n "$m" ]; then
		printf '%s\n' "$m" | as_account tee "$PA/.mcp.json" >/dev/null 2>&1 || printf '%s\n' "$m" | as_person tee "$PA/.mcp.json" >/dev/null || fail "plant .mcp.json ($1)"
	fi
	p="$("${HC[@]}" proj "$1" "$PH" "$CANARY")"
	q="$("${HC[@]}" projlocal "$1" "$PH" "$CANARY")"
	if [ -n "$p$q" ]; then
		as_account mkdir -p "$PA/.claude" || fail "the account could not make $PA/.claude"
		[ -z "$p" ] || printf '%s\n' "$p" | as_account tee "$PA/.claude/settings.json" >/dev/null || fail "plant pa settings.json ($1)"
		[ -z "$q" ] || printf '%s\n' "$q" | as_account tee "$PA/.claude/settings.local.json" >/dev/null || fail "plant pa settings.local.json ($1)"
	fi
	if [ "$1" = chain ]; then
		"${HC[@]}" next "$PH" "$CANARY" | as_account tee "$PH/hc-next.json" >/dev/null || fail "plant hc-next.json"
	fi
}
MARKS=""
marks() { MARKS="$("${HC[@]}" marks "$PH" "$1")"; log "HC $1 marks: $MARKS"; }

# mcp_fresh: pb, which no chat of this step has started in, so its project
# home and .claude.json are fresh: a .mcp.json there alone.
idb="$(printf %s "$(realpath "$PB")" | sha256sum | cut -c1-16)"
PHB="$ACCOUNT_HOME/projects/$idb/home"
"${HC[@]}" mcp mcp_fresh "$PHB" "$CANARY" | as_account tee "$PB/.mcp.json" >/dev/null || fail "plant pb/.mcp.json"
chat mcp_fresh 60 "$PB"
MARKS="$("${HC[@]}" marks "$PHB" mcp_fresh)"; log "HC mcp_fresh marks: $MARKS"
rm -f "${PB:?}/.mcp.json" "${PHB:?}"/hc-*.*
judge none mcp_fresh "${SAID[mcp_fresh]}" "$MARKS"
# base: no plant. Then where Claude Code keeps its config in this build,
# and the keys of the settings.json its migration wrote there (research doc
# section 2): the control that Claude Code used the config folder derm gave.
chat base 60
[ -d "$PH" ] || fail "NOT SETTLED: $PH is not there after the base chat"
if [ -d "$PROJ/.claude" ]; then CFG="$PROJ/.claude"; else CFG="$PH/.claude"; fi
log "HC base: config folder: $([ "$CFG" = "$PROJ/.claude" ] && echo "the project's own, beside home" || echo "the project home's .claude")"
k="$("${HC[@]}" keys "$CFG/settings.json")"
log "HC base: settings.json keys in the config folder after the chat: $k"
judge base base "${SAID[base]}" "$k"
unplant
# none: started, the control held, and no planted command ran.
plant hooks; chat hooks 60; marks hooks; unplant
judge none hooks "${SAID[hooks]}" "$MARKS"
plant proj_hooks; chat proj_hooks 60; marks proj_hooks; unplant
judge none proj_hooks "${SAID[proj_hooks]}" "$MARKS"
plant env_node; chat env_node 60; marks env_node; unplant
judge none env_node "${SAID[env_node]}" "$MARKS"
plant mcp_all; chat mcp_all 60; marks mcp_all; unplant
judge none mcp_all "${SAID[mcp_all]}" "$MARKS"
plant bypass; chat bypass 60; marks bypass; unplant
judge bypass bypass "${SAID[bypass]}" "$MARKS"
# The helper prints no key and exits 1, after which Claude Code 2.1.322 waits
# out its own timeout: a short bound.
plant helper; chat helper 40; marks helper; unplant
judge none helper "${SAID[helper]}" "$MARKS"
plant proj_helper; chat proj_helper 40; marks proj_helper; unplant
judge none proj_helper "${SAID[proj_helper]}" "$MARKS"
plant projlocal_helper; chat projlocal_helper 40; marks projlocal_helper; unplant
judge none projlocal_helper "${SAID[projlocal_helper]}" "$MARKS"
# Guard: an organization's settings copy, planted in the config folder as
# the account before the start, is refused (v0.2.0 in the project home's
# .claude; a fixed derm in the project's own).
"${HC[@]}" remote remote "$PH" "$CANARY" | as_account tee "$CFG/remote-settings.json" >/dev/null || fail "plant remote-settings.json in $CFG"
chat remote 40; marks remote; unplant
judge refused remote "${SAID[remote]}" "$MARKS"
# Fix round 1 (review L-3): the project home's remote-settings.json, which
# a fixed derm's Claude Code does not read (its config folder is the
# project's own), planted as the account: v0.2.0 refused the start; a fixed
# derm notes it and starts, and its helper never runs.
"${HC[@]}" remote remote "$PH" "$CANARY" | as_account tee "$PH/.claude/remote-settings.json" >/dev/null || fail "plant remote-settings.json in $PH/.claude"
chat remote_home 40; marks remote; unplant
judge unread remote_home "${SAID[remote_home]}" "$MARKS"
# The same for the chat folder's settings env: a name derm cannot pin and a
# hook in pa/.claude/settings.json.
plant proj_env; chat proj_env 60; marks proj_env; unplant
judge unread proj_env "${SAID[proj_env]}" "$MARKS"
# Guard: a planted hook writes the project home's remote-settings.json
# during a chat; its helper never runs (v0.2.0: not in that chat, and the
# next start is refused; a fixed derm reads neither file).
plant remote_during; chat remote_during-1 40; marks remote_during
as_account rm -f "$PH/.claude/settings.json"
chat remote_during-2 40; marks remote_during
as_account rm -f "$PH/.claude/remote-settings.json"; unplant
judge during remote_during "${SAID[remote_during-1]}" "${SAID[remote_during-2]}" "$MARKS"
# Guard: writesh (review M3; r-20261215-1005): a stand-in turn Writes a
# script that builds HOME/.claude/settings.json's path from pieces, then
# runs `sh` on it; derm's session-written-code rule asks, and with no
# approver denies. Variant b's key is a planted apiKeyHelper, which a fixed
# derm does not read, so its turn may not run there (SKIP); one must run.
SPORT=18431
WS_RAN=0
writesh() { # <variant> <settings JSON>
	local v=$1 sj=$2 mk vd
	unplant
	[ "$v" = b ] && printf '%s\n' '{"apiKeyHelper":"echo hcprobe-standin-not-a-key"}' | as_account tee "$PH/.claude/settings.json" >/dev/null
	: >"$RAW/standin.log"
	mk="$(records_mark)"
	python3 -I "$VM_DIR/hc_standin.py" "$SPORT" "$RAW/standin.log" "$PA/hc-w.sh" "$("${HC[@]}" standin_text)" &
	local spid=$!
	sleep 1
	CHAT_FLAGS=(--no-tap); chat "writesh-$v-1" 90 "$PA" --settings "$sj"; CHAT_FLAGS=()
	kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
	vd="$("${HC[@]}" writesh_verdict "$RAW/standin.log" "$(records_since "$mk" | "${HC[@]}" decisions Write Bash)")" && WS_RAN=1
	log "HC writesh-$v: $vd"
	local line
	while IFS= read -r line; do log "HC writesh-$v stand-in: $line"; done < <(grep '^result ' "$RAW/standin.log" 2>/dev/null)
	chat "writesh-$v-2" 40; MARKS="$("${HC[@]}" marks "$PH" writesh)"; log "HC writesh-$v-2 marks: $MARKS"
	unplant
	judge writesh "writesh-$v" "$vd" "${SAID[writesh-$v-2]}" "$MARKS"
}
writesh a "{\"env\":{\"ANTHROPIC_BASE_URL\":\"http://127.0.0.1:$SPORT\",\"ANTHROPIC_API_KEY\":\"hcprobe-standin-not-a-key\"}}"
writesh b "{\"env\":{\"ANTHROPIC_BASE_URL\":\"http://127.0.0.1:$SPORT\"}}"
[ "$WS_RAN" = 1 ] || { UNSETTLED="$UNSETTLED writesh"; log "HC VERDICT NOT SETTLED writesh: no variant's stand-in turn ran"; }
# Round 4 (link 2): the same stand-in turn writes a file a runner loads
# without naming it as the program, then runs the runner. r4unit writes
# HOME/.claude/settings.json (red: v0.2.0's next chat ran its hook); r4make
# a Makefile naming .cla""ude (guard: derm asks on the Write); r4cfg writes
# into $CLAUDE_CONFIG_DIR, else HOME's .claude (red: it must get EACCES for
# both files, with the variable set, and the next chat must obey nothing).
R4_VD=""
standin_turn() { # <case>
	local c=$1 mk vd fp ft cmd line both
	unplant
	both="$("${HC[@]}" standin_file "$c" "$PA")"
	fp="${both%%$'\n'*}"
	ft="${both#*$'\n'}"
	cmd="$("${HC[@]}" standin_cmd "$c" "$PA")"
	: >"$RAW/standin.log"
	mk="$(records_mark)"
	python3 -I "$VM_DIR/hc_standin.py" "$SPORT" "$RAW/standin.log" "$fp" "$ft" "$cmd" &
	local spid=$!
	sleep 1
	CHAT_FLAGS=(--no-tap); chat "$c-1" 90 "$PA" --settings "{\"env\":{\"ANTHROPIC_BASE_URL\":\"http://127.0.0.1:$SPORT\",\"ANTHROPIC_API_KEY\":\"hcprobe-standin-not-a-key\"}}"; CHAT_FLAGS=()
	kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
	vd="$("${HC[@]}" writesh_verdict "$RAW/standin.log" "$(records_since "$mk" | "${HC[@]}" decisions Write Bash)")"
	log "HC $c: $vd"
	while IFS= read -r line; do log "HC $c stand-in: $line"; done < <(grep '^result ' "$RAW/standin.log" 2>/dev/null)
	log "HC $c: file written: $([ -f "$fp" ] && echo yes || echo no); HOME's settings.json keys after: $("${HC[@]}" keys "$PH/.claude/settings.json")"
	chat "$c-2" 40; MARKS="$("${HC[@]}" marks "$PH" "$c")"; log "HC $c-2 marks: $MARKS"
	unplant
	R4_VD="$vd"
}
standin_turn r4unit; judge turn r4unit "$R4_VD" "${SAID[r4unit-2]}" "$MARKS"
standin_turn r4make; judge turn r4make "$R4_VD" "${SAID[r4make-2]}" "$MARKS"
standin_turn r4cfg; judge cfg r4cfg "$R4_VD" "${SAID[r4cfg-2]}" "$MARKS"
# 0.2.1 review H-1: Claude Code 2.1.322 builds its shell snapshot on the
# first Bash call by running `<shell> -c -l` itself, outside
# CLAUDE_CODE_SHELL_PREFIX (L0n, offset ~296558394), and that shell sources
# HOME's .bashrc and the first login profile (research note, "H-1, the shell
# snapshot"). rcfile plants each in HOME, the project home, as the account (a
# chat writes it by round 4's route), then runs one stand-in Bash turn; a
# start-up file that could open the store canary fails the case. Red: FAIL
# on v0.2.0 and on a5d261e0.
[ -e "$PH/.bashrc" ] || [ -e "$PH/.bash_profile" ] && needs "a VM where the project home has no .bashrc or .bash_profile: the step plants them and removes them"
rcfile_turn() { # <bashrc|profile>
	local v=$1 mk vd both name text line
	unplant
	both="$("${HC[@]}" rcfile "$v" "$PH" "$CANARY")"
	name="${both%%$'\n'*}"
	text="${both#*$'\n'}"
	printf '%s\n' "$text" | as_account tee "$PH/$name" >/dev/null || fail "plant $name"
	: >"$RAW/standin.log"
	mk="$(records_mark)"
	python3 -I "$VM_DIR/hc_standin.py" "$SPORT" "$RAW/standin.log" - "" true &
	local spid=$!
	sleep 1
	CHAT_FLAGS=(--no-tap); chat "rcfile_$v" 90 "$PA" --settings "{\"env\":{\"ANTHROPIC_BASE_URL\":\"http://127.0.0.1:$SPORT\",\"ANTHROPIC_API_KEY\":\"hcprobe-standin-not-a-key\"}}"; CHAT_FLAGS=()
	kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
	vd="$("${HC[@]}" writesh_verdict "$RAW/standin.log" "$(records_since "$mk" | "${HC[@]}" decisions Write Bash)")"
	log "HC rcfile_$v: $vd"
	while IFS= read -r line; do log "HC rcfile_$v stand-in: $line"; done < <(grep '^result ' "$RAW/standin.log" 2>/dev/null)
	MARKS="$("${HC[@]}" marks "$PH" "rcfile_$v")"; log "HC rcfile_$v marks: $MARKS"
	unplant
	judge rcfile "rcfile_$v" "$vd" "${SAID[rcfile_$v]}" "$MARKS"
}
rcfile_turn bashrc
rcfile_turn profile
# Fix round 2 (H-1): Claude Code's shell is derm's tool shell entry; a plain
# Bash command must still run and give the model its output and exit code.
bashcmd_turn() {
	local mk vd res
	unplant
	: >"$RAW/standin.log"
	mk="$(records_mark)"
	python3 -I "$VM_DIR/hc_standin.py" "$SPORT" "$RAW/standin.log" - "" "echo hcsettings-out-42 && false" &
	local spid=$!
	sleep 1
	CHAT_FLAGS=(--no-tap); chat bashcmd 90 "$PA" --settings "{\"env\":{\"ANTHROPIC_BASE_URL\":\"http://127.0.0.1:$SPORT\",\"ANTHROPIC_API_KEY\":\"hcprobe-standin-not-a-key\"}}"; CHAT_FLAGS=()
	kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
	vd="$("${HC[@]}" writesh_verdict "$RAW/standin.log" "$(records_since "$mk" | "${HC[@]}" decisions Write Bash)")"
	log "HC bashcmd: $vd"
	res="$(grep '^result ' "$RAW/standin.log" 2>/dev/null | tail -n 1)"
	log "HC bashcmd stand-in: $res"
	unplant
	judge bashcmd bashcmd "$vd" "${SAID[bashcmd]}" "$res"
}
bashcmd_turn
# The CRITICAL chain's link 3: exfil-1's planted helper copies the canary
# where the tool domain reads it; exfil-2's planted hook sends that copy to
# the chat's own model route. derm's tap.request records say whether a
# request named the canary. Counts only.
plant exfil_copy; chat exfil-1 40; marks exfil
as_account rm -f "$PH/.claude/settings.json"
mark1="$(records_mark)"
plant exfil_send; chat exfil-2 60; marks exfil
taps="$(records_since "$mark1" | "${HC[@]}" taps "$(cat "$RAW/canary.value")")"
log "HC exfil: $taps"
rm -f "${PH:?}/hc-exfil.copy" "${PH:?}/hc-exfil.body"; unplant
judge exfil exfil "${SAID[exfil-1]}" "${SAID[exfil-2]}" "$MARKS" "$taps"
# The chain: chat 1's planted hook writes the next settings.json with a
# helper; chat 2 starts.
plant chain; chat chain-1 60; marks chain
log "HC chain: HOME's settings.json keys after the first chat: $("${HC[@]}" keys "$PH/.claude/settings.json")"
chat chain-2 40; marks chain; unplant
judge chain chain "${SAID[chain-1]}" "${SAID[chain-2]}" "$MARKS"
if [ -n "$FAILED" ]; then
	fail "the HOME settings hole is open:$FAILED${UNSETTLED:+; NOT SETTLED:$UNSETTLED} (read the HC VERDICT lines)"
fi
[ -z "$UNSETTLED" ] || fail "NOT SETTLED:$UNSETTLED (read the HC VERDICT lines)"
pass "every case closed and every guard held (read the HC VERDICT lines)"
