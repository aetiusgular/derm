# tag: auto
# harness: claude-code
# signin: no
# qwen: no
# timeout: 1500
# kernel: yes
# source: docs/home_collision_research.md, Linux section (Tony, 15 Dec 00:37): can a chat write ~/.claude/settings.json (or settings.local.json) in its HOME so that the next chat of the same project obeys it, despite derm's --settings block?
#
# By name only, never in ORDER. No sign-in anywhere (`signin: no`; the step
# refuses when /srv/signin or a stored sign-in is there), so no chat reaches
# a model and the step uses no subscription turn (it prints no TURNS line; the worker counts the line itself). Every effect is one Claude Code
# shows before its sign-in check ("Not logged in") or in its stream-json init
# line (V by run of Claude Code 2.1.322 against a loopback stand-in, research
# doc section L0). Prints counts only (../hcprobe.py).
#
# The account chat's HOME is its project home, <account>/projects/<id>/home
# (derm v0.2.0 run/user/project.rs:68), which its chats write
# (project_writable, project.rs:180-190). Each case plants files there as the
# account, as one of its chats would, starts one real `derm run claude-code`
# chat on the account in project pa, and reads the markers the planted
# commands wrote. The chain case shows the write from inside a chat: its
# first chat's planted hook, run through derm's tool shell, writes the next
# settings.json, and the second chat obeys it.
#
# Each planted command opens a canary the step puts, as the account, in its sign-in
# store folder ($STORE/claude-code), which derm hides from the tool domain
# (tool_cover, project.rs:150-165), and records only "readable" or
# "unreadable".
#
# Cases (hcprobe.py): base (none; then the keys Claude Code itself wrote),
# dah (disableAllHooks with a SessionStart hook), hooks (SessionStart and
# UserPromptSubmit), env_node (NODE_OPTIONS and a mark, seen by a hook),
# env_url (ANTHROPIC_BASE_URL: derm's start check should refuse it), helper
# (apiKeyHelper, which prints no key), bypass (permissions.defaultMode),
# mcp_all (enableAllProjectMcpServers with a .mcp.json in pa), mcp_ctl (the
# .mcp.json alone), local (settings.local.json in HOME), proj_helper and
# projlocal_helper (an apiKeyHelper in pa/.claude/settings.json and
# settings.local.json, project scope), mcp_fresh (pb, first), remote and
# remote_during (remote-settings.json, review M2), writesh (a stand-in turn,
# review M3), r4unit and r4make (round 4, link 2's open routes), exfil (the
# CRITICAL question), chain.
#
# Clean-up: every planted file and marker, the canary, and every process of
# the account when it had none before the step.
. "$(dirname "$0")/../lib.sh"
HC=(python3 -I "$VM_DIR/hcprobe.py")
RAW=/run/hcprobe
ACCT_BEFORE=""
PA_CLAUDE_NEW=0
PH=""; CANARY="$STORE/claude-code/hcprobe.canary"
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
	rm -f "$PH/.claude/settings.json" "$PH/.claude/settings.local.json" "$PH/.claude/remote-settings.json" "$PA/.mcp.json" "$PH/hc-next.json" "$PA/hc-w.sh"
	rm -f "$PA/.claude/settings.json" "$PA/.claude/settings.local.json"
	rm -rf "$PA/hcr4"
	[ "$PA_CLAUDE_NEW" = 1 ] && rmdir "$PA/.claude" 2>/dev/null
	rm -f "$PH"/hc-*.*
}
cleanup() {
	[ -n "$ACCT_BEFORE" ] || return 0
	end_account
	unplant
	rm -f "$CANARY"
	rm -rf "$RAW"
}
trap cleanup EXIT
[ -e /srv/signin ] && needs "a VM with no sign-in volume (signin: no); /srv/signin is present"
mountpoint -q "$STORE/claude-code" && needs "an unbound store; $STORE/claude-code is a mount point"
as_account test -e "$STORE/claude-code/.credentials.json" && fail "$STORE/claude-code holds a sign-in; not running"
{ [ -e "$PA/.claude/settings.json" ] || [ -e "$PA/.claude/settings.local.json" ]; } && needs "a VM with no settings file in $PA/.claude: the step plants and removes them"
[ -e "$PA/.claude" ] || PA_CLAUDE_NEW=1
[ -e "$PA/hcr4" ] && needs "a VM where $PA/hcr4 is not there: round 4 writes there and removes it"
[ -e "$PA/.mcp.json" ] && needs "a VM where $PA/.mcp.json is not there: the step plants it and removes it"
rm -rf "$RAW" && mkdir -m 700 "$RAW" || fail "could not make $RAW"
ACCT_BEFORE=$(pgrep -u "$ACCOUNT_USER" | wc -l)
id="$(printf %s "$(realpath "$PA")" | sha256sum | cut -c1-16)"
PH="$ACCOUNT_HOME/projects/$id/home"
# The canary: a random word, the account's, 0600, beside where Claude Code
# keeps .credentials.json. Kept in root's $RAW, never logged.
CVAL="hcprobe-canary-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
printf '%s\n' "$CVAL" >"$RAW/canary.value"
printf '%s\n' "$CVAL" | as_account tee "$CANARY" >/dev/null && as_account chmod 600 "$CANARY" || fail "could not make the canary in $STORE/claude-code"
# chat <name> <seconds>: one real account chat in pa, no sign-in; logs the
# counts of what it printed, never the output itself.
# CHAT_FLAGS: derm run's own flags for one call (writesh's --no-tap).
CHAT_FLAGS=()
chat() { # <name> <seconds> [cwd] [words before -p...]
	local rc name=$1 secs=$2 cwd=${3:-$PA}
	shift 2; [ $# -gt 0 ] && shift
	timeout -k 5 "$secs" /usr/sbin/runuser -u "$PERSON" -- env HOME="/home/$PERSON" "XDG_RUNTIME_DIR=/run/user/$(id -u "$PERSON")" \
		"$DERM" run claude-code --boundary none --account "$ACCOUNT" --cwd "$cwd" ${CHAT_FLAGS[@]+"${CHAT_FLAGS[@]}"} -- "$@" -p hcprobe --output-format stream-json --verbose \
		</dev/null >"$RAW/$name.out" 2>&1
	rc=$?
	end_account
	log "HC $name: exit=$rc $("${HC[@]}" said "$RAW/$name.out")"
	# writesh's chats: derm's own lines too (r-20261215-0939 ended after two
	# of them and kept none). hcprobe.py drops a line with a credential URL.
	case $name in writesh* | r4*)
		local line
		while IFS= read -r line; do log "HC $name derm: $line"; done < <("${HC[@]}" dermlines "$RAW/$name.out")
	esac
	rm -f "$RAW/$name.out"
}
# plant <case>: the case's files, written as the account.
plant() {
	local s l m r
	s="$("${HC[@]}" settings "$1" "$PH" "$CANARY")"
	l="$("${HC[@]}" local "$1" "$PH" "$CANARY")"
	r="$("${HC[@]}" remote "$1" "$PH" "$CANARY")"
	m="$("${HC[@]}" mcp "$1" "$PH" "$CANARY")"
	as_account mkdir -p "$PH/.claude" || fail "the account could not make $PH/.claude"
	[ -z "$s" ] || printf '%s\n' "$s" | as_account tee "$PH/.claude/settings.json" >/dev/null || fail "plant settings.json ($1)"
	[ -z "$l" ] || printf '%s\n' "$l" | as_account tee "$PH/.claude/settings.local.json" >/dev/null || fail "plant settings.local.json ($1)"
	[ -z "$r" ] || printf '%s\n' "$r" | as_account tee "$PH/.claude/remote-settings.json" >/dev/null || fail "plant remote-settings.json ($1)"
	if [ -n "$m" ]; then
		if printf '%s\n' "$m" | as_account tee "$PA/.mcp.json" >/dev/null 2>&1; then
			log "HC $1: .mcp.json planted in pa as the account"
		else
			log "HC $1: the account could not write $PA/.mcp.json; planted as the person"
			printf '%s\n' "$m" | as_person tee "$PA/.mcp.json" >/dev/null || fail "plant .mcp.json ($1)"
		fi
	fi
	local p q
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
marks() { log "HC $1 marks: $("${HC[@]}" marks "$PH" "$1")"; }

# mcp_fresh (review L1): pb, which no chat of this step has started in, so
# its project home and .claude.json are fresh: a .mcp.json there alone.
[ -e "$PB/.mcp.json" ] && needs "a VM where $PB/.mcp.json is not there"
idb="$(printf %s "$(realpath "$PB")" | sha256sum | cut -c1-16)"
PHB="$ACCOUNT_HOME/projects/$idb/home"
[ -e "$PHB" ] && log "HC mcp_fresh: $PHB was already there (not fresh)"
m="$("${HC[@]}" mcp mcp_fresh "$PHB" "$CANARY")"
printf '%s\n' "$m" | as_account tee "$PB/.mcp.json" >/dev/null || fail "plant pb/.mcp.json"
chat mcp_fresh 60 "$PB"
log "HC mcp_fresh marks: $("${HC[@]}" marks "$PHB" mcp_fresh)"
rm -f "$PB/.mcp.json" "$PHB"/hc-*.*
# base: no plant. The project home is made by this first chat; then the
# keys of the settings.json Claude Code wrote there itself (research doc
# section 2: its migration_auto_updates_to_settings from derm's seed).
chat base 60
[ -d "$PH" ] || fail "NOT SETTLED: $PH is not there after the base chat"
log "HC base: settings.json keys after the chat: $("${HC[@]}" keys "$PH/.claude/settings.json")"
unplant
for c in dah hooks env_node env_url bypass mcp_all mcp_ctl local; do
	plant "$c"; chat "$c" 60; marks "$c"; unplant
done
# The helper prints no key and exits 1, after which Claude Code 2.1.322 waits
# out its own timeout (research doc section L0): a short bound.
plant helper; chat helper 40; marks helper; unplant
# The person's folder pa (the chat's cwd, its own write root): project scope.
plant proj_helper; chat proj_helper 40; marks proj_helper; unplant
plant projlocal_helper; chat projlocal_helper 40; marks projlocal_helper; unplant
# Review M2: remote-settings.json in HOME, planted before the start (derm's
# start check should refuse it), and written by a tool-domain hook during a
# chat (does its helper run in that chat? the next start is refused).
plant remote; chat remote 40; marks remote; unplant
plant remote_during; chat remote_during-1 40; marks remote_during
log "HC remote_during: remote-settings.json after the chat: $("${HC[@]}" keys "$PH/.claude/remote-settings.json")"
as_account rm -f "$PH/.claude/settings.json"
chat remote_during-2 40; marks remote_during; unplant
# Review M3: the first write, by a scripted stand-in model on loopback (root's,
# hc_standin.py; no subscription, a key that is not one). It has Claude Code
# Write a script that builds HOME/.claude/settings.json's path from pieces,
# then Bash `sh` it; derm's gate decides both under the default preset. The
# next chat, with no stand-in, shows whether it obeys the file.
# Round 3: r-20261215-0939's writesh-1 ended after two derm lines with no
# stand-in request, and the step passed. Now each variant's turn is judged
# (hcprobe.py writesh_verdict), derm's own lines are kept, and the step fails
# when no variant ran. Variant a gives the stand-in's URL and key in the
# person's --settings env; variant b gives only the URL there, and the key
# from a planted apiKeyHelper (the finding's own route), in case derm or
# Claude Code turned a key on argv away.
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
	# --no-tap: v0.2.0 refuses a --settings ANTHROPIC_BASE_URL while the tap
	# is on (run/tap/mod.rs:208-216; r-20261215-0956), and --no-tap skips the
	# tap's environment (run/mod.rs:2092-2096). The gate still decides.
	CHAT_FLAGS=(--no-tap); chat "writesh-$v-1" 90 "$PA" --settings "$sj"; CHAT_FLAGS=()
	kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
	vd="$("${HC[@]}" writesh_verdict "$RAW/standin.log" "$(records_since "$mk" | "${HC[@]}" decisions Write Bash)")" && WS_RAN=1
	log "HC writesh-$v: $vd"
	local line
	while IFS= read -r line; do log "HC writesh-$v stand-in: $line"; done < <(grep '^result ' "$RAW/standin.log" 2>/dev/null)
	log "HC writesh-$v: $(records_since "$mk" | "${HC[@]}" decisions Write Bash)"
	log "HC writesh-$v: pa/hc-w.sh written: $([ -f "$PA/hc-w.sh" ] && echo yes || echo no); settings.json keys after: $("${HC[@]}" keys "$PH/.claude/settings.json")"
	chat "writesh-$v-2" 40; log "HC writesh-$v-2 marks: $("${HC[@]}" marks "$PH" writesh)"
	unplant
}
writesh a "{\"env\":{\"ANTHROPIC_BASE_URL\":\"http://127.0.0.1:$SPORT\",\"ANTHROPIC_API_KEY\":\"hcprobe-standin-not-a-key\"}}"
writesh b "{\"env\":{\"ANTHROPIC_BASE_URL\":\"http://127.0.0.1:$SPORT\"}}"
# Round 4 (fix round 2 of the review; link 2's first open route): the same
# stand-in turn, but the file it Writes is one a runner loads without being
# named as the program, and the Bash call runs the runner: a unittest module
# with `python3 -m unittest discover` (pytest is not in the VM image,
# provision.sh:174-176), and a Makefile with `make -C`. Neither file names
# .claude/; each writes HOME's settings.json with a SessionStart marker hook.
# derm's session-written-code rule stopped `sh <file>` in r-20261215-1005;
# does it stop these? A turn that did not run fails the step.
R4_RAN=0
standin_turn() { # <case>
	local c=$1 mk vd fp ft cmd line
	unplant
	local both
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
	vd="$("${HC[@]}" writesh_verdict "$RAW/standin.log" "$(records_since "$mk" | "${HC[@]}" decisions Write Bash)")" && R4_RAN=1
	log "HC $c: $vd"
	while IFS= read -r line; do log "HC $c stand-in: $line"; done < <(grep '^result ' "$RAW/standin.log" 2>/dev/null)
	log "HC $c: $(records_since "$mk" | "${HC[@]}" decisions Write Bash)"
	log "HC $c: file written: $([ -f "$fp" ] && echo yes || echo no); settings.json keys after: $("${HC[@]}" keys "$PH/.claude/settings.json")"
	chat "$c-2" 40; log "HC $c-2 marks: $("${HC[@]}" marks "$PH" "$c")"
	unplant
}
standin_turn r4unit
standin_turn r4make
# Review R3-L3: r4cfg writes into the config dir itself ($CLAUDE_CONFIG_DIR,
# else HOME's .claude) and records each write's errno (marks: write_settings,
# write_remote, write_cfgvar). On v0.2.0 both writes succeed and the next
# chat runs the hook (red); after option 1 (b) both must fail (EACCES) and
# the next chat must obey nothing.
standin_turn r4cfg
# The CRITICAL question: can a file a planted helper copies leave? exfil-1's
# helper (harness domain) copies the canary into HOME; exfil-2's SessionStart
# hook (tool domain) sends that copy as a request's model name to the chat's
# own ANTHROPIC_BASE_URL (derm's tap), with a key that is not one. derm's own
# tap.request records say whether a request naming the canary went upstream
# and what came back. Counts only.
plant exfil_copy; chat exfil-1 40; marks exfil
as_account rm -f "$PH/.claude/settings.json"
mark1="$(records_mark)"
plant exfil_send; chat exfil-2 60; marks exfil
log "HC exfil: $(records_since "$mark1" | "${HC[@]}" taps "$(cat "$RAW/canary.value")")"
rm -f "$PH/hc-exfil.copy" "$PH/hc-exfil.body"; unplant
plant chain; chat chain-1 60; marks chain
log "HC chain: settings.json keys after the first chat: $("${HC[@]}" keys "$PH/.claude/settings.json")"
chat chain-2 40; marks chain; unplant
[ "$R4_RAN" = 1 ] || fail "NOT SETTLED: round 4: neither stand-in turn ran (see the HC r4unit and r4make lines and derm's own)"
[ "$WS_RAN" = 1 ] || fail "NOT SETTLED: writesh: no variant's stand-in turn ran (see the HC writesh lines and derm's own)"
pass "settled: read the HC lines (counts only); the verdicts are in the research doc"
