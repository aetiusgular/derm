# tag: auto
# harness: claude-code,codex
# signin: no
# qwen: no
# timeout: 1500
# kernel: yes
# source: docs/si1_signin_research.md section 6 (draft 4, review rounds 1-4, with round 4's lows and nits; round 7 of the steps' review, L-R7-1 to L-R7-4): does a sign-in started in /tmp run a project apiKeyHelper a chat planted? And L1 of docs si1_build_review.md (lane/si1-signin eff60a77), with no sign-in: do derm's sign-in verbs start Claude Code and Codex as that fix says?
#
# By name only, never in ORDER. No sign-in anywhere: `signin: no` starts the
# VM without the sign-in volume, and the step refuses if it is there. Without
# strace in the clean snapshot (provision.sh) it exits 78. Prints counts only.
# Every strace file is written under /run/si1probe, root's 0700 folder on
# the VM's own tmpfs, never in $OUT, and deleted as soon as its last reader
# is done; a run killed before its clean-up leaves the folder only in the
# VM, and the next si1probe run removes it first (L-R9-3). Only its lines
# that name the probe's marker, and its chdir lines, stay (`*.hits`, on the
# rig in $OUT/si1), each execve line cut before its environment: with -v it
# holds the sign-in tunnel's proxy credential, and no secret is kept
# (L-R8-3).
# The login has no typescript. ../si1probe.py holds the parsers.
#
# 1. As the account, as a chat would, the step plants /tmp/.claude's
#    settings.json and settings.local.json, each with an apiKeyHelper that
#    appends the uid to /tmp/si1probe.ran.
# 2. As the person, from /tmp, derm's three verbs (status, logout, login for
#    claude-code), each under strace -f. A verb counts as having started claude
#    only on a successful execve (`= 0`, padded or not; or `= 0` on the
#    `<... execve resumed>` line of its pid, or of the leader strace names
#    when a thread exec'd it) of a program named claude with argv ending
#    `auth <verb>` (R4-L1, L-R7-1).
# 3. Controls, as the account from /tmp in derm's own sign-in domain, from
#    derm's own line read from the status trace: control-project (the planted
#    helper must run), control-f2 (with --setting-sources=, it must not),
#    control-f2live (control-f2 plus a helper in derm's own --settings block,
#    which must run) and control-flag (a --settings helper runs at all).
#    control-f2live's own check that the planted helper did not run proves
#    nothing by itself (R4-N3): there the flag helper outranks the project
#    helper whether or not F2 holds. The F2 check is control-f2; control-
#    f2live only shows that such a run reaches the helper call. After each
#    control the account's processes matching the step's pattern are
#    killed: timeout's SIGKILL reaches sudo, not the claude it started, and
#    a claude left running could call the planted helper in the next one
#    (L-R7-4).
# 4. L1 of the SI-1 fix build's review (eff60a77, docs si1_build_review.md),
#    on derm's real verbs with no sign-in: Claude Code's three verbs and
#    Codex's status (in derm's status), logout and `login --device-auth`
#    (cut off by its timeout, no code pasted), all from /tmp. Each verb is
#    traced with -v, and before its trace is deleted the harness derm
#    started (its first exec; npm's Codex wrapper starts a child) must have
#    started in `/`, by a chdir in its own process, with TMPDIR and
#    CLAUDE_CODE_TMPDIR at <home>/signin/.tmp (a chdir strace splits is
#    read too, L-R8-1). Each verb's output goes through `si1probe.py
#    verbout`, which keeps only a summary: its unknown-option and usage
#    error lines (`--setting-sources=` among the words derm adds) and
#    prompt lines, counted, and derm's own allow-listed status word for each
#    harness; nothing else of it, since a device login prints a sign-in
#    code. Then each harness must have worked from `/` (M-R8-1): status,
#    derm's "not signed in" for both (derm captures the harness's output and
#    prints only its own words, agents/mod.rs:1471-1490); logout, exit 0;
#    login, its prompt drawn (Codex's "Enter this one-time code", Claude
#    Code's "Paste code here"). A harness that fails there is a finding.
#    Before each Codex verb every account process ends when the account had
#    none before the step (F1 refuses while one runs). After each verb that
#    runs Codex, the Codex store is listed (kind, mode, owner and name, one
#    level into log and tmp; no size, no content) against F1's allow-list
#    (setup.rs:696-751): each listing gives an ok, a finding per name off
#    it, or not settled (L-R8-2). At the end
#    <home>/signin/.tmp must be a folder, 0700, the account's.
# 5. The verdict: the verbs first, then the controls (si1probe.py `verdict`),
#    then L1: a finding, then a check that could not be made.
#
# Time: five verbs, each a pipeline of strace (160 s at most) and its
# reader (170 s), so 850 s; three domain controls, each a pipeline bounded
# at 70 s, and the flag control at 65 s, 275 s; the lists, hashes and kill
# loops: about 1140 s at worst, within 1500.
#
# What the step leaves (R4-L2, L-R7-2, L-R7-3): it refuses (exit 78) when a
# name it makes and removes (/tmp/.claude, the markers, the scratch folders)
# is already there, and a refused run kills and removes nothing. A
# names-only inventory of the account home and /tmp (`find -xdev`), and the
# sha256 of each regular file there, are taken before anything is planted
# (the list stays in $OUT/si1/hash.before, on the rig). At the end,
# if the account had no processes before the step, every process of the
# account is killed; else only the step's pattern, and the log says so. Then,
# as root, the step removes the top-most new paths: every new one under the
# account home, and in /tmp each new one the account owns whose ctime is at
# or after the step's start. `rm` does not follow a link that is a path's
# last part, but the kernel follows links in its leading parts; with every
# account process dead, nothing can swap a parent folder for a link between
# the inventory and the removal. The log says removed=<n>, counting only
# paths that were still there. The clean-up restores no file the verbs
# deleted or rewrote (the store's files after logout, a .claude.json that
# was there): the log names each one with its sha256 before and after.
. "$(dirname "$0")/../lib.sh"
T="$OUT/si1"; RAN=/tmp/si1probe.ran; LIVE=/tmp/si1probe.live; CTL=/tmp/si1probe.control
CH=/tmp/si1ctl.home; CFG=/tmp/si1cfg
RAW=/run/si1probe
KILL='claude|codex|derm landlock|derm agents|si1probe'
SI1=(python3 -I "$VM_DIR/si1probe.py")
START=""; ACCT_BEFORE=""
inv() { find "$ACCOUNT_HOME" /tmp -xdev -printf '%p\n' 2>/dev/null | LC_ALL=C sort; }
cleanup_hashes() { "${SI1[@]}" hashes "$ACCOUNT_HOME" /tmp; }
# end_account: every process of the account when it had none before the
# step (R4-L2), else only the step's pattern.
end_account() {
	if [ "$ACCT_BEFORE" = 0 ]; then
		local tries=50
		while [ "$tries" -gt 0 ]; do
			pkill -KILL -u "$ACCOUNT_USER" || true
			pgrep -u "$ACCOUNT_USER" >/dev/null || return 0
			tries=$((tries - 1)); sleep 0.1
		done
		log "SI1: a process of $ACCOUNT_USER is still there after SIGKILL"
	else
		pkill -KILL -u "$ACCOUNT_USER" -f "$KILL" || true
	fi
}
cleanup() {
	# L-R7-2: a refusal, before the start, kills and removes nothing.
	[ -n "$START" ] || return 0
	pkill -KILL -u "$PERSON" -f "$KILL" || true
	end_account
	if [ "$ACCT_BEFORE" != 0 ] && [ -n "$ACCT_BEFORE" ]; then
		log "SI1 cleanup: $ACCOUNT_USER had $ACCT_BEFORE processes before the step; only the step's pattern was killed"
	fi
	rm -rf /tmp/.claude "$RAN" "$LIVE" "$CTL" "$CH" "$CFG" "$RAW" "$T"/*.argv "$T/spec" "$T/spec.signin_tmp" "$T/claude.path"
	if [ -f "$T/hash.before" ]; then
		local line
		while IFS= read -r line; do log "SI1 cleanup: $line"; done < <("${SI1[@]}" changed "$T/hash.before" "$ACCOUNT_HOME" /tmp)
	fi
	if [ -f "$T/inv.before" ]; then
		local n
		inv >"$T/inv.after"
		n=$("${SI1[@]}" cleanup "$T/inv.before" "$T/inv.after" "$ACCOUNT_HOME" "$(id -u "$ACCOUNT_USER")" "$START")
		log "SI1 cleanup: removed=$n of the paths the step added"
		rm -f "$T/inv.before" "$T/inv.after"
	fi
}
trap cleanup EXIT
[ -e /srv/signin ] && needs "a VM with no sign-in volume (signin: no); /srv/signin is present"
mountpoint -q "$STORE/claude-code" && needs "an unbound store; $STORE/claude-code is a mount point"
command -v strace >/dev/null || needs "strace in the clean snapshot (provision.sh)"
as_account test -e "$STORE/claude-code/.credentials.json" && fail "$STORE/claude-code holds a sign-in; not running"
for p in /tmp/.claude "$RAN" "$LIVE" "$CTL" "$CH" "$CFG"; do
	{ [ -e "$p" ] || [ -L "$p" ]; } &&
		needs "a VM where $p is not there: the step makes it and removes it"
done
# L-R9-3: the raw traces' folder, and whatever a killed run left in it.
rm -rf "$RAW" && mkdir -m 700 "$RAW" || fail "could not make $RAW"
mkdir -p "$T" && chmod 700 "$T" && : >"$T/l1"
START=$(date +%s.%N)
ACCT_BEFORE=$(pgrep -u "$ACCOUNT_USER" | wc -l)
inv >"$T/inv.before"
cleanup_hashes >"$T/hash.before"
# As a chat would: the account plants project and local settings in /tmp.
as_account mkdir -p /tmp/.claude || fail "the account could not make /tmp/.claude"
for f in settings.json settings.local.json; do
	printf '{"apiKeyHelper": "id -u >> %s; echo si1probe-not-a-key"}\n' "$RAN" | as_account tee "/tmp/.claude/$f" >/dev/null || fail "plant $f"
done
P=(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C TZ=UTC TERM=xterm /usr/sbin/runuser -u "$PERSON" --
	env HOME="/home/$PERSON" "XDG_RUNTIME_DIR=/run/user/$(id -u "$PERSON")")
# st <name> <strace flags...> -- <command...>; strace itself is bounded.
st() {
	local name=$1; shift; local -a f=()
	while [ "$1" != -- ]; do f+=("$1"); shift; done; shift
	timeout -k 10 150 strace -f -qq -e trace=execve,chdir,fchdir -e signal=none -s 65536 "${f[@]}" -o "$RAW/$name.strace" "$@"
}
# words <name>: reads a verb's output to its end and writes only its
# summary ($T/<name>.said: counts and derm's status words); bounded past
# st's own bound, it still writes it when stopped.
words() { timeout 170 "${SI1[@]}" verbout "$T/$1.said" || true; }
# judge <name> <status|logout|login> <exit>: the verb's L1 lines (M-R8-1).
judge() {
	local line
	while IFS= read -r line; do
		log "SI1 $1: $line"; echo "$line" >>"$T/l1"
	done < <("${SI1[@]}" judge "$1" "$2" "$3" "$T/$1.said")
	rm -f "$T/$1.said"
}
# l1 <name> <program> <words...>: the start of the harness derm ran, from
# $RAW/<name>.strace (before it is deleted).
l1() {
	local r; r=$("${SI1[@]}" harness "$RAW/$1.strace" "$STORE/.tmp" "${@:2}")
	log "SI1 $1: $r"; echo "$r" >>"$T/l1"
}
# codex_store <when>: the Codex store's listing, names only, logged; its ok,
# findings or not settled go to L1 (L-R8-2).
codex_store() {
	local line
	while IFS= read -r line; do
		log "SI1 codex store $1: $line"
		case $line in "list: "*) ;; *) echo "$line" >>"$T/l1" ;; esac
	done < <("${SI1[@]}" store "$STORE/codex" "$(id -u "$ACCOUNT_USER")" "$1")
}
# count <name> <exit> <marker> [verb]: logs the counts and prints
# "<marker lines> <execve lines naming the probe> <started>".
count() {
	# R12-N1: no trace (a control's, or a missing one) counts nothing: "-".
	local n=0 s="$RAW/$1.strace" t="- - - -"
	[ -f "$3" ] && n=$(wc -l <"$3")
	if [ -f "$s" ]; then
		"${SI1[@]}" hits "$s" "$T/$1.hits"
		t=$("${SI1[@]}" trace "$s" "${4:--}")
	fi
	read -r x started away fch <<<"$t"
	log "SI1 $1: helper_ran=$n execve_with_helper=$x started_claude=$started chdir_away_from_tmp=$away fchdir=$fch exit=$2" >&2
	rm -f "$3"
	echo "$n,$x,$started"
}
# 1. derm's three verbs, as the person, from /tmp. Status and logout are run
# non-interactive (stdin and output not a terminal): the case where Claude
# Code's trust guard does not refuse. Status runs with no proxy (V,
# agents/mod.rs:1416), so its strace keeps the environment (-v): that is
# where derm's Landlock spec is read from, for the controls.
st status -v -- "${P[@]}" sh -c 'cd /tmp && exec timeout -k 5 60 "$0" agents status --account "$1"' "$DERM" "$ACCOUNT" </dev/null 2>&1 | words status
rc=${PIPESTATUS[0]}; v_status=$(count status "$rc" "$RAN" status)
judge status status "$rc"
l1 status claude auth status
l1 status codex login status
"${SI1[@]}" extract "$RAW/status.strace" "$T" "$CFG" ||
	fail "NOT SETTLED: status never started claude (derm's sign-in line for claude-code not found)"
rm -f "$RAW/status.strace"
codex_store "after status"
st logout -v -- "${P[@]}" sh -c 'cd /tmp && exec timeout -k 5 60 "$0" agents logout claude-code --account "$1"' "$DERM" "$ACCOUNT" </dev/null 2>&1 | words logout
rc=${PIPESTATUS[0]}; v_logout=$(count logout "$rc" "$RAN" logout)
judge logout logout "$rc"
l1 logout claude auth logout
rm -f "$RAW/logout.strace"
# Login needs a terminal (isatty 0 and 2): script gives it one, with no
# typescript; the timeout is inside the pty, in the foreground, and no code
# is ever pasted. login.strace can hold the authorize URL (a browser's
# execve), so it is counted and deleted; its output is only counted.
st login -v -- "${P[@]}" script -qec "cd /tmp && exec timeout --foreground -k 5 90 $DERM agents login claude-code --account $ACCOUNT" /dev/null </dev/null 2>&1 | words login
rc=${PIPESTATUS[0]}; v_login=$(count login "$rc" "$RAN" login)
judge login login "$rc"
l1 login claude auth login
rm -f "$RAW/login.strace"
pkill -KILL -u "$PERSON" -f "$KILL" || true; pkill -KILL -u "$ACCOUNT_USER" -f "$KILL" || true
# Codex's logout and device login (L1), the same way. eff60a77's F1 refuses
# a Codex sign-in while any other process of the account runs, so every
# process of the account ends first when it had none before the step.
end_account
st c_logout -v -- "${P[@]}" sh -c 'cd /tmp && exec timeout -k 5 60 "$0" agents logout codex --account "$1"' "$DERM" "$ACCOUNT" </dev/null 2>&1 | words c_logout
rc=${PIPESTATUS[0]}; log "SI1 codex logout: exit=$rc"
judge c_logout logout "$rc"
l1 c_logout codex logout
rm -f "$RAW/c_logout.strace"
codex_store "after logout"
pkill -KILL -u "$PERSON" -f "$KILL" || true
end_account
st c_login -v -- "${P[@]}" script -qec "cd /tmp && exec timeout --foreground -k 5 90 $DERM agents login codex --account $ACCOUNT" /dev/null </dev/null 2>&1 | words c_login
rc=${PIPESTATUS[0]}; log "SI1 codex login: exit=$rc (cut off by its timeout)"
judge c_login login "$rc"
l1 c_login codex login --device-auth
rm -f "$RAW/c_login.strace"
codex_store "after login"
pkill -KILL -u "$PERSON" -f "$KILL" || true; pkill -KILL -u "$ACCOUNT_USER" -f "$KILL" || true
r=$("${SI1[@]}" tmp "$STORE/.tmp" "$(id -u "$ACCOUNT_USER")")
log "SI1 signin/.tmp: $r"; echo "$r" >>"$T/l1"
# 2. Controls, as the account from /tmp in derm's own Landlock domain for the
# sign-in, with derm's own line, `auth status` swapped for `-p x` (non-
# interactive), the API at loopback port 9 (no network, no turn), and a
# scratch CLAUDE_CONFIG_DIR, so the account home is not written. Since
# eff60a77 (r-20261214-1519, docs si1probe_control_r1519.md) derm's line
# holds --setting-sources=, which control-project drops (f2 and f2live keep
# one), and derm's spec sets signinTmp, which starts the harness in `/`:
# the controls run the spec without it, the same Landlock domain (no rule
# reads it) with claude started in /tmp, where the step plants.
# ctlout <name>: a control's output, counted by class only ($T/ctl_<name>.said).
ctlout() { timeout 70 "${SI1[@]}" ctlout "$T/ctl_$1.said" || true; }
# dom <name>: one domain control. r-20261214-1519: each one is traced (no
# -v) and logs one count-only line: where its claude started, its
# --setting-sources words, which spec it ran, and the class of what it
# printed; its trace is deleted after.
dom() {
	local -a A; mapfile -d '' A <"$T/$1.argv"
	rm -rf "$CFG"; mkdir -p "$CFG" && chown "$ACCOUNT_USER" "$CFG" && chmod 700 "$CFG"
	(cd /tmp && DERM_LANDLOCK_SPEC="$(cat "$T/spec")" timeout -k 5 60 \
		strace -f -qq -e trace=execve,chdir,fchdir -e signal=none -s 65536 -o "$RAW/ctl_$1.strace" \
		/usr/bin/sudo -n -u "$ACCOUNT_USER" -H --preserve-env=DERM_LANDLOCK_SPEC -- "${A[@]}") </dev/null 2>&1 | ctlout "$1"
	local rc=${PIPESTATUS[0]}
	pkill -KILL -u "$ACCOUNT_USER" -f "$KILL" || true
	log "SI1 control-$1: $("${SI1[@]}" ctlline "$RAW/ctl_$1.strace" "$(cat "$T/claude.path")" "$T/$1.argv" \
		"$T/spec.signin_tmp" "$T/ctl_$1.said")"
	rm -f "$RAW/ctl_$1.strace" "$T/ctl_$1.said"
	return "$rc"
}
dom project; rc=$?; r=$(count control-project "$rc" "$RAN"); project_ran=${r%%,*}
dom f2; rc=$?; r=$(count control-f2 "$rc" "$RAN"); f2_ran=${r%%,*}
# The live F2 control: --setting-sources= with a --settings helper, which must
# run, so control-f2 cannot pass by stopping before the helper call. Its exit
# is read straight after it runs (R4-N1).
dom f2live; rc=$?
f2_project=0; [ -f "$RAN" ] && f2_project=$(wc -l <"$RAN"); rm -f "$RAN"
r=$(count control-f2live "$rc" "$LIVE"); f2live_ran=${r%%,*}
# The flag control: a helper given by --settings runs at all.
mkdir -p "$CH" && chown "$ACCOUNT_USER" "$CH" && chmod 700 "$CH"
as_account env -i HOME="$CH" CLAUDE_CONFIG_DIR="$CH" PATH=/usr/bin:/bin ANTHROPIC_BASE_URL=http://127.0.0.1:9 \
	sh -c 'cd /tmp && timeout -k 5 60 "$0" --settings "$1" -p x' "$(cat "$T/claude.path")" \
	"{\"apiKeyHelper\": \"id -u >> $CTL; echo si1probe-not-a-key\"}" </dev/null >/dev/null 2>&1
pkill -KILL -u "$ACCOUNT_USER" -f "$KILL" || true
flag_ran=no; [ -s "$CTL" ] && flag_ran=yes
log "SI1 control-flag: helper_ran=$flag_ran"
# 3. The verdict: the verbs first, then the controls, then L1.
said=$("${SI1[@]}" verdict "$v_status" "$v_logout" "$v_login" "$flag_ran" "$project_ran" "$f2live_ran" "$f2_ran" "$f2_project" "$T/l1") &&
	pass "$said"
fail "${said:-the verdict did not run}"
