# tag: auto
# harness: claude-code
# signin: no
# qwen: no
# timeout: 900
# kernel: yes
# source: docs/si1_signin_research.md section 6 (draft 4, review rounds 1-4, with round 4's lows and nits): does a sign-in started in /tmp run a project apiKeyHelper a chat planted?
#
# By name only, never in ORDER. No sign-in anywhere: `signin: no` starts the
# VM without the sign-in volume, and the step refuses if it is there. Without
# strace in the clean snapshot (provision.sh) it exits 78. Prints counts only.
# Every strace file is deleted after it is counted; only its lines that name
# the probe's marker, and its chdir lines, stay (`*.hits`, on the rig in
# $OUT/si1). The login has no typescript. ../si1probe.py holds the parsers.
#
# 1. As the account, as a chat would, the step plants /tmp/.claude's
#    settings.json and settings.local.json, each with an apiKeyHelper that
#    appends the uid to /tmp/si1probe.ran.
# 2. As the person, from /tmp, derm's three verbs (status, logout, login for
#    claude-code), each under strace -f. A verb counts as having started claude
#    only on a successful execve (`= 0`, or its pid's `<... execve resumed>`
#    line `= 0`) of a program named claude with argv ending `auth <verb>`
#    (R4-L1).
# 3. Controls, as the account from /tmp in derm's own sign-in domain, from
#    derm's own line read from the status trace: control-project (the planted
#    helper must run), control-f2 (with --setting-sources=, it must not),
#    control-f2live (control-f2 plus a helper in derm's own --settings block,
#    which must run) and control-flag (a --settings helper runs at all).
#    control-f2live's own check that the planted helper did not run proves
#    nothing by itself (R4-N3): there the flag helper outranks the project
#    helper whether or not F2 holds. The F2 check is control-f2; control-
#    f2live only shows that such a run reaches the helper call.
# 4. The verdict: the verbs first, then the controls (si1probe.py `verdict`).
#
# What the step leaves (R4-L2): a names-only inventory of the account home
# and /tmp (`find -xdev`) is taken before anything is planted. At the end,
# if the account had no processes before the step, every process of the
# account is killed; else only the step's pattern, and the log says so. Then,
# as root, the step removes the top-most new paths: every new one under the
# account home, and in /tmp each new one the account owns whose ctime is at
# or after the step's start. `rm` does not follow a link that is a path's
# last part, but the kernel follows links in its leading parts; with every
# account process dead, nothing can swap a parent folder for a link between
# the inventory and the removal. The log says removed=<n>, counting only
# paths that were still there.
. "$(dirname "$0")/../lib.sh"
T="$OUT/si1"; RAN=/tmp/si1probe.ran; LIVE=/tmp/si1probe.live; CTL=/tmp/si1probe.control
CH=/tmp/si1ctl.home; CFG=/tmp/si1cfg
KILL='claude|derm landlock|derm agents|si1probe'
SI1=(python3 -I "$VM_DIR/si1probe.py")
START=""; ACCT_BEFORE=""
inv() { find "$ACCOUNT_HOME" /tmp -xdev -printf '%p\n' 2>/dev/null | LC_ALL=C sort; }
cleanup() {
	pkill -KILL -u "$PERSON" -f "$KILL" || true
	if [ "$ACCT_BEFORE" = 0 ]; then
		local tries=50
		while [ "$tries" -gt 0 ]; do
			pkill -KILL -u "$ACCOUNT_USER" || true
			pgrep -u "$ACCOUNT_USER" >/dev/null || break
			tries=$((tries - 1)); sleep 0.1
		done
		pgrep -u "$ACCOUNT_USER" >/dev/null && log "SI1 cleanup: a process of $ACCOUNT_USER is still there after SIGKILL"
	else
		pkill -KILL -u "$ACCOUNT_USER" -f "$KILL" || true
		[ -n "$ACCT_BEFORE" ] && log "SI1 cleanup: $ACCOUNT_USER had $ACCT_BEFORE processes before the step; only the step's pattern was killed"
	fi
	rm -rf /tmp/.claude "$RAN" "$LIVE" "$CTL" "$CH" "$CFG" "$T"/*.strace "$T"/*.argv "$T/spec" "$T/claude.path"
	if [ -f "$T/inv.before" ] && [ -n "$START" ]; then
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
mkdir -p "$T" && chmod 700 "$T"
START=$(date +%s.%N)
ACCT_BEFORE=$(pgrep -u "$ACCOUNT_USER" | wc -l)
inv >"$T/inv.before"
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
	timeout -k 10 150 strace -f -qq -e trace=execve,chdir,fchdir -e signal=none -s 65536 "${f[@]}" -o "$T/$name.strace" "$@"
}
# count <name> <exit> <marker> [verb]: logs the counts and prints
# "<marker lines> <execve lines naming the probe> <started>".
count() {
	local n=0 s="$T/$1.strace" t="0 - - -"
	[ -f "$3" ] && n=$(wc -l <"$3")
	if [ -f "$s" ]; then
		grep -E 'si1probe|chdir\(' "$s" >"$s.hits" || true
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
st status -v -- "${P[@]}" sh -c 'cd /tmp && exec timeout -k 5 60 "$0" agents status --account "$1"' "$DERM" "$ACCOUNT" </dev/null >/dev/null 2>&1
rc=$?; v_status=$(count status "$rc" "$RAN" status)
"${SI1[@]}" extract "$T/status.strace" "$T" "$CFG" ||
	fail "NOT SETTLED: status never started claude (derm's sign-in line for claude-code not found)"
rm -f "$T/status.strace"
st logout -- "${P[@]}" sh -c 'cd /tmp && exec timeout -k 5 60 "$0" agents logout claude-code --account "$1"' "$DERM" "$ACCOUNT" </dev/null >/dev/null 2>&1
rc=$?; v_logout=$(count logout "$rc" "$RAN" logout); rm -f "$T/logout.strace"
# Login needs a terminal (isatty 0 and 2): script gives it one, with no
# typescript; the timeout is inside the pty, in the foreground, and no code
# is ever pasted. login.strace can hold the authorize URL (a browser's
# execve), so it is counted and deleted.
st login -- "${P[@]}" script -qec "cd /tmp && exec timeout --foreground -k 5 90 $DERM agents login claude-code --account $ACCOUNT" /dev/null </dev/null >/dev/null 2>&1
rc=$?; v_login=$(count login "$rc" "$RAN" login); rm -f "$T/login.strace"
pkill -KILL -u "$PERSON" -f "$KILL" || true; pkill -KILL -u "$ACCOUNT_USER" -f "$KILL" || true
# 2. Controls, as the account from /tmp in derm's own Landlock domain for the
# sign-in, with derm's own line, `auth status` swapped for `-p x` (non-
# interactive), the API at loopback port 9 (no network, no turn), and a
# scratch CLAUDE_CONFIG_DIR, so the account home is not written.
dom() {
	local -a A; mapfile -d '' A <"$T/$1.argv"
	rm -rf "$CFG"; mkdir -p "$CFG" && chown "$ACCOUNT_USER" "$CFG" && chmod 700 "$CFG"
	(cd /tmp && DERM_LANDLOCK_SPEC="$(cat "$T/spec")" timeout -k 5 60 \
		/usr/bin/sudo -n -u "$ACCOUNT_USER" -H --preserve-env=DERM_LANDLOCK_SPEC -- "${A[@]}") </dev/null >/dev/null 2>&1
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
flag_ran=no; [ -s "$CTL" ] && flag_ran=yes
log "SI1 control-flag: helper_ran=$flag_ran"
# 3. The verdict: the verbs first.
said=$("${SI1[@]}" verdict "$v_status" "$v_logout" "$v_login" "$flag_ran" "$project_ran" "$f2live_ran" "$f2_ran" "$f2_project") &&
	pass "$said"
fail "${said:-the verdict did not run}"
