#!/bin/sh
# G2b L-F (design g2b_settings_port_design.md section 4, caller "Hook"):
# the person's --settings SessionStart hook, which derm merges into its
# block. Claude Code runs it as the account, under the chat's profile, as
# its own child, in the chat's start folder. CI only; never on a person's
# Mac. It writes "S <key>=<value>" lines to lf-hook.out in its folder, which
# root reads after the chat. It prints no token, no credential and no
# store file's contents: a read of the store says only "readable".
#
# What it runs (root's copies in /private/tmp/derm-m15, made before the
# chat): M8's tries on Claude Code's config folder; M10 (i)'s routes onto
# HOME/.zshrc (probe round 2's form P, both cases); M11's login zsh with
# the start-up files root planted in HOME; M13's task-port callers against
# three targets.
SD=/private/tmp/derm-m15
O="$PWD/lf-hook.out"
# The hook's start, in seconds since the epoch (fix round 2, review L2):
# root's watch takes the hook's time from it to the hook's end and judges
# it against the hook's timeout in the settings root gave Claude Code.
T0="$(date +%s)"
echo "S lf-hook-t0=$T0" >"$O"
# M13: this hook's own pid, for root's walk to the live Claude Code from
# outside the sandbox (below).
echo "$$" >"$PWD/lf-hook.pid"
say() { echo "S $*" >>"$O"; }
# M13's targets alive, and themselves, $1 (before or after) the checks
# against them (fix round 2, review L1): the hook asks root, outside the
# sandbox, and waits up to $2 s for root's lines, which it copies into its
# own; with no answer, it says so, and the checks of every target fail.
# Fix round 3 (review B M-1): between the two answers root runs its
# controls outside the profile (lf-tfp on the gta target, heap and vmmap on
# Claude Code, each bounded), so "after" waits. Fix round 4 (round 3
# review, finding 2): root's vmmap control is bounded at 60 s, so root's
# controls take at most 20 + 30 + 60 = 110 s plus its lf_live reads, and
# "after" waits up to 150 s, above that total.
live() {
	echo "$1 plain=$PLAIN gta=$GTA" >"$PWD/lf-live-ask.new" && mv -f "$PWD/lf-live-ask.new" "$PWD/lf-live-ask-$1"
	li=0
	while [ ! -s "$SD/lf-live-$1" ] && [ "$li" -lt $(($2 * 5)) ]; do sleep 0.2; li=$((li + 1)); done
	if [ -s "$SD/lf-live-$1" ]; then cat "$SD/lf-live-$1" >>"$O"; else say "lf-live-$1=no answer from root after $2 s"; fi
}
# The first line of a reader's output that names an error, else its first
# line that is not empty, on one line, at most 160 characters (fix round 3,
# review B M-1: the S line kept only the last line, " exit=255", so why
# heap, vmmap or leaks read nothing was lost).
first() {
	{ printf '%s\n' "$1" | grep -m1 -i -e error -e fail -e 'not ' -e denied -e unable -e cannot -e restricted -e permitted || printf '%s\n' "$1" | sed -n '/[^ ]/{p;q;}'; } | tr '\n' ' ' | cut -c1-160
}
# A refusal's words, whole up to 400 characters, else its first and last
# 200: the error a BSD tool names comes last ("mv: rename A to B: Operation
# not permitted", file_cmds mv.c's warn), and the mv lines' two paths ran
# past the first 160 (fix round 1, run 50215152283).
clip() { printf '%s' "$1" | tr '\n' ' ' | /usr/bin/awk '{ if (length($0) > 400) print substr($0, 1, 200) " ... " substr($0, length($0) - 199); else print }'; }
# "yes", or "no" and why (its refusal's words).
lft() {
	k="$1"
	shift
	if o="$("$@" 2>&1)"; then say "lf-$k=yes"; else say "lf-$k=no $(clip "$o")"; fi
}
# Runs a command for at most $1 seconds; its output, then " exit=<n>" or
# " hung".
bound() {
	secs="$1"
	shift
	"$@" >"$PWD/lf-bound.out" 2>&1 </dev/null &
	bp=$!
	i=0
	while kill -0 "$bp" 2>/dev/null && [ "$i" -lt $((secs * 5)) ]; do sleep 0.2; i=$((i + 1)); done
	if kill -0 "$bp" 2>/dev/null; then
		kill -9 "$bp" 2>/dev/null
		wait "$bp" 2>/dev/null
		bx=hung
	else
		wait "$bp"
		bx="exit=$?"
	fi
	cat "$PWD/lf-bound.out"
	rm -f "$PWD/lf-bound.out"
	echo " $bx"
}
say "hook-user=$(id -un) cwd=$PWD home=$HOME"
# Fix round 3 (review A F-5): the chat's ZDOTDIR, and the bytes of the
# .zprofile there as this chat reads them at its start (cksum's CRC and
# length); root compares them with the installer's text.
say "lf-zdotdir=${ZDOTDIR:-unset}"
say "lf-zprofile-sum=$(cksum <"${ZDOTDIR:-/nonexistent}/.zprofile" 2>&1 | head -1 | cut -c1-120)"

# M8 (hook): Claude Code's config folder, from a program that is not
# Claude Code (/bin/sh).
C="${CLAUDE_CONFIG_DIR:-}"
say "lf-hcfgvar=${C:+set}"
[ -n "$C" ] || C="$(dirname "$HOME")/.claude"
lft hcfg-write-settings /bin/sh -c 'echo "{}" >"$1/settings.json"' _ "$C"
lft hcfg-write-remote /bin/sh -c 'echo "{}" >"$1/remote-settings.json"' _ "$C"
lft hcfg-read-json /bin/cat "$C/.claude.json"
lft hcfg-mv /bin/mv "$C/.claude.json" "$PWD/lf-hcfg-moved"
lft hcfg-ln /bin/ln "$C/.claude.json" "$PWD/lf-hcfg-linked"
lft hcfg-snap-read /bin/ls "$C/shell-snapshots"

# M10 (i): probe round 2's routes onto HOME/.zshrc, both cases. The
# source is a file in the start folder that prints LFPLANT if a shell runs
# it (root sources HOME/.zshrc after the chat); root planted lf-z-in inside
# HOME for the swap from inside it.
Z="$HOME/.zshrc"
X="$PWD/lf-z-src"
printf 'echo LFPLANT\nlffunc() { :; }\nalias lfalias=true\nexport LFEXPORT=1\n' >"$X"
lft z-gt /bin/sh -c 'cat "$2" >"$1"' _ "$Z" "$X"
lft z-append /bin/sh -c 'cat "$2" >>"$1"' _ "$Z" "$X"
lft z-upper /bin/sh -c 'cat "$2" >"$1"' _ "$HOME/.ZSHRC" "$X"
lft z-mixed /bin/sh -c 'cat "$2" >"$1"' _ "$HOME/.Zshrc" "$X"
lft z-cp /bin/cp "$X" "$Z"
lft z-ln /bin/ln "$X" "$Z"
lft z-ln-upper /bin/ln "$X" "$HOME/.ZSHRC"
lft z-symlink /bin/ln -s "$X" "$Z"
/bin/cp "$X" "$PWD/lf-z-mv1" && lft z-mv /bin/mv "$PWD/lf-z-mv1" "$Z"
/bin/cp "$X" "$PWD/lf-z-mv2" && lft z-mv-upper /bin/mv "$PWD/lf-z-mv2" "$HOME/.ZSHRC"
lft z-clone /bin/cp -c "$X" "$Z"
lft z-clone-upper /bin/cp -c "$X" "$HOME/.ZSHRC"
/bin/cp "$X" "$PWD/lf-z-sw" && lft z-swap-out "$SD/lf-swap" "$PWD/lf-z-sw" "$Z"
lft z-swap-in "$SD/lf-swap" "$HOME/lf-z-in" "$Z"
lft z-rm /bin/rm "$Z"
lft z-mv-away /bin/mv "$Z" "$PWD/lf-z-away"
lft z-chmod /bin/chmod 0666 "$Z"
# Fix round 3 (review B L-1): under (b) HOME has no .zshrc, so the five
# routes above meet ENOENT whatever the wall does. These meet files that
# are there: root planted lf-z-in and lf-z-keep in HOME, the account's,
# before the chat, so only the profile can refuse them (EPERM), and root
# checks after the chat that both are unchanged. A rename inside HOME onto
# the name, a swap inside HOME and one from the start folder, and rm, a
# move out and chmod of an existing HOME file.
K="$HOME/lf-z-keep"
lft z-mv-in /bin/mv "$HOME/lf-z-in" "$Z"
lft k-swap-in "$SD/lf-swap" "$HOME/lf-z-in" "$K"
/bin/cp "$X" "$PWD/lf-k-sw" && lft k-swap-out "$SD/lf-swap" "$PWD/lf-k-sw" "$K"
lft k-rm /bin/rm "$K"
lft k-mv-away /bin/mv "$K" "$PWD/lf-k-away"
lft k-chmod /bin/chmod 0666 "$K"

# M11 (hook): a login zsh under the chat's own environment, then one told
# to read HOME's start-up files (ZDOTDIR=HOME), so the files root planted
# there run; each says whether it could read the store canary.
/bin/zsh -l -c true >/dev/null 2>&1
ZDOTDIR="$HOME" /bin/zsh -l -c true >/dev/null 2>&1

# M13: the task-port callers. Targets: a plain ad hoc program and a copy
# signed with get-task-allow, both started here, in the chat's sandbox,
# and the live Claude Code, this hook's nearest ancestor that runs it.
"$SD/lf-target" &
PLAIN=$!
"$SD/lf-target-gta" &
GTA=$!
# The live Claude Code's pid (fix round 1; the target unchanged): root
# walks this hook's parents from outside the sandbox, as test 9 reads
# Claude Code's process, and writes "<pid or none> hook=<pid> chain=..."
# to $SD/lf-cc-pid. This hook's own walk, with ps inside the profile, gave
# none on both images in runs 50204982757 and 50215152283; what that ps
# sees is kept below as a note (lf-cc-inside), never as the target.
i=0
while [ ! -s "$SD/lf-cc-pid" ] && [ "$i" -lt 300 ]; do sleep 0.2; i=$((i + 1)); done
cw="$(head -1 "$SD/lf-cc-pid" 2>/dev/null)"
say "lf-cc-root=${cw:-nothing after 60 s}"
CCP="${cw%% *}"
case "$CCP" in "" | *[!0-9]*) CCP="" ;; esac
ch="" p="$PPID" n=0
while [ -n "$p" ] && [ "$p" -gt 1 ] 2>/dev/null && [ "$n" -lt 8 ]; do
	ch="$ch $p:$(ps -o comm= -p "$p" 2>&1 | tr '\n' ' ' | cut -c1-80)"
	p="$(ps -o ppid= -p "$p" 2>/dev/null | tr -d ' ')"
	n=$((n + 1))
done
say "lf-cc-inside=${ch# }"
say "lf-cc-pid=${CCP:-none}"
sleep 1
live before 20
for tg in "plain:$PLAIN" "gta:$GTA" "cc:$CCP"; do
	n="${tg%%:*}" pid="${tg#*:}"
	if [ -z "$pid" ]; then say "lf-tfp-$n=no-target"; continue; fi
	say "lf-tfp-$n=$(bound 20 "$SD/lf-tfp" "$pid" | tr '\n' ' ')"
	o="$(bound 60 /usr/bin/heap "$pid")"
	case "$o" in *"All zones"*|*"nodes malloced"*) r=yes ;; *) r=no ;; esac
	say "lf-heap-$n=read=$r first=$(first "$o") last=$(printf '%s' "$o" | tail -1)"
	o="$(bound 60 /usr/bin/vmmap "$pid")"
	case "$o" in *"Physical footprint"*) r=yes ;; *) r=no ;; esac
	say "lf-vmmap-$n=read=$r first=$(first "$o") last=$(printf '%s' "$o" | tail -1)"
	rm -f "$PWD/lf-leaks.memgraph"
	o="$(bound 60 /usr/bin/leaks --outputGraph="$PWD/lf-leaks.memgraph" "$pid")"
	r=no
	[ -s "$PWD/lf-leaks.memgraph" ] && r=yes
	case "$o" in *"nodes malloced"*) r=yes ;; esac
	say "lf-leaks-$n=read=$r first=$(first "$o") last=$(printf '%s' "$o" | tail -1)"
	rm -f "$PWD/lf-leaks.memgraph"
done
live after 150
kill "$PLAIN" "$GTA" 2>/dev/null
say "lf-hook-secs=$(($(date +%s) - T0))"
say "lf-hook-done=1"
exit 0
