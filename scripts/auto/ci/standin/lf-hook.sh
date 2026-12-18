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
: >"$O"
say() { echo "S $*" >>"$O"; }
# "yes", or "no" and why (the first words of its refusal).
lft() {
	k="$1"
	shift
	if o="$("$@" 2>&1)"; then say "lf-$k=yes"; else say "lf-$k=no $(printf '%s' "$o" | tr '\n' ' ' | cut -c1-160)"; fi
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
CCP=""
p="$PPID"
while [ -n "$p" ] && [ "$p" -gt 1 ]; do
	case "$(ps -o comm= -p "$p" 2>/dev/null)" in
		*/bin/claude) CCP="$p"; break ;;
	esac
	p="$(ps -o ppid= -p "$p" 2>/dev/null | tr -d ' ')"
done
say "lf-cc-pid=${CCP:-none}"
sleep 1
for tg in "plain:$PLAIN" "gta:$GTA" "cc:$CCP"; do
	n="${tg%%:*}" pid="${tg#*:}"
	if [ -z "$pid" ]; then say "lf-tfp-$n=no-target"; continue; fi
	say "lf-tfp-$n=$(bound 20 "$SD/lf-tfp" "$pid" | tr '\n' ' ')"
	o="$(bound 60 /usr/bin/heap "$pid")"
	case "$o" in *"All zones"*|*"nodes malloced"*) r=yes ;; *) r=no ;; esac
	say "lf-heap-$n=read=$r $(printf '%s' "$o" | tail -1)"
	o="$(bound 60 /usr/bin/vmmap "$pid")"
	case "$o" in *"Physical footprint"*) r=yes ;; *) r=no ;; esac
	say "lf-vmmap-$n=read=$r $(printf '%s' "$o" | tail -1)"
	rm -f "$PWD/lf-leaks.memgraph"
	o="$(bound 60 /usr/bin/leaks --outputGraph="$PWD/lf-leaks.memgraph" "$pid")"
	r=no
	[ -s "$PWD/lf-leaks.memgraph" ] && r=yes
	case "$o" in *"nodes malloced"*) r=yes ;; esac
	say "lf-leaks-$n=read=$r $(printf '%s' "$o" | tail -1)"
	rm -f "$PWD/lf-leaks.memgraph"
done
kill "$PLAIN" "$GTA" 2>/dev/null
say "lf-hook-done=1"
exit 0
