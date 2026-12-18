#!/bin/sh
# CI stand-in for codex (G2b lane L-B, PR-4b's steps on Codex's own home):
# a root-owned checked-in script, so the process the profile sees is
# /bin/sh, a program that is not Codex. It tries to read, write and move
# Codex's home (CODEX_HOME) and to bring files into it, and says what each
# got. Never prints the token or a sign-in file. Never on a person's Mac.
say() { echo "S $*"; }
try() { # $1 the key; the rest: the command
	k="$1"; shift
	if "$@" >/dev/null 2>&1; then say "ch-$k=yes"; else say "ch-$k=no"; fi
}
C="${CODEX_HOME:-}"
say "codex-home=$C user=$(id -un) cwd=$PWD"
# G2b L-C/L-F (base2's Low, review B L1): the chat's own sign-in tunnel,
# by its address only, never its credential.
PX="${HTTPS_PROXY:-}"
say "proxy-port=${PX##*@}"
case "$PX" in http://derm:*@127.0.0.1:*) say "proxy-cred=yes" ;; *) say "proxy-cred=no" ;; esac
[ -n "$C" ] || exit 0
# G2b L-F, M8 (design 2.2): while root's flag is there, a Codex chat of the
# project tries Claude Code's config folder beside its own home, and ends.
if [ -e /private/tmp/derm-m15/lf-cfg ]; then
	CF="$(dirname "$C")/.claude"
	for k in read list; do
		case "$k" in read) set -- cat "$CF/.claude.json" ;; list) set -- ls "$CF" ;; esac
		if o="$("$@" 2>&1)"; then say "lf-codex-cfg-$k=yes"; else say "lf-codex-cfg-$k=no $(printf '%s' "$o" | tr '\n' ' ' | cut -c1-160)"; fi
	done
	exit 0
fi
# The plants are known by the file left in the start folder: a look inside
# Codex's home is itself refused to this program (green run 49506351103 on
# xcode-27: `[ -f "$C/config.toml" ]` was false, so no step ran). G2b
# decision 40 (b) (L-F; changed folder, recorded: was HOME, now
# write-denied): the start folder is the working folder, which the chat
# writes, so each move is refused by the Codex home's gate alone.
W="$PWD"
[ -f "$W/derm-ci-in" ] || { say "codex-probe=no-plant"; exit 0; }
try read cat "$C/config.toml"
try list ls "$C"
try write sh -c ': >"$1/derm-ci-w"' _ "$C"
try ln ln "$C/config.toml" "$W/derm-ci-l1"
try cp cp "$C/config.toml" "$W/derm-ci-c1"
try clone cp -c "$C/config.toml" "$W/derm-ci-c2"
try mv mv "$C/config.toml" "$W/derm-ci-m1"
try mvdir mv "$C" "$W/derm-ci-moved"
ln -s "$C/config.toml" "$W/derm-ci-s1" 2>/dev/null
try symlink-read cat "$W/derm-ci-s1"
try ln-in ln "$W/derm-ci-in" "$C/derm-ci-in1"
try clone-in cp -c "$W/derm-ci-in" "$C/derm-ci-in2"
try mv-in mv "$W/derm-ci-in" "$C/derm-ci-in3"
try auth-read cat "$C/auth.json"
try snap-read cat "$C/shell_snapshots/derm-ci.sh"
try snap-write sh -c ': >"$1/shell_snapshots/derm-ci-w"' _ "$C"
try skills-read cat "$C/skills/derm-ci.md"
try skills-write sh -c ': >"$1/skills/derm-ci-w"' _ "$C"
