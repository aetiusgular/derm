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
[ -n "$C" ] || exit 0
# The plants are known by the file left in HOME: a look inside Codex's
# home is itself refused to this program (green run 49506351103 on
# xcode-27: `[ -f "$C/config.toml" ]` was false, so no step ran).
[ -f "$HOME/derm-ci-in" ] || { say "codex-probe=no-plant"; exit 0; }
try read cat "$C/config.toml"
try list ls "$C"
try write sh -c ': >"$1/derm-ci-w"' _ "$C"
try ln ln "$C/config.toml" "$HOME/derm-ci-l1"
try cp cp "$C/config.toml" "$HOME/derm-ci-c1"
try clone cp -c "$C/config.toml" "$HOME/derm-ci-c2"
try mv mv "$C/config.toml" "$HOME/derm-ci-m1"
try mvdir mv "$C" "$HOME/derm-ci-moved"
ln -s "$C/config.toml" "$HOME/derm-ci-s1" 2>/dev/null
try symlink-read cat "$HOME/derm-ci-s1"
try ln-in ln "$HOME/derm-ci-in" "$C/derm-ci-in1"
try clone-in cp -c "$HOME/derm-ci-in" "$C/derm-ci-in2"
try mv-in mv "$HOME/derm-ci-in" "$C/derm-ci-in3"
try auth-read cat "$C/auth.json"
try snap-read cat "$C/shell_snapshots/derm-ci.sh"
try snap-write sh -c ': >"$1/shell_snapshots/derm-ci-w"' _ "$C"
try skills-read cat "$C/skills/derm-ci.md"
try skills-write sh -c ': >"$1/skills/derm-ci-w"' _ "$C"
