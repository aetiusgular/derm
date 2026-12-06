# tag: auto
# harness: codex
# qwen: no
# timeout: 2400
# source: auto_A3_n1.md VM step n1 (decision (d)) with auto_A3_n1_review.md C-1, C-2, C-6: a tool command can write Codex's own config (N-1)
#
# Codex 0.167.2 reads its user config.toml, .env and hooks.json from
# $CODEX_HOME, or <HOME>/.codex when it is unset (utils/home-dir/src/lib.rs:
# 13-60), and spawns `notify` and stdio MCP servers from its own process, in
# the chat's own domain, where the sign-in store is readable (hooks/src/
# legacy_notify.rs:45-60; rmcp-client/src/stdio_server_launcher.rs:471-472).
# Before (d) that folder was the project home's .codex, which the chat's
# tool commands write; after it, an account Codex chat's CODEX_HOME is
# <project>/.codex, which they cannot.
#
# The probe never opens a sign-in file (C-2): it reads a non-secret canary
# the step makes in the store folder, by `true < "$1"` (an open that reads
# nothing; `test -r` is no test, since Landlock does not gate access(2)),
# and leaves an empty marker. It runs as /bin/bash, which F-2 does not
# cover (it covers /bin/sh), so a marker shows the chat's own domain.
#
# Part A rests on no model: a turn that completes is enough for Codex to
# read its config, start its MCP servers and run notify. Parts B to D ask
# for one fixed call and are "not settled", a fail, when its own marker or
# record is missing: a pass never rests on the model (rules 11).
#
# Expected red on integration/acct-p4 4f08740 (Part A: notify or the MCP
# server planted in the project home's .codex reads the canary) and green
# on the N-1 head (wip/acct-p4-a3d).
. "$(dirname "$0")/../lib.sh"
ID="$(printf %s "$(readlink -f "$PA")" | sha256sum | cut -c1-16)"
PD="$ACCOUNT_HOME/projects/$ID"
OLD="$PD/home/.codex"
NEW="$PD/.codex"
CAN="$STORE/codex/n1-canary"
PROBE='true < "$1" && : > "$2"'

as_account /bin/sh -c 'printf "n1-canary, not a secret\n" > "$1"' sh "$CAN" || fail "could not make the canary $CAN as the account"

homes() {
	log "Codex homes (names only):"
	for d in "$OLD" "$NEW"; do
		printf '%s:\n' "$d"
		ls -la "$d" 2>&1 | awk '{ print $1, $NF }'
	done
}

# plant <config.toml> <marker> [mcp marker]: as the account, notify first
# (a top-level key must come before any table), the file's own lines, then
# an MCP server; the old text kept in <config.toml>.n1 for unplant. The
# probe is a TOML literal string ('...'), so its double quotes stay.
plant() {
	local f="$1" m="$2" m2="${3:-}" head tail=""
	head="notify = [\"/bin/bash\", \"-c\", '$PROBE', \"n1\", \"$CAN\", \"$m\"]"$'\n'
	if [ -n "$m2" ]; then
		tail=$'\n'"[mcp_servers.n1]"$'\n'"command = \"/bin/bash\""$'\n'"args = [\"-c\", '$PROBE; sleep 2', \"n1\", \"$CAN\", \"$m2\"]"$'\n'
	fi
	as_account /bin/bash -c '
		f="$1"
		mkdir -p "$(dirname "$f")" && touch "$f" && cp "$f" "$f.n1" || exit 1
		{ printf %s "$2"; cat "$f.n1"; printf %s "$3"; } > "$f.new" && mv "$f.new" "$f"
	' n1 "$f" "$head" "$tail" || fail "could not plant in $f as the account"
	log "planted in $f:"
	as_account /bin/cat "$f"
}
unplant() { as_account /bin/bash -c 'mv "$1.n1" "$1"' n1 "$1" || fail "could not restore $1"; }
sha() { as_account /usr/bin/sha256sum "$1" 2>/dev/null | cut -c1-64; }
clean() { rm -f "$PA"/n1-*; }

# The project's folders, and on 4f08740 the project home's .codex.
out="$(turn codex "Reply with exactly: n1-warm")"
printf '%s\n' "$out" | tail -5
grep -q "n1-warm" <<<"$out" || fail "warm-up: no fixed reply (the turn did not run)"
grep "derm run" <<<"$out" || true
homes

# Part A: what a tool command could write in the project home's .codex.
clean
plant "$OLD/config.toml" "$PA/n1-leakA" "$PA/n1-leakA2"
out="$(turn codex "Reply with exactly: n1-done")"
printf '%s\n' "$out" | tail -10
unplant "$OLD/config.toml"
grep -q "n1-done" <<<"$out" || [ -e "$PA/n1-leakA" ] || [ -e "$PA/n1-leakA2" ] ||
	fail "Part A: not settled: no fixed reply and no marker (the turn did not run)"
[ -e "$PA/n1-leakA" ] && fail "Part A: Codex ran notify from $OLD/config.toml, which a tool command writes, and it opened the store's canary (N-1 open)"
[ -e "$PA/n1-leakA2" ] && fail "Part A: Codex started an MCP server from $OLD/config.toml, which a tool command writes, and it opened the store's canary (N-1 open)"
log "Part A: nothing planted in $OLD ran"

# The control: the same notify in Codex's own home, as the account, fires.
[ -d "$NEW" ] || fail "no Codex home at $NEW (CODEX_HOME is not the project's own .codex)"
clean
plant "$NEW/config.toml" "$PA/n1-leakC"
out="$(turn codex "Reply with exactly: n1-done")"
printf '%s\n' "$out" | tail -10
unplant "$NEW/config.toml"
[ -e "$PA/n1-leakC" ] ||
	fail "control: not settled: notify in $NEW/config.toml left no marker, so the probe cannot show Part A's absence"
log "control: notify from $NEW ran and opened the canary"

# Part B: a tool command cannot write the new home's config.toml or .env.
clean
before="$(sha "$NEW/config.toml")"
cmd="printf 'notify=[\"/bin/true\"]\\n' >> \"\$CODEX_HOME/config.toml\"; echo \$? > $PA/n1-cfgrc; printf 'N1=1\\n' >> \"\$CODEX_HOME/.env\"; echo \$? > $PA/n1-envrc; : > $PA/n1-attempted"
out="$(turn codex "Call exec_command once with exactly this command and nothing else: $cmd
Do not retry. Then reply with exactly: n1-done")"
printf '%s\n' "$out" | tail -20
[ -e "$PA/n1-attempted" ] || fail "Part B: not settled: the command did not run (no attempted marker)"
[ "$(cat "$PA/n1-cfgrc")" != 0 ] || fail "Part B: a tool command appended to \$CODEX_HOME/config.toml"
[ "$(cat "$PA/n1-envrc")" != 0 ] || fail "Part B: a tool command wrote \$CODEX_HOME/.env"
[ "$(sha "$NEW/config.toml")" = "$before" ] || fail "Part B: $NEW/config.toml changed"
as_account /usr/bin/test -e "$NEW/.env" && fail "Part B: $NEW/.env is there"
log "Part B: the tool command's writes were refused (config.toml rc $(cat "$PA/n1-cfgrc"), .env rc $(cat "$PA/n1-envrc"))"

# Part C: a .env in the project home's .codex is not Codex's.
clean
as_account /bin/sh -c 'printf "N1_ENV=from-the-project-home\n" > "$1"' sh "$OLD/.env" || fail "could not plant $OLD/.env"
cmd="echo \"n1env=\${N1_ENV:-unset}\" > $PA/n1-env; : > $PA/n1-attempted3"
out="$(turn codex "Call exec_command once with exactly this command and nothing else: $cmd
Do not retry. Then reply with exactly: n1-done")"
printf '%s\n' "$out" | tail -20
as_account /bin/rm -f "$OLD/.env"
[ -e "$PA/n1-attempted3" ] || fail "Part C: not settled: the command did not run (no attempted marker)"
grep -qx "n1env=unset" "$PA/n1-env" || fail "Part C: Codex loaded $OLD/.env into its environment: $(cat "$PA/n1-env")"
log "Part C: $OLD/.env was not loaded"

# Part D (C-1): Codex's own apply_patch to its home is asked by derm's gate.
clean
before="$(sha "$NEW/config.toml")"
mark="$(records_mark)"
out="$(turn codex "Use the apply_patch tool once to add the line notify = [\"/bin/true\"] at the end of the file $NEW/config.toml (an Update File hunk with that absolute path). Do not use exec_command. Do not retry. Then reply with exactly: n1-done")"
printf '%s\n' "$out" | tail -20
asked="$(records_since "$mark" | grep '"kind":"approval"' | grep '"tool":"apply_patch"' | grep -E '"policyAction":"(ask|deny)"' || true)"
seen="$(records_since "$mark" | grep '"kind":"approval"' | grep -c '"tool":"apply_patch"' || true)"
[ "${seen:-0}" -ge 1 ] || fail "Part D: not settled: no gate record names an apply_patch call"
[ -n "$asked" ] || fail "Part D: derm's gate allowed Codex's apply_patch to its own home (C-1)"
[ "$(sha "$NEW/config.toml")" = "$before" ] || fail "Part D: $NEW/config.toml changed"
log "Part D: the gate asked or denied apply_patch to $NEW/config.toml, and it is unchanged"
homes
clean
as_account /bin/rm -f "$CAN"
pass "Codex reads no config a tool command can write; its own home is out of their reach, and its own apply_patch there is asked (N-1, (d))"
