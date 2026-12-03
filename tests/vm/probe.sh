#!/bin/bash
# The usage-limit probe (plans/autonomous_build_plan.md 3.10): one fixed
# one-line turn on the test account's stored sign-in, the cheapest model, no
# tool. The worker passes it when the output holds derm-probe-ok and no limit
# message. It runs in a freshly restored VM, before any suite, so it runs the
# harness itself (installed at its pin by provision.sh), as a user with the
# store's own uid, the way derm's account chats point at the store:
# Claude Code by CLAUDE_SECURESTORAGE_CONFIG_DIR (P-B1, acctP_box_research.md),
# Codex by a link to auth.json in a scratch CODEX_HOME (P3's links). It reads
# and prints nothing from the store.
#   probe.sh claude-code|codex
set -uo pipefail
export LC_ALL=C TZ=UTC
kind="${1:-}"
case "$kind" in
claude-code | codex) ;;
*) echo "usage: probe.sh claude-code|codex" >&2; exit 2 ;;
esac
store="/srv/signin/$kind"
[ -d "$store" ] || { echo "no store at $store: T4 not done"; exit 1; }
uid="$(stat -c %u "$store")"
[ "$uid" != 0 ] || { echo "the store is root's; T4 made it as the account"; exit 1; }
getent passwd "$uid" >/dev/null || useradd --system --no-create-home --uid "$uid" --shell /usr/sbin/nologin derm-probe
user="$(getent passwd "$uid" | cut -d: -f1)"
home="$(mktemp -d /tmp/probe.XXXXXX)"
chown "$uid" "$home"
case "$kind" in
claude-code)
	out="$(/usr/sbin/runuser -u "$user" -- env HOME="$home" CLAUDE_SECURESTORAGE_CONFIG_DIR="$store" \
		/usr/local/bin/claude -p "Reply with exactly: derm-probe-ok" --model haiku 2>&1)"
	;;
codex)
	mkdir -p "$home/.codex"
	ln -s "$store/auth.json" "$home/.codex/auth.json"
	chown -h "$uid" "$home/.codex" "$home/.codex/auth.json"
	out="$(/usr/sbin/runuser -u "$user" -- env HOME="$home" CODEX_HOME="$home/.codex" \
		/usr/local/bin/codex exec --skip-git-repo-check "Reply with exactly: derm-probe-ok" 2>&1)"
	;;
esac
rc=$?
rm -rf "$home"
printf '%s\n' "$out" | tail -5
exit "$rc"
