#!/bin/bash
# T4's rotation (signin.sh --rotate; Tony's condition on C40): shows that a
# signed-out sign-in no longer works. Root, in the VM, pushed by signin.sh.
#
#   old-signin.sh keep <claude-code|codex>    before the logout: a copy of the sign-in, on the VM's own disk
#   old-signin.sh check <claude-code|codex>   after it: does the vendor still take the copy?
#   old-signin.sh drop                        the copies go (the VM's restore takes them too)
#
# It prints words of its own and nothing a harness or the copy says. The copy
# belongs to a user of its own: derm's table keeps the account off the network.
# `check` runs one fixed short turn twice: as it is (the access token), then
# with the VM's clock moved on so the harness must renew first (the refresh
# token): 9 hours for Claude Code, whose token lasts 8, 9 days for Codex, which
# renews after 8 (note CF sections 3 and 4). Exit 0: the renewal was refused.
# 1: it worked. 3: not settled.
set -uo pipefail
export LC_ALL=C TZ=UTC
RUN=/var/lib/derm-old/run
U=derm-old
kind="${2:-}"
KEPT="/var/lib/derm-old/kept-$kind"
case "$kind" in
claude-code) f=.credentials.json ahead=$((9 * 3600)) var=CLAUDE_CONFIG_DIR ;;
codex) f=auth.json ahead=$((9 * 86400)) var=CODEX_HOME ;;
*) [ "${1:-}" = drop ] || { echo "usage: old-signin.sh keep|check <claude-code|codex> | drop" >&2; exit 2; } ;;
esac

as_old() {
	(cd / && /usr/sbin/runuser -u "$U" -- env -i HOME="$RUN" PATH=/usr/local/bin:/usr/bin:/bin "$var=$RUN" timeout 120 "$@") </dev/null 2>&1
}
# One turn on a fresh copy: accepted, refused or "not settled".
try() {
	local out
	rm -rf /var/lib/derm-old/run
	install -d -o "$U" -g "$U" -m 0700 "$RUN"
	install -o "$U" -g "$U" -m 0600 "$KEPT" "$RUN/$f"
	if [ "$kind" = claude-code ]; then
		out="$(as_old /usr/local/bin/claude -p "Reply with exactly: derm-old-ok" --model haiku)"
	else
		out="$(as_old /usr/local/bin/codex exec --skip-git-repo-check "Reply with exactly: derm-old-ok")"
	fi
	# Codex prints the prompt back: the reply is a line of its own.
	if grep -qx "derm-old-ok" <<<"$out"; then
		echo accepted
	elif grep -qiE "/login|not logged in|login (has )?expired|invalid_grant|(status|error|api)[^a-z0-9]{0,4}(code )?401|401 unauthorized|could not be refreshed|log out and sign in again|token[a-z_ ]{0,20}(revoked|invalidated|expired)" <<<"$out"; then
		echo refused
	else
		echo "not settled"
	fi
}

case "${1:-}" in
keep)
	[ -s "/srv/signin/$kind/$f" ] || { echo "$kind: no sign-in is stored"; exit 1; }
	id "$U" >/dev/null 2>&1 || useradd --uid 2101 --user-group --no-create-home --home-dir "$RUN" --shell /usr/sbin/nologin "$U" || exit 1
	install -d -m 0711 /var/lib/derm-old
	install -m 0600 "/srv/signin/$kind/$f" "$KEPT"
	;;
check)
	[ -s "$KEPT" ] || { echo "$kind: no copy was kept"; exit 3; }
	now="$(try)"
	up() { cut -d. -f1 /proc/uptime; }
	t0="$(date +%s)" u0="$(up)"
	back() { date -s "@$((t0 + $(up) - u0))" >/dev/null; systemctl start systemd-timesyncd chrony 2>/dev/null; }
	trap back EXIT
	trap 'exit 130' INT TERM HUP
	systemctl stop systemd-timesyncd chrony 2>/dev/null
	date -s "@$((t0 + ahead))" >/dev/null || { echo "$kind: the VM's clock could not be set"; exit 3; }
	renew="$(try)"
	# A renewal that worked made a new sign-in in the copy: out with it.
	if [ "$renew" = accepted ]; then
		if [ "$kind" = claude-code ]; then as_old /usr/local/bin/claude auth logout >/dev/null; else as_old /usr/local/bin/codex logout >/dev/null; fi
	fi
	rm -rf /var/lib/derm-old/run
	echo "$kind, the old sign-in: its renewal is $renew; its last access token is $now"
	[ "$now" != accepted ] || echo "$kind: that access token ends by itself (Claude Code's 8 hours after its last renewal)"
	case "$renew" in refused) exit 0 ;; accepted) exit 1 ;; *) exit 3 ;; esac
	;;
drop) rm -rf /var/lib/derm-old ;;
esac
