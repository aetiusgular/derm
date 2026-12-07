# tag: tony
# harness: claude-code
# signin: yes
# qwen: no
# timeout: 1800
# approver: yes
# source: acctP2_fix.md, box step R7 (P2B-7): a renewal refused with No, then refused in the quiet window
. "$(dirname "$0")/../lib.sh"
tony_only "a renewal card a person answers No to; run with Tony at the approver"
# A renewal must be due. Claude Code renews once its clock is past the
# sign-in's expiresAt, 8 hours after a sign-in or a renewal
# (acctP2_box_test.md Look out for 5; note CF section 3). So the VM's clock
# goes 9 hours on for the turn; the sign-in's file is not touched, and the
# vendor still takes the token. The clock goes back however the step ends: a
# renewal under it would write a wrong expiresAt.
up() { cut -d. -f1 /proc/uptime; }
t0="$(date +%s)" u0="$(up)" ahead=
clock_back() {
	[ -n "$ahead" ] || return 0
	date -s "@$((t0 + $(up) - u0))" >/dev/null
	systemctl start systemd-timesyncd chrony 2>/dev/null
	# derm writes one log a day: tomorrow's goes out of records(), which
	# reads them in order of their days.
	local f
	for f in /home/$PERSON/.local/share/derm/activity/*.jsonl; do
		[[ "${f##*/}" > "app-$(date -u +%F).jsonl" ]] && mv "$f" "$f.r07"
	done
	as_person "$DERM" signin mode claude-code auto >/dev/null
}
trap clock_back EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
mark="$(records_mark)"
as_person "$DERM" signin mode claude-code ask || fail "signin mode"
log "two cards come. 1, the chat's start: wait a second, then y. 2, the connection to the sign-in host: n. Then leave it"
systemctl stop systemd-timesyncd chrony 2>/dev/null
ahead=1
date -s "@$((t0 + 9 * 3600))" >/dev/null || fail "environment: the VM's clock could not be set"
turn claude-code "Reply with exactly: r07-done" | tail -5
# Each connection to the sign-in host, read as JSON: derm's keys are sorted or
# not by how serde_json was built.
sc="$(records_since "$mark" | python3 -I -c '
import json, sys
def details(v):
    if isinstance(v, dict):
        if v.get("kind") == "signin.connect":
            yield v.get("detail") or {}
        for x in v.values():
            yield from details(x)
for line in sys.stdin:
    try:
        for d in details(json.loads(line)):
            print("asked=%s answer=%s verdict=%s" % (d.get("asked"), d.get("answer"), d.get("verdict")))
    except ValueError:
        pass')"
printf '%s\n' "$sc"
[ -n "$sc" ] || fail "no renewal was tried (no signin.connect): was the start card answered y?"
grep -q "^asked=True answer=no" <<<"$sc" || fail "no asked no"
grep -q "^asked=False answer=no" <<<"$sc" || fail "no quiet no"
pass
