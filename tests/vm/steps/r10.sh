# tag: auto
# harness: none
# qwen: no
# timeout: 600
# source: acctP2_fix.md, box step R10 (P2B-10, N3): the uninstaller names every folder with the group
. "$(dirname "$0")/../lib.sh"
gid="$(getent group derm-agents | cut -d: -f3)"
install -d -o "$PERSON" -g "$gid" -m 2770 /srv/agents/v-test
touch /srv/agents/v-test/f && chgrp "$gid" /srv/agents/v-test/f
# The stores are bind mounts of /srv/signin: an uninstall that removes the
# home with one still mounted would delete Tony's stored sign-in (the review's
# finding 18).
for h in claude-code codex pi; do
	mountpoint -q "$STORE/$h" && umount "$STORE/$h"
	mountpoint -q "$STORE/$h" && fail "$STORE/$h is still mounted: no uninstall"
done
out="$(/usr/local/libexec/derm/agent-user/uninstall.sh --account "$ACCOUNT" --yes 2>&1)"
printf '%s\n' "$out" | tail -30
printf '%s\n' "$out" | grep -q "/srv/agents/v-test" || fail "v-test not named"
printf '%s\n' "$out" | grep -q "find /srv/agents/v-test -gid $gid" || fail "no find line for v-test"
getent group derm-agents >/dev/null || fail "the group was removed while folders carry it"
pass
