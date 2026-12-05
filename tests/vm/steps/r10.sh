# tag: auto
# harness: none
# qwen: no
# timeout: 600
# source: acctP2_fix.md, box step R10 (P2B-10, N3): the uninstaller names every folder with the group
. "$(dirname "$0")/../lib.sh"
install_account || fail "could not install the account $ACCOUNT again"
gid="$(getent group derm-agents | cut -d: -f3)"
# As on the box (acctP2_box_test.md: /srv/agents "opone:971 2770", the
# group's id, setgid) and as the step's source says (acctP2_fix.md R10, "a
# setgid /srv/agents with the group"; acctP2_integration.md N3, "chgrp
# derm-agents /srv/agents"): the uninstaller lists the entries beside a
# project only in a folder above it that carries the group (accounts.py
# group_folders, P2B-10). The VM provisions /srv/agents root:root 0755
# (provision.sh), so the step gives it the group here (A0's F-A0-4).
chgrp "$gid" /srv/agents && chmod g+s /srv/agents || fail "could not give /srv/agents the group"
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
