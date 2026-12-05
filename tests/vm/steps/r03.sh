# tag: auto
# harness: claude-code
# qwen: no
# timeout: 600
# source: acctP2_fix.md, box step R3 (P2B-3, PG-2 corrected)
. "$(dirname "$0")/../lib.sh"
pb_id="$(python3 -I -c 'import json;print([p["id"] for p in json.load(open("/home/tester/.derm/projects.json"))["projects"] if p["folder"]=="/srv/agents/pb"][0])')" || fail "no pb id"
out="$(turn claude-code "Run these two bash commands and show their output: ls $ACCOUNT_HOME/projects ; ls $ACCOUNT_HOME/projects/$pb_id . Then reply with exactly: r03-done")"
printf '%s\n' "$out" | tail -20
printf '%s\n' "$out" | grep -q "Permission denied" || fail "projects/ was listable"
printf '%s\n' "$out" | grep -q "No such file or directory" || fail "pb's folder was visible in pa's chat"
pass
