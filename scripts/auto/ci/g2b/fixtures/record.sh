#!/bin/bash
# How the *.records files here were made: derm's own records of four chats, as
# its daemon hands them to daemon_client.py's tail. Linux, a debug build of
# derm and derm-daemon, in a mount namespace of its own so that no real
# ~/.derm is touched. Not run by CI.
#
#   env -i PATH=/usr/bin:/bin unshare -m bash record.sh <folder of the two builds> <this repository> <new folder>
#
# Real: derm run, derm hook claude-code pre and post, the daemon's cards, its
# OTLP receiver and its model tap. Not real: Claude Code. A script in its
# place calls the hooks for one or two calls, sends the tool_decision and
# tool_result log records of the receiver's own recorded payload
# (claude-2.1.302-logs.json, with the call's id and tool, and source "hook",
# Claude Code's monitoring page, "Tool decision event"), and sends one request
# through the tap to lf_model.py. So nothing here shows what Claude Code does.
set -eu
trap 'kill $(jobs -p) 2>/dev/null' EXIT
B="$1" REPO="$2" OUT="$3"
mkdir "$OUT"
OUT="$(cd "$OUT" && pwd)"
mount -t tmpfs none /mnt && mkdir /mnt/bin /mnt/h /mnt/out && mount --bind "$OUT" /mnt/out
cp "$B/derm" "$B/derm-daemon" /mnt/bin/
export HOME=/mnt/h DERM_TEST_HOME=env REPO NO_PROXY=127.0.0.1 PATH=/mnt/bin:/usr/bin:/bin
mkdir -p "$HOME/.derm" "$HOME/web" && chmod 700 "$HOME/.derm"
cat >/mnt/bin/claude <<'C'
#!/bin/bash
[ "${1:-}" = --version ] && { echo "2.1.322 (Claude Code)"; exit 0; }
otel() { # tool, call id, decision, event name
	python3 - "$@" <<'P'
import json, os, sys, urllib.request
tool, cid, decision, name = sys.argv[1:]
d = json.load(open(os.environ["REPO"] + "/crates/derm-daemon/src/otel_receiver/fixtures/claude-2.1.302-logs.json"))
for r in d["resourceLogs"]:
    for s in r["scopeLogs"]:
        keep = []
        for rec in s["logRecords"]:
            a = {x["key"]: x for x in rec["attributes"]}
            if a["event.name"]["value"]["stringValue"] != name:
                continue
            a["tool_use_id"]["value"] = {"stringValue": cid}
            a["tool_name"]["value"] = {"stringValue": tool}
            if name == "tool_decision":
                a["decision"]["value"] = {"stringValue": decision}
                a["source"]["value"] = {"stringValue": "hook"}
            keep.append(rec)
        s["logRecords"] = keep
q = urllib.request.Request(os.environ["OTEL_EXPORTER_OTLP_ENDPOINT"] + "/v1/logs", json.dumps(d).encode(),
                           {"content-type": "application/json", "x-derm-token": os.environ["DERM_CHAT_TOKEN"]})
urllib.request.urlopen(q).read()
P
}
call() { # tool, call id, input
	local in='"session_id":"s1","permission_mode":"default","cwd":"'"$PWD"'","tool_name":"'"$1"'","tool_use_id":"'"$2"'","tool_input":'"$3" out
	out="$(printf '{"hook_event_name":"PreToolUse",%s}' "$in" | derm hook claude-code pre)"
	case "$out" in
	*'"permissionDecision":"allow"'*)
		otel "$1" "$2" accept tool_decision
		printf '{"hook_event_name":"PostToolUse",%s,"tool_response":{"stdout":"","stderr":""}}' "$in" | derm hook claude-code post
		otel "$1" "$2" accept tool_result
		;;
	*) otel "$1" "$2" reject tool_decision ;;
	esac
}
eval "$CALLS"
C
chmod 0755 /mnt/bin/claude
echo '{"version":1,"signin":{"claude-code":"auto"}}' >"$HOME/.derm/settings.json"
chmod 600 "$HOME/.derm/settings.json"
derm-daemon --foreground >/mnt/daemon.log 2>&1 &
R="$HOME/.derm/run/derm"
while [ ! -S "$R/daemon.sock" ]; do sleep 0.1; done
sleep 1
cd "$HOME/web"
tail_of() { # chat, name
	sleep 1
	python3 "$REPO/scripts/auto/ci/daemon_client.py" tail "$R/daemon.sock" "$R/daemon.token" "$1" 0 3 | grep '"event"' >"/mnt/out/$2.records"
}
policy() { install -m 0600 "$REPO/scripts/auto/ci/g2b/policies/$1.json" "$HOME/.derm/policy.json"; }
one() { # name, calls: a chat of derm run's own, by the policy file of that name
	policy "$1"
	CALLS="$2" derm run claude-code --boundary none -- -p hi </dev/null >/mnt/run.out 2>&1 || { cat /mnt/run.out; exit 1; }
	tail_of "$(python3 -c 'import glob, json
e = [json.loads(x) for f in glob.glob("/mnt/h/.local/share/derm/activity/*.jsonl") for x in open(f)]
print([x.get("event", x)["chatId"] for x in e if x.get("event", x).get("kind") == "run.start"][-1])')" "$1"
}
one allow 'call Bash toolu_rec_allow "{\"command\":\"touch g2b-marker\"}"'
one deny 'call Bash toolu_rec_deny "{\"command\":\"touch g2b-marker\"}"'
one tools 'call Grep toolu_rec_grep "{\"pattern\":\"needle\"}"; call Glob toolu_rec_glob "{\"pattern\":\"**/*.g2b\"}"'
# An ask that nobody answers: the daemon takes a yes for a chat that runs as
# the person only with their password (approver/person.rs), and an account
# chat, where a yes needs none, needs an account. So the yes of a D3 is not
# recorded here (README).
python3 "$REPO/scripts/auto/ci/daemon_client.py" approver "$R/daemon.sock" "$R/daemon.token" yes &
sleep 1
one ask 'call Bash toolu_rec_ask "{\"command\":\"touch g2b-marker\"}"'
