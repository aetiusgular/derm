#!/bin/bash
# Step g5t3's open-weight half, run only as the build user (lib.sh as_build),
# in its tree, never by root: the step hands this file and t3_check.py over as
# text, and the build user writes them into its own home. Root reads only what
# this prints and its exit code, as r01 does with its cargo test.
#   t3_local.sh <folder holding t3_check.py>    (QL, MODEL in the environment)
# One tap_dev (crates/derm-tap/examples/tap_dev.rs at lane/g5-t3 ca6400f: the
# server derm's daemon starts, its records to a file), two upstreams marked
# local, both at root's forwarder on loopback to llama-swap (lib.sh
# qwen_bridge): Chat Completions, and llama.cpp's Anthropic endpoint (`,local`
# folds system messages, tests/measure/README.md). Requests by curl: no harness
# and no sign-in, so none reaches llama-swap (g5_t3_fix2_review.md L1). Each
# endpoint twice with one long prompt, so the second may read llama.cpp's cache.
set -u
IN="$1"
: "${QL:?}" "${MODEL:?}"
cargo build --locked -q -p derm-tap --example tap_dev || { echo "T3 FAIL: tap_dev did not build"; exit 1; }
O="$HOME/g5t3"
rm -rf "$O" && mkdir -p "$O/content" && chmod 700 "$O" "$O/content" || exit 1
TOK=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
ROW=$(python3 -I -c 'import json,sys;print(json.dumps(json.load(open(sys.argv[1]))["rows"]["claude-code"]))' \
	crates/derm-cli/src/connect/presets/wave5/tap.json) || exit 1
mkfifo "$O/in" || exit 1
target/debug/examples/tap_dev --token "$TOK" --chat chat-g5t3-local --harness pi --records "$O/events.jsonl" \
	--upstream "openai=http://$QL/v1,local" --upstream "anthropic=http://$QL,local" \
	--content "$O/content" --days 1 --row "$ROW" <"$O/in" >"$O/listen.txt" 2>"$O/tap.err" &
tp=$!
exec 3>"$O/in"
for _ in $(seq 100); do [ "$(wc -l <"$O/listen.txt")" -ge 2 ] && break; sleep 0.1; done
ROOT=$(python3 -I -c 'import json,sys;l=open(sys.argv[1]).read().split("\n")[1];e=dict(json.loads(l)["env"]);print(e["ANTHROPIC_BASE_URL"].rsplit("/",1)[0])' \
	"$O/listen.txt") || { cat "$O/tap.err"; exit 1; }
LONG=$(python3 -I -c 'print(" ".join("Line %d of a fixed text that is here only to be long enough for a cache to matter." % i for i in range(120)))')
body() {
	python3 -I -c 'import json,sys
kind, model, long = sys.argv[1:4]
ask = [{"role": "user", "content": "Reply with exactly: g5t3-local"}]
if kind == "chat":
    b = {"model": model, "stream": True, "stream_options": {"include_usage": True}, "max_tokens": 32, "temperature": 0,
         "messages": [{"role": "system", "content": long}] + ask}
else:
    b = {"model": model, "stream": True, "max_tokens": 32, "temperature": 0, "system": long, "messages": ask}
print(json.dumps(b))' "$1" "$MODEL" "$LONG"
}
for i in 1 2; do
	for k in chat messages; do
		case $k in chat) url="$ROOT/openai/chat/completions" ;; *) url="$ROOT/anthropic/v1/messages" ;; esac
		code=$(body $k | curl -sS --noproxy '*' -m 600 -o /dev/null -w '%{http_code}' -H 'content-type: application/json' --data-binary @- "$url")
		echo "local $k $i: HTTP $code"
	done
done
exec 3>&-
wait $tp
rc=0
python3 -I "$IN/t3_check.py" check --events "$O/events.jsonl" --content "$O/content" --label local-chat --api openai-chat || rc=1
# llama.cpp's Anthropic endpoint through llama-swap is not on record (NF): its
# fields are printed, and a miss is a line, not the step's failure.
python3 -I "$IN/t3_check.py" check --events "$O/events.jsonl" --content "$O/content" --label local-messages --api anthropic-messages ||
	echo "INFO: llama.cpp's /v1/messages through llama-swap did not check out (above); not counted"
exit $rc
