#!/bin/bash
# Shared by the drills: run as root, act as derm-auto in its results clone.
# shellcheck disable=SC2034
CFG=/etc/derm-auto/config.json
RESULTS="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["results"])' "$CFG")"
as_auto() {
	sudo -u derm-auto env HOME=/var/lib/derm-auto \
		GIT_SSH_COMMAND='ssh -i /var/lib/derm-auto/.ssh/derm-vm-results -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/var/lib/derm-auto/.ssh/known_hosts' \
		"$@"
}
# queue <id> <steps, comma-separated>: one request on integration/acct-p2's
# head with the suite at SUITE (both pinned here).
COMMIT=91e3a47cf163ed9eb0d4d791d79a1c0f5c0db867
SUITE=cea79a0dc26ab99fca8154fc62d4a3904c117601
queue() {
	as_auto python3 -I - "$1" "$2" "$COMMIT" "$SUITE" <<'PY'
import json, sys
sys.path.insert(0, "/usr/local/lib/derm-auto/lib")
from pathlib import Path
from autolib.common import load_cfg, ensure_results, results_lock, sync, commit_push
rid, steps, commit, suite = sys.argv[1:5]
cfg = load_cfg(); repo = Path(cfg["results"])
req = {"id": rid, "commit": commit, "branch": "integration/acct-p2", "suiteRef": suite,
       "suiteBranch": "auto/setup", "steps": steps.split(","), "harnesses": []}
with results_lock(cfg):
    ensure_results(cfg); sync(repo, cfg)
    (repo / "queue" / (rid + ".json")).write_text(json.dumps(req, indent=1) + "\n")
    commit_push(repo, cfg, "drill: queued " + rid)
print("queued " + rid)
PY
}
# wait_result <id> <minutes>: until results/<id>/result.json is on GitHub.
wait_result() {
	local i
	for ((i = 0; i < $2 * 2; i++)); do
		as_auto git -C "$RESULTS" pull -q >/dev/null 2>&1 || true
		if [ -f "$RESULTS/results/$1/result.json" ]; then
			python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("status"), {k: v.get("result") for k, v in d.get("steps", {}).items()})' "$RESULTS/results/$1/result.json"
			return 0
		fi
		sleep 30
	done
	echo "no result for $1 after $2 minutes"
	return 1
}
