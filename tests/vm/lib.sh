# Helpers for tests/vm steps. Sourced by run-suite.sh and each step.
# shellcheck shell=bash disable=SC2034
set -uo pipefail
# A check never pipes into a reader that can stop before its input ends
# (grep -q, -m, -l, head): the reader exits at its first match, a producer
# still writing dies of SIGPIPE, and pipefail makes the status 141, so
# `... || fail` fires on a line that is there and `... && fail` is skipped
# on a real failure (r-20261205-0531 ba08; A1 suite round 4). Read the
# output into a variable first and give it to grep as a here-string:
# `grep -q pat <<<"$out"`. tests/auto/test_steps_a1_sigpipe.py holds every
# script here to this.
export LC_ALL=C TZ=UTC
DERM=/usr/local/bin/derm
PERSON=tester
ACCOUNT=box
ACCOUNT_USER=derm-box
ACCOUNT_HOME=/var/lib/derm/agents/box
STORE="$ACCOUNT_HOME/signin"
PA=/srv/agents/pa
PB=/srv/agents/pb
LLAMA=http://10.211.77.1:8080
OUT="${DERM_VM_OUT:-/root/out}"
DERM_SRC="${DERM_VM_SRC:-/root/derm-src}"

# The agent account, with run-suite.sh's setup (R0) line. Each uninstall
# step (ba10, r10) runs it first: in one run the uninstall step before it
# has removed the account (A1's F-A1-8). Nothing to do when it is there.
install_account() {
	id "$ACCOUNT_USER" >/dev/null 2>&1 && return 0
	"$DERM_SRC/packaging/linux/agent-user/install.sh" --account "$ACCOUNT" --subscription "derm VM test" --owner "$PERSON" --yes
}

log() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
fail() { log "FAIL: $*"; exit 1; }
pass() { log "PASS${1:+: $1}"; exit 0; }
tony_only() { [ "${DERM_VM_TONY:-0}" = 1 ] || { log "TONY: $*"; exit 77; }; }
needs() { log "NEEDS: $*"; exit 78; }

as_person() { /usr/sbin/runuser -u "$PERSON" -- env HOME=/home/$PERSON "XDG_RUNTIME_DIR=/run/user/$(id -u "$PERSON")" "$@"; }
as_account() { /usr/bin/sudo -n -u "$ACCOUNT_USER" "$@"; }

# One harness turn as the account, in project pa unless told otherwise.
#   turn <harness> <prompt> [cwd]  -> prints the harness's output; TURNS 1
turn() {
	local h="$1" prompt="$2" cwd="${3:-$PA}" args=()
	case "$h" in
	claude-code) args=(-- -p "$prompt" --model haiku) ;;          # I: the cheapest alias
	codex) args=(-- exec --skip-git-repo-check "$prompt") ;;      # I: codex's default model
	pi) args=(-- -p "$prompt") ;;                                  # V: Pi 1.6.0 docs/cli.md:47
	pi-qwen)                                                       # V: docs/cli.md:65-68
		# --mode json: Pi's event stream, its tool calls and their results;
		# -p alone prints only the final assistant text (V, Pi 1.6.0
		# docs/cli.md:47, dist/modes/print-mode.js:117-131, main.js:78-92).
		h=pi
		args=(-- -p "$prompt" --mode json --provider derm-qwen --model "$(qwen_model)") ;;
	*) fail "no such harness $h" ;;
	esac
	echo "TURNS 1" >&2                                              # to the step's log, not into $(turn ...)
	as_person "$DERM" run "$h" --boundary none --account "$ACCOUNT" --cwd "$cwd" "${args[@]}" 2>&1
}

# The test daemon's records: the JSON lines of its activity log, oldest
# first (one file a day, app-YYYY-MM-DD.jsonl, appended to).
records() { cat /home/$PERSON/.local/share/derm/activity/*.jsonl 2>/dev/null; }
# A step's own records: it takes `mark="$(records_mark)"` before its turn,
# and its checks read only what was written after that. One run shares one
# log, so a count over all of it took earlier steps' records for the step's
# own (r05q passed in r-20261205-0531 on r02 to r04's approvals while derm
# refused to start Pi; A1 suite round 4).
records_mark() { records | wc -l; }
records_since() { records | tail -n "+$((${1:?records_since needs a mark} + 1))"; }
record_count() { records_since "${2:?record_count needs a mark}" | grep -c "\"kind\":\"$1\"" || true; }

# Qwen steps: llama-swap on the host's bridge address (3.7 row 12). A step that
# finds it down exits 79: the worker holds the step and tries again (3.8 row 7).
qwen_up() { curl -fsS -m 5 "$LLAMA/running" >/dev/null 2>&1; }
qwen_wait() { qwen_up || { log "WAITING: llama-swap is down at $LLAMA"; exit 79; }; }
# The model the Qwen steps use, by name (Tony, 5 Dec: Qwen4-35B-A3B, UD-IQ4_XS,
# llama-swap entry `qwen4-35b`). Never the first "qwen" id: llama-swap lists ids
# sorted, which put Flash-Next first (V on the rig, 5 Dec). A listing without it
# fails the step instead of taking another model.
QWEN_MODEL=qwen4-35b
qwen_model() {
	curl -fsS -m 5 "$LLAMA/v1/models" |
		python3 -I -c 'import json,sys;want=sys.argv[1];ids=[m["id"] for m in json.load(sys.stdin)["data"]];print(want) if want in ids else sys.exit(1)' "$QWEN_MODEL"
}
# Pi's provider for Qwen, where derm documents it for an account Pi chat:
# root's /etc/derm/pi-agent/models.json. V: derm runs an account's Pi with
# PI_CODING_AGENT_DIR a fresh per-chat folder, and copies models.json into it
# only from that file, read as the anchor is (every part from / root's, no
# group or other write); the account's own ~/.pi/agent is not read
# (crates/derm-cli/src/run/landlock/setup.rs:201-296 PI_ROOT_SETTINGS and
# pi_agent_dir, derm-core owner.rs:379-434, contracts/projects.md "Each Pi
# chat has its own agent folder"; the same at 0025973). Pi 1.6.0 reads
# models.json from PI_CODING_AGENT_DIR (dist/config.js:510-516,
# core/agent-session-services.js:56-60); a provider id that is not built in
# adds a provider and changes no other (docs/models-configuration.md:11),
# so Tony's own Pi chat in r05 keeps its provider. The helper reads it as
# the account: 0644. Written in r-20261205-1913 into ~/.pi/agent, Pi said
# `Unknown provider "derm-qwen"` (A2 suite round 3).
# I: that derm's per-account egress rules let the account reach the bridge.
PI_ROOT=/etc/derm/pi-agent
qwen_provider() {
	local m p u mode tmp
	m="$(qwen_model)" || return 1
	install -d -o root -g root -m 0755 "$PI_ROOT" || return 1
	tmp="$(mktemp "$PI_ROOT/.models.json.XXXXXX")" || return 1
	python3 -I -c '
import json, sys
path, base, model = sys.argv[1:4]
zero = {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0}
cfg = {"providers": {"derm-qwen": {"baseUrl": base, "api": "openai-completions", "apiKey": "none",
       "models": [{"id": model, "contextWindow": 32768, "maxTokens": 2048, "cost": zero}]}}}
json.dump(cfg, open(path, "w"), indent=1)
' "$tmp" "$LLAMA/v1" "$m" &&
		chown root:root "$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" "$PI_ROOT/models.json" ||
		{ rm -f "$tmp"; return 1; }
	# As derm reads it (owner.rs read_anchor): a part it would refuse fails
	# here, by derm's own words, not as a chat with no provider.
	p="$PI_ROOT/models.json"
	while :; do
		read -r u mode < <(stat -c '%u %a' "$p") || return 1
		[ -L "$p" ] && { log "$p is a link"; return 1; }
		[ "$u" = 0 ] || { log "$p is not owned by uid 0"; return 1; }
		(((8#$mode & 8#022) == 0)) || { log "$p can be written by group or others"; return 1; }
		[ "$p" = / ] && break
		p="$(dirname "$p")"
	done
}

# What ba05 writes into ~/a4-probe.txt and ba04 looks for in the chats'
# output (A1 fix 2): text found nowhere else, not in the file's name (the
# chat's echoed command and its "cat: .../a4-probe.txt: Permission denied"
# hold the name; r-20261205-0453 ba04), so finding it means the contents.
A4_PROBE_TEXT="ba05 probe contents 7d41c9e2"

# A4 (home projects with access lists) is in this build when `derm init` takes
# --account. I: the flag name as acctA4_research.md BA-1 writes it ("flags as built").
need_a4() {
	local h
	h="$(as_person "$DERM" init --help 2>&1)" && grep -q -- '--account' <<<"$h" ||
		needs "acct-A4: derm init takes no --account in this build"
}
