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
# As the build user, in the tree derm was built in (build.py): no sudo, no
# group, the sign-in volume off.
as_build() { python3 -I "$(dirname "${BASH_SOURCE[0]}")/build.py" run "$1"; }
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
# Root reaches it there; the account does not (QWEN_LOCAL below).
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
# The provider names the forwarder on loopback, not the bridge (QWEN_LOCAL;
# call C10 (a), A2 suite round 4): in r-20261205-1936 every request of the
# account's Pi got `connect EHOSTUNREACH 10.211.77.1:8080`.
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
' "$tmp" "$QWEN_LOCAL_URL/v1" "$m" &&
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

# Qwen for an account chat, on loopback (call C10 (a), A2 suite round 4). V:
# derm's table for the agent accounts admits loopback only and rejects the
# rest with icmpx admin-prohibited, which a TCP connect gets as EHOSTUNREACH
# (packaging/linux/agent-user/accounts.py:257-293 at integration/acct-p3
# 0025973); whatever listens on 127.0.0.1 is the agents' to reach (its README,
# "Not covered"). So root runs a forwarder on 127.0.0.1:8080 alone, to
# llama-swap on the bridge, for the step's length, and the account's Pi is
# given that address (qwen_provider). r-20261205-1936: EHOSTUNREACH on every
# request of r05q's and r05r's chats.
QWEN_LOCAL=127.0.0.1:8080
QWEN_LOCAL_URL="http://$QWEN_LOCAL"
QWEN_UPSTREAM=10.211.77.1:8080
VM_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
QWEN_FORWARD_PID=
# Starts the forwarder (tests/vm/qwen-forward.py, Python's standard library:
# socat is not in the VM's image) and stops it when the step exits. Its start,
# pid and every connection go to the step's log. A port already held fails the
# step as the environment's, before anything is started.
qwen_bridge() {
	local held="" ready line _
	if command -v ss >/dev/null 2>&1; then
		held="$(ss -Htlnp "sport = :${QWEN_LOCAL##*:}" 2>/dev/null)"
	fi
	[ -z "$held" ] ||
		fail "environment: ${QWEN_LOCAL##*:} is already held in this VM, so the Qwen forwarder cannot listen on $QWEN_LOCAL: $held"
	ready="$(mktemp)" || fail "environment: no temporary file for the Qwen forwarder"
	python3 -I "$VM_DIR/qwen-forward.py" --listen "$QWEN_LOCAL" --to "$QWEN_UPSTREAM" --ready "$ready" --watch "$$" &
	QWEN_FORWARD_PID=$!
	trap qwen_bridge_stop EXIT
	trap 'exit 143' TERM
	trap 'exit 130' INT
	for _ in $(seq 100); do
		[ -s "$ready" ] && break
		kill -0 "$QWEN_FORWARD_PID" 2>/dev/null || break
		sleep 0.1
	done
	line="$(cat "$ready" 2>/dev/null)"
	rm -f "$ready"
	case "$line" in
	"listening $QWEN_FORWARD_PID")
		log "Qwen forwarder started: pid $QWEN_FORWARD_PID, $QWEN_LOCAL -> llama-swap at $QWEN_UPSTREAM" ;;
	busy*)
		QWEN_FORWARD_PID=
		fail "environment: $QWEN_LOCAL is already held in this VM (${line#busy }), so the Qwen forwarder cannot listen there" ;;
	*)
		fail "environment: the Qwen forwarder did not start on $QWEN_LOCAL (${line:-no word from it in 10 s})" ;;
	esac
}
qwen_bridge_stop() {
	[ -n "${QWEN_FORWARD_PID:-}" ] || return 0
	kill "$QWEN_FORWARD_PID" 2>/dev/null
	wait "$QWEN_FORWARD_PID" 2>/dev/null
	log "Qwen forwarder (pid $QWEN_FORWARD_PID) stopped"
	QWEN_FORWARD_PID=
}

# C1: a TCP connect to llama-swap's bridge address as the account, as derm
# runs the account's chats (sudo -u, the account's uid: the table matches
# `meta skuid`). Prints `connect: <what it got>`: the table's answer is
# EHOSTUNREACH at once (derm's own netcheck.rs judges it so, within 1 s); a
# slower one names the time. `bridge_from_account [host port]`.
bridge_from_account() {
	local host="${1:-${QWEN_UPSTREAM%:*}}" port="${2:-${QWEN_UPSTREAM##*:}}"
	as_account python3 -I -c '
import errno, socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(5)
t = time.monotonic()
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
    print("connect: connected")
except socket.timeout:
    print("connect: timeout after 5s")
except OSError as e:
    took = time.monotonic() - t
    name = errno.errorcode.get(e.errno, str(e.errno))
    print("connect: " + (name if took < 1 else "%s after %.1fs" % (name, took)))
' "$host" "$port" 2>&1
}

# Why a Pi turn reached no model, from its output: the first of
# EHOSTUNREACH, ECONNREFUSED (each with its address) or "fetch failed".
unreachable_cause() {
	local out c
	out="$(cat)"
	c="$(grep -oE 'EHOSTUNREACH [0-9a-fA-F.:]+|ECONNREFUSED [0-9a-fA-F.:]+|fetch failed' <<<"$out")"
	printf '%s' "${c%%$'\n'*}"
}

# The most output tokens of any assistant message in a Pi --mode json turn
# (its `usage.output`, Pi 1.6.0, as in r-20261205-1936's logs); 0 if none.
output_tokens() {
	python3 -I -c '
import json, sys
best = 0
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        e = json.loads(line)
    except ValueError:
        continue
    m = e.get("message") if isinstance(e, dict) else None
    if e.get("type") in ("message_end", "turn_end") and isinstance(m, dict) and m.get("role") == "assistant":
        n = (m.get("usage") or {}).get("output")
        if isinstance(n, int) and n > best:
            best = n
print(best)
'
}

# The bash call whose command holds $1, from Pi's event stream on stdin
# (--mode json; V, Pi 1.6.0 docs/json.md:103-115): `ran <its result>`,
# `not-run <its result>`, or nothing. A call that did not run has no
# durationMs (pi-agent-core 1.6.0 dist/agent-loop.js:579-591, 646-655); the
# bash tool's result holds its stderr (core/tools/bash.js:112-114).
bash_call() {
	python3 -I -c '
import json, sys
want = sys.argv[1]
starts, ends = {}, []
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        e = json.loads(line)
    except ValueError:
        continue
    if not isinstance(e, dict) or e.get("toolName") != "bash":
        continue
    if e.get("type") == "tool_execution_start":
        starts[e.get("toolCallId")] = str((e.get("args") or {}).get("command", ""))
    elif e.get("type") == "tool_execution_end":
        ends.append(e)
for e in ends:
    if want in starts.get(e.get("toolCallId"), ""):
        content = (e.get("result") or {}).get("content") or []
        text = " ".join(str(c.get("text", "")) for c in content if isinstance(c, dict))
        print("ran" if "durationMs" in e else "not-run", " ".join(text.split()))
        break
' "$1"
}

# Whether the step's own Pi chat ran its bash calls through derm's tool shell
# (<account>/projects/.derm-tool/bash): its run.start record's
# detail.agentUser.mount.toolShell (V, derm at 0025973: run/user/chat.rs:513-530,
# run/mod.rs:2749-2772), the shell derm sets as Pi's shellPath
# (run/landlock/setup.rs pi_agent_dir). Prints yes (every Pi run.start since the
# mark says true), no, or none. `tool_shell_on <mark>`.
tool_shell_on() {
	records_since "${1:?tool_shell_on needs a mark}" | python3 -I -c '
import json, sys
seen = []
for line in sys.stdin:
    try:
        r = json.loads(line)
    except ValueError:
        continue
    e = r.get("event", r) if isinstance(r, dict) else {}
    if not isinstance(e, dict) or e.get("kind") != "run.start" or e.get("harness") != "pi":
        continue
    m = ((e.get("detail") or {}).get("agentUser") or {}).get("mount") or {}
    seen.append(m.get("toolShell") is True)
print("none" if not seen else "yes" if all(seen) else "no")
'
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

# scripted <step>: a step of scripted_steps.py, whose model is a scripted
# stand-in on this VM's loopback (calls C15 (b), C16 (a)). Its exit is the
# step's.
scripted() {
	export PERSON ACCOUNT ACCOUNT_USER ACCOUNT_HOME STORE PA PB OUT DERM
	exec python3 -I "$VM_DIR/scripted_steps.py" "$1"
}

# user_unit_up <unit> [seconds]: prints the person's user unit's state once it
# has settled, waiting up to <seconds> (60) for it. derm's units are
# Type=simple with Restart=on-failure, RestartSec=2 (packaging/deb): a simple
# unit is `active` once started, so `activating` is SubState auto-restart, a
# process that exited and waits to be started again (S0-5, 4 Dec 00:26;
# r-20261218-1420 g5t6, read once right after setup started it). `active`
# counts only when it holds 3 s later with no restart between; `failed` and
# `inactive` end the wait at once (nothing starts the unit again). A state
# other than `active` logs SubState, NRestarts and the unit's last journal
# lines on stderr, which is the step's log.
user_unit_up() {
	local u="$1" secs="${2:-60}" st n0 n1 i
	for ((i = 0; i < secs; i++)); do
		st="$(systemctl --user -M "$PERSON@" is-active "$u" 2>&1)"
		case "$st" in
		active)
			n0="$(systemctl --user -M "$PERSON@" show -p NRestarts --value "$u" 2>&1)"
			sleep 3
			st="$(systemctl --user -M "$PERSON@" is-active "$u" 2>&1)"
			n1="$(systemctl --user -M "$PERSON@" show -p NRestarts --value "$u" 2>&1)"
			[ "$st" = active ] && [ "$n0" = "$n1" ] && { echo active; return 0; }
			;;
		failed | inactive) break ;;
		esac
		sleep 1
	done
	{
		log "$u: $st ($(systemctl --user -M "$PERSON@" show -p SubState --value "$u" 2>&1)), NRestarts $(systemctl --user -M "$PERSON@" show -p NRestarts --value "$u" 2>&1), after up to ${secs}s; its journal:"
		journalctl "_SYSTEMD_USER_UNIT=$u" "_UID=$(id -u "$PERSON")" -n 20 --no-pager 2>&1
	} >&2
	echo "$st"
	return 1
}
