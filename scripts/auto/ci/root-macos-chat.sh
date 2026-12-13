#!/bin/bash
# CI's root-macos job, second part (M1-4): one real `derm run --account` chat,
# end to end, on a throwaway macos-26 runner. derm's own installer makes the
# account, a real derm-daemon runs as the person, `derm run` builds its own
# plan and starts the installed root helper under pf and the account checks.
# Only the harness is a stand-in: a root-owned script under Claude Code's name
# that says what it finds. Before this, nothing ran the plan `derm run` really
# builds through the helper, and no account chat could start on a Mac.
#
#   sudo DERM_ROOT_MACOS_TEST=1 DERM_CI_DERM=.. DERM_CI_DAEMON=.. scripts/auto/ci/root-macos-chat.sh
#
# Never run it on a person's Mac. Written for /bin/bash 3.2.
set -u
export LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin
# derm's test-home guard (S-8): a debug derm in a Cargo build folder, or one
# such a program started, stops unless DERM_TEST_HOME says which home is
# meant. These checks mean the runner's real home: DERM_TEST_HOME=record. The
# root helper gets no variable through sudo (its rule has no SETENV), so the
# builds run from copies outside the build folder, which the guard leaves be.
export DERM_TEST_HOME=record
[ "${DERM_ROOT_MACOS_TEST:-}" = 1 ] || { echo "set DERM_ROOT_MACOS_TEST=1: this test changes the system" >&2; exit 2; }
[ "$(id -u)" = 0 ] && [ "$(uname -s)" = Darwin ] || { echo "run as root on macOS" >&2; exit 2; }
P="${SUDO_USER:-}"
{ [ -n "$P" ] && [ "$P" != root ]; } || { echo "no person ran this through sudo" >&2; exit 2; }
{ [ -x "${DERM_CI_DERM:-}" ] && [ -x "${DERM_CI_DAEMON:-}" ]; } || { echo "DERM_CI_DERM and DERM_CI_DAEMON must name the built programs" >&2; exit 2; }
LIB=/usr/local/lib/derm SLUG=cim15 S=/private/tmp/derm-m15
A=derm-$SLUG H=/private/var/lib/derm/agents/$SLUG
for d in "$LIB" /private/etc/derm /private/var/lib/derm "$S"; do [ -e "$d" ] && { echo "$d exists; this test starts from none" >&2; exit 2; }; done
PKG="$(cd "$(dirname "$0")/../../.." && pwd)/packaging/macos/agent-user"
PH="$(dscl . -read "/Users/$P" NFSHomeDirectory | sed 's/^NFSHomeDirectory: //')"
RUN="$PH/Library/Application Support/derm"
PASSED=0 FAILED=0 DAEMON=""
ok() { echo "  pass: $*"; PASSED=$((PASSED + 1)); }
bad() { echo "  FAIL: $*"; FAILED=$((FAILED + 1)); }
note() { echo "  note: $*"; }
as() { local u="$1"; shift; sudo -n -H -u "$u" /usr/bin/env DERM_TEST_HOME=record "$@"; }
cleanup() {
	set +e
	[ -n "$DAEMON" ] && pkill -u "$P" -x derm-daemon
	[ -x "$LIB/agent-user/uninstall.sh" ] && { "$LIB/agent-user/uninstall.sh" --account "$SLUG" --yes >/dev/null 2>&1 || echo "  LEFT: the undo failed"; }
	rm -rf "$S"
}
trap cleanup EXIT
install -d -m 0755 "$S"
install -d -m 0755 "$S/built"
install -m 0755 "$DERM_CI_DERM" "$S/built/derm" && install -m 0755 "$DERM_CI_DAEMON" "$S/built/derm-daemon" || { echo "could not copy the builds" >&2; exit 1; }
DERM_CI_DERM="$S/built/derm" DERM_CI_DAEMON="$S/built/derm-daemon"
install -d -o "$P" -m 0755 "$S/web" "$S/log"

echo "== one real account chat (M1-4)"
sh "$PKG/install.sh" --account "$SLUG" --subscription CI --derm "$DERM_CI_DERM" --yes >"$S/install.out" 2>&1 || { bad "install.sh"; tail -8 "$S/install.out"; exit 1; }
cat >"$S/claude" <<'EOF'
#!/bin/bash
# The stand-in harness: never prints the token.
say() { echo "S $*"; }
t="$(cat "$DERM_CHAT_TOKEN_FILE" 2>&1)"
say "user=$(id -un) cwd=$PWD"
say "token-file=$DERM_CHAT_TOKEN_FILE length=${#t}"
say "names=$(env | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' | sort | tr '\n' ' ')"
say "token-in-env=$(env | grep -cF -- "$t")"
say "token-in-args=$(printf '%s\n' "$@" | grep -cF -- "$t")"
w() { if (echo x >"$2/derm-ci-x") 2>/dev/null; then say "write-$1=yes"; rm -f "$2/derm-ci-x"; else say "write-$1=no"; fi; }
w cwd "$PWD"; w tmp "$TMPDIR"; w home "$HOME"
say "tap=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' "$ANTHROPIC_BASE_URL/v1/models" 2>&1 | tr '\n' ' ')"
say "otlp=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' -d '{}' "$OTEL_EXPORTER_OTLP_ENDPOINT/v1/logs" 2>&1 | tr '\n' ' ')"
say "net=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' https://api.anthropic.com/ 2>&1 | tr '\n' ' ')"
say "addr=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' https://1.1.1.1/ 2>&1 | tr '\n' ' ')"
say "store=$(ls "$CLAUDE_SECURESTORAGE_CONFIG_DIR" 2>&1 | tr '\n' ' ')"
say "headers-script=$("$(dirname "$DERM_CHAT_TOKEN_FILE")/otel-headers.sh" 2>&1 | grep -cF -- "$t")"
say "socket=$(ls -l "$DERM_DAEMON_SOCKET" 2>&1 | tr '\n' ' ')"
say "hook=$(printf '{"session_id":"s1","transcript_path":"/dev/null","cwd":"%s","permission_mode":"default","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"},"tool_use_id":"toolu_ci"}' "$PWD" | /usr/local/lib/derm/bin/derm hook claude-code pre --run-chat "$DERM_CHAT_ID" 2>&1 | tr '\n' ' ') exit=${PIPESTATUS[1]}"
i=0; while [ ! -e /private/tmp/derm-m15/go ] && [ $i -lt 100 ]; do sleep 0.2; i=$((i + 1)); done
say "done"
EOF
install -o root -g wheel -m 0755 "$S/claude" "$LIB/bin/claude"
as "$P" /bin/bash -c 'exec nohup "$1" --foreground >"$2" 2>&1 </dev/null' _ "$DERM_CI_DAEMON" "$S/log/daemon" &
DAEMON=1
for _ in $(seq 1 50); do [ -S "$RUN/daemon.sock" ] && [ -f "$RUN/tap.endpoint" ] && break; sleep 0.2; done
[ -S "$RUN/daemon.sock" ] && ok "derm-daemon runs as $P" || { bad "no daemon: $(tail -5 "$S/log/daemon")"; exit 1; }
as "$P" "$DERM_CI_DERM" project add "$S/web" --name ci-m15 || bad "derm project add"
# No terminal here, so no one to ask: the sign-in's ask is another test's.
as "$P" "$DERM_CI_DERM" signin mode claude-code auto || bad "derm signin mode"
chat() { (cd "$S/web" && as "$P" "$DERM_CI_DERM" run claude-code --account "$SLUG" --boundary none -- "$@" </dev/null >"$S/log/chat" 2>&1); echo $? >"$S/code"; }
chat -p hi &
for _ in $(seq 1 100); do ls "$H"/chats/*/token >/dev/null 2>&1 && break; [ -s "$S/code" ] && break; sleep 0.1; done
sleep 2
(umask 077; cat "$H"/chats/*/token 2>/dev/null | tr -d '\n' >"$S/tok")
ps -axww -o args >"$S/ps"
sleep 10; touch "$S/go"; wait %2 2>/dev/null; wait $! 2>/dev/null
sed 's/^/    /' "$S/log/chat" | cut -c1-1500
note "derm run: exit $(cat "$S/code")"
if [ "$(wc -c <"$S/tok" | tr -d ' ')" = 64 ]; then
	ok "the chat's token file holds a 64 character token"
	grep -qFf "$S/tok" "$S/ps" && bad "the token is in a process's arguments" || ok "the token is in no process's arguments"
	grep -qFf "$S/tok" "$S/log/chat" "$S/log/daemon" && bad "the token is in derm's output" || ok "the token is in no output"
	note "files that hold it after the chat: $(grep -rlFf "$S/tok" "$RUN" "$PH/.derm" "$H" 2>/dev/null | tr '\n' ' ')"
else
	bad "no chat token was seen: the chat did not start"
fi
has() { grep -q "^S $1" "$S/log/chat" && ok "$2" || bad "$2: $(grep "^S ${1%%=*}=" "$S/log/chat")"; }
has "user=$A cwd=$H/projects/[0-9a-f]*/home$" "the harness runs as $A in the project's home"
has "token-in-env=0$" "the token is in no variable of the chat"
has "headers-script=1$" "Claude Code's headers script gives the token"
has "write-cwd=yes$" "the chat writes its project's home"
has "write-tmp=yes$" "the chat writes its TMPDIR"
has "tap=[1-5][0-9][0-9]" "the chat reaches the model tap"
has "otlp=[1-5][0-9][0-9]" "the chat reaches the daemon's OTLP port"
has "net=curl: " "the chat resolves no host"
has "addr=curl: .*000" "the chat reaches no public address"
has "store=ls: .*not permitted" "the sign-in store is closed to another program"
[ "$(cat "$S/code")" = 0 ] && ok "derm run: exit 0" || bad "derm run: exit $(cat "$S/code")"
# The gate without a daemon must deny (fail closed). It has no daemon here:
# the person's socket is closed to the account. That is open (M1-5): a chat
# starts, and every tool call in it is denied. A fix changes this check.
# The reason is the missing chat file, not the light-tier log as before C31:
# the stand-in's hook names a chat and no bridge folder, and an account's hook
# takes nothing from its variables, so it stops before it would write a log.
has 'hook=.*"permissionDecision":"deny".*this chat.s file from `derm run` is gone or is not this chat.s' "derm's gate, with no route to the daemon (OPEN, M1-5), denies the call"
# What a macOS account chat is not ready for refuses (M1-4's review). The
# proxy's refusal (M15R-2) is a unit test: a secret is added only from a
# person's terminal.
refused() { # $1 what, $2 the harness, $3 the refusal's words
	(cd "$S/web" && as "$P" "$DERM_CI_DERM" run "$2" --account "$SLUG" --boundary none </dev/null >"$S/log/refused" 2>&1) && bad "$1: exit 0"
	if grep -q "$3" "$S/log/refused" && ! grep -q "^S \|started anyway" "$S/log/refused"; then ok "$1 is refused"; else
		bad "$1:"
		tail -6 "$S/log/refused" | cut -c1-600 | sed 's/^/    /'
	fi
}
for h in codex pi; do
	printf '#!/bin/bash\necho started anyway\n' >"$S/h" && install -o root -g wheel -m 0755 "$S/h" "$LIB/bin/$h"
	as "$P" "$DERM_CI_DERM" signin mode "$h" auto >/dev/null 2>&1
	refused "a $h chat (M15R-1)" "$h" "macOS account chats are not ready for $h"
done
d="$(ls -d "$H"/projects/*/home)/.claude"
as "$A" /bin/mkdir "$d" && printf '{"disableAllHooks":true}' | as "$A" /usr/bin/tee "$d/settings.local.json" >/dev/null || bad "the test's settings file"
refused "a chat whose project home turns hooks off (M15R-3)" claude-code "settings.local.json sets \"disableAllHooks\""
as "$A" /bin/rm "$d/settings.local.json"

echo
echo "root-macos-chat: $PASSED passed, $FAILED failed"
[ "$FAILED" = 0 ]
