#!/bin/bash
# mac-tests.sh <commit> [<bundle> <sha256 of the bundle>]
#
# derm's own tests at one fixed commit, on the owner's own Mac. The owner starts it; nothing starts it by itself.
# Everything of derm's that runs, runs inside a macOS sandbox (the profile below), which the system enforces:
#   It can write only in /Users/Shared/derm-tests, which only you can open, and to terminals, your other windows too.
#   In your home folder it can read the Rust toolchain and no other file. It can learn that a file changed there, and the
#   size and date of one whose name it knows (not in the folders of derm, your agents, keys and keychains that the profile names).
#   It can read preferences, through the system's service for them.
#   Outside your home folder it can read what you can.
#   It cannot reach the keychain, open an app, stop a program that it did not start, become root, or connect to another computer.
#   It can look up names, and connect to ports of this Mac, as derm's tests do.
# Outside the sandbox run git and cargo, to load; gh with your sign-in, for a bundle; and a program of three lines that asks for one service.
# At the end that folder is gone, also after an error or Ctrl-C. The last line says PASS or FAIL.
# For bash 3.2. It reads nothing from the terminal.
set -u
export LC_ALL=C      # the same order, letters and numbers in every Terminal, whatever its language
COMMIT=${1:-}; BUNDLE=${2:-}; SUM=${3:-}
REPO=https://github.com/aetiusgular/derm; PRIVATE=repos/aetiusgular/derm-vm-results/contents/bundles
NEED=8; RUST=1.97.0; LIMIT=${LIMIT:-3600}      # GB free, derm's toolchain, seconds in all
ME=$$; D=; group=; LAST="FAIL: it was stopped before the end"
say() { echo "== $*"; }
out() { LAST="FAIL: $*"; exit 1; }

# Programs of this run that are still there: built in the folder, or at work in it with nobody waiting for them.
ours() { lsof -w -nP -a -u "$(id -u)" -d txt,cwd -F pRfn 2>/dev/null | awk -v d="$D/" -v me=$ME '
  /^p/ { p = substr($0, 2) } /^R/ { r = substr($0, 2) } /^f/ { f = substr($0, 2) }
  /^n/ && index(substr($0, 2) "/", d) == 1 && (f == "txt" || r == 1) && p != me { print p }' | sort -u; }
stop_all() {
  [ -z "$group" ] || { kill -TERM -- "-$group" 2>/dev/null; sleep 1; kill -KILL -- "-$group" 2>/dev/null; }
  for i in 1 2 3 4 5; do p=$(ours); [ -n "$p" ] || break; kill -KILL $p 2>/dev/null; sleep 1; done; }
end() {
  rc=$?; trap '' INT TERM HUP
  if [ -n "$D" ]; then
    cd /; stop_all; chmod -R u+w "$D" 2>/dev/null; rm -rf "$D"
    [ ! -e "$D" ] || { rc=1; LAST="FAIL: $D could not be removed, delete it by hand. Before that: $LAST"; }
  fi
  echo; echo "$LAST"; exit $rc; }
trap end EXIT; trap 'exit 130' INT TERM HUP

# The system's own tools only: others by the same names (Homebrew's) take other options.
gh=$(command -v gh); PATH=/usr/bin:/bin:/usr/sbin:/sbin
[ "$(uname)" = Darwin ] || out "this is no Mac"
[ "$(id -u)" != 0 ] || out "started as root: start it as yourself"
echo "$COMMIT" | grep -Eq '^[0-9a-f]{40}$' || out "the commit has to be 40 letters and digits"
[ -z "$BUNDLE" ] || echo "$BUNDLE $SUM" | grep -Eq '^[A-Za-z0-9._-]+ [0-9a-f]{64}$' || out "the bundle needs its name and its sha256"
[ "${HOME:-}" = "$(perl -e 'print +(getpwuid($<))[7]')" ] || out "HOME is not your home folder"
H=$(cd "$HOME" && pwd -P) && echo "$H" | grep -Eq '^/[A-Za-z0-9._/-]+$' || out "the name of your home folder has a sign in it that this script does not take"

# Tests that cannot keep to the rules of this script. They are left out, and named at the end.
LEFT_OUT=$(sed -n 's/^#skip //p' "$0"); NAMED=$(sed -n 's/^#why /  /p; s/^#skip /     /p' "$0")
case $0 in mac-tests.sh|*/mac-tests.sh) ;; *) LEFT_OUT= ;; esac
[ -n "$LEFT_OUT" ] || out "start it from its file, with the name mac-tests.sh"

free() { df -g /Users/Shared | awk 'NR == 2 { print $4 }'; }
[ "$(free)" -ge $NEED ] || out "$(free) GB are free, $NEED are needed. Nothing was started"

# derm and cargo take settings from the folders above, where another user of this Mac can put some.
above() { for d in /Users/Shared /Users; do
  for n in .cargo .git .derm .config .mcp.json .agents .claude .codex .pi .gemini .cursor .copilot .qwen .factory .openclaude .omp .crush .crush.json .crushrc .vibe .commandcode .kimi .kiro .augment .grok .hermes .goose .opencode; do
    [ ! -e "$d/$n" ] && [ ! -L "$d/$n" ] || out "$d/$n is there, and the tests would take settings from it"; done; done; }
above

# One at a time. A folder without this script's mark is somebody else's and stays.
# Not in the home folder: derm looks for agents' settings in every folder above a project, and would meet yours.
F=/Users/Shared/derm-tests
if [ -e "$F" ] || [ -L "$F" ]; then
  [ -d "$F" ] && [ ! -L "$F" ] && [ -O "$F" ] && [ -f "$F/.derm-mac-tests" ] || out "$F is there and is not from this script"
  old=$(cat "$F/.derm-mac-tests"); case $old in ''|*[!0-9]*) old=0 ;; esac
  if [ "$old" -gt 1 ] && ps -p "$old" -o command= 2>/dev/null | grep -q 'mac-tests\.sh'; then out "another run is going on (process $old)"; fi
  D=$F; stop_all; chmod -R u+w "$F" 2>/dev/null; rm -rf "$F" || out "what an earlier run left in $F cannot be removed"
  D=
fi
mkdir -m 700 "$F" || out "$F cannot be made"
D=$F; echo $ME > "$D/.derm-mac-tests"

cargo=$(ls -d "$H/.rustup/toolchains/$RUST"-*-apple-darwin/bin/cargo 2>/dev/null | head -1)
[ -x "$cargo" ] || out "Rust $RUST is not in $H/.rustup/toolchains. T1 of a release brings it"
bin=$(cd "${cargo%/cargo}" && pwd -P) || out "Rust $RUST cannot be read"

# The last rule that fits counts. Of the system's services only those named are open: none of them holds the keychain.
cat > "$D/profile" <<P
(version 1)
(allow default)
(deny file-write*)
(allow file-write* (subpath "$D"))
(allow file-write* (regex #"^/dev/(null|zero|random|urandom|tty|ptmx|ttys[0-9]+|dtracehelper|fd/[0-9]+)\$"))
(deny file-write* (literal "$D/profile") (literal "$D/.derm-mac-tests"))
(deny file-read-data (subpath "$H"))
(allow file-read-data (subpath "${bin%/bin}"))
(deny file-read* (subpath "$H/.derm") (subpath "$H/Library/Keychains") (subpath "$H/.claude") (literal "$H/.claude.json") (subpath "$H/.cargo")
  (subpath "$H/.codex") (subpath "$H/.pi") (subpath "$H/.config") (subpath "$H/.ssh") (subpath "$H/.aws") (literal "$H/.netrc"))
(deny user-preference-write)
(deny mach-lookup)
(allow mach-lookup (global-name "com.apple.system.logger") (global-name "com.apple.logd") (global-name "com.apple.system.notification_center")
  (global-name "com.apple.system.opendirectoryd.libinfo") (global-name "com.apple.system.opendirectoryd.membership") (global-name "com.apple.bsd.dirhelper")
  (global-name "com.apple.cfprefsd.daemon") (global-name "com.apple.cfprefsd.agent") (global-name "com.apple.lsd.mapdb") (global-name "com.apple.FSEvents")
  (global-name "com.apple.SystemConfiguration.configd") (global-name "com.apple.dnssd.service") (global-name "com.apple.PowerManagement.control"))
(deny job-creation)
(deny lsopen)
(deny appleevent-send)
(deny signal)
(allow signal (target same-sandbox))
(deny process-exec (literal "/usr/bin/sudo") (literal "/usr/bin/su") (literal "/usr/bin/security") (literal "/usr/bin/osascript") (literal "/usr/bin/open")
  (literal "/bin/launchctl") (literal "/usr/bin/dscl") (literal "/usr/sbin/sysadminctl") (literal "/usr/bin/defaults") (literal "/usr/bin/tccutil"))
(deny network-outbound)
(allow network-outbound (remote ip "localhost:*"))
(allow network-outbound (remote unix-socket (subpath "$D")))
(allow network-outbound (literal "/private/var/run/mDNSResponder"))
P
mkdir "$D/t" "$D/s" "$D/home" "$D/cargo"

# Runs a command in a process group of its own, and looks at the disk and at the clock meanwhile.
# It gets these variables and no others: text is UTF-8 as in your Terminal, and the order of names is fixed (LC_COLLATE). CI is not among them: with it, derm's tests try a wrong password for your account.
start=$(date +%s)
watched() { # <log> <command...>
  log=$1; shift
  perl -e 'setpgrp(0, 0); exec @ARGV or exit 127' /usr/bin/env -i PATH="$bin:$PATH" HOME="$D/home" TMPDIR="$D/t/" DERM_TEST_TMP="$D/s" CARGO_HOME="$D/cargo" USER="$(id -un)" LOGNAME="$(id -un)" \
    LANG=en_US.UTF-8 LC_COLLATE=C GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 CARGO_TERM_COLOR=never CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
    "$@" > "$log" 2>&1 < /dev/null & group=$!
  why=
  while kill -0 $group 2>/dev/null; do
    sleep 1
    [ "$(free)" -ge $NEED ] || { why="less than $NEED GB were free"; break; }
    [ $(($(date +%s) - start)) -lt $LIMIT ] || { why="it took longer than $((LIMIT / 60)) minutes"; break; }
  done
  [ -z "$why" ] || out "$why, so it was stopped"
  wait $group; r=$?; stop_all; group=; return $r; }
inside() { log=$1; shift; watched "$log" /usr/bin/sandbox-exec -f "$D/profile" "$@"; }
# Outside the sandbox: git and cargo, to load. No hook, no sign-in helper, and no setting of derm's.
load() { watched "$D/load.log" "$@" || { tail -5 "$D/load.log"; return 1; }; }
git_() { load git -c credential.helper= -c core.hooksPath=/dev/null "$@"; }

say "derm $COMMIT, macOS $(sw_vers -productVersion), $(uname -m), $(free) GB free"
say "1 of 4: the code"
if [ -n "$BUNDLE" ]; then
  if [ -n "${LOCAL_BUNDLE:-}" ]; then cp "$LOCAL_BUNDLE" "$D/b.bundle"; else "$gh" api -H Accept:application/vnd.github.raw "$PRIVATE/$BUNDLE" > "$D/b.bundle" || out "GitHub did not give the bundle"; fi
  echo "$SUM  $D/b.bundle" | shasum -a 256 -c - >/dev/null 2>&1 || out "the bundle is not the reviewed one"
fi
git_ clone -q --no-checkout "$REPO" "$D/src" || out "GitHub did not give derm's public code"
[ -z "$BUNDLE" ] || git_ -C "$D/src" fetch -q "$D/b.bundle" 'refs/*:refs/mac-tests/*' || out "the bundle does not fit the public code"
git_ -C "$D/src" -c advice.detachedHead=false checkout -q "$COMMIT" && git_ -C "$D/src" rev-parse HEAD && [ "$(cat "$D/load.log")" = "$COMMIT" ] || out "the commit is not in it"

say "2 of 4: the packages, by derm's lock files"
cd /    # cargo takes settings from the folder it is started in, so derm's own count only inside the sandbox
for m in Cargo.toml macos/activity-collector/Cargo.toml macos/computer-use-helper/Cargo.toml; do
  load "$cargo" fetch -q --locked --manifest-path "$D/src/$m" || out "the packages of $m could not be loaded"; done
cd "$D/src" || out "no code"
[ -f crates/derm-cli/tests/support/tmp.rs ] || out "the tests of this commit still write in /tmp, which this script does not allow: it needs a later one"

say "3 of 4: is the sandbox closed? (control)"
probe() { inside "$D/probe.log" "$@"; }
probe /usr/bin/touch "$D/t/x" || out "the sandbox does not start, or cannot write in its own folder: $(tail -1 "$D/probe.log")"
probe "$cargo" --version || out "cargo does not start in the sandbox: $(tail -1 "$D/probe.log")"
mark="$H/.derm-mac-tests-probe-$ME"; [ ! -e "$mark" ] || out "$mark is there"
if probe /usr/bin/touch "$mark" || [ -e "$mark" ]; then rm -f "$mark"; out "the sandbox lets a program write in the home folder"; fi
! probe /bin/ls "$H" || out "the sandbox lets a program look into the home folder"
! probe /bin/ls "$H/Library/Keychains" || out "the sandbox lets a program look into the keychain folder"
! probe /bin/kill -0 $ME || out "the sandbox lets a program signal another one"
for tool in /usr/bin/sudo /usr/bin/security /usr/bin/open /bin/launchctl; do    # the sandbox has to be what refuses, not the program
  ! probe $tool -n help && grep -q '^sandbox-exec: .*Operation not permitted' "$D/probe.log" || out "the sandbox does not keep $tool from starting: $(tail -1 "$D/probe.log")"; done
web="/usr/bin/curl -sS -m 20 -o /dev/null https://github.com"
watched "$D/probe.log" $web || out "GitHub does not answer outside the sandbox either, so that control would show nothing"
! probe $web || out "the sandbox lets a program reach another computer"
# Is the keychain's service closed? A program asks for it by name: there outside, refused inside, where another service is open.
cat > "$D/t/has.c" <<'C'
#include <mach/mach.h>
#include <servers/bootstrap.h>
int main(int n, char **a) { mach_port_t p; return n == 2 && bootstrap_look_up(bootstrap_port, a[1], &p) == KERN_SUCCESS ? 0 : 3; }
C
probe /usr/bin/cc -w -o "$D/t/has" "$D/t/has.c" || out "the control program cannot be built: $(tail -1 "$D/probe.log")"
watched "$D/probe.log" "$D/t/has" com.apple.SecurityServer || out "the keychain's service is not found outside the sandbox either, so that control would show nothing"
probe "$D/t/has" com.apple.system.logger || out "the sandbox closes a service that has to be open"
probe "$D/t/has" com.apple.SecurityServer; [ $? = 3 ] || out "the sandbox lets a program reach the keychain's service"

say "4 of 4: the tests, about 10 to 20 minutes the first time (a guess)"
skips=(); n=0; for t in $LEFT_OUT; do skips=(${skips[@]+"${skips[@]}"} --skip "$t"); n=$((n + 1)); done
bad=; total=0; away=0; ign=0; : > "$D/ignored"
count() { awk -v k="$1" '/^test result:/ { n += $k } END { print n + 0 }' "$L"; }
for m in Cargo.toml macos/activity-collector/Cargo.toml macos/computer-use-helper/Cargo.toml; do
  L="$D/test.log"; inside "$L" "$cargo" test --locked --offline --no-fail-fast --workspace --manifest-path "$m" -- --exact ${skips[@]+"${skips[@]}"}; r=$?
  p=$(count 4); f=$(count 6); total=$((total + p)); away=$((away + $(count 12))); ign=$((ign + $(count 8)))
  grep -oE 'test [^ ]+ .*\.\.\. ignored.*' "$L" | sed -E 's/^test (.*) \.\.\. ignored,? ?(.*)$/     \1: \2/' >> "$D/ignored"
  say "$m: $p passed, $f failed"
  if [ $r != 0 ] || [ "$f" != 0 ] || [ "$p" = 0 ]; then bad=1
    grep -E '^test .* FAILED$|^error' "$L" | sort -u | head -60; grep -A3 'panicked at' "$L" | cut -c1-300 | head -120; [ "$f" != 0 ] || tail -15 "$L" | cut -c1-300; fi
done
echo; say "left out on this Mac, $away tests, since"
echo "$NAMED"
echo "  derm marks them \"ignored\", $ign tests, each with its reason:"; LC_ALL=C sort "$D/ignored"
echo "  it needs Node and a download: the check of chat names under srt"
[ "$(wc -l < "$D/ignored")" -ge $ign ] || out "$ign tests are marked ignored, and not all of them could be named"
[ $away -le $n ] || out "$away tests were left out, and only $n are named"
[ -z "$bad" ] || out "$COMMIT on macOS $(sw_vers -productVersion), $total tests passed, the failed ones are named above"
above
LAST="PASS: $COMMIT on macOS $(sw_vers -productVersion), $total tests passed, 0 failed, $away left out and $ign marked ignored, named above"
exit 0
# The tests that are left out: why, and one line for each by its whole name (as they are in branch lane/test-tmp).
#why they start /bin/ps, which macOS does not start inside a sandbox
#skip contracts_acctb::b1_the_account_process_list_reads_every_process_by_its_three_uids
#skip run::end_to_end::both_process_readers_find_a_marked_process_and_lose_it_when_it_ends
#skip run::end_to_end::a_harness_that_does_not_start_leaves_nothing_running_or_behind
#skip gemini::a_chat_ends_where_a_project_switches_the_hooks_off_while_it_runs
#why it makes a link in /tmp, which derm itself looks at by that name
#skip gate::link_paths::tests::a_link_under_tmp_is_followed
#why they start a sandbox of their own, which macOS does not allow inside another one
#skip contracts_acctb::b1_two_chats_of_one_uid_under_derms_profile_cannot_read_each_others_credential_file_or_socket
#skip contracts_acctb::b1_a_chat_under_its_profile_writes_its_folders_and_nothing_else_in_the_account_home
#skip run::user::macos::launch::tests::macos_the_helpers_profile_lets_the_chat_stat_its_parents_and_reads_no_sibling
#skip run::user::macos::launch::tests::macos_under_the_helpers_profile_the_walk_finds_the_derm_run_above_it
#why they need sudo without a password
#skip contracts_acctb::b1_another_users_process_reads_alive_with_its_start_time_and_parent
#skip contracts_acctb::b1_a_run_whose_pid_is_another_users_is_alive_and_kept_across_a_restart
#why they need Node
#skip the_eval_runner_lists_the_e0_scenarios
#skip doctor::tests::the_installed_claude_code_gate_denies_a_denied_call
#why they pass without a test, since a wrong password would count as a failed sign-in of yours
#skip watch::live_tests::a_yes_for_a_chat_that_runs_as_you_asks_for_the_password
#skip daemon::approver::person::tests::mac_the_systems_pam_service_refuses_a_wrong_password
#skip a_yes_for_a_chat_that_runs_as_you_needs_the_persons_password
#why it passes without a test on every Mac, since it needs a Linux program
#skip a_terminal_ctrl_c_reaches_the_harness_once
