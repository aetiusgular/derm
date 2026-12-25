#!/bin/bash
# mac-tests.sh <commit> [<bundle> <sha256 of the bundle>]
#
# derm's own tests at one fixed commit, on the owner's own Mac. The owner starts it; nothing starts it by itself.
# Everything of derm's that runs, runs inside a macOS sandbox (the profile below), which the system enforces:
#   it can write only in ~/derm-mac-tests; in the home folder it can read only that folder and the Rust toolchain;
#   it cannot open the keychain, stop a program that it did not start, become root, or connect to another computer.
#   It can look up names, and connect to ports of this Mac, as derm's tests do.
# At the end ~/derm-mac-tests is gone, also after an error or Ctrl-C. The last line says PASS or FAIL.
# For bash 3.2. It reads nothing from the terminal.
set -u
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
    [ ! -e "$D" ] || echo "== $D could not be removed. It can be deleted by hand."
  fi
  echo; echo "$LAST"; exit $rc; }
trap end EXIT; trap 'exit 130' INT TERM HUP
export LC_ALL=C   # one order of names and one language of answers, whatever the Terminal says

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

free() { df -g "$H" | awk 'NR == 2 { print $4 }'; }
[ "$(free)" -ge $NEED ] || out "$(free) GB are free, $NEED are needed. Nothing was started"

# One at a time. A folder without this script's mark is somebody else's and stays.
F=$H/derm-mac-tests
if [ -e "$F" ] || [ -L "$F" ]; then
  [ -d "$F" ] && [ ! -L "$F" ] && [ -f "$F/.derm-mac-tests" ] || out "$F is there and is not from this script"
  old=$(cat "$F/.derm-mac-tests"); case $old in ''|*[!0-9]*) old=0 ;; esac
  if [ "$old" -gt 1 ] && ps -p "$old" -o command= 2>/dev/null | grep -q 'mac-tests\.sh'; then out "another run is going on (process $old)"; fi
  chmod -R u+w "$F" 2>/dev/null; rm -rf "$F" || out "what an earlier run left in $F cannot be removed"
fi
mkdir -m 700 "$F" || out "$F cannot be made"
D=$F; echo $ME > "$D/.derm-mac-tests"

cargo=$(ls -d "$H/.rustup/toolchains/$RUST"-*-apple-darwin/bin/cargo 2>/dev/null | head -1)
[ -x "$cargo" ] || out "Rust $RUST is not in $H/.rustup/toolchains. T1 of a release brings it"
bin=$(cd "${cargo%/cargo}" && pwd -P) || out "Rust $RUST cannot be read"

# The last rule that fits counts.
cat > "$D/profile" <<P
(version 1)
(allow default)
(deny file-write*)
(allow file-write* (subpath "$D"))
(allow file-write* (regex #"^/dev/(null|zero|random|urandom|tty|ptmx|ttys[0-9]+|dtracehelper|fd/[0-9]+)\$"))
(deny file-write* (literal "$D/profile") (literal "$D/.derm-mac-tests"))
(deny file-read-data (subpath "$H"))
(allow file-read-data (subpath "$D") (subpath "${bin%/bin}"))
(deny file-read* (subpath "$H/.derm") (subpath "$H/Library/Keychains") (subpath "$H/.claude") (literal "$H/.claude.json") (subpath "$H/.cargo")
  (subpath "$H/.codex") (subpath "$H/.pi") (subpath "$H/.config") (subpath "$H/.ssh") (subpath "$H/.aws") (literal "$H/.netrc"))
(deny user-preference-write)
(deny mach-lookup (global-name "com.apple.SecurityServer") (global-name "com.apple.securityd") (global-name "com.apple.securityd.xpc") (global-name "com.apple.secd")
  (global-name "com.apple.security.agent") (global-name "com.apple.security.authhost") (global-name "com.apple.coreservices.appleevents") (global-name "com.apple.pasteboard.1"))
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
mkdir "$D/t" "$D/home" "$D/cargo"

# Runs a command in a process group of its own, and looks at the disk and at the clock meanwhile.
# It gets these variables and no others. CI is not among them: with it, derm's tests try a wrong password for your account.
start=$(date +%s)
watched() { # <log> <command...>
  log=$1; shift
  perl -e 'setpgrp(0, 0); exec @ARGV or exit 127' /usr/bin/env -i PATH="$bin:$PATH" HOME="$D/home" TMPDIR="$D/t/" CARGO_HOME="$D/cargo" USER="$(id -un)" LOGNAME="$(id -un)" \
    LANG=en_US.UTF-8 GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 CARGO_TERM_COLOR=never CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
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
# Outside the sandbox: only git and cargo, to load. No hook, no sign-in helper, and no setting of derm's.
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

say "3 of 4: is the sandbox closed? (control)"
probe() { inside "$D/probe.log" "$@"; }
probe /usr/bin/touch "$D/t/x" || out "the sandbox does not start, or cannot write in its own folder: $(tail -1 "$D/probe.log")"
probe "$cargo" --version || out "cargo does not start in the sandbox: $(tail -1 "$D/probe.log")"
mark="$H/.derm-mac-tests-probe-$ME"; [ ! -e "$mark" ] || out "$mark is there"
if probe /usr/bin/touch "$mark" || [ -e "$mark" ]; then rm -f "$mark"; out "the sandbox lets a program write in the home folder"; fi
! probe /bin/ls "$H" || out "the sandbox lets a program look into the home folder"
! probe /bin/ls "$H/Library/Keychains" || out "the sandbox lets a program look into the keychain folder"
! probe /bin/kill -0 $ME || out "the sandbox lets a program signal another one"
! probe /usr/bin/sudo -n true || out "the sandbox lets sudo start"
! probe /usr/bin/curl -s -m 5 -o /dev/null https://github.com || out "the sandbox lets a program reach another computer"

say "4 of 4: the tests, about 10 to 20 minutes the first time (a guess)"
skips=(); n=0; for t in $LEFT_OUT; do skips=(${skips[@]+"${skips[@]}"} --skip "$t"); n=$((n + 1)); done
bad=; total=0; away=0
count() { awk -v k="$1" '/^test result:/ { n += $k } END { print n + 0 }' "$L"; }
for m in Cargo.toml macos/activity-collector/Cargo.toml macos/computer-use-helper/Cargo.toml; do
  L="$D/test.log"; inside "$L" "$cargo" test --locked --offline --no-fail-fast --workspace --manifest-path "$m" -- --exact ${skips[@]+"${skips[@]}"}; r=$?
  p=$(count 4); f=$(count 6); total=$((total + p)); away=$((away + $(count 12)))
  say "$m: $p passed, $f failed"
  if [ $r != 0 ] || [ "$f" != 0 ] || [ "$p" = 0 ]; then bad=1
    grep -E '^test .* FAILED$|^error' "$L" | sort -u | head -60; grep -A3 'panicked at' "$L" | cut -c1-300 | head -120; [ "$f" != 0 ] || tail -15 "$L" | cut -c1-300; fi
done
echo; say "left out on this Mac, $away tests, since"
echo "$NAMED"
echo "  they need root or an agent account: the tests that derm marks \"ignored\""
echo "  it needs Node and a download: the check of chat names under srt"
[ $away -le $n ] || out "$away tests were left out, and only $n are named"
[ -z "$bad" ] || out "$COMMIT on macOS $(sw_vers -productVersion), $total tests passed, the failed ones are named above"
LAST="PASS: $COMMIT on macOS $(sw_vers -productVersion), $total tests passed, 0 failed, $away left out and named above"
exit 0
# The tests that are left out: why, and one line for each by its whole name (as they are at commit 09e71b27).
#why they write in /tmp, which is outside the folder
#skip gate::taint::tests::daemon_tier::under_derm_run_the_flag_decides_and_the_state_is_the_daemons
#skip gate::taint::tests::daemon_tier::under_derm_run_record_lets_the_call_run
#skip gate::taint::tests::daemon_tier::a_host_an_untrusted_result_named_is_asked_about
#skip gate::taint::tests::daemon_tier::ww6r3_2_claude_codes_tool_search_does_not_taint_the_chat
#skip gate::taint::tests::daemon_tier::ww6r3_1_a_stopped_daemon_does_not_lower_taint
#skip gate::link_paths::tests::a_link_under_tmp_is_followed
#skip connect::log::tests::a_running_daemon_gets_hello_then_one_event
#skip connect::log::tests::a_token_others_could_write_is_not_used
#skip connect::log::tests::a_daemon_that_refuses_falls_back_to_the_file
#skip outside_a_chat_the_same_gates_read_the_default_policy
#skip a_gate_beneath_any_line_of_programs_judges_by_its_chats_policy
#skip a_gate_of_a_chat_with_a_token_judges_by_its_chats_policy
#skip derm_run_starts_the_agent_and_not_derms_own_shim
#skip a_plain_command_and_derm_acp_start_the_agent_too
#skip an_agent_that_a_plain_command_starts_gets_a_chat_of_its_own
#skip a_command_by_an_agents_name_is_one_derm_run
#skip a_shim_in_another_folder_is_not_the_agent
#skip orcas_override_starts_the_agent_once
#skip the_folder_is_derms_however_path_names_it
#skip with_nothing_else_on_path_the_projects_pi_is_not_the_agent
#skip status_and_doctor_ask_the_agent_its_version_and_not_the_shim
#skip a_shim_whose_agent_is_gone_is_not_an_installed_agent
#skip a_program_of_the_persons_own_in_the_folder_runs_as_a_plain_command
#skip a_wrapper_of_the_persons_own_in_the_folder_is_not_the_agent
#skip claude_code::derm_status_and_doctor_name_the_projects_file
#skip claude_code::derm_does_not_start_with_a_variable_that_keeps_its_hook_from_running
#skip claude_code::derm_status_and_doctor_say_where_they_cannot_tell
#skip claude_code::derm_status_and_doctor_name_a_copy_of_derms_hook
#skip codex::a_project_does_not_switch_derms_gate_off
#skip codex::a_projects_role_does_not_switch_derms_gate_off_in_a_sub_agent
#skip codex::a_call_is_judged_once_in_an_older_codex
#skip codex::what_you_switch_off_yourself_stays_off
#skip codex::with_hooks_of_your_own_on_the_line_the_plugin_is_the_gate
#skip codex::derm_names_another_derm_only_where_that_one_is_the_gate
#skip codex::a_config_of_yours_that_derm_cannot_read_stops_the_start
#skip codex::a_second_chat_goes_by_its_own_policy
#skip codex::derm_status_and_doctor_name_the_projects_file
#skip command_code::a_project_does_not_have_the_same_hook_as_derm
#skip command_code::derm_does_not_start_where_a_project_has_a_copy_of_derms_hook
#skip command_code::a_chat_ends_where_its_project_comes_to_have_a_copy_of_derms_hook
#skip command_code::a_chat_in_a_worktree_goes_by_the_files_there
#skip command_code::command_code_starts_with_no_gate_where_you_say_so
#skip copilot_cli::derm_does_not_start_where_a_project_switches_the_hooks_off
#skip copilot_cli::derm_reads_the_files_at_the_root_of_the_repository
#skip copilot_cli::a_chat_in_a_worktree_goes_by_the_files_there
#skip copilot_cli::a_chat_ends_where_its_project_comes_to_switch_the_hooks_off
#skip copilot_cli::copilot_starts_where_a_project_leaves_the_hooks_on
#skip copilot_cli::copilot_starts_with_no_gate_where_you_say_so
#skip copilot_cli::derm_status_and_doctor_name_the_projects_file
#skip crush::a_project_that_can_set_variables_needs_a_derm_that_they_cannot_reach
#skip crush::a_project_does_not_move_your_own_config
#skip crush::a_chat_keeps_out_of_crushs_background_server
#skip crush::crush_starts_with_no_gate_where_you_say_so
#skip crush::derm_status_and_doctor_name_the_projects_file
#skip droid::a_project_does_not_switch_derms_gate_off
#skip droid::what_you_name_on_the_line_is_in_the_chats_own_settings
#skip droid::droid_starts_with_no_gate_where_you_say_so
#skip droid::derm_status_and_doctor_name_the_projects_file
#skip ending::a_file_with_the_same_length_and_time_is_another
#skip ending::many_other_files_do_not_hold_up_the_look_at_the_settings
#skip ending::a_call_that_waits_for_an_answer_does_not_run_as_the_chat_ends
#skip gemini::derm_does_not_start_where_a_project_switches_the_hooks_off
#skip gemini::derm_does_not_start_where_a_project_has_a_copy_of_derms_hook
#skip gemini::gemini_starts_where_a_project_leaves_the_hooks_on
#skip gemini::a_project_does_not_move_the_home_of_the_extensions
#skip gemini::a_chat_ends_where_a_project_switches_the_hooks_off_while_it_runs
#skip gemini::gemini_starts_with_no_gate_where_you_say_so
#skip gemini::derm_status_and_doctor_name_the_projects_file
#skip goose::derm_does_not_start_where_a_project_has_the_name_of_derms_plugin
#skip goose::goose_starts_where_a_project_leaves_derms_plugin_on
#skip goose::goose_starts_with_no_gate_where_you_say_so
#skip mistral_vibe::derm_status_and_doctor_name_the_projects_file
#skip oh_my_pi::a_project_does_not_switch_derms_gate_off
#skip oh_my_pi::oh_my_pi_starts_with_no_gate_where_you_say_so
#skip oh_my_pi::derm_status_and_doctor_name_the_projects_file
#skip openclaude::a_project_does_not_switch_derms_gate_off
#skip openclaude::derm_does_not_start_beside_a_hook_with_the_name_of_derms
#skip openclaude::an_entry_from_an_earlier_release_is_not_enough
#skip openclaude::derm_does_not_start_beside_a_condition_too_long_to_match
#skip openclaude::derm_says_where_it_did_not_look_in_all_folders_below
#skip openclaude::a_chat_ends_where_a_condition_too_long_to_match_comes_in
#skip openclaude::a_chat_ends_where_a_hook_in_place_of_derms_comes_in
#skip openclaude::a_chat_ends_where_your_own_settings_lose_the_gate
#skip openclaude::a_chat_ends_where_your_own_entry_gets_narrower
#skip openclaude::your_own_settings_are_not_the_projects
#skip openclaude::what_you_name_on_the_line_is_in_the_chats_own_settings
#skip openclaude::openclaude_starts_with_no_gate_where_you_say_so
#skip openclaude::derm_status_and_doctor_name_the_projects_file
#skip pi::a_project_does_not_leave_derms_gate_out
#skip pi::where_a_project_names_none_the_gate_keeps_its_place
#skip pi::an_earlier_derm_pi_is_held_by_its_gate
#skip pi::what_you_leave_out_yourself_stays_out
#skip pi::pis_own_commands_and_no_extensions_stay_as_you_typed_them
#skip pi::settings_of_yours_that_derm_cannot_read_stop_the_start
#skip pi::derm_acp_holds_the_gate_too
#skip pi::with_ungated_the_project_has_its_say
#skip pi::derm_status_and_doctor_name_the_projects_file
#skip qwen_code::a_project_does_not_switch_derms_gate_off
#skip qwen_code::derm_does_not_start_beside_a_hook_that_qwen_code_fails_on
#skip qwen_code::a_chat_ends_where_a_hook_that_qwen_code_fails_on_comes_in
#skip qwen_code::the_settings_are_the_chats_own
#skip qwen_code::an_administrators_settings_stay_in_force
#skip qwen_code::a_chat_in_a_chat_has_a_hook_of_its_own
#skip qwen_code::qwen_code_starts_with_no_gate_where_you_say_so
#skip qwen_code::derm_status_and_doctor_name_the_projects_file
#skip variables::derm_does_not_start_with_a_variable_that_keeps_its_hook_from_running
#skip variables::nothing_of_the_projects_starts_where_derm_tries_its_hook
#skip variables::a_variable_of_your_own_counts_over_the_projects
#skip variables::a_chat_ends_where_such_a_variable_comes_in
#skip gate::daemon::tests::unix::never_falls_back_to_daemon_token_beside_the_socket
#skip gate::daemon::tests::unix::a_daemon_scope_token_is_never_presented
#skip gate::daemon::tests::unix::a_chat_token_reaches_the_daemon_and_an_event_is_posted
#skip gate::daemon::tests::unix::approve_takes_only_an_approvers_yes
#skip gate::daemon::tests::unix::e1_16_the_boundarys_yes_counts_only_for_a_boundary_only_request
#skip gate::taint::tests::daemon_tier::a_daemon_that_refuses_the_op_leaves_the_chat_tainted_with_deny_and_no_file
#skip gate::taint::tests::daemon_tier::under_derm_run_with_no_daemon_answer_and_no_home_taint_still_holds
#skip gate::taint::tests::daemon_tier::the_daemon_tier_is_on_so_a_derm_run_chat_asks_its_daemon
#why they start /bin/ps, which macOS does not start inside a sandbox
#skip contracts_acctb::b1_the_account_process_list_reads_every_process_by_its_three_uids
#skip run::end_to_end::both_process_readers_find_a_marked_process_and_lose_it_when_it_ends
#skip run::end_to_end::a_harness_that_does_not_start_leaves_nothing_running_or_behind
#why they start a sandbox of their own, which macOS does not allow inside another one
#skip contracts_acctb::b1_two_chats_of_one_uid_under_derms_profile_cannot_read_each_others_credential_file_or_socket
#skip contracts_acctb::b1_a_chat_under_its_profile_writes_its_folders_and_nothing_else_in_the_account_home
#skip run::user::macos::launch::tests::macos_the_helpers_profile_lets_the_chat_stat_its_parents_and_reads_no_sibling
#skip run::user::macos::launch::tests::macos_under_the_helpers_profile_the_walk_finds_the_derm_run_above_it
#why they need sudo without a password
#skip contracts_acctb::b1_another_users_process_reads_alive_with_its_start_time_and_parent
#skip contracts_acctb::b1_a_run_whose_pid_is_another_users_is_alive_and_kept_across_a_restart
#why it needs Node
#skip the_eval_runner_lists_the_e0_scenarios
#why they pass without a test, since a wrong password would count as a failed sign-in of yours
#skip watch::live_tests::a_yes_for_a_chat_that_runs_as_you_asks_for_the_password
#skip daemon::approver::person::tests::mac_the_systems_pam_service_refuses_a_wrong_password
#skip a_yes_for_a_chat_that_runs_as_you_needs_the_persons_password
#why it passes without a test on every Mac, since it needs a Linux program
#skip a_terminal_ctrl_c_reaches_the_harness_once
