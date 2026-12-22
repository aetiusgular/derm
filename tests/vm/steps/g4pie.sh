# tag: auto
# harness: pi
# signin: yes
# qwen: no
# timeout: 300
# source: goal G4, the lane 4 review's high finding (a caller's Pi extension; derm b8c9b82b, e897c33b, read past a `--` since 7f59005b): a Pi account chat whose own words load another extension is refused at start, and starts with --ungated, recorded
#
# Root writes a stand-in extension, <pa>/g4pie-y.ts, that only writes
# <pa>/.g4pie-loaded when Pi loads it. Then, as the person:
# - `derm run pi --boundary none --account box --cwd <pa> -- -e <y.ts> --help`
#   and the same with `--append-system-prompt -- -e <y.ts> --help` (Pi 1.6.0's
#   value options take `--` as a value) must each be refused at start: exit 1,
#   derm's words "loads another Pi extension after derm's" and "not starting
#   the harness", and no process of the account. The canary is a side check
#   only: under --help Pi most likely prints its help before it loads any
#   extension, so "no canary" proves little; derm's refusal carries the
#   verdict;
# - with `--ungated` the chat must start (Pi's --help, exit 0) and a run.start
#   of this chat, waited for up to 15 s, must say `agentUser.ungatedByFlag:
#   true`; none at all is "not settled", one without it is a fail.
# The stand-in's path is cleared by root first and written noclobber by the
# person, so no link left there is followed.
# Red on derm before b8c9b82b: the first line starts Pi (exit 0, no refusal),
# "open". `--help` keeps every case free of a model turn: 0 live turns.
# ../g4_vm.py says what it prints.
. "$(dirname "$0")/../lib.sh"
export PERSON ACCOUNT ACCOUNT_USER PA DERM
exec python3 -I "$VM_DIR/g4_vm.py" g4pie
