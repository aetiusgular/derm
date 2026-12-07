# tag: auto
# harness: none
# signin: no
# qwen: no
# kernel: no
# setup: none
# timeout: 2700
# source: autonomy_kit_plan.md section 11 (D8): ci.yml's auto job (ruff, shellcheck, tests/auto), of the request's commit, as an unprivileged user in the VM
#
# By name only, never in ORDER, and with no step that needs the account.
# 0 harness turns. ../gate.py says how.
. "$(dirname "$0")/../lib.sh"
exec python3 -I "$VM_DIR/gate.py" gate-suite "$DERM_SRC"
