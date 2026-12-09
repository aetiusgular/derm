# tag: auto
# harness: none
# signin: no
# qwen: no
# timeout: 300
# source: Tony, 8 Dec 2026: the VM image checked for a hook that points at a build-folder derm, before S-8 goes into main
#
# By name only, never in ORDER. 0 live turns. ../s8hooks.py says what it reads.
. "$(dirname "$0")/../lib.sh"
exec python3 -I "$VM_DIR/s8hooks.py"
