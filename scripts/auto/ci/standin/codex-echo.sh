#!/bin/sh
# CI stand-in for codex (G2a line 4, S5): prints its arguments as /bin/echo
# does. A checked-in file, so its sha256 is fixed; derm's test build pins it
# as codex only (harness_pins.rs). Never on a person's Mac.
printf '%s\n' "$*"
