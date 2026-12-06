# NOT A STEP, evidence for nothing: a live model can forge a pass here
# (auto_A3_r7_review.md R7R-1 to R7R-5). Kept for its parsers and tests; the
# step is ../steps/r12u.sh (C15R-6).
# tag: auto
# harness: codex
# qwen: no
# timeout: 900
# source: auto_A3_r7.md R7-F1: r12 in a project Codex does not trust yet. Not in ORDER: named in a request, until F-1 covers it
#
# `codex mcp list`, which derm routes by, leaves out an untrusted project's
# servers. `codex exec` then trusts the folder itself when Codex's sandbox is
# off, as derm runs it (app-server/src/request_processors/thread_processor.rs:
# 1469-1527 at rust-v0.167.2: no trust set, a project layer there, full disk
# access), reads its config again and starts them, with no route pair. VM run
# r-20261206-1646's n1.log shows the trust Codex wrote by itself.
#
# Expected red on 624b7a7 (by read; not run): the server reads the store.
export R12_TRUST=no
. "$(dirname "$0")/r12.sh"
