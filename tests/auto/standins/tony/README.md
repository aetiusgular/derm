# Stand-ins for auto-tony's tests (rules 9.12)

Copied byte for byte from the private results repository
`aetiusgular/derm-vm-results` at `8551e4b` (5 Dec 2026, 16:16 UTC), as the
rig's worker wrote them:

- `results/<id>/result.json`: `results/<id>/result.json` of the runs
  r-20261205-0452 (integration/acct-p2), r-20261205-0453 and
  r-20261205-0531 (lane/acct-A4). Each has the `tony` steps the worker
  recorded with exit code 77 (tests/vm/README.md).
- `queue/<id>.json`: each run's request as the driver queued it, read from
  the commit that added it (`git log --diff-filter=A -- queue/<id>.json`:
  `b4f6b49` for 0452 and 0453, `fbe5547` for 0531). The worker deletes a
  request once its result is written, so a result without `suiteBranch` (the
  worker's format before auto-tony) finds it there.

A result written by auto-tony itself (`"tony": true`) is not copied here:
none existed when these were taken; the tests make one with auto-tony's own
writer.
