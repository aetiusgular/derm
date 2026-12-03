Usage-limit messages, copied from each harness's source at its pin
(research-notes/CI_autonomous_setup.md F5, F7; rules 9.12). Not recorded from a
real limited account: no limit can be reached here.

- claude-code-*.txt: Claude Code 2.1.322 linux-x64 (`claude` sha256 bfb3703a...),
  `k()` = `You've hit your ${name}${suffix}`, names from `A_e`, suffix
  ` · resets ${Gk(resetsAt, true)}` (U+00B7), time by `DP()`:
  `toLocaleTimeString("en-US")` within 24 h, else `Dec 5, 3pm`, then ` (<zone>)`.
- codex-*.txt: Codex rust-v0.167.2, `protocol/src/error.rs:740-878`
  (U+2019 apostrophe; `try again at %-I:%M %p` today, else
  `%b %-d<th>, %Y %-I:%M %p`; `try again later.`), and the server error type
  `usage_limit_reached` with `resets_at` (`codex-api/src/api_bridge.rs:204-224`).
  The JSON line's envelope around those two fields is hand-written.
- Added after the separate research review (3 Dec): Claude Code 2.1.322's
  other limit texts, read in the linux-x64 binary's strings (`You've hit your
  ${e}${n}${d}`, `fast limit`, `limit`, `monthly spend limit · your
  ${limitName} resets ${resetTime}`, `team's shared budget`, `You're out of
  usage credits`, `You're out of extra usage`): claude-code-bare, -fast,
  -monthly-spend, -team-budget, -credits, -extra. Codex 0.167.2's workspace
  texts, read in its musl binary's strings (`Your workspace is out of
  credits.`, `You hit your spend cap set in your workspace.`):
  codex-workspace-credits, codex-spend-cap. The reset times in -bare, -fast
  and -monthly-spend are hand-filled in the format `DP()` prints.
