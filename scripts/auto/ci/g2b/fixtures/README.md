# Records for the judge's tests (G2b stage 1, B4)

`*.records` hold derm's own records of four chats, one `{"event": ...}` line each, as the daemon's `tail` gives them. Made by `record.sh` here on 22 Dec 2026, on Linux, with debug builds of `derm` and `derm-daemon` from `e5458361`, under the policy files in `../policies`.

| File | What the gate was asked |
|---|---|
| `allow.records` | one Bash call, allowed by the policy file |
| `deny.records` | one Bash call, denied by the policy file |
| `ask.records` | one Bash call, asked about, and nobody's yes was taken: the card timed out |
| `tools.records` | one Grep and one Glob call, both allowed |

Each allowed or denied call has two records of kind `approval`: derm's gate's (source `adapter`, `detail.toolUseId`) and Claude Code's own decision log (source `otel`, `detail.attributes.tool_use_id`; `crates/derm-daemon/src/otel_receiver/normalize.rs`). The ask has a third, the daemon's card (source `approval`).

Not from the real thing, and so shown by no test here:

- **Claude Code.** A script in its place calls derm's hooks. Its log records are the receiver's own recorded payload (Claude Code 2.1.302), with the call's id and tool, and `source: "hook"`, as Claude Code's monitoring page gives for a decision by a hook. 2.1.322 itself logs one decision a call, `accept` for an allowed and `reject` for a hook-denied one (V: CI run 51198600258, root-macos on xcode-27, job 158135618185); for a call a person said yes to, only the rehearsal's D3 will show it.
- **A yes to a card.** On this box the daemon takes one only with the person's password (`approver/person.rs`). The tests change the recorded card by `daemon.rs`, `approval_event`, and `protocol.rs`, `Answer` and `AnsweredBy`.
- **An account's chat.** The tests add `run.start`'s and `run.stop`'s `agentUser` by `run/user/macos/wire.rs`, `agent_user_record`, and a `tap.request` from `contracts/fixtures/tap/records.json`.
