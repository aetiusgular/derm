# derm-codex-plugin

The derm policy gate for Codex (T2.2), contract-checked on Codex 0.163.0.

- **PreToolUse** checks every tool call against `~/.derm/policy.json` (or the file `~/.derm/gate.json` names), the contract in `contracts/policy.md`. A deny exits 2 with the reason on stderr, which Codex shows as "Command blocked by PreToolUse hook: derm: <reason>". An allow says nothing, so Codex's own approvals still run as configured.
- **ask is not supported by Codex hooks** ("parsed but not supported yet": Codex marks the hook failed and runs the call). So a policy `ask` goes to the derm daemon's approver (`derm watch --approve`). Only an approver's yes lets the call through; no approver, no daemon, a no or a timeout is a deny, and the reason says which.
- Secret-like values in an MCP tool's input are redacted through `updatedInput`. In a shell command or a patch they make the call an ask, so a deny unless approved.
- **PostToolUse** hashes the result and records the call in the derm daemon (no content). Codex cannot rewrite a tool's output from a hook, so output that holds secret-like values is replaced through `decision: "block"`: the model sees derm's redacted copy as the result.

## What derm does not see in Codex

Text typed into a program that is already running in Codex's shell (`write_stdin`) never reaches derm. So allowing or approving an interactive `bash` or `python3` allows whatever is typed into it later.

## When the hook fails

A hook fails when it cannot start, times out, exits with a code other than 0 or 2, or exits 2 with an empty stderr.

- **Codex 0.173.0 and later** block the call: "PreToolUse hook failed. This hook is configured to block continuation on failure." derm's PreToolUse hook sets `onFailure: "block"`, and 0.173.0 is the first version that reads it (0.172.0 and 0.173.0, run).
- **Earlier versions** read past that key and let the call through (`codex-rs/hooks/src/events/pre_tool_use.rs:204-290` at 0.163.0).
- **The plugin of derm 0.2.1 and earlier** does not set the key, and with it every version lets the call through. A new derm does not change the plugin: put this release's in its place, as under "Install".
- **On Windows** derm's hook is the one `derm connect codex --gate` writes to Codex's `hooks.json`. It does not set the key either.

`derm doctor codex` reads the hook that is installed and Codex's version, and says which of these holds.

This hook never crashes on purpose: every path ends in a decision, the launcher turns a missing derm into exit 2, and an ask waits at most 90 s against a 120 s hook timeout. The lock that does not fail open is Codex's own sandbox and approval policy, and `requirements.toml` for MCP servers.

## What the hooks run

Plugin hooks run with your full user rights and Codex's whole environment, outside the sandbox. From `hooks/hooks.json`:

```
/bin/sh "$PLUGIN_ROOT/hooks/derm-gate.sh" codex pre     # PreToolUse, every tool, timeout 120 s
/bin/sh "$PLUGIN_ROOT/hooks/derm-gate.sh" codex post    # PostToolUse, every tool, timeout 30 s
```

Codex substitutes `${PLUGIN_ROOT}` into the text and runs it through your shell. The hook reads only the policy file and, when present, the daemon's socket and token file. It makes no network call and has no dependencies. Node 22.18 or later must be on `PATH`.

## Install

```
codex plugin marketplace add <derm marketplace folder or repo>
codex plugin add derm@derm
```

To put a new release's plugin in the place of an earlier one's, run `codex plugin marketplace remove derm` first. To take derm's gate out of Codex, run `codex plugin remove derm@derm`.

Then trust the two hooks in Codex (`/hooks` in the TUI). Until you trust them, Codex runs everything without asking derm. Codex skips a plugin hook you never trusted without a word.

**After every update of the plugin, start `codex` once and choose "Trust all and continue".** Codex does not run a hook of a plugin that has changed since you trusted it. Until you trust it again, Codex 0.173.0 and later block every call; earlier versions run every call without asking derm, and `codex exec` says only "hook: PreToolUse Failed". For an organization, `requirements.fragment.toml` pins MCP servers by identity; `derm connect codex --allowlist` prints it and derm never writes a managed file.

## Environment

None of derm's: the gate takes its policy, daemon and token from files of yours (`contracts/policy.md`, "What a gate believes"). The chat is `derm run`'s, else Codex's `session_id`.
