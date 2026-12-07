# derm-claude-plugin

The derm policy gate for Claude Code (T2.1). Two hooks:

- **PreToolUse** checks every tool call against `~/.derm/policy.json` (or `$DERM_POLICY`), the contract in `contracts/policy.md`. `allow`, `deny` and `ask` become Claude Code's `permissionDecision`. An `ask` goes first to the derm daemon's approver (`derm watch --approve`); with no approver connected, or no daemon, it is a deny. With `askFallback: "harness"` in `~/.derm/policy.json` Claude Code shows its own prompt there instead, except in `bypassPermissions` and `dontAsk` mode; read "What an ask becomes" in `docs/install/agents.md` first. Secret-like values in the input of a tool that sends data out (MCP tools, web tools) are redacted through `updatedInput`; in a shell command or a file write they turn `allow` into `ask`.
- **PostToolUse** hashes the result, records the call in the derm daemon (no content), and replaces output that holds secret-like values through `updatedToolOutput`. Redaction is best effort: it finds secret-named keys and a few token shapes, nothing else.

A hook's `allow` never overrides a deny or ask rule in your Claude Code settings (Claude Code's permissions page: "Claude Code evaluates deny and ask rules regardless of what a PreToolUse hook returns").

## What the hooks run

Claude Code's plugin pane shows that a hook exists, not what it runs. These are the two commands, from `hooks/hooks.json`, run with your full user rights outside any sandbox:

```
/bin/sh "${CLAUDE_PLUGIN_ROOT}/hooks/derm-gate.sh" claude-code pre     # PreToolUse, every tool, timeout 120 s, onFailure block
/bin/sh "${CLAUDE_PLUGIN_ROOT}/hooks/derm-gate.sh" claude-code post    # PostToolUse, every tool
```

`hooks/derm-gate.sh` runs `derm hook claude-code <event>` from derm's install folders, never a `derm` found on `PATH`. The gate is derm itself (Rust); it reads only the policy file and, when present, the daemon's socket and token file (`~/Library/Application Support/derm/` on macOS, `~/.derm/run/derm/` on Linux), and makes no network call. The plugin holds no gate code of its own: the TypeScript hook it ran through Node before wave 5b (`bin/derm-hook.mjs`, `src/hook.ts`) was deleted on 19 Nov 2026. `src/core/` is the repository's canonical copy of the small files other derm plugins carry, and of the matcher derm-gemini-extension's policy printer still reads; Claude Code does not run it.

## Needs

- Claude Code 2.1.295 or later (`onFailure: "block"`: a crashed or timed-out PreToolUse hook blocks the call instead of letting it through). Contract-checked on 2.1.311.
- Node 22.18 or later on `PATH` (type stripping). An older Node makes the launcher deny every call with a reason. The plugin must not sit under a `node_modules` folder, where Node refuses to strip types.

## Install

From the derm marketplace (lane E exports it): `claude plugin marketplace add <path or repo>`, then `claude plugin install derm@derm`. For one session: `claude --plugin-dir <this folder>`.

For an organization, `managed-settings.fragment.json` locks hooks to managed ones and force-enables this plugin. `derm connect claude-code --allowlist` prints it; derm never writes a managed file.

A plugin installed with `--scope project` or `--scope local` loads only in the folder it was installed for: Claude Code uses such a record only when its `projectPath` is the folder it started in (read in 2.1.311's binary). `derm status` says so when you run it elsewhere.

## Deferred MCP tools

Claude Code defers MCP tool schemas behind its `ToolSearch` tool when many tools are loaded (seen on 2.1.304 with 571 tools; Mac test w2, MW2), and the gate sees `ToolSearch` as any other tool. With no rule for it, every deferred MCP tool costs one more ask before its own rule is read, and with no approver connected that ask is a deny. `ToolSearch` loads schemas and runs nothing, so a policy for this harness usually wants:

```json
{ "tool": "toolsearch", "harness": "claude-code", "action": "allow" }
```

derm does not add it for you: a rule allows a call only where you wrote it (rules case 72).

## Environment

| Variable | Use |
|---|---|
| `DERM_POLICY` | Policy file path instead of `~/.derm/policy.json` |
| `DERM_DAEMON_SOCKET` | Daemon socket path instead of the OS default |
| `DERM_CHAT_TOKEN` | Chat token from `derm run`. Never the daemon's token: with no chat token the hook gets no approver, posts no record, and an `ask` is a deny |
| `DERM_CHAT_TOKEN_FILE` | A file holding the chat token, which `derm run --boundary none` writes (0600) and names; refused when it is named `daemon.token`, sits inside the session folder, or is not yours and private |
| `DERM_CHAT_ID` | Chat id for chat-scoped rules; else Claude Code's `session_id` |
