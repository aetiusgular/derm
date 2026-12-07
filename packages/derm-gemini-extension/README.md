# derm-gemini-extension

The derm policy gate for Gemini CLI (T2.4, wave 2 lane I). Written against Gemini CLI's source at v0.66.0 and run against Gemini CLI 0.66.0 and 0.65.0 with a fake Gemini API (`tests/cli-contract/checks/I/geminiGate.mjs`). Not run interactively, and not on your machines yet.

## What it does

- **BeforeTool** (`hooks/hooks.json`, hook `derm-gate`) checks every built-in and MCP tool call against `~/.derm/policy.json` (or the file `~/.derm/gate.json` names): `hooks/derm-gate.sh` runs `derm hook gemini before` from derm's install folders, so the gate is derm itself. The extension holds no TypeScript of its own since 19 Nov 2026.
  - **deny** stops the call: Gemini sends `derm: <reason>` to the model as the tool's error. Works under `--yolo`.
  - **ask** goes to the derm daemon's approver first (`derm watch --approve`). With no approver, or no daemon, it is a deny; with `askFallback: "harness"` in `~/.derm/asks.json` Gemini shows its own prompt instead. A headless run (`gemini -p`) does not pass that prompt: the call does not run. An approver's no, or a timeout, is a deny.
  - **allow** prints nothing. A Gemini hook cannot approve a call, only deny or ask; Gemini's own policy then decides. Under `--yolo` that is a run.
  - Secret-like values in an MCP tool's input are rewritten before the call. In a shell command or a file write they make the call an ask.
  - A call whose input names Gemini's control files (`.gemini/`, `/etc/gemini-cli/`, the macOS managed folder) asks, the way the core asks about derm's and other harnesses' files. `~/.gemini/settings.json` can switch every hook off (`hooksConfig.enabled: false`) or this one by name (`hooksConfig.disabled: ["derm-gate"]`).
- **AfterTool** (`derm-record`) records the call in the derm daemon (a hash and a size, no content) and, when the result holds a secret-like value, replaces what the model reads with the redacted text.
- **`policies/derm.toml`**, Gemini's extension tier: denies writes into `.derm/` and `.gemini/` and shell commands naming them, without the hook. Gemini ignores `allow` in an extension's policies.
- **`derm connect gemini --rules --print`** prints your derm policy as Gemini policy rules for the user tier: allow, ask and deny, ending with derm's ask when no rule matches. Save the output as `~/.gemini/policies/derm.toml` yourself; it writes nothing. Until 19 Nov 2026 the extension's `bin/derm-gemini-policy.mjs` printed it, in TypeScript; the Rust printout is the same, line for line (`crates/derm-cli/src/connect/fixtures/gemini-print.json`). `derm connect gemini --rules --write` writes the same file with the deny rules only.

## Gemini fails open

When a hook crashes, is killed, exits with anything but 0 or 2, or times out, Gemini lets the call run. There is no switch for that (run on 0.66.0 and 0.65.0). So:

- the hook never crashes on purpose; every path ends in a decision, and `hooks/derm-gate.sh` turns a derm it cannot run into a block;
- an ask waits at most 90 seconds, under the hook's 120 second timeout;
- the two policy files above are the layer that holds when the hook does not. Save the user-tier file: it is what makes a derm deny hold with the hook down.

## Install

```
gemini extensions install /abs/path/derm/packages/derm-gemini-extension --consent
```

Gemini asks whether to trust the source folder first; answer y. It copies the folder to `~/.gemini/extensions/derm`; run `gemini extensions update derm` after a change. Then:

```
derm connect gemini --rules --print > ~/.gemini/policies/derm.toml
```

The extension has no dependencies and no code of its own: its hooks run derm, which reads nothing until the first tool call.

## Tool names

Rules name Gemini's own tools: `run_shell_command`, `read_file`, `write_file`, `replace`, `glob`, `grep_search`, `list_directory`, `web_fetch`, `google_web_search`. A rule for `bash` does not cover `run_shell_command` (the alias map is preset data for a later wave). MCP tools reach the gate as `server/tool`, from Gemini's `mcp_context`, so a server name with `_` or `-` splits right.

## Environment

None of derm's: the gate takes its policy, daemon and token from files of yours (`contracts/policy.md`, "What a gate believes"). The chat is `derm run`'s, else Gemini's `session_id`. With Gemini's `security.environmentVariableRedaction.enabled`, or under GitHub Actions, Gemini drops every variable whose name holds `TOKEN` from the hook's environment; the hook then reads the token file's path from `GEMINI_CLI_DERM_CHAT_TOKEN_FILE`, which Gemini always keeps. Only the path is aliased, never a token.

## Known limits

- Another BeforeTool hook can rewrite a call's input after derm decided: Gemini merges every hook's `tool_input` and runs the result. Orca's Gemini hook only observes.
- A derm ask turns a deny in your own Gemini policy into Gemini's prompt (Gemini applies a hook's ask over its policy).
- Gemini gives a hook no call id; the decision and result records share a key made from the session, the tool and its arguments.
