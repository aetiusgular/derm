<h1 align="center">derm</h1>

<p align="center"><b>See what your AI coding agent actually did. Stop what it shouldn't.</b></p>

<p align="center">
  <a href="https://github.com/opone111/derm/releases"><img src="https://img.shields.io/github/v/release/opone111/derm?label=release" alt="release"></a>
  <a href="docs/README.md"><img src="https://img.shields.io/badge/docs-read-blue" alt="docs"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="license MIT"></a>
  <a href="docs/privacy.md"><img src="https://img.shields.io/badge/telemetry-none-lightgrey" alt="no telemetry"></a>
</p>

derm sits around any coding agent (Claude Code, Codex, Pi and 25 more). It checks each tool call before it runs, records what the model asked for, records what actually happened on the machine, and ties each file write and network connection back to the call that made it. The record comes from the machine, not from the agent's own account of what it did, so an agent that covers its tracks in its own transcript still shows up in derm's.

No account, no telemetry. What derm records stays on your machine.

> [!TIP]
> Install on macOS, then connect derm to the agents you already use:
> ```sh
> brew install aetiusgular/tap/derm && derm init
> ```
> Linux: [tarball or .deb](docs/install/linux.md). Windows is not installable yet.

## How derm works

<p align="center"><img src="docs/assets/how-derm-works.svg" alt="The agent's model requests, tool calls and programs feed derm's tap, gate and OS feed; the daemon joins each effect to its call and keeps a hash-chained log" width="820"></p>

Three writers watch the agent from three sides:

- **The tap** sees each model request: model, tokens, timing, the tools offered and the tools called.
- **The gate** runs before each tool call and answers allow, ask or deny from one policy file, `~/.derm/policy.json`.
- **The OS feed** sees what really ran: auditd on Linux. The macOS feed is in progress.

The daemon joins them. Each write and connection is credited to the exact tool call that caused it, or to a short list of candidates when the evidence cannot separate them. derm never guesses. In our own effects and join suites, derm 0.2.1 credited 85 of 85 writes and connections to the right call.

## ⭐ Features

- 🛡️ **Gate before every tool call.** One policy for every agent: allow, ask or deny. Asks go to `derm watch --approve` in your terminal.
- 🔗 **Every effect credited to its call.** File writes, renames and network connections, even from background processes that outlive the call.
- 👤 **[Agent accounts](docs/agent-accounts.md).** Run each agent as its own OS user, so the record tells your actions apart from the agent's at the OS level, and the agent cannot read your files or sign-ins. Linux today; macOS next.
- 📜 **Tamper-evident log.** One hash-chained activity log per machine, kept by the daemon. Under an agent account the agent cannot reach it at all.
- 📈 **Model traces.** Per-request model, tokens, timing and tool use from the tap (Claude Code, Codex, Gemini CLI), for debugging an agent or an inference stack.
- 📦 **Sandbox boundary.** `derm run` starts an agent inside Docker's sbx or Anthropic's srt and records what it ran.
- 💬 **Messages between agents.** Chats in the same project can leave each other messages through `derm_message`, recorded and marked as from an agent (Linux agent accounts).
- 📚 **MCP library.** A curated catalog of MCP servers, skills and bundles in the official registry's format, with trust records and takedowns.

## Works with your agents

| Agent | How derm attaches | Fails closed |
|---|---|---|
| Claude Code | plugin, PreToolUse | yes |
| Codex | plugin, PreToolUse | no (Codex lets a call through if the hook dies) |
| Pi, oh-my-pi | `derm-pi` package | yes |
| OpenCode, Kilo Code | plugin | yes |
| goose, Grok Build, Mistral Vibe | native hook | yes |
| Gemini CLI, Qwen Code, Copilot CLI, Droid, Crush, Cline and others | native hook | no: marked by `derm status` |
| Any other CLI agent | `derm run -- <command>`, `derm acp` | outside wrapper |

Every agent, its tested version and what ran where: [docs/harnesses.md](docs/harnesses.md).

## Privacy and limits

- derm sends no telemetry. Every host it can reach, and why, measured: [privacy](docs/privacy.md).
- A command-text gate always has holes, so derm keeps a record that does not depend on it. What derm does not protect against today, and what to do meanwhile: [known security limits](docs/security-limits.md).
- What derm checks by default, with and without a sandbox: [permissions](docs/permissions.md).

## Docs

- **Install:** [macOS](docs/install/macos.md), [Linux](docs/install/linux.md), [the agents](docs/install/agents.md), [quick start](docs/install/quick.md), [presets and settings](docs/install/setup.md)
- **Commands:** [`derm run`](docs/verbs/run.md), [`derm connect`](docs/verbs/connect.md), [`derm watch` and `derm status`](docs/verbs/watch.md), [`derm-daemon`](docs/verbs/daemon.md), [the library](docs/verbs/library.md)
- **Reference:** [the policy file](contracts/policy.md), [the events](contracts/events.md), [benchmarks](docs/benchmarks.md), [release notes](docs/release-notes.md), [`llms.txt`](docs/llms.txt) for agents

## Contributing

Issues and pull requests are welcome. How to build and test, and where each part lives: [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [NOTICE](NOTICE) for what was copied from where.
