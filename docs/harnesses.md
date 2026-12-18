# Harness coverage

Moved from the README on 18 Dec 2026, unchanged but for link paths.

How derm attaches to each agent in Orca's list. Tier G: derm registers a gate that runs before each tool call. Tier A: derm writes the agent's own allow, ask and deny rules. Tier O: derm wraps the agent from outside only (`derm run`, `derm watch`). Every agent also gets the outside shape. "Fails open" means the agent lets a call through when the gate crashes or times out and has no switch to stop that. Status says what ran, where and at which version; "planned" rows are research only (`research-notes/AQ_harness_coverage_matrix.md`).

| Agent | Tier | derm attaches through | Status |
|---|---|---|---|
| Pi | G | `packages/derm-pi` (`tool_call`) | Built, wave 1. Run in a real Pi 1.4.0 in the cloud (14 live checks) and on the box in the TUI and in Orca (box test w1); the memory extension (wave 2) in a real Pi 1.4.0 RPC session, 8 and 2 live checks |
| Claude Code | G | `packages/derm-claude-plugin` (PreToolUse, `onFailure: "block"`) | Built, wave 1. Contract checks pass against Claude Code 2.1.311; run in MonoCode and a terminal on the Mac (Mac test w1). `bypassPermissions` not run in the cloud (root) |
| Codex | G, fails open | `packages/derm-codex-plugin` (PreToolUse) | Built, wave 1. Contract checks pass against Codex 0.163.0 and 0.164.0; run on 0.161.0 on the Mac (Mac test w1) |
| OpenCode | G | `packages/derm-opencode-plugin` (`tool.execute.before`) | Built, wave 1. Run on the box against OpenCode 1.19.4 (box test w1) |
| Gemini CLI | G, fails open | BeforeTool hook | Built, wave 2 (`packages/derm-gemini-extension`). Contract checks pass against Gemini CLI 0.65.0 and 0.66.0 in the cloud; fails open on every hook failure (run). Not run on the box or the Mac |
| Hermes Agent | G | Python plugin `pre_tool_call` | Built, wave 2 (`packages/derm-hermes-plugin`). Unit tests only; Hermes itself not run (box test w2 4.3) |
| oh-my-pi | G | `derm-pi`, installed with `omp install` | Built, wave 2. Contract checks pass against omp 18.13.3 in the cloud (lane I) |
| Kilo Code | G | the OpenCode plugin with Kilo's paths | Built, wave 2 (`packages/derm-kilo-plugin`). Contract checks pass against Kilo 7.8.18 in the cloud |
| OpenClaude | G, fails open | PreToolUse in `~/.openclaude/settings.json` | Built, wave 4 (lane L). Contract checks pass against OpenClaude 0.34.0 in the cloud (5 pass, 1 info: a killed gate lets the call run); full access not run as root |
| Qwen Code | G, fails open | PreToolUse in `~/.qwen/settings.json` | Built, wave 4 (lane L). Contract checks pass against Qwen Code 0.26.6 (7 pass, 1 info) |
| Droid | G, fails open | PreToolUse in `~/.factory/settings.json`, beside Orca's entry; a `~/.factory/hooks.json` turns it off | Built, wave 4 (lane L). Contract checks pass against Droid 1.3.0 in airgap mode with a local model (5 pass, 2 info) |
| Command Code | G | PreToolUse with `failClosed` | Built, wave 4 (lane L). Fixtures only (needs an account): unverified at 1.88.2 |
| Kimi Code | G, fails open | `[[hooks]]` in `~/.kimi-code/config.toml` | Built, wave 4 (lane L). Contract checks pass against Kimi Code 2.4.1 (5 pass, 2 info: an unknown key drops every hook); `derm connect kimi --gate` prints, does not write |
| Auggie | G, fails open | PreToolUse in `~/.augment/settings.json` | Built, wave 4 (lane L). Fixtures only (needs an account): unverified at 0.36.0 |
| GitHub Copilot CLI | G, open on timeout | `~/.copilot/hooks/derm.json` | Built, wave 4 (lane L). Contract checks pass against Copilot CLI 1.0.105 offline (6 pass) |
| Grok Build | G | `~/.grok/hooks/derm.json` with `failClosed`, compat imports off | Built, wave 4 (lane L). Contract checks pass against Grok 1.0.71 (7 pass); on 1.0.70 a killed gate lets the call run |
| Cursor CLI | G | `~/.cursor/hooks.json`: preToolUse and beforeMCPExecution, `failClosed` | Built, wave 4 (lane N). Fixtures from Cursor's docs; unverified until the Mac test w4 (the CLI is on Tony's Mac). An ask on a built-in tool goes to the approver or is denied |
| Antigravity CLI | G, fail mode unknown | a named hook in `~/.gemini/config/hooks.json` | Built, wave 4 (lane N). Fixtures from its docs only; not installed, not run (Tony's call) |
| goose | G | a plugin folder's PreToolUse with `on_failure: "block"` | Built, wave 4 (lane N). Contract checks pass against goose 1.57.0 (8 pass) |
| Mistral Vibe | G | `pre_tool` in `~/.vibe/hooks.toml` with `strict` | Built, wave 4 (lane N). Contract checks pass against Mistral Vibe 3.0.4 (6 pass) |
| Charm Crush | G, fails open | PreToolUse in `~/.config/crush/crush.json`; sub-agents fire no hook | Built, wave 4 (lane N). Contract checks pass against Crush 0.99.0 (7 pass, 1 info: a killed gate lets the call run) |
| Kiro CLI | G | `~/.kiro/hooks/derm.json` | Built, wave 4 (lane N). Fixtures from its docs only; not installed, not run (Tony's call) |
| Amp | G, fail mode unknown | a Bun plugin folder `~/.config/amp/plugins/derm/` (`packages/derm-amp-plugin`, `tool.call`) | Built, wave 4 (lane P). Unit tests against its type definitions; needs an account, not run: unverified |
| Cline CLI | G, fails open | an SDK plugin `~/.cline/plugins/derm/` (`packages/derm-cline`, `beforeTool`) | Built, wave 4 (lane P). Contract checks pass against Cline 3.0.74 (13 pass, 1 info: the approval files never reach a responder in a prompt run) |
| Continue | A | `derm connect continue` prints the MCP entry for `~/.continue/config.yaml` | Connect row verified at 1.5.47 (lane Q); no rule writer: its `permissions.yaml` is ignored under `--auto` and `--readonly` |
| Rovo Dev | A | `toolPermissions` in `~/.rovodev/config.yml` | Planned. Its bash deny is not documented; no rule writer yet (lane Q); needs an account |
| Codebuff | O | `derm connect codebuff` writes `~/.agents/mcp.json`; `derm run` as an unknown program | MCP file verified against its source at v1.0.679 and `main` (lane Q); 1.0.688 itself inferred |
| Any other CLI agent | O | `derm run --boundary <b> -- <command>`, and `derm acp` for one that speaks ACP | Built, wave 4 (lane R): run end to end in the cloud; `derm acp` against Gemini CLI 0.66.0 in `--acp` mode |

Outside Orca's grid: OpenClaw, tier G, `packages/derm-openclaw-plugin` (`before_tool_call`, derm runs last): built, wave 2, contract checks pass against OpenClaw 2026.10.8 in the cloud (lane I). Wave 4's agents' hook contracts and fixtures are in `contracts/hook-dialects.md`.

## Wave 5 columns: tap, intent, boundary

Built on `integration/w5`, run in the cloud only (`plans/parallel/tk_integration_w5.md`); generated from the preset table's wave 5 files (`crates/derm-cli/src/connect/presets/wave5/tap.json` and `kit.json`). Tap: how `derm run` points the agent at the daemon's model tap, in its launch environment only. Intent source: where derm reads what the model asked for (the tap, else the gate's hooks). Under sbx the tap is off for every agent: sbx's proxy adds the provider's credential only to requests for the provider's own host, so a request through the tap would carry none (Mac test w5, MW5-37). Boundaries: what `derm run` can start the agent under; with no `--boundary` it takes sbx, then srt, then warns and asks (case 129), and since phase 4 takes srt before sbx for an agent whose gate is registered and fails closed, until derm's kit passes the box test. Under sbx only Claude Code has derm's gate inside the VM; every kit with full-access words starts its agent with its own approvals off, so an ask there is a deny (case 83). Cursor's intent from its record hooks (note AS) is not wired yet.

| Agent id | Tap | Intent source | Boundaries |
|---|---|---|---|
| `claude-code` | `ANTHROPIC_BASE_URL`, verified at 2.1.311 | tap | sbx `claude` (full-access words: `--dangerously-skip-permissions`; derm's gate in the VM through derm's kit), srt, none |
| `codex` | Codex provider flags, verified at 0.163.0 | tap | sbx `codex` (full-access words: `--dangerously-bypass-approvals-and-sandbox`; derm's gate in the VM through derm's kit, which carries a Linux derm), srt, none |
| `gemini` | `GOOGLE_GEMINI_BASE_URL`, verified at 0.66.0 | tap | sbx `gemini` (full-access words: `--yolo`; no derm gate in the VM), srt, none |
| `pi` | none: untapped | hooks | sbx `docker.io/sbx/pi-kit:latest` (full-access words: none; derm's gate and emitter in the VM through derm's kit, a v2 mixin), srt, none |
| `cursor` | none: untapped | hooks | sbx `cursor` (full-access words: `--yolo`; derm's gate in the VM through derm's kit), srt, none |
| `amp` | none: untapped | hooks | sbx `docker.io/sbx/amp-kit:latest` (full-access words: `--dangerously-allow-all`; no derm gate in the VM), srt, none |
| `auggie` | none: untapped | hooks | srt, none (no sbx form) |
| `droid` | none: untapped | hooks | sbx `droid` (full-access words: none; derm's gate in the VM through derm's kit), srt, none |
| `kiro` | none: untapped | hooks | sbx `kiro` (full-access words: `--trust-all-tools`; derm's gate in the VM through derm's kit), srt, none |
| `rovo-dev` | none: untapped | none (outside shape) | srt, none (no sbx form) |
| `codebuff` | none: untapped | none (outside shape) | srt, none (no sbx form) |
| `opencode` | no tap row: untapped | hooks | sbx `opencode` (full-access words: none; no derm gate in the VM), srt, none |
| `hermes` | no tap row: untapped | hooks | sbx `docker.io/sbx/hermes-agent-kit:latest` (full-access words: none; no derm gate in the VM), srt, none |
| `openclaw` | no tap row: untapped | hooks | sbx `docker.io/sbx/openclaw-kit:latest` (full-access words: none; no derm gate in the VM), srt, none |
| `goose` | no tap row: untapped | hooks | srt, none (no sbx form) |
| `qwen-code` | no tap row: untapped | hooks | srt, none (no sbx form) |
| `copilot-cli` | no tap row: untapped | hooks | sbx `copilot` (full-access words: `--yolo`; derm's gate in the VM through derm's kit), srt, none |
| `crush` | no tap row: untapped | hooks | sbx `docker.io/sbx/crush-kit:latest` (full-access words: `--yolo`; no derm gate in the VM), srt, none |
| `zed` | no tap row: untapped | hooks | srt, none (no sbx form) |
| `kilo` | no tap row: untapped | hooks | srt, none (no sbx form) |
| `oh-my-pi` | no tap row: untapped | hooks | srt, none (no sbx form) |
| `continue` | no tap row: untapped | hooks | srt, none (no sbx form) |
| `grok` | no tap row: untapped | hooks | sbx grok kit at sbx-kits-contrib `1de3c1e` (full-access words: `--yolo`; no derm gate in the VM), srt, none |
| `antigravity` | no tap row: untapped | hooks | sbx `docker.io/sbx/antigravity-kit:latest` (full-access words: `--dangerously-skip-permissions`; no derm gate in the VM; no `derm run` row yet (P4-R6)), srt, none |
| `openclaude` | no tap row: untapped | hooks | srt, none (no sbx form) |
| `cline` | no tap row: untapped | hooks | srt, none (no sbx form) |
| `command-code` | no tap row: untapped | hooks | srt, none (no sbx form) |
| `kimi` | no tap row: untapped | hooks | srt, none (no sbx form) |
| `mistral-vibe` | no tap row: untapped | hooks | sbx `docker.io/sbx/vibe-kit:latest` (full-access words: `--agent auto-approve`; no derm gate in the VM; no `derm run` row yet (P4-R6)), srt, none |

Orca's ids differ for three agents: Orca says `claude`, `copilot` and `aug`; derm says `claude-code`, `copilot-cli` and `auggie`. Wave 4's install lines are in `docs/install/agents.md`; `derm connect <agent> --gate` writes most of them. The machine-readable form of this table is the preset table, one file per agent in `crates/derm-cli/src/connect/presets/` (the `coverage` field on each row; `index.json` lists the `harnesses` and the `planned` rows).

MIT. See `NOTICE` for what was copied from where.
