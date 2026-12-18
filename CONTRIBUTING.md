# Contributing

Issues and pull requests are welcome. Read [the known security limits](docs/security-limits.md) before you change the gate.

## Build

`cargo test --workspace`, `npm ci --ignore-scripts`, `npx tsc --noEmit`, `npx vitest run`, `python3 -m unittest discover -s packages/derm-hermes-plugin/tests`. Node 22.19 or later (the hooks and `library/cli.ts` run through Node's type stripping); CI runs Node 24. The release artifacts are built by `.github/workflows/release.yml` (`packaging/`).

| Path | What |
|---|---|
| `crates/derm-core` | Shared types: policy, event, token; the Rust matcher |
| `crates/derm-daemon` | The OTLP receiver, the activity log, the socket server, the approval channel; computer use served on macOS (`derm-daemon cu-mcp`); the Mac collector's registration (`derm-daemon collector-plan`) |
| `crates/derm-cli` | `derm connect`, `derm run`, `derm watch`, `derm status`, `derm cu`, `derm acp` and `derm doctor` (the last two wave 4's). The preset table is one file per agent in `src/connect/presets/` |
| `crates/derm-audit-linux` | The Linux OS feed from auditd (`derm-audit-feed`) |
| `packages/derm-pi` | The Pi package (also oh-my-pi's): gate, emitter, memory extension |
| `packages/derm-claude-plugin`, `derm-codex-plugin`, `derm-opencode-plugin` | Claude Code, Codex and OpenCode adapters. Every gate decides in Rust (`derm hook`, `derm gate serve`). `derm-claude-plugin/src/core/` is the canonical copy of what is left of the TypeScript hook core: the small files the plugins still carry, and the matcher, which only derm-gemini-extension's policy printer reads |
| `packages/derm-gemini-extension`, `derm-hermes-plugin`, `derm-openclaw-plugin`, `derm-kilo-plugin` | Gemini CLI, Hermes Agent, OpenClaw and Kilo Code adapters (wave 2) |
| `packages/derm-amp-plugin`, `derm-cline` | Wave 4's plugins: Amp's, and Cline's with its approval-file responder. (The command hooks wave 4 wrote for fourteen agents, `derm-hooks-claude-compat` and `derm-hooks-native`, were replaced by `derm hook <agent>` in wave 5b and deleted on 19 Nov 2026.) |
| `library/` | Schema, validator, exports, catalog, takedowns (`library/takedown/`, logged in `library/TAKEDOWNS.md`); the registry mirror (`library/mirror/`), publish (`library/publish/`), trust records (`library/trust/`), the static browser (`library/site/`) |
| `contracts/` | What the parts agree on, with fixtures; `hook-dialects.md` for wave 4's agents |
| `tests/cli-contract/` | Checks against the real harness CLIs with fake model servers |
| `tests/integration/` | Cross-lane checks with the real daemon, `derm` and Pi |
| `tests/measure/` | The benchmark's scripts and results |
| `macos/` | The activity collector and the computer-use helper, own workspaces; not in the release |
| `docs/`, `packaging/` | The docs pages; the `.deb`, the release checks and the NOTICE generator |

Install the gates: one line per agent in [docs/install/agents.md](docs/install/agents.md). The library's commands run with Node, not as `derm` subcommands yet: `node library/cli.ts validate|export|takedown`, `node library/publish/cli.ts publish <entry-dir> --library <clone>` (prints the pull request's steps unless `--open-pr`), `node library/mirror/cli.ts pull --out <dir>`, `node library/trust/cli.ts record|scan|osv|pin`, `node library/site/build.ts <out-dir>` ([the library's page](docs/verbs/library.md)). Report a catalog entry with the "Report an entry" issue form.
