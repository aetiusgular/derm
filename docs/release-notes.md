# Next release

- **On Linux, a Claude Code chat that another program drives no longer starts on an agent account.** Until this version such a chat (Orca's own chats, an SDK app, anything that starts `claude --input-format stream-json`) started with a warning that the program can turn derm's gate off. `derm run` now refuses it, `--ungated` too, and says why: derm cannot ask Anthropic which plan the account is signed in with, and a Team or Enterprise organization's settings would outrank derm's gate. **Orca's Claude Code chats on agent accounts stop working.** Claude Code chats you start yourself, and chats with no account, are not affected.
- **On Linux, a Codex chat that another program drives still does not start on an agent account.** derm can now ask OpenAI which plan an account's Codex sign-in is on: `derm agents plan <slug>` asks, as the account and through a sign-in tunnel of its own, and says whether such a chat could start on it (a personal plan, or an API key, which has no plan; not Team, Business, Enterprise, Edu or another workspace's, nor a plan derm cannot read, nor no answer). Each check renews a ChatGPT sign-in (an API key has nothing to renew) and is recorded (`signin.plan`).
- **On Linux, `sudo derm agents policy <slug> --write` now also renews the account's Codex sign-in.** It asks OpenAI the plan as above and pins root's Codex policy file to that sign-in: its login method, its ChatGPT account and Codex's own ChatGPT backend, which a company's cloud settings cannot change. With no passing check (no Codex sign-in yet, or no answer) it writes Codex's file unpinned and says so; sign the account in to Codex and run it again.
- **Known limit:** the pin of a ChatGPT account rests on OpenAI's backend tying a sign-in's token to the account it names; derm cannot check that. And the check counts OpenAI's answer only when Codex rewrote its stored sign-in, which shows that the file was written, not that the plan in it is new; another chat's renewal at the same moment would look the same.

- **derm's gate reads your policy, daemon and token from your own files, not from variables, on your own account.** Close every chat before you upgrade, and see [Upgrading](install/agents.md#upgrading-to-this-version) if you set `DERM_POLICY`.
- **One exception, on macOS under `--boundary srt`.** There the gates of agents other than Claude Code find their chat by `DERM_CHAT_ID`. The sandbox opens only that chat's own file, so another chat's name gets every call refused.
- **With no policy file, an ask nobody answers goes to the agent's own prompt**, where it has one. Once `~/.derm/policy.json` exists it is refused ([With no policy file](install/agents.md#with-no-policy-file)).
- **derm does not protect you from a project you trust.** Such a project can run commands as you through its own Claude Code hooks, and derm's gate does not see or stop those. `claude -p` does not ask whether you trust a folder, so running it in one you have not checked is unsafe, with derm or without it.
- **OpenCode, Kilo Code, OpenClaw and oh-my-pi are unverified for edits under a policy file.** Nobody has yet checked, with the real agents, that derm's gate decides their file edits as your policy says.

# derm v0.1.3

One fix from the release check of v0.1.2 (3 Nov 2026). No change to the policy, the gates' decisions or the protocol.

## Changes since v0.1.2

- **`derm status`** printed each registration note cut at 160 characters, so the commands at the end of a long note (Codex's remove-then-add for a marketplace that is not derm's, or one pinned to another release, and Pi's install hint) did not show whole. Notes now print whole, still with every control character escaped. A registered agent that still needs something done (a Codex marketplace pinned to another release) now shows its note too; `derm status --json` marks it with `registeredNote`.

# derm v0.1.2

Fixes from the recheck of v0.1.1 (3 Nov 2026). No change to the policy, the gates' decisions or the protocol. v0.1.1's draft is replaced by this release; its changes are below.

## Changes since v0.1.1

- **`derm status` for Codex** told anyone with a `~/.codex/config.toml`, which is every Codex user, to run `codex plugin add derm@derm`, which fails until derm's marketplace is configured. It now names `codex plugin marketplace add aetiusgular/derm --ref v0.1.2` first, until `[marketplaces.derm]` is in the file.
- **The agents page** says to write `~/.derm/policy.json` before registering an adapter: with no policy every call asks, so Codex, OpenCode and Kilo Code deny every tool call unless `derm watch --approve` answers, and the other agents prompt before every call.

# derm v0.1.1

Fixes from the release check of v0.1.0 (3 Nov 2026). No change to the policy, the gates' decisions or the protocol.

## Changes since v0.1.0

- **Linux, a shell with no `XDG_RUNTIME_DIR`** (Tailscale SSH, and any route that skips PAM's `pam_systemd`): `derm status`, `derm watch` and `derm run` looked for the daemon in `~/.derm/run` while the systemd user unit listens in `/run/user/<uid>`, and said "not reachable". derm now takes `/run/user/<uid>` when the variable is unset and that folder is yours and 0700, in the daemon, the CLI, `derm connect`'s log and `derm-audit-feed`. An empty or relative `XDG_RUNTIME_DIR` counts as unset (0.1.0 put the socket in a relative `derm/` folder). `derm run --boundary none` also names the socket it used to the agent's hooks (`DERM_DAEMON_SOCKET`), so a hook reaches the daemon that gave it its chat token whatever the agent's environment holds.
- **`derm watch report` on a Mac** said "truncated" over an empty log: an absent collector (none ships yet) counted as a cut-short reply. It no longer does; a timeout or a reply that stopped mid-way still does, and the collector line says why.
- **`derm status`** gives install lines that work without a clone: `claude plugin marketplace add aetiusgular/derm` and `codex plugin marketplace add aetiusgular/derm`; for Pi, a folder of the release's source (`docs/install/agents.md`).
- **The macOS zip** unpacks to one folder, `derm-<version>-macos/`, as the Linux tarball does. Safari named 0.1.0's folder `derm-0` and merged a second download into it.
- `derm connect` reads the daemon's token with the same checks as `derm run` (a regular file you own, 0600), and `derm-audit-feed rules --uid <n>` no longer takes the caller's `XDG_RUNTIME_DIR` for another user's rules.
- `derm status` pins the Codex marketplace to the release's tag (`--ref v0.1.1`).
- The README, the install pages and the comments in the launchd plist and the tarball's systemd unit describe the published release, not the build.

Earlier notes follow.

# derm v0.1.0


The first release. derm is a skin for AI agents: a gate, a boundary and an audit around any coding agent.

## In this release

- `derm`, `derm-daemon` and, on Linux, `derm-audit-feed`.
- Linux x86_64: static binaries in `derm-0.1.0-x86_64-unknown-linux-musl.tar.gz`, and `derm_0.1.0_amd64.deb` with the systemd user unit, installed and not enabled.
- macOS: `derm-0.1.0-macos.zip`, universal binaries, signed with a Developer ID and the hardened runtime, notarized. A ticket cannot be stapled to a bare binary, so the first run of each binary needs a network connection while Gatekeeper looks the ticket up.
- Gates for Claude Code, Codex, Pi, oh-my-pi, OpenCode, Kilo Code, Gemini CLI, Hermes Agent and OpenClaw (`docs/install/agents.md`).
- The library: a catalog in the official MCP registry's format, its validator, exports, mirror, publish, trust records and takedowns.

On macOS also through Homebrew: `brew install aetiusgular/tap/derm`.

Check a download against `SHA256SUMS`. The Linux files carry GitHub build provenance: `gh attestation verify <file> --repo aetiusgular/derm`.

## Not in this release

- The macOS activity collector and the computer-use helper (built from `macos/`, not shipped).
- aarch64 Linux.
- The adapters on npm.
- The coverage wave: the gates for OpenClaude, Qwen Code, Droid, Command Code, Kimi Code, Auggie, Copilot CLI, Grok Build, Cursor, Antigravity, goose, Mistral Vibe, Crush, Kiro, Amp, Cline, Continue, Rovo Dev and Codebuff, `derm acp` and `derm doctor`.

## Known issues

- **S2 (high):** an approver started outside an agent's process tree (a double fork, `setsid`, a terminal multiplexer) can answer that agent's `ask`s. Run `derm watch --approve` only from your own terminal. This is why computer use is not shipped.
- Codex and Gemini CLI let a call through when their hook crashes; `derm status` says "fails open" for them.
- The single-underscore tool name forms of OpenCode, Kilo and oh-my-pi cannot tell `exa_evil` from `exa`: give servers names without `_` or `-` there.
- The redactors are best-effort.
- The full list, with each item's risk and owner, is in the README.
