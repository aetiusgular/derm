# Quick start: the light tier

`derm init` sets up derm's gate for the agents you have, in one command. It needs no root, no daemon and no Docker sign-in. With no daemon running, each gate decision goes to a log file per chat.

On Linux its plan also offers an agent account, a separate user your agents run as ([agent accounts](../agent-accounts.md)). That is a second question, asked after the light tier's, and the only step that runs as root: a yes to it runs `install.sh --account` once through sudo (which asks for your password), shown in the plan with its files' hash and its undo, and then, as you, gives the account each project you registered by access list. A yes to the light tier's question never starts it. `--account <slug> --subscription <label>` names the account (default `main`, "default"); a no, or `--dry-run`, runs nothing.

This is the light tier. It gates tool calls and keeps a record of them. It does not sandbox the agent and does not see what the OS saw. For that, run [derm setup](setup.md), which adds the daemon, a boundary around the agent and the OS's own records.

## 1. Install derm

Install the `derm` binary first: [Linux](linux.md), [macOS](macos.md) or [Windows](windows.md). The gates run derm by its absolute path, never from PATH ([the agent adapters](agents.md)).

## 2. See the plan

```sh
derm init --dry-run
```

It lists the agents it found on PATH and what it would do for each. It asks nothing and writes nothing. Run it anywhere, a chat included.

## 3. Run it

```sh
derm init
```

From a terminal of your own, not inside a `derm run` chat. It shows the same plan and asks once for the light tier. On a yes:

- **Policy.** With no `~/.derm/policy.json`, it writes the default preset (`workspace-write`, see `derm setup presets`), 0600 in a 0700 folder. A policy you have is kept.
- **Gates.** For each agent whose gate is `derm hook`, it runs `derm connect <agent> --gate --write`, which shows the change and asks again before it writes.
- **Plugins.** Claude Code and Codex install derm's plugin through their own commands. `derm init` prints them; you run them. A plugin that installs from a folder (OpenCode, Kilo Code and others) needs `derm init --packages <folder of derm's source>`, or the line it prints.

Then, on Linux, the agent account's own question, whatever the answer to the first:

- **Agent account.** On a yes, `derm agents add <slug> --subscription <label>`'s route: the hash-checked `install.sh --account` as root (sudo asks for your password), then the account gets each registered project by access list, as you (`derm project remove` takes it back, and so does the account's uninstaller). It is not offered, and the plan says why, when you run `derm init` as root, when `/etc/derm/agents.json` is a file derm does not trust, or when that account is set up already. The plan names the other root steps an account needs (root's copies of `derm`, `derm-daemon` and `derm-audit-feed`, each harness installed as root, bubblewrap) and runs none of them. An account runs Claude Code, Codex and Pi; any other agent or command is refused on it unless you start that one chat with `derm run --ungated`, which has no derm gate. Its chats need Linux 6.12 or newer with Landlock on; on an older kernel the account is not offered, and the plan says how to upgrade. Off Linux the step is not in the plan.

It never writes a vendor's sandbox settings, never changes `tier.default`, and never writes over a file.

## What the light tier records

With no daemon, every gate decision is one line in the file below, and so is each call's result where derm registers the agent's post hook (Claude Code, Codex, Gemini CLI, Hermes Agent):

- `~/.derm/local/<chat>.jsonl` on Linux and macOS
- `%USERPROFILE%\.derm\local\<chat>.jsonl` on Windows

`<chat>` is the agent's session id, cleaned to letters, digits and `_ . : -` (`:` becomes `_` on Windows). Each line is chain v2: it holds the hash of the line before it, so lines chain from the first. A record holds hashes and sizes, never a tool's output or a file's content.

A line that cannot be written (the lock held for over a second, a torn last line, a folder that is a link) is not written anywhere else, and the reason is kept for the gate: a call whose decision could not be recorded is to be denied. That last step lands with the wave 6 integration; until then such a call runs as its decision said.

## What the log proves

The agent runs as you and can write this file. So:

- An edited, dropped, reordered or relabelled line shows: `derm audit verify <file>` names the first broken line.
- A cut at the end, or a whole new file, shows only against an anchor kept where the agent cannot write: `derm audit anchor`.

A file whose last line is torn or not chain v2 takes no more lines. Move it away and the chat starts a new one.

## What an ask becomes

With no daemon there is no approver, so once you have a policy every ask is a deny, in every agent ([with no policy file](agents.md#with-no-policy-file) it is the agent's own prompt, where it has one). Give what you want to run an `allow` rule in `~/.derm/policy.json`, or run [derm setup](setup.md), start the agent with `derm run` and answer in `derm watch --approve`. A setting of yours, `askFallback` in `~/.derm/asks.json`, can send an ask to the agent's own prompt where it has one; it is safe only where nothing but a person can answer that prompt ([What an ask becomes](agents.md#what-an-ask-becomes)). `derm init` says which is on.

The same holds for a chat on an agent account (`derm run --account`): keep `derm watch approve` or the Orca panel open while it works. It reads `askFallback` from a file derm writes for the chat, which the account cannot change. If derm's daemon is up but has no room for a call's record, the call is refused as busy; try it again.

## Not covered

Calls decided outside derm's Rust gate reach neither the log nor taint:

- Amp's plugin, which decides in TypeScript.
- A gate registered from an older derm's template files, which runs `node`. `derm init` and `derm doctor <agent>` name it; register it again with `derm connect <agent> --gate --write`.
- The sbx kits' hooks, for Claude Code, Copilot CLI, Droid, Cursor and Kiro (only under `derm run --boundary sbx`, which is not the light tier).

## Going further

- `derm run <agent> --tier standard` gives Claude Code and Codex their own sandbox from your policy, once your derm has their rows. `derm run` delivers it; a settings file of yours would not hold, since a project file beats it.
- `derm setup` for the daemon, the boundary, the model tap and the OS records.

## What derm stops by default

Moved from the README on 18 Dec 2026, unchanged but for link paths.

Then use your agent as you always do. derm checks each tool call first. For a sandbox around the agent as well, run `derm setup` once and start the agent with `derm run claude-code --boundary srt` ([setup](setup.md)).

What derm stops by default, grouped the way macOS groups app access ([permissions](../permissions.md)):

| Permission | Default |
|---|---|
| Project folder | allowed; pushes, deploys and installs ask |
| Other folders | file reads allowed; under the sandbox, writes refused |
| Secrets (`~/.ssh`, `~/.aws`, `.env`) | ask; unreadable under the sandbox |
| Files that run later (git hooks, CI, shell start-up files) | ask |
| Network | under the sandbox, only the model's host and the hosts you add |
| Running downloaded code (`curl ... \| sh`, new packages) | ask |
| Computer use | off |
| derm itself | ask, and the commands that change derm are denied |

Without the sandbox derm sees each tool call, not every program the agent starts. The sandbox is what makes these hold for everything.

Status: released on GitHub ([releases](https://github.com/aetiusgular/derm/releases)): Linux x86_64 as a static tarball and a `.deb`, macOS as a signed, notarized zip, and on macOS through Homebrew (`brew install aetiusgular/tap/derm`). The gates install from this repository: Claude Code and Codex take it as a plugin marketplace by name, the others from a folder of the release's source ([the agents](agents.md)); none is on npm yet. Tested in a Linux cloud workspace, on a Linux box (Pi in the TUI and in Orca, OpenCode, the systemd user unit) and on a Mac (the Claude Code and Codex plugins, the released zip and the Homebrew install). Built in parallel lanes; each crate and package says which lane owns it (`scripts/lane-ownership.json`).
