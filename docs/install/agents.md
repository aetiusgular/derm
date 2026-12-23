# The agent adapters

`derm setup` registers each installed agent's gate for you, through `derm connect`, one question each, after writing a policy from a preset ([derm setup](setup.md)). The table below is the same by hand.

Each adapter is the gate inside one agent: it reads `~/.derm/policy.json` before every tool call and answers allow, ask or deny in that agent's own terms. An `ask` goes to the daemon's approver (`derm watch --approve`) and is a deny when nobody answers there ([What an ask becomes](#what-an-ask-becomes)). The adapters live in `packages/` of this repository; none is on npm yet (`@aetiusgular/derm-*` when they are).

Write the policy before you register an adapter. With no `~/.derm/policy.json` every call not on the reject list asks. With no approver open, an agent that has a prompt of its own then shows that, and the others deny every tool call ([With no policy file](#with-no-policy-file)). These have one, which `askFallback` can use too: Claude Code, Pi, oh-my-pi, Gemini CLI, Hermes Agent, OpenClaw, OpenClaude, Qwen Code, GitHub Copilot CLI, Grok Build, Antigravity CLI, Amp and Cline CLI. The others have none: Codex, OpenCode, Kilo Code, Droid, Command Code, Kimi Code, Auggie, Cursor, goose, Mistral Vibe, Crush and Kiro CLI. (Cursor has one for an MCP call, which it decides in `beforeMCPExecution`, and none for its other tools.) The format is in [the policy contract](../../contracts/policy.md).

Claude Code and Codex take the published repository as a plugin marketplace by name. The other agents install from a folder: the source of a release, or a clone.

Install derm itself first. Since wave 5b every gate runs `derm hook <agent>` (or, in Pi, oh-my-pi, OpenCode, Kilo Code, OpenClaw and Cline CLI, `derm gate serve`) by derm's absolute path, never from PATH (rules case 227). `derm connect <agent> --gate --write` writes that path from the derm you run it with, and needs no `--hook` for the agents below that use it. The Claude Code, Codex and Gemini plugins and the in-process plugins find derm in `~/.local/bin`, then Homebrew (`/opt/homebrew/bin` or `/usr/local/bin` on macOS, `/home/linuxbrew/.linuxbrew/bin` or `/usr/local/bin` on Linux), then `/usr/bin`, and run it only when only you or root can write it and its folder. On macOS Homebrew's installer leaves its folders writable by the `admin` group when you are an admin; derm trusts that group on those folders, and only when you are in it. Any admin account on the Mac can then replace derm there without a password, as it can every Homebrew tool on your PATH; on a Mac with a second admin account, install derm in `~/.local/bin` instead. Any other group or access list that lets someone else write refuses it, and the gate then blocks every call and says why. Homebrew on Linux makes its folders writable by your own group, which derm does not trust yet. The first derm that is there decides: when it is refused, the gate blocks and names it, and never goes on to the next folder's derm (fix that one or remove it). For a Homebrew derm, `derm connect --gate` writes Homebrew's stable path (`/opt/homebrew/opt/derm/bin/derm`), which `brew upgrade` keeps pointing at the current version; a line that names a version folder an upgrade removed runs nothing, and `derm doctor <agent>` names it.

```sh
# The source of a release (GitHub's "Source code (tar.gz)" of the tag)
v=<version>
curl -L -o derm-$v-src.tar.gz https://github.com/aetiusgular/derm/archive/refs/tags/v$v.tar.gz
tar -xzf derm-$v-src.tar.gz && cd derm-$v

# Or a clone
git clone https://github.com/aetiusgular/derm && cd derm
```

GitHub makes the source archive from the tag on request: it is not in `SHA256SUMS` and has no attestation. Where that matters, use a clone and `git checkout v<version>`.

| Agent | Install | Fails open? |
|---|---|---|
| Claude Code | `claude plugin marketplace add 'aetiusgular/derm#v<version>'`, then `claude plugin install derm@derm` (from a folder: `claude plugin marketplace add "$PWD"`) | No: `onFailure: "block"` |
| Codex | `codex plugin marketplace add aetiusgular/derm --ref v<version>`, then `codex plugin add derm@derm`, then trust both hooks in `/hooks` (from a folder: `codex plugin marketplace add "$PWD"`). After every update of the plugin start `codex` once and choose "Trust all and continue" | From Codex 0.173.0 no: `onFailure: "block"`. Before that, and with the plugin of derm 0.2.1 and earlier, yes: Codex lets a call through when its hook process dies. `derm doctor codex` says which holds |
| Pi | `pi install "$PWD/packages/derm-pi"` (Pi cannot install a subfolder of a git source) | No: Pi blocks on a handler error |
| oh-my-pi | `omp install "$PWD/packages/derm-pi"` | No |
| OpenCode | add `"file://$PWD/packages/derm-opencode-plugin"` to `plugin` in `~/.config/opencode/opencode.json` (see `opencode.fragment.json`) | No |
| Kilo Code | add `"file://$PWD/packages/derm-kilo-plugin"` to `plugin` in `~/.config/kilo/kilo.json` | No |
| Gemini CLI | `gemini extensions install "$PWD/packages/derm-gemini-extension" --consent`, then save the user policy derm prints (`derm connect gemini --rules --print > ~/.gemini/policies/derm.toml`) | Yes: Gemini lets a call through on every hook failure; the policy file is the second layer |
| Hermes Agent | `cp -r packages/derm-hermes-plugin ~/.hermes/plugins/derm && hermes plugins enable derm`, then `derm connect hermes --gate --write` (writes `derm-path` beside `derm_gate.py`; the plugin runs derm by that path) | No: it blocks every call while it has no derm it can trust |
| OpenClaw | `openclaw plugins install --link "$PWD/packages/derm-openclaw-plugin" --force`, then `openclaw plugins enable derm` | No |
| OpenClaude | `derm connect openclaude --gate --write` (`~/.openclaude/settings.json`) | Yes: a killed or timed-out hook lets the call run; no switch |
| Qwen Code | `derm connect qwen-code --gate --write` (`~/.qwen/settings.json`, or under `QWEN_HOME`) | Yes, no switch |
| Droid | `derm connect droid --gate --write` (`~/.factory/settings.json`; a `~/.factory/hooks.json` turns it off) | Yes, no switch |
| Command Code | `derm connect command-code --gate --write` (needs an account; unverified) | No: `failClosed: true` |
| Kimi Code | `derm connect kimi --gate` prints the `[[hooks]]` entry for `~/.kimi-code/config.toml`; add it by hand | Yes, no switch; one unknown key drops every hook |
| Auggie | `derm connect auggie --gate --write` (needs an account; unverified) | Yes, no switch |
| GitHub Copilot CLI | `derm connect copilot-cli --gate --write` (`~/.copilot/hooks/derm.json`) | On a timeout only: a crashed hook denies |
| Grok Build | `derm connect grok --gate --write` (`~/.grok/hooks/derm.json`, compat imports off) | No from 1.0.71 (`failClosed`); yes on 1.0.70 |
| Cursor | `derm connect cursor --gate --write` (`~/.cursor/hooks.json`, beside Orca's entries; unverified) | No: `failClosed: true` |
| Antigravity CLI | `derm connect antigravity --gate --write` (a named hook in `~/.gemini/config/hooks.json`; unverified) | Not known |
| goose | `derm connect goose --gate --write` (a plugin folder under `~/.agents/plugins/`) | No: `on_failure: "block"` |
| Mistral Vibe | `derm connect mistral-vibe --gate --write` (`~/.vibe/hooks.toml`) | No: `strict = true` |
| Crush | `derm connect crush --gate --write` (`~/.config/crush/crush.json`) | Yes, no switch; sub-agents fire no hook |
| Kiro CLI | `derm connect kiro --gate --write` (`~/.kiro/hooks/derm.json`; unverified) | No: any exit but 0 blocks |
| Amp | copy `packages/derm-amp-plugin/src` without its tests to `~/.config/amp/plugins/derm/` (Amp refuses a plugin that resolves outside its folder; needs an account; unverified) | Not known |
| Cline CLI | copy `packages/derm-cline/package.json` and `src` without tests to `~/.cline/plugins/derm/` | Yes: a hook that throws or takes over 3 s is ignored, and five in a row turn the plugin off |
| Any other CLI agent | `derm run --boundary <sbx\|srt\|none> -- <command>`: no gate inside it, the boundary and the audit outside | n/a |

In print mode (`-p`) Cursor CLI still asks its own approval for an MCP call derm allows and, with no one to answer, rejects it; `--force` lets it run, and derm's denies still hold there (Mac test w5b). derm's allow means "not blocked" in Cursor (rules case 72).

Cursor's CLI also runs Claude Code's hooks, derm's plugin hook included, wherever the plugin is enabled (Cursor's "third-party hooks", on by default: [Third-party hooks](https://cursor.com/docs/reference/third-party-hooks)). derm's Claude Code hook knows Cursor's input: when derm's own Cursor gate is registered in `~/.cursor/hooks.json`, failing closed, it gives no decision and the Cursor gate decides, once; when it is not, it blocks every Cursor call and says to run `derm connect cursor --gate`, or to turn off Third-Party Imports in Cursor's settings. `derm run cursor` starts `cursor-agent` with a chat token, so an ask reaches `derm watch --approve`.

Codex pins the marketplace to the release's tag with `--ref v<version>` (OpenAI, [Build plugins](https://developers.openai.com/codex/plugins/build.md); `derm status` prints it with your version). Claude Code pins it with `#v<version>` ([Add a marketplace](https://code.claude.com/docs/en/plugins/install); `derm status` prints it with your version). Without that its marketplace follows the repository's default branch, which can be ahead of the release you installed. The folder installs (`--link`, `file://`, `pi install <folder>`) read the folder in place, so keep it where it is.

## Claude Code under managed settings

`packages/derm-claude-plugin/managed-settings.fragment.json` force-enables `derm@derm` and lets only managed hooks run. On its own it names the marketplace `derm` but not where `derm` comes from, so a marketplace someone else adds under that name could supply the plugin (open item S16). Pin the source in the same managed file: a managed `extraKnownMarketplaces` entry replaces a same-name entry from any lower scope, and the `strictKnownMarketplaces` allowlist matches a marketplace by its source, not its name ([Manage Claude Code plugins for your organization](https://code.claude.com/docs/en/plugins/org)).

```json
{
  "extraKnownMarketplaces": {
    "derm": { "source": { "source": "github", "repo": "aetiusgular/derm" } }
  },
  "strictKnownMarketplaces": [
    { "source": "github", "repo": "aetiusgular/derm" },
    { "source": "skills-dir" }
  ],
  "enabledPlugins": { "derm@derm": true }
}
```

Add the other marketplaces you allow to `strictKnownMarketplaces` (an allowlist blocks every source it does not name, the official marketplace included). For a clone on disk, use `{ "source": "directory", "path": "/abs/path/derm" }` in both places. As written above, the marketplace follows the default branch; to stay on a release, use a clone checked out at its tag. Set `"disableSideloadFlags": true` as well, or `claude --plugin-dir` can still load another copy for a session. Not yet run on a managed machine.

`derm status` lists each agent it knows, whether its gate is registered, and whether that agent fails open. The full coverage, built and planned, is in the [README](../../README.md#harness-coverage); each agent's hook contract in [`contracts/hook-dialects.md`](../../contracts/hook-dialects.md).

## What an ask becomes

Your policy's `ask` is a question for you. derm puts it to `derm watch --approve`, which you keep open in a terminal of your own. A yes there runs the call. A no, no answer in time, no approver open or no way to reach one is a deny, in every agent, and the agent is told why and what you can do. That is derm's gate answering. A gate that crashes or runs out of time gives no answer, and some agents then run the call: `derm status` says which fail open.

Some chats can never reach the approver. There every ask is a deny, so give what you want to run an `allow` rule:

| Chat | Agents |
|---|---|
| Not started by `derm run` or `derm acp` (no chat token), or with no daemon running (the light tier) | all |
| Under `derm run --boundary srt` on Linux | all: the way out of srt carries records, not questions. `derm acp` itself runs outside srt, so what the agent asks it does reach the approver |
| Any | Cline CLI: it gives derm's plugin 3 seconds, too short to wait for you |
| In full access | all, as before ([derm setup](setup.md), "Asks with no one to answer") |

### With no policy file

With nothing at `~/.derm/policy.json` you have given derm no rules to keep, so an ask no approver was there to answer goes to the agent's own prompt, where it has one. Once a policy file exists, one derm can read or not, such an ask is refused. A project's files, the agent's settings and variables do not count. On an agent account or under the agents' user, and in an sbx VM, it is always refused. Under srt it is what `derm run` found when the chat started. A home folder whose disk is not mounted looks like one with no policy file. `{ "version": 1, "askFallback": "refuse" }` in `~/.derm/asks.json` refuses it here too.

A tool call that names `~/.derm` asks, so an agent does not delete or move your policy with no one asked. A script that runs as you can: it can delete the file, and your rules with it, or write rules of its own. derm does not hold against a program running as you.

**The agent's own prompt instead.** Write `~/.derm/asks.json`, beside your policy and writable by you alone (`chmod 600`):

```json
{ "version": 1, "askFallback": "harness" }
```

An ask no approver was there to answer then goes to the agent's own prompt, where it has one. An approver's no, and a question that timed out there, stay a deny. This is safe only where nothing but a person can answer that prompt: whatever else can answer it can say yes to what your policy wanted to ask you.

Claude Code's auto mode: before 2.1.211 it could answer derm's question for you for some shell commands ([changelog](https://code.claude.com/docs/en/changelog)). On current versions Claude Code's docs say the question normally goes to the prompt, with exceptions: a subagent handing back its result, for one, runs without it ([hooks](https://code.claude.com/docs/en/hooks)). In tests on 2.1.337 with a stand-in model, auto mode did not answer it. Other versions were not tested, nor was the server-side check auto mode normally uses. Auto mode is not the only thing that can answer that prompt, so turn this setting on only where you know that only a person can.

The setting is read from that file and nowhere else. It is off when the file is missing, a link, not yours alone or not valid, when your policy file cannot be used (having none is fine, but not on an agent account), and in an sbx VM. A chat on an agent account, or under the agents' user, reads your choice from a file derm writes when the chat starts, which the account cannot change: a change of yours counts from the next chat. An older derm does not read the file: it keeps your policy and shows the agent's prompt as it always did. `derm status`, `derm init` and `derm doctor` say which is on. Cline's plugin is installed as a copy: install it again to get this behaviour.

## Upgrading to this version

- **Update derm before its plugins.** A newer plugin with an older derm refuses every call until derm is updated.
- **Close every chat first.** A chat an older `derm run` started has no file this version reads. Its calls are refused, with the reason, until you restart it.
- **`DERM_POLICY` is read by `derm run` only.** If you set it in your shell and start an agent without `derm run`, every call is refused until you move the file into `~/.derm` and name it in `~/.derm/gate.json` (`{ "version": 1, "policy": "strict.json" }`, `chmod 600`), or unset the variable. `derm status` names the policy a gate reads.
- **A policy of your own lives in `~/.derm`.** `gate.json` names it by its file name, and `DERM_POLICY` for `derm run` by its absolute path. `derm run` does not start with one kept anywhere else, or with a link.
- **One variable still counts, on macOS under `--boundary srt`.** The gates of agents other than Claude Code find their chat by `DERM_CHAT_ID`, which `derm run` sets. The sandbox opens only that chat's own file, so with another chat's name every call is refused.
- **An older derm does not know `gate.json`** and reads `~/.derm/policy.json`. While one is still in use, keep your strictest rules there.
- **A tool call that names `~/.derm` asks**, so one that names your policy file there does too. In a chat whose folder is `~/.derm`, every call your rules allow asks. If `~/.derm/policy.json` is a link, most paths to the file it leads to ask as well, but not all: keep it a plain file. This checks what a call says, not what a program does once it runs.
- **None of this protects you from a project you trust.** It can run commands as you through hooks of its own. `claude -p` does not ask whether you trust a folder: running it in one you have not checked is unsafe.
- **Crush:** if you set `XDG_CONFIG_HOME` or `XDG_DATA_HOME` yourself, some of its MCP calls now ask.
- **The plugins for Codex, Gemini CLI, Pi, oh-my-pi, OpenCode, Kilo Code, OpenClaw, Amp and Cline run only an installed derm**: `~/.local/bin`, Homebrew's folder, `/usr/local/bin` or `/usr/bin`. A derm kept elsewhere (`~/.cargo/bin`, a checkout) no longer serves them, also under `derm run`, which warns. In Codex, `derm run` has the gate run by the derm that you start.
- **`HOME` must be your account's home folder** for `derm run`, `acp`, `connect`, `init` and `setup`. They stop and say so when it is not.

## Files that run later

An `allow` rule for a write or a shell tool still asks when the call writes, or a command names, a file that runs later without anyone starting it: agents' settings, hooks and MCP files, git hooks, CI files, editor folders, shell start-up files, package managers' settings, systemd user units, autostart entries and LaunchAgents. A file tool's path is checked where it really leads, and a path that is not plain asks: one longer than 4,096 characters, with quotes or spaces at its ends, with a control character, with a backslash (except on Windows), with a variable at its start, or an address derm does not know. A name with an invisible character, a special space or letters not in Unicode's composed form asks unless that exact file is already there, so a macOS screenshot can be edited, and asks when it is moved to a new name. A shell command that only reads such a file asks too (`cat .npmrc`), and no `allow` rule lifts that. Every field of an edit that names a path counts, and every file in a patch. A patch (`apply_patch`, Hermes's `patch`) runs only when the whole of it is in Codex's own format; any other form asks: a unified diff, text before or after, a looser spelling, an `Environment ID` line. **oh-my-pi's own write and edit tools, `lsp` and `notebook` pass only with one path and plain text.** Every other field or body asks: we could not check what those tools do with one, or what they usually send, so they may ask every time. An MCP tool is looked at unless its name starts with a word that says it reads (`get_`, `read_`, `list_`), so one that writes under such a name may not be seen. derm's own code counts too: the package of the gate that is running, and derm's installed programs. If you work on that package in the clone you installed from, every write there asks, and so does a shell command that names the package; the rest of the clone does not. Install from a second clone to avoid that. `package.json` and `Makefile` do not ask. A script an agent runs can still write any of these files, and so can a shell command through a link that is already there: use a sandbox or keep the shell on `ask`.

## Before you rely on it

- Text typed into a program that is already running in Codex's shell (`write_stdin`) never reaches derm. So allowing or approving an interactive `bash` or `python3` allows whatever is typed into it later.
- A gate inside an agent runs with the agent's rights and in the agent's environment. It stops calls; it is not a sandbox. Use `derm run --boundary srt` or `sbx` for one.
- The chat token `derm run` gives an agent is in the agent's environment, so the agent's own shell can read it (by design: it can only post into its own chat).
- An approver started outside the agent's process tree can still answer the agent's asks (open finding S2). Run `derm watch --approve` only from your own terminal.
