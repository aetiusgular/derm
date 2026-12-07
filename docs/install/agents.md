# The agent adapters

Each adapter is the gate inside one agent: it reads `~/.derm/policy.json` before every tool call and answers allow, ask or deny in that agent's own terms. An `ask` goes to the daemon's approver (`derm watch --approve`) and is a deny when nobody answers there ([What an ask becomes](#what-an-ask-becomes)). The adapters live in `packages/` of this repository; none is on npm yet (`@aetiusgular/derm-*` when they are).

Write the policy before you register an adapter. With no `~/.derm/policy.json` every call not on the reject list asks, and goes to the agent's own prompt when no approver is there. Once the file exists, readable or not, such an ask is a deny. Some agents have a prompt of their own that this and `askFallback` can use: Claude Code, Pi, oh-my-pi, Gemini CLI, Hermes Agent and OpenClaw. The others have none: Codex, OpenCode and Kilo Code. There every call is denied until you write a policy or answer in derm. The format is in [the policy contract](../../contracts/policy.md).

Claude Code and Codex take the published repository as a plugin marketplace by name. The other agents install from a folder: the source of a release, or a clone.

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
| Codex | `codex plugin marketplace add aetiusgular/derm --ref v<version>`, then `codex plugin add derm@derm`, then trust both hooks in `/hooks` (from a folder: `codex plugin marketplace add "$PWD"`) | Yes: Codex lets a call through when its hook process dies |
| Pi | `pi install "$PWD/packages/derm-pi"` (Pi cannot install a subfolder of a git source) | No: Pi blocks on a handler error |
| oh-my-pi | `omp install "$PWD/packages/derm-pi"` | No |
| OpenCode | add `"file://$PWD/packages/derm-opencode-plugin"` to `plugin` in `~/.config/opencode/opencode.json` (see `opencode.fragment.json`) | No |
| Kilo Code | add `"file://$PWD/packages/derm-kilo-plugin"` to `plugin` in `~/.config/kilo/kilo.json` | No |
| Gemini CLI | `gemini extensions install "$PWD/packages/derm-gemini-extension" --consent`, then save the user policy it prints (`node bin/derm-gemini-policy.mjs`) | Yes: Gemini lets a call through on every hook failure; the policy file is the second layer |
| Hermes Agent | `cp -r packages/derm-hermes-plugin ~/.hermes/plugins/derm && hermes plugins enable derm` (Node on Hermes's PATH) | No |
| OpenClaw | `openclaw plugins install --link "$PWD/packages/derm-openclaw-plugin" --force`, then `openclaw plugins enable derm` | No |
| Any other CLI agent | `derm run --boundary <sbx\|srt\|none> -- <command>`: no gate inside it, the boundary and the audit outside | n/a |

Codex pins the marketplace to the release's tag with `--ref v<version>` (OpenAI, [Build plugins](https://developers.openai.com/codex/plugins/build.md); `derm status` prints it with your version). Claude Code pins it with `#v<version>` ([Add a marketplace](https://code.claude.com/docs/en/plugins/install)). Without that its marketplace follows the repository's default branch, whose plugin needs a newer derm than the release: do not mix them. The folder installs (`--link`, `file://`, `pi install <folder>`) read the folder in place, so keep it where it is.

## Claude Code under managed settings

`packages/derm-claude-plugin/managed-settings.fragment.json` force-enables `derm@derm` and lets only managed hooks run. On its own it names the marketplace `derm` but not where `derm` comes from, so a marketplace someone else adds under that name could supply the plugin (open item S16). Pin the source in the same managed file: a managed `extraKnownMarketplaces` entry replaces a same-name entry from any lower scope, and the `strictKnownMarketplaces` allowlist matches a marketplace by its source, not its name ([Manage Claude Code plugins for your organization](https://code.claude.com/docs/en/plugins/org)).

```json
{
  "extraKnownMarketplaces": {
    "derm": { "source": { "source": "github", "repo": "aetiusgular/derm", "ref": "v<version>" } }
  },
  "strictKnownMarketplaces": [
    { "source": "github", "repo": "aetiusgular/derm", "ref": "v<version>" },
    { "source": "skills-dir" }
  ],
  "enabledPlugins": { "derm@derm": true }
}
```

Add the other marketplaces you allow to `strictKnownMarketplaces` (an allowlist blocks every source it does not name, the official marketplace included). For a clone on disk, use `{ "source": "directory", "path": "/abs/path/derm" }` in both places. Put your release in both `ref`s: without one the marketplace follows the default branch, and the allowlist takes only a source with the same `ref`. Set `"disableSideloadFlags": true` as well, or `claude --plugin-dir` can still load another copy for a session. Not yet run on a managed machine.

`derm status` lists each agent it knows, whether its gate is registered, and whether that agent fails open. The full coverage, built and planned, is in the [README](../../README.md#harness-coverage); each agent's hook contract in [`contracts/hook-dialects.md`](../../contracts/hook-dialects.md).

## What an ask becomes

Your policy's `ask` is a question for you. derm puts it to `derm watch --approve`, which you keep open in a terminal of your own. A yes there runs the call. A no, no answer in time, no approver open or no way to reach one is a deny, in every agent, and the agent is told why and what you can do. The one exception: with no `~/.derm/policy.json` at all, an ask no approver was there to answer goes to the agent's own prompt, outside srt and sbx. It does not when `DERM_POLICY` is set, even to nothing, nor for an account with no entry in the system's user list, as in some containers: derm cannot tell there that you have no policy. Whatever else can answer that prompt can then say yes to anything. That is derm's gate answering. A gate that crashes or runs out of time gives no answer, and some agents then run the call: `derm status` says which fail open.

Only a chat started with `derm run --boundary none` can reach the approver. In these every ask is a deny once you have a policy, so give what you want to run an `allow` rule:

| Chat | Agents |
|---|---|
| Started without `derm run` | all |
| Under `derm run --boundary srt` or `sbx` | all |
| With no daemon running, or `--no-daemon` | all |
| With no `derm watch --approve` open | all |

**The agent's own prompt instead.** Write `~/.derm/asks.json`, with or without a policy, writable by you alone:

```sh
mkdir -p ~/.derm && chmod 700 ~/.derm
echo '{ "version": 1, "askFallback": "harness" }' > ~/.derm/asks.json
chmod 600 ~/.derm/asks.json
```

An ask no approver was there to answer then goes to the agent's own prompt, where it has one. An approver's no, and a question that timed out there, stay a deny. This is safe only when only a person can answer that prompt: whatever else can answer it can say yes to what your policy wanted to ask you.

Codex, OpenCode and Kilo Code have no such prompt, so there an ask stays a deny. So it does in Claude Code's `bypassPermissions` and `dontAsk` modes, under Hermes's `--yolo`, and where no prompt can be shown (`pi -p`, `gemini -p`, `openclaw agent exec`).

Claude Code's auto mode: before 2.1.211 it could answer derm's question for you for some shell commands ([changelog](https://code.claude.com/docs/en/changelog)). On current versions Claude Code's docs say the question normally goes to the prompt, with exceptions ([hooks](https://code.claude.com/docs/en/hooks)). Turn this setting on only where you know that only a person can answer.

The setting is read from that file and nowhere else. It is off when the file is missing, a link, not yours alone or not valid, and beside a policy derm cannot use, or with a `DERM_POLICY` that is not there. An older derm does not read the file: it keeps your policy and shows the agent's prompt as it always did.

## Files that run later

An `allow` rule for a write or a shell tool still asks when the call writes, or a command names, a file that runs later without anyone starting it: agents' settings, hooks and MCP files, git hooks, CI files, editor folders, shell start-up files, package managers' settings, systemd user units, autostart entries and LaunchAgents. A file tool's path is checked where it really leads, and a path that is not plain asks: one longer than 4,096 characters, with quotes or spaces at its ends, with a control character, with a backslash (except on Windows), with a variable at its start, or an address derm does not know. A name with an invisible character, a special space or letters not in Unicode's composed form asks unless that exact file is already there, so a macOS screenshot can be edited, and asks when it is moved to a new name. A shell command that only reads such a file asks too (`cat .npmrc`), and no `allow` rule lifts that. A file tool's reads do not ask. Every field of an edit that names a path counts, and every file in a patch. A patch (`apply_patch`, Hermes's `patch`) runs only when the whole of it is in Codex's own format; any other form asks: a unified diff, text before or after, a looser spelling, an `Environment ID` line. **oh-my-pi's own write and edit tools, `lsp` and `notebook` pass only with one path and plain text.** Every other field or body asks: we could not check what those tools do with one, or what they usually send, so they may ask every time. With no approver and without the setting above, they are then refused. An MCP tool is looked at unless its name starts with a word that says it reads (`get_`, `read_`, `list_`), so one that writes under such a name may not be seen. derm's own code counts too: the package of the gate that is running, and derm's installed programs. If you work on that package in the clone you installed from, every write there asks, and so does a shell command that names the package; the rest of the clone does not. Install from a second clone to avoid that. `package.json` and `Makefile` do not ask. A script an agent runs can still write any of these files, and so can a shell command through a link that is already there: use a sandbox or keep the shell on `ask`.

## Before you rely on it

- derm does not protect you from a project you trust.
- `claude -p` in a folder you have not vetted is unsafe.
- Text typed into a program that is already running in Codex's shell (`write_stdin`) never reaches derm. So allowing or approving an interactive `bash` or `python3` allows whatever is typed into it later.

- A gate inside an agent runs with the agent's rights and in the agent's environment. It stops calls; it is not a sandbox. Use `derm run --boundary srt` or `sbx` for one.
- The chat token `derm run` gives an agent is in the agent's environment, so the agent's own shell can read it (by design: it can only post into its own chat).
- An approver started outside the agent's process tree can still answer the agent's asks (open finding S2). Run `derm watch --approve` only from your own terminal.
