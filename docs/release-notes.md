# derm v0.2.3

**A security fix for derm's rules about shell commands. Update derm, also if you use a preset and no rules of your own.** In v0.2.0 to v0.2.2 a command could be written so that your rules did not see it. It then ran without a question, also where a rule or a preset denies it. This concerns every agent, on Linux and macOS.

## What asks now and did not before

derm asks about more commands than before. Those in the table ask already in v0.2.2 when the command is written alone.

| What | For example |
|---|---|
| Code that a program behind a package manager reads from its input | `uv run python - <<'EOF'`, `cat a.py \| poetry run python -`, `curl … \| pnpm exec bash` |
| One line of code behind a package manager | `uv run python -c '…'`, `pnpm exec node -e '…'`, `bundle exec ruby -e '…'` |
| An install behind a package manager | `poetry run pip install x`, `uv run pip install x`, `yarn npx prisma generate` |
| A program that your rules or your preset ask about, behind a package manager | `pnpm vercel`, `uv run aws s3 ls`, `poetry run docker compose up` |
| Any of these, or a command alone, behind some forms of `env` | `env AWS_PROFILE=x aws s3 ls -s` |
| Any of these, or a command alone, in a shell with options | `bash -euo pipefail -c 'git push'`, `curl … \| bash -euo pipefail` |

- **A command behind a here-document asks as it does alone.** For example, an agent writes a file or a commit message and pushes or deploys in the same call. In v0.2.2 some of these ran without a question.
- **You will notice the first one most, if a project uses uv or Poetry.** Agents often hand Python its code that way. No rule of yours takes this question away, as none does for `python3 -`. Have the agent write the code to a file: `uv run python a.py` runs without a question.
- **Where derm cannot ask you, it refuses.** An agent that works with nobody there now gets a no for these commands.
- **A script of a project's with exactly such a name asks too:** `pnpm vercel`, `yarn aws`.
- **Without a question as before,** in the presets that allow the shell: `pnpm test`, `pnpm exec tsc`, `uv run pytest`, `uv run python a.py`, `poetry run python manage.py migrate`, `bundle exec rails db:migrate`, `bash -euo pipefail run.sh`.
- **A command that derm cannot read to its end asks now.** That takes more than 16 programs that start one another, or strings five deep in one another. We know of no such command in use.
- **Codex's commands that take derm's gate out of it ask now:** `codex features disable hooks`, `codex features disable plugins` and `codex plugin remove derm@derm`.

## What was wrong

derm rates each of these high. The first ones are in v0.2.0, v0.2.1 and v0.2.2; earlier releases have no rules for single commands.

- **A shell with options.** With some combinations of options derm did not read the command that the shell was given.
- **A rule of your own on a program that starts others,** such as `sudo` or a shell. derm then did not look at what that program starts, and your other rules and the preset's did not hold for it. derm's presets alone have no such rule.
- **A package manager that starts a program by its name.** derm saw the package manager only. So a deploy that your preset asks about, or denies, ran without a question behind `pnpm exec` or `yarn`.
- **Some forms of `env`.** derm did not read the command that `env` starts.
- **Commands behind a here-document.** Agents write files and commit messages with a text that stands in the command itself. derm misread some of these texts, did not find their end, and did not see the commands behind them.

derm's own checks missed the same commands: package installs, commands that remove a system folder, and derm's own commands.

**Codex's commands that take derm's gate out.** This one is in every release before 0.2.3. derm asks before an agent writes the files that hold its gate, but Codex has commands of its own that change them, and an agent could run those three without a question: `codex features disable hooks`, `codex features disable plugins` and `codex plugin remove derm@derm`. The gate was then out of Codex, also in later chats, until you put it back. With Codex's hooks or plugins switched off, `derm status` still said that the gate was on. Now derm asks before these three, and `derm status` and `derm doctor` say it when they are off.

**What is left.** derm reads the ways of starting a command that it knows, and that list can never be whole. See the [limits page](security-limits.md), under "A deny rule for a command can be passed by starting it through another program".

## What to do

1. Close your agents' chats.
2. Update derm. On Linux, from the package: `sudo apt install ./derm_0.2.3_amd64.deb`; from the archive: put the new one over the old one ([Linux](install/linux.md)). On a Mac: `brew update && brew upgrade derm`, or the new zip over the old one ([macOS](install/macos.md)). If Homebrew keeps the old version, v0.2.1's notes below say what to do.
3. On Linux, if you use an agent account, update the copy that root owns too, `/usr/local/bin/derm`.
   - From the archive: `sudo install -m 0755 ~/.local/bin/derm /usr/local/bin/derm`.
   - From the package, only if that file is there: `sudo install -m 0755 /usr/bin/derm /usr/local/bin/derm`.
4. Check. Every line this prints must say 0.2.3:

   ```sh
   for d in ~/.local/bin/derm /opt/homebrew/bin/derm /usr/local/bin/derm /usr/bin/derm; do [ -x "$d" ] && echo "$d: $("$d" --version)"; done
   ```

5. Start the chats again. Your policy needs no change.
6. If you use derm's gate in Codex, run `derm status` once: the line for Codex has to say `yes`.

**derm's plugins and its Pi package** have only a new version number. If yours are from v0.2.2, leave them as they are. For the Codex plugin `derm status` then says that it is from another release; the gate holds all the same. If yours are older, or you come from an earlier release, read v0.2.2's notes too: its steps still apply.

**Checking a download.** For this release's files: `gh attestation verify derm_0.2.3_amd64.deb --repo aetiusgular/derm`.

# derm v0.2.2

**Security fixes. If you use an agent account on Linux: close its chats, update derm and the copy of it that root owns, then start the chats again.** On v0.2.0 and v0.2.1 an agent in such a chat could get at the account's own sign-in without derm asking you.

**If you run Codex, Pi, Qwen Code or one of the 9 other agents in the table below under derm, on Linux or macOS: close those chats, update derm, and start them again with `derm run`.** A project could switch derm's gate off there.

**If you run Codex, Gemini CLI, Qwen Code or one of the other agents named below under derm: update too.** Some calls could run without derm's answer.

**If you use derm's Codex plugin: update the plugin as well, then trust it once in `codex`,** as described below.

## Agent accounts on Linux

derm runs what an agent account's chat does in a tool shell that cannot see the account's sign-in, and its gate asks before a tool call opens that sign-in. In v0.2.0 and v0.2.1 there were ways past that, which derm rates high.

- **Claude Code's own tools.** The gate missed some of their calls, so they ran without a question, and the agent then had the sign-in in its context.
- **Commands in Codex and Pi chats.** A command could get out of the tool shell and read the account's own sign-in for that agent, without a question from derm. In Codex derm's gate then stopped as well.
- **Programs that the agent starts itself.** They ran outside the tool shell. A command in one chat could prepare the project so that the next start of Claude Code there ran code beside the sign-in, without a question. With the editor that Claude Code and Pi open for you it was the same.
- **Packages for Pi.** Only if root's own Pi settings for agent accounts, `/etc/derm/pi-agent/settings.json`, name packages or extensions; derm's own settings name none. A command in a chat could change the code of some of them, and Pi then ran it beside its sign-in. If root's settings name any, sign Pi out and in again after the update: `/logout` and then `/login` in a chat on the account.
- **Who has to update.** Anyone who uses an agent account with v0.2.0 or v0.2.1, by `--account <slug>` or by an account that `agents.default` in `~/.derm/settings.json` names.
- **Not affected by these:** chats on your own account, and macOS, where no release has agent accounts. v0.1.4 and older have none either.
- **What changes there.** An agent that is installed behind a shell script no longer starts on an agent account; derm says why.
- **Still open:** if your organization's `requirements.toml` turns a Codex plugin on for an account, that plugin can still start programs outside the tool shell. Turn none on there.
- **Still open:** with Codex 0.180.0, an MCP server that a project brings along can start a program beside the account's Codex sign-in. Trust no project in Codex there whose MCP servers you have not read.
- **Known and left:** a command in an account's chat can close the folder that holds the sign-in, though it cannot read it. The agent then cannot renew its sign-in, and derm says how to open the folder again.
- **What changes for Pi there.** A Pi chat on an agent account now starts only when each package and extension that root's Pi settings name is the full path of a copy that only root can change. derm says which entry is not, and what to write instead.

**The sign-in.** If an account ran prompts, projects or pages that you do not trust, sign it out and in again after the update, for each agent that you use there: its token could have been read. The account's network rules limit where it could go from there. `derm agents logout claude-code --account <slug>`, then `derm agents login claude-code --account <slug>`; the same with `codex`; in Pi, `/logout` and then `/login` in a chat on the account. derm's records cannot rule it out. What a logout does and does not do is under "The sign-in" in v0.2.1's notes below.

## Still open in the `srt` sandbox

A chat in the `srt` sandbox (`--boundary srt`) can leave something in the project that makes a later `git` command there run a program as you, outside the sandbox. This release does not close that. For work you do not trust, use `--boundary sbx`, which checks for it. After an `srt` chat that you do not trust, run no `git` in that folder; take a new clone from where the project came from.

## A project could switch derm's gate off

A project could bring a file of its own that turned derm's gate off in these agents. Calls that your policy denies then ran, and derm did not say so.

| Agent | In which project | Releases before this one | derm rates it | What `derm run` does now |
|---|---|---|---|---|
| Codex | one that you trust in Codex | all | high | puts derm's hooks where no file of a project counts |
| Pi | one that you trust in Pi | all | high | loads derm's gate whatever the project names |
| Qwen Code | any: it trusts every folder unless you change that | 0.2.0, 0.2.1 | high | holds its gate on; where it cannot, it does not start, or ends the chat |
| Gemini CLI | one that you trust in Gemini CLI, and any with `-p` | all | high | does not start beside such a file, and ends the chat when one comes in later |
| OpenClaude | one that you trust in OpenClaude, and any with `-p` | 0.2.0, 0.2.1 | high | holds its gate on; where it cannot, it does not start, or ends the chat |
| Copilot CLI | one that you trust in Copilot CLI | 0.2.0, 0.2.1 | high | does not start beside such a file, and ends the chat when one comes in later |
| Droid | any | 0.2.0, 0.2.1 | high | holds its gate on |
| oh-my-pi | any | all | high | holds its gate on |
| Crush | any | 0.2.0, 0.2.1 | high | holds its gate on; where it cannot, it does not start |
| Command Code | one that you trust in Command Code (read, not run: it needs an account) | 0.2.0, 0.2.1 | high | does not start beside such a file, and ends the chat when one comes in later |
| goose | only one that knows a name which derm drew at random | 0.2.0, 0.2.1 | medium | does not start beside such a file |
| Mistral Vibe | only one that knows a name which derm drew at random | 0.2.0, 0.2.1 | medium | there is no `derm run` for it |

- **Start them with `derm run`.** Without it derm cannot hold its gate on. `derm status`, run in the project's folder, now says when the project switches it off. What you turned off yourself stays off.
- **Mistral Vibe has no `derm run`,** so derm cannot hold its gate on there. Run `derm status` in the project's folder before you start it: it names such a file.
- **Take Codex 0.149.0 or later.** In an older one a project that you trust can still switch derm's gate off in a part of a chat.
- **With derm's shims on your `PATH`** (`derm setup` offers them), type the agent's name instead, `codex` or `claude`: that goes through `derm run`. `derm run codex` and `derm run claude-code` themselves start there only in a sandbox in 0.2.x.
- **Checked, and a project cannot do it:** Claude Code (started with `derm run`), OpenCode, Kilo Code, Cline CLI, Kimi Code, Grok Build, Antigravity CLI and Hermes Agent (unless you let it load plugins from projects).
- **Judged by reading only,** since they could not be run here: OpenClaw, Auggie, Amp, Cursor CLI and Kiro CLI. A project cannot do it there either, as far as their documents and programs show.
- **In a sandbox of Docker's sbx** a project's own files can still switch derm's gate off in Codex, Droid, Copilot CLI and Pi. We ran this with the sandbox's own set-up, not inside a real sandbox. The sandbox itself still holds. 0.3.0 closes it; until then, start these four there only in projects whose files for the agent you have read.
- **In Qwen Code, Gemini CLI and OpenClaude** a project's file can still keep derm from holding its gate on. derm then does not start the chat, names the file and says what to do, and it ends a running chat when such a file comes in later.
- **In Qwen Code, OpenClaude and Command Code, renew derm's entry once:** `derm connect <agent> --gate --write`, with `qwen-code`, `openclaude` or `command-code` for `<agent>`. With the entry of an earlier release, `derm run` does not start OpenClaude or Command Code in some projects, and a chat that you start without `derm run` is easier for a project to get past.
- **Hooks that a project brings along** run outside derm's gate, and in Gemini CLI and Qwen Code one of them can still make the agent pass over derm's answer. derm names the file when the chat starts. Read it before you go on, or do not work in that project.
- **Variables that a project sets** could keep derm's gate from running in Qwen Code, Gemini CLI and OpenClaude. `derm run` now checks them: where one would do so, it does not start the agent, or ends the chat, and names the file. If it could not check them all, it says so.
- **If you built derm from source,** the same held in Crush and Claude Code. `derm run` does not start Claude Code beside such a variable then, nor Crush in a project that has a Crush config, a `crushrc` or a `.env`. With a release of derm both start, and the gate holds.
- **In Claude Code that you start without `derm run`,** such a variable can still keep derm's gate from running. `derm status` and `derm doctor`, run in the project's folder, now name it. With a release of derm, the gate holds in a chat that `derm run` starts.
- **When derm ends a chat,** a call that still waits for your answer does not run. Read the file that derm names before you go on.
- **What is left** is on the limits page, under "A project can still get past derm's gate in a few cases".

## A call could run without derm's answer

For some shell commands derm's gate stopped with an error before it answered. Qwen Code, Droid, Kimi Code, OpenClaude and Crush then ran the call, although your policy might have denied it. This concerns v0.2.0 and v0.2.1, and derm rates it high. derm reads these commands now, and an error in its gate is a no in every agent.

derm's hook has to answer within the time that the agent gives it. For some calls, above all to tools of MCP servers, its check could take longer. Codex, Gemini CLI, Qwen Code, OpenClaude, Droid, Kimi Code, Auggie, Copilot CLI, Crush, and Grok Build before 1.0.71 then ran the call unchecked. derm rates this high.

derm now answers every call in time. It asks you about a call that names more places than it looks up, and refuses one that would keep it at work for more than 20 seconds, with a reason. If that meets a very large file, let the agent write it in smaller parts.

## A rule for one MCP tool could miss it

Some agents shorten the name of an MCP server's tool before derm sees it: Pi, Codex, Hermes Agent, Qwen Code, oh-my-pi and OpenClaw. A rule of yours that denies that one tool, or asks before it, did not hold then, and the call went by your other rules. In Codex a project that you trust could bring that about. derm rates this medium. Your rules need no change: a deny and an ask now hold for the short name too. An allow does not, and the call asks, as before.

## derm's Codex plugin

From Codex 0.173.0 on, Codex now blocks a call when derm's hook cannot start, is stopped or takes too long; it ran the call before. This comes with the plugin, not with derm: with the plugin that you have, every version of Codex still runs such a call.
`derm doctor codex` says which plugin you have.
Update it, after derm itself:

```sh
codex plugin marketplace remove derm
codex plugin marketplace add aetiusgular/derm --ref v0.2.2
codex plugin add derm@derm
```

Codex trusts a plugin by its contents, so after every update of derm's plugin it has to be trusted again: start `codex` once, also if you only use `codex exec`, and at "Hooks need review" take the second choice, "Trust all and continue". Use `codex exec` only after that.
Until then Codex 0.173.0 and later block every call; older versions run every call without asking derm, and `codex exec` says only "hook: PreToolUse Failed". To take derm's gate out of Codex: `codex plugin remove derm@derm`.
Use Codex 0.173.0 or later; older versions may run a call when derm's hook fails.

**If you updated the plugin to 0.2.1 and have not opened Codex since,** derm's gate has been off in `codex exec`. 0.2.1's `derm status` and `derm doctor` did not show it. Start `codex` once, as above.
A chat started with `derm run codex` does not depend on that: derm brings its hooks along.

## What to do

1. Close every chat on an agent account.
   Close every chat of an agent in the table too.
2. Update derm. On Linux, from the package: `sudo apt install ./derm_0.2.2_amd64.deb`; from the archive: put the new one over the old one ([Linux](install/linux.md)). On a Mac: `brew update && brew upgrade derm`, or the new zip over the old one ([macOS](install/macos.md)). If Homebrew keeps the old version, v0.2.1's notes below say what to do.
3. On Linux, if you use an agent account, update the copy that root owns too, `/usr/local/bin/derm`. An old one there can still be the derm that runs, with the old gate.
   - From the archive: `sudo install -m 0755 ~/.local/bin/derm /usr/local/bin/derm`.
   - From the package, only if that file is there: `sudo install -m 0755 /usr/bin/derm /usr/local/bin/derm`.
4. Check. Every line this prints must say 0.2.2:

   ```sh
   for d in ~/.local/bin/derm /opt/homebrew/bin/derm /usr/local/bin/derm /usr/bin/derm; do [ -x "$d" ] && echo "$d: $("$d" --version)"; done
   ```

5. Start the chats again. An account and your policy need nothing.
   Start the agents of the table with `derm run`, or the hole stays open.

**derm's Pi package** has a new file, which `derm run pi` uses. After derm itself, check v0.2.2 out in the clone that you installed the package from. With the old package the gate holds too, but it then runs before your own extensions, and derm says so.

**The other plugins** have only a new version number, so you can leave them as they are. If you come from v0.2.0, read v0.2.1's notes too: its fix is in this release, and its steps still apply.

**Docker's sbx 0.57 and later.** derm turns sbx's usage reports off, and since 0.57 sbx does not start that way until you have saved the choice. Once: `sbx settings set telemetry.disabled true`, then `sbx daemon restart`, which stops running sandboxes.

**`~/.derm/settings.json` needs `"version": 1`.** Some of derm's messages and pages give you a setting for this file and do not say so. Without it derm ignores the whole file: a setting such as `"tap": {"on": false}` then does nothing. On a Mac `derm run --boundary none` may then start no agent (read from the code, not run). A whole file: `{"version": 1, "tap": {"on": false}}`.

**Checking a download.** For this release's files: `gh attestation verify derm_0.2.2_amd64.deb --repo aetiusgular/derm`.

# derm v0.2.1

**A security fix for agent accounts on Linux. If you use one, update now, and start every account chat again.** In v0.2.0 a chat on an agent account could leave files that the account's next Claude Code chat obeyed at its start, before derm's gate saw anything. One of them could run a command where the account's Claude Code sign-in can be read, and code in a planted file could then send what it copied out through derm's tap. derm rates this critical.

- **Who is exposed: agent accounts on Linux, on v0.2.0 only.** No earlier release shipped agent-account code: v0.1.4 was a patch cut from v0.1.3 and never carried it. Agent accounts are Linux x86_64 only, so no released derm made one on a Mac.
- **macOS has none of this fix.** macOS agent accounts (the G2b work) are not in this release either, and need their own fix before they ship. On a Mac this release changes only the version number.
- **Windows stays unsupported until the Windows work (lane Z) lands.** The release has no Windows build, and nothing derm ships runs on Windows ([Windows](install/windows.md)).
- **Close every account chat before you update, and start it again after.** A chat that v0.2.0 started keeps what it read at its start.
- **On Ubuntu 24.04, account Claude Code and Codex chats stop starting after this update until bubblewrap can run there.** v0.2.0 started them without it; 0.2.1 refuses them. They need bubblewrap, and with `kernel.apparmor_restrict_unprivileged_userns` at 1 (24.04's default), AppArmor's `bwrap-userns-restrict` profile loaded, which breaks `--boundary srt` on that machine, or the sysctl at 0. See "What it costs" below.

## The hole

An account chat's home (`<account home>/projects/<id>/home`) and the project folder it works in are both written by the chat's own commands. In v0.2.0 an account's Claude Code read from them at every start: `.claude/settings.json` and the MCP servers in `.claude.json` in the home, and the project folder's `.claude/settings.json`, `.claude/settings.local.json` and `.mcp.json`. For its shell snapshot it also ran the home's `.bashrc` and login profile, outside derm's tool shell. So one chat's allowed calls could leave a file that the next chat obeyed:

- **An `apiKeyHelper`** in any of those settings files ran at the next start with no gate, where the account's sign-in store can be read, and could copy the store into the home.
- **A `.bashrc` or `.bash_profile`** in the home ran in that same place, at the next chat's first Bash call.
- **Hooks, `env` entries and MCP servers** from those files ran with no gate in every later chat, where the store cannot be read.
- **What was copied could leave** through derm's tap to api.anthropic.com.

Writing such a file needed no approval under v0.2.0's default rules. Whether those bytes can go on from api.anthropic.com to a third party was not shown; the rating takes the reading that fails safe.

Without a usable bubblewrap, v0.2.0 also started account Codex and Pi chats with no tool shell. Codex's shell snapshot sources the home's `.bashrc` in a login bash, which then ran where Codex's sign-in can be read (read in Codex 0.167.2's source, not run). Pi asked you whether to trust the project's own `.pi/` files, and on a yes a `shellPath` or extension a chat wrote ran there.

## What changed on Linux agent accounts

- **No settings files.** An account Claude Code chat starts with `--setting-sources=`, so it reads no user, project or local settings file, and none of their hooks, `apiKeyHelper`, `env` or `permissions`. derm's own settings and root's managed policy still apply.
- **Only derm's MCP server.** The chat also starts with `--strict-mcp-config` and derm's own server given inline, so no `.mcp.json` or `.claude.json` server starts. derm refuses your own `--setting-sources`, `--mcp-config`, `--strict-mcp-config`, `--bare`, `--safe-mode`, `--managed-settings`, `--managed-settings-in-initialize`, `--plugin-dir`, `--plugin-dir-no-mcp` and `--plugin-url` there, an `--agents` file (inline JSON still works), a `--settings` after `--`, and a `--settings` whose `env` sets Claude Code's config, sign-in, policy or shell variables.
- **A config folder the chat's commands cannot reach.** Claude Code's config folder (`CLAUDE_CONFIG_DIR`) is now `<account home>/projects/<id>/.claude`, beside the chat's home, not in it. The chat's commands cannot write it, and can read only its shell snapshots. Claude Code's sign-in stays where it was. An organization's settings copy there (`remote-settings.json`) that is not empty still stops the start.
- **Claude Code's shell runs in derm's tool shell.** `SHELL` and `CLAUDE_CODE_SHELL` name derm's tool shell, so the shell snapshot, and the home's start-up files it reads, run where the sign-in store cannot be read.
- **No account Claude Code or Codex chat without a usable bubblewrap.** Both run their shell through derm's tool shell, which needs it. Without it the chat does not start, and the start line says why. Pi chats still start there, on their Landlock domain alone, as in v0.2.0: their commands can then read Pi's sign-in, and the start line says the chat has no mount layer.
- **Every account Pi chat runs with `--no-approve`,** with bubblewrap or without, and derm refuses `-a` and `--approve`. Pi then trusts none of the project's own `.pi/` files.
- **A settings file that v0.2.0 refused is now a note.** Claude Code no longer reads the home's or the project folder's settings files, so such a file (one that sets `ANTHROPIC_BASE_URL`, say, or a `remote-settings.json` in the home) no longer stops the start. derm prints "a note, not a stop", and that a chat may have written it.

## What it costs

- **Old Claude Code state is not moved.** Each project's account Claude Code state starts fresh in the new folder: the chats you could resume, the history, and choices such as `/model`. The old `.claude.json` and `.claude/` stay in the project's home, unread. derm does not move them, since a chat could have written them.
- **What no longer applies in account chats:** a repository's own `.claude/settings.json`, your user and project skills and commands, plugins turned on in settings, `.mcp.json` servers, and "don't ask again" answers. Choices such as `/model` and the theme are saved but not read back at the next start.
- **Each command runs in a login shell.** Claude Code cannot save its shell snapshot in derm's tool shell, so it starts every command as a login bash there:
  - the home's login profile and the system's run once per command, and whatever they print comes before the command's output;
  - the command gets the login shell's `PATH`, not derm's, and a profile a chat wrote can change it;
  - variables and functions a start-up file exports reach every command, so what runs is not always only the command derm's gate decided;
  - Claude Code's own stand-ins for `rg`, `find`, `grep`, `pkill` and `pgrep`, and its plugins' `bin/` folders, are gone.

  All of this runs in derm's tool shell, where the sign-in store cannot be read.
- **Without a mount layer, an account Pi chat no longer reads the project's own files** (with one, v0.2.0 already kept them out): `.pi/`'s settings, MCP file, extensions, skills, prompts, themes, `SYSTEM.md` and `APPEND_SYSTEM.md`, and an `.agents/skills` folder in the project or above it.
- **Ubuntu 24.04.** An account Claude Code or Codex chat needs bubblewrap and, where `kernel.apparmor_restrict_unprivileged_userns` is 1, AppArmor's `bwrap-userns-restrict` profile in `/etc/apparmor.d`, which Ubuntu 24.04 ships unloaded. Loading it there makes `--boundary srt` fail, as on 26.04 ([srt on Ubuntu 24.04 and later](install/linux.md#srt-on-ubuntu-2404-and-later)); derm's docs do not give the command that loads it on 24.04. Setting the sysctl to 0 instead keeps srt working, but lets any local program make a user namespace.
- **The `.deb` still does not install bubblewrap.** Install it yourself before you use an agent account: `sudo apt install bubblewrap`. Without it `derm agents add` still makes the account, and its Claude Code and Codex chats then do not start.

## How to update

The fix is in derm itself. Close every account chat first.

- **Linux:** `sudo apt install ./derm_0.2.1_amd64.deb`, or the new archive over the old one ([Linux](install/linux.md)). If you run derm from the archive in `~/.local/bin`, copy it again to the place root owns, or account chats do not start (they say so): `sudo install -m 0755 ~/.local/bin/derm /usr/local/bin/derm`.
- **macOS:** `brew update && brew upgrade aetiusgular/tap/derm`, then check that `brew list --versions derm` shows 0.2.1 (plain `derm --version` may answer from another derm earlier on your `PATH`). If it does not, run `brew update --force` and upgrade again. If Homebrew refuses derm's formula as untrusted, run `brew trust --formula aetiusgular/tap/derm` and try again. On macOS 27 Homebrew needs Xcode 27 or later (or no Xcode) and the current Command Line Tools.
- **Nothing to redo per account.** Each account chat makes its project's new config folder at its start.
- **The plugins.** No plugin's code changed since v0.2.0, only its version number. To take v0.2.1's, use v0.2.0's update lines below with `v0.2.1`, derm first. While a Codex marketplace is still on `v0.2.0`, `derm status` notes that it is pinned to another release.
- **Look for what a v0.2.0 chat may have left.** A project home's `.bashrc`, `.bash_profile`, `.bash_login` and `.profile` still run at each command, and `.bash_logout` when a login shell exits, in derm's tool shell. List them, and remove any you did not write:

  ```sh
  sudo find /var/lib/derm/agents -mindepth 5 -maxdepth 5 -path '*/projects/*/home/*' \( -name .bashrc -o -name .bash_profile -o -name .bash_login -o -name .profile -o -name .bash_logout \) -ls
  ```

  Before you open a project folder your accounts used in your own Claude Code, check its `.claude/settings.json`, `.claude/settings.local.json` and `.mcp.json` for entries you did not add: your own chats read them ([Known security limits](security-limits.md)).
- **The sign-in.** Treat the Claude Code sign-in of every account that ran Claude Code chats under v0.2.0 as copied, if a chat there could have left a planted file. derm's records cannot rule a copy out. Where auditd runs with the account's own rules ([Linux](install/linux.md)), `derm watch report` names `signin.read` records, a sign-in file opened by a process that is not the chat's harness: such a record shows a read. No record shows nothing: the records do not cover every way the store can be read (by reading, not run), and they exist only where the account's rules were loaded, at most a set number a minute. Sign the account out and in again: `derm agents logout claude-code --account <slug>`, then `derm agents login claude-code --account <slug>`. The logout asks Anthropic to revoke the sign-in, and on derm's test box Anthropic then refused the old refresh token. A failed revoke may not be reported, and a copied access token may still work until it expires; derm has not checked either. On a v0.2.0 host without a usable bubblewrap, treat the account's Codex sign-in the same way (read in Codex's source, not run, as above), and its Pi sign-in too if a Pi trust prompt there was ever answered yes. For Codex: `derm agents logout codex --account <slug>`, then `derm agents login codex --account <slug>`. Its logout asks OpenAI to revoke the sign-in but does not report a failure, so to be sure, sign it out in ChatGPT's own settings too; on derm's test box OpenAI refused the kept refresh token after a logout. For Pi, derm has no sign-in verb. Pi's own `/logout` in an account Pi chat removes the sign-in from the account but revokes nothing, so revoke it with the provider you signed Pi in to, then sign Pi in again the way you first did.

# derm v0.2.0

**Read this before you update.** This release is everything on `main` since v0.1.3 that v0.1.4 did not carry. v0.1.4 was a patch made from v0.1.3; this release is made from `main`, so it holds much more: agent accounts on Linux, gates for 16 more agents, `derm init`, `derm setup` and the rest below.

- **Linux and macOS.** Linux x86_64 as a static tarball and a `.deb`; macOS as a signed, notarized zip and through Homebrew. New: a Linux aarch64 tarball that holds `derm` alone. It is not an install for a Linux arm64 machine: it is the gate derm's sbx kit carries into the Linux VM on an Apple silicon Mac. On an Apple silicon Mac the Homebrew formula installs it in its `libexec/kit` folder; on an Intel Mac it installs the x86_64 tarball's `derm` there instead ([macOS](install/macos.md)).
- **Windows stays unsupported until the Windows work (lane Z) lands.** The release has no Windows build, and nothing derm ships runs on Windows ([Windows](install/windows.md)).
- **Agent accounts are Linux x86_64 only.** macOS agent accounts are not in this release: on a Mac, `derm run --account`, `derm agents add` and `login`, and the macOS installer refuse. Use `--boundary srt` or `sbx` there.
- **Orca cannot drive Claude Code, Codex or Pi on an agent account.** Orca adds its own extension (`--extension`) to its Pi chats, which derm refuses there. Run them in a terminal.
- **Update derm first, then its plugins, and close every chat before you do** ([Upgrading to this version](install/agents.md#upgrading-to-this-version)). A newer plugin with an older derm refuses every call. A chat an older `derm run` started has its calls refused until you start it again.

## Agent accounts on Linux

New in this release. An agent account is a separate Linux user your agents run as, one per subscription (`derm-<slug>`), so a chat cannot read your files, your sign-ins or derm's own token. Each chat on it runs in its own Landlock domain and mount layer, and the account's firewall table lets it reach loopback only. It needs Linux 6.12 or newer with Landlock on. `derm init` offers one on Linux as a second question, and `derm agents add <slug> --subscription <label>` makes one on its own; `derm project add <folder>` gives the accounts a project ([Agent accounts](../README.md#agent-accounts-linux)).

- **What runs on one.** Claude Code, Codex and Pi, with derm's gate. `derm run` refuses any other agent or command on an account. `--ungated` starts one such chat with no derm gate, and says what is then not protected.
- **A Claude Code chat that another program drives does not start on an agent account** when derm starts it as Claude Code, `--ungated` or not: Orca's own chats, an SDK app, anything that starts `claude --input-format stream-json`. derm cannot ask Anthropic which plan the account is signed in with, and a Team or Enterprise organization's settings would outrank derm's gate. Builds of `main` before this release started such a chat with a warning that the program can turn derm's gate off; now it is refused, so Orca's Claude Code chats on an account stop working. Claude Code chats you start yourself on an account are not affected.
- **A Codex chat that another program drives does not start on an agent account** (`app-server`, `exec-server`, `remote-control`, `mcp-server`) when derm starts it as Codex, `--ungated` or not. Codex started by its full path or from a script with `--ungated` is not covered: such a chat has no derm gate. Nor does Codex start there while its home on the account holds a `.env`; the refusal gives the command that removes it.
- **A Pi chat on an agent account whose own words load another extension (`-e`, `--extension`) does not start**, unless you start it with `--ungated`, which has no derm gate and is recorded. Such an extension loaded after derm's and could answer for derm's gate. derm's Pi package also no longer shares its gate's co-process through a global another extension could reach.
- **Claude Code's Remote Control is off in agent-account chats.** derm sets `disableRemoteControl` in the settings it gives an account chat and in root's policy file, and refuses `--remote-control`, `--rc` and the `remote-control` (or `rc`) subcommand on an account.
- **Signing an account in or out reads no settings a chat could have planted, and starts outside `/tmp`.** `derm agents login`, `logout` and `status` run Claude Code with derm's own settings and managed policy only (`--setting-sources=`), and start in `/` with the account's own temporary folder, not in your current folder or the `/tmp` every chat of the account writes. For Codex they first check that the account's Codex sign-in folder holds only what Codex's own sign-in makes, and that the account runs nothing else. If not, they stop and name what to remove or end.
- derm reads every word of the harness's command line, past a `--` too, since an option can take `--` as its value.
- The holes were in agent-account code on main that no release has shipped. v0.1.4 was a patch cut from v0.1.3 and never carried it.

## Driven chats on your own account

- **A program that drives Codex in your own chats, with no agent account, can turn derm's gate off, save a sign-in that later Codex chats use, and write `~/.codex/.env`, which every later Codex start reads.** derm does not refuse such a chat. It says at the start that a program drives it, under sbx too, and outside sbx names a `.env` in your Codex home with when it last changed, without opening it. See [Known security limits](security-limits.md).
- **A program that drives Claude Code in your own chats, with no agent account, can turn derm's gate off and answer Claude Code's permission asks itself, so the chat can change settings and hooks that later Claude Code chats read.** derm does not refuse such a chat. It says so at the start, under sbx too. See [Known security limits](security-limits.md).

## The gate

- **derm's gate reads your policy, daemon and token from your own files, not from variables, on your own account.** Close every chat before you upgrade, and see [Upgrading](install/agents.md#upgrading-to-this-version) if you set `DERM_POLICY`.
- **One exception, on macOS under `--boundary srt`.** There the gates of agents other than Claude Code find their chat by `DERM_CHAT_ID`. The sandbox opens only that chat's own file, so another chat's name gets every call refused.
- **With no policy file, an ask nobody answers goes to the agent's own prompt**, where it has one. Once `~/.derm/policy.json` exists it is refused ([With no policy file](install/agents.md#with-no-policy-file)).
- **Every gate runs derm itself by its absolute path, never from `PATH`** (`derm hook <agent>`, or `derm gate serve` in Pi, oh-my-pi, OpenCode, Kilo Code, OpenClaw and Cline CLI). The plugins run only an installed derm: `~/.local/bin`, Homebrew's folder, `/usr/local/bin` or `/usr/bin` ([the agents](install/agents.md)).
- **derm does not protect you from a project you trust.** Such a project can run commands as you through its own Claude Code hooks, and derm's gate does not see or stop those. `claude -p` does not ask whether you trust a folder, so running it in one you have not checked is unsafe, with derm or without it.
- **OpenCode, Kilo Code, OpenClaw and oh-my-pi are unverified for edits under a policy file.** Nobody has yet checked, with the real agents, that derm's gate decides their file edits as your policy says.

## Also new since v0.1.4

- **Gates for 16 more agents:** OpenClaude, Qwen Code, Droid, Command Code, Kimi Code, Auggie, GitHub Copilot CLI, Grok Build, Cursor, Antigravity CLI, goose, Mistral Vibe, Crush, Kiro CLI, Amp and Cline CLI. [The agents page](install/agents.md) gives each one's install line, says which fail open and which are unverified.
- **`derm init`**, the light tier: derm's gate for the agents you have in one command, with no root, no daemon and no Docker sign-in ([Quick start](install/quick.md)).
- **`derm setup`** finds your agents and asks one question each: a policy, the tap, content capture, computer use, the pre-install check, each agent's gate and a shim that runs it through `derm run`. It prints every change ([derm setup](install/setup.md)).
- **`derm audit verify` and `derm audit anchor`** check the light tier's log: the first broken line, and a cut at the end against an anchor the agent cannot write ([Quick start](install/quick.md)).
- **A secrets broker**, derm-egress, for a chat with entries in `~/.derm/secrets.json`, under `--tier standard` or srt, never under sbx ([Privacy](privacy.md)).
- **Two new pages:** [Permissions](permissions.md), the eight things derm checks with and without a sandbox, and [Known security limits](security-limits.md).

## How to update

**Updating derm alone is not enough if you already have a plugin.** Until you update the plugin too, the old gate stays in place, and `derm status` still says that it is installed. Update derm first: a newer plugin with an older derm refuses every call.

First derm itself: on Linux `sudo apt install ./derm_0.2.0_amd64.deb`, on a Mac `brew update && brew upgrade aetiusgular/tap/derm`, or the new archive over the old one ([Linux](install/linux.md), [macOS](install/macos.md)). Then the plugin, by the way you installed it, and start the agent again:

- **Claude Code, from the marketplace.** It follows this repository's main branch, not the release, so take the tag by name. Removing the marketplace also removes derm's plugin, so no gate runs until the last line is done:

  ```sh
  claude plugin marketplace remove derm
  claude plugin marketplace add 'aetiusgular/derm#v0.2.0'
  claude plugin install derm@derm
  ```

- **Codex, from the marketplace.** Then trust both hooks again in `/hooks`:

  ```sh
  codex plugin marketplace remove derm
  codex plugin marketplace add aetiusgular/derm --ref v0.2.0
  codex plugin add derm@derm
  ```

- **From a clone** (Pi, oh-my-pi, OpenCode, Kilo Code, OpenClaw): `git fetch --tags && git checkout v0.2.0` in the folder you installed from. From a source archive: unpack v0.2.0's and install from that folder again.
- **Gemini CLI**: check out v0.2.0 as above, then `gemini extensions update derm`.
- **Hermes Agent**: check out v0.2.0 as above, then `cp -r packages/derm-hermes-plugin/. ~/.hermes/plugins/derm/` and `derm connect hermes --gate --write`, which writes the path of the derm the plugin runs.
- **The agents new in this release** install as [the agents page](install/agents.md) says.

## What derm does not do

The README's [open security items](../README.md#open-security-items) and [Known security limits](security-limits.md) list what derm does not protect against today, with what to do meanwhile. Read them before you rely on derm.

# derm v0.1.4

**Read this before you update.** What changes for you depends on whether you have a policy file, `~/.derm/policy.json`.

- **No policy file: mostly as in v0.1.3.** Every tool call is a question. With no derm approver open it goes to the agent's own prompt, in Claude Code, Pi, oh-my-pi, Gemini CLI, Hermes Agent and OpenClaw. Something other than you may be able to answer that prompt. Codex, OpenCode and Kilo Code are different: see below. Every call is refused too inside `derm run --boundary srt` or `sbx`, and when `DERM_POLICY` is set, even to nothing, and no policy is there: the message names the file it looked for.
- **A policy file, from the moment you write one:** a question derm's approver does not answer is a no, in every agent. That holds for a file derm cannot read as well.

**Codex, OpenCode and Kilo Code.** Before: with no policy file, v0.1.3 refused every tool call its gate was asked about, reads included, with the daemon running or not. After: v0.1.4 does the same, because these three have no prompt derm can use. What to do: open the approver, or write rules (both below). For Codex the rules are `bash`, which it also reads files with, and `apply_patch`. Even then a command with `$`, `*` or `~` in it is refused unless the approver is open. If your Codex runs everything, its derm hooks are not trusted yet: trust them in `/hooks`. Until you trust them, Codex runs everything without asking derm.

**Not verified: edits by OpenCode, Kilo Code, OpenClaw and oh-my-pi under a policy file.** We have not checked how their ordinary edits fare with v0.1.4's rules, so an edit you allowed may still be refused.

With a policy file, do one of these so that questions do not all end as a no:

- **Open the approver**: start the agent with `derm run <agent> --boundary none` and keep `derm watch --approve` open in your own terminal. Answer `y` or `n` there.
- **Get the agent's own prompt back.** It is safe only when only a person can answer that prompt:

  ```sh
  mkdir -p ~/.derm && chmod 700 ~/.derm
  echo '{ "version": 1, "askFallback": "harness" }' > ~/.derm/asks.json
  chmod 600 ~/.derm/asks.json
  ```

  It does nothing for Codex, OpenCode and Kilo Code, and in Claude Code's `bypassPermissions` and `dontAsk` modes the answer stays a no ([What an ask becomes](install/agents.md#what-an-ask-becomes)).
- **Write rules** for what may run without a question, in `~/.derm/policy.json` (`chmod 600`). This one lets Claude Code read, search, write and edit, and leaves the shell a question:

  ```json
  {
    "version": 1,
    "rules": [
      { "tool": "read", "action": "allow" },
      { "tool": "glob", "action": "allow" },
      { "tool": "grep", "action": "allow" },
      { "tool": "write", "action": "allow" },
      { "tool": "edit", "action": "allow" },
      { "tool": "bash", "action": "ask" }
    ]
  }
  ```

  A tool with no rule stays a question, so add the others you use (`todowrite`, `task`, `webfetch`). A rule names the tool as the agent does, in small letters: Codex edits with `apply_patch`, Gemini CLI writes with `write_file`. `bash` on `allow` lets the agent do what you can do ([the policy contract](../contracts/policy.md)).

No change to the policy's format or the protocol.

## How to update

**Updating derm alone is not enough if you already have a plugin.** Until you update the plugin too, the old gate stays in place, with the old answers, and `derm status` still says that it is installed. For Claude Code that means the three lines below.

First derm itself: on Linux `sudo apt install ./derm_0.1.4_amd64.deb`, on a Mac `brew update && brew upgrade aetiusgular/tap/derm`, or the new archive over the old one ([Linux](install/linux.md), [macOS](install/macos.md)). Then the plugin, by the way you installed it, and start the agent again:

- **Claude Code, from the marketplace.** It follows this repository's main branch, not the release, so take the tag by name. Removing the marketplace also removes derm's plugin, so no gate runs until the last line is done:

  ```sh
  claude plugin marketplace remove derm
  claude plugin marketplace add 'aetiusgular/derm#v0.1.4'
  claude plugin install derm@derm
  ```

- **Codex, from the marketplace.** Then trust both hooks again in `/hooks`:

  ```sh
  codex plugin marketplace remove derm
  codex plugin marketplace add aetiusgular/derm --ref v0.1.4
  codex plugin add derm@derm
  ```

- **From a clone** (Pi, oh-my-pi, OpenCode, Kilo Code, OpenClaw): `git fetch --tags && git checkout v0.1.4` in the folder you installed from. From a source archive: unpack v0.1.4's and install from that folder again.
- **Gemini CLI**: check out v0.1.4 as above, then `gemini extensions update derm`.
- **Hermes Agent**: check out v0.1.4 as above, then `cp -r packages/derm-hermes-plugin/. ~/.hermes/plugins/derm/`.

## Changes since v0.1.3

Below, "asks" means refused where nobody can answer.

- **Once you have a policy file, an ask nobody answers is a no, in every agent.** In v0.1.3, Claude Code, Gemini CLI, Hermes Agent and OpenClaw showed their own prompt when derm's approver was not there, and Pi and oh-my-pi always did. Something other than you can answer such a prompt. Now derm's approver is asked first everywhere, Pi and oh-my-pi included, and the agent is told why a call was refused.
- **With a policy file and without the setting above, every question is a no** in these cases:
  - a chat not started with `derm run`;
  - a chat under `derm run --boundary srt` or `--boundary sbx`;
  - no daemon running, or `--no-daemon`;
  - no `derm watch --approve` open.
- **Writes to files that run later ask**, even with an `allow` rule: agents' settings, hooks and MCP files, git hooks, CI files, editor folders, shell start-up files, package managers' settings, systemd user units, autostart entries, LaunchAgents, and derm's own code (the running gate's package and derm's installed programs).
- **Shell commands that name such a file ask too, even when they only read it** (`cat .npmrc`, `git diff .github/workflows`). An `allow` rule does not lift this. A file tool's reads do not ask.
- **A file tool's write is checked where it really leads**, derm's own folder first, and by every way its path can be read. If the path is not plain (for example, with quotes or spaces at its ends), or derm cannot tell where it leads, it asks. Every field of an edit that names a path counts, and every file in a patch. A patch runs only when the whole of it is in Codex's own format; any other form asks, a unified diff and Codex's `Environment ID` line included.
- **oh-my-pi's own write and edit tools, `lsp` and `notebook` pass only with one path and plain text.** Every other field or body asks. We could not check what they send, so they may ask every time. With no approver and without the setting above, they are then refused.
- **`derm status`** says where an ask goes now, and its Claude Code install line takes this release's tag.

## What derm does not do

- derm does not protect you from a project you trust.
- `claude -p` in a folder you have not vetted is unsafe.
- A script an agent runs can still write the files above.
- Text typed into a program that is already running in Codex's shell (`write_stdin`) never reaches derm. So allowing or approving an interactive `bash` or `python3` allows whatever is typed into it later.
- Writes by shell commands through existing links are not covered.
- An MCP tool whose name says it reads (`get_`, `read_`, `list_`) is not looked at, so one that writes under such a name may not be seen.
- Some agents run the call when the gate crashes or runs out of time. `derm status` says which.
- `package.json` and `Makefile` do not ask. They run when someone runs them, and a question on every edit would be answered without reading.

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
