# Known security limits

What derm does not protect against today, and what to do meanwhile. Fixes are planned.

## Sign-in modes do not hold against a program running as you (SR-5)

Sign-in modes (`derm signin mode`) do not hold against a program running as you; it can change what derm reads. It can also reach your sign-ins, an agent account's too, without derm. The mode asks you a question. It is not a lock.

This concerns any program running as you, including a chat with `--boundary none` and no agent account.

**What you can do.** On Linux, run agents on an agent account. Do not rely on a sign-in mode as protection.

## Inside an agent account's sandbox, another local user's file can pass as yours (P2R-3)

On Linux, in an agent account's chat with its own mount layer, the gate cannot tell your files from another local user's. If the gate is pointed at such a file, it trusts it as yours, and your policy no longer decides. A file owned by the agent's own account is not trusted this way.

**What you can do.** Do not share the machine with local users you do not trust. A second agent account counts as one. Do not approve an agent's changes to its own settings folder.

## On a Team or Enterprise sign-in, your organization's settings can turn derm's gate off

Claude Code ranks settings an organization sends from claude.ai above derm's gate. derm does not check which plan an agent account is signed in with. If those settings turn hooks off, the first Claude Code chat in each project on that account starts with no warning and runs without derm's gate, while `derm run` says it is gated. A later start in that project is refused once Claude Code has saved the organization's settings there. Your own Claude Code chats under `derm run` on such a sign-in have the same gap, and there no later start is refused.

This concerns Claude Code chats you start yourself. On a Linux agent account, a Claude Code or Codex chat that another program drives (Orca's own chats, an SDK app, anything that starts `claude --input-format stream-json` or Codex's `app-server`) does not start, with `--ungated` or without. For Claude Code, derm cannot ask Anthropic which plan the account is signed in with; such chats started there with a warning before this version, and now stop with that reason. So Orca cannot drive Claude Code, Codex or Pi on an agent account. Orca adds its own extension (`--extension`) to its Pi chats, which derm refuses there.

For an account chat, [the section below](#in-an-account-chat-claude-codes-own-calls-to-apianthropiccom-are-refused) says that an organization's server-pushed settings and policy limits are not applied in an account chat. That is read, not run on a Team or Enterprise sign-in. Until a run on such a sign-in shows it, this section stands as the reading that fails safe.

**What you can do.** Sign agent accounts in to Claude Code with a personal plan. Do not use a Team or Enterprise sign-in there. If your own Claude Code sign-in is Team or Enterprise, derm's gate is not assured in your own chats either.

## In an account chat, Claude Code's own calls to api.anthropic.com are refused

In a Claude Code chat on an agent account, model requests go through derm's tap and work. Claude Code's other calls to `api.anthropic.com` are refused: its account and organization lookups, usage, telemetry, feature flags, and the remote settings and policy limits an organization sends from Anthropic's servers. They go to the chat's sign-in tunnel, which admits only the sign-in host, `platform.claude.com`, and the account's firewall table lets the chat reach nothing else. This is by design. The tunnel sees a host and not a path, so admitting `api.anthropic.com` would open it to every command in the chat.

What you see: derm's records show `signin.connect refused api.anthropic.com:443`, several at each start, and when the chat ends `derm run` says that the chat's sign-in tunnel refused `api.anthropic.com:443`. Neither is a fault.

What it means:

- **An organization's server-pushed Claude Code settings and policy limits are not applied in an account chat.** Claude Code cannot fetch them there, and derm does not start an account chat on a saved copy of such settings. What Claude Code keeps off until its policy answer arrives may stay off.
- **Account and usage display may be blank or stale (not run):** the account and organization that `/status` shows, and the usage and limit display.
- **Telemetry and feature flags.** Claude Code's telemetry does not reach Anthropic from the chat, and Claude Code runs on the feature flags it has without an answer.
- **A chat with derm secrets** has no tunnel. derm-egress is its route, and it refuses the host the same way unless one of your secrets is bound to `api.anthropic.com`.

How sure this is. Read in derm's source: the tunnel's host list, and derm-egress's for a chat with secrets. Read in Claude Code 2.1.322: which calls go to a fixed `api.anthropic.com` and which follow the address derm sets for the tap. Seen on derm's test box with v0.2.1: the refused records, in a chat whose model calls worked. Not run: a Team or Enterprise sign-in whose organization sends settings or policy limits, the account and usage display, what Claude Code does without its feature flags, and a chat with secrets. So the Team or Enterprise section above stands as written, since it takes the reading that fails safe.

**What you can do.** Nothing is needed for the chat to work. If your organization relies on server-pushed Claude Code settings or policy limits to restrict what Claude Code does, know that they do not restrict an account chat. derm's gate and your policy do.

## One wrong value in your own `--settings` drops derm's gate

Claude Code drops a whole `--settings` value when one setting in it has a wrong type, such as a number for the model name. derm's gate is in that value, so the chat then runs without it, while `derm run` says it is gated. With `-p` there is no warning. In an interactive chat Claude Code shows a settings error.

This concerns the `--settings` you pass to `derm run claude-code` yourself.

**What you can do.** Put your settings in `~/.claude/settings.json` instead. For an account chat, leave out your own `--settings`. If Claude Code shows a settings error, do not choose to continue without the settings.

## A program that drives Codex in your own chat can turn derm's gate off

When another program drives a Codex chat of yours with no agent account (through Codex's `app-server`, `exec-server`, `remote-control` or `mcp-server`), that program can:

- turn derm's gate off in that chat;
- save a sign-in that your later Codex chats use;
- write `.env` in your Codex home (`~/.codex`, or the folder `CODEX_HOME` names), which every later Codex start reads.

derm does not refuse such a chat. At its start derm says that a program drives it, under sbx too. Outside sbx, when your Codex home holds a `.env`, derm names the file and when it last changed, at each Codex start of yours, without opening it. Under sbx it does not: the Codex home there is the VM's.

**What you can do.** Let only programs you trust drive Codex. If derm names a `.env` you did not write, look at it and remove it.

## A program that drives Claude Code in your own chat can turn derm's gate off

When another program drives a Claude Code chat of yours with no agent account (anything that starts `claude --input-format stream-json`, such as an SDK app), that program can:

- turn derm's gate off in that chat, outside sbx;
- answer Claude Code's permission asks itself.

So, outside sbx, the chat can change settings and hooks that later Claude Code chats read. Under sbx derm's gate is in the VM's managed settings, which the program cannot turn off, but the agent has sudo there and could remove it. derm does not refuse such a chat. At its start derm says that a program drives it, under sbx too.

**What you can do.** Let only programs you trust drive Claude Code. Check `~/.claude/settings.json` and your projects' `.claude` folders for hooks you did not add.

## Two account chats at once can affect each other

If two Claude Code chats run on the same agent account at the same time, one can leave a settings file that the other's next start does not see in time. derm checks the file when each chat starts, not while it runs.

A Claude Code or Codex chat that another program drives does not start on an agent account. Your own Claude Code chats on an account are as before: a chat beside one can still leave an organization's settings file there, and derm sees it only at the next start.

**What you can do.** Run one chat at a time on an agent account.

## On Linux, Codex plugins your company turns on run programs with the account's sign-in in reach

In a Codex chat on an agent account, derm turns Codex's plugins off. A project cannot turn them on again. Your company can, in the `requirements.toml` it sets for Codex. Codex then fetches plugins with the computer's own `git`, which does not go through derm's tool shell. That `git`, and what it starts, can read the account's sign-in.

**What you can do.** Do not turn Codex plugins on for agent accounts.

## On Linux, a command in an account chat can shut the folder its sign-in is kept in

derm hides an agent account's sign-in from the commands its chats run. A command can still change the permissions of the folder the sign-in is in, which Landlock does not cover. That does not show it the sign-in. But the chat can no longer renew its sign-in, and the account's next chats with that agent do not start. A command can also shut the folder through which the agent finds the programs it starts. The agent then starts none of them until the chat ends.

**What you can do.** derm names the folder when a chat does not start. As the agent account, run `chmod 700` on it, and start the chat again.

## A call derm needs too long for is blocked

Before a call `derm hook` works on it for at most 20 seconds of processor time, and answers at the latest 110 seconds after the call came in, since the agents wait 120 seconds for it. Past either derm blocks the call and says that it did not get through it in time. A megabyte of source text takes it some seconds. The time you take to answer a question and a busy machine do not count toward the 20 seconds.

This concerns very large calls. In Pi, OpenCode, Kilo Code, OpenClaw, Amp and Cline derm's plugin waits at most 5 seconds for an answer from derm, and blocks the call after that.

**What you can do.** Have the agent write a very large file in smaller parts.

## A project that you trust can have Codex's own reviewer answer in your place

A project that you trust can set `approvals_reviewer = "auto_review"`: Codex's own reviewer then decides what Codex would ask you, and the read-only commands which it runs for that pass no hook: derm does not judge them, and its record shows at most that a command ran, not which.

**What you can do.** Trust a project in Codex only if you trust all of its files: its setting counts over your own. To keep the answers yourself in any project, start Codex with `-c approvals_reviewer=user`: `derm run codex -- -c approvals_reviewer=user`. With derm's shims on your `PATH`, type `codex -c approvals_reviewer=user` instead.

## A project can still get past derm's gate in a few cases

In a chat that you start with `derm run`, a project's own files no longer switch derm's gate off in the agents that the release notes name. These cases are left:

- **The first moments.** Command Code, Copilot CLI, Gemini CLI and OpenClaude can take up a project's files again while a chat runs. If one that takes derm's gate away comes in then, by `git pull` or from a program that the chat runs, derm ends the chat. A call in the moments before that may run without derm's answer.
- **Gemini CLI and Qwen Code: a project's own hooks.** One of them can make the agent pass over derm's answer. derm names the file when the chat starts.
- **OpenClaude: some skills.** derm reads the skills in the project and in up to 100,000 folders below the one that you start in, and says at the start if there are more. If you start in your home folder, it does not look in the folders below. Calls may run without derm's answer once OpenClaude takes up a skill that derm did not read.
- **Copilot CLI and OpenClaude: another folder.** If you send a chat into another folder (`/cwd` in Copilot CLI, `/cd` in OpenClaude), derm does not look at the files there. In Copilot CLI they can switch derm's gate off in that chat, and derm does not say so. We have not shown it in OpenClaude.
- **Droid: its sub-agents.** They run apart from the chat, and we could not try them without a Factory account. A project that switches Droid's hooks off may do so for them.
- **Crush with a derm that you built yourself.** A project's variables can keep such a derm from running, so `derm run` does not start Crush in a project that has a Crush config, a `crushrc` or a `.env`. A release of derm does not have this limit.
- **Codex, Droid, Copilot CLI and Pi in a sandbox of Docker's sbx.** There a project's own files can still switch derm's gate off. The sandbox itself still holds.
- **Mistral Vibe.** `derm run` does not start it, so derm cannot hold its gate on there. `derm status`, run in the project's folder, names a file that takes the gate away.
- **Your own variables.** derm checks the variables that a project sets, not those that you have set yourself. One of yours that keeps derm's hook from running does so in every project; in Qwen Code and Gemini CLI yours also counts over the project's.

**What you can do.** Start these agents only in projects whose files for the agent you have read, and in the project's own folder, not in your home folder. For another folder start a new chat with `derm run`. If derm ends a chat, read the file that it names before you start the next one.

## derm's plugin alone does not hold in Claude Code

derm's plugin alone does not hold against a project you trust: its settings can switch Claude Code's hooks off, and derm's gate with them.

**What you can do.** Start Claude Code with `derm run`.

## A link or a search can reach a secret without a question

derm asks when a file tool names a path on its secret list. It does not ask when a link in the project leads there, nor when a search starts in a folder above one.

**What you can do.** For a project you do not trust, use a sandbox that holds only the project: `derm run <agent> --boundary sbx`. With `--boundary srt`, `~/.ssh`, `~/.aws` and `~/.gnupg` cannot be read either.

## A deny rule for a command can be passed by starting it through another program

A `deny` or an `ask` for a command holds for the command itself and behind the ways of starting it that derm reads. Started in another way, or through a program derm does not know, it can run. That list can never be whole.

**What you can do.** Do not count on such a rule alone for something that must never happen: run the agent in a sandbox, or keep what the command needs, a token for example, out of its reach.
