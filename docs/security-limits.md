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

**What you can do.** Sign agent accounts in to Claude Code with a personal plan. Do not use a Team or Enterprise sign-in there. If your own Claude Code sign-in is Team or Enterprise, derm's gate is not assured in your own chats either.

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
