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

## On Linux, what a program reads and writes through io_uring is not recorded

io_uring lets a program queue file and network work without the system calls auditd watches. derm's audit rules file has `always,io_uring` rules, so derm records the opens, renames, deletes, links and connects a program makes through io_uring, with the limits below, and credits them to the call that made them, as their system calls are. But Linux does not audit io_uring's reads and writes themselves (on kernel 7.0 the kernel skips them: `READ`, `WRITE`, `SEND`, `RECV` and others carry `audit_skip`). derm records that a file was opened through io_uring, not what was read from it or written to it, and not how much.

What the kernel's io_uring records give, and so what derm records:

- **Opens are writes.** An open is recorded as a write, whatever its flags: the record does not show whether the file was opened to read or to write. A read through io_uring shows as a write (`flagsKnown: false`), and a read of a secret file through io_uring is not told apart as a read.
- **A failed open is not recorded.** The record gives the queued call's return, not the operation's result, and an open that failed leaves no file name in it. A connect that failed is recorded as made. Whether a rename, delete or link that failed through io_uring is recorded has not been tested.
- **Names relative to a folder** are not placed in your project, even when they are in it: the record does not give the folder the program named. Such a write is flagged as a write outside.
- **Kernels before 7.0** (seen on 6.18): an open that io_uring hands to a worker thread (every open that creates or truncates, and any open the program asks to run that way) has no file name in the record. A file created that way is recorded without its name (`?(null)`) and flagged as a write outside. An existing file opened that way is not recorded at all. Kernel 7.0 takes the name where the record can show it; derm's tests for 7.0 are built from the kernel's source, not yet from a 7.0 machine's records.
- **A connect's address is never taken as proven.** The kernel keeps one address per system call, and every queued operation that names an address (a connect, a send to an address, a bind) overwrites it, so the address in a connect's record can be another operation's. derm records every io_uring connect as a connect to an unknown host (`?:0`), flags each one as a new host (each on its own row in `derm watch report` and `derm status`, never folded into an earlier one or cleared by approving `?:0`), and shows the address its call held beside it (`eventAddr`, `eventPort`), which may be the connect's or another operation's. A connect to a Unix socket is recorded the same way, as a connect to an unknown host with the socket's path beside it (`eventPath`), not as a Unix connect. So in an agent account's chat, an io_uring connect to a Unix socket is not in `derm watch report`'s Unix-socket connects (`net.unix`) and never gets their `outside` mark: it shows as an unknown-host connect, flagged `newHost`, and its `eventPath` (unproven, as above) is where to look.
- **Many io_uring connects can crowd a cut report.** Each io_uring connect is its own `newHost` row, in the same place in a cut report's order as a plain connect's `newHost` row. A report past its size cap (896 KiB) keeps each chat's rows in a bucket newest first, then oldest, then the next of each, so a flood of io_uring connects can push a plain connect's `newHost` row out of the middle of that report. It is still counted in `check.flagsOmitted`, and a narrower window (`--since`) shows it.
- **A connect can be recorded twice.** A connect that does not finish in the call that queued it (a remote host, usually) is recorded when it starts and again when it ends. A connect that io_uring hands to a worker thread is recorded with no address at all.
- **An operation run by another system call** (an `execve` that runs a program's queued io_uring work, for one) is recorded after that call's own record, with no file name and no address (`?`, `?:0`): the call's records are its own.
- **Which process.** A process that shares an io_uring ring polled by a kernel thread (`SQPOLL`) with a child it forked, and does not exec, has the child's operations credited to itself, the ring's maker.
- The rules need kernel 5.16 or later and an auditd built with io_uring support (Ubuntu's 24.04 and later are). Rules files made by derm before this release do not have them: print and install the rules file again.

**What you can do.** On Linux, run agents under `--boundary srt` where your harness allows it: its filter refuses io_uring altogether on x86_64 and aarch64, unless srt's `network.allowAllUnixSockets` setting is on, which turns that filter off (derm then marks the chat `ioUring: "not-audited"`). Read an io_uring write's record as "this file was opened", not "this file was changed", and an io_uring connect's record as "a connect was made", not "a connect to this address".
