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

## On a Mac agent account, a project's cache folder can hold tool settings that later chats run

On macOS, a chat on an agent account cannot write its HOME. Each project has a cache folder instead, `<project>/cache`, beside the project's working folder, and every chat of the project can write it. derm points the chat's caches and tool homes there: `XDG_CACHE_HOME`, `XDG_STATE_HOME`, `XDG_DATA_HOME`, `npm_config_cache`, `PIP_CACHE_DIR`, `CARGO_HOME`, `RUSTUP_HOME`, `GOPATH`, `GOCACHE`, `GOMODCACHE`, `GEM_HOME` and `PYTHONUSERBASE`.

Some tools read their own settings from these folders, or run code from them. A chat can leave, for example:

- `CARGO_HOME/config.toml`, which can change what `cargo` runs;
- `RUSTUP_HOME/settings.toml`, which chooses the Rust toolchain;
- a `.pth` file under `PYTHONUSERBASE`, which Python can run when it starts;
- a gem's plugin under `GEM_HOME`, which RubyGems loads.

The folder stays from one chat to the next, so every later chat of the project reads what an earlier one left there, whatever its harness: a Codex chat can leave a file that a later Claude Code chat's approved command runs. The project's working folder is the same: its own settings (`.git/config`, `.git/hooks`, an `.npmrc`, `package.json` scripts, a Makefile) are written by its chats and read by later commands.

What runs this way runs inside the chat's sandbox, as the agent account, with the reach any command in the chat already has. Another project's chats cannot read or write the folder, and derm's gate does not run through these tools.

**What you can do.** Treat the cache folder as part of the project, as you treat its working folder. Before you approve a build, install or test command in a project, remember that an earlier chat of any harness may have changed what it runs.

## On a Mac agent account, what derm does not wall off

**macOS agent accounts are not ready** (agent accounts not ready yet; goal G2): this derm lifts no stage, so it makes no Mac agent account, signs none in and starts no chat on one, and the list below is what stays open once a stage lifts. An account chat starts only for the harnesses a build lifts, each G2b stage on its own yes: stage 1 Claude Code, stage 2 Codex, stage 3 Pi (which also needs derm's gate in a macOS account chat first). The numbers name the stages; they are not the order the stages lift in. `derm agents macos-ready` prints the table for the derm you run. In a chat on a Mac agent account, these stay open:

- **Chats of one project see each other.** Every chat of a project runs as the same account, so a command in one chat can read another chat's process arguments, environment and open files. derm runs one project's chats at a time on an account, so what a chat can see this way is its own project's.
- **DNS and ICMP are not held by the account's firewall.** The pf table keeps the account to loopback, but ICMP and the system's resolver are not covered, and a network extension in front of pf (a VPN client, say) may answer a DNS lookup. `derm run`'s start line says when DNS is open past pf.
- **The harness's own process can carry its sign-in out.** In a chat, only `sandbox-exec` or the harness itself may run the harness program, so no other command can read the sign-in store through it. The harness's own process still reads the store, and what it does with what it read is held only by derm's gate on its tool calls.
- **Codex's own edits.** Codex's `apply_patch` runs inside Codex itself, so it can write Codex's home (`.env`, `config.toml`) or move a sign-in file, and only derm's gate on its paths stands there, which lets a call through when it cannot ask you. Another chat of the same project can write Codex's `.env` in the moment between derm's check at the start and Codex's read of it.
- **Codex's search of past sessions does not work:** it needs an `rg` program that the chat does not have.
- **Managed settings that arrive during a chat are not seen.** derm refuses the start when Claude Code's or Codex's managed preferences are present, but one that arrives while a chat runs is read only at the next start.
- **Claude Code's own `rg` can read the project's Claude Code config folder.** Claude Code runs its embedded `rg` as itself, which the rule above allows, so its Grep and Glob tools can read that folder, which no other command in the chat can.
- **Claude Code's command shadows are gone.** The chat's shell snapshot folder is read-only, so Claude Code cannot save its `rg`, `find`, `grep`, `pkill` and `pgrep` shadows, and commands run the system's programs instead.
- **A project's working folder and its cache folder hold tool settings that later chats run.** A chat can leave the working folder's `.git/config`, `.git/hooks`, an `.npmrc` or `package.json` scripts, and the cache folder's `CARGO_HOME/config.toml`, a `.pth` file or a gem's plugin; a later chat of the project, whatever its harness, runs them through the commands you approve. The cache folder's section above has the list.
- **Tools that write the account's own temporary or cache folder fail.** `mktemp` with no template, or with `-t`, writes the folder `confstr(_CS_DARWIN_USER_TEMP_DIR)` names whatever `TMPDIR` says, and the chat's sandbox refuses it, as it refuses any tool that writes that folder or `_CS_DARWIN_USER_CACHE_DIR`'s. derm sets `TMPDIR` to the chat's own folder: `mktemp "$TMPDIR/x.XXXXXX"` and tools that read `TMPDIR` work. derm does not widen the sandbox for it.

**What you can do.** Run one project's chats at a time on an account, keep an account's projects to work you would let any of its chats see, and answer derm's asks about paths in a Codex chat's own home with care.
