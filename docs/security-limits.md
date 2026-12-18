# Known security limits

What derm does not protect against today, and what to do meanwhile. Fixes are planned.


## Open items

Moved from the README on 18 Dec 2026, unchanged but for link paths.

Read these before relying on derm. Each is tracked in the status docs under `plans/parallel/`; the owner is the lane or session that fixes it.

| Item | Risk | What | Until fixed |
|---|---|---|---|
| S2 | High | An approver started outside an agent's process tree (a double fork, `setsid`, a terminal multiplexer) can answer that agent's `ask`s | Run `derm watch --approve` only from your own terminal. Computer use is not shipped because of it |
| W2-R1 | Medium | OpenCode's, Kilo's and oh-my-pi's single-underscore tool names cannot tell `exa_evil` from `exa`. `derm connect` refuses to add such a name and `--check-names` lists the pairs it finds; the gate itself does not compare against your configured servers, so a project file can still add one (owner: the next `derm connect` work, request Q3 in `plans/parallel/tk_integration_w4.md`) | Give servers names without `_` or `-` in those agents; run `derm connect <agent> --check-names` |
| Fails open | Medium | Codex, Gemini CLI, OpenClaude, Qwen Code, Droid, Kimi Code, Auggie, Crush and Cline let a call through when the gate dies or times out, with no switch; Copilot CLI on a timeout | `derm status` marks them; `derm connect <agent> --rules` writes your denies into Codex's, Gemini's, OpenClaude's and Qwen's own rules as a second layer |
| L10 | Medium | Under `derm run --boundary srt`, Cline can write a decision file in the approval folder its responder reads (owner: the Cline adapter, lane P's card) | Run Cline with `--boundary none` and derm's plugin as its gate, or keep asks out of its policy |
| N1 | Medium | If Cursor's CLI does not fire `beforeMCPExecution`, its MCP calls are not gated; only a deny by bare tool name holds (owner: the Mac test w4) | Deny Cursor's MCP tools by name, or do not rely on derm for Cursor's MCP calls until the Mac test says it fires |
| Chat token | Medium, by design | A chat's token sits in the agent's environment, so the agent's shell can read it and post records into its own chat. It cannot approve, mint tokens, read other chats or switch the OS feed off | Treat a chat's own records as what that chat's processes said; OS-feed, run and approval records cannot be posted with it |
| Home traverse | Medium, by design | An agent account given a project in your home has search on your home, so outside a chat it can open, by name, any file there that others may read (a chat's own domain refuses them) | `derm run` at each account chat's start and `derm doctor <agent>` from your side name those of a fixed list of credential and config files (not every file; `ls -la ~` shows the rest); `chmod o-r <file>` or `chmod o-x <folder>` closes one |
| Trusted projects | By design | A project you trust in Claude Code can run commands as you through its own hooks. derm's gate does not see or stop those | Trust only projects whose hooks you have read, and do not run `claude -p` in a folder you have not checked: it does not ask |
| Redactors | Medium | Secret redaction in run records, the OS feed and `derm connect`'s output is best-effort: multi-line TOML and YAML values and a key and value on two lines can still print | Keep the content switch off; read a dry run before `--write` |
| Later hooks | Low to medium | In oh-my-pi, Kilo, Gemini CLI and Hermes a hook or extension that runs after derm's can still change a call's input after derm decided | Do not install other tool-call hooks beside derm's there |
| io_uring | Low to medium | File opens and connects done through io_uring are not seen by the auditd feed | None in this release |
| S16 | Low | The managed Claude Code fragment force-enables `derm@derm` without pinning where the `derm` marketplace comes from (owner: the Claude Code adapter) | Pin the source in managed settings ([the agents page](install/agents.md#claude-code-under-managed-settings)) |
| Gemini's backstop | Low | Gemini's own rules in the extension cannot read past an escaped quote in a command (`\"`), because Gemini drops a rule written with the pattern that would (its own regex check); the hook still asks there, but not when the hook has died | None in this release |
| Gemini's printout | Low | When a deny in your policy reaches Gemini's shell, `derm connect gemini --rules --print` keeps a `bash` ask at its own rank, which can still outrank that deny if the ask is scoped to Gemini and the deny is not; Gemini then asks where derm's hook denies (W4-R5; the hook still runs first) | Scope the deny the same way as the ask, or read the printout before saving it |
| S12's residue | Low | A catalog entry's header now names only a variable under its own server's prefix (`DERM_<SERVER>__<VAR>`, wave 4), so it cannot read `GITHUB_TOKEN`; an entry that takes the name of a server you already use (with `--replace`) reads that server's variables | `derm connect` shows it in the diff and writes only on `--write` and a yes in your terminal: read the header lines |
| W4-S5's residue | Low | The gate's control-file check does not see a command that changes into the folder above a control folder and names its last part (`cd ~/.config && rm -rf goose`), or the daemon's runtime folder itself (`rm -r /run/user/<uid>/derm`); `//`, `/./` and `<folder>/..` are read since integration w4 | `bash: allow` is full user power; keep the shell on ask where that matters |
| S15 | Low | Codex's hooks put `${PLUGIN_ROOT}` into a shell string, and Codex lets the call through if that shell cannot find `node` (exit 127) (owner: `derm doctor`, wave 4 lane R) | Check that `node` resolves from the shell Codex runs hooks in |
| BW2's residue | Low | A record the agent posts under an id of its own still counts in the chat's totals (a second decision for the same call is flagged) | Read `derm watch report`'s `GATE CONFLICT` lines |
| W2-S10 | Low | `trust.yml` installs its scanners without `--require-hashes` (owner: the release session; manual runs only) | Run `trust.yml` only by hand. W2-S8, W2-S9's residue and W2-S11's info items are in `plans/parallel/tk_integration_w2.md` |
| Backups | Low | `derm connect`'s backups in `~/.derm/backups` (0600 in 0700) have no retention | Clear them yourself |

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
