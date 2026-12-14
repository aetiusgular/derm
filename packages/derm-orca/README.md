# derm in Orca: the approver's cards

Step S5 of `plans/toolkit_agent_accounts_plan.md` (3.5): derm's daemon asks its approver before a chat that uses a sign-in in ask mode starts, before a held renewal goes on (Claude Code only), and whenever your policy says `ask` for a tool call. `derm watch approve` answers in a terminal. This Orca plugin shows them in Orca: a panel, **derm asks**, shows each ask as a card with **No**, and the status bar counts the asks waiting. A yes is given in `derm watch approve` in a terminal.

## Install

```sh
orca plugin dev load packages/derm-orca
```

Orca asks you to approve it as a full-access (`trusted-worker`) plugin: its worker connects to derm's daemon. It asks for no capability. Orca 1.4.281 keeps a local folder only as a development plugin (Settings, Plugins, Development folders, or `orca plugin dev load`); there is no other way to install one from a folder.

Orca's command line can reach a plugin's panel in two ways that are not a person: `orca plugin dev request` calls a development plugin's handlers as its panel does, and `orca plugin shot --act` presses a components panel's own buttons while Orca's window is hidden or minimized (Orca 1.4.281, `plugin-shot-policy.ts`), for installed plugins too. So:

- The worker never puts an ask in a handler's reply. It posts the asks, each with a random key, to the open panels only, and refuses an answer without the key of a card it still shows.
- The panel answers **No** only. A pressed No that no person pressed denies, which leaves the mode and the sign-in as they are (call 29); a yes is given in `derm watch approve`, which also takes your password when a chat runs as you.

## What it does

- Its worker (`src/worker.ts`) reads `daemon.token` beside derm's socket (`~/.derm/run/derm/` on Linux, `~/Library/Application Support/derm/` on macOS), only when the file is yours with no group or other bits, and registers as an approver, as `derm watch approve` does. The daemon refuses an approver that runs inside a chat's process tree (case 97).
- Each card shows what the daemon sent: the chat, the harness, the tool (or **sign-in**), the request's text and how long is left. Text is shown as text, with control and format characters (zero-width spaces, joiners, bidi controls) made visible.
- A card ends when you answer it, when the daemon stops waiting (no answer in time is a no), or when the connection drops. A card another approver answered first stays until then, and goes when an answer here finds it gone.
- On a Linux agent account derm refuses a Claude Code or Codex chat that a program drives outside a terminal, so Orca cannot drive Claude Code or Codex there. Orca cannot drive Pi there either: Orca adds its own extension (`--extension`) to its Pi chats, which derm refuses there. Orca's own Claude Code, Codex and Pi chats do not start on an account. Run them in a terminal. If a chat a program drives did run on an account (none can with this derm), the panel says "derm: 1 chat driven by a program: its gate is root's policy file, which the program cannot change; what the program does by itself is not gated", and the status bar item says it in short. The worker asks the daemon every 5 seconds. An older daemon does not know the question, and then nothing is shown.

## What it does not do

- It never says yes and never asks for or carries your password. A yes, and the person check a yes needs when a chat runs as you with no boundary (S2 part b), are `derm watch approve`'s.
- It sends nothing to your phone. Orca's notifications go to phones through Stably's push gateway and Apple's or Google's push service, with the text in clear (note CF section 7); adding that is your call (S5's push, open).
- It opens no network connection: only derm's Unix socket.

Checked against Orca 1.4.281 (`stablyai/orca` at `6d1c1d0`): the manifest against Orca's own schema (copied in `test/fixtures`), the worker's environment and loading in Orca's source. Not yet loaded in a running Orca: the Mac step in `plans/parallel/acctS_build.md`.
