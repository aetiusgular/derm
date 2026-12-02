# derm in Orca: the approver's cards

Step S5 of `plans/toolkit_agent_accounts_plan.md` (3.5): derm's daemon asks its approver before a chat that uses a sign-in in ask mode starts, before a held renewal goes on (Claude Code only), and whenever your policy says `ask` for a tool call. `derm watch approve` answers in a terminal. This Orca plugin answers in Orca: a panel, **derm asks**, shows each ask as a card with **Yes, this once** and **No**, and the status bar counts the asks waiting.

## Install

```sh
orca plugin dev load packages/derm-orca
```

Orca asks you to approve it as a full-access (`trusted-worker`) plugin: its worker connects to derm's daemon. It asks for no capability. Orca 1.4.281 keeps a local folder only as a development plugin (Settings, Plugins, Development folders, or `orca plugin dev load`); there is no other way to install one from a folder.

A development plugin's handlers can also be called from Orca's command line (`orca plugin dev request`), the same way its panel calls them. So the worker never puts an ask in a handler's reply: it posts the asks, each with a random key, to the open panels only, and refuses an answer without the key of a card it still shows. A program that drives Orca's command line can make the worker post, but sees no key and answers nothing.

## What it does

- Its worker (`src/worker.ts`) reads `daemon.token` beside derm's socket (`~/.derm/run/derm/` on Linux, `~/Library/Application Support/derm/` on macOS), only when the file is yours with no group or other bits, and registers as an approver, as `derm watch approve` does. The daemon refuses an approver that runs inside a chat's process tree (case 97).
- Each card shows what the daemon sent: the chat, the harness, the tool (or **sign-in**), the request's text and how long is left. Text is shown as text, with control and format characters (zero-width spaces, joiners, bidi controls) made visible.
- A card ends when you answer it, when the daemon stops waiting (no answer in time is a no), or when the connection drops. A card another approver answered first stays until then, and goes when an answer here finds it gone.

## What it does not do

- It never asks for or carries your password. When a chat runs as you with no boundary, the daemon asks for the person check before a yes counts (S2 part b); the card then says so, and you answer that ask with `derm watch approve` in a terminal.
- It sends nothing to your phone. Orca's notifications go to phones through Stably's push gateway and Apple's or Google's push service, with the text in clear (note CF section 7); adding that is your call (S5's push, open).
- It opens no network connection: only derm's Unix socket.

Checked against Orca 1.4.281 (`stablyai/orca` at `6d1c1d0`): the manifest against Orca's own schema (copied in `test/fixtures`), the worker's environment and loading in Orca's source. Not yet loaded in a running Orca: the Mac step in `plans/parallel/acctS_build.md`.
