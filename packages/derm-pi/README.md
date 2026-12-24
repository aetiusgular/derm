# derm-pi

The Pi package of derm: a `tool_call` gate and an OTLP emitter (lane A), and a memory extension (wave 2, lane K).

Built and tested against Pi 1.4.0 (`@earendil-works/pi-coding-agent`). No runtime dependencies: it imports nothing from Pi or npm, only Node's own modules.

## Install

From a clone of the derm repository, as a local package (Pi loads a local path without copying it; Pi `docs/packages.md`):

```bash
pi install /absolute/path/to/derm/packages/derm-pi
pi list
```

Personal installs go into `~/.pi/agent/settings.json`, so the package loads in every project without project trust (rules case 47). Do not install it with `--local`.

A git source cannot name a subfolder: Pi clones `git:github.com/<owner>/<repo>` whole (Pi 1.4.0 `dist/utils/git.js`), so `pi install git:github.com/aetiusgular/derm/packages/derm-pi@<tag>` does not work. An npm form comes when the package is published.

To try it for one run without installing: `pi -e /absolute/path/to/derm/packages/derm-pi`.

### oh-my-pi (wave 2, lane I)

The same package runs in oh-my-pi (`omp`), which reads its `pi.extensions` field when a package has no `omp` field. Run and checked against omp 18.13.3 (`tests/cli-contract/checks/I/piFamily.mjs`):

```bash
omp install /absolute/path/to/derm/packages/derm-pi
```

`omp install <path>` links the folder (a symlink under `~/.omp/plugins/node_modules/`), it does not copy it, so a `git pull` in the clone updates it. Under omp the gate answers as harness `oh-my-pi`, so a rule with `"harness": "oh-my-pi"` applies there and not in Pi; it knows it is in omp because omp runs on Bun and Pi on Node.

What differs in omp:

- **omp's default approval mode is `yolo`: derm's gate is the only check.** Keep `bash`, `edit` and `write` at `ask` or tighter, or set `tools.approvalMode` in `~/.omp/agent/config.yml`.
- **These omp calls always ask**, whatever your rules allow: `lsp` and `notebook` with any field but one path and plain text, an `edit` with a list of edits or no path field, `ast_edit` with anything but a path and plain text. A `write` or `edit` runs only with one `path` (or `file_path`) and plain text (`content`, `oldText`, `newText`); any other field asks. We could not check what omp sends, so it may ask every time. With no approver open, an ask is a no.
- omp names an MCP tool `mcp__<server>_<tool>` and drops a tool's own `<server>_` prefix, so server `echo`'s tool `echo_it` arrives as `mcp__echo_it`. With the server in the policy's `servers`, the gate reads `echo/it`; write rules as `echo/it` or `echo/*`.
- In print mode (`-p`), and in ACP without form elicitation, `ctx.ui.confirm` answers no at once, so every ask is a no.
- A `tool_call` handler that does not answer within 30 seconds blocks the call (omp's own limit); dialogs do not count against it.
- `~/.omp/` is a control path: `agent/config.yml` holds the approval mode and the extensions list, and the plugin lock file can switch this package off.

## What it runs

Pi shows that a package has extensions, not what they do, so here is all of it. The three files register handlers when Pi loads them and do nothing else until an event arrives: no file read, no timer, no network (rules case 46). A fourth, `extensions/hold.ts`, is not in the package's list: `derm run pi` names it (below).

| File | Pi event | What it does |
|---|---|---|
| `extensions/gate.ts` | `tool_call` | Reads `~/.derm/policy.json` (first call, then again only when it changes), matches the call, and blocks, asks (derm's approver; `ctx.ui.confirm` only with `askFallback`) or lets it run. Any error blocks. |
| | `tool_result` | Replaces secret-like text in the result with `[REDACTED by derm]` before the model reads it. |
| | `user_bash` | Refuses a `!` or `!!` command you type that hits the reject list. |
| `extensions/emitter.ts` | `before_agent_start`, `tool_execution_start`, `tool_execution_end`, `message_end`, `session_start`, `session_shutdown`, and the gate's decisions | Sends OTLP log records to `DERM_OTLP_ENDPOINT` (loopback only), once a second. Sends nothing without `DERM_CHAT_TOKEN`. |
| `extensions/memory.ts` | `before_agent_start`, `context`, `session_compact`, `tool_result`, and the tools `memory_search`, `memory_propose`, `research_save` | In a trusted project, injects `memory/INDEX.md`, `research/INDEX.md` and `refs/INDEX.md` as one message; an index that changed outside its card asks first (below). Writes an index only after your yes on a card. |

## The input that runs is the input the gate allowed

Pi runs every extension's `tool_call` handler in load order on one event, and a handler that runs after derm's can change the call's input after derm allowed it (Pi 1.4.0 `docs/extensions.md`, "Events and concurrency"); no handler can run after all others. The order is by rank, not the `[Extensions]` line Pi prints (`core/package-manager.js:55-70`): a trusted project's own files, then `~/.pi/agent/extensions/` (where Orca puts its three), then packages in the order `settings.json` lists them, then Pi's built-ins. So Orca's extensions run before the gate, and the gate judges what they leave; the card shows the input "as it will run". What can run after the gate is a package listed after derm-pi, or a built-in. So when the gate allows a call it freezes the input, and when it asks, it freezes the input before the card, so the text you read is the text a yes runs (fix pass 1's review, FP1-S6; with the freeze off, a yes for text that changed while you read is refused). A later extension that tries to change it throws, and Pi fails the call with that error instead of running input derm never saw ("Cannot assign to read only property", run on Pi 1.4.0 and omp 18.13.3). An extension that only reads the input, as Orca's status extension does, is unaffected. `{"version": 1, "pi": {"freezeInput": false}}` in `~/.derm/settings.json` turns this off, for a tool that changes its own arguments while it runs (none of Pi's built-ins does); `DERM_PI_FREEZE_INPUT` is gone. In a file you have, add the `pi` key beside the others: derm knows it since 0.3.0 and reads your other settings as before. derm 0.2.2 and older do not know it and ignore the whole file.

Not covered: in omp, a later extension can also return `{ input }`, which replaces the arguments without touching the frozen object (omp's documented rewrite). Only the extensions you install can do that.

## In a project that names packages or extensions

A project that you trust can name packages and extensions in its `.pi/settings.json`, and Pi goes by them over yours: they can leave this package's gate out. `derm run pi` keeps it in. It names a file of this package on Pi's line (`-e`), which Pi loads whatever a project says, and before every other extension (run with Pi 1.6.0 and 1.11.0):

- **`extensions/hold.ts`** in most projects. It judges only in a session whose project names packages or extensions, or whose `.pi/settings.json` cannot be read, which the chat may come to by `/new`, `/reload` or `/resume`. In every other session it stands back, and the gate runs in its own place, as above. Where both are in a session, a call is asked about twice until you start the chat again.
- **`extensions/gate.ts`** itself where the project already names some when the chat starts, with `extensions/emitter.ts`. The gate then runs before your own extensions, so one of those that changes a call's input cannot: it gets the error above. derm says so at the start.

Under a plain `pi` the project has its say: `derm status` and `derm doctor pi`, run in its folder, say so. An extension that a project brings is code that runs inside Pi, and can do there what Pi can, derm's gate or not.

## The policy file

`~/.derm/policy.json`, or the file in `~/.derm` that `~/.derm/gate.json` names. The format is `contracts/policy.md` in the derm repository. Make it yours alone:

```bash
mkdir -p ~/.derm && chmod 700 ~/.derm
$EDITOR ~/.derm/policy.json && chmod 600 ~/.derm/policy.json
```

The gate does not use a file that another user owns or that group or others can write, a symbolic link, a FIFO or anything else that is not a regular file, a relative path or one inside the project folder, or a file over 1 MiB. It opens the file once per check and reads from that same handle, so the file it checked is the file it reads. With no usable file every call is asked about, and an unanswered question is a no.

An example for Pi on the box:

```json
{
  "version": 1,
  "askTimeoutSeconds": 60,
  "servers": ["gateway", "cu"],
  "rules": [
    { "tool": "read", "action": "allow" },
    { "tool": "grep", "action": "allow" },
    { "tool": "find", "action": "allow" },
    { "tool": "ls", "action": "allow" },
    { "tool": "edit", "action": "ask" },
    { "tool": "write", "action": "ask" },
    { "tool": "bash", "action": "ask" },
    { "tool": "gateway/*", "action": "ask" },
    { "tool": "cu/*", "action": "ask" }
  ]
}
```

Pi names an MCP tool `mcp__<server>__<tool>` (Pi `docs/mcp.md`); the gate reads it as `<server>/<tool>`, so a rule for `cu/*` covers every tool of the server named `cu`.

What each answer does:

- `allow`: the call runs. Even so, it is asked about when it is a shell command with text the matcher cannot read (`$`, a backtick, `!`, braces, `~`, `\`), when it names a derm, Pi or omp control file (`~/.derm/`, the daemon's token, `~/.pi/`, `~/.omp/`, `PI_CODING_AGENT_DIR`, `PI_CONFIG_DIR`), or when the tool's description no longer matches a pinned `descriptionSha256`.
- `ask`: a question in `derm watch --approve`; with no approver there it is a no. With `"askFallback": "harness"` in `~/.derm/asks.json` an ask no approver was there to answer is a confirm dialog: in the TUI, in Orca as a card, in MonoCode's host as a card, through Pi's RPC protocol to any client. No answer within `askTimeoutSeconds` is a no. Where there is no UI (`--mode json`, `--print`) it is a no at once.
- `deny`: blocked; the model reads `Blocked by derm: <reason>`.
- Whatever the rules say, a call whose input names an endpoint, sandbox or approval key (`ANTHROPIC_BASE_URL`, `chatgpt_base_url`, `dangerouslyDisableSandbox`, `approval_policy`, `--dangerously-`, `settings.local.json`), or a git setting that runs a program inside a git command, is denied, in any letter case and in look-alike spellings.

## Computer use on the Mac (T0.4; documented, not run)

The fork's computer-use server is the MonoCode binary started as `computer-use-mcp`. It reaches MonoCode only through `MONOCODE_CU_ENDPOINT` and `MONOCODE_CU_TOKEN`, which MonoCode puts in the environment of a harness it starts (fork `computer_use/bridge_cli.rs:1-27`). Pi passes its whole environment to a stdio MCP server (pi-mcp 1.4.0 `dist/transports/stdio.js:75`), so the entry needs no `--env`:

```bash
pi mcp add cu --description "Computer use on this Mac; every call asks" -- "<path to the MonoCode binary>" computer-use-mcp
pi mcp list
```

and in the policy: `"servers": ["cu"]` and `{ "tool": "cu/*", "action": "ask" }`.

This works only in a Pi that MonoCode started. In the TUI or Orca the variables are missing and the server has nothing to connect to. Never write the token into `mcp.json` with `--env MONOCODE_CU_TOKEN=...`.

## Memory indexes you approved

An index reaches the model only as you approved it. derm keeps the SHA-256 of each approved index, by project, in `~/.derm/memory-index.json` (0600, written beside itself and renamed into place). Approved means: a write by a `memory_propose` or `research_save` card you said yes to, or your yes to a card that shows the lines the index would add: "Use a changed derm memory index?" for an index that changed since you approved it, "Use a derm memory index you have not approved?" for one the record does not hold. The second asks the first time derm memory meets a project's index, and again if the record was removed, the project moved to a new real path, or the record cannot be saved: none of those approves what is there (fix pass 1's review, FP1-S1). A change any other way (a shell's `cd memory && echo ... >> INDEX.md`, an editor, a second agent) asks before it is injected; no, a timeout or no UI leaves that index out of the session, and the message says so. If you edit an index yourself, the next prompt asks once. A record file that is a link, that others can write or that is not yours trusts nothing: every index asks until it is fixed. The record is as safe as the policy file: an agent that can write `~/.derm` can write both (integration w2 review W2-R3; rules case 48).

## Environment

The gate reads none of derm's variables: its policy, daemon, token and chat come from files of yours (`contracts/policy.md`, "What a gate believes"), and the chat is `derm run`'s, else Pi's session. `{"version": 1, "pi": {"redactResults": false}}` in `~/.derm/settings.json` turns the result redactor off (in a file you have, add the `pi` key beside the others; derm 0.2.2 and older do not know it and ignore the whole file); `DERM_REDACT` is gone. `pi` takes these two switches, each true or false: anything else in it, and derm ignores the whole file. The emitter decides nothing and reads two:

| Variable | Read by | Meaning |
|---|---|---|
| `DERM_CHAT_TOKEN` | emitter | The chat token for `x-derm-token`; nothing is sent without it |
| `DERM_OTLP_ENDPOINT` | emitter | The daemon's receiver, `http://127.0.0.1:<port>`; anything not loopback is refused |
| (none) | emitter | Prompt, reply and tool input text (redacted, cut to 4 KiB) is sent only when `~/.derm/settings.json` turns content on (`{"version": 1, "content": {"on": true, "retentionDays": N}}`; a file you have needs `"version": 1` too); `DERM_LOG_CONTENT` is gone |

## What it does not do

- A `bash: allow` rule lets the agent do what you can do, including editing the policy file through a command the matcher can read. Keep `bash` on `ask` unless the chat runs under a sandbox (`derm run --boundary sbx`).
- An extension loaded after this one can change a call's input after the gate decided (Pi `types.d.ts`: "No re-validation is performed after mutation"), and any extension can post on Pi's event bus. Load only extensions you trust; they run with your rights.
- The redactor is best-effort: a secret in a shape it does not know, split across lines, or encoded, passes through.
- `user_bash` is checked against the reject list only, since you typed it: derm's own list, through `derm gate serve` (`reject`). With no co-process the command is refused, as a tool call is.

## Checks

- `npx vitest run packages/derm-pi` from the repository root: the gate and emitter against a fake Pi and a derm build, the redactor. (The matcher and its fixtures are Rust's since 19 Nov 2026.)
- `node packages/derm-pi/live/pi-live.mjs --pi "$(command -v pi)"`: the package inside a real Pi, against a fake model and a fake receiver, in a temp HOME. 14 checks.
