# `derm gate serve`: the co-process the in-process plugins ask

Written by the wave 5b base on 10 Nov 2026 (`plans/toolkit_wave5b_plan.md` section 2.0, part 3; lane 5bC fills it). Evidence: note BC section 4 (`research-notes/BC_wave5b_base_research.md`). Marks: **V** read at the pin or run, **I** inference, **NF** not found. Fixture: `fixtures/gate-serve/exchange.jsonl`.

## 1. Who starts it, and when

Pi and oh-my-pi (through derm-pi), OpenCode, Kilo, OpenClaw, Amp and Cline load JavaScript plugins only. Each plugin starts `derm gate serve --agent <id>` once per session, which takes nothing of derm's from the session's environment (`contracts/policy.md`, "What a gate believes"; under `derm run` its chat replaces the one a request names), and keeps it for the session's life.

- Spawning a child works from a plugin in Pi, OpenCode, Kilo and Hermes (V); oh-my-pi and OpenClaw likely (I); Amp and Cline already run each plugin in a separate process, and a spawn from there is not run (BC 4).
- **derm is found by its absolute path, never on PATH** (case 227): the plugin runs the launcher its package ships, which runs derm from its fixed per-user install folder after case 109's file check (a regular file of the user's, writable by no one else). How the launcher learns that folder is lane 5bC's and 5bF's (I).
- **It fails closed** (case 228): a plugin whose co-process cannot start, exits, or does not answer a request in time answers deny for every call until it has started it again, says why, and never decides in process. A throw blocks in Pi (`docs/extensions.md:3252`), oh-my-pi (30 s) and OpenClaw (15 s) (BC 4, V); **Cline drops a plugin after five failures and then runs calls (fails open), with 3 s per hook and 4 s at setup** (BC 4, V), so Cline's co-process starts and answers within that and `derm status` names Cline's failure mode. Amp's failure mode is NF; Amp keeps its TypeScript gate until a real Amp run passes with the co-process (wave 5b plan, lane 5bC; BBR-13).

## 2. The wire

JSON lines on stdin (requests) and stdout (replies), UTF-8, one object per line, at most 1 MiB a line; stderr is for people. Each request carries an `id` (a string or a number the plugin chooses); each reply echoes it and has `ok`. Requests may be pipelined; replies come in request order. A line that is not JSON, or over the cap, gets `{"id": null, "ok": false, "error": ...}` and the co-process exits 2 (the plugin then denies, section 1).

The first line is `hello`:

```
{"id":0,"op":"hello","agent":"pi","protocol":1}
{"id":0,"ok":true,"protocol":1,"policy":{"loaded":true,"problem":null}}
```

`agent` must equal `--agent`; a mismatch is `ok: false` and exit 2. `policy.problem` is the checked load's reason when the policy is empty (`gate::policy::load_for_hook`: every call then asks).

### 2.1 `decide`

```
{"id":1,"op":"decide","call":{"tool":"bash","input":{"command":"ls"},"chat":"c-1","toolUseId":"t1","fullAccess":false,"description":null}}
{"id":1,"ok":true,"action":"allow","normalizedTool":"bash","reason":"rule bash allow","permission":null,"updatedInput":null,"redacted":0,"askTimeoutSeconds":60,"decisionId":"d-0123456789abcdef0123456789abcdef"}
```

`decisionId` (step P, lane PF's AI-7 and its request 1, added by P integration on 22 Nov 2026): `d-` and 32 lowercase hex from a v4 UUID, the decision the co-process keeps for this call (at most 4,096, the oldest out; `gate/serve/decisions.rs`). The plugin hands the decide reply back whole, `decisionId` with it, as `answer` in `approve` and `record`. The fixture carries `d-` and 32 zeros; a test compares every other field and checks the shape.

`permission` (the accounts build, lane L3's request 3): the kebab id of the permission an ask or deny names (`docs/permissions.md`, "The name in each answer"; `derm_core::policy::Permission::id`), or null; the reason starts with the same name. A plugin reads it from here, never from the reason text.

`call` is `gate::core::GateCall` (`tool` as the agent gave it, `input` the tool's input, `chat`, `toolUseId`, `fullAccess` where the plugin knows it, else `DERM_FULL_ACCESS`); `description` is the tool's description where the host shows one (Pi), for the description pin (case 96). The reply is `gate::core::decide_call`'s `GateAnswer`, one decide path with `derm hook` and `derm acp` (case 229). The co-process posts the decision's `approval` record itself (contracts/events.md section 4, `gate::daemon::post_event`, the id from `decision_id`), and the `install.call` records for an install (`gate::core::install_events`); the plugin posts neither. A plugin that keeps its own records sends `"record": false` (derm-pi: its records are the decision notices its emitter sends the daemon); then the co-process posts nothing to the daemon, and when no daemon takes the chat (a `hello` with its token fails) it keeps the light tier's record of the outcome itself, in `~/.derm/local/<chat>.jsonl`, and a record it cannot keep turns the answer into a deny, as for every gate (case 249; box test w6, BW6-3). In an agent account's chat the co-process posts the approval and `install.call` records itself whatever `record` says, denies a call the daemon or the bridge had no room to record, and adds `"recorded": true` to the reply, so the plugin sends no second record of that outcome (derm-pi's emitter skips its notice). `approve` with `"record": false` does the same for its outcome, and for `harness` keeps the ask before the host's own prompt shows.

### 2.2 `approve`

```
{"id":2,"op":"approve","call":{...},"answer":{...the decide reply...},"canAsk":true}
{"id":2,"ok":true,"kind":"harness","ownPrompt":true,"reason":"rule github/* ask (no derm approver connected)"}
```

The co-process goes on its own decision, never on the plugin's text (review AI-7): the one `answer.decisionId` names, which must be a decision for the same call (harness, tool as named, chat, full access, the input's SHA-256; not `toolUseId`), or with no id the newest decision for the call. A call it never decided, an id it does not hold, and an answer that allows more than its decision (an `allow` or `ask` for its `deny`, an `allow` for its `ask`) are `ok: false`, and the plugin denies (case 228). A narrowing keeps the plugin's reason; the tool, the timeout, the redaction count and the permission are always the decision's own. `record` follows the same rule.

`gate::core::resolve_ask` through the daemon's approver: `kind` is `allow`, `deny`, or `harness` (show the host's own prompt; only when `canAsk` and the person's `~/.derm/asks.json` has `askFallback: "harness"`, which the co-process reads itself, never from the plugin's `answer`; the reply then has `"ownPrompt": true`, and a plugin takes a `harness` without it, an older derm's, as a deny). The `decide` reply carries `"ownPrompt": true` when that file opts in, for a plugin that cannot wait for `approve` (Cline). The reply comes within the answer's `askTimeoutSeconds` plus 5 s. derm-pi keeps its own `ctx.ui.confirm` and its input freeze (case 88): it asks `approve` with `canAsk: true`, and on `harness` shows its prompt over the frozen input.

In the open mode (`~/.derm/mode.json`) `approve` gives `harness` only when the plugin also sends `"terminal": true`: its prompt shows in a terminal a person sits at (Pi: `ctx.mode === "tui"`). Without it, as from an older plugin, the ask is a deny.

In the open mode (`~/.derm/mode.json`) a `harness` reply to Pi or oh-my-pi also has `"tell": true`: the gate goes on what the person answers at the host's own prompt (a secret read marks the chat, a host is no longer new). The plugin then sends `record` for the call with `decision` `allow` or `deny`; with `"record": false` in it nothing is posted (`"posted": 0`), for a plugin that keeps its own records. An answer never told counts as a yes at the next `decide` or at the end of input.

### 2.3 `event`

```
{"id":3,"op":"event","event":{"id":"pi-t1-decision-<32 hex>","chatId":"c-1","harness":"pi","kind":"approval","summary":"bash allow","detail":{"decision":"allow","tool":"bash","by":"user"}}}
{"id":3,"ok":true}
```

For a record only the plugin knows (an ask the host's own prompt answered, a tool result's redaction count). `kind` is `approval` or `tool.call`; `detail.trust` is set to `client` by the co-process, whatever the plugin sent.

### 2.4 `memory.check` and `memory.approve` (derm-pi's index record, case 48)

The record is derm-pi's `~/.derm/memory-index.json`: `{"version":1,"projects":{<real path>:{<folder>/INDEX.md:{"sha256","lines"}}}}` (`packages/derm-pi/extensions/memory.ts:360-470` at `e29ce27`). The co-process judges it **by handle on every OS** (Windows by its access list, the rule `gate::policy` applies; wave 5b plan call 3), so Windows keeps approvals.

```
{"id":4,"op":"memory.check","project":"/home/u/p","rel":"memory/INDEX.md","sha256":"<64 hex>"}
{"id":4,"ok":true,"state":"changed","trusted":true,"lines":["- a"]}
{"id":5,"op":"memory.approve","project":"/home/u/p","rel":"memory/INDEX.md","sha256":"<64 hex>","lines":["- a","- b"]}
{"id":5,"ok":true,"written":true}
```

`state`: `approved` (the hash matches), `changed` (another hash is approved: `lines` are the approved ones, for the card), `unknown` (none). `trusted: false` when the record cannot be used (a link, others can write it, not the user's, unreadable): then nothing is approved and `memory.approve` answers `written: false`. A missing record is trusted and empty. `memory.approve` writes a new 0600 file beside the record and renames it over, as `memory.ts` does. Only the person's click sends `memory.approve` (case 48); the co-process cannot tell a click from a call, so the plugin's own guard stays.

### 2.5 `approvals.check` (Cline's approval folder, note BF section 4.4)

The folder is the one in the co-process's own environment, `DERM_CLINE_APPROVAL_DIR`, which `derm-cline`'s responder sets from the `--dir` that `derm run cline` gives it; a request names no path. The co-process judges it through the platform seam (`owned_private_dir`), so on Windows, where Node reads no owner and a made-up mode, the folder is judged by its access list.

```
{"id":6,"op":"approvals.check"}
{"id":6,"ok":true}
{"id":6,"ok":true,"problem":"the approval folder can be read or written by others, or is not yours (it must be yours alone)"}
```

`problem` when the variable is unset, the path is relative, inside the session folder, missing, a link, not a folder, or not the user's alone. The responder uses it on Windows only, before it starts and before each poll and write; on Linux and macOS it judges the folder itself, as before. A problem, or no answer, stops the responder, and Cline denies every waiting call after 5 minutes.

### 2.6 `reject` (a command the person typed, derm-pi's `user_bash`; 19 Nov 2026)

```
{"id":7,"op":"reject","text":"git -c core.hooksPath=/tmp/h commit"}
{"id":7,"ok":true,"key":"core.hookspath"}
{"id":8,"op":"reject","text":"ls -la"}
{"id":8,"ok":true,"key":null}
```

The reject list of `contracts/policy.md` section 3 over `text`, read as the gate reads a call's input (escapes decoded, then folded: `derm_core::policy::reject_hit(fold_text(decode_escapes(text)))`). `key` is the first key hit, or null. No policy is read and nothing is posted: a command the person types is not a tool call, so only the reject list applies, as before. derm-pi refuses the command on a key and also when the co-process cannot answer (fails closed, case 228). Until 19 Nov 2026 derm-pi checked these commands with its own TypeScript copy of the list (`src/policy.ts` `rejectKey`); `text` missing is `ok: false`.

## 3. Errors

`{"id":<id>,"ok":false,"error":"<text>"}` for a request it refuses (an unknown op, a bad field); the co-process keeps running. A plugin reads any reply without `ok: true` to a `decide` or `approve` as a deny.

## 4. Security

The co-process runs as the user, with the session's environment: a chat token is the agent's too (case 66). It reads no file a request names except the memory record's own path, which comes from its environment, never from a request. It writes nothing but the memory record. It answers only on its own stdio.
