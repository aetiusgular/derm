# Tap fixtures (the wave 5 base, 4 Nov 2026)

Hand-written, not recorded: no tap exists yet. Lane S replaces or adds recorded cases (a streamed Anthropic response, the Responses API over WebSocket, Chat Completions, Gemini, a stream cut mid-call for case 115) and may only add files in this folder.

- `anthropic.response.json` and `anthropic.next-request.json`: a non-streamed Messages response with one `tool_use` block, then the next request carrying its `tool_result`. Shapes from https://platform.claude.com/docs/en/agents-and-tools/tool-use/overview, read 4 Nov 2026 (V); the values are made up.
- `openai-responses.response.json` and `openai-responses.next-request.json`: a Responses API `function_call` item and the `function_call_output` that answers it. Shapes from https://developers.openai.com/api/docs/guides/function-calling, read 4 Nov 2026 (V); the values are made up.
- `*.expected.json`: the `tap.call` record each pair gives (`events.md` section 5, `wave5-records.schema.json`).
- `records.json`: one example of each other wave 5 record kind.

The base's reading of the hashes, for lane S to keep or change through integration:

- `argsSha256` is the sha256 of the arguments as canonical JSON (object keys sorted, no whitespace), so a streamed and a whole response give the same hash. The Responses API's `arguments` string is parsed first. Arguments that do not parse (a cut stream) hash as their raw text, with `incomplete: true`.
- `resultSha256` is the sha256 of the result's text when the harness sends a string, else of its canonical JSON.
- `paths` holds the string values of arguments named `path`, `file_path`, `filePath` or `paths` (an inference; lane S decides whether command text is read for paths too).

Added by T3 (`plans/telemetry_gaps_plan.md` section 4, 18 Dec 2026), not recorded by derm: no recording of a real Claude Code or Codex stream exists in this repository or the results repository (searched 18 Dec 2026). These are the vendor's own recorded-format test fixtures, copied whole, byte for byte (rules 9.12):

- `anthropic-sdk.message-delta-fields.sse`, `anthropic-sdk.message-delta-omitted-usage.sse` and `anthropic-sdk.tool-use.sse`: anthropic-sdk-python v2.22.0, `tests/lib/streaming/fixtures/message_delta_fields_response.txt`, `message_delta_omitted_usage_response.txt` and `tool_use_response.txt` (https://github.com/anthropics/anthropic-sdk-python/tree/v2.22.0/tests/lib/streaming/fixtures), sha256 `194442cb0bb34fa71ebfe7779221ed0761f6ca1714e626c01178e81dd3b79600`, `163b57c8fbb83a2bd74c474b8afa130159a00c8fbce96d7d24e42c082f1fb76f` and `53787cbf836155a1f5dffb60cde0cf0fa42e21db2dbed0aa76f51c76a70b02f6` respectively. The SDK's own tests feed them one line at a time with `\n` (`tests/lib/streaming/helpers.py`, `get_response`); the files end without the blank line that ends the last event, so derm's tests add it, as the API sends it. The values are the SDK's, not a real model's. Claude Code 2.1.348 is a compiled binary whose stream reader could not be read line by line; it bundles the TypeScript SDK, whose `MessageStream` reads the same events the same way (`@anthropic-ai/sdk` 1.22.0 `src/lib/MessageStream.ts:641-668`).

Licence and attribution (review B, B2): the three `anthropic-sdk.*.sse` files are Apache-2.0, Copyright 2023 Anthropic, PBC. (anthropic-sdk-python's `LICENSE` at v2.22.0, line 189); the Codex test events copied into `crates/derm-tap/src/apis/tests.rs` and `crates/derm-tap/tests/server.rs` are Apache-2.0, Copyright 2025 OpenAI (openai/codex `LICENSE` and `NOTICE` at `rust-v0.163.0`). The licence text is `LICENSES/Apache-2.0.txt`; each copy has its row in the repository's `NOTICE`. The files here are unchanged; a test that derives a stream from one (`t3_hand_edited_sdk_fixture_stand_in_…`) changes it in memory and says so in its name.

## Recorded streams (T3, VM run r-20261218-1421)

Recorded, not hand-written: response bodies that derm's own tap kept (content capture on) in VM run `r-20261218-1421`, 18 Dec 2026 14:24 UTC, step `g5t3` (suite `lane/auto-suite-t3` `9952bf03`), build `lane/g5-t3` `ca6400f2`. They are recorded at the harnesses the VM has installed, **Claude Code 2.1.322 and Codex 0.167.2** (`claude --version`, `codex --version` in the step log), and at **llama.cpp `b13004-a105b1924` through llama-swap** (llama-server's `build_info`). They are not recordings at Claude Code 2.1.348 or Codex 0.163.0, and they do not show acceptance at those versions. The T3 stand-ins above stay; these files sit beside them. The earlier line "no recording of a real Claude Code or Codex stream exists" was true until this run.

| File | Source | API | Body sha256 (as logged) |
|---|---|---|---|
| `claude-code-2.1.322.messages.sse` | Claude Code 2.1.322, `claude-haiku-5-5`, one turn, the daemon's tap | Anthropic Messages | `b478b2255e29cb237bf1ddc5a8dff0177843e3680785be7a546254170fff30eb` |
| `codex-0.167.2.responses.sse` | Codex 0.167.2, ChatGPT sign-in, `gpt-6-luna`, one turn, the daemon's tap | OpenAI Responses | `a126477fefc23afbdb3db75f0d1928dbc93df03488e9152d38416cc3082a82a0` |
| `llamacpp-b13004.chat-1.sse`, `chat-2.sse` | llama.cpp b13004, `qwen4-35b`, curl through `tap_dev` (no harness), cold then warm cache | Chat Completions | `1ec2bd4d…f086`, `ae5e1006…eb2e` |
| `llamacpp-b13004.messages-1.sse`, `messages-2.sse` | the same, llama.cpp's Anthropic endpoint | Anthropic Messages | `e5483453…6fbc`, `5358e5f0…30da` |

How they were made:

- The step's checker (`tests/vm/t3_check.py` at `9952bf03`) printed each kept body into the step log between `STREAM-BEGIN` and `STREAM-END`, with its sha256. `t3_check.py extract results/r-20261218-1421/steps/g5t3.log <dir>` rebuilt the six bodies, and each one's sha256 matched its logged value. The log is 46,313 bytes, under the worker's 200,000-character cut, and starts at the step's first line, so no stream was cut. Every stream runs to its end event (`message_stop`, `response.completed` or `[DONE]`).
- Each file opens with `: ` comment lines (SSE comments, which a reader skips): the source, the version, the run id, the date, and the logged sha256. The body follows unchanged. The test `apis::tests::t3_recorded_fixtures_are_the_bytes_the_vm_logged` recomputes the body's sha256, so a hand edit fails it.
- The Claude Code `request-id` response header is in its comment lines (`req_011Ci9Lvu3bp7S79H3C4hePa`), taken from the VM's `tap.request` `providerRequestId`. derm keeps that header whole or not at all (`record::provider_request_id`), so the value is the header's own. The other response headers were not logged. Codex's and llama.cpp's records had `providerRequestId` null.

**Elided in the VM, before the log** (the step's scrub, `t3_check.py` `ELIDE`; Codex's stream only, `scrubbed=13`; the other five had `scrubbed=0` and are byte for byte as the tap kept them):

- In `response.created`, `response.in_progress` and `response.completed`, the `response` object's `tools` (Codex's tool definitions, part of its prompt), `prompt_cache_key` (Codex's conversation key, I) and `safety_identifier` (an identifier of the account as OpenAI receives it, I) each became `"<elided by g5t3>"`. That is 9 values.
- The message item's `metadata` in `response.output_item.added`, `response.output_item.done` and `response.completed`'s `output[0]`, and the `metadata` of the `response.metadata` event, each became `"<elided by g5t3>"`. That is 4 values. They are opaque server metadata that the request does not ask for.
- Each data line that changed was rewritten compactly (`json.dumps`, no spaces). Every other line, and every other byte, is the tap's own.
- None of these keys is one derm's parser reads for the five fields: `usage`, the event types, and `incomplete_details` are untouched.

**Redacted for this commit: nothing.** Every file was read whole for account data on 18 Dec 2026 and none was found: no token, account id, email, org id, cookie, request signature or user-identifying header. What is left, and why it stays:

- The ids of the reply itself: Anthropic's `msg_…`, the Responses API's `resp_…`, message item `msg_…`, llama.cpp's `chatcmpl-…`, Codex's `turn_id`, and the `attribution.items` keys (`at_…`/`msg_…`, ids of the turn's input items, I).
- Anthropic's `request-id`, a per-request support handle (https://platform.claude.com/docs/en/api/errors, "Request ID").
- The `obfuscation` strings (random padding on each Responses text delta).
- llama.cpp's empty thinking `signature` (`""`).
- llama.cpp's `system_fingerprint` (its build).

None of these names an account or a person. The replies are the test prompts' fixed answers (`g5t3-cc`, `g5t3-cx`, `g5t3-local`) and the local model's reasoning about them. No request body is here: the step never printed one.

**What the tests hold** (`crates/derm-tap/src/apis/tests.rs` and `tests/server.rs`, tests named `t3_recorded_…`). The values are the ones the VM's own `tap.request` held, from the step's FIELDS lines:

| File | inputTokens | cacheReadTokens | cacheWriteTokens | stopReason | providerRequestId |
|---|---|---|---|---|---|
| claude-code-2.1.322 | 17247 (2 + 0 + 17245) | 0 | 17245 | `end_turn` | `req_011Ci9Lvu3bp7S79H3C4hePa` |
| codex-0.167.2 | 10007 | 0 | 0 | `completed` | null |
| llamacpp chat-1 / chat-2 | 2686 | 0 / 2682 | null | `stop` | null |
| llamacpp messages-1 / -2 | 2686 (4 + 2682) | 2682 | null | `end_turn` | null |

`firstByteMs` is checked as present and at most `durationMs` when replayed. Its VM values (738 ms for Claude Code, 633 for Codex, 914, 48, 47 and 48 for llama.cpp) depend on timing and are not replayed.

- For llama.cpp, the tests also hold exactly which usage keys arrive:
  - Chat Completions: `prompt_tokens`, `completion_tokens`, `total_tokens` and `prompt_tokens_details.cached_tokens`.
  - `/v1/messages`: `message_start` gives `input_tokens`, `cache_read_input_tokens` and `output_tokens`, and `message_delta` gives `output_tokens` only.
  - Neither sends a cache-write count or a request id.
- In the step log, the worker's own scrub turned llama.cpp's `cacheWriteTokens=None` into `[redacted by derm]` on the FIELDS lines. The null comes from the checker's pass: it requires `null` where the stream gives no count (`t3_check.py` `expect_chat`/`expect_anthropic`). The replay tests show the same.
- Limit: the Codex recording has a cache read and write of 0 and 0, so it shows no non-zero split on the Responses API. Only Claude Code's does. A parser that summed the OpenAI write into the read would pass these files. The hand-shaped `t3_codex_responses_usage_keeps_cached_and_cache_write_apart` and `f3_…` catch it.

These are recordings of the vendors' API replies, not code. No licence file applies to them (I).
