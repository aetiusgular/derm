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
