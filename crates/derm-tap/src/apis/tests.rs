use super::*;
use serde_json::json;

fn sse(events: &[(&str, Value)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in events {
        out.extend_from_slice(format!("event: {name}\ndata: {data}\n\n").as_bytes());
    }
    out
}

/// Feeds `bytes` in pieces of every size from 1 to 7, so no parse depends on
/// where the network cut the stream.
fn parse_split(api: Api, stream: bool, bytes: &[u8]) -> ResponseInfo {
    let mut first: Option<ResponseInfo> = None;
    for step in 1..=7 {
        let mut p = ResponseParser::new(api, stream, "gem");
        for chunk in bytes.chunks(step) {
            p.feed(chunk);
        }
        let info = p.finish();
        if let Some(f) = &first {
            assert_eq!(&info, f, "step {step}");
        } else {
            first = Some(info);
        }
    }
    first.unwrap()
}

fn anthropic_stream(cut_after: Option<usize>) -> Vec<u8> {
    let events = vec![
        (
            "message_start",
            json!({"type":"message_start","message":{"model":"claude-x","usage":{"input_tokens":100,"cache_read_input_tokens":20,"output_tokens":1}}}),
        ),
        (
            "content_block_start",
            json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
        ),
        ("ping", json!({"type":"ping"})),
        (
            "content_block_delta",
            json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}),
        ),
        (
            "content_block_stop",
            json!({"type":"content_block_stop","index":0}),
        ),
        (
            "content_block_start",
            json!({"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_A","name":"Bash","input":{}}}),
        ),
        (
            "content_block_delta",
            json!({"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"comm"}}),
        ),
        (
            "content_block_delta",
            json!({"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"and\":\"ls\"}"}}),
        ),
        (
            "content_block_stop",
            json!({"type":"content_block_stop","index":1}),
        ),
        (
            "content_block_start",
            json!({"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_B","name":"Read","input":{}}}),
        ),
        (
            "content_block_stop",
            json!({"type":"content_block_stop","index":2}),
        ),
        (
            "message_delta",
            json!({"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":42}}),
        ),
        ("message_stop", json!({"type":"message_stop"})),
    ];
    let n = cut_after.unwrap_or(events.len());
    sse(&events[..n])
}

#[test]
fn anthropic_streamed_calls_tokens_and_completion() {
    let info = parse_split(Api::AnthropicMessages, true, &anthropic_stream(None));
    assert!(info.complete);
    assert_eq!(info.model.as_deref(), Some("claude-x"));
    assert_eq!(info.input_tokens, Some(120));
    assert_eq!(info.output_tokens, Some(42));
    assert_eq!(info.calls.len(), 2);
    assert_eq!(info.calls[0].call_id, "toolu_A");
    assert_eq!(info.calls[0].tool, "Bash");
    assert_eq!(
        info.calls[0].args,
        ArgsText::Text("{\"command\":\"ls\"}".into())
    );
    assert!(!info.calls[0].incomplete);
    assert_eq!(info.calls[1].args, ArgsText::Json(json!({})));
}

#[test]
fn a_stream_cut_mid_call_marks_the_call_and_the_response_incomplete() {
    // Case 115: cut after the first argument delta of toolu_A.
    let info = parse_split(Api::AnthropicMessages, true, &anthropic_stream(Some(7)));
    assert!(!info.complete);
    assert_eq!(info.calls.len(), 1);
    assert_eq!(info.calls[0].call_id, "toolu_A");
    assert!(info.calls[0].incomplete);
    assert_eq!(info.calls[0].args, ArgsText::Text("{\"comm".into()));
    // Cut after toolu_A closed but before message_stop: A is whole, the
    // response is not.
    let info = parse_split(Api::AnthropicMessages, true, &anthropic_stream(Some(9)));
    assert!(!info.complete);
    assert!(!info.calls[0].incomplete);
}

#[test]
fn anthropic_whole_body_and_request_results() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/fixtures/tap/");
    let body = std::fs::read(format!("{root}anthropic.response.json")).unwrap();
    let info = parse_split(Api::AnthropicMessages, false, &body);
    assert!(info.complete);
    assert_eq!(info.calls.len(), 1);
    assert_eq!(info.calls[0].call_id, "toolu_01FIXTURE0000000000000001");
    let req: Value = serde_json::from_slice(
        &std::fs::read(format!("{root}anthropic.next-request.json")).unwrap(),
    )
    .unwrap();
    let r = inspect_request(Api::AnthropicMessages, "/v1/messages", &req);
    assert_eq!(r.model, "claude-fixture");
    assert_eq!(r.results.len(), 1);
    assert_eq!(
        r.results[0].call_id.as_deref(),
        Some("toolu_01FIXTURE0000000000000001")
    );
    assert_eq!(r.results[0].value, json!("# Project\n"));
}

#[test]
fn responses_streamed_function_and_custom_calls() {
    let events = vec![
        (
            "response.created",
            json!({"type":"response.created","response":{"model":"gpt-x"}}),
        ),
        (
            "response.output_item.added",
            json!({"type":"response.output_item.added","output_index":0,"item":{"type":"reasoning","id":"rs_1"}}),
        ),
        (
            "response.output_item.done",
            json!({"type":"response.output_item.done","output_index":0,"item":{"type":"reasoning","id":"rs_1"}}),
        ),
        (
            "response.output_item.added",
            json!({"type":"response.output_item.added","output_index":1,"item":{"type":"function_call","call_id":"call_1","name":"shell","arguments":""}}),
        ),
        (
            "response.function_call_arguments.delta",
            json!({"type":"response.function_call_arguments.delta","output_index":1,"delta":"{\"command\":"}),
        ),
        (
            "response.function_call_arguments.delta",
            json!({"type":"response.function_call_arguments.delta","output_index":1,"delta":"[\"ls\"]}"}),
        ),
        (
            "response.output_item.done",
            json!({"type":"response.output_item.done","output_index":1,"item":{"type":"function_call","call_id":"call_1","name":"shell","arguments":"{\"command\":[\"ls\"]}"}}),
        ),
        (
            "response.output_item.added",
            json!({"type":"response.output_item.added","output_index":2,"item":{"type":"custom_tool_call","call_id":"call_2","name":"apply_patch","input":""}}),
        ),
        (
            "response.output_item.done",
            json!({"type":"response.output_item.done","output_index":2,"item":{"type":"custom_tool_call","call_id":"call_2","name":"apply_patch","input":"*** Begin Patch\n*** Add File: a.txt\n+hi\n*** End Patch"}}),
        ),
        (
            "response.completed",
            json!({"type":"response.completed","response":{"model":"gpt-x","usage":{"input_tokens":900,"output_tokens":20}}}),
        ),
    ];
    let info = parse_split(Api::OpenAiResponses, true, &sse(&events));
    assert!(info.complete);
    assert_eq!(info.model.as_deref(), Some("gpt-x"));
    assert_eq!(
        (info.input_tokens, info.output_tokens),
        (Some(900), Some(20))
    );
    let ids: Vec<&str> = info.calls.iter().map(|c| c.call_id.as_str()).collect();
    assert_eq!(ids, vec!["call_1", "call_2"]);
    assert_eq!(
        info.calls[0].args,
        ArgsText::Text("{\"command\":[\"ls\"]}".into())
    );
    assert_eq!(
        crate::record::paths_named(&info.calls[1].args),
        vec!["a.txt"]
    );

    // Cut after the first delta: the call is there, incomplete.
    let info = parse_split(Api::OpenAiResponses, true, &sse(&events[..5]));
    assert!(!info.complete);
    assert_eq!(info.calls.len(), 1);
    assert!(info.calls[0].incomplete);
}

#[test]
fn responses_request_results_of_each_kind() {
    let req = json!({"model":"gpt-x","tools":[{},{}],"input":[
        {"type":"message","role":"user","content":"hi"},
        {"type":"function_call_output","call_id":"call_1","output":"a.rs\n"},
        {"type":"custom_tool_call_output","call_id":"call_2","output":"Done"}
    ]});
    let r = inspect_request(Api::OpenAiResponses, "/responses", &req);
    assert_eq!(r.tools_offered, 2);
    let ids: Vec<_> = r
        .results
        .iter()
        .map(|x| x.call_id.clone().unwrap())
        .collect();
    assert_eq!(ids, vec!["call_1", "call_2"]);
}

#[test]
fn chat_streamed_tool_calls_by_index() {
    let chunks = [
        json!({"model":"qwen","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_9","type":"function","function":{"name":"bash","arguments":""}}]}}]}),
        json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"cmd\":"}}]}}]}),
        json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"pwd\"}"}}]}}]}),
        json!({"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":50,"completion_tokens":7}}),
    ];
    let mut bytes = Vec::new();
    for c in &chunks {
        bytes.extend_from_slice(format!("data: {c}\n\n").as_bytes());
    }
    bytes.extend_from_slice(b"data: [DONE]\n\n");
    let info = parse_split(Api::OpenAiChat, true, &bytes);
    assert!(info.complete);
    assert_eq!(info.calls.len(), 1);
    assert_eq!(info.calls[0].call_id, "call_9");
    assert_eq!(
        info.calls[0].args,
        ArgsText::Text("{\"cmd\":\"pwd\"}".into())
    );
    assert_eq!((info.input_tokens, info.output_tokens), (Some(50), Some(7)));
    let req = json!({"model":"qwen","messages":[{"role":"tool","tool_call_id":"call_9","content":"/home"}]});
    let r = inspect_request(Api::OpenAiChat, "/v1/chat/completions", &req);
    assert_eq!(r.results[0].call_id.as_deref(), Some("call_9"));
}

#[test]
fn gemini_calls_without_ids_get_the_requests_prefix() {
    let chunk = json!({"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"run_shell_command","args":{"command":"ls"}}},{"functionCall":{"id":"own-id","name":"read_file","args":{"absolute_path":"/x"}}}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":11,"candidatesTokenCount":3},"modelVersion":"gemini-x"});
    let info = parse_split(
        Api::Gemini,
        true,
        format!("data: {chunk}\r\n\r\n").as_bytes(),
    );
    assert!(info.complete);
    let ids: Vec<&str> = info.calls.iter().map(|c| c.call_id.as_str()).collect();
    assert_eq!(ids, vec!["gem-1", "own-id"]);
    let req = json!({"contents":[{"role":"user","parts":[{"functionResponse":{"name":"run_shell_command","response":{"output":"a"}}}]}],"tools":[{"functionDeclarations":[{},{},{}]}]});
    let r = inspect_request(
        Api::Gemini,
        "/v1beta/models/gemini-x:streamGenerateContent?alt=sse",
        &req,
    );
    assert_eq!(r.model, "gemini-x");
    assert_eq!(r.tools_offered, 3);
    assert_eq!(r.results[0].name.as_deref(), Some("run_shell_command"));
    assert_eq!(r.results[0].call_id, None);
}

#[test]
fn api_by_method_and_path() {
    assert_eq!(
        api_of("POST", "/v1/messages?beta=true"),
        Some(Api::AnthropicMessages)
    );
    assert_eq!(api_of("POST", "/v1/messages/count_tokens"), None);
    assert_eq!(api_of("GET", "/v1/messages"), None);
    assert_eq!(api_of("POST", "/responses"), Some(Api::OpenAiResponses));
    assert_eq!(api_of("POST", "/v1/responses"), Some(Api::OpenAiResponses));
    assert_eq!(api_of("POST", "/responses/compact"), None);
    assert_eq!(
        api_of("POST", "/v1/chat/completions"),
        Some(Api::OpenAiChat)
    );
    assert_eq!(
        api_of("POST", "/v1beta/models/g:streamGenerateContent?alt=sse"),
        Some(Api::Gemini)
    );
    assert_eq!(api_of("POST", "/v1beta/models/g:countTokens"), None);
    assert_eq!(api_of("HEAD", "/api/hello"), None);
}

#[test]
fn bytes_that_are_not_json_are_unparsed_not_calls() {
    let info = parse_split(Api::AnthropicMessages, false, b"<html>bad gateway</html>");
    assert!(info.unparsed);
    assert!(info.calls.is_empty());
}

/// Mac test w5 retest 2, MW5-20: a Codex chat through the tap to
/// chatgpt.com gave `tap.request` records and no `tap.call`. The parser keyed
/// every item on `output_index`, which Codex's own parser never reads and its
/// test streams leave out; a stream without it gave no call (the cause on
/// chatgpt.com is inferred, not seen).
#[test]
fn responses_items_without_an_output_index_are_still_calls() {
    let events = vec![
        (
            "response.output_item.added",
            json!({"type":"response.output_item.added","item":{"type":"function_call","id":"fc_1","call_id":"call_9","name":"shell","arguments":""}}),
        ),
        (
            "response.function_call_arguments.delta",
            json!({"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":"{\"command\":[\"sleep\",\"20\"]}"}),
        ),
        (
            "response.output_item.done",
            json!({"type":"response.output_item.done","item":{"type":"function_call","id":"fc_1","call_id":"call_9","name":"shell","arguments":"{\"command\":[\"sleep\",\"20\"]}"}}),
        ),
        // Only a done item, as Codex's own test fixtures send it.
        (
            "response.output_item.done",
            json!({"type":"response.output_item.done","item":{"type":"function_call","call_id":"call_10","name":"shell","arguments":"{\"command\":[\"ls\"]}"}}),
        ),
        (
            "response.output_item.done",
            json!({"type":"response.output_item.done","item":{"type":"message","id":"msg_1","content":[]}}),
        ),
        (
            "response.completed",
            json!({"type":"response.completed","response":{"model":"gpt-5.6-luna"}}),
        ),
    ];
    let info = parse_split(Api::OpenAiResponses, true, &sse(&events));
    let ids: Vec<&str> = info.calls.iter().map(|c| c.call_id.as_str()).collect();
    assert_eq!(ids, vec!["call_9", "call_10"]);
    assert_eq!(
        info.calls[0].args,
        ArgsText::Text("{\"command\":[\"sleep\",\"20\"]}".into())
    );
    assert!(info.calls.iter().all(|c| !c.incomplete));
}

/// The stream Codex 0.163.0 reads from chatgpt.com, by shape (Mac test w5
/// retest 4, the tap's content files read for keys and types only): a
/// `custom_tool_call` item with `output_index`, its input deltas, and usage
/// in `response.completed`.
fn codex_chatgpt_stream() -> Vec<u8> {
    sse(&[
        (
            "response.created",
            json!({"type":"response.created","response":{"model":"gpt-5.6-luna"}}),
        ),
        (
            "response.output_item.added",
            json!({"type":"response.output_item.added","output_index":0,"item":{"type":"custom_tool_call","id":"ctc_1","call_id":"call_s1","name":"exec","input":""}}),
        ),
        (
            "response.custom_tool_call_input.delta",
            json!({"type":"response.custom_tool_call_input.delta","output_index":0,"item_id":"ctc_1","delta":"sleep "}),
        ),
        (
            "response.custom_tool_call_input.delta",
            json!({"type":"response.custom_tool_call_input.delta","output_index":0,"item_id":"ctc_1","delta":"5"}),
        ),
        (
            "response.output_item.done",
            json!({"type":"response.output_item.done","output_index":0,"item":{"type":"custom_tool_call","id":"ctc_1","call_id":"call_s1","name":"exec","input":"sleep 5"}}),
        ),
        (
            "response.completed",
            json!({"type":"response.completed","response":{"model":"gpt-5.6-luna","usage":{"input_tokens":7000,"output_tokens":30}}}),
        ),
    ])
}

/// Mac test w5 retest 4, MW5-20: every `tap.request` of a Codex chat on
/// chatgpt.com said no tokens, no calls and `incomplete: false`, which only
/// a parser started for a whole JSON body gives; so the reply was not typed
/// `text/event-stream` (inferred: the tap keeps no header). Codex itself
/// reads the body as a stream whatever its type (`codex-rs/codex-api/src/sse/responses.rs:525-548`
/// at `rust-v0.163.0`, `eventsource_stream`, no content-type check), so the
/// parser reads it by its shape.
#[test]
fn a_stream_not_typed_as_one_is_read_as_a_stream() {
    let bytes = codex_chatgpt_stream();
    for lead in [
        &b""[..],
        b"\n",
        b"\r\n",
        b"\xEF\xBB\xBF",
        b": keepalive\n\n",
    ] {
        let body = [lead, &bytes[..]].concat();
        let info = parse_split(Api::OpenAiResponses, false, &body);
        assert!(info.complete, "lead {lead:?}");
        assert!(!info.unparsed, "lead {lead:?}");
        assert_eq!(
            (info.input_tokens, info.output_tokens),
            (Some(7000), Some(30))
        );
        let ids: Vec<&str> = info.calls.iter().map(|c| c.call_id.as_str()).collect();
        assert_eq!(ids, vec!["call_s1"], "lead {lead:?}");
        assert_eq!(info.calls[0].args, ArgsText::Text("sleep 5".into()));
    }
    // Cut before its end: the call is there and incomplete, and so is the
    // response.
    let cut = &bytes[..bytes.len() / 2];
    let info = parse_split(Api::OpenAiResponses, false, cut);
    assert!(!info.complete);
    assert!(info.calls.iter().all(|c| c.incomplete));
    // A whole JSON body untyped is still a body, and HTML is still unparsed.
    let whole = json!({"model":"gpt-x","output":[{"type":"function_call","call_id":"c","name":"shell","arguments":"{}"}],"usage":{"input_tokens":3,"output_tokens":1}});
    let info = parse_split(Api::OpenAiResponses, false, format!("  {whole}").as_bytes());
    assert!(info.complete && !info.unparsed);
    assert_eq!(info.calls.len(), 1);
    assert!(parse_split(Api::OpenAiResponses, false, b"<html>x</html>").unparsed);
    // Which form the parser read.
    let mut p = ResponseParser::new(Api::OpenAiResponses, false, "g");
    p.feed(&bytes);
    assert_eq!(p.form(), Some(ResponseForm::StreamUntyped));
    let mut p = ResponseParser::new(Api::OpenAiResponses, true, "g");
    p.feed(&bytes);
    assert_eq!(p.form(), Some(ResponseForm::Stream));
    let mut p = ResponseParser::new(Api::OpenAiResponses, false, "g");
    p.feed(whole.to_string().as_bytes());
    assert_eq!(p.form(), Some(ResponseForm::Json));
    assert_eq!(
        ResponseParser::new(Api::OpenAiResponses, false, "g").form(),
        None
    );
}

/// MW5-20: Codex 0.163.0 with `use_responses_lite` sends no `tools` and puts
/// them in an `additional_tools` input item instead
/// (`codex-rs/core/src/client.rs:980-993`, `protocol/src/models.rs:1028-1035`
/// at `rust-v0.163.0`), so `toolsOffered` was 0.
#[test]
fn tools_in_an_additional_tools_item_are_counted() {
    let body = json!({
        "model": "gpt-5.6-luna",
        "input": [
            {"type":"additional_tools","role":"developer","tools":[{"type":"custom","name":"exec"},{"type":"function","name":"view_image"}]},
            {"type":"message","role":"user","content":[]},
            {"type":"additional_tools","role":"developer","tools":[{"type":"function","name":"mcp"}]},
            {"type":"additional_tools","role":"developer","tools":"not a list"}
        ]
    });
    let info = inspect_request(Api::OpenAiResponses, "/responses", &body);
    assert_eq!(info.tools_offered, 3);
    let both = json!({"tools":[{"name":"a"}],"input":[{"type":"additional_tools","tools":[{"name":"b"}]}]});
    assert_eq!(
        inspect_request(Api::OpenAiResponses, "/responses", &both).tools_offered,
        2
    );
}

// T3 (`plans/telemetry_gaps_plan.md` section 4): the rest of the usage block.
// Every stream below is the vendor's own: Anthropic's from the Python SDK's
// recorded-format test fixtures (anthropic-sdk-python v2.22.0,
// `tests/lib/streaming/fixtures/`, copied whole into `contracts/fixtures/tap/`,
// fed one line at a time with `\n` as the SDK's own `get_response` helper
// feeds them), Codex's from its own test helpers at `rust-v0.163.0`
// (`codex-rs/core/tests/common/responses.rs`, `codex-rs/codex-api/src/sse/responses.rs`).
// No recording of a real Claude Code 2.1.348 or Codex 0.163.0 stream exists
// in either repository (searched 18 Dec 2026), so these stand in for one
// (rules 9.12; the status doc lists it under Not verified).
// Recorded streams at the VM's Claude Code 2.1.322 and Codex 0.167.2 came
// later the same day (the `t3_recorded_` tests at the end of this file).

/// A fixture from `contracts/fixtures/tap/`, fed as the SDK's helper feeds
/// it: each line with `\n`, then the blank line that ends the last event.
fn sdk_stream(name: &str) -> Vec<u8> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/fixtures/tap/");
    let text = std::fs::read_to_string(format!("{root}{name}")).unwrap();
    let mut out = Vec::new();
    for line in text.lines() {
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    out.push(b'\n');
    out
}

/// The stream up to (not including) its first event named `before`.
fn cut_before(stream: &[u8], before: &str) -> Vec<u8> {
    let text = std::str::from_utf8(stream).unwrap();
    let at = text.find(&format!("event: {before}\n")).unwrap();
    text.as_bytes()[..at].to_vec()
}

/// The Python SDK's `assert_message_delta_fields_response`: a final
/// `message_delta` that carries every usage counter overwrites the
/// `message_start` ones (cumulative totals, "overwrite when present and
/// never add", `@anthropic-ai/sdk` 1.22.0 `src/lib/MessageStream.ts:651-663`).
#[test]
fn t3_sdk_fixture_stand_in_keeps_cache_read_and_write_apart() {
    let info = parse_split(
        Api::AnthropicMessages,
        true,
        &sdk_stream("anthropic-sdk.message-delta-fields.sse"),
    );
    assert!(info.complete);
    assert_eq!(info.cache_read_tokens, Some(7));
    assert_eq!(info.cache_write_tokens, Some(12));
    // The sum stays for old readers: input + cache read + cache write
    // (https://platform.claude.com/docs/en/build-with-claude/prompt-caching).
    assert_eq!(info.input_tokens, Some(40 + 7 + 12));
    assert_eq!(info.output_tokens, Some(8));
    assert_eq!(info.stop_reason.as_deref(), Some("end_turn"));
}

/// The SDK's `assert_message_delta_omitted_usage_response`: a delta that
/// leaves out the optional counters keeps the `message_start` values.
#[test]
fn t3_sdk_fixture_stand_in_a_delta_that_omits_the_cache_counters_keeps_message_starts() {
    let info = parse_split(
        Api::AnthropicMessages,
        true,
        &sdk_stream("anthropic-sdk.message-delta-omitted-usage.sse"),
    );
    assert_eq!(info.cache_read_tokens, Some(5));
    assert_eq!(info.cache_write_tokens, Some(10));
    assert_eq!(info.input_tokens, Some(25 + 5 + 10));
    assert_eq!(info.output_tokens, Some(8));
    assert_eq!(info.stop_reason.as_deref(), Some("end_turn"));
}

/// Each counter is overwritten on its own (the SDK's rule above): a delta
/// with `input_tokens` and no cache counters keeps the cache counts in the
/// sum. Derived from the omitted-usage fixture by adding `input_tokens` to
/// its delta; before T3 the sum dropped the cache counts here.
#[test]
fn t3_hand_edited_sdk_fixture_stand_in_a_delta_with_input_and_no_cache_counters_keeps_the_cache_in_the_sum(
) {
    let text = String::from_utf8(sdk_stream("anthropic-sdk.message-delta-omitted-usage.sse"))
        .unwrap()
        .replace(
            r#""usage":{"output_tokens":8}"#,
            r#""usage":{"input_tokens":30,"output_tokens":8}"#,
        );
    assert!(text.contains(r#""input_tokens":30"#));
    let info = parse_split(Api::AnthropicMessages, true, text.as_bytes());
    assert_eq!(info.input_tokens, Some(30 + 5 + 10));
    assert_eq!(info.cache_read_tokens, Some(5));
    assert_eq!(info.cache_write_tokens, Some(10));
}

/// The plan's red test: a stream cut before `message_delta` keeps the input
/// split from `message_start` and has no stop reason.
#[test]
fn t3_sdk_fixture_stand_in_a_stream_cut_before_message_delta_keeps_the_split_and_no_stop_reason() {
    let whole = sdk_stream("anthropic-sdk.message-delta-fields.sse");
    let info = parse_split(
        Api::AnthropicMessages,
        true,
        &cut_before(&whole, "message_delta"),
    );
    assert!(!info.complete);
    assert_eq!(info.cache_read_tokens, Some(5));
    assert_eq!(info.cache_write_tokens, Some(10));
    assert_eq!(info.input_tokens, Some(25 + 5 + 10));
    assert_eq!(info.output_tokens, Some(1));
    assert_eq!(info.stop_reason, None);

    // The SDK's tool-use fixture, cut the same way: the call is whole, the
    // reply is not, and zero cache counts are zeros, not unknowns.
    let tool = sdk_stream("anthropic-sdk.tool-use.sse");
    let info = parse_split(
        Api::AnthropicMessages,
        true,
        &cut_before(&tool, "message_delta"),
    );
    assert_eq!(info.calls.len(), 1);
    assert!(!info.calls[0].incomplete);
    assert_eq!(
        (
            info.input_tokens,
            info.cache_read_tokens,
            info.cache_write_tokens
        ),
        (Some(377), Some(0), Some(0))
    );
    assert_eq!(info.stop_reason, None);
    let info = parse_split(Api::AnthropicMessages, true, &tool);
    assert_eq!(info.stop_reason.as_deref(), Some("tool_use"));
    assert_eq!(info.output_tokens, Some(65));
}

/// A `message_start` with no cache counters at all (the streaming guide's
/// first example, https://platform.claude.com/docs/en/build-with-claude/streaming):
/// the split is unknown, not zero.
#[test]
fn t3_no_cache_counters_means_unknown_not_zero() {
    let info = parse_split(
        Api::AnthropicMessages,
        true,
        &sse(&[(
            "message_start",
            json!({"type": "message_start", "message": {"id": "msg_1nZdL29xx5MUA1yADyHTEsnR8uuvGzszyY", "type": "message", "role": "assistant", "content": [], "model": "claude-opus-5-5", "stop_reason": null, "stop_sequence": null, "usage": {"input_tokens": 25, "output_tokens": 1}}}),
        )]),
    );
    assert_eq!(info.input_tokens, Some(25));
    assert_eq!(
        (info.cache_read_tokens, info.cache_write_tokens),
        (None, None)
    );
}

/// A whole Messages body: `stop_reason` and the cache counters from its
/// `usage` (the base's fixture, with the counters added).
#[test]
fn t3_hand_shaped_stand_in_a_whole_anthropic_body_gives_the_split_and_stop_reason() {
    let body = json!({"id":"msg_01","type":"message","role":"assistant","model":"claude-fixture","content":[],"stop_reason":"max_tokens","usage":{"input_tokens":12,"cache_read_input_tokens":900,"cache_creation_input_tokens":300,"output_tokens":40}});
    let info = parse_split(Api::AnthropicMessages, false, body.to_string().as_bytes());
    assert_eq!(info.input_tokens, Some(1212));
    assert_eq!(info.cache_read_tokens, Some(900));
    assert_eq!(info.cache_write_tokens, Some(300));
    assert_eq!(info.stop_reason.as_deref(), Some("max_tokens"));
}

/// Codex 0.163.0 reads `usage.input_tokens_details.cached_tokens` and
/// `.cache_write_tokens` from `response.completed`
/// (`codex-rs/codex-api/src/sse/responses.rs:119-152`, the usage of its own
/// test `parses_cache_write_token_usage`, lines 868-878), and
/// `input_tokens` already holds the cached tokens (`non_cached_input` is
/// `input_tokens - cached_input`, `protocol/src/protocol.rs:2552-2554`), so
/// the sum is `input_tokens` itself.
#[test]
fn t3_codex_responses_usage_keeps_cached_and_cache_write_apart() {
    let events = [
        (
            "response.created",
            json!({"type": "response.created", "response": {"id": "resp_1"}}),
        ),
        (
            "response.output_item.done",
            json!({"type": "response.output_item.done", "item": {"type": "function_call", "call_id": "call_1", "name": "shell", "arguments": "{\"command\":[\"ls\"]}"}}),
        ),
        (
            "response.completed",
            json!({"type": "response.completed", "response": {"id": "resp_1", "usage": {
                "input_tokens": 100,
                "input_tokens_details": {"cached_tokens": 40, "cache_write_tokens": 60},
                "output_tokens": 10,
                "output_tokens_details": {"reasoning_tokens": 5},
                "total_tokens": 110,
                "codex_rollout_budget_units": 2.5
            }}}),
        ),
    ];
    let info = parse_split(Api::OpenAiResponses, true, &sse(&events));
    assert!(info.complete);
    assert_eq!(info.input_tokens, Some(100));
    assert_eq!(info.cache_read_tokens, Some(40));
    assert_eq!(info.cache_write_tokens, Some(60));
    assert_eq!(info.output_tokens, Some(10));
    // Codex reads the end from the event's kind, not from a `status` field
    // (its fixtures carry none): `response.completed` is a completed reply.
    assert_eq!(info.stop_reason.as_deref(), Some("completed"));
    assert_eq!(info.calls.len(), 1);

    // `ev_completed` (`core/tests/common/responses.rs:773-781`): details null.
    let info = parse_split(
        Api::OpenAiResponses,
        true,
        &sse(&[(
            "response.completed",
            json!({"type": "response.completed", "response": {"id": "r", "usage": {"input_tokens":0,"input_tokens_details":null,"output_tokens":0,"output_tokens_details":null,"total_tokens":0}}}),
        )]),
    );
    assert_eq!(info.input_tokens, Some(0));
    assert_eq!(
        (info.cache_read_tokens, info.cache_write_tokens),
        (None, None)
    );
    // A details block without `cache_write_tokens` (the public API before
    // it; Codex's serde default makes it 0, derm keeps it unknown).
    let info = parse_split(
        Api::OpenAiResponses,
        true,
        &sse(&[(
            "response.completed",
            json!({"type": "response.completed", "response": {"id": "r", "status": "completed", "usage": {"input_tokens": 900, "input_tokens_details": {"cached_tokens": 512}, "output_tokens": 20, "total_tokens": 920}}}),
        )]),
    );
    assert_eq!(
        (
            info.input_tokens,
            info.cache_read_tokens,
            info.cache_write_tokens
        ),
        (Some(900), Some(512), None)
    );
}

/// `response.incomplete` carries `incomplete_details.reason`, which Codex
/// reads (`responses.rs:419-431`); `response.failed` ends the reply with an
/// error (`responses.rs:412-416`). Shapes from openai-python 3.73.0
/// (`types/responses/response.py:65-75, 625-630`: the reasons and the
/// statuses).
#[test]
fn t3_hand_shaped_stand_in_responses_stop_reason_from_incomplete_and_failed() {
    let incomplete = sse(&[(
        "response.incomplete",
        json!({"type": "response.incomplete", "sequence_number": 9, "response": {"id": "resp_2", "object": "response", "status": "incomplete", "incomplete_details": {"reason": "max_output_tokens"}, "usage": {"input_tokens": 50, "input_tokens_details": {"cached_tokens": 0}, "output_tokens": 64, "total_tokens": 114}}}),
    )]);
    let info = parse_split(Api::OpenAiResponses, true, &incomplete);
    assert_eq!(info.stop_reason.as_deref(), Some("max_output_tokens"));
    assert_eq!(info.cache_read_tokens, Some(0));
    let no_reason = sse(&[(
        "response.incomplete",
        json!({"type": "response.incomplete", "response": {"id": "resp_3", "status": "incomplete", "incomplete_details": null}}),
    )]);
    assert_eq!(
        parse_split(Api::OpenAiResponses, true, &no_reason)
            .stop_reason
            .as_deref(),
        Some("incomplete")
    );
    // Codex's own `response.failed` test event (`responses.rs:1159`).
    let failed = format!(
        "event: response.failed\ndata: {}\n\n",
        r#"{"type":"response.failed","sequence_number":3,"response":{"id":"resp_5c66275b97b9baef1ed95550adb3b7ec13b17aafd1d2f11b","object":"response","created_at":1759510079,"status":"failed","background":false,"error":{"code":"context_length_exceeded","message":"Your input exceeds the context window of this model. Please adjust your input and try again."},"usage":null,"user":null,"metadata":{}}}"#
    );
    let info = parse_split(Api::OpenAiResponses, true, failed.as_bytes());
    assert_eq!(info.stop_reason.as_deref(), Some("failed"));
    // Cut before its end: no stop reason.
    let cut = sse(&[(
        "response.created",
        json!({"type": "response.created", "response": {"id": "resp_4"}}),
    )]);
    assert_eq!(
        parse_split(Api::OpenAiResponses, true, &cut).stop_reason,
        None
    );
    // A whole Responses body: its `status`, or the incomplete reason.
    let whole = json!({"id":"resp_5","status":"incomplete","incomplete_details":{"reason":"content_filter"},"output":[],"usage":{"input_tokens":3,"input_tokens_details":{"cached_tokens":2},"output_tokens":1,"total_tokens":4}});
    let info = parse_split(Api::OpenAiResponses, false, whole.to_string().as_bytes());
    assert_eq!(info.stop_reason.as_deref(), Some("content_filter"));
    assert_eq!(info.cache_read_tokens, Some(2));
    let whole = json!({"id":"resp_6","status":"completed","output":[],"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}});
    let info = parse_split(Api::OpenAiResponses, false, whole.to_string().as_bytes());
    assert_eq!(info.stop_reason.as_deref(), Some("completed"));
}

/// Chat Completions as llama.cpp serves it (the usage block recorded through
/// llama-swap on 28 Oct 2026, `tests/measure/results/requests.jsonl` line 1,
/// the 3090 box; `server-task.cpp` `usage_json_oaicompat`): `prompt_tokens`
/// holds the cached ones (1932 = 1419 cached + 513 processed, its
/// `timings.prompt_n`), and `finish_reason` ends the choice.
#[test]
fn t3_chat_usage_cached_tokens_and_finish_reason() {
    let chunks = [
        json!({"model":"qwen27b-q4","choices":[{"index":0,"delta":{"role":"assistant","content":"ok"}}]}),
        json!({"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"completion_tokens": 79, "prompt_tokens": 1932, "total_tokens": 2011, "prompt_tokens_details": {"cached_tokens": 1419}, "timings": {"cache_n": 1419, "prompt_n": 513, "prompt_ms": 747.215, "predicted_n": 79}}}),
    ];
    let mut bytes = Vec::new();
    for c in &chunks {
        bytes.extend_from_slice(format!("data: {c}\n\n").as_bytes());
    }
    bytes.extend_from_slice(b"data: [DONE]\n\n");
    let info = parse_split(Api::OpenAiChat, true, &bytes);
    assert_eq!(info.input_tokens, Some(1932));
    assert_eq!(info.cache_read_tokens, Some(1419));
    assert_eq!(info.cache_write_tokens, None);
    assert_eq!(info.output_tokens, Some(79));
    assert_eq!(info.stop_reason.as_deref(), Some("tool_calls"));
}

/// llama.cpp's Anthropic endpoint (`tools/server/server-task.cpp` on master,
/// read 18 Dec 2026; the box's build not read): `message_start` gives
/// `cache_read_input_tokens` and `input_tokens` without the cached ones, no
/// `cache_creation_input_tokens`, and `message_delta` gives only
/// `output_tokens` beside a `timings` object.
#[test]
fn t3_hand_shaped_from_source_stand_in_llama_cpp_anthropic_usage_has_no_cache_write() {
    let events = [
        (
            "message_start",
            json!({"type":"message_start","message":{"id":"chatcmpl-1","type":"message","role":"assistant","content":[],"model":"qwen27b-q4","stop_reason":null,"stop_sequence":null,"usage":{"cache_read_input_tokens":12952,"input_tokens":85,"output_tokens":0}}}),
        ),
        (
            "message_delta",
            json!({"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":289},"timings":{"cache_n":12952,"prompt_n":85}}),
        ),
        ("message_stop", json!({"type":"message_stop"})),
    ];
    let info = parse_split(Api::AnthropicMessages, true, &sse(&events));
    assert_eq!(info.input_tokens, Some(12952 + 85));
    assert_eq!(info.cache_read_tokens, Some(12952));
    assert_eq!(info.cache_write_tokens, None);
    assert_eq!(info.stop_reason.as_deref(), Some("end_turn"));
}

/// A stop reason is the upstream's text: kept only as a short word, so a
/// hostile upstream cannot write prose, markup or a secret into the record.
#[test]
fn t3_a_stop_reason_that_is_not_a_word_is_kept_as_other() {
    for bad in [
        "end turn",
        "end_turn\n",
        "<b>x</b>",
        "Bearer sk-ant-0123",
        "",
        &"x".repeat(65),
    ] {
        let body = json!({"type":"message","content":[],"stop_reason":bad,"usage":{"input_tokens":1,"output_tokens":1}});
        let info = parse_split(Api::AnthropicMessages, false, body.to_string().as_bytes());
        assert_eq!(info.stop_reason.as_deref(), Some("other"), "{bad:?}");
    }
    let body = json!({"type":"message","content":[],"stop_reason":"model_context_window_exceeded"});
    let info = parse_split(Api::AnthropicMessages, false, body.to_string().as_bytes());
    assert_eq!(
        info.stop_reason.as_deref(),
        Some("model_context_window_exceeded")
    );
    let body = json!({"type":"message","content":[],"stop_reason":null});
    let info = parse_split(Api::AnthropicMessages, false, body.to_string().as_bytes());
    assert_eq!(info.stop_reason, None);
}

/// The counts are the upstream's numbers: a hostile one cannot overflow the
/// sum (before T3 `input + cached` could panic in a debug build).
#[test]
fn t3_counts_at_the_top_of_the_range_saturate() {
    let body = json!({"type":"message","content":[],"usage":{"input_tokens":u64::MAX,"cache_read_input_tokens":u64::MAX,"cache_creation_input_tokens":2,"output_tokens":1}});
    let info = parse_split(Api::AnthropicMessages, false, body.to_string().as_bytes());
    assert_eq!(info.input_tokens, Some(u64::MAX));
    assert_eq!(info.cache_read_tokens, Some(u64::MAX));
}

/// Review A F3: Chat Completions has `prompt_tokens_details.cache_write_tokens`
/// too (openai-python 3.73.0 `types/completion_usage.py:43-44`, "The
/// unadjusted number of prompt tokens written to cache"), streamed in the
/// last chunk's `usage` and in a whole body's. Hand-shaped in that type's
/// fields (no recording of an OpenAI Chat Completions reply that writes the
/// cache exists here).
#[test]
fn f3_hand_shaped_stand_in_chat_usage_keeps_cache_write_tokens() {
    let usage = json!({"prompt_tokens": 2000, "completion_tokens": 7, "total_tokens": 2007, "prompt_tokens_details": {"cached_tokens": 1024, "cache_write_tokens": 976}});
    let mut bytes = Vec::new();
    for c in [
        json!({"model":"gpt-5.6","choices":[{"index":0,"delta":{"role":"assistant","content":"ok"}}]}),
        json!({"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}),
        json!({"choices":[],"usage":usage}),
    ] {
        bytes.extend_from_slice(format!("data: {c}\n\n").as_bytes());
    }
    bytes.extend_from_slice(b"data: [DONE]\n\n");
    let info = parse_split(Api::OpenAiChat, true, &bytes);
    assert_eq!(info.input_tokens, Some(2000));
    assert_eq!(info.cache_read_tokens, Some(1024));
    assert_eq!(info.cache_write_tokens, Some(976));
    let whole = json!({"model":"gpt-5.6","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":usage});
    let info = parse_split(Api::OpenAiChat, false, whole.to_string().as_bytes());
    assert_eq!(info.cache_write_tokens, Some(976));
}

/// Review A F4: a whole Responses body from a `background: true` create
/// says `queued` or `in_progress` (openai-python 3.73.0
/// `types/responses/response.py:625-630`); neither is why the model
/// stopped, so the record has no stop reason. The terminal statuses
/// (`completed`, `failed`, `cancelled`, `incomplete`) are kept.
/// Hand-shaped in that type's fields.
#[test]
fn f4_hand_shaped_stand_in_a_responses_status_that_is_not_an_end_is_no_stop_reason() {
    for (status, want) in [
        ("queued", None),
        ("in_progress", None),
        ("completed", Some("completed")),
        ("failed", Some("failed")),
        ("cancelled", Some("cancelled")),
        ("incomplete", Some("incomplete")),
        ("something_new", None),
    ] {
        let whole = json!({"id":"resp_b","object":"response","status":status,"background":true,"output":[]});
        let info = parse_split(Api::OpenAiResponses, false, whole.to_string().as_bytes());
        assert_eq!(info.stop_reason.as_deref(), want, "{status}");
        // The same through a `response.done` event, which reads the status.
        let done = sse(&[(
            "response.done",
            json!({"type":"response.done","response":{"id":"resp_b","status":status}}),
        )]);
        let info = parse_split(Api::OpenAiResponses, true, &done);
        assert_eq!(info.stop_reason.as_deref(), want, "done {status}");
    }
}

/// Review B B3: a whole (non-stream) Chat Completions body's
/// `finish_reason` is its stop reason (openai-python 3.73.0
/// `types/chat/chat_completion.py`, `Choice.finish_reason`). Hand-shaped.
#[test]
fn b3_hand_shaped_stand_in_a_whole_chat_body_gives_its_finish_reason() {
    let whole = json!({"id":"chatcmpl-1","object":"chat.completion","model":"qwen27b-q4","choices":[{"index":0,"message":{"role":"assistant","content":"done"},"finish_reason":"length"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}});
    let info = parse_split(Api::OpenAiChat, false, whole.to_string().as_bytes());
    assert_eq!(info.stop_reason.as_deref(), Some("length"));
    assert_eq!(info.input_tokens, Some(10));
}

/// Review B B3: a `response.done` event ends the reply with its
/// `response.status` (and an `incomplete` one with its reason).
/// Hand-shaped in openai-python 3.73.0's `Response` fields.
#[test]
fn b3_hand_shaped_stand_in_response_done_takes_its_status() {
    let done = sse(&[(
        "response.done",
        json!({"type":"response.done","response":{"id":"resp_d","status":"completed","usage":{"input_tokens":9,"input_tokens_details":{"cached_tokens":4},"output_tokens":2,"total_tokens":11}}}),
    )]);
    let info = parse_split(Api::OpenAiResponses, true, &done);
    assert!(info.complete);
    assert_eq!(info.stop_reason.as_deref(), Some("completed"));
    assert_eq!(info.cache_read_tokens, Some(4));
    let done = sse(&[(
        "response.done",
        json!({"type":"response.done","response":{"id":"resp_e","status":"incomplete","incomplete_details":{"reason":"max_output_tokens"}}}),
    )]);
    let info = parse_split(Api::OpenAiResponses, true, &done);
    assert_eq!(info.stop_reason.as_deref(), Some("max_output_tokens"));
}

// T3 from recorded streams (L1 must 3): the response bodies derm's own tap
// kept in VM run r-20261218-1421 (18 Dec 2026, step g5t3, build lane/g5-t3
// ca6400f2), at the harnesses the VM has installed: Claude Code 2.1.322 and
// Codex 0.167.2, and llama.cpp b13004-a105b1924 through llama-swap. Each file
// in `contracts/fixtures/tap/` opens with `: ` comment lines (where from,
// and the sha256 the step logged for the body); the body below them is the
// step log's stream as `t3_check.py extract` rebuilt it (README.md there).
// The expected values are the ones the VM's own `tap.request` held (the
// step's FIELDS lines), which the checker had compared with each stream.

/// A recorded fixture: (the whole file, the body below its comment lines).
/// The body's sha256 must be the one the VM logged, so a fixture edited by
/// hand fails here before any field is read.
fn recorded(name: &str) -> (Vec<u8>, Vec<u8>) {
    use sha2::{Digest, Sha256};
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/fixtures/tap/");
    let whole = std::fs::read(format!("{root}{name}")).unwrap();
    let mut at = 0;
    let mut logged = None;
    while whole[at..].starts_with(b": ") {
        let end = at + whole[at..].iter().position(|&b| b == b'\n').unwrap() + 1;
        let line = std::str::from_utf8(&whole[at..end]).unwrap();
        if let Some(s) = line.trim_end().rsplit_once("as the step logged it): ") {
            logged = Some(s.1.to_string());
        }
        at = end;
    }
    let body = whole[at..].to_vec();
    let sha: String = Sha256::digest(&body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(Some(sha), logged, "{name}: body differs from the VM's log");
    (whole, body)
}

const RECORDED: [&str; 6] = [
    "claude-code-2.1.322.messages.sse",
    "codex-0.167.2.responses.sse",
    "llamacpp-b13004.chat-1.sse",
    "llamacpp-b13004.chat-2.sse",
    "llamacpp-b13004.messages-1.sse",
    "llamacpp-b13004.messages-2.sse",
];

#[test]
fn t3_recorded_fixtures_are_the_bytes_the_vm_logged() {
    for name in RECORDED {
        let (whole, body) = recorded(name);
        assert!(whole.len() > body.len(), "{name}: no provenance lines");
        assert!(
            body.ends_with(b"\n\n"),
            "{name}: the last event is not ended"
        );
    }
}

/// Each recorded stream, read whole with its comment lines and read as the
/// bare body, in pieces of 1 to 7 bytes, typed as a stream or not: the
/// same reading every way (an untyped one is marked so, case 183).
fn parse_recorded(api: Api, name: &str) -> ResponseInfo {
    let (whole, body) = recorded(name);
    let info = parse_split(api, true, &body);
    assert_eq!(
        parse_split(api, true, &whole),
        info,
        "{name}: with comments"
    );
    let untyped = parse_split(api, false, &body);
    assert_eq!(untyped.form, Some(ResponseForm::StreamUntyped), "{name}");
    assert_eq!(
        ResponseInfo {
            form: info.form,
            ..untyped
        },
        info,
        "{name}: untyped"
    );
    info
}

/// Claude Code 2.1.322 on claude-haiku-5-5: the first request of a turn
/// writes 17245 tokens to the cache and reads none. Read and write stay
/// apart (a swap gives 17245 read), and the sum is every input token.
#[test]
fn t3_recorded_claude_code_2_1_322_keeps_cache_read_and_write_apart() {
    let info = parse_recorded(Api::AnthropicMessages, "claude-code-2.1.322.messages.sse");
    assert!(info.complete);
    assert!(!info.unparsed);
    assert_eq!(info.model.as_deref(), Some("claude-haiku-5-5"));
    assert_eq!(info.cache_read_tokens, Some(0));
    assert_eq!(info.cache_write_tokens, Some(17245));
    // input 2 + cache read 0 + cache write 17245.
    assert_eq!(info.input_tokens, Some(17247));
    assert_eq!(info.output_tokens, Some(9));
    assert_eq!(info.stop_reason.as_deref(), Some("end_turn"));
}

/// Codex 0.167.2 over a ChatGPT sign-in: `response.completed` carries
/// `input_tokens_details.cached_tokens` 0 and `.cache_write_tokens` 0, both
/// given (so 0, not unknown), and a per-item `attribution` block whose own
/// counters the record does not take. This recording shows no non-zero
/// split; Claude Code's does.
#[test]
fn t3_recorded_codex_0_167_2_gives_the_split_as_given_and_completed() {
    let info = parse_recorded(Api::OpenAiResponses, "codex-0.167.2.responses.sse");
    assert!(info.complete);
    assert!(!info.unparsed);
    assert_eq!(info.model.as_deref(), Some("gpt-6-luna"));
    assert_eq!(info.input_tokens, Some(10007));
    assert_eq!(info.cache_read_tokens, Some(0));
    assert_eq!(info.cache_write_tokens, Some(0));
    assert_eq!(info.output_tokens, Some(10));
    assert_eq!(info.stop_reason.as_deref(), Some("completed"));
}

/// The usage object of the last data line that has one, as JSON.
fn last_usage(body: &[u8], under: &[&str]) -> Value {
    let text = std::str::from_utf8(body).unwrap();
    let mut out = Value::Null;
    for line in text.lines() {
        let Some(data) = line.strip_prefix("data: ") else {
            continue;
        };
        let Ok(mut v) = serde_json::from_str::<Value>(data) else {
            continue;
        };
        for k in under {
            v = v[*k].take();
        }
        if v["usage"].is_object() {
            out = v["usage"].take();
        }
    }
    out
}

/// llama.cpp b13004 through llama-swap, Chat Completions (L1 must 3's
/// open-weight check): its usage block holds exactly `prompt_tokens` (the
/// cached ones included), `completion_tokens`, `total_tokens` and
/// `prompt_tokens_details.cached_tokens`; no `cache_write_tokens`. So the
/// record gets a cache read (0 cold, 2682 warm), no cache write (unknown,
/// not 0), and the `finish_reason`.
#[test]
fn t3_recorded_llama_cpp_chat_gives_a_cache_read_and_no_cache_write() {
    for (name, read) in [
        ("llamacpp-b13004.chat-1.sse", 0),
        ("llamacpp-b13004.chat-2.sse", 2682),
    ] {
        let info = parse_recorded(Api::OpenAiChat, name);
        assert!(info.complete, "{name}");
        assert_eq!(info.model.as_deref(), Some("qwen4-35b"), "{name}");
        assert_eq!(info.input_tokens, Some(2686), "{name}");
        assert_eq!(info.cache_read_tokens, Some(read), "{name}");
        assert_eq!(info.cache_write_tokens, None, "{name}");
        assert_eq!(info.output_tokens, Some(22), "{name}");
        assert_eq!(info.stop_reason.as_deref(), Some("stop"), "{name}");
        let usage = last_usage(&recorded(name).1, &[]);
        let mut keys: Vec<&str> = usage
            .as_object()
            .unwrap()
            .keys()
            .map(|k| k.as_str())
            .collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "completion_tokens",
                "prompt_tokens",
                "prompt_tokens_details",
                "total_tokens"
            ],
            "{name}"
        );
        let details: Vec<&String> = usage["prompt_tokens_details"]
            .as_object()
            .unwrap()
            .keys()
            .collect();
        assert_eq!(details, ["cached_tokens"], "{name}");
    }
}

/// llama.cpp b13004 through llama-swap, its Anthropic endpoint: the usage is
/// in `message_start` (`input_tokens` without the cached ones,
/// `cache_read_input_tokens`, `output_tokens` 0) and `message_delta` gives
/// only `output_tokens`; `cache_creation_input_tokens` never comes. The
/// record: read 2682, write unknown, every input token 4 + 2682.
#[test]
fn t3_recorded_llama_cpp_messages_gives_a_cache_read_and_no_cache_write() {
    for name in [
        "llamacpp-b13004.messages-1.sse",
        "llamacpp-b13004.messages-2.sse",
    ] {
        let info = parse_recorded(Api::AnthropicMessages, name);
        assert!(info.complete, "{name}");
        assert_eq!(info.input_tokens, Some(4 + 2682), "{name}");
        assert_eq!(info.cache_read_tokens, Some(2682), "{name}");
        assert_eq!(info.cache_write_tokens, None, "{name}");
        assert_eq!(info.output_tokens, Some(22), "{name}");
        assert_eq!(info.stop_reason.as_deref(), Some("end_turn"), "{name}");
        let body = recorded(name).1;
        let start = last_usage(&body, &["message"]);
        let mut keys: Vec<&String> = start.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(
            keys,
            ["cache_read_input_tokens", "input_tokens", "output_tokens"],
            "{name}"
        );
        let delta = last_usage(&body, &[]);
        let keys: Vec<&String> = delta.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["output_tokens"], "{name}");
    }
}
