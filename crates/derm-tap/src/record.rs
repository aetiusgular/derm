//! What a tap record keeps: hashes, sizes and the paths a call names, never
//! content (`contracts/events.md` section 5; the base's hash rules in
//! `contracts/fixtures/tap/README.md`).

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use derm_core::event::{Event, Source};

/// Most paths one call's record keeps (the schema's `maxItems`).
pub const MAX_PATHS: usize = 64;
/// Longest path kept, in bytes (the schema's `maxLength`).
pub const MAX_PATH_LEN: usize = 4096;

/// Which API a request speaks (`wave5-records.schema.json`, `$defs.api`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Api {
    AnthropicMessages,
    OpenAiResponses,
    OpenAiChat,
    Gemini,
}

impl Api {
    pub fn name(self) -> &'static str {
        match self {
            Api::AnthropicMessages => "anthropic-messages",
            Api::OpenAiResponses => "openai-responses",
            Api::OpenAiChat => "openai-chat",
            Api::Gemini => "gemini",
        }
    }
}

/// `value` as canonical JSON: object keys sorted by their UTF-8 bytes, no
/// whitespace. A streamed and a whole response hash alike.
pub fn canonical(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                write_canonical(&map[*k], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(v, out);
            }
            out.push(']');
        }
        other => out.push_str(&serde_json::to_string(other).unwrap_or_default()),
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A hash and a size.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Digested {
    pub sha256: String,
    pub bytes: u64,
}

impl Digested {
    fn of(text: &str) -> Self {
        Digested {
            sha256: sha256_hex(text.as_bytes()),
            bytes: text.len() as u64,
        }
    }
}

/// Arguments as the model sent them: parsed JSON hashes canonically; text
/// that does not parse (a cut stream, a freeform tool such as Codex's
/// `apply_patch`) hashes as written.
pub fn digest_args(raw: &ArgsText) -> Digested {
    match raw {
        ArgsText::Json(v) => Digested::of(&canonical(v)),
        ArgsText::Text(t) => match serde_json::from_str::<Value>(t) {
            Ok(v) if v.is_object() => Digested::of(&canonical(&v)),
            _ => Digested::of(t),
        },
    }
}

/// A result as the harness sent it back: a string hashes as its text,
/// anything else as canonical JSON.
pub fn digest_result(result: &Value) -> Digested {
    match result {
        Value::String(s) => Digested::of(s),
        other => Digested::of(&canonical(other)),
    }
}

/// A call's arguments before they are hashed.
#[derive(Clone, Debug, PartialEq)]
pub enum ArgsText {
    Json(Value),
    Text(String),
}

impl ArgsText {
    fn parsed(&self) -> Option<Value> {
        match self {
            ArgsText::Json(v) => Some(v.clone()),
            ArgsText::Text(t) => serde_json::from_str(t).ok(),
        }
    }
}

/// The file paths a call's arguments name: string values of the top-level
/// keys `path`, `file_path`, `filePath`, `notebook_path` and the strings in
/// `paths`; and, for a freeform patch (Codex's `apply_patch`), each
/// `*** Add File:`, `*** Update File:`, `*** Delete File:` and
/// `*** Move to:` line. Command text is not read for paths (Decisions).
pub fn paths_named(args: &ArgsText) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |p: &str| {
        let p = p.trim();
        if !p.is_empty()
            && p.len() <= MAX_PATH_LEN
            && out.len() < MAX_PATHS
            && !out.iter().any(|x| x == p)
        {
            out.push(p.to_string());
        }
    };
    if let Some(Value::Object(map)) = args.parsed() {
        for key in ["path", "file_path", "filePath", "notebook_path"] {
            if let Some(Value::String(s)) = map.get(key) {
                push(s);
            }
        }
        if let Some(Value::Array(items)) = map.get("paths") {
            for v in items {
                if let Value::String(s) = v {
                    push(s);
                }
            }
        }
        for key in ["input", "patch"] {
            if let Some(Value::String(s)) = map.get(key) {
                patch_paths(s, &mut push);
            }
        }
    } else if let ArgsText::Text(t) = args {
        patch_paths(t, &mut push);
    }
    out
}

fn patch_paths(text: &str, push: &mut impl FnMut(&str)) {
    if !text.contains("*** Begin Patch") {
        return;
    }
    for line in text.lines() {
        for head in [
            "*** Add File:",
            "*** Update File:",
            "*** Delete File:",
            "*** Move to:",
        ] {
            if let Some(p) = line.strip_prefix(head) {
                push(p);
            }
        }
    }
}

/// One tool call the model asked for, as the tap saw it.
#[derive(Clone, Debug, PartialEq)]
pub struct Call {
    pub call_id: String,
    pub tool: String,
    pub args: ArgsText,
    /// The stream ended before this call's arguments did.
    pub incomplete: bool,
    /// When a streamed reply finished this call's item (MW5-33), if the
    /// tap read it as it came; the record is stamped with it.
    pub done_at: Option<i64>,
}

/// What the tap knows of a call when it writes its record.
#[derive(Clone, Debug)]
pub struct CallRecord {
    pub api: Api,
    pub model: String,
    pub request: Option<String>,
    pub call_id: String,
    pub tool: String,
    pub tool_normalized: String,
    pub args: Digested,
    pub paths: Vec<String>,
    pub result: Option<(Digested, Option<bool>)>,
    pub incomplete: bool,
    pub content_kept: bool,
    /// For a harness's code tool (`derm_core::policy::CODE_TOOLS`): the cell
    /// the call works on, from Codex's `wait` arguments (`cell_id`) or its
    /// result's header (fix pass 6, FP5R-1 and FP5R-2).
    pub cell_id: Option<String>,
    /// For a code tool's result: whether its header says the cell keeps
    /// running (`derm_core::policy::cell_status`); `None` when no header was
    /// read.
    pub code_status: Option<derm_core::policy::CellStatus>,
}

impl CallRecord {
    pub fn new(api: Api, model: &str, request: Option<String>, harness: &str, call: &Call) -> Self {
        CallRecord {
            api,
            model: clip(model, 200),
            request,
            call_id: clip(&call.call_id, 128),
            tool: clip(&call.tool, 200),
            tool_normalized: clip(
                &derm_core::policy::normalize_tool_name_for(&call.tool, &[], harness),
                200,
            ),
            args: digest_args(&call.args),
            paths: paths_named(&call.args),
            result: None,
            incomplete: call.incomplete,
            content_kept: false,
            cell_id: None,
            code_status: None,
        }
        .with_wait_cell(harness, call)
    }

    /// Codex's `wait` names the cell it resumes in its `cell_id` argument
    /// (`core/src/tools/code_mode/wait_spec.rs:12`, 0.163.0).
    fn with_wait_cell(mut self, harness: &str, call: &Call) -> Self {
        if derm_core::policy::code_tool(harness, &self.tool_normalized)
            && self.tool_normalized.eq_ignore_ascii_case("wait")
        {
            self.cell_id = call
                .args
                .parsed()
                // As Codex 0.163.0 reads it: `ExecWaitArgs.cell_id` is a
                // `String` taken as given (`CellId::new(args.cell_id)`,
                // `core/src/tools/code_mode/wait_handler.rs:28-29, 126`), so
                // a padded id names another cell, never the trimmed one, and
                // a number fails Codex's parse and names no cell (fix pass
                // 6's review, FP6-S1).
                .and_then(|v| match v.get("cell_id") {
                    Some(Value::String(s)) => Some(s.clone()),
                    _ => None,
                })
                .filter(|c| derm_core::policy::cell_id_ok(c));
        }
        self
    }

    /// Reads a code tool's result header (`derm_core::policy::cell_status`)
    /// from every output the request carries for this call: a cell can add
    /// outputs of its own (`notify()`, `code-mode-protocol/src/description.rs`
    /// line 40), so a header that says the cell runs wins over one that says
    /// it ended, and a cell's own text cannot close it early.
    pub fn read_cell_status<'a>(
        &mut self,
        harness: &str,
        outputs: impl Iterator<Item = &'a Value>,
    ) {
        if !derm_core::policy::code_tool(harness, &self.tool_normalized) {
            return;
        }
        for v in outputs {
            let text = match v {
                Value::String(s) => Some(s.as_str()),
                Value::Array(items) => items
                    .first()
                    .and_then(|i| i.get("text"))
                    .and_then(Value::as_str),
                _ => None,
            };
            match text.and_then(derm_core::policy::cell_status) {
                Some(derm_core::policy::CellStatus::Running(id)) => {
                    if let Some(id) = id {
                        self.cell_id = Some(id.clone());
                        self.code_status = Some(derm_core::policy::CellStatus::Running(Some(id)));
                    } else if !matches!(
                        self.code_status,
                        Some(derm_core::policy::CellStatus::Running(Some(_)))
                    ) {
                        self.code_status = Some(derm_core::policy::CellStatus::Running(None));
                    }
                }
                Some(derm_core::policy::CellStatus::Ended) if self.code_status.is_none() => {
                    self.code_status = Some(derm_core::policy::CellStatus::Ended);
                }
                _ => {}
            }
        }
    }

    /// The record's id: one per call per chat, so the copy with the result
    /// replaces the first (case 35).
    pub fn id(&self, chat: &str) -> String {
        format!("tap-{chat}-{}", self.call_id)
    }

    pub fn event(&self, chat: &str, harness: &str, at: i64) -> Event {
        let mut d = Map::new();
        d.insert("trust".into(), json!("daemon"));
        d.insert("api".into(), json!(self.api.name()));
        d.insert("model".into(), json!(self.model));
        if let Some(r) = &self.request {
            d.insert("request".into(), json!(r));
        }
        d.insert("callId".into(), json!(self.call_id));
        d.insert("tool".into(), json!(self.tool));
        d.insert("toolNormalized".into(), json!(self.tool_normalized));
        d.insert("argsSha256".into(), json!(self.args.sha256));
        d.insert("argsBytes".into(), json!(self.args.bytes));
        d.insert("paths".into(), json!(self.paths));
        match &self.result {
            Some((r, is_error)) => {
                d.insert("resultSha256".into(), json!(r.sha256));
                d.insert("resultBytes".into(), json!(r.bytes));
                if let Some(e) = is_error {
                    d.insert("resultIsError".into(), json!(e));
                }
            }
            None => {
                d.insert("resultSha256".into(), Value::Null);
                d.insert("resultBytes".into(), Value::Null);
            }
        }
        d.insert("incomplete".into(), json!(self.incomplete));
        if let Some(c) = &self.cell_id {
            d.insert("cellId".into(), json!(c));
        }
        match &self.code_status {
            Some(derm_core::policy::CellStatus::Running(_)) => {
                d.insert("codeStatus".into(), json!("running"));
            }
            Some(derm_core::policy::CellStatus::Ended) => {
                d.insert("codeStatus".into(), json!("ended"));
            }
            None => {}
        }
        if self.content_kept {
            d.insert("contentKept".into(), json!(true));
        }
        let summary = if self.incomplete {
            format!("{} (cut)", self.tool)
        } else {
            self.tool.clone()
        };
        Event {
            project: String::new(),
            id: self.id(chat),
            at,
            chat_id: chat.to_string(),
            harness: harness.to_string(),
            source: Source::Tap,
            kind: "tap.call".into(),
            summary: clip(&summary, 200),
            detail: Value::Object(d),
            pid: None,
            approval_id: None,
        }
    }
}

/// One model round trip.
#[derive(Clone, Debug, Default)]
pub struct RequestRecord {
    pub id: String,
    pub api: Option<Api>,
    pub upstream: String,
    pub model: String,
    pub status: Option<u16>,
    /// Every input token, cached or not (`apis::ResponseInfo::input_tokens`):
    /// the sum old readers know.
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    /// T3: the part of `input_tokens` read from the provider's cache, and
    /// the part written to it.
    pub cache_read_tokens: Option<u64>,
    pub cache_write_tokens: Option<u64>,
    /// T3: why the model stopped, in the provider's word (`stop_word`).
    pub stop_reason: Option<String>,
    /// T3: the provider's id for this request, from the response header its
    /// own client reads; kept only when it has an id's form
    /// (`provider_request_id`; case 114: never a header's value as such).
    pub provider_request_id: Option<String>,
    /// T3: milliseconds from the tap's start on the request to the first
    /// byte of the reply's body; `None` when no body byte came.
    pub first_byte_ms: Option<u64>,
    pub duration_ms: u64,
    pub tools_offered: u64,
    pub tool_calls: u64,
    pub incomplete: bool,
    pub content_kept: bool,
    /// How the tap read the response body (`apis::ResponseForm::name`): the
    /// form, never a header's value (case 114).
    pub response_form: Option<&'static str>,
}

impl RequestRecord {
    pub fn event(&self, chat: &str, harness: &str, at: i64) -> Event {
        let api = self.api.unwrap_or(Api::AnthropicMessages);
        let mut d = Map::new();
        d.insert("trust".into(), json!("daemon"));
        d.insert("api".into(), json!(api.name()));
        d.insert("upstream".into(), json!(clip(&self.upstream, 255)));
        d.insert("model".into(), json!(clip(&self.model, 200)));
        d.insert("status".into(), json!(self.status));
        d.insert("inputTokens".into(), json!(self.input_tokens));
        d.insert("outputTokens".into(), json!(self.output_tokens));
        d.insert("cacheReadTokens".into(), json!(self.cache_read_tokens));
        d.insert("cacheWriteTokens".into(), json!(self.cache_write_tokens));
        d.insert(
            "stopReason".into(),
            json!(self.stop_reason.as_deref().map(stop_word)),
        );
        d.insert(
            "providerRequestId".into(),
            json!(self
                .provider_request_id
                .as_deref()
                .and_then(provider_request_id)),
        );
        d.insert("firstByteMs".into(), json!(self.first_byte_ms));
        d.insert("durationMs".into(), json!(self.duration_ms));
        d.insert("toolsOffered".into(), json!(self.tools_offered));
        d.insert("toolCalls".into(), json!(self.tool_calls));
        d.insert("incomplete".into(), json!(self.incomplete));
        if let Some(f) = self.response_form {
            d.insert("responseForm".into(), json!(f));
        }
        if self.content_kept {
            d.insert("contentKept".into(), json!(true));
        }
        let calls = match self.tool_calls {
            1 => "1 tool call".to_string(),
            n => format!("{n} tool calls"),
        };
        let mut summary = format!(
            "{}, {calls}",
            if self.model.is_empty() {
                "model"
            } else {
                &self.model
            }
        );
        if self.incomplete {
            summary.push_str(", cut");
        }
        Event {
            project: String::new(),
            id: self.id.clone(),
            at,
            chat_id: chat.to_string(),
            harness: harness.to_string(),
            source: Source::Tap,
            kind: "tap.request".into(),
            summary: clip(&summary, 200),
            detail: Value::Object(d),
            pid: None,
            approval_id: None,
        }
    }
}

/// The longest provider request id kept. Anthropic's look like
/// `req_018EeWyXxfu5pfWkrYcMdjWG` (https://platform.claude.com/docs/en/api/errors,
/// "Request ID"); OpenAI's are `req_` and 32 hex digits.
pub const MAX_REQUEST_ID: usize = 128;
/// The longest stop reason kept.
pub const MAX_STOP_WORD: usize = 64;

/// An id's characters: ASCII letters, digits, `_`, `-`, `.` and `:`.
fn id_chars(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

/// A provider request id from a response header's value, kept only when the
/// whole value has an id's form (`id_chars`, 1 to `MAX_REQUEST_ID` bytes)
/// and no known secret's shape (`secret_shaped`): a header that carries
/// anything else (a credential, a list, a line break, prose) is not kept at
/// all, never cut down to a part (case 114, C-G5-7). The form alone let a
/// bare key through (review A F1): an Anthropic key or an OpenAI `sk-` key
/// is all id characters and fits the length.
pub fn provider_request_id(value: &str) -> Option<String> {
    (!value.is_empty() && value.len() <= MAX_REQUEST_ID && id_chars(value) && !secret_shaped(value))
        .then(|| value.to_string())
}

/// `provider_request_id`, and never a value that is, holds, or is held in
/// one of `credentials`: the values of the request's own credential headers
/// as the client sent them and as they were forwarded, and their words
/// (review A F1: an upstream that echoes the key, such as a debug proxy or
/// a local gateway). A credential piece under 8 bytes is matched only when
/// equal, so a scheme word or a short test value does not drop every id.
pub fn provider_request_id_beside(value: &str, credentials: &[&str]) -> Option<String> {
    let id = provider_request_id(value)?;
    // ASCII letter case folded on both sides (fix round 2, R2): an echo of
    // the key in upper or lower case is still the key.
    let folded = id.to_ascii_lowercase();
    let mine = credentials.iter().any(|c| {
        credential_pieces(c).any(|p| {
            let p = p.to_ascii_lowercase();
            p == folded
                || (p.len() >= MIN_CREDENTIAL_PIECE && (folded.contains(&p) || p.contains(&folded)))
        })
    });
    (!mine).then_some(id)
}

/// The shortest credential piece matched inside an id, or an id inside it.
const MIN_CREDENTIAL_PIECE: usize = 8;

/// Whether a request header's value is collected as a credential for
/// `provider_request_id_beside` (case 114): every name
/// `derm_core::redact::secret_like` takes (`authorization`, `x-api-key`,
/// `api-key`, names holding `token`, `secret`, `password`, `credential` ...),
/// `cookie`, and any name that holds `key`, `auth`, `token` or `secret` in
/// any letter case, such as `X-Auth-Key`, Azure API Management's
/// `Ocp-Apim-Subscription-Key` or `Helicone-Auth` (fix round 2, R2). A
/// name that holds none of these words is not collected, so a gateway key
/// sent under such a name is outside this filter. Collecting too much only
/// drops an id, never records a secret.
pub fn credential_header(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    derm_core::redact::secret_like(&n)
        || n == "cookie"
        || ["key", "auth", "token", "secret"]
            .iter()
            .any(|w| n.contains(w))
}

/// A credential header's value and its words: the whole value, the part
/// after an auth scheme (`Bearer <key>`), and each word split on spaces,
/// commas, semicolons and `=` (a cookie's values).
fn credential_pieces(value: &str) -> impl Iterator<Item = &str> {
    let value = value.trim();
    std::iter::once(value)
        .chain(value.split_once(' ').map(|(_, rest)| rest.trim()))
        .chain(value.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '=')))
        .filter(|p| !p.is_empty())
}

/// A known secret's shape, which no provider's request id has (Anthropic's
/// are `req_` and base62, the errors page's `req_018EeWyXxfu5pfWkrYcMdjWG`;
/// OpenAI's `req_` and hex): any value that begins `sk-` (Anthropic's
/// `sk-ant-` keys and tokens, OpenAI's `sk-`, `sk-proj-`, `sk-svcacct-`,
/// `sk-admin-`), in any letter case; a JWT or base64 JSON (`eyJ`, `{"`
/// encoded); a Google API key (`AIza`); and every token shape derm's own
/// redactor knows (`derm_core::redact::secret_word`: GitHub, GitLab and
/// Slack prefixes, AWS key ids, derm's 64-hex tokens).
fn secret_shaped(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.starts_with("sk-")
        || value.starts_with("eyJ")
        || value.starts_with("AIza")
        || derm_core::redact::secret_word(value)
}

/// A stop reason as the record keeps it: the provider's word when it is one
/// (`id_chars`, 1 to `MAX_STOP_WORD` bytes; every documented value is, such
/// as `end_turn`, `tool_use`, `max_output_tokens`, `tool_calls`), else
/// `other`, so an upstream's text never reaches the record; and `other`
/// for a word in a known secret's shape (`secret_shaped`, fix round 2, I4),
/// which no documented stop reason has.
pub fn stop_word(text: &str) -> String {
    if !text.is_empty() && text.len() <= MAX_STOP_WORD && id_chars(text) && !secret_shaped(text) {
        text.to_string()
    } else {
        "other".to_string()
    }
}

/// `text` cut to at most `max` bytes on a character boundary.
pub fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FP6-S1 probe (review of fix pass 6). Codex 0.163.0 builds the cell id
    /// from `wait`'s argument as given (`core/src/tools/code_mode/
    /// wait_handler.rs:126`, `CellId::new(args.cell_id)`, no trim), so a
    /// padded id names a different cell than the trimmed one. The tap must
    /// not record the padded id as the live cell's.
    #[test]
    fn fp6_s1_a_padded_wait_cell_id_is_not_taken_as_the_trimmed_cell() {
        let call = Call {
            call_id: "call_W".into(),
            tool: "wait".into(),
            args: ArgsText::Json(json!({"cell_id": " 3"})),
            incomplete: false,
            done_at: None,
        };
        let rec = CallRecord::new(Api::OpenAiResponses, "m", None, "codex", &call);
        assert_ne!(rec.cell_id.as_deref(), Some("3"), "{:?}", rec.cell_id);
    }

    #[test]
    fn canonical_json_sorts_keys_and_drops_spaces() {
        let v: Value =
            serde_json::from_str(r#"{ "b": [1, {"y": 2, "x": "é"}], "a": null }"#).unwrap();
        assert_eq!(canonical(&v), r#"{"a":null,"b":[1,{"x":"é","y":2}]}"#);
    }

    #[test]
    fn a_streamed_and_a_whole_argument_hash_alike() {
        let whole = ArgsText::Json(json!({"command": "ls -la src"}));
        let streamed = ArgsText::Text("{\"command\":  \"ls -la src\"}".into());
        assert_eq!(digest_args(&whole), digest_args(&streamed));
        let cut = ArgsText::Text("{\"command\": \"ls -".into());
        assert_eq!(
            digest_args(&cut).sha256,
            sha256_hex(b"{\"command\": \"ls -")
        );
    }

    #[test]
    fn paths_come_from_named_keys_and_patch_headers_only() {
        let a = ArgsText::Json(
            json!({"file_path": "/p/a.rs", "content": "path: /etc/passwd", "paths": ["/p/b", 3, "/p/a.rs"]}),
        );
        assert_eq!(paths_named(&a), vec!["/p/a.rs", "/p/b"]);
        let cmd = ArgsText::Json(json!({"command": "cat /etc/shadow"}));
        assert!(paths_named(&cmd).is_empty());
        let patch = ArgsText::Text(
            "*** Begin Patch\n*** Update File: src/a.rs\n@@\n-x\n+y\n*** Add File: src/b.rs\n+z\n*** Delete File: old.rs\n*** End Patch\n".into(),
        );
        assert_eq!(paths_named(&patch), vec!["src/a.rs", "src/b.rs", "old.rs"]);
        let not_a_patch = ArgsText::Text("*** Update File: x".into());
        assert!(paths_named(&not_a_patch).is_empty());
    }

    #[test]
    fn records_match_the_bases_fixtures() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/fixtures/tap/");
        let read = |f: &str| -> Value {
            serde_json::from_str(&std::fs::read_to_string(format!("{root}{f}")).unwrap()).unwrap()
        };
        // Anthropic: the call from the response, the result from the next request.
        let resp = read("anthropic.response.json");
        let block = &resp["content"][1];
        let call = Call {
            call_id: block["id"].as_str().unwrap().into(),
            tool: block["name"].as_str().unwrap().into(),
            args: ArgsText::Json(block["input"].clone()),
            incomplete: false,
            done_at: None,
        };
        let mut rec = CallRecord::new(
            Api::AnthropicMessages,
            "claude-fixture",
            None,
            "claude-code",
            &call,
        );
        let next = read("anthropic.next-request.json");
        let result = &next["messages"][2]["content"][0]["content"];
        rec.result = Some((digest_result(result), None));
        let got = serde_json::to_value(rec.event("chat-fixture", "claude-code", 1_793_000_000_000))
            .unwrap();
        assert_eq!(got, read("anthropic.expected.json")[0]);

        let resp = read("openai-responses.response.json");
        let item = &resp["output"][0];
        let call = Call {
            call_id: item["call_id"].as_str().unwrap().into(),
            tool: item["name"].as_str().unwrap().into(),
            args: ArgsText::Text(item["arguments"].as_str().unwrap().into()),
            incomplete: false,
            done_at: None,
        };
        let mut rec = CallRecord::new(Api::OpenAiResponses, "gpt-fixture", None, "codex", &call);
        let next = read("openai-responses.next-request.json");
        rec.result = Some((digest_result(&next["input"][0]["output"]), None));
        let got =
            serde_json::to_value(rec.event("chat-fixture", "codex", 1_793_000_000_000)).unwrap();
        assert_eq!(got, read("openai-responses.expected.json")[0]);
    }

    /// T3: the request record keeps the cache split, the stop reason, the
    /// provider's request id and the time to the first byte, each `null`
    /// when unknown; `inputTokens` stays the sum for old readers.
    #[test]
    fn t3_a_request_record_carries_the_rest_of_the_usage_block() {
        let rec = RequestRecord {
            id: "tap-req-c-1".into(),
            api: Some(Api::AnthropicMessages),
            upstream: "api.anthropic.com".into(),
            model: "claude-x".into(),
            status: Some(200),
            input_tokens: Some(1212),
            output_tokens: Some(40),
            cache_read_tokens: Some(900),
            cache_write_tokens: Some(300),
            stop_reason: Some("tool_use".into()),
            provider_request_id: Some("req_018EeWyXxfu5pfWkrYcMdjWG".into()),
            first_byte_ms: Some(812),
            duration_ms: 2400,
            ..Default::default()
        };
        let d = rec.event("c", "claude-code", 0).detail;
        assert_eq!(d["inputTokens"], 1212);
        assert_eq!(d["cacheReadTokens"], 900);
        assert_eq!(d["cacheWriteTokens"], 300);
        assert_eq!(d["stopReason"], "tool_use");
        assert_eq!(d["providerRequestId"], "req_018EeWyXxfu5pfWkrYcMdjWG");
        assert_eq!(d["firstByteMs"], 812);
        let d = RequestRecord::default().event("c", "claude-code", 0).detail;
        for k in [
            "cacheReadTokens",
            "cacheWriteTokens",
            "stopReason",
            "providerRequestId",
            "firstByteMs",
        ] {
            assert_eq!(d.get(k), Some(&Value::Null), "{k}");
        }
    }

    /// Case 114 and C-G5-7: a provider request id is kept only as an id;
    /// a header value that is not one is never kept.
    #[test]
    fn t3_only_an_id_shaped_value_is_a_provider_request_id() {
        for ok in [
            "req_018EeWyXxfu5pfWkrYcMdjWG",
            "req_9f2c4e1b6a7d4c3e8f0a1b2c3d4e5f60",
            "0b4f5f0e-6c1d-4b8e-9a43-0f1e2d3c4b5a",
        ] {
            assert_eq!(provider_request_id(ok).as_deref(), Some(ok));
        }
        for bad in [
            "",
            "Bearer sk-ant-oat01-SECRET",
            "req_1, req_2",
            "req_1\r\nx",
            "req_\u{e9}",
            &"r".repeat(129),
        ] {
            assert_eq!(provider_request_id(bad), None, "{bad:?}");
        }
    }

    /// Synthetic keys at the vendors' lengths (never a real key): the
    /// prefix, then `fill` repeated to `len` bytes of base64url.
    fn synthetic_key(prefix: &str, len: usize) -> String {
        let fill = "Zq7_Xw3-Lp9mT2vB";
        let mut k = prefix.to_string();
        while k.len() < len {
            k.push_str(fill);
        }
        k.truncate(len);
        k
    }

    /// Review A F1 (case 114): a bare key passes the id's form, so the form
    /// alone kept it. A value in a known secret shape is never an id.
    #[test]
    fn f1_a_bare_key_in_a_secret_shape_is_never_a_provider_request_id() {
        for bad in [
            // Anthropic API key and OAuth token, about 108 bytes.
            synthetic_key("sk-ant-api03-", 108),
            synthetic_key("sk-ant-oat01-", 108),
            // OpenAI's legacy key (51 bytes) and newer prefixes.
            synthetic_key("sk-", 51),
            synthetic_key("sk-proj-", 120),
            synthetic_key("sk-svcacct-", 120),
            synthetic_key("sk-admin-", 90),
            // Short ones too: a request id never starts `sk-`.
            "sk-x".to_string(),
            "SK-ANT-API03-ABC".to_string(),
            // A JWT's head (`{"` in base64url) and a Google API key.
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln".to_string(),
            synthetic_key("AIza", 39),
            // The shapes derm's own redactor knows (`derm_core::redact`).
            synthetic_key("ghp_", 40),
            "0123456789abcdef".repeat(4),
        ] {
            assert!(bad.len() <= MAX_REQUEST_ID && id_chars(&bad), "{bad}");
            assert_eq!(provider_request_id(&bad), None, "{bad}");
            assert_eq!(provider_request_id_beside(&bad, &[]), None, "{bad}");
        }
    }

    /// Review A F1: a value equal to, or holding, or held in, a credential
    /// the request carried is never kept, whatever its shape (a gateway's
    /// key has no known prefix); an id that is not one is still kept.
    #[test]
    fn f1_the_requests_own_credential_is_never_a_provider_request_id() {
        let key = synthetic_key("gw_live_", 64);
        let bearer = format!("Bearer {key}");
        let creds = [bearer.as_str(), "x-short"];
        assert_eq!(provider_request_id(&key).as_deref(), Some(key.as_str()));
        for bad in [
            key.clone(),
            format!("req_{key}"),
            format!("{key}.1"),
            key[..40].to_string(),
            "x-short".to_string(),
        ] {
            assert_eq!(provider_request_id_beside(&bad, &creds), None, "{bad}");
        }
        for ok in [
            "req_018EeWyXxfu5pfWkrYcMdjWG",
            "req_9f2c4e1b6a7d4c3e8f0a1b2c3d4e5f60",
        ] {
            assert_eq!(provider_request_id_beside(ok, &creds).as_deref(), Some(ok));
        }
    }

    /// Fix round 2, R2 (case 114, defence in depth): a request header whose
    /// name says it holds a key, a token, a secret or an auth value is a
    /// credential, not only the names `secret_like` lists: Azure API
    /// Management's `Ocp-Apim-Subscription-Key`, `X-Auth-Key`, Helicone's
    /// `Helicone-Auth`. Headers that carry no credential are not.
    #[test]
    fn r2_any_header_named_like_a_key_token_secret_or_auth_is_a_credential() {
        for name in [
            "authorization",
            "Proxy-Authorization",
            "x-api-key",
            "api-key",
            "X-Goog-Api-Key",
            "X-Auth-Key",
            "Ocp-Apim-Subscription-Key",
            "Helicone-Auth",
            "X-Auth-Token",
            "x-client-secret",
            "Cookie",
        ] {
            assert!(credential_header(name), "{name}");
        }
        for name in [
            "content-type",
            "accept",
            "user-agent",
            "anthropic-version",
            "anthropic-beta",
            "x-stainless-retry-count",
            "originator",
            "session_id",
            "content-length",
        ] {
            assert!(!credential_header(name), "{name}");
        }
    }

    /// Fix round 2, R2: the request's own credential echoed in another
    /// letter case is still the credential, so it is never kept as an id.
    #[test]
    fn r2_the_requests_own_credential_in_another_letter_case_is_never_a_provider_request_id() {
        let key = synthetic_key("gw_live_", 64);
        let bearer = format!("Bearer {key}");
        let creds = [bearer.as_str()];
        for bad in [
            key.to_ascii_uppercase(),
            key.to_ascii_lowercase(),
            format!("REQ_{}", key.to_ascii_uppercase()),
            key[..40].to_ascii_uppercase(),
        ] {
            assert_eq!(provider_request_id_beside(&bad, &creds), None, "{bad}");
        }
        for ok in [
            "req_018EeWyXxfu5pfWkrYcMdjWG",
            "req_9f2c4e1b6a7d4c3e8f0a1b2c3d4e5f60",
        ] {
            assert_eq!(provider_request_id_beside(ok, &creds).as_deref(), Some(ok));
        }
    }

    /// Fix round 2, I4 (review of fix round 1): a stop reason in a known
    /// secret's shape is recorded as `other`, like any value that is not a
    /// short word; every documented stop reason is still kept.
    #[test]
    fn i4_a_stop_reason_in_a_secret_shape_is_other() {
        for bad in [
            synthetic_key("sk-", 51),
            synthetic_key("sk-ant-api03-", 60),
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln".to_string(),
            synthetic_key("AIza", 39),
            synthetic_key("ghp_", 40),
            "0123456789abcdef".repeat(4),
        ] {
            assert!(bad.len() <= MAX_STOP_WORD && id_chars(&bad), "{bad}");
            assert_eq!(stop_word(&bad), "other", "{bad}");
        }
        for ok in [
            "end_turn",
            "max_tokens",
            "stop_sequence",
            "tool_use",
            "pause_turn",
            "refusal",
            "stop",
            "length",
            "tool_calls",
            "content_filter",
            "function_call",
            "completed",
            "failed",
            "cancelled",
            "max_output_tokens",
        ] {
            assert_eq!(stop_word(ok), ok);
        }
    }

    #[test]
    fn a_record_holds_no_argument_or_result_text() {
        let call = Call {
            call_id: "toolu_1".into(),
            tool: "Bash".into(),
            args: ArgsText::Json(json!({"command": "echo SECRET-ARG-VALUE"})),
            incomplete: false,
            done_at: None,
        };
        let mut rec = CallRecord::new(Api::AnthropicMessages, "m", None, "claude-code", &call);
        rec.result = Some((digest_result(&json!("SECRET-RESULT-VALUE")), Some(false)));
        let text = serde_json::to_string(&rec.event("c", "claude-code", 0)).unwrap();
        assert!(!text.contains("SECRET"), "{text}");
    }
}
