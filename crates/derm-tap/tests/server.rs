//! The tap end to end on loopback: a client, the tap, and a fake upstream
//! that records what reached it and answers from a script.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use derm_core::event::Event;
use derm_tap::upstream::Upstream;
use derm_tap::{content, http, route, Chat, Config, Tap};
use serde_json::{json, Value};

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// What the fake upstream sends back: a status, headers, and the body in
/// pieces; `cut` closes the socket after the pieces without ending the
/// chunked body.
#[derive(Clone)]
struct Reply {
    status: u16,
    headers: Vec<(&'static str, &'static str)>,
    pieces: Vec<Vec<u8>>,
    cut: bool,
}

struct Upstream_ {
    base: String,
    seen: Arc<Mutex<Vec<Seen>>>,
}

fn fake_upstream(replies: Vec<Reply>) -> Upstream_ {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    let replies = Arc::new(Mutex::new(replies));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let seen = seen2.clone();
            let replies = replies.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut w = stream;
                while let Ok(req) = http::read_request(&mut reader, || Ok(())) {
                    seen.lock().unwrap().push(Seen {
                        method: req.method.clone(),
                        target: req.target.clone(),
                        headers: req.headers.clone(),
                        body: req.body.clone(),
                    });
                    let reply = {
                        let mut r = replies.lock().unwrap();
                        if r.len() > 1 {
                            r.remove(0)
                        } else {
                            r[0].clone()
                        }
                    };
                    let headers: Vec<(String, String)> = reply
                        .headers
                        .iter()
                        .map(|(a, b)| (a.to_string(), b.to_string()))
                        .collect();
                    http::write_head(&mut w, reply.status, &headers, true, false).unwrap();
                    for p in &reply.pieces {
                        // A stand-in for a model still writing: a pause.
                        if p.as_slice() == PAUSE {
                            std::thread::sleep(Duration::from_millis(1_500));
                            continue;
                        }
                        http::write_chunk(&mut w, p).unwrap();
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    if reply.cut {
                        let _ = w.shutdown(std::net::Shutdown::Both);
                        return;
                    }
                    http::end_chunks(&mut w).unwrap();
                }
            });
        }
    });
    Upstream_ { base, seen }
}

/// A reply piece that sends nothing and waits 1.5 s (MW5-33's test).
const PAUSE: &[u8] = b"\0pause";

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct Rig {
    tap: Tap,
    events: Arc<Mutex<Vec<Event>>>,
    route: String,
    up: Upstream_,
}

fn rig(replies: Vec<Reply>, local: bool, content_root: Option<std::path::PathBuf>) -> Rig {
    rig_for("claude-code", replies, local, content_root)
}

fn rig_for(
    harness: &'static str,
    replies: Vec<Reply>,
    local: bool,
    content_root: Option<std::path::PathBuf>,
) -> Rig {
    let up = fake_upstream(replies);
    let route = route::of_token(TOKEN);
    let want = route.clone();
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink_events = events.clone();
    let mut config = Config::new(
        Arc::new(move |r: &str| {
            (r == want).then(|| Chat {
                id: "chat-t".into(),
                harness: harness.into(),
            })
        }),
        Arc::new(move |e: Vec<Event>| sink_events.lock().unwrap().extend(e)),
    );
    let mut table = BTreeMap::new();
    table.insert(
        "anthropic".to_string(),
        Upstream {
            base: up.base.clone(),
            local,
        },
    );
    table.insert(
        "openai".to_string(),
        Upstream {
            base: format!("{}/v1", up.base),
            local,
        },
    );
    config.upstreams = table;
    if let Some(root) = content_root {
        config.content = Arc::new(move |_| {
            Some(content::Target {
                root: root.clone(),
                retention_days: 2,
            })
        });
    }
    let tap = Tap::start(config).unwrap();
    Rig {
        tap,
        events,
        route,
        up,
    }
}

/// Sends one request over a new connection and returns the status, the
/// response headers and the de-chunked body (whatever arrived).
fn send(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, Vec<(String, String)>, Vec<u8>, bool) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-length: {}\r\n",
        body.len()
    );
    for (n, v) in headers {
        head.push_str(&format!("{n}: {v}\r\n"));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    let status: u16 = line.split(' ').nth(1).unwrap().parse().unwrap();
    let mut hs = Vec::new();
    loop {
        let mut l = String::new();
        r.read_line(&mut l).unwrap();
        let l = l.trim_end().to_string();
        if l.is_empty() {
            break;
        }
        let (n, v) = l.split_once(':').unwrap();
        hs.push((n.to_ascii_lowercase(), v.trim().to_string()));
    }
    let chunked = hs
        .iter()
        .any(|(n, v)| n == "transfer-encoding" && v == "chunked");
    let mut out = Vec::new();
    let mut ended = false;
    if chunked {
        loop {
            let mut size = String::new();
            if r.read_line(&mut size).unwrap_or(0) == 0 {
                break;
            }
            let n = usize::from_str_radix(size.trim(), 16).unwrap();
            if n == 0 {
                ended = true;
                break;
            }
            let mut buf = vec![0; n + 2];
            if r.read_exact(&mut buf).is_err() {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
    } else if let Some((_, len)) = hs.iter().find(|(n, _)| n == "content-length") {
        let mut buf = vec![0; len.parse().unwrap()];
        r.read_exact(&mut buf).unwrap();
        out = buf;
        ended = true;
    }
    (status, hs, out, ended)
}

fn sse(events: &[Value]) -> Vec<Vec<u8>> {
    events
        .iter()
        .map(|e| format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap()).into_bytes())
        .collect()
}

fn anthropic_tool_stream() -> Vec<Vec<u8>> {
    sse(&[
        json!({"type":"message_start","message":{"model":"claude-x","usage":{"input_tokens":10,"output_tokens":1}}}),
        json!({"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_1","name":"Read","input":{}}}),
        json!({"type":"ping"}),
        json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"file_path\":\"/p/a.rs\"}"}}),
        json!({"type":"content_block_stop","index":0}),
        json!({"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":5}}),
        json!({"type":"message_stop"}),
    ])
}

fn sse_reply(pieces: Vec<Vec<u8>>, cut: bool) -> Reply {
    Reply {
        status: 200,
        headers: vec![
            ("content-type", "text/event-stream"),
            ("anthropic-ratelimit-unified-status", "allowed"),
        ],
        pieces,
        cut,
    }
}

fn wait_events(rig: &Rig, n: usize) -> Vec<Event> {
    for _ in 0..200 {
        let e = rig.events.lock().unwrap().clone();
        if e.len() >= n {
            return e;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    rig.events.lock().unwrap().clone()
}

/// The records as a reader takes them (case 35): the last copy per id, in
/// the order of those last copies. A streamed call's record is posted when
/// its item ends and again with the reply's record (MW5-33).
fn last_per_id(ev: &[Event]) -> Vec<Event> {
    let mut out: Vec<Event> = Vec::new();
    for e in ev {
        out.retain(|o| o.id != e.id);
        out.push(e.clone());
    }
    out
}

#[test]
fn a_stream_passes_through_unchanged_and_its_call_is_recorded_then_joined_to_its_result() {
    let pieces = anthropic_tool_stream();
    let text_only = sse(&[
        json!({"type":"message_start","message":{"model":"claude-x","usage":{"input_tokens":20,"output_tokens":1}}}),
        json!({"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2}}),
        json!({"type":"message_stop"}),
    ]);
    let rig = rig(
        vec![
            sse_reply(pieces.clone(), false),
            sse_reply(text_only, false),
        ],
        false,
        None,
    );
    let path = format!("/r/{}/anthropic/v1/messages?beta=true", rig.route);
    let body = json!({"model":"claude-x","stream":true,"tools":[{"name":"Read"},{"name":"Bash"}],"messages":[{"role":"user","content":"read it"}]});
    let (status, headers, got, ended) = send(
        rig.tap.port(),
        "POST",
        &path,
        &[
            ("anthropic-beta", "oauth-2025-04-20,x"),
            ("authorization", "Bearer SECRET-TOKEN"),
            ("accept-encoding", "gzip"),
        ],
        body.to_string().as_bytes(),
    );
    assert_eq!(status, 200);
    assert!(ended);
    assert_eq!(
        got,
        pieces.concat(),
        "the stream reaches the client byte for byte"
    );
    assert!(headers
        .iter()
        .any(|(n, v)| n == "anthropic-ratelimit-unified-status" && v == "allowed"));

    let seen = rig.up.seen.lock().unwrap()[0].clone();
    assert_eq!(seen.target, "/v1/messages?beta=true");
    let h = |name: &str| {
        seen.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };
    assert_eq!(h("anthropic-beta").as_deref(), Some("oauth-2025-04-20,x"));
    assert_eq!(h("authorization").as_deref(), Some("Bearer SECRET-TOKEN"));
    assert_eq!(h("accept-encoding").as_deref(), Some("identity"));
    assert_eq!(h(route::HEADER), None);
    assert_eq!(
        seen.body,
        body.to_string().into_bytes(),
        "a hosted upstream gets the body as sent"
    );

    let raw = wait_events(&rig, 3);
    // MW5-33: the call's record came first, when its block ended, under the
    // id the full record has.
    assert_eq!(raw[0].kind, "tap.call");
    assert_eq!(raw[0].id, "tap-chat-t-toolu_1");
    let ev = last_per_id(&raw);
    assert_eq!(ev.len(), 2, "{ev:?}");
    assert_eq!(ev[0].kind, "tap.request");
    assert_eq!(ev[0].detail["toolsOffered"], 2);
    assert_eq!(ev[0].detail["toolCalls"], 1);
    assert_eq!(ev[0].detail["incomplete"], false);
    assert_eq!(ev[0].detail["inputTokens"], 10);
    assert_eq!(ev[1].kind, "tap.call");
    assert_eq!(ev[1].id, "tap-chat-t-toolu_1");
    assert_eq!(ev[1].detail["paths"], json!(["/p/a.rs"]));
    assert_eq!(ev[1].detail["resultSha256"], Value::Null);
    assert_eq!(ev[1].detail["request"], json!(ev[0].id));

    // The next request carries the result: the call's record comes again,
    // under the same id, with the result's hash; once, however often the
    // history repeats it.
    let next = json!({"model":"claude-x","messages":[
        {"role":"user","content":"read it"},
        {"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"Read","input":{"file_path":"/p/a.rs"}}]},
        {"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"fn main() {}"}]}
    ]});
    for _ in 0..2 {
        send(
            rig.tap.port(),
            "POST",
            &path,
            &[],
            next.to_string().as_bytes(),
        );
    }
    let ev = wait_events(&rig, 6);
    let joined: Vec<&Event> = ev
        .iter()
        .filter(|e| e.kind == "tap.call" && e.detail["resultSha256"] != Value::Null)
        .collect();
    assert_eq!(joined.len(), 1, "{ev:#?}");
    assert_eq!(joined[0].id, "tap-chat-t-toolu_1");
    assert_eq!(joined[0].detail["resultBytes"], 12);

    let all = serde_json::to_string(&ev).unwrap();
    for secret in [
        "SECRET-TOKEN",
        "fn main",
        "read it",
        "oauth-2025",
        "/v1/messages",
        "beta=true",
    ] {
        assert!(!all.contains(secret), "records hold {secret}");
    }
}

#[test]
fn a_stream_cut_mid_call_is_recorded_incomplete_and_the_client_sees_the_cut() {
    let pieces = anthropic_tool_stream()[..3].to_vec();
    let rig = rig(vec![sse_reply(pieces.clone(), true)], false, None);
    let path = format!("/r/{}/anthropic/v1/messages", rig.route);
    let (status, _, got, ended) = send(
        rig.tap.port(),
        "POST",
        &path,
        &[],
        br#"{"model":"claude-x","stream":true}"#,
    );
    assert_eq!(status, 200);
    assert!(!ended, "the client sees a cut, not a clean end");
    assert_eq!(got, pieces.concat());
    let ev = wait_events(&rig, 2);
    assert_eq!(ev[0].detail["incomplete"], true);
    assert_eq!(ev[1].detail["callId"], "toolu_1");
    assert_eq!(ev[1].detail["incomplete"], true);
    assert_eq!(
        rig.tap
            .counters()
            .cut
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

#[test]
fn requests_the_tap_cannot_place_are_refused_with_a_reason_and_never_forwarded() {
    let rig = rig(vec![sse_reply(anthropic_tool_stream(), false)], false, None);
    let other = route::of_token(&"f".repeat(64));
    let cases = [
        ("/anthropic/v1/messages".to_string(), 403, "no derm route"),
        (
            format!("/r/{other}/anthropic/v1/messages"),
            403,
            "no running chat",
        ),
        (
            format!("/r/{}/gemini/v1/x", rig.route),
            404,
            "no upstream named gemini",
        ),
        (
            format!("/r/{}/evil.example/v1", rig.route),
            404,
            "names no upstream",
        ),
        (
            format!("/r/{}/anthropic/v1/../../x", rig.route),
            400,
            "cannot be forwarded",
        ),
        (
            format!("/r/{}/anthropic@evil.example/v1", rig.route),
            404,
            "names no upstream",
        ),
    ];
    for (path, want, why) in cases {
        let (status, _, body, _) = send(rig.tap.port(), "POST", &path, &[], b"{}");
        assert_eq!(status, want, "{path}");
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains(why), "{path}: {text}");
        assert!(
            text.starts_with("{\"error\""),
            "an Anthropic-shaped error: {text}"
        );
    }
    assert!(rig.up.seen.lock().unwrap().is_empty());
    assert!(rig.events.lock().unwrap().is_empty());
    // A WebSocket upgrade is refused, not proxied.
    let (status, _, _, _) = send(
        rig.tap.port(),
        "GET",
        &format!("/r/{}/openai/responses", rig.route),
        &[("upgrade", "websocket"), ("connection", "Upgrade")],
        b"",
    );
    assert_eq!(status, 501);
}

#[test]
fn the_header_form_of_the_route_works_and_is_not_forwarded() {
    let body = sse(&[
        json!({"type":"response.created","response":{"model":"gpt-x"}}),
        json!({"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","call_id":"call_1","name":"shell","arguments":""}}),
        json!({"type":"response.output_item.done","output_index":0,"item":{"type":"function_call","call_id":"call_1","name":"shell","arguments":"{\"command\":[\"ls\"]}"}}),
        json!({"type":"response.completed","response":{"model":"gpt-x","usage":{"input_tokens":3,"output_tokens":4}}}),
    ]);
    let rig = rig(vec![sse_reply(body, false)], false, None);
    let route = rig.route.clone();
    let (status, _, _, _) = send(
        rig.tap.port(),
        "POST",
        "/openai/responses",
        &[(route::HEADER, &route)],
        br#"{"model":"gpt-x","stream":true,"input":"hi"}"#,
    );
    assert_eq!(status, 200);
    let seen = rig.up.seen.lock().unwrap()[0].clone();
    assert_eq!(seen.target, "/v1/responses");
    assert!(!seen
        .headers
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case(route::HEADER)));
    let ev = last_per_id(&wait_events(&rig, 3));
    assert_eq!(ev[1].detail["api"], "openai-responses");
    assert_eq!(ev[1].detail["callId"], "call_1");
}

#[test]
fn errors_and_other_paths_pass_through_untouched_and_unrecorded() {
    let err = Reply {
        status: 429,
        headers: vec![
            ("content-type", "application/json"),
            ("retry-after", "7"),
            ("x-should-retry", "true"),
        ],
        pieces: vec![
            br#"{"type":"error","error":{"type":"rate_limit_error","message":"slow down"}}"#
                .to_vec(),
        ],
        cut: false,
    };
    let rig = rig(vec![err.clone()], false, None);
    let (status, headers, body, _) = send(
        rig.tap.port(),
        "POST",
        &format!("/r/{}/anthropic/v1/messages", rig.route),
        &[],
        b"{}",
    );
    assert_eq!(status, 429);
    assert!(headers.iter().any(|(n, v)| n == "retry-after" && v == "7"));
    assert!(headers
        .iter()
        .any(|(n, v)| n == "x-should-retry" && v == "true"));
    assert_eq!(body, err.pieces[0]);
    let ev = wait_events(&rig, 1);
    assert_eq!(ev[0].detail["status"], 429);
    assert_eq!(ev[0].detail["toolCalls"], 0);
    // count_tokens and HEAD pass, with no record.
    send(
        rig.tap.port(),
        "POST",
        &format!("/r/{}/anthropic/v1/messages/count_tokens", rig.route),
        &[],
        b"{}",
    );
    send(
        rig.tap.port(),
        "HEAD",
        &format!("/r/{}/anthropic/api/hello", rig.route),
        &[],
        b"",
    );
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(rig.events.lock().unwrap().len(), 1);
    assert_eq!(rig.up.seen.lock().unwrap().len(), 3);
    assert_eq!(rig.up.seen.lock().unwrap()[2].method, "HEAD");
}

#[test]
fn an_upstream_that_does_not_answer_is_a_502_with_the_host_only() {
    let mut config = Config::new(
        Arc::new(|_| {
            Some(Chat {
                id: "c".into(),
                harness: "h".into(),
            })
        }),
        Arc::new(|_| {}),
    );
    // A port nothing listens on.
    let dead = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = dead.local_addr().unwrap().port();
    drop(dead);
    let mut table = BTreeMap::new();
    table.insert(
        "anthropic".to_string(),
        Upstream {
            base: format!("http://127.0.0.1:{port}"),
            local: false,
        },
    );
    config.upstreams = table;
    let tap = Tap::start(config).unwrap();
    let r = route::of_token(TOKEN);
    let (status, _, body, _) = send(
        tap.port(),
        "POST",
        &format!("/r/{r}/anthropic/v1/messages?key=SECRET"),
        &[],
        b"{}",
    );
    assert_eq!(status, 502);
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains(&format!("127.0.0.1:{port}")));
    assert!(!text.contains("SECRET") && !text.contains("/v1/messages"));
}

#[test]
fn a_local_upstream_gets_case_94s_fold_and_a_hosted_one_does_not() {
    let reply = Reply {
        status: 200,
        headers: vec![("content-type", "application/json")],
        pieces: vec![br#"{"content":[],"usage":{"input_tokens":1,"output_tokens":1}}"#.to_vec()],
        cut: false,
    };
    let body = json!({"model":"qwen","system":"s","messages":[{"role":"user","content":"hi"},{"role":"system","content":"late note"}]});
    for local in [true, false] {
        let rig = rig(vec![reply.clone()], local, None);
        send(
            rig.tap.port(),
            "POST",
            &format!("/r/{}/anthropic/v1/messages", rig.route),
            &[],
            body.to_string().as_bytes(),
        );
        let sent: Value = serde_json::from_slice(&rig.up.seen.lock().unwrap()[0].body).unwrap();
        let roles: Vec<&str> = sent["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["role"].as_str().unwrap())
            .collect();
        if local {
            assert_eq!(roles, vec!["user"]);
            assert_eq!(sent["system"][1]["text"], "late note");
        } else {
            assert_eq!(sent, body);
        }
    }
}

#[test]
fn content_on_keeps_the_bodies_in_private_files_and_never_a_header() {
    let root = std::env::temp_dir().join(format!("derm-tap-server-content-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let pieces = anthropic_tool_stream();
    let rig = rig(
        vec![sse_reply(pieces.clone(), false)],
        false,
        Some(root.clone()),
    );
    let body = br#"{"model":"claude-x","stream":true,"messages":[{"role":"user","content":"PROMPT-TEXT"}]}"#;
    send(
        rig.tap.port(),
        "POST",
        &format!("/r/{}/anthropic/v1/messages", rig.route),
        &[("authorization", "Bearer SECRET-TOKEN")],
        body,
    );
    let ev = last_per_id(&wait_events(&rig, 3));
    assert_eq!(ev[0].detail["contentKept"], true);
    assert_eq!(ev[1].detail["contentKept"], true);
    let dir = root.join("content/chat-t");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    assert_eq!(files.len(), 2);
    let req = std::fs::read(
        files
            .iter()
            .find(|p| p.to_string_lossy().ends_with(".request"))
            .unwrap(),
    )
    .unwrap();
    let resp = std::fs::read(
        files
            .iter()
            .find(|p| p.to_string_lossy().ends_with(".response"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(req, body);
    assert_eq!(resp, pieces.concat());
    for f in &files {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(std::fs::metadata(f).unwrap().mode() & 0o777, 0o600);
        }
        #[cfg(windows)]
        assert!(
            derm_core::platform::windows::is_private_path(f),
            "{}",
            f.display()
        );
        let name = f.file_name().unwrap().to_str().unwrap();
        assert_eq!(content::parse_name(name).map(|(_, d)| d), Some(2));
        assert!(!String::from_utf8_lossy(&std::fs::read(f).unwrap()).contains("SECRET-TOKEN"));
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn gemini_results_under_an_id_the_cli_made_up_join_by_name_and_order() {
    // Gemini CLI 0.66.0 sends the model's id-less functionCall back in its
    // history with an id of its own (`run_shell_command_<ms>_0`), and the
    // functionResponse under that id (run 4 Nov 2026, contract check tap-gemini).
    let call = json!({"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"run_shell_command","args":{"command":"echo hi"}}}]},"finishReason":"STOP"}]});
    let done = json!({"candidates":[{"content":{"role":"model","parts":[{"text":"done"}]},"finishReason":"STOP"}]});
    let piece = |v: &Value| vec![format!("data: {v}\r\n\r\n").into_bytes()];
    let rig = rig(
        vec![
            sse_reply(piece(&call), false),
            sse_reply(piece(&done), false),
        ],
        false,
        None,
    );
    let path = format!(
        "/r/{}/anthropic/v1beta/models/g:streamGenerateContent?alt=sse",
        rig.route
    );
    send(
        rig.tap.port(),
        "POST",
        &path,
        &[],
        br#"{"contents":[{"role":"user","parts":[{"text":"go"}]}]}"#,
    );
    let next = json!({"contents":[
        {"role":"user","parts":[{"text":"go"}]},
        {"role":"model","parts":[{"functionCall":{"id":"run_shell_command_1793846140818_0","name":"run_shell_command","args":{"command":"echo hi"}}}]},
        {"role":"user","parts":[{"functionResponse":{"id":"run_shell_command_1793846140818_0","name":"run_shell_command","response":{"output":"hi"}}}]}
    ]});
    send(
        rig.tap.port(),
        "POST",
        &path,
        &[],
        next.to_string().as_bytes(),
    );
    // The call is posted when its part ends and again with the reply
    // (MW5-33), then with its result: five records, read as the last copy
    // per id (case 35).
    let ev = last_per_id(&wait_events(&rig, 5));
    let joined: Vec<&Event> = ev
        .iter()
        .filter(|e| e.kind == "tap.call" && e.detail["resultSha256"] != Value::Null)
        .collect();
    assert_eq!(joined.len(), 1, "{ev:#?}");
    assert!(joined[0].detail["callId"]
        .as_str()
        .unwrap()
        .starts_with("gemini-"));
}

/// Mac test w5 retest 4, MW5-20: a Responses stream that comes back typed as
/// something other than `text/event-stream` still gives its calls, its
/// tokens and a true `incomplete`, and the record says which form it read.
#[test]
fn a_stream_typed_otherwise_still_gives_its_calls_and_tokens() {
    let events = [
        json!({"type":"response.created","response":{"model":"gpt-5.6-luna"}}),
        json!({"type":"response.output_item.added","output_index":0,"item":{"type":"custom_tool_call","id":"ctc_1","call_id":"call_s1","name":"exec","input":""}}),
        json!({"type":"response.custom_tool_call_input.delta","output_index":0,"item_id":"ctc_1","delta":"sleep 5"}),
        json!({"type":"response.output_item.done","output_index":0,"item":{"type":"custom_tool_call","id":"ctc_1","call_id":"call_s1","name":"exec","input":"sleep 5"}}),
        json!({"type":"response.completed","response":{"model":"gpt-5.6-luna","usage":{"input_tokens":7000,"output_tokens":30}}}),
    ];
    let pieces = sse(&events);
    let untyped = |cut: bool, pieces: Vec<Vec<u8>>| Reply {
        status: 200,
        headers: vec![("content-type", "text/plain; charset=utf-8")],
        pieces,
        cut,
    };
    let rig = rig(
        vec![
            untyped(false, pieces.clone()),
            untyped(true, pieces[..3].to_vec()),
        ],
        false,
        None,
    );
    let path = format!("/r/{}/openai/responses", rig.route);
    let body = json!({"model":"gpt-5.6-luna","stream":true,"input":[{"type":"additional_tools","role":"developer","tools":[{"type":"custom","name":"exec"},{"type":"function","name":"view_image"}]}]});
    let (status, _, got, _) = send(
        rig.tap.port(),
        "POST",
        &path,
        &[],
        body.to_string().as_bytes(),
    );
    assert_eq!(status, 200);
    assert_eq!(got, pieces.concat(), "the body passes byte for byte");
    let ev = wait_events(&rig, 2);
    let req = ev.iter().find(|e| e.kind == "tap.request").unwrap();
    let d = &req.detail;
    assert_eq!(d["toolCalls"], 1, "{d}");
    assert_eq!(d["inputTokens"], 7000, "{d}");
    assert_eq!(d["toolsOffered"], 2, "{d}");
    assert_eq!(d["incomplete"], false, "{d}");
    assert_eq!(d["responseForm"], "stream-untyped", "{d}");
    assert!(ev
        .iter()
        .any(|e| e.kind == "tap.call" && e.detail["callId"] == "call_s1"));

    // The same stream cut early: incomplete, as a typed stream would be.
    let _ = send(
        rig.tap.port(),
        "POST",
        &path,
        &[],
        body.to_string().as_bytes(),
    );
    let ev = wait_events(&rig, 4);
    let req = ev
        .iter()
        .filter(|e| e.kind == "tap.request")
        .nth(1)
        .unwrap();
    assert_eq!(req.detail["incomplete"], true, "{}", req.detail);
}

/// FP4-S4 (security review of fix pass 4): a typed stream whose one event
/// passes MAX_PARSE (32 MiB) stops the reader (`sse.rs` `overflowed`), so
/// its completion is never seen. Before 2acfcb1 the record said
/// `incomplete: true` (`event_stream && 2xx && !complete`); now the form is
/// `unparsed`, which is not a stream, so the record says `incomplete: false`.
#[test]
fn fp4_s4_an_overflowed_stream_stays_incomplete() {
    let big = "y".repeat(derm_tap::apis::MAX_PARSE + 1024);
    let pieces = vec![
        sse(&[json!({"type":"response.created","response":{"model":"gpt-x"}})]).concat(),
        format!("event: response.output_text.delta\ndata: {{\"type\":\"response.output_text.delta\",\"delta\":\"{big}\"}}\n\n").into_bytes(),
    ];
    let rig = rig(vec![sse_reply(pieces, false)], false, None);
    let path = format!("/r/{}/openai/responses", rig.route);
    let body = json!({"model":"gpt-x","stream":true,"input":[]});
    let (status, _, _, _) = send(
        rig.tap.port(),
        "POST",
        &path,
        &[],
        body.to_string().as_bytes(),
    );
    assert_eq!(status, 200);
    let ev = wait_events(&rig, 1);
    let req = ev.iter().find(|e| e.kind == "tap.request").unwrap();
    assert_eq!(req.detail["incomplete"], true, "{}", req.detail);
}

/// FP4-S6: an untyped body that is all ASCII whitespace so far is scanned
/// from its start on every feed (`meaningful(&self.body)`), so an upstream
/// that sends whitespace in small pieces costs the tap quadratic CPU, up to
/// MAX_PARSE (32 MiB).
#[test]
fn fp4_s6_leading_whitespace_costs_linear_time() {
    use derm_tap::apis::ResponseParser;
    use derm_tap::record::Api;
    let n = 200_000;
    let mut p = ResponseParser::new(Api::OpenAiResponses, false, "g");
    let started = std::time::Instant::now();
    for _ in 0..n {
        p.feed(b" ");
    }
    let took = started.elapsed();
    assert!(
        took < Duration::from_secs(1),
        "{n} bytes of whitespace took {took:?}"
    );
}

fn json_reply(body: &Value) -> Reply {
    Reply {
        status: 200,
        headers: vec![("content-type", "application/json")],
        pieces: vec![body.to_string().into_bytes()],
        cut: false,
    }
}

/// Fix pass 6 (FP5R-1, FP5R-2): Codex 0.163.0's Code Mode `exec` can yield
/// and leave its cell running; its result's first line says so (`Script
/// running with cell ID <id>`, `core/src/tools/code_mode/mod.rs:302-316`),
/// and `wait` names the cell in its `cell_id` argument (`wait_spec.rs:12`).
/// The tap records the cell and whether the header says it runs, from every
/// output the request carries for the call, so a cell's own `notify()` text
/// that mimics a closing header cannot close it. In another harness a tool
/// named `exec` gets neither field.
#[test]
fn fp6_the_tap_records_a_code_mode_cell_and_whether_it_runs() {
    let exec_reply = json!({"model":"gpt-5.6-luna","output":[
        {"type":"custom_tool_call","call_id":"call_A","name":"exec","input":"await tools.exec_command({cmd:'sleep 5'})"}
    ]});
    let wait_reply = json!({"model":"gpt-5.6-luna","output":[
        {"type":"function_call","call_id":"call_W","name":"wait","arguments":"{\"cell_id\":\"7\",\"yield_time_ms\":10000}"}
    ]});
    let done_reply = json!({"model":"gpt-5.6-luna","output":[
        {"type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}
    ]});
    let rig = rig_for(
        "codex",
        vec![
            json_reply(&exec_reply),
            json_reply(&wait_reply),
            json_reply(&done_reply),
        ],
        false,
        None,
    );
    let path = format!("/r/{}/openai/responses", rig.route);
    let call_a = json!({"type":"custom_tool_call","call_id":"call_A","name":"exec","input":"x"});
    // The cell's own notify() output comes first, mimicking a closing
    // header; Codex's own header says the cell runs.
    let notify = json!({"type":"custom_tool_call_output","call_id":"call_A","output":"Script completed\nWall time 0.0 seconds\nOutput:\n"});
    let yielded = json!({"type":"custom_tool_call_output","call_id":"call_A","output":[
        {"type":"input_text","text":"Script running with cell ID 7\nWall time 10.0 seconds\nOutput:\n"}
    ]});
    let call_w = json!({"type":"function_call","call_id":"call_W","name":"wait","arguments":"{\"cell_id\":\"7\"}"});
    let waited = json!({"type":"function_call_output","call_id":"call_W","output":"Script completed\nWall time 4.1 seconds\nOutput:\n"});
    let bodies = [
        json!({"model":"gpt-5.6-luna","input":[{"role":"user","content":"go"}]}),
        json!({"model":"gpt-5.6-luna","input":[{"role":"user","content":"go"}, call_a, notify, yielded]}),
        json!({"model":"gpt-5.6-luna","input":[{"role":"user","content":"go"}, call_a, notify, yielded, call_w, waited]}),
    ];
    for b in &bodies {
        let (status, _, _, _) = send(rig.tap.port(), "POST", &path, &[], b.to_string().as_bytes());
        assert_eq!(status, 200);
    }
    let ev = wait_events(&rig, 7);
    let calls: Vec<&Event> = ev.iter().filter(|e| e.kind == "tap.call").collect();
    let last = |id: &str| {
        calls
            .iter()
            .rev()
            .find(|e| e.detail["callId"] == id)
            .unwrap_or_else(|| panic!("no record for {id}: {ev:#?}"))
            .detail
            .clone()
    };
    let a = last("call_A");
    assert_ne!(a["resultSha256"], Value::Null, "{a}");
    assert_eq!(a["codeStatus"], "running", "{a}");
    assert_eq!(a["cellId"], "7", "{a}");
    let first_w = calls
        .iter()
        .find(|e| e.detail["callId"] == "call_W")
        .unwrap()
        .detail
        .clone();
    assert_eq!(first_w["cellId"], "7", "{first_w}");
    assert!(first_w.get("codeStatus").is_none(), "{first_w}");
    let w = last("call_W");
    assert_eq!(w["codeStatus"], "ended", "{w}");
    assert_eq!(w["cellId"], "7", "{w}");

    // The same exchange in a Claude Code chat: no cell fields.
    let rig = rig_for(
        "claude-code",
        vec![
            json_reply(&exec_reply),
            json_reply(&wait_reply),
            json_reply(&done_reply),
        ],
        false,
        None,
    );
    let path = format!("/r/{}/openai/responses", rig.route);
    for b in &bodies {
        let _ = send(rig.tap.port(), "POST", &path, &[], b.to_string().as_bytes());
    }
    let ev = wait_events(&rig, 7);
    for e in ev.iter().filter(|e| e.kind == "tap.call") {
        assert!(
            e.detail.get("cellId").is_none() && e.detail.get("codeStatus").is_none(),
            "{}",
            e.detail
        );
    }
}

/// Mac test w5 retest 9, MW5-33: Codex runs a call as soon as its item is
/// done in the stream, while the reply keeps streaming, and the tap stamped
/// `tap.call` only once the whole reply had been read, so a shell Codex
/// forked before then found no call open. The call is stamped when its item
/// ends; the request record keeps the reply's end.
#[test]
fn mw5_33_a_call_is_stamped_when_its_item_ends_not_when_the_reply_does() {
    let mut body = sse(&[
        json!({"type":"response.created","response":{"model":"gpt-x"}}),
        json!({"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","call_id":"call_early","name":"shell","arguments":""}}),
        json!({"type":"response.output_item.done","output_index":0,"item":{"type":"function_call","call_id":"call_early","name":"shell","arguments":"{\"command\":[\"sleep\",\"20\"]}"}}),
    ]);
    body.push(PAUSE.to_vec());
    body.extend(sse(&[
        json!({"type":"response.output_item.done","output_index":1,"item":{"type":"function_call","call_id":"call_late","name":"shell","arguments":"{\"command\":[\"ls\"]}"}}),
        json!({"type":"response.completed","response":{"model":"gpt-x","usage":{"input_tokens":3,"output_tokens":4}}}),
    ]));
    let rig = rig(vec![sse_reply(body, false)], false, None);
    let (status, _, _, _) = send(
        rig.tap.port(),
        "POST",
        &format!("/r/{}/openai/responses", rig.route),
        &[],
        br#"{"model":"gpt-x","stream":true,"input":"hi"}"#,
    );
    assert_eq!(status, 200);
    let ev = wait_events(&rig, 3);
    let at = |id: &str| {
        ev.iter()
            .find(|e| e.detail["callId"] == id)
            .unwrap_or_else(|| panic!("no record for {id}: {ev:?}"))
            .at
    };
    let request = ev
        .iter()
        .find(|e| e.detail.get("callId").is_none())
        .expect("the request's record")
        .at;
    let (early, late) = (at("call_early"), at("call_late"));
    assert!(
        request - early >= 1_000,
        "the early call is stamped before the pause: call {early}, reply end {request}"
    );
    assert!(
        late >= early + 1_000,
        "the late call after it: {early} {late}"
    );
    assert!(late <= request);
}

/// T3 end to end: the provider's request id is read from the header each
/// vendor's own client reads (`request-id` for Anthropic,
/// `@anthropic-ai/sdk` 1.22.0 `src/internal/parse.ts:160`; `x-request-id`
/// for the Responses API, Codex 0.163.0 `codex-api/src/sse/responses.rs:35,
/// 59-63`), kept only as an id (case 114, C-G5-7); `firstByteMs` is the time
/// to the reply's first body byte, never past `durationMs`; and the cache
/// split and the stop reason reach the record. The SDK's recorded-format
/// fixture is the body.
#[test]
fn t3_sdk_fixture_stand_in_the_request_record_has_the_split_the_stop_reason_the_id_and_the_first_byte(
) {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/fixtures/tap/");
    let text =
        std::fs::read_to_string(format!("{root}anthropic-sdk.message-delta-fields.sse")).unwrap();
    let pieces: Vec<Vec<u8>> = text
        .lines()
        .map(|l| format!("{l}\n").into_bytes())
        .chain(std::iter::once(b"\n".to_vec()))
        .collect();
    let reply = |id: &'static str| Reply {
        status: 200,
        headers: vec![
            ("content-type", "text/event-stream"),
            ("request-id", id),
            ("x-request-id", "req_not_the_anthropic_one"),
            ("anthropic-organization-id", "org-SECRET-ORG"),
        ],
        pieces: pieces.clone(),
        cut: false,
    };
    let rig = rig(
        vec![
            reply("req_018EeWyXxfu5pfWkrYcMdjWG"),
            reply("Bearer sk-ant-oat01-SECRET-TOKEN"),
        ],
        false,
        None,
    );
    let path = format!("/r/{}/anthropic/v1/messages", rig.route);
    let body = json!({"model":"claude-sonnet-4-5","stream":true,"messages":[]});
    for _ in 0..2 {
        let (status, _, _, ended) = send(
            rig.tap.port(),
            "POST",
            &path,
            &[],
            body.to_string().as_bytes(),
        );
        assert_eq!(status, 200);
        assert!(ended);
    }
    let ev = wait_events(&rig, 2);
    let reqs: Vec<&Event> = ev.iter().filter(|e| e.kind == "tap.request").collect();
    assert_eq!(reqs.len(), 2, "{ev:?}");
    let d = &reqs[0].detail;
    assert_eq!(d["inputTokens"], 59, "{d}");
    assert_eq!(d["cacheReadTokens"], 7, "{d}");
    assert_eq!(d["cacheWriteTokens"], 12, "{d}");
    assert_eq!(d["outputTokens"], 8, "{d}");
    assert_eq!(d["stopReason"], "end_turn", "{d}");
    assert_eq!(
        d["providerRequestId"], "req_018EeWyXxfu5pfWkrYcMdjWG",
        "{d}"
    );
    let first = d["firstByteMs"].as_u64().expect("firstByteMs");
    assert!(first <= d["durationMs"].as_u64().unwrap(), "{d}");
    // A header value that is no id is not kept, and no other header is.
    let d = &reqs[1].detail;
    assert_eq!(d["providerRequestId"], Value::Null, "{d}");
    let all = serde_json::to_string(&ev).unwrap();
    assert!(!all.contains("SECRET"), "{all}");
    assert!(!all.contains("req_not_the_anthropic_one"), "{all}");
}

/// The Responses API's id comes from `x-request-id`, as Codex reads it.
#[test]
fn t3_a_responses_reply_takes_its_id_from_x_request_id() {
    let events = [
        json!({"type":"response.created","response":{"id":"resp_1"}}),
        json!({"type":"response.completed","response":{"id":"resp_1","usage":{"input_tokens":100,"input_tokens_details":{"cached_tokens":40,"cache_write_tokens":60},"output_tokens":10,"output_tokens_details":{"reasoning_tokens":5},"total_tokens":110}}}),
    ];
    let rig = rig_for(
        "codex",
        vec![Reply {
            status: 200,
            headers: vec![
                ("content-type", "text/event-stream"),
                ("x-request-id", "req_9f2c4e1b6a7d4c3e8f0a1b2c3d4e5f60"),
                ("request-id", "req_not_the_openai_one"),
            ],
            pieces: sse(&events),
            cut: false,
        }],
        false,
        None,
    );
    let path = format!("/r/{}/openai/responses", rig.route);
    let body = json!({"model":"gpt-5.6-luna","stream":true,"input":[]});
    let (status, _, _, _) = send(
        rig.tap.port(),
        "POST",
        &path,
        &[],
        body.to_string().as_bytes(),
    );
    assert_eq!(status, 200);
    let ev = wait_events(&rig, 1);
    let d = &ev.iter().find(|e| e.kind == "tap.request").unwrap().detail;
    assert_eq!(
        d["providerRequestId"], "req_9f2c4e1b6a7d4c3e8f0a1b2c3d4e5f60",
        "{d}"
    );
    assert_eq!(d["inputTokens"], 100, "{d}");
    assert_eq!(d["cacheReadTokens"], 40, "{d}");
    assert_eq!(d["cacheWriteTokens"], 60, "{d}");
    assert_eq!(d["stopReason"], "completed", "{d}");
    assert!(d["firstByteMs"].is_u64(), "{d}");
}

/// An upstream that does not answer: no first byte, no id, no stop reason.
#[test]
fn t3_no_answer_means_no_first_byte_and_no_id() {
    let dead = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", dead.local_addr().unwrap());
    drop(dead);
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    let route = route::of_token(TOKEN);
    let want = route.clone();
    let mut config = Config::new(
        Arc::new(move |r: &str| {
            (r == want).then(|| Chat {
                id: "chat-t".into(),
                harness: "claude-code".into(),
            })
        }),
        Arc::new(move |e: Vec<Event>| sink.lock().unwrap().extend(e)),
    );
    let mut table = BTreeMap::new();
    table.insert("anthropic".to_string(), Upstream { base, local: false });
    config.upstreams = table;
    let tap = Tap::start(config).unwrap();
    let path = format!("/r/{route}/anthropic/v1/messages");
    let (status, _, _, _) = send(tap.port(), "POST", &path, &[], b"{\"model\":\"m\"}");
    assert_eq!(status, 502);
    let mut d = Value::Null;
    for _ in 0..200 {
        if let Some(e) = events.lock().unwrap().first() {
            d = e.detail.clone();
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(d["firstByteMs"], Value::Null, "{d}");
    assert_eq!(d["providerRequestId"], Value::Null, "{d}");
    assert_eq!(d["stopReason"], Value::Null, "{d}");
    assert_eq!(d["cacheReadTokens"], Value::Null, "{d}");
}

/// A Messages stream for the timing tests: `message_start` with the split,
/// then the end. Hand-shaped in the streaming guide's events.
fn timed_stream(pause_at: usize) -> Vec<Vec<u8>> {
    let mut pieces = sse(&[
        json!({"type":"message_start","message":{"model":"claude-x","usage":{"input_tokens":10,"cache_read_input_tokens":20,"cache_creation_input_tokens":30,"output_tokens":1}}}),
        json!({"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}),
        json!({"type":"message_stop"}),
    ]);
    pieces.insert(pause_at, PAUSE.to_vec());
    pieces
}

fn one_anthropic_request(rig: &Rig) -> Value {
    let path = format!("/r/{}/anthropic/v1/messages", rig.route);
    let (status, _, _, ended) = send(
        rig.tap.port(),
        "POST",
        &path,
        &[],
        br#"{"model":"claude-x","stream":true}"#,
    );
    assert_eq!(status, 200);
    assert!(ended);
    let ev = wait_events(rig, 1);
    ev.iter()
        .find(|e| e.kind == "tap.request")
        .expect("a tap.request")
        .detail
        .clone()
}

/// Review B B1: `firstByteMs` is taken when the first body byte arrives,
/// not at the end of the reply. The upstream sends the first event, then
/// waits 1.5 s (`PAUSE`), then the rest: the first byte comes at least a
/// second before the end.
#[test]
fn b1_hand_shaped_stand_in_first_byte_comes_before_a_pause_in_the_body_not_at_its_end() {
    let rig = rig(vec![sse_reply(timed_stream(1), false)], false, None);
    let d = one_anthropic_request(&rig);
    let first = d["firstByteMs"].as_u64().expect("firstByteMs");
    let total = d["durationMs"].as_u64().unwrap();
    assert!(first + 1_000 <= total, "{d}");
    assert_eq!(d["stopReason"], "end_turn", "{d}");
}

/// Review B B1: and it counts the wait before the first byte. The
/// upstream sends its head, waits 1.5 s, then the body: `firstByteMs` is
/// at least a second, never 0.
#[test]
fn b1_hand_shaped_stand_in_first_byte_counts_a_pause_before_the_body() {
    let rig = rig(vec![sse_reply(timed_stream(0), false)], false, None);
    let d = one_anthropic_request(&rig);
    let first = d["firstByteMs"].as_u64().expect("firstByteMs");
    assert!(first >= 1_000, "{d}");
    assert!(first <= d["durationMs"].as_u64().unwrap(), "{d}");
}

/// Review B B3: Chat Completions takes its id from `x-request-id`
/// (openai-python 3.73.0 `_response.py:282`), not `request-id`.
/// Hand-shaped chunks in llama.cpp's recorded usage form.
#[test]
fn b3_hand_shaped_stand_in_a_chat_completions_reply_takes_its_id_from_x_request_id() {
    let chunks = [
        json!({"model":"qwen27b-q4","choices":[{"index":0,"delta":{"role":"assistant","content":"ok"}}]}),
        json!({"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"completion_tokens":3,"prompt_tokens":50,"total_tokens":53,"prompt_tokens_details":{"cached_tokens":32}}}),
    ];
    let mut pieces: Vec<Vec<u8>> = chunks
        .iter()
        .map(|c| format!("data: {c}\n\n").into_bytes())
        .collect();
    pieces.push(b"data: [DONE]\n\n".to_vec());
    let rig = rig_for(
        "pi",
        vec![Reply {
            status: 200,
            headers: vec![
                ("content-type", "text/event-stream"),
                ("x-request-id", "req_7d1e0c2b3a4f5e6d7c8b9a0f1e2d3c4b"),
                ("request-id", "req_not_the_chat_one"),
            ],
            pieces,
            cut: false,
        }],
        true,
        None,
    );
    let path = format!("/r/{}/openai/chat/completions", rig.route);
    let (status, _, _, _) = send(
        rig.tap.port(),
        "POST",
        &path,
        &[],
        br#"{"model":"qwen27b-q4","stream":true,"messages":[]}"#,
    );
    assert_eq!(status, 200);
    let ev = wait_events(&rig, 1);
    let d = &ev.iter().find(|e| e.kind == "tap.request").unwrap().detail;
    assert_eq!(
        d["providerRequestId"], "req_7d1e0c2b3a4f5e6d7c8b9a0f1e2d3c4b",
        "{d}"
    );
    assert_eq!(d["stopReason"], "stop", "{d}");
    assert_eq!(d["cacheReadTokens"], 32, "{d}");
    let all = serde_json::to_string(&ev).unwrap();
    assert!(!all.contains("req_not_the_chat_one"), "{all}");
}

/// Review B B4: a stream cut after `message_start` keeps, end to end, the
/// id and the first byte, has no stop reason, and is `incomplete`.
#[test]
fn b4_hand_shaped_stand_in_a_cut_stream_keeps_the_id_and_first_byte_and_has_no_stop_reason() {
    let pieces = anthropic_tool_stream()[..3].to_vec();
    let rig = rig(
        vec![Reply {
            status: 200,
            headers: vec![
                ("content-type", "text/event-stream"),
                ("request-id", "req_011CutStreamFixture000001"),
            ],
            pieces,
            cut: true,
        }],
        false,
        None,
    );
    let path = format!("/r/{}/anthropic/v1/messages", rig.route);
    let (status, _, _, ended) = send(
        rig.tap.port(),
        "POST",
        &path,
        &[],
        br#"{"model":"claude-x","stream":true}"#,
    );
    assert_eq!(status, 200);
    assert!(!ended);
    let ev = wait_events(&rig, 2);
    let d = &ev.iter().find(|e| e.kind == "tap.request").unwrap().detail;
    assert_eq!(d["incomplete"], true, "{d}");
    assert_eq!(
        d["providerRequestId"], "req_011CutStreamFixture000001",
        "{d}"
    );
    assert!(d["firstByteMs"].is_u64(), "{d}");
    assert_eq!(d["stopReason"], Value::Null, "{d}");
    assert_eq!(d["inputTokens"], 10, "{d}");
    assert_eq!(d["cacheReadTokens"], Value::Null, "{d}");
}

/// Synthetic keys (never a real one) at the vendors' lengths: Anthropic's
/// `sk-ant-oat01-` (about 108 bytes) and a gateway key with no known
/// prefix, each sent by the harness and echoed back by the upstream as
/// `request-id`.
const F1_OAUTH: &str = "sk-ant-oat01-Zq7_Xw3-Lp9mT2vBZq7_Xw3-Lp9mT2vBZq7_Xw3-Lp9mT2vBZq7_Xw3-Lp9mT2vBZq7_Xw3-Lp9mT2vBZq7_Xw3-Lp9m";
const F1_GATEWAY: &str = "gwlive_Zq7Xw3Lp9mT2vBZq7Xw3Lp9mT2vBZq7Xw3Lp9mT2vBZq7Xw3Lp";

/// Review A F1 (case 114): an upstream that echoes the request's own
/// credential as `request-id` (a debug proxy, a local gateway) gets
/// nothing into the record, bare key or not.
#[test]
fn f1_hand_shaped_stand_in_an_upstream_that_echoes_the_key_as_request_id_records_no_id() {
    assert!(F1_OAUTH.len() >= 100 && F1_OAUTH.len() <= 128);
    let reply = |id: &'static str| Reply {
        status: 200,
        headers: vec![("content-type", "text/event-stream"), ("request-id", id)],
        pieces: anthropic_tool_stream(),
        cut: false,
    };
    let rig = rig(vec![reply(F1_OAUTH), reply(F1_GATEWAY)], false, None);
    let path = format!("/r/{}/anthropic/v1/messages", rig.route);
    let bearer = format!("Bearer {F1_OAUTH}");
    let sends: [&[(&str, &str)]; 2] = [
        &[("authorization", bearer.as_str())],
        &[("x-api-key", F1_GATEWAY)],
    ];
    for headers in sends {
        let (status, _, _, _) = send(
            rig.tap.port(),
            "POST",
            &path,
            headers,
            br#"{"model":"claude-x","stream":true}"#,
        );
        assert_eq!(status, 200);
    }
    let mut ev = Vec::new();
    for _ in 0..200 {
        ev = rig.events.lock().unwrap().clone();
        if ev.iter().filter(|e| e.kind == "tap.request").count() >= 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let reqs: Vec<&Event> = ev.iter().filter(|e| e.kind == "tap.request").collect();
    assert_eq!(reqs.len(), 2, "{ev:?}");
    assert_eq!(reqs[0].detail["providerRequestId"], Value::Null);
    assert_eq!(reqs[1].detail["providerRequestId"], Value::Null);
    let all = serde_json::to_string(&ev).unwrap();
    assert!(!all.contains("Zq7"), "{all}");
}

/// Synthetic keys (never a real one) with no known prefix, as a gateway in
/// front of a provider would hand out: Azure API Management's subscription
/// key is 32 hex characters.
const R2_APIM: &str = "7d1e0c2b3a4f5e6dZq7Xw3Lp9mT2vB4c";
const R2_AUTH: &str = "xak_Zq7Xw3Lp9mT2vBZq7Xw3Lp9mT2vBZq7Xw3Lp9mT2vB";
const R2_BEARER: &str = "gwlive_Zq7Xw3Lp9mT2vBZq7Xw3Lp9mT2vBZq7Xw3Lp9mT2vBzz";

/// Fix round 2, R2 (case 114, defence in depth): an upstream that echoes
/// the request's key as `request-id` gets nothing into the record when the
/// key came in a header named like a key or an auth value that
/// `secret_like` does not list (`Ocp-Apim-Subscription-Key`,
/// `X-Auth-Key`), or when the echo is in another letter case. Hand-shaped
/// stand-in stream (`anthropic_tool_stream`).
#[test]
fn r2_hand_shaped_stand_in_an_upstream_echoing_a_key_from_any_key_header_records_no_id() {
    let upper = R2_BEARER.to_ascii_uppercase();
    let upper: &'static str = Box::leak(upper.into_boxed_str());
    let reply = |id: &'static str| Reply {
        status: 200,
        headers: vec![("content-type", "text/event-stream"), ("request-id", id)],
        pieces: anthropic_tool_stream(),
        cut: false,
    };
    let rig = rig(
        vec![reply(R2_APIM), reply(R2_AUTH), reply(upper)],
        false,
        None,
    );
    let path = format!("/r/{}/anthropic/v1/messages", rig.route);
    let bearer = format!("Bearer {R2_BEARER}");
    let sends: [&[(&str, &str)]; 3] = [
        &[("Ocp-Apim-Subscription-Key", R2_APIM)],
        &[("X-Auth-Key", R2_AUTH)],
        &[("authorization", bearer.as_str())],
    ];
    for headers in sends {
        let (status, _, _, _) = send(
            rig.tap.port(),
            "POST",
            &path,
            headers,
            br#"{"model":"claude-x","stream":true}"#,
        );
        assert_eq!(status, 200);
    }
    let mut ev = Vec::new();
    for _ in 0..200 {
        ev = rig.events.lock().unwrap().clone();
        if ev.iter().filter(|e| e.kind == "tap.request").count() >= 3 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let reqs: Vec<&Event> = ev.iter().filter(|e| e.kind == "tap.request").collect();
    assert_eq!(reqs.len(), 3, "{ev:?}");
    for r in &reqs {
        assert_eq!(r.detail["providerRequestId"], Value::Null, "{}", r.detail);
    }
    let all = serde_json::to_string(&ev).unwrap().to_ascii_lowercase();
    assert!(!all.contains("zq7"), "{all}");
}

// T3 from recorded streams (L1 must 3): each body the VM's tap kept in run
// r-20261218-1421 (Claude Code 2.1.322, Codex 0.167.2, llama.cpp b13004
// through llama-swap; `contracts/fixtures/tap/README.md`), replayed through
// the tap from a fake upstream with the response headers the VM's record
// shows. The record must hold what the VM's own record held (the step's
// FIELDS lines): the split, the stop reason and the id exactly, and a first
// byte no later than the end (its value is this machine's timing).

/// The body of a recorded fixture: the file below its `: ` comment lines,
/// sent in pieces of one line, as an upstream would.
fn recorded_pieces(name: &str) -> Vec<Vec<u8>> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/fixtures/tap/");
    let text = std::fs::read_to_string(format!("{root}{name}")).unwrap();
    let body: Vec<&str> = text
        .split_inclusive('\n')
        .skip_while(|l| l.starts_with(": "))
        .collect();
    assert!(body[0].starts_with("event:") || body[0].starts_with("data:"));
    body.iter().map(|l| l.as_bytes().to_vec()).collect()
}

fn replay_recorded(
    harness: &'static str,
    local: bool,
    name: &str,
    path: &str,
    headers: Vec<(&'static str, &'static str)>,
) -> Value {
    let mut headers = headers;
    headers.insert(0, ("content-type", "text/event-stream"));
    let rig = rig_for(
        harness,
        vec![Reply {
            status: 200,
            headers,
            pieces: recorded_pieces(name),
            cut: false,
        }],
        local,
        None,
    );
    let path = format!("/r/{}{path}", rig.route);
    let (status, _, _, ended) = send(
        rig.tap.port(),
        "POST",
        &path,
        &[],
        br#"{"model":"m","stream":true}"#,
    );
    assert_eq!(status, 200);
    assert!(ended);
    let ev = wait_events(&rig, 1);
    let reqs: Vec<&Event> = ev.iter().filter(|e| e.kind == "tap.request").collect();
    assert_eq!(reqs.len(), 1, "{ev:?}");
    let d = reqs[0].detail.clone();
    assert_eq!(d["status"], 200, "{d}");
    assert_eq!(d["incomplete"], false, "{d}");
    let first = d["firstByteMs"].as_u64().expect("firstByteMs");
    assert!(first <= d["durationMs"].as_u64().unwrap(), "{d}");
    d
}

/// Claude Code 2.1.322: the VM's record held inputTokens 17247,
/// cacheReadTokens 0, cacheWriteTokens 17245, stopReason end_turn and
/// providerRequestId req_011Ci9Lvu3bp7S79H3C4hePa (the `request-id` header,
/// kept whole).
#[test]
fn t3_recorded_claude_code_2_1_322_reply_gives_the_vms_record() {
    let d = replay_recorded(
        "claude-code",
        false,
        "claude-code-2.1.322.messages.sse",
        "/anthropic/v1/messages",
        vec![("request-id", "req_011Ci9Lvu3bp7S79H3C4hePa")],
    );
    assert_eq!(d["api"], "anthropic-messages", "{d}");
    assert_eq!(d["inputTokens"], 17247, "{d}");
    assert_eq!(d["cacheReadTokens"], 0, "{d}");
    assert_eq!(d["cacheWriteTokens"], 17245, "{d}");
    assert_eq!(d["stopReason"], "end_turn", "{d}");
    assert_eq!(
        d["providerRequestId"], "req_011Ci9Lvu3bp7S79H3C4hePa",
        "{d}"
    );
}

/// Codex 0.167.2: inputTokens 10007, cacheReadTokens 0, cacheWriteTokens 0
/// (given as 0, so not null), stopReason completed; providerRequestId was
/// null in the VM (no id-shaped `x-request-id` reached the record; the
/// headers were not logged), so none is sent here.
#[test]
fn t3_recorded_codex_0_167_2_reply_gives_the_vms_record() {
    let d = replay_recorded(
        "codex",
        false,
        "codex-0.167.2.responses.sse",
        "/openai/responses",
        vec![],
    );
    assert_eq!(d["api"], "openai-responses", "{d}");
    assert_eq!(d["inputTokens"], 10007, "{d}");
    assert_eq!(d["cacheReadTokens"], 0, "{d}");
    assert_eq!(d["cacheWriteTokens"], 0, "{d}");
    assert_eq!(d["stopReason"], "completed", "{d}");
    assert_eq!(d["providerRequestId"], Value::Null, "{d}");
}

/// llama.cpp b13004 through llama-swap (L1 must 3's open-weight check),
/// exactly which of the five arrive: cacheReadTokens (0 cold, 2682 warm),
/// stopReason and firstByteMs arrive; cacheWriteTokens does not (llama.cpp
/// counts no cache write) and providerRequestId does not (llama-server
/// sends no request id), each null, as in the VM's records.
#[test]
fn t3_recorded_llama_cpp_replies_give_the_vms_records() {
    for (name, path, api, read, stop) in [
        (
            "llamacpp-b13004.chat-1.sse",
            "/openai/chat/completions",
            "openai-chat",
            0,
            "stop",
        ),
        (
            "llamacpp-b13004.chat-2.sse",
            "/openai/chat/completions",
            "openai-chat",
            2682,
            "stop",
        ),
        (
            "llamacpp-b13004.messages-1.sse",
            "/anthropic/v1/messages",
            "anthropic-messages",
            2682,
            "end_turn",
        ),
        (
            "llamacpp-b13004.messages-2.sse",
            "/anthropic/v1/messages",
            "anthropic-messages",
            2682,
            "end_turn",
        ),
    ] {
        let d = replay_recorded("pi", true, name, path, vec![]);
        assert_eq!(d["api"], api, "{name} {d}");
        assert_eq!(d["inputTokens"], 2686, "{name} {d}");
        assert_eq!(d["cacheReadTokens"], read, "{name} {d}");
        assert!(
            d.get("cacheWriteTokens").is_some_and(Value::is_null),
            "{name} {d}"
        );
        assert_eq!(d["stopReason"], stop, "{name} {d}");
        assert!(
            d.get("providerRequestId").is_some_and(Value::is_null),
            "{name} {d}"
        );
    }
}
