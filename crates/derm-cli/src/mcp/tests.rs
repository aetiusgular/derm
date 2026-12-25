use super::*;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::Instant;

/// An agent's end of the relay, and a stand-in for the daemon behind it.
struct Rig {
    to: Option<Sender<Vec<u8>>>,
    from: Receiver<Value>,
    daemon: Arc<Mutex<Daemon>>,
    relay: Option<std::thread::JoinHandle<()>>,
}

#[derive(Default)]
struct Daemon {
    away: bool,
    version: u64,
    tools: Vec<Value>,
    page: usize,
    asked: Vec<Value>,
    calls: Vec<Value>,
}

struct Lines(Receiver<Vec<u8>>, Vec<u8>, usize);

impl Read for Lines {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.2 == self.1.len() {
            match self.0.recv() {
                Ok(line) => (self.1, self.2) = (line, 0),
                Err(_) => return Ok(0),
            }
        }
        let n = buf.len().min(self.1.len() - self.2);
        buf[..n].copy_from_slice(&self.1[self.2..self.2 + n]);
        self.2 += n;
        Ok(n)
    }
}

struct Said(Sender<Value>, Vec<u8>);

impl Write for Said {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.1.extend_from_slice(buf);
        while let Some(end) = self.1.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.1.drain(..=end).collect();
            let _ = self.0.send(serde_json::from_slice(&line).unwrap());
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn tool(name: &str) -> Value {
    json!({"name": name, "inputSchema": {"type": "object"}})
}

impl Rig {
    fn new(names: &[&str]) -> Rig {
        let daemon = Arc::new(Mutex::new(Daemon {
            tools: names.iter().map(|n| tool(n)).collect(),
            page: 100,
            ..Daemon::default()
        }));
        let its = daemon.clone();
        let ask: Ask = Arc::new(move |request, _| {
            let mut d = held(&its);
            d.asked.push(request.clone());
            if d.away {
                return Err(No::Away("daemon unreachable (ENOENT)".into()));
            }
            match request["op"].as_str().unwrap() {
                "tools.list" => {
                    let from = request["from"].as_u64().unwrap() as usize;
                    let end = d.tools.len().min(from + d.page);
                    let mut page =
                        json!({"version": d.version.to_string(), "tools": d.tools[from..end]});
                    if end < d.tools.len() {
                        page["next"] = json!(end);
                    }
                    Ok(page)
                }
                _ => {
                    d.calls.push(request.clone());
                    match request["name"].as_str().unwrap() {
                        "exa__slow" => {
                            drop(d);
                            std::thread::sleep(Duration::from_millis(400));
                            Ok(json!({"content": [], "structuredContent": {"slow": true}}))
                        }
                        "exa__denied" => Err(No::Refused("rule exa/* deny".into())),
                        _ => Ok(json!({"content": [{"type": "text", "text": "found"}]})),
                    }
                }
            }
        });
        let (to, lines) = channel();
        let (said, from) = channel();
        let relay = std::thread::spawn(move || {
            let input = io::BufReader::new(Lines(lines, Vec::new(), 0));
            serve(
                input,
                Box::new(Said(said, Vec::new())),
                ask,
                Duration::from_millis(30),
            )
        });
        Rig {
            to: Some(to),
            from,
            daemon,
            relay: Some(relay),
        }
    }
    fn write(&self, line: &str) {
        let line = format!("{line}\n").into_bytes();
        self.to.as_ref().unwrap().send(line).unwrap();
    }
    fn next(&self) -> Value {
        self.from
            .recv_timeout(Duration::from_secs(20))
            .expect("the relay said nothing")
    }
    fn quiet(&self) {
        let more = self.from.recv_timeout(Duration::from_millis(300));
        assert!(more.is_err(), "{more:?}");
    }
    fn ask(&self, id: u64, method: &str, params: Value) -> Value {
        self.write(
            &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string(),
        );
        let reply = self.next();
        assert_eq!(reply["id"], id, "{reply}");
        reply
    }
    fn names(&self, id: u64) -> Vec<String> {
        let reply = self.ask(id, "tools/list", json!({}));
        let tools = reply["result"]["tools"].as_array().unwrap();
        let name = |t: &Value| t["name"].as_str().unwrap().to_string();
        tools.iter().map(name).collect()
    }
}

const CHANGED: &str = "notifications/tools/list_changed";

#[test]
fn it_passes_the_tools_and_the_calls() {
    let rig = Rig::new(&["exa__web_search", "context7__docs"]);
    let about = rig.ask(1, "initialize", json!({"protocolVersion": "2025-06-18"}));
    assert_eq!(about["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(
        about["result"]["capabilities"]["tools"]["listChanged"],
        true
    );
    rig.write(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    assert_eq!(rig.names(2), ["exa__web_search", "context7__docs"]);
    let call = json!({"name": "exa__web_search", "arguments": {"q": "a"},
        "_meta": {"claudecode/toolUseId": "toolu_1", "progressToken": 3}});
    let reply = rig.ask(3, "tools/call", call);
    assert_eq!(reply["result"]["content"][0]["text"], "found");
    rig.ask(
        4,
        "tools/call",
        json!({"name": "exa__x", "_meta": {"callId": "call_2"}}),
    );
    rig.ask(
        5,
        "tools/call",
        json!({"name": "exa__x", "_meta": {"progressToken": 1}}),
    );
    assert_eq!(
        held(&rig.daemon).calls,
        [
            json!({"op": "tools.call", "name": "exa__web_search", "arguments": {"q": "a"}, "call": "toolu_1"}),
            json!({"op": "tools.call", "name": "exa__x", "arguments": {}, "call": "call_2"}),
            json!({"op": "tools.call", "name": "exa__x", "arguments": {}}),
        ]
    );
    let no = rig.ask(6, "tools/call", json!({"name": "exa__denied"}));
    assert_eq!(no["result"]["isError"], true);
    let text = no["result"]["content"][0]["text"].as_str().unwrap();
    assert_eq!(text, "derm: rule exa/* deny");
}

#[test]
fn a_long_list_comes_whole() {
    let names: Vec<String> = (0..250).map(|n| format!("a__t{n}")).collect();
    let rig = Rig::new(&names.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(rig.names(1), names);
}

#[test]
fn a_change_of_the_tools_is_told_once() {
    let rig = Rig::new(&["exa__a"]);
    rig.quiet();
    assert_eq!(rig.names(1), ["exa__a"]);
    rig.quiet();
    let change = |names: &[&str]| {
        let mut d = held(&rig.daemon);
        d.version += 1;
        d.tools = names.iter().map(|n| tool(n)).collect();
    };
    change(&["exa__a", "exa__b"]);
    assert_eq!(rig.next()["method"], CHANGED);
    change(&["exa__b"]);
    rig.quiet();
    assert_eq!(rig.names(2), ["exa__b"]);
    rig.quiet();
    change(&[]);
    assert_eq!(rig.next()["method"], CHANGED);
}

#[test]
fn it_stays_while_the_daemon_is_away_and_says_when_it_is_there() {
    let rig = Rig::new(&["exa__a"]);
    held(&rig.daemon).away = true;
    rig.ask(1, "initialize", json!({}));
    assert!(rig.names(2).is_empty());
    let no = rig.ask(3, "tools/call", json!({"name": "exa__a"}));
    assert_eq!(no["result"]["isError"], true);
    let text = no["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("derm run"), "{text}");
    rig.quiet();
    held(&rig.daemon).away = false;
    assert_eq!(rig.next()["method"], CHANGED);
    assert_eq!(rig.names(4), ["exa__a"]);
    // Gone for a while with the same tools: nothing to tell.
    held(&rig.daemon).away = true;
    std::thread::sleep(Duration::from_millis(100));
    held(&rig.daemon).away = false;
    rig.quiet();
}

#[test]
fn a_slow_call_holds_up_no_other() {
    let rig = Rig::new(&["exa__slow"]);
    rig.write(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exa__slow"}}"#);
    let start = Instant::now();
    assert_eq!(rig.ask(2, "ping", json!({}))["result"], json!({}));
    assert!(start.elapsed() < Duration::from_millis(350));
    assert_eq!(rig.next()["result"]["structuredContent"]["slow"], true);
}

#[test]
fn past_the_most_calls_at_once_it_says_busy() {
    let rig = Rig::new(&["exa__slow"]);
    for id in 0..=MAX_CALLS {
        rig.write(
            &json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "exa__slow"}})
                .to_string(),
        );
    }
    let busy = rig.next();
    assert_eq!(busy["id"], MAX_CALLS, "{busy}");
    assert_eq!(busy["result"]["isError"], true);
    for _ in 0..MAX_CALLS {
        assert_eq!(rig.next()["result"]["structuredContent"]["slow"], true);
    }
    assert_eq!(rig.names(99), ["exa__slow"]);
}

/// The calls under way keep no list from the agent, which would then have no tools.
#[test]
fn a_list_comes_while_all_places_for_calls_are_taken() {
    let rig = Rig::new(&["exa__slow"]);
    for id in 100..100 + MAX_CALLS {
        rig.write(
            &json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "exa__slow"}})
                .to_string(),
        );
    }
    assert_eq!(rig.names(1), ["exa__slow"]);
}

#[test]
fn a_bad_line_ends_nothing() {
    let rig = Rig::new(&["exa__a"]);
    rig.write("{");
    assert_eq!(rig.next()["error"]["code"], -32700);
    rig.write("");
    rig.write("[]");
    rig.write(r#"{"jsonrpc":"2.0","id":7,"result":{}}"#);
    rig.write(&format!("\"{}\"", "x".repeat(3 << 20)));
    assert_eq!(rig.next()["error"]["code"], -32600);
    assert_eq!(rig.ask(1, "tools/call", json!({}))["error"]["code"], -32602);
    let call = json!({"name": "exa__a", "arguments": [1]});
    assert_eq!(rig.ask(2, "tools/call", call)["error"]["code"], -32602);
    assert_eq!(
        rig.ask(3, "nothing/such", json!({}))["error"]["code"],
        -32601
    );
    assert_eq!(rig.names(4), ["exa__a"]);
}

#[test]
fn it_ends_when_the_agent_closes_its_input() {
    let mut rig = Rig::new(&["exa__slow"]);
    rig.write(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exa__slow"}}"#);
    std::thread::sleep(Duration::from_millis(50));
    let start = Instant::now();
    rig.to = None;
    rig.relay.take().unwrap().join().unwrap();
    assert!(
        start.elapsed() < Duration::from_millis(300),
        "no wait for a call"
    );
}
