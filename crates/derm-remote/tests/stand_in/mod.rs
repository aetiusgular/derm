//! A tool server and its sign-in server on this machine's own address, and a browser.
//! Every value is a dummy.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// How the pair behaves.
#[derive(Clone)]
pub struct Like {
    /// The sign-in server takes a client's document.
    pub document: bool,
    /// It takes a registration.
    pub registration: bool,
    /// A renewal gives another renewal token and uses up the old one.
    pub rotates: bool,
    pub refuses_renewal: bool,
    pub lasts: u64,
    /// The sign-in server gives no sign-in and no reason that OAuth knows.
    pub unwell: bool,
    /// Where it says that a sign-in is given, if not at its own address.
    pub token_at: Option<&'static str>,
    /// The tool server takes requests and never answers.
    pub hangs: bool,
    /// It has a tool more than before.
    pub one_more: bool,
    /// It says no to every call, as to wrong arguments.
    pub refuses_calls: bool,
    /// The tool server is out of order.
    pub away: bool,
    /// How long a renewal takes, in milliseconds.
    pub renews_in: u64,
    /// The tools answer with nothing.
    pub says_nothing: bool,
}

impl Default for Like {
    fn default() -> Like {
        Like {
            document: false,
            registration: true,
            rotates: true,
            refuses_renewal: false,
            lasts: 3600,
            unwell: false,
            token_at: None,
            hangs: false,
            one_more: false,
            refuses_calls: false,
            away: false,
            renews_in: 0,
            says_nothing: false,
        }
    }
}

/// Of a code: the client, the challenge, where it goes and the scope.
type Asked = (String, String, String, String);

#[derive(Default)]
pub struct Seen {
    /// Each request: its method and path, and its kind of grant or MCP method.
    requests: Vec<String>,
    clients: usize,
    codes: HashMap<String, Asked>,
    access: Vec<String>,
    renewal: Vec<String>,
    /// Every token and code there was.
    secrets: Vec<String>,
    given: usize,
}

pub struct Pair {
    pub like: Arc<Mutex<Like>>,
    seen: Arc<Mutex<Seen>>,
    pub tool: String,
    pub signin: String,
}

struct Request {
    method: String,
    path: String,
    bearer: Option<String>,
    body: String,
}

struct Reply(u16, Vec<(String, String)>, String);

fn answer(status: u16, body: Value) -> Reply {
    let json = ("Content-Type".into(), "application/json".into());
    Reply(status, vec![json], body.to_string())
}

fn form(text: &str) -> HashMap<String, String> {
    let url = reqwest::Url::parse(&format!("http://x/?{text}")).unwrap();
    url.query_pairs().into_owned().collect()
}

fn read(stream: &mut TcpStream) -> Option<Request> {
    let mut all = Vec::new();
    let mut part = [0; 4096];
    let end = loop {
        if let Some(at) = all.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        match stream.read(&mut part) {
            Ok(n) if n > 0 => all.extend_from_slice(&part[..n]),
            _ => return None,
        }
    };
    let head = String::from_utf8(all[..end].to_vec()).ok()?;
    let mut first = head.lines().next()?.split(' ');
    let (method, target) = (first.next()?.to_string(), first.next()?);
    let header = |name: &str| {
        let mut its = head.lines().filter_map(|l| l.split_once(": "));
        let its = its.find(|(k, _)| k.eq_ignore_ascii_case(name));
        its.map(|(_, v)| v.to_string())
    };
    let length = header("content-length").and_then(|l| l.parse().ok());
    while all.len() < end + length.unwrap_or(0) {
        let n = stream.read(&mut part).ok()?;
        all.extend_from_slice(&part[..n]);
    }
    let bearer = header("authorization");
    Some(Request {
        method,
        path: target.split('?').next()?.to_string(),
        bearer: bearer.and_then(|a| a.strip_prefix("Bearer ").map(str::to_string)),
        body: String::from_utf8_lossy(&all[end..]).into_owned(),
    })
}

fn serve(on: TcpListener, how: impl Fn(Request) -> Reply + Send + Sync + 'static) {
    let how = Arc::new(how);
    std::thread::spawn(move || {
        for mut stream in on.incoming().flatten() {
            let how = how.clone();
            std::thread::spawn(move || {
                let Some(request) = read(&mut stream) else {
                    return;
                };
                let Reply(status, headers, body) = how(request);
                let mut text = format!("HTTP/1.1 {status} X\r\nConnection: close\r\n");
                for (k, v) in headers {
                    text += &format!("{k}: {v}\r\n");
                }
                text += &format!("Content-Length: {}\r\n\r\n{body}", body.len());
                let _ = stream.write_all(text.as_bytes());
            });
        }
    });
}

impl Pair {
    pub fn start(like: Like) -> Pair {
        let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
        let base = |l: &TcpListener| format!("http://{}", l.local_addr().unwrap());
        let (a, b) = (bind(), bind());
        let pair = Pair {
            like: Arc::new(Mutex::new(like)),
            seen: Arc::default(),
            tool: base(&a),
            signin: base(&b),
        };
        let (tool, signin, seen) = (pair.tool.clone(), pair.signin.clone(), pair.seen.clone());
        let like = pair.like.clone();
        serve(a, move |r| {
            let like = like.lock().unwrap().clone();
            tool_server(&tool, &signin, &like, &seen, r)
        });
        let (signin, seen, like) = (pair.signin.clone(), pair.seen.clone(), pair.like.clone());
        serve(b, move |r| {
            let like = like.lock().unwrap().clone();
            signin_server(&signin, &like, &seen, r)
        });
        pair
    }

    pub fn url(&self) -> String {
        format!("{}/mcp", self.tool)
    }

    pub fn requests(&self) -> Vec<String> {
        self.seen.lock().unwrap().requests.clone()
    }

    /// How many requests hold `what`.
    pub fn asked(&self, what: &str) -> usize {
        self.requests().iter().filter(|r| r.contains(what)).count()
    }

    /// Every token and code there was, to look for in what is shown.
    pub fn secrets(&self) -> Vec<String> {
        self.seen.lock().unwrap().secrets.clone()
    }

    /// From now on the tool server takes none of the sign-ins given so far.
    pub fn ends_all(&self) {
        self.seen.lock().unwrap().access.clear();
    }

    /// Counts the requests from here on.
    pub fn forget(&self) {
        self.seen.lock().unwrap().requests.clear();
    }

    /// Allows the sign-in of `page`, and gives the address the browser is sent back to.
    pub fn allow(&self, page: &str) -> String {
        let at = format!("{}/authorize?", self.signin);
        assert!(page.starts_with(&at), "{page}");
        let q = form(page.split_once('?').unwrap().1);
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["response_type"], "code");
        let mut seen = self.seen.lock().unwrap();
        let code = format!("dummy-code-{}", seen.secrets.len());
        let its = |k: &str| q[k].clone();
        let asked = (
            its("client_id"),
            its("code_challenge"),
            its("redirect_uri"),
            its("scope"),
        );
        seen.codes.insert(code.clone(), asked);
        seen.secrets.push(code.clone());
        let mut back = reqwest::Url::parse(&q["redirect_uri"]).unwrap();
        back.query_pairs_mut()
            .append_pair("code", &code)
            .append_pair("state", &q["state"])
            .append_pair("iss", &self.signin);
        back.to_string()
    }
}

fn note(seen: &Mutex<Seen>, r: &Request, more: &str) {
    let line = format!("{} {} {more}", r.method, r.path);
    seen.lock().unwrap().requests.push(line.trim().to_string());
}

fn tool_server(base: &str, signin: &str, like: &Like, seen: &Mutex<Seen>, r: Request) -> Reply {
    if like.hangs {
        std::thread::sleep(std::time::Duration::from_secs(600));
    }
    if like.away {
        return Reply(503, vec![], "secret words of the server".into());
    }
    if r.path == "/.well-known/oauth-protected-resource/mcp" {
        note(seen, &r, "");
        let resource = format!("{base}/mcp");
        return answer(
            200,
            json!({"resource": resource, "authorization_servers": [signin], "scopes_supported": ["tools"]}),
        );
    }
    if r.path != "/mcp" {
        return answer(404, json!({}));
    }
    let access = seen.lock().unwrap().access.clone();
    if !r.bearer.as_ref().is_some_and(|b| access.contains(b)) {
        note(seen, &r, "401");
        let place = format!("{base}/.well-known/oauth-protected-resource/mcp");
        let Reply(status, mut headers, body) = answer(401, json!({}));
        let challenge = format!("Bearer resource_metadata=\"{place}\"");
        headers.push(("WWW-Authenticate".into(), challenge));
        return Reply(status, headers, body);
    }
    if r.method != "POST" {
        return answer(405, json!({}));
    }
    let asked: Value = serde_json::from_str(&r.body).unwrap();
    let method = asked["method"].as_str().unwrap_or("");
    note(seen, &r, method);
    let tool = |name: &str| {
        json!({"name": name, "description": "a stand-in", "inputSchema": {"type": "object"},
            "annotations": {"readOnlyHint": name.starts_with("read")}})
    };
    let result = match method {
        "initialize" => json!({
            "protocolVersion": asked["params"]["protocolVersion"],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "stand-in", "version": "1"},
        }),
        "tools/list" if asked["params"]["cursor"].is_null() => {
            json!({"tools": [tool("read_a"), tool("read_b")], "nextCursor": "2"})
        }
        "tools/list" if like.one_more => json!({"tools": [tool("write_c"), tool("read_d")]}),
        "tools/list" => json!({"tools": [tool("write_c")]}),
        "tools/call" if like.refuses_calls => {
            let error = json!({"code": -32602, "message": "secret words of the server"});
            let error = json!({"jsonrpc": "2.0", "id": asked["id"], "error": error});
            return answer(200, error);
        }
        "tools/call" if like.says_nothing => json!({"content": []}),
        // Its answer says on the way that the tools changed.
        "tools/call" if asked["params"]["name"] == "write_c" => {
            let told = json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"});
            let done = json!({"content": [{"type": "text", "text": "done"}]});
            let done = json!({"jsonrpc": "2.0", "id": asked["id"], "result": done});
            let stream = ("Content-Type".into(), "text/event-stream".into());
            let body = format!("data: {told}\n\ndata: {done}\n\n");
            return Reply(200, vec![stream], body);
        }
        "tools/call" if asked["params"]["name"] == "read_a" => {
            json!({"content": [{"type": "text", "text": "private words"}]})
        }
        "tools/call" => json!({"content": [{"type": "text", "text": "no"}], "isError": true}),
        m if m.starts_with("notifications/") => return Reply(202, vec![], String::new()),
        _ => {
            let error = json!({"code": -32601, "message": "method not found"});
            return answer(
                200,
                json!({"jsonrpc": "2.0", "id": asked["id"], "error": error}),
            );
        }
    };
    answer(
        200,
        json!({"jsonrpc": "2.0", "id": asked["id"], "result": result}),
    )
}

fn signin_server(base: &str, like: &Like, seen: &Mutex<Seen>, r: Request) -> Reply {
    match r.path.as_str() {
        "/.well-known/oauth-authorization-server" => {
            note(seen, &r, "");
            let mut its = json!({
                "issuer": base,
                "authorization_endpoint": format!("{base}/authorize"),
                "token_endpoint": format!("{base}/token"),
                "response_types_supported": ["code"],
                "code_challenge_methods_supported": ["S256"],
                "scopes_supported": ["tools", "offline_access"],
                "authorization_response_iss_parameter_supported": true,
            });
            if let Some(at) = like.token_at {
                its["token_endpoint"] = json!(at);
            }
            if like.registration {
                its["registration_endpoint"] = json!(format!("{base}/register"));
            }
            if like.document {
                its["client_id_metadata_document_supported"] = json!(true);
            }
            answer(200, its)
        }
        "/register" => {
            let asked: Value = serde_json::from_str(&r.body).unwrap();
            note(seen, &r, asked["client_name"].as_str().unwrap_or("?"));
            let mut seen = seen.lock().unwrap();
            seen.clients += 1;
            let client = format!("dummy-client-{}", seen.clients);
            answer(
                201,
                json!({"client_id": client, "redirect_uris": asked["redirect_uris"], "token_endpoint_auth_method": "none"}),
            )
        }
        "/token" => {
            let f = form(&r.body);
            note(seen, &r, &f["grant_type"]);
            let reply = token(like, &mut seen.lock().unwrap(), &f);
            if f["grant_type"] == "refresh_token" {
                std::thread::sleep(std::time::Duration::from_millis(like.renews_in));
            }
            reply
        }
        _ => answer(404, json!({})),
    }
}

fn token(like: &Like, seen: &mut Seen, f: &HashMap<String, String>) -> Reply {
    // What a server writes beside its code is not to be shown.
    let words = "secret words of the server";
    if like.unwell {
        return Reply(500, vec![], words.into());
    }
    let refuse = || {
        answer(
            400,
            json!({"error": "invalid_grant", "error_description": words}),
        )
    };
    assert!(f["resource"].ends_with("/mcp"), "{f:?}");
    let renews = if f["grant_type"] == "authorization_code" {
        let Some((client, challenge, back, scope)) = seen.codes.remove(&f["code"]) else {
            return refuse();
        };
        let hash = Sha256::digest(f["code_verifier"].as_bytes());
        let hash = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash);
        if f["client_id"] != client || f["redirect_uri"] != back || hash != challenge {
            return refuse();
        }
        scope.contains("offline_access")
    } else {
        if like.refuses_renewal || !seen.renewal.contains(&f["refresh_token"]) {
            return refuse();
        }
        if like.rotates {
            seen.renewal.retain(|t| *t != f["refresh_token"]);
        }
        like.rotates
    };
    seen.given += 1;
    let access = format!("dummy-access-{}", seen.given);
    seen.access.push(access.clone());
    seen.secrets.push(access.clone());
    let mut gives = json!({
        "access_token": access, "token_type": "Bearer", "expires_in": like.lasts,
        "id_token": "person@example.test",
    });
    if renews {
        let renewal = format!("dummy-renewal-{}", seen.given);
        seen.renewal.push(renewal.clone());
        seen.secrets.push(renewal.clone());
        gives["refresh_token"] = json!(renewal);
    }
    answer(200, gives)
}

/// Fetches `url` as a browser would, a moment later, and gives the whole answer.
pub fn visit(url: &str) -> std::thread::JoinHandle<String> {
    let url = reqwest::Url::parse(url).unwrap();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(50));
        let at = (url.host_str().unwrap(), url.port().unwrap());
        let mut stream = TcpStream::connect(at).unwrap();
        let target = format!("{}?{}", url.path(), url.query().unwrap_or(""));
        let _ = write!(stream, "GET {target} HTTP/1.1\r\nHost: x\r\n\r\n");
        let mut text = String::new();
        let _ = stream.read_to_string(&mut text);
        text
    })
}
