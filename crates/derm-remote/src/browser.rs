//! The browser's answer: one request to a free port of this machine's own address.

use std::time::Duration;

use reqwest::Url;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use crate::fault::{code, Fault};

const STEP: &str = "waiting for the browser";
/// The most of a request that is read, and how long one may take.
const MAX_HEAD: usize = 16 * 1024;
const HEAD_LIMIT: Duration = Duration::from_secs(10);

pub(crate) struct Waiting {
    listener: TcpListener,
    port: u16,
}

impl Waiting {
    pub(crate) async fn start() -> Result<Waiting, Fault> {
        let no = |_| Fault::new(STEP, "no port of this machine is free");
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(no)?;
        let port = listener.local_addr().map_err(no)?.port();
        Ok(Waiting { listener, port })
    }

    /// Where the browser is sent back to.
    pub(crate) fn address(&self) -> String {
        format!("http://127.0.0.1:{}/callback", self.port)
    }

    /// The whole address of the answer to the sign-in with this `state`, within `limit`.
    /// Any other request is refused and changes nothing.
    pub(crate) async fn answer(self, state: &str, limit: Duration) -> Result<String, Fault> {
        let (tell, mut told) = mpsc::channel(1);
        let (state, base) = (state.to_string(), self.address());
        let serve = async {
            loop {
                let Ok((stream, _)) = self.listener.accept().await else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                // Each on its own: a browser opens connections that it does not use.
                let (state, base, tell) = (state.clone(), base.clone(), tell.clone());
                tokio::spawn(async move {
                    let one = one(stream, &state, &base);
                    if let Ok(Some(answer)) = tokio::time::timeout(HEAD_LIMIT, one).await {
                        let _ = tell.send(answer).await;
                    }
                });
            }
        };
        tokio::select! {
            answer = told.recv() => answer.unwrap_or_else(|| Err(Fault::new(STEP, "it did not work"))),
            () = serve => unreachable!("it ends only with the wait"),
            () = tokio::time::sleep(limit) => Err(Fault::new(
                STEP,
                format!("no answer within {}", minutes(limit)),
            )),
        }
    }
}

fn minutes(d: Duration) -> String {
    match d.as_secs() {
        s if s >= 60 => format!("{} minutes", s / 60),
        s => format!("{s} seconds"),
    }
}

/// One request: the answer, if it is the one that is waited for.
async fn one(mut stream: TcpStream, state: &str, base: &str) -> Option<Result<String, Fault>> {
    let mut head = Vec::new();
    let mut part = [0u8; 2048];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut part).await.ok()?;
        if n == 0 || head.len() + n > MAX_HEAD {
            return None;
        }
        head.extend_from_slice(&part[..n]);
    }
    let line = head.split(|b| *b == b'\r').next()?;
    let answer = read(std::str::from_utf8(line).ok()?, state, base);
    let (status, text) = match &answer {
        Some(Ok(_)) => ("200 OK", "derm has the answer. You can close this page."),
        Some(Err(_)) => (
            "200 OK",
            "The sign-in was not allowed. You can close this page.",
        ),
        None => ("404 Not Found", "Nothing is here."),
    };
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.shutdown().await;
    answer
}

/// `GET /callback?...` as the answer to the sign-in with this `state`.
fn read(line: &str, state: &str, base: &str) -> Option<Result<String, Fault>> {
    let mut words = line.split(' ');
    let (method, target) = (words.next()?, words.next()?);
    let query = target.strip_prefix("/callback?")?;
    if method != "GET" {
        return None;
    }
    let url = Url::parse(&format!("{base}?{query}")).ok()?;
    let all = |key: &str| -> Vec<String> {
        let its = url.query_pairs().filter(|(k, _)| k == key);
        its.map(|(_, v)| v.into_owned()).collect()
    };
    // One of each: with two, programs part over which one counts.
    if all("state") != [state] || all("iss").len() > 1 {
        return None;
    }
    if let Some(error) = all("error").first() {
        let why = match code(error) {
            Some("access_denied") => "it was not allowed on the server's page".to_string(),
            Some(c) => format!("the sign-in server refused ({c})"),
            None => "the sign-in server refused".to_string(),
        };
        return Some(Err(Fault::new(STEP, why)));
    }
    (all("code").len() == 1).then(|| Ok(url.to_string()))
}
