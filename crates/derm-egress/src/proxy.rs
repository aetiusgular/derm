//! The proxy, one per brokered chat (`contracts/policy.md` section 8.3;
//! `contracts/events.md` section 6.3). It listens on loopback and takes:
//! - `CONNECT host:port`, the form every HTTPS client sends through a proxy:
//!   the tunnel must carry TLS; derm-egress reads the ClientHello first
//!   (rustls's `Acceptor`, so the server name is known before any
//!   certificate is chosen), refuses an SNI that is not the CONNECT host,
//!   then completes the handshake with a leaf its CA signs for the CONNECT
//!   host, and decides each HTTP/1.1 request in the tunnel with [`decide_with`]
//!   before it opens its own TLS connection upstream (the OS trust store, as
//!   derm-tap's client), ALPN `http/1.1` on both legs;
//! - an absolute-form `http://` request (plain HTTP through a proxy): decided
//!   with every secret treated as bound elsewhere, since a credential is never
//!   swapped in over plain text (srt's rule, `credential-sentinel.js`'s
//!   \"TLS-terminated path unless allowPlaintextInject\").
//!
//! A tunnel that does not start with a TLS handshake is refused (it could
//! carry anything), as is a request asking to upgrade the connection (its
//! frames could not be read). A destination that resolves to a loopback,
//! private, link-local or other non-public address is refused unless its host
//! and port were admitted (AZ-4: the tap's and the OTLP receiver's ports), and
//! the address checked is the address dialled.
//!
//! Before any of that, a client must carry the chat's proxy credential
//! (`auth.rs`; plan step P10's I-4): a connection whose head lacks it gets
//! 407 and makes no record, since what an outside client names is not the
//! chat's. The header is hop-by-hop and never goes upstream.
//!
//! Each connection gives one `egress.connect` record; each swap one
//! `secret.inject`; each block of a placeholder or value one `secret.block`.
//! No record holds a header, a body or a value.

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use derm_core::event::{Event, Source};
use rustls::pki_types::ServerName;
use serde_json::{json, Map, Value};

use crate::auth::{self, ProxyCredential};
use crate::ca::Ca;
use crate::http::{self, Bad, Framing, Head};
use crate::{decide_with, normal_host, Blocked, Outbound, Policy, Secret, Verdict};

/// Where records go: the daemon's `ingest`, as the tap's sink.
pub type Sink = Arc<dyn Fn(Vec<Event>) + Send + Sync>;
/// How a host is resolved (the OS's resolver by default; tests point names at
/// a local server).
pub type Resolve = Arc<dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync>;

/// A pass-through's ClientHello asked for another server than its CONNECT
/// host (review R3).
pub const SNI_NOT_HOST: &str = "the TLS server name is not the tunnel's host";

/// Connections open at once; more are closed at accept.
pub const MAX_CONNECTIONS: usize = 256;
const CLIENT_IDLE: Duration = Duration::from_secs(120);
const UPSTREAM_CONNECT: Duration = Duration::from_secs(10);
/// Model replies stream for minutes; a quiet upstream is cut after this.
const UPSTREAM_IDLE: Duration = Duration::from_secs(600);
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "upgrade",
    "expect",
    "transfer-encoding",
];

/// One chat's proxy.
pub struct Config {
    pub chat: String,
    pub harness: String,
    pub secrets: Vec<Secret>,
    pub policy: Policy,
    pub ca: Arc<Ca>,
    pub sink: Sink,
    /// Non-public destinations admitted, by host and port (AZ-4).
    pub allow_local: Vec<(String, u16)>,
    /// The upstream leg's TLS (the OS trust store by default).
    pub upstream_tls: Arc<rustls::ClientConfig>,
    pub resolve: Resolve,
    /// Where to listen (`127.0.0.1:0` by default).
    pub bind: SocketAddr,
    /// The chat's proxy credential (plan step P10's I-4): a client must send
    /// it as `Proxy-Authorization: Basic` on CONNECT or on a plain request,
    /// else it gets 407 and nothing else. Minted by [`Config::new`]; `None`
    /// admits any local client, as before step P.
    pub credential: Option<ProxyCredential>,
    /// `CONNECT` targets relayed unread, by host and port: a harness's own
    /// sign-in host (case 283), whose tokens derm may not intermediate
    /// (note CB 4.1). No TLS is terminated there, no request is decided and
    /// nothing is swapped; the destination is checked as every other's
    /// (`dial`) and the connection gives one `egress.connect` with
    /// `passThrough`. Empty by default.
    pub pass_through: Vec<(String, u16)>,
    /// Step S3 (sign-in modes): asked before a pass-through CONNECT is
    /// answered or dialed, with the host and port; `Err` refuses it (403,
    /// the reason recorded) and nothing reaches the vendor; `Ok(true)` is a
    /// yes to an ask, `Ok(false)` a connection the gate did not ask about. `derm run` sets
    /// it for a sign-in in ask mode whose harness keeps its store through a
    /// refused renewal. `None` admits as before.
    pub pass_through_gate: Option<PassGate>,
}

/// A pass-through's renewal ask (`Config::pass_through_gate`).
pub type PassGate = Arc<dyn Fn(&str, u16) -> Result<bool, Refused> + Send + Sync>;

/// A renewal the gate refused: why, and whether a person was asked (a card
/// was put to someone, answered or not). P2B-7 (P2 box test): a refusal in
/// the quiet window, with no approver, or with an ask that failed shows no
/// card, and its record must not say anyone was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub why: String,
    pub asked: bool,
}

impl From<String> for Refused {
    /// A refusal after a card was put (the approver's no, a timeout).
    fn from(why: String) -> Self {
        Refused { why, asked: true }
    }
}

impl Config {
    /// A chat's proxy with the OS trust store upstream and the OS resolver.
    pub fn new(
        chat: &str,
        harness: &str,
        secrets: Vec<Secret>,
        ca: Arc<Ca>,
        sink: Sink,
    ) -> Result<Config, String> {
        use rustls_platform_verifier::BuilderVerifierExt;
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_platform_verifier()
        .map_err(|e| format!("the OS trust store: {e}"))?
        .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Config {
            chat: chat.to_string(),
            harness: harness.to_string(),
            secrets,
            policy: Policy::default(),
            ca,
            sink,
            allow_local: Vec::new(),
            upstream_tls: Arc::new(tls),
            resolve: Arc::new(|h, p| (h, p).to_socket_addrs().map(Iterator::collect)),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            credential: Some(ProxyCredential::mint()?),
            pass_through: Vec::new(),
            pass_through_gate: None,
        })
    }
}

/// A running proxy. Dropping it stops it.
pub struct Egress {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    credential: Option<ProxyCredential>,
    refused: Arc<AtomicU64>,
}

impl Egress {
    pub fn start(config: Config) -> Result<Egress, String> {
        let listener = TcpListener::bind(config.bind).map_err(|e| format!("egress listen: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let credential = config.credential.clone();
        let refused = Arc::new(AtomicU64::new(0));
        let shared = Arc::new(Shared {
            config,
            open: Arc::new(AtomicUsize::new(0)),
            servers: Mutex::new(HashMap::new()),
            refused: refused.clone(),
        });
        let flag = stop.clone();
        let thread = std::thread::Builder::new()
            .name("derm-egress".into())
            .spawn(move || {
                for conn in listener.incoming() {
                    if flag.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(conn) = conn else { continue };
                    if shared.open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                        shared.open.fetch_sub(1, Ordering::SeqCst);
                        let _ = conn.shutdown(Shutdown::Both);
                        continue;
                    }
                    let s = shared.clone();
                    let spawned = std::thread::Builder::new()
                        .name("derm-egress-conn".into())
                        .spawn(move || {
                            s.serve(conn);
                            s.open.fetch_sub(1, Ordering::SeqCst);
                        });
                    if spawned.is_err() {
                        shared.open.fetch_sub(1, Ordering::SeqCst);
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Egress {
            addr,
            stop,
            thread: Some(thread),
            credential,
            refused,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// The proxy URL a client is given (`HTTPS_PROXY`, srt's `parentProxy`),
    /// with the chat's credential in its user part when there is one. A
    /// secret: the client's environment or srt's private settings file only;
    /// show it with [`Egress::shown_url`].
    pub fn url(&self) -> String {
        match &self.credential {
            Some(c) => c.url(self.addr),
            None => format!("http://{}", self.addr),
        }
    }

    /// [`Egress::url`] as it may be shown: no credential.
    pub fn shown_url(&self) -> String {
        auth::shown(&self.url())
    }

    /// Connections refused for want of the chat's credential (I-4). They
    /// make no record: what such a client names is not the chat's.
    pub fn refused_without_credential(&self) -> u64 {
        self.refused.load(Ordering::SeqCst)
    }

    pub fn stop(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Egress {
    fn drop(&mut self) {
        if self.thread.is_some() {
            self.halt();
        }
    }
}

struct Shared {
    config: Config,
    /// Connections open, the client-to-vendor copies a pass-through leaves
    /// behind included (review R5).
    open: Arc<AtomicUsize>,
    servers: Mutex<HashMap<String, Arc<rustls::ServerConfig>>>,
    refused: Arc<AtomicU64>,
}

/// What one connection did, for its `egress.connect`.
#[derive(Default)]
struct Tally {
    host: String,
    port: u16,
    sni: Option<String>,
    tls: bool,
    requests: u64,
    up: u64,
    down: u64,
    blocked: Option<String>,
    placeholder_to_model: bool,
    /// Relayed unread (`Config::pass_through`).
    pass: bool,
}

/// A client side that reads through its buffer and writes to the socket.
struct Duplex {
    r: BufReader<TcpStream>,
    w: TcpStream,
}

impl Read for Duplex {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.r.read(b)
    }
}

impl Write for Duplex {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.w.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

/// Counts what passes through a writer.
struct Counted<'a, W: Write> {
    w: &'a mut W,
    n: u64,
}

impl<W: Write> Write for Counted<'_, W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let k = self.w.write(b)?;
        self.n += k as u64;
        Ok(k)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn event_id() -> String {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 16];
    let _ = ring::rand::SystemRandom::new().fill(&mut b);
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("egress-{hex}")
}

/// Whether an address is not globally reachable, so no brokered request may
/// dial it (review W6C-S5, note BD). Like srt 0.0.82's list, it does not
/// catch ISATAP, a network-specific NAT64 prefix, or a public address that
/// reaches this host through 1:1 NAT (re-review W6F-9, open).
///
/// IPv4 by the IANA IPv4 special-purpose registry (every range not globally
/// reachable, plus multicast and `240.0.0.0/4`) and Azure's WireServer
/// `168.63.129.16`, which srt 0.0.82 refuses too
/// (`resolved-address-guard.js`, `CLOUD_METADATA_ADDRESSES`). IPv6: a form
/// that carries an IPv4 address is judged by that address (mapped,
/// compatible, translated, NAT64 `64:ff9b::/96`, 6to4; srt's `embeddedIPv4`),
/// so NAT64 toward a public host passes and toward a private one does not;
/// anything else must be global unicast (`2000::/3`) outside the IETF
/// protocol block `2001::/23` (Teredo among it), documentation
/// (`2001:db8::/32`, `3fff::/20`); and the NAT64 local-use prefix
/// `64:ff9b:1::/48` is refused whole, since where it carries its IPv4
/// address cannot be told from the address (RFC 6052 section 2.2).
pub fn non_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v4_refused(v),
        IpAddr::V6(v) => {
            if let Some(e) = embedded_v4(v) {
                return v4_refused(e);
            }
            let s = v.segments();
            let global_unicast = (s[0] & 0xe000) == 0x2000;
            !global_unicast
                || (s[0] == 0x2001 && s[1] < 0x0200)
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x3fff && (s[1] & 0xf000) == 0)
        }
    }
}

fn v4_refused(v: Ipv4Addr) -> bool {
    let o = v.octets();
    match o[0] {
        0 | 10 | 127 => true,
        100 => (64..128).contains(&o[1]),
        169 => o[1] == 254,
        172 => (16..32).contains(&o[1]),
        168 => o == [168, 63, 129, 16],
        192 => (o[1] == 0 && (o[2] == 0 || o[2] == 2)) || (o[1] == 88 && o[2] == 99) || o[1] == 168,
        198 => o[1] == 18 || o[1] == 19 || (o[1] == 51 && o[2] == 100),
        203 => o[1] == 0 && o[2] == 113,
        x => x >= 224,
    }
}

/// The IPv4 address an IPv6 address carries in a form a network delivers to
/// that IPv4 address (srt 0.0.82 `address.js` `embeddedIPv4`).
fn embedded_v4(v: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v.segments();
    let low = || Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
    let zero = |a: usize, b: usize| s[a..b].iter().all(|x| *x == 0);
    if s[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (s[1] >> 8) as u8,
            s[1] as u8,
            (s[2] >> 8) as u8,
            s[2] as u8,
        ));
    }
    if s[0] == 0x64 && s[1] == 0xff9b && zero(2, 6) {
        return Some(low());
    }
    if zero(0, 5) && (s[5] == 0 || s[5] == 0xffff) {
        return Some(low());
    }
    if zero(0, 4) && s[4] == 0xffff && s[5] == 0 {
        return Some(low());
    }
    None
}

/// Whether a dial to `ip` is refused: not globally reachable, or one of this
/// host's own addresses (`own`) in any form that carries it (srt 0.0.82
/// refuses its host's interface addresses: a service bound to `0.0.0.0`
/// answers on them as on loopback).
pub fn refused(ip: IpAddr, own: &[IpAddr]) -> bool {
    if non_public(ip) {
        return true;
    }
    let carried = match ip {
        IpAddr::V6(v) => embedded_v4(v).map(IpAddr::V4),
        IpAddr::V4(_) => None,
    };
    own.iter().any(|o| *o == ip || Some(*o) == carried)
}

/// The addresses on this host's network interfaces (`getifaddrs`); empty
/// where they cannot be read, so the fixed ranges still hold.
pub fn own_addresses() -> Vec<IpAddr> {
    #[cfg(unix)]
    {
        let mut out = Vec::new();
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: getifaddrs fills `head` with a list freed by freeifaddrs.
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return out;
        }
        let mut cur = head;
        while !cur.is_null() {
            // SAFETY: `cur` is a node of the list getifaddrs returned.
            let ifa = unsafe { &*cur };
            if !ifa.ifa_addr.is_null() {
                // SAFETY: the family says which sockaddr type the address is.
                let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
                if family == libc::AF_INET {
                    let sa = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    out.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr))));
                } else if family == libc::AF_INET6 {
                    let sa = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                    out.push(IpAddr::V6(Ipv6Addr::from(sa.sin6_addr.s6_addr)));
                }
            }
            cur = ifa.ifa_next;
        }
        // SAFETY: `head` came from getifaddrs and is freed once.
        unsafe { libc::freeifaddrs(head) };
        out
    }
    #[cfg(not(unix))]
    {
        Vec::new()
    }
}

/// `host:port` or `[v6]:port`, the port required (CONNECT's authority-form).
fn split_authority(a: &str) -> Option<(String, u16)> {
    let (h, p) = if let Some(rest) = a.strip_prefix('[') {
        let (h, tail) = rest.split_once(']')?;
        (h, tail.strip_prefix(':')?)
    } else {
        let (h, p) = a.rsplit_once(':')?;
        if h.contains(':') {
            return None;
        }
        (h, p)
    };
    let port: u16 = p.parse().ok().filter(|p| *p != 0)?;
    (!h.is_empty()).then(|| (normal_host(h), port))
}

impl Shared {
    fn emit(&self, kind: &str, summary: String, detail: Value) {
        let c = &self.config;
        (c.sink)(vec![Event {
            project: String::new(),
            id: event_id(),
            at: now_ms(),
            chat_id: c.chat.clone(),
            harness: c.harness.clone(),
            source: Source::Derm,
            kind: kind.into(),
            summary,
            detail,
            pid: None,
            approval_id: None,
        }]);
    }

    fn connect_record(&self, t: &Tally) {
        let mut d = Map::new();
        d.insert("connectHost".into(), json!(t.host));
        d.insert("port".into(), json!(t.port));
        d.insert("sni".into(), json!(t.sni));
        d.insert(
            "sniMatched".into(),
            json!(t.sni.as_ref().map(|s| normal_host(s) == t.host)),
        );
        d.insert("tls".into(), json!(t.tls));
        d.insert("requests".into(), json!(t.requests));
        d.insert("bytesUp".into(), json!(t.up));
        d.insert("bytesDown".into(), json!(t.down));
        let verdict = if t.blocked.is_some() {
            "blocked"
        } else {
            "forwarded"
        };
        d.insert("verdict".into(), json!(verdict));
        if let Some(r) = &t.blocked {
            d.insert("reason".into(), json!(r));
        }
        if t.pass {
            d.insert("passThrough".into(), json!(true));
        }
        if t.placeholder_to_model {
            d.insert("placeholderToModel".into(), json!(true));
        }
        self.emit(
            "egress.connect",
            format!("{} {}:{}", verdict, t.host, t.port),
            Value::Object(d),
        );
    }

    fn block_records(&self, t: &mut Tally, why: &Blocked) {
        t.blocked = Some(why.reason());
        if let Blocked::Secret { id, place, value } = why {
            self.emit(
                "secret.block",
                format!("{id} toward {}", t.host),
                json!({"id": id, "host": t.host, "place": place.as_str(), "form": if *value { "value" } else { "placeholder" }}),
            );
        }
    }

    fn serve(&self, conn: TcpStream) {
        let _ = conn.set_read_timeout(Some(CLIENT_IDLE));
        let _ = conn.set_write_timeout(Some(CLIENT_IDLE));
        let Ok(w) = conn.try_clone() else { return };
        let mut r = BufReader::new(conn);
        let head = match http::read_head(&mut r) {
            Ok(Some(h)) => h,
            Ok(None) => return,
            Err(Bad::Refuse(code, why)) => {
                let _ = (&w).write_all(&http::status_page(code, "Bad Request", why));
                return;
            }
            Err(Bad::Io(_)) => return,
        };
        // I-4: before anything the head names is read or recorded.
        if let Some(c) = &self.config.credential {
            if !c.admits(&head.headers) {
                self.refused.fetch_add(1, Ordering::SeqCst);
                let _ = (&w).write_all(auth::REFUSAL);
                return;
            }
        }
        let mut t = Tally::default();
        if head.line[0].eq_ignore_ascii_case("CONNECT") {
            match split_authority(&head.line[1]) {
                Some((h, p)) => {
                    t.host = h;
                    t.port = p;
                }
                None => {
                    let _ = (&w).write_all(&http::status_page(
                        400,
                        "Bad Request",
                        "CONNECT needs host:port",
                    ));
                    return;
                }
            }
            self.tunnel(Duplex { r, w }, &mut t);
        } else {
            self.plain(r, w, head, &mut t);
        }
        if !t.host.is_empty() {
            self.connect_record(&t);
        }
    }

    /// Host-level checks before any byte goes upstream: SNI, the host name
    /// itself, the allow list.
    fn host_check(&self, t: &Tally, secrets: &[Secret]) -> Option<Blocked> {
        decide_with(
            &Outbound {
                connect_host: &t.host,
                sni: t.sni.as_deref(),
                target: "",
                headers: &[],
                body: b"",
            },
            secrets,
            &self.config.policy,
        )
        .blocked
    }

    fn server_config(&self, host: &str) -> Result<Arc<rustls::ServerConfig>, String> {
        if let Some(c) = self.servers.lock().map_err(|_| "lock")?.get(host) {
            return Ok(c.clone());
        }
        let key = self.config.ca.leaf(host)?;
        let mut c = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Fixed(key)));
        c.alpn_protocols = vec![b"http/1.1".to_vec()];
        let c = Arc::new(c);
        let mut m = self.servers.lock().map_err(|_| "lock")?;
        if m.len() > 1024 {
            m.clear();
        }
        m.insert(host.to_string(), c.clone());
        Ok(c)
    }

    /// A sign-in host's tunnel (case 283): dialled as any other, then the
    /// client's ClientHello read without terminating it (review R3, case
    /// RV-2): not TLS, no server name, or a name that is not the CONNECT
    /// host, and nothing goes up. Then bytes both ways, unread, each way
    /// counted as it goes (review R5).
    fn pass(&self, mut client: Duplex, t: &mut Tally) {
        t.pass = true;
        let up = match self.dial(t) {
            Ok(u) => u,
            Err(_) => {
                let _ = client.w.write_all(&http::status_page(
                    502,
                    "Bad Gateway",
                    "the sign-in host could not be reached",
                ));
                return;
            }
        };
        if client
            .w
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_err()
        {
            return;
        }
        let hello = crate::hello::read_client_hello(&mut client.r);
        t.tls = !matches!(
            hello.server_name,
            Err(crate::hello::NotHello::NotTls) | Err(crate::hello::NotHello::Closed)
        );
        match &hello.server_name {
            Ok(name) => {
                t.sni = Some(name.clone());
                if normal_host(name) != t.host {
                    t.blocked = Some(SNI_NOT_HOST.into());
                }
            }
            Err(crate::hello::NotHello::Closed) => {}
            Err(why) => t.blocked = Some(why.reason().into()),
        }
        if t.blocked.is_some() || hello.bytes.is_empty() {
            let _ = up.shutdown(Shutdown::Both);
            return;
        }
        let _ = client.w.set_read_timeout(Some(UPSTREAM_IDLE));
        let _ = client.r.get_ref().set_read_timeout(Some(UPSTREAM_IDLE));
        let (Ok(mut up_w), Ok(mut down_w), Ok(up_close)) =
            (up.try_clone(), client.w.try_clone(), up.try_clone())
        else {
            return;
        };
        if up_w.write_all(&hello.bytes).is_err() {
            return;
        }
        let mut from_client = client.r;
        let sent = Arc::new(AtomicU64::new(hello.bytes.len() as u64));
        let counted = sent.clone();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        // The copy up is a connection's worth of resources until it ends:
        // counted in `open`, so a flood of closed pass-throughs whose copies
        // linger (Windows, where a shutdown does not wake the read) meets
        // MAX_CONNECTIONS (review R5).
        let open = self.open.clone();
        open.fetch_add(1, Ordering::SeqCst);
        let spawned = std::thread::Builder::new()
            .name("derm-egress-pass-up".into())
            .spawn(move || {
                let mut b = [0u8; 16 * 1024];
                loop {
                    match from_client.read(&mut b) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if up_w.write_all(&b[..n]).is_err() {
                                break;
                            }
                            counted.fetch_add(n as u64, Ordering::SeqCst);
                        }
                    }
                }
                let _ = up_w.shutdown(Shutdown::Write);
                let _ = done_tx.send(());
                open.fetch_sub(1, Ordering::SeqCst);
            });
        if spawned.is_err() {
            self.open.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        let mut from_up = up;
        let mut down = 0u64;
        let mut b = [0u8; 16 * 1024];
        loop {
            match from_up.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if down_w.write_all(&b[..n]).is_err() {
                        break;
                    }
                    down += n as u64;
                }
            }
        }
        // One side is done: the vendor's socket is closed for both copies
        // (a clone shares it), so the copy up ends at its next write and the
        // vendor sees the close now; the client's side ends too. A shutdown
        // does not wake a blocked read on every system (Windows CI), so the
        // record does not wait long for the copy up.
        let _ = up_close.shutdown(Shutdown::Both);
        let _ = down_w.shutdown(Shutdown::Both);
        let _ = done_rx.recv_timeout(Duration::from_secs(1));
        t.up = sent.load(Ordering::SeqCst);
        t.down = down;
    }

    fn tunnel(&self, mut client: Duplex, t: &mut Tally) {
        if self
            .config
            .pass_through
            .iter()
            .any(|(h, p)| normal_host(h) == t.host && *p == t.port)
        {
            // The deny list, the allow list and the host's own checks first,
            // as for every other host (review R4); the server name is read
            // in `pass`.
            if let Some(b) = self.host_check(t, &self.config.secrets) {
                t.pass = true;
                let _ = client
                    .w
                    .write_all(&http::status_page(403, "Forbidden", &b.reason()));
                self.block_records(t, &b);
                return;
            }
            // Step S3: a renewal in ask mode waits for the approver here,
            // before any byte reaches the vendor; a no is a refused CONNECT,
            // which leaves the harness's store as it was (note CF section 3).
            if let Some(gate) = &self.config.pass_through_gate {
                if let Err(r) = gate(&t.host, t.port) {
                    t.pass = true;
                    let _ = client
                        .w
                        .write_all(&http::status_page(403, "Forbidden", &r.why));
                    t.blocked = Some(r.why);
                    return;
                }
            }
            return self.pass(client, t);
        }
        if client
            .w
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_err()
        {
            return;
        }
        // The first byte of a TLS record is 0x16 (a handshake).
        match client.r.fill_buf() {
            Ok(b) if b.first() == Some(&0x16) => {}
            Ok([]) => return,
            _ => {
                t.blocked = Some("the tunnel does not carry TLS".into());
                return;
            }
        }
        t.tls = true;
        let mut acceptor = rustls::server::Acceptor::default();
        let accepted = loop {
            match acceptor.read_tls(&mut client) {
                Ok(0) => return,
                Ok(_) => {}
                Err(_) => return,
            }
            match acceptor.accept() {
                Ok(Some(a)) => break a,
                Ok(None) => continue,
                Err((_, mut alert)) => {
                    let _ = alert.write_all(&mut client);
                    t.blocked = Some("the tunnel does not start with a TLS ClientHello".into());
                    return;
                }
            }
        };
        t.sni = accepted.client_hello().server_name().map(str::to_string);
        if let Some(b) = self.host_check(t, &self.config.secrets) {
            self.block_records(t, &b);
            return;
        }
        let server = match self.server_config(&t.host) {
            Ok(s) => s,
            Err(e) => {
                t.blocked = Some(format!("no leaf for the host: {e}"));
                return;
            }
        };
        let conn = match accepted.into_connection(server) {
            Ok(c) => c,
            Err((_, mut alert)) => {
                let _ = alert.write_all(&mut client);
                return;
            }
        };
        let mut tls = BufReader::new(rustls::StreamOwned::new(conn, client));
        loop {
            let head = match http::read_head(&mut tls) {
                Ok(Some(h)) => h,
                Ok(None) | Err(Bad::Io(_)) => return,
                Err(Bad::Refuse(code, why)) => {
                    let _ = tls
                        .get_mut()
                        .write_all(&http::status_page(code, "Bad Request", why));
                    t.blocked = Some(why.into());
                    return;
                }
            };
            t.requests += 1;
            let keep = self.request(&mut tls, head, t, true);
            if !keep {
                let _ = tls.get_mut().flush();
                tls.get_mut().conn.send_close_notify();
                let _ = tls.get_mut().flush();
                return;
            }
        }
    }

    fn plain(&self, r: BufReader<TcpStream>, w: TcpStream, head: Head, t: &mut Tally) {
        let Some(h) = crate::target_host(&head.line[1]) else {
            let _ = (&w).write_all(&http::status_page(
                400,
                "Bad Request",
                "a proxy request needs an http:// URL",
            ));
            return;
        };
        if !head.line[1].to_ascii_lowercase().starts_with("http://") {
            let _ = (&w).write_all(&http::status_page(
                400,
                "Bad Request",
                "only http:// is proxied in the clear",
            ));
            return;
        }
        t.host = h;
        let rest = &head.line[1][7..];
        let auth = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
        t.port = split_authority(auth).map_or(80, |(_, p)| p);
        t.requests = 1;
        let mut client = BufReader::new(Duplex { r, w });
        self.request(&mut client, head, t, false);
    }

    /// One request: read its body, decide, forward, relay the response.
    /// Returns whether the client connection stays open for another.
    fn request<S: Read + Write>(
        &self,
        client: &mut BufReader<S>,
        mut head: Head,
        t: &mut Tally,
        tls: bool,
    ) -> bool {
        let method = head.line[0].clone();
        let refuse = |client: &mut BufReader<S>, t: &mut Tally, code: u16, why: &str| {
            let _ = client
                .get_mut()
                .write_all(&http::status_page(code, "Forbidden", why));
            t.blocked = Some(why.to_string());
            false
        };
        if method.eq_ignore_ascii_case("CONNECT") {
            return refuse(client, t, 405, "CONNECT inside a tunnel");
        }
        let upgrade = head.get("upgrade").is_some()
            || head.all("connection").any(|v| {
                v.split(',')
                    .any(|x| x.trim().eq_ignore_ascii_case("upgrade"))
            });
        if upgrade {
            return refuse(client, t, 501, "an upgraded connection cannot be inspected");
        }
        let framing = match http::request_framing(&head) {
            Ok(f) => f,
            Err(Bad::Refuse(code, why)) => return refuse(client, t, code, why),
            Err(Bad::Io(_)) => return false,
        };
        if head
            .all("expect")
            .any(|v| v.eq_ignore_ascii_case("100-continue"))
            && framing != Framing::None
        {
            let _ = client.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            let _ = client.get_mut().flush();
        }
        let body = match http::read_body(client, framing) {
            Ok(b) => b,
            Err(Bad::Refuse(code, why)) => return refuse(client, t, code, why),
            Err(Bad::Io(_)) => return false,
        };
        let close_asked = head
            .all("connection")
            .any(|v| v.split(',').any(|x| x.trim().eq_ignore_ascii_case("close")));
        // Over plain HTTP no secret is swapped in: every secret counts as
        // bound elsewhere, so its placeholder or value there blocks.
        let plain_secrets: Vec<Secret>;
        let secrets: &[Secret] = if tls {
            &self.config.secrets
        } else {
            plain_secrets = self
                .config
                .secrets
                .iter()
                .map(|s| Secret {
                    hosts: Vec::new(),
                    ..s.clone()
                })
                .collect();
            &plain_secrets
        };
        let d = decide_with(
            &Outbound {
                connect_host: &t.host,
                sni: t.sni.as_deref(),
                target: &head.line[1],
                headers: &head.headers,
                body: &body,
            },
            secrets,
            &self.config.policy,
        );
        t.placeholder_to_model |= d.placeholder_to_model;
        let (headers, body) = match d.verdict {
            Verdict::Block { reason } => {
                if let Some(b) = &d.blocked {
                    self.block_records(t, b);
                }
                let _ = client
                    .get_mut()
                    .write_all(&http::status_page(403, "Forbidden", &reason));
                return false;
            }
            Verdict::Forward { headers, body } => (headers, body),
        };
        for id in &d.injected {
            self.emit(
                "secret.inject",
                format!("{id} into {}", t.host),
                json!({"id": id, "host": t.host}),
            );
        }
        head.headers = headers;
        // A value swapped into the query (a secret placed there, decision 2).
        if let Some(target) = d.target {
            head.line[1] = target;
        }
        for h in HOP_BY_HOP {
            head.remove(h);
        }
        if framing != Framing::None || !body.is_empty() {
            head.set("content-length", &body.len().to_string());
        } else {
            head.remove("content-length");
        }
        head.set("connection", "close");
        if !tls {
            // Origin-form upstream (RFC 9112 section 3.2.1).
            let rest = &head.line[1][7..];
            let path = rest.find(['/', '?']).map_or("/", |i| &rest[i..]);
            head.line[1] = if path.starts_with('?') {
                format!("/{path}")
            } else {
                path.to_string()
            };
        }
        head.line[2] = "HTTP/1.1".into();
        match self.forward(client, &head, &body, t, tls, &method) {
            Ok(framed) => framed && !close_asked,
            Err(e) => {
                if t.down == 0 {
                    let _ = client
                        .get_mut()
                        .write_all(&http::status_page(502, "Bad Gateway", &e));
                }
                false
            }
        }
    }

    fn dial(&self, t: &Tally) -> Result<TcpStream, String> {
        let addrs = (self.config.resolve)(&t.host, t.port)
            .map_err(|e| format!("cannot resolve {}: {e}", t.host))?;
        let admitted = self
            .config
            .allow_local
            .iter()
            .any(|(h, p)| normal_host(h) == t.host && *p == t.port);
        let mut last = format!("{} has no address", t.host);
        let own = if admitted {
            Vec::new()
        } else {
            own_addresses()
        };
        for a in addrs {
            if !admitted && refused(a.ip(), &own) {
                last = format!("{} resolves to a non-public address", t.host);
                continue;
            }
            match TcpStream::connect_timeout(&a, UPSTREAM_CONNECT) {
                Ok(s) => {
                    let _ = s.set_read_timeout(Some(UPSTREAM_IDLE));
                    let _ = s.set_write_timeout(Some(UPSTREAM_IDLE));
                    return Ok(s);
                }
                Err(e) => last = format!("{a}: {e}"),
            }
        }
        Err(last)
    }

    /// Send one request upstream and relay its response. Returns whether the
    /// response's end was found by its framing (so the client may send
    /// another).
    fn forward<S: Read + Write>(
        &self,
        client: &mut BufReader<S>,
        head: &Head,
        body: &[u8],
        t: &mut Tally,
        tls: bool,
        method: &str,
    ) -> Result<bool, String> {
        let tcp = self.dial(t).inspect_err(|e| t.blocked = Some(e.clone()))?;
        if tls {
            let name = ServerName::try_from(t.host.clone()).map_err(|e| e.to_string())?;
            let conn = rustls::ClientConnection::new(self.config.upstream_tls.clone(), name)
                .map_err(|e| e.to_string())?;
            let mut up = BufReader::new(rustls::StreamOwned::new(conn, tcp));
            self.exchange(client, &mut up, head, body, t, method)
        } else {
            let mut up = BufReader::new(tcp);
            self.exchange(client, &mut up, head, body, t, method)
        }
    }

    fn exchange<S: Read + Write, U: Read + Write>(
        &self,
        client: &mut BufReader<S>,
        up: &mut BufReader<U>,
        head: &Head,
        body: &[u8],
        t: &mut Tally,
        method: &str,
    ) -> Result<bool, String> {
        let mut out = head.to_bytes();
        out.extend_from_slice(body);
        up.get_mut()
            .write_all(&out)
            .map_err(|e| format!("upstream: {e}"))?;
        up.get_mut().flush().map_err(|e| format!("upstream: {e}"))?;
        t.up += out.len() as u64;
        loop {
            let mut resp = match http::read_head(up) {
                Ok(Some(h)) => h,
                Ok(None) => return Err("upstream closed before a response".into()),
                Err(Bad::Refuse(_, why)) => return Err(format!("upstream: {why}")),
                Err(Bad::Io(e)) => return Err(format!("upstream: {e}")),
            };
            let status: u16 = resp.line[1].parse().unwrap_or(0);
            if status == 101 {
                return Err("upstream switched protocols".into());
            }
            let framing = http::response_framing(method, &resp)
                .map_err(|_| "upstream: bad framing".to_string())?;
            let interim = (100..200).contains(&status);
            if !interim {
                resp.remove("connection");
                resp.remove("keep-alive");
                resp.remove("proxy-connection");
                if framing == Framing::Close {
                    resp.set("connection", "close");
                }
            }
            let mut w = Counted {
                w: client.get_mut(),
                n: 0,
            };
            w.write_all(&resp.to_bytes()).map_err(|e| e.to_string())?;
            if interim {
                t.down += w.n;
                continue;
            }
            let r = http::relay_body(up, &mut w, framing);
            let _ = w.flush();
            t.down += w.n;
            r.map_err(|e| format!("upstream: {e}"))?;
            return Ok(framing != Framing::Close);
        }
    }
}

/// Serves one certified key whatever the ClientHello asks.
#[derive(Debug)]
struct Fixed(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for Fixed {
    fn resolve(
        &self,
        _hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_public_addresses_are_named() {
        for a in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            assert!(non_public(a.parse().unwrap()), "{a}");
        }
        for a in ["140.82.112.6", "2606:4700::1111", "::ffff:1.1.1.1"] {
            assert!(!non_public(a.parse().unwrap()), "{a}");
        }
    }

    /// Review W6C-S5 and note BD: every IPv6 form that carries an IPv4 address
    /// is judged by that address (srt 0.0.82 `address.js` `embeddedIPv4`; the
    /// CVE-2026-79913 and CVE-2026-53754 probes), the IANA special-purpose
    /// ranges are refused, and NAT64 or 6to4 toward a public host still
    /// passes (an IPv6-only network with DNS64 reaches every IPv4 host so).
    #[test]
    fn every_form_that_carries_a_refused_ipv4_address_is_refused() {
        for a in [
            "2002:a9fe:a9fe::",
            "2002:7f00:1::",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "::a9fe:a9fe",
            "::7f00:1",
            "::ffff:0:a9fe:a9fe",
            "::ffff:100.64.0.1",
            "64:ff9b:1::a9fe:a9fe",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001:db8::1",
            "3fff::1",
            "5f00::1",
            "100::1",
            "fec0::1",
            "::",
            "168.63.129.16",
            "192.0.0.192",
            "192.88.99.1",
            "100.100.100.200",
            "198.51.100.7",
            "203.0.113.9",
            "240.0.0.1",
            "255.255.255.255",
            "fd00:ec2::254",
        ] {
            assert!(non_public(a.parse().unwrap()), "{a} should be refused");
        }
        for a in [
            "64:ff9b::808:808",
            "2002:808:808::",
            "2606:4700::1111",
            "1.1.1.1",
            "::ffff:1.1.1.1",
        ] {
            assert!(!non_public(a.parse().unwrap()), "{a} should pass");
        }
    }

    /// srt 0.0.82 refuses this host's own interface addresses: a service bound
    /// to 0.0.0.0 answers on them as on loopback (`resolved-address-guard.js`
    /// `localInterfaceAddresses`).
    #[test]
    fn an_address_of_this_host_is_refused_in_every_form() {
        let own: Vec<IpAddr> = vec!["52.1.2.3".parse().unwrap()];
        for a in ["52.1.2.3", "::ffff:52.1.2.3", "2002:3401:203::"] {
            assert!(refused(a.parse().unwrap(), &own), "{a}");
        }
        assert!(!refused("52.1.2.4".parse().unwrap(), &own));
    }

    #[test]
    fn connect_authorities_need_a_port() {
        assert_eq!(
            split_authority("API.github.com:443"),
            Some(("api.github.com".into(), 443))
        );
        assert_eq!(split_authority("[::1]:8080"), Some(("::1".into(), 8080)));
        assert_eq!(split_authority("api.github.com"), None);
        assert_eq!(split_authority("a:0"), None);
        assert_eq!(split_authority("::1:443"), None);
    }
}
