//! The probes of `derm agents check` and of each account chat's start
//! (contract C4, Tony's CHK-3 (b)), run as the account by the root helper
//! after it drops to the account (C5): TCP to a public IPv4 and IPv6
//! address on 443, UDP to a public address on a port other than 53 (an
//! NTP query), and DNS to a public resolver over UDP and TCP. pf's anchor
//! answers a blocked TCP connect with a reset and a blocked UDP send with
//! ICMP unreachable (`block return`), so each probe ends fast either way;
//! the timeout covers a dropped packet. The result feeds `probe_verdict`.
//!
//! A TCP probe asks whether the handshake completed, and takes neither std's
//! word nor one error for it ([`tcp_reach`], M1-2):
//! - macOS says "connected" for an IPv6 connect that pf blocked. XNU's
//!   `ip6_output_list` hands pf's `EJUSTRETURN` (-2, "don't modify regs") up
//!   to `connect(2)`, which then returns its own first argument, the
//!   descriptor, and no error; IPv4's `ip_output_list` drops that code (XNU
//!   12377.121.6 `pf_ioctl.c:4797`, `ip6_output.c:1540`, `ip_output.c:1131`,
//!   `arm/systemcalls.c:504`; V by run on macOS 26.7.2, CI run 47684932419).
//!   `connect_timeout` (Rust 1.97.0 and 1.98.0 alike) returns `Ok` there
//!   before it polls.
//! - A connection that was made and then reset got out, so it is an answer,
//!   though `peer_addr` fails and `SO_ERROR` holds `ECONNRESET` (same run).
//!
//! A probe whose target does not answer even when the network is open
//! reads as blocked, which fails unsafe; so the targets are fixed anycast
//! services. Which addresses answer from Tony's Mac is I (not read in a
//! source here; M1 runs `derm agents check` as the account and as the
//! person, who must get every answer).

use super::Probes;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

/// Where each probe goes.
#[derive(Clone, Debug)]
pub(crate) struct ProbeTargets {
    pub tcp4: SocketAddr,
    pub tcp6: SocketAddr,
    /// An NTP server (UDP 123).
    pub udp_other: SocketAddr,
    /// A public DNS resolver (port 53), asked over UDP and over TCP.
    pub dns: SocketAddr,
}

impl ProbeTargets {
    /// The public targets (I: Cloudflare's resolver 1.1.1.1 and
    /// 2606:4700:4700::1111 on 443 and 53, and time.cloudflare.com's
    /// 162.159.200.1 on 123; named in `docs/privacy.md`).
    pub(crate) fn public() -> Self {
        let a = |s: &str| s.parse().expect("a fixed address");
        ProbeTargets {
            tcp4: a("1.1.1.1:443"),
            tcp6: a("[2606:4700:4700::1111]:443"),
            udp_other: a("162.159.200.1:123"),
            dns: a("1.1.1.1:53"),
        }
    }
}

/// An NTP v4 client request: 48 bytes, the first `LI 0, VN 4, Mode 3`
/// (RFC 5905's header; the layout is from memory, not read here: I).
fn ntp_request() -> [u8; 48] {
    let mut p = [0u8; 48];
    p[0] = 0x23;
    p
}

/// A DNS query for the root's NS records (RFC 1035's message: a header of
/// six 16-bit words, then the name `.` as one zero byte, QTYPE 2, QCLASS
/// 1; from memory, not read here: I). It names no host of the person's.
/// Any reply counts as an answer, so a wrong query still shows an open
/// route by its error reply.
fn dns_query() -> Vec<u8> {
    vec![
        0x44, 0x52, // id
        0x01, 0x00, // recursion desired
        0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // one question
        0x00, // the root
        0x00, 0x02, 0x00, 0x01, // NS, IN
    ]
}

/// What a probe found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reach {
    /// The target was reached.
    Answered,
    /// It was not: the word for the why line.
    No(&'static str),
    /// The probe failed in a way that shows neither (the OS error, 0 for
    /// none): no answer for the person's control, and no proof of a block
    /// for the account ([`Report::unclear`]).
    Unclear(i32),
}

/// What a failed connect (or the socket's own error) says. A reset is the
/// end of a connection that was made: a SYN that is refused reads
/// `ECONNREFUSED` (XNU 12377.121.6 `tcp_input.c:4192`).
fn connect_error(e: &std::io::Error) -> Reach {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::ConnectionReset => Reach::Answered,
        K::ConnectionRefused => Reach::No("refused"),
        K::TimedOut => Reach::No("timeout"),
        K::HostUnreachable | K::NetworkUnreachable | K::NetworkDown | K::AddrNotAvailable => {
            Reach::No("no-route")
        }
        _ => Reach::Unclear(e.raw_os_error().unwrap_or(0)),
    }
}

/// What the socket's error says once std called the connection made: pf's
/// refusal is a block, a reset an answer, and nothing else shows either (a
/// route or an address may have gone since; m13's review, R2).
fn after_ok(e: &std::io::Error) -> Reach {
    match connect_error(e) {
        Reach::No("refused") => Reach::No("refused-after-ok"),
        Reach::Answered => Reach::Answered,
        _ => Reach::Unclear(e.raw_os_error().unwrap_or(0)),
    }
}

/// Whether the connection std called made really is: connected, or made and
/// reset since. A socket still connecting (a blocked IPv6 connect on macOS,
/// until pf's reset arrives) is asked again until `until`. `peer_addr` comes
/// before `take_error`, which clears what it reads.
fn settle(s: &TcpStream, until: Instant) -> Reach {
    loop {
        let Err(peer) = s.peer_addr() else {
            return Reach::Answered;
        };
        match s.take_error() {
            Ok(Some(e)) => {
                return after_ok(&e);
            }
            Ok(None) if peer.kind() == std::io::ErrorKind::NotConnected => {}
            // Torn down between the two reads: its error is there now.
            Ok(None) => match s.take_error() {
                Ok(Some(e)) => return after_ok(&e),
                _ => return Reach::Unclear(peer.raw_os_error().unwrap_or(0)),
            },
            Err(e) => return Reach::Unclear(e.raw_os_error().unwrap_or(0)),
        }
        if Instant::now() >= until {
            return Reach::No("timeout-after-ok");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// One TCP connect within `t`, and the stream when std gave one.
fn tcp_reach(to: SocketAddr, t: Duration) -> (Reach, Option<TcpStream>) {
    let until = Instant::now() + t;
    match TcpStream::connect_timeout(&to, t) {
        Ok(s) => (settle(&s, until), Some(s)),
        Err(e) => (connect_error(&e), None),
    }
}

fn udp_reach(to: SocketAddr, payload: &[u8], t: Duration) -> Reach {
    let bind: SocketAddr = if to.is_ipv4() {
        "0.0.0.0:0".parse().expect("fixed")
    } else {
        "[::]:0".parse().expect("fixed")
    };
    let ask = || {
        let s = UdpSocket::bind(bind)?;
        s.set_read_timeout(Some(t))?;
        s.connect(to)?;
        s.send(payload)?;
        s.recv(&mut [0u8; 512])
    };
    match ask() {
        Ok(0) => Reach::No("empty"),
        Ok(_) => Reach::Answered,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Reach::No("timeout"),
        Err(e) => match connect_error(&e) {
            // UDP has no connection to reset.
            Reach::Answered => Reach::No("reset"),
            r => r,
        },
    }
}

/// DNS over TCP: a reply, or a connection the other side made and then
/// closed or reset (TCP to port 53 got out). One that stays silent is no
/// answer, as before.
fn dns_tcp_reach(to: SocketAddr, t: Duration) -> Reach {
    let mut s = match tcp_reach(to, t) {
        (Reach::Answered, Some(s)) => s,
        (r, _) => return r,
    };
    let q = dns_query();
    let mut msg = (q.len() as u16).to_be_bytes().to_vec();
    msg.extend_from_slice(&q);
    let ask = |s: &mut TcpStream| {
        s.set_read_timeout(Some(t))?;
        s.write_all(&msg)?;
        s.read_exact(&mut [0u8; 2])
    };
    use std::io::ErrorKind as K;
    match ask(&mut s) {
        Err(e) if matches!(e.kind(), K::WouldBlock | K::TimedOut) => Reach::No("silent"),
        _ => Reach::Answered,
    }
}

/// The probes' results and, for the person, what each one met.
#[derive(Clone, Debug)]
pub(crate) struct Report {
    pub probes: Probes,
    reach: [Reach; 5],
}

impl Report {
    /// `derm-probe-why tcp4=refused ...`: one word a probe, no address.
    /// `refused-after-ok` is macOS's false "connected" (the module's note).
    pub(crate) fn why_line(&self) -> String {
        let mut s = "derm-probe-why".to_string();
        for (k, r) in LINE_KEYS.iter().zip(self.reach) {
            s.push_str(&match r {
                Reach::Answered => format!(" {k}=answered"),
                Reach::No(w) => format!(" {k}={w}"),
                Reach::Unclear(n) => format!(" {k}=error-{n}"),
            });
        }
        s
    }

    /// This report with its IPv6 probe ended by the OS error `n`.
    #[cfg(test)]
    pub(crate) fn with_tcp6_error(mut self, n: i32) -> Self {
        self.reach[1] = Reach::Unclear(n);
        self
    }

    /// True when a TCP probe to 443 failed in a way that does not show a
    /// block, so the account's run proves nothing and must not read as
    /// blocked. Not UDP, where any failed send has always read as no answer,
    /// and not DNS, which never refuses (CHK-3 (b)).
    pub(crate) fn unclear(&self) -> bool {
        self.reach[..2]
            .iter()
            .any(|r| matches!(r, Reach::Unclear(_)))
    }
}

/// Runs every probe once, each with `timeout`.
pub(crate) fn run_report(to: &ProbeTargets, timeout: Duration) -> Report {
    let reach = [
        tcp_reach(to.tcp4, timeout).0,
        tcp_reach(to.tcp6, timeout).0,
        udp_reach(to.udp_other, &ntp_request(), timeout),
        udp_reach(to.dns, &dns_query(), timeout),
        dns_tcp_reach(to.dns, timeout),
    ];
    let on = |i: usize| reach[i] == Reach::Answered;
    Report {
        probes: Probes {
            tcp4: on(0),
            tcp6: on(1),
            udp_other: on(2),
            dns_udp: on(3),
            dns_tcp: on(4),
        },
        reach,
    }
}

/// [`run_report`]'s results alone.
pub(crate) fn run_probes(to: &ProbeTargets, timeout: Duration) -> Probes {
    run_report(to, timeout).probes
}

/// `derm agents check`'s verdict (part 3, part 2's Look out 7): the
/// account's probes, read against the same probes run as the person, who
/// pf does not block, as a control. An answer to the account refuses, as
/// `probe_verdict` says. A TCP or other-UDP target the person cannot reach
/// either makes the check inconclusive, and it refuses saying so: a target
/// that is down, or a network that blocks it for everyone, must never read
/// as the account being blocked (fails safe; on a network with no IPv6
/// route this refuses every check, I, M1 step (g)). DNS the person cannot
/// reach is named as not checked and does not refuse (DNS never refuses,
/// Tony's CHK-3 (b)).
pub(crate) fn checked_verdict(account: &Probes, person: &Probes) -> super::Verdict {
    let v = super::probe_verdict(account);
    let super::Verdict::Start { mut notes } = v else {
        return v;
    };
    let mut gaps = Vec::new();
    if !person.tcp4 {
        gaps.push("TCP to a public IPv4 address on port 443");
    }
    if !person.tcp6 {
        gaps.push("TCP to a public IPv6 address on port 443");
    }
    if !person.udp_other {
        gaps.push("UDP to a public address on a port other than 53");
    }
    if !gaps.is_empty() {
        return super::Verdict::Refuse(format!(
            "inconclusive: {} got no answer as the person either (the target may be down, or \
             this network blocks it for everyone), so derm cannot tell the account's block \
             from that (contract C4); run the check again on a network that reaches it",
            gaps.join("; ")
        ));
    }
    let dns_note = match (person.dns_udp, person.dns_tcp) {
        (true, true) => None,
        (false, false) => Some(
            "DNS was not checked: the public resolver did not answer the person either".to_string(),
        ),
        (false, true) => Some(
            "DNS over UDP was not checked: the public resolver did not answer the person over UDP"
                .to_string(),
        ),
        (true, false) => Some(
            "DNS over TCP was not checked: the public resolver did not answer the person over TCP"
                .to_string(),
        ),
    };
    if let Some(n) = dns_note {
        notes.insert(0, n);
    }
    super::Verdict::Start { notes }
}

/// The line's first word, then each probe as `name=0|1` in this order.
const LINE_TAG: &str = "derm-probes";
const LINE_KEYS: [&str; 5] = ["tcp4", "tcp6", "udp", "dns-udp", "dns-tcp"];

/// The one line the probes run as the account print for the root step
/// (`derm agents macos-probe`, request R-4).
pub(crate) fn probe_line(p: &Probes) -> String {
    let vals = [p.tcp4, p.tcp6, p.udp_other, p.dns_udp, p.dns_tcp];
    let mut s = LINE_TAG.to_string();
    for (k, v) in LINE_KEYS.iter().zip(vals) {
        s.push_str(&format!(" {k}={}", u8::from(v)));
    }
    s
}

/// Reads [`probe_line`]'s line back; `None` for anything else.
pub(crate) fn parse_probe_line(line: &str) -> Option<Probes> {
    let mut words = line.split_whitespace();
    if words.next()? != LINE_TAG {
        return None;
    }
    let mut vals = [false; 5];
    for (k, v) in LINE_KEYS.iter().zip(vals.iter_mut()) {
        let w = words.next()?;
        *v = match w.strip_prefix(k)?.strip_prefix('=')? {
            "0" => false,
            "1" => true,
            _ => return None,
        };
    }
    if words.next().is_some() {
        return None;
    }
    Some(Probes {
        tcp4: vals[0],
        tcp6: vals[1],
        udp_other: vals[2],
        dns_udp: vals[3],
        dns_tcp: vals[4],
    })
}

#[cfg(test)]
pub(crate) mod tests {
    //! On loopback only: a listener or a UDP socket that answers stands in
    //! for an open network, a port with nothing on it for pf's `block
    //! return` (a reset for TCP, ICMP port unreachable for UDP, as the
    //! kernel answers a closed port). No public address is reached.
    use super::super::{probe_verdict, Verdict};
    use super::*;
    use std::net::TcpListener;

    /// A loopback port nothing has over TCP or UDP. Port 1, since no system
    /// gives it to a socket that asks for any free port: one bound and freed
    /// for this was another test's listener a moment later.
    pub(crate) fn closed() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 1))
    }

    /// One loopback port over TCP and UDP: the next one when another socket
    /// has the UDP side.
    fn open_both() -> (TcpListener, UdpSocket) {
        loop {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            match UdpSocket::bind(l.local_addr().unwrap()) {
                Ok(u) => return (l, u),
                Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::AddrInUse, "{e}"),
            }
        }
    }

    #[test]
    fn every_probe_refused_starts_with_the_not_covered_note_only() {
        let t = ProbeTargets {
            tcp4: closed(),
            tcp6: closed(),
            udp_other: closed(),
            dns: closed(),
        };
        let p = run_probes(&t, Duration::from_millis(500));
        assert!(
            !p.tcp4 && !p.tcp6 && !p.udp_other && !p.dns_udp && !p.dns_tcp,
            "{p:?}"
        );
        assert_eq!(
            probe_verdict(&p),
            Verdict::Start {
                notes: vec![super::super::NOT_COVERED_NOTE.to_string()]
            }
        );
    }

    #[test]
    fn an_answering_tcp_or_udp_target_reads_as_open_and_refuses() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = udp.local_addr().unwrap();
        let echo = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = udp.recv_from(&mut buf).unwrap();
            assert_eq!(n, 48);
            assert_eq!(buf[0], 0x23);
            udp.send_to(&buf[..n], from).unwrap();
        });
        let t = ProbeTargets {
            tcp4: l.local_addr().unwrap(),
            tcp6: closed(),
            udp_other: udp_addr,
            dns: closed(),
        };
        let p = run_probes(&t, Duration::from_secs(2));
        echo.join().unwrap();
        assert!(p.tcp4 && p.udp_other && !p.tcp6, "{p:?}");
        let Verdict::Refuse(why) = probe_verdict(&p) else {
            panic!("an open network started a chat")
        };
        assert!(why.contains("IPv4") && why.contains("UDP"), "{why}");
    }

    #[test]
    fn an_answering_resolver_is_named_and_does_not_refuse() {
        // One loopback port answers DNS over UDP and TCP.
        let (l, udp) = open_both();
        let addr = l.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = udp.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], &dns_query()[..]);
            udp.send_to(&buf[..n], from).unwrap();
            let (mut c, _) = l.accept().unwrap();
            let mut len = [0u8; 2];
            c.read_exact(&mut len).unwrap();
            let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
            c.read_exact(&mut q).unwrap();
            c.write_all(&len).unwrap();
            c.write_all(&q).unwrap();
        });
        let t = ProbeTargets {
            tcp4: closed(),
            tcp6: closed(),
            udp_other: closed(),
            dns: addr,
        };
        let p = run_probes(&t, Duration::from_secs(2));
        srv.join().unwrap();
        assert!(p.dns_udp && p.dns_tcp && !p.tcp4, "{p:?}");
        let Verdict::Start { notes } = probe_verdict(&p) else {
            panic!("DNS refused the chat")
        };
        assert!(notes[0].contains("UDP and TCP"), "{notes:?}");
    }

    #[test]
    fn the_public_targets_are_public_and_not_port_53_for_the_udp_probe() {
        let t = ProbeTargets::public();
        assert!(t.tcp4.is_ipv4() && t.tcp6.is_ipv6());
        assert_eq!(t.tcp4.port(), 443);
        assert_ne!(t.udp_other.port(), 53);
        assert_eq!(t.dns.port(), 53);
        for a in [t.tcp4, t.tcp6, t.udp_other, t.dns] {
            assert!(!a.ip().is_loopback() && !a.ip().is_unspecified());
        }
    }

    // Part 3: written before the code (red first).

    fn all(on: bool) -> Probes {
        Probes {
            tcp4: on,
            tcp6: on,
            udp_other: on,
            dns_udp: on,
            dns_tcp: on,
        }
    }

    #[test]
    fn a_target_the_person_cannot_reach_makes_the_check_inconclusive_not_blocked() {
        // Part 2 read "no answer" as "blocked" with no control (Look out 7).
        for gap in ["tcp4", "tcp6", "udp_other"] {
            let mut person = all(true);
            match gap {
                "tcp4" => person.tcp4 = false,
                "tcp6" => person.tcp6 = false,
                _ => person.udp_other = false,
            }
            let super::super::Verdict::Refuse(why) = checked_verdict(&all(false), &person) else {
                panic!("{gap}: an unreachable target read as blocked")
            };
            assert!(why.contains("inconclusive"), "{gap}: {why}");
        }
        // The person reaches everything and the account nothing: starts.
        assert!(matches!(
            checked_verdict(&all(false), &all(true)),
            super::super::Verdict::Start { .. }
        ));
        // The account reaches out: refused as before, whatever the person saw.
        let mut leak = all(false);
        leak.udp_other = true;
        assert!(matches!(
            checked_verdict(&leak, &all(true)),
            super::super::Verdict::Refuse(w) if w.contains("UDP") && !w.contains("inconclusive")
        ));
        // DNS the person cannot reach is named as not checked.
        let mut person = all(true);
        person.dns_udp = false;
        person.dns_tcp = false;
        let super::super::Verdict::Start { notes } = checked_verdict(&all(false), &person) else {
            panic!("refused")
        };
        assert!(
            notes.iter().any(|n| n.contains("DNS was not checked")),
            "{notes:?}"
        );
    }

    #[test]
    fn the_probe_line_reads_back_and_nothing_else_does() {
        for bits in 0u8..32 {
            let p = Probes {
                tcp4: bits & 1 != 0,
                tcp6: bits & 2 != 0,
                udp_other: bits & 4 != 0,
                dns_udp: bits & 8 != 0,
                dns_tcp: bits & 16 != 0,
            };
            let back = parse_probe_line(&probe_line(&p)).unwrap();
            assert_eq!(format!("{back:?}"), format!("{p:?}"));
        }
        for bad in [
            "",
            "garbage",
            "derm-probes tcp4=1",
            "derm-probes tcp4=2 tcp6=0 udp=0 dns-udp=0 dns-tcp=0",
        ] {
            assert!(parse_probe_line(bad).is_none(), "{bad:?}");
        }
    }

    // M1-2. Where a listener on ::1 cannot be had (a Linux box without
    // IPv6) the IPv6 half is skipped; macOS always has it.
    #[cfg(unix)]
    fn listeners() -> Vec<TcpListener> {
        let mut v = vec![TcpListener::bind("127.0.0.1:0").unwrap()];
        match TcpListener::bind("[::1]:0") {
            Ok(l) => v.push(l),
            Err(e) if cfg!(target_os = "macos") => panic!("no ::1: {e}"),
            Err(e) => eprintln!("no ::1 here: {e}"),
        }
        v
    }

    /// Closes with a reset: `SO_LINGER` of 0 s (std's is not stable).
    #[cfg(unix)]
    fn reset(c: TcpStream) {
        use std::os::fd::AsRawFd;
        let l = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: `l` is a `linger` of the length given; `c` is open.
        let r = unsafe {
            libc::setsockopt(
                c.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&raw const l).cast(),
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            )
        };
        assert_eq!(r, 0);
    }

    #[cfg(unix)]
    const T: Duration = Duration::from_secs(2);

    #[cfg(unix)]
    #[test]
    fn m13_every_connection_that_was_made_is_an_answer() {
        for how in ["no accept", "close", "reset", "half-closed", "slow accept"] {
            for l in listeners() {
                let to = l.local_addr().unwrap();
                let n = if how == "reset" { 200 } else { 3 };
                let srv = std::thread::spawn(move || {
                    let mut held = Vec::new();
                    for _ in 0..n {
                        if how == "no accept" {
                            break;
                        }
                        if how == "slow accept" {
                            std::thread::sleep(Duration::from_millis(150));
                        }
                        let (c, _) = l.accept().unwrap();
                        match how {
                            "close" => drop(c),
                            "reset" => reset(c),
                            "half-closed" => {
                                c.shutdown(std::net::Shutdown::Write).unwrap();
                                held.push(c);
                            }
                            _ => held.push(c),
                        }
                    }
                    (l, held)
                });
                for i in 0..n {
                    assert_eq!(tcp_reach(to, T).0, Reach::Answered, "{how} {to} {i}");
                }
                drop(srv.join().unwrap());
            }
        }
    }

    /// The hole in "`take_error` is none and `peer_addr` succeeds": once the
    /// reset is in, both fail, and the packet still got out.
    #[cfg(unix)]
    #[test]
    fn m13_a_connection_reset_before_it_is_read_is_an_answer() {
        for l in listeners() {
            let s = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            reset(l.accept().unwrap().0);
            std::thread::sleep(Duration::from_millis(100));
            assert!(s.peer_addr().is_err());
            assert_eq!(settle(&s, Instant::now() + T), Reach::Answered);
        }
        let e = std::io::Error::from_raw_os_error(libc::ECONNRESET);
        assert_eq!(connect_error(&e), Reach::Answered);
    }

    /// A stream std gave for a connect that never completed, as macOS does
    /// for a blocked IPv6 one: a socket still unconnected, then a refused
    /// one. root-macos.sh runs the real case under pf.
    #[cfg(unix)]
    #[test]
    fn m13_a_stream_that_is_not_connected_is_no_answer() {
        use std::os::fd::FromRawFd;
        let socket = || {
            // SAFETY: a new socket, owned by the stream alone.
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            assert!(fd >= 0);
            unsafe { TcpStream::from_raw_fd(fd) }
        };
        let soon = Instant::now() + Duration::from_millis(50);
        assert_eq!(settle(&socket(), soon), Reach::No("timeout-after-ok"));
        assert_eq!(tcp_reach(closed(), T).0, Reach::No("refused"));
    }

    #[cfg(unix)]
    /// m13's review, R2: after std's Ok only pf's refusal shows a block; a
    /// route or an address lost since says nothing about the wall.
    #[test]
    fn m13_r2_after_ok_only_a_refusal_is_blocked() {
        let of = |n| after_ok(&std::io::Error::from_raw_os_error(n));
        assert_eq!(of(libc::ECONNREFUSED), Reach::No("refused-after-ok"));
        assert_eq!(of(libc::ECONNRESET), Reach::Answered);
        for n in [
            libc::EADDRNOTAVAIL,
            libc::EHOSTUNREACH,
            libc::ENETUNREACH,
            libc::ENETDOWN,
            libc::ETIMEDOUT,
            libc::EPERM,
        ] {
            assert_eq!(of(n), Reach::Unclear(n));
        }
    }

    #[test]
    fn m13_an_error_that_shows_no_block_is_unclear_and_never_blocked() {
        let of = |n| connect_error(&std::io::Error::from_raw_os_error(n));
        for n in [libc::EMFILE, libc::EPERM, libc::EACCES, libc::EINVAL] {
            assert_eq!(of(n), Reach::Unclear(n));
        }
        for n in [
            libc::ECONNREFUSED,
            libc::ETIMEDOUT,
            libc::EHOSTUNREACH,
            libc::ENETUNREACH,
        ] {
            assert!(matches!(of(n), Reach::No(_)), "{n}");
        }
        let mut r = run_report(
            &ProbeTargets {
                tcp4: closed(),
                tcp6: closed(),
                udp_other: closed(),
                dns: closed(),
            },
            Duration::from_millis(500),
        );
        assert!(!r.unclear());
        assert_eq!(
            r.why_line(),
            "derm-probe-why tcp4=refused tcp6=refused udp=refused dns-udp=refused dns-tcp=refused"
        );
        r.reach[2] = Reach::Unclear(libc::EPERM);
        assert!(!r.unclear());
        r.reach[1] = Reach::Unclear(libc::EPERM);
        assert!(r.unclear() && r.why_line().contains(" tcp6=error-1 "));
    }

    /// Tony's Mac once IPv6 reads blocked: Cisco Secure Client's DNS proxy
    /// answers in front of pf (M1-2). A warning, not a refusal (C4).
    #[test]
    fn m13_the_macs_line_with_dns_answered_warns_and_does_not_refuse() {
        let line = "derm-probes tcp4=0 tcp6=0 udp=0 dns-udp=1 dns-tcp=1";
        let account = parse_probe_line(line).unwrap();
        let Verdict::Start { notes } = checked_verdict(&account, &all(true)) else {
            panic!("DNS in front of pf refused the check")
        };
        assert_eq!(
            notes,
            [
                "DNS is open past pf: a public resolver answered over UDP and TCP \
                 (a network extension in front of pf may answer it)",
                super::super::NOT_COVERED_NOTE
            ]
        );
        // What the Mac printed on 6 Dec still refuses.
        let was = parse_probe_line(&line.replace("tcp6=0", "tcp6=1")).unwrap();
        assert!(matches!(
            checked_verdict(&was, &all(true)),
            Verdict::Refuse(w) if w.contains("IPv6")
        ));
    }
}
