//! The probes of `derm agents check` and of each account chat's start
//! (contract C4, Tony's CHK-3 (b)), run as the account by the root helper
//! after it drops to the account (C5): TCP to a public IPv4 and IPv6
//! address on 443, UDP to a public address on a port other than 53 (an
//! NTP query), and DNS to a public resolver over UDP and TCP. pf's anchor
//! answers a blocked TCP connect with a reset and a blocked UDP send with
//! ICMP unreachable (`block return`), so each probe ends fast either way;
//! the timeout covers a dropped packet. The result feeds `probe_verdict`.
//!
//! A probe whose target does not answer even when the network is open
//! reads as blocked, which fails unsafe; so the targets are fixed anycast
//! services. Which addresses answer from Tony's Mac is I (not read in a
//! source here; M1 runs `derm agents check` as the account and as the
//! person, who must get every answer).

use super::Probes;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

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
    /// 162.159.200.1 on 123; to be named in `docs/privacy.md`, request R-4).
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

fn tcp_answers(to: SocketAddr, t: Duration) -> bool {
    TcpStream::connect_timeout(&to, t).is_ok()
}

fn udp_answers(to: SocketAddr, payload: &[u8], t: Duration) -> bool {
    let bind: SocketAddr = if to.is_ipv4() {
        "0.0.0.0:0".parse().expect("fixed")
    } else {
        "[::]:0".parse().expect("fixed")
    };
    let Ok(s) = UdpSocket::bind(bind) else {
        return false;
    };
    if s.set_read_timeout(Some(t)).is_err() || s.connect(to).is_err() {
        return false;
    }
    if s.send(payload).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    matches!(s.recv(&mut buf), Ok(n) if n > 0)
}

fn dns_tcp_answers(to: SocketAddr, t: Duration) -> bool {
    let Ok(mut s) = TcpStream::connect_timeout(&to, t) else {
        return false;
    };
    let q = dns_query();
    let mut msg = (q.len() as u16).to_be_bytes().to_vec();
    msg.extend_from_slice(&q);
    if s.set_read_timeout(Some(t)).is_err() || s.write_all(&msg).is_err() {
        return false;
    }
    let mut len = [0u8; 2];
    s.read_exact(&mut len).is_ok()
}

/// Runs every probe once, each with `timeout`.
pub(crate) fn run_probes(to: &ProbeTargets, timeout: Duration) -> Probes {
    Probes {
        tcp4: tcp_answers(to.tcp4, timeout),
        tcp6: tcp_answers(to.tcp6, timeout),
        udp_other: udp_answers(to.udp_other, &ntp_request(), timeout),
        dns_udp: udp_answers(to.dns, &dns_query(), timeout),
        dns_tcp: dns_tcp_answers(to.dns, timeout),
    }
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
mod tests {
    //! On loopback only: a listener or a UDP socket that answers stands in
    //! for an open network, a port with nothing on it for pf's `block
    //! return` (a reset for TCP, ICMP port unreachable for UDP, as the
    //! kernel answers a closed port). No public address is reached.
    use super::super::{probe_verdict, Verdict};
    use super::*;
    use std::net::TcpListener;

    /// A port on loopback with nothing listening (bound, read, dropped).
    fn closed_tcp() -> SocketAddr {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    }
    fn closed_udp() -> SocketAddr {
        UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    }

    #[test]
    fn every_probe_refused_starts_with_the_not_covered_note_only() {
        let t = ProbeTargets {
            tcp4: closed_tcp(),
            tcp6: closed_tcp(),
            udp_other: closed_udp(),
            dns: closed_tcp(),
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
            tcp6: closed_tcp(),
            udp_other: udp_addr,
            dns: closed_tcp(),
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
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let udp = UdpSocket::bind(addr).unwrap();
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
            tcp4: closed_tcp(),
            tcp6: closed_tcp(),
            udp_other: closed_udp(),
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
}
