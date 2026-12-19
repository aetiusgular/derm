"""test_egress.Real's other half: run in an empty network namespace, which is
the host. A second one is the VM. Prints what the VM could reach, as JSON."""

import asyncio
import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

repo, tmp, mode = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
sys.path[:0] = [str(repo / "scripts/auto/lib"), str(repo / "tests/auto")]
from autolib import egress  # noqa: E402
from test_egress import hello, query, response  # noqa: E402

OUT = "93.184.216.34"  # a public address, here on the host's own loopback
TARGET = "dualstack.k.sni.global.fastly.net"


def sh(*a, **kw):
    return subprocess.run(a, check=True, capture_output=True, text=True, **kw)


def rules(m):
    sh("nft", "-f", str(repo / "scripts/auto/net/derm_auto.nft"))
    t = (repo / "scripts/auto/net/derm_egress.nft").read_text()
    word = "reject with icmpx admin-prohibited" if m == "on" else 'limit rate 10/minute log prefix "derm-egress "'
    sh("nft", "-f", "-", input=t.replace("@MODE@", word))


def tcp_server(ip, port, word):
    """Says who was reached once a byte has come."""
    s = socket.create_server((ip, port))

    def go():
        while True:
            c, _ = s.accept()
            c.recv(1)
            c.sendall(word.encode())
            c.close()

    threading.Thread(target=go, daemon=True).start()


def resolver():
    s = socket.create_server((egress.ADDR, 53))
    while True:
        c, _ = s.accept()
        q = c.recv(4096)
        a = q[2:4] + b"\x81\x80\0\1\0\1\0\0\0\0" + q[14:] + b"\xc0\x0c\0\1\0\1\0\0\0\1\0\4" + socket.inet_aton(OUT)
        name = egress.question(q[2:])[1]
        if name in ("index.crates.io", TARGET):  # the chain of 19 Dec (test_egress.CRATES), cut short
            a = response(q[2:], [("index.crates.io", 5, TARGET, 60)] * (name != TARGET) + [(TARGET, 1, OUT, 30)])
        c.sendall(len(a).to_bytes(2, "big") + a)
        c.close()


VM = r"""
import json, socket, sys
d = json.load(sys.stdin)
def tcp(ip, port, data):
    try:
        with socket.create_connection((ip, port), 3) as s:
            s.sendall(bytes.fromhex(data)); return s.recv(100).decode() or None
    except OSError:
        return None
def dns(ip, q):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    try:
        s.sendto(bytes.fromhex(q), (ip, 53)); a = s.recv(2000); return a[-4:].hex() if a[7] else None
    except OSError:
        return None
def udp(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
    try:
        s.connect((ip, 443)); s.send(b"x"); return s.recv(9).decode()
    except OSError:
        return None
def report():
    with socket.create_connection(("10.211.77.1", 1054), 3) as s: return s.makefile().read()
o = d["out"]
cold = dns("10.211.77.1", d["q3"])
print(json.dumps({"dns_target_cold": cold,
  "listed": tcp(o, 443, d["listed"]), "unlisted": tcp(o, 443, d["unlisted"]), "noname": tcp(o, 443, d["noname"]),
  "ssh": tcp(o, 22, "00"), "lan": tcp("192.168.7.7", 443, d["listed"]), "dns_listed": dns("10.211.77.1", d["q"]),
  "dns_other_server": dns("8.8.8.8", d["q"]), "dns_unlisted": dns("10.211.77.1", d["q2"]), "udp": udp("198.51.100.9"),
  "target_tcp": tcp(o, 443, d["target"]),
  "dns_target": dns("10.211.77.1", d["q3"]), "report": report()}))
"""


def main():
    vm = subprocess.Popen(["unshare", "-n", "sleep", "80"])
    time.sleep(0.3)
    ns = ["nsenter", "-t", str(vm.pid), "-n"]
    sh("ip", "link", "set", "lo", "up")
    for ip in (OUT, "192.168.7.7"):
        sh("ip", "addr", "add", ip + "/32", "dev", "lo")
    sh("ip", "link", "add", "dermvm", "type", "veth", "peer", "name", "eth0", "netns", str(vm.pid))
    sh("ip", "addr", "add", "10.211.77.1/24", "dev", "dermvm")
    sh("ip", "link", "set", "dermvm", "up")
    sh(*ns, "ip", "addr", "add", "10.211.77.2/24", "dev", "eth0")
    sh(*ns, "ip", "link", "set", "eth0", "up")
    sh(*ns, "ip", "route", "add", "default", "via", "10.211.77.1")
    rules(mode)
    for port in (443, 22):
        tcp_server(OUT, port, OUT)
    tcp_server("192.168.7.7", 443, "lan")
    tcp_server("127.0.0.1", 9443, "index.crates.io")
    threading.Thread(target=resolver, daemon=True).start()
    (tmp / "mode").write_text(mode)

    async def dial(host, port):
        return ("127.0.0.1", 9443) if (host, port) == ("index.crates.io", 443) else ("127.0.0.1", 1)

    e = egress.Egress(repo / "scripts/auto/net/egress-hosts", tmp / "mode", tmp / "class", dial=dial)
    threading.Thread(target=lambda: asyncio.run(e.serve()), daemon=True).start()
    time.sleep(1)
    ask = {"out": OUT, "listed": hello("index.crates.io").hex(), "unlisted": hello("evil.example").hex(),
           "noname": hello(None).hex(), "q": query("index.crates.io").hex(), "q2": query("evil.example").hex(),
           "q3": query(TARGET).hex(), "target": hello(TARGET).hex()}
    try:
        print(sh(*ns, sys.executable, "-I", "-c", VM, input=json.dumps(ask)).stdout)
    except subprocess.CalledProcessError as x:
        print(x.stderr)
        raise
    finally:
        vm.kill()


main()
