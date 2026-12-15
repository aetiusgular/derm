"""test_rig_setup.LanDrop's other half: run in an empty network namespace,
which stands in for the rig. A second one is the VM on the bridge `dermvm`,
a third a machine on the LAN that routes 10.211.77.0/24 through the rig's LAN
address, as Tony's Mac did on 15 Dec 2026 (`route -n add -net 10.211.77.0/24
10.0.0.47`, then `curl http://10.211.77.1:8080/health` answered "OK").
Prints who reached what, before and after derm's table is loaded, as JSON."""

import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

repo = Path(sys.argv[1])
BRIDGE, RIG_LAN = "10.211.77.1", "10.0.0.47"

PROBE = r"""
import json, socket, sys
def tcp(ip, port):
    try:
        with socket.create_connection((ip, port), 2) as s:
            s.sendall(b"x"); return s.recv(100).decode() or None
    except OSError:
        return None
print(json.dumps({"%s:%d" % (ip, port): tcp(ip, port) for ip, port in json.load(sys.stdin)}))
"""


def sh(*a, **kw):
    return subprocess.run(a, check=True, capture_output=True, text=True, **kw)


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


def probe(ns, asks):
    return json.loads(sh(*ns, sys.executable, "-I", "-c", PROBE, input=json.dumps(asks)).stdout)


def main():
    vm = subprocess.Popen(["unshare", "-n", "sleep", "80"])
    lan = subprocess.Popen(["unshare", "-n", "sleep", "80"])
    try:
        time.sleep(0.3)
        in_vm = ["nsenter", "-t", str(vm.pid), "-n"]
        in_lan = ["nsenter", "-t", str(lan.pid), "-n"]
        sh("ip", "link", "set", "lo", "up")
        sh("sysctl", "-q", "-w", "net.ipv4.ip_forward=1")  # the rig routes for the VM (Incus, ipv4.nat)
        sh("ip", "link", "add", "dermvm", "type", "veth", "peer", "name", "eth0", "netns", str(vm.pid))
        sh("ip", "addr", "add", BRIDGE + "/24", "dev", "dermvm")
        sh("ip", "link", "set", "dermvm", "up")
        sh(*in_vm, "ip", "addr", "add", "10.211.77.2/24", "dev", "eth0")
        sh(*in_vm, "ip", "link", "set", "eth0", "up")
        sh(*in_vm, "ip", "route", "add", "default", "via", BRIDGE)
        sh("ip", "link", "add", "lan0", "type", "veth", "peer", "name", "eth0", "netns", str(lan.pid))
        sh("ip", "addr", "add", RIG_LAN + "/24", "dev", "lan0")
        sh("ip", "link", "set", "lan0", "up")
        sh(*in_lan, "ip", "addr", "add", "10.0.0.10/24", "dev", "eth0")
        sh(*in_lan, "ip", "link", "set", "eth0", "up")
        sh(*in_lan, "ip", "route", "add", "10.211.77.0/24", "via", RIG_LAN)
        tcp_server(BRIDGE, 8080, "llama-swap")
        tcp_server(BRIDGE, 1054, "egress-report")
        tcp_server(RIG_LAN, 8080, "rig-lan-address")
        time.sleep(0.5)
        asks = [(BRIDGE, 8080), (BRIDGE, 1054), (RIG_LAN, 8080)]
        out = {"route": sh("ip", "-o", "route", "get", BRIDGE).stdout.strip()}
        out["lan_before"] = probe(in_lan, asks)
        sh("nft", "-f", str(repo / "scripts/auto/net/derm_auto.nft"))
        out["lan"] = probe(in_lan, asks)
        out["vm"] = probe(in_vm, [(BRIDGE, 8080)])
        out["rig"] = probe([], [(BRIDGE, 8080)])
        print(json.dumps(out))
    finally:
        vm.kill()
        lan.kill()


main()
