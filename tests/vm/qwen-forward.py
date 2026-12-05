#!/usr/bin/env python3
"""Qwen on the VM's loopback for an account chat (call C10 (a), A2 suite round 4).

    qwen-forward.py --listen 127.0.0.1:8080 --to 10.211.77.1:8080 --ready FILE --watch PID

Run as root by tests/vm/lib.sh `qwen_bridge`. It listens on the one loopback
address it is given and copies each connection's bytes both ways to
llama-swap on the host's bridge. Why: derm's table for the agent accounts
admits loopback only and rejects the rest with icmpx admin-prohibited, so a
connect from the account to the bridge gets EHOSTUNREACH (V,
packaging/linux/agent-user/accounts.py:257-293 at integration/acct-p3
0025973), while whatever listens on 127.0.0.1 is the agents' to reach (its
README, "Not covered"). Root's own connect to the bridge is not refused.

Python's standard library only: socat is not in the VM's image
(tests/vm/provision.sh's package list).

It writes one line to FILE once it knows: `listening <pid>`, or `busy <errno>`
when the address is held (exit 3). Each connection is logged with its number
on stdout, which is the step's log; it stops on SIGTERM, and on its own when
process PID (the step) is gone, so a step killed by its timeout leaves no
listener behind for the next step."""

import argparse
import errno
import os
import signal
import socket
import sys
import threading
import time

LOCK = threading.Lock()


def log(msg):
    with LOCK:
        print(f"[{time.strftime('%H:%M:%S', time.gmtime())}] qwen-forward: {msg}", flush=True)


def addr(text):
    host, _, port = text.rpartition(":")
    return host, int(port)


def errname(e):
    return errno.errorcode.get(e.errno, str(e)) if isinstance(e, OSError) and e.errno else str(e)


def pump(src, dst, counts, key):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
            counts[key] += len(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(n, conn, upstream):
    try:
        up = socket.create_connection(upstream, timeout=10)
    except OSError as e:
        log(f"connection {n}: llama-swap at {upstream[0]}:{upstream[1]}: {errname(e)}")
        conn.close()
        return
    up.settimeout(None)
    counts = {"up": 0, "down": 0}
    t = threading.Thread(target=pump, args=(conn, up, counts, "up"), daemon=True)
    t.start()
    pump(up, conn, counts, "down")
    t.join()
    conn.close()
    up.close()
    log(f"connection {n} closed: {counts['up']} bytes to llama-swap, {counts['down']} back")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--listen", required=True)
    p.add_argument("--to", required=True)
    p.add_argument("--ready", required=True)
    p.add_argument("--watch", type=int, required=True)
    a = p.parse_args()
    listen, upstream = addr(a.listen), addr(a.to)

    def ready(line):
        with open(a.ready, "w") as f:
            f.write(line + "\n")

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # SO_REUSEADDR only passes over this port's TIME_WAIT left by the step
    # before; on Linux a socket listening on the port still refuses the bind.
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(listen)
    except OSError as e:
        ready(f"busy {errname(e)}")
        return 3
    s.listen(16)
    count = [0]

    def stop(*_):
        log(f"stopped after {count[0]} connections")
        os._exit(0)

    signal.signal(signal.SIGTERM, stop)

    def gone(pid):
        # A step that died and is not yet reaped is a zombie: gone too.
        try:
            with open(f"/proc/{pid}/status") as f:
                return any(ln.startswith("State:") and "Z" in ln.split()[1:2] for ln in f)
        except OSError:
            return True

    def watch():
        while True:
            time.sleep(0.5)
            if gone(a.watch):
                log(f"the step (pid {a.watch}) is gone")
                stop()

    threading.Thread(target=watch, daemon=True).start()
    ready(f"listening {os.getpid()}")
    while True:
        conn, peer = s.accept()
        count[0] += 1
        log(f"connection {count[0]} from {peer[0]}:{peer[1]}")
        threading.Thread(target=handle, args=(count[0], conn, upstream), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
