#!/usr/bin/python3
"""G2b stage 1, B3: D3's scripted approver, run as the person with the
daemon's own token. It says yes to one card, the one that asks about the
turn's own command, <wait> seconds after it came, and no to every other.

  approver.py <sock> <token file> <marker> <wait s> <for s>

Prints "ready", then one JSON line per card: {"request", "tool", "named",
"answer", "waitedMs", "taken"}; "named": the card's text holds <marker>;
"taken": the daemon took the answer. Never the card's text. Ends after <for>
seconds, or when the daemon closes. The protocol is contracts/daemon-protocol.md's
(approver, approve, answer), as daemon_client.py's approver speaks it.
"""

import json
import socket
import sys
import time


def main(argv):
    sock, token_file, marker, wait, secs = argv
    end = time.time() + float(secs)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock)
    buf = b""

    def send(v):
        s.sendall((json.dumps(v) + "\n").encode())

    def line():
        nonlocal buf
        while b"\n" not in buf:
            left = end - time.time()
            if left <= 0:
                return None
            s.settimeout(left)
            try:
                got = s.recv(65536)
            except (socket.timeout, TimeoutError):
                return None
            if not got:
                return None
            buf += got
        one, buf = buf.split(b"\n", 1)
        return json.loads(one)

    def reply():
        """The daemon's answer to what was just sent; a card that comes in
        between waits its turn."""
        while True:
            v = line()
            if v is None or "ok" in v:
                return v or {}
            waiting.append(v)

    waiting, said_yes = [], False
    with open(token_file, encoding="utf-8") as f:
        send({"op": "hello", "token": f.read().strip(), "client": "derm g2b approver"})
    if not reply().get("ok"):
        return 1
    send({"op": "approver"})
    if not reply().get("ok"):
        return 1
    print("ready", flush=True)
    while True:
        v = waiting.pop(0) if waiting else line()
        if v is None:
            return 0
        card = v.get("approve")
        if not isinstance(card, dict):
            continue
        came = time.time()
        named = marker in str(card.get("summary", ""))
        yes = named and not said_yes
        if yes:
            said_yes = True
            time.sleep(float(wait))
        send({"op": "answer", "id": card.get("id"), "chat": card.get("chat"), "answer": "yes" if yes else "no"})
        taken = reply().get("ok") is True
        print(json.dumps({"request": card.get("id"), "tool": card.get("tool"), "named": named, "answer": "yes" if yes else "no",
                          "waitedMs": int((time.time() - came) * 1000), "taken": taken}), flush=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
