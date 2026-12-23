#!/usr/bin/env python3
"""CI's daemon client for G2a line 6 (root-macos-chat.sh), run as the
person, with the daemon's own token: a scripted approver, a chat token mint,
a tail of one chat's records, and chat-scope ops on the daemon socket.

  approver <sock> <token-file> <word>...   answer each approve in turn, then exit
  mint <sock> <token-file> <chat> <project>  print a minted chat token
  tail <sock> <token-file> <chat> <since-ms> <seconds>  print that chat's events
  chat <sock> <chat-token> <line>...        send lines with a chat token, print replies
  screen <sock> <token-file> <chat> <text>  put a screen for a chat (daemon scope)
"""
import json
import socket
import sys
import time


def conn(sock, token, client="derm-ci"):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock)
    s.settimeout(10)
    f = s.makefile("rwb", buffering=0)
    send(f, {"op": "hello", "token": token, "client": client})
    hello = json.loads(f.readline())
    if not hello.get("ok"):
        raise SystemExit("hello refused: %s" % hello)
    return s, f


def send(f, obj):
    f.write((json.dumps(obj) + "\n").encode())


def token_of(path):
    with open(path) as t:
        return t.read().strip()


def main():
    cmd, sock = sys.argv[1], sys.argv[2]
    if cmd == "approver":
        words = sys.argv[4:]
        s, f = conn(sock, token_of(sys.argv[3]), "derm-ci approver")
        send(f, {"op": "approver"})
        print("approver: %s" % f.readline().decode().strip(), flush=True)
        s.settimeout(120)
        while words:
            line = f.readline()
            if not line:
                break
            v = json.loads(line)
            req = v.get("approve")
            if not req:
                continue
            # G2b L-D: a word may carry a wait, "no@3", and the card's own
            # summary is printed; a sign-in card takes no yes in its first
            # second ("too soon", derm-daemon approver/signin.rs), so a yes
            # is sent again after it.
            word, _, wait = words.pop(0).partition("@")
            print("card %s %s: %s" % (req["id"], req.get("tool", ""), req.get("summary", "")), flush=True)
            if wait:
                time.sleep(float(wait))
            for _ in range(5):
                send(f, {"op": "answer", "id": req["id"], "chat": req["chat"], "answer": word})
                got = f.readline().decode().strip()
                print("answered %s %s: %s" % (req["id"], word, got), flush=True)
                if "too soon" not in got:
                    break
                time.sleep(1.2)
    elif cmd == "mint":
        s, f = conn(sock, token_of(sys.argv[3]))
        send(f, {"op": "token.mint", "chat": sys.argv[4], "harness": "claude-code", "project": sys.argv[5]})
        v = json.loads(f.readline())
        print(v.get("token", ""))
    elif cmd == "tail":
        s, f = conn(sock, token_of(sys.argv[3]))
        send(f, {"op": "tail", "chat": sys.argv[4], "since": int(sys.argv[5])})
        end = time.time() + float(sys.argv[6])
        # From the socket itself: a file made by makefile() reads nothing more
        # once one read timed out, so the first quiet spell ended the tail.
        # f is unbuffered, so it holds nothing back; a line in parts is kept
        # until its end comes.
        buf = b""
        while (left := end - time.time()) > 0:
            s.settimeout(left)
            try:
                got = s.recv(65536)
            except (socket.timeout, TimeoutError):
                break
            if not got:
                break
            *lines, buf = (buf + got).split(b"\n")
            for line in lines:
                print(line.decode().strip(), flush=True)
    elif cmd == "screen":
        s, f = conn(sock, token_of(sys.argv[3]))
        send(f, {"op": "screen.put", "chat": sys.argv[4], "rows": 24, "cols": 80,
                 "text": sys.argv[5], "scrollbackLines": 0, "at": int(time.time() * 1000)})
        print(f.readline().decode().strip(), flush=True)
    elif cmd == "chat":
        s, f = conn(sock, sys.argv[3])
        for l in sys.argv[4:]:
            f.write((l + "\n").encode())
            print(f.readline().decode().strip(), flush=True)


if __name__ == "__main__":
    main()
