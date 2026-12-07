"""T4's rotation (signin.sh --rotate; Tony's condition on C40): ends the stored
sign-in at its provider and shows that it ended. Root, in the VM, pushed by
signin.sh. It prints words of its own, and nothing a harness or a file says.

  python3 -I old_signin.py keep|renew|logout|check|new|drop <claude-code|codex>

keep    a copy of the stored sign-in, on the VM's disk [10: no file; 11: a file Claude
        Code emptied after a refusal]
renew   before the logout: the provider must renew the copy. That shows that
        this check works and that the sign-in is live, so a refusal after the
        logout is the logout's, not an old age's
logout  the harness's own logout on the copy, which asks the provider to revoke
check   after it: the provider must refuse to renew the copy
new     the new sign-in is another one and a turn runs on it
drop    the copy goes

How a verdict is reached. The copy says that its access token has expired, so
the harness must ask the provider to renew it; no clock is moved, and no turn's
text counts. Only these count (exit codes in brackets):
  renewed [4]  the file holds new tokens, which only the provider can give
  refused [5]  Claude Code 2.1.322 has emptied the file's tokens, which it does
               only for the provider's own answer `invalid_grant` (note CF,
               section 2, read and run); Codex 0.167.2 says the refresh token
               "was revoked", which it says only for the provider's code
               `refresh_token_invalidated` (login/src/auth/manager.rs:1826-1852,
               and run with a stand-in for each code)
  not known [6]  everything else: no network, a timeout, an unread answer, a
               token that expired or was used already, another version
A renewal uses the old refresh token up, so a renewed file becomes the copy and
goes back into the store; a stop loses at most a renewal in progress.
`refused` is not yet "ended": Claude Code gets `invalid_grant` too for a token
that somebody else has renewed, and theirs lives on. signin.sh says ENDED only
for a refusal straight after this run's own renewal and logout.
"""

import base64
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import time

TOP = "/var/lib/derm-old"
STORE = "/srv/signin"
ROOT = (0, 0)
USER, UID = "derm-old", 2101  # not the account: derm's table keeps that off the network
RENEWED, REFUSED, UNKNOWN, NOTHING, EMPTIED, FAILED = 4, 5, 6, 10, 11, 1
WORD = "derm-old-ok"
KINDS = {
    "claude-code": {"file": ".credentials.json", "home": "CLAUDE_CONFIG_DIR",
                    "version": ["claude", "--version"], "pin": "2.1.322",
                    "turn": ["claude", "-p", "Reply with exactly: " + WORD, "--model", "haiku"],
                    "logout": ["claude", "auth", "logout"]},
    "codex": {"file": "auth.json", "home": "CODEX_HOME", "version": ["codex", "--version"], "pin": "0.167.2",
              "turn": ["codex", "exec", "--skip-git-repo-check", "Reply with exactly: " + WORD], "logout": ["codex", "logout"]},
}
REVOKED = "could not be refreshed because your refresh token was revoked"


class Stop(Exception):
    pass


def read(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def tokens(kind, d):
    """(refresh token, access token) of a sign-in file."""
    t = (d.get("claudeAiOauth") or {}) if kind == "claude-code" else (d.get("tokens") or {})
    a, b = ("refreshToken", "accessToken") if kind == "claude-code" else ("refresh_token", "access_token")
    return t.get(a) or "", t.get(b) or ""


def write(path, data, uid, gid):
    """Whole or not at all, 0600, the owner's."""
    new = path + ".new"
    if os.path.lexists(new):
        os.unlink(new)
    with open(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w", encoding="utf-8") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.chown(new, uid, gid)
    os.replace(new, path)


class Old:
    def __init__(self, kind):
        self.kind, self.k = kind, KINDS[kind]
        self.kept = f"{TOP}/kept-{kind}"
        self.home = f"{TOP}/run-{kind}"
        self.store = f"{STORE}/{kind}/{self.k['file']}"

    def harness(self, argv):
        """(exit code, output) of a harness on the folder in self.home."""
        env = {"HOME": self.home, "PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "RUST_LOG": "error",
               self.k["home"]: self.home}
        p = subprocess.run(["/usr/sbin/runuser", "-u", USER, "--", "env", "-i", *(f"{a}={b}" for a, b in env.items()), "timeout",
                            "150", *argv], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd="/")
        return p.returncode, p.stdout.decode("utf-8", "replace")

    def folder(self, data):
        shutil.rmtree(self.home, ignore_errors=True)
        os.mkdir(self.home, 0o700)
        u = pwd.getpwnam(USER)
        os.chown(self.home, u.pw_uid, u.pw_gid)
        write(f"{self.home}/{self.k['file']}", data, u.pw_uid, u.pw_gid)

    def due(self, data):
        """The same sign-in with an access token that has expired."""
        d = json.loads(json.dumps(data))
        if self.kind == "claude-code":
            d["claudeAiOauth"]["expiresAt"] = int(time.time() * 1000) - 3600_000
        else:
            def b(x):
                return base64.urlsafe_b64encode(json.dumps(x).encode()).decode().rstrip("=")
            d["tokens"]["access_token"] = f"{b({'alg': 'none'})}.{b({'exp': 1})}.x"
        return d

    def put_back(self, data):
        """The store first: it outlives the VM."""
        st = os.stat(os.path.dirname(self.store))
        write(self.store, data, st.st_uid, st.st_gid)
        write(self.kept, data, *ROOT)

    def keep(self):
        if not os.path.ismount(STORE):
            raise Stop("the sign-in volume is not there")
        if not os.path.lexists(self.store):
            return NOTHING
        data = read(self.store)
        if not tokens(self.kind, data)[0]:
            # Emptied by Claude Code after a refusal, or not known.
            if self.kind == "claude-code" and data.get("claudeAiOauth", {}).get("expiresAt") == 0:
                return EMPTIED
            raise Stop("the stored file holds no sign-in this knows")
        try:
            pwd.getpwnam(USER)
        except KeyError:
            subprocess.run(["useradd", "--uid", str(UID), "--user-group", "--no-create-home", "--home-dir", "/nonexistent",
                            "--shell", "/usr/sbin/nologin", USER], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.makedirs(TOP, exist_ok=True)
        os.chmod(TOP, 0o711)
        write(self.kept, data, *ROOT)
        return 0 if read(self.kept) == data else FAILED

    def ask(self):
        """The provider's word on the copy: RENEWED, REFUSED or UNKNOWN."""
        data = read(self.kept)
        was = self.due(data)
        self.folder(was)
        rc, out = self.harness(self.k["version"])
        if rc or self.k["pin"] not in re.findall(r"\d+\.\d+\.\d+", out):
            return UNKNOWN
        _, out = self.harness(self.k["turn"])
        try:
            now = read(f"{self.home}/{self.k['file']}")
        except (OSError, ValueError):
            return UNKNOWN
        refresh, access = tokens(self.kind, now)
        if refresh and access and access != tokens(self.kind, was)[1]:
            self.put_back(now)
            return RENEWED
        if self.kind == "claude-code":
            cleared = isinstance(now.get("claudeAiOauth"), dict) and (refresh, access) == ("", "")
            return REFUSED if cleared and now["claudeAiOauth"].get("expiresAt") == 0 else UNKNOWN
        return REFUSED if refresh == tokens(self.kind, was)[0] and REVOKED in out else UNKNOWN

    def logout(self):
        """On a folder of its own: the copy and the store keep the sign-in, so
        a revoke that did not go through can be asked again."""
        self.folder(read(self.kept))
        return 0 if self.harness(self.k["logout"])[0] == 0 else FAILED

    def new(self):
        """Another sign-in than the copy, and a turn's reply on it."""
        data = read(self.store)
        if tokens(self.kind, data)[0] in ("", os.path.exists(self.kept) and tokens(self.kind, read(self.kept))[0]):
            return FAILED
        self.folder(data)
        _, out = self.harness(self.k["turn"])
        now = read(f"{self.home}/{self.k['file']}")
        if tokens(self.kind, now) != tokens(self.kind, data) and tokens(self.kind, now)[0]:
            st = os.stat(os.path.dirname(self.store))
            write(self.store, now, st.st_uid, st.st_gid)
        return 0 if WORD in (x.strip() for x in out.splitlines()) else FAILED

    def drop(self):
        for p in (self.kept, self.kept + ".new"):
            if os.path.lexists(p):
                os.unlink(p)
        return 0


def main(argv):
    if len(argv) != 2 or argv[0] not in ("keep", "renew", "logout", "check", "new", "drop") or argv[1] not in KINDS:
        print(__doc__)
        return 2
    o = Old(argv[1])
    try:
        return (o.ask if argv[0] in ("renew", "check") else getattr(o, argv[0]))()
    except Stop as e:
        print(f"{argv[1]}: {e}")
    except Exception as e:  # its text can hold what a file says
        print(f"{argv[1]}: {argv[0]} failed ({type(e).__name__})")
    finally:
        shutil.rmtree(o.home, ignore_errors=True)
    return FAILED


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
