"""derm's build in the test VM, by a user that has nothing.

  python3 -I build.py build <src> <bin>   the three binaries, into root's <bin>
  python3 -I build.py run <command>       one bash command in the same tree (r01)

A build runs what every crate brings: build scripts and procedural macros. It
ran as root, with the sign-in volume mounted. Now an ordinary user runs it: no
sudo, no group but its own, /srv/signin unmounted in its mount namespace,
which only root could undo. Root then takes three named files and runs
nothing else the user can write: install.sh, the units, the Pi package and
the preset come from <src>, root's own copy, which the rig's worker made with
`git archive` of the fetched commit and in which nothing is built.
"""

import hashlib
import os
import shutil
import stat
import subprocess
import sys
import time

USER = "build"
# Fixed and out of the system range: install.sh's `useradd --system` must give
# derm-box the uid and gid the sign-in stores were made with.
UID = 2100
HOME = "/home/build"  # short: r01's sockets must fit sun_path (P2B-1)
TREE = HOME + "/d"
SIGNIN = "/srv/signin"
# The volume, and where run-suite.sh's setup binds its parts (r01 runs after it).
MOUNTS = (SIGNIN, *(f"/var/lib/derm/agents/box/signin/{h}" for h in ("claude-code", "codex", "pi")))
TOOLCHAIN = "1.97.0-x86_64-unknown-linux-gnu"
BINARIES = ("derm", "derm-daemon", "derm-audit-feed")
CARGO = "cargo build --locked -q -p derm-cli -p derm-daemon -p derm-audit-linux"
MOST = 2 << 30

# As root, in a mount namespace of its own (unshare makes it private, so the
# VM's own mounts stay). $1: the mounts to take off, the volume first; $2: the
# folders to give it empty and private; the rest is what to run.
OFF = """
all=$1 own=$2 v=${1%% *}; shift 2
for m in $all; do while mountpoint -q "$m"; do umount "$m" || exit 97; done; done
[ -z "$(ls -A "$v" 2>/dev/null)" ] || { echo "$v is not empty with the volume off" >&2; exit 97; }
for t in $own; do mount -t tmpfs -o mode=1777,nosuid,nodev none "$t" || exit 97; done
cd / && exec "$@"
"""


class Refused(Exception):
    pass


def command(cmd, locked=True):
    """The argv that runs `cmd` as the user. `locked`: no program it starts
    can gain a privilege, and /tmp is its own. Off for r01, whose tests run
    bubblewrap and make their folders in the VM's /tmp."""
    env = {"HOME": HOME, "USER": USER, "LOGNAME": USER, "SHELL": "/bin/bash", "LANG": "C.UTF-8", "TERM": "dumb",
           "PATH": HOME + "/.cargo/bin:/usr/bin:/bin", "RUSTUP_TOOLCHAIN": TOOLCHAIN}
    drop = ["setpriv", f"--reuid={UID}", f"--regid={UID}", "--clear-groups", "--inh-caps=-all"]
    own = ""
    if locked:
        drop += ["--bounding-set=-all", "--no-new-privs"]
        own = "/tmp /var/tmp /dev/shm"
        env["TMPDIR"] = HOME + "/tmp"
    return ["unshare", "--mount", "/bin/bash", "-c", OFF, "off", " ".join(MOUNTS), own, *drop, "env", "-i",
            *(f"{k}={v}" for k, v in env.items()), "/bin/bash", "-c", f"cd {TREE} && {cmd}"]


def stop():
    """No process of the user is left: none can change a file later."""
    for _ in range(50):
        subprocess.run(["pkill", "-KILL", "-U", str(UID)], check=False)
        if subprocess.run(["pgrep", "-U", str(UID)], stdout=subprocess.DEVNULL, check=False).returncode == 1:
            return
        time.sleep(0.1)
    raise Refused("processes of the build user are left")


def run(cmd, locked=True, **kw):
    try:
        return subprocess.run(command(cmd, locked), stdin=subprocess.DEVNULL, start_new_session=True, check=False, **kw)
    finally:
        stop()


def prepare(src):
    """The user, root's toolchain copied (no fetch), a copy of the source.
    Root writes nothing in its reach after its first command."""
    root = f"/root/.rustup/toolchains/{TOOLCHAIN}"
    if os.path.lexists(HOME):
        raise Refused(f"{HOME} is there already, its user's to change: the VM was not restored")
    if not os.path.isdir(root):
        raise Refused(f"no {root} in the snapshot: rig-setup.sh --rebuild-vm (Tony's)")

    def sh(*argv):
        subprocess.run(argv, check=True, stdin=subprocess.DEVNULL)

    sh("groupadd", "--gid", str(UID), USER)
    sh("useradd", "--uid", str(UID), "--gid", str(UID), "--no-create-home", "--home-dir", HOME, "--shell", "/bin/bash", USER)
    for d in (HOME, HOME + "/tmp", HOME + "/.cargo", HOME + "/.rustup", HOME + "/.rustup/toolchains"):
        os.mkdir(d, 0o700)
    sh("cp", "-a", root, HOME + "/.rustup/toolchains/")
    sh("cp", "-a", "/root/.rustup/settings.toml", HOME + "/.rustup/")
    sh("cp", "-a", "/root/.cargo/bin", HOME + "/.cargo/")
    sh("cp", "-a", src, TREE)
    sh("chown", "-R", f"{UID}:{UID}", HOME)
    # What it must not have, each tried as it, with nothing locked.
    p = run(f"id -Gn; ls -A {SIGNIN} 2>/dev/null; ls /root 2>/dev/null; sudo -n -l >/dev/null 2>&1 && echo sudo; "
            '[ -w "$(command -v bash)" ] && echo writes; true', locked=False, stdout=subprocess.PIPE)
    if p.returncode or p.stdout.split() != [USER.encode()]:
        raise Refused(f"the build user is not alone (exit {p.returncode}, {len(p.stdout.split())} words)")


def take(home, parts, name, uid, dest):
    """One binary out of the user's tree, no link followed at any part of the
    path. Cargo hard-links its binaries to target/debug/deps, so the owner,
    not the link count, says that the file is the user's own."""
    fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts:
            up, fd = fd, os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(up)
        f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    except OSError as e:
        raise Refused(f"{name}: {e.strerror}") from None
    finally:
        os.close(fd)
    st = os.fstat(f)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or not 0 < st.st_size <= MOST:
        os.close(f)
        raise Refused(f"{name} is not a plain file of the build user's")
    with open(f, "rb") as r:
        h = hashlib.sha256()
        with open(os.open(f"{dest}/{name}", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700), "wb") as w:
            left = st.st_size
            while left and (b := r.read(min(left, 1 << 20))):
                h.update(b)
                w.write(b)
                left -= len(b)
    return h.hexdigest()


def build(src, dest):
    prepare(src)
    rc = run(CARGO).returncode
    if rc:
        raise Refused(f"cargo build exit {rc}")
    if os.path.lexists(dest):
        shutil.rmtree(dest)
    os.mkdir(dest, 0o700)
    for name in BINARIES:
        print(f"{take(HOME, ('d', 'target', 'debug'), name, UID, dest)}  {name}", flush=True)


def main(argv):
    try:
        if argv[:1] == ["build"] and len(argv) == 3:
            build(argv[1], argv[2])
            return 0
        if argv[:1] == ["run"] and len(argv) == 2:
            return run(argv[1], locked=False).returncode
    except (Refused, OSError, subprocess.CalledProcessError) as e:
        print(f"build.py: {e}", flush=True)
        return 98
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
