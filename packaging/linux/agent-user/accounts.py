#!/usr/bin/env python3
# derm's agent accounts on Linux (plans/parallel_build_accounts.md, lane L2;
# note CB sections 2.1 and 5). One helper for install.sh, uninstall.sh and
# derm: it validates names, keeps /etc/derm/agents.json, writes the nftables
# table, and checks what is installed. Run it with `python3 -I`. Installed
# as /usr/local/lib/derm/agents.py (install-account.sh's HELPER), which is
# the name a check on a machine uses (P2 box test, Look out for 11).
#
#   accounts.py check [--probe] [--json]       anyone; --probe as an agent account
#                                              (sudo -n -u derm-<slug> /usr/bin/python3 -I
#                                              /usr/local/lib/derm/agents.py check --probe)
#   accounts.py render                         the table for the installed accounts
#   accounts.py nftables-dropin                the drop-in on nftables.service (BT2-6)
#   accounts.py valid-slug <slug> | valid-label <label>
#   accounts.py upsert|remove ...              install.sh and uninstall.sh only (root)
#   accounts.py layout <slug>                  root: the account's signin/ and projects/
#   accounts.py trusted-dir <path>             anyone: every folder to it root's alone
#   accounts.py install-uninstaller <dir>      root: the undo, copied where only root writes
#   accounts.py verify-uninstaller             anyone: that copy is what the install recorded
#   accounts.py remove-uninstaller             root: with the last account
#   accounts.py tiocsti-off | tiocsti-restore  root: dev.tty.legacy_tiocsti, and its undo
#
# The check needs no privilege. `nft list` does: nfnetlink refuses every
# message from a socket without CAP_NET_ADMIN (Linux 6.18
# net/netfilter/nfnetlink.c:661), and nft 1.0.9 run as a plain user prints
# "Operation not permitted (you must be root)". So the check reads what root
# wrote (agents.json, agents.nft, the unit, the load marker), renders the
# table again and compares it byte for byte, and --probe, run as an agent
# account, sends real packets and expects the kernel to refuse them.

import errno
import grp
import hashlib
import json
import os
import pwd
import shlex
import re
import socket
import stat
import subprocess
import sys
import time
import unicodedata

ANCHOR = "/etc/derm/agents.json"
RULES = "/etc/derm/agents.nft"
UNIT = "/etc/systemd/system/derm-agents-nft.service"
MARKER = "/run/derm/agents-nft.loaded"
# BT2-6 (P box test 2; review F5R-8), Tony's call (P fix 6): nftables.service
# runs /etc/nftables.conf, which starts with `flush ruleset`, at start and at
# reload (nftables 1.0.9-1ubuntu0.1, read). PartOf= carries its stops and
# restarts to derm-agents-nft.service and ReloadPropagatedFrom= its reloads,
# but nothing carries a plain start from inactive (systemd.unit(5) at 255):
# `systemctl start nftables` flushed derm's table and left it gone until the
# next probe stopped the account's chats. This drop-in loads the table in
# nftables.service's own start and reload, just after its flush. The table
# file adds, deletes and defines the table in one transaction, so a second
# load is the same table. `-`: a failure here never stops nftables, and
# derm's probe and re-check still refuse and stop the account's chats.
# Review F6R-6: `systemctl stop nftables` stops derm's unit too (PartOf=),
# whose stop removes the load marker, and a later start of nftables alone
# would leave it inactive and `check` failing; so the drop-in also queues a
# start of derm's unit (--no-block: it is ordered After= nftables.service,
# and a start that waited for it from inside nftables' own start would wait
# on itself). On an active unit the start does nothing.
DROPIN = "/etc/systemd/system/nftables.service.d/derm-agents.conf"
DROPIN_TEXT = f"""# derm: agent accounts reach loopback only (packaging/linux/agent-user).
# Written by install.sh from accounts.py; removed by uninstall.sh with the
# last account. nftables.service's start and reload run its own file, whose
# first line is `flush ruleset`; derm's table is loaded again right after,
# in the same start or reload, and derm-agents-nft.service is started again
# if a stop of nftables stopped it. `-`: a failure here never stops nftables.
[Service]
ExecStartPost=-/usr/sbin/nft -f {RULES}
ExecStartPost=-/usr/bin/systemctl --no-block start derm-agents-nft.service
ExecReload=-/usr/sbin/nft -f {RULES}
"""
HELPER = "/usr/local/lib/derm/agents.py"
# Review AI-8 (lane PF; note CC section 6; case 284): the undo lines run as
# root, so what they name lives where only root writes, as dpkg keeps a
# package's maintainer scripts in root's /var/lib/dpkg/info with their
# md5sums beside them (dpkg 1.22.6 here, run), and its sha256 is recorded
# in /etc/derm. Every folder from / to it is checked: Debian's policy 9.1.2
# makes /usr/local root:staff 2775 when /etc/staff-group-for-usr-local
# exists (https://www.debian.org/doc/debian-policy/ch-opersys), which would
# let group staff replace it.
UNINSTALLER = "/usr/local/libexec/derm/agent-user"
UNINSTALLER_FILES = (("uninstall.sh", 0o755), ("uninstall-account.sh", 0o755), ("accounts.py", 0o644))
UNINSTALLER_SUMS = "/etc/derm/uninstall.sha256"
# dev.tty.legacy_tiocsti (note CC section 4, option 4d; plan P5): 0 makes
# TIOCSTI, which pushes bytes into a terminal's input, fail with EIO for any
# process without CAP_SYS_ADMIN (Linux v6.18 and v7.0
# drivers/tty/tty_io.c:2277; the sysctl is new in 6.2, absent in 6.1; at 6.2
# itself it refuses every caller). systemd-sysctl applies /etc/sysctl.d at
# boot, the lexically last file winning for a key (systemd v255
# man/standard-conf.xml, "confd"), so a later file can set it back; the
# check reads the running value, not the file.
TIOCSTI = "/proc/sys/dev/tty/legacy_tiocsti"
TIOCSTI_CONF = "/etc/sysctl.d/90-derm-agents.conf"
TIOCSTI_BEFORE = "/etc/derm/tiocsti.before"
TIOCSTI_TEXT = """# derm: agent accounts (packaging/linux/agent-user). TIOCSTI pushes bytes
# into a terminal's input, which no agent account needs; 0 refuses it to
# every process without CAP_SYS_ADMIN (Linux 6.2 and later).
# Undo: the last account's uninstall.sh puts back the value from before the
# install (/etc/derm/tiocsti.before) and removes this file.
dev.tty.legacy_tiocsti = 0
"""
# Under each account home (contracts/projects.md section 2.2, which the
# base wrote; derm_core::project::layout names the same): the sign-in store
# and each harness's folder in it, and the projects' parent, the account's
# and 0700, made by the installer. A project's own folders are the helper's.
SIGNIN = "signin"
SIGNIN_HARNESSES = ("claude-code", "codex", "pi")
# SI-1 F3: the sign-in commands' own temporary folder, signin/.tmp, beside
# the harness folders (never inside one, which a project chat may write).
# derm landlock makes it as the account when it is missing, so the check
# names it only when it is there and wrong.
SIGNIN_TMP = ".tmp"
PROJECTS = "projects"
GROUP = "derm-agents"
PREFIX = "derm-"
HOMES = "/var/lib/derm/agents"
TABLE = "derm_agents"
# One form on every system (plans/parallel_build_accounts.md section 2, as
# integration narrowed it from acct_W section 7 and Tony's call of 20 Nov,
# acct_W 12.1): Windows takes a local account name of at most 20 characters
# (USER_INFO_1), so derm-<slug> leaves 15. useradd's own limit is 32
# (shadow 4.13, run by lane L2).
SLUG_MAX = 15
# derm-agent is wave 5's agents' user (install.sh --owner) and derm-agents
# the group every account is in; a slug starting agent- would give
# derm-agent-<x>, the name of wave 5's sudoers file for a person x.
RESERVED = ("agent", "agents")
LABEL_MAX = 120
# TEST-NET-1 and the documentation prefix (RFC 5737, RFC 3849): nothing
# answers there, so a probe that is let through reaches no one.
PROBE_V4 = ("192.0.2.1", 9)
PROBE_V6 = ("2001:db8::1", 9)
# systemd-resolved's stub. The probe needs no resolver listening: with the
# table the kernel refuses the send before any socket on 127.0.0.53 is looked up.
PROBE_DNS = ("127.0.0.53", 53)


class Refused(Exception):
    pass


def slug_problem(slug):
    if not re.fullmatch(r"[a-z0-9-]+", slug or ""):
        return "a slug is 1 to 15 of a-z, 0-9 and -"
    if len(slug) > SLUG_MAX:
        return f"a slug is at most {SLUG_MAX} characters: Windows takes 20 characters for an account name and {PREFIX!r} is 5, and the slug is the same on every system"
    if slug in RESERVED or slug.startswith("agent-"):
        return f"the slug {slug!r} is reserved: derm-agent is wave 5's agents' user and derm-agents the accounts' group"
    return None


def label_problem(label):
    if not label:
        return "the subscription label is empty"
    if len(label) > LABEL_MAX:
        return f"the subscription label is over {LABEL_MAX} characters"
    for ch in label:
        # Control characters and format characters (bidi overrides, zero
        # width) would change how the label looks when it is shown back.
        if unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn"):
            return f"the subscription label holds U+{ord(ch):04X}, which is not shown as itself"
    return None


def account_name(slug):
    return PREFIX + slug


def home_of(slug):
    return f"{HOMES}/{slug}"


def trusted_regular(path, what):
    """lstat checks for a file root wrote: regular, not a link, root's, not group or world writable."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise Refused(f"{what} {path} is missing")
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise Refused(f"{what} {path} is not a regular file")
    if st.st_uid != 0:
        raise Refused(f"{what} {path} is not root's (owner uid {st.st_uid})")
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise Refused(f"{what} {path} is writable by others (mode {stat.S_IMODE(st.st_mode):o})")
    return st


def read_anchor(path=ANCHOR):
    """The contract's reader: None when there is no file, else the parsed data, else Refused."""
    if not os.path.lexists(path):
        return None
    trusted_regular(path, "the accounts file")
    with open(path, "rb") as f:
        raw = f.read(1 << 20)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise Refused(f"the accounts file {path} does not parse: {e}")
    shape_problem = anchor_shape_problem(data)
    if shape_problem:
        raise Refused(f"the accounts file {path}: {shape_problem}")
    return data


def anchor_shape_problem(data):
    if not isinstance(data, dict) or set(data) != {"version", "group", "accounts"}:
        return "the top level is not exactly version, group and accounts"
    if data["version"] != 1 or isinstance(data["version"], bool):
        return "version is not 1"
    if data["group"] != GROUP:
        return f"group is not {GROUP}"
    if not isinstance(data["accounts"], list):
        return "accounts is not a list"
    seen = set()
    for a in data["accounts"]:
        if not isinstance(a, dict) or set(a) != {"name", "uid", "subscription", "home"}:
            return "an account is not exactly name, uid, subscription and home"
        name = a["name"]
        if not isinstance(name, str) or not name.startswith(PREFIX) or slug_problem(name[len(PREFIX):]):
            return f"account name {name!r} is not {PREFIX}<slug>"
        slug = name[len(PREFIX):]
        if not isinstance(a["uid"], int) or isinstance(a["uid"], bool) or a["uid"] <= 0:
            return f"{name}: uid is not a positive number"
        if not isinstance(a["subscription"], str) or label_problem(a["subscription"]):
            return f"{name}: the subscription label is not plain text"
        if a["home"] != home_of(slug):
            return f"{name}: home is not {home_of(slug)}"
        if name in seen or a["uid"] in seen:
            return f"{name}: listed twice"
        seen.add(name)
        seen.add(a["uid"])
    return None


def write_anchor(data, path=ANCHOR):
    problem = anchor_shape_problem(data)
    if problem:
        raise Refused(f"refusing to write {path}: {problem}")
    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    tmp = path + ".new"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def render(gid, uids):
    """The table, byte for byte: install.sh loads it and check compares it."""
    if not uids:
        raise Refused("no accounts: there is no table to write")
    elements = ", ".join(str(u) for u in sorted(set(uids)))
    return f"""#!/usr/sbin/nft -f
# derm: agent accounts reach loopback only (packaging/linux/agent-user).
# Written by install.sh and uninstall.sh from {ANCHOR}; do not edit:
# both write it again, and `accounts.py check` compares it byte for byte.
# Undo: sudo {UNINSTALLER}/uninstall.sh --account <slug> for each account, or
#   nft delete table inet {TABLE}
table inet {TABLE}
delete table inet {TABLE}
table inet {TABLE} {{
	# Every account by uid as well as by group: a set-group-id program
	# changes the socket's fsgid (meta skgid reads the socket file's fsgid,
	# Linux 6.18 net/netfilter/nft_meta.c:152-154), a set-user-id one its fsuid.
	set uids {{
		type uid
		elements = {{ {elements} }}
	}}

	chain output {{
		type filter hook output priority filter; policy accept;
		meta skgid {gid} jump agents
		meta skuid @uids jump agents
	}}

	# Reject, not drop: a dropped TCP SYN is resent until connect() times
	# out; a reject fails it at once (EHOSTUNREACH), and UDP gets EPERM.
	chain agents {{
		meta l4proto {{ tcp, udp }} th dport 53 counter reject with icmpx admin-prohibited
		oif "lo" ip daddr 127.0.0.0/8 accept
		oif "lo" ip6 daddr ::1 accept
		counter reject with icmpx admin-prohibited
	}}
}}
"""


def group_gid():
    try:
        return grp.getgrnam(GROUP).gr_gid
    except KeyError:
        raise Refused(f"there is no group {GROUP}")


def render_installed(path=ANCHOR):
    data = read_anchor(path)
    if not data or not data["accounts"]:
        raise Refused("no accounts are installed")
    return render(group_gid(), [a["uid"] for a in data["accounts"]])


def boot_id():
    with open("/proc/sys/kernel/random/boot_id") as f:
        return f.read().strip()


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


def unit_text(here):
    with open(os.path.join(here, "derm-agents-nft.service"), encoding="utf-8") as f:
        return f.read()


def _dir_problem(st, where):
    if not stat.S_ISDIR(st.st_mode):
        return f"{where} is not a folder"
    if st.st_uid != 0:
        return f"{where} is not root's (owner uid {st.st_uid})"
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return f"{where} is writable by others (mode {stat.S_IMODE(st.st_mode):o})"
    return None


def root_dir_fd(path, make=False):
    """An open fd of `path`, after every folder from / to it was opened
    without following a link and found root's and writable by no one else.
    With `make`, a missing folder is made (root's, 0755) under the open one
    above it. Raises Refused."""
    if not path.startswith("/") or "//" in path or path.endswith("/") or any(p in (".", "..") for p in path.split("/")):
        raise Refused(f"{path} is not a plain absolute path")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    where = "/"
    try:
        problem = _dir_problem(os.fstat(fd), where)
        if problem:
            raise Refused(problem)
        for part in path.strip("/").split("/"):
            where = where.rstrip("/") + "/" + part
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            try:
                nfd = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                if not make:
                    raise Refused(f"{where} is missing")
                os.mkdir(part, 0o755, dir_fd=fd)
                nfd = os.open(part, flags, dir_fd=fd)
                os.fchown(nfd, 0, 0)
                os.fchmod(nfd, 0o755)
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise Refused(f"{where} is a link or not a folder")
                raise
            os.close(fd)
            fd = nfd
            problem = _dir_problem(os.fstat(fd), where)
            if problem:
                raise Refused(problem)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _read_at(dir_fd, name, limit=1 << 20):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Refused(f"{name} is not a regular file")
        data = b""
        while len(data) <= limit:
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                break
            data += chunk
        if len(data) > limit:
            raise Refused(f"{name} is over {limit} bytes")
        return st, data
    finally:
        os.close(fd)


def _write_at(dir_fd, name, data, mode):
    """Writes `name` in the open folder as a new file renamed over the old
    one, never through a link."""
    tmp = "." + name + ".new"
    try:
        os.unlink(tmp, dir_fd=dir_fd)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=dir_fd)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fchown(fd, 0, 0)
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)


def sums_text(digests):
    """sha256sum's own format, absolute paths: `sha256sum -c` reads it
    from any folder."""
    return "".join(f"{digests[name]}  {UNINSTALLER}/{name}\n" for name, _ in UNINSTALLER_FILES)


def cmd_install_uninstaller(src):
    """Copies the undo into UNINSTALLER and records each file's sha256 in
    UNINSTALLER_SUMS. The hash is of the bytes as read back from the copy."""
    need_root()
    fd = root_dir_fd(UNINSTALLER, make=True)
    try:
        digests = {}
        for name, mode in UNINSTALLER_FILES:
            with open(os.path.join(src, name), "rb") as f:
                data = f.read()
            _write_at(fd, name, data, mode)
            st, back = _read_at(fd, name)
            if back != data or st.st_uid != 0 or stat.S_IMODE(st.st_mode) != mode:
                raise Refused(f"{UNINSTALLER}/{name} is not what was copied")
            digests[name] = hashlib.sha256(back).hexdigest()
    finally:
        os.close(fd)
    etc = root_dir_fd(os.path.dirname(UNINSTALLER_SUMS), make=True)
    try:
        _write_at(etc, os.path.basename(UNINSTALLER_SUMS), sums_text(digests).encode(), 0o644)
    finally:
        os.close(etc)
    return digests


def uninstaller_problem():
    """None when the copy is whole: every folder to it root's and writable
    by no one else, each file a regular file of root's that only root can
    write, with the sha256 the install recorded. Else why not."""
    try:
        trusted_regular(UNINSTALLER_SUMS, "the uninstaller's sums")
        with open(UNINSTALLER_SUMS, "rb") as f:
            recorded = f.read(1 << 16)
        fd = root_dir_fd(UNINSTALLER)
    except Refused as e:
        return str(e)
    except OSError as e:
        return f"{UNINSTALLER_SUMS}: {e.strerror}"
    try:
        digests = {}
        for name, mode in UNINSTALLER_FILES:
            try:
                st, data = _read_at(fd, name)
            except FileNotFoundError:
                return f"{UNINSTALLER}/{name} is missing"
            except OSError as e:
                return f"{UNINSTALLER}/{name}: {e.strerror}"
            if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                return f"{UNINSTALLER}/{name} is not root's alone (owner uid {st.st_uid}, mode {stat.S_IMODE(st.st_mode):o})"
            digests[name] = hashlib.sha256(data).hexdigest()
    except Refused as e:
        return f"{UNINSTALLER}: {e}"
    finally:
        os.close(fd)
    if recorded != sums_text(digests).encode():
        return f"{UNINSTALLER} is not what the install recorded in {UNINSTALLER_SUMS}"
    return None


def cmd_remove_uninstaller():
    need_root()
    for path in [os.path.join(UNINSTALLER, n) for n, _ in UNINSTALLER_FILES] + [UNINSTALLER_SUMS]:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
    for d in (UNINSTALLER, os.path.dirname(UNINSTALLER)):
        try:
            os.rmdir(d)
        except OSError:
            pass


def tiocsti_value():
    """'0' or '1', or None on a kernel without the sysctl (before 6.2)."""
    try:
        with open(TIOCSTI) as f:
            return f.read().strip()
    except FileNotFoundError:
        return None


def cmd_tiocsti_off():
    """Records the value before the first install, writes the boot file
    and sets 0 now. Prints the value now, or 'absent'."""
    need_root()
    before = tiocsti_value()
    if before is None:
        print("absent")
        return
    if before not in ("0", "1"):
        raise Refused(f"{TIOCSTI} reads {before!r}, not 0 or 1")
    etc = root_dir_fd(os.path.dirname(TIOCSTI_BEFORE), make=True)
    try:
        if not os.path.lexists(TIOCSTI_BEFORE):
            _write_at(etc, os.path.basename(TIOCSTI_BEFORE), (before + "\n").encode(), 0o644)
        else:
            trusted_regular(TIOCSTI_BEFORE, "the value from before the install")
    finally:
        os.close(etc)
    sysctl_d = root_dir_fd(os.path.dirname(TIOCSTI_CONF), make=True)
    try:
        _write_at(sysctl_d, os.path.basename(TIOCSTI_CONF), TIOCSTI_TEXT.encode(), 0o644)
    finally:
        os.close(sysctl_d)
    with open(TIOCSTI, "w") as f:
        f.write("0")
    now = tiocsti_value()
    if now != "0":
        raise Refused(f"{TIOCSTI} reads {now!r} after writing 0")
    print(now)


def cmd_tiocsti_restore():
    """With the last account: the value from before the install, back, and
    the boot file gone. Prints what it set, or 'kept' when there is nothing
    recorded (an install before this step, or a kernel without the sysctl)."""
    need_root()
    if not os.path.lexists(TIOCSTI_BEFORE):
        print("kept")
        return
    trusted_regular(TIOCSTI_BEFORE, "the value from before the install")
    with open(TIOCSTI_BEFORE) as f:
        before = f.read().strip()
    if before not in ("0", "1"):
        raise Refused(f"{TIOCSTI_BEFORE} holds {before!r}, not 0 or 1; set dev.tty.legacy_tiocsti by hand")
    try:
        os.unlink(TIOCSTI_CONF)
    except FileNotFoundError:
        pass
    if tiocsti_value() is not None:
        with open(TIOCSTI, "w") as f:
            f.write(before)
    os.unlink(TIOCSTI_BEFORE)
    print(before)


def layout_problems(home, uid, gid=None, make=False):
    """The account's signin/, signin/<harness>/, signin/.tmp and projects/
    under its home: real folders (no link), the account's, 0700. A missing
    signin/.tmp is not a problem (the sign-in makes it). With `make` (root),
    a missing one is made and an existing one given that owner and mode,
    every step through an open folder and never through a link
    (contracts/projects.md 2.2; the shape of case 273). Returns the
    problems, or None when the home cannot be read (another user)."""
    problems = []
    try:
        parent = os.open(os.path.dirname(home), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e:
        return [f"{os.path.dirname(home)}: {e.strerror}"]
    try:
        try:
            hfd = os.open(os.path.basename(home), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        except PermissionError:
            return None
        except OSError as e:
            return [f"{home}: {e.strerror}"]
    finally:
        os.close(parent)
    try:
        st = os.fstat(hfd)
        if st.st_uid != uid or stat.S_IMODE(st.st_mode) & 0o077:
            return [f"{home} is not its own 0700 folder"]

        def one(dfd, name, where, optional=False):
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            try:
                fd = os.open(name, flags, dir_fd=dfd)
            except FileNotFoundError:
                if not make:
                    if not optional:
                        problems.append(f"{where} is missing")
                    return None
                os.mkdir(name, 0o700, dir_fd=dfd)
                fd = os.open(name, flags, dir_fd=dfd)
            except PermissionError:
                problems.append(f"{where} cannot be opened")
                return None
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.ENOTDIR):
                    problems.append(f"{where} is a link or not a folder; move it away and run the install again")
                else:
                    problems.append(f"{where}: {e.strerror}")
                return None
            if make:
                os.fchown(fd, uid, gid)
                os.fchmod(fd, 0o700)
            s2 = os.fstat(fd)
            if s2.st_uid != uid or stat.S_IMODE(s2.st_mode) != 0o700:
                problems.append(f"{where} is not the account's 0700 folder (owner uid {s2.st_uid}, mode {stat.S_IMODE(s2.st_mode):o})")
            return fd

        sfd = one(hfd, SIGNIN, f"{home}/{SIGNIN}")
        if sfd is not None:
            for h in SIGNIN_HARNESSES:
                fd = one(sfd, h, f"{home}/{SIGNIN}/{h}")
                if fd is not None:
                    os.close(fd)
            fd = one(sfd, SIGNIN_TMP, f"{home}/{SIGNIN}/{SIGNIN_TMP}", optional=True)
            if fd is not None:
                os.close(fd)
            os.close(sfd)
        pfd = one(hfd, PROJECTS, f"{home}/{PROJECTS}")
        if pfd is not None:
            os.close(pfd)
    finally:
        os.close(hfd)
    return problems


def cmd_layout(slug):
    need_root()
    p = slug_problem(slug)
    if p:
        raise Refused(p)
    try:
        pw = pwd.getpwnam(account_name(slug))
    except KeyError:
        raise Refused(f"no user {account_name(slug)}")
    home = home_of(slug)
    if pw.pw_dir != home:
        raise Refused(f"{pw.pw_name} has home {pw.pw_dir}, not {home}")
    fd = root_dir_fd(os.path.dirname(home))
    os.close(fd)
    problems = layout_problems(home, pw.pw_uid, pw.pw_gid, make=True)
    if problems:
        raise Refused("; ".join(problems))


# --- the check -------------------------------------------------------------


class Report:
    def __init__(self):
        self.items = []

    def ok(self, name, detail=""):
        self.items.append({"check": name, "ok": True, "detail": detail})

    def fail(self, name, detail, fix):
        self.items.append({"check": name, "ok": False, "detail": detail, "fix": fix})

    def skip(self, name, detail):
        self.items.append({"check": name, "ok": True, "skipped": True, "detail": detail})

    @property
    def passed(self):
        return all(i["ok"] for i in self.items)


UNDO = "sudo packaging/linux/agent-user/install.sh --account <slug> --subscription <label>"


def check_static(rep, anchor=ANCHOR, rules=RULES, marker=MARKER, unit=UNIT, here=None, dropin=DROPIN):
    try:
        data = read_anchor(anchor)
    except Refused as e:
        rep.fail("accounts file", str(e), "fix or remove it as root, then run " + UNDO)
        return None
    if data is None:
        rep.fail("accounts file", f"{anchor} is missing: no agent accounts", "run " + UNDO)
        return None
    rep.ok("accounts file", f"{len(data['accounts'])} account(s)")

    try:
        g = grp.getgrnam(GROUP)
        gid = g.gr_gid
    except KeyError:
        rep.fail("group", f"there is no group {GROUP}", "run " + UNDO)
        return data
    if g.gr_mem:
        rep.fail("group", f"{GROUP} has members besides its accounts: {', '.join(g.gr_mem)}",
                 f"remove them (gpasswd -d <user> {GROUP})")
    else:
        rep.ok("group", f"{GROUP} is gid {gid}")

    for a in data["accounts"]:
        name = a["name"]
        try:
            pw = pwd.getpwnam(name)
        except KeyError:
            rep.fail(f"account {name}", "no such user", "run " + UNDO)
            continue
        problems = []
        if pw.pw_uid != a["uid"]:
            problems.append(f"uid is {pw.pw_uid}, the file says {a['uid']}")
        if pw.pw_gid != gid:
            problems.append(f"primary group is gid {pw.pw_gid}, not {GROUP}")
        others = [x.gr_name for x in grp.getgrall() if name in x.gr_mem]
        if others:
            problems.append(f"also in {', '.join(others)}")
        if pw.pw_dir != a["home"]:
            problems.append(f"home is {pw.pw_dir}")
        try:
            hs = os.lstat(a["home"])
            if not stat.S_ISDIR(hs.st_mode) or hs.st_uid != pw.pw_uid or stat.S_IMODE(hs.st_mode) & 0o077:
                problems.append(f"{a['home']} is not its own 0700 folder")
        except OSError as e:
            problems.append(f"{a['home']}: {e.strerror}")
        if problems:
            rep.fail(f"account {name}", "; ".join(problems), "run " + UNDO.replace("<slug>", name[len(PREFIX):]))
        else:
            rep.ok(f"account {name}", f"uid {pw.pw_uid}, only in {GROUP}")
        check_layout(rep, name, a["home"], pw.pw_uid)

    check_machine(rep)
    if not data["accounts"]:
        rep.fail("table file", "no accounts", "run " + UNDO)
        return data
    want = render(gid, [a["uid"] for a in data["accounts"]])
    try:
        trusted_regular(rules, "the table file")
        with open(rules, encoding="utf-8") as f:
            have = f.read()
        if have != want:
            rep.fail("table file", f"{rules} is not the table for these accounts", "run " + UNDO)
        else:
            rep.ok("table file", rules)
    except Refused as e:
        rep.fail("table file", str(e), "run " + UNDO)
        have = None

    if os.path.isdir("/run/systemd/system"):
        try:
            trusted_regular(unit, "the unit")
            here = here or os.path.dirname(os.path.abspath(__file__))
            with open(unit, encoding="utf-8") as f:
                if here and os.path.exists(os.path.join(here, "derm-agents-nft.service")) and f.read() != unit_text(here):
                    rep.fail("unit", f"{unit} is not the shipped unit", "run " + UNDO)
                else:
                    rep.ok("unit", unit)
        except Refused as e:
            rep.fail("unit", str(e) + ": the table will not come back after a reboot", "run " + UNDO)
        try:
            trusted_regular(dropin, "the nftables drop-in")
            with open(dropin, encoding="utf-8") as f:
                if f.read() != DROPIN_TEXT:
                    rep.fail("nftables drop-in", f"{dropin} is not derm's drop-in", "run " + UNDO)
                else:
                    rep.ok("nftables drop-in", dropin)
        except Refused as e:
            rep.fail("nftables drop-in", str(e) + ": a `systemctl start nftables` would leave the table gone", "run " + UNDO)
    else:
        rep.skip("unit", "systemd is not running here (sd_booted: no /run/systemd/system); nothing loads the table at boot")

    try:
        trusted_regular(marker, "the load marker")
        with open(marker, encoding="utf-8") as f:
            lines = f.read().split("\n")
        loaded_boot = lines[0].strip() if lines else ""
        loaded_hash = lines[1].split()[0] if len(lines) > 1 and lines[1].split() else ""
        if loaded_boot != boot_id():
            rep.fail("loaded", "the table was not loaded since this boot", "sudo systemctl restart derm-agents-nft, or run " + UNDO)
        elif have is not None and loaded_hash != hashlib.sha256(have.encode("utf-8")).hexdigest():
            rep.fail("loaded", "the loaded table is not the table file", "sudo systemctl restart derm-agents-nft")
        else:
            rep.ok("loaded", "this boot, this table (root-written marker; --probe shows the kernel)")
    except (Refused, OSError) as e:
        rep.fail("loaded", str(e), "sudo systemctl restart derm-agents-nft, or run " + UNDO)
    return data


def check_layout(rep, name, home, uid):
    """The account's signin/ and projects/ (contracts/projects.md 2.2). Its
    home is 0700, so only root and the account can look; anyone else skips."""
    problems = layout_problems(home, uid)
    slug = name[len(PREFIX):]
    if problems is None:
        rep.skip(f"folders of {name}", f"{home} is the account's own; check --probe as {name}, or as root, looks inside")
    elif problems:
        rep.fail(f"folders of {name}", "; ".join(problems), "run " + UNDO.replace("<slug>", slug))
    else:
        rep.ok(f"folders of {name}", f"{SIGNIN}/ ({', '.join(SIGNIN_HARNESSES)}, {SIGNIN_TMP} when made) and {PROJECTS}/, its own, 0700")


def check_machine(rep):
    """What the install sets once for every account: the undo where only
    root writes (AI-8), and TIOCSTI off (note CC 4d)."""
    problem = uninstaller_problem()
    if problem:
        rep.fail("uninstaller", problem, "run " + UNDO + " again, which copies it and records it anew")
    else:
        rep.ok("uninstaller", f"{UNINSTALLER}/uninstall.sh, root's, as recorded in {UNINSTALLER_SUMS}")
    value = tiocsti_value()
    if value is None:
        rep.skip("TIOCSTI", "this kernel has no dev.tty.legacy_tiocsti (Linux 6.2 and later have it): it cannot be turned off here")
        return
    if value != "0":
        rep.fail("TIOCSTI", f"dev.tty.legacy_tiocsti is {value}: a process can push bytes into its terminal's input",
                 f"sudo sysctl -w dev.tty.legacy_tiocsti=0; a file in /etc/sysctl.d, /run/sysctl.d or /usr/lib/sysctl.d named after {os.path.basename(TIOCSTI_CONF)} may set it back at boot")
        return
    try:
        trusted_regular(TIOCSTI_CONF, "the boot setting")
        with open(TIOCSTI_CONF, encoding="utf-8") as f:
            same = f.read() == TIOCSTI_TEXT
    except (Refused, OSError) as e:
        rep.fail("TIOCSTI", f"off now, but {e}: it comes back on at the next boot", "run " + UNDO + " again")
        return
    if not same:
        rep.fail("TIOCSTI", f"off now, but {TIOCSTI_CONF} is not the shipped text", "run " + UNDO + " again")
    else:
        rep.ok("TIOCSTI", f"dev.tty.legacy_tiocsti is 0, and {TIOCSTI_CONF} keeps it at boot")


def send_errno(family, typ, addr, timeout=3.0):
    """Errno name of a send (UDP) or connect (TCP) to addr, 'ok', or 'timeout'."""
    try:
        s = socket.socket(family, typ)
    except OSError as e:
        return "unsupported:" + errno.errorcode.get(e.errno, str(e.errno))
    s.settimeout(timeout)
    try:
        if typ == socket.SOCK_DGRAM:
            s.sendto(b"derm-probe", addr)
        else:
            s.connect(addr)
        return "ok"
    except socket.timeout:
        return "timeout"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))
    finally:
        s.close()


BWRAP = "/usr/bin/bwrap"
USERNS_SYSCTL = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
BWRAP_PROFILE = "/etc/apparmor.d/bwrap-userns-restrict"


# Review P2R-14: the probe runs bubblewrap as derm's layer does
# (crates/derm-cli/src/run/mount/mod.rs, `probe`): --dev makes unprivileged
# bubblewrap nest a second user namespace and mount a devpts
# (bubblewrap.c:2136-2143, 3285-3297 at v0.11.1), and a tmpfs, so the check
# fails where the layer would.
PROBE_ARGS = ["--unshare-user", "--die-with-parent", "--bind", "/", "/", "--dev", "/dev", "--tmpfs", "/tmp", "--", "/bin/true"]


# 0.2.1 (review round 3, L-7): what a host with no usable mount layer does to
# account chats. Claude Code and Codex run a shell snapshot that sources
# HOME's start-up files, so derm refuses them without the tool shell; Pi runs
# `bash -c` with no snapshot and still starts.
NO_LAYER = "account Claude Code and Codex chats do not start, and Pi chats run on their Landlock domain alone"


def check_layer(rep, probe, bwrap=BWRAP, sysctl=USERNS_SYSCTL, profile=BWRAP_PROFILE):
    """Request PG-6 (lane PG): what an account chat's mount layer needs.
    derm makes it with Ubuntu's /usr/bin/bwrap, by that path, only when it
    is root's and no one else can write it (`run/mount`, case 37); with the
    kernel's user-namespace restriction on, bwrap works only under AppArmor's
    bwrap-userns-restrict profile (Ubuntu's apparmor 5.0.0~beta1-0ubuntu7
    ships it; P-B3, lane PG's R1). Without a layer an account Claude Code or
    Codex chat does not start (derm 0.2.1, `project::account_shell_refusal`)
    and a Pi chat runs on its Landlock domain alone and says so (P-C9): these
    lines are skipped, never failed, and name the fix (whether the check
    should fail is in the 0.2.1 notes, for Tony). With --probe, run as the
    account, bwrap makes a user namespace once."""
    name = "mount layer"
    try:
        st = os.lstat(bwrap)
    except OSError:
        rep.skip(name, f"no {bwrap}: {NO_LAYER} (a shared /tmp, the account's /dev/pts, resolved's and the bus's sockets in reach); install it: sudo apt install bubblewrap")
        return
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        rep.skip(name, f"{bwrap} is not a regular file of root's that only root can write, so derm does not use it: {NO_LAYER}; reinstall it: sudo apt install --reinstall bubblewrap")
        return
    restricted = False
    try:
        with open(sysctl, encoding="ascii") as f:
            restricted = f.read().strip() == "1"
    except OSError:
        pass
    if restricted and not os.path.isfile(profile):
        rep.skip(name, f"kernel.apparmor_restrict_unprivileged_userns is 1 and AppArmor's bwrap-userns-restrict profile ({profile}) is not there, so {bwrap} cannot make a user namespace: {NO_LAYER}; install the apparmor package that ships it (Ubuntu's apparmor 5.0.0~beta1-0ubuntu7 does; other releases not read)")
        return
    try:
        out = subprocess.run([bwrap, "--version"], capture_output=True, text=True, timeout=10, check=False)
        version = out.stdout.strip() or "of an unread version"
    except (OSError, subprocess.SubprocessError):
        version = "of an unread version"
    detail = f"{bwrap} ({version}), root's" + (f"; {profile} there" if restricted else "")
    if not probe:
        rep.ok(name, detail)
        return
    try:
        r = subprocess.run([bwrap, *PROBE_ARGS], capture_output=True, text=True, timeout=10, check=False)
        made, why = r.returncode == 0, (r.stderr.strip().splitlines() or [f"exit {r.returncode}"])[0]
    except (OSError, subprocess.SubprocessError) as e:
        made, why = False, str(e)
    if made:
        rep.ok(name, detail + "; made a user namespace as this account")
    else:
        rep.skip(name, f"{detail}; it could not make a user namespace as this account ({why}): {NO_LAYER}")


def check_probe(rep, data):
    me = os.getuid()
    names = {a["uid"]: a["name"] for a in (data or {}).get("accounts", [])}
    if me not in names:
        rep.fail("probe", f"uid {me} is not an agent account", "run it as one: sudo -n -u derm-<slug> python3 -I " + HELPER + " check --probe")
        return
    # Loopback: a UDP socket of our own on 127.0.0.1 takes the datagram.
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    rx.settimeout(2)
    got = send_errno(socket.AF_INET, socket.SOCK_DGRAM, rx.getsockname())
    try:
        reached = got == "ok" and rx.recv(64) == b"derm-probe"
    except OSError:
        reached = False
    rx.close()
    if reached:
        rep.ok("probe: loopback", f"{names[me]} reaches 127.0.0.1")
    else:
        rep.fail("probe: loopback", f"{names[me]} cannot reach 127.0.0.1 ({got})", "the table refuses loopback; run " + UNDO)

    # What the kernel says when the table refuses: EPERM for a datagram (the
    # output hook's verdict reaches sendto), EHOSTUNREACH for a TCP connect
    # (the reject's ICMP admin-prohibited). Anything else, such as a quick
    # ECONNREFUSED from the network, is not the table's answer.
    cases = [
        ("probe: outbound UDP", socket.AF_INET, socket.SOCK_DGRAM, PROBE_V4, {"EPERM"}),
        ("probe: outbound TCP", socket.AF_INET, socket.SOCK_STREAM, PROBE_V4, {"EHOSTUNREACH", "EPERM"}),
        ("probe: DNS on loopback", socket.AF_INET, socket.SOCK_DGRAM, PROBE_DNS, {"EPERM"}),
        ("probe: outbound UDP over IPv6", socket.AF_INET6, socket.SOCK_DGRAM, PROBE_V6, {"EPERM"}),
    ]
    for name, fam, typ, addr, refused in cases:
        t0 = time.monotonic()
        got = send_errno(fam, typ, addr)
        took = time.monotonic() - t0
        if got.startswith("unsupported:") or (fam == socket.AF_INET6 and got in ("ENETUNREACH", "EADDRNOTAVAIL") and not has_v6_route()):
            rep.skip(name, f"no IPv6 here ({got})")
        elif got in refused and took < 1.0:
            rep.ok(name, f"{addr[0]} refused at once ({got})")
        else:
            rep.fail(name, f"{addr[0]} was not refused by the table ({got} after {took:.1f}s)",
                     "the table is not loaded: sudo systemctl restart derm-agents-nft, or run " + UNDO)


def has_v6_route():
    try:
        with open("/proc/net/ipv6_route") as f:
            return any(line.split()[0] == "0" * 32 and line.split()[9] != "lo" for line in f)
    except OSError:
        return False


def print_report(rep, as_json):
    if as_json:
        print(json.dumps({"ok": rep.passed, "checks": rep.items}, indent=2))
        return
    for i in rep.items:
        mark = "skip" if i.get("skipped") else ("ok  " if i["ok"] else "FAIL")
        print(f"{mark} {i['check']}: {i['detail']}")
        if not i["ok"]:
            print(f"     fix: {i['fix']}")
    print("agent accounts: " + ("ok" if rep.passed else "not ok"))


# --- install.sh and uninstall.sh -------------------------------------------


def need_root():
    if os.geteuid() != 0:
        raise Refused("this step runs as root (install.sh and uninstall.sh call it)")


def cmd_upsert(slug, uid, label):
    need_root()
    for p in (slug_problem(slug), label_problem(label)):
        if p:
            raise Refused(p)
    data = read_anchor() or {"version": 1, "group": GROUP, "accounts": []}
    entry = {"name": account_name(slug), "uid": int(uid), "subscription": label, "home": home_of(slug)}
    for i, a in enumerate(data["accounts"]):
        if a["name"] == entry["name"]:
            data["accounts"][i] = entry
            break
        if a["uid"] == entry["uid"]:
            raise Refused(f"uid {uid} is already {a['name']} in {ANCHOR}")
    else:
        data["accounts"].append(entry)
    write_anchor(data)


def cmd_remove(slug):
    need_root()
    data = read_anchor()
    if data is None:
        print("0")
        return
    data["accounts"] = [a for a in data["accounts"] if a["name"] != account_name(slug)]
    if data["accounts"]:
        write_anchor(data)
    else:
        os.unlink(ANCHOR)
    print(len(data["accounts"]))


def cmd_marker(rules=RULES, marker=MARKER):
    need_root()
    os.makedirs(os.path.dirname(marker), mode=0o755, exist_ok=True)
    tmp = marker + ".new"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w") as f:
        f.write(f"{boot_id()}\n{sha256(rules)}  {rules}\n")
    os.replace(tmp, marker)


def open_nofollow(path, flags):
    """Review P2R-13: opens an absolute `path` one part at a time from `/`,
    with no link followed at any part (O_NOFOLLOW on each folder and on the
    file), so a registry under a folder that is a link is not read."""
    parts = [p for p in path.split("/") if p]
    if not path.startswith("/") or not parts or any(p in (".", "..") for p in parts):
        raise OSError(errno.EINVAL, "not a plain absolute path", path)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in parts[:-1]:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return os.open(parts[-1], flags | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    finally:
        os.close(fd)


ACL_ACCESS = "system.posix_acl_access"
ACL_DEFAULT = "system.posix_acl_default"
ACL_USER = 0x02
ACL_GROUP = 0x08


def shq(text):
    return shlex.quote(text)


def acl_names(path, gid, uid):
    """Step A4: the entries of `path`'s access and default lists that name
    `gid` (a named group) or `uid` (a named user), as setfacl's specs
    (`u:<uid>`, `d:g:<gid>`, ...). The lists are read as the kernel stores
    them (version 2, then le16 tag, le16 perm, le32 id per entry; Linux v7.0
    include/uapi/linux/posix_acl_xattr.h), never following a link. An entry
    keeps its number after userdel and groupdel (note CG section 4)."""
    found = []
    for name, pre in ((ACL_ACCESS, ""), (ACL_DEFAULT, "d:")):
        try:
            raw = os.getxattr(path, name, follow_symlinks=False)
        except OSError:
            continue
        if len(raw) < 4 or (len(raw) - 4) % 8 or int.from_bytes(raw[:4], "little") != 2:
            continue
        for i in range(4, len(raw), 8):
            tag = int.from_bytes(raw[i:i + 2], "little")
            ident = int.from_bytes(raw[i + 4:i + 8], "little")
            if tag == ACL_USER and uid is not None and ident == uid:
                found.append(f"{pre}u:{uid}")
            elif tag == ACL_GROUP and gid is not None and ident == gid:
                found.append(f"{pre}g:{gid}")
    return found


ACL_USER_OBJ = 0x01
ACL_GROUP_OBJ = 0x04
ACL_MASK = 0x10
ACL_OTHER = 0x20


def acl_decode(raw):
    """A list as the kernel stores it (version 2, then le16 tag, le16 perm,
    le32 id per entry), or None when it is not whole."""
    if len(raw) < 4 or (len(raw) - 4) % 8 or int.from_bytes(raw[:4], "little") != 2:
        return None
    return [
        [int.from_bytes(raw[i:i + 2], "little"), int.from_bytes(raw[i + 2:i + 4], "little"),
         int.from_bytes(raw[i + 4:i + 8], "little")]
        for i in range(4, len(raw), 8)
    ]


def acl_encode(entries):
    out = (2).to_bytes(4, "little")
    for tag, perm, ident in sorted(entries, key=lambda e: (e[0], e[2])):
        out += tag.to_bytes(2, "little") + perm.to_bytes(2, "little") + ident.to_bytes(4, "little")
    return out


def acl_without_uid(entries, uid):
    """`entries` without the named user entry for `uid`, or None when it has
    none. The mask never widens: the old mask cut to the union of what is
    left; with no named entry left, the mask goes and the owning group's
    entry is cut to it (acl 2.3.2 tools/do_set.c remove_extended_entries:
    the owning group keeps no right it did not have)."""
    left = [e for e in entries if not (e[0] == ACL_USER and e[2] == uid)]
    if len(left) == len(entries):
        return None
    mask = next((e for e in left if e[0] == ACL_MASK), None)
    if mask is not None:
        union = 0
        for e in left:
            if e[0] in (ACL_USER, ACL_GROUP, ACL_GROUP_OBJ):
                union |= e[1]
        if any(e[0] in (ACL_USER, ACL_GROUP) for e in left):
            mask[1] &= union
        else:
            for e in left:
                if e[0] == ACL_GROUP_OBJ:
                    e[1] &= mask[1]
            left = [e for e in left if e[0] != ACL_MASK]
    return left


def acl_takeback_one(fd, show, uid, dry, problems):
    """Takes `uid`'s named user entries off the access list (and, on a
    folder, the default list) of the inode `fd` holds (an O_PATH descriptor
    opened with no link followed), through /proc/self/fd/<fd>: the name is
    never looked up again. A list left with only the base entries is kept
    by the kernel as the mode (posix_acl_update_mode). True when it named
    the uid."""
    st = os.fstat(fd)
    if stat.S_ISLNK(st.st_mode):
        return False
    here = f"/proc/self/fd/{fd}"
    names = [ACL_ACCESS] + ([ACL_DEFAULT] if stat.S_ISDIR(st.st_mode) else [])
    hit = False
    for name in names:
        try:
            raw = os.getxattr(here, name)
        except OSError as e:
            if e.errno not in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
                problems.append(f"{show}: its list not read ({e.strerror or e})")
            continue
        entries = acl_decode(raw)
        if entries is None:
            problems.append(f"{show}: its list is not one the kernel writes; left as it is")
            continue
        left = acl_without_uid(entries, uid)
        if left is None:
            continue
        hit = True
        if dry:
            continue
        try:
            os.setxattr(here, name, acl_encode(left))
        except OSError as e:
            problems.append(f"{show}: uid {uid} not taken off its list ({e.strerror or e})")
    return hit


class Where:
    """A path inside a walked project, built only when a line names it
    (review D2, A2 round 4): the walk keeps each level's own name, not its
    folder's whole path. `levels` is the walk's list of levels (the first
    is the project's own, unnamed); read when formatted, at once."""

    __slots__ = ("name", "parts", "top")

    def __init__(self, top, levels, name):
        self.top = top
        self.parts = levels
        self.name = name

    def __str__(self):
        return os.path.join(self.top, *[lv[0] for lv in self.parts[1:]], self.name)

    def __format__(self, spec):
        return format(str(self), spec)


class Capped:
    """A list of problems that keeps the first `shown` lines of one walk and
    counts the rest (each line can name a path megabytes long, review D2)."""

    def __init__(self, out, top, shown=20):
        self.out = out
        self.top = top
        self.shown = shown
        self.n = 0

    def append(self, text):
        self.n += 1
        if self.n <= self.shown:
            self.out.append(text)

    def close(self):
        if self.n > self.shown:
            self.out.append(f"{self.top}: {self.n - self.shown} more problems like those above: sudo getfacl -R -P -n {shq(self.top)}")


def raise_nofile():
    """Raises the soft RLIMIT_NOFILE to the hard one: any process may raise
    its soft limit up to its hard limit (setrlimit(2)). Since review D2 (A2
    round 4) the walk below holds a few descriptors at any depth, and the
    folders above each project one each, so this is a margin only (review
    S3, A2 round 3). A limit that cannot be raised is left as it is; the
    walk then names what it could not open."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft != hard:
            resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    except (ImportError, ValueError, OSError):
        pass


def back_out(fd, want):
    """Why the walk could not come back out of the folder `fd` to the
    folder whose (device, inode) is `want`, or None when it can (review R1,
    A2 round 5: `..` needs search permission on the folder)."""
    try:
        up = os.open("..", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=fd)
    except OSError as e:
        return e.strerror or str(e)
    try:
        st = os.fstat(up)
    finally:
        os.close(up)
    return None if (st.st_dev, st.st_ino) == want else "its folder is not the one walked"


def reach(top, top_fd, levels, sink):
    """The folder of the last of `levels`, opened again from `top_fd` (the
    project `top`'s own) by each level's name and checked against its
    (device, inode) (review R1, A2 round 5; what fts does with FTS_NOCHDIR,
    from the path). A level that
    cannot be reached again is dropped with every level below it, each
    named with the walk's names it had left, and the deepest level reached
    is returned (`top_fd` for the project's own)."""
    at = top_fd
    for i in range(1, len(levels)):
        name, want = levels[i][0], levels[i][1]
        try:
            nxt = os.open(name, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=at)
        except OSError as e:
            why = e.strerror or str(e)
        else:
            st = os.fstat(nxt)
            if (st.st_dev, st.st_ino) == want:
                if at != top_fd:
                    os.close(at)
                at = nxt
                continue
            os.close(nxt)
            why = "moved while walked"
        for j in range(i, len(levels)):
            left = sum(1 for _ in levels[j][2])
            sink.append(f"{Where(top, levels[:j], levels[j][0])}: not reached again ({why}), so the {left} names left in it were not checked")
        del levels[i:]
        return at
    return at


def acl_takeback(uid, registries, dry=False, walk_cap=None, cap=1 << 20):
    """Step A4, Tony's call C-1 (a) (review RA4-6): as root, takes the agent
    account's uid off every access and default list in each registered
    project, on the project's folder, every folder above it, and what it
    holds (every entry, as `derm project remove`'s undo walks them, review
    F2: an agent can make 200,000 names first; `walk_cap` is for a test), by number: an entry keeps its number
    after userdel, and a user made later with it would get the project
    (note CG run U3). Every part is opened from `/` with O_PATH|O_NOFOLLOW,
    a link at any part is not followed (inside: skipped), folders are walked
    through the held descriptor, and the lists are written through
    /proc/self/fd/<n> of the held inode: an agent that swaps a name changes
    which inode is reached, never makes root follow a link (note CG S2/S3).
    Only entries naming `uid` go, and no right widens (acl_without_uid), so
    a file an agent linked in loses only the gone account's entry. Returns
    (lines, problems).

    Review S3 (A2 round 3): each folder's names are read whole, its entries
    taken in order and a folder entered when it is met, not a descriptor
    held for every folder still to walk, which ran out of descriptors
    (EMFILE) in a wide project; what cannot be opened is named. Review D2
    (A2 round 4): the walk holds only the folder it is in and goes back up
    by `..`, checked against the device and inode it kept, and each level
    keeps its own name, not its folder's path: memory and descriptors no
    longer grow with the depth squared and the depth (an account can make a
    chain deep enough to run root out of memory). Review R1 (A2 round 5):
    nothing inside the project stops the walk; each case is named, so the
    step fails and keeps the uid, and the walk goes on. A folder the walk
    cannot come back out of (`..` from it cannot be opened, as the person's
    dry run cannot in a folder of mode 444, or is not the folder walked) is
    not gone into. A folder closed or moved while it is walked: the folders
    above it are opened again from the project by the names walked, each
    checked against its device and inode (reach); a level not reached
    again is named with the names it had left, and the walk goes on from
    the deepest level reached. The first 20 problems of a project are named
    and the rest counted."""
    raise_nofile()
    folders, problems = registry_folders(registries, cap)
    lines = []
    done = set()
    done_keys = set()

    def chain(folder):
        parts = [x for x in folder.split("/") if x]
        if not folder.startswith("/") or any(x in (".", "..") for x in parts):
            raise OSError(errno.EINVAL, "not a plain absolute path", folder)
        fd = os.open("/", os.O_PATH | os.O_CLOEXEC)
        held = [("/", fd)]
        path = ""
        try:
            for x in parts:
                path += "/" + x
                nxt = os.open(x, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=held[-1][1])
                held.append((path, nxt))
                if stat.S_ISLNK(os.fstat(nxt).st_mode):
                    raise OSError(errno.ELOOP, "a link on the path is not followed", path)
        except OSError:
            for _, f in held:
                os.close(f)
            raise
        return held

    for folder in folders:
        top = os.path.normpath(folder)
        try:
            held = chain(top)
        except OSError as e:
            problems.append(f"{top}: not reached ({e.strerror or e})")
            continue
        try:
            for path, fd in held:
                if path in done:
                    continue
                done.add(path)
                st = os.fstat(fd)
                done_keys.add((st.st_dev, st.st_ino))
                if acl_takeback_one(fd, path, uid, dry, problems):
                    lines.append(f"{path}: uid {uid} {'named' if dry else 'taken off'}")
            if not stat.S_ISDIR(os.fstat(held[-1][1]).st_mode):
                continue
            count = 0
            seen = 0
            whole = True
            try:
                top_fd = os.open(f"/proc/self/fd/{held[-1][1]}", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            except OSError as e:
                problems.append(f"{top}: not read ({e.strerror or e})")
                continue
            # Review D2 (A2 round 4): each level keeps only its own name, its
            # folder's device and inode, and an iterator of its names still
            # to take; a path is built only for a line (Where). The walk
            # holds the folder it is in (`cur`) and the entry it opens, and
            # goes back up by `..`, checked against the device and inode the
            # level kept, as gnulib's fts_safe_changedir checks it. Each
            # level held its folder's whole path and a descriptor, so memory
            # grew with the depth squared and descriptors with the depth.
            sink = Capped(problems, top)
            try:
                first = iter(sorted(os.listdir(top_fd)))
            except OSError as e:
                problems.append(f"{top}: not read ({e.strerror or e})")
                os.close(top_fd)
                continue
            st0 = os.fstat(top_fd)
            levels = [[None, (st0.st_dev, st0.st_ino), first]]
            cur = top_fd
            try:
                while levels:
                    name = next(levels[-1][2], None)
                    if name is None:
                        gone = levels.pop()
                        if len(levels) <= 1:
                            if cur != top_fd:
                                os.close(cur)
                            cur = top_fd
                            continue
                        try:
                            up = os.open("..", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=cur)
                        except OSError as e:
                            up, why = None, f"could not go back up from it ({e.strerror or e})"
                        else:
                            st = os.fstat(up)
                            if (st.st_dev, st.st_ino) != levels[-1][1]:
                                os.close(up)
                                up, why = None, "moved while walked"
                        os.close(cur)
                        if up is None:
                            # Review R1 (A2 round 5): the walk goes on from
                            # the folders above, opened again from the top.
                            sink.append(f"{Where(top, levels, gone[0])}: {why}; the folders above it were opened again from {top}")
                            cur = reach(top, top_fd, levels, sink)
                        else:
                            cur = up
                        continue
                    seen += 1
                    if walk_cap is not None and seen > walk_cap:
                        whole = False
                        break
                    show = Where(top, levels, name)
                    try:
                        cfd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cur)
                    except OSError as e:
                        if e.errno != errno.ENOENT:
                            sink.append(f"{show}: not opened ({e.strerror or e})")
                        continue
                    try:
                        st = os.fstat(cfd)
                        if stat.S_ISLNK(st.st_mode):
                            continue
                        if (st.st_dev, st.st_ino) not in done_keys and acl_takeback_one(cfd, show, uid, dry, sink):
                            count += 1
                        if stat.S_ISDIR(st.st_mode):
                            # Review R1 (A2 round 5): only into a folder the
                            # walk can come back out of (gnulib's fts_build
                            # does not descend into a folder it cannot
                            # change into).
                            why = back_out(cfd, levels[-1][1])
                            if why:
                                sink.append(f"{show}: could not come back out of this folder ({why}), so did not go into it")
                                continue
                            dfd = os.open(f"/proc/self/fd/{cfd}", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                            try:
                                names = iter(sorted(os.listdir(dfd)))
                            except OSError as e:
                                os.close(dfd)
                                sink.append(f"{show}: not read ({e.strerror or e})")
                            else:
                                levels.append([name, (st.st_dev, st.st_ino), names])
                                if cur != top_fd:
                                    os.close(cur)
                                cur = dfd
                    except OSError as e:
                        sink.append(f"{show}: {e.strerror or e}")
                    finally:
                        os.close(cfd)
            finally:
                if cur != top_fd:
                    os.close(cur)
                os.close(top_fd)
                sink.close()
            if count:
                lines.append(f"{top}: uid {uid} {'named' if dry else 'taken off'} {count} entries inside")
            if whole is False:
                problems.append(f"{top}: more than {walk_cap} entries; what lies past them was not checked: sudo getfacl -R -P -n {shq(top)}")
        finally:
            for _, f in held:
                os.close(f)
    return lines, problems


def registry_folders(registries, cap=1 << 20):
    """The project folders the person registries name, as (folders,
    problems). Each registry (`~/.derm/projects.json`, contracts/projects.md
    1.2) is opened with no link followed at any part (review P2R-13) and read
    up to `cap` bytes. A registry that is not there names nothing; one that
    is there but under a link, not a plain file, too big or not JSON is a
    problem (second review F9). A folder that is not an absolute path is
    left out."""
    folders = []
    problems = []
    for reg in registries:
        if not os.path.lexists(reg):
            continue
        try:
            fd = open_nofollow(reg, os.O_RDONLY | os.O_NONBLOCK)
        except OSError as e:
            problems.append(f"{reg}: not read ({e.strerror or e}; a link on its path is not followed)")
            continue
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                problems.append(f"{reg}: not a plain file")
                continue
            raw = os.read(fd, cap + 1)
        except OSError as e:
            problems.append(f"{reg}: not read ({e.strerror or e})")
            continue
        finally:
            os.close(fd)
        if len(raw) > cap:
            problems.append(f"{reg}: larger than {cap} bytes")
            continue
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            problems.append(f"{reg}: not JSON")
            continue
        projects = data.get("projects") if isinstance(data, dict) else None
        for p in projects if isinstance(projects, list) else []:
            folder = p.get("folder") if isinstance(p, dict) else None
            if not isinstance(folder, str) or not folder.startswith("/") or "\0" in folder:
                continue
            folders.append(folder)
    return folders, problems


def group_folders(gid, registries, cap=1 << 20, walk_cap=200000, uid=None):
    """SBT-6 (S box test): the folders a person's registered projects name,
    and every folder above each, that still carry `gid` (the accounts'
    group, about to be deleted), as (lines, problems). Each registry
    (`~/.derm/projects.json`, contracts/projects.md 1.2) is opened with no
    link followed at any part (review P2R-13) and read up to `cap` bytes.
    A registry that is not there names nothing; one that is there but under
    a link, not a plain file, too big or not JSON is a problem (second
    review F9), and the caller keeps the group. Paths are read as written
    (`folder` is a real path when `derm project add` took it) and never
    followed: lstat only. Review P2R-13: what the accounts made inside each
    folder carries their group too, so each is walked, no link followed, up
    to `walk_cap` entries, and counted in one line per folder (second
    review F9: not every file); a folder with more is named as not checked
    whole. P2B-10: the entries beside a project in a folder above it that
    carries the group are listed too. Step A4: a folder whose access or
    default list names `gid`, or the account's `uid` when given, is named
    with the `setfacl -x` line that takes the entries back by number, and
    the entries inside that carry it are counted in one line with the
    recursive line (`-P`: no link followed). `gid` None checks the uid
    only."""
    out = set()
    above = set()
    folders, problems = registry_folders(registries, cap)
    for folder in folders:
        top = os.path.normpath(folder)
        seen = 0
        carry = 0
        listed = set()
        listed_n = 0
        whole = True
        for root, dirs, files in os.walk(top, followlinks=False, onerror=lambda e: None):
            for name in dirs + files:
                seen += 1
                if seen > walk_cap:
                    whole = False
                    break
                full = os.path.join(root, name)
                try:
                    if gid is not None and os.lstat(full).st_gid == gid:
                        carry += 1
                except OSError:
                    pass
                names = acl_names(full, gid, uid)
                if names:
                    listed_n += 1
                    listed.update(names)
            if not whole:
                break
        if not whole:
            find = f"find {top} -gid {gid}; " if gid is not None else ""
            out.add(f"{top}: not checked whole (more than {walk_cap} entries); {find}sudo getfacl -R -P -n {shq(top)}")
        elif carry:
            out.add(f"{top}: {carry} entries inside carry it; find {top} -gid {gid}")
        if listed:
            spec = ",".join(sorted(listed))
            out.add(f"{top}: {listed_n} entries inside name it in their access lists; sudo setfacl -R -P -x {spec} {shq(top)}")
        path = top
        while True:
            try:
                if gid is not None and os.lstat(path).st_gid == gid:
                    out.add(path)
                    if path != top:
                        above.add(path)
            except OSError:
                pass
            names = acl_names(path, gid, uid)
            if names:
                out.add(f"{path}: its access list names {', '.join(names)}; sudo setfacl -x {','.join(names)} {shq(path)}")
            if path == "/":
                break
            path = os.path.dirname(path)
    # P2B-10 (P2 box test): a folder above a project that carries the group
    # passes it to what is made in it when it is setgid (the box's
    # /srv/agents, 2770), so its entries beside the project carry the id
    # too: each such entry is listed (one level, no link followed; what is
    # inside one is for the find line it gets). A folder with more than
    # `walk_cap` entries is named as not checked whole.
    for a in sorted(above) if gid is not None else []:
        try:
            it = os.scandir(a)
        except OSError:
            continue
        with it:
            for n, e in enumerate(it):
                # Review F9: the listing is bounded as it is read.
                if n >= walk_cap:
                    out.add(f"{a}: not checked whole (more than {walk_cap} entries); find {a} -maxdepth 1 -gid {gid}")
                    break
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if st.st_gid == gid:
                    out.add(e.path)
                    # Review F9: what was made inside it carries the id too.
                    if stat.S_ISDIR(st.st_mode):
                        out.add(f"{e.path}: what is inside may carry it too; find {e.path} -gid {gid}")
    return sorted(out), problems


def main(argv):
    if not argv:
        print(__doc__ or "usage: accounts.py check|render|nftables-dropin|valid-slug|valid-label|upsert|remove|marker", file=sys.stderr)
        return 2
    cmd, rest = argv[0], argv[1:]
    try:
        if cmd == "check":
            opts = set(rest)
            unknown = opts - {"--probe", "--json"}
            if unknown:
                print(f"accounts.py check: unknown {', '.join(sorted(unknown))}", file=sys.stderr)
                return 2
            rep = Report()
            data = check_static(rep)
            if "--probe" in opts:
                check_probe(rep, data)
            check_layer(rep, "--probe" in opts)
            print_report(rep, "--json" in opts)
            return 0 if rep.passed else 1
        if cmd == "render":
            if rest[:1] == ["--gid"]:
                # render --gid <gid> --uid <uid>...: for tests and dry runs
                gid = int(rest[1])
                uids = [int(rest[i + 1]) for i in range(2, len(rest), 2) if rest[i] == "--uid"]
                sys.stdout.write(render(gid, uids))
            else:
                sys.stdout.write(render_installed())
            return 0
        if cmd == "nftables-dropin" and not rest:
            sys.stdout.write(DROPIN_TEXT)
            return 0
        if cmd == "valid-slug" and len(rest) == 1:
            p = slug_problem(rest[0])
            if p:
                print(p, file=sys.stderr)
                return 1
            return 0
        if cmd == "valid-label" and len(rest) == 1:
            p = label_problem(rest[0])
            if p:
                print(p, file=sys.stderr)
                return 1
            return 0
        if cmd == "upsert" and len(rest) == 3:
            cmd_upsert(rest[0], rest[1], rest[2])
            return 0
        if cmd == "remove" and len(rest) == 1:
            cmd_remove(rest[0])
            return 0
        if cmd == "marker" and not rest:
            cmd_marker()
            return 0
        if cmd == "trusted-dir" and len(rest) == 1:
            os.close(root_dir_fd(rest[0]))
            return 0
        if cmd == "layout" and len(rest) == 1:
            cmd_layout(rest[0])
            return 0
        if cmd == "install-uninstaller" and len(rest) == 1:
            cmd_install_uninstaller(rest[0])
            return 0
        if cmd == "verify-uninstaller" and not rest:
            problem = uninstaller_problem()
            if problem:
                print(f"accounts.py: {problem}", file=sys.stderr)
                return 1
            return 0
        if cmd == "remove-uninstaller" and not rest:
            cmd_remove_uninstaller()
            return 0
        if cmd == "tiocsti-off" and not rest:
            cmd_tiocsti_off()
            return 0
        if cmd == "tiocsti-restore" and not rest:
            cmd_tiocsti_restore()
            return 0
        if cmd == "group-folders" and rest and (rest[0].isdigit() or rest[0] == "-"):
            # group-folders <gid|-> [--uid <uid>] <registry>...
            gid = int(rest[0]) if rest[0] != "-" else None
            regs = rest[1:]
            uid = None
            if regs[:1] == ["--uid"]:
                if len(regs) < 2 or not regs[1].isdigit():
                    print("accounts.py group-folders: --uid takes a number", file=sys.stderr)
                    return 2
                uid = int(regs[1])
                regs = regs[2:]
            lines, problems = group_folders(gid, regs, uid=uid)
            for line in lines:
                print(line)
            for why in problems:
                print(f"group-folders: {why}", file=sys.stderr)
            return 3 if problems else 0
        if cmd == "acl-takeback" and rest and rest[0].isdigit():
            # acl-takeback <uid> [--dry-run] <registry>...
            uid = int(rest[0])
            regs = rest[1:]
            dry = regs[:1] == ["--dry-run"]
            if dry:
                regs = regs[1:]
            # The uninstaller runs it as root; run as a person it changes
            # only lists that person may change.
            lines, problems = acl_takeback(uid, regs, dry=dry)
            for line in lines:
                print(line)
            for why in problems:
                print(f"acl-takeback: {why}", file=sys.stderr)
            return 3 if problems else 0
        if cmd == "anchor-uid" and len(rest) == 1:
            data = read_anchor()
            for a in (data or {}).get("accounts", []):
                if a["name"] == account_name(rest[0]):
                    print(a["uid"])
            return 0
        if cmd == "anchor-names" and not rest:
            data = read_anchor()
            for a in (data or {}).get("accounts", []):
                print(a["name"])
            return 0
    except Refused as e:
        print(f"accounts.py: {e}", file=sys.stderr)
        return 1
    print(f"accounts.py: unknown command {' '.join(argv)!r}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
