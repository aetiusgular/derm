"""Config, clock, secrets and git for every auto script."""

import contextlib
import errno
import fcntl
import json
import os
import secrets as _secrets
import stat
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

CONFIG = "/etc/derm-auto/config.json"

DEFAULTS = {
    "root": "/var/lib/derm-auto",
    "results": "/var/lib/derm-auto/results",
    "results_branch": "main",
    "results_remote": "git@github.com:aetiusgular/derm-vm-results.git",
    "push": True,
    "secrets": "/etc/derm-auto/secrets",
    "derm_url": "https://github.com/aetiusgular/derm",
    "trigger_id": "",
    "fire_url": "https://api.anthropic.com/v1/claude_code/routines/{trigger}/fire",
    "ci_api": "https://api.github.com/repos/aetiusgular/derm/commits/{sha}/check-runs",
    "ntfy_base": "https://ntfy.sh",
    "openrouter_url": "https://openrouter.ai/api/alpha/decisions",
    "jev_model": "typesafe/jev-1.14",
    "llama_url": "http://127.0.0.1:8080",
    # The kernel rig-setup built the VM on (root's file; Tony, 3 Dec 16:15).
    "vm_kernel_file": "/etc/derm-auto/vm-kernel",
    "qwen_model": "qwen4-35b",  # Tony, 5 Dec: Qwen4-35B-A3B replaces Qwen 3.8 27B
    "vm": "derm-vm",
    # llama-swap as the VM reaches it (worker.qwen_up), and the RAM gate before
    # a VM start (ramgate.py; Tony, 13 Dec): no VM starts while one of these
    # models is loaded (qwen-flashnext is Flash-Next's id on the rig), or with
    # MemAvailable under the floor.
    "vm_llama_url": "http://10.211.77.1:8080",
    "vm_blocking_models": ["qwen-flashnext"],
    "vm_mem_floor_gib": 20,
    "mac_host": "Tony’s MacBook Pro",
    "tz": "America/Los_Angeles",
    "vram_log": "/var/log/vram-watchdog.log",
    "budget": {"fires_per_day": 24, "jev_usd_per_day": 1.0, "test_turns_per_day": 300},
    "run_timeout_s": 4 * 3600,
    "bins": {},
}


class SecretError(Exception):
    pass


class RealHostError(RuntimeError):
    """Under DERM_AUTO_TEST=1 (tests/auto's AutoCase), a config value names a
    real host: tests never reach one (review round 17, section 3)."""


# The hosts a test must never reach; a test's config naming one is refused.
REAL_HOSTS = ("github.com", "anthropic.com", "openai.com", "ntfy.sh", "openrouter.ai")


def _real_hosts(cfg, where=""):
    for k, v in (cfg.items() if isinstance(cfg, dict) else enumerate(cfg) if isinstance(cfg, list) else ()):
        name = "%s%s" % (where, k)
        if isinstance(v, (dict, list)):
            yield from _real_hosts(v, name + ".")
        elif isinstance(v, str) and any(h in v.lower() for h in REAL_HOSTS):
            yield name


def load_cfg():
    path = os.environ.get("DERM_AUTO_CONFIG", CONFIG)
    cfg = json.loads(json.dumps(DEFAULTS))
    try:
        with open(path) as f:
            got = json.load(f)
    except FileNotFoundError:
        got = {}
    for k, v in got.items():
        if isinstance(v, dict) and isinstance(cfg.get(k), dict):
            cfg[k].update(v)
        else:
            cfg[k] = v
    if os.environ.get("DERM_AUTO_TEST") == "1":
        bad = sorted(_real_hosts(cfg))
        if bad:
            raise RealHostError("a test's config names a real host in %s; tests use stand-ins" % ", ".join(bad))
        bins = cfg.get("bins") if isinstance(cfg.get("bins"), dict) else {}
        for name in HOST_PROGRAMS:
            if name in bins and not test_program_ok(bins[name]):
                _refuse_host_program(name, bins[name])
    return cfg


def now():
    """The current time in UTC; DERM_AUTO_NOW sets it in tests."""
    fixed = os.environ.get("DERM_AUTO_NOW")
    if fixed:
        return parse_iso(fixed)
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def local_time(cfg, s):
    """A UTC time from iso() as an alert shows it: in the config's zone (the
    `tz` auto-pause reads, default America/Los_Angeles), 12-hour, with the
    zone's own abbreviation: "6:31 PM PST", or "PDT" in summer (Tony, 4 Dec
    18:35). %I with its zero stripped, not glibc's %-I. A value that is not
    a time comes back as it is, and None as "unknown"."""
    from zoneinfo import ZoneInfo
    if not s:
        return "unknown"
    try:
        t = parse_iso(s).astimezone(ZoneInfo(cfg.get("tz", "America/Los_Angeles")))
    except (TypeError, ValueError):
        return str(s)
    return t.strftime("%I:%M %p %Z").lstrip("0")


def read_secret(cfg, name, required=True):
    """A secret file: a regular file, no link, nobody but its owner and group
    may write it, nobody else may read it (rules section 5, item 1)."""
    p = Path(cfg["secrets"]) / name
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        if required:
            raise SecretError("missing secret: " + name) from None
        return None
    except OSError as e:
        raise SecretError("cannot open secret %s: %s" % (name, e.strerror)) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecretError("secret %s is not a regular file" % name)
        if st.st_mode & 0o007:
            raise SecretError("secret %s is readable or writable by others" % name)
        if st.st_mode & 0o020:
            raise SecretError("secret %s is writable by its group" % name)
        value = os.read(fd, 65536).decode().strip()
    finally:
        os.close(fd)
    if not value:
        raise SecretError("secret %s is empty" % name)
    return value


def known_secrets(cfg):
    """Every secret value this loop holds, for the scrub."""
    out = []
    for name in ("fire-token", "ntfy-topic", "openrouter-key"):
        try:
            v = read_secret(cfg, name, required=False)
        except SecretError:
            v = None
        if v:
            out.append(v)
    return out


# Review round 22, BI-1: the programs that restart, reboot or kill on the
# host are never the host's own in a test. Under DERM_AUTO_TEST=1 each must
# be a stand-in in tests/auto/standins or in a temp folder of the test's own:
# a first-level folder of the temp dir, ours alone, mode 0700, as
# tempfile.mkdtemp makes it ("readable, writable, and searchable only by the
# creating user ID", Python's tempfile docs).
HOST_PROGRAMS = ("systemctl", "pkill", "reboot")
STANDINS = Path(__file__).resolve().parents[4] / "tests" / "auto" / "standins"


def _testing():
    return os.environ.get("DERM_AUTO_TEST") == "1"


def test_program_ok(path):
    """Whether `path` may stand for a host program in a test."""
    if not isinstance(path, str) or not os.path.isabs(path) or os.path.normpath(path) != path:
        return False
    if path.startswith(str(STANDINS) + os.sep):
        return True
    tmp = os.path.normpath(tempfile.gettempdir())
    rel = os.path.relpath(path, tmp)
    if rel.startswith(os.pardir) or os.sep not in rel:
        return False
    try:
        st = os.lstat(os.path.join(tmp, rel.split(os.sep)[0]))
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700


def _refuse_host_program(name, path):
    raise RealHostError("a test's config names the host's %s (%s); tests use tests/auto/standins or a temp folder of "
                        "their own" % (name, path))


def bin_path(cfg, name):
    path = cfg.get("bins", {}).get(name, name)
    if _testing() and name in HOST_PROGRAMS and not test_program_ok(path):
        _refuse_host_program(name, path)
    return path


def run(argv, timeout=60, input=None, env=None):
    """Runs a program by argument list (never a shell string); returns
    (rc, stdout, stderr); a timeout is rc 124. As a shell gives them (bash
    manual 3.7.5): a program that is not there is 127, and one that is there
    but cannot be started (EACCES, ENOEXEC, ENOTDIR: nvidia-smi in the middle
    of a driver upgrade) is 126, with the errno in stderr. Either reads as
    down to every caller; neither raises (review round 20, CR-1)."""
    try:
        p = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=timeout, input=input,
                           env=env)
        return p.returncode, p.stdout[-MAX_OUT:], p.stderr[-MAX_OUT:]
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except FileNotFoundError:
        return 127, "", "not found: " + argv[0]
    except OSError as e:
        return 126, "", "cannot run %s: %s (%s)" % (argv[0], e.strerror, errno.errorcode.get(e.errno, e.errno))


MAX_OUT = 4 * 1024 * 1024
_held = {}


@contextlib.contextmanager
def results_lock(cfg, timeout=1800):
    """One lock for every read, change, commit and push of the results
    repository, shared by the watcher, the worker and the CLIs (the review's
    finding 1). Re-entrant within a process; opened without following a link."""
    path = str(Path(cfg["root"]) / "results.lock")
    if _held.get(path):
        _held[path] += 1
        try:
            yield
        finally:
            _held[path] -= 1
        return
    Path(cfg["root"]).mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        end = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > end:
                    raise RuntimeError("results.lock held for %d s" % timeout) from None
                time.sleep(1)
        _held[path] = 1
        try:
            yield
        finally:
            _held.pop(path, None)
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def lock_for(cfg, repo):
    """results_lock when `repo` is the rig's own clone (a CLI run on the rig);
    nothing for a cloud session's clone (the re-review's RR-10)."""
    try:
        if Path(repo).resolve() == Path(cfg["results"]).resolve():
            return results_lock(cfg)
    except OSError:
        pass
    return contextlib.nullcontext()


def git(repo, *args, check=True, timeout=120):
    p = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError("git %s: %s" % (" ".join(args), p.stderr.strip()))
    return p.stdout


class PushError(RuntimeError):
    """The results repository could not be pushed; the commit stays local and
    the next sync pushes it."""


def repair(repo, cfg=None):
    """A run cut off mid-change can leave a rebase in progress, a stale index
    lock, temp files and half-written files. Writers redo their work from
    what is committed, so leftovers are discarded, never committed (the
    re-review's RR-6). Commits not yet pushed are kept."""
    g = Path(repo) / ".git"
    if (g / "rebase-merge").exists() or (g / "rebase-apply").exists():
        git(repo, "rebase", "--abort", check=False)
        journal("results: ended a rebase left in progress")
    lock = g / "index.lock"
    try:
        if time.time() - lock.stat().st_mtime > 600:
            lock.unlink()
            journal("results: removed an index.lock over 10 minutes old")
    except FileNotFoundError:
        pass
    if git(repo, "status", "--porcelain").strip():
        git(repo, "reset", "-q", "--hard", "HEAD")
        git(repo, "clean", "-fdq")
        journal("results: discarded changes left by an interrupted run")


def _stuck(repo, cfg, branch):
    """A local commit that cannot be rebased onto the remote (it changed the
    same file) is set aside under refs/stuck/ and the clone follows the
    remote; every writer derives its change again. Said in stuck.json, which
    the watcher alerts on (the re-review's RR-3)."""
    git(repo, "rebase", "--abort", check=False)
    ref = "refs/stuck/" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    git(repo, "update-ref", ref, "HEAD")
    git(repo, "reset", "-q", "--hard", "origin/" + branch)
    journal("results: a local commit conflicted with the remote; kept at %s, clone reset" % ref)
    if cfg and is_rig_clone(cfg, repo):
        write_json(Path(cfg["root"]) / "stuck.json", {"at": iso(now()), "ref": ref})


def is_rig_clone(cfg, repo):
    try:
        return Path(repo).resolve() == Path(cfg["results"]).resolve()
    except OSError:
        return False


class LinkError(Exception):
    """A symbolic link, or an entry of the wrong kind, in the results
    repository where the rig reads, deletes or writes. Anyone who can push to
    derm-vm-results can commit one (the Mac runner review's RG-2, W-1)."""


# The paths of derm-vm-results the rig reads or writes, and their kinds
# (worker, limits, labels, state, watch, tony; the review's W-1).
WALL_DIRS = ("queue", "queue/held", "results", "labels", "triage", "heartbeat", "traces")
WALL_FILES = ("decisions.jsonl", "state.json")


def wall(repo):
    """Refuses the clone, by LinkError, when any committed path is a link
    (`git ls-files -s`, mode 120000) or any entry on the rig's paths is a
    link or not of its kind. Reads names, modes and lstat only."""
    out = subprocess.run(["git", "ls-files", "-s", "-z"], cwd=repo, capture_output=True, timeout=120,
                         check=True).stdout
    for entry in out.split(b"\0"):
        if entry.startswith(b"120000 "):
            raise LinkError("%s is committed as a link" % entry.split(b"\t", 1)[-1].decode("utf-8", "replace")[:200])
    for rel in WALL_DIRS:
        top = Path(repo) / rel
        try:
            st = os.lstat(top)
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(st.st_mode):
            raise LinkError("%s is not a folder" % top)
        for d, dirs, files in os.walk(top, followlinks=False):
            for n in dirs + files:
                q = os.path.join(d, n)
                if stat.S_ISLNK(os.lstat(q).st_mode):
                    raise LinkError("%s is a link" % q)
    for rel in WALL_FILES:
        f = Path(repo) / rel
        try:
            st = os.lstat(f)
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(st.st_mode):
            raise LinkError("%s is not a plain file" % f)


def _wall_or_stop(repo):
    """The wall, said once: journal and one alert (the alerter's own limit,
    once per 6 hours); the caller does nothing else that run."""
    try:
        wall(repo)
    except LinkError as e:
        journal("results: %s; nothing is read or written there until it is removed from derm-vm-results" % e)
        try:
            from . import alert
            alert.send("results-link", "derm: a link or a wrong kind in derm-vm-results; the rig waits until it is "
                       "removed", "high")
        except Exception as ae:  # noqa: BLE001
            journal("alert failed: %s" % ae)
        raise


def sync(repo, cfg):
    """Fetch and rebase the results repository onto its remote, and push
    any commit an earlier run made but could not push. Only the rig's own
    clone is repaired or reset; any other clone with changes is refused, never
    discarded (the second re-review's R3-5). A pending push that fails again
    is said, not raised: the caller's own commit_push carries it (R3-2)."""
    branch = cfg.get("results_branch", "main")
    rig = is_rig_clone(cfg, repo)
    if rig:
        # The rig's clone checks a committed link out as a plain file (the
        # Mac runner review's RG-2); worker._take also refuses one by lstat.
        git(repo, "config", "core.symlinks", "false")
        repair(repo, cfg)
    elif git(repo, "status", "--porcelain").strip():
        raise RuntimeError("%s has uncommitted changes; commit or remove them first" % repo)
    git(repo, "fetch", "-q", "origin", branch)
    p = subprocess.run(["git", "rebase", "-q", "origin/" + branch], cwd=repo, capture_output=True, text=True,
                       timeout=120)
    if p.returncode != 0:
        if not rig:
            git(repo, "rebase", "--abort", check=False)
            raise RuntimeError("%s: a local commit conflicts with the remote: %s" % (repo, p.stderr.strip()[:200]))
        _stuck(repo, cfg, branch)
        if rig:
            _wall_or_stop(repo)
        return
    if rig:
        # Review W-1: before any caller reads or writes a file of the clone.
        _wall_or_stop(repo)
    if cfg.get("push", True) and git(repo, "rev-list", "--count", "origin/%s..HEAD" % branch).strip() not in ("", "0"):
        try:
            _push(repo, cfg, branch)
            _unpushed(cfg, None, rig)
        except PushError as e:
            journal("results: %s" % e)
            _unpushed(cfg, iso(now()), rig)


def _unpushed(cfg, since, rig):
    """Since when the rig's clone holds commits it could not push; the watcher
    alerts past an hour."""
    if not rig:
        return
    p = Path(cfg["root"]) / "unpushed.json"
    if since is None:
        with contextlib.suppress(FileNotFoundError):
            p.unlink()
    elif not p.exists():
        write_json(p, {"since": since})


def _push(repo, cfg, branch, tries=4):
    waits = cfg.get("push_backoff", [5, 15, 45])
    for i in range(tries):
        p = subprocess.run(["git", "push", "-q", "origin", "HEAD:" + branch], cwd=repo,
                           capture_output=True, text=True, timeout=120)
        if p.returncode == 0:
            return True
        if i == tries - 1:
            break
        time.sleep(waits[min(i, len(waits) - 1)] if waits else 0)
        git(repo, "fetch", "-q", "origin", branch)
        q = subprocess.run(["git", "rebase", "-q", "origin/" + branch], cwd=repo, capture_output=True, text=True,
                           timeout=120)
        if q.returncode != 0:
            if not is_rig_clone(cfg, repo):
                git(repo, "rebase", "--abort", check=False)
                raise PushError("push: a conflict with the remote; nothing reset in %s" % repo)
            _stuck(repo, cfg, branch)
            raise PushError("push: a conflict with the remote; the commit is kept under refs/stuck/")
    raise PushError("push failed after %d tries; the commit stays local and the next sync pushes it" % tries)


def commit_push(repo, cfg, message, paths=None, tries=4):
    """Commit what changed and push, rebasing on a remote change; returns
    True when something was committed. A push that keeps failing raises
    PushError with the commit kept."""
    git(repo, "add", "-A", *(paths or []))
    if not git(repo, "status", "--porcelain").strip():
        return False
    git(repo, "commit", "-q", "-m", message)
    if not cfg.get("push", True):
        return True
    return _push(repo, cfg, cfg.get("results_branch", "main"), tries)


def read_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def write_json(path, obj):
    """Write by rename, so a reader never sees half a file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # A fresh name, made exclusively and never through a link: root writes some
    # of these files in a folder another user can write (the review's 4a).
    tmp = path.with_name(".%s.%s.tmp" % (path.name, _secrets.token_hex(6)))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(obj, f, indent=1, sort_keys=True)
            f.write("\n")
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


def journal(line):
    """One line to the journal (stdout of a systemd unit)."""
    print(line, flush=True)


SEED_STATE = {"step": "setup", "status": "blocked", "updated": "1970-01-01T00:00:00Z", "session": "",
              "next": "A0", "waitsFor": ["tony:auto-start"], "note": "seeded by the rig; T7 starts it"}


def ensure_results(cfg):
    """Clones the results repository on first use, and seeds an empty one
    with a state that never fires (blocked on Tony's "auto, start")."""
    repo = Path(cfg["results"])
    if not (repo / ".git").exists():
        repo.parent.mkdir(parents=True, exist_ok=True)
        # Review W16-2: a committed link comes out as a plain file from the
        # first checkout on.
        p = subprocess.run(["git", "clone", "-q", "-c", "core.symlinks=false", cfg["results_remote"], str(repo)],
                           capture_output=True, text=True, timeout=300)
        if p.returncode != 0:
            raise RuntimeError("clone failed: " + p.stderr.strip()[:200])
        git(repo, "config", "user.name", cfg.get("git_name", "derm-auto (rig)"))
        git(repo, "config", "user.email", cfg.get("git_email", "derm-auto@users.noreply.github.com"))
    if is_rig_clone(cfg, repo):
        # Review A-1 and W16-2: the wall before the first look at the tree,
        # whether the last run left it or the clone just made it, and before
        # any seeding.
        _wall_or_stop(repo)
    if (repo / "state.json").exists():
        return False
    for d in ("queue/held", "results", "heartbeat", "triage", "labels"):
        (repo / d).mkdir(parents=True, exist_ok=True)
        (repo / d / ".keep").write_text("")
    seed = dict(SEED_STATE, updated=iso(now()))
    (repo / "state.json").write_text(json.dumps(seed, indent=1) + "\n")
    branch = cfg.get("results_branch", "main")
    git(repo, "checkout", "-q", "-B", branch)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "seed: blocked until auto, start")
    if cfg.get("push", True):
        git(repo, "push", "-q", "-u", "origin", branch)
    return True
