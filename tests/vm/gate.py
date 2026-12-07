"""derm's Linux gate inside the test VM (autonomy_kit_plan.md section 11, D8):
steps/gate.sh and steps/gate-suite.sh, asked for by name through the queue.

    gate.py <gate|gate-suite> <derm source>

Run as root in the VM; every command under test runs as `gate`, a user made
for it: no sudo, no group but its own, no agent account on the machine
(`setup: none`, run-suite.sh), and /srv/signin covered by an empty tmpfs in
its mount namespace. Its PATH leaves out /usr/local/bin, where the harnesses
are, as CI's runners have none: 0 harness turns.

The commands are ci.yml's: RUST and NODE, AUTO below. `drift` reads the
commit's own ci.yml and fails the step for a command there that is neither
run here nor named in NOT_HERE. Each command's whole output stays in the VM;
the log gets one line with its counts, and the first failures.
"""

import hashlib
import os
import re
import shlex
import subprocess
import sys
import time

USER, HOME = "gate", "/home/gate"
TOOLS = "/usr/local/lib/derm-gate"  # root's: what is fetched, and bin/ on the user's PATH
TREE = HOME + "/d"  # short: the deepest test socket must fit sun_path (r01, P2B-1)
TOOLCHAIN = "1.97.0-x86_64-unknown-linux-gnu"
MAC = ("macos/activity-collector", "macos/computer-use-helper")
# (kind, command). A kind that counts tests fails at zero.
RUST = [("plain", "cargo fmt --all --check"), ("plain", "cargo clippy --workspace --all-targets -- -D warnings"),
        ("cargo", "cargo test --workspace --no-fail-fast")]
for _w in MAC:
    RUST += [("plain", f"cargo fmt --manifest-path {_w}/Cargo.toml --all --check"),
             ("plain", f"cargo clippy --locked --manifest-path {_w}/Cargo.toml --all-targets -- -D warnings"),
             ("cargo", f"cargo test --locked --manifest-path {_w}/Cargo.toml")]
NODE = [("plain", "npm ci --ignore-scripts"), ("plain", "npx tsc --noEmit"), ("plain", "cargo build -p derm-cli"),
        ("vitest", "npx vitest run"), ("plain", "node scripts/lane-scope.test.mjs"),
        ("plain", "node scripts/windows-holders.test.mjs"), ("plain", "node scripts/windows-holders.mjs"),
        ("plain", "node --no-warnings crates/derm-core/gen/gen-fold-tables.mjs --check"),
        ("plain", "node packages/derm-claude-plugin/scripts/sync-core.mjs --check"),
        ("unittest", "python3 -m unittest discover -s packages/derm-hermes-plugin/tests"),
        ("plain", "node tests/cli-contract/lib/procs.selftest.mjs"), ("plain", "node tests/cli-contract/lib/ran.selftest.mjs"),
        ("plain", "node tests/cli-contract/lib/standardHost.selftest.mjs"),
        ("plain", "node tests/cli-contract/lib/rmTree.selftest.mjs")]
AUTO = [("plain", "ruff check --select E,F,W,B --line-length 130 scripts/auto tests/auto"),
        ("plain", "shellcheck --version && shellcheck -S warning -x scripts/auto/*.sh scripts/auto/net/*.sh scripts/auto/ci/*.sh "
                  "tests/vm/*.sh"),
        ("plain", "shellcheck -S warning -x -s bash tests/vm/steps/*.sh"),
        ("unittest", "python -m unittest discover -s tests/auto -t tests/auto")]
# ci.yml's steps these do not run as written, and why. A block is held by its
# text too: [the start of its sha256, comments left out] (C19R-6).
NOT_HERE = {
    "cargo test [9b84dcaa4f52]": "run above, with --no-fail-fast",
    "macOS workspaces [f31b054aec5c]": "run above, one command a line",
    "cli contract [141a66eb29b5]": "needs the real CLIs; CI has none and skips it",
    "root tests (R-3) [fa7d50db09ed]": "needs sudo; the gate's user has none. CI runs it",
    "pip install ruff==0.16.9": "the VM has no pip: the same release's wheel, by its hash",
}
# ci.yml's one step that runs here as root, where the commit has it: built by
# the gate's user, then run by `as_root`.
TRUSTED = "trusted home (root) [85c3b6380e96]"
USES = {"actions/checkout@v4", "actions/setup-node@v4", "actions/setup-python@v5"}
RUFF = ("https://files.pythonhosted.org/packages/bc/b8/9c543074918061abbefc3bd139bee22de35abedb00dde0f2d27288838962/"
        "ruff-0.16.9-py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
        "a21713e629d3e5bdb2f5c2def1cc7f04f47fa8e1a7eb0571b4a28e1da64bc728")
# The Node major ci.yml's node job names, for the gate's user alone: the node
# binary as npm's `node` package ships it. Ubuntu 26.04's own 22.22.1 refuses
# `.ts` files (ERR_UNKNOWN_FILE_EXTENSION, r-20261206-2110), which the same
# release built by Node's project runs (V by run, 6 Dec 2026).
SHELLCHECK = ("https://github.com/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.xz",
              "8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198")
NODE_VERSION = "24.23.0"
NODE_PIN = (f"https://registry.npmjs.org/node-linux-x64/-/node-linux-x64-{NODE_VERSION}.tgz",
            "54190051b6d6d588d2b4887d5b360400ef45a4aa4b9897aefcf3a565ca0c7a24")
# Words the worker's triage acts on (a usage limit holds the queue, a sign-in
# goes to Tony): in a test's own output here they are only text.
TRIAGE = re.compile(r"hit your|out of credits|usage_limit_reached|run /login|Not logged in|refresh token|invalid_grant|"
                    r"could not be refreshed", re.I)
FIRST = 40  # lines of failures in the log, per command


def log(msg):
    print(f"[{time.strftime('%H:%M:%S', time.gmtime())}] {TRIAGE.sub('<a triage word>', msg)}", flush=True)


def ci_steps(text, job):
    """A job's steps in ci.yml, whatever key each starts with: the command of
    a step that is one `run` line; nothing for a known `uses`; else the name
    (or "step") and a hash of the step's text."""
    m = re.search(rf"(?ms)^  {job}:\n(.*?)(?=^  [\w-]+:\n|\Z)", text)
    body = "".join(x for x in (m[1] if m else "").splitlines(True) if x.strip() and not x.lstrip().startswith("#"))
    out = []
    for step in re.split(r"(?m)^      - ", body)[1:]:
        one = re.fullmatch(r"run: (?![|>])(.+?)\s*", step)
        uses = re.match(r"uses: (\S+)", step)
        if one:
            out.append(one[1])
        elif not (uses and uses[1] in USES and "run:" not in step):
            name = re.search(r"(?m)^(?:        )?name: (.+?)\s*$", step)
            out.append(f"{name[1] if name else 'step'} [{hashlib.sha256(step.rstrip().encode()).hexdigest()[:12]}]")
    return out


def drift(text, jobs, plan):
    """ci.yml's steps in `jobs` that the plan does not cover."""
    have = {c for _, c in plan} | set(NOT_HERE) | {TRUSTED}
    out = []
    for job in jobs:
        steps = ci_steps(text, job)
        out += [f"{job}: {s}" for s in steps if s not in have] if steps else [f"{job}: no steps read from ci.yml"]
    return out


def node_drift(text):
    """Why the pinned Node is not the one ci.yml's node job names, or None."""
    m = re.search(r"(?ms)^  node:\n.*?^ +node-version: \"?(\d+)\"?$", text)
    want = m[1] if m else None
    return None if want == NODE_VERSION.split(".")[0] else f"ci.yml's node job names Node {want}; the pin is {NODE_VERSION}"


def fetch(pin, dest):
    """A pinned file, or why not: a failed fetch and another hash both stop
    the step."""
    url, sha = pin
    if subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", dest, url], stdin=subprocess.DEVNULL).returncode:
        return f"could not fetch {url}"
    with open(dest, "rb") as f:
        got = hashlib.file_digest(f, "sha256").hexdigest()
    return None if got == sha else f"{url} is not the pinned file (sha256 {got})"


def judge(kind, rc, text):
    """(ok, counts) of a command's exit code and output."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    passed, failed = 0, 0
    if kind == "cargo":
        for p, f in re.findall(r"(?m)^test result: \w+\. (\d+) passed; (\d+) failed;", text):
            passed, failed = passed + int(p), failed + int(f)
    elif kind == "vitest":
        m = re.search(r"(?m)^\s*Tests\s+(.*)$", text)
        for n, what in re.findall(r"(\d+) (passed|failed)", m[1] if m else ""):
            passed, failed = (int(n), failed) if what == "passed" else (passed, int(n))
    elif kind == "unittest":
        m = re.search(r"(?m)^Ran (\d+) tests?\b", text)
        bad = re.search(r"(?m)^FAILED \((.*)\)$", text)
        failed = sum(int(n) for n in re.findall(r"(?:failures|errors)=(\d+)", bad[1])) if bad else 0
        skipped = re.search(r"(?m)^(?:OK|FAILED) \(.*?skipped=(\d+)", text)
        passed = (int(m[1]) if m else 0) - failed - (int(skipped[1]) if skipped else 0)
    else:
        return rc == 0, f"exit {rc}"
    ok = rc == 0 and passed > 0 and failed == 0
    return ok, f"exit {rc}, {passed} passed, {failed} failed" + ("" if passed or failed else ": NO TEST RAN")


def failures(text):
    """The first failures in an output, else its last lines."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    lines = text.splitlines()
    pat = r"^test .* FAILED$|panicked at|^error|^Diff in |^\s*(FAIL|×)\s|^(ERROR|FAIL): |AssertionError|error TS\d+|" \
          r"\bSC\d{4}\b|^\S+:\d+:\d+: "
    hits = [i for i, x in enumerate(lines) if re.search(pat, x)]
    keep = sorted({j for i in hits for j in range(i, min(i + 4, len(lines)))})[:FIRST]
    return [lines[j][:300] for j in keep] or [x[:300] for x in lines[-FIRST:]]


def run_all(plan, run):
    """Runs each command, the later ones too when one failed; the failed ones."""
    bad = []
    for kind, cmd in plan:
        t = time.monotonic()
        rc, text = run(cmd)
        ok, counts = judge(kind, rc, text)
        log(f"{'ok  ' if ok else 'FAIL'} {cmd}: {counts} ({time.monotonic() - t:.0f} s)")
        if not ok:
            bad.append(cmd)
            for x in failures(text):
                print("    " + TRIAGE.sub("<a triage word>", x), flush=True)
    return bad


def as_gate(cmd):
    """One command as the gate's user, the sign-in volume covered."""
    env = {"HOME": HOME, "USER": USER, "LOGNAME": USER, "SHELL": "/bin/bash", "LANG": "C.UTF-8", "TZ": "UTC", "CI": "true",
           "NO_COLOR": "1", "PATH": f"{HOME}/.cargo/bin:{TOOLS}/bin:/usr/sbin:/usr/bin:/sbin:/bin", "RUSTUP_TOOLCHAIN": TOOLCHAIN,
           "npm_config_yes": "false",  # npx runs what npm ci put there, and fetches nothing itself
           "CARGO_INCREMENTAL": "0", "CARGO_PROFILE_DEV_DEBUG": "line-tables-only"}
    inner = " ".join(shlex.quote(x) for x in ("runuser", "-u", USER, "--", "env", "-i", *(f"{k}={v}" for k, v in env.items()),
                                              "/bin/bash", "-c", f"cd {TREE} && {cmd}"))
    cover = "if [ -d /srv/signin ]; then mount -t tmpfs -o mode=0755 none /srv/signin || exit 97; fi; exec " + inner
    p = subprocess.run(["unshare", "--mount", "/bin/bash", "-c", cover], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT)
    return p.returncode, p.stdout.decode("utf-8", "replace")


def machine():
    """What a root test must leave as it was: the user records, the sign-in
    volume (names, sizes and times, no content) and the mounts."""
    out = []
    for top in ("/etc/passwd", "/etc/group", "/etc/shadow", "/etc/derm", "/root/.derm", "/srv/signin"):
        for path in [top, *(os.path.join(d, x) for d, ds, fs in os.walk(top) for x in ds + fs)]:
            if os.path.lexists(path):
                s = os.lstat(path)
                out.append((path, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_size, s.st_mtime_ns, s.st_ctime_ns))
    with open("/proc/self/mountinfo") as f:
        return sorted(out), sorted(x for x in f if " /run/user/" not in x)  # logind's come and go by themselves


def as_root(exe):
    """A built test, its ignored tests, as root in mount and process
    namespaces of its own: the sign-in volume, /root and /tmp are covered
    there, /proc shows no process outside, and none is left after it."""
    cover = "if [ -d /srv/signin ]; then mount -t tmpfs -o mode=0755 none /srv/signin || exit 97; fi; " \
            "mount -t tmpfs -o mode=0700 none /root && mount -t tmpfs -o mode=1777 none /tmp || exit 97; " \
            f"cd {TREE}/crates/derm-cli && exec env -i HOME=/root LANG=C.UTF-8 PATH=/usr/sbin:/usr/bin:/sbin:/bin " \
            f"{shlex.quote(exe)} --ignored"
    p = subprocess.run(["unshare", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc", "/bin/bash", "-c", cover],
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.returncode, p.stdout.decode("utf-8", "replace")


def trusted(_):
    """ci.yml's "trusted home (root)"."""
    rc, text = as_gate("cargo build --workspace && cargo test -p derm-cli --test trusted_home --no-run --message-format=json")
    exe = re.findall(rf'"executable":"({TREE}/target/debug/deps/trusted_home-[0-9a-f]+)"', text)
    if rc or len(set(exe)) != 1:
        return rc or 1, text + "\nerror: no trusted_home test was built"
    before = machine()
    rc, text = as_root(exe[0])
    changed = "" if machine() == before else "\nerror: the root tests changed the VM's user records, sign-ins or mounts"
    return (1 if changed else rc), text + changed


def sh(*argv):
    subprocess.run(argv, check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)


def tools(suite):
    """The pinned tools, fetched, checked and kept in root's own folder."""
    os.makedirs(TOOLS + "/bin")
    pins = [(RUFF, "ruff.whl"), (SHELLCHECK, "shellcheck.txz")] if suite else [(NODE_PIN, "node.tgz")]
    for pin, name in pins:
        why = fetch(pin, f"{TOOLS}/{name}")
        if why:
            return why
    untar = ("tar", "-C", TOOLS + "/bin", "--no-same-owner")
    if suite:
        os.symlink("/usr/bin/python3", TOOLS + "/bin/python")
        sh("python3", "-I", "-m", "zipfile", "-e", TOOLS + "/ruff.whl", TOOLS + "/ruff")
        sh("install", "-m", "0755", TOOLS + "/ruff/ruff-0.16.9.data/scripts/ruff", TOOLS + "/bin/ruff")
        sh(*untar, "--strip-components=1", "-xJf", TOOLS + "/shellcheck.txz", "shellcheck-v0.11.0/shellcheck")
    else:
        sh(*untar, "--strip-components=2", "-xzf", TOOLS + "/node.tgz", "package/bin/node")
    sh("chmod", "-R", "go-w,a+rX", TOOLS)
    return None


def prepare(src, suite):
    """The tools, the user, its toolchain (root's, copied: no fetch), the
    source. Root writes nothing in the user's reach once the user has run
    (C19R-3): its home must not be there yet, so one gate step a request."""
    if os.path.exists("/etc/derm/agents.json"):
        return "this VM has an agent account: queue gate and gate-suite with no other step"
    if os.path.lexists(HOME):
        return f"{HOME} is there already, its user's to change: one gate step a request"
    root = f"/root/.rustup/toolchains/{TOOLCHAIN}"
    if not os.path.isdir(root):
        return f"no {root} in the snapshot: rig-setup.sh --rebuild-vm (Tony's)"
    why = tools(suite)
    if why:
        return why
    sh("useradd", "--create-home", "--shell", "/bin/bash", USER)
    os.makedirs(f"{HOME}/.rustup/toolchains")
    sh("cp", "-a", root, f"{HOME}/.rustup/toolchains/")
    sh("cp", "-a", "/root/.rustup/settings.toml", f"{HOME}/.rustup/")
    os.makedirs(f"{HOME}/.cargo")
    sh("cp", "-a", "/root/.cargo/bin", f"{HOME}/.cargo/")
    sh("cp", "-a", src, TREE)
    sh("chown", "-R", f"{USER}:{USER}", HOME)
    # actions/checkout leaves a repository; the worker's export has none.
    rc, out = as_gate("git init -q && git add -A && git -c user.name=gate -c user.email=gate@invalid commit -qm gate")
    if rc:
        return f"no repository in the copy: {out[-300:]}"
    # What the user must not have, each tried as it.
    rc, out = as_gate("id -Gn; ls -A /srv/signin 2>/dev/null; sudo -n true 2>/dev/null && echo sudo; ls /root 2>/dev/null; "
                      "command -v claude codex pi; true")
    if rc or out.split() != [USER]:
        return f"the gate's user is not alone: {out.split()[:8]}"
    ask = "node --version; cargo --version; git --version; python3 --version" + ("; shellcheck --version" if suite else "")
    rc, out = as_gate(ask)
    if not suite and out.splitlines()[:1] != ["v" + NODE_VERSION]:
        return f"the gate's node is {out.splitlines()[:1]}, not v{NODE_VERSION}"
    if suite and "version: 0.11.0" not in out.splitlines():
        return "the gate's shellcheck is not the pinned 0.11.0"
    log("versions: " + " | ".join(x for x in out.splitlines() if re.search(r"\d+\.\d+", x)))
    return None


def main(step, src):
    suite = step == "gate-suite"
    plan, jobs = (AUTO, ["auto"]) if suite else (RUST + NODE, ["rust", "node"])
    with open(src + "/.github/workflows/ci.yml", encoding="utf-8") as f:
        ci = f.read()
    missing = drift(ci, jobs, plan) + [x for x in [None if suite else node_drift(ci)] if x]
    try:
        why = prepare(src, suite)
    except (OSError, subprocess.CalledProcessError) as e:
        why = f"{type(e).__name__}: {e}"
    if why:
        log(f"FAIL: not settled: {why}")
        return 1
    bad = run_all(plan, as_gate)
    if TRUSTED in ci_steps(ci, "rust") and not suite:
        plan = [*plan, ("cargo", TRUSTED)]
        bad += run_all(plan[-1:], trusted)
    for x in missing:
        log(f"FAIL: ci.yml runs what this step does not: {x}")
    if bad or missing:
        log(f"FAIL: {len(bad)} of {len(plan)} commands failed, {len(missing)} of ci.yml's not covered")
        return 1
    log(f"PASS: {len(plan)} of {len(plan)} commands")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
