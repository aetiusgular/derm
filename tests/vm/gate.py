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

import os
import re
import shlex
import shutil
import subprocess
import sys
import time

USER, HOME = "gate", "/home/gate"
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
# ci.yml's steps these do not run as written, by command or name, and why.
NOT_HERE = {
    "cargo test": "run above, with --no-fail-fast",
    "macOS workspaces": "run above, one command a line",
    "root tests (R-3)": "needs sudo; the gate's user has none. CI runs it",
    "cli contract": "needs the real CLIs; CI has none and skips it",
    "pip install ruff==0.16.9": "the VM has no pip: the same release's wheel, by its hash",
}
RUFF = ("https://files.pythonhosted.org/packages/bc/b8/9c543074918061abbefc3bd139bee22de35abedb00dde0f2d27288838962/"
        "ruff-0.16.9-py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
        "a21713e629d3e5bdb2f5c2def1cc7f04f47fa8e1a7eb0571b4a28e1da64bc728")
# Words the worker's triage acts on (a usage limit holds the queue, a sign-in
# goes to Tony): in a test's own output here they are only text.
TRIAGE = re.compile(r"hit your|out of credits|usage_limit_reached|run /login|Not logged in|refresh token|invalid_grant|"
                    r"could not be refreshed", re.I)
FIRST = 40  # lines of failures in the log, per command


def log(msg):
    print(f"[{time.strftime('%H:%M:%S', time.gmtime())}] {TRIAGE.sub('<a triage word>', msg)}", flush=True)


def ci_steps(text, job):
    """A job's steps in ci.yml: the command of a one-line `run`, else its name."""
    m = re.search(rf"(?ms)^  {job}:\n(.*?)(?=^  [\w-]+:\n|\Z)", text)
    return re.findall(r"(?m)^      - (?:run|name): (?!\|)(.+?)\s*$", m[1]) if m else []


def drift(text, jobs, plan):
    """ci.yml's steps in `jobs` that the plan does not cover."""
    have = {c for _, c in plan} | set(NOT_HERE)
    out = []
    for job in jobs:
        steps = ci_steps(text, job)
        out += [f"{job}: {s}" for s in steps if s not in have] if steps else [f"{job}: no steps read from ci.yml"]
    return out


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
        passed = (int(m[1]) if m else 0) - failed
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
           "NO_COLOR": "1", "PATH": f"{HOME}/.cargo/bin:{HOME}/bin:/usr/bin:/bin", "RUSTUP_TOOLCHAIN": TOOLCHAIN,
           "CARGO_INCREMENTAL": "0", "CARGO_PROFILE_DEV_DEBUG": "line-tables-only"}
    inner = " ".join(shlex.quote(x) for x in ("runuser", "-u", USER, "--", "env", "-i", *(f"{k}={v}" for k, v in env.items()),
                                              "/bin/bash", "-c", f"cd {TREE} && {cmd}"))
    cover = "if [ -d /srv/signin ]; then mount -t tmpfs -o mode=0755 none /srv/signin || exit 97; fi; exec " + inner
    p = subprocess.run(["unshare", "--mount", "/bin/bash", "-c", cover], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT)
    return p.returncode, p.stdout.decode("utf-8", "replace")


def sh(*argv):
    subprocess.run(argv, check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)


def prepare(src, suite):
    """The user, its toolchain (root's, copied: no fetch), the source."""
    if os.path.exists("/etc/derm/agents.json"):
        return "this VM has an agent account: queue gate and gate-suite with no other step"
    root = f"/root/.rustup/toolchains/{TOOLCHAIN}"
    if not os.path.isdir(root):
        return f"no {root} in the snapshot: rig-setup.sh --rebuild-vm (Tony's)"
    if not os.path.isdir(HOME):  # the other gate step of this request made it
        sh("useradd", "--create-home", "--shell", "/bin/bash", USER)
        os.makedirs(f"{HOME}/.rustup/toolchains")
        sh("cp", "-a", root, f"{HOME}/.rustup/toolchains/")
        sh("cp", "-a", "/root/.rustup/settings.toml", f"{HOME}/.rustup/")
        os.makedirs(f"{HOME}/.cargo")
        sh("cp", "-a", "/root/.cargo/bin", f"{HOME}/.cargo/")
        os.makedirs(HOME + "/bin")
    sh("rm", "-rf", TREE)
    sh("cp", "-a", src, TREE)
    if suite:
        os.symlink("/usr/bin/python3", HOME + "/bin/python")
        whl = HOME + "/ruff.whl"
        sh("curl", "-fsSL", "--retry", "3", "-o", whl, RUFF[0])
        if subprocess.run(["sha256sum", "-c", "-"], input=f"{RUFF[1]}  {whl}\n".encode(), stdout=subprocess.DEVNULL).returncode:
            return "ruff's wheel is not the pinned one"
        sh("python3", "-I", "-m", "zipfile", "-e", whl, HOME + "/ruff")
        shutil.copy(HOME + "/ruff/ruff-0.16.9.data/scripts/ruff", HOME + "/bin/ruff")
        os.chmod(HOME + "/bin/ruff", 0o755)
        if not shutil.which("shellcheck"):
            sh("apt-get", "update", "-q")
            sh("env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "-q", "--no-install-recommends", "shellcheck")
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
    log("versions: " + " | ".join(x for x in out.splitlines() if re.search(r"\d+\.\d+", x)))
    return None


def main(step, src):
    suite = step == "gate-suite"
    plan, jobs = (AUTO, ["auto"]) if suite else (RUST + NODE, ["rust", "node"])
    with open(src + "/.github/workflows/ci.yml", encoding="utf-8") as f:
        missing = drift(f.read(), jobs, plan)
    try:
        why = prepare(src, suite)
    except (OSError, subprocess.CalledProcessError) as e:
        why = f"{type(e).__name__}: {e}"
    if why:
        log(f"FAIL: not settled: {why}")
        return 1
    bad = run_all(plan, as_gate)
    for x in missing:
        log(f"FAIL: ci.yml runs what this step does not: {x}")
    if bad or missing:
        log(f"FAIL: {len(bad)} of {len(plan)} commands failed, {len(missing)} of ci.yml's not covered")
        return 1
    log(f"PASS: {len(plan)} of {len(plan)} commands")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
