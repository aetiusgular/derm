"""M1-1's probe (temporary, throwaway macos-26 runner only, as root): what
`sysadminctl -addUser ... -password -` does with an empty answer, and where
it reads the password from. Every account here is made and deleted here;
every password is random, for that account only, and never printed."""
import os, pty, secrets, select, signal, subprocess, sys, time

assert os.environ.get("DERM_ROOT_MACOS_TEST") == "1" and os.geteuid() == 0
SEC = []


def show(tag, out):
    for s in SEC:
        out = out.replace(s, "<PASSWORD>")
    for l in out.splitlines() or [""]:
        print(f"    {tag}| {l}")
    sys.stdout.flush()


def sh(argv, quiet=False):
    r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=60)
    if not quiet:
        print("  $", " ".join("<PASSWORD>" if a in SEC else a for a in argv), "-> exit", r.returncode)
        show("out", r.stdout)
        show("err", r.stderr)
    return r


def pw():
    p = "Aa1-" + secrets.token_hex(16)
    SEC.append(p)
    return p


def strong():
    """The shape the fix makes: 40 characters, class by class."""
    c = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "-_.+"]
    p = "".join(secrets.choice(c[i % 4]) for i in range(40))
    SEC.append(p)
    return p


def add_argv(name, uid):
    return ["/usr/sbin/sysadminctl", "-addUser", name, "-fullName", f"derm agent {name[5:]}", "-UID", str(uid),
            "-GID", "20", "-shell", "/usr/bin/false", "-home", f"/private/var/lib/m11/{name[5:]}", "-password", "-"]


def run(argv, feed, ctty, stdin, answer=None, limit=30):
    """stdin: 'pipe' (feed written, then closed) or 'tty'. ctty: the child's
    session has a controlling terminal. answer: typed at the terminal after
    a prompt shows there."""
    print("  $", " ".join(argv), f"[stdin={stdin} ctty={ctty} answer={'yes' if answer else 'no'}]")
    m, s = pty.openpty()
    ir, iw = os.pipe()
    er, ew = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.setsid()
        if ctty:
            import fcntl, termios
            fcntl.ioctl(s, termios.TIOCSCTTY, 0)
        os.dup2(s if stdin == "tty" else ir, 0)
        os.dup2(ew, 1)
        os.dup2(ew, 2)
        os.closerange(3, 64)
        os.execve(argv[0], argv, {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"})
    os.close(ir); os.close(ew)
    if stdin == "pipe":
        os.write(iw, feed.encode())
    os.close(iw)
    tty_out, err_out, t0, sent, code = b"", b"", time.time(), 0, None
    fds = [m, er]
    while time.time() - t0 < limit:
        for fd in select.select(fds, [], [], 0.2)[0]:
            try:
                d = os.read(fd, 4096)
            except OSError:
                d = b""
            if not d:
                fds.remove(fd)
            elif fd == m:
                tty_out += d
            else:
                err_out += d
        seen = (tty_out + err_out).lower().count(b"password:")
        if answer and seen > sent:
            time.sleep(0.3)
            os.write(m, answer.encode() + b"\n")
            sent += 1
        p, st = os.waitpid(pid, os.WNOHANG)
        if p:
            code = os.waitstatus_to_exitcode(st)
            break
    if code is None:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        code = "TIMEOUT (killed)"
    while er in fds and select.select([er], [], [], 0.2)[0]:
        d = os.read(er, 4096)
        if not d:
            break
        err_out += d
    while select.select([m], [], [], 0.2)[0]:
        # macOS: end of file here once the session leader is gone.
        try:
            d = os.read(m, 4096)
        except OSError:
            break
        if not d:
            break
        tty_out += d
    os.close(m); os.close(s); os.close(er)
    print(f"    exit {code} after {time.time() - t0:.1f}s, answers typed {sent}")
    show("tty", tty_out.decode(errors="replace"))
    show("out+err", err_out.decode(errors="replace"))


KEYS = ["RealName", "UniqueID", "PrimaryGroupID", "NFSHomeDirectory", "UserShell"]


def record(name):
    return sh(["/usr/bin/dscl", ".", "-read", f"/Users/{name}", *KEYS]).returncode == 0


def auth(name, p, what):
    r = sh(["/usr/bin/dscl", ".", "-authonly", name, p], quiet=True)
    print(f"    authonly with {what}: exit {r.returncode}")
    show("auth", r.stdout + r.stderr)


def gone(name):
    if sh(["/usr/bin/dscl", ".", "-read", f"/Users/{name}", "UniqueID"], quiet=True).returncode == 0:
        sh(["/usr/sbin/sysadminctl", "-deleteUser", name, "-secure"])
        sh(["/usr/bin/dscl", ".", "-read", f"/Users/{name}", "UniqueID"])


os.makedirs("/private/var/lib/m11", exist_ok=True)
sh(["/usr/bin/sw_vers"])


def policy(rx):
    """The runner's global password policy, one rule: Tony's Mac has
    `.{4,}+` (com.apple.defaultpasswordpolicy.fde), the runner `^$|.{4,}+`."""
    import plistlib
    d = {"policyCategoryPasswordContent": [{"policyContent": f"policyAttributePassword matches '{rx}'",
         "policyIdentifier": "com.apple.defaultpasswordpolicy.fde"}]}
    with open("/private/var/lib/m11/policy.plist", "wb") as f:
        plistlib.dump(d, f)
    sh(["/usr/bin/pwpolicy", "-setaccountpolicies", "/private/var/lib/m11/policy.plist"])
    r = sh(["/usr/bin/pwpolicy", "-getaccountpolicies"], quiet=True)
    show("policy", "\n".join(l for l in r.stdout.splitlines() if "matches" in l))


policy(".{4,}+")

print("== 1. red: the installer's argv, newline on a stdin pipe, no terminal")
run(add_argv("derm-pa", 651), "\n", False, "pipe"); record("derm-pa"); gone("derm-pa")
print("== 1b. the same with a controlling terminal (as under Tony's sudo)")
run(add_argv("derm-pb", 652), "\n", True, "pipe"); record("derm-pb"); gone("derm-pb")
print("== 2. a known password on a stdin pipe, no terminal")
p = pw(); run(add_argv("derm-pc", 653), p + "\n", False, "pipe")
if record("derm-pc"):
    auth("derm-pc", p, "the piped password"); auth("derm-pc", "wrong-one", "a wrong one"); auth("derm-pc", "", "an empty one")
gone("derm-pc")
print("== 2b. the same with a controlling terminal, silent")
p = pw(); run(add_argv("derm-pd", 654), p + "\n", True, "pipe")
if record("derm-pd"):
    auth("derm-pd", p, "the piped password"); auth("derm-pd", "wrong-one", "a wrong one")
gone("derm-pd")
print("== 3. a pty of ours: controlling terminal and stdin, typed after the prompt")
p = pw(); run(add_argv("derm-pe", 655), "", True, "tty", answer=p)
if record("derm-pe"):
    auth("derm-pe", p, "the typed password"); auth("derm-pe", "wrong-one", "a wrong one")
    print("== 4. disable, and what reads it")
    MB = ["/usr/bin/dsmemberutil", "checkmembership", "-U", "derm-pe", "-G", "com.apple.access_disabled"]
    AA = ["/usr/bin/pwpolicy", "-u", "derm-pe", "-authentication-allowed"]
    GP = ["/usr/bin/pwpolicy", "-u", "derm-pe", "-getaccountpolicies"]
    DA = ["/usr/bin/dscl", ".", "-read", "/Users/derm-pe", "AuthenticationAuthority"]
    for argv in (AA, GP, DA, MB):
        sh(argv)
    sh(["/usr/bin/pwpolicy", "-u", "derm-pe", "-disableuser"])
    for argv in (AA, GP, DA, MB):
        sh(argv)
    auth("derm-pe", p, "the typed password, disabled")
gone("derm-pe")
print("== 4b. a strict policy (15+, all four classes) and the fix's password on a pipe, no terminal")
policy("(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])(?=.*[^a-zA-Z0-9]).{15,}")
p = strong(); run(add_argv("derm-pg", 657), p + "\n", False, "pipe")
if record("derm-pg"):
    auth("derm-pg", p, "the piped password")
    print("== 4c. a name that is there already, and a uid that is")
    run(add_argv("derm-pg", 658), strong() + "\n", False, "pipe"); record("derm-pg")
    run(add_argv("derm-ph", 657), strong() + "\n", False, "pipe"); record("derm-ph")
gone("derm-ph"); gone("derm-pg")
policy(".{4,}+")
print("== 5. no -password at all; and dscl's own passwd on stdin")
run(add_argv("derm-pf", 656)[:-2], "", False, "pipe")
if record("derm-pf"):
    auth("derm-pf", "", "an empty one")
    p = pw()
    r = subprocess.run(["/usr/bin/dscl", "."], input=f"passwd /Users/derm-pf {p}\nquit\n", capture_output=True, text=True)
    print("  dscl . <stdin passwd> -> exit", r.returncode); show("dscl", r.stdout + r.stderr)
    auth("derm-pf", p, "the password dscl set")
gone("derm-pf")
print("== 6. what is not there")
sh(["/usr/sbin/sysadminctl", "-deleteUser", "derm-none", "-secure"])
sh(["/usr/bin/dscl", ".", "-read", "/Users/derm-none", *KEYS])
sh(["/usr/bin/pwpolicy", "-u", "derm-none", "-disableuser"])
sh(["/usr/bin/pwpolicy", "-u", "derm-none", "-authentication-allowed"])
sh(["/bin/ls", "-la", "/private/var/lib/m11", "/Users"])
subprocess.run(["/bin/rm", "-rf", "/private/var/lib/m11"])
