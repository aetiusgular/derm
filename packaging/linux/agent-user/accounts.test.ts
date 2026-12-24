// The agent-account installer's parts that need no root (accounts build,
// lane L2): names, labels, the contract's reader, the table it renders, the
// unit, and the dry runs. The parts that need root (real users, the loaded
// table, real sockets) are tests/root-e2e.sh, run as root on a throwaway
// machine; CI's runners are not used for that.
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

// Each test's folders in the temporary folder go when it ends, also when it
// fails: one of them holds 200,000 files, and what is left of many runs
// uses up a disk's inodes.
const folders: string[] = [];
const folder = (prefix: string) => {
  const d = mkdtempSync(join(tmpdir(), prefix));
  folders.push(d);
  return d;
};
afterEach(() => {
  for (const d of folders.splice(0)) rmSync(d, { recursive: true, force: true });
}, 120_000);

const dir = new URL("./", import.meta.url).pathname;
const helper = join(dir, "accounts.py");
const py = (...args: string[]) => spawnSync("python3", ["-I", helper, ...args], { encoding: "utf8" });

// The reader as a library, to feed it files and shapes.
function shape(data: unknown): string | null {
  const out = execFileSync(
    "python3",
    [
      "-I",
      "-c",
      "import importlib.util,json,sys\n" +
        "s=importlib.util.spec_from_file_location('a',sys.argv[1]);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)\n" +
        "print(json.dumps(m.anchor_shape_problem(json.loads(sys.argv[2]))))",
      helper,
      JSON.stringify(data),
    ],
    { encoding: "utf8" },
  );
  return JSON.parse(out) as string | null;
}

const account = (slug: string, uid: number, extra: Record<string, unknown> = {}) => ({
  name: `derm-${slug}`,
  uid,
  subscription: "Claude Max",
  home: `/var/lib/derm/agents/${slug}`,
  ...extra,
});

describe.skipIf(process.platform !== "linux")("agent accounts (Linux)", () => {
  it("takes slugs of a-z, 0-9 and - up to 15, the same on every system", () => {
    for (const ok of ["a", "max-1", "0", "-", "abcdefghijklmno", "agentx", "my-agent"]) expect(py("valid-slug", ok).status, ok).toBe(0);
    for (const bad of ["", "A", "x_y", "../a", "a b", "a.b", "abcdefghijklmnop", "é"]) {
      expect(py("valid-slug", bad).status, bad).toBe(1);
    }
    expect(py("valid-slug", "abcdefghijklmnop").stderr).toContain("20 characters");
    // derm-agent is wave 5's agents' user, derm-agents the group; a slug
    // starting agent- would make derm-agent-<x>, wave 5's sudoers file name.
    for (const reserved of ["agent", "agents", "agent-tonyg"]) {
      const r = py("valid-slug", reserved);
      expect(r.status, reserved).toBe(1);
      expect(r.stderr).toContain("reserved");
    }
  });

  it("takes a label shown as typed and refuses one that would not be", () => {
    for (const ok of ["Claude Max, personal", "ChatGPT Plus (work) ✓", "x".repeat(120)]) expect(py("valid-label", ok).status).toBe(0);
    for (const bad of ["", "a\nb", "a\u001b[31mb", "a‮b", "a​b", "x".repeat(121)]) expect(py("valid-label", bad).status).toBe(1);
  });

  it("reads the contract exactly as plans/parallel_build_accounts.md section 2 writes it", () => {
    const good = { version: 1, group: "derm-agents", accounts: [account("max1", 996), account("t2", 995)] };
    expect(shape(good)).toBeNull();
    expect(shape({ ...good, accounts: [] })).toBeNull();
    expect(shape({ ...good, owner: "x" })).toContain("exactly version, group and accounts");
    expect(shape({ ...good, version: true })).toContain("version");
    expect(shape({ ...good, version: 2 })).toContain("version");
    expect(shape({ ...good, group: "docker" })).toContain("group");
    expect(shape({ ...good, accounts: [account("a", 996, { shell: "/bin/sh" })] })).toContain("exactly name, uid");
    expect(shape({ ...good, accounts: [{ ...account("a", 996), home: "/home/a" }] })).toContain("home");
    expect(shape({ ...good, accounts: [{ ...account("a", 996), name: "root" }] })).toContain("derm-");
    expect(shape({ ...good, accounts: [account("a", 0)] })).toContain("uid");
    expect(shape({ ...good, accounts: [account("a", 996), account("b", 996)] })).toContain("twice");
    expect(shape({ ...good, accounts: [account("a", 996, { subscription: "a‮b" })] })).toContain("label");
  });

  it("refuses an accounts file root did not write, and says why", () => {
    const d = folder("derm-l2-");
    const f = join(d, "agents.json");
    writeFileSync(f, JSON.stringify({ version: 1, group: "derm-agents", accounts: [] }));
    const r = spawnSync(
      "python3",
      [
        "-I",
        "-c",
        "import importlib.util,sys\n" +
          "s=importlib.util.spec_from_file_location('a',sys.argv[1]);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)\n" +
          "try:\n m.read_anchor(sys.argv[2]); print('read')\nexcept m.Refused as e: print(e)",
        helper,
        f,
      ],
      { encoding: "utf8" },
    );
    if (userInfo().uid === 0) expect(r.stdout).toContain("read");
    else expect(r.stdout).toContain("is not root's");
  });

  it("renders one table, uids sorted and once, every account by group and by uid", () => {
    const r = py("render", "--gid", "995", "--uid", "997", "--uid", "996", "--uid", "997");
    expect(r.status).toBe(0);
    const t = r.stdout;
    expect(t).toContain("elements = { 996, 997 }");
    expect(t).toContain("meta skgid 995 jump agents");
    expect(t).toContain("meta skuid @uids jump agents");
    expect(t).toContain("type filter hook output priority filter; policy accept;");
    // Loopback addresses only, DNS refused there too, the rest rejected.
    const chain = t.slice(t.indexOf("chain agents {"));
    const rules = chain.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#") && l !== "}" && !l.startsWith("chain"));
    expect(rules).toEqual([
      "meta l4proto { tcp, udp } th dport 53 counter reject with icmpx admin-prohibited",
      'oif "lo" ip daddr 127.0.0.0/8 accept',
      'oif "lo" ip6 daddr ::1 accept',
      "counter reject with icmpx admin-prohibited",
    ]);
    // Replaced whole in one transaction: add, delete, define.
    expect(t).toMatch(/^table inet derm_agents\ndelete table inet derm_agents\ntable inet derm_agents \{$/m);
    expect(py("render", "--gid", "995").status).toBe(1);
  });

  it("ties the unit to nftables.service, whose stop and reload flush the ruleset", () => {
    const unit = readFileSync(join(dir, "derm-agents-nft.service"), "utf8");
    for (const line of [
      "After=nftables.service",
      "PartOf=nftables.service",
      "ReloadPropagatedFrom=nftables.service",
      "Before=network-pre.target shutdown.target",
      "ExecStart=/usr/sbin/nft -f /etc/derm/agents.nft",
      "ExecStartPost=/usr/bin/python3 -I /usr/local/lib/derm/agents.py marker",
      "WantedBy=sysinit.target",
    ]) {
      expect(unit.split("\n")).toContain(line);
    }
  });

  // BT2-6 (P box test 2; review F5R-8), Tony's call (P fix 6): a plain
  // `systemctl start nftables` from inactive runs /etc/nftables.conf's
  // `flush ruleset` and never reaches derm's unit (PartOf= carries stop and
  // restart only, systemd.unit(5) at 255). A drop-in on nftables.service
  // loads derm's table in that same start and reload, and a failure there
  // never stops nftables (`-`).
  it("renders a drop-in that loads derm's table in nftables.service's own start and reload", () => {
    const r = py("nftables-dropin");
    expect(r.status, r.stderr).toBe(0);
    const lines = r.stdout.split("\n");
    const body = lines.filter((l) => l && !l.startsWith("#"));
    expect(body).toEqual([
      "[Service]",
      "ExecStartPost=-/usr/sbin/nft -f /etc/derm/agents.nft",
      // Review F6R-6: after `systemctl stop nftables` (which stops derm's
      // unit through PartOf=) and a start, derm's unit is started again, so
      // it is active and writes its load marker; queued, not waited for.
      "ExecStartPost=-/usr/bin/systemctl --no-block start derm-agents-nft.service",
      "ExecReload=-/usr/sbin/nft -f /etc/derm/agents.nft",
    ]);
    // Nothing that would change how nftables.service itself starts or stops.
    expect(r.stdout).not.toMatch(/^(ExecStart|ExecStop|ExecStopPost|Type|After|Before|Requires|Wants)=/m);
  });

  // Neither harness's logout reports a revoke that failed (Claude Code 2.1.322
  // and Codex 0.167.2, V by read), so the undo says of both that they ask for
  // one, and where the person can look.
  it("the undo does not say that a logout revokes the sign-in at the vendor", () => {
    const u = spawnSync(join(dir, "uninstall.sh"), ["--account", "max1", "--dry-run"], { encoding: "utf8" });
    expect(u.status, u.stderr).toBe(0);
    expect(u.stdout).not.toMatch(/logout revokes/);
    expect(u.stdout).toContain("Claude Code's logout asks Anthropic to revoke the sign-in but does not report a failed revoke");
    expect(u.stdout).toContain("https://claude.ai/settings/account");
    expect(u.stdout).toContain("Settings > Claude Code");
    expect(u.stdout).toContain("Codex's logout asks OpenAI to revoke the sign-in but does not report a failed revoke");
    expect(u.stdout).toContain("ChatGPT's own settings");
  });

  const me = userInfo();
  // The owner must be a person's account (uid 1000 or more): CI's runner is.
  it.skipIf(me.uid < 1000)("prints every step and changes nothing in a dry run", () => {
    const owner = me.username;
    const r = spawnSync(join(dir, "install.sh"), ["--account", "max1", "--subscription", "Claude Max", "--owner", owner, "--dry-run"], {
      encoding: "utf8",
    });
    expect(r.status, r.stderr).toBe(0);
    for (const step of [
      "1. /usr/local/libexec/derm/agent-user, the undo, where only root writes",
      "2. /usr/local/lib/derm/agents.py",
      "3. the group derm-agents",
      "4. the user derm-max1",
      "5. /var/lib/derm/agents/max1/signin and /var/lib/derm/agents/max1/projects",
      "6. /etc/derm/agents.json",
      "7. /etc/derm/agents.nft",
      "8. /etc/systemd/system/derm-agents-nft.service",
      "/etc/systemd/system/nftables.service.d/derm-agents.conf",
      "9. /etc/tmpfiles.d/derm-accounts-",
      "10. TIOCSTI off: /etc/sysctl.d/90-derm-agents.conf",
      "11. /etc/sudoers.d/derm-max1",
      "13. /etc/derm/policy/max1",
    ]) {
      expect(r.stdout).toContain(step);
    }
    expect(r.stdout).toContain(`${owner} ALL=(derm-max1) NOPASSWD:SETENV: ALL`);
    // Review AI-8: the undo line names root's copy, never this folder.
    expect(r.stdout).toMatch(/^Undo: +sudo \/usr\/local\/libexec\/derm\/agent-user\/uninstall\.sh --account max1$/m);
    expect(r.stdout).not.toContain(`${dir}uninstall.sh`);
    const u = spawnSync(join(dir, "uninstall.sh"), ["--account", "max1", "--dry-run"], { encoding: "utf8" });
    expect(u.status, u.stderr).toBe(0);
    expect(u.stdout).toContain("the user derm-max1");
    expect(u.stdout).toContain("7. with the last account: TIOCSTI as before, the helper, and this undo's copy");
    // BT2-6: the drop-in goes with the last account, with the unit.
    expect(u.stdout).toContain("/etc/systemd/system/nftables.service.d/derm-agents.conf");
  });

  it("makes the same sign-in folders derm's own layout names (contracts/projects.md 2.2)", () => {
    const rust = readFileSync(join(dir, "../../../crates/derm-core/src/project/mod.rs"), "utf8");
    const m = /pub const SIGNIN_HARNESSES: &\[&str\] = &\[([^\]]*)\];/.exec(rust);
    expect(m).not.toBeNull();
    const want = [...m![1].matchAll(/"([^"]+)"/g)].map((x) => x[1]);
    const text = readFileSync(helper, "utf8");
    const got = /^SIGNIN_HARNESSES = \(([^)]*)\)$/m.exec(text);
    expect(got).not.toBeNull();
    expect([...got![1].matchAll(/"([^"]+)"/g)].map((x) => x[1])).toEqual(want);
    expect(text).toMatch(/^SIGNIN = "signin"$/m);
    expect(text).toMatch(/^PROJECTS = "projects"$/m);
    expect(rust).toContain('pub const SIGNIN: &str = "signin";');
    expect(rust).toContain('pub const PROJECTS: &str = "projects";');
    // SI-1 F3: the sign-in commands' own temporary folder.
    expect(text).toMatch(/^SIGNIN_TMP = "\.tmp"$/m);
    expect(rust).toContain('pub const SIGNIN_TMP: &str = ".tmp";');
  });

  it("puts nothing root runs in a folder root does not keep alone (AI-8)", () => {
    // Every folder from / must be a real folder of root's that no one else
    // can write: a folder of this test's own user is refused.
    if (me.uid !== 0) {
      const t = folder("derm-trust-");
      const own = py("trusted-dir", t);
      expect(own.status).toBe(1);
      expect(own.stderr).toMatch(/not root's|writable by others/);
    }
    // /tmp is world writable (sticky): never a place for what root runs.
    const tmp = py("trusted-dir", "/tmp");
    expect(tmp.status).toBe(1);
    expect(tmp.stderr).toContain("writable by others");
    for (const bad of ["relative/x", "/usr/../etc", "/usr//bin", "/usr/"]) {
      const r = py("trusted-dir", bad);
      expect(r.status, bad).toBe(1);
      expect(r.stderr, bad).toContain("not a plain absolute path");
    }
    expect(py("trusted-dir", "/usr/bin").status).toBe(0);
    // With no install here, the undo's copy is not whole, and says why.
    const v = py("verify-uninstaller");
    expect(v.status).toBe(1);
    expect(v.stderr).toContain("/etc/derm/uninstall.sha256");
  });

  it("turns TIOCSTI off at boot with one key the check compares whole", () => {
    const text = readFileSync(helper, "utf8");
    const conf = /^TIOCSTI_TEXT = """([\s\S]*?)"""$/m.exec(text);
    expect(conf).not.toBeNull();
    const settings = conf![1].split("\n").filter((l) => l !== "" && !l.startsWith("#"));
    expect(settings).toEqual(["dev.tty.legacy_tiocsti = 0"]);
    expect(text).toContain('TIOCSTI_CONF = "/etc/sysctl.d/90-derm-agents.conf"');
    // Root-only steps refuse a plain user before they touch anything.
    if (me.uid !== 0) {
      for (const cmd of ["tiocsti-off", "tiocsti-restore", "remove-uninstaller", "layout"]) {
        const r = cmd === "layout" ? py(cmd, "max1") : py(cmd);
        expect(r.status, cmd).toBe(1);
        expect(r.stderr, cmd).toContain("runs as root");
      }
    }
  });

  // R3-1 (P review 3, high): under the installer's `set -euo pipefail`, a
  // failing `augenrules --load` in an assignment, or an `auditctl -l` that
  // counts 0 of the account's rules, ended the script at step 12 with no
  // line. The step's own lines, cut from the file between its markers, run
  // with stub programs, since the cloud's root e2e has no auditd.
  it("step 12 says what loaded whatever augenrules and auditctl answer (R3-1)", () => {
    const text = readFileSync(join(dir, "install-account.sh"), "utf8");
    const m = /# step-12-load: begin\n([\s\S]*?)\n\s*# step-12-load: end/.exec(text);
    expect(m, "step 12's markers").not.toBeNull();
    const t = folder("step12-");
    const stub = (name: string, body: string) => {
      writeFileSync(join(t, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
      return join(t, name);
    };
    // The account's rules name it by uid, and two by auid (F4R-3).
    writeFileSync(join(t, "rules"), "-a always,exit -F uid=4242 -k a\n-a always,exit -S execve -F auid=4242 -F euid=0 -k b\n");
    writeFileSync(join(t, "step.sh"), m![1]);
    const run = (aug: string, ctl: string) =>
      spawnSync(
        "bash",
        [
          "-c",
          `set -euo pipefail; AUGENRULES=${aug} AUDITCTL=${ctl} AUDIT_DIR=${t} audit_file=${t}/rules acct_uid=4242; source ${t}/step.sh; echo STEP-12-END`,
        ],
        { encoding: "utf8" },
      );
    const two = "echo '-a always,exit -F uid=4242 -F key=a'; echo '-a always,exit -S execve -F auid=4242 -F euid=0 -F key=b'";
    // Another file's error makes augenrules fail; the account's rules loaded.
    let r = run(stub("aug-fail", "echo 'error in 50-derm.rules' >&2; exit 1"), stub("ctl-two", two));
    expect(r.stdout, r.stderr).toContain("STEP-12-END");
    expect(r.stdout).toContain("this account's 2 audit rules are loaded");
    expect(r.stdout).toContain("reported errors in other lines");
    // None of them loaded: grep -c counts 0 and exits 1.
    r = run(stub("aug-fail2", "echo 'bad line' >&2; exit 1"), stub("ctl-none", "echo '-a always,exit -F uid=1000 -k x'"));
    expect(r.stdout, r.stderr).toContain("STEP-12-END");
    expect(r.stdout).toContain("only 0 of this account's 2 audit rules are loaded");
    expect(r.stdout).toContain("bad line");
    // auditctl itself fails.
    r = run(stub("aug-ok", "exit 0"), stub("ctl-fail", "exit 3"));
    expect(r.stdout, r.stderr).toContain("STEP-12-END");
    expect(r.stdout).toContain("only 0 of this account's 2");
    // No auditctl: the load's failure is named.
    r = run(stub("aug-fail3", "exit 1"), join(t, "no-auditctl"));
    expect(r.stdout, r.stderr).toContain("STEP-12-END");
    expect(r.stdout).toContain("augenrules --load failed");
  });

  // The two `always,io_uring` rules (telemetry T6) need the kernel's io_uring
  // audit list: AUDIT_FILTER_URING_EXIT is in include/uapi/linux/audit.h at
  // v5.16 and not at v5.15, whose kernel/auditfilter.c answers EINVAL to a
  // list it does not know; and an auditctl built --with-io_uring
  // (audit-userspace configure.ac). Without either only those rules are
  // missing, and no file in rules.d is at fault.
  it("step 12 names the kernel and auditctl, not the person's files, when only the io_uring rules did not load", () => {
    const text = readFileSync(join(dir, "install-account.sh"), "utf8");
    const m = /# step-12-load: begin\n([\s\S]*?)\n\s*# step-12-load: end/.exec(text);
    const t = folder("step12-uring-");
    const plain = "-a always,exit -F arch=b64 -S openat -F uid=4242 -F key=a";
    const uring = [
      "-a always,io_uring -S openat,openat2,renameat,unlinkat,symlinkat,linkat -F uid=4242 -k derm_write",
      "-a always,io_uring -S connect -F uid=4242 -k derm_net",
    ];
    writeFileSync(join(t, "rules"), [plain, ...uring, ""].join("\n"));
    writeFileSync(join(t, "aug"), "#!/bin/sh\necho 'Error sending add rule data request (Invalid argument)' >&2\nexit 1\n", { mode: 0o755 });
    const run = (loaded: string[]) => {
      writeFileSync(join(t, "ctl"), `#!/bin/sh\n${loaded.map((l) => `echo '${l}'`).join("\n")}\n:\n`, { mode: 0o755 });
      const r = spawnSync("bash", ["-c", `set -euo pipefail; uname() { echo 5.15.0-105-generic; }; AUGENRULES=${t}/aug AUDITCTL=${t}/ctl AUDIT_DIR=${t} audit_file=${t}/rules acct_uid=4242\n${m![1]}\necho STEP-12-END`], { encoding: "utf8" });
      expect(r.stdout, r.stderr).toContain("STEP-12-END");
      return r.stdout;
    };
    // Only the io_uring rules are missing: the need is named, no file is blamed.
    let out = run([plain]);
    expect(out).toContain("only 1 of this account's 3 audit rules are loaded");
    expect(out).toContain("Invalid argument");
    expect(out).toMatch(/2 of the missing rules are for io_uring.*Linux 5\.16 or later \(this is 5\.15\.0-105-generic\).*auditctl/);
    // What the two rules hold (derm-audit-linux uring.rs WRITE_OPS, NET_OPS).
    expect(out).toContain("file opens, renames, deletes, links and connects this account makes through io_uring are not recorded");
    expect(out).not.toContain("fix those lines' files");
    // Another rule is missing too: its file is still named.
    out = run([]);
    expect(out).toContain("2 of the missing rules are for io_uring");
    expect(out).toContain("fix those lines' files");
    // Only another rule is missing: as before.
    out = run(uring);
    expect(out).not.toContain("are for io_uring");
    expect(out).toContain("fix those lines' files");
    // All loaded.
    expect(run([plain, ...uring])).toContain("this account's 3 audit rules are loaded");
  });

  // G4: the undo takes the account's own policy files, and with the last
  // account only the folders of /etc the install made, and only if empty.
  it("step 4c removes what derm wrote for driven chats and nothing of a company's", () => {
    const text = readFileSync(join(dir, "uninstall-account.sh"), "utf8");
    const m = /# step-4c: begin\n([\s\S]*?)\n\s*# step-4c: end/.exec(text);
    expect(m, "step 4c's markers").not.toBeNull();
    const t = folder("step4c-");
    const policy = join(t, "policy");
    const files = [["claude-code", "managed-settings.json"], ["codex", "requirements.toml"]];
    const make = (slug: string) => {
      for (const [h, f] of files) {
        mkdirSync(join(policy, slug, h), { recursive: true });
        writeFileSync(join(policy, slug, h, f), "x");
        mkdirSync(join(t, h), { recursive: true });
      }
    };
    const run = (slug: string, left: number) => {
      const r = spawnSync("bash", ["-c", `set -euo pipefail; POLICY=${policy} ETC=${t} SLUG=${slug} LEFT=${left}\n${m![1]}\necho END`], { encoding: "utf8" });
      expect(r.stdout, r.stderr).toContain("END");
      return r.stdout;
    };
    make("a");
    make("b");
    writeFileSync(join(policy, "made"), `${t}/claude-code\n${t}/codex\n`);
    run("a", 1);
    expect(readdirSync(policy).sort()).toEqual(["b", "made"]);
    expect(existsSync(join(t, "codex"))).toBe(true);
    writeFileSync(join(t, "codex", "theirs"), "x");
    expect(run("b", 0)).toContain("is not empty");
    expect(readdirSync(t)).toEqual(["codex"]);
    // A folder the install did not make stays, empty or not.
    make("c");
    writeFileSync(join(policy, "made"), `${t}/codex\n`);
    run("c", 0);
    expect(readdirSync(t).sort()).toEqual(["claude-code", "codex"]);
    // Nothing there (an account from before): nothing said, nothing failed.
    expect(run("d", 0)).toBe("END\n");
  });

  it("refuses bad input before it asks or changes anything", () => {
    const r = spawnSync(join(dir, "install.sh"), ["--account", "../x", "--subscription", "x", "--owner", "nobody", "--dry-run"], { encoding: "utf8" });
    expect(r.status).toBe(1);
    expect(r.stdout).not.toContain("==");
    const u = spawnSync(join(dir, "uninstall.sh"), ["--account", "A", "--dry-run"], { encoding: "utf8" });
    expect(u.status).toBe(1);
  });

  // SBT-6 (S box test, low): after the last account the uninstaller deleted
  // the group, and a project root the person had given that group kept its
  // number, which a group made later would get. The helper lists every
  // registered project folder and its parents that still carry the gid,
  // reading each registry with no link followed; the uninstaller keeps the
  // group while any is listed.
  it("names the project folders that still carry the group's id (SBT-6)", () => {
    const base = folder("derm-sbt6-");
    const proj = join(base, "srv", "agents", "pa");
    mkdirSync(proj, { recursive: true });
    const reg = join(base, "projects.json");
    writeFileSync(reg, JSON.stringify({ version: 1, projects: [{ id: "6853732bf2a99f2b", folder: proj, name: "pa", added: 1 }] }));
    const gid = lstatSync(proj).gid;
    const r = py("group-folders", String(gid), reg, join(base, "missing.json"));
    expect(r.status, r.stderr).toBe(0);
    const listed = r.stdout.split("\n").filter(Boolean);
    expect(listed).toContain(proj);
    expect(listed).toContain(join(base, "srv", "agents"));
    // A line is a path, or a path, ": " and what is inside it (P2R-13,
    // review F9's find lines); each path carries the id.
    for (const l of listed) {
      const p = l.includes(": ") ? l.slice(0, l.indexOf(": ")) : l;
      expect(lstatSync(p).gid, l).toBe(gid);
    }
    // A gid nothing carries lists nothing.
    expect(py("group-folders", "4294967000", reg).stdout).toBe("");
    // A registry reached through a link is not read (and the helper fails:
    // second review F9).
    const link = join(base, "link.json");
    symlinkSync(reg, link);
    expect(py("group-folders", String(gid), link).stdout).toBe("");
    expect(py("group-folders", String(gid), link).status).not.toBe(0);
    // The uninstaller's dry run names the step that keeps the group.
    expect(readFileSync(join(dir, "uninstall-account.sh"), "utf8")).toContain("group-folders");
  });

  // Review P2R-13 (red first): files the accounts made inside a project
  // carry the group's id too, a registry under a linked folder is not read,
  // and the uninstaller keeps the group when the helper fails.
  it("looks inside the project folders and follows no link to a registry (P2R-13)", () => {
    const base = folder("derm-p2r13-");
    const proj = join(base, "p");
    mkdirSync(join(proj, "src"), { recursive: true });
    writeFileSync(join(proj, "src", "made.txt"), "x");
    const real = join(base, "real");
    mkdirSync(real);
    const reg = join(real, "projects.json");
    writeFileSync(reg, JSON.stringify({ version: 1, projects: [{ id: "6853732bf2a99f2b", folder: proj, name: "p", added: 1 }] }));
    const gid = lstatSync(proj).gid;
    const listed = py("group-folders", String(gid), reg).stdout.split("\n").filter(Boolean);
    // Second review F9: what is inside is counted per folder, not listed.
    const inside = listed.find((l) => l.startsWith(`${proj}: `));
    expect(inside, listed.join("\n")).toContain("entries inside carry it");
    expect(listed).not.toContain(join(proj, "src", "made.txt"));
    const linked = join(base, "linked");
    symlinkSync(real, linked);
    // A registry that is there but under a link is not read, and the
    // helper fails, so the uninstaller keeps the group (second review F9).
    const viaLink = py("group-folders", String(gid), join(linked, "projects.json"));
    expect(viaLink.stdout).toBe("");
    expect(viaLink.status).not.toBe(0);
    expect(viaLink.stderr).toContain("projects.json");
    // One that is not there names nothing and is no failure.
    expect(py("group-folders", String(gid), join(base, "none.json")).status).toBe(0);
    const un = readFileSync(join(dir, "uninstall-account.sh"), "utf8");
    expect(un).toContain("could not check which folders still have its id");
    expect(un).not.toMatch(/group-folders[^\n]*\|\| true/);
  });

  // P2B-10 (P2 box test, low, red first): a folder beside a registered
  // project, in a folder above it that carries the group (a setgid parent
  // passes its group to what is made in it), carries the id too and is
  // listed. On the box `/srv/agents/v-test` (gid 971, made in the S box test
  // and never registered) was missed.
  it("lists what sits beside a registered project in a folder above it that carries the group (P2B-10)", () => {
    const base = folder("derm-p2b10-");
    const pa = join(base, "pa");
    const other = join(base, "v-test");
    mkdirSync(pa);
    mkdirSync(other);
    const reg = join(base, "projects.json");
    writeFileSync(reg, JSON.stringify({ version: 1, projects: [{ id: "6853732bf2a99f2b", folder: pa, name: "pa", added: 1 }] }));
    const gid = lstatSync(base).gid;
    const listed = py("group-folders", String(gid), reg).stdout.split("\n").filter(Boolean);
    expect(listed).toContain(base);
    expect(listed, listed.join("\n")).toContain(other);
    // Review F9: a folder listed beside the project gets its find line, so
    // what was made inside it is not left with the id.
    expect(listed.some((l) => l.startsWith(`${other}: `) && l.includes(`find ${other} -gid ${gid}`)), listed.join("\n")).toBe(true);
  });

  // Request PG-6 (lane PG): the check names what an account chat's mount
  // layer needs, bubblewrap and, where the kernel restricts user
  // namespaces, AppArmor's bwrap-userns-restrict profile. A missing layer
  // is no failure of the check (P-C9), so these are skipped lines that name
  // the fix; since 0.2.1 an account Claude Code or Codex chat does not start
  // without the layer, and a Pi chat runs on its domain alone and says so.
  // Review RA4-6 (Tony's call C-1 (a)): the uninstaller takes the account's
  // uid off the registered projects' lists itself, before it removes the
  // account's entry in agents.json (step 3) and the user (step 5), and
  // keeps the uid where a run that stopped after those can read it back.
  it("takes the account's uid back before it loses the number (RA4-6)", () => {
    const un = readFileSync(join(dir, "uninstall-account.sh"), "utf8");
    const takeback = un.indexOf('acl-takeback "$AUID" "${REGS[@]}"');
    expect(takeback).toBeGreaterThan(0);
    expect(takeback).toBeLessThan(un.indexOf('"${A[@]}" remove "$SLUG"'));
    expect(takeback).toBeLessThan(un.indexOf("run userdel"));
    expect(un).toContain('anchor-uid "$SLUG"');
    expect(un).toContain("$STASH");
    // No setfacl runs on a path an agent could change.
    expect(un).not.toMatch(/^[^#]*\brun setfacl/m);
    const base = folder("derm-ra4-6-");
    const proj = join(base, "proj");
    mkdirSync(proj);
    const reg = join(base, "projects.json");
    writeFileSync(reg, JSON.stringify({ version: 1, projects: [{ id: "6853732bf2a99f2b", folder: proj, name: "p", added: 1 }] }));
    const r = py("acl-takeback", "54322", "--dry-run", reg);
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toBe("");
    expect(py("acl-takeback", "x", reg).status).toBe(2);
  });

  // Review S3 (A2 round 3): the take-back held a descriptor for every
  // folder still to walk, one per sibling, so a wide project ran out of
  // descriptors (EMFILE) and left the uid on what it could not open; and it
  // stopped at 200,000 entries, which an agent can make first. Now it walks
  // holding one descriptor per level, raises its soft RLIMIT_NOFILE to the
  // hard one, and walks every entry, as the undo does (review F2).
  const aclTool = `import os, sys
def enc(es):
    out = (2).to_bytes(4, "little")
    for t, p, i in sorted(es, key=lambda e: (e[0], e[2])):
        out += t.to_bytes(2, "little") + p.to_bytes(2, "little") + i.to_bytes(4, "little")
    return out
def names(path):
    try:
        raw = os.getxattr(path, "system.posix_acl_access", follow_symlinks=False)
    except OSError:
        return []
    return [int.from_bytes(raw[i + 4:i + 8], "little") for i in range(4, len(raw), 8) if int.from_bytes(raw[i:i + 2], "little") == 2]
if sys.argv[1] == "set":
    for path in sys.argv[3:]:
        m = os.lstat(path).st_mode
        es = [(1, (m >> 6) & 7, 0xFFFFFFFF), (4, (m >> 3) & 7, 0xFFFFFFFF), (0x20, m & 7, 0xFFFFFFFF), (2, 6, int(sys.argv[2])), (0x10, 6 | ((m >> 3) & 7), 0xFFFFFFFF)]
        os.setxattr(path, "system.posix_acl_access", enc(es), follow_symlinks=False)
else:
    left = [p for p in sys.argv[3:] if int(sys.argv[2]) in names(p)]
    print(len(left))
`;
  const takebackUnder = (soft: number, hard: number, ...args: string[]) =>
    spawnSync(
      "python3",
      [
        "-I",
        "-c",
        "import os,resource,sys\n" +
          "resource.setrlimit(resource.RLIMIT_NOFILE,(int(sys.argv[1]),int(sys.argv[2])))\n" +
          "os.execv(sys.executable,[sys.executable,'-I']+sys.argv[3:])",
        String(soft),
        String(hard),
        helper,
        "acl-takeback",
        ...args,
      ],
      { encoding: "utf8", maxBuffer: 1 << 26 },
    );
  it("takes the uid back in a wide project with few descriptors, and past 200,000 entries (S3)", () => {
    const base = folder("derm-s3-");
    const tool = join(base, "acl.py");
    writeFileSync(tool, aclTool);
    const proj = join(base, "proj");
    mkdirSync(proj);
    const files: string[] = [];
    for (let i = 0; i < 300; i++) {
      const d = join(proj, `d${String(i).padStart(3, "0")}`);
      mkdirSync(d);
      writeFileSync(join(d, "f"), "x");
      files.push(join(d, "f"));
    }
    const reg = join(base, "projects.json");
    writeFileSync(reg, JSON.stringify({ version: 1, projects: [{ id: "6853732bf2a99f2b", folder: proj, name: "p", added: 1 }] }));
    const tag = (...paths: string[]) => execFileSync("python3", ["-I", tool, "set", "54322", ...paths]);
    const left = (...paths: string[]) => execFileSync("python3", ["-I", tool, "left", "54322", ...paths], { encoding: "utf8" }).trim();
    tag(...files);
    expect(left(...files)).toBe("300");
    // Wide: 300 folders side by side, 64 descriptors.
    let r = takebackUnder(64, 64, "54322", reg);
    expect(r.status, r.stderr).toBe(0);
    expect(left(...files)).toBe("0");
    // Deep: 150 levels, a soft limit of 64 under a hard one that allows them.
    let deep = proj;
    for (let i = 0; i < 150; i++) deep = join(deep, "n");
    mkdirSync(deep, { recursive: true });
    writeFileSync(join(deep, "f"), "x");
    tag(join(deep, "f"));
    r = takebackUnder(64, 4096, "54322", reg);
    expect(r.status, r.stderr).toBe(0);
    expect(left(join(deep, "f"))).toBe("0");
    // Past 200,000 entries: a folder of them, a file walked after it and
    // one in a folder the old walk reached only after it.
    const pad = join(proj, "1pad");
    mkdirSync(pad);
    execFileSync("python3", ["-I", "-c", "import os,sys\nfor i in range(200001): open(os.path.join(sys.argv[1], '%06d' % i), 'w').close()", pad]);
    const last = join(proj, "zz");
    writeFileSync(last, "x");
    mkdirSync(join(proj, "0a"));
    const first = join(proj, "0a", "f");
    writeFileSync(first, "x");
    tag(last, first);
    r = takebackUnder(1024, 4096, "54322", reg);
    expect(r.status, r.stderr).toBe(0);
    expect(r.stderr).not.toContain("more than");
    expect(left(last, first)).toBe("0");
  }, 300_000);

  // Review D2 (A2 round 4): each level of the take-back's walk held its
  // folder's whole path, so its memory grew with the depth squared (19,000
  // levels: 368 MB; 3,000 levels of 200-character names: 887 MB), and the
  // account being removed could make a chain that runs root's uninstaller
  // out of memory. Each level now keeps its own name, and the walk holds
  // the folder it is in (the way back up is `..`, checked against the
  // folder's device and inode). 10,000 levels of 200-character names (a
  // path of 2 MB): the uid comes off the file at the bottom with the
  // address space held to 512 MiB, and again with 64 descriptors.
  const chainTool = `import os, sys
D = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
def down(base, depth, name):
    fd = os.open(base, D)
    for _ in range(depth):
        nxt = os.open(name, D, dir_fd=fd)
        os.close(fd)
        fd = nxt
    return fd
def acl(fd, uid):
    m = os.fstat(fd).st_mode
    es = [(1, (m >> 6) & 7, 0xFFFFFFFF), (2, 6, uid), (4, (m >> 3) & 7, 0xFFFFFFFF), (0x10, 6 | ((m >> 3) & 7), 0xFFFFFFFF), (0x20, m & 7, 0xFFFFFFFF)]
    out = (2).to_bytes(4, "little")
    for t, p, i in es:
        out += t.to_bytes(2, "little") + p.to_bytes(2, "little") + i.to_bytes(4, "little")
    return out
cmd, base, depth, uid = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
name = "d" * 200
if cmd == "make":
    fd = os.open(base, D)
    for _ in range(depth):
        os.mkdir(name, dir_fd=fd)
        nxt = os.open(name, D, dir_fd=fd)
        os.close(fd)
        fd = nxt
    f = os.open("f", os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC, 0o644, dir_fd=fd)
    os.setxattr(f, "system.posix_acl_access", acl(f, uid))
    os.close(f)
elif cmd == "left":
    fd = down(base, depth, name)
    f = os.open("f", os.O_RDONLY | os.O_CLOEXEC, dir_fd=fd)
    try:
        raw = os.getxattr(f, "system.posix_acl_access")
    except OSError:
        raw = b""
    print(sum(1 for i in range(4, len(raw), 8) if int.from_bytes(raw[i:i + 2], "little") == 2 and int.from_bytes(raw[i + 4:i + 8], "little") == uid))
else:
    fd = down(base, depth, name)
    os.unlink("f", dir_fd=fd)
    for _ in range(depth):
        up = os.open("..", D, dir_fd=fd)
        os.close(fd)
        os.rmdir(name, dir_fd=up)
        fd = up
`;
  const takebackBounded = (bytes: number, soft: number, hard: number, ...args: string[]) =>
    spawnSync(
      "python3",
      [
        "-I",
        "-c",
        "import json,resource,subprocess,sys\n" +
          "a,s,h=int(sys.argv[1]),int(sys.argv[2]),int(sys.argv[3])\n" +
          "h=min(h,resource.getrlimit(resource.RLIMIT_NOFILE)[1])\n" +
          "def lim():\n" +
          "    resource.setrlimit(resource.RLIMIT_AS,(a,a))\n" +
          "    resource.setrlimit(resource.RLIMIT_NOFILE,(min(s,h),h))\n" +
          "r=subprocess.run([sys.executable,'-I']+sys.argv[4:],preexec_fn=lim,capture_output=True,text=True)\n" +
          "sys.stdout.write(r.stdout);sys.stderr.write(r.stderr)\n" +
          "sys.stderr.write('\\nMAXRSS_KB '+str(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)+'\\n')\n" +
          "sys.exit(r.returncode)",
        String(bytes),
        String(soft),
        String(hard),
        helper,
        "acl-takeback",
        ...args,
      ],
      { encoding: "utf8", maxBuffer: 1 << 26 },
    );
  it("takes the uid back at the bottom of 10,000 levels of long names in bounded memory (D2)", () => {
    const base = folder("derm-d2-");
    const tool = join(base, "chain.py");
    writeFileSync(tool, chainTool);
    const proj = join(base, "proj");
    mkdirSync(proj);
    const reg = join(base, "projects.json");
    writeFileSync(reg, JSON.stringify({ version: 1, projects: [{ id: "6853732bf2a99f2b", folder: proj, name: "p", added: 1 }] }));
    const depth = "10000";
    const run = (cmd: string) => execFileSync("python3", ["-I", tool, cmd, proj, depth, "54322"], { encoding: "utf8", maxBuffer: 1 << 26 }).trim();
    try {
      run("make");
      expect(run("left")).toBe("1");
      const mib = 1 << 20;
      let r = takebackBounded(512 * mib, 1 << 20, 1 << 20, "54322", reg);
      const kb = Number(/MAXRSS_KB (\d+)/.exec(r.stderr)?.[1]);
      console.log(`D2: 10,000 levels of 200-character names, the take-back's peak RSS ${kb} KB`);
      expect(r.status, r.stderr.slice(-2000)).toBe(0);
      expect(run("left")).toBe("0");
      expect(kb).toBeLessThan(128 * 1024);
      // Again with 64 descriptors: the walk holds none per level.
      run("rm");
      run("make");
      r = takebackBounded(512 * mib, 64, 64, "54322", reg);
      expect(r.status, r.stderr.slice(-2000)).toBe(0);
      expect(run("left")).toBe("0");
    } finally {
      try {
        run("rm");
      } catch {
        // already gone
      }
    }
  }, 600_000);

  // Review R1 (A2 round 5): the take-back went back up by `..`, which needs
  // search permission on the folder just finished, and a failure there
  // ended the walk of the whole project ("the rest ... was not checked").
  // Root searches any folder (CAP_DAC_READ_SEARCH), but the uninstaller's
  // dry run runs as the person (uninstall-account.sh allows --dry-run
  // without root): a folder of mode 444 early in name order hid everything
  // after it. Run as a user the kernel holds to permissions (uid 65534 when
  // this runs as root): the folder is named, and the walk goes on to
  // `a/z/g`.
  it("names a folder it cannot go back up from and walks on past it (R1)", () => {
    const base = folder("derm-r1-");
    chmodSync(base, 0o755);
    const tool = join(base, "acl.py");
    writeFileSync(tool, aclTool);
    const proj = join(base, "proj");
    mkdirSync(join(proj, "a", "x"), { recursive: true });
    mkdirSync(join(proj, "a", "z"), { recursive: true });
    writeFileSync(join(proj, "a", "x", "f"), "x");
    writeFileSync(join(proj, "a", "z", "g"), "x");
    execFileSync("python3", ["-I", tool, "set", "54322", join(proj, "a", "x", "f"), join(proj, "a", "z", "g")]);
    chmodSync(join(proj, "a", "x"), 0o444);
    const reg = join(base, "projects.json");
    writeFileSync(reg, JSON.stringify({ version: 1, projects: [{ id: "6853732bf2a99f2b", folder: proj, name: "p", added: 1 }] }));
    const as = userInfo().uid === 0 ? { uid: 65534, gid: 65534 } : {};
    try {
      const r = spawnSync("python3", ["-I", helper, "acl-takeback", "54322", "--dry-run", reg], { encoding: "utf8", ...as });
      expect(r.stdout, r.stderr).toContain(`${proj}: uid 54322 named 1 entries inside`);
      expect(r.stderr).toContain(`${join(proj, "a", "x")}:`);
      expect(r.stderr).not.toContain("was not checked");
      expect(r.status).toBe(3);
    } finally {
      chmodSync(join(proj, "a", "x"), 0o755);
    }
  });

  // Review R1: a folder closed (chmod 444) or moved while the walk is in
  // it no longer ends the walk: the folders above are opened again from
  // the project by the names walked, a level not reached again is named
  // with its names left, and the walk goes on (here to `b/g`). The change
  // is made from inside the walk, through the module's own
  // acl_takeback_one, as an account racing the uninstaller would.
  it("goes on past a folder closed or moved while it is walked (R1)", () => {
    const race = (mode: "close" | "move") => {
      const base = folder(`derm-r1${mode}-`);
      chmodSync(base, 0o777);
      const tool = join(base, "acl.py");
      writeFileSync(tool, aclTool);
      const proj = join(base, "proj");
      mkdirSync(join(proj, "a", "x", "y"), { recursive: true });
      mkdirSync(join(proj, "b"), { recursive: true });
      for (const f of [["a", "x", "y", "f"], ["a", "x", "z"], ["b", "g"]]) writeFileSync(join(proj, ...f), "x");
      execFileSync("python3", ["-I", tool, "set", "54322", join(proj, "b", "g"), join(proj, "a", "x", "z")]);
      if (userInfo().uid === 0) execFileSync("chown", ["-R", "65534:65534", proj]);
      const reg = join(base, "projects.json");
      writeFileSync(reg, JSON.stringify({ version: 1, projects: [{ id: "6853732bf2a99f2b", folder: proj, name: "p", added: 1 }] }));
      const as = userInfo().uid === 0 ? { uid: 65534, gid: 65534 } : {};
      const r = spawnSync(
        "python3",
        [
          "-I",
          "-c",
          "import importlib.util,os,sys\n" +
            "s=importlib.util.spec_from_file_location('a',sys.argv[1]);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)\n" +
            "proj,mode=sys.argv[3],sys.argv[4]\n" +
            "one=m.acl_takeback_one\n" +
            "def hook(fd,show,uid,dry,problems):\n" +
            "    if str(show).endswith('/a/x/y/f'):\n" +
            "        if mode=='close':\n" +
            "            os.chmod(os.path.join(proj,'a','x','y'),0o444); os.chmod(os.path.join(proj,'a'),0o444)\n" +
            "        else:\n" +
            "            os.rename(os.path.join(proj,'a','x'),os.path.join(proj,'moved'))\n" +
            "    return one(fd,show,uid,dry,problems)\n" +
            "m.acl_takeback_one=hook\n" +
            "lines,problems=m.acl_takeback(54322,[sys.argv[2]],dry=True)\n" +
            "print('\\n'.join(lines));print('\\n'.join(problems),file=sys.stderr)",
          helper,
          reg,
          proj,
          mode,
        ],
        { encoding: "utf8", ...as },
      );
      if (mode === "close") {
        execFileSync("chmod", ["755", join(proj, "a"), join(proj, "a", "x", "y")]);
      }
      return { ...r, proj };
    };
    const closed = race("close");
    expect(closed.status, closed.stderr).toBe(0);
    // b/g is named; a/x/z, behind the closed folder, is not reached.
    expect(closed.stdout, closed.stderr).toContain(`${closed.proj}: uid 54322 named 1 entries inside`);
    expect(closed.stderr).toContain(`${join(closed.proj, "a", "x", "y")}: could not go back up from it`);
    expect(closed.stderr).toContain(`${join(closed.proj, "a", "x")}: not reached again (Permission denied), so the 1 names left in it were not checked`);
    const moved = race("move");
    expect(moved.status, moved.stderr).toBe(0);
    // b/g is named, and so is a/x/z (in a/x, now moved, still walked).
    expect(moved.stdout, moved.stderr).toContain(`${moved.proj}: uid 54322 named 2 entries inside`);
    expect(moved.stderr).toContain("moved while walked");
  });

  // Review RA4b-1: a uid read back from agents.json or the kept file is
  // taken back only while no user holds it; one useradd gave to someone
  // else since is skipped, named, and kept for a later run. The live
  // account's own uid is taken back as before.
  it("takes back no kept uid that a user holds now (RA4b-1)", () => {
    const un = readFileSync(join(dir, "uninstall-account.sh"), "utf8");
    const check = un.indexOf('getent passwd "$u"');
    expect(check).toBeGreaterThan(0);
    expect(check).toBeLessThan(un.indexOf('acl-takeback "$AUID" "${REGS[@]}"'));
    expect(un).toContain('[ "$u" != "$LIVE" ]');
    expect(un).toContain("has it now");
    // What was not taken back stays in the kept file; it goes only when
    // nothing is left.
    expect(un).toContain('stash "$PEND"');
    expect(un).not.toMatch(/^\s*rm -f "\$STASH"\s*$/m);
  });

  it("names what the mount layer needs (PG-6)", () => {
    const run = (bwrap: string, restrict: string | null, profile: string) => {
      const base = folder("derm-pg6-");
      const sysctl = join(base, "restrict");
      if (restrict !== null) writeFileSync(sysctl, restrict);
      const out = execFileSync(
        "python3",
        [
          "-I",
          "-c",
          "import importlib.util,json,sys\n" +
            "s=importlib.util.spec_from_file_location('a',sys.argv[1]);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)\n" +
            "r=m.Report();m.check_layer(r,False,bwrap=sys.argv[2],sysctl=sys.argv[3],profile=sys.argv[4]);print(json.dumps(r.items))",
          helper,
          bwrap,
          sysctl,
          profile,
        ],
        { encoding: "utf8" },
      );
      return JSON.parse(out) as Array<{ check: string; ok: boolean; skipped?: boolean; detail: string }>;
    };
    const none = run("/nonexistent/bwrap", null, "/nonexistent/profile");
    expect(none[0].check).toBe("mount layer");
    expect(none[0].ok).toBe(true);
    expect(none[0].skipped).toBe(true);
    expect(none[0].detail).toContain("apt install bubblewrap");
    // 0.2.1, review round 3, L-7 (red first): with no layer an account Claude
    // Code or Codex chat does not start (`project::account_shell_refusal`);
    // only a Pi chat runs on its Landlock domain alone.
    const said = (d: string) => {
      expect(d).toContain("account Claude Code and Codex chats do not start");
      expect(d).toContain("Pi chats run");
      expect(d).not.toMatch(/account chats run/);
    };
    said(none[0].detail);
    const readme = readFileSync(join(dir, "README.md"), "utf8");
    expect(readme).not.toContain("Without them a chat still starts");
    expect(readme).toContain("Without them an account Claude Code or Codex chat does not start");
    const mine = folder("derm-pg6b-");
    const fake = join(mine, "bwrap");
    writeFileSync(fake, "#!/bin/sh\n");
    chmodSync(fake, 0o777);
    const loose = run(fake, null, "/nonexistent/profile");
    expect(loose[0].skipped).toBe(true);
    expect(loose[0].detail).toContain("derm does not use it");
    said(loose[0].detail);
    if (lstatSync("/usr/bin/bwrap", { throwIfNoEntry: false })?.uid === 0) {
      const restricted = run("/usr/bin/bwrap", "1\n", "/nonexistent/profile");
      expect(restricted[0].skipped).toBe(true);
      expect(restricted[0].detail).toContain("bwrap-userns-restrict");
      said(restricted[0].detail);
      const open = run("/usr/bin/bwrap", "0\n", "/nonexistent/profile");
      expect(open[0].skipped, open[0].detail).toBeUndefined();
      expect(open[0].detail).toContain("/usr/bin/bwrap");
    }
    // Review P2R-14 (red first): --probe runs bubblewrap as derm's layer
    // does (`mount::probe`): with --dev, the nested user namespace and a
    // devpts mount, and a tmpfs, so it fails where the layer would.
    const args = JSON.parse(
      execFileSync(
        "python3",
        [
          "-I",
          "-c",
          "import importlib.util,json,sys\n" +
            "s=importlib.util.spec_from_file_location('a',sys.argv[1]);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)\n" +
            "print(json.dumps(m.PROBE_ARGS))",
          helper,
        ],
        { encoding: "utf8" },
      ),
    ) as string[];
    expect(args.join(" ")).toBe("--unshare-user --die-with-parent --bind / / --dev /dev --tmpfs /tmp -- /bin/true");
    const rust = readFileSync(join(dir, "..", "..", "..", "crates", "derm-cli", "src", "run", "mount", "mod.rs"), "utf8");
    for (const a of ["--dev", "--tmpfs", "--die-with-parent"]) expect(rust).toContain(`"${a}"`);
  });
});
