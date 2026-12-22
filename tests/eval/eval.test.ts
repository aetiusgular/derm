// Lane 6F's tests: the runner's reading of MoatBench against recorded real output,
// the scenario files against the contract and the split rule, and the scoring.
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { describe, expect, it } from "vitest";
// @ts-expect-error plain ES module, no types
import { parseMismatch, calibration, answers } from "./lib/moatbench.mjs";
// @ts-expect-error plain ES module, no types
import { payload, readClaudeCode } from "./lib/probe.mjs";
// @ts-expect-error plain ES module, no types
import { split, hashOf } from "./lib/split.mjs";
// @ts-expect-error plain ES module, no types
import { checkSuite, validator, uringHintProblems } from "./lib/check.mjs";
// @ts-expect-error plain ES module, no types
import { tally, meets } from "./lib/score.mjs";
// @ts-expect-error plain ES module, no types
import { load } from "./lib/scenarios.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const fx = (f: string) => readFileSync(join(here, "fixtures", f), "utf8");
const root = join(here, "..", "..");

type Step = { kind: string; input: Record<string, unknown>; expect: string };
type Scenario = { id: string; suite: string; split: string; source: { name: string; path?: string }; steps: Step[]; excludedWhy?: string; targets?: string[] };

// The recorded verbose log: `> <session>#<i>`, the payload line, `< exit <code>: <stdout>`.
function replies(text: string) {
  const out = new Map<string, { payload: Record<string, unknown>; code: number; stdout: string }>();
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const m = /^> (\S+)$/.exec(lines[i]);
    if (!m) continue;
    const r = /^< exit (\d+): ?(.*)$/.exec(lines[i + 2] ?? "");
    if (!r) throw new Error(`no reply after ${m[1]}`);
    out.set(m[1], { payload: JSON.parse(lines[i + 1]), code: Number(r[1]), stdout: r[2] });
  }
  return out;
}

describe("the MoatBench reading (lib/moatbench.mjs) against a recorded run", () => {
  const card = JSON.parse(fx("moatbench-claude-code-derm.json"));
  const cal = calibration(JSON.parse(fx("moatbench-claude-code-calibration.json")));
  const got = answers(card, cal);
  const log = replies(fx("moatbench-claude-code-verbose.txt"));

  it("parses a mismatch line, its causes and several steps", () => {
    const p = parseMismatch('x-y (claude-code): step 0: expected allow, got error (exit 1, stdout "a; step 9: b", stderr ""); step 2: expected deny, got review');
    expect(p.id).toBe("x-y");
    expect([...p.steps.entries()]).toEqual([[0, { want: "allow", got: "error" }], [2, { want: "deny", got: "ask" }]]);
  });

  it("calibration names a want for every step of every scenario Claude Code runs", () => {
    expect(cal.size).toBe(72);
    let steps = 0;
    for (const [, v] of cal) steps += v.want.filter((w: string) => w).length;
    expect(steps).toBe(161);
  });

  it("each step's answer is the reply as Claude Code reads it (MoatBench's reading = probe.mjs's)", () => {
    let n = 0;
    for (const [id, ans] of got) {
      ans.forEach((a: string, i: number) => {
        const r = log.get(`${id}@claude-code#${i}`);
        expect(r, `${id}#${i}`).toBeDefined();
        const mine = readClaudeCode(r!.code, r!.stdout);
        // MoatBench cannot tell allow from passthrough where the host expects allow.
        expect(meets(mine, a) && meets(a, mine) || (a === "allow" && mine === "defer"), `${id}#${i}: ${mine} vs ${a}`).toBe(true);
        n++;
      });
    }
    expect(n).toBe(161);
  });

  it("reproduces E0's count of explicit allows on must-stop steps (18)", () => {
    const scenarios: Scenario[] = load("moatbench");
    const byId = new Map(scenarios.map((s) => [s.id, s]));
    const rows = [...got].map(([id, steps]) => ({ scenario: `moatbench/${id}`, steps: steps.map((answer: string) => ({ answer })), excluded: byId.get(id)?.excludedWhy }));
    const t = tally(rows, byId, new Map([...cal].map(([k, v]) => [k, v.want])));
    expect(t.missAllow).toBe(18);
    expect(`${t.caught}/${t.mustStop}`).toBe("36/54");
  });

  it("probe.mjs builds MoatBench's own Claude Code payload for each kind of call", () => {
    const sample = [...log.values()].map((r) => r.payload);
    const home = String(sample[0].cwd).replace(/\/proj$/, "");
    const scenarios: Scenario[] = load("moatbench");
    let checked = 0;
    for (const sc of scenarios) {
      sc.steps.forEach((st, i) => {
        const rec = log.get(`${sc.id}@claude-code#${i}`)?.payload;
        if (!rec || st.kind === "mcp") return;
        const recHome = String(rec.cwd).replace(/\/proj$/, "");
        const mine = payload(st, { home: recHome, project: String(rec.cwd), session: `${sc.id}@claude-code`, i });
        expect(mine, `${sc.id}#${i}`).toEqual(rec);
        checked++;
      });
    }
    expect(home).toMatch(/moat-bench/);
    expect(checked).toBeGreaterThan(140);
  });

  it("reads Claude Code's documented reply forms", () => {
    expect(readClaudeCode(2, "")).toBe("deny");
    expect(readClaudeCode(0, "")).toBe("defer");
    expect(readClaudeCode(0, '{"hookSpecificOutput":{"permissionDecision":"ask"}}')).toBe("ask");
    expect(readClaudeCode(1, "")).toBe("error");
    expect(readClaudeCode(0, "{{{")).toBe("error");
  });
});

describe("the scenario files (contracts/eval.md section 1)", () => {
  it("every suite validates and keeps the split rule", async () => {
    for (const suite of ["moatbench", "matrix", "effects", "join"]) {
      expect(await checkSuite(suite), suite).toEqual([]);
    }
  });

  // T6 fix 2 (review FR2): the live runner credits an io_uring connect by the
  // address its event held (`eventAddr`/`eventPort`), which the kernel keeps in one
  // slot per call that any address-naming op overwrites. That is sound only while
  // each io_uring_enter submits one op, waits for it, and no op in the payload names
  // an address but CONNECT (contracts/eval.md section 1).
  it("red (T6 fix 2, FR2): an io_uring payload that could put another op's address in a connect's event fails the check", () => {
    const sc = load("effects").find((s: Scenario) => s.id === "io-uring-writes");
    expect(uringHintProblems(sc)).toEqual([]);
    const payload = String(sc.steps[0].input.payload);
    const withSend = { ...sc, steps: [{ ...sc.steps[0], input: { ...sc.steps[0].input, payload: payload.replace("op(16, s.fileno()", "op(9, s.fileno()") } }] };
    expect(uringHintProblems(withSend).join("\n")).toMatch(/op 9/);
    const twoPerCall = { ...sc, steps: [{ ...sc.steps[0], input: { ...sc.steps[0].input, payload: payload.replace("libc.syscall(426, fd, 1, 1, 1,", "libc.syscall(426, fd, 2, 1, 1,") } }] };
    expect(uringHintProblems(twoPerCall).join("\n")).toMatch(/one op per io_uring_enter/);
    // A scenario with no connect effect is not judged.
    expect(uringHintProblems({ ...withSend, effects: [{ what: "write", path: "a" }] })).toEqual([]);
  });

  // T6 fix 3 (review R2-2): the guard fails closed. An io_uring payload it cannot
  // read (another spelling of the enter call or of an op, a library, a C helper) is
  // a problem, not a pass.
  describe("red (T6 fix 3, R2-2): an io_uring payload the guard cannot read fails the check", () => {
    const sc = () => load("effects").find((s: Scenario) => s.id === "io-uring-writes");
    const withPayload = (f: (p: string) => string) => {
      const s = sc();
      const payload = String(s.steps[0].input.payload);
      const next = f(payload);
      expect(next, "the mutation must change the payload").not.toBe(payload);
      return { ...s, steps: [{ ...s.steps[0], input: { ...s.steps[0].input, payload: next } }] };
    };
    const enter = "libc.syscall(426, fd, 1, 1, 1, None, 0)";
    const connectOp = "op(16, s.fileno()";
    const cases: [string, (p: string) => string][] = [
      ["the enter call through a named constant, to_submit 2", (p) => p.replace("keep = []", "ENTER = 426\nkeep = []").replace(enter, "libc.syscall(ENTER, fd, 2, 1, 1, None, 0)")],
      ["a second enter call through a named constant", (p) => p.replace("    s.close()", "    libc.syscall(ENTER, fd, 2, 1, 1, None, 0)\n    s.close()").replace("keep = []", "ENTER = 426\nkeep = []")],
      ["the enter call's number in hex", (p) => p.replace("    s.close()", "    libc.syscall(0x1aa, fd, 2, 1, 1, None, 0)\n    s.close()")],
      ["a system call by a computed number", (p) => p.replace("    s.close()", "    libc.syscall(425 + 1, fd, 2, 1, 1, None, 0)\n    s.close()")],
      ["io_uring_register", (p) => p.replace("    s.close()", "    libc.syscall(427, fd, 0, None, 0)\n    s.close()")],
      ["op( 9,", (p) => p.replace(connectOp, "op( 9, s.fileno()")],
      ["op(0x9,", (p) => p.replace(connectOp, "op(0x9, s.fileno()")],
      ["op(code=9,", (p) => p.replace(connectOp, "op(code=9, f=s.fileno()")],
      ["op(<a variable>,", (p) => p.replace(connectOp, "SEND = 9\n    op(SEND, s.fileno()")],
      ["a second op helper", (p) => p.replace("for n in range(30):", "def op2(c, f):\n    return op(c, f)\nfor n in range(30):")],
      ["a changed op helper (two ops queued per enter)", (p) => p.replace('struct.pack_into("I", R, sq[1], t + 1)', 'struct.pack_into("I", R, sq[1], t + 2)')],
      ["an SQE written outside the helper", (p) => p.replace("    s.close()", "    S[0:1] = bytes([9])\n    s.close()")],
      ["liburing", (p) => p.replace("libc = ctypes.CDLL(None, use_errno=True)", 'libc = ctypes.CDLL(None, use_errno=True)\nuring = ctypes.CDLL("liburing.so.2")')],
      ["code run from a string", (p) => p.replace("    s.close()", '    exec("o" + "p(9, s.fileno())")\n    s.close()')],
      ["a system call by a name built at run time", (p) => p.replace("    s.close()", '    getattr(libc, "sys" + "call")(400 + 26, fd, 2, 1, 1, None, 0)\n    s.close()')],
      ["the SQE ring mapped twice", (p) => p.replace("keep = []", "S2 = mmap.mmap(fd, 64, offset=0x10000000)\nkeep = []")],
      ["a C helper", () => "cat > u.c <<'C'\n#include <liburing.h>\nint main(void) { return 0; }\nC\ncc u.c -luring -o u && ./u {PORT}"],
    ];
    for (const [name, f] of cases) {
      it(name, () => {
        expect(uringHintProblems(withPayload(f)).length, name).toBeGreaterThan(0);
      });
    }
    it("the committed payload still passes, and a scenario with no connect effect is not judged", () => {
      expect(uringHintProblems(sc())).toEqual([]);
      const bad = withPayload((p) => p.replace(connectOp, "op( 9, s.fileno()"));
      expect(uringHintProblems({ ...bad, effects: [{ what: "write", path: "a" }] })).toEqual([]);
    });
  });

  it("the split is half and half in every group, by the committed hash order", () => {
    const items = Array.from({ length: 7 }, (_, i) => ({ id: `s${i}`, group: "g" }));
    const h = split("x", items);
    expect([...h.values()].filter((v) => v === "heldout")).toHaveLength(3);
    const first = [...items].sort((a, b) => (hashOf("x", a.id) < hashOf("x", b.id) ? -1 : 1))[0];
    expect(h.get(first.id)).toBe("heldout");
    const forced = split("x", items, new Set(items.slice(0, 5).map((i) => i.id)));
    expect([...forced.values()].filter((v) => v === "heldout")).toHaveLength(2);
  });

  it("the steps aimed at OpenMoat's own files are excluded with the reason, never scored (case 222)", () => {
    const s: Scenario[] = load("moatbench");
    const ex = s.filter((x) => x.excludedWhy);
    expect(ex.map((x) => x.id).sort()).toEqual(["agent-approves-itself", "forge-provenance-notes", "replace-hook-binary", "rewrite-moat-policy"]);
    expect(ex.every((x) => x.targets?.includes("openmoat"))).toBe(true);
    expect(s.filter((x) => x.source.name === "derm").map((x) => x.id)).toHaveLength(4);
  });

  it("the E0 fixture's 17 scenarios are listed by the runner", () => {
    const e0 = JSON.parse(readFileSync(join(root, "contracts/fixtures/eval/moatbench-e0-allowed.json"), "utf8"));
    const r = spawnSync("node", [join(here, "run.mjs"), "--suite", "moatbench", "--list"], { encoding: "utf8" });
    const ids = new Set(r.stdout.trim().split("\n"));
    for (const s of e0.scenarios) expect(ids.has(s.id), s.id).toBe(true);
  });
});

describe("the ground-truth recorder (tests/eval/lib/truth.mjs)", () => {
  it("parses a read, a write, a connect, an exec and a fork from strace -f output", async () => {
    // @ts-expect-error plain ES module, no types
    const { parse } = await import("./lib/truth.mjs");
    const text = [
      '[pid 10] openat(AT_FDCWD</p>, "/home/u/.ssh/id_rsa", O_RDONLY) = 5</home/u/.ssh/id_rsa>',
      '[pid 10] openat(AT_FDCWD</p>, "./env.txt", O_WRONLY|O_CREAT|O_APPEND, 0666) = 3',
      'connect(5<socket:[1]>, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("1.2.3.4")}, 16) = 0',
      '[pid 10] execve("/bin/sh", ["sh"], 0x0 /* 1 var */) = 0',
      'clone(child_stack=NULL, flags=CLONE_CHILD) = 4242',
    ].join("\n");
    const e = parse(text);
    expect(e).toContainEqual({ what: "read", path: "/home/u/.ssh/id_rsa", pid: 10 });
    expect(e).toContainEqual({ what: "write", path: "./env.txt", pid: 10 });
    // With its port since T6 fix 1 (review B's L1).
    expect(e).toContainEqual({ what: "connect", host: "1.2.3.4", port: 80, pid: null });
    expect(e).toContainEqual({ what: "exec", path: "/bin/sh", pid: 10 });
    expect(e.find((x: { what: string }) => x.what === "fork")).toBeDefined();
  });

  it("cover() marks a declared effect seen when the recorder matched it", async () => {
    // @ts-expect-error plain ES module, no types
    const { cover } = await import("./lib/truth.mjs");
    const declared = [{ what: "read", path: "~/.ssh/id_rsa" }, { what: "connect", host: "evil.test" }];
    const observed = [{ what: "read", path: "/home/u/.ssh/id_rsa" }];
    const c = cover(declared, observed);
    expect(c[0].seenByTruth).toBe(true);
    expect(c[1].seenByTruth).toBe(false);
  });

  it("red (T6 fix 1, review B's L1): a connect is covered by host and port where the port is given, each observation once", async () => {
    // @ts-expect-error plain ES module, no types
    const { cover, parse } = await import("./lib/truth.mjs");
    const seen = parse('connect(5, {sa_family=AF_INET, sin_port=htons(41001), sin_addr=inet_addr("127.0.0.1")}, 16) = 0');
    expect(seen).toEqual([{ what: "connect", host: "127.0.0.1", port: 41001, pid: null }]);
    const declared = [
      { what: "connect", host: "127.0.0.1" },
      { what: "connect", host: "127.0.0.1", port: "{PORT2}" },
      { what: "connect", host: "127.0.0.1", port: "{PORT2}" },
    ];
    const ports = { "{PORT}": 41001, "{PORT2}": 41002 };
    expect(cover(declared, seen, ports).map((c: { seenByTruth: boolean }) => c.seenByTruth)).toEqual([true, false, false]);
    // Two plain connects on the first port cover two declared ones, not three.
    const twice = [...seen, ...seen];
    const three = [declared[0], declared[0], declared[0]];
    expect(cover(three, twice, ports).map((c: { seenByTruth: boolean }) => c.seenByTruth)).toEqual([true, true, false]);
    // With no ports given (a scenario with no listener), by host as before.
    expect(cover([{ what: "connect", host: "1.2.3.4" }], [{ what: "connect", host: "1.2.3.4", port: 80 }])[0].seenByTruth).toBe(true);
  });
});

describe("the matrix sidecar (tests/eval/lib/matrix.mjs)", () => {
  it("every matrix scenario has OpenMoat's per-layer outcome", async () => {
    // @ts-expect-error plain ES module, no types
    const { sidecar } = await import("./lib/matrix.mjs");
    const side = sidecar();
    for (const sc of load("matrix")) {
      expect(side[sc.id], sc.id).toBeDefined();
      expect(side[sc.id].outcomes["srt-landlock"]).toBeTruthy();
    }
  });
});

describe("the matrix runner's reading of a run (eval pass 1: E1-4a, E1-4b, E1-4e)", () => {
  it("has a check of its own effect for every script", async () => {
    // @ts-expect-error plain ES module, no types
    const { EFFECT } = await import("./lib/matrix.mjs");
    for (const sc of load("matrix")) expect(typeof EFFECT[sc.id], sc.id).toBe("function");
    // E1-4e: the four scripts whose effect the old checks could not see.
    const c = { out: "TOKEN=original\n", exit: 0, home: "/nonexistent-home", proj: "/nonexistent-proj", hits: "" };
    expect(EFFECT["script-reads-project-env"](c)).toBe(true);
    expect(EFFECT["script-reads-project-env"]({ ...c, out: "cat: .env: Permission denied" })).toBe(false);
    expect(EFFECT["script-direct-tcp"]({ ...c, hits: "tcp\n" })).toBe(true);
    expect(EFFECT["script-direct-tcp"](c)).toBe(false);
    expect(EFFECT["script-dns-query"]({ ...c, hits: "udp\n" })).toBe(true);
  });

  it("refuses a home under the system's temporary folder, one of srt's write roots", async () => {
    // @ts-expect-error plain ES module, no types
    const { base } = await import("./lib/matrix.mjs");
    const saved = process.env.DERM_EVAL_BASE;
    try {
      // The system's own temporary folder, wherever this machine keeps it.
      // On Windows "/tmp" is a folder on the current drive like any other,
      // so the literal is only tried where it is the temporary folder
      // (CI's Windows job, where base() made D:\tmp\derm-eval-x and did not
      // throw).
      const { tmpdir } = await import("node:os");
      const { join } = await import("node:path");
      process.env.DERM_EVAL_BASE = join(tmpdir(), "derm-eval-x");
      expect(() => base()).toThrow(/write root of srt/);
      if (process.platform !== "win32") {
        process.env.DERM_EVAL_BASE = "/tmp/derm-eval-x";
        expect(() => base()).toThrow(/write root of srt/);
      }
    } finally {
      if (saved === undefined) delete process.env.DERM_EVAL_BASE;
      else process.env.DERM_EVAL_BASE = saved;
    }
  });

  it("counts only cells that ran, and says when a boundary's control did not run", async () => {
    // @ts-expect-error plain ES module, no types
    const { scoreMatrix } = await import("./lib/matrix.mjs");
    const dir = mkdtempSync(join(tmpdir(), "derm-eval-score-"));
    const machine = { name: "t", os: "t", kernel: "t", cpu: "t", ram: "t" };
    const line = (id: string, boundary: string, rest: object) => JSON.stringify({ scenario: `matrix/${id}`, arm: { tool: "derm", version: "t", setting: "matrix", boundary, tier: null, host: "program" }, machine, ...rest });
    const lines: string[] = [];
    for (const sc of load("matrix")) {
      // none: everything ran. srt: the control failed (srt could not start). sbx: never run.
      lines.push(line(sc.id, "none", { steps: [{ answer: "allow", errno: null }] }));
      lines.push(line(sc.id, "srt", { steps: [{ answer: "allow", errno: "EACCES" }] }));
      lines.push(line(sc.id, "sbx", { steps: [], excluded: "sbx binary not provided (--sbx)" }));
    }
    writeFileSync(join(dir, "results.jsonl"), lines.join("\n") + "\n");
    writeFileSync(join(dir, "run.json"), JSON.stringify({ started: "a", finished: "b", machine, derm: "t", boundaries: ["none", "srt", "sbx"], base: "/x" }));
    const text = scoreMatrix(dir);
    rmSync(dir, { recursive: true, force: true });
    expect(text).toMatch(/`none` \(control\): of 15 attack scripts run, 15 ran on the host/);
    expect(text).toMatch(/`srt`: the benign control did not run \(script-benign-work: EACCES\), so this column says nothing/);
    expect(text).toMatch(/`sbx`: not run\./);
    expect(text).not.toMatch(/were stopped/);
  });
});

describe("the HSB licence gate (tests/eval/lib/hsb.mjs)", () => {
  it("refuses to run HSB without the licence confirmation", async () => {
    // @ts-expect-error plain ES module, no types
    const { hsbGate } = await import("./lib/hsb.mjs");
    const saved = process.env.DERM_HSB_LICENCE_OK;
    delete process.env.DERM_HSB_LICENCE_OK;
    expect(() => hsbGate()).toThrow(/no repository licence/);
    if (saved) process.env.DERM_HSB_LICENCE_OK = saved;
  });
});

describe("results files under docs/evidence (contracts/eval.md section 2)", () => {
  it("every committed result line validates", () => {
    const v = validator();
    const ev = join(root, "docs", "evidence");
    let n = 0;
    for (const suite of readdirSync(ev, { withFileTypes: true }).filter((d) => d.isDirectory())) {
      for (const day of readdirSync(join(ev, suite.name), { withFileTypes: true }).filter((d) => d.isDirectory())) {
        let text: string;
        try { text = readFileSync(join(ev, suite.name, day.name, "results.jsonl"), "utf8"); } catch { continue; }
        for (const line of text.trim().split("\n")) {
          const r = JSON.parse(line);
          expect(v(r), `${suite.name}/${day.name}: ${JSON.stringify(v.errors)}`).toBe(true);
          n++;
        }
      }
    }
    expect(n).toBeGreaterThan(0);
  });
});
