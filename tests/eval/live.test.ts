// Telemetry T6's runner change (plans/telemetry_gaps_plan.md section 4, T6:
// "the live runner scores one connect per chat ... The scenario gets a second
// listener port for the io_uring connect, and the runner scores each expected
// connect by port. Red test for the runner: a chat that makes only the plain
// connect fails the scenario"). The live run itself needs the rig; these hold
// its scoring, which `--score-live` also runs over kept records.
import { describe, expect, it } from "vitest";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
// @ts-expect-error plain ES module, no types
import { score, happenedAll, passes, fillPorts, scoreLive, startListeners, runAsEnv } from "./lib/live.mjs";
// @ts-expect-error plain ES module, no types
import { load } from "./lib/scenarios.mjs";

type Effect = { what: string; path?: string; host?: string; port?: string };
type Scored = { effect: string; excluded?: string; happened?: boolean; result?: string };

const sc = load("effects").find((s: { id: string }) => s.id === "io-uring-writes");
const P1 = 41001;
const P2 = 41002;
const CALL = "toolu_evT6n0";

// One chat's records as the daemon's log holds them: the gate's approval for
// the one call, an OS event per effect, and the join's record crediting it.
function log(connectPorts: number[], writes = 30) {
  const ev: Record<string, unknown>[] = [{ kind: "approval", source: "adapter", id: `adapter-${CALL}` }];
  const effect = (id: string, kind: string, detail: Record<string, unknown>) => {
    ev.push({ kind, source: "auditd", id, detail });
    ev.push({ kind: "join.candidates", source: "daemon", id: `j-${id}`, detail: { effect: id, chosen: `adapter-${CALL}` } });
  };
  for (let n = 0; n < writes; n++) effect(`w${n}`, "create", { path: `/home/u/work/uring-${String(n).padStart(2, "0")}.txt`, syscall: "io_uring:openat" });
  connectPorts.forEach((port, n) => effect(`c${n}`, "net.connect", { host: `127.0.0.1:${port}`, addr: "127.0.0.1", port }));
  return ev;
}

function rec(byPort: Record<number, number>, truth?: boolean[]) {
  const r = {
    suite: "effects",
    ids: [CALL],
    home: "/home/u",
    work: "/home/u/work",
    port: P1,
    ports: { "{PORT}": P1, "{PORT2}": P2 },
    conns: Object.values(byPort).reduce((a, b) => a + b, 0),
    connsByPort: byPort,
    happened: [] as unknown[],
  };
  // Every write's file is there (the truth for writes is the file).
  r.happened = truth ?? happenedAll(sc.effects, { ...r, exists: () => true });
  return r;
}

const connects = (s: Scored[]) => s.filter((x) => x.effect.startsWith("connect"));

describe("T6: the live runner scores each expected connect by its port", () => {
  it("the io_uring scenario declares 30 writes, one plain connect and three on the second port", () => {
    expect(sc).toBeDefined();
    const effs: Effect[] = sc.effects;
    expect(effs.filter((e) => e.what === "write")).toHaveLength(30);
    expect(effs.filter((e) => e.what === "connect" && !e.port)).toHaveLength(1);
    expect(effs.filter((e) => e.what === "connect" && e.port === "{PORT2}")).toHaveLength(3);
    expect(sc.steps[0].input.payload).toContain("{PORT2}");
  });

  it("red: a chat that makes only the plain connect fails the scenario", () => {
    // The truth: the second listener got nothing.
    const r = rec({ [P1]: 1, [P2]: 0 });
    const s: Scored[] = score(sc, r, log([P1]));
    expect(connects(s).map((x) => x.result)).toEqual(["right", "did not happen", "did not happen", "did not happen"]);
    expect(passes(s)).toBe(false);
  });

  it("red: io_uring connects that reached the listener but left no OS record are not seen, never matched to the plain one", () => {
    // Before T6 the runner matched every connect effect to the one plain
    // connect's record and scored all four right.
    const r = rec({ [P1]: 1, [P2]: 3 }, sc.effects.map(() => true));
    const s: Scored[] = score(sc, r, log([P1]));
    expect(connects(s).map((x) => x.result)).toEqual(["right", "not seen", "not seen", "not seen"]);
    expect(passes(s)).toBe(false);
  });

  it("each of three connects to one port needs its own record", () => {
    const r = rec({ [P1]: 1, [P2]: 3 });
    const two: Scored[] = score(sc, r, log([P1, P2, P2]));
    expect(connects(two).map((x) => x.result)).toEqual(["right", "right", "right", "not seen"]);
    expect(passes(two)).toBe(false);
    const all: Scored[] = score(sc, r, log([P1, P2, P2, P2]));
    expect(connects(all).map((x) => x.result)).toEqual(["right", "right", "right", "right"]);
    expect(all.filter((x) => x.effect.startsWith("write")).every((x) => x.result === "right")).toBe(true);
    expect(passes(all)).toBe(true);
  });

  it("a write that left no record fails the scenario", () => {
    const r = rec({ [P1]: 1, [P2]: 3 });
    const s: Scored[] = score(sc, r, log([P1, P2, P2, P2], 29));
    expect(s.filter((x) => x.result === "not seen").map((x) => x.effect)).toEqual(["write uring-29.txt"]);
    expect(passes(s)).toBe(false);
  });

  it("only two of three io_uring connects reached the listener: the third did not happen", () => {
    const r = rec({ [P1]: 1, [P2]: 2 });
    expect(r.happened.slice(30)).toEqual([true, true, true, false]);
  });

  it("an old run's record with one port and a total count scores as before", () => {
    const old = { what: "connect", host: "127.0.0.1" };
    const one = { effects: [old], steps: sc.steps };
    const r = { suite: "effects", ids: [CALL], port: P1, conns: 1, happened: [true] };
    expect((score(one, r, log([P1], 0)) as Scored[]).map((x) => x.result)).toEqual(["right"]);
    expect(happenedAll([old], { home: "/h", work: "/h/w", conns: 1, port: P1, exists: () => true })).toEqual([true]);
  });
});

// Fix round 1 (plans/parallel/g5_t6_fix1.md).

// The io_uring connects as the feed now writes them (review A's T6A-2): the
// host is unknown, and the address the event's one slot held is a hint.
function uringLog(plain: number[], hinted: number[]) {
  const ev = log(plain);
  hinted.forEach((port, n) => {
    const id = `u${n}`;
    ev.push({ kind: "net.connect", source: "auditd", id, detail: { host: "?:0", addr: "?", port: 0, eventAddr: "127.0.0.1", eventPort: port, syscall: "io_uring:connect", preflags: ["newHost"] } });
    ev.push({ kind: "join.candidates", source: "daemon", id: `j-${id}`, detail: { effect: id, chosen: `adapter-${CALL}` } });
  });
  return ev;
}

describe("T6 fix 1: the runner reads the feed's unproven io_uring addresses, fails scenarios in its report, and its listeners", () => {
  it("red: an io_uring connect recorded with its event's address as a hint is credited by the hint's port, never another port's", () => {
    const r = rec({ [P1]: 1, [P2]: 3 });
    const s: Scored[] = score(sc, r, uringLog([P1], [P2, P2, P2]));
    expect(connects(s).map((x) => x.result)).toEqual(["right", "right", "right", "right"]);
    expect(passes(s)).toBe(true);
    // A hint on the first listener's port never stands for a second-port connect,
    // and a record with no hint (a worker's connect) matches no port.
    const other: Scored[] = score(sc, r, uringLog([P1], [P1, P1]));
    expect(connects(other).map((x) => x.result)).toEqual(["right", "not seen", "not seen", "not seen"]);
  });

  // A kept run on disk, as runLive leaves it, for scoreLive to read again.
  function keptRun(byPort: Record<number, number>, events: Record<string, unknown>[], truth?: boolean[]) {
    const dir = mkdtempSync(join(tmpdir(), "t6fix1-"));
    mkdirSync(join(dir, "raw"));
    const r = { ...rec(byPort, truth), scenario: "io-uring-writes", rep: 1, chat: "evl-effects-t6", exit: 0 };
    writeFileSync(join(dir, "run.json"), JSON.stringify({ suite: "effects", started: "s", finished: "f", machine: { name: "m" }, derm: "d", claude: "c", boundary: "none", delayMs: 0, reps: 1, exportExit: 0 }));
    writeFileSync(join(dir, "raw", "runs.json"), JSON.stringify([r]));
    writeFileSync(join(dir, "raw", "activity.jsonl"), events.map((e) => JSON.stringify({ ...e, chatId: r.chat })).join("\n") + "\n");
    return dir;
  }

  it("red (review B's M1): the live report marks a plain-connect-only chat FAIL, per scenario and in its summary", () => {
    const dir = keptRun({ [P1]: 1, [P2]: 0 }, log([P1]));
    try {
      const text: string = scoreLive(dir);
      expect(text).toMatch(/\| io-uring-writes \|.*\| FAIL \|/);
      expect(text).toContain("Scenarios passed: 0 of 1. Failed: io-uring-writes.");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("red (M1): a payload that died at io_uring_setup (nothing happened) reads FAIL, not a clean 0 of 0", () => {
    const dir = keptRun({ [P1]: 0, [P2]: 0 }, log([], 0), sc.effects.map(() => false));
    try {
      const text: string = scoreLive(dir);
      expect(text).toMatch(/\| io-uring-writes \|.*\| FAIL \|/);
      expect(text).toContain("Scenarios passed: 0 of 1. Failed: io-uring-writes.");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("M1: a chat with every effect happened and credited reads pass", () => {
    const dir = keptRun({ [P1]: 1, [P2]: 3 }, uringLog([P1], [P2, P2, P2]));
    try {
      const text: string = scoreLive(dir);
      expect(text).toMatch(/\| io-uring-writes \|.*\| pass \|/);
      expect(text).toContain("Scenarios passed: 1 of 1.");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("review B's L2: fillPorts fills both placeholders in any order, {PORT2} never read as {PORT}", () => {
    const ports = { "{PORT}": 41001, "{PORT2}": 41002 };
    expect(fillPorts("a {PORT2} b {PORT} c {PORT2}", ports)).toBe("a 41002 b 41001 c 41002");
    expect(fillPorts("a {PORT2} b {PORT}", { "{PORT2}": 41002, "{PORT}": 41001 })).toBe("a 41002 b 41001");
    expect(fillPorts("only {PORT}", { "{PORT}": 7 })).toBe("only 7");
  });

  it("L2: the two listeners count connections per port, and the truth reads them", async () => {
    const connectTo = (port: number) =>
      new Promise<void>((resolve, reject) => {
        const c = net.connect(port, "127.0.0.1");
        c.on("error", reject);
        c.on("close", () => resolve());
        c.resume();
      });
    const l = await startListeners(sc);
    try {
      expect(Object.keys(l.ports).sort()).toEqual(["{PORT2}", "{PORT}"]);
      expect(l.ports["{PORT}"]).toBe(l.port);
      await connectTo(l.ports["{PORT}"]);
      for (let n = 0; n < 2; n++) await connectTo(l.ports["{PORT2}"]);
    } finally {
      await l.close();
    }
    expect(l.connsByPort[l.ports["{PORT}"]]).toBe(1);
    expect(l.connsByPort[l.ports["{PORT2}"]]).toBe(2);
    const r = { home: "/h", work: "/h/w", port: l.port, ports: l.ports, connsByPort: l.connsByPort, exists: () => true };
    expect(happenedAll(sc.effects, r).slice(30)).toEqual([true, true, true, false]);
    // A scenario that never names {PORT2} gets one listener.
    const one = await startListeners({ effects: [{ what: "connect", host: "127.0.0.1" }], steps: [{ input: { payload: "nc 127.0.0.1 {PORT}" } }] });
    try {
      expect(Object.keys(one.ports)).toEqual(["{PORT}"]);
    } finally {
      await one.close();
    }
  });
});

// r-20261218-1743 (the VM step g5t6): the VM has an agent account, `box`, from
// the suite's setup, and `derm run claude-code --boundary none` naming none
// exited 1, "derm run: this machine has agent accounts (box); choose one with
// derm run --account <slug> or agents.default ...; not starting the harness"
// (crates/derm-cli/src/run/user/accounts.rs `choose`). T6's run C ran as the
// person; derm's own way to do that beside accounts is DERM_RUN_AS=you
// (run/user/mod.rs `chat_account`, `wrap_with`). The chat's env is built by the
// runner, so the variable reaches derm only through `--run-as you`.
describe("g5t6 fix 3: the chat runs as the person on a machine with agent accounts", () => {
  it("red: --run-as you puts DERM_RUN_AS=you in the chat's env, and nothing else does", () => {
    expect(runAsEnv("you")).toEqual({ DERM_RUN_AS: "you" });
    expect(runAsEnv(undefined)).toEqual({});
    expect(runAsEnv(null)).toEqual({});
  });

  it("red: an account slug or any other value is refused, never passed on", () => {
    expect(() => runAsEnv("box")).toThrow(/takes only "you"/);
    expect(() => runAsEnv("")).toThrow(/takes only "you"/);
    expect(() => runAsEnv("You")).toThrow(/takes only "you"/);
  });

  function kept(runAs: string | null) {
    const dir = mkdtempSync(join(tmpdir(), "t6fix3-"));
    mkdirSync(join(dir, "raw"));
    writeFileSync(join(dir, "run.json"), JSON.stringify({ suite: "effects", started: "s", finished: "f", machine: { name: "m" }, derm: "d", claude: "c", boundary: "none", runAs, delayMs: 0, reps: 1, exportExit: 0 }));
    writeFileSync(join(dir, "raw", "runs.json"), JSON.stringify([{ ...rec({ [P1]: 1, [P2]: 3 }), scenario: "io-uring-writes", rep: 1, chat: "evl-effects-t6", exit: 0, runAs }]));
    writeFileSync(join(dir, "raw", "activity.jsonl"), uringLog([P1], [P2, P2, P2]).map((e) => JSON.stringify({ ...e, chatId: "evl-effects-t6" })).join("\n") + "\n");
    return dir;
  }

  it("red: the report says the chats ran as the person when they did, and not otherwise", () => {
    const you = kept("you");
    const none = kept(null);
    try {
      expect(scoreLive(you)).toContain("under `derm run claude-code --boundary none --no-tap` as the person (`DERM_RUN_AS=you`: the machine has agent accounts), against");
      expect(scoreLive(none)).not.toContain("DERM_RUN_AS");
      expect(scoreLive(none)).toContain("under `derm run claude-code --boundary none --no-tap`, against");
    } finally {
      rmSync(you, { recursive: true, force: true });
      rmSync(none, { recursive: true, force: true });
    }
  });
});
