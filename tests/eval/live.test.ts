// Telemetry T6's runner change (plans/telemetry_gaps_plan.md section 4, T6:
// "the live runner scores one connect per chat ... The scenario gets a second
// listener port for the io_uring connect, and the runner scores each expected
// connect by port. Red test for the runner: a chat that makes only the plain
// connect fails the scenario"). The live run itself needs the rig; these hold
// its scoring, which `--score-live` also runs over kept records.
import { describe, expect, it } from "vitest";
// @ts-expect-error plain ES module, no types
import { score, happenedAll, passes } from "./lib/live.mjs";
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
