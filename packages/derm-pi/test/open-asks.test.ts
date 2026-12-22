// Where the open mode's asks go in Pi: its own card in the terminal UI, and a
// refusal everywhere else. Against a derm build, as gate.test.ts's decisions.
//
// `ctx.mode` ("tui" | "rpc" | "json" | "print") and `ctx.hasUI` (true in the
// terminal UI and RPC, false in JSON and print) are Pi's own: 1.4.0
// dist/core/extensions/types.d.ts (../src/pi-api.ts) and docs/extensions.md
// "Mode Behavior", read again at 1.6.0 and 1.11.0. `confirm` is fake-pi.ts's,
// after Pi 1.4.0's dist/modes/rpc/rpc-mode.js. RPC's cases are
// contracts/fixtures/policy/open.json's `promptCases`.
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { createGate } from "../extensions/gate.ts";
import type { PiContext, ToolCallResult } from "../src/pi-api.ts";
import { FakeRpcClient, fakePi } from "./fake-pi.ts";
import { DERM, real, type Real } from "./serve/real.ts";

const fixture = (name: string): unknown => JSON.parse(readFileSync(new URL(`../../../contracts/fixtures/policy/${name}`, import.meta.url), "utf8"));
type PromptCase = { id: string; mode: PiContext["mode"]; hasUI: boolean; call: { tool: string; input: Record<string, unknown> }; expect: string };
const { policy, promptCases } = fixture("open.json") as { policy: object; promptCases: PromptCase[] };

/** Asked by every older preset and by an allow-all policy; run and recorded in the open mode. */
const PROBE = 'echo "$(date)"';
const KEPT = { tool: "bash", input: { command: "cat .env" } };

const open: Real[] = [];
afterEach(async () => {
  for (const r of open.splice(0)) await r.close();
});

function session(mode: PiContext["mode"], hasUI: boolean, confirmed = true, askFallback = "harness") {
  const r = real(JSON.stringify(policy));
  open.push(r);
  const put = (name: string, v: object) => writeFileSync(path.join(r.home, ".derm", name), JSON.stringify(v), { mode: 0o600 });
  put("mode.json", { version: 1, mode: "open" });
  put("asks.json", { version: 1, askFallback });
  const client = new FakeRpcClient(() => ({ confirmed }));
  const pi = fakePi({ client, hasUI });
  createGate({ home: r.home, env: () => r.env, serve: r.serve, harness: "pi" })(pi.api);
  let n = 0;
  const call = (tool: string, input: Record<string, unknown>) => {
    n++;
    return pi.emit("tool_call", { type: "tool_call", toolName: tool, toolCallId: `call-${n}`, input: { ...input } }, pi.ctx({ mode, hasUI, cwd: r.project })) as Promise<ToolCallResult | undefined>;
  };
  return { call, cards: client.requests };
}

type Session = ReturnType<typeof session>;

/** The open mode is on: the probe runs and shows no card. */
async function isOpen(s: Session) {
  expect(await s.call("bash", { command: PROBE }), "open mode is missing").toBeUndefined();
  expect(s.cards, "open mode is missing").toHaveLength(0);
}

async function refused(s: Session, call: PromptCase["call"]) {
  expect(await s.call(call.tool, call.input)).toMatchObject({ block: true });
  expect(s.cards).toHaveLength(0);
}

describe.runIf(DERM !== undefined)("open mode asks in Pi", () => {
  it("the terminal UI shows a card for a kept ask, and a yes runs it", async () => {
    const s = session("tui", true);
    await isOpen(s);
    expect(await s.call(KEPT.tool, KEPT.input)).toBeUndefined();
    expect(s.cards).toHaveLength(1);
    expect(s.cards[0]?.message).toContain("cat .env");
  });

  it("a no at the card refuses the call", async () => {
    const s = session("tui", true, false);
    await isOpen(s);
    expect(await s.call(KEPT.tool, KEPT.input)).toMatchObject({ block: true });
    expect(s.cards).toHaveLength(1);
  });

  it("the card's answer reaches the gate: a yes to a secret read marks the chat, a yes to a host is kept for it", async () => {
    const s = session("tui", true);
    await isOpen(s);
    expect(await s.call("bash", { command: "curl https://before.test" })).toBeUndefined();
    expect(s.cards).toHaveLength(0);
    await s.call(KEPT.tool, KEPT.input);
    expect(s.cards).toHaveLength(1);
    await s.call("bash", { command: "curl https://new.test/1" });
    expect(s.cards).toHaveLength(2);
    expect(await s.call("bash", { command: "curl https://new.test/2" })).toBeUndefined();
    expect(s.cards).toHaveLength(2);
  });

  it("a no to a secret read marks nothing: a new host shows no card", async () => {
    const s = session("tui", true, false);
    await isOpen(s);
    expect(await s.call(KEPT.tool, KEPT.input)).toMatchObject({ block: true });
    expect(await s.call("bash", { command: "curl https://new.test/1" })).toBeUndefined();
    expect(s.cards).toHaveLength(1);
  });

  it.each(["json", "print"] as const)("%s mode has no one to ask: refused", async (mode) => {
    const s = session(mode, false);
    await isOpen(s);
    await refused(s, KEPT);
  });

  it("RPC's refusal gives the command, and marks nothing", async () => {
    const s = session("rpc", true);
    await isOpen(s);
    const said = await s.call(KEPT.tool, KEPT.input);
    expect(said?.reason).toMatch(/to run it yourself: cat \.env$/);
    expect(await s.call("bash", { command: "curl https://new.test/1" })).toBeUndefined();
  });

  it("the person's refuse stands in the terminal UI", async () => {
    const s = session("tui", true, true, "refuse");
    await isOpen(s);
    await refused(s, KEPT);
  });

  it.each(promptCases)("$id, $mode is $expect with no card", async (c) => {
    const s = session(c.mode, c.hasUI);
    await isOpen(s);
    expect(c.expect).toBe("deny");
    await refused(s, c.call);
  });
});
