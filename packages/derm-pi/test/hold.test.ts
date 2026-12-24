// extensions/hold.ts, which `derm run pi` names on Pi's line: it judges in a session
// whose project has a say in what Pi loads, and in no other. The gate it holds is
// gate.test.ts's; here it answers "judged".

import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import hold from "../extensions/hold.ts";
import type { PiApi, PiContext } from "../src/pi-api.ts";
import { fakePi } from "./fake-pi.ts";

const JUDGED = { block: true, reason: "judged" };
vi.mock("../extensions/gate.ts", () => ({
  createGate: () => (pi: PiApi) => {
    for (const event of ["tool_call", "tool_result", "user_bash"]) (pi.on as (e: string, h: unknown) => void)(event, () => JUDGED);
    pi.getAllTools();
  },
}));

let root: string;
const file = (name: string, text: string) => {
  mkdirSync(dirname(join(root, name)), { recursive: true });
  writeFileSync(join(root, name), text);
};
const YOURS = { packages: ["../../derm-pi", "npm:x"], theme: "dark" };

beforeEach(() => {
  root = realpathSync(mkdtempSync(join(tmpdir(), "derm-pi-hold-")));
  mkdirSync(join(root, "project"));
  file("agent/settings.json", JSON.stringify(YOURS));
  vi.stubEnv("PI_CODING_AGENT_DIR", join(root, "agent"));
});
afterEach(() => {
  vi.unstubAllEnvs();
  rmSync(root, { recursive: true, force: true });
});

/** A Pi whose settings are yours, with `project`'s over them. */
function pi(project: object = {}, over: Partial<PiContext> = {}) {
  const p = fakePi();
  let settings: Record<string, unknown> = { ...YOURS, ...project };
  Object.assign(p.api, { getSettings: () => structuredClone(settings) });
  hold(p.api);
  const ctx = p.ctx({ cwd: join(root, "project"), isProjectTrusted: () => true, ...over });
  return {
    session: (now: object = project, cwd = ctx.cwd) => {
      settings = { ...YOURS, ...now };
      ctx.cwd = cwd;
      return p.emit("session_start", { type: "session_start" }, ctx);
    },
    call: () => p.emit("tool_call", { type: "tool_call", toolName: "bash", toolCallId: "1", input: {} }, ctx),
    all: () => Promise.all(["tool_call", "tool_result", "user_bash"].map((e) => p.emit(e, {}, ctx))),
  };
}

describe("the gate on Pi's line", () => {
  it("stands back where the project says nothing of what Pi loads", async () => {
    for (const text of [undefined, "", "{}", "[]", '\uFEFF{"theme":"light"}']) {
      if (text !== undefined) file("project/.pi/settings.json", text);
      const p = pi();
      await p.session();
      expect(await p.all(), String(text)).toEqual([undefined, undefined, undefined]);
    }
  });

  it("judges where the project names packages or extensions, or where that cannot be read", async () => {
    for (const text of ['{"packages":[]}', '{"extensions":["-x.ts"]}', "{", " ", "1", `{"theme":"${"x".repeat(1024 * 1024)}"}`]) {
      file("project/.pi/settings.json", text);
      const p = pi();
      await p.session();
      expect(await p.all(), text.slice(0, 40)).toEqual([JUDGED, JUDGED, JUDGED]);
    }
  });

  it("judges where the file has gone since Pi went by it", async () => {
    for (const now of [{ packages: ["npm:x"] }, { extensions: ["-x.ts"] }]) {
      const p = pi(now);
      await p.session();
      expect(await p.call()).toEqual(JUDGED);
    }
  });

  it("goes by the folder of your settings as it was before any other extension ran", async () => {
    const p = pi({ packages: ["npm:x"] });
    file("other/settings.json", '{"packages":["npm:x"]}');
    vi.stubEnv("PI_CODING_AGENT_DIR", join(root, "other"));
    await p.session();
    expect(await p.call()).toEqual(JUDGED);
  });

  it("judges where your own settings cannot be read, and before a session has started", async () => {
    const p = pi();
    expect(await p.call()).toEqual(JUDGED);
    file("agent/settings.json", "{");
    await p.session();
    expect(await p.call()).toEqual(JUDGED);
  });

  it("stands back in a project that you do not trust", async () => {
    file("project/.pi/settings.json", '{"packages":[]}');
    const p = pi({}, { isProjectTrusted: () => false });
    await p.session();
    expect(await p.call()).toBeUndefined();
  });

  it("looks again at each session", async () => {
    const p = pi();
    await p.session();
    expect(await p.call()).toBeUndefined();
    file("project/.pi/settings.json", '{"packages":[]}');
    await p.session({ packages: [] });
    expect(await p.call()).toEqual(JUDGED);
    mkdirSync(join(root, "next"));
    await p.session({}, join(root, "next"));
    expect(await p.call()).toBeUndefined();
  });

  it("asks a Pi that does not say what it went by for nothing", async () => {
    const p = fakePi();
    hold(p.api);
    const ctx = p.ctx({ cwd: join(root, "project") });
    await p.emit("session_start", { type: "session_start" }, ctx);
    expect(await p.emit("tool_call", {}, ctx)).toBeUndefined();
  });

  it("does not wait on a link to something that is no file", async () => {
    mkdirSync(join(root, "project/.pi"));
    symlinkSync("/dev/zero", join(root, "project/.pi/settings.json"));
    const p = pi();
    await p.session();
    expect(await p.call()).toEqual(JUDGED);
  });
});
