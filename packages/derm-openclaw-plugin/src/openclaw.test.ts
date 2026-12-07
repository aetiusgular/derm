import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { startFakeDaemon, type FakeDaemon } from "../../derm-claude-plugin/src/testing/fakeDaemon.ts";
import { given } from "../../derm-claude-plugin/src/testing/given.ts";
import entry from "../index.ts";
const REDACTED = "[redacted by derm]"; // the gate's mark (derm_core::redact)
import { DERM_PRIORITY, afterToolCall, beforeToolCall, defaultDeps, toolForGate, type Deps } from "./openclaw.ts";
import { GateServe } from "./serve/client.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
// Wave 5b (lane 5bC): the decision is `derm gate serve`'s, so these run
// against a derm build (DERM_BIN, else target/debug or target/release).
const ROOT = path.resolve(here, "../../..");
const DERM = process.env.DERM_TEST_NO_BUILD ? undefined : [process.env.DERM_BIN, path.join(ROOT, "target/debug/derm"), path.join(ROOT, "target/release/derm"), path.join(ROOT, "target/debug/derm.exe"), path.join(ROOT, "target/release/derm.exe")].find((p) => p !== undefined && existsSync(p));
const root = mkdtempSync(path.join(tmpdir(), "derm-openclaw-"));
const policyFile = path.join(root, "policy.json");
// The session's folder: the policy sits outside it (case 226).
const project = path.join(root, "project");
mkdirSync(project);
writeFileSync(
  policyFile,
  JSON.stringify({
    version: 1,
    askTimeoutSeconds: 1,
    servers: ["exa", "my-srv"],
    rules: [
      { tool: "bash", action: "allow" },
      { tool: "read", action: "allow" },
      { tool: "exa/*", action: "allow" },
      { tool: "my_srv/*", action: "ask" },
      { tool: "web_fetch", action: "deny" },
    ],
  }),
);
// The same policy in a home whose .derm/asks.json opts the host's own prompt
// in (C25).
const ownPolicy = path.join(root, ".derm", "policy.json");
mkdirSync(path.dirname(ownPolicy), { mode: 0o700 });
writeFileSync(ownPolicy, readFileSync(policyFile), { mode: 0o600 });
writeFileSync(path.join(path.dirname(ownPolicy), "asks.json"), JSON.stringify({ version: 1, askFallback: "harness" }), { mode: 0o600 });
const own = { DERM_TEST_HOME: "env", HOME: root, USERPROFILE: root, DERM_POLICY: ownPolicy };

/** The co-processes the tests start, ended before the folder is removed. */
const live: GateServe[] = [];
let daemon: FakeDaemon;
beforeAll(async () => {
  daemon = await startFakeDaemon();
});
// Each test is a chat of its own: taint a test's calls made stays with it
// (the fake answers `taint` as the daemon does since fix pass 6).
beforeEach(() => daemon.resetTaint());
afterAll(async () => {
  // Every co-process ends before its folder goes: on Windows a running
  // process holds its current folder (fix pass 7).
  await Promise.all(live.map((s) => s.closeAndWait()));
  await daemon.close();
  rmSync(root, { recursive: true, force: true });
});

// One co-process per environment, with derm by its absolute path (case 227).
function deps(extra: Record<string, string> = {}): Deps {
  const e = { DERM_POLICY: policyFile, ...daemon.env(), ...extra };
  const s = new GateServe({ agent: "openclaw", env: given(e), cwd: () => project, trusted: () => true, locate: () => ({ path: DERM as string }) });
  live.push(s);
  return { ...defaultDeps(e), serve: () => s };
}
const ctx = { sessionId: "ses-1", sessionKey: "agent:main" };

describe.runIf(DERM !== undefined)("before_tool_call (needs a derm build)", () => {
  it("an allow hands back the params derm checked, so they are the ones that run", async () => {
    const params = { command: "ls -la" };
    expect(await beforeToolCall({ toolName: "exec", params, toolCallId: "t1" }, ctx, deps())).toEqual({ params: { command: "ls -la" } });
  });

  it("a deny is a final block with derm's reason", async () => {
    expect(await beforeToolCall({ toolName: "web_fetch", params: { url: "https://x" } }, ctx, deps())).toEqual({ block: true, blockReason: "derm: rule web_fetch deny" });
    expect(await beforeToolCall({ toolName: "exec", params: { command: "git -c core.fsmonitor=x status" } }, ctx, deps())).toEqual({ block: true, blockReason: "derm: files that run later, reject list: core.fsmonitor" });
  });

  it("a shell exec is gated as bash and gets the shell-text check (case 82); Code Mode's exec keeps its name", async () => {
    expect(toolForGate({ toolName: "exec" })).toBe("bash");
    expect(toolForGate({ toolName: "exec", toolKind: "code_mode_exec" })).toBe("exec");
    daemon.setApprove("none");
    const r = await beforeToolCall({ toolName: "exec", params: { command: "cat $HOME/x" } }, ctx, deps(own));
    expect(r).toMatchObject({ requireApproval: { title: "derm: allow bash?" } });
    // Code Mode has no rule: derm asks.
    expect(await beforeToolCall({ toolName: "exec", toolKind: "code_mode_exec", params: { code: "1" } }, ctx, deps(own))).toMatchObject({ requireApproval: {} });
  });

  it("MCP names <server>__<tool> with - in the server split right", async () => {
    daemon.setApprove("none");
    expect(await beforeToolCall({ toolName: "my-srv__do-it", params: {} }, ctx, deps(own))).toMatchObject({ requireApproval: { title: "derm: allow my_srv/do_it?" } });
    expect(await beforeToolCall({ toolName: "exa__search", params: { q: "x" } }, ctx, deps())).toEqual({ params: { q: "x" } });
  });

  it("an ask: the derm approver's yes allows; no approver asks OpenClaw; a no blocks", async () => {
    daemon.setApprove("yes");
    expect(await beforeToolCall({ toolName: "my-srv__x", params: { a: 1 } }, ctx, deps())).toEqual({ params: { a: 1 } });
    daemon.setApprove("none");
    // OpenClaw's own approval only where the person's policy opts in (C25).
    expect(await beforeToolCall({ toolName: "my-srv__x", params: {} }, ctx, deps())).toMatchObject({ block: true, blockReason: expect.stringContaining("derm watch --approve") });
    expect(await beforeToolCall({ toolName: "my-srv__x", params: {} }, ctx, deps(own))).toMatchObject({ requireApproval: { severity: "warning", timeoutMs: 1000, allowedDecisions: ["allow-once", "deny"] } });
    daemon.setApprove("no");
    expect(await beforeToolCall({ toolName: "my-srv__x", params: {} }, ctx, deps())).toMatchObject({ block: true });
    daemon.setApprove("none");
    expect(daemon.approvals().at(-1)).toMatchObject({ harness: "openclaw", tool: "my_srv/x", chat: "ses-1" });
  });

  it("a secret in an MCP tool's input comes back redacted in the params", async () => {
    const r = await beforeToolCall({ toolName: "exa__search", params: { q: "x", api_key: "k3y" } }, ctx, deps());
    expect(r).toEqual({ params: { q: "x", api_key: REDACTED } });
  });

  it("OpenClaw's control files ask", async () => {
    daemon.setApprove("none");
    for (const command of ["cat /home/u/.openclaw/openclaw.json", "export OPENCLAW_CONFIG_PATH=/tmp/c.json", "echo x > openclaw.json"]) {
      expect(await beforeToolCall({ toolName: "exec", params: { command } }, ctx, deps(own)), command).toMatchObject({ requireApproval: { description: expect.stringContaining("control file") } });
    }
  });

  it("bad input and a broken policy load block", async () => {
    expect(await beforeToolCall({}, ctx, deps())).toMatchObject({ block: true });
    const broken = { ...deps(), serve: () => { throw new Error("boom"); } };
    expect(await beforeToolCall({ toolName: "read", params: {} }, ctx, broken)).toEqual({ block: true, blockReason: "derm: hook error: boom" });
  });

  it("records the decision under the tool call id", async () => {
    const n = daemon.events().length;
    await beforeToolCall({ toolName: "read", params: { path: "a" }, toolCallId: "t-42" }, ctx, deps());
    // The call id and 128 random bits the agent cannot know first (box test w2, BW2).
    expect(daemon.events().slice(n)[0]).toMatchObject({ id: expect.stringMatching(/^openclaw-t-42-decision-[0-9a-f]{32}$/), harness: "openclaw", kind: "approval", chatId: "ses-1" });
  });
});

describe.runIf(DERM !== undefined)("after_tool_call (needs a derm build)", () => {
  it("records the call with a hash and never throws", async () => {
    const n = daemon.events().length;
    await afterToolCall({ toolName: "exec", result: { stdout: "ok" }, toolCallId: "t-43" }, ctx, deps());
    expect(daemon.events().slice(n)[0]).toMatchObject({ id: "openclaw-t-43", kind: "tool.call" });
    await expect(afterToolCall(undefined as never, undefined, deps())).resolves.toBeUndefined();
  });
});

describe("plugin files", () => {
  it("the entry registers before_tool_call at the lowest priority with a budget above the ask cap, and after_tool_call", () => {
    const seen: { hook: string; opts?: Record<string, unknown> }[] = [];
    entry.register({ on: (hook, _h, opts) => void seen.push({ hook, ...(opts ? { opts } : {}) }) });
    expect(seen.map((s) => s.hook)).toEqual(["before_tool_call", "after_tool_call"]);
    expect(seen[0]?.opts).toEqual({ priority: DERM_PRIORITY, timeoutMs: 120_000 });
    expect(DERM_PRIORITY).toBeLessThan(-1000);
  });

  it("the manifest and package.json have OpenClaw's required fields", () => {
    const m = JSON.parse(readFileSync(path.join(here, "..", "openclaw.plugin.json"), "utf8"));
    expect(m.id).toBe("derm");
    expect(m.configSchema).toMatchObject({ type: "object" });
    const pkg = JSON.parse(readFileSync(path.join(here, "..", "package.json"), "utf8"));
    expect(pkg.openclaw.extensions).toEqual(["./index.ts"]);
  });

  it("the core copy is byte-identical to the canonical one", () => {
    const script = path.join(here, "..", "..", "derm-claude-plugin", "scripts", "sync-core.mjs");
    expect(() => execFileSync(process.execPath, [script, "--check"], { encoding: "utf8" })).not.toThrow();
  });
});

// Lane X's request 7 (integration w5, continue): the gate posts an
// `install.call` record for an install, beside its decision.
describe.runIf(DERM !== undefined)("install records (needs a derm build)", () => {
  it("posts install.call beside the decision, for OpenClaw's exec", async () => {
    const n = daemon.events().length;
    await beforeToolCall({ toolName: "exec", params: { command: "npm install left-pad@1.3.0" }, toolCallId: "t-inst" }, ctx, deps());
    const ev = daemon.events().slice(n);
    const recs = ev.filter((e) => e.kind === "install.call") as { detail: Record<string, unknown>; harness: string }[];
    expect(recs).toHaveLength(1);
    expect(recs[0]?.harness).toBe("openclaw");
    expect(recs[0]?.detail).toMatchObject({ manager: "npm", form: "add", packages: [{ name: "left-pad", version: "1.3.0", ecosystem: "npm" }], trust: "client" });
    const decision = (ev.find((e) => e.kind === "approval") as { detail: { decision: string } } | undefined)?.detail.decision;
    expect(recs[0]?.detail.decision).toBe(decision);
    expect(recs[0]?.detail.toolUseId).toBe("t-inst");
  });
});

// Case 228: no co-process, no call. Runs with or without a derm build.
describe("a co-process that is not running", () => {
  it("blocks every call and says why, and blocks after a crash", async () => {
    const none: Deps = { env: {}, serve: () => new GateServe({ agent: "openclaw", env: {}, cwd: () => project, trusted: () => true, locate: () => ({ problem: "no derm to run: DERM_BIN is not set" }) }) };
    expect(await beforeToolCall({ toolName: "read", params: {} }, ctx, none)).toMatchObject({ block: true, blockReason: expect.stringMatching(/^derm: the derm gate co-process is not running \(no derm to run/) });
    const dead: Deps = {
      env: {},
      serve: () => new GateServe({ agent: "openclaw", env: {}, cwd: () => project, trusted: () => true, locate: () => ({ path: process.execPath }), spawn: () => spawn(process.execPath, ["-e", "process.exit(3)"], { stdio: ["pipe", "pipe", "pipe"] }) }),
    };
    expect(await beforeToolCall({ toolName: "read", params: {} }, ctx, dead)).toMatchObject({ block: true });
  });
  it("after_tool_call never throws without one", async () => {
    const none: Deps = { env: {}, serve: () => { throw new Error("no co-process"); } };
    await expect(afterToolCall({ toolName: "exec", result: {} }, ctx, none)).resolves.toBeUndefined();
  });
  it("the client copy is byte-identical to derm-pi's canonical one", () => {
    expect(readFileSync(path.join(here, "serve", "client.ts"), "utf8")).toBe(readFileSync(path.join(ROOT, "packages", "derm-pi", "src", "serve", "client.ts"), "utf8"));
  });
});
