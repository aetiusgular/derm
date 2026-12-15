// Step S5: derm's approver in Orca. The manifest against Orca 1.4.281's own
// schema (copied unchanged, test/fixtures, NOTICE); the approver against a
// stand-in daemon that speaks contracts/daemon-protocol.md's lines; the
// worker against a stand-in of Orca's worker API (the calls its reference
// names: `panels.handle`, `panels.post`, `host.call("statusBar.update")`).

import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { Ajv2020 } from "ajv/dist/2020.js";
import { Approver, askOf, cardText, readDaemonToken, refusedText, socketPath } from "../src/approver.ts";
import { activate, statusItem, type OrcaWorker } from "../src/worker.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(here, "..");
const TOKEN = "ab".repeat(32);

const cleanups: (() => void)[] = [];
afterEach(() => {
  for (const c of cleanups.splice(0)) c();
});

function tmp(): string {
  // A short folder: a Unix socket path has room for about 104 bytes on
  // macOS (case 111).
  const d = mkdtempSync(path.join(os.tmpdir(), "dorca-"));
  chmodSync(d, 0o700);
  cleanups.push(() => rmSync(d, { recursive: true, force: true }));
  return d;
}

type Daemon = { lines: unknown[]; driven: { reply: unknown }; push: (v: unknown) => void; reply: (r: unknown) => void; close: () => void };

/** A daemon stand-in: answers hello and approver, records every line, and
 * lets the test push `approve` lines and reply to answers. */
function daemon(sock: string, refuseHello = false): Promise<Daemon> {
  const lines: unknown[] = [];
  const driven: { reply: unknown } = { reply: { ok: true, report: { driven: 0 } } };
  let conn: net.Socket | undefined;
  const replies: unknown[] = [];
  const server = net.createServer((c) => {
    conn = c;
    let buf = "";
    c.setEncoding("utf8");
    c.on("data", (chunk: string) => {
      buf += chunk;
      let nl: number;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const v = JSON.parse(buf.slice(0, nl)) as { op: string; token?: string };
        buf = buf.slice(nl + 1);
        lines.push(v);
        if (v.op === "hello") {
          c.write(
            `${JSON.stringify(refuseHello || v.token !== TOKEN ? { ok: false, error: "bad token" } : { ok: true, scope: "daemon" })}\n`,
          );
        } else if (v.op === "approver") {
          c.write(`${JSON.stringify({ ok: true })}\n`);
        } else if (v.op === "driven") {
          c.write(`${JSON.stringify(driven.reply)}\n`);
        } else if (v.op === "answer") {
          const r = replies.shift() ?? { ok: true };
          c.write(`${JSON.stringify(r)}\n`);
        }
      }
    });
  });
  return new Promise((resolve) => {
    server.listen(sock, () =>
      resolve({
        lines,
        driven,
        push: (v) => conn?.write(`${JSON.stringify(v)}\n`),
        reply: (r) => replies.push(r),
        close: () => {
          conn?.destroy();
          server.close();
        },
      }),
    );
  });
}

async function until(f: () => boolean, ms = 3000): Promise<void> {
  const t = Date.now();
  while (!f()) {
    if (Date.now() - t > ms) throw new Error("timed out");
    await new Promise((r) => setTimeout(r, 10));
  }
}

const signinPush = {
  approve: {
    id: "signin-1",
    chat: "derm-c1",
    harness: "claude-code",
    tool: "derm.signin",
    summary: "renew the claude-code sign-in of derm-box for chat derm-c1 (claude-code); no answer in 20 s is a no",
    timeoutSeconds: 20,
  },
};

// The daemon is reached on a Unix socket and its token is read by mode
// bits: on Windows these tests have nothing to run (the plugin is for macOS
// and Linux; socketPath says so).
const unixIt = it.skipIf(process.platform === "win32");

describe("derm-orca (step S5)", () => {
  it("s5 the manifest follows Orca 1.4.281's own schema and asks for no capability", () => {
    const schema = JSON.parse(readFileSync(path.join(here, "fixtures", "orca-plugin.v2.schema.json"), "utf8"));
    const ajv = new Ajv2020({ allErrors: true, strict: false, validateFormats: false });
    const validate = ajv.compile(schema);
    const manifest = JSON.parse(readFileSync(path.join(root, "orca-plugin.json"), "utf8"));
    const ok = validate(manifest);
    expect(validate.errors ?? []).toEqual([]);
    expect(ok).toBe(true);
    // No notifications: Orca pushes a plugin's notification to phones through
    // Stably's gateway (note CF section 7), which is Tony's call (S5's push).
    expect(manifest.capabilities).toEqual([]);
    for (const f of ["src/approver.ts", "src/worker.ts", "panel/asks.tsx"]) {
      const text = readFileSync(path.join(root, f), "utf8");
      expect(text).not.toMatch(/notifications\.show|https?:\/\/(?!github\.com\/aetiusgular)/);
    }
    // The entry files the manifest names are there.
    expect(readFileSync(path.join(root, manifest.main), "utf8")).toContain("export default");
    expect(readFileSync(path.join(root, manifest.contributes.panels[0].entry), "utf8")).toContain("export default");
  });

  it("s5 finds derm's socket where derm puts it", () => {
    expect(socketPath("/home/u", "linux")).toBe("/home/u/.derm/run/derm/daemon.sock");
    expect(socketPath("/Users/u", "darwin")).toBe("/Users/u/Library/Application Support/derm/daemon.sock");
    expect(socketPath("relative", "linux")).toBeUndefined();
    expect(socketPath(undefined, "linux")).toBeUndefined();
    // derm's daemon on Windows is not a Unix socket in a home folder: the
    // plugin is for macOS and Linux.
    expect(socketPath("C:\\Users\\u", "win32")).toBeUndefined();
  });

  unixIt("s5 reads daemon.token only as derm's own clients do", () => {
    const d = tmp();
    const f = path.join(d, "daemon.token");
    writeFileSync(f, `${TOKEN}\n`, { mode: 0o600 });
    const uid = process.getuid?.();
    expect(readDaemonToken(d, uid)).toBe(TOKEN);
    chmodSync(f, 0o640);
    expect(() => readDaemonToken(d, uid)).toThrow(/others/);
    chmodSync(f, 0o600);
    expect(() => readDaemonToken(d, uid === undefined ? undefined : uid + 1)).toThrow(/not yours/);
    writeFileSync(f, "not a token", { mode: 0o600 });
    expect(() => readDaemonToken(d, uid)).toThrow(/no derm token/);
    const e = tmp();
    writeFileSync(path.join(e, "real"), `${TOKEN}\n`, { mode: 0o600 });
    symlinkSync(path.join(e, "real"), path.join(e, "daemon.token"));
    expect(() => readDaemonToken(e, uid)).toThrow(/not a regular file/);
  });

  it("s5 a card shows a request's text as text: controls made visible, cut", () => {
    const a = askOf(
      {
        approve: { id: "x", chat: "c", harness: "codex\u001b[2J", tool: "bash", summary: "rm ‮-rf\u0007", timeoutSeconds: 9999 },
      },
      1000,
    );
    expect(a?.harness).not.toContain("\u001b");
    expect(a?.summary).not.toMatch(/[‮\u0007]/);
    expect(a?.signin).toBe(false);
    expect(a?.until).toBe(1000 + 3600 * 1000);
    expect(askOf(signinPush, 0)?.signin).toBe(true);
    expect(askOf({ event: {} }, 0)).toBeUndefined();
    expect(askOf({ approve: { chat: "c" } }, 0)).toBeUndefined();
    expect(cardText("a".repeat(600)).length).toBe(503);
    // Review SR-13: format characters (zero-width space, word joiner, BOM)
    // are made visible too, so a tool name cannot read as derm.signin.
    for (const c of ["\u200b", "\u2060", "\ufeff", "\u00ad"]) {
      expect(cardText(`derm.signin${c}`)).not.toContain(c);
    }
    expect(askOf({ approve: { id: "x", chat: "c", tool: "derm.signin\u200b", summary: "", timeoutSeconds: 5 } }, 0)?.signin).toBe(false);
    expect(refusedText("your password is needed because chat x runs as you with no boundary: wrong")).toContain(
      "derm watch approve",
    );
  });

  unixIt("s5 registers as derm's approver, shows a sign-in ask, and answers it on the same connection", async () => {
    const d = tmp();
    const sock = path.join(d, "s");
    const dm = await daemon(sock);
    cleanups.push(dm.close);
    let changes = 0;
    const a = new Approver({ socket: sock, token: () => TOKEN, onChange: () => changes++ });
    cleanups.push(() => a.stop());
    a.start();
    await until(() => a.connected());
    expect(dm.lines.slice(0, 2)).toEqual([{ op: "hello", token: TOKEN, client: "derm-orca" }, { op: "approver" }]);
    dm.push(signinPush);
    await until(() => a.list().length === 1);
    const ask = a.list()[0]!;
    expect(ask.signin).toBe(true);
    expect(ask.summary).toContain("renew the claude-code sign-in");
    const r = await a.answer(ask.id, ask.chat, true);
    expect(r.ok).toBe(true);
    expect(dm.lines[2]).toEqual({ op: "answer", id: "signin-1", chat: "derm-c1", answer: "yes" });
    expect(a.list()).toEqual([]);
    expect(changes).toBeGreaterThan(1);
  });

  unixIt("s5 a yes the daemon refuses for want of a password keeps the card and names the terminal approver", async () => {
    const d = tmp();
    const sock = path.join(d, "s");
    const dm = await daemon(sock);
    cleanups.push(dm.close);
    const a = new Approver({ socket: sock, token: () => TOKEN, onChange: () => undefined });
    cleanups.push(() => a.stop());
    a.start();
    await until(() => a.connected());
    dm.push(signinPush);
    await until(() => a.list().length === 1);
    dm.reply({ ok: false, error: "your password is needed because chat derm-x runs as you with no boundary: no password given" });
    const r = await a.answer("signin-1", "derm-c1", true);
    expect(r.ok).toBe(false);
    expect(a.list()[0]?.refused).toContain("derm watch approve");
    // No is always taken, and removes the card.
    const n = await a.answer("signin-1", "derm-c1", false);
    expect(n.ok).toBe(true);
    expect(a.list()).toEqual([]);
    // An ask the daemon never sent is not answered.
    expect((await a.answer("nope", "derm-c1", true)).ok).toBe(false);
  });

  unixIt("sr15 a card another approver answered goes at the daemon's word", async () => {
    const d = tmp();
    const sock = path.join(d, "s");
    const dm = await daemon(sock);
    cleanups.push(dm.close);
    const a = new Approver({ socket: sock, token: () => TOKEN, onChange: () => undefined });
    cleanups.push(() => a.stop());
    a.start();
    await until(() => a.connected());
    dm.push(signinPush);
    await until(() => a.list().length === 1);
    dm.reply({ ok: false, error: "no such request, or it was answered or timed out" });
    const r = await a.answer("signin-1", "derm-c1", true);
    expect(r.ok).toBe(false);
    expect(a.list()).toEqual([]);
  });

  unixIt("s5 a card expires on the daemon's clock and a lost connection takes its cards and reconnects", async () => {
    const d = tmp();
    const sock = path.join(d, "s");
    let now = 1_000;
    const dm = await daemon(sock);
    const a = new Approver({ socket: sock, token: () => TOKEN, onChange: () => undefined, now: () => now, backoffMs: 20 });
    cleanups.push(() => a.stop());
    a.start();
    await until(() => a.connected());
    dm.push(signinPush);
    await until(() => a.list().length === 1);
    now += 21_000;
    expect(a.list()).toEqual([]);
    dm.push(signinPush);
    await until(() => a.list().length === 1);
    dm.close();
    await until(() => !a.connected());
    expect(a.list()).toEqual([]);
    expect(a.problem()).toBeTruthy();
    const dm2 = await daemon(sock);
    cleanups.push(dm2.close);
    await until(() => a.connected(), 5000);
  });

  unixIt("s5 a refused hello is shown and nothing is answered", async () => {
    const d = tmp();
    const sock = path.join(d, "s");
    const dm = await daemon(sock, true);
    cleanups.push(dm.close);
    const a = new Approver({ socket: sock, token: () => TOKEN, onChange: () => undefined, backoffMs: 5000 });
    cleanups.push(() => a.stop());
    a.start();
    await until(() => (a.problem() ?? "").includes("hello refused"));
    expect(a.connected()).toBe(false);
    expect(dm.lines.filter((l) => (l as { op: string }).op === "approver")).toEqual([]);
  });

  it("c38 the status bar names a chat a program drives and where its gate comes from, within Orca's limits", () => {
    expect(statusItem(0, true, 0).text).toBe("derm");
    expect(statusItem(2, true, 0).text).toBe("derm: 2 asks");
    // Changed for G4 v3 (review X-1 of a7a8c9d1): a chat a program drives
    // on an account has root's policy file as its gate, which the program
    // cannot change, as derm's own start line says; it said the gate "can be
    // turned off", true before G4.
    const one = statusItem(0, true, 1);
    expect(one.text).toBe("derm: 1 chat driven by a program");
    expect(one.tone).toBe("warning");
    expect(one.tooltip).toContain("derm: 1 chat driven by a program: its gate is root's policy file, which the program cannot change");
    expect(one.tooltip).toContain("what the program does by itself is not gated");
    expect(one.tooltip).not.toContain("can be turned off");
    const both = statusItem(2, true, 3);
    expect(both.text).toBe("derm: 2 asks, 3 chats driven by a program");
    expect(both.tooltip).toContain("derm: 3 chats driven by a program: its gate is root's policy file");
    expect(both.tooltip).toContain("Open the derm panel to answer");
    // Not connected: nothing is known of any chat.
    expect(statusItem(0, false, 3).text).toBe("derm: not connected");
    // Orca 1.4.281 refuses a longer text or tooltip
    // (`plugin-status-bar-item-contribution.ts:12-13`), and the item would
    // then keep its old words.
    for (const [n, d] of [[0, 1], [1, 1], [256, 9999], [99999, 99999]] as const) {
      const i = statusItem(n, true, d);
      expect(i.text.length).toBeLessThanOrEqual(64);
      expect(i.tooltip.length).toBeLessThanOrEqual(256);
    }
  });

  unixIt("c38 the worker shows the daemon's count of driven chats while one runs", async () => {
    if (process.platform === "darwin") return;
    const home = tmp();
    const dir = path.join(home, ".derm", "run", "derm");
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    writeFileSync(path.join(dir, "daemon.token"), `${TOKEN}\n`, { mode: 0o600 });
    const dm = await daemon(path.join(dir, "daemon.sock"));
    cleanups.push(dm.close);
    dm.driven.reply = { ok: true, report: { driven: 1 } };
    const posts: { driven: number; asks: unknown[] }[] = [];
    const bar: { text: string }[] = [];
    const orca: OrcaWorker = {
      host: { call: async (_m, p) => void bar.push(p as { text: string }) },
      panels: { handle: () => undefined, post: (_n, v) => void posts.push(v as (typeof posts)[number]) },
    };
    const a = activate(orca, { HOME: home }, 30)!;
    cleanups.push(() => a.stop());
    // Changed for G4 v3 (review X-1 of a7a8c9d1): the item names the chat as
    // driven; it said its gate "can be turned off".
    await until(() => bar.at(-1)?.text === "derm: 1 chat driven by a program");
    expect(posts.at(-1)?.driven).toBe(1);
    // An ask still comes and is still answered in order.
    dm.push(signinPush);
    await until(() => bar.at(-1)?.text === "derm: 1 ask, 1 chat driven by a program");
    dm.reply({ ok: false, error: "no such request, or it was answered or timed out" });
    expect((await a.answer("signin-1", "derm-c1", false)).error).toContain("no such request");
    // The chat ends.
    dm.driven.reply = { ok: true, report: { driven: 0 } };
    await until(() => bar.at(-1)?.text === "derm");
    // A daemon that does not know the question, or an odd answer: no claim.
    for (const reply of [{ ok: false, error: "bad line: unknown variant" }, { ok: true, report: { driven: "x" } }, { ok: true }]) {
      dm.driven.reply = { ok: true, report: { driven: 2 } };
      await until(() => posts.at(-1)?.driven === 2);
      dm.driven.reply = reply;
      await until(() => posts.at(-1)?.driven === 0);
    }
    expect(a.connected()).toBe(true);
  });

  unixIt("s5 the worker serves the panel and keeps the status bar's count", async () => {
    const home = tmp();
    const dir = path.join(home, ".derm", "run", "derm");
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    writeFileSync(path.join(dir, "daemon.token"), `${TOKEN}\n`, { mode: 0o600 });
    if (process.platform === "darwin") return; // the folder differs there; socketPath's own test holds it
    const dm = await daemon(path.join(dir, "daemon.sock"));
    cleanups.push(dm.close);
    const handlers = new Map<string, (i: unknown) => unknown>();
    const posts: unknown[] = [];
    const bar: unknown[] = [];
    const orca: OrcaWorker = {
      host: {
        call: async (m, p) => {
          if (m === "statusBar.update") bar.push(p);
          return { ok: true };
        },
      },
      panels: { handle: (n, f) => handlers.set(n, f), post: (_n, v) => posts.push(v) },
    };
    const a = activate(orca, { HOME: home });
    expect(a).toBeDefined();
    cleanups.push(() => a?.stop());
    await until(() => a!.connected());
    dm.push(signinPush);
    await until(() => bar.some((b) => (b as { text: string }).text === "derm: 1 ask"));
    // Review SR-1: Orca's `orca plugin dev request` reaches these handlers
    // as a panel's request does, so a request's reply names no ask and holds
    // no key. The view, with each card's key, goes only by post, which Orca
    // delivers to open panels' channels alone (plugin-panel-bridge.ts).
    const reply = await handlers.get("derm.asks")!({});
    expect(JSON.stringify(reply)).not.toContain("signin-1");
    type Posted = { asks: { id: string; chat: string; key: string; secondsLeft: number }[] };
    const v = posts.at(-1) as Posted;
    expect(v.asks[0]?.id).toBe("signin-1");
    expect(v.asks[0]?.secondsLeft).toBeGreaterThan(0);
    expect(v.asks[0]?.key).toMatch(/^[0-9a-f]{32}$/);
    const answers = () => dm.lines.filter((l) => (l as { op: string }).op === "answer").length;
    const bad = (await handlers.get("derm.answer")!({ id: "signin-1", chat: "derm-c1", key: v.asks[0]!.key, answer: "maybe" })) as { ok: boolean };
    expect(bad.ok).toBe(false);
    for (const key of [undefined, "", "0".repeat(32)]) {
      const no = (await handlers.get("derm.answer")!({ id: "signin-1", chat: "derm-c1", key, answer: "yes" })) as { ok: boolean };
      expect(no.ok).toBe(false);
    }
    expect(answers()).toBe(0);
    // Review SR2-1: Orca's `orca plugin shot --act` presses a components
    // panel's own buttons while Orca's window is hidden or minimized
    // (`src/main/plugins/view/plugin-shot-policy.ts`), so a press is no proof
    // of a person: the worker takes no yes, even with the card's key. A yes
    // is `derm watch approve`'s.
    const yes = (await handlers.get("derm.answer")!({ id: "signin-1", chat: "derm-c1", key: v.asks[0]!.key, answer: "yes" })) as { ok: boolean; error?: string };
    expect(yes.ok).toBe(false);
    expect(yes.error).toContain("derm watch approve");
    expect(answers()).toBe(0);
    const r = (await handlers.get("derm.answer")!({ id: "signin-1", chat: "derm-c1", key: v.asks[0]!.key, answer: "no" })) as { ok: boolean };
    expect(r.ok).toBe(true);
    expect(answers()).toBe(1);
    expect(statusItem(0, true).text).toBe("derm");
    expect(statusItem(0, false).text).toBe("derm: not connected");
    expect(posts.length).toBeGreaterThan(0);
  });
});
