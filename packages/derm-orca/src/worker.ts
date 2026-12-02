// The plugin's worker (Orca 1.4.281 runs a manifest's `main` in its own Node
// process, `src/main/plugins/workers/parent-process/plugin-host-process.ts`,
// with HOME and XDG_RUNTIME_DIR kept, `plugin-worker-env.ts`; a `.ts` main
// and its relative imports are transpiled by Orca, `plugin-worker-source-
// hooks.ts`). A plugin with `main` and a status bar item has its worker
// started when it is enabled and kept running while it stays enabled
// (Orca's `statusBar.update` reference), so derm's approver is there before
// any panel opens.
//
// The panel asks `derm.asks`, which posts the open asks to the open panels
// as `derm.changed` and answers with no ask in its reply, and `derm.answer`
// to answer one with the card's key; the worker also posts `derm.changed`
// when the asks change, and keeps the status bar item's count.
//
// Review SR-1: Orca 1.4.281's `orca plugin dev request` calls a development
// plugin's handlers through the same bridge a panel uses, with any panel id
// (`src/main/plugins/development/plugin-dev-panel-request.ts:46-100`), so a
// handler cannot tell a panel from a command line. A worker's post goes only
// to panels whose renderer opened a channel (`plugin-panel-bridge.ts:82-90,
// 191-211`), so a card's key travels only by post, and an answer without the
// key of a card the daemon still holds is refused before it reaches derm.

import { timingSafeEqual } from "node:crypto";
import os from "node:os";
import path from "node:path";
import { Approver, cardText, readDaemonToken, socketPath, type Ask } from "./approver.ts";

/** The part of Orca's worker API this plugin uses (host API 1). */
export type OrcaWorker = {
  host: { call: (method: string, params: unknown) => Promise<unknown> };
  panels: {
    handle: (name: string, fn: (input: unknown) => unknown) => void;
    post: (name: string, payload: unknown) => void;
  };
  log?: (message: string) => void;
};

/** What the panel gets. */
export type AsksView = {
  connected: boolean;
  problem: string | null;
  asks: (Ask & { secondsLeft: number })[];
};

/** Whether `key` is the card's own key, compared in constant time. */
export function keyMatches(card: string, key: unknown): boolean {
  if (typeof key !== "string" || key.length !== card.length || card.length === 0) return false;
  return timingSafeEqual(Buffer.from(key), Buffer.from(card));
}

export function view(a: Approver, now: number): AsksView {
  return {
    connected: a.connected(),
    problem: a.problem() ? cardText(a.problem(), 300) : null,
    asks: a.list().map((x) => ({ ...x, secondsLeft: Math.max(0, Math.round((x.until - now) / 1000)) })),
  };
}

/** The status bar item's text and tone for `n` open asks. */
export function statusItem(n: number, connected: boolean): { text: string; tone: string; tooltip: string } {
  if (!connected) {
    return { text: "derm: not connected", tone: "neutral", tooltip: "derm's daemon is not running, or refused this approver" };
  }
  if (n === 0) return { text: "derm", tone: "neutral", tooltip: "derm's approver: no ask is waiting" };
  return {
    text: `derm: ${n} ask${n === 1 ? "" : "s"}`,
    tone: "warning",
    tooltip: "Open the derm panel to answer; no answer in time is a no",
  };
}

export function activate(orca: OrcaWorker, env: NodeJS.ProcessEnv = process.env): Approver | undefined {
  const sock = socketPath(env.HOME ?? os.homedir(), process.platform);
  const log = (s: string) => orca.log?.(s);
  if (!sock) {
    log("derm: no home folder, so no daemon socket to reach");
    return undefined;
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
  let a: Approver | undefined;
  const changed = () => {
    if (!a) return;
    const v = view(a, Date.now());
    orca.panels.post("derm.changed", v);
    void orca.host
      .call("statusBar.update", { id: "asks", ...statusItem(v.asks.length, v.connected) })
      .catch(() => undefined);
  };
  a = new Approver({
    socket: sock,
    token: () => readDaemonToken(path.dirname(sock), uid),
    onChange: changed,
    log,
  });
  const ap = a;
  orca.panels.handle("derm.asks", () => {
    changed();
    return { posted: true };
  });
  orca.panels.handle("derm.answer", async (input) => {
    const q = (input ?? {}) as { id?: unknown; chat?: unknown; key?: unknown; answer?: unknown };
    if (typeof q.id !== "string" || typeof q.chat !== "string" || (q.answer !== "yes" && q.answer !== "no")) {
      return { ok: false, error: "an answer names an ask and says yes or no" };
    }
    const card = ap.list().find((x) => x.id === q.id && x.chat === q.chat);
    if (!card || !keyMatches(card.key, q.key)) {
      return { ok: false, error: "an answer comes from derm's panel, with the card's key" };
    }
    return ap.answer(q.id, q.chat, q.answer === "yes");
  });
  // Cards expire on the daemon's clock; a tick keeps the panel's count true.
  setInterval(changed, 5000).unref();
  ap.start();
  return ap;
}

export default function main(orca: OrcaWorker): void {
  activate(orca);
}
