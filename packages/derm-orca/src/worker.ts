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
// C38 (b): while a chat runs that a program drives, the item and the panel
// say so and where its gate comes from, from the daemon's count, asked every 5 s.
// Orca draws nothing a chat's start prints on stderr, so this is where a
// person using Orca sees it. The item's text holds 64 characters and its
// tooltip 256 (Orca 1.4.281, `src/shared/plugins/contributions/plugin-status-
// bar-item-contribution.ts:12-13`), so the whole sentence is in the tooltip
// and the panel. Every field an update leaves out keeps its old value
// (`plugin-status-bar-state.ts`), so each update sends text, tone and tooltip.
//
// Review SR-1: Orca 1.4.281's `orca plugin dev request` calls a development
// plugin's handlers through the same bridge a panel uses, with any panel id
// (`src/main/plugins/development/plugin-dev-panel-request.ts:46-100`), so a
// handler cannot tell a panel from a command line. A worker's post goes only
// to panels whose renderer opened a channel (`plugin-panel-bridge.ts:82-90,
// 191-211`), so a card's key travels only by post, and an answer without the
// key of a card the daemon still holds is refused before it reaches derm.
//
// Review SR2-1: `orca plugin shot --act` presses a components panel's own
// buttons while Orca's window is hidden or minimized
// (`src/main/plugins/view/plugin-shot-policy.ts` `pluginShotActRefusal`), so
// a press in the panel is no proof that a person pressed it. The worker
// therefore takes a no only: a forged no denies (a deny leaves the mode and
// the sign-in as they are, call 29), and a yes is answered with `derm watch
// approve` in a terminal.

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
  /** Running chats a program drives; on an account their gate is root's policy file (G4). */
  driven: number;
  /** The sentence for them, or null. */
  drivenText: string | null;
  asks: (Ask & { secondsLeft: number })[];
};

/** What a yes in the panel gets (review SR2-1). */
export const YES_IN_TERMINAL =
  "this panel answers no only: Orca's command line can press a panel's buttons, so a yes is answered with `derm watch approve` in a terminal";

/** Least time between two posts a `derm.asks` request makes (review SR2-2). */
const ASKS_POST_MS = 500;

/** Whether `key` is the card's own key, compared in constant time. */
export function keyMatches(card: string, key: unknown): boolean {
  if (typeof key !== "string" || key.length !== card.length || card.length === 0) return false;
  return timingSafeEqual(Buffer.from(key), Buffer.from(card));
}

export function view(a: Approver, now: number): AsksView {
  return {
    connected: a.connected(),
    problem: a.problem() ? cardText(a.problem(), 300) : null,
    driven: a.driven(),
    drivenText: a.driven() > 0 ? drivenText(a.driven()) : null,
    asks: a.list().map((x) => ({ ...x, secondsLeft: Math.max(0, Math.round((x.until - now) / 1000)) })),
  };
}

const driverGate = (n: number) => `${n} chat${n === 1 ? "" : "s"} driven by a program`;

/** C38 (b), as G4 has it: the sentence for `n` chats a program drives. On
 *  an agent account such a chat's gate is root's policy file, which the
 *  program cannot change, as derm's own start line says (`DRIVEN`). */
export function drivenText(n: number): string {
  return `derm: ${driverGate(n)}: its gate is root's policy file, which the program cannot change; what the program does by itself is not gated`;
}

/** The status bar item for `n` open asks and `driven` chats a program drives. */
export function statusItem(n: number, connected: boolean, driven = 0): { text: string; tone: string; tooltip: string } {
  if (!connected) {
    return { text: "derm: not connected", tone: "neutral", tooltip: "derm's daemon is not running, or refused this approver" };
  }
  if (n === 0 && driven === 0) return { text: "derm", tone: "neutral", tooltip: "derm's approver: no ask is waiting" };
  const asks = n > 0 ? [`${n} ask${n === 1 ? "" : "s"}`] : [];
  return {
    text: `derm: ${[...asks, ...(driven > 0 ? [driverGate(driven)] : [])].join(", ")}`,
    tone: "warning",
    tooltip: [
      ...(n > 0 ? ["Open the derm panel to answer; no answer in time is a no"] : []),
      ...(driven > 0 ? [`${drivenText(driven)}. Use only a program you trust`] : []),
    ].join(". "),
  };
}

export function activate(orca: OrcaWorker, env: NodeJS.ProcessEnv = process.env, tickMs = 5000): Approver | undefined {
  const sock = socketPath(env.HOME ?? os.homedir(), process.platform);
  const log = (s: string) => orca.log?.(s);
  if (!sock) {
    log("derm: no daemon socket to reach (no home folder, or Windows, where this plugin does not run)");
    return undefined;
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
  let a: Approver | undefined;
  const changed = () => {
    if (!a) return;
    const v = view(a, Date.now());
    orca.panels.post("derm.changed", v);
    void orca.host
      .call("statusBar.update", { id: "asks", ...statusItem(v.asks.length, v.connected, v.driven) })
      .catch(() => undefined);
  };
  a = new Approver({
    socket: sock,
    token: () => readDaemonToken(path.dirname(sock), uid),
    onChange: changed,
    log,
  });
  const ap = a;
  // Review SR2-2: any caller of `derm.asks` makes the worker post, and Orca
  // drops posts past a plugin's budget, so a request posts at most every
  // ASKS_POST_MS; the 5 s tick and every change post anyway.
  let lastAsked = 0;
  orca.panels.handle("derm.asks", () => {
    const t = Date.now();
    if (t - lastAsked >= ASKS_POST_MS) {
      lastAsked = t;
      changed();
    }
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
    if (q.answer === "yes") {
      return { ok: false, error: YES_IN_TERMINAL };
    }
    return ap.answer(q.id, q.chat, false);
  });
  // Cards expire on the daemon's clock; a tick keeps the panel's count true.
  setInterval(() => {
    ap.askDriven();
    changed();
  }, tickMs).unref();
  ap.start();
  return ap;
}

export default function main(orca: OrcaWorker): void {
  activate(orca);
}
