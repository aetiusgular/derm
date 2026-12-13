// derm's approver inside Orca (step S5, plans/toolkit_agent_accounts_plan.md
// 3.5; Tony's call 30): the plugin's worker connects to derm's daemon as an
// approver, as `derm watch approve` does, and Orca's panel shows each ask as
// a card with No (a yes is `derm watch approve`'s: review SR2-1, in
// `worker.ts`). Sign-in asks (tool `derm.signin`, step S2 and S3)
// and the gate's tool asks come the same way.
//
// The daemon's protocol (contracts/daemon-protocol.md section 2): JSON lines
// on a Unix socket. `hello` with the daemon's token (the 0600 `daemon.token`
// beside the socket, read only when it is a regular file of this user's with
// no group or other bits); `approver`, after which the daemon pushes
// `{"approve": request}` lines; `answer` on the same connection, whose reply
// comes back in order among the pushes.
//
// What it never does: ask for or carry a password. A yes the daemon refuses
// for want of the person's password (S2 part b) is shown as such, and the
// card says to answer it in `derm watch approve` in a terminal. It opens no
// network connection and sends nothing to a phone: Orca's push goes through
// Stably's gateway to Apple's or Google's push service (note CF section 7),
// which is Tony's call before derm adds it.

import { randomBytes } from "node:crypto";
import { constants, lstatSync, openSync, closeSync, readSync, fstatSync } from "node:fs";
import net from "node:net";
import path from "node:path";

/** One ask on a card. */
export type Ask = {
  id: string;
  chat: string;
  harness: string;
  tool: string;
  summary: string;
  /** When the daemon stops waiting, ms since the epoch. */
  until: number;
  /** A sign-in's ask (S2, S3). */
  signin: boolean;
  /** Why the last yes was refused, when it was. */
  refused?: string;
  /**
   * This card's key (review SR-1): 128 random bits the worker posts to its
   * open panels with the card and asks back with an answer. A request's
   * reply never carries it, so `orca plugin dev request`, which reaches the
   * same handlers, cannot answer a card it was not shown.
   */
  key: string;
};

/** The tool a sign-in ask's card carries (`approver/signin.rs`). */
export const SIGNIN_TOOL = "derm.signin";

/** Longest text a card shows from a request. */
const MAX_TEXT = 500;

/**
 * Characters that could spoof a card: C0 and C1 controls, and every format
 * character (Unicode's Cf: the bidi controls, zero-width spaces and joiners,
 * the word joiner, the BOM, the soft hyphen; review SR-13).
 */
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\p{Cf}]/gu;

/** Text from the daemon as a card shows it: controls made visible, cut. */
export function cardText(text: unknown, max = MAX_TEXT): string {
  const s = typeof text === "string" ? text : "";
  const safe = s.replace(UNSAFE, "�");
  return safe.length > max ? `${safe.slice(0, max)}...` : safe;
}

/**
 * derm's socket (`derm_core::runtime::socket_path_with`): on macOS
 * `~/Library/Application Support/derm/daemon.sock`, elsewhere
 * `~/.derm/run/derm/daemon.sock`.
 */
export function socketPath(home: string | undefined, platform: NodeJS.Platform): string | undefined {
  // macOS and Linux only: derm's daemon on Windows is not reached this way.
  if (platform === "win32" || !home || !path.posix.isAbsolute(home)) return undefined;
  return platform === "darwin"
    ? path.posix.join(home, "Library", "Application Support", "derm", "daemon.sock")
    : path.posix.join(home, ".derm", "run", "derm", "daemon.sock");
}

/**
 * `daemon.token` beside the socket, read as derm's own clients read it
 * (`derm_audit_linux::client::read_daemon_token`): a regular file, not a
 * link, of this user's, with no group or other bits, holding 64 hex.
 */
export function readDaemonToken(dir: string, uid: number | undefined): string {
  const file = path.join(dir, "daemon.token");
  const st = lstatSync(file);
  if (!st.isFile()) throw new Error(`${file} is not a regular file`);
  if (uid !== undefined && st.uid !== uid) throw new Error(`${file} is not yours`);
  if ((st.mode & 0o077) !== 0) throw new Error(`${file} can be read or written by others`);
  const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const again = fstatSync(fd);
    if (again.ino !== st.ino || again.dev !== st.dev) throw new Error(`${file} changed while read`);
    const buf = Buffer.alloc(128);
    const n = readSync(fd, buf, 0, buf.length, 0);
    const token = buf.subarray(0, n).toString("utf8").trim();
    if (!/^[0-9a-f]{64}$/.test(token)) throw new Error(`${file} holds no derm token`);
    return token;
  } finally {
    closeSync(fd);
  }
}

/** An ask from a daemon `approve` push, or undefined for a line that is not one. */
export function askOf(line: unknown, now: number): Ask | undefined {
  if (typeof line !== "object" || line === null) return undefined;
  const r = (line as { approve?: unknown }).approve;
  if (typeof r !== "object" || r === null) return undefined;
  const q = r as Record<string, unknown>;
  if (typeof q.id !== "string" || q.id.length === 0 || typeof q.chat !== "string") return undefined;
  const secs = typeof q.timeoutSeconds === "number" && q.timeoutSeconds > 0 ? q.timeoutSeconds : 60;
  const tool = cardText(q.tool, 200);
  return {
    id: q.id.slice(0, 128),
    chat: q.chat.slice(0, 128),
    harness: cardText(q.harness, 64),
    tool,
    summary: cardText(q.summary),
    until: now + Math.min(secs, 3600) * 1000,
    signin: tool === SIGNIN_TOOL,
    key: randomBytes(16).toString("hex"),
  };
}

/** What the card says when the daemon refused a yes. */
export function refusedText(error: string): string {
  if (/password is needed|person check/.test(error)) {
    return `${cardText(error, 300)}. Answer it with \`derm watch approve\` in a terminal: this panel never takes your password.`;
  }
  return cardText(error, 300);
}

type Reply = { ok: boolean; error?: string; report?: { driven?: unknown } };

export type ApproverOptions = {
  socket: string;
  token: () => string;
  now?: () => number;
  onChange: () => void;
  log?: (s: string) => void;
  /** First wait before a reconnect, doubled to `maxBackoffMs`. */
  backoffMs?: number;
  maxBackoffMs?: number;
};

/** One approver connection to derm's daemon, reconnecting while started. */
export class Approver {
  private asks = new Map<string, Ask>();
  private sock: net.Socket | undefined;
  private buf = "";
  private waiting: ((r: Reply) => void)[] = [];
  private registered = false;
  private stopped = true;
  private backoff: number;
  private timer: NodeJS.Timeout | undefined;
  private lastError: string | undefined;
  private drivenChats = 0;
  private askingDriven = false;

  constructor(private readonly o: ApproverOptions) {
    this.backoff = o.backoffMs ?? 1000;
  }

  private now(): number {
    return (this.o.now ?? Date.now)();
  }

  /** The open asks, oldest first, expired ones dropped. */
  list(): Ask[] {
    const t = this.now();
    for (const [k, a] of this.asks) if (a.until <= t) this.asks.delete(k);
    return [...this.asks.values()];
  }

  connected(): boolean {
    return this.registered;
  }

  /** Why the last connection failed or ended, when it did. */
  problem(): string | undefined {
    return this.lastError;
  }

  /** Running chats a program drives (C38 (b)); on an account their gate is
   *  root's policy file (G4). */
  driven(): number {
    return this.drivenChats;
  }

  /**
   * Asks the daemon for that count, on the same connection, one question at
   * a time. A daemon that does not know the question answers with an error:
   * then nothing is claimed.
   */
  askDriven(): void {
    if (!this.registered || this.askingDriven) return;
    this.askingDriven = true;
    this.send({ op: "driven" });
    this.waiting.push((r) => {
      this.askingDriven = false;
      const n = r.ok ? r.report?.driven : 0;
      const now = typeof n === "number" && Number.isSafeInteger(n) && n > 0 ? Math.min(n, 99_999) : 0;
      if (now === this.drivenChats) return;
      this.drivenChats = now;
      this.o.onChange();
    });
  }

  start(): void {
    if (!this.stopped) return;
    this.stopped = false;
    this.connect();
  }

  stop(): void {
    this.stopped = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = undefined;
    this.sock?.destroy();
    this.sock = undefined;
    this.registered = false;
  }

  private connect(): void {
    if (this.stopped) return;
    let token: string;
    try {
      token = this.o.token();
    } catch (e) {
      this.lost(`derm's daemon token: ${(e as Error).message}`);
      return;
    }
    const s = net.createConnection(this.o.socket);
    this.sock = s;
    s.setEncoding("utf8");
    s.on("connect", () => {
      this.send({ op: "hello", token, client: "derm-orca" });
      this.waiting.push((r) => {
        if (!r.ok) {
          s.destroy();
          this.lost(`hello refused: ${cardText(r.error, 200)}`);
          return;
        }
        this.send({ op: "approver" });
        this.waiting.push((r2) => {
          if (!r2.ok) {
            s.destroy();
            this.lost(`approver refused: ${cardText(r2.error, 300)}`);
            return;
          }
          this.registered = true;
          this.lastError = undefined;
          this.backoff = this.o.backoffMs ?? 1000;
          this.o.onChange();
        });
      });
    });
    s.on("data", (chunk: string) => this.read(chunk));
    s.on("error", (e) => this.lost(e.message));
    s.on("close", () => this.lost(this.lastError ?? "the daemon closed the connection"));
  }

  private lost(why: string): void {
    const was = this.registered;
    this.registered = false;
    this.lastError = why;
    for (const w of this.waiting.splice(0)) w({ ok: false, error: why });
    // Asks were the daemon's on that connection: they are gone with it.
    this.asks.clear();
    this.drivenChats = 0;
    this.sock = undefined;
    if (was || this.timer === undefined) this.o.onChange();
    if (this.stopped || this.timer) return;
    const wait = this.backoff;
    this.backoff = Math.min(this.backoff * 2, this.o.maxBackoffMs ?? 30_000);
    this.timer = setTimeout(() => {
      this.timer = undefined;
      this.connect();
    }, wait);
  }

  private send(v: unknown): void {
    this.sock?.write(`${JSON.stringify(v)}\n`);
  }

  private read(chunk: string): void {
    this.buf += chunk;
    if (this.buf.length > 4 * 1024 * 1024) {
      this.sock?.destroy();
      this.lost("a line from the daemon was too long");
      return;
    }
    let nl: number;
    while ((nl = this.buf.indexOf("\n")) >= 0) {
      const line = this.buf.slice(0, nl);
      this.buf = this.buf.slice(nl + 1);
      let v: unknown;
      try {
        v = JSON.parse(line);
      } catch {
        continue;
      }
      if (typeof v !== "object" || v === null) continue;
      if ("ok" in v) {
        const w = this.waiting.shift();
        w?.(v as Reply);
        continue;
      }
      const ask = askOf(v, this.now());
      if (ask) {
        this.asks.set(`${ask.chat}\u0000${ask.id}`, ask);
        this.o.onChange();
      }
    }
  }

  /**
   * Answers one ask. A yes the daemon refuses (no person check can pass
   * here, or a password is needed) keeps the card, with the reason; the
   * daemon keeps waiting until its own timeout.
   */
  answer(id: string, chat: string, yes: boolean): Promise<Reply> {
    const key = `${chat}\u0000${id}`;
    const a = this.asks.get(key);
    if (!a || !this.registered) {
      return Promise.resolve({ ok: false, error: "no such ask, or derm's daemon is not connected" });
    }
    return new Promise((resolve) => {
      this.send({ op: "answer", id: a.id, chat: a.chat, answer: yes ? "yes" : "no" });
      this.waiting.push((r) => {
        // Review SR-15: an ask the daemon no longer holds (another approver
        // answered it, or it timed out) goes with its card.
        if (r.ok || !yes || /no such request/.test(r.error ?? "")) {
          this.asks.delete(key);
        } else {
          a.refused = refusedText(r.error ?? "refused");
        }
        this.o.onChange();
        resolve(r);
      });
    });
  }
}
