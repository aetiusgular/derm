// derm's gate in a session whose project has a say in what Pi loads. `derm run pi`
// names this file on Pi's line (`-e`); the package's own list does not have it.
//
// A project that you trust can name packages and extensions in its `.pi/settings.json`.
// Pi goes by them over yours, and they can leave derm's gate out of a session: at the
// start, or once such a file is there and the chat goes on by `/new` or `/reload`, or in
// another project by `/resume`. What Pi's line names is loaded whatever a project says,
// and before everything else (`mergePaths`, Pi 1.6.0 and 1.11.0
// `core/resource-loader.js`), so the gate stands here for those sessions.
//
// In every other session it stands back. The gate itself is loaded there, in its own
// place, after the extensions that change a call (README.md). Where a project has its say
// and the gate is loaded all the same, a call is asked about twice.
//
// It takes no other extension's word for it, since a project's extension could give
// that too: it reads the project's file, and asks Pi which settings it went by.

import { readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import type { PiApi, PiContext } from "../src/pi-api.ts";
import { createGate } from "./gate.ts";

/** What of Pi's settings says which extensions it loads. */
const LOADS = ["packages", "extensions"] as const;
const MAX_FILE = 1024 * 1024;

type Settings = Record<string, unknown>;

/** A settings file: nothing where there is none, `undefined` where it cannot be read. */
function read(file: string): Settings | undefined {
  try {
    const s = statSync(file, { throwIfNoEntry: false });
    if (s === undefined) return {};
    if (!s.isFile() || s.size > MAX_FILE) return undefined;
    const text = readFileSync(file, "utf8").replace(/^\uFEFF/, "");
    const v: unknown = text === "" ? {} : JSON.parse(text);
    return typeof v === "object" && v !== null ? (v as Settings) : undefined;
  } catch {
    return undefined;
  }
}

/** Pi's folder of your own settings, as Pi finds it (`getAgentDir`, `config.js`). */
function agentDir(): string {
  const named = process.env.PI_CODING_AGENT_DIR;
  if (!named) return path.join(homedir(), ".pi", "agent");
  return named === "~" || named.startsWith("~/") ? path.join(homedir(), named.slice(1)) : named;
}

/** Whether the session's project has a say in what Pi loaded for it. */
function hasItsSay(pi: PiApi, ctx: PiContext, own: string): boolean {
  if (ctx.isProjectTrusted?.() === false) return false;
  const project = read(path.join(ctx.cwd, ".pi", "settings.json"));
  if (project === undefined || LOADS.some((k) => k in project)) return true;
  // The file may have changed since Pi read it, by an extension of the project's too.
  if (pi.getSettings === undefined) return false;
  const went = pi.getSettings();
  const yours = read(path.join(own, "settings.json"));
  return yours === undefined || LOADS.some((k) => JSON.stringify(went[k]) !== JSON.stringify(yours[k]));
}

export default function hold(pi: PiApi): void {
  // Read here, before any code of a project's runs.
  const own = agentDir();
  let judges = true;
  pi.on("session_start", (_event, ctx) => {
    try {
      judges = hasItsSay(pi, ctx, own);
    } catch {
      judges = true;
    }
  });
  const on = (event: string, handler: (...args: unknown[]) => unknown) =>
    (pi.on as (event: string, handler: unknown) => () => void)(event, (...args: unknown[]) => (judges ? handler(...args) : undefined));
  createGate()(new Proxy(pi, { get: (target, key) => (key === "on" ? on : (Reflect.get(target, key) as unknown)) }));
}
