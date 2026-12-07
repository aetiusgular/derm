// Files that run later (contracts/policy.md section 4, step 7b): an allowed
// call that writes one, or a shell command that names one, asks. It looks at
// where a file tool writes and at a shell command's text, never at what a
// file tool reads or at what a file will contain. It only ever turns an allow
// into an ask, and runs after the control-file check, which is unchanged.
//
// A file tool's path is read twice: as given, and where it really leads, with
// every link followed. The check runs before the write, so a link swapped in
// between is not seen. A shell command is text: where its paths lead is not
// looked up. Canonical copy: packages/derm-claude-plugin/src/core/; derm-pi
// carries the same bytes in src/.

import { lstatSync, readlinkSync, statSync } from "node:fs";
import path from "node:path";
import { fold } from "./fold.ts";

/**
 * derm-core's `RUNS_LATER_PATHS` on main (from OpenMoat 0.19.0's `runs-later`
 * and `shell-rc`), direnv's file, the folders of the agents main's control
 * list adds, and what starts at sign-in. A leading `*` matches a suffix.
 */
export const RUNS_LATER_PATHS = [
  ".github/workflows/", ".github/agents/", ".github/hooks/", ".github/mcp.json", ".gitlab-ci.yml", ".circleci/",
  "azure-pipelines.yml", "jenkinsfile", ".buildkite/", ".husky/", ".pre-commit-config.yaml", "lefthook.yml",
  ".lefthook.yml", ".githooks/", ".git-hooks/", "githooks/", "git-hooks/", ".vscode/", "*.code-workspace",
  ".idea/", "*.run.xml", ".npmrc", ".yarnrc", ".cargo/config", "bunfig.toml", ".mcp.json", ".agents/",
  ".opencode/", ".continue/", ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
  ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout", ".config/fish/", ".login", ".cshrc", ".tcshrc",
  ".kshrc", ".mkshrc", ".curlrc", "_curlrc", ".config/curlrc", ".wgetrc", ".config/wget/", ".config/powershell/",
  ".envrc",
  ".openclaude/", ".openclaude.json", ".qwen/", ".factory/", ".commandcode/", ".kimi-code/", ".kimi/", ".augment/",
  ".copilot/", ".grok/", ".cursor/", ".config/goose/", ".vibe/", ".config/crush/", ".local/share/crush/", "crush.json",
  ".kiro/", ".config/amp/", ".amp/", ".cline/", "documents/cline/", ".clinerules",
  // systemd user units, desktop autostart entries, launchd agents.
  ".config/systemd/", ".local/share/systemd/", ".config/autostart/", "library/launchagents/",
] as const;

/** Tools besides the shell tools whose input is commands or code. */
const RUNS_TEXT = new Set(["exec", "execute_code", "code_exec", "write_stdin", "monitor", "shell_command", "run_command", "run_commands", "process"]);
/** Built-in or MCP, a tool with one of these in its name changes files. */
const WRITES = /write|edit|patch|replace|create|append|insert|update|save|move|rename|copy|delete|remove|link|upload|put/;
/** Input fields that name a file or folder. */
const PATH_FIELD = /(?:paths?|files?|file_?names?|folders?|dir|directory|targets?|dest|destination|source|src|uri|url|to|from)$/i;
const MAX_PATH = 4096;

const NAME_CHAR = /[a-z0-9_-]/;
const LEFT_NAME_CHAR = /[a-z0-9_.-]/;

/** main's `names_control_path`: the entry anywhere, or a folder's bare name standing alone. */
export function namesControlPath(text: string, entry: string): boolean {
  if (text.includes(entry)) return true;
  if (!entry.endsWith("/")) return false;
  const base = entry.slice(0, -1);
  return (base.startsWith(".") || base.includes("/")) && standsAlone(text, base, true);
}

/** main's `names_entry`: the entry as a whole name; a folder also by its bare name. */
export function namesEntry(text: string, entry: string): boolean {
  const suffix = entry.startsWith("*");
  const e = suffix ? entry.slice(1) : entry;
  return standsAlone(text, e.endsWith("/") ? e.slice(0, -1) : e, !suffix);
}

function standsAlone(text: string, base: string, left: boolean): boolean {
  for (let i = text.indexOf(base); i >= 0; i = text.indexOf(base, i + 1)) {
    const prev = text[i - 1];
    const next = text[i + base.length];
    if ((!left || prev === undefined || !LEFT_NAME_CHAR.test(prev)) && (next === undefined || !NAME_CHAR.test(next))) return true;
  }
  return false;
}

/** `a/b/../c` as `a/c`, by the text alone. */
function withoutDotDot(text: string): string {
  if (!text.includes("..")) return text;
  const out: string[] = [];
  for (const part of text.split("/")) {
    const last = out[out.length - 1];
    if (part === ".." && last !== undefined && last !== "" && last !== "." && last !== "..") out.pop();
    else out.push(part);
  }
  return out.join("/");
}

/** The text folded, and with quotes out, `//` and `/./` collapsed and `..` read (main's `with_collapsed_slashes`). */
function forms(text: string): string[] {
  const out = new Set<string>();
  const folded = fold(text);
  for (const t of [folded, folded.replace(/["']/g, "")]) {
    const c = t.replace(/\/(?:\.?\/)+/g, "/");
    for (const f of [t, c, withoutDotDot(c)]) out.add(f);
  }
  return [...out];
}

function named(text: string, control: readonly string[]): string | undefined {
  const texts = forms(text);
  const c = control.find((e) => texts.some((t) => namesControlPath(t, e)));
  if (c !== undefined) return `a control file (${c})`;
  const l = RUNS_LATER_PATHS.find((e) => texts.some((t) => namesEntry(t, e)));
  return l === undefined ? undefined : `a file that runs later (${l})`;
}

/** The files a call would write, by the fields that name them and a patch's own headers. */
export function writtenPaths(tool: string, input: unknown): string[] {
  const out = new Set<string>();
  const walk = (v: unknown, key: string, depth: number): void => {
    if (depth > 64) return;
    if (typeof v === "string") {
      if (PATH_FIELD.test(key) && v !== "" && v.length <= MAX_PATH) out.add(v);
      if (!/patch/.test(tool) && !/patch|diff/i.test(key)) return;
      for (const m of v.matchAll(/^[ \t]*\*\*\* (?:(?:Add|Update|Delete) File|Move to):(.+)$/gm)) out.add((m[1] as string).trim());
      for (const m of v.matchAll(/^(?:\+\+\+|---|rename to|copy to) (?:[ab]\/)?([^\t\r\n]+)/gm)) out.add(m[1] as string);
    } else if (Array.isArray(v)) for (const x of v) walk(x, key, depth + 1);
    else if (typeof v === "object" && v !== null) for (const [k, x] of Object.entries(v)) walk(x, k, depth + 1);
  };
  walk(input, "", 0);
  return [...out];
}

type Place = { path: string; ids: string[]; nlink: number };

/**
 * Where an absolute path leads, the way the system walks it: each link
 * followed, `..` taken after the link before it, what is missing kept as
 * written. Undefined when that cannot be read (a loop, no permission).
 */
export function whereItLeads(p: string): Place | undefined {
  const root = path.parse(p).root;
  const todo = p.slice(root.length).split("/").reverse();
  const at: { name: string; id?: string; nlink: number }[] = [];
  let links = 0;
  while (todo.length > 0) {
    const part = todo.pop() as string;
    if (part === "" || part === ".") continue;
    if (part === "..") {
      at.pop();
      continue;
    }
    const here = root + [...at.map((a) => a.name), part].join("/");
    if (at.length === 0 || at.at(-1)?.id !== undefined) {
      try {
        const s = lstatSync(here);
        if (s.isSymbolicLink()) {
          if (++links > 40) return undefined;
          const to = readlinkSync(here);
          if (path.isAbsolute(to)) at.length = 0;
          todo.push(...to.split("/").reverse());
          continue;
        }
        at.push({ name: part, id: `${s.dev}:${s.ino}`, nlink: s.isFile() ? s.nlink : 1 });
        continue;
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        if (code !== "ENOENT" && code !== "ENOTDIR" && code !== "ENAMETOOLONG") return undefined;
      }
    }
    at.push({ name: part, nlink: 1 });
  }
  return { path: root + at.map((a) => a.name).join("/"), ids: at.flatMap((a) => (a.id === undefined ? [] : [a.id])), nlink: at.at(-1)?.nlink ?? 1 };
}

function id(p: string): string | undefined {
  try {
    const s = statSync(p);
    return `${s.dev}:${s.ino}`;
  } catch {
    return undefined;
  }
}

export type LaterCall = {
  /** The normalized tool name. */
  tool: string;
  input: unknown;
  /** The command text, for a shell tool. */
  shellText?: string;
  /** Folders a relative path may be taken from; absolute ones count. */
  folders: readonly (string | undefined)[];
  home: string;
  /** The policy file in use. */
  policyFile?: string;
  control: readonly string[];
};

/** Why an allowed call asks, or undefined when it does not. */
export function laterReason(call: LaterCall): string | undefined {
  const name = call.tool.slice(call.tool.lastIndexOf("/") + 1);
  const text = call.shellText ?? (RUNS_TEXT.has(call.tool) ? (JSON.stringify(call.input) ?? "") : undefined);
  if (text !== undefined) {
    const what = named(text, call.control);
    return what === undefined ? undefined : `input names ${what}`;
  }
  if (!WRITES.test(name)) return undefined;
  const paths = writtenPaths(call.tool, call.input);
  if (paths.length === 0) {
    if (call.tool === "apply_patch") return "a patch that names no file derm can read";
    // An edit in a form of the agent's own: its whole text is all there is.
    const what = call.tool === "edit" ? named(JSON.stringify(call.input) ?? "", call.control) : undefined;
    return what === undefined ? undefined : `input names ${what}`;
  }

  const dermFolder = id(path.join(call.home, ".derm"));
  // By identity, so another letter case, a linked home and a second name for
  // the file itself count too.
  const own = [call.policyFile, path.join(call.home, ".derm", "policy.json"), path.join(call.home, ".derm", "asks.json")].flatMap((f) => (f === undefined ? [] : (id(f) ?? [])));
  const folders = [...new Set(call.folders.filter((f): f is string => f !== undefined && path.isAbsolute(f)))];
  for (const given of paths) {
    const p = /^file:\/\//i.test(given) ? decodeURIComponentSafe(given.replace(/^file:\/\/(?:localhost)?/i, "")) : given;
    const what = named(p, call.control);
    if (what !== undefined) return `input names ${what}`;
    if (/^[a-z][a-z0-9+.-]+:\/\//i.test(p) || p.includes("\0")) continue;
    const full = /^~(?:\/|$)/.test(p) ? call.home + p.slice(1) : p;
    for (const folder of path.isAbsolute(full) ? [folders[0] ?? "/"] : folders) {
      const abs = path.isAbsolute(full) ? full : `${folder}/${full}`;
      // A tool may read `..` before it opens the path, or leave it to the system.
      for (const a of new Set([abs, path.normalize(abs)])) {
        const real = whereItLeads(a);
        if (real === undefined) return "where the file really is cannot be read";
        if ((dermFolder !== undefined && real.ids.includes(dermFolder)) || own.some((o) => real.ids.at(-1) === o)) return "the file is derm's own";
        // Inside the chat's folder only the part below it counts: an agent's
        // own workspace may lie in a folder of the list (OpenClaw's does).
        const base = whereItLeads(folder)?.path ?? folder;
        const below = base !== "/" && real.path.startsWith(`${base}/`) ? real.path.slice(base.length + 1) : real.path;
        const really = named(below, call.control);
        if (really !== undefined) return `the file really is ${really}`;
      }
    }
  }
  return undefined;
}

function decodeURIComponentSafe(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}
