// Files that run later (contracts/policy.md section 4, step 7c): an allowed
// call that writes one, or a shell command that names one, asks. It looks at
// where a file tool writes and at a shell command's text, never at what a
// file tool reads or at what a file will contain. It only ever turns an allow
// into an ask, and runs after the control-file check, which is unchanged.
//
// A file tool's path is read as given, in each form a tool may turn it into,
// and where each really leads, with every link followed. What cannot be read
// as one plain path asks, so a spelling nobody thought of asks. The check runs before the write, so a link swapped in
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
const PATH_FIELD = /(?:paths?|files?|file_?names?|folders?|dir|directory|targets?|dest|destination|uri)$/i;
/** Fields that name a file in some tools and something else in others. */
const MAYBE_PATH_FIELD = /(?:^|[a-z]_|[a-z](?=[A-Z]))(?:source|src|url|to|from)$/i;
const CELL_TEXT = /^(?:new|old)_?source$/i;
/** Tools whose every such field is a file. */
const MOVES = /move|rename|copy|link/;
const MAX_PATH = 4096;
const MAX_TEXT = 65536;
const MAX_LINES = 5000;
const MAX_FORMS = 64;
/** Addresses of other machines. A tool may still take one for a path, so where it would lead is looked up too. */
const REMOTE = /^(?:https?|wss?|ftps?|sftp|ssh|git|s3|gs|mailto|data):/i;
const SCHEME = /^([a-z][a-z0-9+.-]*):/i;
/** Control characters, a backslash, spaces other than the plain one, invisible characters, half a character. */
const UNREADABLE = /[\u0000-\u001f\u007f-\u00a0\\\u00ad\u061c\u1680\u180e\u2000-\u200f\u2028-\u202f\u205f-\u206f\u3000\ufeff]|\p{Cs}/u;
const QUOTE = "[\"'`\\u2018\\u2019\\u201c\\u201d]";
const STRAY_END = new RegExp(`^(?:[ <]|${QUOTE})|(?:[ >]|${QUOTE})$`);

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

/** A value that names a file; `sure` when it can be nothing else, `text` when it is a line of text that may. */
type Named = { value: string; sure: boolean; text?: boolean };

function* patchFiles(text: string): Generator<Named> {
  // Split as a patch tool does: at the line feed alone.
  for (const line of text.split("\n")) {
    const own = /^[ \t]*\*\*\* (?:(?:Add|Update|Delete) File|Move to): ?([^]+)$/.exec(line);
    if (own) yield { value: (own[1] as string).trimEnd(), sure: true };
    // A removed line of text can look like this too.
    const diff = /^(?:\+\+\+|---|rename to|copy to) (?:[ab]\/)?([^\t]+)/.exec(line);
    if (diff) yield { value: (diff[1] as string).replace(/\r$/, ""), sure: false };
  }
}

/** The files a call would write, by the fields that name them and a patch's own headers. */
function writtenFiles(tool: string, input: unknown): Named[] {
  const out = new Map<string, boolean>();
  const add = (n: Named) => n.value !== "" && out.set(n.value, n.sure || out.get(n.value) === true);
  const walk = (v: unknown, key: string, depth: number): void => {
    // Too deep to read: no path, so it asks.
    if (depth > 64) add({ value: "\0", sure: true });
    else if (typeof v === "string") {
      if (PATH_FIELD.test(key)) add({ value: v, sure: true });
      else if (MAYBE_PATH_FIELD.test(key) && !CELL_TEXT.test(key)) add({ value: v, sure: MOVES.test(tool) });
      if (/patch/.test(tool) || /patch|diff/i.test(key)) for (const n of patchFiles(v)) add(n);
    } else if (Array.isArray(v)) for (const x of v) walk(x, key, depth + 1);
    else if (typeof v === "object" && v !== null) for (const [k, x] of Object.entries(v)) walk(x, k, depth + 1);
  };
  walk(input, "", 0);
  return [...out].map(([value, sure]) => ({ value, sure }));
}

export function writtenPaths(tool: string, input: unknown): string[] {
  return writtenFiles(tool, input).map((n) => n.value);
}

/** Whether a tool can only take `given` for the one path it spells (after an `@` some tools drop). */
export function plainPath(given: string): boolean {
  const p = given.startsWith("@") ? given.slice(1) : given;
  if (p === "" || given.length > MAX_PATH || UNREADABLE.test(p) || STRAY_END.test(p)) return false;
  // Another user's home, or a variable.
  if (/^~[^/]/.test(p) || /^\$[A-Z_{]/.test(p)) return false;
  const scheme = SCHEME.exec(p)?.[1]?.toLowerCase();
  if (scheme === "file") return /^file:(?:\/\/(?:localhost)?)?(?:\/(?!\/)|$)/i.test(p);
  return scheme === undefined || (REMOTE.test(p) && !/(?:^|\/)\.\.(?:\/|$)/.test(p));
}

/** The path as given and each form a tool may turn it into. Undefined: too many to look at. */
function formsOf(given: string): string[] | undefined {
  const out = new Set<string>([given]);
  // A Set hands out what is added while it is read.
  for (const f of out) {
    if (out.size > MAX_FORMS) return undefined;
    const next = [f.trim(), f.replace(/^@/, ""), f.replace(new RegExp(`^${QUOTE}([^]*)${QUOTE}$`), "$1")];
    next.push(f.replace(/^file:(?:\/\/(?:localhost(?=\/))?)?/i, ""));
    if (f.length <= MAX_PATH) {
      next.push(decoded(f));
      // `a.ts:12`, `a.ts#L1`, `a?x`: a place in the file.
      for (const m of f.matchAll(/[:?#]/g)) next.push(f.slice(0, m.index));
    }
    for (const n of next) if (n !== "") out.add(n);
  }
  return [...out];
}

type Place = { path: string; ids: string[]; last?: string; linked: boolean };

/**
 * Where an absolute path leads, the way the system walks it: each link
 * followed, `..` taken after the link before it, what is missing kept as
 * written. Undefined when that cannot be read (a loop, no permission).
 */
export function whereItLeads(p: string): Place | undefined {
  const root = path.parse(p).root;
  const todo = p.slice(root.length).split("/").reverse();
  const at: { name: string; id?: string }[] = [];
  let links = 0;
  while (todo.length > 0) {
    const part = todo.pop() as string;
    if (part === "" || part === ".") continue;
    if (part === "..") {
      at.pop();
      continue;
    }
    if (at.length === 0 || at.at(-1)?.id !== undefined) {
      const here = root + [...at.map((a) => a.name), part].join("/");
      try {
        const s = lstatSync(here);
        if (s.isSymbolicLink()) {
          if (++links > 40) return undefined;
          const to = readlinkSync(here);
          if (path.isAbsolute(to)) at.length = 0;
          todo.push(...to.split("/").reverse());
          continue;
        }
        at.push({ name: part, id: `${s.dev}:${s.ino}` });
        continue;
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        if (code !== "ENOENT" && code !== "ENOTDIR" && code !== "ENAMETOOLONG") return undefined;
      }
    }
    at.push({ name: part });
  }
  const last = at.at(-1)?.id;
  return { path: root + at.map((a) => a.name).join("/"), ids: at.flatMap((a) => (a.id === undefined ? [] : [a.id])), ...(last === undefined ? {} : { last }), linked: links > 0 };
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
  const files = writtenFiles(call.tool, call.input);
  if (!files.some((f) => f.sure) && (name === "apply_patch" || name === "patch" || name === "edit") && !call.tool.includes("/")) {
    // An edit in a form of the agent's own: its whole text is all there is.
    const what = named(JSON.stringify(call.input) ?? "", call.control);
    if (what !== undefined) return `input names ${what}`;
    const lines = textLines(call.input);
    // oh-my-pi's headers, `[path#tag]` and `\u00b6path#tag`.
    const headers = lines.flatMap((l) => /^(?:\[([^\]#]+)#[^\]]*\]|\u00b6([^#]+)#.*)$/.exec(l.trim())?.slice(1) ?? []).filter((h) => h !== undefined);
    if (headers.length === 0 || lines.length > MAX_LINES) return "an edit that names no file derm can read";
    files.push(...headers.map((value) => ({ value, sure: true })));
    for (const value of new Set(lines.map((l) => l.replace(/^[^\p{L}\p{N}._~/]+/u, "").trimEnd()))) if (value !== "") files.push({ value, sure: false, text: true });
  }

  const where = guarded(call);
  for (const f of files) {
    const why = where(f);
    if (why !== undefined) return why;
  }
  return undefined;
}

function textLines(v: unknown): string[] {
  if (typeof v === "string") return v.split("\n");
  return typeof v === "object" && v !== null ? Object.values(v).flatMap(textLines) : [];
}

/** Why a write to a file asks, for the files of one call. */
function guarded(call: LaterCall): (f: Named) => string | undefined {
  const dermFolder = id(path.join(call.home, ".derm"));
  // By identity, so another letter case, a linked home and a second name for
  // the file itself count too.
  const own = [call.policyFile, path.join(call.home, ".derm", "policy.json"), path.join(call.home, ".derm", "asks.json")].flatMap((f) => (f === undefined ? [] : (id(f) ?? [])));
  const folders = [...new Set(call.folders.filter((f): f is string => f !== undefined && path.isAbsolute(f)))];
  const bases = new Map(folders.map((f) => [f, whereItLeads(f)?.path ?? f]));

  return ({ value, sure, text: line }) => {
    // What derm cannot read as one plain path asks: a tool may read it as another.
    if (sure && !plainPath(value)) return "a path derm cannot read as one plain path";
    if (value.length > MAX_TEXT) return "a text too long to look for a path in";
    const forms = formsOf(value);
    if (forms === undefined) {
      if (sure) return "a path derm cannot read as one plain path";
    }
    // Text, not a path: only where it would really lead counts.
    const text = line === true || value.length > MAX_PATH || /[\r\n]/.test(value);
    for (const p of forms ?? [value]) {
      const what = text ? undefined : named(p, call.control);
      if (what !== undefined) return `input names ${what}`;
      if (p.includes("\0")) {
        if (sure) return "a path derm cannot read as one plain path";
        continue;
      }
      const full = /^~(?:\/|$)/.test(p) ? call.home + p.slice(1) : p;
      for (const folder of path.isAbsolute(full) ? [folders[0] ?? "/"] : folders) {
        const abs = path.isAbsolute(full) ? full : `${folder}/${full}`;
        // A tool may read `..` before it opens the path, or leave it to the system.
        for (const a of new Set([abs, path.normalize(abs)])) {
          const real = whereItLeads(a);
          if (real === undefined) return "where the file really is cannot be read";
          if ((dermFolder !== undefined && real.ids.includes(dermFolder)) || (real.last !== undefined && own.includes(real.last))) return "the file is derm's own";
          if (text && !real.linked) continue;
          // Inside the chat's folder only the part below it counts: an agent's
          // own workspace may lie in a folder of the list (OpenClaw's does).
          const base = bases.get(folder) ?? folder;
          const below = base !== "/" && real.path.startsWith(`${base}/`) ? real.path.slice(base.length + 1) : real.path;
          const really = named(below, call.control);
          if (really !== undefined) return `the file really is ${really}`;
        }
      }
    }
    return undefined;
  };
}

function decoded(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    // One escape at a time where the whole is not valid.
    return s.replace(/%([0-7][0-9a-f])/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16)));
  }
}
