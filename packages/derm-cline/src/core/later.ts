// Files that run later (contracts/policy.md section 4, step 7c): an allowed
// call that writes one, or a shell command that names one, asks. It looks at
// where a file tool writes and at a shell command's text, never at what a
// file tool reads or at what a file will contain. It only ever turns an allow
// into an ask, and runs after the control-file check, which is unchanged.
//
// A file tool's path is read as given, in each form a tool may turn it into,
// and where each really leads, with every link followed. A path that is
// not plain by `plainPath` asks. The check runs before the write, so a link swapped in
// between is not seen. A shell command is text: where its paths lead is not
// looked up. Canonical copy: packages/derm-claude-plugin/src/core/; derm-pi
// carries the same bytes in src/.

import { existsSync, lstatSync, readlinkSync, realpathSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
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
  // derm's own programs, where its packages, its archive and Homebrew put them.
  "bin/derm", "bin/derm-daemon", "bin/derm-audit-feed", "cellar/derm/", "opt/derm/",
] as const;

/** Tools besides the shell tools whose input is commands or code. */
const RUNS_TEXT = new Set(["exec", "execute_code", "code_exec", "write_stdin", "monitor", "shell_command", "run_command", "run_commands", "process"]);
/** Built-in or MCP, a tool with one of these in its name changes files. */
const WRITES = /write|edit|patch|replace|create|append|insert|update|save|move|rename|copy|delete|remove|link|upload|put/;
/** The agents' own file tools (main's `WRITERS`, gate/taint/facts.rs). */
const FILE_TOOLS = new Set(["write", "edit", "multiedit", "notebookedit", "apply_patch", "patch", "write_file", "replace", "create", "edit_file", "write_to_file", "replace_file_content", "str_replace_editor"]);
/** A tool whose name starts with one of these reads. */
const READS = /^(?:cat|check|count|describe|diff|explain|fetch|find|get|glob|grep|hover|inspect|list|log|lookup|ls|query|read|search|show|stat|status|tree|view)(?:_|$)/;
/** Input fields that name a file or folder; a `profile` does not. */
const PATH_FIELD = /(?:paths?|(?<!pro)files?|file_?names?|folders?|dir|directory|targets?|dest|destination|uri)$/i;
/** Fields that name a file in some tools and something else in others. */
const MAYBE_PATH_FIELD = /(?:^|[a-z]_|[a-z](?=[A-Z]))(?:source|src|url|to|from)$/i;
const MOVE_FIELD = /rename|move|new_?name|^to$/i;
/** Fields that hold a file's text: the last word says so. */
const TEXT_FIELD = /(?:^|_|[a-z](?=[A-Z])|^(?:old|new))(?:contents?|text|string|str)$|^(?:new|old)_?source$/i;
/** Tools whose every field that may name a file does. */
const MOVES = /move|rename|copy|link/;
const MAX_PATH = 4096;
const MAX_TEXT = 65536;
const MAX_LINES = 5000;
const MAX_WORDS = 4000;
const MAX_FORMS = 64;
/** Addresses of other machines. A tool may still take one for a path, so where it would lead is looked up too. */
const REMOTE = /^(?:https?|wss?|ftps?|sftp|ssh|git|s3|gs|mailto|data):/i;
const SCHEME = /^([a-z][a-z0-9+.-]*):/i;
/** Never in a plain path: a control character, half a character. */
const BROKEN = /[\p{Cc}\p{Cs}]/u;
/** Unicode's other characters (format, private use, unassigned) and every space but the plain one. */
const ODD = /(?! )[\p{C}\p{Z}]/u;
const ODD_ALL = /(?! )[\p{C}\p{Z}]/gu;
const UNSEEN_ALL = /[\p{C}\p{Default_Ignorable_Code_Point}]/gu;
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

/** A value that names a file: `sure` when it can be nothing else, `text` when it is a text that may. */
type Named = { value: string; sure: boolean; text?: boolean };

/** What cannot be read as a target: no plain path, so it asks. */
const UNKNOWN: Named = { value: "\0", sure: true };

/**
 * The files of a patch that is, whole, Codex's grammar
 * (contracts/fixtures/policy/apply-patch.lark), or undefined. Nothing is read
 * leniently: what a looser reader may make of any other text is not known.
 */
export function strictPatch(text: string): string[] | undefined {
  const lines = text.split("\n");
  if (lines.at(-1) === "") lines.pop();
  if (lines[0] !== "*** Begin Patch" || lines.length < 3 || lines.at(-1) !== "*** End Patch") return undefined;
  const end = lines.length - 1;
  const files: string[] = [];
  let i = 1;
  const run = (ok: (l: string) => boolean): number => {
    const from = i;
    while (i < end && ok(lines[i] as string)) i++;
    return i - from;
  };
  while (i < end) {
    const head = /^\*\*\* (Add|Delete|Update) File: ([^]+)$/.exec(lines[i++] as string);
    if (!head) return undefined;
    files.push(head[2] as string);
    if (head[1] === "Add" && run((l) => l.startsWith("+")) === 0) return undefined;
    if (head[1] !== "Update") continue;
    const move = /^\*\*\* Move to: ([^]+)$/.exec(lines[i] as string);
    if (move) {
      files.push(move[1] as string);
      i++;
    }
    // A line of context may not look like a header to a reader that trims it.
    const changed = run((l) => l === "@@" || /^@@ [^]/.test(l) || /^[+-]/.test(l) || (l.startsWith(" ") && !l.trimStart().startsWith("***")));
    if (changed > 0 && i < end && lines[i] === "*** End of File") i++;
  }
  return files;
}

/** The files some lines of a text name in a patch's way. They only add targets. */
function* patchFiles(text: string): Generator<Named> {
  // Split as a patch tool does: at the line feed alone.
  for (const line of text.split("\n")) {
    const own = /^[ \t]*\*\*\* (?:(?:Add|Update|Delete) File|Move to): ?([^]+)$/.exec(line);
    if (own) yield { value: own[1] as string, sure: true };
    // A removed line of text can look like this too.
    const diff = /^(?:\+\+\+|---|rename to|copy to) ([^\t]+)/.exec(line)?.[1];
    if (diff !== undefined) for (const value of new Set([diff, diff.replace(/^[ab]\//, "")])) yield { value, sure: false };
  }
}

/** The lines of a text that may hold a target, and with `words` their words, without the marks before them. */
function inText(text: string, words: boolean): Named[] {
  const out = new Set<string>();
  for (const line of text.split("\n")) {
    for (const w of words ? [line, ...line.split(/\s+/), ...line.split(/[\s"'`,;|{}()[\]=]+/)] : [line]) for (const v of [w, w.replace(/^[^\p{L}\p{N}._~/]+/u, "").trimEnd()]) out.add(v);
    if (words && out.size > MAX_WORDS) break;
  }
  out.delete("");
  return [...out].map((value) => ({ value, sure: false, text: true }));
}

/**
 * oh-my-pi's own write and edit are the only tools believed to act on a file
 * named inside a body, in a form derm has no source for. They, and its tools
 * below that may change files, pass with one path and plain text: every other
 * field, and a body that is no plain text, asks.
 */
const BODY_TOOL = /^(?:.*_)?(?:edit|patch|lsp|notebook|vim|hashline)$/;
const ONE_PATH = /^(?:path|file_path)$/;
const PLAIN_TEXT = /^(?:content|(?:old|new)(?:Text|_text|String|_string))$/;
const PATCH_MARK = /^\s*(?:\*\*\* |@@|\+\+\+ |--- )/m;

function pathAndText(input: unknown): Named[] {
  if (typeof input !== "object" || input === null || Array.isArray(input)) return [UNKNOWN];
  const fields = Object.entries(input);
  const paths = fields.filter(([k]) => ONE_PATH.test(k));
  const texts = fields.filter(([k]) => PLAIN_TEXT.test(k));
  if (paths.length !== 1 || paths.length + texts.length !== fields.length) return [UNKNOWN];
  const out: Named[] = [];
  for (const [k, v] of fields) {
    if (typeof v !== "string") return [UNKNOWN];
    if (ONE_PATH.test(k)) out.push({ value: v, sure: true }, ...inText(v, true));
    else if (PATCH_MARK.test(v) || v.split("\n").length > MAX_LINES) return [UNKNOWN];
    else out.push(...inText(v, false));
  }
  return out;
}

/** Every value of a call that could name a file it writes. No field clears another. */
function writtenFiles(tool: string, input: unknown): Named[] {
  const out = new Map<string, Named>();
  const add = (n: Named) => {
    const had = out.get(n.value);
    if (n.value !== "" && (had === undefined || (n.sure && !had.sure) || (had.text === true && n.text !== true))) out.set(n.value, n);
  };
  const known = FILE_TOOLS.has(tool);
  let patched = false;
  const writes = WRITES.test(tool.slice(tool.lastIndexOf("/") + 1));
  const value = (v: string, key: string): void => {
    const patchKey = /patch|diff/i.test(key);
    if ((tool === "apply_patch" || tool === "patch") && !PATH_FIELD.test(key) && v !== "") {
      const marked = /\n|\*\*\*/.test(v) && (tool === "apply_patch" || !TEXT_FIELD.test(key));
      if (patchKey || marked) {
        const files = strictPatch(v);
        // One patch, whole; a second one asks.
        if (files === undefined || patched) add(UNKNOWN);
        else for (const f of files) add({ value: f, sure: true });
        patched = true;
        return;
      }
    }
    const targets = patchKey || /patch/.test(tool) ? [...patchFiles(v)] : [];
    targets.forEach(add);
    if (PATH_FIELD.test(key)) {
      add({ value: v, sure: writes });
      // `a.ts,b.ts`: a tool may take it for two.
      if (known && /[\s,;|{}]/.test(v)) inText(v, true).forEach(add);
    }
    else if (known && MOVE_FIELD.test(key)) add({ value: v, sure: true });
    else if (TEXT_FIELD.test(key)) {
      // A file's text is only text.
    } else if (MAYBE_PATH_FIELD.test(key)) add({ value: v, sure: writes && MOVES.test(tool), ...(writes ? {} : { text: true }) });
    else if (targets.length > 0) return;
    else if (known) inText(v, true).forEach(add);
    else add({ value: v, sure: false, text: true });
  };
  const walk = (v: unknown, key: string, depth: number): void => {
    if (depth > 64) add(UNKNOWN);
    else if (typeof v === "string") value(v, key);
    else if (Array.isArray(v)) for (const x of v) walk(x, key, depth + 1);
    else if (typeof v === "object" && v !== null) 
      for (const [k, x] of Object.entries(v)) {
        // A file can be a key: `{"a.ts": "text"}`.
        if (known) inText(k, true).forEach(add);
        walk(x, k, depth + 1);
      }
  };
  walk(input, "", 0);
  return [...out.values()];
}

export function writtenPaths(tool: string, input: unknown): string[] {
  return writtenFiles(tool, input).flatMap((n) => (n.sure ? [n.value] : []));
}

/** Whether a name is odd only in ways a real file's can be: macOS puts U+202F in a screenshot's, joined emoji hold U+200D. */
function oddName(p: string): boolean {
  return ODD.test(p) || p !== p.normalize("NFC");
}

/**
 * Whether `given` is spelled as a plain path, after an `@` some tools drop:
 * in Unicode's composed form (NFC), of letters, marks, numbers, punctuation,
 * symbols and the plain space, with none of the rest below. `there`: the file
 * exists by this exact name, so an odd name is its own.
 */
export function plainPath(given: string, windows = process.platform === "win32", there = false): boolean {
  let p = given.startsWith("@") ? given.slice(1) : given;
  if (p === "" || given.length > MAX_PATH || BROKEN.test(p) || STRAY_END.test(p) || (!there && oddName(p))) return false;
  if (windows) {
    p = p.replaceAll("\\", "/");
    if (p.startsWith("//")) return false;
    if (/^[a-z]:\//i.test(p)) return !p.slice(2).includes(":");
  }
  if (p.includes("\\")) return false;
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
      if (/[^ -~]/.test(f)) next.push(f.normalize("NFC"), f.normalize("NFD"), f.normalize("NFKC"), f.replace(ODD_ALL, " "), f.replace(UNSEEN_ALL, ""));
      next.push(decoded(f));
      // `a.ts:12`, `a.ts#L1`, `a?x`: a place in the file.
      for (const m of f.matchAll(/[:?#]/g)) next.push(f.slice(0, m.index));
    }
    for (const n of next) if (n !== "") out.add(n);
  }
  return [...out];
}

type Place = { path: string; ids: string[]; last?: string; links: string[] };

/**
 * Where an absolute path leads, the way the system walks it: each link
 * followed, `..` taken after the link before it, what is missing kept as
 * written. Undefined when that cannot be read (a loop, no permission).
 */
export function whereItLeads(p: string): Place | undefined {
  const root = path.parse(p).root;
  const todo = p.slice(root.length).split("/").reverse();
  const at: { name: string; id?: string }[] = [];
  const links: string[] = [];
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
          if (links.push(here) > 40) return undefined;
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
  return { path: root + at.map((a) => a.name).join("/"), ids: at.flatMap((a) => (a.id === undefined ? [] : [a.id])), ...(last === undefined ? {} : { last }), links };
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
  /** The agent is oh-my-pi. */
  omp?: boolean;
};

/**
 * The package this gate was loaded from, as loaded and where it really is. An
 * agent can read a folder in place, so a change there is the next start's
 * gate. The package imports nothing outside itself when it runs.
 */
const GATE: readonly string[] = (() => {
  try {
    let at = path.dirname(fileURLToPath(import.meta.url));
    while (!existsSync(path.join(at, "package.json"))) {
      if (path.dirname(at) === at) return [];
      at = path.dirname(at);
    }
    return [...new Set([at, realpathSync(at)])];
  } catch {
    return [];
  }
})();

/** Where derm's programs are installed. */
const PROGRAMS = ["derm", "derm-daemon", "derm-audit-feed"].flatMap((n) => ["/usr/bin", "/usr/local/bin", "/opt/homebrew/bin", "/home/linuxbrew/.linuxbrew/bin"].map((d) => `${d}/${n}`));
const inHome = (home: string) => ["derm", "derm-daemon", "derm-audit-feed"].map((n) => path.join(home, ".local", "bin", n));

/** Whether a command names the gate's package, whole or from a folder of the chat's. */
function namesGate(text: string, folders: readonly (string | undefined)[]): boolean {
  const names = GATE.flatMap((g) => [g, ...folders.flatMap((f) => (f !== undefined && path.isAbsolute(f) ? [path.relative(f, g)] : []))]).filter((n) => /[^./]/.test(n));
  const texts = forms(text);
  return names.some((n) => texts.some((t) => standsAlone(t, fold(n), true)));
}

/** Why an allowed call asks, or undefined when it does not. */
export function laterReason(call: LaterCall): string | undefined {
  const name = call.tool.slice(call.tool.lastIndexOf("/") + 1);
  const text = call.shellText ?? (RUNS_TEXT.has(call.tool) ? (JSON.stringify(call.input) ?? "") : undefined);
  if (text !== undefined) {
    const what = named(text, call.control) ?? (namesGate(text, call.folders) ? "derm's own gate" : undefined);
    return what === undefined ? undefined : `input names ${what}`;
  }
  // An agent's own tool is judged by its name; an MCP tool, and any tool of oh-my-pi's, is looked at unless its name says it reads.
  const mcp = call.tool.includes("/");
  if (!WRITES.test(name) && ((!mcp && call.omp !== true) || READS.test(name))) return undefined;
  const files = call.omp === true && !mcp && (FILE_TOOLS.has(name) || BODY_TOOL.test(name)) ? pathAndText(call.input) : writtenFiles(call.tool, call.input);
  if (!files.some((f) => f.sure) && FILE_TOOLS.has(call.tool)) {
    const what = named(JSON.stringify(call.input) ?? "", call.control);
    return what === undefined ? "a write that names no file derm can read" : `input names ${what}`;
  }

  const where = guarded(call);
  for (const f of files) {
    const why = where(f);
    if (why !== undefined) return why;
  }
  return undefined;
}

/** `$HOME`, `${HOME}`, `%USERPROFILE%`: a tool may expand them, or take them for a name. */
const HOME_NAME = /\$(?:HOME(?![A-Za-z0-9_])|\{HOME\})|%(?:USERPROFILE|HOME)%/gi;

/** A call's fields that may say where a relative path starts. */
const FOLDER_FIELD = /(?:cwd|dir|directory|folder|root|workspace|base|base_?path)$/i;

/** A place a path may be, and whether only a link on the way there counts. */
type Reading = { at: string; linkOnly: boolean };

/**
 * Every place one spelling may mean. No reading replaces another: the name as
 * it stands is always among them. `~`, another user's home and the home's
 * variables are a name and what they expand to; a backslash is part of a
 * name, a separator and an escape; a relative path starts in each folder; an
 * absolute one may be taken from a folder too.
 */
function readings(p: string, home: string, folders: readonly string[]): Reading[] {
  const spelled = new Set([p]);
  if (p.includes("\\")) for (const to of ["/", ""]) spelled.add(p.replaceAll("\\", to));
  for (const t of [...spelled]) {
    if (/^~(?:\/|$)/.test(t)) spelled.add(home + t.slice(1));
    else if (t.startsWith("~")) spelled.add(`${path.dirname(home)}/${t.slice(1)}`);
    const full = t.replace(HOME_NAME, () => home);
    if (full !== t) spelled.add(full).add(full.slice(full.lastIndexOf(home)));
  }
  return [...spelled].flatMap((t) =>
    path.isAbsolute(t) ? [{ at: t, linkOnly: false }, ...folders.map((f) => ({ at: `${f}/${t}`, linkOnly: true }))] : folders.map((f) => ({ at: `${f}/${t}`, linkOnly: false })),
  );
}

/** The folders a call names for its relative paths, each in every reading. */
function foldersIn(input: unknown, home: string, folders: readonly string[]): string[] {
  const out = new Set<string>();
  const walk = (v: unknown, key: string, depth: number): void => {
    if (depth > 64 || out.size > MAX_FORMS) return;
    if (typeof v === "string") {
      if (FOLDER_FIELD.test(key) && v !== "" && v.length <= MAX_PATH && !v.includes("\0")) for (const r of readings(v, home, folders)) out.add(r.at);
    } else if (typeof v === "object" && v !== null) for (const [k, x] of Object.entries(v)) walk(x, Array.isArray(v) ? key : k, depth + 1);
  };
  walk(input, "", 0);
  return [...out];
}

/** Why a write to a file asks, for the files of one call. */
function guarded(call: LaterCall): (f: Named) => string | undefined {
  const dermFolder = id(path.join(call.home, ".derm"));
  // By identity, so another letter case, a linked home and a second name for
  // the file itself count too.
  const own = [call.policyFile, path.join(call.home, ".derm", "policy.json"), path.join(call.home, ".derm", "asks.json")].flatMap((f) => (f === undefined ? [] : (id(f) ?? [])));
  const gate = GATE.flatMap((g) => id(g) ?? []);
  const programs = [...PROGRAMS, ...inHome(call.home)].flatMap((f) => id(f) ?? []);
  const chat = [...new Set(call.folders.filter((f): f is string => f !== undefined && path.isAbsolute(f)))];
  const bases = chat.map((f) => whereItLeads(f)?.path ?? f).filter((b) => b !== "/");
  // Only the chat's own folders count as bases: a call can name any other.
  const folders = [...new Set([...chat, ...foldersIn(call.input, call.home, chat)])];

  const there = (p: string) => readings(p, call.home, folders).some((r) => whereItLeads(r.at)?.last !== undefined);

  return ({ value: given, sure, text: line }) => {
    if (sure && !plainPath(given) && !(!BROKEN.test(given) && oddName(given) && plainPath(given, undefined, true) && there(given))) return "a path derm cannot read as one plain path";
    if (given.length > MAX_TEXT) return line === true ? undefined : "a text too long to look for a path in";
    const value = process.platform === "win32" ? given.replaceAll("\\", "/") : given;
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
      for (const { at, linkOnly } of readings(p, call.home, folders)) {
        // A tool may read `..` before it opens the path, or leave it to the system.
        for (const a of new Set([at, path.normalize(at)])) {
          const real = whereItLeads(a);
          if (real === undefined) return "where the file really is cannot be read";
          if ((dermFolder !== undefined && real.ids.includes(dermFolder)) || (real.last !== undefined && own.includes(real.last))) return "the file is derm's own";
          if ((!text || real.links.length > 0) && (real.ids.some((i) => gate.includes(i)) || (real.last !== undefined && programs.includes(real.last)))) return "the file is derm's own code";
          // Inside the chat's folder only the part below it counts: an agent's
          // own workspace may lie in a folder of the list (OpenClaw's does).
          const base = bases.find((b) => real.path.startsWith(`${b}/`));
          const below = base === undefined ? real.path : real.path.slice(base.length + 1);
          // In a text only a link counts, and inside the chat's folder only one below it.
          if ((text || linkOnly) && !real.links.some((l) => base === undefined || l.startsWith(`${base}/`))) continue;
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
