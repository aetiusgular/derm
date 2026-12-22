// The client of `derm gate serve` (contracts/gate-serve.md), for the plugins
// whose hosts load JavaScript only. Canonical copy: packages/derm-pi/src/
// serve/client.ts; the other five plugins carry the same bytes (each has a
// test that says so).
//
// - derm is found by an absolute path, never on PATH and never by a variable
//   (case 227; C31): the places derm's own install puts it
//   (docs/install/linux.md, macos.md, Homebrew). Each candidate is
//   used only when its real path is a regular, executable file whose owner is
//   trusted, that no one else may write, in a folder no one else may write
//   (case 109's rule; "no one else" as `refuseCandidate` reads it: a group
//   write bit only for macOS's admin group when you are in it, and on macOS
//   no access list that lets anyone write; MW5B-1, MW5B-2), and outside the
//   session's folder, which a project controls. On Windows Node cannot read who may write a file (libuv
//   v1.52.1 src/win/fs.c:1956-1960; WW5-3), so only a derm.exe named in a
//   file of derm's under your home is taken there, and it is not checked: an
//   open item (tk_lane_5bC.md).
// - The co-process starts at the first request, once per session, and is
//   asked to say hello within the start budget. Replies come in request
//   order (contract section 2); each is matched to its request's id.
// - It fails closed (case 228): a co-process that cannot start, exits,
//   writes a line that is not a reply, or does not answer in time is
//   stopped, every waiting request is rejected with the reason, and the next
//   request starts it again. The caller turns a rejection into a deny and
//   never decides in process.
//
// Node's child_process (v22): `spawn` reports a program that cannot start
// through the `error` event and an exit through `exit`; stdio pipes are
// net.Socket instances with `unref` (https://nodejs.org/docs/latest-v22.x/
// api/child_process.html). This file imports nothing from the package, so
// the copies stay byte-equal; the plugin passes its trusted-owner rule in.

import { spawn as nodeSpawn, spawnSync, type ChildProcess, type SpawnOptions } from "node:child_process";
import { lstatSync, readFileSync, readlinkSync, realpathSync, statSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const PROTOCOL = 1;

/** A reply the co-process wrote (contract section 2). */
export type Reply = { id: unknown; ok: boolean; error?: string; [k: string]: unknown };

/** Why the co-process could not answer: the caller denies. */
export class ServeUnavailable extends Error {
  constructor(reason: string) {
    super(reason);
    this.name = "ServeUnavailable";
  }
}

export type Located = { path: string } | { problem: string };

export interface LocateDeps {
  env: Record<string, string | undefined>;
  /** The session's folder: a derm inside it is never used. */
  cwd: string;
  platform: NodeJS.Platform;
  home: string;
  /** Whether a file owned by this uid may be trusted (root always is). */
  trusted: (uid: number) => boolean;
  /**
   * P2B-6: this process's uid, its `/proc/self/uid_map` and the kernel's
   * overflow uid, or undefined where uids are not kept (tests replace it).
   */
  ids?: () => { me: number; map?: string; overflow: number } | undefined;
  stat?: (p: string) => { uid: number; gid?: number; mode: number; isFile: boolean; isDir: boolean };
  realpath?: (p: string) => string;
  /** Whether a path is itself a link, not followed (FP1-S2). */
  lstat?: (p: string) => { isLink: boolean };
  readlink?: (p: string) => string;
  /** macOS: your groups as `/usr/bin/id -G` lists them (MW5B-2). */
  groups?: () => number[] | undefined;
  /** macOS: `/bin/ls -lden` of a path, or undefined when it cannot be read (MW5B-1). */
  acl?: (p: string) => string | undefined;
  /**
   * Windows: a file `derm connect <agent> --gate --write` wrote, holding
   * derm's absolute path (OpenCode's `derm-path`, fix pass 6; note BE
   * section 3.2), read after the one `derm run` writes (`runPathFile`).
   * Elsewhere the install folders are the route.
   */
  pathFile?: string;
  /** Tests replace this: the path file's text, or undefined when it is not there. */
  readPathFile?: (p: string) => string | undefined;
}

/**
 * macOS's `admin` group. Homebrew's installer gives its prefix folders
 * `g+rwx` with this group when you are in it, and drops the group bit when
 * your group is `staff`, which other accounts share (Homebrew/install
 * install.sh at 7986efa, lines 182-192). A group write bit is trusted only
 * for this group, only on macOS, only when you are in it (MW5B-2; sudo's
 * secure_path trusts one named group the same way). derm connect and the
 * plugins' launcher read it the same way (case 112).
 */
export const MACOS_ADMIN_GID = 80;

/** The permissions macOS's `ls -le` prints that let their holder change a file or a folder (Apple file_cmds-479, ls/print.c:243-262). */
export const ACL_WRITE_PERMS = ["write", "append", "delete", "add_file", "add_subdirectory", "delete_child", "writeattr", "writeextattr", "writesecurity", "chown"];

/**
 * Whether `ls -lden`'s output for one path holds an access list entry that
 * lets anyone write (MW5B-1): each line after the first is
 * ` <n>: <uuid>[ inherited] <allow|deny> <perm,...>` (file_cmds-479,
 * ls/print.c:322-385). An entry that is not a deny and names a write-class
 * permission is open, whoever it names; a line that cannot be placed is open.
 */
export function aclGrantsWrite(ls: string): boolean {
  const lines = ls.split("\n");
  if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  return lines.slice(1).some((line) => {
    const w = line.split(/\s+/).filter((x) => x !== "");
    if (!(w[0] ?? "").endsWith(":")) return true;
    let i = 2;
    let kind = w[i];
    if (kind === "inherited") kind = w[++i];
    if (kind === undefined) return true;
    if (kind === "deny") return false;
    const perms = w[i + 1];
    return perms !== undefined && perms.split(",").some((x) => ACL_WRITE_PERMS.includes(x));
  });
}

/** `/usr/bin/id -G`'s groups, or undefined when a word is not a number. */
export function parseGroups(text: string): number[] | undefined {
  const words = text.split(/\s+/).filter((x) => x !== "");
  if (words.length === 0 || !words.every((x) => /^[0-9]+$/.test(x))) return undefined;
  return words.map(Number);
}

function idGroups(): number[] | undefined {
  const r = spawnSync("/usr/bin/id", ["-G"], { env: {}, encoding: "utf8" });
  return r.status === 0 && typeof r.stdout === "string" ? parseGroups(r.stdout) : undefined;
}

function lsAcl(p: string): string | undefined {
  const r = spawnSync("/bin/ls", ["-lden", "--", p], { env: {}, encoding: "utf8" });
  return r.status === 0 && typeof r.stdout === "string" ? r.stdout : undefined;
}

/** Where derm's own installs put it, by OS (docs/install/*.md; Homebrew's prefixes). */
export function installCandidates(platform: NodeJS.Platform, home: string): string[] {
  if (platform === "win32") return [];
  const local = path.posix.join(home, ".local", "bin", "derm");
  const brew = platform === "darwin" ? ["/opt/homebrew/bin/derm", "/usr/local/bin/derm"] : ["/home/linuxbrew/.linuxbrew/bin/derm", "/usr/local/bin/derm"];
  return [...(path.posix.isAbsolute(home) ? [local] : []), ...brew, "/usr/bin/derm"];
}

/** Windows: where `derm run` writes its own path, under the person's home. */
export function runPathFile(home: string): string | undefined {
  return path.win32.isAbsolute(home) ? path.win32.join(home, ".derm", "run", "derm-path") : undefined;
}

/** A small file's text (at most 4 KiB), or undefined when it is not there or larger. */
function readSmall(p: string): string | undefined {
  try {
    const s = statSync(p);
    if (!s.isFile() || s.size > 4096) return undefined;
    return readFileSync(p, "utf8");
  } catch {
    return undefined;
  }
}

/**
 * P2B-6 (P2 box test, high): how a file owned by `uid` shows to a process
 * whose uid is `me`, ported from derm-core's `owner.rs` `seen_uid_in`
 * (review P2R-1 and the second review's F1, P2 integration). In derm's
 * mount layer, bubblewrap run as an agent account with `--dev` nests a
 * second user namespace whose map is the one line "<me> 0 1"
 * (`bubblewrap.c:3285-3297, 3450-3489` at v0.11.1): only `me` shows as
 * itself and every other owner, root and the person included, shows the
 * overflow uid (user_namespaces(7), "Unmapped user and group IDs"). Any
 * other map (none, the identity, a container's ranged map) is read as the
 * identity: the uids compared are that namespace's own.
 */
export function seenUidIn(uid: number, me: number, map: string | undefined, overflow: number): number {
  return inLayer(me, map) ? (uid === me ? me : overflow) : uid;
}

/** Whether `map` is derm's layer's: one line that maps `me` alone. */
function inLayer(me: number, map: string | undefined): boolean {
  if (map === undefined) return false;
  const lines = map
    .split("\n")
    .map((l) => l.trim().split(/\s+/).filter((w) => w !== ""))
    .filter((w) => w.length > 0);
  if (lines.length !== 1) return false;
  const f = lines[0] as string[];
  return f.length === 3 && f.every((w) => /^[0-9]+$/.test(w)) && Number(f[0]) === me && Number(f[2]) === 1;
}

function procIds(): { me: number; map?: string; overflow: number } | undefined {
  if (typeof process.geteuid !== "function") return undefined;
  const read = (p: string) => {
    try {
      return readFileSync(p, "utf8");
    } catch {
      return undefined;
    }
  };
  return idsFrom(read, process.geteuid());
}

/**
 * The ids `ids` gives, from a reader of `/proc`. An overflow uid that
 * cannot be read or is not a number is 65534, as derm-core's `owner.rs`
 * reads it (review F8: an empty read was 0, root's).
 */
export function idsFrom(read: (p: string) => string | undefined, me: number): { me: number; map?: string; overflow: number } {
  const text = (read("/proc/sys/kernel/overflowuid") ?? "").trim();
  const o = /^[0-9]+$/.test(text) ? Number(text) : NaN;
  const map = read("/proc/self/uid_map");
  return { me, ...(map !== undefined ? { map } : {}), overflow: Number.isInteger(o) && o >= 0 ? o : 65534 };
}

function realStat(p: string): { uid: number; gid?: number; mode: number; isFile: boolean; isDir: boolean } {
  const s = statSync(p);
  return { uid: s.uid, gid: s.gid, mode: s.mode, isFile: s.isFile(), isDir: s.isDirectory() };
}

function inside(file: string, folder: string, P: typeof path.posix = path): boolean {
  const rel = P.relative(folder, file);
  return rel === "" || (!rel.startsWith("..") && !P.isAbsolute(rel));
}

/** The path rules of the system the gate runs on (the same as `path` there; tests name another). */
function pathsOf(platform: NodeJS.Platform): typeof path.posix {
  return platform === "win32" ? path.win32 : path.posix;
}

/**
 * Why `candidate` may not be run, or undefined when it may (case 109's
 * rule): its real path is a regular, executable file owned by a trusted
 * user or root with no group or other write bit, in a folder the same holds
 * for, the folder it is named in too, and none of it inside the session's
 * folder.
 */
export function refuseCandidate(candidate: string, d: LocateDeps): string | undefined {
  const r = examine(candidate, d);
  return "why" in r ? r.why : undefined;
}

/**
 * The file `candidate` leads to, or why it may not run. Each link is
 * followed one hop at a time, at most 8, and each hop's real folder is held
 * to the rule, as the launcher holds it (`hooks/derm-gate.sh`, `refuse`;
 * FP1-S2); the file it ends at must be named derm, as derm connect
 * registers only one, and that real path is the one started, so nothing
 * between the check and the start re-reads the links.
 */
function examine(candidate: string, d: LocateDeps): { file: string } | { why: string } {
  const stat = d.stat ?? realStat;
  const real = d.realpath ?? ((p: string) => realpathSync(p));
  const isLink = d.lstat ?? ((p: string) => ({ isLink: lstatSync(p).isSymbolicLink() }));
  const readlink = d.readlink ?? ((p: string) => readlinkSync(p));
  const P = pathsOf(d.platform);
  if (!P.isAbsolute(candidate)) return { why: "not an absolute path" };
  let file: string;
  const folders: string[] = [];
  try {
    let cur = candidate;
    for (let hops = 0; ; hops++) {
      const dir = real(P.dirname(cur));
      if (!folders.includes(dir)) folders.push(dir);
      const at = P.join(dir, P.basename(cur));
      if (!isLink(at).isLink) {
        file = at;
        break;
      }
      if (hops >= 8) return { why: "too many links" };
      const to = readlink(at);
      cur = P.isAbsolute(to) ? to : P.join(dir, to);
    }
    real(file);
  } catch {
    // Not there at all, or a name that is there and leads nowhere (a link
    // to nothing, a folder that cannot be read): the launcher stops at the
    // second (`refuse`), so the client does too (case 112).
    try {
      isLink(candidate);
    } catch {
      return { why: "not there" };
    }
    return { why: "a link leads nowhere, or its folder cannot be read" };
  }
  let cwdReal = d.cwd;
  try {
    cwdReal = real(d.cwd);
  } catch {
    // The session's folder as written.
  }
  if (inside(candidate, d.cwd, P) || inside(file, cwdReal, P)) return { why: "inside the session's folder, which a project can write" };
  if (d.platform === "win32") return { file: candidate };
  // P2B-6: inside derm's layer root shows the overflow uid (`seenUidIn`),
  // and the account's own files are never trusted there: an account's chats
  // write them (derm-core's `owner.rs`, review R2's rule), whatever this
  // plugin's trusted-owner rule says. An account whose uid is the overflow
  // uid cannot tell root from itself, and trusts no one.
  const ids = (d.ids ?? procIds)();
  const layer = ids !== undefined && inLayer(ids.me, ids.map);
  const owned = (uid: number) => {
    if (!layer || ids === undefined) return uid === 0 || d.trusted(uid);
    if (uid === ids.me || ids.me === ids.overflow) return false;
    return uid === seenUidIn(0, ids.me, ids.map, ids.overflow);
  };
  const macos = d.platform === "darwin";
  let groups: number[] | undefined | null = null;
  const inAdmin = () => {
    if (groups === null) groups = (d.groups ?? idGroups)();
    return groups !== undefined && groups.includes(MACOS_ADMIN_GID);
  };
  // No other write bit; a group write bit only on a folder whose group is
  // macOS's admin when you are in it (MW5B-2; Homebrew gives the bit to
  // folders only, FP1-S8); on macOS no access list entry that lets anyone
  // write (MW5B-1), read on the same real path as the mode. On Linux the
  // group bits are an access list's mask (acl(5)), so the mode bits bound it.
  const open = (p: string, s: { gid?: number; mode: number; isDir: boolean }) => {
    if ((s.mode & 0o002) !== 0) return true;
    if ((s.mode & 0o020) !== 0 && !(s.isDir && macos && s.gid === MACOS_ADMIN_GID && inAdmin())) return true;
    if (macos) {
      const ls = (d.acl ?? lsAcl)(p);
      if (ls === undefined || aclGrantsWrite(ls)) return true;
    }
    return false;
  };
  try {
    const f = stat(file);
    if (!f.isFile) return { why: "not a regular file" };
    if (path.basename(file) !== "derm") return { why: "not named derm" };
    if ((f.mode & 0o111) === 0) return { why: "not executable" };
    if (!owned(f.uid)) return { why: "owned by someone derm does not trust" };
    if (open(file, f)) return { why: "others may write it" };
    for (const folder of folders) {
      const s = stat(folder);
      if (!s.isDir || !owned(s.uid) || open(folder, s)) return { why: `others may write ${folder}` };
    }
  } catch {
    return { why: "cannot be read" };
  }
  return { file };
}

/**
 * The derm to start, by its real path, or why none (case 227: never PATH).
 * In the install folders the first derm that is there
 * decides: one that is there and refused stops the search with its reason,
 * as the launcher stops (`hooks/derm-gate.sh`); going on to the next
 * folder's derm hid the refusal and ran a derm you did not mean (MW5B-5,
 * BW5B-R3; ssh stops at a `~/.ssh/config` with bad permissions and passes
 * over a missing one, OpenSSH `readconf.c` `read_config_file`).
 */
export function locateDerm(d: LocateDeps): Located {
  const tried: string[] = [];
  if (d.platform === "win32") {
    for (const file of [runPathFile(d.home), d.pathFile]) {
      if (file === undefined) continue;
      const text = (d.readPathFile ?? readSmall)(file);
      if (text === undefined) continue;
      const named = text.trim();
      // One absolute drive path to derm.exe, as derm writes it.
      if (!/^[A-Za-z]:\\[^\r\n]*$/.test(named) || path.win32.basename(named).toLowerCase() !== "derm.exe") {
        return { problem: `no derm this gate can trust: ${file} does not hold one absolute path to derm.exe` };
      }
      const r = examine(named, d);
      if ("file" in r) return { path: r.file };
      tried.push(`${file} names ${named}: ${r.why}`);
    }
    if (tried.length === 0) return { problem: "no derm to run: neither derm run nor derm connect has written a derm-path" };
    return { problem: `no derm this gate can trust: ${tried.join("; ")}` };
  }
  const candidates = installCandidates(d.platform, d.home);
  for (const c of candidates) {
    const r = examine(c, d);
    if ("file" in r) return { path: r.file };
    if (r.why === "not there") continue;
    tried.push(`${c} is there and not used: ${r.why}`);
    return { problem: `no derm this gate can trust: ${tried.join("; ")}; derm stops at the first derm it finds rather than run another, so fix that one or remove it (rules case 227)` };
  }
  tried.push(`none is in ${candidates.join(", ")}`);
  return { problem: `no derm this gate can trust: ${tried.join("; ")}` };
}

export interface ServeOptions {
  /** The harness id, `--agent`. */
  agent: string;
  env: Record<string, string | undefined>;
  /** The session's folder: the co-process starts there, so a policy inside it is refused. */
  cwd: () => string;
  trusted: (uid: number) => boolean;
  /** How long start and hello may take. */
  startMs?: number;
  /** How long any other request may take; `approve` adds its ask's timeout. */
  requestMs?: number;
  /** Windows: the file holding derm's path that derm connect wrote (`LocateDeps.pathFile`). */
  pathFile?: string;
  /** Tests replace these. */
  locate?: (d: LocateDeps) => Located;
  spawn?: (cmd: string, args: string[], o: SpawnOptions) => ChildProcess;
  platform?: NodeJS.Platform;
  home?: () => string;
}

type Pending = { id: number; resolve: (r: Reply) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout> };

const MAX_STDERR = 2048;
const MAX_LINE = 1024 * 1024;
/** How long an input error waits for the exit, and the exit for `close` (BW5B-R2). */
const INPUT_WAIT_MS = 1000;
const CLOSE_WAIT_MS = 250;

/**
 * The person's home, from the system's record of the user, never from HOME,
 * which may not be the person's own home. Empty for a user with no record:
 * no derm is looked for under it.
 */
export function ownHome(): string {
  try {
    return os.userInfo().homedir;
  } catch {
    return "";
  }
}

/**
 * The folder of the package this file is in, which an agent can load in place:
 * this file is `<package>/src/serve/client.ts`. Where that package.json is not
 * derm's (Amp's install copies `src` alone), the copied `src` itself. Nothing
 * further up is looked at.
 */
export function ownPackage(url: string = import.meta.url): string | undefined {
  try {
    const dir = path.dirname(fileURLToPath(url));
    if (path.basename(dir) !== "serve") return dir;
    const src = path.dirname(dir);
    try {
      const { name } = JSON.parse(readFileSync(path.join(src, "..", "package.json"), "utf8")) as { name?: unknown };
      if (typeof name === "string" && name.startsWith("@aetiusgular/derm-")) return path.dirname(src);
    } catch {
      // No package.json there, or none that can be read.
    }
    return src;
  } catch {
    return undefined;
  }
}

export class GateServe {
  readonly options: ServeOptions;
  child: ChildProcess | undefined;
  starting: Promise<ChildProcess> | undefined;
  pending: Pending[] = [];
  nextId = 1;
  buffered = "";
  stderr = "";
  /** Why the last co-process stopped, for the next deny. */
  lastProblem: string | undefined;
  /** The running co-process's exit or closed input, once seen (FP2-S3). */
  exitNote: (() => string) | undefined;
  /** The `hello` reply's policy object. */
  policy: unknown;
  closed = false;

  constructor(options: ServeOptions) {
    this.options = options;
  }

  /** Sends one request and resolves with its reply; rejects with ServeUnavailable. */
  async request(op: string, body: Record<string, unknown> = {}, extraMs = 0): Promise<Reply> {
    if (this.closed) throw new ServeUnavailable("the session ended");
    const child = await this.ensure();
    return this.send(child, op, body, (this.options.requestMs ?? 5000) + extraMs);
  }

  /** Stops the co-process (session end): its stdin closes and it exits. */
  close(): void {
    this.closed = true;
    this.stop("the session ended");
  }

  /**
   * `close`, then waits until the co-process has exited (ended after
   * `waitMs` if it has not). On Windows a running process holds its current
   * folder, which cannot be removed until it exits (Microsoft,
   * SetCurrentDirectory; fix pass 5's CI-2), so a caller that removes the
   * session's folder after the session waits here first (fix pass 7).
   */
  async closeAndWait(waitMs = 5000): Promise<void> {
    this.close();
    // Every co-process this session started, one an earlier `close` or a
    // restart ended included (its exit may still be on its way).
    const running = this.spawned.splice(0).filter((c) => c.exitCode === null && c.signalCode === null);
    await Promise.all(running.map((c) => GateServe.exitOf(c, waitMs)));
  }

  private static exitOf(child: ChildProcess, waitMs: number): Promise<void> {
    return new Promise<void>((resolve) => {
      const done = () => {
        clearTimeout(t);
        resolve();
      };
      const t = setTimeout(() => {
        try {
          child.kill();
        } catch {
          // Already gone.
        }
        resolve();
      }, waitMs);
      child.once("exit", done);
      if (child.exitCode !== null || child.signalCode !== null) done();
    });
  }

  /** The co-processes started, for `closeAndWait`. */
  private spawned: ChildProcess[] = [];

  private ensure(): Promise<ChildProcess> {
    // FP2-S3: a co-process that exited is ended now with its reason (its
    // waiting calls rejected) and a new one started, not left in place for
    // the wait after its exit (BW5B-R2), during which a call was refused
    // with no reason and nothing started.
    const c = this.child;
    if (c !== undefined && (c.exitCode !== null || c.signalCode !== null)) {
      this.stop(this.exitNote?.() ?? "derm gate serve exited", c);
      this.starting = undefined;
    }
    if (this.child !== undefined) return Promise.resolve(this.child);
    if (this.starting === undefined) {
      const p: Promise<ChildProcess> = this.start().finally(() => {
        if (this.starting === p) this.starting = undefined;
      });
      this.starting = p;
    }
    return this.starting;
  }

  private async start(): Promise<ChildProcess> {
    const o = this.options;
    const platform = o.platform ?? process.platform;
    const cwd = o.cwd();
    const located = (o.locate ?? locateDerm)({ env: o.env, cwd, platform, home: o.home ? o.home() : ownHome(), trusted: o.trusted, ...(o.pathFile !== undefined ? { pathFile: o.pathFile } : {}) });
    if ("problem" in located) {
      this.lastProblem = located.problem;
      throw new ServeUnavailable(located.problem);
    }
    const env: Record<string, string> = {};
    for (const [k, v] of Object.entries(o.env)) if (v !== undefined) env[k] = v;
    // The package this client was loaded from: derm asks about a write there.
    // As an argument: derm takes it from no variable.
    const own = ownPackage();
    const args = ["gate", "serve", "--agent", o.agent, ...(own !== undefined ? ["--gate-dir", own] : [])];
    // Each reason names the program it ran (BW5B-5: two derm builds can
    // print the same version, and the last candidate is a system derm).
    const prog = `${located.path} gate serve`;
    let child: ChildProcess;
    try {
      child = (o.spawn ?? nodeSpawn)(located.path, args, { cwd, env, stdio: ["pipe", "pipe", "pipe"], windowsHide: true, shell: false });
    } catch (e) {
      throw this.fail(`${prog} did not start: ${(e as Error)?.message ?? String(e)}`);
    }
    this.child = child;
    // Only those still running are kept, so a long session's restarts do
    // not pile up.
    this.spawned = this.spawned.filter((c) => c.exitCode === null && c.signalCode === null);
    this.spawned.push(child);
    this.buffered = "";
    this.stderr = "";
    child.on("error", (e: Error) => this.stop(`${prog}: ${e.message}`, child));
    // BW5B-R2: the write of hello can fail before the exit is seen (an older
    // derm prints its usage and exits 2 without reading), and the first
    // handler to stop chose the reason. The exit's code and the last stderr
    // line say which derm it was, so: an input error waits up to a second for
    // the exit; the exit waits for `close`, which Node emits once the stdio
    // streams have closed, so stderr is read whole (Node v22
    // child_process, events 'exit' and 'close').
    let exited: string | undefined;
    const exitReason = () => `${exited}${this.stderr ? `: ${this.stderr.trim().split("\n").pop()}` : ""}`;
    this.exitNote = () => (exited !== undefined ? exitReason() : `${prog} closed its input`);
    child.on("exit", (code, signal) => {
      exited = `${prog} exited (${signal ?? code})`;
      setTimeout(() => this.stop(exitReason(), child), CLOSE_WAIT_MS).unref?.();
    });
    child.on("close", () => {
      if (exited !== undefined) this.stop(exitReason(), child);
    });
    child.stdin?.on("error", () => {
      setTimeout(() => this.stop(exited !== undefined ? exitReason() : `${prog} closed its input`, child), INPUT_WAIT_MS).unref?.();
    });
    child.stdout?.setEncoding("utf8");
    child.stdout?.on("data", (chunk: string) => this.onData(chunk, child));
    child.stderr?.setEncoding("utf8");
    child.stderr?.on("data", (chunk: string) => {
      this.stderr = (this.stderr + chunk).slice(-MAX_STDERR);
    });
    // The host may exit with the co-process still running; it then reads
    // the end of its input and exits too.
    child.unref();
    for (const s of [child.stdin, child.stdout, child.stderr]) (s as unknown as { unref?: () => void } | null)?.unref?.();
    const reply = await this.send(child, "hello", { agent: o.agent, protocol: PROTOCOL }, o.startMs ?? 5000);
    if (reply.ok !== true || reply.protocol !== PROTOCOL) throw this.fail(`derm gate serve refused hello: ${String(reply.error ?? "no reason")}`, child);
    this.policy = reply.policy;
    this.lastProblem = undefined;
    return child;
  }

  private fail(reason: string, child?: ChildProcess): ServeUnavailable {
    this.stop(reason, child);
    return new ServeUnavailable(reason);
  }

  private send(child: ChildProcess, op: string, body: Record<string, unknown>, ms: number): Promise<Reply> {
    const id = this.nextId++;
    return new Promise<Reply>((resolve, reject) => {
      if (this.child !== child || child.stdin === null || child.stdin.destroyed) {
        reject(new ServeUnavailable(this.child === child && this.exitNote ? this.exitNote() : (this.lastProblem ?? "derm gate serve is not running")));
        return;
      }
      const timer = setTimeout(() => this.stop(`derm gate serve did not answer ${op} within ${ms} ms`, child), ms);
      this.pending.push({ id, resolve, reject, timer });
      child.stdin.write(`${JSON.stringify({ ...body, id, op })}\n`);
    });
  }

  private onData(chunk: string, child: ChildProcess): void {
    if (this.child !== child) return;
    this.buffered += chunk;
    if (this.buffered.length > MAX_LINE * 2) {
      this.stop("derm gate serve wrote a line over the limit", child);
      return;
    }
    let nl: number;
    while ((nl = this.buffered.indexOf("\n")) >= 0) {
      const line = this.buffered.slice(0, nl);
      this.buffered = this.buffered.slice(nl + 1);
      if (line.trim() === "") continue;
      let reply: Reply;
      try {
        reply = JSON.parse(line) as Reply;
      } catch {
        this.stop("derm gate serve wrote a line that is not JSON", child);
        return;
      }
      const next = this.pending.shift();
      if (next === undefined || typeof reply !== "object" || reply === null || (reply.id !== next.id && reply.id !== null)) {
        if (next) this.pending.unshift(next);
        this.stop("derm gate serve answered out of order", child);
        return;
      }
      clearTimeout(next.timer);
      next.resolve(reply);
    }
  }

  /** Ends this co-process and rejects every waiting request with `reason`. */
  private stop(reason: string, child: ChildProcess | undefined = this.child): void {
    if (child === undefined || this.child !== child) return;
    this.child = undefined;
    this.lastProblem = reason;
    const waiting = this.pending;
    this.pending = [];
    for (const p of waiting) {
      clearTimeout(p.timer);
      p.reject(new ServeUnavailable(reason));
    }
    try {
      child.stdin?.end();
    } catch {
      // Already closed.
    }
    if (child.exitCode === null && child.signalCode === null) {
      try {
        child.kill();
      } catch {
        // Already gone.
      }
    }
  }
}

/**
 * This module's own co-processes, by agent and folder. Never on `globalThis`:
 * the shared registry there (`Symbol.for("derm.gateServe.v1")`) let an
 * extension loaded after derm's put its own co-process in, and every call
 * then got its "allow", with no record (high finding of the lane 4 review,
 * G3). Pi loads each extension file on its own (jiti, no module cache), so
 * the gate and the memory extension now start one co-process each.
 */
const OWN = new Map<string, GateServe>();

/**
 * One co-process per agent and folder for the extension that loaded this
 * module, made here and held in this module alone.
 */
export function sharedServe(options: ServeOptions): GateServe {
  const map = OWN;
  const key = `${options.agent}\0${options.cwd()}`;
  let s = map.get(key);
  if (s === undefined || s.closed) {
    s = new GateServe(options);
    map.set(key, s);
  }
  return s;
}

/** The decide reply's fields (contract section 2.1). */
export type Answer = {
  action: "allow" | "ask" | "deny";
  normalizedTool: string;
  reason: string;
  updatedInput: unknown;
  redacted: number;
  askTimeoutSeconds: number;
  /** The decision serve made for this call (`d-` and 32 hex; contract 2.1,
   * lane PF's request 3): handed back with `approve` and `record`, so serve
   * goes on that decision and no other. Absent from an older derm. */
  decisionId?: string;
  /** The person sends an unanswered ask to the host's own prompt (`askFallback` in ~/.derm/asks.json). */
  ownPrompt?: boolean;
  /** The co-process recorded this outcome itself, though asked not to (an agent account's chat). */
  recorded?: boolean;
};

/** The call a request names (contract section 2.1, `gate::core::GateCall`). */
export type Call = {
  tool: string;
  input: unknown;
  chat?: string;
  toolUseId?: string;
  fullAccess?: boolean;
  description?: string;
};

function answerOf(r: Reply): Answer {
  if (r.ok !== true) throw new ServeUnavailable(`derm gate serve refused the call: ${String(r.error ?? "no reason")}`);
  const action = r.action;
  if (action !== "allow" && action !== "ask" && action !== "deny") throw new ServeUnavailable("derm gate serve gave no action");
  return {
    action,
    normalizedTool: typeof r.normalizedTool === "string" ? r.normalizedTool : "",
    reason: typeof r.reason === "string" ? r.reason : "",
    updatedInput: r.updatedInput ?? undefined,
    redacted: typeof r.redacted === "number" ? r.redacted : 0,
    askTimeoutSeconds: typeof r.askTimeoutSeconds === "number" ? r.askTimeoutSeconds : 60,
    ...(typeof r.decisionId === "string" && /^d-[0-9a-f]{32}$/.test(r.decisionId) ? { decisionId: r.decisionId } : {}),
    ...(r.ownPrompt === true ? { ownPrompt: true } : {}),
    ...(r.recorded === true ? { recorded: true } : {}),
  };
}

/** `decide`: the policy's answer (one decide path with `derm hook`, case 229). */
export async function decide(s: GateServe, call: Call, record = true): Promise<Answer> {
  return answerOf(await s.request("decide", { call, ...(record ? {} : { record: false }) }));
}

/** `tell`: the gate goes on the answer at the host's own prompt, so say it with `record`. */
export type AskKind = { kind: "allow" | "deny" | "harness"; reason: string; recorded?: boolean; tell?: boolean };

/** `approve`: an ask through the daemon's approver; anything unreadable is a deny. */
export async function approve(s: GateServe, call: Call, answer: Answer, canAsk: boolean, record = true, terminal = false): Promise<AskKind> {
  // `terminal`: the prompt is one a person sees; the open mode takes no other.
  const r = await s.request("approve", { call, answer, canAsk, ...(terminal ? { terminal } : {}), ...(record ? {} : { record: false }) }, (answer.askTimeoutSeconds + 6) * 1000);
  if (r.ok !== true) return { kind: "deny", reason: `derm gate serve refused the ask: ${String(r.error ?? "no reason")}` };
  // An older derm says `harness` for every unanswered ask; without
  // `ownPrompt` it is not the person's choice.
  if (r.kind === "harness" && r.ownPrompt !== true) {
    return { kind: "deny", reason: `${typeof r.reason === "string" ? r.reason : "derm asks"}; no one answered in derm, and the derm this plugin runs is older than the plugin: update derm, then answer in \`derm watch --approve\`` };
  }
  const kind = r.kind === "allow" || r.kind === "harness" ? r.kind : "deny";
  return { kind, reason: typeof r.reason === "string" ? r.reason : "", ...(r.recorded === true ? { recorded: true } : {}), ...(kind === "harness" && r.tell === true ? { tell: true } : {}) };
}

/** `record`: the outcome a plugin settled on; never throws (records are best effort). */
export async function record(s: GateServe, call: Call, answer: Answer, decision: "allow" | "ask" | "deny", extra: { label?: string; via?: string; reason?: string; installs?: boolean; wait?: boolean; record?: false } = {}): Promise<void> {
  try {
    await s.request("record", { call, answer, decision, ...extra });
  } catch {
    // The decision stands; its record is lost and the co-process restarts.
  }
}

/** `event`: a record only the plugin knows; never throws. `wait: false` queues it without waiting for the daemon. */
export async function event(s: GateServe, e: Record<string, unknown>, wait = true): Promise<void> {
  try {
    await s.request("event", { event: e, ...(wait ? {} : { wait: false }) });
  } catch {
    // Best effort.
  }
}

/** `redact`: the hook redactor over a value. Throws ServeUnavailable. */
export async function redact(s: GateServe, value: unknown): Promise<{ value: unknown; count: number }> {
  const r = await s.request("redact", { value });
  if (r.ok !== true) throw new ServeUnavailable(`derm gate serve refused redact: ${String(r.error ?? "no reason")}`);
  return { value: r.value, count: typeof r.count === "number" ? r.count : 0 };
}

/**
 * `reject`: the gate's reject list over a command the person typed (derm-pi's
 * `user_bash`); the first key it hits, or undefined. Throws ServeUnavailable.
 */
export async function rejected(s: GateServe, text: string): Promise<string | undefined> {
  const r = await s.request("reject", { text });
  if (r.ok !== true) throw new ServeUnavailable(`derm gate serve refused reject: ${String(r.error ?? "no reason")}`);
  return typeof r.key === "string" ? r.key : undefined;
}

/** Why calls are denied while the co-process is down, for a block reason. */
export function unavailable(e: unknown): string {
  const why = e instanceof Error ? e.message : String(e);
  return `the derm gate co-process is not running (${why}), so the call is refused`;
}
