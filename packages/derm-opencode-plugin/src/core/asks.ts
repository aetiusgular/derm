// The person's choice in ~/.derm/asks.json: what becomes of an ask no
// approver answered (contracts/policy.md section 5). It has a file of its own
// because a derm that does not know a key of the policy refuses the whole
// policy, and one that does not know this file never opens it. Canonical
// copy: packages/derm-claude-plugin/src/core/; derm-pi carries the same bytes.

import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, realpathSync, statSync } from "node:fs";
import { userInfo } from "node:os";
import path from "node:path";

const MAX_BYTES = 16 * 1024;

/** The problem both policy loaders give for a file that is not there. */
export const NO_POLICY_FILE = "no policy file";

/** That problem with the file it is about, when `DERM_POLICY` (`variable`) is set. */
export function missingPolicy(problem: string, variable: string | undefined): string {
  if (problem !== NO_POLICY_FILE || variable === undefined) return problem;
  if (variable.trim() === "") return `${problem} (DERM_POLICY is set, and empty)`;
  return `${problem} at ${variable.replace(/[\p{C}\p{Zl}\p{Zp}]/gu, "?").slice(0, 300)}, which DERM_POLICY names`;
}

/** What a refused ask says to do next, on every harness. */
export const START_WITH_DERM = "; to answer it yourself, start the agent with `derm run --boundary none` and keep `derm watch --approve` open in your own terminal, or decide it with a rule in your policy (~/.derm/policy.json, or the file DERM_POLICY names)";
export const OPEN_AN_APPROVER = "; to answer it yourself, open `derm watch --approve` in your own terminal, then try again";
/** Under srt and sbx no approver can be reached. */
export const RULE_ONLY = "; derm's approver cannot be reached from this sandbox, so decide it with a rule in your policy (~/.derm/policy.json, or the file DERM_POLICY names), outside this chat";

/** The next step when the daemon was not reached. `DERM_BOUNDARY` picks words only. */
export function notReached(env: Record<string, string | undefined> = process.env): string {
  return env.DERM_BOUNDARY === "srt" || env.DERM_BOUNDARY === "sbx" ? RULE_ONLY : START_WITH_DERM;
}

function proc(name: string): string {
  try {
    return readFileSync(`/proc/self/${name}`, "utf8");
  } catch {
    return "";
  }
}

/**
 * Whether `file` is the person's here. Under srt on Linux ~/.derm is a tmpfs
 * of the sandbox that the agent can write, and only a file srt bound in
 * (`derm run` lists it) is the person's.
 */
export function fromThePerson(home: string, file: string, read: (name: string) => string = proc): boolean {
  if (process.platform !== "linux") return true;
  const real = (p: string) => {
    try {
      return realpathSync(p);
    } catch {
      return p;
    }
  };
  const derm = real(path.join(home, ".derm"));
  const mounts = read("mountinfo")
    .split("\n")
    .map((l) => ({ at: (l.split(" ")[4] ?? "").replace(/\\([0-7]{3})/g, (_, o: string) => String.fromCharCode(parseInt(o, 8))), type: l.split(" - ")[1]?.split(" ")[0] }));
  const hidden = mounts.some((m) => m.type === "tmpfs" && (m.at === derm || m.at.startsWith(`${derm}/`)));
  const links = read("net/dev").split("\n").slice(2).map((l) => (l.split(":")[0] ?? "").trim()).filter((n) => n !== "");
  const loopbackOnly = links.length > 0 && links.every((n) => n === "lo");
  return (!hidden && !loopbackOnly) || mounts.some((m) => m.at === real(file));
}

/**
 * Whether the person sends an ask no approver answered to the agent's own
 * prompt: `{"version": 1, "askFallback": "harness"}` and no other key, in a
 * plain file of theirs with one name that no one else can write, in a folder
 * no one else can write. Anything else is no.
 */
export function asksGoToTheHarness(home: string, read?: (name: string) => string): boolean {
  const uid = process.getuid?.();
  const derm = path.join(home, ".derm");
  const file = path.join(derm, "asks.json");
  try {
    if (uid === undefined || !path.isAbsolute(home)) return false;
    lstatSync(file); // Not there for almost everyone.
    if (!fromThePerson(home, file, read)) return false;
    const d = statSync(derm);
    if (!d.isDirectory() || d.uid !== uid || (d.mode & 0o022) !== 0) return false;
    const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const s = fstatSync(fd);
      if (!s.isFile() || s.nlink !== 1 || s.uid !== uid || (s.mode & 0o022) !== 0 || s.size > MAX_BYTES) return false;
      const v: unknown = JSON.parse(readFileSync(fd, "utf8"));
      if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
      const o = v as Record<string, unknown>;
      return Object.keys(o).every((k) => k === "version" || k === "askFallback") && o.version === 1 && o.askFallback === "harness";
    } finally {
      closeSync(fd);
    }
  } catch {
    return false;
  }
}

/**
 * Whether there is no policy at all: none named elsewhere, and nothing at
 * ~/.derm/policy.json, not even a link that leads nowhere.
 */
function noPolicyFile(policy: { home: string; file: string | undefined; problem: string | undefined }): boolean {
  const own = path.join(policy.home, ".derm", "policy.json");
  if (policy.problem !== NO_POLICY_FILE || policy.file !== own) return false;
  try {
    lstatSync(own);
    return false;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ENOENT";
  }
}

/**
 * The one place that decides whether an ask no approver answered goes to the
 * agent's own prompt, for every harness. `problem` says why the policy was
 * not used.
 * - A policy that loaded: only for a person who opted in (~/.derm/asks.json).
 * - One that is there and cannot be used may hold a deny: no.
 * - None at all: yes. Every call is an ask then, and the person has written
 *   no rule yet. "None" must be plain: not in a sandbox, which can hide the
 *   file; not behind a ~/.derm that leads nowhere; not with `DERM_POLICY` set,
 *   even to an empty value (the problem then says so, `missingPolicy`); and
 *   none in the account's own home either. A project can set both variables.
 */
export function unansweredAskGoesToTheHarness(
  policy: { home: string; file: string | undefined; problem: string | undefined },
  optedIn: () => boolean = () => asksGoToTheHarness(policy.home),
  here: { read?: (name: string) => string; account?: string; boundary?: string | undefined } = { boundary: process.env.DERM_BOUNDARY },
): boolean {
  if (policy.problem === undefined) return optedIn();
  if (!noPolicyFile(policy)) return false;
  if (optedIn()) return true;
  if (here.boundary === "srt" || here.boundary === "sbx") return false;
  try {
    return [policy.home, here.account ?? userInfo().homedir].every((home) => {
      const derm = path.join(home, ".derm");
      const file = path.join(derm, "policy.json");
      const link = lstatSync(derm, { throwIfNoEntry: false })?.isSymbolicLink() === true;
      if (link) statSync(derm);
      return lstatSync(file, { throwIfNoEntry: false }) === undefined && fromThePerson(home, file, here.read);
    });
  } catch {
    return false;
  }
}
