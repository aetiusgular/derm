// What `derm run` writes for a chat's gate, written by a test: this process
// stands for the `derm run` above the co-process (crates/derm-cli/src/gate/
// given.rs). A gate takes derm's values from that file, never from the
// environment it was started with.
import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

let started: string | undefined;

/** This process's start time, as derm reads it (`peer::start_time`). */
function startTime(): string {
  if (started !== undefined) return started;
  if (process.platform === "linux") {
    const stat = readFileSync("/proc/self/stat", "utf8");
    started = stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19]!;
  } else if (process.platform === "win32") {
    started = execFileSync("powershell", ["-NoProfile", "-Command", `(Get-Process -Id ${process.pid}).StartTime.ToFileTimeUtc()`], { encoding: "utf8" }).trim();
  } else {
    const at = execFileSync("/bin/ps", ["-o", "lstart=", "-p", String(process.pid)], { encoding: "utf8", env: { LC_ALL: "C" } });
    started = String(Date.parse(at.trim()) / 1000);
  }
  return started;
}

const made: string[] = [];
process.on("exit", () => {
  for (const d of made) rmSync(d, { recursive: true, force: true });
});

const isGiven = (k: string) => k.startsWith("DERM_") && !k.startsWith("DERM_TEST_") && k !== "DERM_CLINE_APPROVAL_DIR";

/**
 * `env` with derm's own values moved to a chat file in its home (a scratch
 * home when it names none).
 */
export function given(env: Record<string, string | undefined>): Record<string, string | undefined> {
  let home = env.HOME;
  if (home === undefined || env.DERM_TEST_HOME === undefined) {
    home = mkdtempSync(path.join(tmpdir(), "derm-given-"));
    made.push(home);
  }
  const vars: Record<string, string> = {};
  const rest: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(env)) {
    if (!isGiven(k)) rest[k] = v;
    else if (v !== undefined) vars[k] = v;
  }
  const dir = path.join(home, ".derm", "run", "chats");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  for (const d of [path.join(home, ".derm"), path.dirname(dir), dir]) chmodSync(d, 0o700);
  // One chat for a home: the last session a test opened there.
  const chat = "test";
  const file = path.join(dir, `${chat}.json`);
  rmSync(file, { force: true });
  // `start` as text: a Windows time is past what a JavaScript number holds.
  writeFileSync(file, `{"version":1,"chat":"${chat}","pid":${process.pid},"start":${startTime()},"vars":${JSON.stringify(vars)}}`, { mode: 0o600 });
  return { ...rest, DERM_TEST_HOME: "env", HOME: home, USERPROFILE: home };
}
