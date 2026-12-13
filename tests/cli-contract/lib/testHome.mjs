// derm's test-home guard and the live checks (Tony, 8 Dec 2026). A debug derm
// in a Cargo build folder runs only with DERM_TEST_HOME=env and a scratch HOME
// (crates/derm-core/src/runtime.rs, guard). The checks give their harness a
// scratch HOME; this adds the variable to each process they start with one.
//
// A harness may not pass the variable on. derm then stops with exit 2, which
// some harnesses take as a block, so a check for a blocked call could pass for
// that reason. The guard leaves a mark in the build folder: stops() counts
// them, and run.mjs makes such a check an error.
import child_process from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
import { statSync } from "node:fs";
import path from "node:path";
import { dermBin } from "./dermBin.mjs";

for (const name of ["spawn", "spawnSync", "execFile", "execFileSync", "exec", "execSync"]) {
  const start = child_process[name];
  child_process[name] = (...args) =>
    start(...args.map((a) => (a && typeof a === "object" && a.env?.HOME && a.env.DERM_TEST_HOME === undefined ? { ...a, env: { ...a.env, DERM_TEST_HOME: "env" } } : a)));
}
syncBuiltinESMExports();

const root = path.resolve(import.meta.dirname, "..", "..", "..");
const folders = new Set([path.join(root, "target", "debug"), ...(dermBin() ? [path.dirname(dermBin())] : [])]);

/** How often the guard has stopped a derm of these build folders. */
export function stops() {
  let n = 0;
  for (const d of folders) n += statSync(path.join(d, ".derm-guard-stopped"), { throwIfNoEntry: false })?.size ?? 0;
  return n;
}
