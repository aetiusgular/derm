import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { scratchEnv } from "./given.ts";

// tests/cli-contract/lib/testHome.mjs, with a made-up Codex and a made-up
// build folder: no derm and no model runs here.
const contract = fileURLToPath(new URL("../../../../tests/cli-contract/", import.meta.url));
const root = mkdtempSync(path.join(tmpdir(), "derm-live-guard-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const file = (name: string, text: string) => {
  writeFileSync(path.join(root, name), text);
  chmodSync(path.join(root, name), 0o755);
  return path.join(root, name);
};
const env = { ...scratchEnv(), DERM_TEST_HOME: undefined, DERM_BIN: file("derm", "#!/bin/sh\n"), CLI_CONTRACT_TMP: root };

describe.skipIf(process.platform === "win32")("the live checks and derm's test-home guard", () => {
  it("a process started with a HOME gets DERM_TEST_HOME=env", () => {
    const script = [
      `import ${JSON.stringify(path.join(contract, "lib/testHome.mjs"))};`,
      'import { spawnSync } from "node:child_process";',
      'const of = (env) => spawnSync("/usr/bin/env", [], { env, encoding: "utf8" }).stdout.trim().split("\\n").filter((l) => !l.startsWith("__CF")).join("\\n");',
      'process.stdout.write(JSON.stringify([of({ HOME: "/x" }), of({ A: "1" }), of({ HOME: "/x", DERM_TEST_HOME: "record" })]));',
    ].join("\n");
    const out = execFileSync(process.execPath, ["--input-type=module", "-e", script], { encoding: "utf8", env: env as NodeJS.ProcessEnv });
    expect(JSON.parse(out)).toEqual(["HOME=/x\nDERM_TEST_HOME=env", "A=1", "HOME=/x\nDERM_TEST_HOME=record"]);
  });
  it("V-1: the Claude Code run checks keep the daemon's data in their HOME", async () => {
    const { box } = await import(path.join(contract, "checks/5bF/runGate.mjs"));
    const prev = process.env.CLI_CONTRACT_TMP;
    process.env.CLI_CONTRACT_TMP = root;
    try {
      const d = box("v1");
      expect(path.relative(d.home, d.data).startsWith("..")).toBe(false);
    } finally {
      if (prev === undefined) delete process.env.CLI_CONTRACT_TMP;
      else process.env.CLI_CONTRACT_TMP = prev;
    }
  });
  it("a check during which the guard stopped a derm is an error", () => {
    const codex = file("codex", `#!/bin/sh\n[ "$1" = --version ] && { echo codex-cli 0.0.0; exit 0; }\nprintf x >>${root}/.derm-guard-stopped\nexec cat >/dev/null\n`);
    const r = spawnSync(process.execPath, [path.join(contract, "run.mjs"), "--codex", codex, "--only", "check-3", "--timeout", "3"], { encoding: "utf8", env: env as NodeJS.ProcessEnv });
    expect(r.stdout + r.stderr).toMatch(/ERROR check-3.*derm stopped at its test-home guard/);
    expect(r.status).toBe(1);
  }, 30_000);
});
