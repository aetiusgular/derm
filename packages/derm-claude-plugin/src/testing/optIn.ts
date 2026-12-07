// Import first: a scratch home whose ~/.derm/asks.json opts in to the
// harness's own prompt, for the tests of what that prompt is asked.
// `links.test.ts` holds the default, a refusal, for every harness.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll } from "vitest";

const home = mkdtempSync(path.join(tmpdir(), "derm-opted-"));
mkdirSync(path.join(home, ".derm"), { mode: 0o700 });
writeFileSync(path.join(home, ".derm", "asks.json"), JSON.stringify({ version: 1, askFallback: "harness" }), { mode: 0o600 });
process.env.HOME = home;
afterAll(() => rmSync(home, { recursive: true, force: true }));
