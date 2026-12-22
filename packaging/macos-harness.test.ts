// G2a line 4 (lane_2_rootcopies_research.md section 6 S2 (b), review C4; the
// open item of section 12): CI's stand-in harnesses reach only the test
// build, and install.sh reads the --derm it is given once.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { expect, it } from "vitest";

const root = new URL("../", import.meta.url).pathname;
const read = (f: string) => readFileSync(join(root, f), "utf8").replaceAll("\r", "");

function rustFiles(dir: string): string[] {
  return readdirSync(join(root, dir)).flatMap((n) => {
    const p = join(dir, n);
    if (n === "target" || n === "node_modules") return [];
    if (statSync(join(root, p)).isDirectory()) return rustFiles(p);
    return p.endsWith(".rs") ? [p] : [];
  });
}

const PINS = "crates/derm-cli/src/agents/macos/harness_pins.rs";

it("only the pins' module, of every Rust source, names CI's stand-ins", () => {
  const naming = rustFiles("crates").filter((f) => read(f).includes("standin/"));
  expect(naming).toEqual([PINS]);
});

// G2b lane L-B (changed assertion, recorded): codex-probe.sh, PR-4b's steps
// on Codex's own home, is the fourth.
it("every stand-in is included under the test feature alone, four of them", () => {
  const text = read(PINS);
  const start = text.indexOf('#[cfg(feature = "macos-accounts-test")]\npub(crate) const STANDINS');
  expect(start).toBeGreaterThan(-1);
  const end = text.indexOf("\n];\n", start);
  expect(end).toBeGreaterThan(start);
  const block = text.slice(start, end);
  expect(block.match(/include_bytes!\("[^"]*\/standin\/[^"]*"\)/g)).toHaveLength(4);
  // No stand-in byte or name outside that block.
  const rest = text.slice(0, start) + text.slice(end);
  expect(rest).not.toMatch(/include_bytes!|standin\//);
  // A default build's table is the empty one.
  expect(rest).toMatch(/#\[cfg\(not\(feature = "macos-accounts-test"\)\)\]\npub\(crate\) const STANDINS: &\[\(&str, &\[u8\]\)\] = &\[\];/);
});

it("install.sh opens the --derm it is given once (root-macos.sh's once_block shows the bytes)", () => {
  const sh = read("packaging/macos/agent-user/install.sh");
  expect(sh.match(/<"\$DERM"/g)).toHaveLength(1);
});
