// ci.yml's `musl` job runs release.yml's own musl commands (finding M-6,
// review M6R-3): the same targets, packages and tests, or a release can break
// where CI is green.
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";

const read = (f: string) => readFileSync(new URL(`../.github/workflows/${f}`, import.meta.url), "utf8").replaceAll("\r", "");
const all = (s: string, re: RegExp) => [...s.matchAll(re)].map((m) => m[1].trim());

it("ci.yml builds and tests what release.yml does for musl", () => {
  const release = read("release.yml");
  const job = read("ci.yml").split("\n  musl:\n")[1].split("\n  rust-macos:\n")[0];
  const cases: [RegExp, RegExp][] = [
    [/^ +TARGET: (\S+-musl)$/gm, /- target: (.+)/g],
    [/cargo build --release --locked --target "\$TARGET" (.+)/g, /^ +build: (.+)/gm],
    [/cargo test --locked --target "\$TARGET" (.+?) 2>&1/g, /^ +test: (.+)/gm],
  ];
  for (const [theirs, ours] of cases) {
    const want = all(release, theirs);
    expect(want).toHaveLength(2);
    expect(all(job, ours)).toEqual(want);
  }
});
