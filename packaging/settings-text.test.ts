// A page that gives a setting for ~/.derm/settings.json gives a whole file:
// derm ignores a file with no "version": 1, all of it (contracts/
// settings.schema.json).
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Ajv2020 } from "ajv/dist/2020.js";
import { describe, expect, it } from "vitest";

const root = fileURLToPath(new URL("../", import.meta.url));
const text = (p: string) => readFileSync(root + p, "utf8");
const schema = JSON.parse(text("contracts/settings.schema.json"));
const valid = new Ajv2020({ strict: false }).compile(schema);
const KEYS = [...Object.keys(schema.properties).filter((k) => k !== "version"), "pi"];

// The pages a person reads. The release notes tell what a version did.
const PAGES = execFileSync("git", ["ls-files", "README.md", "docs/*.md", "packages/*/README.md", "packaging/*README.md", "library/*.md"], { cwd: root, encoding: "utf8" })
  .split("\n")
  .filter((p) => p !== "" && !p.startsWith("docs/evidence/") && p !== "docs/release-notes.md");

/** The JSON objects in `line` that start with a version, placeholders filled. */
function files(line: string): string[] {
  const out: string[] = [];
  for (let i = line.indexOf('{"version": 1'); i >= 0; i = line.indexOf('{"version": 1', i + 1)) {
    let depth = 0;
    let j = i;
    do depth += line[j] === "{" ? 1 : line[j] === "}" ? -1 : 0;
    while (depth > 0 && ++j < line.length);
    out.push(line.slice(i, j + 1).replace(/\bN\b/, "7").replace("<slug>", "max"));
  }
  return out;
}

const lines = PAGES.flatMap((p) => text(p).split("\n").map((line, i) => ({ at: `${p}:${i + 1}`, line })));
// `"tap": {`, with nothing before it that makes it part of a whole file.
const bare = new RegExp(`(?<!, )"(${KEYS.join("|")})": \\{`);
const named = new RegExp("`(" + KEYS.join("|") + ")\\.[a-zA-Z]+`");
// Lines that name the file or a key and give nothing to write.
const ONLY_NAMED = [
  /`tap\.upstreams`\) are read and not used yet/,
  /`installs\.check` in `~\/\.derm\/settings\.json` stays off/,
  /an `agents\.default` in `~\/\.derm\/settings\.json` with `--boundary none`.* refuse/,
];

describe("a page that gives a setting gives a whole file", () => {
  it("finds the pages", () => {
    expect(PAGES).toContain("docs/privacy.md");
    expect(PAGES).toContain("packages/derm-pi/README.md");
    expect(PAGES).toContain("packaging/linux/agent-user/README.md");
  });

  it("no page gives a key of the file without its version", () => {
    const mine = lines.filter(({ line }) => line.includes(".derm/settings.json") && bare.test(line));
    expect(mine.map((l) => l.at)).toEqual([]);
  });

  it("every line that names a setting in the file gives a whole one", () => {
    const mine = lines.filter(({ line }) => line.includes(".derm/settings.json") && named.test(line));
    const left = mine.filter(({ line }) => files(line).length === 0 && !ONLY_NAMED.some((r) => r.test(line)));
    expect(left.map((l) => l.at)).toEqual([]);
  });

  it("every file a page gives holds against the schema", () => {
    const given = lines.flatMap(({ at, line }) => files(line).map((f) => ({ at, line, f }))).filter(({ f }) => KEYS.some((k) => f.includes(`"${k}"`)));
    expect(given.length).toBeGreaterThan(5);
    for (const { at, line, f } of given) {
      // derm-pi reads a key of its own that the schema does not have: there
      // the page has to say what derm does with such a file.
      if ("pi" in JSON.parse(f)) expect(line, at).toMatch(/derm itself does not know the `pi` key and ignores the whole file/);
      else expect(valid(JSON.parse(f)), `${at}: ${f}`).toBe(true);
    }
  });

  it.each(["docs/privacy.md", "docs/install/setup.md", "packages/derm-pi/README.md", "packaging/linux/agent-user/README.md", "docs/permissions.md"])("%s says what a file that is there already needs", (p) => {
    expect(text(p)).toMatch(/a file you have needs `"version": 1` too/i);
  });
});
