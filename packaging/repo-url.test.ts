// The repository is github.com/aetiusgular/derm, its Homebrew tap
// aetiusgular/tap (the repository aetiusgular/homebrew-tap; `brew tap
// <user>/<repository>` clones https://github.com/<user>/homebrew-<repository>,
// Homebrew's docs/Taps.md). Anything a user or a build follows to fetch,
// clone, install, file an issue or read the docs names them by these names,
// not by one that GitHub forwards. Some texts named another login, opone111:
// a line that still does would lead a reader, `brew` or a plugin's install to
// a place that is not derm's. So that login stands nowhere, in no spelling and
// for no purpose, but in the lines listed in LEAVE, each with its reason.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SELF = "packaging/repo-url.test.ts";

// The login itself, wherever it stands: a repository's or a tap's owner, a
// profile, an owner in code, a namespace. A first letter written as `%6f` or
// `%4f` is found too.
const OTHER_ERE = "(o|%[46]f)pone111";

type Leave = { path: RegExp; line?: RegExp; reason: string };
type Hit = { file: string; n: number; line: string };

const LEAVE: Leave[] = [
  {
    path: /^library\/publish\/verify\.ts$/,
    line: /^export const RETIRED_LOGINS: readonly string\[\] = \["opone111"\];$/,
    reason: "the list of logins the library refuses",
  },
  {
    path: /^library\/publish\/publish\.test\.ts$/,
    reason: "tests that the library refuses it, in each spelling",
  },
  {
    path: /^library\/takedown\/takedown\.test\.ts$/,
    line: /^    for \(const owner of \["opone111", "mallory"\]\) \{$/,
    reason: "tests that a report from there is refused",
  },
  {
    path: /^crates\/derm-cli\/src\/watch\/register\.rs$/,
    line: /^            "\[marketplaces\.derm\]\\nsource_type = \\"git\\"\\nsource = \\"https:\/\/github\.com\/opone111\/derm(\.git)?\\"\\n",$/,
    reason: "tests that a Codex marketplace from there is not derm's",
  },
  {
    path: /^scripts\/auto\/mac\/(g2a-bridge\.pin|root-block\.sh|steps\/g2a-bridge|test_mac_runner\.py)$/,
    line: /repos?[ /]opone111\/|^# of opone111\/derm, by its id/,
    reason: "the block as it is installed, its pin and their tests: a new block changes them together",
  },
];

// `git grep -E` (any case) over the tree, or over `text` as one file.
function grep(pattern: string, text?: string): Hit[] {
  const inText = text !== undefined;
  const cwd = inText ? mkdtempSync(join(tmpdir(), "derm-repo-url-")) : ROOT;
  if (inText) writeFileSync(join(cwd, "f.txt"), text);
  const where = inText ? ["f.txt"] : [".", `:!${SELF}`];
  let out: string;
  try {
    out = execFileSync("git", ["grep", ...(inText ? ["--no-index"] : []), "-n", "-I", "-i", "-E", pattern, "--", ...where], { cwd, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  } catch (e) {
    // git grep exits 1 when nothing matches.
    if ((e as { status?: number }).status === 1) return [];
    throw e;
  }
  return out.split("\n").filter(Boolean).map((l) => {
    const m = /^([^:]+):(\d+):(.*)$/.exec(l)!;
    return { file: m[1]!, n: Number(m[2]), line: m[3]! };
  });
}
const lines = (pattern: string, all: string[]) => grep(pattern, all.join("\n") + "\n").map((h) => h.n);
const leaves = (l: Leave, h: Hit) => l.path.test(h.file) && (!l.line || l.line.test(h.line));
const show = (h: Hit) => `${h.file}:${h.n}: ${h.line.trim().slice(0, 160)}`;

describe("the login opone111", () => {
  const all = grep(OTHER_ERE);

  it("stands nowhere but where it is refused", () => {
    const wrong = all.filter((h) => !LEAVE.some((l) => leaves(l, h))).map(show);
    expect(wrong, wrong.join("\n")).toEqual([]);
  });

  it.each(LEAVE.map((l) => [l.path.source, l] as const))("leave entry %s still matches a line", (_, l) => {
    expect(all.some((h) => leaves(l, h))).toBe(true);
  });

  it("is found in each spelling", () => {
    const spellings = [
      // The repository: plain, as a regular expression has it, URL-encoded, in an alternation.
      "https://github.com/opone111/derm",
      "/^https:\\/\\/github\\.com\\/opone111\\/derm\\//",
      "https%3A%2F%2Fgithub.com%2Fopone111%2Fderm",
      "https%3a%2f%2fgithub.com%2fopone111%2fderm",
      "/opone111\\/(tk|derm)\\/issues/",
      "/(?:opone111|aetiusgular)\\/(?:tk|derm)\\/issues/",
      "https://github.com/%6Fpone111/derm",
      "https://github.com/%4FPONE111/derm",
      "git@github.com:Opone111/derm.git",
      // The tap.
      "brew install opone111/tap/derm",
      "https://github.com/OPONE111/Homebrew-Tap",
      "/github\\.com\\/opone111\\/homebrew\\-tap/",
      "opone111%2ftap%2fderm",
      // An owner in code.
      'export const LIBRARY_OWNER = "opone111";',
      'if (["aetiusgular", "opone111"].includes(a)) {',
      "  case\"opone111\": return true;",
      'const owner = login ?? "opone111";',
      // A profile, a namespace.
      "see github.com/opone111)",
      '"namespace": "io.github.opone111",',
    ];
    expect(lines(OTHER_ERE, spellings)).toEqual(spellings.map((_, i) => i + 1));
    expect(lines(OTHER_ERE, ["https://github.com/aetiusgular/derm", "brew install aetiusgular/tap/derm", "one111"])).toEqual([]);
  });
});

// Any other owner's name would be as wrong: what names a repository `derm` on
// GitHub, or a tap that derm is installed from, names aetiusgular's.
const REPO_ERE = "github\\.com/[a-z0-9-]+/derm([^a-z0-9-]|$)";
const TAP_ERE = "[a-z0-9-]+/tap/derm([^a-z0-9-]|$)";

describe("the repository and its tap", () => {
  const owners = (pattern: string, re: RegExp) =>
    grep(pattern)
      // Tests name strangers' on purpose.
      .filter((h) => !/\.test\.(ts|mjs)$|(^|\/)(gate_)?tests\.rs$|(^|\/)test_[a-z_]+\.py$/.test(h.file) && !LEAVE.some((l) => leaves(l, h)))
      .flatMap((h) => [...h.line.matchAll(re)].filter((m) => m[1]!.toLowerCase() !== "aetiusgular").map(() => show(h)));

  it("are aetiusgular's wherever they are named", () => {
    const wrong = [
      ...owners(REPO_ERE, /github\.com\/([a-z0-9-]+)\/derm(?![a-z0-9-])/gi).filter((l) => !/^crates\/derm-cli\/src\/watch\/register\.rs:.*evil-x/.test(l)),
      ...owners(TAP_ERE, /([a-z0-9-]+)\/tap\/derm(?![a-z0-9-])/gi),
    ];
    expect(wrong, wrong.join("\n")).toEqual([]);
  });

  it.each([
    ["README.md", ["brew install aetiusgular/tap/derm", "https://github.com/aetiusgular/derm/releases"]],
    ["docs/install/macos.md", ["`aetiusgular/homebrew-tap`", "brew install aetiusgular/tap/derm", "brew upgrade aetiusgular/tap/derm"]],
    ["docs/install/linux.md", ["--repo aetiusgular/derm"]],
    ["docs/install/agents.md", ["git clone https://github.com/aetiusgular/derm", "claude plugin marketplace add 'aetiusgular/derm#v<version>'", "codex plugin marketplace add aetiusgular/derm --ref v<version>"]],
    ["docs/llms.txt", ["https://github.com/aetiusgular/derm/blob/main/docs/README.md"]],
    ["packaging/homebrew/derm.rb.in", ["https://github.com/aetiusgular/derm/releases/download/v@VERSION@/", "aetiusgular/homebrew-tap"]],
    ["crates/derm-cli/src/connect/gates.json", ["claude plugin marketplace add aetiusgular/derm", "codex plugin marketplace add aetiusgular/derm --ref v{version}"]],
    [".claude-plugin/marketplace.json", ["claude plugin marketplace add aetiusgular/derm"]],
    ["Cargo.toml", ['repository = "https://github.com/aetiusgular/derm"']],
  ])("%s names them", (file, all) => {
    const text = readFileSync(join(ROOT, file), "utf8");
    for (const s of all) expect(text, s).toContain(s);
  });
});
