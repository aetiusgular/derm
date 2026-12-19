// The repository moved from github.com/aetiusgular/derm to
// github.com/opone111/derm (launch contract L1, before 0.3.0). Anything a
// user or a build follows to fetch, clone, install, file an issue or read the
// docs names the new place. What still names the old one is either an
// identifier that is not followed as a link (an npm scope, a reverse-DNS
// name) or one of the files listed in LEAVE below, each with its reason.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const OLD = "aetiusgular/derm";

// Identifiers, not links: removed from a line before it is checked.
//   @aetiusgular/derm-*          npm package names (the scope is the
//                                packages' identity; derm and its tests
//                                recognise the gates by it)
//   io.github.aetiusgular/derm-* reverse-DNS names (MCP registry name, sbx
//                                kit `provides`), pinned by Rust tests
const IDENTIFIERS = [/@aetiusgular\/derm-[a-z0-9-]*/g, /io\.github\.aetiusgular\/derm-[A-Za-z0-9@_-]*/g];

// What `git grep -E` looks for, also used as a JavaScript RegExp: plain,
// the regex-escaped slash (aetiusgular\/derm, as code writes it), and an
// alternation over the repository name, aetiusgular\/(derm|tk) or
// aetiusgular\/(?:tk|derm), and a URL-encoded slash, aetiusgular%2Fderm.
const DERM_ERE = "aetiusgular(\\\\)?(/|%2[fF])(\\((\\?:)?([A-Za-z0-9_.-]*\\|)*)?derm";

// git grep -E with `pattern` over `text` as one file: the matching line numbers.
function grepText(pattern: string, text: string, ignoreCase: boolean): number[] {
  const dir = mkdtempSync(join(tmpdir(), "derm-repo-url-"));
  writeFileSync(join(dir, "f.txt"), text);
  try {
    const out = execFileSync("git", ["grep", "--no-index", "-n", "-I", ...(ignoreCase ? ["-i"] : []), "-E", pattern, "--", "f.txt"], { cwd: dir, encoding: "utf8" });
    return out.split("\n").filter(Boolean).map((l) => Number(/^f\.txt:(\d+):/.exec(l)![1]));
  } catch (e) {
    if ((e as { status?: number }).status === 1) return [];
    throw e;
  }
}

// The `# ` heading line `n` (1-based) of `text` falls under, or "". A `# `
// line inside fenced code (a shell comment) is not a heading; a fence closes
// with the same character, at least as many times (CommonMark).
function headingIn(text: string, n: number): string {
  const lines = text.split("\n");
  let heading = "";
  let fence: { ch: string; len: number } | undefined;
  for (let i = 0; i < Math.min(n, lines.length); i++) {
    const l = lines[i]!;
    const m = /^[ \t]*(`{3,}|~{3,})(.*)$/.exec(l);
    if (fence) {
      if (m && m[1]![0] === fence.ch && m[1]!.length >= fence.len && m[2]!.trim() === "") fence = undefined;
    } else if (m) fence = { ch: m[1]![0]!, len: m[1]!.length };
    else if (/^# /.test(l)) heading = l;
  }
  return heading;
}
const headingOf = (file: string, n: number) => headingIn(readFileSync(join(ROOT, file), "utf8"), n);

// A release-notes heading for a release up to 0.2.x.
const upTo02 = (heading: string) => {
  const m = /^# derm v(\d+)\.(\d+)\.\d+/.exec(heading);
  return !!m && Number(m[1]) === 0 && Number(m[2]) <= 2;
};

type Leave = { path: RegExp; line?: RegExp; section?: (heading: string) => boolean; reason: string };
type Hit = { file: string; n: number; line: string };

// Whether `l` leaves line `n` of `file` (its text `text`, read when not given).
function leaves(l: Leave, h: Hit, text?: string): boolean {
  return l.path.test(h.file) && (!l.line || l.line.test(h.line)) && (!l.section || l.section(text === undefined ? headingOf(h.file, h.n) : headingIn(text, h.n)));
}

// The (leave) class. `line`, when given, is what each remaining line must
// match; `section`, when given, what the `# ` heading above it must be;
// without either the whole file is left.
const LEAVE: Leave[] = [
  {
    path: /^contracts\/(shapes\/)?[a-z0-9.-]+\.schema\.json$/,
    line: /"\$id": "https:\/\/github\.com\/aetiusgular\/derm\/contracts\//,
    reason: "JSON Schema $id: a name, not fetched; a contract change (class C, Tony)",
  },
  {
    path: /^contracts\/contracts\.test\.ts$/,
    line: /const base = "https:\/\/github\.com\/aetiusgular\/derm\/contracts\/"/,
    reason: "the contracts' $id base, tied to the $ids above",
  },
  {
    path: /^library\/schema\/[a-z0-9-]+\.schema\.json$/,
    line: /"\$(id|ref)": "https:\/\/github\.com\/aetiusgular\/derm\/(library\/schema|contracts)\//,
    reason: "library schema $id, and $ref to contracts/entry.schema.json's $id: names resolved inside ajv, not fetched",
  },
  {
    path: /^library\/validate\/schemas\.ts$/,
    line: /https:\/\/github\.com\/aetiusgular\/derm\/(library\/schema|contracts\/shapes)\//,
    reason: "looks the schemas up by their $id",
  },
  {
    path: /^library\/validate\/catalog\.ts$/,
    line: /^const DERM_REPO_URLS = /,
    reason: "still accepts manifests written before the move (beside the new URL)",
  },
  {
    path: /^library\/takedown\/takedown\.ts$/,
    line: /^const ISSUE_URL = \/\^https:\\\/\\\/github\\\.com\\\/\(\?:opone111\\\/derm\|aetiusgular\\\/\(\?:derm\|tk\)\)\\\/issues/,
    reason: "still accepts a report filed at the old repository's issues (beside the new one)",
  },
  {
    path: /^library\/takedown\/takedown\.test\.ts$/,
    line: /^  \/\^\\\| .*https:\\\/\\\/github\\\.com\\\/\(opone111\\\/derm\|aetiusgular\\\/\(derm\|tk\)\)\\\/issues/,
    reason: "LOG_ROW: library/TAKEDOWNS.md rows written before the move link the old repository's issues",
  },
  {
    path: /^crates\/derm-cli\/src\/watch\/register\.rs$/,
    line: /"https:\/\/github\.com\/aetiusgular\/derm(\.git)?(\.evil-x\.example)?\\?"/,
    reason: "a Codex config.toml written by an earlier release names the old URL; it is still derm's marketplace (and its tests)",
  },
  {
    path: /^library\/publish\/publish\.test\.ts$/,
    line: /^    "[^"]*",$/,
    reason: "test data: the old URL in each spelling, which library/publish/verify.ts must refuse in a git package (namesRetiredRepo)",
  },
  {
    path: /^contracts\/fixtures\//,
    reason: "contract fixtures pin exact bytes (class C)",
  },
  {
    path: /^macos\/activity-collector\/tests\/fixtures\//,
    reason: "recorded, not hand-written (rules 9.12): names the repository the probe ran in",
  },
  {
    path: /^docs\/release-notes\.md$/,
    section: upTo02,
    reason: "historical: the install lines of releases 0.1.x to 0.2.x as they shipped; notes from 0.3.0 on name opone111/derm",
  },
];

function hits(): Hit[] {
  let out = "";
  try {
    out = execFileSync("git", ["grep", "-n", "-I", "-E", DERM_ERE], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  } catch (e) {
    // git grep exits 1 when nothing matches.
    if ((e as { status?: number }).status === 1) return [];
    throw e;
  }
  return out
    .split("\n")
    .filter(Boolean)
    .map((l) => {
      const m = /^([^:]+):(\d+):(.*)$/.exec(l)!;
      return { file: m[1]!, n: Number(m[2]), line: m[3]! };
    })
    // This file names the old repository on purpose.
    .filter((h) => h.file !== "packaging/repo-url.test.ts");
}

// Whether a line still names the old repository once its spellings are
// made plain and the identifiers are taken out.
function namesOldRepo(line: string): boolean {
  let rest = line.replace(/aetiusgular(\\\/|%2f)/gi, "aetiusgular/");
  // An alternation names each of its repositories.
  rest = rest.replace(/aetiusgular\/\((?:\?:)?([A-Za-z0-9_.|-]+)\)/g, (_, alts: string) => alts.split("|").map((a) => `aetiusgular/${a}`).join(" "));
  for (const re of IDENTIFIERS) rest = rest.replace(re, "");
  return rest.includes(OLD);
}

describe("the repository's URL", () => {
  const all = hits();

  it("is opone111/derm wherever it is followed", () => {
    const wrong: string[] = [];
    for (const h of all) {
      if (!namesOldRepo(h.line)) continue;
      if (LEAVE.some((l) => leaves(l, h))) continue;
      wrong.push(`${h.file}:${h.n}: ${h.line.trim().slice(0, 160)}`);
    }
    expect(wrong, wrong.join("\n")).toEqual([]);
  });

  it.each(LEAVE.map((l) => [l.path.source, l] as const))("leave entry %s still matches a file", (_, l) => {
    expect(all.some((h) => leaves(l, h))).toBe(true);
  });

  // The LEAVE entry for library/publish/publish.test.ts is a line shape
  // (review of fix round 5, L1): pin what it leaves to the items of that
  // file's two spellings lists, so an old URL anywhere else in the file,
  // even in the same shape, is still found.
  it("leaves in library/publish/publish.test.ts only the items of its spellings lists", () => {
    const file = "library/publish/publish.test.ts";
    const l = LEAVE.find((x) => x.path.test(file))!;
    const left = all.filter((h) => h.file === file && leaves(l, h)).map((h) => h.n);
    const lines = readFileSync(join(ROOT, file), "utf8").split("\n");
    const items: number[] = [];
    for (const name of ["OLD_SPELLINGS", "NEW_SPELLINGS"]) {
      const start = lines.indexOf(`  const ${name} = [`);
      expect(start, name).toBeGreaterThanOrEqual(0);
      const end = lines.indexOf("  ];", start);
      expect(end, name).toBeGreaterThan(start);
      for (let i = start + 1; i < end; i++) if (l.line!.test(lines[i]!) && new RegExp(DERM_ERE).test(lines[i]!)) items.push(i + 1);
    }
    expect(items.length).toBeGreaterThan(10);
    expect(left.sort((a, b) => a - b)).toEqual(items.sort((a, b) => a - b));
  });

  it("is found in each spelling", () => {
    const spellings = [
      "https://github.com/aetiusgular/derm",
      "/^https:\\/\\/github\\.com\\/aetiusgular\\/derm\\//",
      "https%3A%2F%2Fgithub.com%2Faetiusgular%2Fderm",
      "https%3a%2f%2fgithub.com%2faetiusgular%2fderm",
      "/aetiusgular\\/(tk|derm)\\/issues/",
      "/aetiusgular\\/(?:tk|derm)\\/issues/",
    ];
    expect(grepText(DERM_ERE, spellings.join("\n") + "\n", false)).toEqual(spellings.map((_, i) => i + 1));
    for (const s of spellings) expect(namesOldRepo(s), s).toBe(true);
    expect(grepText(DERM_ERE, "https://github.com/opone111/derm\n@aetiusgular/derm-gate\n", false)).toEqual([2]);
    expect(namesOldRepo("https://github.com/opone111/derm @aetiusgular/derm-gate")).toBe(false);
  });

  it("leaves the release notes of 0.2.x and older only", () => {
    const notes = LEAVE.find((l) => l.path.test("docs/release-notes.md"))!;
    const text = ["# derm v0.3.0", "", "  claude plugin marketplace add aetiusgular/derm", "", "# derm v0.2.1", "", "  claude plugin marketplace add aetiusgular/derm", ""].join("\n");
    const line = "  claude plugin marketplace add aetiusgular/derm";
    expect(leaves(notes, { file: "docs/release-notes.md", n: 3, line }, text)).toBe(false);
    expect(leaves(notes, { file: "docs/release-notes.md", n: 7, line }, text)).toBe(true);
    // Before any heading: not left either.
    expect(leaves(notes, { file: "docs/release-notes.md", n: 1, line }, `${line}\n# derm v0.2.1\n`)).toBe(false);
  });
});

describe("a release-notes section", () => {
  it("is found by the nearest heading outside fenced code", () => {
    const text = [
      "# derm v0.2.1", // 1
      "# derm v0.3.0", // 2
      "", // 3
      "  ```sh", // 4
      "# derm v0.2.1 was the last on the old tap", // 5
      "  brew install aetiusgular/tap/derm", // 6
      "  ```", // 7
      "after", // 8
      "~~~", // 9
      "# derm v0.1.0", // 10
      "~~~", // 11
      "last", // 12
      "````md", // 13
      "```", // 14
      "# derm v0.2.0", // 15
      "````", // 16
      "end", // 17
      "# derm v0.2.2", // 18
    ].join("\n");
    expect(headingIn(text, 1)).toBe("# derm v0.2.1");
    expect(headingIn(text, 6)).toBe("# derm v0.3.0");
    expect(headingIn(text, 8)).toBe("# derm v0.3.0");
    expect(headingIn(text, 12)).toBe("# derm v0.3.0");
    expect(headingIn(text, 17)).toBe("# derm v0.3.0");
    expect(headingIn(text, 18)).toBe("# derm v0.2.2");
    expect(headingIn("text\n", 1)).toBe("");
  });
});

// The Homebrew tap moved too: `opone111/tap` (the repository
// opone111/homebrew-tap; `brew tap <user>/<repository>` clones
// https://github.com/<user>/homebrew-<repository>, Homebrew's docs/Taps.md).
// Tony, 18 Dec 2026 22:40: every install, upgrade and `brew trust` line, the
// formula's own notes and the release notes from 0.3.0 on name it. The old
// login can be claimed by anyone, and with it `aetiusgular/homebrew-tap`: a
// line that still names the old tap would install a stranger's formula, and
// `brew trust` would run its Ruby with the user's privileges
// (docs/Tap-Trust.md). Only the historical notes keep the old name.
// Also the regex-escaped slash and hyphen, a URL-encoded slash, and an
// alternation over the repository, as DERM_ERE above.
const TAP_ERE = "aetiusgular(\\\\)?(/|%2[fF])(\\((\\?:)?([A-Za-z0-9_.-]*\\|)*)?(homebrew(\\\\)?-)?tap";
const OLD_TAP = new RegExp(TAP_ERE, "i");

// Kept as they are (Tony, 18 Dec 2026): names that carry the old login but
// are not the tap. They are removed from a line before the tap check, and
// each must still be in the tree, so this list cannot go stale.
const KEPT: { grep: string; strip: RegExp; reason: string }[] = [
  {
    grep: "\"\\$id\": \"https://github\\.com/aetiusgular/derm/",
    strip: /https:\/\/github\.com\/aetiusgular\/derm\/(contracts|library\/schema)\/[A-Za-z0-9\/._-]*/g,
    reason: "schema $ids: names resolved inside ajv, not fetched; changing them is a contract change (LEAVE above)",
  },
  {
    grep: "@aetiusgular/derm-",
    strip: /@aetiusgular\/[A-Za-z0-9._-]+/g,
    reason: "the npm scope @aetiusgular: the packages' identity; nothing is published to npm yet, decided at first publish",
  },
  {
    grep: "io\\.github\\.aetiusgular\\.derm",
    strip: /io\.github\.aetiusgular\.derm[A-Za-z0-9._-]*/g,
    reason: "io.github.aetiusgular.derm.*: the launchd label and bundle id; TCC grants, Login Items and the registered collector are keyed to them",
  },
  {
    grep: "io\\.github\\.aetiusgular/",
    strip: /io\.github\.aetiusgular\/[A-Za-z0-9@_.-]*/g,
    reason: "io.github.aetiusgular/ library and MCP registry names",
  },
];

const TAP_LEAVE: Leave[] = [
  {
    path: /^docs\/release-notes\.md$/,
    section: upTo02,
    reason: "historical: the Homebrew lines of releases 0.1.x to 0.2.x as they shipped; notes from 0.3.0 on name opone111/tap",
  },
  {
    path: /^packaging\/shipped-text\.test\.ts$/,
    line: /^    "v0\.2\.0's notes": \{ tap: "aetiusgular\/tap",/,
    reason: "checks v0.2.0's historical notes, which name the tap as it shipped",
  },
];

function tapHits(): Hit[] {
  let out = "";
  try {
    out = execFileSync("git", ["grep", "-n", "-I", "-i", "-E", TAP_ERE], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  } catch (e) {
    if ((e as { status?: number }).status === 1) return [];
    throw e;
  }
  return out
    .split("\n")
    .filter(Boolean)
    .map((l) => {
      const m = /^([^:]+):(\d+):(.*)$/.exec(l)!;
      return { file: m[1]!, n: Number(m[2]), line: m[3]! };
    })
    .filter((h) => h.file !== "packaging/repo-url.test.ts");
}

describe("the Homebrew tap", () => {
  const all = tapHits();
  const leaveMatches = (l: Leave, h: Hit) => leaves(l, h);

  it("is opone111/tap wherever it is followed", () => {
    const wrong: string[] = [];
    for (const h of all) {
      let rest = h.line;
      for (const k of KEPT) rest = rest.replace(k.strip, "");
      if (!OLD_TAP.test(rest)) continue;
      if (TAP_LEAVE.some((l) => leaveMatches(l, h))) continue;
      wrong.push(`${h.file}:${h.n}: ${h.line.trim().slice(0, 160)}`);
    }
    expect(wrong, wrong.join("\n")).toEqual([]);
  });

  it("is not the old tap in notes from 0.3.0 on", () => {
    expect(upTo02("# derm v0.2.1")).toBe(true);
    expect(upTo02("# derm v0.3.0")).toBe(false);
    expect(upTo02("# derm v1.0.0")).toBe(false);
    expect(upTo02("")).toBe(false);
  });

  it.each(TAP_LEAVE.map((l) => [l.path.source, l] as const))("tap leave entry %s still matches a line", (_, l) => {
    expect(all.some((h) => leaveMatches(l, h))).toBe(true);
  });

  it("is found in each spelling", () => {
    const spellings = [
      "brew install aetiusgular/tap/derm",
      "https://github.com/AetiusGular/Homebrew-Tap",
      "/aetiusgular\\/tap\\/derm/",
      "/github\\.com\\/aetiusgular\\/homebrew\\-tap/",
      "https://github.com/aetiusgular%2Fhomebrew-tap",
      "aetiusgular%2ftap%2fderm",
      "/aetiusgular\\/(tap|derm)/",
      "/aetiusgular\\/(?:derm|homebrew-tap)/",
    ];
    expect(grepText(TAP_ERE, spellings.join("\n") + "\n", true)).toEqual(spellings.map((_, i) => i + 1));
    for (const s of spellings) expect(OLD_TAP.test(s), s).toBe(true);
    expect(grepText(TAP_ERE, "brew install opone111/tap/derm\ndocker/tap/sbx\n", true)).toEqual([]);
  });

  it.each(KEPT.map((k) => [k.grep, k] as const))("kept name %s is still in the tree", (_, k) => {
    const out = execFileSync("git", ["grep", "-l", "-I", "-E", k.grep, "--", ".", ":!packaging/repo-url.test.ts"], { cwd: ROOT, encoding: "utf8" });
    expect(out.trim()).not.toBe("");
  });
});

// The old login on its own. The account moved to opone111 and `aetiusgular`
// is free for anyone to register: a check that takes it for the library's
// owner (library/publish/verify.ts) would give a stranger the owner's tier,
// and a profile link to it would send a reader to the stranger.
// The owner shapes: an assignment or field (`owner?:` included), a
// comparison, a list's first item or a call's argument, a switch case.
// OWNER_ASSIGN_ERE is round 3's pattern (plus `?:`) and holds for the whole
// tree, tests included; the list, call and case shapes are a test's argument
// too, so OWNER_ERE holds outside tests only (the test below).
const OWNER_ASSIGN_ERE = "(owner[A-Za-z_]*\\??[\"']?[ \t]*[:=]+|[!=]==?)[ \t]*[\"'`]aetiusgular[\"'`]";
// R2 (review of round 4): a list's later item (`[` and a comma before it,
// no `]` between, so an argument list's `"--author", "aetiusgular"` is not
// one), `case` with no space, and a default after `??` or `||`.
const OWNER_ERE = "(owner[A-Za-z_]*\\??[\"']?[ \t]*[:=]+|[!=]==?|[\\[(]|\\[[^]]*,|case[ \t]*|[?][?]|[|][|])[ \t]*[\"'`]aetiusgular[\"'`]";
// The profile: the login and then the end, a character no path goes on with,
// a sentence's full stop, or a slash and then a quote, space, bracket or end.
const PROFILE_ERE = "github\\.com/aetiusgular([^A-Za-z0-9/_.%\\\\-]|\\.([^A-Za-z0-9]|$)|/([\"'`[:space:])>]|$)|$)";

describe("the old login on its own", () => {
  const grepTree = (pattern: string) => {
    try {
      return execFileSync("git", ["grep", "-n", "-I", "-i", "-E", pattern, "--", ".", ":!packaging/repo-url.test.ts"], { cwd: ROOT, encoding: "utf8" }).split("\n").filter(Boolean);
    } catch (e) {
      if ((e as { status?: number }).status === 1) return [];
      throw e;
    }
  };

  it("is no owner in the code", () => {
    const found = grepTree(OWNER_ASSIGN_ERE);
    expect(found, found.join("\n")).toEqual([]);
  });

  // A list, call or switch shape can only be told from a test's argument by
  // where it is: outside test files the one hit is the list of retired
  // logins itself (review F4).
  it("is named in code outside tests only as a retired login", () => {
    let found: string[];
    try {
      found = execFileSync("git", ["grep", "-n", "-I", "-i", "-E", OWNER_ERE, "--", ".", ":!*.test.ts", ":!*.test.mjs"], { cwd: ROOT, encoding: "utf8" }).split("\n").filter(Boolean);
    } catch (e) {
      if ((e as { status?: number }).status !== 1) throw e;
      found = [];
    }
    expect(found.map((l) => l.replace(/^([^:]+):\d+:/, "$1:")), found.join("\n")).toEqual(['library/publish/verify.ts:export const RETIRED_LOGINS: readonly string[] = ["aetiusgular"];']);
  });

  it("is no profile link", () => {
    const found = grepTree(PROFILE_ERE);
    expect(found, found.join("\n")).toEqual([]);
  });

  it("is found as an owner in each spelling", () => {
    const owners = ['export const LIBRARY_OWNER = "aetiusgular";', "owner: 'aetiusgular',", '"owner": "aetiusgular"', "const Owner=`aetiusgular`", 'if (login.toLowerCase() === "aetiusgular") {', 'login !== "AetiusGular"',
      // Review F4: list, call and switch shapes, and an optional field.
      'const OWNERS = ["aetiusgular"];', 'if (["aetiusgular", "opone111"].includes(a)) {', 'if (owners.includes("aetiusgular")) {', 'case "aetiusgular":', "  case 'AetiusGular': return true;", 'type T = { owner?: "aetiusgular" };', 'const OWNERS = [ `aetiusgular` ];',
      // Review of round 4, R2: a list's later item, `case` with no space, a default.
      'const OWNERS = ["opone111", "aetiusgular"];', 'if (new Set([`opone111`,`aetiusgular`]).has(a)) {', "  case\"aetiusgular\": return true;", "switch (a) { case'AetiusGular': }", 'const owner = login ?? "aetiusgular";', "const o = cfg.owner || 'aetiusgular';"];
    expect(grepText(OWNER_ERE, owners.join("\n") + "\n", true)).toEqual(owners.map((_, i) => i + 1));
    expect(grepText(OWNER_ASSIGN_ERE, owners.slice(0, 6).concat('type T = { owner?: "aetiusgular" };').join("\n") + "\n", true)).toEqual([1, 2, 3, 4, 5, 6, 7]);
    const others = ['export const LIBRARY_OWNER = "opone111";', '"namespace": "io.github.aetiusgular",', '"--author", "aetiusgular"', '{ "name": "aetiusgular", "namespaces": [] }',
      // R2's negatives: a list that has closed, one `?` or `|`, a ternary.
      '] , "aetiusgular"', 'a ? "aetiusgular" : b', 'x | "aetiusgular"', '["x"], "aetiusgular"'];
    expect(grepText(OWNER_ERE, others.join("\n") + "\n", true)).toEqual([]);
  });

  it("is found as a profile link in each spelling", () => {
    // Every line here is a profile link. Round 3 expected the trailing-slash
    // line not to match ([1..5]), which locked a miss in (review F3).
    const links = ['"url": "https://github.com/aetiusgular"', "https://github.com/AetiusGular", "see github.com/aetiusgular)", "Profile: https://github.com/aetiusgular.", "github.com/aetiusgular. Next", "github.com/aetiusgular/ ", "https://github.com/aetiusgular/", '"https://github.com/aetiusgular/"', "<https://github.com/aetiusgular/>", "(github.com/aetiusgular/)", "'github.com/aetiusgular/'"];
    expect(grepText(PROFILE_ERE, links.join("\n") + "\n", true)).toEqual(links.map((_, i) => i + 1));
    const others = ["https://github.com/aetiusgular/derm", "https://github.com/opone111", "https://github.com/aetiusgular2", "https://github.com/aetiusgular/monocode", "github.com/aetiusgular/derm/"];
    expect(grepText(PROFILE_ERE, others.join("\n") + "\n", true)).toEqual([]);
  });
});
