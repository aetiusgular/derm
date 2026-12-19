// The repository moved from github.com/aetiusgular/derm to
// github.com/opone111/derm (launch contract L1, before 0.3.0). Anything a
// user or a build follows to fetch, clone, install, file an issue or read the
// docs names the new place. What still names the old one is either an
// identifier that is not followed as a link (an npm scope, a reverse-DNS
// name) or one of the files listed in LEAVE below, each with its reason.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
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

type Leave = { path: RegExp; line?: RegExp; reason: string };

// The (leave) class. `line`, when given, is what each remaining line must
// match; without it the whole file is left.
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
    path: /^contracts\/fixtures\//,
    reason: "contract fixtures pin exact bytes (class C)",
  },
  {
    path: /^macos\/activity-collector\/tests\/fixtures\//,
    reason: "recorded, not hand-written (rules 9.12): names the repository the probe ran in",
  },
  {
    path: /^docs\/release-notes\.md$/,
    reason: "historical: the install lines of releases 0.1.x to 0.2.x as they shipped",
  },
];

function hits(): { file: string; line: string }[] {
  let out = "";
  try {
    // Also the regex-escaped spelling, aetiusgular\/derm, as code writes it,
    // and an alternation over the repository name, aetiusgular\/(derm|tk) or
    // aetiusgular\/(?:tk|derm).
    out = execFileSync("git", ["grep", "-n", "-I", "-E", "aetiusgular(\\\\)?/(\\((\\?:)?([A-Za-z0-9_.-]*\\|)*)?derm"], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  } catch (e) {
    // git grep exits 1 when nothing matches.
    if ((e as { status?: number }).status === 1) return [];
    throw e;
  }
  return out
    .split("\n")
    .filter(Boolean)
    .map((l) => {
      const m = /^([^:]+):\d+:(.*)$/.exec(l)!;
      return { file: m[1]!, line: m[2]! };
    })
    // This file names the old repository on purpose.
    .filter((h) => h.file !== "packaging/repo-url.test.ts");
}

describe("the repository's URL", () => {
  const all = hits();

  it("is opone111/derm wherever it is followed", () => {
    const wrong: string[] = [];
    for (const h of all) {
      let rest = h.line.replace(/aetiusgular\\\//g, "aetiusgular/");
      // An alternation names each of its repositories.
      rest = rest.replace(/aetiusgular\/\((?:\?:)?([A-Za-z0-9_.|-]+)\)/g, (_, alts: string) => alts.split("|").map((a) => `aetiusgular/${a}`).join(" "));
      for (const re of IDENTIFIERS) rest = rest.replace(re, "");
      if (!rest.includes(OLD)) continue;
      const leave = LEAVE.find((l) => l.path.test(h.file));
      if (leave && (!leave.line || leave.line.test(h.line))) continue;
      wrong.push(`${h.file}: ${h.line.trim().slice(0, 160)}`);
    }
    expect(wrong, wrong.join("\n")).toEqual([]);
  });

  it.each(LEAVE.map((l) => [l.path.source, l] as const))("leave entry %s still matches a file", (_, l) => {
    expect(all.some((h) => l.path.test(h.file) && (!l.line || l.line.test(h.line)))).toBe(true);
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
const OLD_TAP = /aetiusgular(\\)?\/(homebrew-)?tap/i;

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

type TapLeave = { path: RegExp; line?: RegExp; section?: (heading: string) => boolean; reason: string };

// A release-notes heading for a release up to 0.2.x.
const upTo02 = (heading: string) => {
  const m = /^# derm v(\d+)\.(\d+)\.\d+/.exec(heading);
  return !!m && Number(m[1]) === 0 && Number(m[2]) <= 2;
};

const TAP_LEAVE: TapLeave[] = [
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

function tapHits(): { file: string; n: number; line: string }[] {
  let out = "";
  try {
    out = execFileSync("git", ["grep", "-n", "-I", "-i", "-E", "aetiusgular(\\\\)?/(homebrew-)?tap"], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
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

// The `# derm vX.Y.Z` heading a line of a file falls under, or "".
function headingOf(file: string, n: number): string {
  const lines = readFileSync(join(ROOT, file), "utf8").split("\n");
  for (let i = n - 1; i >= 0; i--) if (/^# /.test(lines[i]!)) return lines[i]!;
  return "";
}

describe("the Homebrew tap", () => {
  const all = tapHits();
  const leaveMatches = (l: TapLeave, h: { file: string; n: number; line: string }) =>
    l.path.test(h.file) && (!l.line || l.line.test(h.line)) && (!l.section || l.section(headingOf(h.file, h.n)));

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

  it.each(KEPT.map((k) => [k.grep, k] as const))("kept name %s is still in the tree", (_, k) => {
    const out = execFileSync("git", ["grep", "-l", "-I", "-E", k.grep, "--", ".", ":!packaging/repo-url.test.ts"], { cwd: ROOT, encoding: "utf8" });
    expect(out.trim()).not.toBe("");
  });
});
