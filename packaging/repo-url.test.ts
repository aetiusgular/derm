// The repository moved from github.com/aetiusgular/derm to
// github.com/opone111/derm (launch contract L1, before 0.3.0). Anything a
// user or a build follows to fetch, clone, install, file an issue or read the
// docs names the new place. What still names the old one is either an
// identifier that is not followed as a link (an npm scope, a reverse-DNS
// name) or one of the files listed in LEAVE below, each with its reason.
import { execFileSync } from "node:child_process";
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
