// G2b lane L-E (contract goals/derm/G2-macos-accounts.md v5, PA-13 to PA-15
// and acceptance line 10). The lift of macOS agent accounts is Tony's yes, one
// stage at a time, and it is one line: `LIFTED` in
// crates/derm-cli/src/agents/macos/off.rs. What derm says about macOS
// accounts follows that line: while it lifts no stage, the pages (the limits
// page too, L1 section 5 item 3's preview label) say macOS accounts are not
// ready and the release-note lines wait in contracts/macos-accounts.md; a
// commit that lifts any stage (by number, in no fixed order: G2b v5 may lift
// stage 3 before stage 2) rewords the pages and puts a release-note line for
// each lifted stage into the notes, or this file fails. The limits page names
// what stays open on macOS accounts in every state (PA-15).
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const read = (f: string) => readFileSync(new URL(`../${f}`, import.meta.url), "utf8").replaceAll("\r", "");

const OFF = read("crates/derm-cli/src/agents/macos/off.rs");
const LINE = /^pub\(crate\) const LIFTED: &\[&str\] = &\[(.*)\];$/m;
const lifted = (): string[] => {
  const m = OFF.match(LINE);
  if (!m) return ["(no LIFTED line)"];
  return m[1]
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s !== "")
    .map((s) => s.replace(/^"(.*)"$/, "$1"));
};

// PA-15 (design lane_3_g2b_design.md 3.5) and the settings port's 2.9 (b),
// with the account chat's temp-folder limit (g2b_lf_fix6.md): each item's
// words on the limits page, and in the release-note lines.
const OPEN: [string, RegExp][] = [
  ["siblings' argv, environment and open files (C7)", /arguments, environment and open files/],
  ["DNS past pf, and ICMP (case 281)", /DNS.*ICMP|ICMP.*DNS/],
  ["the harness program's own process carrying the store out (R2-2), PA-16", /only `sandbox-exec` or the harness itself/],
  ["Codex's in-process apply_patch (R2-3)", /`apply_patch`/],
  ["a sibling's .env between PA-6b's check and Codex's read", /`\.env`.*between/],
  ["Codex's past-session search needs rg (PA-18)", /past sessions.*`rg`/],
  ["managed settings that arrive during a chat (R1-2)", /managed settings.*during a chat/i],
  ["the rg exemption reading the config folder (2.9)", /`rg`.*config folder/],
  ["Claude Code's lost shell shadows (2.9)", /`pkill`/],
  ["mktemp and the account's own temp folder (fix 6)", /`mktemp`.*_CS_DARWIN_USER_TEMP_DIR/s],
  // G2b L-E fix 1 (review B F-2): the settings port's 2.9 (b) names the
  // working folder's configs, and the project's cache folder holds tool
  // settings too (docs/security-limits.md's cache-folder section).
  [
    "the working folder's and the cache folder's tool settings, run by later chats (2.9 (b))",
    /working folder and its cache folder hold tool settings.*`\.git\/config`.*`CARGO_HOME\/config\.toml`/s,
  ],
];

// G2b PA-13's stages (off.rs STAGES), for the release-note line each lift
// adds.
const STAGE: Record<string, number> = { "claude-code": 1, codex: 2, pi: 3 };

const section = (text: string, head: RegExp): string => {
  const m = text.match(head);
  if (!m || m.index === undefined) return "";
  const rest = text.slice(m.index + m[0].length);
  const next = rest.search(/^## /m);
  return next === -1 ? rest : rest.slice(0, next);
};

describe("the lift is one line, and what derm says follows it", () => {
  it("off.rs holds the lift as one line, and keeps the release guard", () => {
    expect(OFF).toMatch(LINE);
    expect(OFF).toContain(
      '#[cfg(all(feature = "macos-accounts-test", not(debug_assertions)))]\ncompile_error!(',
    );
    for (const h of lifted()) expect(["claude-code", "codex"], `${h} is lifted`).toContain(h);
  });

  it("while no stage is lifted, the pages say macOS accounts are not ready; with any, they do not", () => {
    // G2b L-E fix 1 (review A L-5, review B F-3): keyed on every stage named
    // in LIFTED, not on stage 1 alone; the limits page is one of the pages.
    const any = lifted().length > 0;
    for (const f of ["README.md", "docs/install/macos.md", "contracts/macos-accounts.md", "docs/security-limits.md"]) {
      expect(read(f).includes("macOS agent accounts are not ready"), f).toBe(!any);
    }
  });

  it("the limits page names what stays open on a Mac agent account (PA-15)", () => {
    const page = section(read("docs/security-limits.md"), /^## On a Mac agent account, what derm does not wall off$/m);
    expect(page, "the section").not.toBe("");
    for (const [what, re] of OPEN) expect(page, what).toMatch(re);
  });

  it("the release-note lines wait in the contract until a stage lifts, then are in the release notes, a line per lifted stage", () => {
    const any = lifted().length > 0;
    const waiting = section(read("contracts/macos-accounts.md"), /^## The lift \(G2b line 10\)$/m);
    expect(waiting, "the contract's lift section").not.toBe("");
    const notes = read("docs/release-notes.md");
    const top = notes.slice(0, notes.indexOf("\n# derm ", 1));
    const lines = any ? top : waiting;
    for (const [what, re] of OPEN) expect(lines, what).toMatch(re);
    for (const h of lifted()) {
      expect(top, `${h}'s stage in the release notes`).toMatch(new RegExp(`macOS agent accounts, stage ${STAGE[h] ?? "(none)"}`));
    }
  });
});
