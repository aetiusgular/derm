// G2b lane L-E (contract goals/derm/G2-macos-accounts.md v5, PA-13 to PA-15
// and acceptance line 10). The lift of macOS agent accounts is Tony's yes, one
// stage at a time, and it is one line: `LIFTED` in
// crates/derm-cli/src/agents/macos/off.rs. What derm says about macOS
// accounts follows that line: while stage 1 (Claude Code) is not lifted, the
// pages say macOS accounts are not ready and the release-note lines wait in
// contracts/macos-accounts.md; the lift's commit moves them into the release
// notes and rewords the pages, or this file fails. The limits page names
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
];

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

  it("while stage 1 is not lifted, the pages say macOS accounts are not ready; with it, they do not", () => {
    const stage1 = lifted().includes("claude-code");
    for (const f of ["README.md", "docs/install/macos.md", "contracts/macos-accounts.md"]) {
      expect(read(f).includes("macOS agent accounts are not ready"), f).toBe(!stage1);
    }
  });

  it("the limits page names what stays open on a Mac agent account (PA-15)", () => {
    const page = section(read("docs/security-limits.md"), /^## On a Mac agent account, what derm does not wall off$/m);
    expect(page, "the section").not.toBe("");
    for (const [what, re] of OPEN) expect(page, what).toMatch(re);
  });

  it("the release-note lines wait in the contract until stage 1 lifts, then are in the release notes", () => {
    const stage1 = lifted().includes("claude-code");
    const waiting = section(read("contracts/macos-accounts.md"), /^## The lift \(G2b line 10\)$/m);
    expect(waiting, "the contract's lift section").not.toBe("");
    const notes = read("docs/release-notes.md");
    const top = notes.slice(0, notes.indexOf("\n# derm ", 1));
    const lines = stage1 ? top : waiting;
    for (const [what, re] of OPEN) expect(lines, what).toMatch(re);
  });
});
