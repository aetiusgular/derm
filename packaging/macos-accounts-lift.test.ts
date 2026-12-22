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

// G2b L-E fix 2. N-1 (C34 (a) on macOS, the driver's call, review AGREE):
// `DERM_RUN_AS=you` beside a named `--account` is refused in Linux's words,
// and the off-check's lifted half holds it for each lifted harness. Review
// R-1: with a lift, the stand-in's chat start and sign-in go through a
// refusal check that also says nothing ran as the person and nothing on the
// system changed (without OFF). R-2: a lifted harness, with an account here,
// gets past the table to the next stop. R-4: the lifted install's undo is
// checked.
describe("the off-check's lifted half (fix 2)", () => {
  const SCRIPT = read("scripts/auto/ci/macos-accounts-off.sh");
  const fn = (name: string): string => {
    const at = SCRIPT.indexOf(`\n${name}() {`);
    if (at === -1) return "";
    const end = SCRIPT.indexOf("\n}\n", at);
    return SCRIPT.slice(at, end === -1 ? undefined : end);
  };
  const RUST = "{RUN_AS_VAR}=you runs a chat as you, and --account {slug} names an agent account; leave one out";
  const SH = "DERM_RUN_AS=you runs a chat as you, and --account $SLUG names an agent account; leave one out";

  it("macOS refuses DERM_RUN_AS=you beside --account in Linux's words, and the contract says so", () => {
    expect(read("crates/derm-cli/src/run/user/mod.rs")).toContain(RUST);
    expect(read("crates/derm-cli/src/run/user/macos/wire.rs")).toMatch(/run_as_you_beside\(/);
    expect(read("contracts/macos-accounts.md")).toMatch(/`DERM_RUN_AS=you` beside `--account` is refused, as on Linux/);
  });

  it("refused_by checks a refusal with no OFF: not exit 0, nothing ran as the person, nothing on the system changed, its words", () => {
    const body = fn("refused_by") + fn("must_refuse");
    expect(body, "refused_by").toContain('"$S/log/ran"');
    expect(body, "refused_by").toContain('cmp -s "$S/before" "$S/after"');
  });

  it("with a lift, the default build's own account: DERM_RUN_AS=you with --account is refused for each lifted harness; each lifted harness gets past the table; the undo is checked", () => {
    const body = fn("lifted_account");
    expect(body, "lifted_account").not.toBe("");
    expect(body).toContain(SH);
    expect(body).toMatch(/refused_by "[^"\n]*DERM_RUN_AS=you"[^\n]*derm DERM_RUN_AS=you "\$D" run "\$h" --account "\$SLUG"/);
    expect(body).toMatch(/opened "[^"\n]*" "runs one project's chats at a time"[^\n]*run "\$h" --account "\$SLUG"/);
    expect(body).toMatch(/undone "/);
    expect(fn("lifted_checks")).toMatch(/refused_by "[^"\n]*DERM_RUN_AS=you"[^\n]*derm DERM_RUN_AS=you "\$D" run "\$h" --account "\$SLUG"/);
  });

  it("with a lift, CI's stand-in's chat start and sign-in are refused by its hash through refused_by", () => {
    const tail = SCRIPT.slice(SCRIPT.indexOf("# Fix 1 (review B F-1): with a stage lifted the helper"));
    const lifted = tail.slice(tail.indexOf("\nelse\n"), tail.indexOf("\nfi\n"));
    expect(lifted.match(/refused_by "[^\n]*is not the pinned copy of codex"[^\n]*helper /g) ?? []).toHaveLength(2);
    expect(lifted).toMatch(/helper --login [^\n]*login --device-auth/);
  });
});
