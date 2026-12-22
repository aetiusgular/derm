// The open mode's fixtures are well formed: open.json (the cases that are
// decided) and open-pending.json (the ones that rest on a decision still
// open). What they expect is held by crates/derm-cli/tests/open_default.rs
// and packages/derm-pi/test/open-asks.test.ts.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { Ajv2020 } from "ajv/dist/2020.js";

type Call = { tool: string; input: Record<string, unknown>; description?: string };
type Step = { call: Call; expect: string; person?: string; row?: string; taintFile?: string };
type Case = { id: string; group: string; row: string; item?: number; call?: Call; expect?: string; steps?: Step[]; harness?: string; cwd?: string | null; rules?: object[]; inputDepth?: number; note?: string };
type Fixture = { note: string; policy?: { rules: object[] }; tree?: { path: string; text?: string; link?: string }[]; promptCases?: { id: string; item: number; mode: string; expect: string }[]; cases: Case[] };

const read = (name: string): Fixture => JSON.parse(readFileSync(new URL(`./fixtures/policy/${name}`, import.meta.url), "utf8")) as Fixture;
const open = read("open.json");
const pending = read("open-pending.json");
const schema = JSON.parse(readFileSync(new URL("./policy.schema.json", import.meta.url), "utf8")) as object;
const KEYS = ["id", "item", "group", "row", "call", "expect", "steps", "harness", "cwd", "rules", "inputDepth", "note"];

describe("open mode fixtures", () => {
  it("the policy, with each case's own rules, validates", () => {
    const validate = new Ajv2020({ strict: true, validateFormats: false }).compile(schema);
    const policy = open.policy as { rules: object[] };
    expect([validate(policy), validate.errors]).toEqual([true, null]);
    for (const c of open.cases.filter((x) => x.rules)) {
      expect([c.id, validate({ ...policy, rules: [...policy.rules, ...(c.rules as object[])] })]).toEqual([c.id, true]);
    }
  });

  it("every case has its own id, a known row and either one call or steps", () => {
    const all = [...open.cases, ...pending.cases];
    const ids = [...all, ...(pending.promptCases ?? [])].map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const c of all) {
      expect(Object.keys(c).filter((k) => !KEYS.includes(k)), c.id).toEqual([]);
      expect(["1", "2", "3", "4", "5", "none", "person", "deny"], c.id).toContain(c.row);
      expect((c.call === undefined) !== (c.steps === undefined), c.id).toBe(true);
      for (const s of c.steps ?? [{ call: c.call as Call, expect: c.expect as string }]) {
        expect(typeof s.call.tool, c.id).toBe("string");
        expect([undefined, "1"], c.id).toContain(s.row);
        // An ask is held to a row, so it names one that keeps asks.
        if (s.expect === "ask") expect(["1", "2", "3", "4", "5", "person"], c.id).toContain(s.row ?? c.row);
        expect(["allow", "ask", "deny", ...(c.steps ? ["any"] : [])], c.id).toContain(s.expect);
      }
    }
  });

  it("a case names the open decision it rests on only in the pending file", () => {
    expect(open.cases.filter((c) => c.item !== undefined)).toEqual([]);
    const items = [...pending.cases, ...(pending.promptCases ?? [])].map((c) => c.item);
    expect([...new Set(items)].sort()).toEqual([1, 2, 3, 4, 6, 7, 8, 9]);
  });

  it("every file is in the person's home, and is text or a link", () => {
    for (const f of open.tree ?? []) {
      expect(f.path).toMatch(/^\{(HOME|PROJECT)\}\//);
      expect((f.text === undefined) !== (f.link === undefined), f.path).toBe(true);
    }
  });
});
