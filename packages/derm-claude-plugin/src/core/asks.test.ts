import { linkSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { asksGoToTheHarness, fromThePerson, NO_POLICY_FILE, notReached, RULE_ONLY, START_WITH_DERM, unansweredAskGoesToTheHarness } from "./asks.ts";
import { plainPath, whereItLeads, writtenPaths } from "./later.ts";

const root = mkdtempSync(path.join(tmpdir(), "derm-asks-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const good = { version: 1, askFallback: "harness" };
function home(value?: unknown, mode = 0o600, folder = 0o700): string {
  const h = mkdtempSync(path.join(root, "h-"));
  mkdirSync(path.join(h, ".derm"), { mode: folder });
  if (value !== undefined) writeFileSync(path.join(h, ".derm", "asks.json"), typeof value === "string" ? value : JSON.stringify(value), { mode });
  return h;
}
/** This process's /proc, with a network and no tmpfs over ~/.derm. */
const open = (n: string) => (n === "net/dev" ? "a\nb\n    lo: 0\n  eth0: 0\n" : "");

describe("~/.derm/asks.json", () => {
  it("opts in only when it is valid, plain and the person's alone", () => {
    expect(asksGoToTheHarness(home(good), open)).toBe(true);
    for (const bad of [undefined, { version: 1, askFallback: "refuse" }, { version: 2, askFallback: "harness" }, { ...good, x: 1 }, { askFallback: "harness" }, [], "", "null", "{"]) {
      expect(asksGoToTheHarness(home(bad), open), JSON.stringify(bad)).toBe(false);
    }
    expect(asksGoToTheHarness("", open)).toBe(false);
    const linked = home(good);
    const h = home();
    symlinkSync(path.join(linked, ".derm", "asks.json"), path.join(h, ".derm", "asks.json"));
    expect(asksGoToTheHarness(h, open)).toBe(false);
    linkSync(path.join(linked, ".derm", "asks.json"), path.join(root, "second"));
    expect(asksGoToTheHarness(linked, open)).toBe(false);
  });
  it.runIf(process.platform === "linux")("inside srt counts only where srt bound the file in", () => {
    const h = home(good);
    const derm = path.join(h, ".derm");
    const mounts = (...m: [string, string][]) => m.map(([at, type]) => `1 1 0:1 / ${at} rw - ${type} x rw`).join("\n");
    const at = (net: string, info: string) => fromThePerson(h, path.join(derm, "asks.json"), (n) => (n === "net/dev" ? net : info));
    const lo = "a\nb\n    lo: 0\n";
    expect(at(open("net/dev"), mounts([derm, "tmpfs"]))).toBe(false);
    expect(at(lo, "")).toBe(false);
    expect(at(lo, mounts([derm, "tmpfs"], [path.join(derm, "asks.json"), "ext4"]))).toBe(true);
    expect(at(open("net/dev"), mounts(["/", "ext4"], ["/run", "tmpfs"]))).toBe(true);
  });
  it("is decided in one place, with no policy file and beside one that cannot be used", () => {
    const h = home(good);
    const file = path.join(h, ".derm", "policy.json");
    const at = (f: string | undefined, problem?: string) => unansweredAskGoesToTheHarness({ home: h, file: f, problem }, () => asksGoToTheHarness(h, open));
    expect(at(file)).toBe(true);
    expect(at(file, NO_POLICY_FILE)).toBe(true);
    // A variable can name a file that is not there.
    expect(at(path.join(h, "other.json"), NO_POLICY_FILE)).toBe(false);
    expect(at(file, "policy file is not valid JSON")).toBe(false);
    symlinkSync("nowhere", file);
    expect(at(file, NO_POLICY_FILE)).toBe(false);
  });
  it("with no policy file at all it is the harness's own prompt, where that can be told", () => {
    const h = home();
    const real = home();
    const file = path.join(h, ".derm", "policy.json");
    const at = (o: { f?: string; problem?: string | undefined; read?: (n: string) => string; boundary?: string; home?: string } = {}) =>
      unansweredAskGoesToTheHarness({ home: o.home ?? h, file: o.f ?? file, problem: "problem" in o ? o.problem : NO_POLICY_FILE }, () => false, { read: o.read ?? open, account: real, ...(o.boundary ? { boundary: o.boundary } : {}) });
    expect(at()).toBe(true);
    expect(at({ problem: undefined })).toBe(false);
    expect(at({ problem: "policy file unreadable" })).toBe(false);
    expect(at({ f: path.join(h, "other.json") })).toBe(false);
    // A sandbox can hide a policy that is there.
    for (const boundary of ["srt", "sbx"]) expect(at({ boundary })).toBe(false);
    expect(at({ boundary: "none" })).toBe(true);
    if (process.platform === "linux") expect(at({ read: (n) => (n === "net/dev" ? "a\nb\n    lo: 0\n" : "") })).toBe(false);
    // ~/.derm itself is a link to a place that is not there now.
    const away = mkdtempSync(path.join(root, "a-"));
    expect(at({ home: away, f: path.join(away, ".derm", "policy.json") })).toBe(true);
    symlinkSync("nowhere", path.join(away, ".derm"));
    expect(at({ home: away, f: path.join(away, ".derm", "policy.json") })).toBe(false);
    // HOME can be set to a place with none; the account's own home counts too.
    writeFileSync(path.join(real, ".derm", "policy.json"), "{");
    expect(at()).toBe(false);
  });
  it("a refusal names a step that works where the chat runs", () => {
    expect(notReached({ DERM_BOUNDARY: "srt" })).toBe(RULE_ONLY);
    expect(notReached({ DERM_BOUNDARY: "none" })).toBe(START_WITH_DERM);
    expect(notReached({})).toBe(START_WITH_DERM);
  });
});

describe("the files a call writes", () => {
  it("come from path fields and a patch's headers, never from content", () => {
    expect(writtenPaths("write", { file_path: "a", content: "*** Add File: b\n+++ c" })).toEqual(["a"]);
    expect(writtenPaths("apply_patch", { command: "*** Begin Patch\n*** Update File: a b.txt\n*** Move to: c\n@@\n-x\n+y\n*** Delete File: d\n*** End Patch" })).toEqual(["a b.txt", "c", "d"]);
    expect(writtenPaths("fs/move_file", { source: "a", destination: "b" })).toEqual(["a", "b"]);
    expect(writtenPaths("edit", { edits: [{ path: "a" }, { path: "b" }] })).toEqual(["a", "b"]);
  });
  it("on Windows a drive's path is plain, and elsewhere it is not", () => {
    for (const p of ["C:\\a b\\c.ts", "c:/a/c.ts", "src\\a.ts"]) expect([plainPath(p, true), plainPath(p, false)], p).toEqual([true, false]);
    for (const p of ["\\\\?\\C:\\a", "\\\\host\\a", "C:a", "xx:\\a", "C:\\a:b"]) expect(plainPath(p, true), p).toBe(false);
  });
  it("a path is walked as the system walks it", () => {
    const d = home();
    mkdirSync(path.join(d, "x", "y"), { recursive: true });
    symlinkSync("x/y", path.join(d, "l"));
    const real = whereItLeads(d)?.path as string;
    expect(whereItLeads(`${d}/l/../new/f`)?.path).toBe(`${real}/x/new/f`);
    expect(whereItLeads(`${d}/none/../x/y`)?.path).toBe(`${real}/x/y`);
    symlinkSync("q2", path.join(d, "q1"));
    symlinkSync("q1", path.join(d, "q2"));
    expect(whereItLeads(`${d}/q1`)).toBeUndefined();
    expect(whereItLeads("/")?.path).toBe("/");
  });
});
