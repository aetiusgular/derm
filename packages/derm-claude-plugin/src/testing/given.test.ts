import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { ownHome, scratchEnv, testHome } from "./given.ts";

// `own` stands for the person's home: no case here names the real one.
const root = mkdtempSync(path.join(tmpdir(), "derm-given-test-"));
const own = path.join(root, "own");
mkdirSync(own);
symlinkSync(own, path.join(root, "link"), "junction");
afterAll(() => rmSync(root, { recursive: true, force: true }));

describe("a test's home", () => {
  it("is never the person's own, by any name", () => {
    for (const HOME of [own, own + "/", path.join(root, "link"), path.join(own, "x", ".."), "."]) {
      expect(() => testHome({ DERM_TEST_HOME: "env", HOME }, own), HOME).toThrow(/person's own home/);
    }
    expect(readdirSync(own)).toEqual([]);
  });
  it("is a new folder unless the test names one", () => {
    for (const env of [{}, { HOME: own }, { HOME: own, DERM_TEST_HOME: "record" }, { DERM_TEST_HOME: "env" }]) {
      const home = testHome(env, own);
      expect(home).not.toBe(own);
      expect(existsSync(home)).toBe(true);
    }
    const named = path.join(own, "scratch");
    expect(testHome({ DERM_TEST_HOME: "env", HOME: named }, own)).toBe(named);
  });
  it("is not HOME's either for a user with no record", () => {
    const none = () => {
      throw new Error("ENOENT: uv_os_get_passwd");
    };
    expect(ownHome(() => own, "/other")).toBe(own);
    expect(ownHome(none, own)).toBe(own);
    expect(() => testHome({ DERM_TEST_HOME: "env", HOME: own }, ownHome(none, own))).toThrow(/person's own home/);
    expect(testHome({ DERM_TEST_HOME: "env", HOME: path.join(root, "s") }, ownHome(none, own))).toBe(path.join(root, "s"));
  });
  it("comes with few of this process's variables", () => {
    process.env.DERM_GIVEN_TEST = "1";
    const env = scratchEnv();
    delete process.env.DERM_GIVEN_TEST;
    expect(env.DERM_GIVEN_TEST).toBeUndefined();
    expect(env.HOME).not.toBe(process.env.HOME);
  });
});
