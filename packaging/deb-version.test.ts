// The .deb's version (release.yml, the linux job). dpkg reads what follows a
// version's last `-` as the Debian revision, so 0.3.0-preview sorts above
// 0.3.0 and the final release would look like a downgrade; `~` sorts before
// the end (deb-version(7)). Only the package's version changes: the file
// keeps the release's name, since GitHub renames an asset whose name has a
// special character, and SHA256SUMS and the install page name the file.
// Each step's own script is cut from release.yml and run with stand-ins.
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const yml = readFileSync(new URL("../.github/workflows/release.yml", import.meta.url), "utf8").replaceAll("\r", "");
const linux = yml.slice(yml.indexOf("\n  linux:\n"), yml.indexOf("\n  linux-arm64-vm:\n"));

/** The `run` text of the linux job's step `name`. */
function step(name: string): string {
  const at = linux.indexOf(`      - name: ${name}\n`);
  expect(at, name).toBeGreaterThan(-1);
  const next = linux.indexOf("\n      - ", at + 1);
  const body = linux.slice(at, next === -1 ? undefined : next);
  const block = /\n        run: \|\n([\s\S]*)$/.exec(body);
  if (block) return block[1]!.replace(/^ {10}/gm, "");
  return /\n        run: (.*)/.exec(body)![1]!;
}

/** The variables the version step gives the later ones. */
function versions(crate: string, env: Record<string, string>): Record<string, string> {
  const t = mkdtempSync(join(tmpdir(), "deb-version-"));
  const out = join(t, "env");
  writeFileSync(out, "");
  // cargo metadata | jq is the workspace's version, here `crate`.
  const script = `cargo() { :; }; jq() { echo '${crate}'; }\n${step("version")}`;
  const r = spawnSync("bash", ["-eo", "pipefail", "-c", script], { encoding: "utf8", env: { PATH: process.env.PATH, GITHUB_ENV: out, ...env } });
  expect(r.status, r.stdout + r.stderr).toBe(0);
  return Object.fromEntries(readFileSync(out, "utf8").trim().split("\n").map((l) => l.split(/=(.*)/s).slice(0, 2)));
}
const tag = (v: string) => versions(v, { GITHUB_REF_TYPE: "tag", GITHUB_REF_NAME: `v${v}`, GITHUB_SHA: "0123456789abcdef" });
const branch = (v: string) => versions(v, { GITHUB_REF_TYPE: "branch", GITHUB_REF_NAME: "release/x", GITHUB_SHA: "0123456789abcdef" });

/** What cargo-deb is given as --deb-version, with the step's variables. */
function given(vars: Record<string, string>): string {
  const r = spawnSync("bash", ["-c", `cargo() { printf '%s\\n' "$@"; }; PWD=/x\n${step(".deb")}`], { encoding: "utf8", env: { PATH: process.env.PATH, TARGET: "t", ...vars } });
  const words = r.stdout.split("\n");
  return words[words.indexOf("--deb-version") + 1]!;
}

const hasBash = spawnSync("bash", ["-c", "true"]).status === 0;
const hasDpkg = spawnSync("dpkg", ["--version"]).status === 0;

describe.skipIf(!hasBash)("the .deb's version", () => {
  it("is the release's, with ~ before a pre-release", () => {
    expect(given(tag("0.3.0-preview"))).toBe("0.3.0~preview");
    expect(given(tag("0.3.0-rc.1"))).toBe("0.3.0~rc.1");
    expect(given(tag("0.3.0"))).toBe("0.3.0");
    expect(given(branch("0.3.0"))).toBe("0.3.0~0123456789ab");
    // The archives, the tag and the binaries keep the release's own.
    expect(tag("0.3.0-preview")).toMatchObject({ VERSION: "0.3.0-preview", CRATE_VERSION: "0.3.0-preview" });
  });

  it.skipIf(!hasDpkg)("sorts after the release before it and before the final one, for dpkg", () => {
    const lt = (a: string, b: string) => spawnSync("dpkg", ["--compare-versions", a, "lt", b]).status === 0;
    const preview = given(tag("0.3.0-preview"));
    expect(lt("0.2.1", preview)).toBe(true);
    expect(lt(preview, given(tag("0.3.0")))).toBe(true);
    expect(lt(given(branch("0.3.0-preview")), preview)).toBe(true);
  });

  it("does not change the file's name, which SHA256SUMS and the install page give", () => {
    const vars = tag("0.3.0-preview");
    const t = mkdtempSync(join(tmpdir(), "deb-name-"));
    // cargo-deb 3.8.0 names the file by --deb-version (its config.rs).
    mkdirSync(join(t, "target/debian"), { recursive: true });
    mkdirSync(join(t, "dist"));
    writeFileSync(join(t, `target/debian/derm_${given(vars)}_amd64.deb`), "x");
    const cp = step("assemble").split("\n").filter((l) => /^\s*cp target\/debian\//.test(l));
    expect(cp).toHaveLength(1);
    const r = spawnSync("bash", ["-euo", "pipefail", "-c", cp[0]!], { cwd: t, encoding: "utf8", env: { PATH: process.env.PATH, ...vars } });
    expect(r.status, r.stderr).toBe(0);
    expect(existsSync(join(t, "dist/derm_0.3.0-preview_amd64.deb")), readdirSync(join(t, "dist")).join()).toBe(true);
  });
});
