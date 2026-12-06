// macOS agent accounts are off (Tony's C18 (b)): the Cargo feature that turns
// them on is for CI's root-macos job alone, never a default or a release.
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";

const read = (f: string) => readFileSync(new URL(`../${f}`, import.meta.url), "utf8").replaceAll("\r", "");

it("no release build turns a Cargo feature on", () => {
  for (const f of [
    ".github/workflows/release.yml",
    "packaging/macos/build-zip.sh",
    "packaging/deb/Cargo.toml",
    "packaging/homebrew/derm.rb.in",
    "packaging/homebrew/render.mjs",
  ]) {
    expect(read(f), f).not.toMatch(/macos-accounts-test|--features|--all-features|(^|\s)-F\s?[a-z"]/m);
  }
});

it("macos-accounts-test is no default, and only root-macos builds it", () => {
  const cargo = read("crates/derm-cli/Cargo.toml");
  expect(cargo).toMatch(/^default = \[\]$/m);
  expect(cargo.match(/macos-accounts-test/g)).toHaveLength(1);
  const built = read(".github/workflows/ci.yml").match(/cargo .*--features.*/g);
  expect(built).toEqual(["cargo build -p derm-cli --features macos-accounts-test --target-dir target/accounts-test"]);
});
