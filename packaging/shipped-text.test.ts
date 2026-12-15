// The text a release user reads inside the archives (release check RC2, RC3,
// RC5): the files release.yml and packaging/macos/build-zip.sh copy in, and
// the release notes. Build-session notes and "not published yet" lines are
// true of a branch, not of a release.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const root = new URL("../", import.meta.url);
const text = (p: string) => readFileSync(new URL(p, root), "utf8");

// Copied into the archives beside the binaries.
const UNITS = [
  "crates/derm-daemon/units/derm-daemon.service",
  "crates/derm-daemon/units/io.github.aetiusgular.derm.daemon.plist",
  "packaging/deb/derm-daemon.service",
  "crates/derm-audit-linux/units/derm-audit-feed.service",
  "packaging/deb/derm-audit-feed.service",
];
// Read by a release user; the README is also in the archives. The README's
// open items name a wave 4 lane as their owner on purpose, so the build-note
// check below runs on the units only.
const PAGES = [
  "README.md",
  "docs/release-notes.md",
  "docs/install/macos.md",
  "docs/install/linux.md",
  "docs/install/agents.md",
];

// Phrases found in a v0.1.0 archive by the release check.
const BUILD_NOTES = [/\blane [A-R]\b/i, /not run in a build session/i, /the (box|Mac) test installs it/i];
const UNPUBLISHED = [
  /is being prepared on/i,
  /nothing is published yet/i,
  /once the tap .* is published/i,
  /once the tap is up/i,
];

describe("shipped text is written for a release user", () => {
  it.each(UNITS)("%s carries no build-session note", (p) => {
    const t = text(p);
    for (const re of [...BUILD_NOTES, ...UNPUBLISHED]) expect(t, `${p}: ${re}`).not.toMatch(re);
  });

  it.each(PAGES)("%s says what is published", (p) => {
    const t = text(p);
    for (const re of UNPUBLISHED) expect(t, `${p}: ${re}`).not.toMatch(re);
  });

  it("the install pages unpack the zip by its own folder", () => {
    const mac = text("docs/install/macos.md");
    expect(mac).toMatch(/cd derm-<version>-macos/);
    expect(mac).not.toMatch(/unzip derm-<version>-macos\.zip -d derm\b/);
  });

  // v0.2.0's check after publishing (15 Dec 2026): on Tony's Mac `brew update`
  // left the tap at the old formula, so `brew upgrade` stayed on 0.1.4 with
  // no error; `brew info` and `brew fetch` refused the untrusted formula; and
  // on macOS 27 Homebrew refused derm's formula until Xcode 27 and current
  // Command Line Tools were in place. Homebrew's update.sh (9aca2ad,
  // Library/Homebrew/cmd/update.sh:879-942) skips a tap's fetch when
  // api.github.com answers 304 for its local SHA and checks no trust, so the
  // pages state the effect and the fixes, not a cause: `brew update --force`
  // ("Always do a slower, full update check", cmd/update.rb:22-23) and
  // `brew trust --formula` (https://docs.brew.sh/Tap-Trust).
  const pages = {
    "docs/install/macos.md": () => text("docs/install/macos.md"),
    "v0.2.0's notes": () => {
      const notes = text("docs/release-notes.md");
      return notes.slice(notes.indexOf("# derm v0.2.0"), notes.indexOf("# derm v0.1.4"));
    },
  };

  it.each(Object.keys(pages))("%s: Homebrew on macOS 27, an update that stays on the old derm, and an untrusted formula", (k) => {
    const t = pages[k as keyof typeof pages]();
    expect(t).toMatch(/macOS 27/);
    expect(t).toMatch(/Xcode 27 or later/);
    // Review round 5, R5-L3: plain `derm --version` reads the first derm on
    // PATH, which on Tony's Mac is ~/.local/bin/derm 0.1.3, not Homebrew's.
    expect(t).toContain("brew list --versions derm");
    expect(t, "a version check another derm on PATH can answer").not.toMatch(/check `derm --version`|If `derm --version`|brew upgrade aetiusgular\/tap\/derm\nderm --version/);
    expect(t).toContain("brew update --force");
    expect(t).toContain("brew trust --formula aetiusgular/tap/derm");
    expect(t, "a cause Homebrew's source does not support").not.toMatch(/does not update a tap you have not trusted/);
  });

  it("v0.2.0's notes carry the Homebrew paragraph before the update lines", () => {
    const v020 = pages["v0.2.0's notes"]();
    const para = v020.indexOf("**On a Mac with Homebrew:**");
    expect(para, "the paragraph").toBeGreaterThan(-1);
    expect(para).toBeLessThan(v020.indexOf("First derm itself:"));
    expect(para).toBeGreaterThan(v020.indexOf("## How to update"));
  });
});

describe("the macOS zip has one top folder (RC5)", () => {
  const script = text("packaging/macos/build-zip.sh");

  it("stages under derm-<version>-macos/", () => {
    expect(script).toMatch(/stage=\$stage_root\/derm-\$version-macos/);
  });

  it("zips that folder with --keepParent, as Apple's notarization docs do", () => {
    expect(script).toMatch(/ditto -c -k --norsrc --noextattr --keepParent "derm-\$version-macos"/);
  });
});

// Release recheck RC8: with no policy file every call asks, and where an ask
// goes is each preset row's `coverage.ask`. The install page says so before
// the table, for every built adapter, in the same split as the rows.
describe("the agents page says what happens with no policy (RC8)", () => {
  const page = text("docs/install/agents.md");
  const presets = new URL("crates/derm-cli/src/connect/presets/", root);
  const index = JSON.parse(readFileSync(new URL("index.json", presets), "utf8"));
  const ids: string[] = [...index.harnesses, ...index.planned];
  // The agents' names as this page writes them.
  const NAMES: Record<string, string> = {
    "claude-code": "Claude Code",
    codex: "Codex",
    pi: "Pi",
    "oh-my-pi": "oh-my-pi",
    opencode: "OpenCode",
    kilo: "Kilo Code",
    gemini: "Gemini CLI",
    hermes: "Hermes Agent",
    openclaw: "OpenClaw",
    // Wave 4 (integration w4): lanes L, N and P.
    openclaude: "OpenClaude",
    "qwen-code": "Qwen Code",
    droid: "Droid",
    "command-code": "Command Code",
    kimi: "Kimi Code",
    auggie: "Auggie",
    "copilot-cli": "GitHub Copilot CLI",
    grok: "Grok Build",
    cursor: "Cursor",
    antigravity: "Antigravity CLI",
    goose: "goose",
    "mistral-vibe": "Mistral Vibe",
    crush: "Crush",
    kiro: "Kiro CLI",
    amp: "Amp",
    cline: "Cline CLI",
  };
  const sentence = page.match(
    /With no `~\/\.derm\/policy\.json` every call not on the reject list asks\. With no approver open, an agent that has a prompt of its own then shows that, and the others deny every tool call \(\[With no policy file\]\(#with-no-policy-file\)\)\. These have one, which `askFallback` can use too: (.*?)\. The others have none: (.*?)\. \(/,
  );
  const listed = (clause: string) => clause.split(/, | and /).map((s) => s.trim()).sort();
  const rows = ids.map((id) => JSON.parse(readFileSync(new URL(`${id}.json`, presets), "utf8")));
  const built = rows.filter((r) => r.coverage?.gate?.status === "built");

  it("says it before the install table", () => {
    expect(sentence, "the no-policy sentence").not.toBeNull();
    expect(page.indexOf(sentence![0])).toBeLessThan(page.indexOf("| Agent | Install |"));
  });

  it("knows every built adapter's ask route", () => {
    for (const r of built) {
      expect(NAMES[r.id], `${r.id} is built: give it a name on this page`).toBeDefined();
      expect(["own-prompt", "approver-or-deny"], r.id).toContain(r.coverage.ask);
    }
  });

  it("lists exactly the built adapters, each in its route's clause", () => {
    const by = (ask: string) => built.filter((r) => r.coverage.ask === ask).map((r) => NAMES[r.id]).sort();
    expect(listed(sentence![1])).toEqual(by("own-prompt"));
    expect(listed(sentence![2])).toEqual(by("approver-or-deny"));
  });
});
