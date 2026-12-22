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
  // Each page names the tap it shipped with: opone111/tap from 0.3.0 on
  // (Tony, 18 Dec 2026), the old owner's tap in v0.2.0's historical notes.
  const pages = {
    "docs/install/macos.md": { tap: "opone111/tap", text: () => text("docs/install/macos.md") },
    "v0.2.0's notes": { tap: "aetiusgular/tap", text: () => {
      const notes = text("docs/release-notes.md");
      return notes.slice(notes.indexOf("# derm v0.2.0"), notes.indexOf("# derm v0.1.4"));
    } },
  };

  it.each(Object.keys(pages))("%s: Homebrew on macOS 27, an update that stays on the old derm, and an untrusted formula", (k) => {
    const page = pages[k as keyof typeof pages];
    const t = page.text();
    expect(t).toMatch(/macOS 27/);
    expect(t).toMatch(/Xcode 27 or later/);
    // Review round 5, R5-L3: plain `derm --version` reads the first derm on
    // PATH, which on Tony's Mac is ~/.local/bin/derm 0.1.3, not Homebrew's.
    expect(t).toContain("brew list --versions derm");
    expect(t, "a version check another derm on PATH can answer").not.toMatch(/check `derm --version`|If `derm --version`|brew upgrade [A-Za-z0-9-]+\/tap\/derm\nderm --version/);
    expect(t).toContain("brew update --force");
    expect(t).toContain(`brew trust --formula ${page.tap}/derm`);
    expect(t, "a cause Homebrew's source does not support").not.toMatch(/does not update a tap you have not trusted/);
  });

  it("v0.2.0's notes carry the Homebrew paragraph before the update lines", () => {
    const v020 = pages["v0.2.0's notes"].text();
    const para = v020.indexOf("**On a Mac with Homebrew:**");
    expect(para, "the paragraph").toBeGreaterThan(-1);
    expect(para).toBeLessThan(v020.indexOf("First derm itself:"));
    expect(para).toBeGreaterThan(v020.indexOf("## How to update"));
  });
});

// Tony, 15 Dec 2026 12:14: "correct docs/permissions.md's 'Unreadable' cell
// and the policy.rs comment". The page said secrets and sign-in files are
// "Unreadable" under gate and srt, and policy.rs that SECRET_PATHS are also
// in srt's denyRead. Read: the list derm hands srt
// (crates/derm-cli/src/run/plan.rs, `deny_read`) has no Library/Keychains,
// .config/gcloud, .azure or .env, and leaves out the running harness's own
// sign-in file. Run: under srt 0.0.82 with no keychain deny a sandboxed
// command read a dummy login-keychain item with `security
// find-generic-password`, on macOS 26.7.3 and 27.0.1 (run 49641769747 of
// probe/srt-keychain). srt's own profile allows the keychain daemon's
// lookups (macos-sandbox-utils.js:785, 907 at 0.0.82).
describe("the permissions page says what srt hides and what it does not", () => {
  const page = text("docs/permissions.md");
  const row = page.split("\n").find((l) => l.startsWith("| **Secrets**")) ?? "";
  const cells = row.split("|").map((c) => c.trim());

  it("the Secrets row's srt cell is not a bare Unreadable", () => {
    expect(row, "the Secrets row").not.toBe("");
    expect(cells[3]).not.toBe("Unreadable");
    expect(cells[3]).toMatch(/own sign-in/);
    expect(cells[3]).toContain("(#secrets-under-srt)");
  });

  it("a note names the keychain read and how sure each part is", () => {
    const at = page.indexOf("### Secrets under srt");
    expect(at, "the note").toBeGreaterThan(-1);
    const note = page.slice(at, page.indexOf("\n## ", at));
    expect(note).toContain("security find-generic-password");
    expect(note).toContain("`~/Library/Keychains`");
    expect(note).toContain("`~/.config/gcloud`");
    expect(note).toContain("`~/.azure`");
    expect(note).toContain("srt 0.0.82");
    expect(note).toMatch(/\*\*Run:\*\*/);
    expect(note).toMatch(/\*\*Read, not run:\*\*/);
    expect(note).toContain("(security-limits.md)");
    expect(note).toContain("SR-5");
  });

  // Review round 1, L-3: that `.env`, `~/.config/gcloud` and `~/.azure` are
  // off the list derm hands srt is read (plan.rs `deny_read`); that a program
  // under srt can then read them was not run, and srt's own code was not read
  // for a read deny of its own. The page marks it so, and does not state it
  // as a fact.
  it("the paths off srt's list are marked read, not run", () => {
    const at = page.indexOf("### Secrets under srt");
    const note = page.slice(at, page.indexOf("\n## ", at));
    expect(note, "stated as a fact").not.toMatch(/but a program the agent starts can read it\./);
    const line = note.split("\n").find((l) => l.startsWith("- **Read, not run:**") && l.includes("`.env`")) ?? "";
    expect(line, "a Read, not run line for the paths off the list").not.toBe("");
    expect(line).toContain("`~/.config/gcloud`");
    expect(line).toContain("`~/.azure`");
    expect(line).toContain("plan.rs");
    expect(line).toMatch(/srt's own code was not read/);
    expect(cells[3], "the cell states it as a fact").not.toMatch(/can be read by a program/);
  });

  it("policy.rs no longer says srt hides every secret path", () => {
    const rs = text("crates/derm-core/src/policy.rs");
    const at = rs.indexOf("pub const SECRET_PATHS");
    const comment = rs.slice(rs.lastIndexOf("\n\n", at), at);
    expect(comment).not.toMatch(/these paths are\s*\/\/\/ also unreadable/);
    expect(comment).toMatch(/shorter/);
    expect(comment).toMatch(/Library\/Keychains/);
  });
});

// Tony, 15 Dec 2026 13:29: "option 1, leave api.anthropic.com refused ... say
// plainly that an organization's server-pushed Claude Code settings and
// policy limits are not applied in an account chat." His 0.2.1 box smoke turn
// showed about ten `signin.connect refused api.anthropic.com:443` records in
// a working account Claude Code chat. Read: an account chat's tunnel admits
// only `account_sign_in_hosts` (crates/derm-cli/src/run/harness.rs:68-74,
// 98-103; run/user/chat.rs `sign_in_route`), for Claude Code
// platform.claude.com:443 alone, and the chat's last line names what it
// refused (`sign_in_route_lines`). Claude Code 2.1.322 builds its settings
// and policy limits requests from a fixed `BASE_API_URL`,
// "https://api.anthropic.com", not from ANTHROPIC_BASE_URL, which is the tap.
describe("the pages say Claude Code's own api.anthropic.com calls are refused in an account chat", () => {
  const section = (page: string, heading: RegExp) => {
    const m = heading.exec(page);
    if (!m) return "";
    const end = page.indexOf("\n## ", m.index + 1);
    return page.slice(m.index, end === -1 ? undefined : end);
  };
  const pages = {
    "README.md, agent accounts": () => section(text("README.md"), /^## Agent accounts \(Linux\)$/m),
    "docs/security-limits.md": () => section(text("docs/security-limits.md"), /^## .*api\.anthropic\.com.*$/m),
  };

  it.each(Object.keys(pages))("%s", (k) => {
    const t = pages[k as keyof typeof pages]();
    expect(t, "the section").not.toBe("");
    expect(t).toContain("`signin.connect refused api.anthropic.com:443`");
    expect(t).toMatch(/by design/);
    expect(t).toMatch(/through derm's tap/);
    expect(t).toMatch(/organization's server-pushed Claude Code settings and policy limits are not applied in an account chat/);
    expect(t).toMatch(/blank or stale \(not run\)/);
  });

  it("the limits page names the calls, the sign-in host and what was not run", () => {
    const t = pages["docs/security-limits.md"]();
    for (const w of ["account", "usage", "telemetry", "feature flags"]) expect(t).toContain(w);
    expect(t).toContain("`platform.claude.com`");
    expect(t).toContain("Claude Code 2.1.322");
    expect(t).toMatch(/\*\*What you can do\.\*\*/);
  });

  // Review round 1, L-1; Tony, 15 Dec 2026 17:21: "(b) now, add the pointer
  // sentence marked "read, not run"". The older Team or Enterprise section
  // says an organization's settings can turn the gate off in an account
  // chat; the tunnel section says they are not applied there. The older one
  // points at the newer, says that claim is read and not run on such a
  // sign-in, and that it stands until a run shows it.
  it("the Team or Enterprise section points at the tunnel section and says which reading stands", () => {
    const older = section(text("docs/security-limits.md"), /^## On a Team or Enterprise sign-in.*$/m);
    expect(older, "the older section").not.toBe("");
    expect(older).toContain("(#in-an-account-chat-claude-codes-own-calls-to-apianthropiccom-are-refused)");
    const line = older.split("\n").find((l) => l.includes("(#in-an-account-chat-")) ?? "";
    expect(line).toMatch(/server-pushed settings and policy limits are not applied in an account chat/);
    expect(line).toMatch(/read, not run/);
    expect(line).toMatch(/Team or Enterprise sign-in/);
    expect(line).toMatch(/fails safe/);
    expect(older.indexOf(line)).toBeLessThan(older.indexOf("**What you can do.**"));
  });

  it("the README points at the limits page", () => {
    expect(pages["README.md, agent accounts"]()).toContain("(docs/security-limits.md)");
  });
});

// G2b decision 40 (b) (design g2b_settings_port_design.md 3.2 and 2.9;
// round 3 review's design call (4), agreed with a wording condition): on a
// Mac agent account a project's cache folder is writable by every chat of
// the project, and tools read their own settings from it, so the limits
// page names it beside the working folder, with the tools' files, that it
// lasts across chats and harnesses, and that it stays inside the sandbox.
describe("the limits page names a Mac account project's cache folder", () => {
  const page = text("docs/security-limits.md");
  const m = /^## .*cache folder.*$/m.exec(page);
  const end = m ? page.indexOf("\n## ", m.index + 1) : -1;
  const t = m ? page.slice(m.index, end === -1 ? undefined : end) : "";

  it("has the section", () => {
    expect(t, "the section").not.toBe("");
  });

  it("names the folder, the working folder beside it and the tools' files", () => {
    expect(t).toContain("`<project>/cache`");
    expect(t).toMatch(/working folder/);
    for (const w of ["`CARGO_HOME/config.toml`", "`RUSTUP_HOME/settings.toml`", "`.pth`", "`PYTHONUSERBASE`", "`GEM_HOME`"])
      expect(t).toContain(w);
  });

  it("says it lasts across chats and harnesses and stays inside the sandbox", () => {
    expect(t).toMatch(/every later chat of the project/);
    expect(t).toMatch(/a Codex chat can leave .* that a later Claude Code chat/);
    expect(t).toMatch(/inside the chat's sandbox/);
    expect(t).toMatch(/\*\*What you can do\.\*\*/);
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
