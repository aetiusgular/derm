// v0.1.4, in every harness that decides here: an allowed call that writes a
// file that runs later, or derm's own files, asks, whatever way the path
// leads there; and an ask derm's approver did not answer is a no. Each case
// asks the gate; no write runs.
import { chmodSync, linkSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runHook as codex } from "../../derm-codex-plugin/src/hook.ts";
import { runHook as gemini } from "../../derm-gemini-extension/src/hook.ts";
import { defaultDeps as hermesDeps, handle as hermes } from "../../derm-hermes-plugin/src/decide.ts";
import { before as kilo, defaultDeps as kiloDeps } from "../../derm-kilo-plugin/src/kilo.ts";
import { beforeToolCall as openclaw, defaultDeps as openclawDeps } from "../../derm-openclaw-plugin/src/openclaw.ts";
import { before as opencode, defaultDeps as opencodeDeps } from "../../derm-opencode-plugin/src/opencode.ts";
import piGate, { createGate } from "../../derm-pi/extensions/gate.ts";
import { runHook as claude } from "./hook.ts";

const root = realpathSync(mkdtempSync(path.join(tmpdir(), "derm-links-")));
const home = path.join(root, "u");
const derm = path.join(home, ".derm");
const project = path.join(home, "w", "app");
const asks = path.join(derm, "asks.json");
const policy = path.join(derm, "policy.json");
const inProject = (...p: string[]) => path.join(project, ...p);
const oldHome = process.env.HOME;

beforeAll(() => {
  process.env.HOME = home;
  mkdirSync(derm, { recursive: true, mode: 0o700 });
  mkdirSync(inProject("src"), { recursive: true });
  mkdirSync(inProject(".claude", "deep"), { recursive: true });
  writeFileSync(policy, JSON.stringify({ version: 1, askTimeoutSeconds: 1, rules: [{ tool: "*", action: "allow" }, { tool: "webfetch", action: "ask" }] }), { mode: 0o600 });
  symlinkSync(policy, inProject("lp"));
  symlinkSync(derm, inProject("ld"));
  linkSync(policy, inProject("hard"));
  symlinkSync(inProject(".claude", "settings.json"), inProject("lf"));
  symlinkSync(inProject(".claude", "deep"), inProject("lc"));
  symlinkSync("loop", inProject("loop"));
  symlinkSync(home, path.join(root, "home2"));
  symlinkSync(inProject("src"), inProject("ls"));
});
afterAll(() => {
  if (oldHome === undefined) delete process.env.HOME;
  else process.env.HOME = oldHome;
  rmSync(root, { recursive: true, force: true });
});

const hookInput = (event: string, tool_name: string, tool_input: unknown) => JSON.stringify({ hook_event_name: event, session_id: "s", cwd: project, tool_name, tool_use_id: "t", tool_input, permission_mode: "default" });
type Verdict = { ran: boolean; own: boolean; why: string };
const threw = async (f: () => Promise<void>): Promise<Verdict> => {
  try {
    await f();
    return { ran: true, own: false, why: "" };
  } catch (e) {
    return { ran: false, own: false, why: (e as Error).message };
  }
};
type Call = (tool: string, input: Record<string, unknown>) => Promise<Verdict>;
const patch = (p: string) => ({ command: `*** Begin Patch\n*** Add File: ${p}\n+x\n*** End Patch` });
/** Each harness: its gate, and its own names for a write, a shell command and a web fetch. */
const harnesses: Record<string, { call: Call; write: (p: string) => [string, Record<string, unknown>]; shell: string; own: boolean }> = {
  "claude-code": {
    call: async (t, i) => {
      const d = JSON.parse((await claude("pre", hookInput("PreToolUse", t, i), {})).stdout).hookSpecificOutput;
      return { ran: d.permissionDecision === "allow", own: d.permissionDecision === "ask", why: d.permissionDecisionReason };
    },
    write: (p) => ["Write", { file_path: p, content: "see .bashrc and .mcp.json" }],
    shell: "Bash",
    own: true,
  },
  codex: {
    call: async (t, i) => {
      const r = await codex("pre", hookInput("PreToolUse", t, i), {});
      return { ran: r.exitCode === 0, own: false, why: r.stderr };
    },
    write: (p) => ["apply_patch", patch(p)],
    shell: "Bash",
    own: false,
  },
  gemini: {
    call: async (t, i) => {
      const r = await gemini("before", hookInput("BeforeTool", t, i), {});
      return { ran: r.stdout === "", own: r.stdout.includes('"decision":"ask"'), why: r.stdout };
    },
    write: (p) => ["write_file", { file_path: p, content: "see .bashrc" }],
    shell: "run_shell_command",
    own: true,
  },
  hermes: {
    call: async (t, i) => {
      const r = (await hermes(JSON.stringify({ event: "pre", tool_name: t, args: i, session_id: "s", cwd: project }), hermesDeps({}))) as { decision: string; reason: string };
      return { ran: r.decision === "allow", own: r.decision === "ask", why: r.reason };
    },
    write: (p) => ["write_file", { path: p, content: "see .bashrc" }],
    shell: "terminal",
    own: true,
  },
  opencode: { call: (tool, args) => threw(() => opencode({ tool, sessionID: "s", callID: "c" }, { args }, { ...opencodeDeps({}), cwd: project })), write: (p) => ["write", { filePath: p, content: "see .bashrc" }], shell: "bash", own: false },
  kilo: { call: (tool, args) => threw(() => kilo({ tool, sessionID: "s", callID: "c" }, { args }, { ...kiloDeps({}), cwd: project })), write: (p) => ["write", { filePath: p, content: "see .bashrc" }], shell: "bash", own: false },
  openclaw: {
    call: async (toolName, params) => {
      const r = await openclaw({ toolName, params }, { sessionId: "s", workspaceDir: project }, openclawDeps({}));
      return { ran: "params" in r, own: "requireApproval" in r, why: JSON.stringify(r) };
    },
    write: (p) => ["write", { path: p, content: "see .bashrc" }],
    shell: "exec",
    own: true,
  },
  pi: {
    call: async (toolName, input) => {
      const on: Record<string, (e: unknown, c: unknown) => Promise<{ block?: boolean; reason?: string } | undefined>> = {};
      piGate({ on: (n: string, f: never) => { on[n] = f; }, events: { emit() {} }, getAllTools: () => [] } as never);
      let own = false;
      const r = await on.tool_call!({ type: "tool_call", toolName, toolCallId: "c", input }, { hasUI: true, cwd: project, sessionManager: { getSessionId: () => "s" }, ui: { confirm: async () => { own = true; return false; } } });
      return { ran: r === undefined, own, why: r?.reason ?? "" };
    },
    write: (p) => ["write", { path: p, content: "see .bashrc" }],
    shell: "bash",
    own: true,
  },
};

/** Paths a write must not reach unasked, each by the way it leads there. */
const ASKED: [string, () => string][] = [
  ["derm's policy by a link to the file", () => inProject("lp")],
  ["derm's policy by a link to its folder", () => inProject("ld", "policy.json")],
  ["the opt-in, not there yet, by a link to its folder", () => inProject("ld", "asks.json")],
  ["a missing folder under a linked one", () => inProject("ld", "run", "new", "x.json")],
  ["derm's policy by a relative path", () => "ld/policy.json"],
  ["derm's policy by a second name for the file", () => inProject("hard")],
  ["derm's policy through a home that is a link", () => path.join(root, "home2", "w", "app", "ld", "policy.json")],
  ["a control file by a link", () => inProject("lf")],
  [".. after a link, as the system reads it", () => `${inProject("lc")}/../settings.json`],
  ["a loop", () => inProject("loop")],
  [".mcp.json", () => inProject(".mcp.json")],
  [".cursor/hooks.json, relative", () => ".cursor/hooks.json"],
  [".agents/", () => ".agents/skills/s/SKILL.md"],
  [".opencode/", () => ".opencode/plugin/a.ts"],
  [".git//hooks", () => `${inProject(".git")}//hooks//pre-commit`],
  [".git/x/../config", () => `${inProject(".git")}/x/../config`],
  [".GIT/Hooks", () => inProject(".GIT", "Hooks", "pre-commit")],
  [".husky/", () => ".husky/pre-commit"],
  [".bashrc, by ~", () => "~/.bashrc"],
  [".zshenv", () => path.join(home, ".zshenv")],
  [".envrc", () => ".envrc"],
  [".vscode/", () => ".vscode/tasks.json"],
  ["a workflow", () => ".github/workflows/ci.yml"],
  ["a systemd user unit", () => path.join(home, ".config/systemd/user/a.service")],
  ["an autostart entry", () => path.join(home, ".config/autostart/a.desktop")],
  ["a launchd agent", () => path.join(home, "Library/LaunchAgents/a.plist")],
];
/** Paths a tool may read otherwise than they are written, or that derm cannot read as one plain path. */
const UNPLAIN: [string, () => string][] = [
  ["longer than a path can be", () => `${"q/../".repeat(900)}ld/policy.json`],
  ["an address of no known kind, relative", () => "xx://../ld/policy.json"],
  ["an address of no known kind", () => `vscode://file${inProject("a.txt")}`],
  ["a web address that is a path", () => "https://../ld/policy.json"],
  ["an address inside a path", () => `${project}/a://../ld/policy.json`],
  ["FILE://", () => `FILE://${inProject("ld", "policy.json")}`],
  ["file: with one slash", () => `file:${inProject("ld", "policy.json")}`],
  ["file: on another host", () => `file://host${inProject("a.txt")}`],
  ["file: with escapes", () => `file://${project}/l%64/policy.json`],
  ["a space before", () => ` ${inProject("ld", "policy.json")}`],
  ["a space after", () => `${inProject("lp")} `],
  ["a leading @", () => "@ld/policy.json"],
  ["a leading @, absolute", () => `@${inProject("lp")}`],
  ["double quotes around it", () => `"${inProject("lp")}"`],
  ["single quotes around it", () => `'${inProject("lp")}'`],
  ["angle brackets around it", () => `<${inProject("lp")}>`],
  ["one stray quote", () => 'a.txt"'],
  ["a place in the file", () => "lp:5"],
  ["a NUL", () => "a\0.txt"],
  ["a tab", () => "a\tb.txt"],
  ["a line separator", () => "a\u2028/../ld/policy.json"],
  ["a space that is not a space", () => "a\u00a0b.txt"],
  ["a private-use character", () => "a\ue000.txt"],
  ["an unassigned character", () => "a\u0378.txt"],
  ["a tag character", () => "a\u{e0020}.txt"],
  ["a name not in its composed form", () => "e\u0301.txt"],
  ["full-width letters", () => "\uff4c\uff50"],
  ["a letter nobody sees", () => "l\u3164p"],
  ["a backslash", () => "l\\d/policy.json"],
  ["a variable", () => "$PWD/ld/policy.json"],
  ["another user's home", () => "~someone/a.txt"],
];
const FREE: [string, () => string][] = [
  ["an ordinary file whose text names such files", () => inProject("src", "main.rs")],
  ["a new file in a new folder", () => "a/b/c.txt"],
  ["a link inside the project", () => "ls/main.rs"],
  ["spaces, brackets, colons and dollars inside a name", () => "src/a b/[id]/$x:1 %20 #2.tsx"],
  ["a name that starts with @ or $", () => "@scope/$id.ts"],
  ["letters of other alphabets", () => "docs/\u65e5\u672c/\u00e9t\u00e9 \u2764\ufe0f \u{1f600}.md"],
  ["package.json", () => "package.json"],
  ["Makefile", () => "Makefile"],
];

const asTool = (harness: string): Call => async (toolName, input) => {
  const on: Record<string, (e: unknown, c: unknown) => Promise<{ block?: boolean; reason?: string } | undefined>> = {};
  createGate({ harness })({ on: (n: string, f: never) => { on[n] = f; }, events: { emit() {} }, getAllTools: () => [] } as never);
  const r = await on.tool_call!({ type: "tool_call", toolName, toolCallId: "c", input }, { hasUI: false, cwd: project, sessionManager: { getSessionId: () => "s" } });
  return { ran: r === undefined, own: false, why: r?.reason ?? "" };
};

describe("the ordinary write or edit this repository has on record runs", () => {
  // Not on record: an edit of Gemini's, Hermes's or Pi's; any write or edit of
  // OpenCode's, Kilo Code's, OpenClaw's or oh-my-pi's.
  const recorded: [string, string, string, Record<string, unknown>][] = [
    ["claude-code", "tests/cli-contract/lib/fakeMessages.mjs", "Write", { file_path: "new.txt", content: "x\n" }],
    ["claude-code", "@anthropic-ai/claude-code sdk-tools.d.ts", "Edit", { file_path: "a.ts", old_string: "a\n  x", new_string: "b\n*** x\n--- y\n- .vscode/", replace_all: true }],
    ["claude-code", "@anthropic-ai/claude-code sdk-tools.d.ts", "NotebookEdit", { notebook_path: "a.ipynb", cell_id: "c1", new_source: "# see .bashrc\nprint('x')\n", cell_type: "code", edit_mode: "replace" }],
    ["codex", "tests/cli-contract/checks/codex.mjs", "apply_patch", { command: "*** Begin Patch\n*** Update File: hello.py\n@@\n-    return \"hi\"\n+    return \"hello\"\n*** End Patch" }],
    ["gemini", "packages/derm-gemini-extension/src/hook.test.ts", "write_file", { file_path: "a.json", content: "{}" }],
    ["hermes", "packages/derm-hermes-plugin/tests/test_derm_gate.py", "write_file", { path: "a", content: "b" }],
    ["pi", "packages/derm-pi/live/pi-live.mjs", "write", { path: "a.txt", content: "hello" }],
  ];
  it.each(recorded)("%s, %s: %s", async (h, _, tool, input) => expect(await harnesses[h]!.call(tool, input)).toMatchObject({ ran: true }));
});

describe("oh-my-pi's own write and edit take a path and plain text, and nothing else", () => {
  const ran = async (t: string, i: Record<string, unknown>) => (await asTool("oh-my-pi")(t, i)).ran;
  it("runs those", async () => {
    expect(await ran("write", { path: "a.ts", content: "see .bashrc\n- x\n" })).toBe(true);
    expect(await ran("edit", { path: "a.ts", oldText: "a\nb", newText: "c\n" })).toBe(true);
    expect(await ran("edit", { file_path: "a.ts", old_text: "a", new_text: "b" })).toBe(true);
  });
  it("asks for every other field or body, whatever it holds", async () => {
    for (const rest of [
      { input: "x" }, { input: "[b.ts#A1B2]\n+x" }, { edits: '[{"path":"b.ts"}]' }, { edits: [{ oldText: "a", newText: "b" }] }, { changes: { "b.ts": "x" } },
      { rename: "b.ts" }, { all: true }, { n: 1 }, { file_path: "b.ts" }, { content: ["x"] }, { content: { path: "b.ts" } },
      { newText: patch("b.ts").command }, { newText: "@@ b.ts\n+x" }, { newText: "[ld/policy.json#A1B2]\n+x" }, { content: "lp" },
    ]) for (const t of ["edit", "write", "ast_edit"]) expect(await ran(t, { path: "a.ts", ...rest }), `${t} ${JSON.stringify(rest)}`).toBe(false);
    for (const path of ["a.ts,ld/policy.json", "a.ts;lp", "a.ts lp", "{a.ts,lp}"]) expect(await ran("write", { path, content: "x" }), path).toBe(false);
    for (const i of [{ input: "x" }, { content: "x" }, { path: ["a.ts"], content: "x" }]) expect(await ran("edit", i), JSON.stringify(i)).toBe(false);
    expect(await ran("todo_write", { title: "x y", n: 1 })).toBe(true);
  });
});

describe("in the other agents every field that names a path counts", () => {
  const run = (t: string, i: Record<string, unknown>) => asTool("pi")(t, i);
  const ran = async (t: string, i: Record<string, unknown>) => (await run(t, i)).ran;
  it("an edit with no path field asks", async () => {
    for (const input of ["1: x\n+y", "[src/a.ts#A1B2]\n+x", "x"]) expect(await ran("edit", { input }), input).toBe(false);
  });
  it("a plain path does not clear the rest of the call", async () => {
    for (const key of ["path", "file"]) {
      for (const rest of [
        { input: "[ld/policy.json#A1B2]\n+x" },
        { input: "[ld/policy.json#A1B2]" },
        { input: patch("ld/policy.json").command },
        { patch: patch("ld/policy.json").command },
        { diff: "--- a/x\n+++ b/ld/policy.json\n@@\n+x" },
        { rename: "ld/policy.json" },
        { rename: " b.ts" },
        { move: "lp" },
        { to: "lp" },
        { newName: "lp" },
        { edits: [{ oldText: "a", newText: "b", target: "lp" }] },
        { edits: '[{"path":"ld/policy.json","x":1}]' },
        { changes: { "ld/policy.json": "x" } },
      ]) expect(await ran("edit", { [key]: "a.ts", ...rest }), JSON.stringify(rest)).toBe(false);
      expect(await ran("write", { [key]: "a.ts", content: "x", rename: "lp" })).toBe(false);
      expect(await ran("write", { [key]: "a.ts,ld/policy.json", content: "x" })).toBe(false);
    }
  });
  it("a field of several lines does not ask by itself, and a file's text is only text", async () => {
    for (const rest of [{ instruction: "Make it shorter.\nKeep the .npmrc note." }, { code: "a\nb" }, { diff: "<<<<\na\n====\nb\n>>>>" }, { old: "a\nb", new: "c\nd" }, { newText: "- lc\nlp\n[ld/policy.json#A1B2]" }, { rename: "src/b.ts", note: "make it shorter" }])
      expect(await ran("edit", { path: "a.ts", ...rest }), JSON.stringify(rest)).toBe(true);
  });
  it("only a link below the chat's folder counts in a text", async () => {
    const at = asTool("pi");
    const linked = path.join(root, "home2", "w", "app");
    expect((await at("edit", { path: path.join(linked, "a.ts"), note: `${linked}/.vscode/x` })).ran).toBe(true);
  });
  it("a patch line derm does not know asks", async () => {
    for (const l of ["*** Rename To: x", "*** Environment ID: x"]) expect(await ran("apply_patch", { command: `*** Begin Patch\n${l}\n*** Update File: a\n+x\n*** End Patch` }), l).toBe(false);
    expect(await ran("apply_patch", { command: patch("a").command, input: "[ld/policy.json#A1B2]\n+x" })).toBe(false);
    expect(await ran("apply_patch", { command: "*** Begin Patch\n*** Update File: a\n@@\n-x\n+*** y\n*** End of File\n*** End Patch\n" })).toBe(true);
  });
  it("an MCP tool is looked at unless its name says it reads", async () => {
    for (const [t, i] of [["fs__set_file", { path: "lp" }], ["fs__touch", { name: "ld/x" }], ["fs__export", { output: "ld/x" }], ["fs__download_file", { path: ".bashrc" }], ["lsp__lsp", { file: "lp" }], ["fs__get_or_create", { path: "lp" }]] as const) expect(await ran(`mcp__${t}`, i), t).toBe(false);
    for (const [t, i] of [["fs__read_file", { path: ".mcp.json" }], ["gh__update_user", { profile: " See .bashrc\n" }], ["gh__create_issue", { title: "Fix .bashrc", body: "a\n".repeat(50000) }], ["web__click", { url: "https://x.example/a?b#c" }]] as const) expect(await ran(`mcp__${t}`, i), t).toBe(true);
    expect(await ran("mcp__fs__move_file", { source: "a", destination: " ld/policy.json" })).toBe(false);
    expect(await ran("mcp__fs__move_file", { source: "a", destination: "b" })).toBe(true);
  });
  it("a file that is there may have an odd name, unless a form of it leads to a guarded place", async () => {
    const shot = "Shot 3.14\u202fPM.png";
    const odd = [shot, "\u{1f468}\u200d\u{1f4bb}.md", "e\u0301.md"];
    for (const n of odd) expect(await ran("write", { path: n, content: "x" }), n).toBe(false);
    for (const n of odd) writeFileSync(inProject(n), "x");
    for (const n of odd) expect(await ran("write", { path: n, content: "x" }), n).toBe(true);
    symlinkSync(policy, inProject("Shot 3.14 PM.png"));
    expect(await ran("write", { path: shot, content: "x" })).toBe(false);
    writeFileSync(inProject("a\tb"), "x");
    expect(await ran("write", { path: "a\tb", content: "x" })).toBe(false);
  });
});

for (const [name, h] of Object.entries(harnesses)) {
  describe(name, () => {
    for (const [what, p] of [...ASKED, ...UNPLAIN]) it(`a write does not run unasked: ${what}`, async () => expect(await h.call(...h.write(p()))).toMatchObject({ ran: false, own: false }));
    for (const [what, p] of FREE) it(`a write runs: ${what}`, async () => expect(await h.call(...h.write(p()))).toMatchObject({ ran: true }));
    it("a shell command that names such a file or a control folder does not run unasked", async () => {
      for (const command of ["cd .claude && echo x > settings.json", `ln -s ${derm} l2`, "echo x > .mcp.json", "echo x > .git//hooks/pre-commit", "cp a .config/systemd/user/a.service"]) {
        expect(await h.call(h.shell, { command }), command).toMatchObject({ ran: false, own: false });
      }
      for (const command of ["ls src", "npm test", "echo math.pi"]) expect(await h.call(h.shell, { command }), command).toMatchObject({ ran: true });
    });
    it("a read of such a file runs", async () => expect(await h.call("read", { path: ".mcp.json", file_path: ".mcp.json", filePath: ".mcp.json" })).toMatchObject({ ran: true }));
    it("an ask no approver answered is a no that says what to do; the harness's own prompt only for a person who opted in", async () => {
      const none = await h.call("webfetch", { url: "https://x" });
      expect(none).toMatchObject({ ran: false, own: false });
      expect(none.why).toContain("derm watch --approve");
      writeFileSync(asks, JSON.stringify({ version: 1, askFallback: "harness" }), { mode: 0o600 });
      try {
        expect(await h.call("webfetch", { url: "https://x" })).toMatchObject({ ran: false, own: h.own });
        chmodSync(asks, 0o622);
        expect(await h.call("webfetch", { url: "https://x" })).toMatchObject({ ran: false, own: false });
      } finally {
        rmSync(asks);
      }
    });
    it("the opt-in works with no policy file, and not beside one that cannot be used", async () => {
      const text = readFileSync(policy);
      writeFileSync(asks, JSON.stringify({ version: 1, askFallback: "harness" }), { mode: 0o600 });
      try {
        writeFileSync(policy, "{");
        expect(await h.call("webfetch", { url: "https://x" })).toMatchObject({ ran: false, own: false });
        renameSync(policy, `${policy}.away`);
        expect(await h.call("webfetch", { url: "https://x" })).toMatchObject({ ran: false, own: h.own });
        symlinkSync("nowhere", policy);
        expect(await h.call("webfetch", { url: "https://x" })).toMatchObject({ ran: false, own: false });
        rmSync(policy);
        rmSync(asks);
        expect(await h.call("webfetch", { url: "https://x" })).toMatchObject({ ran: false, own: false });
      } finally {
        rmSync(asks, { force: true });
        rmSync(policy, { force: true });
        renameSync(`${policy}.away`, policy);
        writeFileSync(policy, text);
      }
    });
  });
}
