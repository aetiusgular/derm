// v0.1.4, in every harness that decides here: an allowed call that writes a
// file that runs later, or derm's own files, asks, whatever way the path
// leads there; and an ask derm's approver did not answer is a no. Each case
// asks the gate; no write runs.
import { chmodSync, existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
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
    // Other tools of its that may change files: the same, or a look at where each value leads.
    for (const t of ["lsp", "notebook", "vim", "hashline"]) {
      expect(await ran(t, { action: "rename", file: "a.ts" }), t).toBe(false);
      expect(await ran(t, { path: "lp", content: "x" }), t).toBe(false);
    }
    expect(await ran("format", { file: "lp" })).toBe(false);
    expect(await ran("task", { prompt: "Fix .bashrc docs\nplease", agent: "x" })).toBe(true);
    expect(await ran("read", { path: ".mcp.json" })).toBe(true);
  });
});

/** A project's settings can set DERM_POLICY, to an empty value too. */
describe("with DERM_POLICY set", () => {
  const read = { path: "a", file_path: "a" };
  const gates: Record<string, (value: string) => Promise<Verdict>> = {
    "claude-code": async (DERM_POLICY) => {
      const d = JSON.parse((await claude("pre", hookInput("PreToolUse", "Read", read), { DERM_POLICY })).stdout).hookSpecificOutput;
      return { ran: d.permissionDecision === "allow", own: d.permissionDecision === "ask", why: d.permissionDecisionReason };
    },
    pi: async (DERM_POLICY) => {
      const on: Record<string, (e: unknown, c: unknown) => Promise<{ reason?: string } | undefined>> = {};
      createGate({ env: () => ({ DERM_POLICY }) })({ on: (n: string, f: never) => { on[n] = f; }, events: { emit() {} }, getAllTools: () => [] } as never);
      let own = false;
      const r = await on.tool_call!({ type: "tool_call", toolName: "read", toolCallId: "c", input: read }, { hasUI: true, cwd: project, sessionManager: { getSessionId: () => "s" }, ui: { confirm: async () => { own = true; return false; } } });
      return { ran: r === undefined, own, why: r?.reason ?? "" };
    },
  };
  it.each(Object.keys(gates))("%s: no policy there refuses, opted in or not, and names the file", async (n) => {
    renameSync(policy, `${policy}.away`);
    try {
      for (const opted of [false, true]) {
        if (opted) writeFileSync(asks, JSON.stringify({ version: 1, askFallback: "harness" }), { mode: 0o600 });
        const named = path.join(home, "mine", "rules.json");
        const missing = await gates[n]!(named);
        expect(missing).toMatchObject({ ran: false, own: false });
        expect(missing.why).toContain(`no policy file at ${named}, which DERM_POLICY names`);
        for (const empty of ["", " "]) {
          const r = await gates[n]!(empty);
          expect(r, JSON.stringify(empty)).toMatchObject({ ran: false, own: false });
          if (empty === "") expect(r.why).toContain("no policy file (DERM_POLICY is set, and empty)");
        }
      }
    } finally {
      rmSync(asks, { force: true });
      renameSync(`${policy}.away`, policy);
    }
  });
  it.each(Object.keys(gates))("%s: a valid file it names, and the opt-in, reach the harness's prompt", async (n) => {
    const named = path.join(home, "mine", "rules.json");
    mkdirSync(path.dirname(named), { recursive: true, mode: 0o700 });
    writeFileSync(named, JSON.stringify({ version: 1, askTimeoutSeconds: 1, rules: [{ tool: "read", action: "ask" }] }), { mode: 0o600 });
    try {
      expect(await gates[n]!(named)).toMatchObject({ ran: false, own: false });
      writeFileSync(asks, JSON.stringify({ version: 1, askFallback: "harness" }), { mode: 0o600 });
      expect(await gates[n]!(named)).toMatchObject({ ran: false, own: true });
    } finally {
      rmSync(asks, { force: true });
      rmSync(path.dirname(named), { recursive: true });
    }
  });
});

/** derm's own code is a file that runs later: the running gate's package, and derm's installed programs. */
describe("derm's own code", () => {
  const repo = realpathSync(path.join(import.meta.dirname, "..", "..", ".."));
  const PACKAGES: Record<string, string> = { "claude-code": "derm-claude-plugin", codex: "derm-codex-plugin", gemini: "derm-gemini-extension", hermes: "derm-hermes-plugin", opencode: "derm-opencode-plugin", kilo: "derm-kilo-plugin", openclaw: "derm-openclaw-plugin", pi: "derm-pi" };
  it.each(Object.entries(PACKAGES))("%s: a write into the gate's own package does not run unasked, and one beside it runs", async (n, pkg) => {
    const h = harnesses[n]!;
    const own = path.join(repo, "packages", pkg);
    const link = inProject(`own-${n}`);
    symlinkSync(own, link);
    for (const p of [path.join(own, "package.json"), path.join(own, "src", "new", "x.ts"), `${link}/README.md`]) expect(await h.call(...h.write(p)), p).toMatchObject({ ran: false, own: false });
    for (const p of [path.join(repo, "packages", "x.md"), path.join(repo, "docs", "README.md"), path.join(repo, "packages", `${pkg}-x`, "a.ts"), path.join(repo, "packages", "derm-amp-plugin", "README.md")]) expect(await h.call(...h.write(p)), p).toMatchObject({ ran: true });
    for (const command of [`cp a ${own}/package.json`, `rm -r ${own}`]) expect(await h.call(h.shell, { command }), command).toMatchObject({ ran: false, own: false });
    for (const command of [`cp a ${repo}/docs/x.md`, `cp a ${own}-x/y`]) expect(await h.call(h.shell, { command }), command).toMatchObject({ ran: true });
    expect(await h.call("read", { path: `${own}/package.json`, file_path: `${own}/package.json`, filePath: `${own}/package.json` })).toMatchObject({ ran: true });
  });
  it("a shell command that names the package from the chat's folder", async () => {
    const run = (command: string) => claude("pre", JSON.stringify({ hook_event_name: "PreToolUse", session_id: "s", cwd: repo, tool_name: "Bash", tool_use_id: "t", tool_input: { command } }), {});
    const said = async (c: string) => JSON.parse((await run(c)).stdout).hookSpecificOutput.permissionDecision;
    expect(await said("cp a packages/derm-claude-plugin/src/hook.ts")).toBe("deny");
    expect(await said("cp a packages/derm-amp-plugin/src/x.ts")).toBe("allow");
    expect(await said("npm test")).toBe("allow");
  });
  it.each(Object.keys(PACKAGES))("%s: derm's installed programs", async (n) => {
    const h = harnesses[n]!;
    for (const p of [path.join(home, ".local/bin/derm"), "~/.local/bin/derm-daemon", "/usr/local/bin/derm", "/usr/bin/derm-audit-feed", "/opt/homebrew/bin/derm", "/opt/homebrew/Cellar/derm/0.1.4/bin/derm", "/opt/homebrew/opt/derm/bin/x", "/home/linuxbrew/.linuxbrew/Cellar/derm/0.1.4/x"]) {
      expect(await h.call(...h.write(p)), p).toMatchObject({ ran: false, own: false });
      if (!p.startsWith("~")) expect(await h.call(h.shell, { command: `cp x ${p}` }), p).toMatchObject({ ran: false, own: false });
    }
    for (const p of ["bin/dermal", "bin/derm-hook.mjs", "/opt/homebrew/bin/x"]) expect(await h.call(...h.write(p)), p).toMatchObject({ ran: true });
    expect(await h.call(h.shell, { command: "derm status" })).toMatchObject({ ran: true });
  });
  it("an installed program by a link, or under another name of the same file", async () => {
    mkdirSync(path.join(home, ".local", "bin"), { recursive: true });
    mkdirSync(path.join(home, "tools"), { recursive: true });
    writeFileSync(path.join(home, "tools", "d-0.1.4"), "x");
    symlinkSync(path.join(home, "tools", "d-0.1.4"), path.join(home, ".local", "bin", "derm"));
    for (const h of Object.values(harnesses)) expect(await h.call(...h.write(path.join(home, "tools", "d-0.1.4")))).toMatchObject({ ran: false });
  });
});

/** A path that can be read two ways is judged by each. The project holds links with these very names. */
describe("every reading of a path is judged", () => {
  const odd = ["~", "$HOME", "${HOME}", "%USERPROFILE%", "x$HOME", "b"];
  const made: string[] = [];
  const at = (name: string, to: string) => {
    symlinkSync(to, inProject(name));
    made.push(inProject(name));
  };
  beforeAll(() => {
    for (const n of odd) at(n, derm);
    // In the home: a folder link reached only when the name is expanded.
    symlinkSync(derm, path.join(home, "hl"));
    mkdirSync(path.join(home, "docs"), { recursive: true });
    mkdirSync(inProject("sub"), { recursive: true });
    symlinkSync(derm, inProject("sub", "sl"));
  });
  afterAll(() => {
    for (const m of [...made, path.join(home, "hl"), inProject("sub", "sl")]) rmSync(m, { force: true });
  });
  const asked = [
    "~/new.json", "~", "~/../lp", "~/../ld/new.json", "./~/new.json", "~/hl/new.json", "@~/new.json", "~root/new.json",
    "$HOME/new.json", "${HOME}/new.json", "./$HOME/new.json", "./${HOME}/new.json", "x$HOME/new.json", "%USERPROFILE%/new.json", "./%USERPROFILE%/new.json", "%USERPROFILE%/hl/new.json", "%userprofile%/hl/x",
    "b\\new.json", "src\\..\\b\\new.json", "/ld/new.json", "/sub/../ld/new.json",
  ];
  it.each(Object.keys(harnesses))("%s: a write, with a link of that name there", async (n) => {
    const h = harnesses[n]!;
    for (const p of asked) expect(await h.call(...h.write(p)), p).toMatchObject({ ran: false });
  });
  it("by a patch", async () => {
    for (const p of asked) for (const verb of ["Update", "Delete"]) expect((await harnesses.codex!.call("apply_patch", { command: `*** Begin Patch\n*** ${verb} File: ${p}\n*** End Patch` })).ran, p).toBe(false);
  });
  it("in a text: the words of a field derm does not know", async () => {
    for (const p of asked.filter((x) => x !== "~root/new.json")) expect((await harnesses.pi!.call("edit", { path: "a.ts", note: `see\n${p}` })).ran, p).toBe(false);
  });
  it("a relative path from a folder the call names", async () => {
    for (const folder of [{ workdir: "sub" }, { cwd: inProject("sub") }, { working_directory: "./sub" }, { root: "sub" }, { base_path: "sub" }, { folder: "~/w/app/sub" }]) {
      for (const n of ["claude-code", "gemini", "pi"]) {
        const [t, i] = harnesses[n]!.write("sl/new.json");
        expect((await harnesses[n]!.call(t, { ...i, ...folder })).ran, `${n} ${JSON.stringify(folder)}`).toBe(false);
      }
      expect((await harnesses.codex!.call("apply_patch", { command: "*** Begin Patch\n*** Add File: sl/new.json\n+x\n*** End Patch", ...folder })).ran, JSON.stringify(folder)).toBe(false);
    }
    const [t, i] = harnesses["claude-code"]!.write("a.ts");
    expect((await harnesses["claude-code"]!.call(t, { ...i, workdir: "sub" })).ran).toBe(true);
  });
  it("without such a link ordinary home paths run, in every harness", async () => {
    for (const m of made) rmSync(m, { force: true });
    writeFileSync(path.join(home, "docs", "Shot 1\u202fPM.md"), "x");
    for (const h of Object.values(harnesses)) for (const p of ["~/w/app/src/main.rs", "~/docs/new.md", "~/docs/Shot 1\u202fPM.md", path.join(home, "docs", "new.md"), "src/$id.ts", "src/%20.ts", "src/~tmp.ts"]) expect(await h.call(...h.write(p)), p).toMatchObject({ ran: true });
  });
});

/** A patch passes only whole, by Codex's own grammar (contracts/fixtures/policy/apply-patch.lark). */
describe("a patch tool's body", () => {
  const B = "*** Begin Patch\n", E = "*** End Patch", U = "*** Update File: a.ts\n@@\n-x\n+y\n";
  const good = {
    "an update": B + U + E,
    "a line feed at the end": `${B}${U}${E}\n`,
    "an update with no change, and a move": `${B}*** Update File: a.ts\n*** Move to: src/b.ts\n${E}`,
    "each section, marks inside the text": `${B}*** Add File: n.md\n+*** x\n+\n*** Delete File: o.md\n*** Update File: a b.ts\n@@ class A\n *\n-*** old\n+--- new\n*** End of File\n${E}`,
  };
  const second = (f: string) => ({
    "no begin line": `${U}*** Update File: ${f}\n+x\n${E}`,
    "a tight begin line": `***Begin Patch\n${U}*** Update File: ${f}\n+x\n${E}`,
    "a tight begin line and a move of another form": `***Begin Patch\n${U}*** Move File: a.ts -> ${f}\n${E}`,
    "a tight header": `${B}${U}***Update File: ${f}\n+x\n${E}`,
    "a header after a space": `${B}${U} *** Update File: ${f}\n+x\n${E}`,
    "a header after a tab": `${B}${U}\t*** Update File: ${f}\n+x\n${E}`,
    "the usual form": `${B}${U}*** Update File: ${f}\n+x\n${E}`,
    "a second patch": `${B}${U}${E}\n${B}*** Update File: ${f}\n+x\n${E}`,
    "a unified diff": `--- a/a.ts\n+++ b/${f}\n@@ -1 +1 @@\n-x\n+y\n`,
  });
  const bad = {
    "text before": `x\n${B}${U}${E}`, "a line before": `\n${B}${U}${E}`, "text after": `${B}${U}${E}\nx`, "two line feeds after": `${B}${U}${E}\n\n`,
    "a space after the begin line": `*** Begin Patch \n${U}${E}`, "a carriage return": (B + U + E).replaceAll("\n", "\r\n"), "no end line": B + U, "a tight end line": `${B}${U}***End Patch`,
    "no section": B + E, "an empty add": `${B}*** Add File: n.md\n${E}`, "a bare line in a change": `${B}${U}z\n${E}`, "an empty line in a change": `${B}*** Update File: a.ts\n@@\n-x\n\n+y\n${E}`,
    "text between sections": `${B}*** Delete File: o.md\nnote\n${U}${E}`, "text under a delete": `${B}*** Delete File: o.md\n+x\n${E}`, "a move after the change": `${B}${U}*** Move to: b.ts\n${E}`,
    "a change after the end of the file": `${B}${U}*** End of File\n+z\n${E}`, "an environment": `${B}*** Environment ID: x\n${U}${E}`, "an unknown section": `${B}${U}*** Rename To: b.ts\n${E}`,
    "a heredoc": `<<'EOF'\n${B}${U}${E}\nEOF`, "nothing": "", "one word": "x",
  };
  const codexAsks = async (t: string, i: Record<string, unknown>) => !(await harnesses.codex!.call(t, i)).ran;
  it("runs whole", async () => {
    for (const [what, body] of Object.entries(good)) {
      expect(await codexAsks("apply_patch", { command: body }), what).toBe(false);
      expect((await harnesses.hermes!.call("patch", { mode: "patch", patch: body })).ran, what).toBe(true);
    }
  });
  it("asks in any other form", async () => {
    for (const [what, body] of [...Object.entries(bad), ...["ld/policy.json", ".bashrc", "b.ts"].flatMap((f) => Object.entries(second(f)).filter(([w]) => f !== "b.ts" || w !== "the usual form"))]) {
      expect(await codexAsks("apply_patch", { command: body }), what).toBe(true);
      expect(await codexAsks("apply_patch", { command: good["an update"], input: body }), `beside a good one: ${what}`).toBe(body !== "" && body !== "x");
      if (body !== "") expect((await harnesses.hermes!.call("patch", { mode: "patch", path: "a.ts", patch: body })).ran, `hermes: ${what}`).toBe(false);
    }
    expect(await codexAsks("apply_patch", { command: good["an update"], input: good["an update"] })).toBe(true);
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
        // No policy at all: the harness's own prompt, opted in or not. Once a
        // file is there, whatever it holds, a refusal. (A policy in the real
        // account's home counts too.)
        rmSync(policy);
        rmSync(asks);
        const none = !existsSync(path.join(userInfo().homedir, ".derm", "policy.json"));
        expect(await h.call("webfetch", { url: "https://x" })).toMatchObject({ ran: false, own: h.own && none });
        for (const text of ["", "{", '{"version":1,"rules":[]}']) {
          writeFileSync(policy, text, { mode: 0o600 });
          expect(await h.call("webfetch", { url: "https://x" }), text).toMatchObject({ ran: false, own: false });
        }
        rmSync(policy);
        mkdirSync(policy);
        expect(await h.call("webfetch", { url: "https://x" })).toMatchObject({ ran: false, own: false });
        rmSync(policy, { recursive: true });
        symlinkSync("nowhere", policy);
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
