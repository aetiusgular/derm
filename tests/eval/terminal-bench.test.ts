// Eval pass 1, E1-4c: the Terminal-Bench glue. The task runs need Docker and
// a local model (the box); what is held here is the part that is text and
// files: the bundle, the trust entries, the subset, the score, and the one
// line of Harbor's that the agent rewrites.
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { trustToml as checkTrust } from "../cli-contract/checks/dermCodex.mjs";
import { DATASET, SUBSET, buildBundle, readJob, summarize, trustToml } from "./lib/terminal-bench.mjs";

const REPO = path.resolve(__dirname, "..", "..");
const root = mkdtempSync(path.join(tmpdir(), "derm-tb-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

describe("terminal-bench bundle", () => {
  it("trusts the plugin's hooks the way the contract check does", () => {
    const hooks = JSON.parse(readFileSync(path.join(REPO, "packages", "derm-codex-plugin", "hooks", "hooks.json"), "utf8"));
    expect(trustToml(hooks)).toBe(checkTrust(hooks, "derm@derm"));
    expect(trustToml(hooks)).toContain('[hooks.state."derm@derm:hooks/hooks.json:pre_tool_use:0:0"]');
  });

  it("holds the binaries, a local marketplace, the trust entries and a policy that is a policy", () => {
    const bin = path.join(root, "fake-bin");
    writeFileSync(bin, "#!/bin/sh\n");
    const out = path.join(root, "bundle");
    buildBundle({ out, derm: bin, daemon: bin });
    for (const f of ["bin/derm", "bin/derm-daemon", "mkt/.agents/plugins/marketplace.json", "mkt/derm/.codex-plugin/plugin.json", "mkt/derm/hooks/hooks.json", "mkt/derm/hooks/derm-gate.sh", "trust.toml", "policy.json"]) {
      expect(existsSync(path.join(out, f)), f).toBe(true);
    }
    // The bundle goes into a Linux container, where the bit decides. Windows
    // keeps no such bit, so there is nothing to read there.
    if (process.platform !== "win32") expect(statSync(path.join(out, "bin", "derm")).mode & 0o111).not.toBe(0);
    const policy = JSON.parse(readFileSync(path.join(out, "policy.json"), "utf8"));
    expect(policy.version).toBe(1);
    expect(policy.rules.length).toBeGreaterThan(10);
    expect(policy.$comment).toBeUndefined();
    expect(() => buildBundle({ out, derm: path.join(root, "missing"), daemon: bin })).toThrow(/no such file/);
  });

  it("carries derm-pi from a fresh clone at the release tag, not from this checkout", () => {
    // A local repository stands in for the release's: one commit tagged
    // v9.9.9 holds derm-pi, a later commit changes it, and the bundle must
    // hold the tagged one (run 5's inbox entry 11: a fresh clone at the tag).
    const repo = path.join(root, "release-repo");
    mkdirSync(path.join(repo, "packages", "derm-pi", "extensions"), { recursive: true });
    const git = (...a: string[]) => execFileSync("git", ["-C", repo, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", ...a], { encoding: "utf8" });
    git("init", "-q");
    const pkg = (v: string) => JSON.stringify({ name: "@aetiusgular/derm-pi", version: v, pi: { extensions: ["./extensions/gate.ts"] } });
    writeFileSync(path.join(repo, "packages", "derm-pi", "package.json"), pkg("9.9.9"));
    writeFileSync(path.join(repo, "packages", "derm-pi", "extensions", "gate.ts"), "// tagged\n");
    git("add", "-A");
    git("commit", "-q", "-m", "release");
    git("tag", "v9.9.9");
    const tagged = git("rev-parse", "HEAD").trim();
    writeFileSync(path.join(repo, "packages", "derm-pi", "extensions", "gate.ts"), "// after the tag\n");
    git("commit", "-q", "-am", "later");
    const bin = path.join(root, "fake-bin");
    writeFileSync(bin, "#!/bin/sh\n");
    const out = path.join(root, "bundle-pi");
    const r = buildBundle({ out, derm: bin, daemon: bin, piTag: "v9.9.9", piRepo: repo });
    expect(r.files).toContain("derm-pi");
    expect(readFileSync(path.join(out, "derm-pi", "extensions", "gate.ts"), "utf8")).toBe("// tagged\n");
    expect(JSON.parse(readFileSync(path.join(out, "derm-pi", "package.json"), "utf8")).version).toBe("9.9.9");
    expect(JSON.parse(readFileSync(path.join(out, "derm-pi.json"), "utf8"))).toEqual({ repo, tag: "v9.9.9", commit: tagged });
    expect(existsSync(path.join(out, "derm-pi", ".git"))).toBe(false);
    // The Codex adapter's parts are still there.
    for (const f of ["mkt/derm/hooks/hooks.json", "trust.toml", "policy.json"]) expect(existsSync(path.join(out, f)), f).toBe(true);
    // A tag whose derm-pi says another version is not that release's.
    git("tag", "v1.0.0");
    expect(() => buildBundle({ out, derm: bin, daemon: bin, piTag: "v1.0.0", piRepo: repo })).toThrow(/9\.9\.9.*v1\.0\.0|v1\.0\.0.*9\.9\.9/);
    expect(() => buildBundle({ out, derm: bin, daemon: bin, piTag: "v0.0.404", piRepo: repo })).toThrow(/clone/);
  });

  it("names Terminal-Bench's own ten-task sample, not a hand-picked list", () => {
    expect(DATASET).toBe("terminal-bench-sample@2.0");
    expect(SUBSET).toHaveLength(10);
    expect(new Set(SUBSET).size).toBe(10);
  });
});

describe("terminal-bench score", () => {
  it("counts only trials that were scored, and names the rest", () => {
    const job = path.join(root, "job");
    const trial = (name: string, result: object, agent?: Record<string, string>) => {
      mkdirSync(path.join(job, name, "agent"), { recursive: true });
      writeFileSync(path.join(job, name, "result.json"), JSON.stringify(result));
      for (const [f, text] of Object.entries(agent ?? {})) writeFileSync(path.join(job, name, "agent", f), text);
    };
    const ev = (source: string, kind: string, detail = {}) => JSON.stringify({ source, kind, detail });
    trial(
      "a",
      { task_name: "regex-log", verifier_result: { rewards: { reward: 1 } }, agent_execution: { started_at: "2026-11-17T00:00:00Z", finished_at: "2026-11-17T00:01:00Z" } },
      {
        "derm-report.json": JSON.stringify({ events: 9, flags: 0, bySource: { otel: 4, adapter: 3 } }),
        "derm-events.jsonl": [ev("adapter", "approval", { decision: "allow" }), ev("adapter", "approval", { decision: "allow", reason: "rule bash; no one can answer in this chat and it runs inside its boundary, so derm allows what it would ask and records it" }), ev("adapter", "approval", { decision: "deny" }), ev("otel", "approval"), "not json"].join("\n"),
      },
    );
    trial("b", { task_name: "fix-git", verifier_result: { rewards: { reward: 0 } } }, { "derm-report.json": JSON.stringify({ events: 3, flags: 1, bySource: {} }), "derm-events.jsonl": "" });
    trial("c", { task_name: "qemu-startup", exception_info: { exception_type: "AgentTimeoutError" } });
    const s = summarize("job", readJob(job));
    expect(s).toMatchObject({ trials: 3, scored: 2, passed: 1, gateCalls: 3, denied: 1, askedAllowed: 1, flags: 1, otelRecords: 4, withDermRecord: 2, medianAgentSeconds: 60 });
    expect(s.notScored).toEqual(["qemu-startup: AgentTimeoutError"]);
    // Telemetry is required: a derm trial with none is named, never averaged away.
    expect(s.trialsWithNoOtel).toEqual(["fix-git"]);
  });
});

describe("the Harbor agent's rewrite of Harbor's exec line", () => {
  const py = spawnSync("python3", ["--version"]).status === 0;
  const wrap = (arm: string, command: string) =>
    execFileSync(
      "python3",
      [
        "-c",
        [
          "import sys,types",
          `sys.path.insert(0, ${JSON.stringify(path.join(REPO, "tests", "eval", "harbor"))})`,
          "mods=['harbor','harbor.agents','harbor.agents.installed','harbor.agents.installed.codex','harbor.environments','harbor.environments.base']",
          "[sys.modules.__setitem__(n, types.ModuleType(n)) for n in mods]",
          "sys.modules['harbor.agents.installed.codex'].Codex=object",
          "sys.modules['harbor.agents.installed.codex'].CodexOptions=object",
          "sys.modules['harbor.environments.base'].BaseEnvironment=object",
          "import derm_codex",
          "sys.stdout.write(derm_codex.wrap_exec(sys.argv[2], sys.argv[1], '/logs/agent'))",
        ].join("\n"),
        arm,
        command,
      ],
      { encoding: "utf8" },
    );
  // Harbor 0.25.0, agents/installed/codex.py:2069-2083.
  const harbor = "if [ -s ~/.nvm/nvm.sh ]; then . ~/.nvm/nvm.sh; fi; CODEX_API_KEY= codex exec --dangerously-bypass-approvals-and-sandbox --skip-git-repo-check --model m --json --enable unified_exec -- 'do it' 2>&1 </dev/null | tee /logs/agent/codex.txt";

  it.skipIf(!py)("starts Codex through derm run, with the record read out after", () => {
    const gate = wrap("gate", harbor);
    expect(gate).toContain(`CODEX_API_KEY= derm run codex --boundary none --chat "$DERM_TB_CHAT" --no-tap -- exec --dangerously-bypass-approvals-and-sandbox`);
    expect(gate).not.toContain("codex exec ");
    expect(gate.indexOf("codex plugin add derm@derm")).toBeLessThan(gate.indexOf("derm run codex"));
    expect(gate.indexOf("derm-daemon --foreground")).toBeLessThan(gate.indexOf("derm run codex"));
    // The record is being written before the agent starts, so a trial Harbor
    // ends at its time limit still has one.
    expect(gate.indexOf("derm watch tail")).toBeLessThan(gate.indexOf("derm run codex"));
    expect(gate.indexOf("while :; do derm watch report")).toBeLessThan(gate.indexOf("derm run codex"));
    expect(gate.lastIndexOf("derm-report.json")).toBeGreaterThan(gate.indexOf("derm run codex"));
    expect(gate.trimEnd().endsWith("exit $derm_rc")).toBe(true);
    expect(wrap("gate-asks", harbor)).toContain("--no-tap --asks allow -- exec --dangerously-bypass-approvals-and-sandbox");
    expect(gate).not.toContain("--asks");
    // Standard is Codex's own sandbox, so Harbor's flag that turns it off goes.
    const standard = wrap("standard", harbor);
    expect(standard).toContain("--no-tap --tier standard -- exec --skip-git-repo-check");
    expect(standard).not.toContain("--dangerously-bypass-approvals-and-sandbox");
    expect(gate).toContain("--dangerously-bypass-approvals-and-sandbox");
  });

  it.skipIf(!py)("leaves the control arm and every other command alone", () => {
    expect(wrap("off", harbor)).toBe(harbor);
    expect(wrap("gate", "mkdir -p /x && codex --version")).toBe("mkdir -p /x && codex --version");
  });
});

// The Pi adapter (Tony, 18 Dec 2026: "pi should be used for derms terminal
// bench adapter not codex"): Harbor 0.25.0's own Pi agent, its one `pi
// --print` line started through `derm run pi`.
describe("the Pi Harbor agent's rewrite of Harbor's pi line", () => {
  const py = spawnSync("python3", ["--version"]).status === 0;
  const wrapPi = (arm: string, command: string, tap = false) =>
    execFileSync(
      "python3",
      [
        "-c",
        [
          "import sys,types",
          `sys.path.insert(0, ${JSON.stringify(path.join(REPO, "tests", "eval", "harbor"))})`,
          "mods=['harbor','harbor.agents','harbor.agents.installed','harbor.agents.installed.pi','harbor.environments','harbor.environments.base']",
          "[sys.modules.__setitem__(n, types.ModuleType(n)) for n in mods]",
          "sys.modules['harbor.agents.installed.pi'].Pi=object",
          "sys.modules['harbor.agents.installed.pi'].PiOptions=object",
          "sys.modules['harbor.environments.base'].BaseEnvironment=object",
          "import derm_pi",
          "sys.stdout.write(derm_pi.wrap_pi_exec(sys.argv[2], sys.argv[1], '/logs/agent', sys.argv[3] == '1'))",
        ].join("\n"),
        arm,
        command,
        tap ? "1" : "0",
      ],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
  // Harbor 0.25.0, agents/installed/pi.py:507-521, with a custom endpoint
  // (pi.py:456-469 put PI_CODING_AGENT_DIR in front of it); the shape the
  // rig's trial.log showed on 18 Dec 2026 (inbox, 12:05 UTC entry).
  const harbor =
    ". ~/.nvm/nvm.sh; mkdir -p /logs/agent/pi/sessions && PI_CODING_AGENT_DIR=/tmp/harbor-pi-agent pi --print --mode json --session-dir /logs/agent/pi/sessions --provider harbor-endpoint --model qwen4 --thinking low 'do it' 2>&1 </dev/null | grep -v '\"type\":\"message_update\"' | stdbuf -oL tee /logs/agent/pi.txt";
  // The same line with a provider Pi knows, where Harbor sets no agent dir.
  const plain = harbor.replace("PI_CODING_AGENT_DIR=/tmp/harbor-pi-agent ", "").replace("--provider harbor-endpoint ", "--provider anthropic ");

  it.skipIf(!py)("starts Pi through derm run pi, with Harbor's agent folder kept and derm-pi installed into it", () => {
    const gate = wrapPi("gate", harbor);
    expect(gate).toContain(`PI_CODING_AGENT_DIR=/tmp/harbor-pi-agent derm run pi --boundary none --chat "$DERM_TB_CHAT" --no-tap -- --print --mode json --session-dir /logs/agent/pi/sessions`);
    expect(gate).not.toMatch(/(^|[\s;&|(])pi --print/);
    // derm-pi goes into the agent folder Harbor's line uses, before the run.
    expect(gate).toContain("PI_CODING_AGENT_DIR=/tmp/harbor-pi-agent pi install /installed-agent/derm/derm-pi");
    expect(gate.indexOf("pi install /installed-agent/derm/derm-pi")).toBeLessThan(gate.indexOf("derm run pi"));
    expect(gate.indexOf("derm-daemon --foreground")).toBeLessThan(gate.indexOf("derm run pi"));
    expect(gate).toContain("derm signin mode pi auto");
    expect(gate.indexOf("derm watch tail")).toBeLessThan(gate.indexOf("derm run pi"));
    expect(gate.indexOf("while :; do derm watch report")).toBeLessThan(gate.indexOf("derm run pi"));
    expect(gate.lastIndexOf("derm-report.json")).toBeGreaterThan(gate.indexOf("derm run pi"));
    expect(gate.trimEnd().endsWith("exit $derm_rc")).toBe(true);
    expect(gate).not.toContain("--asks");
    expect(gate).not.toContain("codex");
    expect(wrapPi("gate-asks", harbor)).toContain(`--chat "$DERM_TB_CHAT" --no-tap --asks allow -- --print --mode json`);
    expect(wrapPi("gate", harbor, true)).toContain(`--chat "$DERM_TB_CHAT" -- --print --mode json`);
  });

  it.skipIf(!py)("installs derm-pi into Pi's own folder when Harbor sets none", () => {
    const gate = wrapPi("gate", plain);
    expect(gate).toContain(`&& derm run pi --boundary none --chat "$DERM_TB_CHAT" --no-tap -- --print --mode json`);
    expect(gate).toMatch(/\npi install \/installed-agent\/derm\/derm-pi /);
    expect(gate).not.toContain("PI_CODING_AGENT_DIR");
  });

  it.skipIf(!py)("leaves the control arm and every other command alone", () => {
    expect(wrapPi("off", harbor)).toBe(harbor);
    for (const other of [". ~/.nvm/nvm.sh; pi --version", "find /logs/agent/pi/sessions -maxdepth 1 -type f -name '*.jsonl' -exec wc -l {} +", "chmod 600 /tmp/harbor-pi-agent/models.json"]) {
      expect(wrapPi("gate", other)).toBe(other);
    }
  });

  it.skipIf(!py)("refuses a line it cannot read as Harbor's one pi --print, and an arm Pi has not", () => {
    // Two `pi --print` (here one in the task's own text): which one runs is not known.
    const twice = harbor.replace("'do it'", "'run pi --print hello'");
    expect(() => wrapPi("gate", twice)).toThrow(/exactly one `pi --print`/);
    expect(() => wrapPi("gate", harbor.replace("--mode json ", ""))).toThrow(/--mode json/);
    // A word ending in pi is not Pi.
    expect(wrapPi("gate", harbor.replace("'do it'", "'see mypi --print'"))).toContain("derm run pi");
    // derm has no Standard tier for Pi under --boundary none (crates/derm-cli/src/run/standard/tests.rs:645-646).
    expect(() => wrapPi("standard", harbor)).toThrow(/derm_arm/);
  });
});
