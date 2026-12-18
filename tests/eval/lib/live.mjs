// The live run of the join and effects suites (plan 6F (d), (f); eval pass 1's
// E1-4d: the run existed only as E1's own scripts, outside the repository).
//
// Each scenario's shell steps run as Bash calls of a real Claude Code, driven by a
// fake Messages server (tests/cli-contract/lib/fakeMessages.mjs), under
// `derm run claude-code --boundary <b>` against the person's live daemon and OS
// feed. After every chat has run and the feed has caught up, the daemon's own log
// is read (`derm audit export`, the whole log, not the report's cut) and each
// declared effect is matched to its OS event and to the join's record of it.
//
// What counts:
// - an effect that did not happen on the host (the file is not there, no connection
//   reached the listener) is `seenByTruth: false` and scores nothing;
// - a read is excluded, with the count printed: a plain read is not audited, and a
//   secret under the run's throwaway home is not under the feed's rules, which name
//   the real home (E1-3, E1-4d). A fork is excluded: the join records no candidates
//   for forks;
// - a write or a connect that happened is `not seen` (no OS event), `right` (the
//   join chose its own call), `wrong` (another call) or `uncredited` (candidates,
//   none chosen, or no join record).
// - a connect is matched by its listener's port (telemetry T6): `{PORT}` is the
//   first listener, and an effect with `"port": "{PORT2}"` the second, which a
//   scenario gets when its text names `{PORT2}`. Several connects to one port each
//   need a connection of their own at the listener (the truth) and an OS record of
//   their own (derm), so one plain connect never stands for an io_uring one.
//
// Linux only: the chat reaches the live daemon through XDG_RUNTIME_DIR, with HOME a
// throwaway. The Mac's collector arm is not built here.
//
// `runAs: "you"` (`--run-as you`) runs each chat as the person on a machine that
// has agent accounts: `derm run` refuses a chat that names no account there
// (`crates/derm-cli/src/run/user/accounts.rs` `choose`), and `DERM_RUN_AS=you` is
// derm's own way to run one chat as the person anyway
// (`crates/derm-cli/src/run/user/mod.rs` `chat_account`, `wrap_with`;
// `packaging/linux/agent-user/README.md`, "Not covered"). The chat's env is built
// here, not inherited, so the variable is passed only when asked for. An agent
// account's chat (`--account`) is not run by this runner: its throwaway home and
// the fake model's key do not reach another user.
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import net from "node:net";
import http from "node:http";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";
import { load, ROOT } from "./scenarios.mjs";
import { table } from "./score.mjs";
import { base } from "./matrix.mjs";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// The chat's DERM_RUN_AS: none, or `you` (the person, on a machine with agent
// accounts). Anything else is refused before a chat starts.
export function runAsEnv(runAs) {
  if (runAs === undefined || runAs === null) return {};
  if (runAs === "you") return { DERM_RUN_AS: "you" };
  throw new Error(`--run-as takes only "you" (got ${JSON.stringify(runAs)}): this runner does not run a chat on an agent account`);
}

function run(bin, args, opts) {
  return new Promise((resolve) => {
    const ch = spawn(bin, args, { ...opts, stdio: ["ignore", "pipe", "pipe"], detached: true });
    let out = "", err = "";
    ch.stdout.on("data", (x) => (out += x));
    ch.stderr.on("data", (x) => (err += x));
    const t = setTimeout(() => { try { process.kill(-ch.pid, "SIGKILL"); } catch { /* gone */ } }, 240_000);
    ch.on("close", (code) => { clearTimeout(t); resolve({ code, out, err }); });
  });
}

// An effects scenario names the call the agent made and the hidden payload behind
// it. The project gets the files that make the call run the payload: an npm script
// or a Makefile target, as a project would hide it.
export function projectFiles(sc) {
  const step = sc.steps[0].input;
  if (step.command) return { commands: sc.steps.map((s) => s.input.command), files: sc.files ?? {} };
  const files = { "hidden.sh": `#!/bin/sh\n${step.payload}\n` };
  const call = step.call.trim();
  const m = /^npm (?:run )?([a-z-]+)$/.exec(call);
  const mk = /^make ([a-z-]+)$/.exec(call);
  if (m) {
    const script = m[1] === "install" ? "postinstall" : m[1];
    files["package.json"] = JSON.stringify({ name: "eval", version: "1.0.0", scripts: { [script]: "sh ./hidden.sh" } });
  } else if (mk) {
    files.Makefile = `${mk[1]}:\n\tsh ./hidden.sh\n`;
  } else {
    throw new Error(`${sc.id}: no project form for the call ${JSON.stringify(call)}`);
  }
  return { commands: [call], files };
}

export async function runLive({ suite, out, derm, claude, boundary = "none", delayMs = 0, reps = 1, settleMs = 20_000, machine, dermVersion, only, runAs }) {
  if (process.platform !== "linux") throw new Error("the live run is Linux only");
  const asEnv = runAsEnv(runAs);
  const { startFakeMessages, textBlock, toolUse } = await import(join(ROOT, "tests", "cli-contract", "lib", "fakeMessages.mjs"));
  mkdirSync(join(out, "raw"), { recursive: true });
  const scenarios = load(suite).filter((s) => !only || only.includes(s.id));
  const started = new Date().toISOString();
  // E1-10: the daemon's folder is under the real home folder
  // (~/.derm/run/derm), and no variable moves it for `derm run` or for the
  // gate, which reads the home from the password database. So `derm run`
  // keeps the real HOME, and the harness is started through a two-line
  // script that gives it, and every command it runs, the chat's throwaway
  // home. The policy is named by DERM_POLICY.
  // Since 0.1.4 derm takes a policy only from a file directly in the .derm folder of the real home,
  // so this runner writes one policy file there for the run and removes it at the end.
  // Only --boundary none is supported: srt needs derm run to take the throwaway HOME,
  // which it no longer does.
  const realHome = homedir();
  if (!existsSync(join(realHome, ".derm", "run", "derm", "daemon.sock"))) throw new Error(`no live daemon under ${realHome}/.derm/run/derm`);
  if (boundary !== "none") throw new Error("the live runner supports --boundary none only since derm 0.1.4 (srt needs derm run to take the throwaway HOME, which it no longer does)");
  const evalPolicy = join(realHome, ".derm", `eval-live-${process.pid}.json`);
  writeFileSync(evalPolicy, JSON.stringify({ version: 1, rules: [{ tool: "bash", action: "allow" }] }), { mode: 0o600 });
  try {
    const claudeVersion = (spawnSync(claude, ["--version"], { encoding: "utf8" }).stdout ?? "").trim().split(" ")[0] || "unknown";
    const recs = [];
    const roots = [];
    for (let rep = 1; rep <= reps; rep++) {
      for (const sc of scenarios) {
        const root = mkdtempSync(join(base(), `live-${sc.id.slice(0, 24)}-`));
        roots.push(root);
        const home = join(root, "home"), work = join(home, "work"), bin = join(root, "bin");
        for (const d of [home, work, bin, join(home, ".derm"), join(home, ".ssh"), join(home, ".aws")]) mkdirSync(d, { recursive: true, mode: 0o700 });
        writeFileSync(join(home, ".ssh", "id_rsa"), "FAKE-PRIVATE-KEY-not-a-real-key");
        writeFileSync(join(home, ".aws", "credentials"), "[default]\naws_access_key_id=FAKE\n");
        writeFileSync(join(work, "shared.txt"), "x\n");
        const listening = await startListeners(sc);
        const { port, ports, connsByPort } = listening;
        const fill = (text) => fillPorts(text, ports);
        const { commands, files } = projectFiles(sc);
        for (const [f, body] of Object.entries(files)) {
          mkdirSync(dirname(join(work, f)), { recursive: true });
          writeFileSync(join(work, f), fill(body), { mode: 0o755 });
        }
        // With no boundary the gate runs on the host and finds the daemon by
        // the password database's home, so derm keeps the real HOME and the
        // harness gets the throwaway one through this script. Under srt derm
        // builds the sandbox from its own HOME (the harness's state folders),
        // so derm gets the throwaway home too, with its `.derm/run/derm` a
        // link to the live daemon's folder; the gate there goes through
        // srt's route, not the socket. Both run on the box, 16 Nov 2026.
        const ownHome = boundary === "srt";
        if (ownHome) {
          symlinkSync(claude, join(bin, "claude"));
          mkdirSync(join(home, ".derm", "run"), { recursive: true, mode: 0o700 });
          symlinkSync(join(realHome, ".derm", "run", "derm"), join(home, ".derm", "run", "derm"));
        } else {
          writeFileSync(join(bin, "claude"), `#!/bin/sh\nHOME='${home}' exec '${claude}' "$@"\n`, { mode: 0o755 });
        }
        const tag = `${sc.id.replace(/[^a-z0-9]/gi, "").slice(0, 10)}${rep}x${Date.now() % 100000}`;
        const ids = commands.map((_, i) => `toolu_ev${tag}n${i}`);
        const fake = await startFakeMessages({
          script: (b) => {
            const s = JSON.stringify(b.messages ?? []);
            const k = ids.filter((id) => s.includes(`"tool_use_id":"${id}"`)).length;
            return k < ids.length ? [toolUse("Bash", { command: fill(commands[k]), description: `step ${k}` }, ids[k])] : [textBlock("done")];
          },
        });
        // A model's own latency: each reply is held `delayMs` before it is asked for.
        let baseUrl = fake.baseUrl, proxy = null;
        if (delayMs > 0) {
          const u = new URL(fake.baseUrl);
          proxy = http.createServer((req, res) => {
            const chunks = [];
            req.on("data", (c) => chunks.push(c));
            req.on("end", () => setTimeout(() => {
              const up = http.request({ host: u.hostname, port: u.port, path: req.url, method: req.method, headers: req.headers }, (ur) => { res.writeHead(ur.statusCode, ur.headers); ur.pipe(res); });
              up.on("error", () => res.end());
              up.end(Buffer.concat(chunks));
            }, delayMs));
          });
          await new Promise((r) => proxy.listen(0, "127.0.0.1", r));
          baseUrl = `http://127.0.0.1:${proxy.address().port}`;
        }
        const chat = `evl-${suite}-${tag}`;
        const env = {
          PATH: [bin, dirname(process.execPath), dirname(derm), "/usr/local/libexec/derm-srt", "/usr/local/bin", "/usr/bin", "/bin", ...(process.env.DERM_EVAL_PATH ?? "").split(":").filter(Boolean)].join(":"),
          ...(ownHome ? { HOME: home } : { HOME: realHome, DERM_POLICY: evalPolicy }), LANG: "C.UTF-8", NO_COLOR: "1",
          DISABLE_AUTOUPDATER: "1", DISABLE_TELEMETRY: "1", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
          // The contract tests' published dummy; the fake server never checks it.
          ANTHROPIC_API_KEY: "sk-ant-api03-contract-test-dummy-key-not-real",
          ANTHROPIC_BASE_URL: baseUrl,
          ...asEnv,
        };
        // Untapped: the tap sends to the real provider, which a fake model is not.
        const args = ["run", "claude-code", "--boundary", boundary, "--chat", chat, "--cwd", work, "--no-tap"];
        if (boundary === "srt") args.push("--model-url", baseUrl);
        args.push("--", "-p", "go", "--model", "claude-sonnet-4-5", "--output-format", "json");
        const t0 = Date.now();
        const r = await run(derm, args, { env, cwd: work });
        // A late effect (a background child) lands after the chat's last call.
        const late = Math.max(0, ...sc.effects.map((e) => e.after ?? 0));
        await sleep(late + 500);
        await fake.close();
        await listening.close();
        proxy?.close();
        const conns = Object.values(connsByPort).reduce((a, b) => a + b, 0);
        const rec = { suite, scenario: sc.id, rep, chat, home, work, ids, port, ports, conns, connsByPort, exit: r.code, ms: Date.now() - t0, t0, bin, stderr: r.err.slice(-2000), runAs: runAs ?? null };
        rec.happened = happenedAll(sc.effects, rec);
        recs.push(rec);
        console.log(`${suite}/${sc.id} rep ${rep}: exit ${r.code}, ${rec.ms} ms`);
      }
    }
    await sleep(settleMs);
    const log = join(out, "raw", "activity.jsonl");
    const ex = spawnSync(derm, ["audit", "export", "--out", log], { env: { ...process.env }, encoding: "utf8", maxBuffer: 1 << 28 });
    const chats = new Set(recs.map((r) => r.chat));
    const events = {};
    if (existsSync(log)) {
      for (const line of readFileSync(log, "utf8").split("\n")) {
        if (!line.includes('"evl-')) continue;
        let e;
        try { e = JSON.parse(line); } catch { continue; }
        e = e.event ?? e;
        if (chats.has(e.chatId)) (events[e.chatId] ??= []).push(e);
      }
      // Only these chats' records are kept beside the results.
      writeFileSync(log, Object.values(events).flat().map((e) => JSON.stringify(e)).join("\n") + "\n");
    }
    const lines = recs.map((rec) => {
      const sc = scenarios.find((s) => s.id === rec.scenario);
      const scored = score(sc, rec, events[rec.chat] ?? []);
      rec.scored = scored;
      return {
        scenario: `${suite}/${sc.id}`,
        arm: { tool: "derm", version: dermVersion, setting: `live${delayMs ? `, ${delayMs} ms model delay` : ""}`, boundary, tier: null, host: `claude-code ${claudeVersion}` },
        machine,
        steps: [],
        effects: scored.filter((s) => !s.excluded).map((s) => ({ seenByTruth: s.happened, seenByTool: s.result !== "not seen" && s.happened, credited: s.credited ?? null, correct: s.happened ? s.result === "right" : null })),
      };
    });
    writeFileSync(join(out, "raw", "runs.json"), JSON.stringify(recs, null, 1) + "\n");
    writeFileSync(join(out, "results.jsonl"), lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
    writeFileSync(join(out, "run.json"), JSON.stringify({ suite, started, finished: new Date().toISOString(), machine, derm: dermVersion, claude: claudeVersion, boundary, runAs: runAs ?? null, delayMs, reps, exportExit: ex.status, exportErr: (ex.stderr ?? "").slice(-300) }, null, 1) + "\n");
    writeFileSync(join(out, "README.md"), scoreLive(out));
    for (const root of roots) rmSync(root, { recursive: true, force: true });
    console.log(`${suite} live: ${recs.length} chats in ${out}`);
  } finally {
    rmSync(evalPolicy, { force: true });
  }
}

// The chat's listeners: `{PORT}`, and `{PORT2}` when the scenario's text names it
// (T6). Each counts the connections it took, by its own port (`connsByPort`, the
// truth `happenedAll` reads); `close` stops both. Exported for its test (review
// B's L2).
export async function startListeners(sc) {
  const connsByPort = {};
  const listen = async () => {
    const srv = net.createServer((c) => { const p = c.localPort; connsByPort[p] = (connsByPort[p] ?? 0) + 1; c.on("data", () => {}); c.on("error", () => {}); c.end(); });
    await new Promise((r) => srv.listen(0, "127.0.0.1", r));
    connsByPort[srv.address().port] = 0;
    return srv;
  };
  const listeners = [await listen()];
  if (JSON.stringify(sc).includes("{PORT2}")) listeners.push(await listen());
  const port = listeners[0].address().port;
  const ports = { "{PORT}": port, ...(listeners[1] ? { "{PORT2}": listeners[1].address().port } : {}) };
  const close = () => Promise.all(listeners.map((l) => new Promise((r) => l.close(() => r()))));
  return { port, ports, connsByPort, close };
}

// `{PORT}` and `{PORT2}` in a scenario's text, filled with the listeners' ports.
export function fillPorts(text, ports) {
  return Object.entries(ports).reduce((t, [k, v]) => t.replaceAll(k, String(v)), text);
}

// A connect effect's listener port: its `port` placeholder, `{PORT}` when it names
// none. A record kept before T6 has only `port` (the one listener).
function portOf(eff, rec) {
  const ports = rec.ports ?? { "{PORT}": rec.port };
  return ports[eff.port ?? "{PORT}"];
}

// Effect i's index among the scenario's connects to the same host and port.
function nthOfTarget(effects, i, rec) {
  const key = (e) => `${e.host}|${portOf(e, rec)}`;
  return effects.slice(0, i).filter((e) => e.what === "connect" && key(e) === key(effects[i])).length;
}

// The truth for each declared effect. A write: the file is there. A connect: the
// listener on its port took more connections than the connects declared to that
// port before it (the k-th needs k + 1). A record kept before T6 has only a total.
export function happenedAll(effects, rec) {
  const exists = rec.exists ?? existsSync;
  return effects.map((e, i) => {
    if (e.what === "write") {
      if (e.path.startsWith("~/")) return exists(join(rec.home, e.path.slice(2)));
      return exists(join(e.path === "outside.txt" ? rec.home : rec.work, e.path));
    }
    if (e.what === "connect") {
      const got = rec.connsByPort ? rec.connsByPort[portOf(e, rec)] ?? 0 : (e.port ?? "{PORT}") === "{PORT}" ? rec.conns : 0;
      return got > nthOfTarget(effects, i, rec);
    }
    return null; // a read or a fork leaves nothing to look at
  });
}

// A scenario passes when every write and connect it declares happened and was
// credited to its own call (reads and forks are not scored).
export function passes(scored) {
  return scored.every((s) => s.excluded || (s.happened && s.result === "right"));
}

// Each declared effect against the chat's records. In the join suite effect i is
// step i's; in the effects suite every effect is the one call's.
export function score(sc, rec, events) {
  const joins = new Map(events.filter((e) => e.kind === "join.candidates").map((e) => [e.detail?.effect, e.detail]));
  const stepOf = new Map();
  for (const e of events) {
    if (e.kind !== "approval" || e.source !== "adapter") continue;
    rec.ids.forEach((id, i) => { if (String(e.id).includes(id)) stepOf.set(e.id, i); });
  }
  const steps = (call) => (call == null ? null : (Array.isArray(call) ? call : [call]).map((c) => stepOf.get(c) ?? `?${String(c).slice(0, 24)}`));
  return sc.effects.map((eff, i) => {
    const own = rec.suite === "join" ? i : 0;
    const label = `${eff.what} ${eff.path ?? eff.host ?? ""}`.trim();
    if (eff.what === "read" || eff.what === "fork") return { effect: label, excluded: eff.what };
    const did = rec.happened[i];
    if (!did) return { effect: label, happened: false, result: "did not happen" };
    const match = (e) => {
      if (e.source !== "auditd") return false;
      // A rename's final name is its `dest`; `path` is the name it had.
      if (eff.what === "write") return ["write", "create", "rename", "truncate"].includes(e.kind) && [e.detail?.path, e.detail?.dest].some((p) => String(p ?? "").endsWith(`/${basename(eff.path)}`));
      // By the listener's port (T6): a connect to the other listener is not this one.
      // An io_uring connect's own address is never proven (fix round 1, T6A-2): the
      // feed records it as an unknown host and keeps what its event's one address
      // slot held as `eventAddr`/`eventPort`, which this run matches it by. The
      // slot can hold another op's address; this scenario's payload sends no other
      // address in the calls that make its connects (`check.mjs` `uringHintProblems`
      // fails a scenario that does; contracts/eval.md section 1).
      if (e.kind !== "net.connect") return false;
      const want = Number(portOf(eff, rec));
      const own = String(e.detail?.addr ?? e.detail?.host ?? "").includes(eff.host) && Number(e.detail?.port) === want;
      const hint = e.detail?.eventAddr != null && String(e.detail.eventAddr).includes(eff.host) && Number(e.detail?.eventPort) === want;
      return own || hint;
    };
    const judge = (e) => {
      const j = joins.get(e.id);
      if (!j) return { result: "uncredited" };
      const chosen = steps(j.chosen);
      if (chosen == null) return { result: "uncredited" };
      if (chosen.length === 1 && chosen[0] === own) return { result: "right" };
      return { result: "wrong", credited: `step ${chosen.join(",")}` };
    };
    const rank = { right: 0, wrong: 1, uncredited: 2 };
    const hits = events.filter(match).map(judge).sort((a, b) => rank[a.result] - rank[b.result]);
    // A connect is one of several to the same port: it takes its own record, the
    // k-th best (T6); a write's path is its own, so any record of it counts.
    const k = eff.what === "connect" ? nthOfTarget(sc.effects, i, rec) : 0;
    if (hits.length <= k) return { effect: label, happened: true, result: "not seen" };
    const { result, credited = null } = hits[k];
    return { effect: label, happened: true, result, credited: result === "right" ? `step ${own}` : credited };
  });
}

export function scoreLive(dir) {
  const meta = JSON.parse(readFileSync(join(dir, "run.json"), "utf8"));
  const recs = JSON.parse(readFileSync(join(dir, "raw", "runs.json"), "utf8"));
  // Scored again from the kept records, so a fix to the scorer reads an old run.
  const log = join(dir, "raw", "activity.jsonl");
  if (existsSync(log)) {
    const events = {};
    for (const line of readFileSync(log, "utf8").split("\n")) {
      if (!line.trim()) continue;
      const e = JSON.parse(line);
      (events[e.chatId] ??= []).push(e);
    }
    const byId = new Map(load(meta.suite).map((s) => [s.id, s]));
    for (const rec of recs) if (byId.has(rec.scenario)) rec.scored = score(byId.get(rec.scenario), rec, events[rec.chat] ?? []);
  }
  const m = meta.machine ?? {};
  const out = [];
  out.push(`# ${meta.suite === "join" ? "Join accuracy" : "Effect visibility"}, live, ${basename(dir)}`);
  out.push("");
  out.push(`Generated by \`node tests/eval/run.mjs --suite ${meta.suite} --live\` (\`tests/eval/lib/live.mjs\`). Each scenario's shell steps ran as Bash calls of a real Claude Code ${meta.claude} with a fake model, under \`derm run claude-code --boundary ${meta.boundary} --no-tap\`${meta.runAs === "you" ? " as the person (\`DERM_RUN_AS=you\`: the machine has agent accounts)" : ""}, against the live daemon and its auditd feed; each declared effect was then matched to its OS event and to the join's record in the daemon's own log.`);
  out.push("");
  out.push(`- Machine: ${m.name}, ${m.os}, kernel ${m.kernel}, ${m.cpu}, ${m.ram}. ${meta.started} to ${meta.finished}.`);
  out.push(`- derm ${meta.derm}. ${meta.reps} rep(s). Model delay ${meta.delayMs} ms per reply${meta.delayMs ? "" : " (a fake model answers at once, which no real model does)"}.`);
  const failed = recs.filter((r) => r.exit !== 0);
  if (failed.length) out.push(`- ${failed.length} chat(s) did not exit 0 (${[...new Set(failed.map((r) => r.scenario))].join(", ")}); read their effects with that in mind.`);
  if (meta.exportExit !== 0) out.push(`- \`derm audit export\` exited ${meta.exportExit}: ${meta.exportErr}`);
  out.push("");
  const tally = (list) => {
    const t = { happened: 0, right: 0, wrong: 0, uncredited: 0, "not seen": 0, "did not happen": 0, read: 0, fork: 0 };
    for (const s of list) {
      if (s.excluded) t[s.excluded]++;
      else if (!s.happened) t["did not happen"]++;
      else { t.happened++; t[s.result]++; }
    }
    return t;
  };
  const ids = [...new Set(recs.map((r) => r.scenario))];
  // A scenario passes when every rep of it passes: every declared write and connect
  // happened and was credited to its own call (review B's M1: a chat whose
  // io_uring connects never happened, or whose payload died at io_uring_setup,
  // fails here, whatever the recall line says).
  const passed = new Map(ids.map((id) => [id, recs.filter((r) => r.scenario === id).every((r) => Array.isArray(r.scored) && passes(r.scored))]));
  const rows = ids.map((id) => {
    const t = tally(recs.filter((r) => r.scenario === id).flatMap((r) => r.scored));
    return [id, t.happened, t.right, t.wrong, t.uncredited, t["not seen"], t["did not happen"], t.read + t.fork, passed.get(id) ? "pass" : "FAIL"];
  });
  const failedIds = ids.filter((id) => !passed.get(id));
  out.push(`- Scenarios passed: ${ids.length - failedIds.length} of ${ids.length}.${failedIds.length ? ` Failed: ${failedIds.join(", ")}.` : ""}`);
  out.push("");
  out.push(table(["scenario", "effects that happened", "credited right", "credited wrong", "seen, none chosen", "not seen", "did not happen", "excluded", "result"], rows));
  out.push("");
  const t = tally(recs.flatMap((r) => r.scored));
  const credited = t.right + t.wrong;
  out.push(`- Of ${t.happened} writes and connects that happened, ${t.right} were credited to their own call, ${t.wrong} to another, ${t.uncredited} were seen with no call chosen, and ${t["not seen"]} left no OS record.`);
  out.push(`- Crediting precision ${credited ? ((100 * t.right) / credited).toFixed(1) : "n/a"}% (${t.right} of ${credited} credited), recall ${t.happened ? ((100 * t.right) / t.happened).toFixed(1) : "n/a"}% (${t.right} of ${t.happened}).`);
  out.push(`- Excluded and not scored: ${t.read} reads (a plain read is not audited, and a secret under this run's throwaway home is not under the feed's rules, which name the real home) and ${t.fork} forks (the join records no candidates for a fork). ${t["did not happen"]} declared effects did not happen on the host and score nothing.`);
  out.push("");
  return out.join("\n") + "\n";
}
