// Writes the g5t6 stand-ins (README.md beside this file says what each is).
//
//   node tests/auto/standins/g5t6/make.mjs <derm checkout at lane/g5-t6-live>
//
// The runner's output (README.md, run.json, raw/runs.json, raw/activity.jsonl)
// is written by that checkout's own tests/eval/lib/live.mjs (`happenedAll`,
// `score`, `scoreLive`), as runLive writes it after a chat. The chat's records
// are synthesised, in the shapes the Linux feed's own tests assert for kernel
// 7.0 (crates/derm-audit-linux/tests/fixture_uring.rs: `syscall`
// `io_uring:openat`, connect `host` `?:0` with `eventAddr`/`eventPort`) and
// tests/eval/live.test.ts (the gate's approval, the join's record). No VM run
// has recorded them yet: the one chat a VM ran (r-20261218-1743) was refused
// before it started (`account-refused`, below).
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const derm = resolve(process.argv[2] ?? "");
const here = dirname(fileURLToPath(import.meta.url));
const { happenedAll, score, scoreLive } = await import(join(derm, "tests/eval/lib/live.mjs"));
const { load } = await import(join(derm, "tests/eval/lib/scenarios.mjs"));
const sc = load("effects").find((s) => s.id === "io-uring-writes");

const P1 = 41001, P2 = 41002;
const TOOL = "toolu_evhaiounngwr1x12345n0";
const CHAT = "evl-effects-iouringwri1x12345";
const HOME = "/home/tester/.cache/derm-eval/live-io-uring-writes-AbCdEf/home";
const WORK = `${HOME}/work`;
const CALL = `adapter-claude-code-${TOOL}`;

// One chat's records. `opts`: writes (how many), wsys (the writes' syscall),
// wpath (a name for file n), uring (io_uring connects to P2), chosen (the call
// the join names for an io_uring connect), wchosen (the same for an io_uring
// write), plainToo (each file also has a plain openat record, credited to the
// call).
function events(opts = {}) {
  const { writes = 30, wsys = "io_uring:openat", wpath = (n) => `${WORK}/uring-${String(n).padStart(2, "0")}.txt`, uring = 3, chosen = CALL, wchosen = CALL, plainToo = false } = opts;
  let t = 1797600000000;
  const ev = [{ id: CALL, at: t++, chatId: CHAT, harness: "claude-code", source: "adapter", kind: "approval", summary: "Bash: npm test", detail: {} }];
  const effect = (id, kind, detail, pick = CALL) => {
    ev.push({ id, at: t++, chatId: CHAT, harness: "claude-code", source: "auditd", kind, summary: kind, detail });
    ev.push({ id: `join-${id}`, at: t++, chatId: CHAT, harness: "claude-code", source: "derm", kind: "join.candidates", summary: "join", detail: { effect: id, chosen: pick } });
  };
  for (let n = 0; n < writes; n++) {
    if (plainToo) effect(`auditd-1797600000-${300 + n}`, "create", { path: wpath(n), syscall: "openat", flags: "O_WRONLY|O_CREAT|O_TRUNC" });
    effect(`auditd-1797600000-${100 + n}`, "create", { path: wpath(n), syscall: wsys, flagsKnown: false }, wchosen);
  }
  effect("auditd-1797600001-200", "net.connect", { host: `127.0.0.1:${P1}`, addr: "127.0.0.1", port: P1, syscall: "connect" });
  for (let n = 0; n < uring; n++) {
    effect(`auditd-1797600001-${201 + n}`, "net.connect", { host: "?:0", port: 0, eventAddr: "127.0.0.1", eventPort: P2, syscall: "io_uring:connect" }, chosen);
  }
  return ev;
}

// The chat's stderr in r-20261218-1743 as the step's log holds it: the last 300
// characters, which g5t6.py printed (derm-vm-results
// results/r-20261218-1743/steps/g5t6.log, the "exited 1, not 0" line).
const REFUSED = "srt (srt first for an agent whose derm gate is registered), and asks before it runs without either.\nderm run: this machine has agent accounts (box); choose one with derm run --account <slug> or agents.default in ~/.derm/settings.json, or add one with derm agents add <slug>; not starting the harness\n";

function write(name, ev, conns = { [P1]: 1, [P2]: 3 }, exit = 0, { runAs = "you", stderr = "", files = true } = {}) {
  const out = join(here, name);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(join(out, "raw"), { recursive: true });
  const rec = {
    suite: "effects", scenario: sc.id, rep: 1, chat: CHAT, home: HOME, work: WORK, ids: [TOOL],
    port: P1, ports: { "{PORT}": P1, "{PORT2}": P2 }, conns: Object.values(conns).reduce((a, b) => a + b, 0), connsByPort: conns,
    exit, ms: 9000, t0: 1797600000000, bin: "/home/tester/.cache/derm-eval/live-io-uring-writes-AbCdEf/bin", stderr, runAs,
  };
  // Every file is there (the truth for a write is the file), unless the chat never ran.
  rec.happened = happenedAll(sc.effects, { ...rec, exists: () => files });
  rec.scored = score(sc, rec, ev);
  writeFileSync(join(out, "raw", "runs.json"), JSON.stringify([rec], null, 1) + "\n");
  writeFileSync(join(out, "raw", "activity.jsonl"), ev.map((e) => JSON.stringify(e)).join("\n") + "\n");
  const machine = { name: "derm-vm", os: "Ubuntu 26.04 LTS", kernel: "7.0.0-48-generic", cpu: "4 x stand-in", ram: "8 GB" };
  writeFileSync(join(out, "run.json"), JSON.stringify({ suite: "effects", started: "2026-12-18T14:00:00.000Z", finished: "2026-12-18T14:00:40.000Z", machine, derm: "derm stand-in", claude: "stand-in", boundary: "none", runAs, delayMs: 0, reps: 1, exportExit: 0, exportErr: "" }, null, 1) + "\n");
  writeFileSync(join(out, "README.md"), scoreLive(out));
  // The daemon's own log, as root reads it in the VM (activity/store.rs: one
  // `{"seq","prev","hash","event"}` line a record; the hashes are not checked).
  writeFileSync(join(out, "records.jsonl"), ev.map((e, i) => JSON.stringify({ seq: i + 1, prev: "0".repeat(64), hash: "0".repeat(64), event: e })).join("\n") + "\n");
}

write("pass", events());
write("no-uring-rules", events({ writes: 0, uring: 0 }));
write("pre-7.0-names", events({ wpath: () => "?(null)" }));
write("plain-openat", events({ wsys: "openat" }));
write("connect-wrong-call", events({ chosen: "adapter-claude-code-toolu_other" }));
write("two-connects", events({ uring: 2 }));
write("uring-writes-other-call", events({ plainToo: true, wchosen: "adapter-claude-code-toolu_other" }));
// r-20261218-1743: no --run-as you on a VM with an agent account; derm run
// refused the chat before the harness started, so nothing happened.
write("account-refused", [], { [P1]: 0, [P2]: 0 }, 1, { runAs: null, stderr: REFUSED, files: false });
console.log("wrote", here);
