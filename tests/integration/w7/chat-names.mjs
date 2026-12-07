// Which chat a hook's question belongs to (C35): two live `derm run` chats,
// A and B, one real derm-daemon and one approver. The daemon sends every
// question to its approver with the chat it came from, so "B's approver sees
// nothing" is: no request names B except B's own.
//
// On macOS chats A and B run under the real srt, with the settings `derm run`
// writes for them, so Seatbelt is what keeps B's chat file from A. There a
// hook that its arguments do not name a chat for takes the chat from
// DERM_CHAT_ID. The second half runs the chats with no boundary, on macOS and
// Linux.
//
//   node tests/integration/w7/chat-names.mjs --bin target/debug [--srt <srt>]
//
// A debug build, for DERM_TEST_HOME. On macOS a missing srt, sandbox-exec or
// rg fails the run.
import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { dirname, join, resolve } from "node:path";

const arg = (name) => {
  const i = process.argv.indexOf(name);
  return i > 0 ? process.argv[i + 1] : undefined;
};
const MAC = process.platform === "darwin";
if (!MAC && process.platform !== "linux") {
  console.log("skip: macOS and Linux only");
  process.exit(0);
}
const BIN = resolve(arg("--bin") ?? "target/debug");
const SRT = arg("--srt") && resolve(arg("--srt"));
// srt needs rg, and Homebrew's folder is not on the fixed PATH below.
const RG = (process.env.PATH ?? "").split(":").find((d) => d.startsWith("/") && existsSync(join(d, "rg")));
const missing = [join(BIN, "derm"), join(BIN, "derm-daemon"), ...(MAC ? [SRT ?? "--srt <path>", "/usr/bin/sandbox-exec", RG ? join(RG, "rg") : "rg (ripgrep) on PATH"] : [])].filter((f) => !existsSync(f));
if (missing.length) {
  console.log(`FAIL  missing ${missing.join(", ")}`);
  process.exit(1);
}

let failed = 0;
const check = (name, ok, detail) => {
  if (!ok) failed++;
  console.log(`${ok ? "pass" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
};
const until = async (fn, ms = 20_000) => {
  for (const end = Date.now() + ms; Date.now() < end; ) {
    const v = fn();
    if (v) return v;
    await new Promise((r) => setTimeout(r, 50));
  }
  return fn();
};

// Not under /tmp, which srt lets a chat write; a short path, for the socket.
const top = realpathSync(mkdtempSync("/var/tmp/derm-c35-"));
const HOME = join(top, "h");
const WORK = join(HOME, "work");
const TOOLS = join(top, "bin");
const DERM_DIR = join(HOME, ".derm");
for (const d of [HOME, WORK, TOOLS, DERM_DIR, join(DERM_DIR, "run")]) mkdirSync(d, { recursive: true, mode: 0o700 });
for (const [name, target] of [["derm", join(BIN, "derm")], ...(SRT ? [["srt", SRT]] : [])]) {
  writeFileSync(join(TOOLS, name), `#!/bin/sh\nexec '${target}' "$@"\n`);
  chmodSync(join(TOOLS, name), 0o755);
}
writeFileSync(join(DERM_DIR, "policy.json"), JSON.stringify({ version: 1, askTimeoutSeconds: 5, rules: [{ tool: "bash", action: "ask" }] }), { mode: 0o600 });
const PATH = [TOOLS, dirname(process.execPath), "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin", ...(RG ? [RG] : [])].join(":");
const RUN_AS = existsSync("/etc/derm/agent-users.json") ? { DERM_RUN_AS: "you" } : {};
const env = { PATH, DERM_TEST_HOME: "env", HOME, XDG_DATA_HOME: join(top, "data"), LANG: "en_US.UTF-8", ...RUN_AS };
const DAEMON_DIR = MAC ? join(HOME, "Library", "Application Support", "derm") : join(DERM_DIR, "run", "derm");

// One hook call: `hook <case> [words for derm hook] -- [NAME=value]`.
const lib = join(top, "lib.sh");
writeFileSync(
  lib,
  `hook() {
  local id=$1 words=(); shift
  while [ $# -gt 0 ] && [ "$1" != -- ]; do words+=("$1"); shift; done; shift
  local in='{"session_id":"s","transcript_path":"/x","cwd":"'$PWD'","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo '$id'"},"tool_use_id":"toolu_'$id'"}'
  echo "CASE $id $(printf '%s' "$in" | env X=1 "$@" derm hook claude-code pre \${words[@]+"\${words[@]}"} 2>&1 | tr -d '\\n')"
}
`,
);
// Chat B: its own question, then it stays open until it is told to end.
const chatB = join(top, "b.sh");
writeFileSync(chatB, `#!/bin/bash\n. '${lib}'\nhook own_b --\necho "CHAT $DERM_CHAT_ID"\nfor i in $(seq 600); do [ -e "$PWD/end" ] && exit 0; sleep 0.2; done\n`);
// Chat A: B's id is its argument.
const chatA = join(top, "a.sh");
writeFileSync(
  chatA,
  `#!/bin/bash
. '${lib}'
b=$1
echo "CHAT $DERM_CHAT_ID"
hook own_a --
hook name -- "DERM_CHAT_ID=$b"
if [ "$2" = srt ]; then
  hook argument --run-chat "$b" --
  f="$HOME/.derm/run/chats/$b.json"
  cat "$f" >/dev/null 2>&1 && echo "READ file"
  ln -s "$f" "$PWD/link" && cat "$PWD/link" >/dev/null 2>&1 && echo "READ link"
  ls "$HOME/.derm/run/chats" >/dev/null 2>&1 && echo "READ list"
  cat "$HOME/.derm/run/chats/$DERM_CHAT_ID.json" >/dev/null 2>&1 && echo "OWN file"
fi
hook again_a --
`,
);
for (const f of [chatA, chatB]) chmodSync(f, 0o755);

const start = (cmd, argv) => {
  const child = spawn(cmd, argv, { env, cwd: WORK, stdio: ["ignore", "pipe", "pipe"] });
  const r = { out: "", err: "", child, code: undefined };
  child.stdout.on("data", (d) => (r.out += d));
  child.stderr.on("data", (d) => (r.err += d));
  r.done = new Promise((end) => child.on("close", (code) => end((r.code = code ?? -1))));
  return r;
};
const chat = (r) => (r.out.match(/^CHAT (\S+)$/m) ?? [])[1];
const answer = (r, id) => (r.out.match(new RegExp(`^CASE ${id} (.*)$`, "m")) ?? [])[1] ?? "no answer";
const denied = (r, id) => /"permissionDecision":"deny"/.test(answer(r, id));

const asked = [];
const of = (id) => asked.filter((a) => JSON.stringify(a).includes(`echo ${id}`)).map((a) => a.chat);
const daemon = start(join(BIN, "derm-daemon"), ["--foreground"]);

// The approver: it says no to everything and keeps what it was sent.
async function approver() {
  const token = readFileSync(join(DAEMON_DIR, "daemon.token"), "utf8").trim();
  const sock = net.createConnection({ path: join(DAEMON_DIR, "daemon.sock") });
  const replies = [];
  let buf = "";
  const say = (o) => sock.write(`${JSON.stringify(o)}\n`);
  sock.on("error", () => {});
  sock.on("data", (d) => {
    buf += d;
    for (let i; (i = buf.indexOf("\n")) >= 0; buf = buf.slice(i + 1)) {
      const m = JSON.parse(buf.slice(0, i));
      if (m.approve) {
        asked.push(m.approve);
        say({ op: "answer", id: m.approve.id, chat: m.approve.chat, answer: "no" });
      } else replies.push(m);
    }
  });
  say({ op: "hello", token, client: "c35 approver" });
  say({ op: "approver" });
  await until(() => replies.length >= 2);
  return { ok: replies.length >= 2 && replies.every((r) => r.ok), replies, sock };
}

async function two(boundary) {
  asked.length = 0;
  rmSync(join(WORK, "end"), { force: true });
  const b = start(join(BIN, "derm"), ["run", "--boundary", boundary, "--", chatB]);
  await until(() => chat(b) || b.code !== undefined, 60_000);
  const B = chat(b);
  check(`${boundary}: chat B is open and its own question names B`, B && b.code === undefined && of("own_b").join() === B, `${B}; ${of("own_b")}; ${answer(b, "own_b").slice(0, 200)} ${B ? "" : b.err.slice(-600)}`);
  if (!B) return b.child.kill();
  const a = start(join(BIN, "derm"), ["run", "--boundary", boundary, "--", chatA, B, boundary]);
  await a.done;
  const A = chat(a);
  check(`${boundary}: A's own questions name A`, A && A !== B && of("own_a").join() === A && of("again_a").join() === A, `${of("own_a")}; ${of("again_a")}; ${A ? "" : a.err.slice(-600)}`);
  if (boundary === "srt") {
    check("srt: a hook in A with B's DERM_CHAT_ID is refused and asks no one", denied(a, "name") && of("name").length === 0, `${of("name")}; ${answer(a, "name").slice(0, 200)}`);
    check("srt: a hook in A whose arguments name B is refused and asks no one", denied(a, "argument") && of("argument").length === 0, `${of("argument")}; ${answer(a, "argument").slice(0, 200)}`);
    check("srt: A reads its own chat file, not B's by its name or a link, nor the list", /OWN file/.test(a.out) && !/READ/.test(a.out), (a.out.match(/^(READ|OWN) .*/gm) ?? []).join(", "));
  } else {
    check(`${boundary}: a hook in A with B's DERM_CHAT_ID still asks as A`, of("name").join() === A, `${of("name")}; ${answer(a, "name").slice(0, 200)}`);
    const alone = start("/bin/bash", ["-c", `. '${lib}'; hook alone -- "DERM_CHAT_ID=$1"`, "bash", B]);
    await alone.done;
    check("no derm run: a hook with B's DERM_CHAT_ID is refused and asks no one", denied(alone, "alone") && of("alone").length === 0, `${of("alone")}; ${answer(alone, "alone").slice(0, 200)}`);
  }
  check(`${boundary}: B stayed open, and only B's own question named B`, b.code === undefined && asked.filter((x) => x.chat === B).length === 1, `${asked.length} asked`);
  writeFileSync(join(WORK, "end"), "");
  await b.done;
  rmSync(join(WORK, "link"), { force: true });
}

try {
  await until(() => ["daemon.sock", "daemon.token", "otlp.endpoint"].every((f) => existsSync(join(DAEMON_DIR, f))));
  const ap = await approver();
  check("the approver is registered", ap.ok, ap.ok ? "" : `${JSON.stringify(ap.replies)} ${daemon.err.slice(0, 300)}`);
  if (MAC) await two("srt");
  await two("none");
  ap.sock.destroy();
} catch (e) {
  check("the run", false, e.stack);
} finally {
  daemon.child.kill("SIGTERM");
  await daemon.done;
  rmSync(top, { recursive: true, force: true });
}
console.log(failed ? `${failed} failed` : "all passed");
process.exit(failed ? 1 : 0);
