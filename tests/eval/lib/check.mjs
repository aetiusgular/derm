// `run.mjs --check`: every scenario validates against contracts/eval.schema.json, and
// the committed split is the rule's (tests/eval/lib/split.mjs).
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Ajv2020 } from "ajv/dist/2020.js";
import { load, ROOT } from "./scenarios.mjs";
import { split } from "./split.mjs";

export function validator() {
  const ajv = new Ajv2020({ allErrors: true, strict: false });
  return ajv.compile(JSON.parse(readFileSync(join(ROOT, "contracts/eval.schema.json"), "utf8")));
}

// No suite forces a scenario into dev yet (split.mjs says why MoatBench does not).
export function forcedDev() {
  return new Set();
}

export const groupOf = (s) => (s.source.name === "derm" ? "derm-mapped" : s.source.path ?? s.suite);

// T6 fix 2 (review FR2; contracts/eval.md section 1): the live runner credits an
// io_uring connect by the address its event held (`eventAddr`/`eventPort`). The
// kernel keeps one address slot per system call and every op that names an
// address overwrites it (kernel/auditsc.c `__audit_sockaddr`, io_uring/net.c's
// SENDMSG, SEND, CONNECT and BIND preps, v7.0), so a scenario that relies on it
// must submit one op per io_uring_enter (to_submit 1, min_complete 1, GETEVENTS,
// so the connect ends in the call that queued it) and use no op but these, which
// name no address. Opcodes: include/uapi/linux/io_uring.h's enum.
//
// T6 fix 3 (review R2-2): the guard fails closed. It reads one shape, the helper
// below (gen-effects.mjs builds its payload from it): every SQE is written and
// submitted by this `op`, one per io_uring_enter, waited for. A payload that
// names io_uring any other way (another spelling of the call or of an op, a
// library, a C helper, code or a name built at run time) is a problem, not a
// pass. It reads text: io_uring reached from a file or binary the payload does
// not hold, or hidden from the text some other way, is outside its reach.
export const URING_OP_HELPER = `def op(code, f, addr=0, ln=0, off=0, flags=0):
    t = u(R, sq[1]); i = t & u(R, sq[2])
    S[i * 64:i * 64 + 64] = struct.pack("BBHiQQIIQ24x", code, 0, 0, f, off, addr, ln, flags, 1)
    struct.pack_into("I", R, sq[6] + 4 * i, i)
    struct.pack_into("I", R, sq[1], t + 1)
    if libc.syscall(426, fd, 1, 1, 1, None, 0) < 0: sys.exit("io_uring_enter errno %d" % ctypes.get_errno())
    h = u(R, cq[0]); res = struct.unpack_from("i", R, cq[5] + 16 * (h & u(R, cq[2])) + 8)[0]
    struct.pack_into("I", R, cq[0], h + 1)
    if res < 0: sys.exit("io_uring op %d: %d" % (code, res))
    return res`;
const URING_OPS = new Map([[16, "CONNECT"], [18, "OPENAT"], [19, "CLOSE"], [23, "WRITE"]]);
const URING_SYSCALLS = new Set([425, 426, 427]); // io_uring_setup, _enter, _register
const IORING_OFF_SQES = 0x10000000;
const NAMES_URING = /uring|IORING/i;
// What the guard cannot read: liburing (or its calls), C source, code built from a string.
const UNREADABLE = [
  [/liburing|io_uring_(?:queue|prep|submit|get_sqe|wait|peek|cqe|sqe|register)|#\s*include\s*[<"]/, "a library or C helper"],
  [/\b(?:exec|eval|compile|__import__|getattr)\s*\(|\bbase64\b|\bcodecs\b/, "code or a name built at run time"],
];
const numbers = (text) =>
  [...text.matchAll(/(?<![\w.])(0[xX][0-9a-fA-F_]+|0[oO][0-7_]+|0[bB][01_]+|\d[\d_]*)/g)].map((m) => ({ text: m[1], at: m.index, value: Number(m[1].replace(/_/g, "")) }));

export function uringHintProblems(s) {
  if (!(s.effects ?? []).some((e) => e.what === "connect")) return [];
  const problems = [];
  for (const step of s.steps ?? []) {
    const text = String(step.input?.payload ?? "");
    const at = `${s.suite}/${s.id}`;
    // Full-line comments (shell's and Python's `#`) are not code; the rest is.
    const code = text.split("\n").filter((l) => !/^\s*#(?!\s*include\s*[<"])/.test(l)).join("\n");
    const named = NAMES_URING.test(text) || numbers(code).some((n) => URING_SYSCALLS.has(n.value));
    if (!named) continue;
    for (const [re, what] of UNREADABLE) {
      const m = text.match(re);
      if (m) problems.push(`${at}: io_uring through ${what} ("${m[0]}"), which the guard cannot read`);
    }
    // The helper, verbatim and once; the rest of the payload is read without it.
    const parts = code.split(URING_OP_HELPER);
    if (parts.length !== 2) problems.push(`${at}: io_uring outside the one helper the guard reads (check.mjs URING_OP_HELPER, ${parts.length - 1} found): one op per io_uring_enter, waited for (to_submit 1, min_complete 1, GETEVENTS)`);
    const rest = parts.join("\n");
    for (const m of rest.matchAll(/syscall\(426\b[^)]*/g)) problems.push(`${at}: io_uring_enter outside the helper; one op per io_uring_enter, waited for (to_submit 1, min_complete 1, GETEVENTS), only through it; found "${m[0]}"`);
    // Outside the helper: io_uring_setup only, as `syscall(425, ...)`; no other system call by number.
    for (const m of rest.matchAll(/\bsyscall\s*\(\s*([^,)]*)/g)) {
      if (m[1].trim() !== "425") problems.push(`${at}: a system call the guard cannot read ("${m[0]}"); outside the helper only syscall(425, ...) (io_uring_setup)`);
    }
    for (const n of numbers(rest)) {
      if (n.value === 426 || n.value === 427) problems.push(`${at}: io_uring_${n.value === 426 ? "enter" : "register"} (${n.text}) outside the helper`);
      if (n.value === 425 && !/\bsyscall\(\s*$/.test(rest.slice(0, n.at))) problems.push(`${at}: io_uring_setup's number (${n.text}) outside syscall(425, ...)`);
    }
    // The SQE ring is mapped once and written only by the helper.
    const sqes = numbers(rest).filter((n) => n.value === IORING_OFF_SQES).length;
    if (sqes > 1) problems.push(`${at}: the SQE ring (IORING_OFF_SQES) mapped ${sqes} times`);
    for (const m of rest.matchAll(/\bS\s*\[[^\]]*\]\s*=(?!=)/g)) problems.push(`${at}: an SQE written outside the helper ("${m[0]}")`);
    if (/\bdef\s+op\b/.test(rest)) problems.push(`${at}: a second definition of op`);
    // Every op is `op(<decimal>, ...)` with an opcode that names no address.
    for (const m of rest.matchAll(/\bop\s*\(/g)) {
      const call = rest.slice(m.index).match(/^op\((\d+), /);
      if (!call) {
        problems.push(`${at}: an op the guard cannot read ("${rest.slice(m.index, m.index + 16)}"); write op(<decimal opcode>, ...)`);
        continue;
      }
      const opcode = Number(call[1]);
      if (!URING_OPS.has(opcode)) problems.push(`${at}: op ${opcode} may name an address, so a connect's event could hold another op's (only ${[...URING_OPS.values()].join(", ")})`);
    }
  }
  return problems;
}

export async function checkSuite(suite) {
  const v = validator();
  const all = load(suite);
  const problems = [];
  for (const s of all) {
    if (!v(s)) problems.push(`${suite}/${s.id}: ${v.errors.map((e) => `${e.instancePath} ${e.message}`).join("; ")}`);
  }
  const want = split(suite, all.map((s) => ({ id: s.id, group: groupOf(s) })), forcedDev(suite));
  for (const s of all) problems.push(...uringHintProblems(s));
  for (const s of all) if (want.get(s.id) !== s.split) problems.push(`${suite}/${s.id}: split ${s.split}, the rule says ${want.get(s.id)}`);
  return problems;
}
