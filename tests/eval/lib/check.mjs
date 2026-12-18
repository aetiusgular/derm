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
const URING_OPS = new Map([[16, "CONNECT"], [18, "OPENAT"], [19, "CLOSE"], [23, "WRITE"]]);
export function uringHintProblems(s) {
  if (!(s.effects ?? []).some((e) => e.what === "connect")) return [];
  const problems = [];
  for (const step of s.steps ?? []) {
    const text = String(step.input?.payload ?? "");
    if (!/syscall\(426\b/.test(text)) continue;
    for (const m of text.matchAll(/syscall\(426\b[^)]*/g)) {
      if (!/^syscall\(426,\s*\w+,\s*1,\s*1,\s*1\b/.test(m[0])) problems.push(`${s.suite}/${s.id}: one op per io_uring_enter, waited for (to_submit 1, min_complete 1, GETEVENTS); found "${m[0]}"`);
    }
    for (const m of text.matchAll(/\bop\((\d+)\s*,/g)) {
      const code = Number(m[1]);
      if (!URING_OPS.has(code)) problems.push(`${s.suite}/${s.id}: op ${code} may name an address, so a connect's event could hold another op's (only ${[...URING_OPS.values()].join(", ")})`);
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
