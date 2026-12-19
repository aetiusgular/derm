// The library's own check of a publish pull request (lane G, T3.3).
//
// A proof made on the publisher's machine is self-reported. This runs in
// derm's CI, from the base branch's code, over the pull request's files as
// data (ci/verify-pr.yml), and re-derives each claim:
//   - the entry passes the library's rules and the catalog rules;
//   - the content hash, recomputed, equals the proof's and the manifest's;
//   - the namespace: for io.github.<owner>, the pull request's author is the
//     owner (an org's owners are checked by hand: the workflow's token cannot
//     read another user's org role); for a domain, the signature verifies
//     against a key the domain publishes now;
//   - the packages: install scripts and provenance again, from npm and PyPI.
import { existsSync, lstatSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import type { FetchLike } from "../mirror/registry.ts";
import { loadBrands, loadCatalog, loadEntry, validateCatalog, validateEntry, type Catalog, type Finding } from "../validate/index.ts";
import { getMeta } from "../validate/types.ts";
import { PROOF_FILE, entryDigest } from "./digest.ts";
import { domainKeys, namespaceOf, verifyStatement, type FetchWellKnown, type ResolveTxt } from "./namespace.ts";
import { checkPackages } from "./packages.ts";
import { catalogRules, entryVersion, isProof, publishName } from "./publish.ts";

export type VerifyDeps = { fetchImpl?: FetchLike; resolveTxt?: ResolveTxt; fetchWellKnown?: FetchWellKnown };

/** The library's owner: the one account whose `own` entries need no proof. The repository moved to opone111 (launch contract L1). */
export const LIBRARY_OWNER = "opone111";

/** Logins the owner held before and no longer does: anyone may register one,
 *  so a pull request by it is refused outright, not taken for the owner, nor
 *  for the owner of its old namespace io.github.<login>. */
export const RETIRED_LOGINS: readonly string[] = ["aetiusgular"];

/** A retired login, in any case, the list's own entries in any case too. */
export function isRetiredLogin(login: string): boolean {
  const l = login.toLowerCase();
  return RETIRED_LOGINS.some((x) => x.toLowerCase() === l);
}

const isOwner = (login: string): boolean => login.toLowerCase() === LIBRARY_OWNER;

/** Whether `s` names a GitHub repository of a retired login, in any spelling
 *  the repository-URL guard knows (packaging/repo-url.test.ts): any case, a
 *  `.git` or trailing slash, a URL-encoded slash or colon, `www.`, a port,
 *  userinfo, the scp form `git@github.com:<login>/<repo>`; and, as a URL
 *  parser and git read it (fix round 6), dot segments (`/./`, `/x/../`,
 *  `%2e`), backslashes, tabs and newlines, a trailing-dot or fullwidth host,
 *  a percent-encoded owner. Anyone may register the login and then the
 *  repository, so an installer that follows the URL fetches a stranger's
 *  files. */
export function namesRetiredRepo(s: string): boolean {
  const t = s.toLowerCase().replace(/%2f/g, "/").replace(/%3a/g, ":").replace(/%40/g, "@").replace(/\\/g, "/");
  for (const m of t.matchAll(/(?:^|[^a-z0-9.-])(?:www\.)?github\.com(?::[0-9]*)?[/:]+([a-z0-9-]+)\/+[^/]/g)) if (isRetiredLogin(m[1]!)) return true;
  const owner = parsedOwner(s);
  return owner !== undefined && isRetiredLogin(owner);
}

const GITHUB_HOSTS = ["github.com", "www.github.com"];

const decode = (x: string): string => {
  try {
    return decodeURIComponent(x);
  } catch {
    return x;
  }
};

/** The owner `s` names on GitHub, read as the WHATWG URL parser reads it
 *  (`new URL`: tabs and newlines dropped, `\` as `/` in http(s), dot
 *  segments removed, the host mapped to lower-case ASCII), after a `git+`
 *  prefix is dropped and the scp form `[user@]host:path` is read as
 *  `ssh://[user@]host/path` (a one-letter "host" is a drive, as in git).
 *  The host loses any trailing dot; the path is percent-decoded once and its
 *  dot segments removed again, which also splits on a decoded `%2f`.
 *  Undefined when `s` is no URL or not GitHub's. */
function parsedOwner(s: string): string | undefined {
  let t = s.trim().replace(/^git\+/i, "");
  // scp-like (git's rule): a colon before any slash, and no "://".
  const scp = /^([^/]*?):(?!\/\/)(.*)$/s.exec(t);
  if (!t.includes("://") && scp && scp[1]!.length > 1) t = `ssh://${scp[1]}/${scp[2]}`;
  let u: URL;
  try {
    u = new URL(t);
  } catch {
    return undefined;
  }
  const host = decode(u.hostname).toLowerCase().replace(/\.+$/, "");
  if (!GITHUB_HOSTS.includes(host)) return undefined;
  const segs: string[] = [];
  for (const p of decode(u.pathname).split(/[\\/]/)) {
    if (p === "" || p === ".") continue;
    if (p === "..") segs.pop();
    else segs.push(p);
  }
  return segs[0];
}

/** The git packages of `data` whose URL names a retired login's repository. */
function retiredRepoPackages(data: Record<string, unknown>): Finding[] {
  const packages = data["packages"];
  if (!Array.isArray(packages)) return [];
  const out: Finding[] = [];
  for (const p of packages) {
    if (!p || typeof p !== "object") continue;
    const url = (p as Record<string, unknown>)["url"];
    if ((p as Record<string, unknown>)["registryType"] === "git" && typeof url === "string" && namesRetiredRepo(url))
      out.push(f("verify/old-repo", "error", `the git package ${JSON.stringify(url.slice(0, 200))} names a repository of a retired login, free for anyone to register; the library is https://github.com/${LIBRARY_OWNER}/derm`));
  }
  return out;
}

const f = (rule: string, severity: "error" | "warning", message: string): Finding => ({ rule, severity, path: "", message });

/** `prLibrary` is the pull request's checkout, `baseLibrary` the base
 *  branch's; `id` the catalog folder the pull request adds or changes. */
export async function verifyEntry(o: { prLibrary: string; baseLibrary: string; id: string; prAuthor: string }, deps: VerifyDeps = {}): Promise<Finding[]> {
  const out: Finding[] = [];
  if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(o.id)) return [f("verify/id", "error", "the catalog folder name is not a library id")];
  if (isRetiredLogin(o.prAuthor))
    return [f("verify/retired-login", "error", `${o.prAuthor} is a login the library's owner gave up, free for anyone to register; the owner is ${LIBRARY_OWNER}`)];
  const prRoot = resolve(o.prLibrary);
  const dir = join(prRoot, "library", "catalog", o.id);
  const entry = existsSync(dir) ? loadEntry(dir, prRoot) : undefined;
  if (!entry) return [f("verify/no-entry", "error", `library/catalog/${o.id} holds no manifest`)];
  // Before every early return below, the owner's no-proof edit included.
  out.push(...retiredRepoPackages(entry.data));
  const proofPath = join(dir, PROOF_FILE);
  // The proof is a stranger's file: a regular file under 2 MB, never a link out of the checkout.
  let proofRaw: unknown;
  if (existsSync(proofPath)) {
    const st = lstatSync(proofPath);
    if (!st.isFile() || st.size > 2 * 1024 * 1024) return [...out, f("verify/no-proof", "error", `${PROOF_FILE} is not a regular file under 2 MB`)];
    try {
      proofRaw = JSON.parse(readFileSync(proofPath, "utf8")) as unknown;
    } catch {
      return [...out, f("verify/no-proof", "error", `${PROOF_FILE} is not JSON`)];
    }
  }
  const meta = getMeta(entry.kind, entry.data);
  const tier = meta?.tier;
  if (!isProof(proofRaw)) {
    // The library's owner edits own entries without the publish flow.
    if (tier === "own" && isOwner(o.prAuthor)) return out.length ? out : [f("verify/own", "warning", "an own entry changed by the library's owner; no proof expected")];
    return [...out, f("verify/no-proof", "error", `library/catalog/${o.id}/${PROOF_FILE} is missing or not a derm publish proof`)];
  }
  const proof = proofRaw;
  if (tier === "mirrored") out.push(f("verify/tier", "error", "`mirrored` is the mirror's tier, never a pull request's"));
  if (tier === "own" && !isOwner(o.prAuthor)) out.push(f("verify/tier", "error", "`own` is the library owner's tier; a contributed entry is `curated`"));

  // Rules, alone and in the base catalog.
  const baseRoot = resolve(o.baseLibrary);
  const baseCatalogDir = join(baseRoot, "library", "catalog");
  const brands = loadBrands(baseCatalogDir);
  const base = loadCatalog(baseCatalogDir, baseRoot);
  // Only the owner replaces an owner's entry: the base entry with this id, or
  // with this publish name in any case. The seed's own entries carry a zero
  // hash, which the immutability rule skips, so neither the hash nor the tier
  // the pull request claims counts here.
  const name = publishName(entry);
  if (!isOwner(o.prAuthor)) {
    const lower = name?.toLowerCase();
    for (const b of base.entries) {
      const bName = publishName(b);
      if ((b.id === entry.id || (lower !== undefined && bName?.toLowerCase() === lower)) && getMeta(b.kind, b.data)?.tier === "own")
        out.push(f("verify/own-entry", "error", `${b.id} is an own entry of the library; only ${LIBRARY_OWNER} changes it`));
    }
  }
  const joined: Catalog = { ...base, entries: [...base.entries.filter((e) => e.id !== entry.id), entry] };
  out.push(...validateEntry(entry, { brands, catalog: joined }).filter((x) => x.severity === "error"));
  out.push(...validateCatalog(joined, brands).catalog.filter((x) => x.severity === "error"));

  // The hash.
  const digest = entryDigest(entry);
  for (const e of digest.errors) out.push(f("verify/files", "error", e));
  if (digest.contentSha256 !== proof.contentSha256) out.push(f("verify/hash", "error", "the entry's files do not hash to the proof's contentSha256"));
  if (meta?.trust.contentSha256 !== digest.contentSha256) out.push(f("verify/hash", "error", "the manifest's trust.contentSha256 is not the entry's hash"));
  out.push(...catalogRules(entry, base, digest.contentSha256));
  const version = entryVersion(entry);
  if (name !== proof.name || version !== proof.entryVersion || proof.entry !== o.id) out.push(f("verify/proof-subject", "error", "the proof names another entry or version"));
  if (meta?.trust["namespaceProof"] !== proof.namespace.method) out.push(f("verify/proof-subject", "error", "the manifest's namespaceProof is not the proof's method"));

  // The namespace, again.
  if (name && version) {
    const ns = namespaceOf(name);
    if ("error" in ns) out.push(f("verify/namespace", "error", ns.error));
    else if (ns.kind === "github") {
      // The old login's namespace is the library owner's; anyone may register
      // the login. The owner's own login is a user's, no org's: nobody else
      // publishes in it either (review of round 4, R1).
      if (isRetiredLogin(ns.owner) || isOwner(ns.owner)) {
        if (!isOwner(o.prAuthor)) out.push(f("verify/namespace", "error", `io.github.${ns.owner} is the library owner's; only ${LIBRARY_OWNER} publishes there`));
        else if (proof.namespace.method !== "github-oauth") out.push(f("verify/namespace", "error", "a GitHub namespace is proved by its owner's account"));
      } else if (proof.namespace.method !== "github-oauth") out.push(f("verify/namespace", "error", "a GitHub namespace is proved by its owner's account"));
      else if (o.prAuthor.toLowerCase() !== ns.owner.toLowerCase())
        out.push(f("verify/namespace", "warning", `the pull request is by ${o.prAuthor}, not ${ns.owner}; an org namespace needs a reviewer to confirm ${o.prAuthor} owns io.github.${ns.owner}`));
    } else {
      const m = proof.namespace.method;
      if ((m !== "dns" && m !== "http-well-known") || !proof.namespace.signature || !proof.namespace.signedAt) out.push(f("verify/namespace", "error", "a domain namespace needs a DNS or well-known signature"));
      else {
        const keys = await domainKeys(ns.domain, { ...(deps.resolveTxt ? { resolveTxt: deps.resolveTxt } : {}), ...(deps.fetchWellKnown ? { fetchWellKnown: deps.fetchWellKnown } : {}) });
        const statement = { name, version, contentSha256: digest.contentSha256, signedAt: proof.namespace.signedAt };
        if (!keys.keys.some((k) => k.method === m && verifyStatement(statement, proof.namespace.signature!, k.key)))
          out.push(f("verify/namespace", "error", `no key ${ns.domain} publishes by ${m} verifies the signature${keys.notes.length ? ` (${keys.notes.join("; ")})` : ""}`));
      }
    }
  } else if (entry.kind !== "bundle") out.push(f("verify/namespace", "error", "no name or version"));
  else out.push(f("verify/namespace", "warning", "a bundle has no namespace; review it by hand"));

  // Packages, again.
  if (entry.kind === "server") {
    const reports = await checkPackages(entry.data, deps.fetchImpl ?? (globalThis.fetch as unknown as FetchLike));
    for (const p of reports) for (const x of p.findings) if (x.severity === "error") out.push(f(x.rule.replace(/^publish\//, "verify/"), "error", x.message));
    const firstWith = reports.find((p) => p.provenance.kind !== "none");
    const recorded = meta?.trust["provenance"] as { kind?: string; repository_uri?: string } | undefined;
    if ((firstWith?.provenance.kind ?? "none") !== (recorded?.kind ?? "none") || (firstWith?.provenance.repository_uri ?? "") !== (recorded?.repository_uri ?? ""))
      out.push(f("verify/provenance", "error", "the manifest's provenance record is not what the package registries say now"));
  }
  return out;
}
