// derm-pi's own copy of the serve client (P2B-6).
import { describe, expect, it } from "vitest";
import { idsFrom, locateDerm, seenUidIn, type LocateDeps } from "../../src/serve/client.ts";

// P2B-6 (P2 box test, high): inside derm's mount layer (bubblewrap run as
// the agent account, with `--dev`, which nests a second user namespace whose
// uid_map reads "<account> 0 1"; bubblewrap.c:3285-3297, 3450-3489 at
// v0.11.1), every owner but the account shows the overflow uid
// (user_namespaces(7)), root's /usr/local/bin/derm included, so this copy
// of the client refused it ("owned by someone derm does not trust")
// and the gate denied every call. derm-core's owner.rs reads the map
// (`seen_uid_in`, P2R-1 and the second review's F1); this copy reads it the
// same way. The account's own files are never trusted there (review R2's
// rule in owner.rs), whatever this plugin's trusted-owner rule says.
const ACCOUNT = 997;
const OVERFLOW = 65534;
const LAYER = { me: ACCOUNT, map: "       997          0          1\n", overflow: OVERFLOW };
const IDENTITY = { me: ACCOUNT, map: "         0          0 4294967295\n", overflow: OVERFLOW };

function deps(owner: number, ids: { me: number; map?: string; overflow: number } | undefined, trusted: (u: number) => boolean): LocateDeps {
  return {
    env: {},
    cwd: "/srv/agents/pa",
    platform: "linux",
    home: "/var/lib/derm/agents/box/projects/0123456789abcdef/home",
    trusted,
    ids: () => ids,
    realpath: (p: string) => p,
    lstat: (p: string) => {
      if (p !== "/usr/local/bin/derm") throw new Error("not there");
      return { isLink: false };
    },
    readlink: () => {
      throw new Error("no link");
    },
    stat: (p: string) => (p === "/usr/local/bin/derm" ? { uid: owner, mode: 0o100755, isFile: true, isDir: false } : { uid: owner, mode: 0o40755, isFile: false, isDir: true }),
  };
}

describe("P2B-6: the route to derm inside derm's mount layer", () => {
  it("trusts root's derm, which shows the overflow uid there", () => {
    expect(locateDerm(deps(OVERFLOW, LAYER, () => false))).toEqual({ path: "/usr/local/bin/derm" });
  });
  it("never trusts a derm the account owns there, whatever the plugin's rule says", () => {
    const r = locateDerm(deps(ACCOUNT, LAYER, (u) => u === ACCOUNT));
    expect(r).toEqual({ problem: expect.stringMatching(/owned by someone derm does not trust/) });
  });
  it("outside a layer the overflow uid is no one derm trusts", () => {
    const r = locateDerm(deps(OVERFLOW, IDENTITY, () => false));
    expect(r).toEqual({ problem: expect.stringMatching(/owned by someone derm does not trust/) });
    expect(locateDerm(deps(0, IDENTITY, () => false))).toEqual({ path: "/usr/local/bin/derm" });
  });
  it("reads a map as derm-core's owner.rs does", () => {
    expect(seenUidIn(0, ACCOUNT, LAYER.map, OVERFLOW)).toBe(OVERFLOW);
    expect(seenUidIn(1000, ACCOUNT, LAYER.map, OVERFLOW)).toBe(OVERFLOW);
    expect(seenUidIn(ACCOUNT, ACCOUNT, LAYER.map, OVERFLOW)).toBe(ACCOUNT);
    // Second review F1: a container's ranged map is not derm's layer.
    expect(seenUidIn(0, 0, "0 100000 65536\n", OVERFLOW)).toBe(0);
    expect(seenUidIn(0, ACCOUNT, undefined, OVERFLOW)).toBe(0);
    expect(seenUidIn(0, ACCOUNT, IDENTITY.map, OVERFLOW)).toBe(0);
  });
  // Review F8: an overflow uid that cannot be read is 65534, as owner.rs
  // reads it, never 0 (root's).
  it("reads the overflow uid as derm-core does when its file cannot be read", () => {
    const read = (p: string) => (p === "/proc/self/uid_map" ? LAYER.map : undefined);
    expect(idsFrom(read, ACCOUNT)?.overflow).toBe(65534);
    expect(idsFrom((p) => (p === "/proc/sys/kernel/overflowuid" ? "65533\n" : undefined), ACCOUNT)?.overflow).toBe(65533);
    expect(idsFrom((p) => (p === "/proc/sys/kernel/overflowuid" ? "" : undefined), ACCOUNT)?.overflow).toBe(65534);
  });
});
