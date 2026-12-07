// Where a path leads. Canonical copy: packages/derm-claude-plugin/src/core/;
// derm-pi carries the same bytes in src/.

import { realpathSync } from "node:fs";
import path from "node:path";

/** The real path of `p`, following links on every part that exists; a missing tail is appended as written. */
function realish(p: string): string {
  const abs = path.resolve(p);
  let head = abs;
  const tail: string[] = [];
  for (;;) {
    try {
      return path.join(realpathSync(head), ...tail.reverse());
    } catch {
      const parent = path.dirname(head);
      if (parent === head) return abs;
      tail.push(path.basename(head));
      head = parent;
    }
  }
}

/** True when `file` is `folder` or lies under it, after links are followed. */
export function insideFolder(file: string, folder: string): boolean {
  const rel = path.relative(realish(folder), realish(file));
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}
