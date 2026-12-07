# The research gate

No change before 2 to 3 sources that a separate agent opened and passed (`plans/autonomy_kit_plan.md` section 3, D1). **The hook is a reminder. `rgate.py commits` is the wall.** Nothing is on until "Switching it on" is done.

`plugin/` is the Claude Code plugin: a PreToolUse hook and the reviewer agent. `rgate.py` holds the commands.

## The worker

1. `rgate.py index --tool <tool>` first: what was already found, with its sources. Reuse a source only after opening it again at today's pin.
2. Put the task id, one line, in `research/.task` (not committed).
3. Write `research/<task>.json` (example: `research/autokit-P1.json`). A `ref` is an https URL or `owner/name@tag:file:line` on GitHub; a passage of 2 lines starts at that line. `rgate.py check <task>` runs the machine's half.
4. Hand the task id to the driver and wait. Do not commit the record or write an approval: the driver commits both to the integration branch.
5. When the driver says it is approved: `git fetch --no-tags origin` and merge `refs/remotes/origin/<integration branch>` (or start the branch from it) before the first change. Commit with the last line `Task: <id>`. `commits` takes an approval only if the integration branch holds the same bytes, so one written on the branch fails.

**An exemption** is declared in `research/<task>.exempt.json`: `{"schema": 1, "task": "...", "class": "typo", "paths": ["src/x.rs"], "reason": "..."}`. Classes: `typo` (at most 2 changed lines a file), `formatting` (white space and commas only), `status-doc` (`.md` under `docs/` or `plans/parallel/`). At most 5 named files. Never a test, a rule, a plan, `CLAUDE.md`, `AGENTS.md`, `SKILL.md` or the gate. It holds from its declaration; the reviewer may refuse it at any time, through the driver: `rgate.py refuse-exemption` in the driver's clone of the integration branch, committed and pushed there like an approval. `commits` looks for the refusal in BASE as well as on the branch.

## The driver

Run `rgate.py` in your own clone of the integration branch (`git clone --no-tags <url>`; a plain clone brings in tags a worker pushed), after `git fetch --no-tags origin`, and name refs by their full names (`refs/remotes/origin/<branch>`): a worker can edit its copy, and only you push the integration branch. The record and its approval go on the integration branch before the work starts; that is what makes an approval a worker wrote itself fail.

1. Copy the worker's record into your clone: `cp <the worker's worktree>/research/<task>.json research/`, or `git show refs/remotes/origin/<its branch>:research/<task>.json > research/<task>.json`.
2. Start the agent `research-gate:reviewer` with what `rgate.py prompt <task>` prints. If the plugin is not loaded, start an agent with Read, Grep and WebFetch only. Save its JSON outside the repository.
3. `rgate.py approve <task> --review <file> --transcript <its agent id>`. The script fetches every source again. Where it cannot, the reviewer's own fetch counts, marked `reviewer-fetched`. Exit 0: PASS. 1: FAIL, a round; send `missing` back. 3: WAIT, neither of them could fetch. Put each `DIGEST` line (a second WAIT) and `RESEARCH GAP` line (a third FAIL) in the digest.
4. On a PASS, commit the record and the approval to the integration branch and push, then tell the worker to merge it:

   ```bash
   S=scripts/auto/research-gate/rgate.py T=<task> I=<integration branch>
   git fetch -q --no-tags origin && git checkout -q -B "$I" "refs/remotes/origin/$I"
   cp "<the worker's worktree>/research/$T.json" research/
   python3 "$S" prompt "$T"   # to the reviewer (step 2); save its JSON as ../review-$T.json
   python3 "$S" approve "$T" --review "../review-$T.json" --transcript "<its agent id>"
   git add research/ && git commit -qm "research: approve $T" && git push origin "$I"
   ```

   Commit FAIL and WAIT rounds the same way, so the round count lives where the worker cannot reset it.
5. Before any merge: `git fetch --no-tags origin`, then `rgate.py commits refs/remotes/origin/<integration branch>..refs/remotes/origin/<work branch>`. Exit 0: every commit passes. 1: a FAIL, which stops the merge. 2: refused, nothing judged. 5: the range holds no commits, so nothing was judged; check the names. BASE must be the branch `arm` wrote into `research/.gate` (any other is refused, exit 2), and every fetched branch that holds a marker must name the same branch: a marker that names another branch, or names none, makes every `commits` refuse until that branch is deleted on the remote and you `git fetch --prune --no-tags origin`. A BASE with no marker is refused while any fetched branch holds one. BASE must be the integration branch's full remote-tracking name: a short name (`origin/<branch>`), a sha, `~1` or a symbolic ref is refused (exit 2), and so is a name that another ref also answers to. git takes a tag `origin/<branch>` before the remote-tracking branch of that name, and a worker can push such a tag; a plain `git fetch` brings it in. Merge the same full name that `commits` checked. An approval that is not byte for byte the one on the integration branch fails. Each commit listed as exempt goes to the reviewer.
6. At the end of every run: `rgate.py audit --transcripts ~/.claude/projects`. Exit 4, "cannot check here", means the folder exists but holds no agent transcript at all; it is not a fault, and the check in step 5 still holds. A path that does not exist, or is a file, is exit 2: fix the path.
7. After the merge: `rgate.py close <task>`, commit and push, or the old approval would open the next task.

## What it sees

- The hook: Edit, Write and NotebookEdit into an armed repository, and in Bash the plain text forms of git's writing commands, `patch`, redirections, `tee`, `sed -i`, `perl -i`, `cp`, `mv`, `rm`, `ln`, `install`, `touch` and `truncate`. A target the text does not give (`> "$LOG"`) counts as a write where the command runs, so give log files a literal path outside the repository.
- It misses what a script or program writes, a heredoc fed to a shell, backticks, `$(...)` in quotes, `find -delete`, `xargs rm`, `dd of=`, `curl -o`, `git checkout .`, `git checkout <path>`, `git checkout -m <path>`, `git checkout --conflict=merge <path>` (one plain word after `checkout` can be a branch or a path, so these are not refused), `git merge`, and MCP tools.
- `commits` reads commits, so it does not care how a file was written. An approval counts only if the integration branch (BASE) holds the same bytes, and only the driver pushes that branch, so a worker that forges its own approval fails there. BASE is taken only by its full remote-tracking name, so a tag or branch the worker pushes cannot stand in for it, and only by the name `arm` recorded in the marker, so a worker's branch typed as BASE is refused. `commits` lets commits through as "not judged: BASE has no gate" only while no fetched branch, under any name, holds a marker. A marker written before fix round 4 (`on` alone) still arms the hook, but `commits` refuses it as BASE until it reads `on refs/remotes/<remote>/<branch>`, and on any other fetched branch it counts as a marker that disagrees. The check rests on the driver's clone holding the real integration branch: a worker branch whose marker names itself is caught because the integration branch's marker disagrees. Still soft: a worker that pushes the integration branch itself, against its rules. Phase 3 (agent accounts that cannot) closes it. The audit also reads the reviewer's transcript where transcripts are on disk.
- An approval covers a task, not a diff. The code review carries that.

## Switching it on

One separate cloud environment. The Mac, the project's threads and every other session never see it. Do not add the plugin to the claude.ai account.

**Tony, once** (claude.ai/code, environment selector, Add environment, name `research-gate`). `<sha>` is the reviewed commit the driver gives you.

Setup script:

```bash
#!/bin/bash
git init -q /opt/rg && git -C /opt/rg fetch -q --depth 1 https://github.com/aetiusgular/derm <sha> && git -C /opt/rg checkout -q FETCH_HEAD || echo "research gate: not installed"
```

Environment variables:

```
CLAUDE_CODE_PLUGIN_DIRS=/opt/rg/scripts/auto/research-gate/plugin
RESEARCH_GATE=on
```

Then set the selector back to your usual environment. Pick `research-gate` only for the trial. Do not choose it in the project's settings or with `/remote-env`.

**Off switch:** delete the line `RESEARCH_GATE=on`, or start the session in another environment. A running session keeps the old value until its VM is next restored or rebuilt, which you cannot force; start a new session to be sure.

**Then the driver**, in sessions in that environment:

1. Prove it live. First `ls /opt/rg/scripts/auto/research-gate/plugin`: no folder means the setup script failed, and nothing below is tested; stop. Then, on a scratch branch that holds `research/.gate`: an Edit, a Write and a Bash `git commit` with no approval, in the main session, in a subagent and in a scheduled run. Each must be refused and the file unchanged. Then rename `/opt/rg` and see that calls go through. If any of this fails, stop here.
2. Tony adds `RESEARCH_GATE_MODE=log`. `rgate.py arm refs/remotes/origin/<integration branch>` (the full name only, and only `main` or `integration/<name>`, the names the hook counts as armed; it is written into `research/.gate`), commit and push its two files. Run 3 tasks; nothing is refused, and reasons go to `~/research-gate.log`. Copy it out before the session ends and count the false ones.
3. Tony deletes `RESEARCH_GATE_MODE=log`. The gate refuses.
