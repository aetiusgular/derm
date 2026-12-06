# The research gate

No change before 2 to 3 sources that a separate agent opened and passed (`plans/autonomy_kit_plan.md` section 3, D1). **The hook is a reminder. `rgate.py commits` is the wall.** Nothing is on until "Switching it on" is done.

`plugin/` is the Claude Code plugin: a PreToolUse hook and the reviewer agent. `rgate.py` holds the commands.

## The worker

1. `rgate.py index --tool <tool>` first: what was already found, with its sources. Reuse a source only after opening it again at today's pin.
2. Put the task id, one line, in `research/.task` (not committed).
3. Write `research/<task>.json` (example: `research/autokit-P1.json`). A `ref` is an https URL or `owner/name@tag:file:line` on GitHub; a passage of 2 lines starts at that line. `rgate.py check <task>` runs the machine's half.
4. Hand the task id to the driver and wait.
5. Commit with the last line `Task: <id>`, and with `research/<task>.json` and `.approved` in the first commit.

**An exemption** is declared in `research/<task>.exempt.json`: `{"schema": 1, "task": "...", "class": "typo", "paths": ["src/x.rs"], "reason": "..."}`. Classes: `typo` (at most 2 changed lines a file), `formatting` (white space and commas only), `status-doc` (`.md` under `docs/` or `plans/parallel/`). At most 5 named files. Never a test, a rule, a plan, `CLAUDE.md`, `AGENTS.md`, `SKILL.md` or the gate. It holds from its declaration; the reviewer may refuse it at any time, through the driver: `rgate.py refuse-exemption`.

## The driver

Run `rgate.py` from your own clone, after a fetch, with `--repo <the worker's worktree>`: a worker can edit its copy.

1. Start the agent `research-gate:reviewer` with what `rgate.py prompt <task>` prints. If the plugin is not loaded, start an agent with Read, Grep and WebFetch only. Save its JSON outside the repository.
2. `rgate.py approve <task> --review <file> --transcript <its agent id>`. The script fetches every source again. Where it cannot, the reviewer's own fetch counts, marked `reviewer-fetched`. Exit 0: PASS. 1: FAIL, a round; send `missing` back. 3: WAIT, neither of them could fetch. Put each `DIGEST` line (a second WAIT) and `RESEARCH GAP` line (a third FAIL) in the digest.
3. Before any merge: `git fetch`, then `rgate.py commits origin/<integration branch>..<head>`. A FAIL stops the merge. Each commit listed as exempt goes to the reviewer.
4. At the end of every run: `rgate.py audit --transcripts ~/.claude/projects`.
5. After the merge: `rgate.py close <task>`, commit and push, or the old approval would open the next task.

## What it sees

- The hook: Edit, Write and NotebookEdit into an armed repository, and in Bash the plain text forms of git's writing commands, `patch`, redirections, `tee`, `sed -i`, `perl -i`, `cp`, `mv`, `rm`, `ln`, `install`, `touch` and `truncate`. A target the text does not give (`> "$LOG"`) counts as a write where the command runs, so give log files a literal path outside the repository.
- It misses what a script or program writes, a heredoc fed to a shell, backticks, `$(...)` in quotes, `find -delete`, `xargs rm`, `dd of=`, `curl -o`, `git merge`, and MCP tools.
- `commits` reads commits, so it does not care how a file was written. It misses a worker that forged its own approval; the audit looks for that one, where transcripts are on disk. Phase 3 stops it.
- An approval covers a task, not a diff. The code review carries that.

## Switching it on

One separate cloud environment. The Mac, the project's threads and every other session never see it. Do not add the plugin to the claude.ai account.

**Tony, once** (claude.ai/code, environment selector, Add environment, name `research-gate`). `<sha>` is the reviewed commit the driver gives you.

Setup script:

```bash
#!/bin/bash
git init -q /opt/rg && git -C /opt/rg fetch -q --depth 1 https://github.com/aetiusgular/derm <sha> && git -C /opt/rg checkout -q FETCH_HEAD || true
```

Environment variables:

```
CLAUDE_CODE_PLUGIN_DIRS=/opt/rg/scripts/auto/research-gate/plugin
RESEARCH_GATE=on
```

**Off switch:** delete the line `RESEARCH_GATE=on`, or start the session in another environment. A running session keeps the old value until it restarts.

**Then the driver**, in sessions in that environment:

1. Prove it live, on a scratch branch that holds `research/.gate`: an Edit, a Write and a Bash `git commit` with no approval, in the main session, in a subagent and in a scheduled run. Each must be refused and the file unchanged. Then rename `/opt/rg` and see that calls go through. If any of this fails, stop here.
2. Tony adds `RESEARCH_GATE_MODE=log`. `rgate.py arm origin/<integration branch>`, commit and push its two files. Run 3 tasks; nothing is refused, and reasons go to `~/research-gate.log`. Copy it out before the session ends and count the false ones.
3. Tony deletes `RESEARCH_GATE_MODE=log`. The gate refuses.
