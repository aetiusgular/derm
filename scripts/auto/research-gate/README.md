# The research gate

No change before 2 to 3 sources that a separate agent opened and passed (`plans/autonomy_kit_plan.md` section 3, D1). Nothing here is on until the steps under "Switching it on" are done.

| File | What it is |
|---|---|
| `plugin/` | The Claude Code plugin: a PreToolUse hook on Edit, Write, NotebookEdit and Bash |
| `rgate.py` | The driver's and the worker's commands |
| `reviewer.md` | The reviewer's prompt |

## The worker

1. `rgate.py index --tool <tool>` first: what was already found, with its sources. Reuse a source only after opening it again at today's pin.
2. Put the task id, one line, in `research/.task` (not committed).
3. Write `research/<task>.json`. `research/autokit-P1.json` is an example. A `ref` is an https URL or `owner/name@tag:file:line` on GitHub; a passage of 2 lines starts at that line. `rgate.py check <task>` runs the machine's half.
4. Hand the task id to the driver and wait. Edits are refused until it passes.
5. Commit with the last line `Task: <id>`, and with `research/<task>.json` and `.approved` in the first commit.

**An exemption** is declared in `research/<task>.exempt.json`: `{"schema": 1, "task": "...", "class": "typo", "paths": ["docs/x.md"], "reason": "..."}`. Classes: `typo` (at most 2 changed lines a file), `formatting` (white space and commas only), `status-doc` (`.md`). At most 5 named files; never a test, `.claude` or this gate. It holds from its declaration. The reviewer may refuse it, at any time, through the driver: `rgate.py refuse-exemption <task> --transcript <id> --reason "..."`. A status doc outside the repository needs none.

## The driver

Run `rgate.py` from a checkout of the integration branch, with `--repo <the worker's worktree>`: a worker can edit the copy in its own.

1. Start the reviewer with `reviewer.md`. Save its JSON to a file outside the repository.
2. `rgate.py approve <task> --review <file> --transcript <the reviewer's agent id>`. It fetches every source again itself. Exit 0: PASS, `research/<task>.approved` written. 1: FAIL, a round; send `missing` back to the worker. 3: WAIT, a source could not be fetched from here: neither a pass nor a round. After 3 failed rounds it prints a `RESEARCH GAP` line for the digest.
3. Before any merge: `rgate.py commits <base>..<head>`. A FAIL stops the merge. Each commit listed as exempt goes to the reviewer.
4. At the end of every run, while the transcripts still exist: `rgate.py audit --transcripts ~/.claude/projects`.
5. After the merge: `rgate.py close <task>`, or the old approval would open the next task.

## What it catches

- The hook: every Edit, Write and NotebookEdit into an armed repository. In Bash, the plain text forms only: `git commit`, `apply`, `am`, `cherry-pick`, `revert`, `rm`, `mv`, `restore`; `patch`; redirections; `tee`, `sed -i`, `perl -i`, `cp`, `mv`, `rm`, `ln`, `install`, `touch`, `truncate`.
- The hook misses: what a script or program writes (`python3 -c`, `./x.sh`, a build), a heredoc fed to a shell, `$(...)` in quotes, `find -delete`, `git merge`, `git checkout`, and MCP tools.
- `rgate.py commits` reads commits, not commands, so it does not care how a file was written. It misses a worker that wrote its own approval. The audit finds that one afterwards, as long as the transcripts exist.
- Neither knows whether `.task` names the task really being worked on. The reviewer of the code does.
- A subagent's plain call of `rgate.py approve` is refused (the hook's `agent_id`). That stops a slip, not a determined worker. Phase 3 does.

## Switching it on

1. **Tony:** make the zip (`git archive --format=zip -o /tmp/research-gate.zip HEAD:scripts/auto/research-gate/plugin`) and add it at claude.ai/customize/plugins, Add, Upload plugin. It then loads in every new session of the account, and acts only in a repository with the marker. A machine without `/usr/bin/python3` would have its Edit and Bash calls refused. Undo: turn the plugin off there.
2. **Tony:** allow the hosts that research needs in the cloud environment (Network access): `code.claude.com` first. Until then sources there are "not checked".
3. **The driver:** commit the marker, `echo on > research/.gate`, on the integration branch. Branches without it are not gated.
4. **The driver:** prove it in a new session before relying on it: ask for an Edit with no `research/.task`, in the main session and in a subagent. Both must be refused.
5. Optional, per clone: a `.git/hooks/commit-msg` holding `#!/bin/sh` and `exec python3 scripts/auto/research-gate/rgate.py commit-msg "$1"`.
