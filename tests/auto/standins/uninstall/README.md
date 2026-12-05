# The account uninstaller's output, recorded

`uninstall.sh --account box --yes` (packaging/linux/agent-user at lane
acct-A4's `bc5f0324537b55ae0d655828fa5c9a3472f3f599`), run as root in a
cloud container on 5 Dec 2026 by A1's suite round 2, through the
rewritten `tests/vm/steps/ba10.sh`. Verbatim; nothing edited.

The set-up before each run: the real `install.sh --account box --owner
a1pers` at the same commit (`derm-box` uid 996, `derm-agents` gid 995), and
two projects `/var/tmp/a1e2e/pa` and `pb` plus ba10's own
`/home/a1pers/a4proj`, registered in `a1pers`'s `~/.derm/projects.json`.
The grant on each is a stand-in for `derm project add` (no derm build in
the container), written by hand from acctA4_review2.md: `user:996:rwx`,
`default:user:996:rwx` and the person's `default:user:<uid>:rwx` on the
project, `user:996:--x` on the home. Only the uninstaller's output is real.

- `a4-bc5f032-group-kept.txt`: `pa` and `pb` are group `derm-agents`, 2770,
  as run-suite.sh's setup makes `/srv/agents/pa` and `pb`: step 6 keeps
  the group and names them.
- `a4-bc5f032-group-deleted.txt`: `pa` and `pb` are the person's group:
  step 6 runs `groupdel derm-agents`.
