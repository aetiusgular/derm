# Permissions

derm groups what it checks into eight permissions, the way macOS groups app access into Files and Folders, Full Disk Access, Screen Recording and the rest. This page says what each one does today, with and without a sandbox, and where the code is.

Two setups decide how strong each permission is:

- **Gate only** (`derm init`, the light tier). derm checks each tool call before it runs. It does not stop a program the agent starts from doing something the call did not show: a script the agent wrote can still read a file the gate would ask about.
- **Gate and sandbox** (`derm setup`, then `derm run <agent> --boundary srt`). The operating system also refuses what the sandbox does not allow, whatever program asks. This is the setup that works like macOS.

"Ask" means derm's approver shows you the question (`derm watch approve` or the Orca panel). With no answer there an ask is a deny, in every agent and on an agent account too ([what an ask becomes](install/agents.md#what-an-ask-becomes)).

## The eight permissions today

| Permission | Gate only | Gate and srt |
|---|---|---|
| **Project folder** | Reads, edits and shell commands run. Pushes, deploys, cloud commands, installs and `git reset --hard` ask | Writes are held to the project, srt's temp folder and the agent's own folders |
| **Other folders** (your home, Desktop, Documents) | File reads run; a shell command that names `~` asks | Reads run except the hidden folders below; writes outside the project are refused |
| **Secrets** (`~/.ssh`, `~/.aws`, `.env`, sign-in files) | Any call that names one asks | The call still asks. The folders and files on srt's list (`~/.ssh`, `~/.aws` and the rest, and other agents' sign-in files) are unreadable to every program. srt's list does not cover every secret the gate names, or the running agent's own sign-in ([Secrets under srt](#secrets-under-srt)) |
| **Files that run later** (git hooks, CI workflows, shell start-up files, agent skills) | Any call that names one asks | `.git/hooks`, `.git/config` and shell start-up files are read-only, and the call still asks |
| **Network** | Not checked, except a cloud metadata address, which asks | Only the model's host (through derm's tap), derm's own ports and hosts you add with `--allow-host`; everything else is refused |
| **Running downloaded code** (`curl ... \| sh`, new packages) | A shell that reads its program from a pipe asks; a new package asks | The same, and the download needs a host the sandbox allows |
| **Computer use** (screen and input) | Off | Off. Not shipped on macOS yet (open item S2) |
| **derm itself** (its policy, its folder, `derm setup`) | A call that names derm's files asks; `derm setup`, `derm init`, `derm secret add`, `derm watch --approve` and `derm connect --write` are denied | Also: `~/.derm` is unreadable and the policy is read-only |

Destructive commands (`rm -rf ~`, `dd` to a disk, `kill -9 -1`) ask in every setup.

### Secrets under srt

srt's list is shorter than the gate's. derm gives srt these to hide from every program in the sandbox (`denyRead` in `crates/derm-cli/src/run/plan.rs`): `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.config/gh`, `~/.kube`, `~/.password-store`, `~/.local/share/keyrings`, `~/.docker/config.json`, `~/.netrc`, `~/.git-credentials`, `~/.derm` and derm's other folders, the other agents' sign-in files and the files your derm secrets are read from. The gate's list (`SECRET_PATHS`) is longer: `.env` files, `~/.config/gcloud`, `~/.azure`, `~/Library/Keychains` and others are on it and not on srt's. A call that names one of those asks. Whether a program the agent starts can read them under srt is marked below.

The running agent's own sign-in is not hidden from its sandbox either: the agent has to read it. On macOS, Claude Code keeps its sign-in in your login keychain. A tool command under srt can read it with `security find-generic-password`, the command Claude Code itself uses, and derm's gate has no rule for that command.

How sure each part is:

- **Run:** under srt 0.0.82 with no keychain entry in its settings, a command in the sandbox read a test item from the login keychain with `security find-generic-password`, and read the keychain file, on macOS 26.7.3 and 27.0.1. The item was a dummy on a GitHub runner, not a real sign-in.
- **Read, not run:** that the same holds under derm's own `derm run --boundary srt`. The settings derm writes for srt have no keychain entry, and nothing in them can close the route to the keychain service that srt's own profile opens.
- **Read, not run:** that Claude Code's real keychain item behaves like the test item. Both are made by `/usr/bin/security` with no access list of their own.
- **Read, not run:** that a program the agent starts can read `.env` files, `~/.config/gcloud`, `~/.azure` and the other paths off srt's list. They are not in the list derm writes for srt (`denyRead` in `plan.rs`), so derm asks srt to hide none of them. srt's own code was not read for a read deny of its own, and no read of these paths under srt was run.

"Run" means the thing was done and the result seen. "Read, not run" means it follows from reading derm's, srt's and Claude Code's code, and nobody has run it.

This is the limit [Known security limits](security-limits.md) gives as SR-5: a program running as you can reach your sign-ins without derm. srt does not change that for the running agent's own sign-in.

## Where the code is

| Permission | Gate | Sandbox (srt) |
|---|---|---|
| Project folder | the default preset, `crates/derm-cli/src/setup/presets/workspace-write.json` | write roots, `crates/derm-cli/src/run/plan.rs` |
| Other folders | the preset's `read` rule; shell text step 7b in `crates/derm-core/src/policy.rs` (`allow_steps`) | `denyRead` and `allowWrite`, `run/plan.rs` |
| Secrets | `SECRET_PATHS`, step 7d, `crates/derm-core/src/policy.rs`; an agent account's sign-in store, by the path a file tool names, the other spellings it opens when that path is missing, and where its links lead (also in `derm acp`), `crates/derm-cli/src/gate/account_store.rs` | `denyRead`, `run/plan.rs` |
| Files that run later | `RUNS_LATER_PATHS` and `CONTROL_PATHS`, steps 7a and 7d; an agent account's Pi chat folders, `gate/account_store.rs` | srt's own read-only list |
| Network | `METADATA_ADDRESSES`, step 7d | `network.allowedDomains`, `run/plan.rs` |
| Running downloaded code | `command::stdin_program` (step 7d); package installs, `crates/derm-core/src/installs/` | the same allow list |
| Computer use | `{"version": 1, "computerUse": {"on": true}}` in `~/.derm/settings.json` (a file you have needs `"version": 1` too), off by default (`crates/derm-cli/src/setup/mod.rs`) | `derm cu` ([docs](verbs/cu.md)) |
| derm itself | `CONTROL_PATHS`, step 7a; the preset's `derm` command rules | `~/.derm` in `denyRead` |

The matcher's steps are in [`contracts/policy.md`](../contracts/policy.md), section 4.

## The name in each answer

An ask or a deny that one of the eight covers starts with its name, so the agent's prompt reads `derm: secrets, input names a secret path (.aws/)` or `derm: derm itself, rule bash derm setup deny`. The name is one of eight fixed words; nothing from the call's input goes into it. An answer no permission covers has no name: a rule you wrote yourself, no rule at all, a changed tool description, shell text the matcher cannot read (except `~`, which is other folders), and destructive commands. One table in `crates/derm-core/src/policy.rs` (`permission_of`) decides which step gets which name.

| Name | Asks and denies that carry it |
|---|---|
| project folder | a `git push` after the chat was tainted |
| other folders | a shell command that names `~` |
| secrets | a secret path; a secret-like value in a command or a write; a file tool's path in an agent account's sign-in store, or a search from a folder above one |
| files that run later | a harness's or git's own hook and settings files; git config that names a program; a file that runs later; a protected write after taint; a file tool's path in an agent account's Pi chat folders |
| network | `ANTHROPIC_BASE_URL` or `CHATGPT_BASE_URL`; a cloud metadata address; a new host after taint |
| running downloaded code | a program read from a pipe; a package install |
| computer use | none yet: it is off unless you turn it on |
| derm itself | derm's own files and program; the preset's `derm` command rules; a command that stops derm's daemon |

In an agent account's chat, where derm's OpenClaw plugin is loaded, the gate refuses OpenClaw's tools that change files (`write`, `edit`, `apply_patch`, `file_write` and `nodes`), whatever the policy says. `derm run` does not load the plugin in an account chat, so it refuses OpenClaw there, as it does every agent derm has no gate for on an account; `--ungated` starts one such chat with no derm gate. Use Claude Code, Codex or Pi on an account.

## Step P's records (agent accounts, Linux)

Not permissions, and they allow or deny nothing: three flags the daemon writes for a chat on an agent account when the account's own audit rules are loaded (`docs/install/linux.md`, "An agent account's rules"): `project.control`, `signin.read` and `net.unix` (`contracts/events.md` 7.2). derm's own project tools are policy names like any MCP tool: `derm_project/derm_message` and `derm_project/derm_terminal_read`; the setup presets allow both (workspace-write), allow the read and ask for the message (read-only), or ask for both (strict), and the daemon asks the person across projects whatever the policy says.

## Planned

Not built yet:

- **`derm permissions`**: one list of what each agent and project may do, with when each grant was last used, like the Privacy page in System Settings. `derm permissions revoke` takes one back.
- **`derm allow <permission>`**: grants for this chat, this project or always. Secrets, computer use and derm itself can be granted only from your own terminal, with your login password, never from a prompt inside a chat. That is what stops an agent from approving itself.
- **Grants that expire** when they go unused.
- **One question for each new folder and each new host**, in place of today's flat allow or refuse.
- **`derm init` turning on the sandbox** where the machine supports it, and saying in one line where it does not.
