# derm setup's policy presets (wave 5, lane W)

Open, workspace-write, read-only and strict; the last three each with default rules for the CLIs
agents use most (`plans/toolkit_universal_plan.md` lane W). Each rule set names
the CLI version it was read at.

`open.json` is the default: `derm init` and `derm setup` write it when you have
no policy, with `~/.derm/mode.json` beside it, which turns the open mode on.
Writing another preset removes that file first. derm's sbx kit copies
`workspace-write.json` into its VM. What `workspace-write` means for each of
derm's eight permissions is in `docs/permissions.md`.
