# Install on macOS

The release has `derm-<version>-macos.zip`, which unpacks to one folder, `derm-<version>-macos/` (since 0.1.2; 0.1.0's zip had no top folder): `derm` and `derm-daemon` as universal binaries (Apple silicon and Intel), each signed with a Developer ID and the hardened runtime, and the zip notarized by Apple; beside them the launchd agent `io.github.aetiusgular.derm.daemon.plist`, `LICENSE`, `NOTICE` and `README.md`.

With Homebrew, from the tap `aetiusgular/homebrew-tap`: `brew install aetiusgular/tap/derm`. Homebrew marks only casks as downloaded from the internet, not formulae, so Gatekeeper does not check these binaries when they come through brew; `brew services start derm` runs the daemon (not started by the install). On a Mac the formula also installs a Linux build of derm for your machine's architecture (`libexec/kit/derm-linux-aarch64` on Apple silicon): under `derm run --boundary sbx` the kit carries it into the sandbox's Linux VM as the agent's gate, and it never runs on the Mac itself. With the zip there is none; put one at `~/.derm/kit/derm-linux-aarch64` (the `derm` in the release's `aarch64-unknown-linux-musl` tarball), or the chat runs under sbx without derm's gate in the VM and the start line says so. Homebrew needs the Command Line Tools for it (`xcode-select --install`), even with Xcode installed: a formula without a prebuilt bottle runs Homebrew's build checks, and on macOS 26 those require them.

On macOS 27 those checks need current developer tools: Xcode 27 or later (or no Xcode), and the current Command Line Tools from Software Update. Without them Homebrew refuses derm's formula before installing anything ("Your Xcode ... is too outdated", "Your Command Line Tools are too outdated").

Homebrew 6 and later trust a third-party tap only when you say so ([Tap trust](https://docs.brew.sh/Tap-Trust)). The install line above names the formula in full, which trusts that formula alone. To update:

```sh
brew update && brew upgrade aetiusgular/tap/derm
brew list --versions derm
```

`brew list --versions derm` names the version Homebrew installed; plain `derm --version` may answer from another derm earlier on your `PATH`. `brew upgrade` can stay on your old derm without an error. If `brew list --versions derm` still shows the old version, run a full update check and upgrade again: `brew update --force && brew upgrade aetiusgular/tap/derm`. If Homebrew refuses derm's formula as untrusted, trust it and try again: `brew trust --formula aetiusgular/tap/derm` (or the whole tap, `brew trust aetiusgular/tap`).

## Download and check

```sh
shasum -a 256 -c --ignore-missing SHA256SUMS
unzip derm-<version>-macos.zip
cd derm-<version>-macos
install -m 0755 derm derm-daemon ~/.local/bin/
derm --version    # derm <version>
```

A notarization ticket cannot be stapled to a bare binary ("it's not currently possible to staple tickets to them", Apple, Customizing the notarization workflow), so the first time a binary from the zip runs, Gatekeeper looks its ticket up online. That first run needs a network connection; later runs do not.

`derm-audit-feed`, the Linux auditd feed, is not in the macOS zip.

## The daemon as a launchd agent

```sh
sed -e "s|__DERM_DAEMON__|$HOME/.local/bin/derm-daemon|" -e "s|__HOME__|$HOME|" \
  io.github.aetiusgular.derm.daemon.plist > ~/Library/LaunchAgents/io.github.aetiusgular.derm.daemon.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/io.github.aetiusgular.derm.daemon.plist
derm status
```

Run the lines from the unpacked folder, where the plist is. The first start of a binary from the zip can take several seconds (16 s once in the release check, while launchd already said running): poll `derm status` rather than sleeping a fixed time.

The plist is `crates/derm-daemon/units/io.github.aetiusgular.derm.daemon.plist` in the repository. To stop it: `launchctl bootout gui/$(id -u)/io.github.aetiusgular.derm.daemon`.

## Then

`derm setup` finds your agents and asks, one question each, for a policy, the tap, content capture, computer use, the pre-install check, each agent's gate and a shim that runs it through `derm run` ([derm setup](setup.md)). `derm setup sandbox` says whether sbx and srt can run each agent here.

## Where derm keeps things

| What | Where |
|---|---|
| Your policy | `~/.derm/policy.json` (`~/.derm/gate.json` names another) |
| The daemon's socket, token, OTLP port and activity log | `~/Library/Application Support/derm/` (0700; the files 0600) |
| The daemon's own log, under launchd | `~/Library/Logs/derm-daemon.log` |

## Not in this release

Agent accounts. macOS agent accounts are not ready (goal G2); Linux is. `derm run --account`, an `agents.default` in `~/.derm/settings.json` with `--boundary none`, `derm agents add` and `login`, and `packaging/macos/agent-user/install.sh` refuse and change nothing, and derm does not run such a chat as you instead. An account made by an earlier build is removed with `sudo /usr/local/lib/derm/agent-user/uninstall.sh --account <slug>`. That is the earlier build's own script, which may stop without naming the command that finishes it: run it again once what it did name is mended. Where that script is gone and something is left, the one in this release's source (`packaging/macos/agent-user/uninstall.sh`, run as root) changes nothing and names each thing, with the command that removes it where it is surely derm's. `derm agents macos-ready` prints the readiness table of the derm you run: a line per G2b stage (Claude Code 1, Codex 2, Pi 3), on or off and why; each stage lifts on its own yes, and this derm lifts none.

The activity collector (an Endpoint Security daemon that runs as root) and the computer-use helper app are built from `macos/` but not shipped: the helper waits for the open approver finding S2, the collector for a test of its signed bundle. `derm cu status` prints `helper: missing` until a helper is installed.

## From a clone

```sh
cargo build --release -p derm-cli -p derm-daemon
```

Rust 1.97.0 (`rust-toolchain.toml`) and the Xcode command line tools.
