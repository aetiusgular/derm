"""Harbor agent: Harbor's own Pi agent, started through `derm run pi`.

This is derm's Terminal-Bench adapter for new runs (Tony, 18 Dec 2026: "pi
should be used for derms terminal bench adapter not codex"). The Codex
adapter, `derm_codex.py`, stays as it is: run D's numbers and G6's P2
comparison were measured through it, through Codex's shell (`codex exec`).
Pi's `bash` tool sends different shell text, so a number from this adapter
is compared with a Pi `off` baseline only, never with a Codex arm. The Pi
`off` baselines are on the rig, not in this repository:
`~/telemetry-evals/tb/jobs/pi-qwen` (Qwen4, thinking low) and
`~/telemetry-evals/tb/jobs/pi-mistral` (Mistral 5 Nano, thinking high), the
six run D tasks through Harbor's plain Pi agent (`~/telemetry-evals/tb/tb_pi.sh`).
A gate arm is read against them, run on the same model, thinking level and
tasks.

Harbor 0.25.0 loads it by module path:

    harbor run --agent derm_pi:DermPi --ak derm_arm=gate \
        --ak derm_bundle=/abs/path/to/bundle --ak version=1.4.0 ...

Arms (`derm_arm`):
  off       Harbor's Pi agent, untouched (Pi 1.4.0 unless `version` says
            otherwise). The control.
  gate      `derm run pi --boundary none`: derm's gate (derm-pi), the
            daemon's record and derm-pi's OTLP records to the daemon. With no
            approver in the task's container, every ask is a deny.
  gate-asks the same with `--asks allow`: the task's container is the
            boundary, so an ask is allowed and recorded (E1-14).
There is no `standard` arm: derm has no Standard tier for Pi under
`--boundary none` (crates/derm-cli/src/run/standard/tests.rs:645-646).

Everything else is Harbor's Pi agent (agents/installed/pi.py): the install
(`npm install -g --ignore-scripts @earendil-works/pi-coding-agent@<version>`,
pi.py:236-245), the custom endpoint's `models.json` in
`PI_CODING_AGENT_DIR=/tmp/harbor-pi-agent` (pi.py:260-310, 456-469), the
session folder and the trajectory. This class pins Pi to 1.4.0 (derm-pi is
built and tested against it), adds derm and derm-pi to the task's container
after Pi is installed, and rewrites the one `pi --print --mode json` line
Harbor runs (pi.py:505-521) so it starts through `derm run pi`, with Harbor's
`PI_CODING_AGENT_DIR` kept. derm-pi is installed with `pi install` into that
same agent folder, so Pi loads it and `derm run` reads it as registered.

The bundle is built by `node tests/eval/lib/terminal-bench.mjs bundle
--pi-tag vX.Y.Z`: static derm binaries, derm-pi from a fresh clone of the
release at its tag, and the policy. Nothing is fetched from the network for
derm inside the container.
"""

from __future__ import annotations

import re
import shlex
from pathlib import Path
from typing import Any, ClassVar, override

from harbor.agents.installed.pi import Pi, PiOptions
from harbor.environments.base import BaseEnvironment

ARMS = ("off", "gate", "gate-asks")
PI_VERSION = "1.4.0"
REMOTE = "/installed-agent/derm"
# The exit code of a setup step that failed (tb-pi review F2). Harbor raises
# on any exec that ends non-zero (agents/installed/base.py:1033-1048), so the
# trial is an error, never a score under a derm arm with no gate loaded.
SETUP_FAILED = 97
# Harbor's line is `... && [PI_CODING_AGENT_DIR=<dir> ]pi --print --mode json ...`
# (pi.py:510). `pi` starts a word: `mypi --print` is not Pi.
PRINT_MARK = re.compile(r"(?<![^\s;&|(])pi --print ")
AGENT_DIR = re.compile(r"(?<![^\s;&|(])PI_CODING_AGENT_DIR=(\S+) $")


def wrap_pi_exec(command: str, arm: str, logs: str, tap: bool = False) -> str:
    """The `pi --print` line Harbor runs, started through `derm run pi`.

    Pure text, so it is tested without Harbor or Docker. `off` and any line
    that is not Harbor's run line come back unchanged.
    """
    if arm == "off":
        return command
    marks = list(PRINT_MARK.finditer(command))
    if not marks:
        return command
    if arm not in ARMS:
        raise ValueError(f"derm_arm must be one of {ARMS}, not {arm!r}")
    if len(marks) != 1:
        raise ValueError("expected exactly one `pi --print` in Harbor's command")
    m = marks[0]
    if not command[m.end() :].startswith("--mode json "):
        raise ValueError("expected `--mode json` after Harbor's `pi --print`")
    # Harbor's agent folder (its models.json) when it set one: derm-pi goes
    # into the same folder, and the variable stays in front of the run so
    # derm and Pi both read it.
    d = AGENT_DIR.search(command[: m.start()])
    agent_env = f"PI_CODING_AGENT_DIR={d.group(1)} " if d else ""
    run = ["derm", "run", "pi", "--boundary", "none", "--chat", '"$DERM_TB_CHAT"']
    if not tap:
        run.append("--no-tap")
    if arm == "gate-asks":
        # E1-14: the task's container is the boundary and no one can answer,
        # so an ask is allowed and recorded, not denied.
        run += ["--asks", "allow"]
    run += ["--", "--print "]
    wrapped = command[: m.start()] + " ".join(run) + command[m.end() :]
    q = shlex.quote
    b, lg = q(REMOTE), q(logs)
    fail = "derm_setup_failed"
    before = "\n".join(
        [
            "export PATH=/usr/local/bin:$PATH",
            "if [ -s ~/.nvm/nvm.sh ]; then . ~/.nvm/nvm.sh; fi",
            # Every setup step is fail-closed (tb-pi review F2): the reason
            # goes to derm-setup.log and stderr, and the trial ends before Pi
            # starts.
            f'{fail}() {{ printf "derm setup failed: %s\\n" "$1" | tee -a {lg}/derm-setup.log >&2; exit {SETUP_FAILED}; }}',
            f"mkdir -p {lg} ~/.derm && chmod 700 ~/.derm || {fail} 'mkdir'",
            f"install -m 0600 {b}/policy.json ~/.derm/policy.json || {fail} 'policy: no {REMOTE}/policy.json'",
            # derm-pi is the bundled derm's own release (tb-pi review F3):
            # `derm --version` is `derm <version>[ (<commit>)]`
            # (crates/derm-cli/src/main.rs:203-211, build.rs:37-42).
            f"derm --version >> {lg}/derm-setup.log 2>&1 || {fail} 'derm --version'",
            f"derm_pi_version=$(node -e 'process.stdout.write(String(require(process.argv[1]).version))' {b}/derm-pi/package.json) && [ -n \"$derm_pi_version\" ] || {fail} 'derm-pi version unreadable'",
            'derm_version=$(derm --version)',
            f'case "$derm_version" in "derm $derm_pi_version"|"derm $derm_pi_version "*) ;; *) {fail} "derm-pi $derm_pi_version is not the bundled derm ($derm_version)";; esac',
            # derm-pi as a local package: Pi 1.4.0 writes it to the agent
            # folder's settings.json and loads it from there without copying
            # (docs/packages.md; run with PI_CODING_AGENT_DIR, 18 Dec 2026).
            # `pi install` exits 1 on an error, and `pi list` prints each
            # package's resolved path (package-manager-cli.js, run 18 Dec 2026).
            f"{agent_env}pi install {b}/derm-pi >> {lg}/derm-setup.log 2>&1 || {fail} 'pi install {REMOTE}/derm-pi'",
            f"{agent_env}pi list 2>&1 | tee -a {lg}/derm-setup.log | grep -F {q(REMOTE + '/derm-pi')} >/dev/null || {fail} 'pi list does not name {REMOTE}/derm-pi'",
            f"if ! derm watch report >/dev/null 2>&1; then (derm-daemon --foreground >> {lg}/derm-daemon.log 2>&1 &); fi",
            "i=0; while [ $i -lt 40 ] && ! derm watch report >/dev/null 2>&1; do sleep 0.25; i=$((i+1)); done",
            f"derm watch report >/dev/null 2>&1 || {fail} 'derm-daemon did not start'",
            # derm 0.2.x asks before a chat uses a sign-in when no terminal is
            # attached; the task container has no approver, so the throwaway
            # container's mode is auto (crates/derm-cli/src/signin/mod.rs:8).
            f"derm signin mode pi auto >> {lg}/derm-setup.log 2>&1 || {fail} 'derm signin mode pi auto'",
            'export DERM_TB_CHAT="tb-$(date +%s)-$$"',
            f'printf "%s\\n" "$DERM_TB_CHAT" > {lg}/derm-chat.txt',
            # The record is written while the agent runs: Harbor ends an agent
            # that passes its time limit, and nothing after the run line runs.
            f'(derm watch tail --since 1d --chat "$DERM_TB_CHAT" --json > {lg}/derm-events.jsonl 2>/dev/null &)',
            f'(while :; do derm watch report --chat "$DERM_TB_CHAT" --json > {lg}/.derm-report.tmp 2>/dev/null && mv {lg}/.derm-report.tmp {lg}/derm-report.json; sleep 15; done &)',
        ]
    )
    after = "\n".join(
        [
            "derm_rc=$?",
            "sleep 3",  # derm-pi's emitter sends once a second (packages/derm-pi/README.md)
            f'derm watch report --chat "$DERM_TB_CHAT" --json > {lg}/.derm-report.tmp 2>> {lg}/derm-setup.log && mv {lg}/.derm-report.tmp {lg}/derm-report.json',
            "exit $derm_rc",
        ]
    )
    return f"{before}\n{wrapped}\n{after}"


class DermPiOptions(PiOptions):
    """Harbor checks an agent's kwargs against its options model
    (agents/installed/base.py:370). These three carry no CLI flag."""

    derm_arm: str = "gate"
    derm_bundle: str | None = None
    derm_tap: bool = False


class DermPi(Pi):
    """Harbor's Pi agent with derm in the path."""

    options_model: ClassVar[type[PiOptions] | None] = DermPiOptions

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        opts = self.options
        derm_arm = getattr(opts, "derm_arm", "gate")
        derm_bundle = getattr(opts, "derm_bundle", None)
        if derm_arm not in ARMS:
            raise ValueError(f"derm_arm must be one of {ARMS}, not {derm_arm!r}")
        # Pi 1.4.0 unless the caller names a version; derm-pi is built and
        # tested against 1.4.0, so the derm arms run on no other.
        if self._version is None:
            self._version = PI_VERSION
        elif self._version != PI_VERSION and derm_arm != "off":
            raise ValueError(f"the derm arms run Pi {PI_VERSION}, not {self._version}")
        self._derm_arm = derm_arm
        self._derm_tap = bool(getattr(opts, "derm_tap", False))
        self._derm_bundle = Path(derm_bundle) if derm_bundle else None
        if derm_arm != "off":
            if self._derm_bundle is None:
                raise ValueError("derm_bundle is required unless derm_arm=off")
            for part in ("bin/derm", "bin/derm-daemon", "derm-pi/package.json", "policy.json"):
                if not (self._derm_bundle / part).exists():
                    raise ValueError(
                        f"derm bundle has no {part}: {self._derm_bundle} "
                        "(build it with terminal-bench.mjs bundle --pi-tag vX.Y.Z)"
                    )

    @staticmethod
    @override
    def name() -> str:
        return "derm-pi"

    @override
    async def install(self, environment: BaseEnvironment) -> None:
        await super().install(environment)
        if self._derm_arm == "off":
            return
        assert self._derm_bundle is not None
        await environment.upload_dir(self._derm_bundle, REMOTE)
        await self.exec_as_root(
            environment,
            command=(
                f"install -m 0755 {REMOTE}/bin/derm /usr/local/bin/derm && "
                f"install -m 0755 {REMOTE}/bin/derm-daemon /usr/local/bin/derm-daemon && "
                f"chmod -R a+rX {REMOTE} && derm --version"
            ),
        )

    @override
    async def exec_as_agent(
        self,
        environment: BaseEnvironment,
        command: str,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        timeout_sec: int | None = None,
    ) -> Any:
        command = wrap_pi_exec(
            command,
            self._derm_arm,
            self.environment_logs_dir.as_posix(),
            self._derm_tap,
        )
        return await super().exec_as_agent(
            environment, command, env=env, cwd=cwd, timeout_sec=timeout_sec
        )
