"""Entry points for the auto-* commands (scripts/auto/bin)."""

import json
import sys
from pathlib import Path

from .common import load_cfg, now


def _scrub(argv):
    from . import scrub
    from .common import known_secrets
    if len(argv) != 1 or not Path(argv[0]).is_dir():
        print("usage: auto-scrub <folder>", file=sys.stderr)
        return 2
    print(json.dumps(scrub.scrub_tree(argv[0], known_secrets(load_cfg()))))
    return 0


def _triage(argv):
    from . import triage
    if len(argv) < 2:
        print("usage: auto-triage <step> <log file> [attempt]", file=sys.stderr)
        return 2
    text = Path(argv[1]).read_text(errors="replace")
    attempt = int(argv[2]) if len(argv) > 2 else 1
    print(json.dumps(triage.triage_step(load_cfg(), step=argv[0], text=text, screen="", attempt=attempt,
                                        harnesses=[]), indent=1))
    return 0


def _budget(argv):
    from .budget import Budget
    print(json.dumps(Budget(load_cfg()).summary(), indent=1))
    return 0


def _flake(argv):
    from . import flake
    print(json.dumps(flake.scan(load_cfg()["results"]), indent=1))
    return 0


def _traces(argv):
    cfg = load_cfg()
    d = Path(cfg["root"]) / "traces"
    for p in sorted(d.rglob("*.jsonl")) if d.exists() else []:
        print(p)
    return 0


def _alert(argv):
    from . import alert
    if len(argv) != 2:
        print('usage: auto-alert <key> "<one line>"', file=sys.stderr)
        return 2
    print("sent" if alert.send(argv[0], argv[1]) else "not sent (rate limit, no topic or unreachable)")
    return 0


def _limits(argv):
    from . import limits
    cfg = load_cfg()
    if argv[:1] == ["detect"] and len(argv) == 3:
        hit = limits.detect(argv[1], Path(argv[2]).read_text(errors="replace"), now())
        print(json.dumps(None if not hit else {"kind": hit.kind, "reset": hit.reset and hit.reset.isoformat()}))
        return 0
    store = limits.Store(Path(cfg["root"]) / "limits.json")
    print(json.dumps({k: store.get(k) for k in store.kinds()}, indent=1))
    return 0


def main(name, argv):
    from . import health, labels, mac, pause, recover, state, tony, watch, worker
    table = {
        "auto-watch": watch.main, "auto-worker": worker.main, "auto-mac": mac.main, "auto-state": state.main,
        "auto-scrub": _scrub, "auto-triage": _triage, "auto-labels": labels.main, "auto-health": health.main,
        "auto-budget": _budget, "auto-flake": _flake, "auto-traces": _traces, "auto-alert": _alert,
        "auto-limits": _limits, "auto-recover": recover.main, "auto-tony": tony.main,
        "auto-pause": lambda a: pause.main(a), "auto-resume": lambda a: pause.main(a, resume_cmd=True),
    }
    return table[name](argv) or 0
