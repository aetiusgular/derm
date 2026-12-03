"""Jev through OpenRouter's Decisions API (note CI F16, F17): POST
/api/alpha/decisions with a bearer key; a yes/no question is type `noul`, its
answer `{"type":"noul","noul":P(true),"confidence":...}`. A refusal, a missing
key, an unexpected type or any failed call is "not answered", never a yes or
a no (OpenRouter's own advice)."""

import json
import urllib.error
import urllib.request

from .common import load_cfg, read_secret  # noqa: F401


class JevError(Exception):
    pass


def ask(cfg, body, timeout=20):
    key = read_secret(cfg, "openrouter-key")
    req = urllib.request.Request(cfg["openrouter_url"], data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            out = json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise JevError("http %d" % e.code) from None
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise JevError("unreachable: %s" % getattr(e, "reason", e)) from None
    if not isinstance(out, dict) or not isinstance(out.get("answers"), dict):
        raise JevError("no answers")
    return out


def noul(out, name):
    """P(true) for a `noul` question, or None when it was not answered."""
    a = out.get("answers", {}).get(name)
    if not isinstance(a, dict) or a.get("type") != "noul":
        return None
    p = a.get("noul")
    if not isinstance(p, (int, float)) or not 0.0 <= p <= 1.0:
        return None
    return float(p)
