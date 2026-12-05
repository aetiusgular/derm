"""Tony, 5 Dec 2026 (4 Dec 23:14 and 23:18): Qwen4-35B-A3B, Unsloth's UD-IQ4_XS,
is the main local model in place of Qwen 3.8 27B. llama-swap's entry on the rig is
`qwen4-35b` (~/oss/rig/llama-swap.yaml, written 5 Dec 10:35).

The VM's Qwen steps took the first model whose id holds "qwen" in llama-swap's
/v1/models, which lists ids sorted (V on the rig, 5 Dec 10:20: ['qwen-flashnext',
'qwen27b-q4', 'qwen27b-q4-ggml']), so they asked for Flash-Next, the model plan
3.4 and R48 say derm's turns must never make llama-swap load. The model is now
named, in lib.sh and in the config's default, and a step whose model llama-swap
does not list fails instead of taking another."""

import subprocess
import unittest

from helpers import REPO
from autolib import common

LIB = REPO / "tests" / "vm" / "lib.sh"
SORTED = '{"data":[{"id":"qwen-flashnext"},{"id":"qwen27b-q4"},{"id":"qwen4-35b"}]}'
WITHOUT = '{"data":[{"id":"qwen-flashnext"},{"id":"qwen27b-q4"}]}'


def qwen_model(listing):
    script = f'source "{LIB}"\ncurl() {{ printf %s \'{listing}\'; }}\nqwen_model'
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True)


class QwenModelIsNamed(unittest.TestCase):
    def test_the_named_model_is_taken_whatever_sorts_first(self):
        r = qwen_model(SORTED)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "qwen4-35b"))

    def test_a_listing_without_it_takes_no_other_model(self):
        r = qwen_model(WITHOUT)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), "")

    def test_the_triage_stand_in_asks_for_the_same_model(self):
        self.assertEqual(common.DEFAULTS["qwen_model"], "qwen4-35b")


if __name__ == "__main__":
    unittest.main()
