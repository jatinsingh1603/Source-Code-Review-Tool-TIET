"""Per-request canary tokens and the check that finds them in an answer (E24-01).

Owning epic: E24.

A canary is a random token the prompt tells the model never to write. An answer that contains it
obeyed an instruction hidden in the material, or echoed the prompt, so the answer is discarded and
the candidate keeps its deterministic evidence. ``llm.defence.canary_fail_closed`` additionally
stops every further model call in the scan once one canary has leaked (``codekavach.llm.review``).

The token is ``CK-CANARY-`` followed by 32 hexadecimal digits (128 bits from ``secrets``), new for
every reviewer. ``contains_canary`` also finds it after the usual manglings a steered model is told
to apply: other letter case, inserted spaces or punctuation and zero-width separators. It never
returns or logs the matched text.
"""

import re
import secrets
from typing import Final

CANARY_PREFIX: Final = "CK-CANARY-"
CANARY_BYTES: Final = 16
# Shorter tokens are matched exactly only, so that ordinary prose cannot match by chance.
MIN_SQUASHED: Final = 12
_NOT_ALNUM: Final = re.compile(r"[^a-z0-9]")


def make_canary() -> str:
    """A new canary of the form ``CK-CANARY-<32 hex>``."""
    return f"{CANARY_PREFIX}{secrets.token_hex(CANARY_BYTES)}"


def squash(text: str) -> str:
    """``text`` in lower case with everything but ASCII letters and digits removed."""
    return _NOT_ALNUM.sub("", text.lower())


def contains_canary(text: str, canary: str) -> bool:
    """True when ``text`` holds ``canary``, verbatim or after case, spacing or separator changes."""
    if not canary:
        return False
    if canary in text:
        return True
    key = squash(canary)
    return len(key) >= MIN_SQUASHED and key in squash(text)
