"""The payload of a facts-only request: the summarise task's aggregated counts (E23-02, E30-03).

Owning epic: E12 (used by the summarise call of E23 and the model-assisted narrative of E30).

The summarise task is the one request whose material is not a code slice. Its text is the fixed
lines of ``SummaryFacts.as_lines()``: counts, percentages, closed-vocabulary keys and a privacy
level. The privacy package builds the payload because only it may wrap text as ``SanitisedText``
(invariant I2, rule R2 of the static guard), and it re-checks every line against a strict shape
here, so a free string that reached the facts by mistake is refused rather than sent. The request
still goes through the egress guard, the ledger and the leak scanners like any other.
"""

import re
from collections.abc import Sequence
from typing import Final

from codekavach.core.models.enums import PrivacyLevel
from codekavach.core.models.ids import new_candidate_id
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.models.text import SanitisedText

# A lower-case key (optionally naming one CWE number) and a count, a decimal, a percentage or a
# privacy level. No slash, dot-separated name, quote, bracket or upper-case identifier fits.
FACT_LINE: Final = re.compile(
    r"^[a-z][a-z_ ]{0,40}(?: CWE-[0-9]{1,5})?: (?:[0-9]{1,9}(?:\.[0-9])?%?|L[0-4])$"
)
MAX_FACT_LINES: Final = 120


class FactLineRejectedError(ValueError):
    """A line of the facts does not have the closed shape; nothing is built or sent."""


def facts_payload(lines: Sequence[str]) -> SanitisedPayload:
    """A payload whose text is ``lines``, one per line, after each is checked against FACT_LINE.

    The level is L4 whatever the configured level: the text holds no code at all, so no slice
    exists, and L4 meets every provider's floor.

    Raises:
        FactLineRejectedError: a line has another shape, or there are no or too many lines.
    """
    if not lines or len(lines) > MAX_FACT_LINES:
        raise FactLineRejectedError("summary_facts_count")
    for line in lines:
        if not FACT_LINE.fullmatch(line):
            raise FactLineRejectedError("summary_facts_shape")
    return SanitisedPayload.build(
        candidate_id=new_candidate_id(),
        slice_id=None,
        text=SanitisedText("\n".join(lines) + "\n"),
        level=PrivacyLevel.L4,
    )
