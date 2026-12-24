"""Checks on a model-written executive summary before it may replace the template (E30-03).

Owning epic: E30.

A summary is untrusted text. ``validate_summary`` returns every reason it may not be used: a
file path, a URL, a call expression, a number that is not one of the facts' counts, or a report
identifier the document does not contain. An empty result means it may be used; the caller
records each rejection reason in the appendix and falls back to the template otherwise.
"""

import re
from collections.abc import Collection
from typing import Final

# A slash between two path characters, or a word with a source-file extension.
_PATH: Final = re.compile(
    r"[\w.-]/[\w.-]|(?<![\w-])[\w-]++\.(?:py|js|ts|java|go|rb|php|cs|kt|c|cpp|h|tf|ya?ml)\b"
)
_URL: Final = re.compile(r"\b(?:https?|ftp|file)://|\bwww\.", re.IGNORECASE)
# Read once per run of name characters, from its start: one of its parts begins as a name does.
_CALL: Final = re.compile(r"(?<![\w.])(?=[\w.]*+\([^)]{0,80}\))(?:[\w.]*\.)?[A-Za-z_]")
_REPORT_ID: Final = re.compile(r"\bCK-\d{4}-\d{3,}\b")
_NUMBER: Final = re.compile(r"(?<![\w.-])\d+(?![\w.])")


def validate_summary(
    text: str, *, allowed_numbers: Collection[int], report_ids: Collection[str]
) -> tuple[str, ...]:
    """The reasons ``text`` may not be used, in a fixed order; empty when it may.

    ``allowed_numbers`` are the counts the facts state (severity counts, totals, files); a year
    of four digits is allowed. ``report_ids`` are the identifiers in the document.
    """
    reasons: list[str] = []
    if _URL.search(text):
        reasons.append("summary_has_url")
    if _PATH.search(text):
        reasons.append("summary_has_path")
    if _CALL.search(text):
        reasons.append("summary_has_call")
    known = set(report_ids)
    if any(found not in known for found in _REPORT_ID.findall(text)):
        reasons.append("summary_names_unknown_finding")
    without_ids = _REPORT_ID.sub(" ", text)
    allowed = set(allowed_numbers)
    for token in _NUMBER.findall(without_ids):
        value = int(token)
        if value not in allowed and not (len(token) == 4 and 1990 <= value <= 2100):
            reasons.append("summary_has_unknown_count")
            break
    return tuple(reasons)
