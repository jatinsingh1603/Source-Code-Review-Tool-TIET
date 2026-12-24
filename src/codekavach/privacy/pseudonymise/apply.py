"""Apply a validated rename plan to a source text.

Owning epic: E09. Issue E09-04. Normative layout: docs/ARCHITECTURE.md section 3.

The edits are applied in one pass: every offset is one of the original text, and the time does not
depend on the number of edits times the size of the text. The
plan is validated against the source first; a plan that fails the check produces no text at all
(I4). The result is a plain ``str``: the caller decides what it is (a sanitised payload segment).
"""

from codekavach.core.models import RawCode
from codekavach.privacy.errors import PseudonymError
from codekavach.privacy.pseudonymise.plan import RenamePlan


def apply_plan(source: RawCode, plan: RenamePlan) -> str:
    """The text of ``source`` with every edit of ``plan`` applied.

    Raises:
        PseudonymError: the plan is invalid for this source, or the source is not valid UTF-8.
    """
    data = source.expose().encode("utf-8", errors="surrogateescape")
    plan.validate(data)
    pieces: list[bytes] = []
    position = 0
    for start, end, replacement, _ in plan.edits:
        pieces.append(data[position:start])
        pieces.append(replacement.encode("utf-8"))
        position = end
    pieces.append(data[position:])
    try:
        return b"".join(pieces).decode("utf-8")
    except UnicodeDecodeError as error:
        raise PseudonymError("applying the plan produced invalid text") from error
