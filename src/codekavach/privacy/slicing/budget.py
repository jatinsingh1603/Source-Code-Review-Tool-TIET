"""The token budget of a slice and its local estimator.

Owning epic: E11.

``estimate`` divides the length of a text by 3.5 characters per token and rounds up. It is local on
purpose: a provider's token-counting endpoint would transmit the very content the privacy layer
exists to minimise, so none is ever called. The figure is a planning number for the budget, not a
billing figure; the real count differs by model and by language.

Budgets are measured on the assembled text (labels, separators and elision markers included) so
that what is counted is what would be sent. ``SliceBudget.used`` takes the assembled text for
that reason; the strategies assemble with placeholder labels of the same shape as the real ones.

A payload has a limit in lines too (``llm.defence.max_payload_lines``), and a longer one is not
sent. The budget knows it, so a file that is too long is cut down to the function instead of being
refused at the end.
"""

from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from codekavach.config import Settings

CHARS_PER_TOKEN_TIMES_TWO: Final = 7  # 3.5 characters per token, kept in integers
# Lines a payload has beyond its slice: the header, and public imports the slice had no room for.
LINE_RESERVE: Final = 10


def estimate(text: str) -> int:
    """Tokens in ``text`` at 3.5 characters per token, rounded up; ``0`` for the empty text."""
    return (2 * len(text) + CHARS_PER_TOKEN_TIMES_TWO - 1) // CHARS_PER_TOKEN_TIMES_TWO


@dataclass(frozen=True, slots=True)
class SliceBudget:
    """At most ``max_tokens`` estimated tokens, and ``max_lines`` lines, for one slice."""

    max_tokens: int
    max_lines: int | None = None

    def __post_init__(self) -> None:
        if self.max_tokens < 1:
            raise ValueError("a slice budget is at least one token")
        if self.max_lines is not None and self.max_lines < 1:
            raise ValueError("a slice budget is at least one line")

    @classmethod
    def from_settings(cls, settings: "Settings", *, factor: int = 1) -> "SliceBudget":
        """``factor`` times ``privacy.slice.max_tokens``, in the lines one payload may have."""
        lines = settings.llm.defence.max_payload_lines - LINE_RESERVE
        return cls(settings.privacy.slice.max_tokens * factor, max(1, lines))

    def cost(self, text: str) -> int:
        """The tokens of the assembled ``text``; more than ``max_tokens`` when it is too long."""
        used = estimate(text)
        if self.max_lines is not None and text.count("\n") >= self.max_lines:
            return max(used, self.max_tokens + 1)
        return used

    def remaining(self, used: int) -> int:
        """Tokens left after ``used`` have been spent; negative when over budget."""
        return self.max_tokens - used

    def fits(self, used: int, addition: str = "") -> bool:
        """Whether ``used`` tokens plus the estimate of ``addition`` stay within the budget."""
        return used + estimate(addition) <= self.max_tokens
