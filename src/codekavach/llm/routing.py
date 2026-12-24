"""Which provider reviews which finding, and when a second one is asked (E25, ADR-0038).

Owning epic: E22.

The privacy layer decides the route of a finding and writes it beside the payload
(``ReviewHint.route``). This module only follows it: ``split`` sorts the payloads and
``undecided`` says when a finding that the client's own model saw first may go on to the default
provider. Nothing of the local model's answer goes with it: the second question is the payload
again, built before the first model was asked. A finding with the route ``local`` is never passed
on, and the egress session of any other provider refuses it as well.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.models.verdict import ReviewHint
from codekavach.llm.review import PROMPT_TOO_LARGE, TRUNCATED, Outcome

# An answer came, and it cannot be used. A model that did not answer at all is not among them: a
# finding is not sent out because something on the client's own network is down.
_UNUSABLE: Final = frozenset({"invalid", "refused", TRUNCATED, PROMPT_TOO_LARGE})


@dataclass(frozen=True, slots=True)
class Split:
    """The payloads of a scan by who is asked first, each in review order."""

    default: tuple[SanitisedPayload, ...]
    local: tuple[SanitisedPayload, ...]
    may_go_on: frozenset[str]  # of ``local``: those the default provider may be asked about


def split(payloads: Sequence[SanitisedPayload], hints: Mapping[str, ReviewHint]) -> Split:
    """``payloads`` by the route the privacy layer gave each; one without a hint has none."""
    routes = {
        key: "default" if (hint := hints.get(key)) is None else hint.route
        for key in (str(payload.candidate_id) for payload in payloads)
    }
    default = tuple(p for p in payloads if routes[str(p.candidate_id)] == "default")
    local = tuple(p for p in payloads if routes[str(p.candidate_id)] != "default")
    first = frozenset(key for key, route in routes.items() if route == "local_first")
    return Split(default, local, first)


def undecided(outcome: Outcome) -> bool:
    """Whether the local model answered and left the question open."""
    if outcome.verdict is None:
        return outcome.failure in _UNUSABLE
    return outcome.decision is None
