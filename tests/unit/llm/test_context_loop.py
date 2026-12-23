"""The reviewer's side of the context loop: what it asks for, how often, and what it keeps (E23-03).

The privacy layer is a stand-in callable here, which is all the reviewer ever sees of it; the loop
over the real one is ``tests/integration/test_context_rounds.py``.
"""

import json
from collections.abc import Callable
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from codekavach.core.models.enums import ContextKind, PrivacyLevel
from codekavach.core.models.payload import PayloadFacts, SanitisedPayload
from codekavach.core.models.text import SanitisedText
from codekavach.core.models.verdict import SUPPORTED_CONTEXT_KINDS, ContextRequest
from codekavach.llm.providers.mock import MockProvider
from codekavach.llm.review import Outcome, Reviewer
from codekavach.llm.tasks import build_task
from codekavach.llm.tasks.base import CandidateFacts
from codekavach.privacy.egress.session import Dispatch
from tests.support.factories import make_payload

FACTS = PayloadFacts(rule="python.sqli", cwe=(89,), strategy="enclosing_function")
FIRST = "def fn_1(param_1):\n    return db.execute('SELECT ' + fn_2(param_1))\n"


def payload(text: str = FIRST, level: PrivacyLevel = PrivacyLevel.L3) -> SanitisedPayload:
    return make_payload(text=SanitisedText(text), facts=FACTS, line_map=(), level=level)


def answer(vulnerable: bool | None, confidence: str = "low", *, asks: bool) -> dict[str, Any]:
    ask = {"kind": "callee_body", "symbol": "fn_2", "reason": "Not shown."}
    return {
        "is_vulnerable": vulnerable, "confidence": confidence, "cwe": [89], "reasoning": "r",
        "impact": "", "remediation": "", "needs_context": [ask] if asks else [],
        "cited_lines": [],
    }  # fmt: skip


class Session:
    """Answers in order and keeps what it was asked; ``None`` in the script is a blocked request."""

    def __init__(self, script: list[dict[str, Any] | None]) -> None:
        self.script = script
        self.sent: list[tuple[str, str, bool]] = []  # task, payload hash, closing

    def dispatch(self, request: Any, *, task: str, payload: Any, **_: Any) -> Dispatch:
        closing = b"no further context is available" in request.body
        self.sent.append((task, payload.payload_hash, closing))
        given = self.script[min(len(self.sent), len(self.script)) - 1]
        if given is None:
            return Dispatch("blocked", block_code="residual_secret", ledger_seq=len(self.sent))
        body = json.dumps({"content": given}).encode()
        return Dispatch("answered", status=200, body=body, ledger_seq=len(self.sent))


class Expander:
    """Gives a wider payload ``times`` times, then nothing."""

    def __init__(self, times: int) -> None:
        self.times = times
        self.asked: list[tuple[str, tuple[ContextRequest, ...]]] = []

    def __call__(
        self, given: SanitisedPayload, requests: tuple[ContextRequest, ...]
    ) -> SanitisedPayload | None:
        self.asked.append((given.payload_hash, requests))
        if len(self.asked) > self.times:
            return None
        return payload(f"{given.text.expose()}def fn_{len(self.asked) + 2}(): ...\n")


def review(
    script: list[dict[str, Any] | None],
    *,
    cap: int = 2,
    times: int = 9,
    level: PrivacyLevel = PrivacyLevel.L3,
    consensus: int = 1,
    build: Callable[..., Any] = build_task,
) -> tuple[Outcome, Session, Expander]:
    session, expander = Session(script), Expander(times)
    reviewer = Reviewer(
        MockProvider(),
        session,  # type: ignore[arg-type]
        tasks=frozenset(),
        consensus=consensus,
        wait_seconds=0.0,
        build_task=build,
        expand=expander,
        max_context_rounds=cap,
    )
    return reviewer.review(payload(level=level)), session, expander


UNDECIDED = answer(None, asks=True)
SAFE = answer(False, "high", asks=False)


def test_a_loop_without_an_expander_is_an_error() -> None:
    with pytest.raises(ValueError, match="context expander"):
        Reviewer(
            MockProvider(),
            Session([SAFE]),  # type: ignore[arg-type]
            tasks=frozenset(),
            consensus=1,
            wait_seconds=0.0,
            build_task=build_task,
            max_context_rounds=1,
        )


def test_the_verdict_after_the_round_wins_and_names_its_own_payload() -> None:
    outcome, session, expander = review([UNDECIDED, SAFE])
    assert outcome.verdict is not None and outcome.verdict.is_vulnerable is False
    assert outcome.provenance is not None and outcome.provenance.context_rounds == 1
    assert outcome.provenance.payload_hash == session.sent[1][1] != session.sent[0][1]
    assert outcome.provenance.ledger_seq == 2
    assert [request.symbol for _, asked in expander.asked for request in asked] == ["fn_2"]


def test_a_confident_verdict_that_still_asks_discloses_nothing_more() -> None:
    outcome, session, expander = review([answer(True, "high", asks=True)])
    assert expander.asked == [] and len(session.sent) == 1
    assert outcome.verdict is not None and outcome.verdict.is_vulnerable is True


def test_a_low_confidence_verdict_that_asks_gets_a_round_but_no_closing_request() -> None:
    outcome, session, _ = review([answer(True, "low", asks=True)], times=0)
    assert [closing for _, _, closing in session.sent] == [False]
    assert outcome.verdict is not None and outcome.verdict.is_vulnerable is True


def test_a_blocked_follow_up_keeps_the_first_answer() -> None:
    outcome, session, _ = review([UNDECIDED, None])
    assert len(session.sent) == 2
    assert outcome.verdict is not None and outcome.verdict.is_vulnerable is None
    assert outcome.provenance is not None and outcome.provenance.ledger_seq == 1


def test_every_consensus_sample_after_a_round_is_about_the_wider_payload() -> None:
    _, session, expander = review([UNDECIDED, SAFE, SAFE, SAFE], consensus=3)
    hashes = [digest for _, digest, _ in session.sent]
    assert len(hashes) == 4 and len(set(hashes[1:])) == 1 and hashes[0] != hashes[1]
    assert len(expander.asked) == 1


@settings(max_examples=200, deadline=None)
@given(
    cap=st.integers(0, 4),
    times=st.integers(0, 5),
    script=st.lists(
        st.sampled_from([
            UNDECIDED, SAFE, None,
            answer(True, "low", asks=True), answer(True, "medium", asks=False),
        ]),
        min_size=1,
        max_size=8,
    ),
)  # fmt: skip
def test_no_script_makes_the_loop_pass_its_cap(
    cap: int, times: int, script: list[dict[str, Any] | None]
) -> None:
    """At most one answer, one per round and one closing; expansions never pass the cap."""
    outcome, session, expander = review(script, cap=cap, times=times)
    closing = [flag for _, _, flag in session.sent]
    assert len(expander.asked) <= cap
    assert sum(closing) <= 1 and not any(closing[:-1])
    delivered = min(len(expander.asked), times)
    assert len(session.sent) == 1 + delivered + sum(closing) <= cap + 2
    if cap == 0:
        assert len(session.sent) == 1
    # every request but the closing one is about a payload of its own
    assert len({digest for _, digest, _ in session.sent}) == 1 + delivered
    if script[0] is not None:
        assert outcome.verdict is not None and outcome.provenance is not None
        assert outcome.provenance.payload_hash in {digest for _, digest, _ in session.sent}


@pytest.mark.parametrize("name", ["triage", "review"])
def test_the_prompt_and_the_schema_offer_only_what_the_privacy_layer_can_give(name: str) -> None:
    task = build_task(name)
    given = payload()
    offered = _kinds(task.output_schema())
    assert offered == [kind.value for kind in ContextKind if kind in SUPPORTED_CONTEXT_KINDS]
    assert "config_value" not in offered
    text = task.render(given, CandidateFacts.from_payload(given))
    assert all(f"`{kind}`" in text for kind in offered) and "config_value" not in text


def _kinds(schema: Any) -> list[str]:
    return list(schema["properties"]["needs_context"]["items"]["properties"]["kind"]["enum"])
