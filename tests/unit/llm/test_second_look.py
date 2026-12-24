"""The second look at a dismissal or an unsure answer: when it is asked and what it settles."""

import json
import re
from typing import Any

import pytest

from codekavach.core.models.enums import Confidence, PrivacyLevel, Severity
from codekavach.core.models.payload import PayloadFacts, SanitisedPayload
from codekavach.core.models.text import SanitisedText
from codekavach.core.models.verdict import ReviewHint
from codekavach.llm.lifecycle import BUDGET_EXHAUSTED
from codekavach.llm.providers.mock import MockProvider
from codekavach.llm.review import SECOND_LOOK, Outcome, Reviewer, TaskQuota
from codekavach.llm.tasks import build_task
from codekavach.llm.tasks.templated import CHALLENGES
from codekavach.privacy.egress.session import Dispatch
from tests.support.factories import make_payload

FACTS = PayloadFacts(rule="python.sqli", cwe=(89,), strategy="enclosing_function")
CODE = "def fn_1(param_1):\n    return db.execute('SELECT ' + param_1)\n"


def payload() -> SanitisedPayload:
    return make_payload(text=SanitisedText(CODE), facts=FACTS, line_map=(), level=PrivacyLevel.L3)


def answer(vulnerable: bool | None, confidence: str = "high", lines: tuple[int, ...] = (2,)) -> Any:
    ask = {"kind": "callee_body", "symbol": "fn_1", "reason": "Not shown."}
    return {
        "is_vulnerable": vulnerable, "confidence": confidence, "cwe": [89],
        "reasoning": f"said {vulnerable}", "impact": "", "remediation": "",
        "needs_context": [ask] if vulnerable is None else [], "cited_lines": list(lines),
    }  # fmt: skip


class Session:
    """Answers in order; a string in the script is a failure kind instead of an answer."""

    def __init__(self, script: list[Any]) -> None:
        self.script = script
        self.bodies: list[str] = []
        self.payloads: list[str] = []
        self.variants: list[str] = []

    def dispatch(self, request: Any, *, payload: Any, **_: Any) -> Dispatch:
        self.bodies.append(request.body.decode())
        self.payloads.append(payload.payload_hash)
        self.variants.append(request.variant_hash)
        seq = len(self.bodies)
        given = self.script[seq - 1]
        if given == "blocked":
            return Dispatch("blocked", block_code="residual_secret", ledger_seq=seq)
        if given == "budget":
            return Dispatch("failed", error_kind=BUDGET_EXHAUSTED)
        body = json.dumps({"content": given}).encode()
        return Dispatch("answered", status=200, body=body, ledger_seq=seq)


def review(
    script: list[Any],
    *,
    severity: Severity | None = Severity.HIGH,
    path: bool = False,
    consensus: int = 1,
    share: float = 1.0,
    enabled: bool = True,
) -> tuple[Outcome, Session, Reviewer]:
    session = Session(script)
    reviewer = Reviewer(
        MockProvider(),
        session,  # type: ignore[arg-type]
        tasks=frozenset(),
        consensus=consensus,
        wait_seconds=0.0,
        build_task=build_task,
        second_look=enabled,
        quota=TaskQuota({SECOND_LOOK: share}, 1),
    )
    given = payload()
    hint = ReviewHint(candidate_id=given.candidate_id, engine_severity=severity, complete_path=path)
    return reviewer.review(given, hint), session, reviewer


def test_a_wrong_dismissal_is_challenged_and_needs_review() -> None:
    outcome, session, _ = review([answer(False), answer(True)])
    assert len(session.bodies) == 2 and session.payloads[0] == session.payloads[1]
    assert session.variants[0] != session.variants[1]  # its own cache entry
    assert outcome.decision is None and outcome.consensus is not None
    assert outcome.consensus.second_look == "disagreed"
    assert [vote.role for vote in outcome.consensus.votes] == ["sample", "second_look"]
    assert [vote.ledger_seq for vote in outcome.consensus.votes] == [1, 2]
    assert outcome.verdict is not None and outcome.verdict.reasoning == "said True"
    assert outcome.verdict.confidence is Confidence.LOW
    assert outcome.provenance is not None and outcome.provenance.ledger_seq == 2


def test_the_second_request_argues_the_other_side_of_the_same_code() -> None:
    _, session, _ = review([answer(False), answer(False)])
    notice = CHALLENGES["dismissal"].strip()
    prompts = [json.loads(body)["messages"][-1]["content"] for body in session.bodies]
    assert notice not in prompts[0] and notice in prompts[1]
    assert CODE in prompts[0] and CODE in prompts[1]
    _, unsure, _ = review([answer(True, "low"), answer(True)])
    prompts = [json.loads(body)["messages"][-1]["content"] for body in unsure.bodies]
    assert CHALLENGES["confirmation"].strip() in prompts[1]


def test_a_repeated_dismissal_stands_only_with_a_cited_line() -> None:
    kept, _, _ = review([answer(False), answer(False, lines=(1,))])
    assert kept.decision is False and kept.consensus is not None
    assert kept.consensus.second_look == "agreed"
    assert kept.verdict is not None and kept.verdict.cited_lines == (1, 2)
    refused, _, _ = review([answer(False), answer(False, lines=())])
    assert refused.decision is None and refused.consensus is not None
    assert refused.consensus.second_look == "unsupported"


@pytest.mark.parametrize("names_it", [0, 1])
def test_what_a_repeated_dismissal_rests_on_is_kept_whoever_named_it(names_it: int) -> None:
    script = [answer(False, "medium"), answer(False, "medium")]
    script[names_it] |= {"sanitiser": "fn_1", "sanitiser_line": 1}
    script[1 - names_it]["confidence"] = "high"  # the answer whose words are shown names nothing
    outcome, _, _ = review(script)
    assert outcome.decision is False and outcome.verdict is not None
    claim = outcome.verdict.claimed_sanitiser
    assert claim is not None and (claim.name, claim.line) == ("fn_1", 1)


def test_a_confident_confirmation_costs_one_request() -> None:
    outcome, session, _ = review([answer(True)])
    assert len(session.bodies) == 1 and outcome.decision is True
    assert outcome.consensus is not None and outcome.consensus.second_look is None


def test_an_unsure_confirmation_gets_one_more_vote() -> None:
    kept, session, _ = review([answer(True, "low"), answer(True)])
    assert len(session.bodies) == 2 and kept.decision is True
    split, _, _ = review([answer(True, "low"), answer(False)])
    assert split.decision is None and split.consensus is not None and split.consensus.tie


@pytest.mark.parametrize(
    ("severity", "path", "asked"),
    [
        (Severity.LOW, False, 1),
        (Severity.INFO, False, 1),
        (Severity.MEDIUM, False, 2),
        (Severity.LOW, True, 2),  # it contradicts a taint path nothing sanitises
        (None, False, 2),
    ],
)
def test_only_a_dismissal_that_matters_is_checked(
    severity: Severity | None, path: bool, asked: int
) -> None:
    script = [answer(False), answer(False)]
    outcome, session, _ = review(script, severity=severity, path=path)
    assert len(session.bodies) == asked and outcome.decision is False


def test_an_undecided_answer_is_not_asked_again() -> None:
    outcome, session, _ = review([answer(None)])
    assert len(session.bodies) == 1 and outcome.decision is None


@pytest.mark.parametrize("failure", ["blocked", "budget"])
def test_a_second_look_that_could_not_be_made_is_recorded(failure: str) -> None:
    outcome, _, reviewer = review([answer(False), failure])
    assert outcome.decision is False and outcome.consensus is not None
    assert outcome.consensus.second_look == "unanswered" and outcome.consensus.samples == 1
    assert reviewer.counts.second_looks_unanswered == 1
    assert reviewer.counts.over_budget == 0


def test_the_share_and_the_switch_stop_the_extra_request() -> None:
    outcome, session, reviewer = review([answer(False)], share=0.0)
    assert len(session.bodies) == 1 and reviewer.counts.task_share_spent == 1
    assert outcome.consensus is not None and outcome.consensus.second_look == "unanswered"
    outcome, session, _ = review([answer(False)], enabled=False)
    assert len(session.bodies) == 1 and outcome.decision is False
    assert outcome.consensus is not None and outcome.consensus.second_look is None


def test_a_majority_does_not_outvote_an_unsupported_dismissal() -> None:
    script = [answer(False), answer(False), answer(False), answer(True)]
    outcome, _, _ = review(script, consensus=3)
    assert outcome.decision is None and outcome.consensus is not None
    assert (outcome.consensus.votes_vulnerable, outcome.consensus.votes_safe) == (1, 3)


def test_a_blocked_sample_keeps_the_answers_that_were_given() -> None:
    outcome, session, _ = review([answer(True), answer(True), "blocked"], consensus=5)
    assert len(session.bodies) == 3  # the same payload would block again
    assert outcome.decision is True and outcome.consensus is not None
    assert outcome.consensus.samples == 2 and outcome.failure is None


def test_the_severity_never_reaches_a_prompt() -> None:
    bodies = []
    for severity in Severity:
        _, session, _ = review([answer(False), answer(False)], severity=severity, path=True)
        prompts = [json.loads(body)["messages"][-1]["content"] for body in session.bodies]
        bodies.append([text.split("=====CK-")[0] for text in prompts])
    assert all(each == bodies[0] for each in bodies)


def test_the_engine_severity_and_the_path_never_reach_the_prompt() -> None:
    bodies = {
        re.sub(
            r"[0-9a-f]{16,}",
            "RANDOM",
            review([answer(True)], severity=severity, path=path)[1].bodies[0],
        )
        for severity in (Severity.CRITICAL, Severity.LOW, None)
        for path in (True, False)
    }
    assert len(bodies) == 1
