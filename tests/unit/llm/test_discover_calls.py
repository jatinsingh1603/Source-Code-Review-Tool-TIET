"""The model asked about a function no rule flagged: the requests, the quota and the failures."""

import json
from pathlib import Path
from typing import Any

import pytest

from codekavach.config import Settings
from codekavach.config.models.llm import LLMSettings
from codekavach.core.models.enums import PrivacyLevel
from codekavach.core.models.payload import PayloadFacts, SanitisedPayload
from codekavach.core.models.text import SanitisedText
from codekavach.llm.lifecycle import BUDGET_EXHAUSTED
from codekavach.llm.preflight import preflight
from codekavach.llm.providers.base import ProviderError
from codekavach.llm.providers.mock import MockProvider
from codekavach.llm.providers.replay import ReplayProvider
from codekavach.llm.review import CHECKS, Discovery, Reviewer, TaskQuota
from codekavach.llm.tasks import build_task
from codekavach.privacy.egress.session import Dispatch
from tests.support.factories import make_payload

CODE = "def fn_1(param_1):\n    var_1 = int(param_1)\n    db.execute('UPDATE', var_1)\n"
DISMISS = {
    "is_vulnerable": False, "confidence": "high", "cwe": [], "reasoning": "It is bounded.",
    "impact": "", "remediation": "", "needs_context": [], "cited_lines": [2],
}  # fmt: skip
CONFIRM = {**DISMISS, "is_vulnerable": True, "reasoning": "No lower bound."}


def payload() -> SanitisedPayload:
    facts = PayloadFacts(rule="discovery.database", cwe=(), strategy="hotspot")
    return make_payload(text=SanitisedText(CODE), facts=facts, line_map=(), level=PrivacyLevel.L3)


def spot(line: int = 3, cwe: int = 1284, title: str = "No lower bound") -> dict[str, Any]:
    return {"line": line, "cwe": cwe, "title": title, "reason": "The value may be negative."}


def found(*spots: dict[str, Any]) -> dict[str, Any]:
    return {"analysis": "Read.", "hotspots": list(spots)}


class Session:
    """Answers in order; a ``Dispatch`` in the script is returned as it is."""

    def __init__(self, script: list[Any]) -> None:
        self.script = script
        self.requests: list[Any] = []
        self.hashes: list[str] = []

    def dispatch(self, request: Any, *, payload: Any, **_: Any) -> Dispatch:
        self.requests.append(request)
        self.hashes.append(payload.payload_hash)
        given = self.script[len(self.requests) - 1]
        if isinstance(given, Dispatch):
            return given
        body = json.dumps({"content": given}).encode()
        return Dispatch("answered", status=200, body=body, ledger_seq=len(self.requests))


def look(
    script: list[Any], *, check: bool = True, checks: int = 9
) -> tuple[Discovery, Session, Reviewer]:
    session = Session(script)
    reviewer = Reviewer(
        MockProvider(),
        session,  # type: ignore[arg-type]
        tasks=frozenset({"discover"}),
        consensus=1,
        wait_seconds=0.0,
        build_task=build_task,
        quota=TaskQuota({}, 0, {CHECKS: checks}),
    )
    return reviewer.discover(payload(), check=check), session, reviewer


def test_each_suggestion_is_asked_about_alone_over_the_same_payload() -> None:
    result, session, reviewer = look([found(spot(), spot(2, 20)), CONFIRM, DISMISS])
    assert [h.verification for h in result.hotspots] == ["confirmed", "not_confirmed"]
    assert len(set(session.hashes)) == 1  # nothing more is disclosed to check a suggestion
    assert [r.task for r in session.requests] == ["discover", "triage", "triage"]
    assert [r.look for r in session.requests] == ["", "suggestion_1284_3", "suggestion_20_2"]
    assert len({r.variant_hash for r in session.requests}) == 3  # each has its own cache entry
    assert "CWE-1284 at line 3" in session.requests[1].body.decode()
    assert result.provenance is not None and result.provenance.ledger_seq == 1
    counts = reviewer.counts
    assert (counts.functions_discovered, counts.discovered) == (1, 2)
    assert (counts.suggestions_checked, counts.suggestions_confirmed) == (2, 1)


def test_a_suggestion_on_a_line_or_weakness_that_does_not_exist_is_dropped() -> None:
    result, session, _ = look([found(spot(400), spot(2, 0), spot()), CONFIRM])
    assert [(h.line, h.cwe) for h in result.hotspots] == [(3, 1284)] and len(session.requests) == 2


def test_no_check_beyond_the_quota_or_when_it_is_off() -> None:
    result, session, _ = look([found(spot(), spot(2)), CONFIRM], checks=1)
    assert [h.verification for h in result.hotspots] == ["confirmed", "not_checked"]
    result, session, _ = look([found(spot())], check=False)
    assert result.hotspots[0].verification == "not_checked" and len(session.requests) == 1


@pytest.mark.parametrize(
    ("sent", "failure"),
    [
        (Dispatch("blocked", block_code="residual_secret", ledger_seq=1), "blocked"),
        (Dispatch("failed", error_kind=BUDGET_EXHAUSTED), "over_budget"),
        (Dispatch("dry_run", ledger_seq=1), "dry_run"),
    ],
)
def test_a_function_that_was_not_answered_about_suggests_nothing(
    sent: Dispatch, failure: str
) -> None:
    result, session, _ = look([sent])
    assert (result.failure, result.hotspots, result.provenance) == (failure, (), None)
    assert len(session.requests) == 1


def test_a_check_that_fails_leaves_the_suggestion_unchecked() -> None:
    result, _, reviewer = look([found(spot()), Dispatch("failed", error_kind=BUDGET_EXHAUSTED)])
    assert [h.verification for h in result.hotspots] == ["not_checked"]
    assert reviewer.counts.suggestions_checked == 0


def test_a_replayed_check_has_a_recording_of_its_own(tmp_path: Path) -> None:
    replay = ReplayProvider(str(tmp_path))
    digest = "a" * 64
    names = {
        replay._path(digest, "triage", look=look_).name
        for look_ in ("", "second_look", "suggestion_89_3", "suggestion_89_4")
    }
    assert len(names) == 4 and f"{digest}.suggestion_89_3.json" in names
    with pytest.raises(ProviderError):
        replay._path(digest, "triage", look="../elsewhere")


def test_the_estimate_counts_the_functions_and_the_most_checks_they_can_cost() -> None:
    settings = Settings()
    provider = settings.llm.providers["mock"]
    beside = [payload(), payload()]

    def requests(**llm: Any) -> int:
        chosen = settings.model_copy(update={"llm": LLMSettings.model_validate(llm)})
        return preflight([], chosen, provider, beside).estimate.requests

    assert requests(discovery_verify=False) == 2
    assert requests(discovery_limit=4) == 2 + 4
    assert requests() == 2 + 2 * 5  # at most five issues per function
