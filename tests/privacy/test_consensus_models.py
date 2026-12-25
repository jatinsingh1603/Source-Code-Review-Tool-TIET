"""Several models judge the same finding (E23-03): each is a recipient, none outranks another."""

import gc
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codekavach.core.models.enums import EgressOutcome, PrivacyLevel
from codekavach.core.models.ids import new_scan_id
from codekavach.core.models.verdict import CandidateVerdict, ConsensusSummary, ReviewHint
from codekavach.core.notices import answers_reused
from codekavach.core.pipeline import keys
from codekavach.core.store.usage import read_notices, read_usage, reused_answers
from codekavach.llm.stages import _record_usage
from codekavach.privacy import stages
from codekavach.privacy.attestation import build_attestation
from codekavach.privacy.context import ContextService
from codekavach.privacy.egress.transport import Transport
from codekavach.report.model.finding_view import FindingView
from codekavach.server.insights import consensus, llm_runs
from tests.support.context_scan import ContextScan
from tests.support.two_models import HOSTED, HOUSE, THIRD, Model, TwoModels, answer, asked, by_path

pytestmark = pytest.mark.privacy
CORE, SHOP = "vault_core/ledger.py", "shop/orders.py"
PANEL: dict[str, Any] = {"local_provider": None, "consensus_models": [HOUSE]}
PRIVACY: dict[str, Any] = {"paths": [], "never_send": ["sealed/**", "vault_core/**"]}


@pytest.fixture
def two(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TwoModels:
    return TwoModels.of(tmp_path, monkeypatch)


def panel(two: TwoModels, llm: dict[str, Any] | None = None, **more: Any) -> ContextScan:
    privacy = {**PRIVACY, **more.pop("privacy", {})}
    return two.scan({**PANEL, **(llm or {})}, privacy, **more)


def summary(found: ContextScan) -> ConsensusSummary:
    review = found.finding(SHOP).provenance.llm_reviews[-1]
    assert review.consensus is not None
    return review.consensus


def test_two_models_that_contradict_each_other_decide_nothing(two: TwoModels) -> None:
    two.house = Model(HOUSE, lambda _prompt: answer(False, reasoning="The driver binds the value."))
    found = panel(two)
    (verdict,) = found.store.get_list(keys.VERDICTS_RAW, CandidateVerdict)
    assert verdict.decision is None
    assert summary(found).disagreement is True
    assert summary(found).agreement == 0.5
    assert {each.provider: each.is_vulnerable for each in summary(found).models} == {
        HOSTED: True,
        HOUSE: False,
    }
    assert found.finding(SHOP).status.value == "open"
    # One ledger entry per request, under the provider it went to.
    sent = [(r.provider, r.outcome) for r in found.ledger(EgressOutcome.SENT)]
    assert sorted(sent) == [(HOUSE, EgressOutcome.SENT), (HOSTED, EgressOutcome.SENT)]


def test_the_report_and_the_api_name_both_models_and_both_reasons(two: TwoModels) -> None:
    two.house = Model(HOUSE, lambda _prompt: answer(False, reasoning="The driver binds the value."))
    finding = panel(two).finding(SHOP)
    view = FindingView.from_finding(finding, report_id="F-1").verdict
    assert view is not None
    assert view.disagreement is True
    assert "contradict" in view.votes
    assert [(each.provider, each.decision) for each in view.judges] == [
        (HOSTED, "vulnerable, high confidence"),
        (HOUSE, "not vulnerable, high confidence"),
    ]
    assert view.reasoning == "The value reaches the query."
    assert [each.reasoning for each in view.judges] == ["", "The driver binds the value."]
    data = finding.model_dump(mode="json")
    runs = llm_runs(data, [])
    told = consensus(data, runs)
    assert told is not None
    assert {run["provider"] for run in runs} == {HOSTED, HOUSE}
    assert told["disagreement"] is True
    assert {each["provider"]: each["reasoning"] for each in told["models"]} == {
        HOSTED: "The value reaches the query.",
        HOUSE: "The driver binds the value.",
    }


def test_models_that_agree_decide_together(two: TwoModels) -> None:
    found = panel(two)
    assert (summary(found).decision, summary(found).agreement) == (True, 1.0)
    two.house, two.hosted = (Model(name, lambda _p: answer(False)) for name in (HOUSE, HOSTED))
    assert summary(panel(two)).decision is False
    two.house = Model(HOUSE, lambda _prompt: answer(None))
    assert summary(panel(two)).decision is None  # a dismissal needs every model that answered


def test_a_model_the_guard_refuses_leaves_the_answer_of_the_other(two: TwoModels) -> None:
    found = panel(two, privacy={"egress": {"provider_budget_pct": {HOUSE: 0.1}}})
    assert asked(found) == {SHOP: [HOSTED]}
    told = {each.provider: each for each in summary(found).models}
    assert told[HOUSE].failure in {"blocked", "not_released"}
    assert told[HOSTED].is_vulnerable is True
    assert summary(found).decision is True
    view = FindingView.from_finding(found.finding(SHOP), report_id="F-1").verdict
    assert view is not None
    assert view.votes == "1 of 2 models answered"
    assert view.judges[1].decision.startswith("not a")


def test_a_model_that_is_down_leaves_the_answer_of_the_other(two: TwoModels) -> None:
    two.hosted.down = True
    found = panel(two, {"max_retries": 0})
    told = {each.provider: each for each in summary(found).models}
    assert told[HOSTED].failure is not None
    assert summary(found).decision is True


def test_the_strictest_recipient_decides_the_level_for_all(two: TwoModels) -> None:
    """The model on the network could be shown L1; the hosted one could not, so neither is."""
    levels = {"level": "L1", "provider_tier_levels": {"public": "L3", "local": "L1"}}
    alone = two.scan({"local_provider": None, "default_provider": HOUSE}, {**PRIVACY, **levels})
    assert {r.level for r in alone.ledger()} == {PrivacyLevel.L1}
    both = panel(two, {"default_provider": HOUSE, "consensus_models": [HOSTED]}, privacy=levels)
    records = both.ledger()
    assert {r.provider for r in records} == {HOUSE, HOSTED}
    assert {r.level for r in records} == {PrivacyLevel.L3}
    assert len({r.payload_hash for r in records}) == 1


WITH_LOCAL = {"local_provider": HOUSE, "consensus_models": [THIRD]}


def test_what_must_stay_is_shown_to_no_judge(two: TwoModels) -> None:
    found = two.scan(WITH_LOCAL)
    assert asked(found) == {CORE: [HOUSE], SHOP: [HOSTED, THIRD]}
    assert not any("position" in text for text in (*two.hosted.prompts, *two.third.prompts))


def test_the_session_of_a_judge_refuses_a_finding_that_must_stay(
    two: TwoModels, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Were the routing and the release both wrong, the egress session would still not let it go."""
    from codekavach.llm import stages as review  # noqa: PLC0415

    real = review._hints
    monkeypatch.setattr(
        review,
        "_hints",
        lambda ctx: {
            key: ReviewHint.model_validate({**hint.model_dump(), "route": "default"})
            for key, hint in real(ctx).items()
        },
    )
    monkeypatch.setattr(ContextService, "share", lambda _self, payload, _judge: payload)
    found = two.scan(WITH_LOCAL)
    core = by_path(found)[CORE]
    entries = [r for r in found.ledger() if str(r.candidate_id) == core]
    assert [(r.provider, r.block_code) for r in entries] == [
        (HOSTED, "level_not_permitted"),
        (THIRD, "level_not_permitted"),
    ]
    assert len(two.third.prompts) == 1  # the finding in the shop


def test_an_empty_list_changes_nothing(two: TwoModels) -> None:
    def shape(found: ContextScan) -> list[tuple[Any, ...]]:
        return [
            (r.provider, r.level, r.payload_hash, r.outcome, r.task)
            for r in found.ledger(EgressOutcome.SENT)
        ]

    plain = two.scan({"local_provider": None}, PRIVACY)
    assert shape(plain) == shape(two.scan({**PANEL, "consensus_models": []}, PRIVACY))
    assert shape(plain) == [r for r in shape(panel(two)) if r[0] == HOSTED]
    consensus_ = plain.finding(SHOP).provenance.llm_reviews[-1].consensus
    assert consensus_ is None or not consensus_.models
    assert two.house.prompts != []  # only of the last scan


def test_the_selected_provider_named_again_is_asked_once(two: TwoModels) -> None:
    found = panel(two, {"consensus_models": [HOSTED]})
    assert [r.provider for r in found.ledger(EgressOutcome.SENT)] == [HOSTED]


def test_a_remote_judge_needs_consent_of_its_own(two: TwoModels) -> None:
    found = panel(two, {"default_provider": HOUSE, "consensus_models": [HOSTED]}, consent=False)
    assert asked(found) == {SHOP: [HOUSE]}
    assert [r.block_code for r in found.ledger(EgressOutcome.BLOCKED)] == ["consent_missing"]
    assert two.hosted.prompts == []


class Budgeted(Model):
    """A model behind the (replaced) transport, whose requests count against ``llm.budget``."""

    respond = None  # type: ignore[assignment]


def test_the_models_share_the_limits_of_the_scan(
    two: TwoModels, monkeypatch: pytest.MonkeyPatch
) -> None:
    two.hosted, two.house = Budgeted(HOSTED), Budgeted(HOUSE)
    raw = json.dumps({"content": answer(True)}).encode()
    reply = SimpleNamespace(status=200, body=raw, headers={})
    monkeypatch.setattr(Transport, "send", lambda *_a, **_k: reply)
    both = panel(two, {"budget": {"max_requests": 2}, "cache": False})
    assert asked(both) == {SHOP: [HOSTED, HOUSE]}
    found = panel(two, {"budget": {"max_requests": 1}, "cache": False})
    assert asked(found) == {SHOP: [HOSTED]}
    assert {each.provider: each.failure for each in summary(found).models} == {
        HOSTED: None,
        HOUSE: "over_budget",
    }


def test_each_model_is_asked_for_every_sample(two: TwoModels) -> None:
    found = panel(two, {"consensus": 3})
    assert [r.provider for r in found.ledger(EgressOutcome.SENT)].count(HOUSE) == 3
    assert [r.provider for r in found.ledger(EgressOutcome.SENT)].count(HOSTED) == 3
    assert [each.samples for each in summary(found).models] == [3, 3]


def test_the_attestation_says_how_many_providers_saw_a_payload(two: TwoModels) -> None:
    found = panel(two)
    state = Path(found.outcome.state_dir)
    attestation = build_attestation(state, str(found.outcome.scan.id), found.settings)
    assert attestation.providers_per_payload == {"2": 1}
    assert attestation.provider == HOSTED  # the one the scan chose, not the last one asked
    assert "went to 2 providers each" in attestation.attestation_text
    assert {each.provider: each.requests for each in attestation.recipients} == {
        HOSTED: 1,
        HOUSE: 1,
    }
    assert attestation.disclosure[f"judge_{HOUSE}_findings"] == "1"
    usage = read_usage(state, str(found.outcome.scan.id))
    assert usage["provider"] == HOSTED
    assert [each["provider"] for each in usage["judges"]] == [HOUSE]


def test_a_judge_without_a_usable_adapter_is_named(two: TwoModels) -> None:
    two.house.unusable = True
    found = panel(two)
    assert summary(found).decision is True
    assert {each.provider: each.failure for each in summary(found).models}[HOUSE] == "not_asked"
    notices = read_notices(Path(found.outcome.state_dir), str(found.outcome.scan.id))
    assert [each.code for each in notices if HOUSE in each.message] == ["judge_not_asked"]
    gc.collect()
    assert stages._PANEL == {}


def test_two_judges_that_cannot_be_asked_are_both_named(two: TwoModels) -> None:
    two.house.unusable = two.third.unusable = True
    found = panel(two, {"consensus_models": [HOUSE, THIRD]})
    notices = read_notices(Path(found.outcome.state_dir), str(found.outcome.scan.id))
    (kept,) = [each.message for each in notices if each.code == "judge_not_asked"]
    assert HOUSE in kept and f"Provider {THIRD} " in kept


def test_reused_answers_of_a_judge_are_in_the_notice_of_the_scan(tmp_path: Path) -> None:
    def reviewed(name: str, hits: int, sent: int) -> Any:
        usage = {"provider": name, "cache_hits": hits, "requests": sent}
        quiet = SimpleNamespace(notices=(), timed=0, tokens_reported=0)
        return SimpleNamespace(usage=usage, managed=quiet)

    scan = new_scan_id()
    judges = [reviewed(HOUSE, 2, 0), reviewed(THIRD, 0, 4)]
    _record_usage(tmp_path, scan, None, reviewed(HOSTED, 0, 3), judges)
    (reused,) = read_notices(tmp_path, scan)
    assert reused == answers_reused(2, 7)
    assert reused_answers(tmp_path, scan) == 2
