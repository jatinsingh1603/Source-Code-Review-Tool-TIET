"""Findings that may not leave are reviewed on the client's network and nowhere else (E25, I4)."""

from pathlib import Path
from typing import Any

import pytest

from codekavach.core.models.enums import EgressOutcome, PrivacyLevel
from codekavach.core.models.verdict import CandidateVerdict, ReviewHint
from codekavach.core.pipeline import keys
from codekavach.core.store.usage import read_usage
from codekavach.privacy.attestation import build_attestation
from codekavach.privacy.policy.records import PolicyDecisionRow
from codekavach.report.model.build import summarise_ledger
from tests.support.cli_fixtures import Cli
from tests.support.context_scan import ContextScan, write_project
from tests.support.two_models import FILES, HOSTED, HOUSE, Model, TwoModels, answer, asked, by_path

pytestmark = pytest.mark.privacy
CORE, SHOP, SEALED = "vault_core/ledger.py", "shop/orders.py", "sealed/keys.py"
FIRST = {"routing": "local_first"}


@pytest.fixture
def two(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TwoModels:
    return TwoModels.of(tmp_path, monkeypatch)


def test_l0_goes_to_the_local_model_only_and_never_send_to_nobody(two: TwoModels) -> None:
    found = two.scan()
    assert asked(found) == {CORE: [HOUSE], SHOP: [HOSTED]}
    assert len(two.house.prompts) == len(two.hosted.prompts) == 1
    assert not any("position" in text for text in two.hosted.prompts)
    ids = by_path(found)
    rows = {
        str(r.candidate_id): r
        for r in found.store.get_list(keys.POLICY_DECISIONS, PolicyDecisionRow)
    }
    core, shop, sealed = rows[ids[CORE]], rows[ids[SHOP]], rows[ids[SEALED]]
    assert (core.on_site, core.withheld, core.level) == (True, False, PrivacyLevel.L1)
    assert (shop.on_site, shop.withheld, shop.level) == (False, False, PrivacyLevel.L3)
    assert (sealed.on_site, sealed.withheld) == (False, True)
    assert by_whom(found) == {
        ids[CORE]: (HOUSE, PrivacyLevel.L1),
        ids[SHOP]: (HOSTED, PrivacyLevel.L3),
    }


def verdicts(found: ContextScan) -> list[CandidateVerdict]:
    return found.store.get_list(keys.VERDICTS_RAW, CandidateVerdict)


def by_whom(found: ContextScan) -> dict[str, tuple[str, PrivacyLevel]]:
    """The provider and the level of the answer that each finding keeps."""
    told = {str(v.candidate_id): v.provenance for v in verdicts(found)}
    return {key: (who.provider, who.level) for key, who in told.items() if who is not None}


def test_without_a_local_provider_nothing_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    two = TwoModels.of(tmp_path, monkeypatch)
    before = two.scan({"local_provider": None})
    assert asked(before) == {SHOP: [HOSTED]}
    plain = two.hosted.prompts[-1]
    after = two.scan()
    assert (
        two.hosted.prompts[-1].split("codekavach_payload")[-1].splitlines()[:6]
        == (plain.split("codekavach_payload")[-1].splitlines()[:6])
    )

    def shape(scan: Any) -> list[tuple[Any, ...]]:
        return [
            (r.provider, r.level, r.payload_hash, r.outcome, r.task)
            for r in scan.ledger()
            if r.provider == HOSTED
        ]

    assert shape(before) == shape(after)


def test_local_first_sends_on_only_what_the_local_model_left_open(two: TwoModels) -> None:
    found = two.scan(FIRST)
    assert asked(found) == {CORE: [HOUSE], SHOP: [HOUSE]}
    assert two.hosted.prompts == []

    two.house = Model(HOUSE, lambda _prompt: answer(None))
    found = two.scan(FIRST)
    assert asked(found) == {CORE: [HOUSE], SHOP: [HOUSE, HOSTED]}
    (sent,) = [r for r in found.ledger(EgressOutcome.SENT) if r.provider == HOSTED]
    assert sent.level is PrivacyLevel.L3
    given = {str(v.candidate_id): v for v in verdicts(found)}
    ids = by_path(found)
    assert by_whom(found)[ids[SHOP]][0] == HOSTED
    assert given[ids[SHOP]].verdict.is_vulnerable is True
    assert by_whom(found)[ids[CORE]][0] == HOUSE  # undecided, and it stays so
    assert given[ids[CORE]].verdict.is_vulnerable is None


@pytest.mark.parametrize("routing", ["by_level", "local_first"])
def test_a_local_model_that_is_down_sends_nothing_out(two: TwoModels, routing: str) -> None:
    two.house.down = True
    found = two.scan({"routing": routing, "max_retries": 0})
    assert HOSTED not in asked(found).get(CORE, [])
    if routing == "local_first":
        assert two.hosted.prompts == []
    codes = {i.item_id: i.error_code for i in found.outcome.result.item_failures}
    assert codes[by_path(found)[CORE]] == "llm_local_unavailable"
    assert found.finding(CORE).status.value == "open"


def test_nothing_the_local_model_says_reaches_the_hosted_one(two: TwoModels) -> None:
    word = "zephyrquartz"
    two.house = Model(HOUSE, lambda _prompt: answer(None, reasoning=f"The {word} is not shown."))
    found = two.scan(FIRST)
    assert two.hosted.prompts
    assert not any(word in prompt for prompt in two.hosted.prompts)
    assert any(word in v.verdict.reasoning for v in verdicts(found))


def test_the_hosted_session_refuses_a_finding_that_must_stay(
    two: TwoModels, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Were the routing wrong, the egress session would still not let the finding go."""
    from codekavach.llm import stages  # noqa: PLC0415

    real = stages._hints
    monkeypatch.setattr(
        stages,
        "_hints",
        lambda ctx: {
            key: ReviewHint.model_validate({**hint.model_dump(), "route": "default"})
            for key, hint in real(ctx).items()
        },
    )
    found = two.scan()
    core = by_path(found)[CORE]
    entries = [r for r in found.ledger() if str(r.candidate_id) == core]
    assert [(r.outcome, r.block_code) for r in entries] == [
        (EgressOutcome.BLOCKED, "level_not_permitted")
    ]
    assert len(two.hosted.prompts) == 1  # the finding in the shop


def test_each_model_has_its_own_budget_and_exposure(two: TwoModels) -> None:
    found = two.scan(privacy={"egress": {"provider_budget_pct": {HOUSE: 0.1}}})
    blocked = [r for r in found.ledger() if r.outcome is EgressOutcome.BLOCKED]
    assert [(r.provider, r.block_code) for r in blocked] == [(HOUSE, "aggregation_budget")]
    assert asked(found) == {SHOP: [HOSTED]}


def test_no_send_and_no_consent_hold_for_the_right_model(two: TwoModels) -> None:
    found = two.scan(consent=False)  # consent is about the hosted model
    assert asked(found) == {CORE: [HOUSE]}
    assert [r.block_code for r in found.ledger(EgressOutcome.BLOCKED)] == ["consent_missing"]
    two.house.prompts.clear()
    dry = two.scan(no_send=True)
    assert asked(dry) == {} and two.house.prompts == []


def test_a_whole_scan_at_l0_is_reviewed_by_the_local_model(two: TwoModels) -> None:
    found = two.scan(privacy={"level": "L0", "min_level": "L0", "paths": []})
    assert asked(found) == {CORE: [HOUSE], SHOP: [HOUSE]}
    assert two.hosted.prompts == []


def test_the_payload_index_holds_every_payload_and_the_ledger_matches(two: TwoModels) -> None:
    from codekavach.core.models.disclosure import PayloadStub  # noqa: PLC0415

    found = two.scan(FIRST)
    known = {s.payload_hash for s in found.store.get_list(keys.PAYLOAD_INDEX, PayloadStub)}
    assert {r.payload_hash for r in found.ledger()} <= known


def test_the_attestation_tells_what_stayed_from_what_was_sent(two: TwoModels) -> None:
    found = two.scan()
    attestation = build_attestation(
        Path(found.outcome.state_dir), str(found.outcome.scan.id), found.settings
    )
    assert attestation.on_site == 1
    assert [(r.provider, r.stayed, r.requests) for r in attestation.recipients] == [
        (HOUSE, True, 1),
        (HOSTED, False, 1),
    ]
    text = attestation.attestation_text
    assert "1 candidate(s) were shown only to the model on the client's own network" in text
    assert "1 to house (stayed inside the trust boundary), 1 to vendor (sent outside" in text
    # What was disclosed counts the payload that left, not the one that stayed.
    figures = attestation.disclosure
    assert (figures["files"], figures["on_site_files"]) == ("1", "1")
    ledger = summarise_ledger(
        Path(found.outcome.state_dir), str(found.outcome.scan.id), found.settings
    )
    assert [name for name, _ in ledger.recipients] == [HOUSE, HOSTED]
    assert "stayed on the client's network" in ledger.recipients[0][1]


def test_the_usage_of_each_model_is_kept_apart(two: TwoModels) -> None:
    found = two.scan()
    usage = read_usage(Path(found.outcome.state_dir), str(found.outcome.scan.id))
    assert (usage["provider"], usage["on_site"]["provider"]) == (HOSTED, HOUSE)


def test_the_command_line_says_who_reviews_a_file(cli: Cli, tmp_path: Path) -> None:
    root = write_project(tmp_path, FILES)
    env = {"CODEKAVACH_LLM__LOCAL_PROVIDER": "mock"}
    (root / "codekavach.policy.toml").write_text(
        'policy_version = 1\n[[path]]\npattern = "vault_core/**"\nlevel = "L0"\n', encoding="utf-8"
    )
    args = ["privacy", "explain", CORE, "--project", str(root)]
    said = cli([*args, "--json"], env=env).json["data"]
    assert (said["level"], said["route"], said["on_site_provider"]) == ("L0", "local", "mock")
    assert "reviewed only by mock on your network, at L1" in cli(args, env=env).stdout
    args[2] = SHOP
    assert cli([*args, "--json"], env=env).json["data"]["route"] == "default"
