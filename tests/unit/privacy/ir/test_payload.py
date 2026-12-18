"""The L4 payload and its trusted-side record (E27-02)."""

from pathlib import Path

import pytest

from codekavach.core.models import PrivacyLevel
from codekavach.core.models.canonical import sha256_hex
from codekavach.privacy.ir.payload import FactRecord, build_l4_payload
from codekavach.privacy.ir.questions import render_l4_text
from codekavach.privacy.ir.schema import AbstractionError, FactIndex
from codekavach.privacy.policy.decision import PolicyDecision
from tests.support.factories import make_candidate
from tests.support.golden import assert_matches_golden
from tests.unit.privacy.ir.test_render import BUNDLE


def decision(level: PrivacyLevel = PrivacyLevel.L4, *, never_send: bool = False) -> PolicyDecision:
    return PolicyDecision(
        level=level, never_send=never_send, classifications=(), contributions=(), policy_hash="h"
    )


def test_the_l4_payload() -> None:
    candidate = make_candidate(cwe=(89,), taint_path=None)
    payload = build_l4_payload(BUNDLE, candidate, decision(), rule="python.sqli.cursor-execute")
    assert payload.level is PrivacyLevel.L4
    assert payload.slice_id is None
    assert payload.line_map == ()
    assert payload.placeholders == ()
    assert payload.payload_hash == sha256_hex(render_l4_text(BUNDLE))
    assert payload.facts is not None
    assert payload.facts.sink_family == "sql_execute"
    assert payload.facts.strategy == "abstract_facts"
    assert payload.facts.question == "injection.v1"  # the template asked, for the report


@pytest.mark.parametrize(
    "refused", [decision(PrivacyLevel.L3), decision(never_send=True)], ids=["l3", "never-send"]
)
def test_the_payload_is_refused_outside_l4(refused: PolicyDecision) -> None:
    with pytest.raises(AbstractionError):
        build_l4_payload(BUNDLE, make_candidate(cwe=(89,), taint_path=None), refused)


def test_an_unsupported_question_set_is_refused() -> None:
    with pytest.raises(AbstractionError):
        build_l4_payload(
            BUNDLE, make_candidate(cwe=(89,), taint_path=None), decision(), question_set_version=2
        )


def test_the_record_never_prints_its_index() -> None:
    candidate = make_candidate(cwe=(89,), taint_path=None)
    index = FactIndex(bundle_hash=BUNDLE.bundle_hash(), locations=())
    record = FactRecord(candidate_id=candidate.id, bundle=BUNDLE, index=index)
    assert repr(record) == f"FactRecord({candidate.id}, facts=5)"


def test_the_worked_example_text_is_pinned() -> None:
    """The exact text an L4 payload carries for the worked example in privacy-level-l4.md."""
    golden = Path(__file__).parent / "golden" / "l4_injection_v1.txt"
    assert_matches_golden(render_l4_text(BUNDLE, question_set_version=1), golden)
