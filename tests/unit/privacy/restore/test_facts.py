"""Restoring an L4 verdict from its fact record (E27-02)."""

import pytest

from codekavach.core.models.enums import Confidence, ContextKind
from codekavach.core.models.ids import new_candidate_id
from codekavach.core.models.location import Location
from codekavach.core.models.verdict import ContextRequest, LLMVerdict
from codekavach.privacy.ir.payload import FactRecord, build_l4_payload
from codekavach.privacy.ir.render import fact_line_numbers
from codekavach.privacy.ir.schema import FactIndex
from codekavach.privacy.restore.errors import RestoreError
from codekavach.privacy.restore.facts import restore_abstract
from tests.support.factories import make_candidate
from tests.unit.privacy.ir.test_payload import decision
from tests.unit.privacy.ir.test_render import BUNDLE

CANDIDATE = make_candidate(cwe=(89,), taint_path=None)
SOURCE = Location(path="app/views.py", start_line=10, end_line=10)
SINK = Location(path="app/views.py", start_line=14, end_line=14)
RECORD = FactRecord(
    candidate_id=CANDIDATE.id,
    bundle=BUNDLE,
    index=FactIndex(bundle_hash=BUNDLE.bundle_hash(), locations=(("f1", SOURCE), ("f2", SINK))),
)
PAYLOAD = build_l4_payload(BUNDLE, CANDIDATE, decision())
LINE = {fact: line for line, fact in fact_line_numbers(BUNDLE).items()}


def verdict(**overrides: object) -> LLMVerdict:
    base: dict[str, object] = {
        "is_vulnerable": True,
        "confidence": Confidence.HIGH,
        "cwe": (89,),
        "reasoning": "The parameter reaches the query unchanged.",
        "impact": "",
        "remediation": "Bind the value as a parameter.",
        "cited_lines": (LINE["f1"], LINE["f2"], LINE["f3"]),
    }
    base.update(overrides)
    return LLMVerdict.model_validate(base)


def test_cited_facts_map_to_the_locations_the_extractor_recorded() -> None:
    restored = restore_abstract(verdict(), PAYLOAD, RECORD)
    assert not restored.verdict_dropped and restored.is_vulnerable is True
    assert restored.cited_locations == (SOURCE, SINK)  # f3 has no location of its own
    assert restored.dropped_claims == ()


def test_the_rendered_lines_match_the_payload_text() -> None:
    lines = PAYLOAD.text.expose().splitlines()
    for number, fact in fact_line_numbers(BUNDLE).items():
        assert lines[number - 1].startswith(f"{fact} ")


def test_a_line_that_states_no_fact_is_dropped_as_unmappable() -> None:
    restored = restore_abstract(verdict(cited_lines=(1, LINE["f2"], 400)), PAYLOAD, RECORD)
    assert restored.cited_locations == (SINK,)
    assert restored.restore_stats.unmappable_lines == 2


def test_a_decision_that_cites_no_stated_fact_is_dropped() -> None:
    restored = restore_abstract(verdict(cited_lines=(1, 2)), PAYLOAD, RECORD)
    assert restored.verdict_dropped and restored.is_vulnerable is None


def test_a_made_up_pseudonym_drops_its_sentence_and_the_primary_one_drops_the_verdict() -> None:
    kept = restore_abstract(
        verdict(reasoning="The input is unsanitised. It flows into fn_3."), PAYLOAD, RECORD
    )
    assert kept.reasoning == "The input is unsanitised."
    assert kept.restore_stats.unknown_pseudonyms == 1
    dropped = restore_abstract(verdict(reasoning="fn_3 builds the query."), PAYLOAD, RECORD)
    assert dropped.verdict_dropped


def test_an_abstention_is_kept_with_its_missing_fact_kinds() -> None:
    abstained = verdict(
        is_vulnerable=None,
        cited_lines=(),
        remediation="",
        needs_context=(ContextRequest(kind=ContextKind.OTHER, symbol="guard", reason="missing"),),
    )
    restored = restore_abstract(abstained, PAYLOAD, RECORD)
    assert not restored.verdict_dropped and restored.is_vulnerable is None
    assert [item.symbol for item in restored.needs_context] == ["guard"]


def test_a_record_of_another_candidate_or_bundle_is_refused() -> None:
    wrong = RECORD.model_copy(update={"candidate_id": new_candidate_id()})
    with pytest.raises(RestoreError):
        restore_abstract(verdict(), PAYLOAD, wrong)
    stale = RECORD.model_copy(update={"index": FactIndex(bundle_hash="0" * 64)})
    with pytest.raises(RestoreError):
        restore_abstract(verdict(), PAYLOAD, stale)
