"""The model-assisted executive summary: used only when it passes the checks (E30-03, E23-02)."""

import pytest

from codekavach.config import Settings
from codekavach.core.models.enums import PrivacyLevel
from codekavach.privacy.egress.facts_payload import (
    FACT_LINE,
    FactLineRejectedError,
    facts_payload,
)
from codekavach.report.model import build_report_document
from codekavach.report.narrative.llm import (
    SUMMARY_EMPTY,
    SUMMARY_TOO_LONG,
    ModelSummary,
    allowed_numbers,
    apply_model_summary,
    normalise,
)
from codekavach.report.narrative.summary_facts import build_summary_facts
from tests.support.factories import make_finding, make_scan, make_summary

GOOD = ModelSummary(
    headline="The review found one serious weakness that needs attention.",
    summary="One high finding concerns database queries built from request data.",
    top_risks=("Customer records could be read by an attacker.",),
    next_steps=("Use parameterised queries throughout.",),
    ledger_seq=7,
)


def document(summary: ModelSummary | None, max_words: int = 250):  # type: ignore[no-untyped-def]
    settings = Settings.model_validate({"reporting": {"narrative": {"max_words": max_words}}})
    return build_report_document(make_scan(), (make_finding(),), settings, model_summary=summary)


def test_a_passing_summary_is_added_after_the_overview_with_its_ledger_entry() -> None:
    doc = document(GOOD)
    ids = [block.id for block in doc.executive]
    assert ids[:2] == ["overview", "model_summary"]
    block = doc.executive[1]
    assert block.provenance == "llm" and block.ledger_seq == 7
    assert block.template_version is None and block.template_hash is None
    assert block.paragraphs[0] == GOOD.headline
    assert not any(item.kind == "narrative_fallback" for item in doc.limitations)
    assert {view.report_id for view in doc.views} == {
        view.report_id for view in document(None).views
    }  # the narrative never adds, removes or reclassifies a finding


@pytest.mark.parametrize(
    ("summary", "reason"),
    [
        (ModelSummary(failure="egress_blocked", block_code="vault_original"), "egress_blocked"),
        (GOOD.model_copy(update={"summary": "See app/db.py for the 42 queries."}), "summary_has"),
        (GOOD.model_copy(update={"summary": "Call run_query(x) first."}), "summary_has_call"),
        (GOOD.model_copy(update={"summary": "Visit https://example.invalid now."}), "url"),
        (GOOD.model_copy(update={"summary": "Fix CK-2026-999 first."}), "unknown_finding"),
        (GOOD.model_copy(update={"summary": "   "}), SUMMARY_EMPTY),
    ],
)
def test_a_failing_summary_keeps_the_template_and_states_the_reason(
    summary: ModelSummary, reason: str
) -> None:
    doc = document(summary)
    assert [block.provenance for block in doc.executive] == ["template"] * len(doc.executive)
    fallback = [item for item in doc.limitations if item.kind == "narrative_fallback"]
    assert len(fallback) == 1 and reason in fallback[0].statement
    if summary.block_code:
        assert summary.block_code in fallback[0].statement


def test_a_summary_over_the_word_limit_is_rejected() -> None:
    long = GOOD.model_copy(update={"summary": "word " * 60})
    doc = document(long, max_words=50)
    assert any(SUMMARY_TOO_LONG in item.statement for item in doc.limitations)


def test_counts_the_facts_state_are_allowed_and_others_are_not() -> None:
    doc = document(None)
    facts_numbers = allowed_numbers(doc.facts)
    assert doc.facts.total in facts_numbers
    blocks, fallback = apply_model_summary(
        doc.executive,
        GOOD.model_copy(update={"summary": f"There are {doc.facts.total} findings."}),
        doc.facts,
        report_ids=[view.report_id for view in doc.views],
        max_words=250,
    )
    assert fallback is None and blocks[1].id == "model_summary"


def test_normalise_drops_hidden_characters_and_replaces_controls() -> None:
    assert normalise("a\u202eb\u200b  c\x07d") == "ab c\ufffdd"


def test_the_fact_lines_of_a_summary_fit_the_closed_shape_and_build_an_l4_payload() -> None:
    facts = build_summary_facts(make_summary(), privacy_level="L2", tool_version="0.9.0")
    assert all(FACT_LINE.fullmatch(line) for line in facts.as_lines())
    payload = facts_payload(facts.as_lines())
    assert payload.level is PrivacyLevel.L4 and payload.slice_id is None
    assert payload.text.expose().splitlines() == list(facts.as_lines())


@pytest.mark.parametrize(
    "line",
    [
        "files scanned: app/db.py",
        "privacy level: L2; DROP",
        "findings fetchUser: 3",
        "Findings critical: 1",
        "def handler(request): 1",
        "files scanned: 1.0.0",
    ],
)
def test_a_line_of_another_shape_is_refused_before_anything_is_built(line: str) -> None:
    with pytest.raises(FactLineRejectedError):
        facts_payload(("files scanned: 1", line))


def test_no_lines_or_too_many_are_refused() -> None:
    with pytest.raises(FactLineRejectedError):
        facts_payload(())
    with pytest.raises(FactLineRejectedError):
        facts_payload(tuple("files scanned: 1" for _ in range(500)))
