"""A review without a verdict reads as undecided in every format, never as an all-clear (E23-03)."""

import io
import json
from pathlib import Path

from docx import Document

from codekavach.config import Settings
from codekavach.core.models.enums import Confidence, ContextKind, PrivacyLevel
from codekavach.core.models.finding import Finding, ReviewContextRequest
from codekavach.core.models.summary import EgressTotals, ScanSummary
from codekavach.core.models.verdict import ConsensusSummary, SampleVote
from codekavach.report.model import build_report_document
from codekavach.report.model.document import ReportDocument
from codekavach.report.render.docx import DocxRenderer
from codekavach.report.render.html import render_html
from codekavach.report.render.json import build_json
from codekavach.report.render.markdown import build_markdown
from codekavach.report.render.sarif import build_sarif
from codekavach.server.insights import consensus, llm_runs, verdict_word
from codekavach.server.results import _verdict as api_verdict
from tests.support.factories import make_finding, make_scan
from tests.support.golden import assert_matches_golden

LABEL = "Undecided, needs human review"
NEED = "the callers of load_account: Who may <b>call</b> it?"
GOLDEN = Path(__file__).resolve().parents[2] / "golden" / "report" / "undecided_finding.md"


def undecided(**changes: object) -> Finding:
    asked = ReviewContextRequest(
        kind=ContextKind.CALLER, symbol="load_account", reason="Who may <b>call</b> it?"
    )
    plain = make_finding()
    given: dict[str, object] = {
        "is_vulnerable": None,
        "confidence": Confidence.LOW,
        "context_requests": (asked,),
        **changes,
    }
    review = plain.provenance.llm_reviews[0].model_copy(update=given)
    provenance = plain.provenance.model_copy(update={"llm_reviews": (review,)})
    return plain.model_copy(update={"provenance": provenance})


def document(finding: Finding) -> ReportDocument:
    summary = ScanSummary.from_findings(
        (finding,),
        files_scanned=1,
        lines_scanned=10,
        candidates_total=1,
        candidates_reviewed_by_llm=1,
        egress=EgressTotals.empty(),
        duration_seconds=0.0,
    )
    scan = make_scan().model_copy(update={"summary": summary})
    return build_report_document(scan, (finding,), Settings())


def test_every_format_says_undecided_and_what_the_model_needed() -> None:
    doc = document(undecided())
    html = render_html(doc)
    assert LABEL in html and "Assessed not vulnerable" not in html
    assert "the callers of load_account" in html and "<b>call</b>" not in html
    markdown = build_markdown(doc)
    assert LABEL in markdown and "the callers of load" in markdown
    (result,) = build_sarif(doc)["runs"][0]["results"]
    assert result["properties"]["llm_is_vulnerable"] is None
    assert result["properties"]["llm_verdict"] == LABEL
    assert result["properties"]["llm_needs"] == [NEED]
    (row,) = build_json(doc)["findings"]
    assert row["verdict"]["is_vulnerable"] is None and row["verdict"]["needs"] == [NEED]


def test_the_word_report_says_it_too(tmp_path: Path) -> None:
    written = DocxRenderer().render(document(undecided()), tmp_path / "report.docx")
    text = "\n".join(p.text for p in Document(io.BytesIO(written.read_bytes())).paragraphs)
    assert LABEL in text and NEED in text


def test_the_finding_block_matches_its_golden_file() -> None:
    markdown = build_markdown(document(undecided()))
    start = markdown.index("### CK-")
    block = markdown[start : markdown.index("\n## ", start)]
    assert_matches_golden(block.strip() + "\n", GOLDEN)


def test_the_limitations_count_an_abstention_at_any_level() -> None:
    (code,) = [i for i in document(undecided()).limitations if "no verdict" in i.statement]
    assert "on 1 of the" in code.statement and "L4" not in code.statement
    facts = undecided(level=PrivacyLevel.L4, context_requests=(), missing_facts=("sanitiser",))
    (abstract,) = [i for i in document(facts).limitations if "no verdict" in i.statement]
    assert "sanitiser (1)" in abstract.statement


def test_an_answer_from_the_cache_says_so() -> None:
    cached = document(undecided(from_cache=True, ledger_seq=None))
    assert "answered from cache" in render_html(cached)
    assert "answered from cache" in build_markdown(cached)
    assert "ledger entry #" in render_html(document(undecided(ledger_seq=0)))


def test_the_api_keeps_the_missing_verdict_and_what_was_asked() -> None:
    data = json.loads(undecided().model_dump_json())
    shown = api_verdict(data)
    assert shown is not None and shown["is_vulnerable"] is None
    assert shown["needs"][0]["symbol"] == "load_account"
    assert verdict_word(data) == "uncertain"
    votes = consensus(data, llm_runs(data, []))
    assert votes is not None and (votes["abstained"], votes["votes_safe"]) == (1, 0)


def split_vote() -> Finding:
    votes = tuple(
        SampleVote(
            is_vulnerable=said,
            confidence=Confidence.HIGH,
            role="second_look" if seq == 3 else "sample",
            ledger_seq=seq,
        )
        for seq, said in enumerate((False, False, True, True))
    )
    return undecided(
        consensus=ConsensusSummary(votes=votes, decision=None, tie=True, second_look="disagreed")
    )


def test_every_format_says_how_the_answers_voted(tmp_path: Path) -> None:
    doc = document(split_vote())
    said = "2 of 4 runs: vulnerable, 2 of 4 runs: not vulnerable; a second look from the other side"
    assert said in render_html(doc) and said in build_markdown(doc)
    (result,) = build_sarif(doc)["runs"][0]["results"]
    assert said in result["properties"]["llm_votes"]
    (row,) = build_json(doc)["findings"]
    assert said in row["verdict"]["votes"]
    written = DocxRenderer().render(doc, tmp_path / "report.docx")
    text = "\n".join(p.text for p in Document(io.BytesIO(written.read_bytes())).paragraphs)
    assert said in text


def test_the_api_lists_every_run_with_its_own_ledger_entry() -> None:
    data = json.loads(split_vote().model_dump_json())
    runs = llm_runs(data, [])
    assert [run["ledger_seq"] for run in runs] == [0, 1, 2, 3]
    assert [run["role"] for run in runs][-1] == "second_look"
    votes = consensus(data, runs)
    assert votes is not None
    assert (votes["samples"], votes["votes_vulnerable"], votes["votes_safe"]) == (4, 2, 2)
    assert votes["tie"] is True and votes["second_look"] == "disagreed"
