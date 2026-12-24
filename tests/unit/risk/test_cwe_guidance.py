"""MITRE's guidance on which CWE may name a weakness, applied to findings and to model answers."""

from pathlib import Path

import pytest

from codekavach.config.models.root import Settings
from codekavach.core.cwe import CweList, PublishedCwe, load_cwe_list
from codekavach.llm.defence.cwe import filter_cwes
from codekavach.report.model.build import build_report_document
from codekavach.report.render.html import render_html
from codekavach.risk.cwe import CweMapping, CweOrigin, settle
from codekavach.risk.details import RatingDetails
from tests.support.factories import make_candidate, make_scan
from tests.unit.risk.test_risk_settings import confirmed, rate


@pytest.fixture(scope="module")
def published() -> CweList:
    found = load_cwe_list()
    assert found is not None
    return found


@pytest.mark.parametrize(
    ("cwe", "expected"),
    [
        (89, 89),  # allowed
        (862, 862),  # allowed with review
        (769, 774),  # deprecated: MITRE names one replacement
        (534, 532),
        (300, 923),  # discouraged without one: the closest ancestor that may be used
        (284, None),  # a pillar: which of its children applies is not known
        (16, None),  # a category
        (99999, None),  # not a CWE
    ],
)
def test_a_number_becomes_another_only_where_the_answer_is_certain(
    published: CweList, cwe: int, expected: int | None
) -> None:
    assert published.nearest_mappable(cwe) == expected


def test_every_replacement_may_be_used_and_is_suggested_or_broader(published: CweList) -> None:
    for cwe, entry in published.entries.items():
        used = published.nearest_mappable(cwe)
        if used is None or used == cwe:
            continue
        assert not entry.mappable and published.entries[used].mappable
        assert published.suggested(cwe) == (used,) or used in published.ancestors(cwe)


def test_a_circle_in_the_hierarchy_ends_the_search() -> None:
    circle = CweList(
        "1",
        {
            1: PublishedCwe(1, "class", "discouraged", (2,)),
            2: PublishedCwe(2, "class", "discouraged", (1,)),
        },
    )
    assert circle.nearest_mappable(1) is None
    assert circle.ancestors(1) == {2}


@pytest.mark.parametrize(
    ("named", "origin", "kept"),
    [
        ((284,), "engine", (284,)),
        ((284,), "rule", (284,)),
        ((284,), "model", ()),
        ((284, 862), "engine", (862,)),
        ((284, 862), "model", (862,)),
        ((769,), "engine", (774,)),
        ((16, 79), "model", (79,)),
        ((79, 89), "rule", (79, 89)),
        ((), "engine", ()),
    ],
)
def test_the_weaknesses_of_a_finding(
    published: CweList, named: tuple[int, ...], origin: CweOrigin, kept: tuple[int, ...]
) -> None:
    used, rows = settle(named, published, origin=origin)
    assert used == kept
    assert tuple(row.cwe for row in rows) == named


@pytest.mark.parametrize(
    ("engine", "origin", "who"),
    [("bandit", "engine", "The scanner"), ("codekavach-rules", "rule", "The rule")],
)
def test_the_finding_records_the_verdict_and_the_report_says_it(
    tmp_path: Path, engine: str, origin: CweOrigin, who: str
) -> None:
    finding, _ = rate(tmp_path, make_candidate(cwe=(284,), engine=engine))
    details = RatingDetails.from_finding(finding)
    assert finding.cwe == (284,)
    (row,) = details.cwe_mapping
    assert (row.cwe, row.origin, row.usage, row.used) == (284, origin, "discouraged", 284)
    assert {862, 863} <= set(row.suggested) and details.cwe_catalogue == "5.1"
    page = render_html(build_report_document(make_scan(), [finding], Settings()))
    assert f"{who} named CWE-284, which is discouraged by MITRE" in page

    corrected, _ = rate(tmp_path, make_candidate(cwe=(769,), engine=engine))
    assert corrected.cwe == (774,)
    page = render_html(build_report_document(make_scan(), [corrected], Settings()))
    assert "CWE-774 is recorded instead" in page

    usual, _ = rate(tmp_path, make_candidate(cwe=(89,), engine=engine))
    page = render_html(build_report_document(make_scan(), [usual], Settings()))
    assert "CWE mapping" not in page


def test_a_vague_number_from_the_model_is_not_recorded(tmp_path: Path) -> None:
    verdict = confirmed().evolve(cwe=(284, 862))
    finding, _ = rate(tmp_path, make_candidate(cwe=()), verdict=verdict)
    assert finding.cwe == (862,)
    first, second = RatingDetails.from_finding(finding).cwe_mapping
    assert first == CweMapping(
        cwe=284, origin="model", usage="discouraged", used=862, suggested=first.suggested
    )
    assert (second.cwe, second.origin) == (862, "model")


def test_the_model_filter_uses_the_published_guidance() -> None:
    assert filter_cwes((79, 79, 123456)) == (79,)
    assert filter_cwes((284, 16, 710)) == ()
    assert filter_cwes((769,)) == (774,)
    assert filter_cwes((284, 16), trusted=(284,)) == (284,), "the rule's own number is kept"


def test_without_the_list_only_the_numbers_of_the_rule_are_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CODEKAVACH_DATA_DIR", str(tmp_path))
    assert load_cwe_list() is None
    assert filter_cwes((79, 89), trusted=(89,)) == (89,)
