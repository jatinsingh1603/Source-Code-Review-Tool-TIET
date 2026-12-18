"""Report charts: golden SVG, determinism, alt text and data tables (E31-01)."""

import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections.abc import Callable
from pathlib import Path

import pytest

from codekavach.report.render import charts
from codekavach.report.render.charts import (
    TREND_PLACEHOLDER,
    UNNAMED_WEAKNESS,
    TableBlock,
    chart_alt_text,
    chart_data_table,
    cwe_top_n,
    render_chart,
    risk_matrix,
    severity_distribution,
    trend,
)
from tests.support.golden import assert_matches_golden

GOLDEN = Path(__file__).parents[3] / "golden" / "report" / "render" / "charts"
SVG_NS = "{http://www.w3.org/2000/svg}"
ALLOWED_ELEMENTS = frozenset(
    {"svg", "g", "rect", "circle", "line", "polyline", "path", "text", "tspan", "title", "desc"}
)

# Synthetic series only.
SEVERITY = (("critical", 1), ("high", 4), ("medium", 0), ("low", 2), ("info", 0))
CWE = (
    ("79", "Improper Neutralization of Input During Web Page Generation", 5),
    ("CWE-89", "SQL Injection", 3),
    ("798", None, 3),
    ("22", "Path Traversal", 1),
)
MATRIX = {(5, 4): 2, (2, 1): 1, (3, 3): 4}
TREND = (("scan-1", 9), ("scan-2", 7), ("scan-3", 7), ("scan-4", 3))

CHARTS: dict[str, Callable[[], str]] = {
    "severity_distribution": lambda: severity_distribution(SEVERITY),
    "severity_distribution_monochrome": lambda: severity_distribution(SEVERITY, style="monochrome"),
    "cwe_top_n": lambda: cwe_top_n(CWE),
    "risk_matrix": lambda: risk_matrix(MATRIX),
    "risk_matrix_monochrome": lambda: risk_matrix(MATRIX, style="monochrome"),
    "trend": lambda: trend(TREND),
    "trend_placeholder": lambda: trend(TREND[:1]),
    "donut": lambda: charts.donut(SEVERITY),
    "severity_chart": lambda: charts.severity_chart(SEVERITY),
}


def _elements(svg: str) -> list[ET.Element]:
    return list(ET.fromstring(svg).iter())  # noqa: S314 - our own generated output


def _texts(svg: str) -> list[str]:
    return [el.text or "" for el in _elements(svg) if el.tag == f"{SVG_NS}text"]


@pytest.mark.parametrize("name", sorted(CHARTS))
def test_each_chart_matches_its_golden_file(name: str) -> None:
    assert_matches_golden(CHARTS[name](), GOLDEN / f"{name}.svg")


@pytest.mark.parametrize("name", sorted(CHARTS))
def test_each_chart_is_a_standalone_accessible_svg(name: str) -> None:
    svg = CHARTS[name]()
    root = ET.fromstring(svg)  # noqa: S314 - our own generated output
    assert root.tag == f"{SVG_NS}svg"
    assert root.get("role") == "img"
    assert root.get("viewBox") and root.get("width") and root.get("height")
    title = root.find(f"{SVG_NS}title")
    desc = root.find(f"{SVG_NS}desc")
    assert title is not None and title.text
    assert desc is not None and desc.text and any(char.isdigit() for char in desc.text)
    tags = {el.tag.removeprefix(SVG_NS) for el in root.iter()}
    assert tags <= ALLOWED_ELEMENTS, tags - ALLOWED_ELEMENTS


@pytest.mark.parametrize("name", sorted(CHARTS))
def test_no_system_font_comment_id_or_date_reaches_the_output(name: str) -> None:
    svg = CHARTS[name]()
    for banned in ("Helvetica", "Arial", "<!--", " id=", "href", "url("):
        assert banned not in svg
    assert not re.search(r"\d{4}-\d{2}-\d{2}", svg)
    assert set(re.findall(r'font-family="([^"]*)"', svg)) == {"sans-serif"}
    for number in re.findall(r"\d+\.\d+", svg):
        assert len(number.split(".")[1]) <= 2, number


def test_output_is_identical_in_process_and_in_a_fresh_interpreter() -> None:
    first = {name: build() for name, build in CHARTS.items()}
    second = {name: build() for name, build in CHARTS.items()}
    assert first == second
    script = (
        "import sys\n"
        "from codekavach.report.render.charts import severity_distribution, trend, risk_matrix\n"
        f"sys.stdout.write(severity_distribution({SEVERITY!r}) + '\\n')\n"
        f"sys.stdout.write(trend({TREND!r}) + '\\n')\n"
        f"sys.stdout.write(risk_matrix({MATRIX!r}))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        check=True,
        timeout=60,
        env={"PYTHONHASHSEED": "random", "PATH": ""},
    )
    expected = "\n".join(
        (first["severity_distribution"], first["trend"], first["risk_matrix"])
    ).encode()
    assert result.stdout == expected


def test_zero_count_severities_are_still_drawn_with_a_zero_label() -> None:
    svg = severity_distribution((("high", 2),))
    texts = _texts(svg)
    for label in ("Critical", "High", "Medium", "Low", "Info"):
        assert label in texts
    assert texts.count("0") == 4
    bars = [el for el in _elements(svg) if el.tag == f"{SVG_NS}rect"]
    assert len(bars) == 5


def test_an_unknown_severity_is_refused() -> None:
    with pytest.raises(ValueError, match="unknown severity"):
        severity_distribution((("severe", 1),))


def test_an_empty_risk_matrix_cell_is_drawn_blank_with_a_zero_tooltip() -> None:
    svg = risk_matrix({(5, 5): 1})
    cells = [el for el in _elements(svg) if el.tag == f"{SVG_NS}rect"]
    assert len(cells) == 25
    tips = [el.findtext(f"{SVG_NS}title") or "" for el in cells]
    assert "Likelihood 1, impact 1 (info): 0 finding(s)" in tips
    dots = [el for el in _elements(svg) if el.tag == f"{SVG_NS}circle"]
    assert len(dots) == 1


def test_a_weakness_without_a_name_falls_back_to_its_id() -> None:
    svg = cwe_top_n((("798", None, 2), ("", None, 1)))
    texts = _texts(svg)
    assert "CWE-798" in texts and UNNAMED_WEAKNESS in texts
    table = chart_data_table("cwe", (("798", None, 2),))
    assert table.rows == (("CWE-798", UNNAMED_WEAKNESS, "2"),)


def test_cwe_rows_are_sorted_by_count_then_id_and_cut_to_n() -> None:
    table = chart_data_table("cwe", CWE, n=3)
    assert [row[0] for row in table.rows] == ["CWE-79", "CWE-89", "CWE-798"]
    svg = cwe_top_n(CWE, n=2)
    assert sum(1 for el in _elements(svg) if el.tag == f"{SVG_NS}rect") == 2
    with pytest.raises(ValueError, match="at least 1"):
        cwe_top_n(CWE, n=0)


def test_a_trend_of_fewer_than_two_scans_is_a_placeholder() -> None:
    for series in ((), TREND[:1]):
        svg = trend(series)
        assert TREND_PLACEHOLDER in _texts(svg)
        assert "polyline" not in svg
    assert "polyline" in trend(TREND)


def test_monochrome_draws_greys_and_keeps_the_text_labels() -> None:
    colour = severity_distribution(SEVERITY)
    mono = severity_distribution(SEVERITY, style="monochrome")
    fills = set(re.findall(r'fill="(#[0-9a-f]{6})"', mono))
    assert all(fill[1:3] == fill[3:5] == fill[5:7] for fill in fills), fills
    assert _texts(mono) == _texts(colour)
    with pytest.raises(ValueError, match="chart style"):
        severity_distribution(SEVERITY, style="sepia")


def test_alt_text_states_the_numbers() -> None:
    assert chart_alt_text("severity", SEVERITY) == (
        "Findings by severity: 1 critical, 4 high, 0 medium, 2 low, 0 info."
    )
    assert "CWE-798 3" in chart_alt_text("cwe", CWE)
    assert "likelihood 5 and impact 4: 2" in chart_alt_text("risk_matrix", MATRIX)
    assert chart_alt_text("trend", TREND).endswith("scan-1 9, scan-2 7, scan-3 7, scan-4 3.")
    assert "not enough scans" in chart_alt_text("trend", ())
    for kind, series in (
        ("severity", ()),
        ("donut", ()),
        ("cwe", ()),
        ("risk_matrix", {}),
        ("trend", ()),
    ):
        assert chart_alt_text(kind, series)
    with pytest.raises(ValueError, match="unknown chart kind"):
        chart_alt_text("pie", ())


def test_data_tables_hold_exactly_the_numbers_of_the_series() -> None:
    severity = chart_data_table("severity", SEVERITY)
    assert isinstance(severity, TableBlock)
    assert [(name.lower(), int(count)) for name, count in severity.rows] == list(SEVERITY)
    cwe = chart_data_table("cwe", CWE)
    assert sorted(int(row[2]) for row in cwe.rows) == sorted(count for *_, count in CWE)
    matrix = chart_data_table("risk_matrix", MATRIX)
    assert len(matrix.rows) == 5 and len(matrix.headers) == 6
    found = {
        (int(row[0]), impact): int(row[impact])
        for row in matrix.rows
        for impact in range(1, 6)
        if row[impact] != "0"
    }
    assert found == MATRIX
    series = chart_data_table("trend", TREND)
    assert tuple((label, int(count)) for label, count in series.rows) == TREND
    with pytest.raises(ValueError, match="unknown chart kind"):
        chart_data_table("pie", ())


def test_a_table_row_must_fit_its_headers() -> None:
    with pytest.raises(ValueError, match="one cell per header"):
        TableBlock(caption="x", headers=("a", "b"), rows=(("1",),))


def test_text_is_escaped() -> None:
    svg = cwe_top_n((("1", '<script>&"', 1),))
    assert "<script>" not in svg
    ET.fromstring(svg)  # noqa: S314 - still well-formed


def test_render_chart_dispatches_every_kind() -> None:
    series = {
        "severity": SEVERITY,
        "donut": SEVERITY,
        "cwe": CWE,
        "risk_matrix": MATRIX,
        "trend": TREND,
    }
    assert set(series) == set(charts.CHART_KINDS)
    for kind, data in series.items():
        assert render_chart(kind, data).startswith("<svg ")
    with pytest.raises(ValueError, match="unknown chart kind"):
        render_chart("pie", ())
