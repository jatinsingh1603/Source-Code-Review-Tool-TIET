"""SARIF, JSON, CSV, XLSX and Markdown exports: goldens, limits and injection safety (E31-03)."""

import csv
import gzip
import importlib
import io
import json
import re
import zipfile
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from hypothesis import given
from hypothesis import strategies as st

from codekavach.config.errors import ConfigError
from codekavach.config.models.reporting import (
    CSV_COLUMN_NAMES,
    ReportingSettings,
    SarifSettings,
)
from codekavach.report.model.document import ReportDocument
from codekavach.report.render import renderer_registry
from codekavach.report.render import sarif as sarif_module
from codekavach.report.render.cells import DANGEROUS_PREFIXES, neutralise_cell
from codekavach.report.render.csv import build_csv
from codekavach.report.render.json import FORMAT_VERSION, build_json
from codekavach.report.render.markdown import TRUNCATION_MARKER, build_markdown
from codekavach.report.render.sarif import (
    build_sarif,
    gzipped_size,
    primary_region,
    sarif_uri,
    semantic_version,
)
from tests.support.golden import assert_matches_golden
from tests.unit.report.render.fixture import SYNTHETIC_KEY, document

SCHEMA = Path(__file__).parents[3] / "fixtures" / "sarif" / "sarif-schema-2.1.0.json"
GOLDEN = Path(__file__).parents[3] / "golden" / "report" / "render"
FORMATS = ("sarif", "json", "csv", "xlsx", "markdown")


@pytest.fixture(scope="module")
def doc() -> ReportDocument:
    return document()


def _render(
    doc: ReportDocument, fmt: str, out: Path, settings: ReportingSettings | None = None
) -> Path:
    renderer: Any = renderer_registry().get(fmt)  # the built-ins also take ``context``
    written: Path = renderer.render(doc, out / f"report.{renderer.extension}", context=settings)
    return written


def xlsx_dump(path: Path) -> str:
    """A deterministic text dump of an XLSX: every sheet's cells, formats and validations."""
    lines: list[str] = []
    with zipfile.ZipFile(path) as archive:
        lines.append(archive.read("xl/workbook.xml").decode())
        strings = archive.read("xl/sharedStrings.xml").decode()
        lines.append(strings)
        for name in sorted(archive.namelist()):
            if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", name):
                lines.append(f"== {name}")
                lines.append(archive.read(name).decode())
        lines.append(archive.read("docProps/core.xml").decode())
    return "\n".join(lines) + "\n"


# --- goldens and determinism ----------------------------------------------------------------


@pytest.mark.parametrize("fmt", FORMATS)
def test_each_format_matches_its_golden(
    doc: ReportDocument, fmt: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1767225600")
    out = _render(doc, fmt, tmp_path)
    text = xlsx_dump(out) if fmt == "xlsx" else out.read_text(encoding="utf-8")
    suffix = {"sarif": "sarif.json", "xlsx": "xlsx.txt", "markdown": "markdown.txt"}.get(fmt, fmt)
    assert_matches_golden(text, GOLDEN / f"twelve_findings.{suffix}")


@pytest.mark.parametrize("fmt", FORMATS)
def test_each_format_is_byte_identical_across_runs(
    fmt: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1767225600")
    first = _render(document(), fmt, tmp_path / "a").read_bytes()
    second = _render(document(), fmt, tmp_path / "b").read_bytes()
    assert first == second


def test_secrets_stay_masked_in_every_export(doc: ReportDocument, tmp_path: Path) -> None:
    for fmt in FORMATS:
        out = _render(doc, fmt, tmp_path)
        data = out.read_bytes()
        if fmt == "xlsx":
            data = xlsx_dump(out).encode()
        assert SYNTHETIC_KEY.encode() not in data, fmt


# --- SARIF ------------------------------------------------------------------------------------


def test_sarif_validates_and_carries_the_contract(doc: ReportDocument) -> None:
    log = build_sarif(doc)
    jsonschema.Draft4Validator(json.loads(SCHEMA.read_text(encoding="utf-8"))).validate(log)
    run = log["runs"][0]
    assert run["originalUriBaseIds"]["%SRCROOT%"]
    assert run["automationDetails"]["id"] == f"codekavach/{doc.scan.id}/"
    rules = run["tool"]["driver"]["rules"]
    first_seen: list[str] = []
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        if result["ruleId"] not in first_seen:
            first_seen.append(result["ruleId"])
        location = result["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uriBaseId"] == "%SRCROOT%"
        assert "\\" not in location["artifactLocation"]["uri"]
    assert [rule["id"] for rule in rules] == first_seen  # ruleIndex in first-appearance order


def test_sarif_records_suppressions_instead_of_dropping(doc: ReportDocument) -> None:
    results = build_sarif(doc)["runs"][0]["results"]
    assert len(results) == len(doc.views)
    suppressed = [r for r in results if r.get("suppressions")]
    assert suppressed and suppressed[0]["suppressions"][0]["kind"] == "external"
    assert suppressed[0]["suppressions"][0]["justification"]


def test_sarif_omits_absent_ratings(doc: ReportDocument) -> None:
    for result in build_sarif(doc)["runs"][0]["results"]:
        for name in ("epss", "kev", "ssvc_decision"):
            assert name not in result["properties"]


def test_sarif_snippet_has_no_gutter_and_agrees_with_line_numbers(doc: ReportDocument) -> None:
    view = next(v for v in doc.views if v.evidence)
    region = primary_region(view, snippets=True)
    marked = [line for line in view.evidence[0].lines if line.marked]
    assert region["startLine"] == marked[0].number and region["endLine"] == marked[-1].number
    text = region["snippet"]["text"]
    assert not re.search(r"^\s*\d+\s*[|│]", text, re.MULTILINE) and "^" not in text
    assert "snippet" not in primary_region(view, snippets=False)


@pytest.mark.parametrize(
    ("raw", "uri"),
    [
        ("src\\bank\\a.py", "src/bank/a.py"),
        ("./src/a.py", "src/a.py"),
        ("/src/a.py", "src/a.py"),
        ("src/a.py", "src/a.py"),
    ],
)
def test_sarif_uris_are_repository_relative_with_forward_slashes(raw: str, uri: str) -> None:
    assert sarif_uri(raw) == uri


def test_sarif_keeps_the_top_results_and_records_the_cut(doc: ReportDocument) -> None:
    log = build_sarif(doc, SarifSettings(keep_top=5))
    run = log["runs"][0]
    assert len(run["results"]) == 5
    assert run["properties"]["truncated"] is True
    assert any("5 highest-ranked of 12" in note for note in run["properties"]["limitations"])
    ranks = [-v.severity_rank for v in sorted(doc.views, key=lambda v: -v.severity_rank)][:5]
    kept = {r["properties"]["report_id"] for r in run["results"]}
    assert len(kept) == 5 and len(ranks) == 5
    assert len(build_json(doc)["findings"]) == len(doc.views)  # the JSON keeps them all


@pytest.mark.parametrize(
    ("limit_after", "expected"),
    [
        (1, "rule full descriptions"),
        (2, "rule help text"),
        (3, "snippet text"),
    ],
)
def test_sarif_ladder_sheds_payload_in_order(
    doc: ReportDocument, monkeypatch: pytest.MonkeyPatch, limit_after: int, expected: str
) -> None:
    calls = iter(range(100))
    real = sarif_module.gzipped_size

    def fake(log: dict[str, object]) -> int:
        return 0 if next(calls) >= limit_after else sarif_module.MAX_GZIP_BYTES + 1

    monkeypatch.setattr(sarif_module, "gzipped_size", fake)
    log = build_sarif(doc)
    notes = log["runs"][0]["properties"]["limitations"]
    assert notes[-1] == f"dropped {expected} to fit the upload limit"
    assert len(log["runs"][0]["results"]) == len(doc.views)
    assert real(log) > 0


def test_sarif_halves_results_only_after_shedding_payload(
    doc: ReportDocument, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        sarif_module,
        "gzipped_size",
        lambda log: 0 if len(log["runs"][0]["results"]) <= 3 else 1 << 30,
    )
    run = build_sarif(doc)["runs"][0]
    assert len(run["results"]) == 3
    assert "snippet" not in json.dumps(run["results"])
    assert any("10 MB" in note for note in run["properties"]["limitations"])


def test_gzipped_size_is_the_size_of_the_written_text(doc: ReportDocument) -> None:
    log = build_sarif(doc)
    assert gzipped_size(log) == len(gzip.compress(sarif_module.dumps(log).encode(), mtime=0))


# --- JSON -------------------------------------------------------------------------------------


def test_json_is_versioned_with_sorted_keys(doc: ReportDocument, tmp_path: Path) -> None:
    text = _render(doc, "json", tmp_path).read_text(encoding="utf-8")
    data = json.loads(text)
    assert data["format_version"] == FORMAT_VERSION
    assert text == json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def test_json_and_csv_modules_keep_the_standard_library_reachable() -> None:
    ours_json = importlib.import_module("codekavach.report.render.json")
    ours_csv = importlib.import_module("codekavach.report.render.csv")
    assert ours_json.json is importlib.import_module("json")
    assert ours_csv.csv is importlib.import_module("csv")


# --- CSV --------------------------------------------------------------------------------------


def test_csv_has_the_regulator_column_set_and_crlf(doc: ReportDocument) -> None:
    text = build_csv(doc)
    assert "\r\n" in text and "\n" not in text.replace("\r\n", "")
    rows = list(csv.reader(io.StringIO(text)))
    assert tuple(rows[0]) == CSV_COLUMN_NAMES
    assert len(rows) == len(doc.views) + 1


def test_csv_neutralises_a_title_that_starts_with_a_dash(doc: ReportDocument) -> None:
    rows = list(csv.DictReader(io.StringIO(build_csv(doc))))
    titles = {row["title"] for row in rows}
    assert "'-rm -rf / reaches a shell" in titles
    assert "'=HYPERLINK title from a crafted rule" in titles


def test_csv_leaves_absent_ratings_empty(doc: ReportDocument) -> None:
    for row in csv.DictReader(io.StringIO(build_csv(doc))):
        assert row["epss"] == "" and row["kev"] == "" and row["ssvc_decision"] == ""


def test_csv_columns_and_bom_follow_the_settings(doc: ReportDocument, tmp_path: Path) -> None:
    settings = ReportingSettings.model_validate(
        {"csv": {"bom": True, "columns": ["title", "report_id"]}}
    )
    out = _render(doc, "csv", tmp_path, settings)
    data = out.read_bytes()
    assert data.startswith(b"\xef\xbb\xbf")
    header = data.decode("utf-8-sig").split("\r\n", 1)[0]
    assert header == "title,report_id"


def test_an_unknown_csv_column_is_a_configuration_error_naming_the_valid_set() -> None:
    with pytest.raises((ConfigError, ValueError)) as caught:
        ReportingSettings.model_validate({"csv": {"columns": ["title", "colour"]}})
    assert "colour" in str(caught.value) and "report_id" in str(caught.value)


# --- neutralise_cell --------------------------------------------------------------------------


@pytest.mark.parametrize("prefix", DANGEROUS_PREFIXES)
def test_neutralise_prefixes_each_dangerous_start(prefix: str) -> None:
    assert neutralise_cell(prefix + "value") == "'" + prefix + "value"


@pytest.mark.parametrize(
    "value", ["", "SQL injection in =calculate_fee", "ok", "पासवर्ड", "a-b", "'=already"]
)
def test_neutralise_leaves_safe_values_alone(value: str) -> None:
    assert neutralise_cell(value) == value


def test_neutralise_worked_examples() -> None:
    assert neutralise_cell("-rm -rf /") == "'-rm -rf /"
    assert neutralise_cell("\tvalue") == "'\tvalue"


@given(st.text())
def test_neutralise_property(value: str) -> None:
    out = neutralise_cell(value)
    assert out in (value, "'" + value)
    assert not out.startswith(DANGEROUS_PREFIXES)


# --- XLSX -------------------------------------------------------------------------------------


def test_xlsx_has_the_tracker_layout(doc: ReportDocument, tmp_path: Path) -> None:
    out = _render(doc, "xlsx", tmp_path)
    with zipfile.ZipFile(out) as archive:
        book = archive.read("xl/workbook.xml").decode()
        findings = archive.read("xl/worksheets/sheet2.xml").decode()
        strings = archive.read("xl/sharedStrings.xml").decode()
    for name in ("Summary", "Findings", "Compliance"):
        assert f'name="{name}"' in book
    assert "<pane " in findings and "<autoFilter " in findings
    assert "<conditionalFormatting " in findings
    assert '<dataValidation type="list"' in findings
    rows = len(doc.views)
    assert re.search(rf'sqref="E2:E{rows + 1}"', findings)  # status column, every data row
    for heading in ("Owner", "Due date", "Target sprint", "Notes"):
        assert f">{heading}<" in strings
    assert "'-rm -rf / reaches a shell" in strings
    assert "<f>" not in findings  # nothing was written as a formula


def test_xlsx_can_leave_out_the_compliance_sheet(doc: ReportDocument, tmp_path: Path) -> None:
    settings = ReportingSettings.model_validate({"xlsx": {"include_compliance_sheet": False}})
    out = _render(doc, "xlsx", tmp_path, settings)
    with zipfile.ZipFile(out) as archive:
        assert 'name="Compliance"' not in archive.read("xl/workbook.xml").decode()


def test_xlsx_takes_its_creation_date_from_source_date_epoch(
    doc: ReportDocument, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1767225600")
    out = _render(doc, "xlsx", tmp_path)
    with zipfile.ZipFile(out) as archive:
        core = archive.read("docProps/core.xml").decode()
    assert "2026-01-01T00:00:00Z" in core


# --- Markdown ---------------------------------------------------------------------------------


def test_markdown_breaks_mentions_issue_links_and_pipes(doc: ReportDocument) -> None:
    text = build_markdown(doc)
    assert "@octocat" not in text and "#42" not in text
    assert "@\u200boctocat" in text
    row = next(line for line in text.splitlines() if "octocat" in line and line.startswith("|"))
    assert "\\|" in row


def test_markdown_links_each_id_to_the_html_anchor(doc: ReportDocument) -> None:
    text = build_markdown(doc)
    first = doc.views[0].report_id
    assert f"[{first}](report.html#{first})" in text


def test_markdown_respects_the_byte_cap_with_the_marker(doc: ReportDocument) -> None:
    text = build_markdown(doc, limit=4096)
    assert len(text.encode("utf-8")) <= 4096
    assert TRUNCATION_MARKER in text and "[full report](report.html)" in text
    assert TRUNCATION_MARKER not in build_markdown(doc)


def test_markdown_byte_cap_comes_from_the_settings(doc: ReportDocument, tmp_path: Path) -> None:
    settings = ReportingSettings.model_validate({"markdown": {"max_bytes": 4096}})
    out = _render(doc, "markdown", tmp_path, settings)
    assert len(out.read_bytes()) <= 4096


def test_markdown_has_no_raw_html(doc: ReportDocument) -> None:
    tags = set(re.findall(r"</?([a-zA-Z]+)[\s>]", build_markdown(doc)))
    assert tags <= {"details", "summary"}


@pytest.mark.parametrize(
    ("version", "semantic"),
    [
        ("0.1.0", "0.1.0"),
        ("0.1.0.dev0", "0.1.0-dev.0"),
        ("1.2.0rc1", "1.2.0-rc.1"),
        ("1.2.0b2.dev3", "1.2.0-b.2.dev.3"),
        ("local build", None),
    ],
)
def test_the_sarif_semantic_version_follows_the_product_version(
    version: str, semantic: str | None
) -> None:
    assert semantic_version(version) == semantic
