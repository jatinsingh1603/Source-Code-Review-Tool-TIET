"""The Word report: keep-together snippets, inert text, the contents option and the template path.

Covers the DOCX part of E31-04: snippet rows Word cannot split, a short snippet kept on one page,
the monospace font on every code run with proofing off, field syntax, formula prefixes and
bidirectional controls rendered inertly, ``include_toc_field``, the docxtpl template path with its
fallback and a structural golden for a three-finding document. The 500-finding budget is in
``tests/perf/test_docx_budget.py``.
"""

import json
import re
import sys
import types
import zipfile
from pathlib import Path
from typing import Any, ClassVar

import pytest
from jinja2.sandbox import SandboxedEnvironment

from codekavach.config import Settings
from codekavach.config.models.reporting import ReportingSettings
from codekavach.core.models.enums import Language, Severity
from codekavach.core.models.evidence import Evidence
from codekavach.core.models.ids import new_finding_id
from codekavach.core.models.text import RawCode
from codekavach.report.model import build_report_document
from codekavach.report.model.annex import build_annex
from codekavach.report.model.document import ReportDocument
from codekavach.report.render.base import RenderError
from codekavach.report.render.docx import (
    CODE_STYLE,
    KEEP_TOGETHER_LINES,
    MONO,
    DocxRenderer,
    template_context,
)
from tests.support.factories import make_finding, make_location, make_scan

docx = pytest.importorskip("docx")

GOLDEN = Path(__file__).parent / "golden" / "docx_structure.json"
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
HOSTILE = '{ DDE "cmd" "/c calc" } =cmd|\' /C calc\'!A0 \u202egnp.exe\u2066x\u2069'


def snippet_finding(lines: int, *, title: str = "SQL built from input", **extra: Any) -> Any:
    source = RawCode("".join(f"value_{n} = run(query_{n})\n" for n in range(1, lines + 1)))
    middle = lines // 2 + 1
    location = make_location(path="services/api/accounts.py", start_line=middle, end_line=middle)
    evidence = Evidence.from_source(
        source, location, language=Language.PYTHON, context_lines=lines, max_lines=lines + 1
    )
    return make_finding(
        id=new_finding_id(),
        evidence=(evidence,),
        locations=(location,),
        title=title,
        cwe=(89,),
        **extra,
    )


def document(*findings: Any, settings: Settings | None = None) -> ReportDocument:
    return build_report_document(
        make_scan(provider="mock", model="mock-1"),
        list(findings) or [snippet_finding(5)],
        settings or Settings(),
        project_name="KavachBank",
        prepared_for="Example Bank",
    )


def write(doc: ReportDocument, out: Path, context: Any = None) -> Any:
    DocxRenderer().render(doc, out, context=context)
    return docx.Document(str(out))


def body_xml(out: Path) -> str:
    with zipfile.ZipFile(out) as archive:
        return archive.read("word/document.xml").decode("utf-8")


def snippet_tables(word: Any) -> list[Any]:
    """The evidence tables: two columns whose first cell holds a line number in the code style."""
    return [
        t
        for t in word.tables
        if len(t.columns) == 2
        and t.rows
        and t.rows[0].cells[0].paragraphs[0].runs
        and t.rows[0].cells[0].paragraphs[0].runs[0].style.name == CODE_STYLE
    ]


def test_every_snippet_row_is_unsplittable_and_every_code_run_is_monospace(
    tmp_path: Path,
) -> None:
    word = write(document(snippet_finding(5)), tmp_path / "r.docx")
    tables = snippet_tables(word)
    assert tables
    for table in tables:
        for row in table.rows:
            assert row._tr.trPr.find(f"{W}cantSplit") is not None
            for cell in row.cells:
                for run in cell.paragraphs[0].runs:
                    fonts = run._r.rPr.find(f"{W}rFonts")
                    assert {fonts.get(f"{W}{s}") for s in ("ascii", "hAnsi", "eastAsia", "cs")} == {
                        MONO
                    }
                    assert run.font.no_proof is True
                    assert run.style.name == CODE_STYLE
    style = word.styles[CODE_STYLE]
    assert style.font.name == MONO and style.font.no_proof is True


def test_a_short_snippet_stays_on_one_page_and_a_long_one_may_break(tmp_path: Path) -> None:
    word = write(
        document(
            snippet_finding(6),
            snippet_finding(KEEP_TOGETHER_LINES + 10),
            settings=Settings.model_validate({"reporting": {"snippet_context_lines": 20}}),
        ),
        tmp_path / "r.docx",
    )
    short, long = sorted(snippet_tables(word), key=lambda t: len(t.rows))
    keeps = [r.cells[1].paragraphs[0].paragraph_format.keep_with_next for r in short.rows]
    assert keeps[:-1] == [True] * (len(short.rows) - 1) and not keeps[-1]
    assert len(long.rows) > KEEP_TOGETHER_LINES
    assert not any(r.cells[1].paragraphs[0].paragraph_format.keep_with_next for r in long.rows)


def test_field_syntax_formula_prefixes_and_bidi_controls_render_inertly(tmp_path: Path) -> None:
    hostile = snippet_finding(3, title=HOSTILE, description=f"Narrative {HOSTILE}")
    out = tmp_path / "r.docx"
    write(document(hostile), out)
    body = body_xml(out)
    instructions = re.findall(r"<w:instrText[^>]*>([^<]*)</w:instrText>", body)
    assert instructions == ['TOC \\o "1-3" \\h \\z \\u']
    assert "fldSimple" not in body and "w:dde" not in body.lower()
    assert body.count("{ DDE &quot;cmd&quot;") + body.count('{ DDE "cmd"') >= 2
    assert "=cmd|" in body
    assert not re.search("[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]", body)
    assert body.count("[U+202E]gnp.exe[U+2066]x[U+2069]") >= 2


def test_the_contents_field_follows_include_toc_field(tmp_path: Path) -> None:
    off = Settings.model_validate({"reporting": {"docx": {"include_toc_field": False}}})
    write(document(), tmp_path / "off.docx", off.reporting)
    body = body_xml(tmp_path / "off.docx")
    assert "TOC \\o" not in body
    assert "Contents" not in [p.text for p in docx.Document(str(tmp_path / "off.docx")).paragraphs]
    write(document(), tmp_path / "on.docx", Settings().reporting)
    assert "TOC \\o" in body_xml(tmp_path / "on.docx")


def templated(tmp_path: Path, **docx_settings: object) -> Any:
    template = tmp_path / "client.docx"
    template.write_bytes(b"template")
    return Settings.model_validate(
        {"reporting": {"docx": {"template": str(template), **docx_settings}}}
    ).reporting


def test_a_template_without_its_package_fails_with_the_package_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "docxtpl", None)
    with pytest.raises(RenderError, match="report-docx-template") as caught:
        DocxRenderer().render(document(), tmp_path / "r.docx", context=templated(tmp_path))
    assert caught.value.reason_code == "missing_optional_extra"
    assert not (tmp_path / "r.docx").exists()


def test_template_fallback_builds_the_programmatic_document(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "docxtpl", None)
    context = templated(tmp_path, template_fallback=True)
    word = write(document(), tmp_path / "r.docx", context)
    assert "1 Executive summary" in [p.text for p in word.paragraphs]


class _FakeTemplate:
    seen: ClassVar[list[tuple[str, dict[str, Any], Any, bool]]] = []

    def __init__(self, path: str) -> None:
        self.path = path

    def render(
        self, context: dict[str, Any], jinja_env: Any = None, autoescape: bool = False
    ) -> None:
        self.seen.append((self.path, context, jinja_env, autoescape))

    def save(self, path: str) -> None:
        Path(path).write_bytes(b"filled")


def test_a_template_is_filled_in_a_sandboxed_autoescaping_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = types.ModuleType("docxtpl")
    fake.DocxTemplate = _FakeTemplate  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "docxtpl", fake)
    _FakeTemplate.seen.clear()
    out = DocxRenderer().render(
        document(snippet_finding(3, title=HOSTILE)),
        tmp_path / "r.docx",
        context=templated(tmp_path),
    )
    assert out.read_bytes() == b"filled"
    path, context, env, autoescape = _FakeTemplate.seen[0]
    assert path.endswith("client.docx") and autoescape
    assert isinstance(env, SandboxedEnvironment) and env.autoescape
    assert context["report"]["project"] == "KavachBank"
    assert context["findings"][0]["title"].startswith('{ DDE "cmd"')
    assert "\u202e" not in json.dumps(context, ensure_ascii=False)
    assert set(context["annex"]) >= {"frameworks", "disclaimer"}


def test_a_missing_template_file_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = types.ModuleType("docxtpl")
    fake.DocxTemplate = _FakeTemplate  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "docxtpl", fake)
    context = templated(tmp_path)
    context.docx.template.unlink()
    with pytest.raises(RenderError) as caught:
        DocxRenderer().render(document(), tmp_path / "r.docx", context=context)
    assert caught.value.reason_code == "asset_not_found"


def test_the_template_context_holds_only_plain_values() -> None:
    context = template_context(document(snippet_finding(3)), _annex())
    assert json.loads(json.dumps(context)) == context


def _annex() -> Any:
    return build_annex(document())


def structure(word: Any) -> dict[str, Any]:
    """What a reader sees of the layout: headings, table shapes and fields, not volatile text."""
    headings = [
        (p.style.name, re.sub(r"^\S+-\d+\s+", "", p.text))
        for p in word.paragraphs
        if p.style is not None and p.style.name.startswith("Heading")
    ]
    tables = [[len(t.rows), len(t.columns)] for t in word.tables]
    snippets = [
        {
            "rows": len(t.rows),
            "unsplittable": all(r._tr.trPr.find(f"{W}cantSplit") is not None for r in t.rows),
        }
        for t in snippet_tables(word)
    ]
    return {"headings": headings, "tables": tables, "snippets": snippets}


def test_structural_golden_for_a_three_finding_document(tmp_path: Path) -> None:
    findings = [
        snippet_finding(4, title="SQL built from input", severity=Severity.HIGH),
        snippet_finding(2, title="Weak hash", severity=Severity.LOW),
        snippet_finding(6, title="Hard-coded credential", severity=Severity.CRITICAL),
    ]
    data = structure(write(document(*findings), tmp_path / "r.docx"))
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if not GOLDEN.exists():  # pragma: no cover - first run writes the golden for review
        GOLDEN.write_text(text, encoding="utf-8")
        pytest.fail("golden written; review and commit it")
    assert text == GOLDEN.read_text(encoding="utf-8")


def test_a_real_word_template_is_filled_and_runs_no_code_of_the_reviewed_text(
    tmp_path: Path,
) -> None:
    docx = pytest.importorskip("docx")
    template = docx.Document()
    template.add_heading("{{ report.project }} for {{ report.prepared_for }}")
    table = template.add_table(rows=3, cols=2)
    table.rows[0].cells[0].text = "{%tr for f in findings %}"
    table.rows[1].cells[0].text = "{{ f.id }}"
    table.rows[1].cells[1].text = "{{ f.title }}"
    table.rows[2].cells[0].text = "{%tr endfor %}"
    template.save(str(tmp_path / "client.docx"))
    context = ReportingSettings.model_validate({"docx": {"template": "client.docx"}})
    title = "{{ report.__class__ }} <w:p/> & more"
    out = DocxRenderer().render(
        document(snippet_finding(3, title=title), snippet_finding(3, title="Second")),
        tmp_path / "out" / "r.docx",
        context=context,
        project_root=tmp_path,
    )
    filled = docx.Document(str(out))
    assert filled.paragraphs[0].text.startswith("KavachBank for ")
    rows = [[cell.text for cell in row.cells] for row in filled.tables[0].rows]
    assert [row[1] for row in rows] == [title, "Second"]


def test_a_template_that_reaches_into_python_is_stopped(tmp_path: Path) -> None:
    docx = pytest.importorskip("docx")
    template = docx.Document()
    template.add_paragraph("{{ report.items.__globals__['os'] }}")
    template.save(str(tmp_path / "client.docx"))
    context = ReportingSettings.model_validate({"docx": {"template": tmp_path / "client.docx"}})
    with pytest.raises(RenderError) as caught:
        DocxRenderer().render(document(), tmp_path / "r.docx", context=context)
    assert caught.value.reason_code == "template_error"
