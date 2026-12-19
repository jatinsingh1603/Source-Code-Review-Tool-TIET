"""E31-02: the JSON data block, the pure script functions, tagged PDF and PDF determinism."""

import io
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from codekavach.config.models.reporting import ReportingSettings
from codekavach.report.render import pdf as pdf_module
from codekavach.report.render.html import finding_data, render_html
from codekavach.report.render.pdf import UNTAGGED_NOTE, PdfRenderer, check_prerequisites
from tests.support.factories import make_finding
from tests.unit.report.test_renderers import document

SCRIPT = Path(pdf_module.__file__).parents[1] / "templates" / "html" / "report.js"
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")
needs_pdf = pytest.mark.skipif(bool(check_prerequisites()), reason="WeasyPrint is not usable here")

RECORDS = [
    {"id": "CK-1", "severity": "critical", "rank": 4, "status": "open", "cwe": "CWE-89",
     "file": "a.py", "line": 3, "search": "ck-1 sql injection cwe-89 a.py"},
    {"id": "CK-2", "severity": "critical", "rank": 4, "status": "open", "cwe": "CWE-79,CWE-80",
     "file": "b.js", "line": 9, "search": "ck-2 cross-site scripting cwe-79,cwe-80 b.js"},
    {"id": "CK-3", "severity": "low", "rank": 1, "status": "fixed", "cwe": "CWE-89",
     "file": "a.py", "line": 1, "search": "ck-3 sql in tests cwe-89 a.py"},
]  # fmt: skip


def run_script(body: str) -> Any:
    """Run ``body`` under Node with ``CK`` bound to the report script's exports."""
    assert NODE is not None
    program = f"const CK = require({json.dumps(str(SCRIPT))});\nconst R = {json.dumps(RECORDS)};\n"
    program += f"process.stdout.write(JSON.stringify((() => {{ {body} }})()));\n"
    done = subprocess.run(
        [NODE, "-e", program], capture_output=True, text=True, timeout=30, check=True
    )
    return json.loads(done.stdout)


STATES = [
    {},
    {"sev": "critical"},
    {"q": "sql injection", "sev": "high", "status": "open", "cwe": "CWE-89", "sort": "file"},
    {"q": "a&b=c#d", "sort": "id"},
    {"cwe": "CWE-79", "sort": "cwe"},
]


@needs_node
@pytest.mark.parametrize("partial", STATES)
def test_the_fragment_round_trips(partial: dict[str, str]) -> None:
    state = {"q": "", "sev": "", "status": "", "cwe": "", "sort": "sev", **partial}
    back = run_script(f"return CK.parseFragment(CK.formatFragment({json.dumps(state)}));")
    assert back == state


@needs_node
def test_unknown_keys_values_and_malformed_fragments_are_ignored() -> None:
    result = run_script(
        "return [CK.parseFragment('#filter:zzz=1&sev=urgent&sort=evil&q=%E0%A4%A'),"
        " CK.parseFragment('#CK-1'), CK.parseFragment(null), CK.formatFragment(CK.emptyState())];"
    )
    empty = {"q": "", "sev": "", "status": "", "cwe": "", "sort": "sev"}
    assert result == [empty, empty, empty, ""]


@needs_node
def test_filter_search_and_sort_work_on_the_data() -> None:
    result = run_script(
        "const s = CK.emptyState(); s.sev = 'critical'; s.cwe = 'CWE-79';"
        "return [CK.filterFindings(R, s).map(r => r.id),"
        " CK.searchFindings(R, 'a(b[c').length, CK.searchFindings(R, 'SQL').map(r => r.id),"
        " CK.sortFindings(R, 'file').map(r => r.id), CK.sortFindings(R, 'sev').map(r => r.id)];"
    )
    assert result == [
        ["CK-2"],
        0,
        ["CK-1", "CK-3"],
        ["CK-3", "CK-1", "CK-2"],
        ["CK-1", "CK-2", "CK-3"],
    ]


def test_finding_data_lives_in_one_json_block_that_cannot_close_its_script() -> None:
    hostile = make_finding(title="</script><script>alert(1)</script> \u202e")
    page = render_html(document((hostile,)))
    block = re.search(r'<script type="application/json" id="ck-data">(.*?)</script>', page, re.S)
    assert block is not None
    records = json.loads(block.group(1))
    assert len(records) == 1 and "[u+202e]" in records[0]["search"]
    assert "</script>" not in block.group(1) and "<" not in block.group(1)
    assert "data-severity=" not in page and "data-search=" not in page
    assert finding_data(()) == "[]"


def test_the_pdf_layout_takes_the_page_size() -> None:
    letter = render_html(document(), pdf=True, page_size="Letter")
    assert "size: Letter;" in letter and "size: A4;" in render_html(document(), pdf=True)


def test_an_engine_without_pdf_ua_falls_back_to_untagged_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []

    class FakeHtml:
        def __init__(self, *, string: str, url_fetcher: Any) -> None:
            self.string = string

        def write_pdf(self, target: str, **options: Any) -> None:
            calls.append({"options": options, "untagged_note": "is untagged" in self.string})
            if "pdf_variant" in options:
                raise ValueError("unknown variant")
            Path(target).write_bytes(b"%PDF-1.7 fake")

    monkeypatch.setattr(pdf_module, "_import_weasyprint", lambda: type("W", (), {"HTML": FakeHtml}))
    renderer = PdfRenderer()
    out = renderer.render(document(), tmp_path / "r.pdf")
    assert out.read_bytes().startswith(b"%PDF")
    assert renderer.notes == [UNTAGGED_NOTE]
    assert [c["options"] for c in calls] == [{"pdf_variant": "pdf/ua-1", "pdf_tags": True}, {}]
    assert calls[1]["untagged_note"] is True  # the limitation is in the document


@needs_pdf
def test_two_untagged_renders_with_source_date_epoch_are_byte_identical(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    settings = ReportingSettings.model_validate({"pdf": {"tagged": False}})
    doc = document((make_finding(),))
    first = PdfRenderer().render(doc, tmp_path / "a.pdf", context=settings).read_bytes()
    second = PdfRenderer().render(doc, tmp_path / "b.pdf", context=settings).read_bytes()
    assert first == second


@needs_pdf
def test_the_pdf_text_layer_carries_the_html_report_ids_and_a_true_table_of_contents(
    tmp_path: Path,
) -> None:
    pypdf = pytest.importorskip("pypdf")
    doc = document((make_finding(), make_finding(title="Second issue")))
    reader = pypdf.PdfReader(io.BytesIO(PdfRenderer().render(doc, tmp_path / "r.pdf").read_bytes()))
    text = "\n".join(page.extract_text() or "" for page in reader.pages)
    html_ids = set(re.findall(r'<details open class="finding \w+" id="([^"]+)"', render_html(doc)))
    assert html_ids and all(rid in text for rid in html_ids)
    assert reader.metadata is not None and reader.metadata.title
    outline = reader.outline
    assert outline, "the PDF has bookmarks from the headings"
    # Each bookmark points at the page whose text holds its title (the ToC targets are real).
    for entry in [e for e in outline if not isinstance(e, list)][:6]:
        page = reader.get_destination_page_number(entry)
        words = re.findall(r"[A-Za-z]{4,}", str(entry.title))[:1]
        if words:
            assert words[0].lower() in (reader.pages[page].extract_text() or "").lower()


def test_exploit_preconditions_show_under_the_model_review() -> None:
    finding = make_finding()
    review = finding.provenance.llm_reviews[0].model_copy(
        update={"exploit_preconditions": ("The route needs no <b>login</b>.",)}
    )
    provenance = finding.provenance.model_copy(update={"llm_reviews": (review,)})
    page = render_html(document((finding.evolve(provenance=provenance),)))
    assert "Exploitable when:" in page and "The route needs no &lt;b&gt;login&lt;/b&gt;." in page
