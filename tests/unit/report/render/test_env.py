"""The sandboxed report environment, the shared partials and the SVG embed path (E31-01)."""

import re
from pathlib import Path

import pytest
from markupsafe import Markup

from codekavach.core.models.enums import Severity
from codekavach.report.model.finding_view import EvidenceLine, EvidenceView, FindingView, FlowStep
from codekavach.report.render.base import RenderError
from codekavach.report.render.charts import bar_chart, donut, risk_matrix, severity_chart
from codekavach.report.render.env import (
    build_environment,
    cwe,
    embed_svg,
    join_ids,
    render_template,
    severity_label,
)
from codekavach.report.render.snippet import SnippetRenderer, SnippetStyle
from codekavach.report.render.theme import Theme

TEMPLATES = Path(__file__).parents[4] / "src" / "codekavach" / "report" / "templates"


def _string(source: str, **ctx: object) -> str:
    return build_environment().from_string(source).render(**ctx)


def _render_with(tmp_path: Path, name: str, body: str, **ctx: object) -> str:
    (tmp_path / name).write_text(body, encoding="utf-8")
    return render_template(name, env=build_environment(template_dir=tmp_path), **ctx)


def _view(**changes: object) -> FindingView:
    fields: dict[str, object] = {
        "report_id": "CK-007",
        "finding_id": "find_01ARYZ6S410000000000000007",
        "fingerprint": "ckfp1:00000000000000000000000000000007",
        "title": "SQL built from <request> input",
        "severity": "critical",
        "severity_rank": 5,
        "confidence": "high",
        "status": "open",
        "cwe": (89,),
        "primary_path": "app/views.py",
        "primary_line": 13,
        "description": "Synthetic description.",
        "impact": "Synthetic impact.",
        "remediation_short_term": "Use parameters.",
        "remediation_long_term": "Use an ORM.",
    }
    fields.update(changes)
    return FindingView.model_validate(fields)


def test_autoescape_is_on_for_html_and_strings(tmp_path: Path) -> None:
    assert _string("{{ value }}", value="<b>") == "&lt;b&gt;"
    assert _render_with(tmp_path, "page.html", "{{ value }}", value="<b>") == "&lt;b&gt;"
    assert _render_with(tmp_path, "page.html.j2", "{{ value }}", value="<b>") == "&lt;b&gt;"
    text = build_environment(template_dir=tmp_path, autoescape_html=False)
    (tmp_path / "notes.md").write_text("{{ value }}", encoding="utf-8")
    assert render_template("notes.md", env=text, value="<b>") == "<b>"
    assert render_template("page.html", env=text, value="<b>") == "&lt;b&gt;"


def test_strict_undefined_is_a_render_error_naming_the_variable(tmp_path: Path) -> None:
    with pytest.raises(RenderError) as caught:
        _render_with(tmp_path, "page.html", "{{ client_name }}")
    assert caught.value.reason_code == "template_error"
    assert "'page.html'" in str(caught.value)
    assert "client_name" in str(caught.value)


@pytest.mark.parametrize(
    "body",
    [
        "{{ ''.__class__.__mro__ }}",
        "{{ ''.__class__.__mro__[1].__subclasses__() }}",
        "{{ cycler.__init__.__globals__ }}",
        "{% set items = [] %}{{ items.append(1) }}",
    ],
)
def test_the_sandbox_blocks_attribute_escapes(tmp_path: Path, body: str) -> None:
    with pytest.raises(RenderError) as caught:
        _render_with(tmp_path, "attack.html", body)
    assert caught.value.reason_code == "template_error"


def test_templates_cannot_leave_their_roots(tmp_path: Path) -> None:
    root = tmp_path / "templates"
    root.mkdir()
    (tmp_path / "secret.txt").write_text("synthetic-secret", encoding="utf-8")
    env = build_environment(template_dir=root)
    for name in ("../secret.txt", "../../secret.txt", "sub/../../secret.txt"):
        with pytest.raises(RenderError):
            render_template(name, env=env)
    (root / "escape.html").write_text('{% include "../secret.txt" %}', encoding="utf-8")
    with pytest.raises(RenderError) as caught:
        render_template("escape.html", env=env)
    assert "synthetic-secret" not in str(caught.value)
    (root / "deep.html").write_text('{% include "../../x" %}', encoding="utf-8")
    with pytest.raises(RenderError):
        render_template("deep.html", env=env)
    absolute = str(tmp_path / "secret.txt")
    with pytest.raises(RenderError):
        render_template(absolute, env=env)


def test_a_consultancy_template_overrides_a_packaged_one(tmp_path: Path) -> None:
    (tmp_path / "_severity.html").write_text(
        "{% macro severity_badge(s) %}custom {{ s|severity_label }}{% endmacro %}",
        encoding="utf-8",
    )
    env = build_environment(template_dir=tmp_path)
    source = '{% from "_severity.html" import severity_badge %}{{ severity_badge("high") }}'
    assert env.from_string(source).render() == "custom High"


def test_the_theme_is_a_global() -> None:
    env = build_environment(Theme(name="acme"))
    assert env.from_string("{{ theme.name }}").render() == "acme"


def test_filters() -> None:
    assert severity_label("critical") == "Critical"
    assert severity_label(Severity.INFO) == "Informational"
    assert severity_label("bogus") == "Unrated"
    assert cwe(89) == "CWE-89"
    assert cwe("cwe-079") == "CWE-79"
    assert cwe("89; drop") == "n/a"
    assert join_ids(["CK-1", "CK-2"]) == "CK-1, CK-2"
    assert join_ids([]) == "n/a"
    assert _string('{{ [89, 79]|map("cwe")|join_ids }}') == "CWE-89, CWE-79"


def test_no_template_marks_text_safe() -> None:
    banned = re.compile(r"\|\s*safe\b|Markup\(|autoescape\s+false", re.IGNORECASE)
    offenders = [
        f"{path.relative_to(TEMPLATES)}:{number}"
        for path in sorted(TEMPLATES.rglob("*"))
        if path.is_file() and path.suffix in {".html", ".j2", ".htm", ".xml", ".svg", ".txt"}
        for number, line in enumerate(path.read_text(encoding="utf-8").split("\n"), start=1)
        if banned.search(line)
    ]
    assert offenders == []
    assert (TEMPLATES / "_snippet.html").is_file()


def test_finding_header_prints_the_severity_label() -> None:
    source = '{% from "_macros.html" import finding_header %}{{ finding_header(view) }}'
    page = _string(source, view=_view())
    assert '<span class="sev sev-critical">Critical</span>' in page
    assert "SQL built from &lt;request&gt; input" in page
    assert "app/views.py:13" in page


def test_id_table_and_kv_list() -> None:
    source = (
        '{% from "_macros.html" import id_table, kv_list %}{{ id_table(view) }}{{ kv_list(pairs) }}'
    )
    page = _string(source, view=_view(), pairs=[("Owner", "<team>")])
    assert "<td>CWE-89</td>" in page
    assert "<dt>Owner</dt><dd>&lt;team&gt;</dd>" in page


def test_severity_badge_never_uses_colour_alone() -> None:
    source = '{% from "_severity.html" import severity_badge %}{{ severity_badge(s) }}'
    for severity in Severity:
        page = _string(source, s=severity)
        assert severity_label(severity) in page
    assert _string(source, s='x" onclick="1') == '<span class="sev sev-unrated">Unrated</span>'


def test_flow_table() -> None:
    source = '{% from "_flow_table.html" import flow_table %}{{ flow_table(steps) }}'
    steps = (
        FlowStep(index=1, role="source", path="app/views.py", line=12, symbol="request.args"),
        FlowStep(index=2, role="sink", path="app/views.py", line=14, note="<executes>"),
    )
    page = _string(source, steps=steps)
    assert '<tr class="role-source"><td>1</td><td>source</td><td>app/views.py:12</td>' in page
    assert "&lt;executes&gt;" in page
    assert "No data-flow trace." in _string(source, steps=())


def test_snippet_partial_renders_renderer_rows() -> None:
    view = EvidenceView(
        path="a.py",
        language="python",
        start_line=1,
        end_line=1,
        lines=(EvidenceLine(number=1, text="x = '<y>'", marked=True),),
    )
    rows, _notes = SnippetRenderer().rows(view)
    source = '{% from "_snippet.html" import snippet %}{{ snippet(rows, style, "python") }}'
    page = _string(source, rows=rows, style=SnippetStyle())
    assert '<tr data-line="1" class="hl">' in page
    assert "&lt;y&gt;" in page
    assert "<y>" not in page


def test_embed_svg_accepts_the_report_charts() -> None:
    counts = [("critical", 1), ("high", 2), ("medium", 0), ("low", 3), ("info", 1)]
    for svg in (
        donut(counts),
        severity_chart(counts),
        risk_matrix({(3, 4): 2}),
        bar_chart([("CWE-89 <SQL>", 4, "#0b3d91")], title="Top CWE"),
    ):
        assert isinstance(embed_svg(svg), Markup)
    simple = (
        '<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" '
        'xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 10 10">'
        '<defs><linearGradient id="g"><stop offset="0"/></linearGradient></defs>'
        '<rect id="r" width="5" height="5" fill="url(#g)"/><use xlink:href="#r" x="5"/>'
        "<text>a &lt; b</text></svg>"
    )
    assert str(embed_svg(simple)) == simple
    assert _string("{{ chart }}", chart=embed_svg(simple)) == simple


@pytest.mark.parametrize(
    "svg",
    [
        '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><p>x</p></foreignObject></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><rect onclick="x()"/></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><style>rect{}</style></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><rect style="fill:red"/></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><use href="https://example.invalid/x#y"/></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><rect fill="url(https://example.invalid)"/></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><rect fill="url(https://example.invalid"/></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><a href="javascript:x()"><text>x</text></a></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><image href="x.png"/></svg>',
        '<!DOCTYPE svg [<!ENTITY e "x">]><svg xmlns="http://www.w3.org/2000/svg">&e;</svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><!-- --><rect/></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><text><![CDATA[<script>]]></text></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><?xml-stylesheet href="x"?></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg" xmlns:h="http://www.w3.org/1999/xhtml">'
        "<h:div/></svg>",
        '<div xmlns="http://www.w3.org/2000/svg"/>',
        "<svg><rect></svg>",
    ],
)
def test_embed_svg_rejects_active_content(svg: str) -> None:
    with pytest.raises(RenderError) as caught:
        embed_svg(svg)
    assert caught.value.reason_code == "template_error"
