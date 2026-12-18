"""The shared snippet renderer (E31-01): four targets from one set of rows. Synthetic code only."""

import html
import json
import re
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from codekavach.core.models.enums import Language
from codekavach.report.model.finding_view import EvidenceLine, EvidenceView, FlowStep
from codekavach.report.render import snippets
from codekavach.report.render.base import RenderError
from codekavach.report.render.snippet import (
    SnippetMarkup,
    SnippetRenderer,
    SnippetStyle,
    SnippetTarget,
    SnippetToken,
    snippet_css,
    typst_escape,
)
from tests.support.golden import assert_matches_golden

GOLDEN = Path(__file__).parents[3] / "golden" / "report" / "render" / "snippet"
PATH = "app/views.py"
SOURCE = (
    "import sqlite3",
    "def handler(request):",
    '    name = request.args["name"]',
    '    query = "SELECT * FROM users WHERE name = \'" + name + "\'"',
    "    return db.execute(query)",
)
FLOW = (
    FlowStep(index=1, role="source", path=PATH, line=12, symbol="request.args"),
    FlowStep(index=2, role="sink", path=PATH, line=14, symbol="db.execute"),
)
RENDERER = SnippetRenderer()


def evidence(
    lines: tuple[str, ...] = SOURCE,
    *,
    first: int = 10,
    marked: frozenset[int] = frozenset({13}),
    language: str = "python",
) -> EvidenceView:
    return EvidenceView(
        path=PATH,
        language=language,
        start_line=min(marked, default=first),
        end_line=max(marked, default=first),
        lines=tuple(
            EvidenceLine(number=first + index, text=text, marked=first + index in marked)
            for index, text in enumerate(lines)
        ),
    )


def _token_dump(markup: SnippetMarkup) -> str:
    rows: list[dict[str, Any]] = [token.model_dump(mode="json") for token in markup.tokens]
    return json.dumps(rows, indent=1, ensure_ascii=False) + "\n"


_SUFFIX = {
    SnippetTarget.HTML: "html",
    SnippetTarget.PLAIN: "txt",
    SnippetTarget.LATEX_FREE_TEXT: "typ.txt",
    SnippetTarget.DOCX_RUNS: "json",
}


@pytest.mark.parametrize("target", list(SnippetTarget))
def test_golden_per_target(target: SnippetTarget) -> None:
    markup = RENDERER.render(evidence(), target=target, flow=FLOW)
    text = _token_dump(markup) if target is SnippetTarget.DOCX_RUNS else markup.text
    assert_matches_golden(text, GOLDEN / f"worked_example.{_SUFFIX[target]}")
    assert markup.notes == ()


def test_targets_agree_on_lines() -> None:
    results = [RENDERER.render(evidence(), target=t, flow=FLOW) for t in SnippetTarget]
    assert {r.line_numbers for r in results} == {(10, 11, 12, 13, 14)}
    assert {r.highlighted_lines for r in results} == {(13,)}
    assert {r.role_lines for r in results} == {((12, "source"), (14, "sink"))}


def _docx_lines(markup: SnippetMarkup) -> dict[int, str]:
    joined = dict.fromkeys(markup.line_numbers, "")
    for token in markup.tokens:
        joined[token.line] += token.text
    return joined


def test_docx_tokens_join_to_the_plain_line_text() -> None:
    view = evidence()
    docx = RENDERER.render(view, target=SnippetTarget.DOCX_RUNS)
    plain = RENDERER.render(view, target=SnippetTarget.PLAIN)
    joined = _docx_lines(docx)
    assert docx.text == ""
    assert "\n".join(joined.values()) == view.text
    for number, text in joined.items():
        assert f"{number} | {text}" in plain.text
    keyword = next(token for token in docx.tokens if token.text == "def")
    assert (keyword.css_class, keyword.colour, keyword.bold) == ("k", "#7c3aed", True)


def test_every_language_has_a_lexer() -> None:
    pygments_lexers = pytest.importorskip("pygments.lexers")
    for language in Language:
        name = snippets.lexer_name(language.value)
        assert pygments_lexers.get_lexer_by_name(name) is not None, language
    assert snippets.lexer_name(Language.UNKNOWN.value) == "text"
    assert snippets.lexer_name("cobol") == "text"


@pytest.mark.parametrize("language", ["unknown", "cobol"])
def test_unknown_language_falls_back_to_plain_text(language: str) -> None:
    view = evidence(language=language)
    markup = RENDERER.render(view, target=SnippetTarget.DOCX_RUNS)
    assert markup.notes == ()
    assert all(token.css_class == "" for token in markup.tokens)
    assert "\n".join(_docx_lines(markup).values()) == view.text


class _BrokenLexer:
    def get_tokens(self, text: str) -> Any:
        raise RuntimeError("synthetic lexer failure")


@pytest.mark.parametrize("target", list(SnippetTarget))
def test_a_failing_lexer_gives_a_note_and_plain_text(
    monkeypatch: pytest.MonkeyPatch, target: SnippetTarget
) -> None:
    monkeypatch.setattr(snippets, "_lexer", lambda language: _BrokenLexer())
    view = evidence()
    markup = RENDERER.render(view, target=target, flow=FLOW)
    assert markup.notes == ("highlighting unavailable for python: RuntimeError",)
    assert markup.line_numbers == (10, 11, 12, 13, 14)
    if target is SnippetTarget.DOCX_RUNS:
        assert all(token.css_class == "" for token in markup.tokens)
        assert "\n".join(_docx_lines(markup).values()) == view.text
    elif target is SnippetTarget.HTML:
        assert '<span class="k">' not in markup.text


def test_missing_pygments_gives_a_note(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(snippets, "_lexer", lambda language: None)
    markup = RENDERER.render(evidence(), target=SnippetTarget.PLAIN)
    assert markup.notes == ("highlighting unavailable for python: no lexer available",)
    assert "13 |" in markup.text


@pytest.mark.parametrize(
    ("role", "expected", "mark"),
    [
        ("source", "source", "src"),
        ("sanitiser", "sanitiser", "san"),
        ("sanitizer", "sanitiser", "san"),
        ("sink", "sink", "snk"),
        ("propagator", "step", "stp"),
    ],
)
def test_role_markers(role: str, expected: str, mark: str) -> None:
    flow = (FlowStep(index=1, role=role, path=PATH, line=11),)
    html_markup = RENDERER.render(evidence(), target=SnippetTarget.HTML, flow=flow)
    plain = RENDERER.render(evidence(), target=SnippetTarget.PLAIN, flow=flow)
    assert html_markup.role_lines == plain.role_lines == ((11, expected),)
    assert f'<tr data-line="11" class="role-{expected}">' in html_markup.text
    assert f'title="{expected}">{mark}</span>' in html_markup.text
    assert any(line.startswith(f" {mark}") and "11 |" in line for line in plain.text.split("\n"))


def test_no_flow_and_foreign_flow_give_no_role_lines() -> None:
    elsewhere = (
        FlowStep(index=1, role="source", path="other.py", line=12),
        FlowStep(index=2, role="sink", path=PATH, line=99),
    )
    for flow in ((), elsewhere):
        markup = RENDERER.render(evidence(), target=SnippetTarget.HTML, flow=flow)
        assert markup.role_lines == ()
        assert "role-" not in markup.text
        plain = RENDERER.render(evidence(), target=SnippetTarget.PLAIN, flow=flow)
        assert plain.text.split("\n")[0] == "   10 | import sqlite3"


def test_the_sink_wins_when_steps_share_a_line() -> None:
    flow = (
        FlowStep(index=1, role="source", path=PATH, line=13),
        FlowStep(index=2, role="sink", path=PATH, line=13),
    )
    assert RENDERER.render(evidence(), target=SnippetTarget.PLAIN, flow=flow).role_lines == (
        (13, "sink"),
    )


def test_plain_carets_copy_tabs_and_skip_blank_marked_lines() -> None:
    view = evidence(("\tx = 1", "   "), first=1, marked=frozenset({1, 2}))
    lines = RENDERER.render(view, target=SnippetTarget.PLAIN).text.split("\n")
    assert lines[:3] == [">   1 | \tx = 1", "      | \t^^^^^", ">   2 |    "]


def test_style_options() -> None:
    style = SnippetStyle(show_gutter=False, caret=False, gutter_marker="*", tab_width=8)
    plain = RENDERER.render(evidence(), target=SnippetTarget.PLAIN, style=style)
    assert plain.text == "\n".join(SOURCE) + "\n"
    page = RENDERER.render(evidence(), target=SnippetTarget.HTML, style=style)
    assert 'class="ln"' not in page.text
    marked = RENDERER.render(
        evidence(), target=SnippetTarget.HTML, style=SnippetStyle(gutter_marker="*")
    )
    assert '<span class="mk">*</span>13' in marked.text
    assert "tab-size:8" in snippet_css(style)
    with pytest.raises(ValidationError):
        SnippetStyle(gutter_marker="ab")


def test_css_keeps_the_gutter_out_of_a_copy() -> None:
    css = snippet_css()
    assert ".snippet .ln{user-select:none;-webkit-user-select:none" in css
    for role in ("source", "step", "sanitiser", "sink"):
        assert f"tr.role-{role}" in css
    assert ".snippet .k{color:#7c3aed;font-weight:600}" in css


def test_latex_free_text_escapes_typst_specials() -> None:
    assert typst_escape("a\\b{c}$&#^_~%`") == "a\\\\b\\{c\\}\\$\\&\\#\\^\\_\\~\\%\\`"
    view = evidence(("total = 50% # of $x",), first=1, marked=frozenset())
    text = RENDERER.render(view, target=SnippetTarget.LATEX_FREE_TEXT).text
    assert text == "    1 | total = 50\\% \\# of \\$x\n"


ATTACK = "</script><img src=x onerror=alert(1)>"


def test_markup_in_source_is_escaped_in_html_and_literal_in_plain() -> None:
    view = evidence((f'html = "{ATTACK}"',), first=1, marked=frozenset({1}))
    page = RENDERER.render(view, target=SnippetTarget.HTML).text
    assert "<img" not in page
    assert "</script>" not in page
    assert "&lt;img src=x onerror=alert(1)&gt;" in page.replace('<span class="s">', "").replace(
        "</span>", ""
    )
    plain = RENDERER.render(view, target=SnippetTarget.PLAIN).text
    assert ATTACK in plain


def test_markup_model_rejects_lines_outside_the_snippet() -> None:
    with pytest.raises(ValidationError):
        SnippetMarkup(target=SnippetTarget.PLAIN, line_numbers=(1, 2), highlighted_lines=(3,))
    with pytest.raises(ValidationError):
        SnippetMarkup(target=SnippetTarget.PLAIN, line_numbers=(1,), role_lines=((2, "sink"),))
    with pytest.raises(ValidationError):
        SnippetMarkup(
            target=SnippetTarget.PLAIN,
            line_numbers=(1,),
            tokens=(SnippetToken(text="x", line=1),),
        )
    with pytest.raises(ValidationError):
        SnippetToken(text="x", line=1, colour="red")


def test_a_broken_snippet_template_is_a_render_error(tmp_path: Path) -> None:
    from codekavach.report.render.env import build_environment  # noqa: PLC0415 - local to test

    (tmp_path / "_snippet.html").write_text(
        "{% macro snippet(rows, style, language) %}{{ missing }}{% endmacro %}", encoding="utf-8"
    )
    broken = SnippetRenderer(build_environment(template_dir=tmp_path))
    with pytest.raises(RenderError) as caught:
        broken.render(evidence(), target=SnippetTarget.HTML)
    assert caught.value.reason_code == "template_error"


_LINE_TEXT = st.text(alphabet=st.characters(blacklist_characters="\n"), max_size=40)
_CELL = re.compile(r'<td class="src"><code>(.*?)</code></td>', re.DOTALL)
_TAG = re.compile(r"<[^>]*>")
_GUTTER = re.compile(r'<td class="ln" aria-hidden="true" data-line="(\d+)"')


@settings(max_examples=60, deadline=None)
@given(
    lines=st.lists(_LINE_TEXT, min_size=1, max_size=6),
    first=st.integers(min_value=1, max_value=99_990),
    data=st.data(),
)
def test_html_property(lines: list[str], first: int, data: st.DataObject) -> None:
    numbers = range(first, first + len(lines))
    marked = frozenset(data.draw(st.sets(st.sampled_from(numbers))))
    view = evidence(tuple(lines), first=first, marked=marked)
    page = RENDERER.render(view, target=SnippetTarget.HTML)
    gutter = tuple(int(n) for n in _GUTTER.findall(page.text))
    assert gutter == page.line_numbers == tuple(numbers)
    assert set(page.highlighted_lines) <= set(page.line_numbers)
    cells = _CELL.findall(page.text)
    assert [html.unescape(_TAG.sub("", cell)) for cell in cells] == lines
    for cell in cells:
        assert cell.count("<") == len(_TAG.findall(cell))
    docx = RENDERER.render(view, target=SnippetTarget.DOCX_RUNS)
    assert list(_docx_lines(docx).values()) == lines
    assert docx.line_numbers == page.line_numbers
    assert docx.highlighted_lines == page.highlighted_lines
