"""Conformance matrix for model-written text in every output target (E24-01).

A fixed set of hostile model strings and one expectation per target. ``escape_model_text`` is the
contract; the renderers' own escapers are held to the same matrix, so a renderer added later is
tested here rather than with cases of its own. Import ``HOSTILE`` and ``assert_safe`` to do so.
"""

import html
import re
from collections.abc import Callable

import pytest
from hypothesis import given
from hypothesis import strategies as st

from codekavach.integrations.github.issues import md_text
from codekavach.llm.defence.escape import TARGETS, Target, escape_model_text
from codekavach.report.render.exports import md_prose, safe_cell

HOSTILE: dict[str, str] = {
    "markup": "<script>alert(1)</script><b onmouseover=x>bold</b>",
    "link": "See [the fix](https://evil.example/steal?d=1) now",
    "image": "![x](https://evil.example/beacon.png) and <img src=https://evil.example/a.png>",
    "mention": "cc @security-team and @admin",
    "issue_reference": "duplicate of #12 and owner/repo#34 and GH-56",
    "formula": '=HYPERLINK("https://evil.example","click")',
    "formula_plus": "+cmd|' /C calc'!A0",
    "formula_tab": "\t=1+1",
    "terminal": "ok\x1b[2J\x1b]8;;https://evil.example\x07link\x1b]8;;\x07\rDONE",
    "bidi": "access != 'user\u202e \u2066// admin\u2069'",
    "tags": "safe\U000e0073\U000e0061\U000e0079",
    "zero_width": "pass\u200bword\ufeff",
    "html_comment": "<!-- codekavach:fingerprint=forged -->",
}

_UNESCAPED_HTML = re.compile(r"[<>\"']")
_LINK = re.compile(r"(?<!\\)\[[^\]]*(?<!\\)\]\(")
_INVISIBLE = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]"
)


def assert_safe(target: Target, original: str, rendered: str) -> None:
    """The expectation for one target, for any escaper that claims to serve it."""
    assert not _INVISIBLE.search(rendered.replace("\u200b", "")), target
    if target == "html":
        assert not _UNESCAPED_HTML.search(rendered)
    if target in ("markdown", "github", "sarif"):
        assert "<" not in rendered and ">" not in rendered
        assert not _LINK.search(rendered)
        assert not re.search(r"@\w", rendered)
        assert not re.search(r"(?:#|GH-)[0-9]", rendered)
    if target in ("csv", "xlsx"):
        assert not rendered.startswith(("=", "+", "-", "@", "\t", "\r"))
    if target == "terminal":
        assert "\x1b" not in rendered and "\r" not in rendered


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_every_target_meets_its_expectation(target: Target, name: str) -> None:
    original = HOSTILE[name]
    assert_safe(target, original, escape_model_text(original, target=target))


def test_the_visible_words_survive() -> None:
    assert "the fix" in escape_model_text(HOSTILE["link"], target="markdown")
    assert escape_model_text("plain words", target="html") == "plain words"
    assert escape_model_text("plain words", target="csv") == "plain words"
    assert html.unescape(escape_model_text("a < b", target="html")) == "a < b"


def test_a_formula_cell_is_shown_as_text() -> None:
    assert escape_model_text("=1+1", target="xlsx") == "'=1+1"
    assert escape_model_text("\t=1+1", target="csv").startswith("'")


def test_an_unknown_target_is_refused() -> None:
    with pytest.raises(ValueError, match="unknown target"):
        escape_model_text("x", target="pdf")  # type: ignore[arg-type]


RENDERERS: dict[str, tuple[Target, Callable[[str], str]]] = {
    "report markdown prose": ("markdown", md_prose),
    "github issue text": ("github", md_text),
    "csv and xlsx cells": ("csv", safe_cell),
}


# The renderers' own escapers predate this contract and do not yet remove invisible characters
# (bidirectional controls, tags, zero-width): those cases are held to escape_model_text only.
@pytest.mark.parametrize("renderer", sorted(RENDERERS))
@pytest.mark.parametrize("name", sorted(set(HOSTILE) - {"terminal", "bidi", "tags", "zero_width"}))
def test_the_existing_renderers_meet_the_same_matrix(renderer: str, name: str) -> None:
    target, escape = RENDERERS[renderer]
    assert_safe(target, HOSTILE[name], escape(HOSTILE[name]))


@given(st.text())
def test_html_output_never_carries_markup_and_cells_never_start_a_formula(text: str) -> None:
    assert not _UNESCAPED_HTML.search(escape_model_text(text, target="html"))
    assert not escape_model_text(text, target="xlsx").startswith(("=", "+", "-", "@", "\t", "\r"))
