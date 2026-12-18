"""One escaping contract for model-written text, per output target (E24-01).

Owning epic: E24.

Every renderer and integration that shows model-written text (impact, remediation, reasoning)
passes it through ``escape_model_text`` for its target, so that text a scanned repository steered
cannot turn into markup, a link, an image beacon, a notification, a spreadsheet formula or a
terminal control sequence. ``tests/security/test_output_escaping_matrix.py`` holds the hostile
strings and the expectation for each target; a renderer added later imports that matrix instead of
inventing its own cases.

Rules, applied after removing control characters (C0 except tab and newline, DEL, C1),
bidirectional controls, zero-width characters and Unicode tag characters from every target:

* ``html``: every markup character becomes an entity (``html.escape`` with quotes).
* ``markdown``, ``github`` and ``sarif`` (whose ``markdown`` message GitHub renders): ``&``, ``<``
  and ``>`` become entities, every inline Markdown control character is backslash-escaped, and
  ``@name``, ``#12`` and ``GH-12`` are broken with a zero-width space so that nobody is notified
  and no issue is cross-referenced.
* ``csv`` and ``xlsx``: a value that starts with ``=``, ``+``, ``-``, ``@``, a tab or a carriage
  return is prefixed with ``'`` so that a spreadsheet shows it rather than evaluating it
  (CWE-1236).
* ``docx``: only the removal above; the document library escapes XML itself.
* ``terminal``: the removal above, which takes out the escape character that starts every
  control sequence, and carriage returns, which can overwrite a line.
"""

import html
import re
from typing import Final, Literal

Target = Literal["html", "markdown", "docx", "xlsx", "csv", "sarif", "github", "terminal"]
TARGETS: Final[tuple[Target, ...]] = (
    "html",
    "markdown",
    "docx",
    "xlsx",
    "csv",
    "sarif",
    "github",
    "terminal",
)

_INVISIBLE: Final = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff"
    r"\U000e0000-\U000e007f]"
)
_MARKUP: Final = re.compile(r"([\\`*_\[\]()!#|~])")
_MENTION: Final = re.compile(r"@(?=\w)")
_REFERENCE: Final = re.compile(r"(#|\bGH-)(?=[0-9])")
_FORMULA: Final = ("=", "+", "-", "@", "\t", "\r")
_ZWSP: Final = "\u200b"


def strip_invisible(text: str) -> str:
    """``text`` without control, bidirectional, zero-width or tag characters (tab, newline kept)."""
    return _INVISIBLE.sub("", text.replace("\r\n", "\n"))


def _markdown(text: str) -> str:
    value = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    value = _MARKUP.sub(r"\\\1", value)
    value = _MENTION.sub("@" + _ZWSP, value)
    return _REFERENCE.sub("\\1" + _ZWSP, value)


def escape_model_text(text: str, *, target: Target) -> str:
    """``text`` made safe to show literally in ``target``; see the module notes for the rules."""
    if target not in TARGETS:
        raise ValueError(f"unknown target {target!r}")
    leading_formula = text.startswith(_FORMULA)
    value = strip_invisible(text)
    if target == "html":
        return html.escape(value, quote=True)
    if target in ("markdown", "github", "sarif"):
        return _markdown(value)
    if target in ("csv", "xlsx"):
        return "'" + value if leading_formula or value.startswith(_FORMULA) else value
    return value
