"""Spreadsheet cell neutralisation shared by the CSV and XLSX renderers (CWE-1236).

Owning epic: E31 (E31-03).

A finding title, a symbol or a model-written sentence can start with ``=`` or ``-``, and a
spreadsheet would then evaluate it as a formula. Both renderers write every text cell through
:func:`neutralise_cell` so the two cannot diverge; the XLSX workbook also turns formula and URL
detection off as an independent second layer.
"""

from typing import Final

DANGEROUS_PREFIXES: Final = ("=", "+", "-", "@", "\t", "\r")


def neutralise_cell(value: str) -> str:
    """``value`` with one leading apostrophe when its first character starts a formula.

    Every other value, including one that only contains those characters later, is returned
    unchanged: ``neutralise_cell("-rm -rf /")`` is ``"'-rm -rf /"`` and
    ``neutralise_cell("SQL injection in =calculate_fee")`` is the input itself.
    """
    if value.startswith(DANGEROUS_PREFIXES):
        return "'" + value
    return value


def cell_text(value: object) -> str:
    """``value`` as neutralised cell text; ``None`` is an empty cell, never ``"None"``."""
    return neutralise_cell("" if value is None else str(value))
