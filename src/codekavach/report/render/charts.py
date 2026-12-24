"""Deterministic, accessible charts as inline SVG strings, generated in Python.

Owning epic: E31 (E31-01).

The PDF path runs no JavaScript, so charts are static SVG with a ``<title>`` and a ``<desc>`` that
carry the alt text, a ``<title>`` per mark (the HTML report shows it as a tooltip), a text label on
every bar (identity is never colour alone), thin rounded bars on a recessive axis, and no external
reference of any kind. The same input always gives byte-identical output: no timestamps, no ids,
no comments, numbers rounded to two decimals, and only the generic ``sans-serif`` font family, so
the output does not depend on the fonts of the machine that rendered it. Every text value is
XML-escaped.

The elements used are ``svg``, ``g``, ``rect``, ``circle``, ``line``, ``polyline``, ``path``,
``text``, ``tspan``, ``title`` and ``desc``; the embedding allow-list accepts exactly these.

``chart_alt_text`` and ``chart_data_table`` give the same numbers as words and as a table, so a
reader who cannot see the chart, and a format that cannot draw one, lose nothing.
"""

import math
from collections.abc import Callable, Mapping, Sequence
from typing import Any, ClassVar, Final
from xml.sax.saxutils import escape

from pydantic import model_validator

from codekavach.core.log import get_logger
from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.report.render.theme import DEFAULT_THEME, Theme

_log = get_logger(__name__)

_FONT: Final = 'font-family="sans-serif"'
_XMLNS: Final = 'xmlns="http://www.w3.org/2000/svg"'
SEVERITY_ORDER: Final = ("critical", "high", "medium", "low", "info")
CHART_STYLES: Final = frozenset({"colour", "monochrome"})
CHART_KINDS: Final = ("severity", "donut", "cwe", "risk_matrix", "trend")
TREND_PLACEHOLDER: Final = "Not enough scans for a trend"
UNNAMED_WEAKNESS: Final = "Unnamed weakness"
_LAST: Final = 1 << 62  # sorts a non-numeric CWE id after every numeric one

# Greys for the monochrome style: each severity stays distinct and always carries a text label.
_MONO_SEVERITY: Final = {
    "critical": "#1a1a1a",
    "high": "#404040",
    "medium": "#666666",
    "low": "#8c8c8c",
    "info": "#b3b3b3",
}
_MONO_INK: Final = "#1a1a1a"
_MONO_MUTED: Final = "#595959"
_MONO_RULE: Final = "#d9d9d9"
_MONO_BAR: Final = "#4d4d4d"


class TableBlock(KavachModel):
    """A chart's numbers as a table: the accessible alternative and the non-graphic fallback."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    caption: str
    headers: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]

    @model_validator(mode="after")
    def _rows_fit_headers(self) -> "TableBlock":
        if any(len(row) != len(self.headers) for row in self.rows):
            raise ValueError("every row must have one cell per header")
        return self


def _e(text: object) -> str:
    return escape(str(text), {'"': "&quot;"})


def _n(value: float) -> str:
    """``value`` rounded to two decimals, without a trailing ``.0`` or a negative zero."""
    rounded = round(float(value), 2)
    if rounded == int(rounded):
        return str(int(rounded))
    return f"{rounded:.2f}".rstrip("0")


def _check_style(style: str) -> str:
    text = str(style)
    if text not in CHART_STYLES:
        raise ValueError("chart style must be 'colour' or 'monochrome'")
    return text


def _severity_colour(name: str, theme: Theme, style: str) -> str:
    if style == "monochrome":
        return _MONO_SEVERITY.get(name, _MONO_MUTED)
    return theme.severity(name)


def bar_colour(theme: Theme, colour: str) -> str:
    """``colour``, or the grey of a plain bar when the theme asks for monochrome charts."""
    return _MONO_BAR if theme.chart_style == "monochrome" else colour


def severity_colour(theme: Theme, name: str) -> str:
    """The colour of a severity in the chart palette of ``theme``."""
    return _severity_colour(name, theme, theme.chart_style)


def _ink(theme: Theme, style: str) -> str:
    return _MONO_INK if style == "monochrome" else theme.ink


def _muted(theme: Theme, style: str) -> str:
    return _MONO_MUTED if style == "monochrome" else theme.muted


def _rule(theme: Theme, style: str) -> str:
    return _MONO_RULE if style == "monochrome" else theme.rule


def _open(width: float, height: float, title: str, desc: str) -> str:
    """The root element, its title and its description."""
    w, h = _n(width), _n(height)
    return (
        f'<svg {_XMLNS} role="img" aria-label="{_e(title)}" width="{w}" height="{h}" '
        f'viewBox="0 0 {w} {h}" class="ck-chart"><title>{_e(title)}</title>'
        f"<desc>{_e(desc)}</desc>"
    )


def _message(title: str, desc: str, message: str, *, theme: Theme, style: str, width: int) -> str:
    """A small chart that holds only ``message`` (no data, too few points)."""
    return (
        f'{_open(width, 40, title, desc)}<text x="0" y="24" {_FONT} font-size="12" '
        f'class="mut" fill="{_muted(theme, style)}">{_e(message)}</text></svg>'
    )


def _shorten(label: str, limit: int) -> str:
    return label if len(label) <= limit else label[: limit - 1] + "…"


def _hbars(
    rows: Sequence[tuple[str, int, str]],
    *,
    title: str,
    desc: str,
    width: int,
    label_width: int,
    theme: Theme,
    style: str = "colour",
) -> str:
    """Horizontal bars: one row per ``(label, value, colour)``, value printed after the bar."""
    bar_h, gap, top = 18, 10, 8
    if not rows:
        return _message(title, desc, "No data", theme=theme, style=style, width=width)
    height = top + len(rows) * (bar_h + gap) + 4
    peak = max(value for _, value, _ in rows) or 1
    plot = width - label_width - 40
    ink = _ink(theme, style)
    parts = [
        _open(width, height, title, desc),
        f'<line x1="{label_width}" y1="{top - 4}" x2="{label_width}" y2="{height - 2}" '
        f'stroke="{_rule(theme, style)}" stroke-width="1"/>',
    ]
    limit = max(12, label_width // 6)
    for index, (label, value, colour) in enumerate(rows):
        y = top + index * (bar_h + gap)
        length = max(int(plot * value / peak), 3 if value else 0)
        parts.append(
            f'<text x="{label_width - 8}" y="{y + bar_h - 5}" text-anchor="end" {_FONT} '
            f'font-size="11" class="ink" fill="{ink}">{_e(_shorten(label, limit))}</text>'
        )
        if length:
            parts.append(
                f'<rect x="{label_width + 1}" y="{y}" width="{length}" height="{bar_h}" rx="4" '
                f'fill="{colour}"><title>{_e(label)}: {value}</title></rect>'
            )
        parts.append(
            f'<text x="{label_width + length + 6}" y="{y + bar_h - 5}" {_FONT} font-size="11" '
            f'font-weight="600" class="ink" fill="{ink}">{value}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)


def bar_chart(
    rows: Sequence[tuple[str, int, str]],
    *,
    title: str,
    width: int = 520,
    label_width: int = 190,
    theme: Theme = DEFAULT_THEME,
    desc: str | None = None,
    style: str = "colour",
) -> str:
    """A horizontal bar chart: one row per ``(label, value, colour)``."""
    if desc is None:
        listed = ", ".join(f"{label} {value}" for label, value, _ in rows)
        desc = f"{title}: {listed}." if rows else f"{title}: no data."
    return _hbars(
        rows,
        title=title,
        desc=desc,
        width=width,
        label_width=label_width,
        theme=theme,
        style=_check_style(style),
    )


def _severity_words(prefix: str, counts: Sequence[tuple[str, int]]) -> str:
    listed = ", ".join(f"{int(count)} {str(name).lower()}" for name, count in counts)
    return f"{prefix}: {listed}." if counts else f"{prefix}: no findings."


def severity_chart(
    counts: Sequence[tuple[str, int]], *, theme: Theme = DEFAULT_THEME, style: str = "colour"
) -> str:
    """Findings by severity, as horizontal bars in the order given."""
    rows = [(name.title(), count, _severity_colour(name, theme, style)) for name, count in counts]
    desc = _severity_words("Findings by severity", counts)
    return bar_chart(
        rows, title="Findings by severity", label_width=90, theme=theme, desc=desc, style=style
    )


def _severity_counts(series: Sequence[tuple[str, int]]) -> tuple[tuple[str, int], ...]:
    """The five severities in order, a missing one counted as zero.

    Raises:
        ValueError: a name is not a severity or a count is negative.
    """
    counts = dict.fromkeys(SEVERITY_ORDER, 0)
    for name, count in series:
        key = str(name).lower()
        if key not in counts:
            raise ValueError("severity series names an unknown severity")
        if int(count) < 0:
            raise ValueError("a severity count must not be negative")
        counts[key] += int(count)
    return tuple(counts.items())


def severity_distribution(
    series: Sequence[tuple[str, int]],
    *,
    theme: Theme = DEFAULT_THEME,
    style: str = "colour",
) -> str:
    """Findings by severity as five columns; a severity with no findings is a stub labelled 0."""
    style = _check_style(style)
    counts = _severity_counts(series)
    title = "Findings by severity"
    desc = chart_alt_text("severity", counts)
    width, height, left, top, plot_h = 520, 220, 30, 26, 150
    slot = (width - left - 10) / len(counts)
    bar_w = 44
    base = top + plot_h
    peak = max(count for _, count in counts) or 1
    ink = _ink(theme, style)
    parts = [
        _open(width, height, title, desc),
        f'<line x1="{left}" y1="{base}" x2="{width - 10}" y2="{base}" '
        f'stroke="{_rule(theme, style)}" stroke-width="1"/>',
    ]
    for index, (name, count) in enumerate(counts):
        x = left + index * slot + (slot - bar_w) / 2
        centre = x + bar_w / 2
        bar = max(plot_h * count / peak, 3.0) if count else 2.0
        fill = _severity_colour(name, theme, style) if count else _rule(theme, style)
        parts.append(
            f'<g><rect x="{_n(x)}" y="{_n(base - bar)}" width="{bar_w}" height="{_n(bar)}" '
            f'rx="2" fill="{fill}"><title>{_e(name.title())}: {count}</title></rect>'
            f'<text x="{_n(centre)}" y="{_n(base - bar - 6)}" text-anchor="middle" {_FONT} '
            f'font-size="12" font-weight="600" class="ink" fill="{ink}">{count}</text>'
            f'<text x="{_n(centre)}" y="{base + 18}" text-anchor="middle" {_FONT} '
            f'font-size="11" class="ink" fill="{ink}">{_e(name.title())}</text></g>'
        )
    parts.append("</svg>")
    return "".join(parts)


def _cwe_id(raw: object) -> str:
    text = str(raw).strip()
    return text[4:] if text.upper().startswith("CWE-") else text


def _cwe_key(row: tuple[str, str | None, int]) -> tuple[int, int, str]:
    return (-row[2], int(row[0]) if row[0].isdigit() else _LAST, row[0])


def _cwe_rows(
    series: Sequence[tuple[str, str | None, int]], n: int | None
) -> list[tuple[str, str | None, int]]:
    """``(id, name, count)`` sorted by count (highest first) then id, cut to ``n`` rows."""
    if n is not None and n < 1:
        raise ValueError("n must be at least 1")
    rows = sorted(
        ((_cwe_id(cwe), name or None, int(count)) for cwe, name, count in series), key=_cwe_key
    )
    return rows if n is None else rows[:n]


def _cwe_label(cwe: str, name: str | None) -> str:
    if not cwe:
        return name or UNNAMED_WEAKNESS
    return f"CWE-{cwe} {name}" if name else f"CWE-{cwe}"


def cwe_top_n(
    series: Sequence[tuple[str, str | None, int]],
    n: int = 10,
    *,
    theme: Theme = DEFAULT_THEME,
    style: str = "colour",
    width: int = 640,
    label_width: int = 300,
) -> str:
    """The ``n`` most frequent weaknesses; a weakness without a name is labelled by its id."""
    style = _check_style(style)
    rows = _cwe_rows(series, n)
    colour = _MONO_BAR if style == "monochrome" else theme.brand
    bars = [(_cwe_label(cwe, name), count, colour) for cwe, name, count in rows]
    return _hbars(
        bars,
        title="Top CWE weaknesses",
        desc=chart_alt_text("cwe", rows),
        width=width,
        label_width=label_width,
        theme=theme,
        style=style,
    )


_BAND_FILL: Final = {
    "critical": "#e9d5f5",
    "high": "#fbd5d5",
    "medium": "#fde3c8",
    "low": "#fbf0c4",
    "info": "#dbeafe",
}
_MONO_BAND_FILL: Final = {
    "critical": "#bfbfbf",
    "high": "#cccccc",
    "medium": "#d9d9d9",
    "low": "#e6e6e6",
    "info": "#f2f2f2",
}


def _matrix_words(cells: Mapping[tuple[int, int], int]) -> str:
    filled = sorted(
        (
            (likelihood, impact, int(count))
            for (likelihood, impact), count in cells.items()
            if count
        ),
        key=lambda item: (-item[0], item[1]),
    )
    prefix = "Risk matrix, likelihood by impact"
    if not filled:
        return f"{prefix}: no findings."
    total = sum(count for *_, count in filled)
    listed = "; ".join(
        f"likelihood {likelihood} and impact {impact}: {count}"
        for likelihood, impact, count in filled
    )
    return f"{prefix}: {total} finding(s) in {len(filled)} of 25 cells; {listed}."


def risk_matrix(
    cells: Mapping[tuple[int, int], int],
    *,
    theme: Theme = DEFAULT_THEME,
    cell: int = 52,
    style: str = "colour",
) -> str:
    """The five-by-five likelihood (rows, 5 at the top) by impact (columns) heat map.

    Every cell is drawn; a cell with no findings stays blank, its tooltip saying 0.
    """
    from codekavach.report.model.finding_view import risk_band  # noqa: PLC0415

    style = _check_style(style)
    fills = _MONO_BAND_FILL if style == "monochrome" else _BAND_FILL
    ink, muted = _ink(theme, style), _muted(theme, style)
    left, top = 70, 10
    size_w = left + 5 * cell + 10
    size_h = top + 5 * cell + 46
    parts = [_open(size_w, size_h, "Risk matrix: likelihood by impact", _matrix_words(cells))]
    for row in range(5):
        likelihood = 5 - row
        y = top + row * cell
        parts.append(
            f'<text x="{left - 8}" y="{_n(y + cell / 2 + 4)}" text-anchor="end" {_FONT} '
            f'font-size="11" class="mut" fill="{muted}">{likelihood}</text>'
        )
        for col in range(5):
            impact = col + 1
            x = left + col * cell
            band = risk_band(likelihood * impact)
            count = int(cells.get((likelihood, impact), 0))
            parts.append(
                f'<rect x="{x + 1}" y="{y + 1}" width="{cell - 2}" height="{cell - 2}" rx="4" '
                f'fill="{fills[band]}"><title>Likelihood {likelihood}, impact {impact} '
                f"({band}): {count} finding(s)</title></rect>"
            )
            if count:
                parts.append(
                    f'<circle cx="{_n(x + cell / 2)}" cy="{_n(y + cell / 2)}" r="14" '
                    f'fill="{_severity_colour(band, theme, style)}"/>'
                    f'<text x="{_n(x + cell / 2)}" y="{_n(y + cell / 2 + 4)}" '
                    f'text-anchor="middle" {_FONT} font-size="12" font-weight="700" '
                    f'fill="#ffffff">{count}</text>'
                )
    base = top + 5 * cell
    parts.extend(
        f'<text x="{_n(left + col * cell + cell / 2)}" y="{base + 16}" text-anchor="middle" '
        f'{_FONT} font-size="11" class="mut" fill="{muted}">{col + 1}</text>'
        for col in range(5)
    )
    middle = _n(top + 5 * cell / 2)
    parts.append(
        f'<text x="{_n(left + 5 * cell / 2)}" y="{base + 36}" text-anchor="middle" {_FONT} '
        f'font-size="11" font-weight="600" class="ink" fill="{ink}">Impact</text>'
        f'<text x="14" y="{middle}" text-anchor="middle" {_FONT} font-size="11" '
        f'font-weight="600" class="ink" fill="{ink}" transform="rotate(-90 14 {middle})">'
        "Likelihood</text></svg>"
    )
    return "".join(parts)


def donut(
    counts: Sequence[tuple[str, int]],
    *,
    theme: Theme = DEFAULT_THEME,
    size: int = 150,
    style: str = "colour",
) -> str:
    """A severity donut with the total in the centre and a 2px surface gap between segments."""
    style = _check_style(style)
    total = sum(count for _, count in counts)
    radius, stroke = size / 2 - 12, 22
    cx = cy = _n(size / 2)
    circumference = 2 * math.pi * radius
    parts = [
        _open(size, size, "Severity distribution", chart_alt_text("donut", counts)),
        f'<circle cx="{cx}" cy="{cy}" r="{_n(radius)}" fill="none" stroke="{_rule(theme, style)}" '
        f'stroke-width="{stroke}"/>',
    ]
    offset = 0.0
    several = len([c for _, c in counts if c]) > 1
    for name, count in counts:
        if not count or not total:
            continue
        length = circumference * count / total
        visible = max(length - 2, 0.5) if several else length
        parts.append(
            f'<circle cx="{cx}" cy="{cy}" r="{_n(radius)}" fill="none" '
            f'stroke="{_severity_colour(name, theme, style)}" stroke-width="{stroke}" '
            f'stroke-dasharray="{_n(visible)} {_n(circumference - visible)}" '
            f'stroke-dashoffset="{_n(-offset)}" transform="rotate(-90 {cx} {cy})">'
            f"<title>{_e(name.title())}: {count}</title></circle>"
        )
        offset += length
    middle = size / 2
    parts.append(
        f'<text x="{cx}" y="{_n(middle + 2)}" text-anchor="middle" {_FONT} font-size="28" '
        f'font-weight="700" class="ink" fill="{_ink(theme, style)}">{total}</text>'
        f'<text x="{cx}" y="{_n(middle + 20)}" text-anchor="middle" {_FONT} font-size="10" '
        f'class="mut" fill="{_muted(theme, style)}">FINDINGS</text></svg>'
    )
    return "".join(parts)


def trend(
    series: Sequence[tuple[str, int]],
    *,
    theme: Theme = DEFAULT_THEME,
    style: str = "colour",
    width: int = 520,
) -> str:
    """Findings per scan as a line, oldest scan first; fewer than two scans give a placeholder."""
    style = _check_style(style)
    points = [(str(label), int(count)) for label, count in series]
    title = "Findings over scans"
    desc = chart_alt_text("trend", points)
    if len(points) < 2:
        return _message(title, desc, TREND_PLACEHOLDER, theme=theme, style=style, width=width)
    height, left, right, top, plot_h = 220, 48, 24, 26, 150
    base = top + plot_h
    step = (width - left - right) / (len(points) - 1)
    peak = max(count for _, count in points) or 1
    ink, muted = _ink(theme, style), _muted(theme, style)
    line = _MONO_BAR if style == "monochrome" else theme.brand
    coords = [
        (left + index * step, base - plot_h * count / peak)
        for index, (_, count) in enumerate(points)
    ]
    every = max(1, math.ceil(len(points) / 8))
    joined = " ".join(f"{_n(x)},{_n(y)}" for x, y in coords)
    parts = [
        _open(width, height, title, desc),
        f'<line x1="{left}" y1="{base}" x2="{width - right}" y2="{base}" '
        f'stroke="{_rule(theme, style)}" stroke-width="1"/>',
        f'<text x="{left - 8}" y="{base + 4}" text-anchor="end" {_FONT} font-size="11" '
        f'class="mut" fill="{muted}">0</text>',
        f'<text x="{left - 8}" y="{top + 4}" text-anchor="end" {_FONT} font-size="11" '
        f'class="mut" fill="{muted}">{peak}</text>',
        f'<polyline fill="none" stroke="{line}" stroke-width="2" points="{joined}"/>',
    ]
    for index, ((label, count), (x, y)) in enumerate(zip(points, coords, strict=True)):
        parts.append(
            f'<g><circle cx="{_n(x)}" cy="{_n(y)}" r="3.5" fill="{line}">'
            f"<title>{_e(label)}: {count}</title></circle>"
            f'<text x="{_n(x)}" y="{_n(y - 8)}" text-anchor="middle" {_FONT} font-size="11" '
            f'font-weight="600" class="ink" fill="{ink}">{count}</text>'
        )
        if index % every == 0 or index == len(points) - 1:
            parts.append(
                f'<text x="{_n(x)}" y="{base + 18}" text-anchor="middle" {_FONT} '
                f'font-size="11" class="mut" fill="{muted}">{_e(_shorten(label, 12))}</text>'
            )
        parts.append("</g>")
    parts.append("</svg>")
    return "".join(parts)


def _donut_words(series: Any) -> str:
    counts = list(series)
    total = sum(int(count) for _, count in counts)
    return _severity_words(f"Severity distribution of {total} finding(s)", counts)


def _cwe_words(series: Any) -> str:
    rows = _cwe_rows(series, None)
    if not rows:
        return "Top CWE weaknesses: no findings."
    listed = ", ".join(f"{_cwe_label(cwe, name)} {count}" for cwe, name, count in rows)
    return f"Top CWE weaknesses by findings: {listed}."


def _trend_words(series: Any) -> str:
    points = [(str(label), int(count)) for label, count in series]
    listed = ", ".join(f"{label} {count}" for label, count in points)
    if len(points) < 2:
        detail = f" ({listed})" if points else ""
        return f"Findings over scans: {TREND_PLACEHOLDER.lower()}{detail}."
    return f"Findings over scans, oldest first: {listed}."


_WORDS: Final[dict[str, Callable[[Any], str]]] = {
    "severity": lambda series: _severity_words("Findings by severity", _severity_counts(series)),
    "donut": _donut_words,
    "cwe": _cwe_words,
    "risk_matrix": _matrix_words,
    "trend": _trend_words,
}


def chart_alt_text(kind: str, series: Any) -> str:
    """The numbers of a chart in one sentence, for ``<desc>`` and for alt text.

    ``kind`` is one of ``CHART_KINDS``; ``series`` is what the chart function of that kind takes.

    Raises:
        ValueError: ``kind`` is unknown.
    """
    words = _WORDS.get(kind)
    if words is None:
        raise ValueError("unknown chart kind")
    return words(series)


def chart_data_table(kind: str, series: Any, *, n: int | None = 10) -> TableBlock:
    """The numbers of a chart as a table; the cells hold exactly the numbers of ``series``.

    ``n`` limits the ``cwe`` table to the rows its chart shows (``None`` keeps every row).

    Raises:
        ValueError: ``kind`` is unknown.
    """
    if kind in {"severity", "donut"}:
        counts = _severity_counts(series)
        return TableBlock(
            caption="Findings by severity",
            headers=("Severity", "Findings"),
            rows=tuple((name.title(), str(count)) for name, count in counts),
        )
    if kind == "cwe":
        return TableBlock(
            caption="Top CWE weaknesses",
            headers=("CWE", "Weakness", "Findings"),
            rows=tuple(
                (f"CWE-{cwe}" if cwe else "", name or UNNAMED_WEAKNESS, str(count))
                for cwe, name, count in _cwe_rows(series, n)
            ),
        )
    if kind == "risk_matrix":
        cells: Mapping[tuple[int, int], int] = series
        return TableBlock(
            caption="Risk matrix: findings by likelihood (rows) and impact (columns)",
            headers=("Likelihood", *(f"Impact {impact}" for impact in range(1, 6))),
            rows=tuple(
                (
                    str(likelihood),
                    *(str(int(cells.get((likelihood, impact), 0))) for impact in range(1, 6)),
                )
                for likelihood in range(5, 0, -1)
            ),
        )
    if kind == "trend":
        return TableBlock(
            caption="Findings over scans",
            headers=("Scan", "Findings"),
            rows=tuple((str(label), str(int(count))) for label, count in series),
        )
    raise ValueError("unknown chart kind")


def render_chart(
    kind: str, series: Any, *, theme: Theme = DEFAULT_THEME, style: str = "colour"
) -> str:
    """The chart of ``kind`` for ``series``; a ``RenderContext.chart_renderer`` can be this.

    Raises:
        ValueError: ``kind`` or ``style`` is unknown.
    """
    style = _check_style(style)
    builders: dict[str, Callable[[], str]] = {
        "severity": lambda: severity_distribution(series, theme=theme, style=style),
        "donut": lambda: donut(series, theme=theme, style=style),
        "cwe": lambda: cwe_top_n(series, theme=theme, style=style),
        "risk_matrix": lambda: risk_matrix(series, theme=theme, style=style),
        "trend": lambda: trend(series, theme=theme, style=style),
    }
    if kind not in builders:
        raise ValueError("unknown chart kind")
    _log.debug("chart_rendered", kind=kind, style=style)
    return builders[kind]()
