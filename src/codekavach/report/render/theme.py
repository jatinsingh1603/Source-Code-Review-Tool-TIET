"""The white-label theme: colours, fonts and branding shared by every format.

Owning epic: E31 (E31-01). A consultancy changes the theme, not the templates. Colours are
validated as hex so a theme value can never inject CSS, and the footer text refuses CSS and HTML
syntax characters for the same reason.

Built-in themes are ``codekavach`` (the default) and ``high-contrast``. A theme file is TOML whose
keys are ``Theme`` field names; the logo and the classification banner are never theme keys,
they come only from ``reporting.logo`` and ``reporting.classification`` (``load_theme``).

Accessibility checks (``theme_issues``, ``validate_theme``):

- Contrast is the WCAG 2.x contrast ratio. Each sRGB channel ``c`` in [0, 1] is linearised as
  ``c / 12.92`` when ``c <= 0.04045`` and ``((c + 0.055) / 1.055) ** 2.4`` otherwise; relative
  luminance is ``L = 0.2126 R + 0.7152 G + 0.0722 B``; the ratio is
  ``(L_light + 0.05) / (L_dark + 0.05)``. Body text (``ink`` and ``muted`` on ``surface``) needs
  4.5:1 (WCAG 1.4.3); large text (``brand`` on ``surface``, the white header text on
  ``brand_dark``) needs 3:1; each severity colour against ``surface`` needs 3:1 as a graphical
  indicator (WCAG 1.4.11).
- Colour-vision deficiency is simulated with the severity-1.0 matrices of Machado, Oliveira and
  Fernandes, "A Physiologically-based Model for Simulation of Color Vision Deficiency", IEEE
  TVCG 15(6), 2009, applied to linear RGB (values clipped to [0, 1] afterwards)::

      protanopia     [ 0.152286  1.052583 -0.204868]
                     [ 0.114503  0.786281  0.099216]
                     [-0.003882 -0.048116  1.051998]
      deuteranopia   [ 0.367322  0.860646 -0.227968]
                     [ 0.280085  0.672501  0.047413]
                     [-0.011820  0.042940  0.968881]
      tritanopia     [ 1.255528 -0.076749 -0.178779]
                     [-0.078411  0.930809  0.147602]
                     [ 0.004733  0.691367  0.303900]

  The distance between two colours is CIE76 Delta E: Euclidean distance in CIE L*a*b*
  (D65 white), computed from the (simulated) linear RGB. Every pair of the five severity
  colours must be at least ``MIN_CVD_DISTANCE`` apart in normal vision and under each of the
  three simulations.
- Waiver: the default palette's ``medium`` (#e65100) and ``low`` (#b58900) are only about
  2.1 Delta E apart under deuteranopia. The default colours are not changed here; the pair is
  waived under deuteranopia only (``CVD_WAIVED_PAIRS``) because every renderer prints the
  severity name beside its colour, so colour is never the only cue (WCAG 1.4.1). The
  ``high-contrast`` theme needs no waiver.

Logo assets (``check_logo``, ``load_logo``): a logo is a local PNG or SVG inside an allowed root
(symlinks resolved), at most ``MAX_LOGO_BYTES``; never a URL or a ``data:`` URI. An SVG is
refused when it has a DOCTYPE or entity declaration, a script, ``foreignObject``, ``iframe``,
``object`` or ``embed`` element, an ``on*`` event attribute, an href that is not a same-document
``#id`` reference, or a ``url(...)`` or ``@import`` that points outside the document. DTDs are
refused before parsing, so the standard-library parser never sees an entity declaration.
"""

import itertools
import math
import re
import tomllib
import xml.etree.ElementTree as ET  # DTDs and entities are refused before parsing (_svg_problem)
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, ClassVar, Final, Literal

from pydantic import Field, ValidationError, field_validator

from codekavach.config.models.reporting import ReportingSettings
from codekavach.core.log import get_logger
from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.report.render.base import RenderError

_log = get_logger("codekavach.report")

_HEX = r"^#[0-9a-fA-F]{6}$"
_HEX_RE = re.compile(_HEX)
_UNSAFE_TEXT = frozenset("<>{};\\")

COLOUR_FIELDS: Final = (
    "brand",
    "brand_dark",
    "accent",
    "ink",
    "muted",
    "rule",
    "surface",
    "panel",
    "critical",
    "high",
    "medium",
    "low",
    "info",
)
SEVERITY_FIELDS: Final = ("critical", "high", "medium", "low", "info")
_SEVERITIES = frozenset(SEVERITY_FIELDS)

MAX_FOOTER_LENGTH: Final = 200
MAX_BANNER_LENGTH: Final = 120
MAX_LOGO_BYTES: Final = 512 * 1024
MAX_THEME_FILE_BYTES: Final = 64 * 1024

BODY_TEXT_RATIO: Final = 4.5
LARGE_TEXT_RATIO: Final = 3.0
INDICATOR_RATIO: Final = 3.0
MIN_CVD_DISTANCE: Final = 10.0
"""Smallest CIE76 Delta E allowed between two severity colours, in any simulated vision."""

_HEADER_TEXT: Final = "#ffffff"


class Theme(KavachModel):
    """Colours, typography and branding of a report."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    name: str = "codekavach"
    brand: str = Field(default="#0b3d91", pattern=_HEX)
    brand_dark: str = Field(default="#072a66", pattern=_HEX)
    accent: str = Field(default="#00897b", pattern=_HEX)
    ink: str = Field(default="#1b2330", pattern=_HEX)
    muted: str = Field(default="#5b6575", pattern=_HEX)
    rule: str = Field(default="#dde3ec", pattern=_HEX)
    surface: str = Field(default="#ffffff", pattern=_HEX)
    panel: str = Field(default="#f5f7fb", pattern=_HEX)
    critical: str = Field(default="#6a1b9a", pattern=_HEX)
    high: str = Field(default="#c62828", pattern=_HEX)
    medium: str = Field(default="#e65100", pattern=_HEX)
    low: str = Field(default="#b58900", pattern=_HEX)
    info: str = Field(default="#1565c0", pattern=_HEX)
    font_body: str = (
        '"Inter", "Segoe UI", "Helvetica Neue", Helvetica, Arial, "Liberation Sans", sans-serif'
    )
    font_mono: str = (
        '"JetBrains Mono", "SFMono-Regular", Menlo, Consolas, "DejaVu Sans Mono", monospace'
    )
    logo_path: Path | None = None
    footer_text: str = Field(default="", max_length=MAX_FOOTER_LENGTH)
    classification_banner: str = Field(default="Confidential", max_length=MAX_BANNER_LENGTH)
    dark_mode_colours: dict[str, str] = Field(default_factory=dict)
    chart_style: Literal["colour", "monochrome"] = "colour"

    @field_validator("font_body", "font_mono")
    @classmethod
    def _safe_font(cls, value: str) -> str:
        if any(char in value for char in ";{}<>\\"):
            raise ValueError("a font stack must not contain CSS syntax characters")
        return value

    @field_validator("footer_text")
    @classmethod
    def _safe_footer(cls, value: str) -> str:
        if any(char in _UNSAFE_TEXT for char in value):
            raise ValueError("the footer text must not contain CSS or HTML syntax characters")
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
            raise ValueError("the footer text must not contain control characters")
        return value

    @field_validator("dark_mode_colours")
    @classmethod
    def _check_dark_mode(cls, value: dict[str, str]) -> dict[str, str]:
        for key, colour in value.items():
            if key not in COLOUR_FIELDS:
                raise ValueError(f"dark_mode_colours key {key!r} is not a colour field")
            if not _HEX_RE.match(colour):
                raise ValueError(f"dark_mode_colours[{key!r}] must be a #rrggbb colour")
        return dict(sorted(value.items()))

    def severity(self, name: str) -> str:
        """The colour of severity ``name``."""
        return str(getattr(self, name, self.muted)) if name in _SEVERITIES else self.muted

    @property
    def primary_colour(self) -> str:
        """The brand colour."""
        return self.brand

    @property
    def accent_colour(self) -> str:
        """The accent colour."""
        return self.accent

    @property
    def severity_colours(self) -> dict[str, str]:
        """The five severity colours by severity name, critical first."""
        return {name: str(getattr(self, name)) for name in SEVERITY_FIELDS}

    @property
    def font_family(self) -> str:
        """The body font stack."""
        return self.font_body

    @property
    def mono_font_family(self) -> str:
        """The monospace font stack."""
        return self.font_mono


DEFAULT_THEME = Theme()

BUILT_IN_THEMES: Final[dict[str, Theme]] = {
    "codekavach": DEFAULT_THEME,
    "high-contrast": Theme(
        name="high-contrast",
        brand="#000080",
        brand_dark="#000000",
        accent="#005a50",
        ink="#000000",
        muted="#333333",
        rule="#000000",
        surface="#ffffff",
        panel="#f2f2f2",
        critical="#6d046b",
        high="#b30e34",
        medium="#a95d04",
        low="#04847d",
        info="#2247e0",
    ),
}


class ThemeIssue(KavachModel):
    """One problem found in a theme; ``field`` is the offending theme field, if any."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    code: str
    message: str
    field: str | None = None

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"


# --- colour science ---------------------------------------------------------------------------

_Rgb = tuple[float, float, float]

_MACHADO: Final[dict[str, tuple[_Rgb, _Rgb, _Rgb]]] = {
    "protanopia": (
        (0.152286, 1.052583, -0.204868),
        (0.114503, 0.786281, 0.099216),
        (-0.003882, -0.048116, 1.051998),
    ),
    "deuteranopia": (
        (0.367322, 0.860646, -0.227968),
        (0.280085, 0.672501, 0.047413),
        (-0.011820, 0.042940, 0.968881),
    ),
    "tritanopia": (
        (1.255528, -0.076749, -0.178779),
        (-0.078411, 0.930809, 0.147602),
        (0.004733, 0.691367, 0.303900),
    ),
}
CVD_KINDS: Final = tuple(_MACHADO)

CVD_WAIVED_PAIRS: Final[frozenset[tuple[str, frozenset[str]]]] = frozenset(
    {("deuteranopia", frozenset({"#e65100", "#b58900"}))}
)
"""(simulation, colour pair) combinations that are not reported; see the module docstring."""


def _check_hex(colour: str) -> str:
    if not _HEX_RE.match(colour):
        raise ValueError("not a #rrggbb colour")
    return colour.lower()


def _linear(colour: str) -> _Rgb:
    value = _check_hex(colour)
    channels = []
    for start in (1, 3, 5):
        c = int(value[start : start + 2], 16) / 255
        channels.append(c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4)
    return channels[0], channels[1], channels[2]


def _luminance(rgb: _Rgb) -> float:
    return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]


def contrast_ratio(fg: str, bg: str) -> float:
    """The WCAG 2.x contrast ratio of two ``#rrggbb`` colours, from 1.0 to 21.0.

    Raises:
        ValueError: a colour is not ``#rrggbb``.
    """
    first, second = _luminance(_linear(fg)), _luminance(_linear(bg))
    light, dark = max(first, second), min(first, second)
    return (light + 0.05) / (dark + 0.05)


def _simulate_linear(rgb: _Rgb, kind: str) -> _Rgb:
    try:
        matrix = _MACHADO[kind]
    except KeyError:
        raise ValueError(f"unknown colour-vision deficiency {kind!r}") from None
    out = [min(1.0, max(0.0, sum(row[i] * rgb[i] for i in range(3)))) for row in matrix]
    return out[0], out[1], out[2]


def _to_hex(rgb: _Rgb) -> str:
    def encode(c: float) -> int:
        s = c * 12.92 if c <= 0.0031308 else 1.055 * c ** (1 / 2.4) - 0.055
        return round(min(1.0, max(0.0, s)) * 255)

    return "#" + "".join(f"{encode(c):02x}" for c in rgb)


def simulate_cvd(colour: str, kind: str) -> str:
    """``colour`` as seen with ``kind`` (deuteranopia, protanopia or tritanopia), as hex.

    Raises:
        ValueError: ``colour`` is not ``#rrggbb`` or ``kind`` is unknown.
    """
    return _to_hex(_simulate_linear(_linear(colour), kind))


def _lab(rgb: _Rgb) -> _Rgb:
    r, g, b = rgb
    x = (0.4124564 * r + 0.3575761 * g + 0.1804375 * b) / 0.95047
    y = 0.2126729 * r + 0.7151522 * g + 0.0721750 * b
    z = (0.0193339 * r + 0.1191920 * g + 0.9503041 * b) / 1.08883

    def f(t: float) -> float:
        delta = 6 / 29
        return float(t ** (1 / 3)) if t > delta**3 else t / (3 * delta**2) + 4 / 29

    fx, fy, fz = f(x), f(y), f(z)
    return 116 * fy - 16, 500 * (fx - fy), 200 * (fy - fz)


def colour_distance(first: str, second: str, kind: str | None = None) -> float:
    """CIE76 Delta E between two colours, optionally both seen with deficiency ``kind``."""
    a, b = _linear(first), _linear(second)
    if kind is not None:
        a, b = _simulate_linear(a, kind), _simulate_linear(b, kind)
    return math.dist(_lab(a), _lab(b))


# --- theme checks -----------------------------------------------------------------------------


def _contrast_issue(
    code: str, field: str, fg: tuple[str, str], bg: tuple[str, str], needed: float
) -> ThemeIssue | None:
    """An issue when ``fg`` (name, colour) on ``bg`` (name, colour) is below ``needed``."""
    ratio = contrast_ratio(fg[1], bg[1])
    if ratio >= needed:
        return None
    return ThemeIssue(
        code=code,
        field=field,
        message=(
            f"{fg[0]} {fg[1].lower()} on {bg[0]} {bg[1].lower()} is {ratio:.2f}:1, "
            f"needs {needed:g}:1"
        ),
    )


def _colour_issues(theme: Theme) -> list[ThemeIssue]:
    surface = ("surface", theme.surface)
    found: list[ThemeIssue | None] = [
        _contrast_issue("low_contrast_text", "ink", ("ink", theme.ink), surface, BODY_TEXT_RATIO),
        _contrast_issue(
            "low_contrast_text", "muted", ("muted", theme.muted), surface, BODY_TEXT_RATIO
        ),
        _contrast_issue(
            "low_contrast_large", "brand", ("brand", theme.brand), surface, LARGE_TEXT_RATIO
        ),
        _contrast_issue(
            "low_contrast_large",
            "brand_dark",
            ("header text", _HEADER_TEXT),
            ("brand_dark", theme.brand_dark),
            LARGE_TEXT_RATIO,
        ),
    ]
    found.extend(
        _contrast_issue(
            "low_contrast_indicator", name, (name, theme.severity(name)), surface, INDICATOR_RATIO
        )
        for name in SEVERITY_FIELDS
    )
    issues = [issue for issue in found if issue is not None]
    for kind in (None, *CVD_KINDS):
        for first, second in itertools.combinations(SEVERITY_FIELDS, 2):
            a, b = theme.severity(first).lower(), theme.severity(second).lower()
            if kind is not None and (kind, frozenset({a, b})) in CVD_WAIVED_PAIRS:
                continue
            distance = colour_distance(a, b, kind)
            if distance < MIN_CVD_DISTANCE:
                seen = "normal vision" if kind is None else kind
                issues.append(
                    ThemeIssue(
                        code="severity_indistinct",
                        field=second,
                        message=(
                            f"{first} {a} and {second} {b} are {distance:.1f} Delta E apart "
                            f"under {seen}, needs {MIN_CVD_DISTANCE:g}"
                        ),
                    )
                )
    return issues


def theme_issues(theme: Theme, *, roots: Sequence[Path] = ()) -> tuple[ThemeIssue, ...]:
    """Every accessibility and asset problem of ``theme``; never raises for colour problems.

    The logo, when set, is checked against ``roots``; with no roots it is reported as outside.
    """
    issues = _colour_issues(theme)
    if theme.logo_path is not None:
        problem = _logo_problem(theme.logo_path, roots, MAX_LOGO_BYTES)
        if problem is not None:
            issues.append(ThemeIssue(code=problem[0], message=problem[1], field="logo_path"))
    return tuple(issues)


def validate_theme(theme: Theme, *, roots: Sequence[Path] = ()) -> tuple[str, ...]:
    """``theme_issues`` as human-readable warnings, each prefixed with its issue code."""
    return tuple(str(issue) for issue in theme_issues(theme, roots=roots))


def _fallback_fields(issue: ThemeIssue, attempt: int) -> list[str]:
    """The fields to reset for ``issue`` on repair round ``attempt`` (0, 1 or 2)."""
    if attempt >= 2:
        return list(COLOUR_FIELDS)
    fields = [issue.field] if issue.field else []
    if attempt == 1:
        if issue.code == "severity_indistinct":
            fields.extend(SEVERITY_FIELDS)
        elif issue.field != "brand_dark":
            fields.append("surface")
    return fields


def repair_theme(
    theme: Theme, *, roots: Sequence[Path] | None = None
) -> tuple[Theme, tuple[str, ...]]:
    """``theme`` with failing colours replaced by the default's, and the warnings; never blocks.

    The offending field of each issue falls back first; if a check still fails, its background
    (``surface``), or the whole severity palette, falls back too; as a last resort every colour
    falls back. With ``roots``, a logo that fails its checks is dropped.
    """
    warnings = [str(issue) for issue in _colour_issues(theme)]
    repaired = theme
    reset: dict[str, str] = {}
    for attempt in range(3):
        current = _colour_issues(repaired)
        if not current:
            break
        changes = {
            name: str(getattr(DEFAULT_THEME, name))
            for issue in current
            for name in _fallback_fields(issue, attempt)
        }
        repaired = repaired.evolve(**changes)
        reset.update({k: v for k, v in changes.items() if getattr(theme, k) != v})
    warnings.extend(f"theme_repaired: {name} reset to default {reset[name]}" for name in reset)
    if roots is not None and repaired.logo_path is not None:
        problem = _logo_problem(repaired.logo_path, roots, MAX_LOGO_BYTES)
        if problem is not None:
            warnings.append(f"{problem[0]}: {problem[1]}; the logo is left out")
            repaired = repaired.evolve(logo_path=None)
    if warnings:
        _log.info("theme_repaired", theme=repaired.name, warnings=len(warnings))
    return repaired, tuple(warnings)


# --- logo assets ------------------------------------------------------------------------------

_PNG_SIGNATURE: Final = b"\x89PNG\r\n\x1a\n"
_LOGO_SUFFIXES: Final = frozenset({".png", ".svg"})
_REMOTE_PREFIXES: Final = ("http:", "https:", "//", "data:", "file:", "ftp:")
_BANNED_SVG_ELEMENTS: Final = frozenset(
    {"script", "foreignobject", "iframe", "object", "embed", "handler", "listener"}
)
_URL_RE: Final = re.compile(r"url\(([^)]*)", re.IGNORECASE)
_LOCAL_REF_RE: Final = re.compile(r"^#[A-Za-z_][\w.\-:]*$")


def _local(name: str) -> str:
    return name.rsplit("}", 1)[-1].rsplit(":", 1)[-1].lower()


def _unsafe_css(text: str) -> str | None:
    lowered = text.lower()
    if "@import" in lowered:
        return "@import"
    if "expression(" in lowered or "javascript:" in lowered:
        return "script in a value"
    targets = (target.strip().strip("'\"").strip() for target in _URL_RE.findall(text))
    if any(not target.startswith("#") for target in targets):
        return "url() outside the document"
    return None


def _svg_attribute_problem(name: str, value: str) -> str | None:
    if name.startswith("on"):
        return f"{name} event attribute"
    if name == "href" and not _LOCAL_REF_RE.match(value.strip()):
        return "href outside the document"
    if name == "attributename" and "href" in value.lower():
        return "animated href"
    return _unsafe_css(value)


def _svg_element_problem(element: ET.Element) -> str | None:
    tag = _local(str(element.tag))
    if tag in _BANNED_SVG_ELEMENTS:
        return f"{tag} element"
    if tag == "style" and element.text and (reason := _unsafe_css(element.text)):
        return reason
    for raw_name, value in element.attrib.items():
        if reason := _svg_attribute_problem(_local(raw_name), value):
            return reason
    return None


def _svg_problem(text: str) -> str | None:
    """Why the SVG ``text`` is unsafe, or ``None`` when it is safe."""
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        return "DOCTYPE or ENTITY declaration"
    if "<?XML-STYLESHEET" in upper:
        return "xml-stylesheet instruction"
    try:
        root = ET.fromstring(text)  # noqa: S314  # no DTD can reach the parser (checked above)
    except ET.ParseError:
        return "not well-formed XML"
    if _local(str(root.tag)) != "svg":
        return "root element is not svg"
    for element in root.iter():
        if reason := _svg_element_problem(element):
            return reason
    return None


def sanitise_svg(text: str) -> str:
    """``text`` unchanged when it is a safe SVG.

    Raises:
        RenderError: ``asset_not_found``, the message saying why the SVG is unsafe.
    """
    reason = _svg_problem(text)
    if reason is not None:
        raise RenderError(f"unsafe SVG logo: {reason}", reason_code="asset_not_found")
    return text


def _logo_location_problem(
    raw: str, roots: Sequence[Path], max_bytes: int
) -> tuple[str, str] | None:
    """(issue code, message) when logo ``raw`` is remote, mistyped, outside, missing or large."""
    if raw.lower().startswith(_REMOTE_PREFIXES) or "://" in raw:
        return "asset_remote", "the logo must be a local file, not a remote or data URL"
    candidate = Path(raw)
    resolved = candidate.resolve()
    if candidate.suffix.lower() not in _LOGO_SUFFIXES:
        problem = ("asset_bad_type", "the logo must be a .png or .svg file")
    elif not any(resolved.is_relative_to(root.resolve()) for root in roots):
        problem = (
            "asset_outside_roots",
            "the logo is outside the project and template directories",
        )
    elif not resolved.is_file():
        problem = ("asset_not_found", f"the logo file {candidate.name} does not exist")
    elif (size := resolved.stat().st_size) > max_bytes:
        problem = ("asset_too_large", f"the logo is too large: {size} bytes, limit {max_bytes}")
    else:
        return None
    return problem


def _logo_content_problem(resolved: Path, max_bytes: int) -> tuple[str, str] | None:
    """(issue code, message) when the logo file's bytes are not a PNG or a safe SVG."""
    with resolved.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    if resolved.suffix.lower() == ".png":
        if data.startswith(_PNG_SIGNATURE):
            return None
        return "asset_bad_type", "the .png logo does not start with the PNG signature"
    try:
        reason = _svg_problem(data.decode("utf-8"))
    except UnicodeDecodeError:
        reason = "not UTF-8 text"
    return None if reason is None else ("asset_unsafe_svg", f"unsafe SVG logo: {reason}")


def _logo_problem(
    path: Path | str, roots: Sequence[Path], max_bytes: int
) -> tuple[str, str] | None:
    """(issue code, message) of the first problem with logo ``path``, or ``None``."""
    raw = str(path).strip()
    problem = _logo_location_problem(raw, roots, max_bytes)
    if problem is not None:
        return problem
    return _logo_content_problem(Path(raw).resolve(), max_bytes)


def check_logo(path: Path | str, *, roots: Sequence[Path], max_bytes: int = MAX_LOGO_BYTES) -> Path:
    """The resolved path of a safe local logo inside one of ``roots``.

    Raises:
        RenderError: ``asset_not_found``; the message says whether the logo is remote, missing,
            outside the roots, of the wrong type, too large or an unsafe SVG.
    """
    problem = _logo_problem(path, roots, max_bytes)
    if problem is not None:
        raise RenderError(problem[1], reason_code="asset_not_found")
    return Path(str(path).strip()).resolve()


def load_logo(path: Path | str, *, roots: Sequence[Path]) -> bytes:
    """The bytes of a checked logo; an SVG is also run through ``sanitise_svg``.

    Raises:
        RenderError: ``asset_not_found`` (see ``check_logo``).
    """
    resolved = check_logo(path, roots=roots)
    data = resolved.read_bytes()
    if resolved.suffix.lower() == ".svg":
        sanitise_svg(data.decode("utf-8"))
    return data


# --- loading ----------------------------------------------------------------------------------

_SETTINGS_ONLY_KEYS: Final = {
    "logo": "reporting.logo",
    "logo_path": "reporting.logo",
    "classification": "reporting.classification",
    "chart_style": "reporting.chart_style",
    "classification_banner": "reporting.classification",
}


def _is_path_like(value: str) -> bool:
    return value.lower().endswith(".toml") or "/" in value or "\\" in value


def _theme_from_mapping(data: Mapping[str, Any], default_name: str, warnings: list[str]) -> Theme:
    """A theme from TOML ``data``; bad keys and values are dropped with a warning."""
    values: dict[str, Any] = {"name": default_name}
    for key, value in data.items():
        if key in _SETTINGS_ONLY_KEYS:
            warnings.append(
                f"theme_ignored_key: {key} is not a theme key; set {_SETTINGS_ONLY_KEYS[key]}"
            )
        elif key not in Theme.model_fields:
            warnings.append(f"theme_unknown_key: {key} is not a theme key and is ignored")
        else:
            values[key] = value
    while True:
        try:
            return Theme.model_validate(values)
        except ValidationError as error:
            bad = {str(item["loc"][0]) for item in error.errors(include_input=False) if item["loc"]}
            bad = (bad & set(values)) - {"name"}
            if not bad:
                warnings.append("theme_invalid: the theme file is invalid; using the default")
                return DEFAULT_THEME
            for key in sorted(bad):
                warnings.append(f"theme_invalid_value: {key} is invalid and is ignored")
                del values[key]


def _roots(settings: ReportingSettings, project_root: Path | None) -> list[Path]:
    roots: list[Path] = []
    if project_root is not None:
        roots.append(project_root.resolve())
    if settings.template_dir is not None:
        template = settings.template_dir
        if not template.is_absolute() and project_root is not None:
            template = project_root / template
        roots.append(template.resolve())
    return roots


def _theme_file(value: str, roots: Sequence[Path], warnings: list[str]) -> Path | None:
    """The resolved theme file ``value`` inside ``roots``, or ``None`` with a warning."""
    given = Path(value)
    candidates = (
        [given.resolve()] if given.is_absolute() else [(r / given).resolve() for r in roots]
    )
    outside = not roots
    for resolved in candidates:
        if not any(resolved.is_relative_to(root) for root in roots):
            outside = True
        elif resolved.is_file():
            if resolved.stat().st_size <= MAX_THEME_FILE_BYTES:
                return resolved
            warnings.append(
                f"theme_file_too_large: the theme file is over {MAX_THEME_FILE_BYTES} bytes; "
                "using the default theme"
            )
            return None
    if outside:
        warnings.append(
            "theme_outside_roots: the theme file is outside the project and template "
            "directories; using the default theme"
        )
    else:
        warnings.append(
            f"theme_not_found: the theme file {given.name} does not exist; using the default theme"
        )
    return None


def _base_theme(value: str, roots: Sequence[Path], warnings: list[str]) -> Theme:
    if value in BUILT_IN_THEMES:
        return BUILT_IN_THEMES[value]
    if not _is_path_like(value):
        names = ", ".join(sorted(BUILT_IN_THEMES))
        warnings.append(
            f"theme_unknown: no built-in theme named {value!r} (built-in: {names}); "
            "using the default theme"
        )
        return DEFAULT_THEME
    path = _theme_file(value, roots, warnings)
    if path is None:
        return DEFAULT_THEME
    try:
        data = tomllib.loads(path.read_bytes().decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        warnings.append(
            f"theme_invalid: {path.name} is not valid UTF-8 TOML; using the default theme"
        )
        return DEFAULT_THEME
    return _theme_from_mapping(data, path.stem, warnings)


def load_theme(
    settings: ReportingSettings, *, project_root: Path | None = None
) -> tuple[Theme, tuple[str, ...]]:
    """The report theme of ``settings`` and the warnings found loading it; never raises.

    ``settings.theme`` is a built-in name or a path to a TOML theme file inside ``project_root`` or
    ``settings.template_dir``. The logo comes from ``settings.logo`` and the banner from
    ``settings.classification`` only, and the chart palette from ``settings.chart_style``; a logo
    that fails ``check_logo`` is left out with a warning. Failing colours fall back to the default
    theme's (``repair_theme``).
    """
    warnings: list[str] = []
    roots = _roots(settings, project_root)
    theme = _base_theme(settings.theme, roots, warnings)
    logo: Path | None = None
    if settings.logo is not None:
        candidate = settings.logo
        if not candidate.is_absolute() and project_root is not None:
            candidate = project_root / candidate
        problem = _logo_problem(candidate, roots, MAX_LOGO_BYTES)
        if problem is None:
            logo = candidate.resolve()
        else:
            warnings.append(f"{problem[0]}: reporting.logo: {problem[1]}; the logo is left out")
    try:
        theme = theme.evolve(logo_path=logo, classification_banner=settings.classification)
    except ValidationError:
        warnings.append("theme_invalid_value: reporting.classification is too long for the banner")
        theme = theme.evolve(logo_path=logo)
    theme, repaired = repair_theme(theme.evolve(chart_style=settings.chart_style.value))
    warnings.extend(repaired)
    if warnings:
        _log.info("theme_loaded", theme=theme.name, warnings=len(warnings))
    return theme, tuple(warnings)
