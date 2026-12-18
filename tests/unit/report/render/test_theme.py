"""The white-label theme: contrast, colour-vision checks, repair, logo safety and loading (E31-01).

All colours, files and names are synthetic.
"""

import itertools
import struct
import zlib
from pathlib import Path

import pytest
from pydantic import ValidationError

from codekavach.config.models.reporting import ReportingSettings
from codekavach.report.render.base import RenderError
from codekavach.report.render.theme import (
    BUILT_IN_THEMES,
    COLOUR_FIELDS,
    CVD_KINDS,
    CVD_WAIVED_PAIRS,
    DEFAULT_THEME,
    MAX_LOGO_BYTES,
    MIN_CVD_DISTANCE,
    SEVERITY_FIELDS,
    Theme,
    ThemeIssue,
    check_logo,
    colour_distance,
    contrast_ratio,
    load_logo,
    load_theme,
    repair_theme,
    sanitise_svg,
    simulate_cvd,
    theme_issues,
    validate_theme,
)

CLEAN_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10">'
    '<rect width="10" height="10" fill="#0b3d91"/></svg>'
)


def _png() -> bytes:
    """A valid one-pixel PNG."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    header = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    pixels = zlib.compress(b"\x00\xff\xff\xff")
    return (
        b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", pixels) + chunk(b"IEND", b"")
    )


def _codes(theme: Theme, roots: tuple[Path, ...] = ()) -> set[str]:
    return {issue.code for issue in theme_issues(theme, roots=roots)}


# --- contrast ---------------------------------------------------------------------------------


def test_contrast_extremes() -> None:
    assert contrast_ratio("#000000", "#ffffff") == pytest.approx(21.0)
    assert contrast_ratio("#ffffff", "#000000") == pytest.approx(21.0)
    assert contrast_ratio("#ffffff", "#ffffff") == pytest.approx(1.0)


@pytest.mark.parametrize(
    ("fg", "expected"),
    [("#777777", 4.48), ("#767676", 4.54)],  # published WebAIM contrast-checker values
)
def test_contrast_published_mid_tones(fg: str, expected: float) -> None:
    assert contrast_ratio(fg, "#ffffff") == pytest.approx(expected, abs=0.005)


def test_contrast_rejects_non_hex() -> None:
    with pytest.raises(ValueError, match="rrggbb"):
        contrast_ratio("red", "#ffffff")


def test_body_text_threshold_both_sides() -> None:
    failing = DEFAULT_THEME.evolve(ink="#787878")  # 4.42:1 on white
    passing = DEFAULT_THEME.evolve(ink="#747474")  # 4.67:1 on white
    assert contrast_ratio(failing.ink, "#ffffff") == pytest.approx(4.4, abs=0.05)
    assert contrast_ratio(passing.ink, "#ffffff") == pytest.approx(4.6, abs=0.1)
    assert "low_contrast_text" in _codes(failing)
    assert "low_contrast_text" not in _codes(passing)


def test_warning_names_the_pair_and_ratio() -> None:
    warnings = validate_theme(DEFAULT_THEME.evolve(ink="#777777"))
    assert "low_contrast_text: ink #777777 on surface #ffffff is 4.48:1, needs 4.5:1" in warnings


def test_large_text_and_indicator_checks() -> None:
    codes = _codes(DEFAULT_THEME.evolve(brand="#bbbbbb", brand_dark="#cccccc", low="#ffee00"))
    assert {"low_contrast_large", "low_contrast_indicator"} <= codes


# --- colour vision ----------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(BUILT_IN_THEMES))
def test_built_in_themes_validate_clean(name: str) -> None:
    assert validate_theme(BUILT_IN_THEMES[name]) == ()


@pytest.mark.parametrize("name", sorted(BUILT_IN_THEMES))
def test_severity_palette_distinct_in_every_vision(name: str) -> None:
    colours = BUILT_IN_THEMES[name].severity_colours
    for kind in (None, *CVD_KINDS):
        for a, b in itertools.combinations(colours.values(), 2):
            if kind is not None and (kind, frozenset({a, b})) in CVD_WAIVED_PAIRS:
                continue
            assert colour_distance(a, b, kind) >= MIN_CVD_DISTANCE, (name, kind, a, b)


def test_high_contrast_needs_no_waiver() -> None:
    colours = BUILT_IN_THEMES["high-contrast"].severity_colours.values()
    waived = {pair for _, pair in CVD_WAIVED_PAIRS}
    assert not any(frozenset(pair) in waived for pair in itertools.combinations(colours, 2))


def test_default_waiver_is_still_needed() -> None:
    # Remove the waiver from CVD_WAIVED_PAIRS when the default palette changes.
    assert colour_distance("#e65100", "#b58900", "deuteranopia") < MIN_CVD_DISTANCE


def test_simulate_cvd_known_values() -> None:
    assert simulate_cvd("#ffffff", "deuteranopia") == "#ffffff"
    assert simulate_cvd("#000000", "tritanopia") == "#000000"
    assert simulate_cvd("#ff0000", "protanopia") != "#ff0000"
    with pytest.raises(ValueError, match="unknown"):
        simulate_cvd("#ff0000", "achromatopsia")


def test_indistinct_severities_are_reported() -> None:
    warnings = validate_theme(DEFAULT_THEME.evolve(medium="#c62828"))
    assert any(w.startswith("severity_indistinct: high #c62828 and medium") for w in warnings)


# --- model fields -----------------------------------------------------------------------------


def test_properties_and_severity_lookup() -> None:
    theme = DEFAULT_THEME
    assert theme.primary_colour == theme.brand
    assert theme.accent_colour == theme.accent
    assert list(theme.severity_colours) == list(SEVERITY_FIELDS)
    assert theme.font_family == theme.font_body
    assert theme.mono_font_family == theme.font_mono
    assert theme.severity("high") == "#c62828"
    assert theme.severity("bogus") == theme.muted


@pytest.mark.parametrize("text", ["</footer>", "a{b}", "x; y", "back\\slash", "line\nbreak"])
def test_footer_rejects_syntax_characters(text: str) -> None:
    with pytest.raises(ValidationError):
        Theme(footer_text=text)


def test_text_limits_and_dark_mode() -> None:
    assert Theme(footer_text="Prepared by Example Consulting").footer_text
    with pytest.raises(ValidationError):
        Theme(footer_text="x" * 201)
    with pytest.raises(ValidationError):
        Theme(classification_banner="x" * 121)
    assert Theme(dark_mode_colours={"surface": "#101418"}).dark_mode_colours == {
        "surface": "#101418"
    }
    with pytest.raises(ValidationError):
        Theme(dark_mode_colours={"background": "#101418"})
    with pytest.raises(ValidationError):
        Theme(dark_mode_colours={"surface": "black"})
    with pytest.raises(ValidationError):
        Theme(brand="red")


# --- repair -----------------------------------------------------------------------------------


def test_repair_falls_back_to_default_ink() -> None:
    theme = DEFAULT_THEME.evolve(ink="#999999", brand="#223344")
    assert any(w.startswith("low_contrast_text") for w in validate_theme(theme))
    repaired, warnings = repair_theme(theme)
    assert repaired.ink == DEFAULT_THEME.ink
    assert repaired.brand == "#223344"
    assert validate_theme(repaired) == ()
    assert any(w.startswith("low_contrast_text") for w in warnings)
    assert f"theme_repaired: ink reset to default {DEFAULT_THEME.ink}" in warnings


def test_repair_resets_a_dark_surface() -> None:
    repaired, warnings = repair_theme(DEFAULT_THEME.evolve(surface="#000000"))
    assert validate_theme(repaired) == ()
    assert repaired.surface == DEFAULT_THEME.surface
    assert warnings


def test_repair_of_clean_theme_is_a_no_op() -> None:
    theme = BUILT_IN_THEMES["high-contrast"]
    assert repair_theme(theme) == (theme, ())


def test_theme_issue_str() -> None:
    issue = ThemeIssue(code="asset_remote", message="no", field="logo_path")
    assert str(issue) == "asset_remote: no"


# --- logo -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "https://example.invalid/logo.png",
        "http://example.invalid/logo.svg",
        "//example.invalid/logo.png",
        "data:image/png;base64,AAAA",
        "file:///etc/logo.png",
    ],
)
def test_check_logo_rejects_remote(tmp_path: Path, value: str) -> None:
    with pytest.raises(RenderError, match="remote") as caught:
        check_logo(value, roots=[tmp_path])
    assert caught.value.reason_code == "asset_not_found"


def test_check_logo_rejects_missing(tmp_path: Path) -> None:
    with pytest.raises(RenderError, match="does not exist") as caught:
        check_logo(tmp_path / "missing.png", roots=[tmp_path])
    assert caught.value.reason_code == "asset_not_found"


def test_check_logo_rejects_outside_roots(tmp_path: Path) -> None:
    root, other = tmp_path / "root", tmp_path / "other"
    root.mkdir()
    other.mkdir()
    (other / "logo.png").write_bytes(_png())
    with pytest.raises(RenderError, match="outside"):
        check_logo(other / "logo.png", roots=[root])
    with pytest.raises(RenderError, match="outside"):
        check_logo(root / ".." / "other" / "logo.png", roots=[root])
    with pytest.raises(RenderError, match="outside"):
        check_logo(other / "logo.png", roots=[])


def test_check_logo_rejects_symlink_escape(tmp_path: Path) -> None:
    root, other = tmp_path / "root", tmp_path / "other"
    root.mkdir()
    other.mkdir()
    (other / "logo.png").write_bytes(_png())
    (root / "logo.png").symlink_to(other / "logo.png")
    with pytest.raises(RenderError, match="outside"):
        check_logo(root / "logo.png", roots=[root])


def test_check_logo_rejects_oversize(tmp_path: Path) -> None:
    big = tmp_path / "big.png"
    big.write_bytes(_png() + b"\x00" * MAX_LOGO_BYTES)
    with pytest.raises(RenderError, match="too large") as caught:
        check_logo(big, roots=[tmp_path])
    assert caught.value.reason_code == "asset_not_found"
    small = tmp_path / "small.png"
    small.write_bytes(_png())
    with pytest.raises(RenderError, match="too large"):
        check_logo(small, roots=[tmp_path], max_bytes=10)


def test_check_logo_rejects_wrong_suffix_and_signature(tmp_path: Path) -> None:
    gif = tmp_path / "logo.gif"
    gif.write_bytes(b"GIF89a")
    with pytest.raises(RenderError, match=r"\.png or \.svg"):
        check_logo(gif, roots=[tmp_path])
    fake = tmp_path / "fake.png"
    fake.write_bytes(b"not a png at all")
    with pytest.raises(RenderError, match="PNG signature"):
        check_logo(fake, roots=[tmp_path])


def test_check_logo_rejects_unsafe_svg_file(tmp_path: Path) -> None:
    bad = tmp_path / "bad.svg"
    bad.write_text('<svg xmlns="http://www.w3.org/2000/svg"><script>1</script></svg>')
    with pytest.raises(RenderError, match="unsafe SVG"):
        check_logo(bad, roots=[tmp_path])


def test_check_and_load_accept_clean_assets(tmp_path: Path) -> None:
    png = tmp_path / "logo.png"
    png.write_bytes(_png())
    svg = tmp_path / "logo.svg"
    svg.write_text(CLEAN_SVG, encoding="utf-8")
    assert check_logo(png, roots=[tmp_path]) == png.resolve()
    assert check_logo(str(svg), roots=[tmp_path]) == svg.resolve()
    assert load_logo(png, roots=[tmp_path]) == _png()
    assert load_logo(svg, roots=[tmp_path]) == CLEAN_SVG.encode()


def test_theme_issues_report_logo_codes(tmp_path: Path) -> None:
    theme = DEFAULT_THEME.evolve(logo_path=tmp_path / "missing.svg")
    assert _codes(theme, roots=(tmp_path,)) == {"asset_not_found"}
    assert _codes(theme) == {"asset_outside_roots"}
    remote = DEFAULT_THEME.evolve(logo_path="https://example.invalid/x.png")
    assert _codes(remote, roots=(tmp_path,)) == {"asset_remote"}
    repaired, warnings = repair_theme(theme, roots=[tmp_path])
    assert repaired.logo_path is None
    assert any(w.startswith("asset_not_found") for w in warnings)


# --- SVG sanitising ---------------------------------------------------------------------------

_NS = 'xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"'


@pytest.mark.parametrize(
    "svg",
    [
        f"<svg {_NS}><script>alert(1)</script></svg>",
        f"<svg {_NS}><foreignObject><div/></foreignObject></svg>",
        f'<svg {_NS} onload="alert(1)"><rect/></svg>',
        f'<svg {_NS}><a href="https://example.invalid/"><rect/></a></svg>',
        f'<svg {_NS}><use xlink:href="other.svg#x"/></svg>',
        f'<svg {_NS}><image href="javascript:alert(1)"/></svg>',
        f'<svg {_NS}><rect style="fill:url(https://example.invalid/p)"/></svg>',
        f"<svg {_NS}><style>@import 'https://example.invalid/a.css';</style></svg>",
        f'<svg {_NS}><set attributeName="href" to="https://example.invalid/"/></svg>',
        f'<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY x "y">]><svg {_NS}><text>&x;</text></svg>',
        f'<!ENTITY x SYSTEM "file:///etc/passwd"><svg {_NS}/>',
        f"<svg {_NS}><iframe/></svg>",
        "<html><body/></html>",
        "<svg",
    ],
)
def test_sanitise_svg_rejects(svg: str) -> None:
    with pytest.raises(RenderError) as caught:
        sanitise_svg(svg)
    assert caught.value.reason_code == "asset_not_found"
    assert "unsafe SVG" in str(caught.value)


@pytest.mark.parametrize(
    "svg",
    [
        CLEAN_SVG,
        f'<svg {_NS}><defs><rect id="box" width="4" height="4"/></defs>'
        '<use href="#box"/><use xlink:href="#box"/></svg>',
        f'<svg {_NS}><defs><linearGradient id="g"/></defs>'
        '<rect style="fill:url(#g)" fill="url(#g)"/></svg>',
    ],
)
def test_sanitise_svg_accepts(svg: str) -> None:
    assert sanitise_svg(svg) == svg


# --- loading ----------------------------------------------------------------------------------


def test_load_builtin_by_name(tmp_path: Path) -> None:
    theme, warnings = load_theme(ReportingSettings(theme="high-contrast"), project_root=tmp_path)
    assert theme.name == "high-contrast"
    assert theme.ink == "#000000"
    assert warnings == ()


def test_load_default_settings() -> None:
    theme, warnings = load_theme(ReportingSettings())
    assert theme == DEFAULT_THEME
    assert warnings == ()


def test_load_unknown_name_falls_back(tmp_path: Path) -> None:
    theme, warnings = load_theme(ReportingSettings(theme="neon"), project_root=tmp_path)
    assert theme.brand == DEFAULT_THEME.brand
    assert len(warnings) == 1
    assert warnings[0].startswith("theme_unknown:")


def test_load_toml_inside_project(tmp_path: Path) -> None:
    (tmp_path / "themes").mkdir()
    (tmp_path / "themes" / "acme.toml").write_text(
        'brand = "#123456"\nfooter_text = "Example Consulting"\nfavourite = "x"\n'
        '[dark_mode_colours]\nsurface = "#101418"\n',
        encoding="utf-8",
    )
    theme, warnings = load_theme(ReportingSettings(theme="themes/acme.toml"), project_root=tmp_path)
    assert theme.name == "acme"
    assert theme.brand == "#123456"
    assert theme.footer_text == "Example Consulting"
    assert theme.dark_mode_colours == {"surface": "#101418"}
    assert warnings == ("theme_unknown_key: favourite is not a theme key and is ignored",)


def test_load_toml_in_template_dir(tmp_path: Path) -> None:
    project, templates = tmp_path / "project", tmp_path / "templates"
    project.mkdir()
    templates.mkdir()
    (templates / "brand.toml").write_text('accent = "#004d40"\n', encoding="utf-8")
    settings = ReportingSettings(theme="brand.toml", template_dir=templates)
    theme, warnings = load_theme(settings, project_root=project)
    assert theme.accent == "#004d40"
    assert warnings == ()


def test_load_toml_outside_root_falls_back(tmp_path: Path) -> None:
    project, other = tmp_path / "project", tmp_path / "other"
    project.mkdir()
    other.mkdir()
    (other / "evil.toml").write_text('brand = "#123456"\n', encoding="utf-8")
    for value in (str(other / "evil.toml"), "../other/evil.toml"):
        theme, warnings = load_theme(ReportingSettings(theme=value), project_root=project)
        assert theme.brand == DEFAULT_THEME.brand
        assert any(w.startswith("theme_outside_roots") for w in warnings)


def test_load_missing_or_bad_toml_falls_back(tmp_path: Path) -> None:
    theme, warnings = load_theme(ReportingSettings(theme="none.toml"), project_root=tmp_path)
    assert theme.brand == DEFAULT_THEME.brand
    assert warnings[0].startswith("theme_not_found")
    (tmp_path / "broken.toml").write_text("brand = = 1", encoding="utf-8")
    theme, warnings = load_theme(ReportingSettings(theme="broken.toml"), project_root=tmp_path)
    assert theme.brand == DEFAULT_THEME.brand
    assert warnings[0].startswith("theme_invalid")


def test_load_toml_invalid_value_is_dropped(tmp_path: Path) -> None:
    (tmp_path / "t.toml").write_text(
        'brand = "red"\naccent = "#004d40"\nfooter_text = "<b>"\n', encoding="utf-8"
    )
    theme, warnings = load_theme(ReportingSettings(theme="t.toml"), project_root=tmp_path)
    assert theme.brand == DEFAULT_THEME.brand
    assert theme.accent == "#004d40"
    assert theme.footer_text == ""
    assert "theme_invalid_value: brand is invalid and is ignored" in warnings
    assert "theme_invalid_value: footer_text is invalid and is ignored" in warnings


def test_load_logo_and_classification_come_from_settings(tmp_path: Path) -> None:
    (tmp_path / "logo.png").write_bytes(_png())
    (tmp_path / "t.toml").write_text(
        'logo = "other.png"\nclassification = "Public"\nink = "#111111"\n', encoding="utf-8"
    )
    settings = ReportingSettings(
        theme="t.toml", logo=Path("logo.png"), classification="Client Restricted"
    )
    theme, warnings = load_theme(settings, project_root=tmp_path)
    assert theme.logo_path == (tmp_path / "logo.png").resolve()
    assert theme.classification_banner == "Client Restricted"
    assert theme.ink == "#111111"
    assert warnings == (
        "theme_ignored_key: logo is not a theme key; set reporting.logo",
        "theme_ignored_key: classification is not a theme key; set reporting.classification",
    )


def test_load_drops_a_bad_logo(tmp_path: Path) -> None:
    project, other = tmp_path / "project", tmp_path / "other"
    project.mkdir()
    other.mkdir()
    (other / "logo.svg").write_text(CLEAN_SVG, encoding="utf-8")
    settings = ReportingSettings(logo=other / "logo.svg")
    theme, warnings = load_theme(settings, project_root=project)
    assert theme.logo_path is None
    assert any(w.startswith("asset_outside_roots: reporting.logo") for w in warnings)


def test_load_repairs_failing_colours(tmp_path: Path) -> None:
    (tmp_path / "pale.toml").write_text('ink = "#999999"\n', encoding="utf-8")
    theme, warnings = load_theme(ReportingSettings(theme="pale.toml"), project_root=tmp_path)
    assert theme.ink == DEFAULT_THEME.ink
    assert any(w.startswith("low_contrast_text") for w in warnings)


def test_colour_fields_are_all_hex_fields() -> None:
    assert set(COLOUR_FIELDS) <= set(Theme.model_fields)
    assert all(getattr(DEFAULT_THEME, name).startswith("#") for name in COLOUR_FIELDS)
