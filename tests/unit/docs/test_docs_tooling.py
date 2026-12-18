"""The documentation site tooling in tools/docs (E41-01), without building the site."""

import re
import sys
import tomllib
from datetime import date
from pathlib import Path

import pytest
from tools.docs import assets, check_nav, gen_api_pages, gen_rest_page, site

ROOT = Path(__file__).resolve().parents[3]
DOCS = ROOT / "docs"
GLOSSARY = DOCS / "glossary.md"


def _tree(tmp_path: Path, nav: str, not_in_nav: str, files: tuple[str, ...]) -> Path:
    docs = tmp_path / "docs"
    for name in files:
        (docs / name).parent.mkdir(parents=True, exist_ok=True)
        (docs / name).write_text(f"# {name}\n", encoding="utf-8")
    config = tmp_path / "mkdocs.yml"
    config.write_text(
        "site_name: t\n"
        "markdown_extensions:\n"
        "  - pymdownx.superfences:\n"
        "      format: !!python/name:pymdownx.superfences.fence_code_format\n"
        f"nav:\n{nav}not_in_nav: |\n{not_in_nav}",
        encoding="utf-8",
    )
    return config


GENERATED_NAV = "".join(f"  - {page}\n" for page in site.generated_pages())


def _codes(config: Path) -> list[str]:
    return sorted(problem.code for problem in check_nav.check(config, config.parent / "docs"))


def test_the_repository_navigation_is_complete() -> None:
    assert check_nav.check(ROOT / "mkdocs.yml", DOCS) == []


def test_a_page_missing_from_the_navigation_is_reported(tmp_path: Path) -> None:
    config = _tree(tmp_path, "  - a.md\n" + GENERATED_NAV, "", ("a.md", "b.md"))
    problems = check_nav.check(config, tmp_path / "docs")
    assert [(p.code, p.path) for p in problems] == [("NAV001", "b.md")]


def test_a_stale_navigation_entry_is_reported(tmp_path: Path) -> None:
    config = _tree(tmp_path, "  - a.md\n  - gone.md\n" + GENERATED_NAV, "", ("a.md",))
    assert _codes(config) == ["NAV002"]


def test_an_exclusion_with_a_reason_is_accepted(tmp_path: Path) -> None:
    rules = "  # reason: dated notes, linked from the plan\n  status/**\n"
    config = _tree(tmp_path, "  - a.md\n" + GENERATED_NAV, rules, ("a.md", "status/x.md"))
    assert _codes(config) == []


def test_an_exclusion_without_a_reason_is_reported(tmp_path: Path) -> None:
    config = _tree(tmp_path, "  - a.md\n" + GENERATED_NAV, "  status/**\n", ("a.md", "status/x.md"))
    assert _codes(config) == ["NAV003"]


def test_an_exclusion_that_matches_nothing_is_reported(tmp_path: Path) -> None:
    rules = "  # reason: old notes\n  old/**\n"
    config = _tree(tmp_path, "  - a.md\n" + GENERATED_NAV, rules, ("a.md",))
    assert _codes(config) == ["NAV004"]


def test_a_generated_page_left_out_of_the_navigation_is_reported(tmp_path: Path) -> None:
    config = _tree(tmp_path, "  - a.md\n", "", ("a.md",))
    assert set(_codes(config)) == {"NAV005"}


def test_one_api_page_per_module_and_an_index(tmp_path: Path) -> None:
    paths = gen_api_pages.generate(gen_api_pages.MODULES, tmp_path)
    names = sorted(path.name for path in paths)
    assert names == sorted([f"{m.name}.md" for m in gen_api_pages.MODULES] + ["index.md"])
    page = (tmp_path / "codekavach.core.models.md").read_text(encoding="utf-8")
    assert "::: codekavach.core.models" in page
    assert "        - Finding" in page
    index = (tmp_path / "index.md").read_text(encoding="utf-8")
    assert all(f"({m.name}.md)" in index for m in gen_api_pages.MODULES)


def test_an_unimportable_module_fails(tmp_path: Path) -> None:
    module = gen_api_pages.ApiModule("codekavach.no_such_module", "Nothing", "None.")
    with pytest.raises(gen_api_pages.ApiPageError, match="cannot be imported"):
        gen_api_pages.generate([module], tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_a_module_without_a_docstring_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "ck_undocumented_mod.py").write_text("VALUE = 1\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, "ck_undocumented_mod", raising=False)
    module = gen_api_pages.ApiModule("ck_undocumented_mod", "Undocumented", "None.")
    with pytest.raises(gen_api_pages.ApiPageError, match="no module docstring"):
        gen_api_pages.generate([module], tmp_path / "out")


def test_a_listed_member_that_is_gone_fails(tmp_path: Path) -> None:
    module = gen_api_pages.ApiModule("codekavach.core.models", "Models", "x", ("NoSuchName",))
    with pytest.raises(gen_api_pages.ApiPageError, match="does not define NoSuchName"):
        gen_api_pages.generate([module], tmp_path / "out")


def test_every_required_reference_exists() -> None:
    missing = [path for path in site.REQUIRED_REFERENCES if not (DOCS / path).is_file()]
    assert missing == []


def _slug(heading: str) -> str:
    return re.sub(r"[\s]+", "-", re.sub(r"[^\w\s-]", "", heading.strip().lower()))


def _glossary_terms() -> list[str]:
    return re.findall(r"^### (.+)$", GLOSSARY.read_text(encoding="utf-8"), re.MULTILINE)


def test_the_glossary_has_at_least_thirty_terms() -> None:
    assert len(_glossary_terms()) >= 30


def test_every_glossary_term_is_linked_from_another_page() -> None:
    others = "\n".join(
        path.read_text(encoding="utf-8") for path in DOCS.rglob("*.md") if path != GLOSSARY
    )
    unlinked = [term for term in _glossary_terms() if f"glossary.md#{_slug(term)})" not in others]
    assert unlinked == []


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("a.html", '<script src="https://cdn.jsdelivr.net/npm/x.js"></script>'),
        ("a.html", '<link rel="stylesheet" href="https://fonts.googleapis.com/css?family=Roboto">'),
        ("a.html", '<div style="background: url(https://example.org/x.png)"></div>'),
        ("a.css", "@import 'https://fonts.googleapis.com/css2?family=Inter';"),
        ("a.css", "body { background: url(https://example.org/bg.png) }"),
        ("a.js", 'fetch("https://www.google-analytics.com/collect")'),
        ("a.js", 'load("https://unpkg.com/some-library@1/dist/x.js")'),
    ],
)
def test_an_external_request_is_found(name: str, text: str) -> None:
    assert assets.scan_text(name, text)


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("a.html", '<a href="https://owasp.org/">OWASP</a>'),
        ("a.html", '<link rel="canonical" href="https://example.org/docs/a.html">'),
        ("a.html", '<code>"https://api.github.com/"</code>'),
        ("a.html", '<script src="assets/javascripts/vendor/mermaid.min.js"></script>'),
        ("a.js", 'x("https://unpkg.com/mermaid@11/dist/mermaid.min.js")'),
        ("a.js", "let r=`https://api.github.com/repos/${e}/${t}`"),
    ],
)
def test_a_link_or_an_allowed_dead_reference_is_not_reported(name: str, text: str) -> None:
    assert assets.scan_text(name, text) == []


def test_the_search_index_is_not_scanned(tmp_path: Path) -> None:
    (tmp_path / "search").mkdir()
    (tmp_path / "search" / "search_index.js").write_text(
        'var __index = {"t": "https://unpkg.com/x"}'
    )
    (tmp_path / "a.html").write_text("<p>no requests</p>")
    assert assets.scan_site(tmp_path) == []
    assert assets.main([str(tmp_path)]) == 0


PLACEHOLDER = Path(__file__).parent / "golden" / "rest_placeholder.md"


def test_the_rest_placeholder_matches_its_golden() -> None:
    page = gen_rest_page.render(None, date(2026, 12, 18))
    golden = PLACEHOLDER.read_text(encoding="utf-8")
    assert re.sub(r"\d{4}-\d{2}-\d{2}", "DATE", page) == golden
    assert "2026-12-18" in page


def test_the_rest_page_lists_every_operation() -> None:
    document = {
        "info": {"title": "CodeKavach API", "version": "1.0"},
        "paths": {
            "/api/v1/scans": {"get": {"summary": "List | scans"}, "post": {"operationId": "x"}},
            "/api/health": {"get": {}},
        },
    }
    page = gen_rest_page.render(document, date(2026, 12, 18))
    assert "| `GET` | `/api/health` |  |" in page
    assert "| `GET` | `/api/v1/scans` | List \\| scans |" in page
    assert "| `POST` | `/api/v1/scans` | x |" in page
    assert "](openapi.json)" in page


def test_an_exported_document_is_loaded(tmp_path: Path) -> None:
    exported = tmp_path / "openapi.json"
    assert gen_rest_page.load_document(exported) is None
    exported.write_text('{"paths": {}}', encoding="utf-8")
    assert gen_rest_page.load_document(exported) == {"paths": {}}
    exported.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="not a JSON object"):
        gen_rest_page.load_document(exported)


def test_the_docs_checker_knows_the_generated_pages() -> None:
    """``tools/dev/check_docs.py`` accepts links to these pages; the two lists must agree."""
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    listed = config["tool"]["codekavach"]["docs"]["generated"]
    assert listed == [f"docs/{page}" for page in site.generated_pages()]
