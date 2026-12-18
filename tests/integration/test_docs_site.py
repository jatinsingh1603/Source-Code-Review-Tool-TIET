"""The documentation site builds strictly, offline, with its generated pages (E41-01).

These tests need the ``docs`` dependency group (``uv sync --group docs``) and skip without it; the
``docs`` job of ci.yml installs it.
"""

import json
import logging
import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.support.no_network import refuse_network

pytest.importorskip("mkdocs")
pytest.importorskip("material")
pytest.importorskip("mkdocstrings")

from mkdocs.commands.build import build
from mkdocs.config import load_config
from mkdocs.exceptions import Abort, PluginError
from mkdocs.structure.files import File, Files
from tools.docs import assets, hooks, site

ROOT = Path(__file__).resolve().parents[2]
REPOSITORY = "https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET"


class _Warnings(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[Path, list[str]]]:
    """One strict build of the repository's site, with the network refused."""
    site_dir = tmp_path_factory.mktemp("site")
    handler = _Warnings()
    logging.getLogger("mkdocs").addHandler(handler)
    try:
        with refuse_network() as attempts:
            build(load_config(str(ROOT / "mkdocs.yml"), site_dir=str(site_dir), strict=True))
        assert attempts.count == 0, attempts.attempts
    finally:
        logging.getLogger("mkdocs").removeHandler(handler)
    yield site_dir, handler.messages


def test_the_strict_build_has_no_warnings(built: tuple[Path, list[str]]) -> None:
    _, warnings = built
    assert warnings == []


@pytest.mark.parametrize(
    "page",
    [
        "index.html",
        "glossary.html",
        "getting-started/index.html",
        "reference/index.html",
        "reference/cli.html",
        "reference/openapi.html",
        "reference/api/index.html",
        "reference/api/codekavach.core.models.html",
        "developer/how-this-project-works.html",
        "about/known-limits.html",
    ],
)
def test_key_pages_are_present(built: tuple[Path, list[str]], page: str) -> None:
    site_dir, _ = built
    assert (site_dir / page).is_file()


def test_the_api_pages_hold_the_docstrings(built: tuple[Path, list[str]]) -> None:
    site_dir, _ = built
    page = (site_dir / "reference/api/codekavach.core.models.html").read_text(encoding="utf-8")
    assert 'id="codekavach.core.models.Finding"' in page


def test_the_rest_page_comes_from_the_server_application(built: tuple[Path, list[str]]) -> None:
    site_dir, _ = built
    document = json.loads((site_dir / "reference/openapi.json").read_text(encoding="utf-8"))
    page = (site_dir / "reference/openapi.html").read_text(encoding="utf-8")
    assert document["paths"]
    first = sorted(document["paths"])[0]
    assert first in page


def test_search_works_from_the_file_system(built: tuple[Path, list[str]]) -> None:
    site_dir, _ = built
    index = (site_dir / "search/search_index.js").read_text(encoding="utf-8")
    assert index.startswith("var __index = ")
    assert "glossary.html" in index
    home = (site_dir / "index.html").read_text(encoding="utf-8")
    assert 'src="assets/javascripts/vendor/iframe-worker-shim.js"' in home


def test_the_site_requests_nothing_from_another_host(built: tuple[Path, list[str]]) -> None:
    site_dir, _ = built
    assert assets.scan_site(site_dir) == []


def test_the_theme_fallbacks_stay_dead(built: tuple[Path, list[str]]) -> None:
    """The conditions that keep the ALLOWED theme URLs from ever being fetched."""
    site_dir, _ = built
    config = load_config(str(ROOT / "mkdocs.yml"))
    assert not config["repo_url"]
    assert config["theme"]["font"] is False
    # The theme renders diagrams once DOMContentLoaded fires, which is after every synchronous
    # script has run, so the bundled Mermaid (no async, no defer) defines window.mermaid first.
    home = (site_dir / "index.html").read_text(encoding="utf-8")
    assert '<script src="assets/javascripts/vendor/mermaid.min.js"></script>' in home
    bundle = next((site_dir / "assets/javascripts").glob("bundle.*.min.js"))
    assert '"DOMContentLoaded"' in bundle.read_text(encoding="utf-8")


def test_a_link_out_of_the_docs_points_at_the_repository(built: tuple[Path, list[str]]) -> None:
    site_dir, _ = built
    page = (site_dir / "developer/index.html").read_text(encoding="utf-8")
    assert f'href="{REPOSITORY}/blob/main/tools/docs/README.md"' in page


def test_outside_link_rewrites_only_links_that_leave_the_docs() -> None:
    docs = ROOT / "docs"
    assert hooks.outside_link("../../README.md", "guide/x.md", docs) == (
        f"{REPOSITORY}/blob/main/README.md"
    )
    assert hooks.outside_link("../../tools/docs", "guide/x.md", docs) == (
        f"{REPOSITORY}/tree/main/tools/docs"
    )
    assert hooks.outside_link("../glossary.md#stage", "guide/x.md", docs) is None
    assert hooks.outside_link("https://owasp.org/", "guide/x.md", docs) is None
    assert hooks.outside_link("../../no-such-file.md", "guide/x.md", docs) is None


def test_links_in_code_blocks_are_left_alone() -> None:
    docs = ROOT / "docs"
    text = "[a](../../README.md)\n\n```md\n[b](../../README.md)\n```\n"
    rewritten = hooks.rewrite_outside_links(text, "guide/x.md", docs)
    assert rewritten.count(REPOSITORY) == 1
    assert "[b](../../README.md)" in rewritten


def test_a_missing_required_reference_fails_the_build(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    shutil.copytree(ROOT / "docs", docs)
    removed = site.REQUIRED_REFERENCES[0]
    (docs / removed).unlink()
    config = load_config(str(ROOT / "mkdocs.yml"), docs_dir=str(docs), strict=True)
    files = Files(
        [
            File(path.relative_to(docs).as_posix(), str(docs), str(tmp_path / "site"), False)
            for path in docs.rglob("*.md")
        ]
    )
    with pytest.raises(PluginError, match=removed):
        hooks.on_files(files, config)
    with pytest.raises(Abort):
        build(
            load_config(
                str(ROOT / "mkdocs.yml"),
                docs_dir=str(docs),
                strict=True,
                site_dir=str(tmp_path / "site"),
            )
        )
