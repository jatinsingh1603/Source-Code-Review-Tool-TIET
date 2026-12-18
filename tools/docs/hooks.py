"""MkDocs hooks of the documentation site (E41-01), loaded through ``hooks:`` in ``mkdocs.yml``.

``on_files``
    Fails the build when a required generated reference is missing (``site.REQUIRED_REFERENCES``)
    and adds the pages generated at build time: the Python API reference and the REST API page.
``on_page_markdown``
    Rewrites a relative link that leaves ``docs/`` (``../../README.md``, ``../../tools/x.py``) to
    the file in the source repository, so the page keeps its link and the strict build still
    catches every broken link inside the site.
"""

import json
import re
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from mkdocs.exceptions import PluginError
from mkdocs.structure.files import File, Files

ROOT: Final = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.docs import gen_api_pages, gen_rest_page, site  # noqa: E402 - needs the path above

REPOSITORY: Final = "https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET"
FENCE: Final = re.compile(r"^ {0,3}(`{3,}|~{3,})")
LINK: Final = re.compile(r"(\]\()(<[^>]*>|[^)\s]+)")
SCHEME: Final = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def missing_references(files: Files) -> list[str]:
    """The required references the build does not have."""
    return [path for path in site.REQUIRED_REFERENCES if files.get_file_from_path(path) is None]


def on_files(files: Files, config: Any, **_: Any) -> Files:
    """Check the required references and add the generated pages."""
    missing = missing_references(files)
    if missing:
        raise PluginError(
            "required generated reference missing from docs/: "
            + ", ".join(missing)
            + " (regenerate it with its owning tool; see tools/docs/README.md)"
        )
    with tempfile.TemporaryDirectory() as tmp:
        try:
            paths = gen_api_pages.generate(gen_api_pages.MODULES, Path(tmp))
        except gen_api_pages.ApiPageError as error:
            raise PluginError(str(error)) from error
        for path in paths:
            uri = f"{gen_api_pages.API_DIR}/{path.name}"
            files.append(File.generated(config, uri, content=path.read_text(encoding="utf-8")))
    docs_dir = Path(config["docs_dir"])
    today = datetime.now(UTC).date()
    exported = docs_dir / site.OPENAPI_DOCUMENT
    document = gen_rest_page.export_document() or gen_rest_page.load_document(exported)
    files.append(
        File.generated(config, site.REST_PAGE, content=gen_rest_page.render(document, today))
    )
    if document is not None and files.get_file_from_path(site.OPENAPI_DOCUMENT) is None:
        raw = json.dumps(document, indent=2, sort_keys=True) + "\n"
        files.append(File.generated(config, site.OPENAPI_DOCUMENT, content=raw))
    return files


def outside_link(target: str, page_src: str, docs_dir: Path) -> str | None:
    """The repository URL for a relative link that resolves outside ``docs/``, else ``None``."""
    if not target or target.startswith(("#", "/")) or SCHEME.match(target):
        return None
    path, _, anchor = target.partition("#")
    if not path:
        return None
    resolved = (docs_dir / page_src).parent.joinpath(path).resolve()
    docs = docs_dir.resolve()
    if resolved == docs or docs in resolved.parents:
        return None
    try:
        relative = resolved.relative_to(ROOT)
    except ValueError:
        return None
    if not resolved.exists():
        return None
    kind = "tree" if resolved.is_dir() else "blob"
    url = f"{REPOSITORY}/{kind}/main/{relative.as_posix()}"
    return f"{url}#{anchor}" if anchor else url


def rewrite_outside_links(markdown: str, page_src: str, docs_dir: Path) -> str:
    """Rewrite the links of ``markdown`` that leave ``docs/``; code blocks are left alone."""
    out: list[str] = []
    fence: str | None = None
    for line in markdown.splitlines(keepends=True):
        match = FENCE.match(line)
        if fence is not None:
            if match and match.group(1)[0] == fence[0] and len(match.group(1)) >= len(fence):
                fence = None
            out.append(line)
            continue
        if match:
            fence = match.group(1)
            out.append(line)
            continue

        def replace(found: re.Match[str]) -> str:
            raw = found.group(2)
            target = raw[1:-1] if raw.startswith("<") else raw
            url = outside_link(target, page_src, docs_dir)
            return found.group(0) if url is None else f"{found.group(1)}{url}"

        out.append(LINK.sub(replace, line))
    return "".join(out)


def on_page_markdown(markdown: str, page: Any, config: Any, **_: Any) -> str:
    """Point links to repository files outside ``docs/`` at the source repository."""
    return rewrite_outside_links(markdown, page.file.src_uri, Path(config["docs_dir"]))
