"""Find external resource references in a built documentation site (E41-01).

Usage::

    python tools/docs/assets.py SITE_DIR

The site ships inside the air-gapped bundle and ADR-0005 says the tool does not phone home, so the
built HTML, CSS and JavaScript must not load anything from another host. Two kinds of reference
are reported:

* in HTML, an ``http(s)`` URL in a ``src`` attribute, in the ``href`` of a ``<link>`` element
  other than ``rel="canonical"`` or ``rel="alternate"``, or in inline style ``url(...)``; in CSS,
  an ``http(s)`` URL in ``url(...)`` or ``@import``. An ``<a href>`` to another site is an
  outward link in prose and is allowed.
* anywhere in HTML (outside ``<code>`` and ``<pre>``, which readers see as text), CSS or
  JavaScript, a URL on a host that serves assets, fonts or analytics (``DENIED_HOSTS``), unless
  it starts with an ``ALLOWED`` entry, which gives the reason it is never fetched.
"""

import re
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

SUFFIXES: Final = (".html", ".css", ".js")
SKIP: Final = frozenset({"search/search_index.js"})
URL: Final = re.compile(r"""https?://[^\s"'`<>()\\]+""")
HTML_REQUEST: Final = re.compile(
    r"""\bsrc\s*=\s*["']?(https?://[^"'\s>]+)"""
    r"""|<link\b(?![^>]*\brel\s*=\s*["']?(?:canonical|alternate)\b)[^>]*"""
    r"""\bhref\s*=\s*["']?(https?://[^"'\s>]+)"""
    r"""|url\(\s*["']?(https?://[^"')\s]+)""",
    re.IGNORECASE,
)
# Text inside these elements is shown to the reader, not fetched (a configuration default that
# names a host, for example).
PROSE: Final = re.compile(r"<(code|pre)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
CSS_REQUEST: Final = re.compile(
    r"""url\(\s*["']?(https?://[^"')\s]+)|@import\s+["'](https?://[^"']+)""", re.IGNORECASE
)
DENIED_HOSTS: Final = (
    "unpkg.com",
    "cdn.jsdelivr.net",
    "cdnjs.cloudflare.com",
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "use.fontawesome.com",
    "www.googletagmanager.com",
    "www.google-analytics.com",
    "google-analytics.com",
    "plausible.io",
    "api.github.com",
)
# Strings in the theme's bundled script that the configuration makes dead code, matched as
# prefixes (the theme builds the repository URLs from template strings). Each is checked
# against the condition that keeps it dead in tests/integration/test_docs_site.py.
ALLOWED: Final = {
    "https://unpkg.com/mermaid@11/dist/mermaid.min.js": (
        "theme fallback, fetched only when window.mermaid is undefined; mkdocs.yml loads the "
        "bundled docs/assets/javascripts/vendor/mermaid.min.js as a synchronous script, which "
        "runs before the theme renders diagrams on DOMContentLoaded"
    ),
    "https://unpkg.com/resize-observer-polyfill": (
        "theme fallback, fetched only by a browser without ResizeObserver; every browser the "
        "theme supports has it"
    ),
    "https://api.github.com/repos/": (
        "theme repository statistics, requested only when repo_url is set; mkdocs.yml sets none"
    ),
    "https://api.github.com/users/": (
        "theme repository statistics, requested only when repo_url is set; mkdocs.yml sets none"
    ),
}


@dataclass(frozen=True)
class ExternalReference:
    """An external resource reference in a built file."""

    path: str
    url: str
    why: str

    def __str__(self) -> str:
        return f"{self.path}: {self.url} ({self.why})"


def _host(url: str) -> str:
    return url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()


def scan_text(name: str, text: str) -> list[ExternalReference]:
    """The external references of one file's text; ``name`` decides HTML, CSS or JavaScript."""
    found: list[ExternalReference] = []
    pattern = None
    if name.endswith(".html"):
        pattern = HTML_REQUEST
        text = PROSE.sub("", text)
    elif name.endswith(".css"):
        pattern = CSS_REQUEST
    if pattern is not None:
        for match in pattern.finditer(text):
            url = next(group for group in match.groups() if group)
            found.append(ExternalReference(name, url, "loads a resource from another host"))
    for match in URL.finditer(text):
        url = match.group(0)
        if _host(url) in DENIED_HOSTS and not url.startswith(tuple(ALLOWED)):
            found.append(ExternalReference(name, url, "asset, font or analytics host"))
    return found


def site_files(site_dir: Path) -> Iterable[Path]:
    """The HTML, CSS and JavaScript files of a built site, without the search index.

    ``search/search_index.js`` is the pages' text wrapped in a variable for offline search: data
    the reader searches, never code that runs a request.
    """
    return sorted(
        p
        for p in site_dir.rglob("*")
        if p.is_file() and p.suffix in SUFFIXES and p.relative_to(site_dir).as_posix() not in SKIP
    )


def scan_site(site_dir: Path) -> list[ExternalReference]:
    """Every external resource reference in the built site."""
    found: list[ExternalReference] = []
    for path in site_files(site_dir):
        text = path.read_text(encoding="utf-8", errors="replace")
        found.extend(scan_text(path.relative_to(site_dir).as_posix(), text))
    return found


def main(argv: Sequence[str] | None = None) -> int:
    """Print the references found in a built site; exit 1 when there are any."""
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        print("usage: python tools/docs/assets.py SITE_DIR", file=sys.stderr)
        return 2
    found = scan_site(Path(args[0]))
    for reference in found:
        print(reference)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
