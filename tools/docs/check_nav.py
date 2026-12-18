"""Check that the documentation site's navigation is complete (E41-01).

Usage::

    python tools/docs/check_nav.py [--mkdocs mkdocs.yml] [--docs-dir docs]

Run by ``make docs-check``. Every Markdown file under ``docs/`` must be in the ``nav`` of
``mkdocs.yml`` or match a ``not_in_nav`` pattern that has a ``# reason:`` line directly above it,
and every navigation entry must resolve to a file or to a page the build generates
(``tools/docs/site.py``).

==========  ====================================================================================
``NAV001``  A Markdown file is neither in the navigation nor excluded with a reason.
``NAV002``  A navigation entry resolves to no file and to no generated page.
``NAV003``  A ``not_in_nav`` pattern has no ``# reason:`` line directly above it.
``NAV004``  A ``not_in_nav`` pattern matches no file.
``NAV005``  A generated page is not in the navigation.
==========  ====================================================================================

``not_in_nav`` patterns are a subset of the gitignore syntax: ``dir/**`` excludes everything below
``dir``; any other pattern is matched with ``fnmatch`` against the docs-relative path.
"""

import argparse
import fnmatch
import sys
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import yaml

ROOT: Final = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.docs import site  # noqa: E402 - needs the path above

REASON: Final = "# reason:"


@dataclass(frozen=True)
class Problem:
    """One finding of the check."""

    code: str
    path: str
    message: str

    def __str__(self) -> str:
        return f"{self.path}: {self.code} {self.message}"


class _Loader(yaml.SafeLoader):
    """Safe loading that tolerates the ``!!python/name:`` tags of MkDocs configurations."""


def _python_tag(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> str:
    return f"!!python{suffix}"


_Loader.add_multi_constructor("tag:yaml.org,2002:python", _python_tag)


def load_config(mkdocs_yml: Path) -> dict[str, Any]:
    """Read ``mkdocs.yml`` without executing any of its tags."""
    data = yaml.load(mkdocs_yml.read_text(encoding="utf-8"), Loader=_Loader)  # noqa: S506
    if not isinstance(data, dict):
        raise TypeError(f"{mkdocs_yml} is not a mapping")
    return data


def nav_entries(nav: object) -> Iterator[str]:
    """Every file path of the navigation, in order; external links are skipped."""
    if isinstance(nav, str):
        if "://" not in nav:
            yield nav
    elif isinstance(nav, list):
        for item in nav:
            yield from nav_entries(item)
    elif isinstance(nav, dict):
        for value in nav.values():
            yield from nav_entries(value)


@dataclass(frozen=True)
class Exclusion:
    """One ``not_in_nav`` pattern and the reason given for it."""

    pattern: str
    reason: str | None
    line: int


def exclusions(not_in_nav: str) -> list[Exclusion]:
    """Parse the ``not_in_nav`` block: patterns and the ``# reason:`` line above each."""
    found: list[Exclusion] = []
    reason: str | None = None
    for number, raw in enumerate(not_in_nav.splitlines(), start=1):
        line = raw.strip()
        if not line:
            reason = None
        elif line.startswith(REASON):
            reason = line[len(REASON) :].strip() or None
        elif line.startswith("#"):
            continue
        else:
            found.append(Exclusion(line, reason, number))
            reason = None
    return found


def matches(pattern: str, path: str) -> bool:
    """Whether a docs-relative posix path matches a ``not_in_nav`` pattern."""
    pattern = pattern.lstrip("/")
    if pattern.endswith("/**"):
        return path.startswith(pattern[:-2])
    if pattern.endswith("/"):
        return path.startswith(pattern)
    return fnmatch.fnmatchcase(path, pattern)


def _excluded_docs(config: dict[str, Any]) -> list[str]:
    raw = config.get("exclude_docs") or ""
    return [line.strip() for line in str(raw).splitlines() if line.strip()]


def markdown_files(docs_dir: Path, exclude_docs: Sequence[str] = ()) -> list[str]:
    """Docs-relative paths of the Markdown files the build would see."""
    paths = sorted(p.relative_to(docs_dir).as_posix() for p in docs_dir.rglob("*.md"))
    return [p for p in paths if not any(matches(pattern, p) for pattern in exclude_docs)]


def check(mkdocs_yml: Path, docs_dir: Path) -> list[Problem]:
    """Every Markdown file is in the navigation or excluded with a reason; every entry resolves."""
    config = load_config(mkdocs_yml)
    entries = list(nav_entries(config.get("nav", [])))
    in_nav = set(entries)
    generated = set(site.generated_pages())
    rules = exclusions(str(config.get("not_in_nav") or ""))
    files = markdown_files(docs_dir, _excluded_docs(config))
    problems: list[Problem] = []
    for rule in rules:
        if rule.reason is None:
            problems.append(
                Problem("NAV003", f"not_in_nav:{rule.line}", f"{rule.pattern!r} has no reason")
            )
        if not any(matches(rule.pattern, path) for path in files):
            problems.append(
                Problem("NAV004", f"not_in_nav:{rule.line}", f"{rule.pattern!r} matches no file")
            )
    problems.extend(
        Problem("NAV001", path, "is not in the navigation of mkdocs.yml")
        for path in files
        if path not in in_nav and not any(matches(rule.pattern, path) for rule in rules)
    )
    problems.extend(
        Problem("NAV002", entry, "navigation entry resolves to no file")
        for entry in entries
        if entry not in generated and not (docs_dir / entry).is_file()
    )
    problems.extend(
        Problem("NAV005", page, "generated page is not in the navigation")
        for page in sorted(generated - in_nav)
    )
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    """Print the problems; exit 1 when there are any."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--mkdocs", type=Path, default=ROOT / "mkdocs.yml")
    parser.add_argument("--docs-dir", type=Path, default=ROOT / "docs")
    args = parser.parse_args(argv)
    problems = check(args.mkdocs, args.docs_dir)
    for problem in problems:
        print(problem)
    if problems:
        print(f"{len(problems)} navigation problem(s)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
