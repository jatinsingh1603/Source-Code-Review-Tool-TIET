"""Gitignore-semantics exclusion for repository discovery (E06-01).

Owning epic: E06.

Implements the ordered-rule model git itself uses: later patterns win, ``!`` re-includes, a
pattern with no ``/`` matches at any depth, a leading ``/`` anchors to the directory holding the
``.gitignore``, a trailing ``/`` matches directories only, and ``**`` matches zero or more path
segments. A nested ``.gitignore`` applies only to paths under its own directory; a root-level
rule still applies everywhere below the root. ``.codekavachignore`` uses the identical grammar,
is read once from the repository root regardless of ``ingest.respect_gitignore``, and is applied
after the gitignore rules so a client can exclude a tracked path from review.

``ScanScope`` is the other half: ``scan.include`` and ``scan.exclude`` (``--include`` and
``--exclude``). An excluded file is not read, not analysed and never prepared for a model. The
external engines scan a copy of the tree, which ``Exclusions`` keeps free of everything that
discovery leaves out.
"""

import re
from dataclasses import dataclass
from pathlib import Path

from codekavach.config.models.ingest import DEFAULT_REPORT_DIR, IngestSettings
from codekavach.config.models.root import Settings

CODEKAVACH_IGNORE_FILE = ".codekavachignore"
GITIGNORE_FILE = ".gitignore"
# The default excludes that hold what some engines need beside the source: installed dependencies,
# build output, and the files a client's own analysis left for CodeKavach to read.
BUILD_INPUTS = frozenset({"vendor", "build", "dist", DEFAULT_REPORT_DIR})


@dataclass(frozen=True, slots=True)
class _Rule:
    """One parsed gitignore-grammar line, scoped to the directory that declared it."""

    source_dir: str  # "" for the root; otherwise a POSIX path relative to the root
    pattern: re.Pattern[str]
    negated: bool
    dir_only: bool
    anchored: bool


def _translate(glob: str) -> str:
    """Translate one gitignore glob segment-sequence into a regex body (no anchors)."""
    out: list[str] = []
    i = 0
    length = len(glob)
    while i < length:
        char = glob[i]
        if char == "*":
            if glob[i : i + 2] == "**":
                # "**/" or "/**" or a bare "**": zero or more path segments.
                if glob[i : i + 3] == "**/":
                    out.append("(?:.*/)?")
                    i += 3
                    continue
                if glob[i - 1 : i] == "/" and glob[i : i + 2] == "**" and i + 2 == length:
                    out.append(".*")
                    i += 2
                    continue
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
            i += 1
        elif char == "?":
            out.append("[^/]")
            i += 1
        elif char == "[":
            end = glob.find("]", i + 1)
            if end == -1:
                out.append(re.escape(char))
                i += 1
            else:
                out.append(glob[i : end + 1])
                i = end + 1
        else:
            out.append(re.escape(char))
            i += 1
    return "".join(out)


def _compile_pattern(pattern: str, *, anchored: bool) -> re.Pattern[str]:
    body = _translate(pattern)
    if anchored:
        return re.compile(f"^{body}$")
    # Unanchored: the pattern may match starting at any path segment boundary.
    return re.compile(f"(^|.*/){body}$")


def _parse_line(source_dir: str, line: str) -> _Rule | None:
    raw = line.rstrip("\n")
    if not raw or raw.startswith("#"):
        return None
    negated = raw.startswith("!")
    if negated:
        raw = raw[1:]
    # An unescaped trailing space is trimmed by git; a literal trailing space is "\ " (not
    # handled here, an accepted simplification for this issue's scope).
    raw = raw.rstrip()
    if not raw:
        return None
    dir_only = raw.endswith("/") and not raw.endswith("\\/")
    if dir_only:
        raw = raw[:-1]
    anchored = raw.startswith("/")
    if anchored:
        raw = raw[1:]
    elif "/" in raw:
        # A pattern containing a "/" (other than a single leading one) is anchored to its
        # gitignore's directory in git's own semantics.
        anchored = True
    pattern = _compile_pattern(raw, anchored=anchored)
    return _Rule(
        source_dir=source_dir,
        pattern=pattern,
        negated=negated,
        dir_only=dir_only,
        anchored=anchored,
    )


def _read_ignore_file(path: Path, source_dir: str) -> list[_Rule]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    rules = []
    for line in text.split("\n"):
        rule = _parse_line(source_dir, line)
        if rule is not None:
            rules.append(rule)
    return rules


class IgnoreSet:
    """Every exclusion rule collected for one discovery run, ready to match candidate paths."""

    def __init__(self, rules: list[_Rule], excludes: tuple[re.Pattern[str], ...]) -> None:
        self._rules = rules
        self._excludes = excludes

    @classmethod
    def from_root(cls, root: Path, settings: IngestSettings) -> "IgnoreSet":
        """Collect gitignore rules (if enabled), ``.codekavachignore`` and ``ingest.excludes``."""
        rules: list[_Rule] = []
        if settings.respect_gitignore:
            for directory in sorted(
                {p.parent for p in root.rglob(GITIGNORE_FILE)} | {root}, key=lambda p: len(p.parts)
            ):
                candidate = directory / GITIGNORE_FILE
                if candidate.is_file():
                    source_dir = directory.relative_to(root).as_posix()
                    rules.extend(
                        _read_ignore_file(candidate, "" if source_dir == "." else source_dir)
                    )
        codekavach_ignore = root / CODEKAVACH_IGNORE_FILE
        if codekavach_ignore.is_file():
            rules.extend(_read_ignore_file(codekavach_ignore, ""))
        excludes = tuple(
            _compile_pattern(pattern, anchored="/" in pattern) for pattern in settings.excludes
        )
        return cls(rules, excludes)

    def matches(self, rel_path: str, *, is_dir: bool) -> bool:
        """True when ``rel_path`` (POSIX, relative to the root) is excluded."""
        for pattern in self._excludes:
            if pattern.match(rel_path):
                return True
        ignored = False
        for rule in self._rules:
            if rule.dir_only and not is_dir:
                continue
            scoped = rel_path
            if rule.source_dir:
                prefix = rule.source_dir + "/"
                if not rel_path.startswith(prefix):
                    continue
                scoped = rel_path[len(prefix) :]
            if rule.pattern.match(scoped):
                ignored = not rule.negated
        return ignored


def _scope_patterns(globs: list[str]) -> tuple[re.Pattern[str], ...]:
    patterns = []
    for glob in globs:
        name = glob.removeprefix("./").strip("/")
        patterns.append(_compile_pattern(name, anchored="/" in glob.removeprefix("./").rstrip("/")))
    return tuple(patterns)


def globs_root(root: Path, project_root: Path, state_dir: Path | None) -> Path | None:
    """The project root when ``root`` is a directory of it, else ``None``.

    An archive, a clone or standard input is unpacked below the state directory, which usually
    lies in the project. Its files are not the project's, so the globs start at its own root.
    """
    if state_dir is not None and root.resolve().is_relative_to(state_dir.resolve()):
        return None
    return project_root


def _hit(patterns: tuple[re.Pattern[str], ...], rel_path: str) -> bool:
    """Whether a pattern matches the path or a directory above it."""
    parts = rel_path.split("/")
    paths = ["/".join(parts[:count]) for count in range(len(parts), 0, -1)]
    return any(pattern.match(path) for pattern in patterns for path in paths)


class ScanScope:
    """What ``scan.include`` and ``scan.exclude`` admit, for paths below one scan root.

    The globs are relative to the project root. ``root`` may be a directory below it (``codekavach
    scan services/api``), so a path is compared as the project names it and as the scan does.
    """

    def __init__(self, settings: Settings, root: Path, project_root: Path | None = None) -> None:
        self._include = _scope_patterns(settings.scan.include)
        self._exclude = _scope_patterns(settings.scan.exclude)
        self._prefix = ""
        if project_root is not None and root.resolve().is_relative_to(project_root.resolve()):
            below = root.resolve().relative_to(project_root.resolve()).as_posix()
            self._prefix = "" if below == "." else f"{below}/"

    def _names(self, rel_path: str) -> tuple[str, ...]:
        return (rel_path, self._prefix + rel_path) if self._prefix else (rel_path,)

    def excludes(self, rel_path: str) -> bool:
        """True when ``scan.exclude`` names ``rel_path`` or a directory above it."""
        return any(_hit(self._exclude, name) for name in self._names(rel_path))

    def admits(self, rel_path: str) -> bool:
        """True when the file ``rel_path`` is included and not excluded."""
        return not self.excludes(rel_path) and any(
            _hit(self._include, name) for name in self._names(rel_path)
        )


class Exclusions:
    """Everything the settings and the repository leave out of a scan of one root.

    The rules of discovery (``ingest.excludes``, ``.gitignore``, ``.codekavachignore``,
    ``scan.include`` and ``scan.exclude``) for a caller that walks the tree itself. With
    ``build_inputs``, ``hides`` lets through what git ignores and ``BUILD_INPUTS``, because an
    engine may need them to understand the source; ``admits`` never does.
    """

    def __init__(
        self,
        settings: Settings,
        root: Path,
        project_root: Path | None = None,
        *,
        build_inputs: bool = False,
    ) -> None:
        self._scope = ScanScope(settings, root, project_root)
        self._ignores = IgnoreSet.from_root(root, settings.ingest)
        self._hidden = self._ignores
        if build_inputs:
            kept = [name for name in settings.ingest.excludes if name not in BUILD_INPUTS]
            update = {"respect_gitignore": False, "excludes": kept}
            self._hidden = IgnoreSet.from_root(root, settings.ingest.model_copy(update=update))

    def hides(self, rel_path: str, is_dir: bool) -> bool:
        """True when a walk that reached ``rel_path`` must pass over it.

        A file that ``scan.include`` does not name is not hidden: it is not reviewed, but the
        files that are may depend on it.
        """
        return self._scope.excludes(rel_path) or self._hidden.matches(rel_path, is_dir=is_dir)

    def admits(self, rel_path: str) -> bool:
        """True when discovery would accept the file ``rel_path``, going by its name."""
        parts = rel_path.split("/")
        above = ("/".join(parts[:count]) for count in range(1, len(parts)))
        return (
            self._scope.admits(rel_path)
            and not any(self._ignores.matches(directory, is_dir=True) for directory in above)
            and not self._ignores.matches(rel_path, is_dir=False)
        )
