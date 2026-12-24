"""The repository discovery walk: ``discover`` and ``build_inventory`` (E06-01).

Owning epic: E06.

Walks with ``os.scandir`` and sorts each directory's entries before descending, so two runs over
the same tree give byte-identical output regardless of file-system enumeration order (the stage
cache key, E04-21, is derived from it). A symlink is never traversed when
``ingest.follow_symlinks`` is false (the default, and the only value untrusted project
configuration may set, E03-25): skipping every symlink outright, rather than detecting a loop
while following one, is also why a symlink loop cannot hang this walk.
"""

import hashlib
import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType

from codekavach.config.models.root import Settings
from codekavach.core.models import Language, split_lines
from codekavach.core.models.paths import shown_path
from codekavach.core.store.written import is_written_report
from codekavach.ingest.classify import is_binary, is_generated, is_minified, is_vendored
from codekavach.ingest.encoding import UndecodableFileError, decode
from codekavach.ingest.filters import IgnoreSet, ScanScope
from codekavach.ingest.langdetect import detect_language, is_source_name, unsupported_language
from codekavach.ingest.limits import (
    MAX_PATH_LENGTH,
    IngestLimits,
    LimitExceededError,
    LimitKind,
    SkipReason,
    effective_ingest,
)
from codekavach.ingest.models import FileInventory, SourceFile

# Read only this many bytes to decide binary/generated status before deciding whether to read
# (and hash) the whole file; keeps classification cheap even for a file at the size limit.
HEAD_SNIFF_BYTES = 8192


@dataclass
class DiscoveryReport:
    """What one discovery run left out and why, for the report's coverage appendix.

    ``skipped`` counts files by ``SkipReason``. The remaining fields record the narrowing the
    run asked for, so that a reduced scan cannot read like a complete one: ``diff_base`` names
    the base of a diff scan and ``diff_excluded`` the files it left out (``diff_unresolved`` is
    set when the base could not be resolved and everything was scanned), ``subproject_excluded``
    the files outside the requested sub-projects, ``subprojects`` the kinds and directories
    detected, and ``submodules_not_scanned`` the submodule paths that are not checked out.
    ``unsupported`` counts the scanned source files of languages CodeKavach has no analysis for.
    ``unread`` holds the paths of source files that were found and could not be read, with the
    links that carry the name of one and lead to a file read as something else; it is not part of
    the record, which holds counts. ``closed`` holds the directories that were not entered,
    because they lie too deep or cannot be opened: what is in them was not seen at all.
    """

    skipped: dict[SkipReason, int] = field(default_factory=dict)
    diff_base: str | None = None
    diff_excluded: int = 0
    diff_deleted: int = 0
    diff_unresolved: bool = False
    subproject_excluded: int = 0
    subprojects: tuple[tuple[str, str], ...] = ()
    submodules_not_scanned: tuple[str, ...] = ()
    single_file: bool = False
    unsupported: dict[str, int] = field(default_factory=dict)
    unread: set[str] = field(default_factory=set)
    closed: set[str] = field(default_factory=set)

    def record(self, reason: SkipReason) -> None:
        """Count one more skipped candidate against ``reason``."""
        self.skipped[reason] = self.skipped.get(reason, 0) + 1

    def could_not_read(self, path: str, reason: SkipReason, head: bytes = b"") -> None:
        """Count ``path`` against ``reason``, and keep its name when it is a source file.

        ``head`` is the start of its content, which tells a script without an extension.
        """
        self.record(reason)
        if _is_source(path, head):
            self.unread.add(path)

    def in_closed_directory(self, path: str) -> bool:
        """Whether ``path`` lies in a directory that was not entered."""
        return any(path.startswith(f"{directory}/") for directory in self.closed)

    def as_record(self) -> dict[str, object]:
        """The JSON-able record stored as the ``ingest.coverage`` artefact (counts and notes)."""
        return {
            "skipped": {reason.value: count for reason, count in sorted(self.skipped.items())},
            "diff_base": self.diff_base,
            "diff_excluded": self.diff_excluded,
            "diff_deleted": self.diff_deleted,
            "diff_unresolved": self.diff_unresolved,
            "subproject_excluded": self.subproject_excluded,
            "subprojects": [list(item) for item in self.subprojects],
            "submodules_not_scanned": list(self.submodules_not_scanned),
            "single_file": self.single_file,
            "unsupported": dict(sorted(self.unsupported.items())),
        }


def _is_source(path: str, head: bytes) -> bool:
    """Whether the name of a file, or the ``#!`` line that opens it, promises code to read."""
    if is_source_name(path):
        return True
    script = head.startswith(b"#!") and "." not in path.rsplit("/", 1)[-1]
    return script and (
        detect_language(path, head) is not Language.UNKNOWN
        or unsupported_language(path, head) is not None
    )


def _same_file(entry: os.DirEntry[str], path: Path) -> bool:
    """Whether ``path`` opens ``entry``, as a differently composed accent does on macOS."""
    try:
        return path.samefile(entry.path)
    except (OSError, ValueError):
        return False


def _head(path: Path) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(HEAD_SNIFF_BYTES)
    except OSError:
        return b""


def _unread_links(
    root: Path, links: Sequence[tuple[Path, str]], accepted: Sequence[tuple[Path, str]]
) -> list[str]:
    """The links with the name of a source file whose target is not scanned as that language.

    The link itself is never followed. ``app.py -> notes.txt`` runs as Python and is read as text,
    so nothing looks for a flaw in it; ``app.py -> lib/app.py`` needs nothing.
    """
    if not links:
        return []
    top, scanned = root.resolve(), {path for _, path in accepted}
    unread = []
    for link, name in links:
        try:
            target = link.resolve().relative_to(top).as_posix()
        except (OSError, RuntimeError, ValueError):  # a loop, or a target outside the scan
            target = ""
        if target not in scanned or detect_language(target, b"") != detect_language(name, b""):
            unread.append(name)
    return unread


def _is_symlink_like(entry: os.DirEntry[str]) -> bool:
    return entry.is_symlink()


def _within_root(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
    except ValueError:
        return False
    return True


def _below(root: Path, directories: Sequence[Path]) -> frozenset[Path]:
    """The resolved ``directories`` strictly below ``root``: only those can be met by the walk."""
    base = root.resolve()
    resolved = (path.resolve() for path in directories)
    return frozenset(path for path in resolved if path != base and path.is_relative_to(base))


def _walk(
    root: Path,
    limits: IngestLimits,
    ignores: IgnoreSet,
    report: DiscoveryReport,
    scope: ScanScope,
    *,
    own_output: frozenset[Path],
) -> list[tuple[Path, str]]:
    """Every readable, non-excluded file path, as ``(absolute_path, posix_rel_path)`` pairs."""
    accepted: list[tuple[Path, str]] = []
    links: list[tuple[Path, str]] = []
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        directory, depth = stack.pop()
        try:
            entries = sorted(os.scandir(directory), key=lambda e: e.name)
        except OSError:
            report.record(SkipReason.UNREADABLE)  # nothing below it is seen
            report.closed.add(directory.relative_to(root).as_posix())
            continue
        for entry in entries:
            rel_path = Path(entry.path).relative_to(root).as_posix()
            if len(entry.path) > MAX_PATH_LENGTH:
                report.could_not_read(rel_path, SkipReason.UNREADABLE)
                report.closed.add(rel_path)  # in case it is a directory
                continue
            if _is_symlink_like(entry) and not (
                limits.follow_symlinks and _within_root(Path(entry.path), root)
            ):
                report.record(SkipReason.SYMLINK)
                wanted = scope.admits(rel_path) and not ignores.matches(rel_path, is_dir=False)
                if wanted and is_source_name(rel_path):
                    links.append((Path(entry.path), rel_path))
                continue
            is_dir = entry.is_dir(follow_symlinks=limits.follow_symlinks)
            if is_dir and own_output and Path(entry.path).resolve() in own_output:
                report.record(SkipReason.EXCLUDED)
                continue
            if scope.excludes(rel_path) if is_dir else not scope.admits(rel_path):
                report.record(SkipReason.EXCLUDED)
                continue
            if ignores.matches(rel_path, is_dir=is_dir):
                report.record(SkipReason.IGNORED)
                continue
            if is_dir:
                if depth + 1 > limits.max_depth:
                    report.record(SkipReason.TOO_DEEP)  # counted, so the cut is visible
                    report.closed.add(rel_path)
                    continue
                stack.append((Path(entry.path), depth + 1))
                continue
            if (shown := shown_path(rel_path)) != rel_path and not _same_file(entry, root / shown):
                report.could_not_read(shown, SkipReason.UNREADABLE)  # no later stage can name it
                continue
            accepted.append((Path(entry.path), rel_path))
    accepted.sort(key=lambda pair: pair[1].encode("utf-8"))
    report.unread.update(_unread_links(root, links, accepted))
    return accepted


def _read_source_file(
    path: Path,
    rel_path: str,
    limits: IngestLimits,
    report: DiscoveryReport,
) -> SourceFile | None:
    try:
        size = path.stat().st_size
    except OSError:
        report.could_not_read(rel_path, SkipReason.UNREADABLE)
        return None
    if size > limits.max_file_size_bytes:
        report.could_not_read(rel_path, SkipReason.TOO_LARGE, _head(path))
        return None
    try:
        data = path.read_bytes()
    except OSError:
        report.could_not_read(rel_path, SkipReason.UNREADABLE)
        return None
    if is_binary(data[:HEAD_SNIFF_BYTES]):
        head = data[:HEAD_SNIFF_BYTES]
        source = _is_source(rel_path, head)
        report.could_not_read(
            rel_path, SkipReason.BINARY_SOURCE if source else SkipReason.BINARY, head
        )
        return None
    try:
        text, encoding = decode(data, limits.legacy_encoding)
    except UndecodableFileError:
        report.could_not_read(rel_path, SkipReason.UNDECODABLE, data[:HEAD_SNIFF_BYTES])
        return None
    line_count = len(split_lines(text))
    sha256 = hashlib.sha256(data).hexdigest()
    return SourceFile(
        path=rel_path,
        sha256=sha256,
        size_bytes=size,
        language=detect_language(rel_path, data[:HEAD_SNIFF_BYTES]),
        line_count=line_count,
        encoding=encoding,
        is_generated=is_generated(rel_path, "\n".join(text.split("\n")[:5])),
        is_minified=is_minified(rel_path, text, line_count),
        is_vendored=is_vendored(rel_path),
    )


def discover(
    root: Path,
    settings: Settings,
    *,
    on_candidate: Callable[[int, int], None] | None = None,
    report: DiscoveryReport | None = None,
    own_output: Sequence[Path] = (),
    own_reports: Mapping[Path, str] = MappingProxyType({}),
    project_root: Path | None = None,
    ignore_root: Path | None = None,
    only: str | None = None,
) -> list[SourceFile]:
    """Discover every readable, non-excluded text file under ``root``, sorted by path.

    ``on_candidate(done, total)`` is called before each candidate file is read, with the number
    of candidates handled so far and the number found by the walk. It carries counts only, and an
    exception it raises (cancellation) propagates and stops the run. ``report`` receives the
    skip counts when given. ``own_output`` names the directories only CodeKavach writes and
    ``own_reports`` the report files it wrote, with their hashes: no setting brings them back,
    because a report of the last scan holds hashes and evidence that would be reported as new
    findings. Other files beside a report are the client's and are read. ``project_root`` is where
    the globs of ``scan.include`` and ``scan.exclude`` start when ``root`` is a directory below it.
    ``ignore_root`` is the tree whose ignore files count, when they are not those of ``root``.
    ``only`` is the one file of ``root`` the caller named: nothing else is walked, and no ignore
    rule or glob leaves out what somebody asked for by name.

    Raises:
        LimitExceededError: the limit on the number of files or on their total size was exceeded
            (the lower of the ``[ingest]`` and the ``[scan]`` one).
    """
    ingest = effective_ingest(settings)
    limits = IngestLimits.from_settings(ingest)
    ignores = IgnoreSet.from_root(ignore_root or root, ingest)
    scope = ScanScope(settings, root, project_root)
    report = report if report is not None else DiscoveryReport()
    if only is None:
        own = _below(root, own_output)
        candidates = _walk(root, limits, ignores, report, scope, own_output=own)
    else:
        candidates = [(root / only, only)]

    files: list[SourceFile] = []
    total_bytes = 0
    for done, (path, rel_path) in enumerate(candidates):
        if on_candidate is not None:
            on_candidate(done, len(candidates))
        if is_written_report(path, own_reports):
            report.record(SkipReason.EXCLUDED)
            continue
        source_file = _read_source_file(path, rel_path, limits, report)
        if source_file is None:
            continue
        if len(files) + 1 > limits.max_files:
            raise LimitExceededError(LimitKind.FILE_COUNT, limits.max_files)
        total_bytes += source_file.size_bytes
        if total_bytes > limits.max_total_bytes:
            raise LimitExceededError(LimitKind.TOTAL_BYTES, limits.max_total_bytes)
        files.append(source_file)
    return files


def build_inventory(files: Sequence[SourceFile]) -> FileInventory:
    """Aggregate ``files`` into one ``FileInventory``.

    Languages are sorted by descending line count, ties broken by enum value (ascending), so the
    result is deterministic regardless of the order ``files`` arrives in.
    """
    totals: dict[Language, int] = {}
    total_lines = 0
    total_bytes = 0
    for source_file in files:
        totals[source_file.language] = totals.get(source_file.language, 0) + source_file.line_count
        total_lines += source_file.line_count
        total_bytes += source_file.size_bytes
    languages = tuple(sorted(totals.items(), key=lambda pair: (-pair[1], pair[0].value)))
    return FileInventory(
        total_files=len(files),
        total_lines=total_lines,
        total_bytes=total_bytes,
        languages=languages,
    )
