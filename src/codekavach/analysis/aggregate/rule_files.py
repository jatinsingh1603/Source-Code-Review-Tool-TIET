"""Where the suppressions and the baseline of a scan are, and whether the change may alter them.

Owning epic: E13 (extended by E21, ADR-0029). Both files usually lie in the project, so a pull
request can edit them. The scan of a change therefore reads them from the base as well.
"""

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from codekavach.config.paths import subdirectory_of
from codekavach.core.pipeline.context import RunContext
from codekavach.ingest.filters import globs_root

BASELINE_ENV: Final = "CODEKAVACH_BASELINE"
UPDATE_ENV: Final = "CODEKAVACH_BASELINE_UPDATE"


def scanned_directory(ctx: RunContext) -> str:
    """The scanned directory as a path from the project root; empty for the root itself.

    Also empty for a clone, an unpacked archive and standard input: their files are not the
    project's.
    """
    root, project = Path(ctx.source_root), Path(ctx.project_root)
    if not reviews_project(ctx):
        return ""
    return subdirectory_of(root, project) or ""


def reviews_project(ctx: RunContext) -> bool:
    """Whether the scanned files are the project's own, and not a clone or an unpacked archive."""
    return globs_root(Path(ctx.source_root), Path(ctx.project_root), ctx.state_dir) is not None


@dataclass(frozen=True, slots=True)
class RuleFiles:
    """The two files of one scan."""

    suppressions: Path
    baseline: Path
    baseline_from_operator: bool
    project_root: Path

    @classmethod
    def of(cls, ctx: RunContext) -> "RuleFiles":
        """The files ``ctx`` names; ``CODEKAVACH_BASELINE`` wins over the setting."""
        root, named = Path(ctx.project_root), os.environ.get(BASELINE_ENV)
        return cls(
            suppressions=root / ctx.config.aggregate.suppressions_file,
            baseline=Path(named) if named else root / ctx.config.aggregate.baseline_file,
            baseline_from_operator=bool(named),
            project_root=root,
        )

    def in_project(self, path: Path) -> str | None:
        """``path`` from the project root, or ``None`` when it lies elsewhere."""
        try:
            return path.resolve().relative_to(self.project_root.resolve()).as_posix()
        except ValueError:
            return None

    def shown(self, path: Path) -> str:
        """``path`` as the report names it."""
        return self.in_project(path) or str(path)

    def digests(self) -> tuple[tuple[str, str], ...]:
        """SHA-256 of both files; empty text for one that is absent or cannot be read."""
        return (
            ("suppressions", _digest(self.suppressions)),
            ("baseline", _digest(self.baseline)),
        )


def _digest(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


__all__ = ["BASELINE_ENV", "UPDATE_ENV", "RuleFiles", "reviews_project", "scanned_directory"]
