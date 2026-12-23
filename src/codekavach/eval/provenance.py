"""Where a results file comes from, so a published figure can be traced and repeated (#281).

Owning epic: E36.

Every ``results.json`` records the version of the tool, the commit of the source tree it ran from
(only for a checkout; an installed package has none), whether that tree had uncommitted changes,
the date, the command that repeats the run, a digest of the dataset and the seeds.
"""

import shlex
import shutil
import subprocess
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from codekavach.core.pipeline.runner import codekavach_version
from codekavach.eval.datasets.cache import tree_sha256
from codekavach.eval.datasets.layouts import Dataset

GIT_TIMEOUT_SECONDS: Final = 20


def _checkout() -> Path | None:
    root = Path(__file__).resolve().parents[3]
    return root if (root / "pyproject.toml").is_file() and (root / ".git").exists() else None


def _git(root: Path, *arguments: str) -> str | None:
    """The output of one read-only git command in our own checkout, or ``None``."""
    git = shutil.which("git")
    if git is None:
        return None
    try:
        done = subprocess.run(
            [git, "-C", str(root), *arguments],
            capture_output=True,
            text=True,
            timeout=GIT_TIMEOUT_SECONDS,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.strip()


def command_line(name: str, options: Sequence[tuple[str, str | None]]) -> str:
    """``codekavach eval <name>`` with the options that were in effect."""
    words = ["codekavach", "eval", name]
    for option, value in options:
        if value is not None:
            words += [option, value]
    return shlex.join(words)


def provenance(
    command: str, *, dataset: Dataset | None = None, seeds: dict[str, Any] | None = None
) -> dict[str, Any]:
    """The ``provenance`` block of a results file."""
    checkout = _checkout()
    commit = changes = None
    if checkout is not None:
        commit = _git(checkout, "rev-parse", "HEAD")
        changes = _git(checkout, "status", "--porcelain", "--untracked-files=no")
    return {
        "tool_version": codekavach_version(),
        "commit": commit,
        "uncommitted_changes": None if changes is None else bool(changes),
        "generated_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "command": command,
        "dataset_sha256": tree_sha256(dataset.root) if dataset is not None else None,
        "seeds": dict(seeds or {}),
    }


def provenance_line(block: dict[str, Any]) -> str:
    """One Markdown sentence with the same facts, for ``summary.md``."""
    where = f"version {block['tool_version']}"
    if block["commit"]:
        where += f", commit {block['commit'][:12]}"
        if block["uncommitted_changes"]:
            where += " with uncommitted changes"
    return f"Produced {block['generated_at']} with {where} by `{block['command']}`."
