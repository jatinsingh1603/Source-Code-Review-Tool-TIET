"""Which report files CodeKavach wrote, so that no later scan reads them as source code.

Owning epic: E04.

A report holds hashes and evidence, and a scan that reads the last report finds more on every run.
Leaving out the directory of the reports instead would hide the client's own files whenever an
operator writes the reports beside them (``--output-dir docs``). So each written file is recorded in
the state directory with its hash, and only an unchanged copy at the same place is left out. The
record can name nothing but the file types a renderer writes: it is no way to hide source code.
"""

import hashlib
import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Final

from codekavach.core.store.layout import atomic_write_bytes

RECORD: Final = "written-reports.json"
SUMS_NAME: Final = "SHA256SUMS"
SUFFIXES: Final = frozenset({".html", ".json", ".sarif", ".md", ".csv", ".xlsx", ".docx", ".pdf"})


def _reportlike(path: Path) -> bool:
    return path.name == SUMS_NAME or path.suffix.lower() in SUFFIXES


def _digest(path: Path) -> str | None:
    try:
        with path.open("rb") as handle:
            return hashlib.file_digest(handle, "sha256").hexdigest()
    except OSError:
        return None


def written_reports(state_dir: Path | None) -> dict[Path, str]:
    """The SHA-256 of every recorded report file by its resolved path; empty when unreadable."""
    if state_dir is None:
        return {}
    try:
        data = json.loads((state_dir / RECORD).read_text(encoding="utf-8"))
        return {
            Path(name): sha
            for name, sha in data["files"].items()
            if isinstance(sha, str) and _reportlike(Path(name))
        }
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def record_reports(state_dir: Path, files: Iterable[Path]) -> None:
    """Add ``files``, just written, to the record; entries of files that are gone are dropped."""
    known = {path: sha for path, sha in written_reports(state_dir).items() if path.is_file()}
    for file in files:
        path = file.resolve()
        sha = _digest(path) if _reportlike(path) else None
        if sha is not None:
            known[path] = sha
    document = {"files": {str(path): sha for path, sha in sorted(known.items())}}
    atomic_write_bytes(state_dir / RECORD, json.dumps(document, indent=1).encode("utf-8"))


def is_written_report(path: Path, written: Mapping[Path, str]) -> bool:
    """Whether ``path`` is a recorded report file that nobody changed since."""
    if not written or not _reportlike(path):
        return False
    resolved = path.resolve()
    return resolved in written and _digest(resolved) == written[resolved]
