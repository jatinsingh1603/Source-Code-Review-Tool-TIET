"""``LocalPathSource``: a directory or a single file on the local disk (E06-02).

Owning epic: E06.

Both are read in place; nothing is copied. For a single file the directory that holds it is
returned, and :meth:`LocalPathSource.only` names the file, so that its findings carry the path the
project knows and are the same findings a scan of the whole project makes.
"""

from pathlib import Path
from typing import ClassVar

from codekavach.ingest.limits import IngestLimits, LimitExceededError, LimitKind
from codekavach.ingest.sources.base import UnsupportedSource


class LocalPathSource:
    """Serves an existing directory or file path."""

    owns_root: ClassVar[bool] = False

    def materialise(self, target: str, *, limits: IngestLimits, into: Path) -> Path:
        """``target`` when it is a directory, else the directory that holds it; ``into`` is unused.

        Raises:
            LimitExceededError: the single file is above ``ingest.max_file_size_bytes``.
            UnsupportedSource: ``target`` is not an existing directory or file.
        """
        try:
            path = Path(target)
            if path.is_dir():
                return path
            if not path.is_file():
                raise UnsupportedSource("the target is not an existing directory or file")
            if path.stat().st_size > limits.max_file_size_bytes:
                raise LimitExceededError(LimitKind.FILE_SIZE, limits.max_file_size_bytes)
        except (OSError, ValueError) as error:
            if isinstance(error, UnsupportedSource):
                raise
            raise UnsupportedSource("the target cannot be read as a local path") from None
        return path.resolve().parent

    @staticmethod
    def only(target: str) -> str | None:
        """The name of the one file to read, or ``None`` when ``target`` is a directory."""
        path = Path(target)
        return None if path.is_dir() else path.resolve().name
