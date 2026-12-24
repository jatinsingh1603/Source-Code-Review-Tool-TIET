"""Repository-relative paths in one normalised POSIX form.

Owning epic: E02. Backslashes are always separators, absolute, drive-relative and parent
traversal paths are rejected (never resolved), and names are NFC-normalised. Paths are client
data, so error messages never contain the path.
"""

import re
import unicodedata
from functools import lru_cache
from typing import Annotated
from urllib.parse import quote

from pydantic import AfterValidator

MAX_PATH_LENGTH = 1024
_DRIVE = re.compile(r"^[A-Za-z]:")


def _has_control_character(value: str) -> bool:
    return any(unicodedata.category(char) == "Cc" for char in value)


@lru_cache(maxsize=16_384)
def normalise_repo_path(value: str) -> str:
    """Return ``value`` as a normalised repository-relative POSIX path.

    A pure function of its argument, cached: one file's path appears in hundreds of ``Location``
    values (every symbol and call site), so validating each from scratch dominated the cost of
    loading a memoised parse result. Only successful results are cached; a rejected path raises
    again each time.

    Raises:
        ValueError: the path is empty, absolute, drive-relative, contains ``..``, a control
            character or a trailing separator, or is longer than 1024 code points.
    """
    if value == "":
        raise ValueError("repository path must be a non-empty string")
    if _has_control_character(value):
        raise ValueError("repository path contains a control character")
    text = unicodedata.normalize("NFC", value).replace("\\", "/")
    if text.startswith("/"):
        raise ValueError("repository path must be relative, not absolute")
    if _DRIVE.match(text):
        raise ValueError("repository path must not start with a drive letter")
    if text.endswith("/"):
        raise ValueError("repository path must name a file, not end with a separator")
    segments = [segment for segment in text.split("/") if segment not in ("", ".")]
    if ".." in segments:
        raise ValueError("repository path must not contain parent traversal")
    if not segments:
        raise ValueError("repository path must name a file")
    result = "/".join(segments)
    if _DRIVE.match(result):  # "./C:" loses its prefix and would become drive-relative
        raise ValueError("repository path must not start with a drive letter")
    if len(result) > MAX_PATH_LENGTH:
        raise ValueError("repository path is longer than 1024 characters")
    return result


def shown_path(value: str) -> str:
    """``value`` as a repository path that can be stored and shown, whatever the file is called.

    A name with a line break, with bytes that are no UTF-8 or of more than 1024 characters is a
    legal file name and no ``RepoPath``. Such characters become ``?`` and the start of a name that
    is too long is left out, so the result names the file for a reader and does not open it.
    """
    try:
        value.encode("utf-8")
        return normalise_repo_path(value)
    except ValueError:  # also a UnicodeEncodeError, of a name that is no UTF-8
        shown = "".join("?" if unicodedata.category(c) in {"Cc", "Cs"} else c for c in value)
        return normalise_repo_path("?" + shown.replace("..", "?")[1 - MAX_PATH_LENGTH :])


RepoPath = Annotated[str, AfterValidator(normalise_repo_path)]


def path_uri(path: str) -> str:
    """``path`` as the relative URI that SARIF asks for.

    A space, ``#``, ``%``, ``?``, ``:`` or a letter outside ASCII is percent-encoded. Unencoded,
    ``c#/app.cs`` would name the file ``c``, and code scanning would show the finding nowhere.
    """
    return quote(path, safe="/!$&'()*+,;=@~", errors="surrogateescape")
