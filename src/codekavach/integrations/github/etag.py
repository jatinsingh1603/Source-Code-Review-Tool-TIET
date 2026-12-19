"""The entity-tag cache of repeated GitHub reads (E34-01).

Owning epic: E34.

A conditional GET (``If-None-Match``) that GitHub answers with 304 costs no rate-limit quota and
carries no body, so the client keeps the last body and its entity tag per URL. The cache lives
only below ``<state_dir>/github/etag/``, one JSON file per request named by the SHA-256 of the
URL and its query, and every file is written with mode 0o600. It holds GitHub's own answers
(metadata of issues and runs), never a token.
"""

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Final

SUBDIR: Final = Path("github") / "etag"


class EtagCache:
    """Last body and entity tag per request key, on disk below ``state_dir``."""

    def __init__(self, state_dir: Path) -> None:
        self._dir = state_dir / SUBDIR

    @staticmethod
    def key(url: str, params: Any) -> str:
        """The cache key of a GET of ``url`` with ``params``."""
        text = json.dumps([url, params], sort_keys=True, default=str)
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def get(self, key: str) -> tuple[str, Any] | None:
        """``(etag, body)`` stored for ``key``, or ``None``."""
        path = self._dir / f"{key}.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict) or not isinstance(data.get("etag"), str):
            return None
        return data["etag"], data.get("body")

    def put(self, key: str, etag: str, body: Any) -> None:
        """Store ``body`` and ``etag`` for ``key`` in a file of mode 0o600."""
        self._dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = self._dir / f"{key}.json"
        tmp = path.with_suffix(".tmp")
        descriptor = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump({"etag": etag, "body": body}, handle)
        tmp.chmod(0o600)
        tmp.replace(path)
