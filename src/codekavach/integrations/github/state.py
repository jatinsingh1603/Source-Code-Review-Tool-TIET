"""Resumable sync state, one file per scan and repository.

Owning epic: E34.

``<state_dir>/github/sync/<scan_id>__<owner>__<name>.json`` records which markers were created,
updated, reopened, closed or skipped (and why), the last processed marker and the per-run
counters, so that an interrupted run continues instead of starting again. The file is written
atomically with mode 0o600 through the state-directory helpers, inside the state directory and
never below ``cache/`` or ``scans/``. It holds markers, issue numbers and reason codes only: no
title, body or code.
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from codekavach.core.store.layout import StateLayout, atomic_write_bytes, secure_mkdir

_SAFE: Final = re.compile(r"[^A-Za-z0-9_.-]")
VERSION: Final = 1
_TABLES: Final = {"create": "created", "update": "updated", "reopen": "reopened", "close": "closed"}


def state_path(state_dir: Path, scan_id: str, repo: str) -> Path:
    """Where the state of ``scan_id`` against ``owner/name`` lives."""
    owner, _, name = repo.partition("/")
    stem = "__".join(_SAFE.sub("_", part) or "_" for part in (scan_id, owner, name))
    layout = StateLayout(Path(state_dir))
    return layout.contain(Path(state_dir) / "github" / "sync" / f"{stem}.json")


@dataclass
class SyncState:
    """What earlier runs of this scan against this repository did."""

    scan_id: str
    repo: str
    created: dict[str, int] = field(default_factory=dict)
    updated: dict[str, int] = field(default_factory=dict)
    reopened: dict[str, int] = field(default_factory=dict)
    closed: dict[str, int] = field(default_factory=dict)
    skipped: dict[str, str] = field(default_factory=dict)
    last_processed: str | None = None
    runs: int = 0
    path: Path | None = None

    @property
    def resume_token(self) -> str:
        """What a later invocation passes back (the scan and repository, which name the file)."""
        return f"{self.scan_id}@{self.repo}"

    def record(self, outcome: str, key: str, number: int | None = None, reason: str = "") -> None:
        """Note one processed marker and save, so an interruption loses at most this item."""
        if outcome == "skip":
            self.skipped[key] = reason
        else:
            table: dict[str, int] = getattr(self, _TABLES[outcome])
            table[key] = int(number or 0)
            self.skipped.pop(key, None)
        self.last_processed = key
        self.save()

    def counters(self) -> dict[str, int]:
        """How many markers each outcome holds across runs."""
        return {
            "created": len(self.created),
            "updated": len(self.updated),
            "reopened": len(self.reopened),
            "closed": len(self.closed),
            "skipped": len(self.skipped),
        }

    def as_json(self) -> dict[str, Any]:
        """The stored form."""
        return {
            "version": VERSION,
            "scan_id": self.scan_id,
            "repo": self.repo,
            "created": self.created,
            "updated": self.updated,
            "reopened": self.reopened,
            "closed": self.closed,
            "skipped": self.skipped,
            "last_processed": self.last_processed,
            "runs": self.runs,
        }

    def save(self) -> None:
        """Write the file (atomic, 0o600); a state without a path is kept in memory only."""
        if self.path is None:
            return
        secure_mkdir(self.path.parent)
        data = json.dumps(self.as_json(), indent=1, sort_keys=True).encode("utf-8")
        atomic_write_bytes(self.path, data)

    def forget(self, key: str) -> None:
        """Drop a marker that failed re-verification, so it is processed again."""
        for table in (self.created, self.updated, self.reopened, self.closed):
            table.pop(key, None)


def load_state(state_dir: Path | None, scan_id: str, repo: str) -> SyncState:
    """The stored state, or a fresh one; an unreadable or foreign file starts fresh."""
    if state_dir is None:
        return SyncState(scan_id=scan_id, repo=repo)
    path = state_path(state_dir, scan_id, repo)
    state = SyncState(scan_id=scan_id, repo=repo, path=path)
    if not path.is_file():
        return state
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return state
    if not isinstance(data, dict) or data.get("scan_id") != scan_id or data.get("repo") != repo:
        return state
    for name in ("created", "updated", "reopened", "closed"):
        table = data.get(name)
        if isinstance(table, dict):
            getattr(state, name).update({str(k): int(v) for k, v in table.items()})
    if isinstance(data.get("skipped"), dict):
        state.skipped.update({str(k): str(v) for k, v in data["skipped"].items()})
    last = data.get("last_processed")
    state.last_processed = str(last) if last else None
    state.runs = int(data.get("runs") or 0)
    return state
