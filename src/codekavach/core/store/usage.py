"""What the model review of one scan used, kept with the scan (E22-03).

Owning epic: E22. It lives here because ``codekavach.llm`` reads no files (invariant I2). The file
holds counts, a provider id, reason codes and notices, never a payload or a response.
"""

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Final

from codekavach.core.notices import Notice
from codekavach.core.store.layout import StateLayout, atomic_write_bytes

USAGE_FILE: Final = "llm-usage.json"


def usage_path(state_dir: Path, scan_id: str) -> Path:
    """Where the usage of ``scan_id`` is kept."""
    return StateLayout(state_dir).scan_dir(scan_id) / USAGE_FILE


def read_usage(state_dir: Path, scan_id: str) -> dict[str, Any]:
    """The usage recorded for ``scan_id``; empty when there is none that can be read."""
    try:
        document = json.loads(usage_path(state_dir, scan_id).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return document if isinstance(document, dict) else {}


def write_usage(state_dir: Path, scan_id: str, usage: dict[str, Any]) -> None:
    """Add ``usage`` to what is recorded for ``scan_id``; a key given again is replaced."""
    target = usage_path(state_dir, scan_id)
    target.parent.mkdir(parents=True, exist_ok=True)
    document = {**read_usage(state_dir, scan_id), **usage}
    atomic_write_bytes(target, json.dumps(document, sort_keys=True).encode("utf-8"))


def read_notices(state_dir: Path, scan_id: str) -> tuple[Notice, ...]:
    """The notices recorded for ``scan_id``, in the order they were added."""
    return notices_of(read_usage(state_dir, scan_id))


def notices_of(usage: dict[str, Any]) -> tuple[Notice, ...]:
    """The notices in a usage document; anything malformed is left out."""
    entries = usage.get("notices")
    return tuple(
        Notice(entry["code"], entry["message"])
        for entry in (entries if isinstance(entries, list) else ())
        if isinstance(entry, dict)
        and isinstance(entry.get("code"), str)
        and isinstance(entry.get("message"), str)
    )


def add_notices(state_dir: Path, scan_id: str, notices: Iterable[Notice]) -> None:
    """Add ``notices`` to those recorded for ``scan_id``, each code once."""
    known = {notice.code: notice for notice in read_notices(state_dir, scan_id)}
    found = {**{notice.code: notice for notice in notices}, **known}
    if len(found) > len(known):
        entries = [{"code": item.code, "message": item.message} for item in found.values()]
        write_usage(state_dir, scan_id, {"notices": entries})
