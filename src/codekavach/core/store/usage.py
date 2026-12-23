"""What the model review of one scan used, kept with the scan (E22-03).

Owning epic: E22. It lives here because ``codekavach.llm`` reads no files (invariant I2). The file
holds counts, a provider id and reason codes, never a payload or a response.
"""

import json
from pathlib import Path
from typing import Any, Final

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
