"""Baseline files: the findings a team has accepted as known (#240).

``.codekavach/baseline.json`` lists fingerprints with the rule and path they were recorded for.
A candidate whose fingerprint is in the baseline is *known*: it is not sent to review again and is
reported as ``unchanged`` in the delta. The file holds no code and no secret values.

A fingerprint and its path start at the project root, and such an entry says so (``path_from``). An
entry without that mark was written by an older version, whose fingerprint started at the scanned
directory; it still matches, but only for the file it was written for (:func:`known_as`).
"""

import json
import posixpath
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from codekavach.core.models import Candidate
from codekavach.core.models.fingerprint import shorter_path_fingerprints

BASELINE_VERSION: Final = 1
FROM_PROJECT: Final = "project"
DEFAULT_RELATIVE: Final = Path(".codekavach") / "baseline.json"


def parse_baseline(text: str) -> dict[str, dict[str, str]]:
    """Fingerprint to entry, from the text of a baseline file.

    Raises:
        ValueError: the text is no baseline.
    """
    try:
        entries = json.loads(text)["entries"]
        return {
            str(e["fingerprint"]): {k: str(v) for k, v in e.items()}
            for e in entries
            if isinstance(e, dict) and "fingerprint" in e
        }
    except (ValueError, KeyError, TypeError, RecursionError):
        raise ValueError("not a baseline file") from None


def load_baseline(path: Path) -> dict[str, dict[str, str]]:
    """Fingerprint to entry; an empty mapping when the file is absent or unreadable."""
    try:
        return parse_baseline(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _entry(fingerprint: str, rule_id: str, path: str, line: str, *, rooted: bool) -> dict[str, str]:
    entry = {"fingerprint": fingerprint, "rule_id": rule_id, "path": path, "line": line}
    return {**entry, "path_from": FROM_PROJECT} if rooted else entry


def finding_entry(finding: Mapping[str, Any], rule_id: str) -> dict[str, str]:
    """The entry of a stored finding whose locations start at the project root."""
    place = finding["locations"][0]
    rooted = finding.get("fingerprint_path")
    return _entry(
        str(finding["fingerprint"]),
        rule_id,
        str(rooted or place["path"]),
        str(place["start_line"]),
        rooted=bool(rooted),
    )


def known_as(
    candidate: Candidate, entries: Mapping[str, Mapping[str, str]], directory: str = ""
) -> str | None:
    """The fingerprint of the entry that covers ``candidate``, or ``None`` when it is new.

    ``directory`` is the scanned directory below the project root. An entry of an older version
    names its file from the project root (``baseline create``) or from the directory that was
    scanned (``CODEKAVACH_BASELINE_UPDATE``); a scan of the same directory finds it either way.
    """
    scanned = candidate.primary_location.path
    basis = candidate.fingerprint_basis
    path = basis.path if basis is not None else posixpath.join(directory, scanned)
    entry = entries.get(candidate.fingerprint)
    names = {path} if basis is not None else {path, scanned}
    if entry is not None and entry.get("path", path) in names:
        return candidate.fingerprint
    if basis is None:
        return None
    shorter = shorter_path_fingerprints(basis, candidate.engine, candidate.rule_id)
    for short, fingerprint in shorter.items():
        entry = entries.get(fingerprint)
        if entry is None or entry.get("path_from") == FROM_PROJECT:
            continue
        named = entry.get("path", short)
        if named == path or named == short == scanned:
            return fingerprint
    return None


def write_baseline(path: Path, candidates: Iterable[Candidate]) -> int:
    """Record ``candidates`` as the baseline; returns the number of entries."""
    return write_entries(
        path,
        [
            _entry(
                c.fingerprint,
                c.rule_id,
                c.fingerprint_basis.path if c.fingerprint_basis else c.primary_location.path,
                str(c.primary_location.start_line),
                rooted=c.fingerprint_basis is not None,
            )
            for c in candidates
        ],
    )


def write_entries(path: Path, entries: Iterable[dict[str, str]]) -> int:
    """Record ready-made entries (``finding_entry``) as the baseline."""
    ordered = sorted(
        entries, key=lambda e: (e.get("path", ""), e.get("line", ""), e["fingerprint"])
    )
    document = {
        "version": BASELINE_VERSION,
        "created": datetime.now(UTC).isoformat(timespec="seconds"),
        "entries": ordered,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8", newline="\n")
    return len(ordered)
