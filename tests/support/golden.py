"""Byte-exact comparison against golden files."""

import difflib
import os
import re
from collections.abc import Callable, Sequence
from pathlib import Path

import pytest

UPDATE_VARIABLE = "CODEKAVACH_UPDATE_GOLDEN"


def assert_matches_golden(actual: str | bytes, path: Path) -> None:
    """Assert that ``actual`` equals the golden file at ``path``, byte for byte.

    A str is encoded as UTF-8 without newline translation. With CODEKAVACH_UPDATE_GOLDEN=1
    the file is (re)written and the assertion passes, unless CI is also set, in which case
    the update is refused so that a pipeline can never rewrite its own expectations.
    """
    data = actual.encode("utf-8") if isinstance(actual, str) else actual
    if os.environ.get(UPDATE_VARIABLE) == "1":
        if os.environ.get("CI"):
            raise RuntimeError(f"{UPDATE_VARIABLE}=1 is refused when CI is set")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        print(f"golden file updated: {path}")  # noqa: T201 - report the rewrite to the developer
        return
    if not path.exists():
        pytest.fail(f"golden file {path} does not exist; run with {UPDATE_VARIABLE}=1 to create it")
    expected = path.read_bytes()
    if data == expected:
        return
    if isinstance(actual, str):
        diff = difflib.unified_diff(
            expected.decode("utf-8", errors="replace").splitlines(keepends=True),
            actual.splitlines(keepends=True),
            fromfile=str(path),
            tofile="actual",
        )
        pytest.fail("output differs from golden file:\n" + "".join(diff))
    offset = next(
        (i for i, (a, b) in enumerate(zip(data, expected, strict=False)) if a != b),
        min(len(data), len(expected)),
    )
    pytest.fail(
        f"binary output differs from golden file {path} at byte offset {offset} "
        f"(actual {len(data)} bytes, expected {len(expected)} bytes)"
    )


Normaliser = Callable[[str], str]

ISO_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
"""An ISO 8601 date and time, as the report formats print a generation time."""

ULID_ID = re.compile(r"\b(find|scan|rep|run)_[0-9A-HJKMNP-TV-Z]{26}\b")
"""A prefixed ULID such as ``find_01J...``; the prefix is kept."""

SHA256_HEX = re.compile(r"\b[0-9a-f]{64}\b")
"""A SHA-256 digest in lower-case hex."""


def mask_timestamps(text: str) -> str:
    """``2026-10-05T04:30:00Z`` -> ``<timestamp>``."""
    return ISO_TIMESTAMP.sub("<timestamp>", text)


def mask_ids(text: str) -> str:
    """``find_01J...`` -> ``find_<id>``, keeping the kind of id."""
    return ULID_ID.sub(lambda match: f"{match.group(1)}_<id>", text)


def mask_digests(text: str) -> str:
    """A 64-character hex digest -> ``<sha256>``."""
    return SHA256_HEX.sub("<sha256>", text)


DEFAULT_REPORT_NORMALISERS: tuple[Normaliser, ...] = (mask_timestamps, mask_ids, mask_digests)
"""What changes from run to run in a rendered report: times, generated ids and file digests."""


def assert_report_matches_golden(
    rendered: str | bytes | Path,
    golden_path: Path,
    *,
    normalisers: Sequence[Normaliser] = DEFAULT_REPORT_NORMALISERS,
) -> None:
    """Assert that a rendered report equals its golden file once volatile parts are masked.

    ``rendered`` is the text, its UTF-8 bytes, or the path of the rendered file. Each normaliser
    runs in order on the text before the byte-exact comparison of ``assert_matches_golden``, so
    the golden file holds the masked text and updates the same way (CODEKAVACH_UPDATE_GOLDEN=1).
    Pass ``normalisers=()`` for a format that is already reproducible.
    """
    if isinstance(rendered, Path):
        rendered = rendered.read_bytes()
    text = rendered.decode("utf-8") if isinstance(rendered, bytes) else rendered
    for normalise in normalisers:
        text = normalise(text)
    assert_matches_golden(text, golden_path)
