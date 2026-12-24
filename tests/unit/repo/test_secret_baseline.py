"""The baseline of the secret scan leaves out digests and references, and nothing else (E01-17).

The hook reads its filters from ``.secrets.baseline``. They cover what regenerated files bring in
on every change: the digests of golden files and of prompts, names of environment variables, and
the two example keys that AWS prints in its documentation.
"""

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

BASELINE: dict[str, Any] = json.loads(
    (Path(__file__).resolve().parents[3] / ".secrets.baseline").read_text(encoding="utf-8")
)
DIGEST = hashlib.sha256(b"a line of code").hexdigest()
KEY = "AKIA" + "Q7XZ3M9K2P4R8T6W"


def left_out(kind: str, text: str) -> bool:
    path = f"detect_secrets.filters.regex.should_exclude_{kind}"
    (patterns,) = (f["pattern"] for f in BASELINE["filters_used"] if f["path"] == path)
    return any(re.search(pattern, text) for pattern in patterns)


def test_every_entry_was_looked_at_and_is_no_secret() -> None:
    entries = [entry for found in BASELINE["results"].values() for entry in found]
    assert entries
    assert [entry for entry in entries if entry.get("is_secret") is not False] == []


def test_an_entry_names_no_line() -> None:
    """The hook compares hashes. A line number would only make it fail when the line moves."""
    entries = [entry for found in BASELINE["results"].values() for entry in found]
    assert [entry for entry in entries if "line_number" in entry] == []


@pytest.mark.parametrize(
    "line",
    [
        f'      "snippet_hash": "{DIGEST}",',
        f'    "sha256": "{DIGEST}"',
        f'  "commit": "{DIGEST[:40]}",',
        f'    ("triage", "v5"): "{DIGEST}",',
    ],
)
def test_a_line_that_holds_only_a_named_digest_is_left_out(line: str) -> None:
    assert left_out("line", line)


@pytest.mark.parametrize(
    "line",
    [
        f'  "api_key": "{DIGEST}",',
        f'  "snippet_hash": "{DIGEST}", "password": "x"',
        f'  "commit": "{KEY}",',
        f'  "sha256": "{DIGEST[:32]}",',
        f'snippet_hash = "{DIGEST}"',
        f'    ("triage", "secret"): "{DIGEST}",',
    ],
)
def test_any_other_line_is_scanned(line: str) -> None:
    assert not left_out("line", line)


def test_only_references_and_documented_example_keys_are_left_out_as_values() -> None:
    assert left_out("secret", "env:LAB_KEY")
    assert left_out("secret", "file:/run/secrets/internal_llm_key")
    assert left_out("secret", "AKIAIOSFODNN7EXAMPLE")
    for value in (
        KEY,
        f"env:{DIGEST}",
        "env:LAB_KEY hunter2",
        f"{KEY}EXAMPLE",
        "xenv:LAB_KEY",
        "file:hunter2",
    ):
        assert not left_out("secret", value)
