"""A key that spans lines, above the sink, through a whole scan at every level that sends code.

The decision of #316: the placeholder keeps the line breaks of the value it replaces, so the line
map stays right, the candidate is reviewed, and a cited line restores to its line in the file.
"""

from pathlib import Path
from typing import Any

import pytest

from codekavach.core.models.enums import EgressOutcome
from codekavach.core.pipeline.context import RunContext
from tests.support.context_scan import (
    ScriptedProvider,
    line_with,
    scan_with,
    verdict,
    write_project,
)
from tests.unit.privacy.detect.secrets.test_fragments import lines_of

pytestmark = pytest.mark.privacy
LABEL = "RSA PRIVATE " + "KEY"  # split so the private-key hook does not match this file
KEY_LINES = lines_of(12)
BEGIN, END = f"-----BEGIN {LABEL}-----", f"-----END {LABEL}-----"
SHAPES = {
    "whole": [BEGIN, *KEY_LINES, END],
    "tail": [*KEY_LINES, END],
    "middle": KEY_LINES[2:8],
}


def source(shape: str) -> str:
    key = "\n".join(SHAPES[shape])
    return f'''\
def get_balance(cursor, account_id):
    signing = """{key}
"""
    query = "SELECT balance FROM accounts WHERE id = " + account_id + sign(signing)
    cursor.execute(query)
    return cursor.fetchone()
'''  # noqa: S608 - the code under review


def confirms(prompt: str) -> dict[str, Any]:
    return verdict(True, confidence="high", cited=[line_with(prompt, ".execute(")])


@pytest.mark.parametrize("newline", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("level", ["L1", "L2", "L3"])
@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_no_key_line_leaves_and_the_sink_keeps_its_line(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, shape: str, level: str, newline: str
) -> None:
    failed: list[tuple[str, str]] = []
    fail_item = RunContext.fail_item

    def watched(self: RunContext, item: str, code: str, *args: Any, **kwargs: Any) -> None:
        failed.append((item, code))
        fail_item(self, item, code, *args, **kwargs)

    monkeypatch.setattr(RunContext, "fail_item", watched)
    text = source(shape)
    root = write_project(tmp_path, {"app.py": ""})
    (root / "app.py").write_bytes(text.replace("\n", newline).encode())
    provider = ScriptedProvider(script=[confirms])
    done = scan_with(
        monkeypatch,
        root,
        provider,
        {
            "llm": {"tasks": ["triage"]},
            "privacy": {"level": level, "slice": {"default_strategy": "enclosing_function"}},
        },
    )

    assert failed == []
    (prompt,) = provider.prompts
    (payload,) = done.texts()
    assert payload in prompt and "<SECRET:" in payload
    entries = done.ledger()
    assert [entry.outcome for entry in entries].count(EgressOutcome.SENT) == 1
    recorded = "".join(entry.model_dump_json() for entry in entries)
    for line in SHAPES[shape]:
        assert line not in prompt and line not in payload  # what was sent, what was stored
        assert line not in recorded

    sink = next(n for n, row in enumerate(text.splitlines(), 1) if ".execute(" in row)
    restored = done.verdict()
    assert restored.is_vulnerable is True
    assert [(c.path, c.start_line) for c in restored.cited_locations] == [("app.py", sink)]
