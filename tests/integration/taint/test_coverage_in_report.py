"""The report of a real scan says which calls and functions data-flow analysis left out (E17-03)."""

from pathlib import Path
from typing import Any

import pytest

from codekavach.core.models import Finding
from codekavach.core.pipeline import keys
from codekavach.llm.providers.mock import MockProvider
from codekavach.report.model.build import build_report_document
from tests.support.context_scan import scan_with

APP = (
    "import os\n"
    "import vendor\n"
    "from flask import Flask, request\n"
    "app = Flask(__name__)\n\n"
    "def tidy(value):\n"
    "    return vendor.polish(value)\n\n"
    "@app.route('/run')\n"
    "def run():\n"
    "    os.system(vendor.render(request.args.get('q')))\n"
    "    return ''\n"
)


def _statements(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, taint: dict[str, Any]
) -> tuple[list[str], int]:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(APP, encoding="utf-8")
    stages = ("ingest", "parse", "analyse-taint", "aggregate", "rate")
    scan = scan_with(monkeypatch, root, MockProvider(), {"taint": taint}, stages=stages)
    record = scan.outcome.scan
    assert record.summary is not None
    findings = scan.store.get_list(keys.FINDINGS, Finding)
    document = build_report_document(record, tuple(findings), scan.settings)
    return [item.statement for item in document.limitations], len(findings)


def test_a_blocked_flow_is_not_silently_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    statements, findings = _statements(monkeypatch, tmp_path, {"unknown_callee": "block"})
    assert findings == 0
    assert any("unknown_callee = block" in s and " 2 call(s)" in s for s in statements)


def test_the_default_follows_the_flow_and_states_no_policy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    statements, findings = _statements(monkeypatch, tmp_path, {})
    assert findings == 1
    assert not any("unknown_callee" in s or "function(s)" in s for s in statements)


def test_reaching_the_cap_is_stated(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    statements, findings = _statements(monkeypatch, tmp_path, {"max_summarised_functions": 1})
    assert findings == 1
    assert any("left out 2 function(s)" in s for s in statements)
