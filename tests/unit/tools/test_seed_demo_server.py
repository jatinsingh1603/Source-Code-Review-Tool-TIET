"""tools/seed_demo_server.py seeds users of every role, a token and a finished scan."""

import importlib.util
import json
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

TOOL = Path(__file__).resolve().parents[3] / "tools" / "seed_demo_server.py"


def test_seed_only_prints_working_credentials(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spec = importlib.util.spec_from_file_location("seed_demo_server", TOOL)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.main(["--data-dir", str(tmp_path), "--seed-only", "--port", "9999"]) == 0
    info = json.loads(capsys.readouterr().out)
    assert set(info["users"]) == {"admin", "auditor", "developer", "viewer"}
    assert info["api_token"].startswith("ck_pat_")
    assert info["scan_status"] == "completed"
    assert info["base_url"] == "http://127.0.0.1:9999"
