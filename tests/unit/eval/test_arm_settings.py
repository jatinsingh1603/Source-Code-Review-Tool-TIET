"""An evaluation arm asks the provider it measures and no other."""

from pathlib import Path

from codekavach.eval.controls import RunControls
from codekavach.eval.scanrun import arm_settings


def test_no_other_model_judges_beside_the_measured_one(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    chosen = {
        "providers": {"second": {"kind": "ollama", "model": "m"}},
        "consensus_models": ["second"],
    }
    controls = RunControls(overrides={"llm": chosen}, env={})
    settings = arm_settings(tmp_path, controls, level=None).settings
    assert settings.llm.panel() == ()
    assert settings.llm.default_provider == "mock"
