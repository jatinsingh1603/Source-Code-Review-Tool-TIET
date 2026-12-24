"""An arm whose scan did not do what its name says is refused or says so (#279)."""

import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codekavach.core.pipeline.runner import run_scan
from codekavach.eval import scanrun
from codekavach.eval.controls import RunControls
from codekavach.eval.datasets.layouts import load_dataset
from codekavach.eval.detection import evaluate_arm
from codekavach.eval.errors import EvaluationError
from codekavach.eval.scanrun import ScanArtifacts, ScanFailedError, scan_dataset
from tests.support.benchmarks import generic


def finding(line: int, *, reviewed: bool) -> Any:
    reviews = [SimpleNamespace(is_vulnerable=True)] if reviewed else []
    return SimpleNamespace(
        id=f"F{line}",
        cwe=("CWE-78",),
        locations=(SimpleNamespace(path="app.py", start_line=line, end_line=line),),
        provenance=SimpleNamespace(llm_reviews=reviews),
    )


@pytest.mark.parametrize(
    ("answers", "said"),
    [((True, True), None), ((True, False), "1 of 2 candidates"), ((False, False), "none of the 2")],
)
def test_an_arm_says_how_many_reviews_the_provider_gave(
    answers: tuple[bool, ...], said: str | None, tmp_path: Path
) -> None:
    found = [finding(5 + at, reviewed=answer) for at, answer in enumerate(answers)]
    art = ScanArtifacts("L3", "lab", "scan", found, prepared=2)
    arm = evaluate_arm(load_dataset(generic(tmp_path / "data")), art, arm="lab@L3")
    assert (arm.prepared, arm.reviewed) == (2, sum(answers))
    assert arm.note is None if said is None else said in str(arm.note)


@pytest.mark.parametrize("stage", ["privacy-prepare", "llm-review", "restore"])
def test_a_scan_without_its_review_stage_is_not_an_arm(
    stage: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The scan itself continues without the stage; its findings are those of the engines."""
    result = SimpleNamespace(
        status=SimpleNamespace(value="completed"), failed_stages=lambda: (stage,)
    )
    monkeypatch.setattr(scanrun, "run_scan", lambda *_a, **_k: SimpleNamespace(result=result))
    with pytest.raises(ScanFailedError, match=stage) as raised:
        scan_dataset(load_dataset(generic(tmp_path / "data")), level="L3")
    assert raised.value.code == "scan_failed"


# --- the answer key is not given to the privacy layer (#281) --------------------------------------


@pytest.fixture
def with_term(tmp_path: Path) -> Path:
    """A dataset whose business term only its ground truth knows."""
    root = generic(tmp_path / "data")
    (root / "app.py").write_text(
        "import os\n\n\ndef run(name):\n    # the silo tariff desk\n    os.system(name)\n"
    )
    truth = {"vulnerabilities": [{"id": "T1", "cwe": 78, "file": "app.py", "line": 6}]}
    (root / "ground-truth.json").write_text(json.dumps({**truth, "terms": ["silo tariff"]}))
    return root


def listed(monkeypatch: pytest.MonkeyPatch) -> list[tuple[list[str], dict[str, str]]]:
    """What each scan that follows is told: its effective terms, and its variables."""
    seen: list[tuple[list[str], dict[str, str]]] = []

    def run(loaded: Any, *args: Any, **kwargs: Any) -> Any:
        environment = {k: v for k, v in os.environ.items() if "DOMAIN_TERMS" in k}
        seen.append((list(loaded.settings.privacy.domain_terms), environment))
        return run_scan(loaded, *args, **kwargs)

    monkeypatch.setattr(scanrun, "run_scan", run)
    return seen


def test_a_blind_scan_is_told_no_term_and_a_term_that_leaks_is_seen(
    with_term: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = listed(monkeypatch)
    dataset = load_dataset(with_term)
    art = scan_dataset(dataset, level="L1")
    assert art.dictionary == "none" and seen == [([], {})]
    assert "DOMAIN_TERMS" not in "".join(scanrun._harness_env(dataset, tmp_path, "none"))
    assert any("silo tariff" in payload.text for payload in art.payloads)
    told = scan_dataset(dataset, level="L1", dictionary="supplied")
    assert told.dictionary == "supplied" and seen[1][0] == ["silo tariff"]
    assert not any("silo tariff" in payload.text for payload in told.payloads)


@pytest.mark.parametrize("term", ["silo tariff", "Silo_Tariff", "tariff"])
def test_a_blind_scan_is_refused_when_the_configuration_lists_a_planted_term(
    term: str, with_term: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    controls = RunControls(overrides={"privacy": {"domain_terms": [term]}}, use_user_config=False)
    with pytest.raises(EvaluationError) as raised:
        scan_dataset(load_dataset(with_term), level="L1", controls=controls)
    assert raised.value.code == "blind_arm_has_terms" and "tariff" not in str(raised.value).lower()
    # Terms that are not planted are the user's own protection and stay in effect.
    seen = listed(monkeypatch)
    controls = RunControls(
        overrides={"privacy": {"domain_terms": ["other"]}}, use_user_config=False
    )
    scan_dataset(load_dataset(with_term), level="L1", controls=controls)
    assert seen[0][0] == ["other"]
