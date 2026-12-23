"""An arm whose scan did not do what its name says is refused or says so (#279)."""

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codekavach.eval import scanrun
from codekavach.eval.datasets.layouts import load_dataset
from codekavach.eval.detection import evaluate_arm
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
