"""The nightly workflow runs the deep tier of E28-02: the deep profile, real code, long fuzzing."""

from pathlib import Path

from tests.support.workflows import assert_hardened, load_workflow

NIGHTLY = Path(__file__).resolve().parents[3] / ".github" / "workflows" / "nightly.yml"


def test_nightly_is_hardened_and_scheduled() -> None:
    assert_hardened(NIGHTLY)
    triggers = load_workflow(NIGHTLY)["on"]
    assert triggers["schedule"]
    assert "workflow_dispatch" in triggers
    assert "pull_request" not in triggers


def test_nightly_fetches_the_corpus_and_runs_the_deep_profile() -> None:
    jobs = load_workflow(NIGHTLY)["jobs"]
    steps = jobs["privacy-deep"]["steps"]
    runs = [step.get("run", "") for step in steps]
    assert any("tests.support.real_corpus fetch" in run for run in runs)
    deep = next(step for step in steps if step.get("run") == "make privacy-nightly")
    assert "CODEKAVACH_REAL_CORPUS" in deep["env"]
    assert any("make fuzz" in step.get("run", "") for step in jobs["fuzz-deep"]["steps"])
