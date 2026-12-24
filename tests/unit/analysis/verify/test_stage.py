"""The ``verify`` stage: what it may read, what it publishes and what an error does (#247)."""

import hashlib
import re
from pathlib import Path

import pytest

from codekavach.analysis.verify import stage as verify_stage
from codekavach.analysis.verify.stage import VERIFY_FAILED, VerifyStage
from codekavach.core.models.check import VerdictCheck
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.stage import FailurePolicy, StageCategory, describe_stage
from tests.support.evidence_scan import Analysed
from tests.support.pipeline import make_run_context


def _tree(root: Path) -> dict[str, str]:
    return {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def test_the_stage_degrades_and_its_result_is_never_reused() -> None:
    info = describe_stage(VerifyStage())
    assert info.category is StageCategory.VERIFY
    assert info.failure_policy is FailurePolicy.DEGRADE and not info.cacheable
    assert info.provides == {keys.VERDICT_CHECKS}
    assert keys.VERDICTS_RAW not in info.requires | info.optional_requires


def test_without_answers_it_publishes_an_empty_list() -> None:
    ctx = make_run_context()
    ctx.artefacts.put(keys.CANDIDATES, [])
    VerifyStage().run(ctx.for_stage("verify"))
    assert ctx.artefacts.get_list(keys.VERDICT_CHECKS, VerdictCheck) == []


def test_an_error_sets_the_dismissal_aside_and_is_recorded(
    project: Analysed, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_: object) -> None:
        raise RuntimeError("synthetic failure with a name in it")

    monkeypatch.setattr(verify_stage, "check_rationale", broken)
    monkeypatch.setattr("codekavach.analysis.verify.example.ExampleChecker.check", broken)
    candidate = project.candidate("+ shown +")
    failed = len(project.ctx.item_failures)
    check = project.check(candidate, example=("a = b", "python"))
    assert check.dismissal_set_aside and check.problem == "check_failed"
    assert (check.example, check.example_reason) == ("not_checked", "check_failed")
    added = [f for f in project.ctx.item_failures.snapshot() if f.stage == "verify"]
    assert len(project.ctx.item_failures) == failed + 2
    assert {(f.item_id, f.error_code) for f in added} == {(str(candidate.id), VERIFY_FAILED)}
    confirmed = project.check(candidate, vulnerable=True)
    assert not confirmed.dismissal_set_aside and confirmed.rationale == "not_checked"


def test_the_project_is_not_touched_and_the_example_is_kept_nowhere(project: Analysed) -> None:
    before = _tree(project.root)
    marker = "unmistakable_example_name"
    check = project.check(
        project.candidate("+ shown +"),
        vulnerable=True,
        example=(f"{marker} = 1\ncursor.execute('SELECT 1', ({marker},))", "python"),
    )
    assert check.example == "no_longer_fires"
    assert _tree(project.root) == before
    stored = project.ctx.artefacts.get_list(keys.VERDICT_CHECKS, VerdictCheck)
    assert marker not in "".join(item.model_dump_json() for item in stored)


def test_the_package_opens_no_file_for_writing_and_runs_nothing() -> None:
    package = Path(verify_stage.__file__).parent
    code = "\n".join(path.read_text(encoding="utf-8") for path in package.glob("*.py"))
    forbidden = r"\b(write_text|write_bytes|open|exec|eval|subprocess|importlib|socket|httpx)\("
    assert not re.search(forbidden, code)
    assert "ledger import" not in code and "codekavach.llm" not in code
