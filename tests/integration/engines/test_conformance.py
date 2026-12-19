"""The adapter conformance kit over every recorded case (E14-02).

Runs without any engine installed: each case is the engine's output recorded once and replayed.
``--engines-live`` re-records the cases whose engine is installed and is refused in CI.
"""

import json
import shutil
from pathlib import Path

import pytest

from codekavach.analysis.engines.adapters.bandit import BanditAdapter
from codekavach.analysis.engines.adapters.brakeman import BrakemanAdapter
from codekavach.analysis.engines.adapters.clang_sa import ClangSaAdapter
from codekavach.analysis.engines.adapters.clang_tidy import ClangTidyAdapter
from codekavach.analysis.engines.adapters.codeql_sarif import CodeqlSarifAdapter
from codekavach.analysis.engines.adapters.cppcheck import CppcheckAdapter
from codekavach.analysis.engines.adapters.detekt import DetektAdapter
from codekavach.analysis.engines.adapters.devskim import DevskimAdapter
from codekavach.analysis.engines.adapters.dotnet_analysers import DotnetAnalysersAdapter
from codekavach.analysis.engines.adapters.eslint_security import EslintSecurityAdapter
from codekavach.analysis.engines.adapters.external_sarif import ExternalSarifAdapter
from codekavach.analysis.engines.adapters.flawfinder import FlawfinderAdapter
from codekavach.analysis.engines.adapters.gosec import GosecAdapter
from codekavach.analysis.engines.adapters.joern import JoernAdapter
from codekavach.analysis.engines.adapters.mobsfscan import MobsfscanAdapter
from codekavach.analysis.engines.adapters.njsscan import NjsscanAdapter
from codekavach.analysis.engines.adapters.opengrep import OpengrepAdapter
from codekavach.analysis.engines.adapters.pmd import PmdAdapter
from codekavach.analysis.engines.adapters.progpilot import ProgpilotAdapter
from codekavach.analysis.engines.adapters.psalm import PsalmAdapter
from codekavach.analysis.engines.adapters.rubocop_security import RubocopSecurityAdapter
from codekavach.analysis.engines.adapters.security_code_scan import SecurityCodeScanAdapter
from codekavach.analysis.engines.adapters.semgrep_ce import SemgrepCeAdapter
from codekavach.analysis.engines.adapters.spotbugs import SpotbugsAdapter
from codekavach.analysis.engines.base import EngineAdapter
from codekavach.analysis.engines.registry import get_adapter
from codekavach.core.models import Language
from tests.support.engines import (
    FakeAdapter,
    RecordedCase,
    discover_cases,
    record_case,
    run_adapter_contract,
)

CASES = discover_cases()
FAKE = next(case for case in CASES if case.engine_id == "fake")


def adapter_for(case: RecordedCase) -> EngineAdapter:
    known: dict[str, type[EngineAdapter]] = {
        "fake": FakeAdapter,
        "opengrep": OpengrepAdapter,
        "bandit": BanditAdapter,
        "eslint-security": EslintSecurityAdapter,
        "brakeman": BrakemanAdapter,
        "cppcheck": CppcheckAdapter,
        "detekt": DetektAdapter,
        "devskim": DevskimAdapter,
        "dotnet-analysers": DotnetAnalysersAdapter,
        "flawfinder": FlawfinderAdapter,
        "gosec": GosecAdapter,
        "mobsfscan": MobsfscanAdapter,
        "njsscan": NjsscanAdapter,
        "pmd": PmdAdapter,
        "psalm-taint": PsalmAdapter,
        "rubocop-security": RubocopSecurityAdapter,
        "security-code-scan": SecurityCodeScanAdapter,
        "semgrep-ce": SemgrepCeAdapter,
        "spotbugs-fsb": SpotbugsAdapter,
        "clang-tidy": ClangTidyAdapter,
        "clang-sa": ClangSaAdapter,
        "progpilot": ProgpilotAdapter,
        "joern": JoernAdapter,
        "external-sarif": ExternalSarifAdapter,
        "codeql": CodeqlSarifAdapter,
    }
    if case.engine_id in known:
        return known[case.engine_id]()
    return get_adapter(case.engine_id)


@pytest.fixture
def live(request: pytest.FixtureRequest) -> bool:
    return bool(request.config.getoption("--engines-live"))


def test_there_is_at_least_one_recorded_case() -> None:
    assert {case.label for case in CASES} >= {
        "fake/basic",
        "bandit/basic",
        "opengrep/basic",
        "eslint-security/basic",
    }


@pytest.mark.parametrize("case", CASES, ids=[case.label for case in CASES])
def test_the_adapter_passes_its_recorded_case(
    case: RecordedCase, live: bool, tmp_path: Path
) -> None:
    adapter = adapter_for(case)
    if live:
        record_case(adapter, case.directory)
    found = run_adapter_contract(adapter, case.directory, case.settings(tmp_path))
    assert found, f"{case.label}: the recorded output produced no candidates"


def copy_of(case: RecordedCase, tmp_path: Path) -> Path:
    target = tmp_path / case.engine_id / case.name
    shutil.copytree(case.directory, target)
    return target


def test_a_golden_file_altered_by_one_character_fails_the_kit(tmp_path: Path) -> None:
    case = FAKE
    target = copy_of(case, tmp_path)
    golden = target / "expected_candidates.json"
    text = golden.read_text(encoding="utf-8")
    assert "fake.rule" in text
    golden.write_text(text.replace("fake.rule", "fake.rulf", 1), encoding="utf-8")
    with pytest.raises(pytest.fail.Exception, match="differs from golden"):
        run_adapter_contract(adapter_for(case), target)


def test_a_planted_secret_in_a_candidate_fails_the_kit(tmp_path: Path) -> None:
    case = FAKE
    target = copy_of(case, tmp_path)
    spec = json.loads((target / "spec.json").read_text(encoding="utf-8"))
    spec["planted_secrets"] = ["fake.rule"]  # a value the adapter's candidates do contain
    (target / "spec.json").write_text(json.dumps(spec), encoding="utf-8")
    with pytest.raises(AssertionError, match="planted secret"):
        run_adapter_contract(adapter_for(case), target)


def test_a_path_missing_from_the_tree_fails_the_kit(tmp_path: Path) -> None:
    case = FAKE
    target = copy_of(case, tmp_path)
    (target / "tree" / "src" / "bank" / "accounts.py").unlink()
    with pytest.raises(AssertionError, match="not in the tree"):
        run_adapter_contract(adapter_for(case), target)


def test_a_shell_metacharacter_in_the_argument_vector_fails_the_kit() -> None:
    case = FAKE
    adapter = FakeAdapter(arguments=("ok", "out.json; rm -rf /"))
    with pytest.raises(AssertionError, match="shell metacharacter"):
        run_adapter_contract(adapter, case.directory)


def test_a_language_the_adapter_does_not_declare_fails_the_kit() -> None:
    adapter = FakeAdapter(languages=frozenset({Language.GO}))
    with pytest.raises(AssertionError, match="languages not declared"):
        run_adapter_contract(adapter, FAKE.directory)


def test_live_recording_is_refused_in_ci(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CI", "true")
    case = FAKE
    with pytest.raises(pytest.UsageError, match="CI"):
        record_case(adapter_for(case), case.directory)
