"""A scan whose analysis broke, or that looked at nothing, never reads like a clean one.

Every scan runs through the real stages. The project under test holds a command injection, so an
empty result is wrong whenever the report does not say why.
"""

from pathlib import Path
from typing import Any

import pytest

from codekavach.analysis.rules.stage import AnalyseRulesStage
from codekavach.config import load_settings
from codekavach.config.errors import ProjectTrustError
from codekavach.core.models import Finding
from codekavach.core.models.enums import Language
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.runner import ScanOutcome, run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.report.model.build import build_report_document
from tests.support.cli import CliResult
from tests.support.ingest import SALT_HEX, stages_registry

APP = (
    "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n\n"
    "@app.route('/run')\ndef run():\n"
    "    os.system('ping ' + request.args.get('q'))\n    return ''\n"
)
STAGES = (
    "ingest",
    "parse",
    "analyse-secrets",
    "analyse-rules",
    "analyse-taint",
    "aggregate",
    "rate",
)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text(APP, encoding="utf-8")
    return root


def _scan(
    root: Path, engines: dict[str, Any] | None = None, *, extra: dict[str, Any] | None = None
) -> tuple[list[Finding], list[str]]:
    loaded = load_settings(
        target=root,
        env={"CODEKAVACH_HOME": str(root.parent / "home")},
        cli_overrides={**({"engines": engines} if engines else {}), **(extra or {})},
    )
    outcome: ScanOutcome = run_scan(
        loaded,
        str(root),
        salt=ScanSalt.from_hex(SALT_HEX),
        registry=stages_registry(*STAGES),
        persist=False,
    )
    store = OnDiskArtefactStore.open_existing(StateLayout(outcome.state_dir), outcome.scan.id)
    findings = store.get_list(keys.FINDINGS, Finding)
    document = build_report_document(outcome.scan, tuple(findings), loaded.settings)
    return findings, [item.statement for item in document.limitations]


def _broken_pack(directory: Path) -> Path:
    directory.mkdir()
    (directory / "pack.yaml").write_text("id: default\n", encoding="utf-8")
    return directory


def test_an_untrusted_project_may_not_name_rules_of_its_own(project: Path) -> None:
    # A broken pack would stop the rules, and a loaded one can declare sanitisers.
    _broken_pack(project / "house")
    config = project / "codekavach.toml"
    config.write_text('[engines]\nrule_paths = ["house"]\n', encoding="utf-8")
    with pytest.raises(ProjectTrustError, match=r"engines\.rule_paths"):
        _scan(project)


def test_the_report_names_the_analyses_that_failed(project: Path, tmp_path: Path) -> None:
    pack = _broken_pack(tmp_path / "house")
    findings, statements = _scan(project, {"rule_paths": [str(pack)]})
    assert findings == []
    (note,) = [item for item in statements if "Parts of this scan failed" in item]
    assert "the pattern rules" in note
    assert "the data-flow (taint) analysis" in note


def test_the_command_line_refuses_a_broken_rule_pack(
    cli: Any, project: Path, tmp_path: Path
) -> None:
    pack = _broken_pack(tmp_path / "house")
    flags = ["--provider", "mock", "--set", f"engines.rule_paths=['{pack}']"]
    result: CliResult = cli(["scan", str(project), *flags])
    assert result.exit_code == 2
    assert "rule_pack_invalid" in result.stderr


def test_code_that_neither_rules_nor_data_flow_covers_is_named(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = AnalyseRulesStage.run

    def without_python(self: AnalyseRulesStage, ctx: RunContext) -> None:
        original(self, ctx)
        ctx.artefacts.put(keys.RULES_COVERAGE, [Language.JAVA.value])

    monkeypatch.setattr(AnalyseRulesStage, "run", without_python)
    _, statements = _scan(project, {"native": {"taint": False}})
    assert any("means nothing: Python (1)" in item for item in statements)


def test_a_second_scan_still_says_what_the_first_could_not_finish(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = AnalyseRulesStage.run

    def one_rule_fails(self: AnalyseRulesStage, ctx: RunContext) -> None:
        original(self, ctx)
        ctx.fail_item("python.injection.example", "rule_timeout")

    monkeypatch.setattr(AnalyseRulesStage, "run", one_rule_fails)
    first, second = _scan(project)[1], _scan(project)[1]
    assert first == second
    assert any("Some of the code was not analysed" in item for item in second)


def test_a_changed_limit_is_not_answered_from_the_cache(project: Path) -> None:
    assert _scan(project)[0]
    loaded = {"taint": {"max_function_nodes": 100}}
    long = "    x = " + " + ".join(["'a'"] * 200) + "\n"
    app = project / "app.py"
    app.write_text(app.read_text(encoding="utf-8") + "\ndef big():\n" + long, encoding="utf-8")
    assert not any("did not look into" in item for item in _scan(project)[1])
    assert any("did not look into 1 function" in item for item in _scan(project, extra=loaded)[1])
