"""``codekavach privacy score`` (E28-03): both output forms, exit codes and missing scans."""

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codekavach.core.models import PrivacyLevel
from codekavach.privacy.attest import ScoreInputs, compute_privacy_score
from tests.support.cli import CliResult, run_cli

SCAN = "scan_01ARYZ6S410000000000000000"
SCORE = compute_privacy_score(
    ScoreInputs(
        payload_levels=(PrivacyLevel.L3,),
        repo_pct=1.0,
        budget_ceiling_pct=100.0,
        residual_checked=True,
        residual_occurrences=0,
        tokens_total=4,
        tokens_shared=1,
        chain_ok=True,
        placeholders_by_subtype=(("email", 2),),
        clear_names=3,
        clear_token_share=0.2,
        naming_cooccurrence=2.0,
    )
)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    (root / ".git").mkdir(parents=True)
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    return root


def score(project: Path, *args: str) -> CliResult:
    return run_cli(["privacy", "score", str(project), *args], cwd=project)


@pytest.fixture
def stored(monkeypatch: pytest.MonkeyPatch) -> None:
    def build(_layout: Any, scan_id: str, _settings: Any) -> Any:
        data = {"scan_id": scan_id, "score": SCORE.model_dump(mode="json")}
        return SimpleNamespace(score=SCORE, to_api=lambda: data)

    monkeypatch.setattr("codekavach.core.store.artefacts.list_scan_ids", lambda _l: [SCAN])
    monkeypatch.setattr("codekavach.privacy.attestation.build_attestation", build)


@pytest.mark.usefixtures("stored")
def test_the_human_form_lists_every_component_with_its_kind(project: Path) -> None:
    result = score(project)
    assert result.exit_code == 0, result.stderr
    assert f"privacy score {SCORE.score}/100 for {SCAN}" in result.stdout
    for component in SCORE.components:
        assert component.name in result.stdout
    assert "[indicative]" in result.stdout and "[not_computed]" in result.stdout
    assert "placeholders_applied" in result.stdout and "count" in result.stdout


@pytest.mark.usefixtures("stored")
def test_the_json_form_carries_unit_kind_and_basis_per_component(project: Path) -> None:
    result = run_cli(["--json", "privacy", "score", str(project)], cwd=project)
    assert result.exit_code == 0, result.stderr
    envelope = json.loads(result.stdout)
    components = envelope["data"]["score"]["components"]
    assert {"unit", "kind", "basis", "raw", "name"} <= set(components[0])
    names = {c["name"] for c in components}
    assert {"residual_terms", "public_surface", "naming_channel_index"} <= names


def test_no_stored_scan_and_an_unknown_scan_are_usage_errors(project: Path) -> None:
    assert score(project).exit_code == 2
    assert score(project, "--scan", "scan_nope").exit_code == 2
    assert "scan_not_found" in score(project, "--scan", "scan_nope").stderr
