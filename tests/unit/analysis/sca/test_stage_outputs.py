"""The stage's findings and its exploitability statements (E19-02)."""

import json
import zipfile
from pathlib import Path

import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from codekavach.analysis.sca import keys as sca_keys
from codekavach.analysis.sca.advisories import Mirror, match
from codekavach.analysis.sca.enrich import Enricher
from codekavach.analysis.sca.manifests import build_graph
from codekavach.analysis.sca.reach import ReachIndex
from codekavach.analysis.sca.sbom import to_cyclonedx
from codekavach.analysis.sca.stage import (
    AnalyseScaStage,
    _with_exploitability,
    build_candidates,
)
from codekavach.config import Settings
from codekavach.core.models import Candidate, Language
from codekavach.core.pipeline import keys
from codekavach.ingest.models import SourceFile
from tests.support.pipeline import make_run_context


def _candidates(version: str, tmp_path: Path) -> list[Candidate]:
    graph, _ = build_graph({"requirements.txt": f"demo=={version}\n"})
    mirror = Mirror()
    package = {"ecosystem": "PyPI", "name": "demo"}
    events = [{"introduced": "0"}, {"fixed": "3.0"}]
    mirror.add({"id": "OSV-1", "affected": [{"package": package, "ranges": [{"events": events}]}]})
    return build_candidates(
        match(graph.dependencies, mirror), ReachIndex(), Enricher(tmp_path), ["seed"]
    )


def test_the_identity_survives_a_bump_to_another_vulnerable_version(tmp_path: Path) -> None:
    (before,), (after,) = _candidates("1.0", tmp_path), _candidates("2.0", tmp_path)
    assert before.fingerprint == after.fingerprint


def test_exploitability_statements_are_valid_and_never_claim_a_verdict(tmp_path: Path) -> None:
    graph, _ = build_graph({"requirements.txt": "demo==1.0\n"})
    document = _with_exploitability(to_cyclonedx(graph), _candidates("1.0", tmp_path), graph)
    error = JsonStrictValidator(SchemaVersion.V1_5).validate_str(json.dumps(document))
    assert error is None, str(error)
    (statement,) = document["vulnerabilities"]
    assert statement["analysis"]["state"] == "in_triage"
    assert statement["affects"] == [{"ref": "pkg:pypi/demo@1.0"}]


@pytest.mark.parametrize(("floor", "findings"), [("info", 1), ("medium", 1), ("critical", 0)])
def test_the_stage_runs_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, floor: str, findings: int
) -> None:
    advisory = {
        "id": "OSV-DEMO-1",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "demo-lib"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
            }
        ],
    }
    (tmp_path / "mirror" / "osv").mkdir(parents=True)
    with zipfile.ZipFile(tmp_path / "mirror" / "osv" / "PyPI.zip", "w") as archive:
        archive.writestr("OSV-DEMO-1.json", json.dumps(advisory))
    monkeypatch.setenv("CODEKAVACH_SCA_MIRROR", str(tmp_path / "mirror"))
    monkeypatch.setenv("CODEKAVACH_SCA_ADAPTERS", "none")
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("demo-lib==1.0.0\n", encoding="utf-8")
    config = Settings.model_validate({"sca": {"min_severity": floor}})
    ctx = make_run_context(settings=config, project_root=project).for_stage("analyse-sca")
    manifest = SourceFile(
        path="requirements.txt",
        sha256="0" * 64,
        size_bytes=16,
        language=Language.UNKNOWN,
        line_count=1,
        encoding="utf-8",
    )
    ctx.artefacts.put(keys.FILES, [manifest])
    AnalyseScaStage().run(ctx)
    found = ctx.artefacts.get_parts(keys.CANDIDATES_RAW, Candidate).get("analyse-sca", [])
    assert len(found) == findings
    sbom = ctx.artefacts.get_json(sca_keys.SBOM)
    assert isinstance(sbom, dict)
    statements = sbom["vulnerabilities"]
    assert isinstance(statements, list) and len(statements) == findings
