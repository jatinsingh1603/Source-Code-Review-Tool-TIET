"""The stage's findings and its exploitability statements (E19-02)."""

import json
from pathlib import Path

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from codekavach.analysis.sca.advisories import Mirror, match
from codekavach.analysis.sca.enrich import Enricher
from codekavach.analysis.sca.manifests import build_graph
from codekavach.analysis.sca.reach import ReachIndex
from codekavach.analysis.sca.sbom import to_cyclonedx
from codekavach.analysis.sca.stage import _with_exploitability, build_candidates
from codekavach.core.models import Candidate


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
