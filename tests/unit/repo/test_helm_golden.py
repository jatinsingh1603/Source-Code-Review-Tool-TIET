"""Golden renderings of the Helm chart (E39-02).

``helm template`` output differs between Helm versions, so the goldens are recorded with the
version the chart names (``codekavach.dev/tested-helm-version``) and refreshed on purpose with
``CODEKAVACH_UPDATE_SNAPSHOTS=1`` (``make helm-goldens``). Without helm, or before a golden is
recorded, the test skips and says which.
"""

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "deploy" / "helm" / "codekavach"
GOLDEN = ROOT / "tests" / "golden" / "helm"
UPDATE = bool(os.environ.get("CODEKAVACH_UPDATE_SNAPSHOTS"))
CASES = {
    "default": (),
    "ingress-local-model": (CHART / "ci" / "ingress-local-model-values.yaml",),
}

pytestmark = pytest.mark.unit


def _render(values: tuple[Path, ...]) -> str:
    helm = shutil.which("helm")
    if helm is None:
        pytest.skip("helm is not installed")
    args = [helm, "template", "codekavach", str(CHART), "--namespace", "codekavach"]
    for path in values:
        args += ["--values", str(path)]
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=120).stdout


def _documents(text: str) -> list[dict[str, Any]]:
    return [doc for doc in yaml.safe_load_all(text) if isinstance(doc, dict)]


@pytest.mark.parametrize("case", sorted(CASES))
def test_the_rendered_chart_matches_its_golden(case: str) -> None:
    rendered = _render(CASES[case])
    golden = GOLDEN / f"{case}.yaml"
    if UPDATE:
        golden.write_text(rendered, encoding="utf-8")
    if not golden.is_file():
        pytest.skip(f"{golden.name} is not recorded yet: run make helm-goldens")
    assert _documents(rendered) == _documents(golden.read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", sorted(CASES))
def test_every_rendering_denies_egress_by_default_and_runs_read_only(case: str) -> None:
    documents = _documents(_render(CASES[case]))
    policy = next(doc for doc in documents if doc["kind"] == "NetworkPolicy")
    assert "Egress" in policy["spec"]["policyTypes"]
    deployment = next(doc for doc in documents if doc["kind"] == "Deployment")
    container = deployment["spec"]["template"]["spec"]["containers"][0]
    assert container["securityContext"]["readOnlyRootFilesystem"] is True
    assert deployment["spec"]["template"]["spec"]["securityContext"]["runAsNonRoot"] is True
    egress_ports = {
        port["port"] for rule in policy["spec"]["egress"] for port in rule.get("ports", [])
    }
    # The default renders only DNS; the local-model case adds the model port and nothing else.
    expected = {53} if case == "default" else {53, 11434}
    assert egress_ports == expected


def test_the_local_model_values_switch_on_ollama_host() -> None:
    values = yaml.safe_load((CHART / "values.yaml").read_text(encoding="utf-8"))
    assert values["localModel"]["enabled"] is False
    deployment = (CHART / "templates" / "deployment.yaml").read_text(encoding="utf-8")
    assert "OLLAMA_HOST" in deployment.split("localModel.enabled", 1)[1]
