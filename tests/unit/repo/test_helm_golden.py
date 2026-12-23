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

from codekavach.config import Settings
from codekavach.config.endpoints import endpoint_problem
from codekavach.config.env_source import env_layer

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


def test_the_local_model_pod_has_a_provider_that_may_be_sent_to(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The rendered variables give provider ``ollama`` a permitted endpoint (#242)."""
    documents = _documents(_render(CASES["ingress-local-model"]))
    deployment = next(doc for doc in documents if doc["kind"] == "Deployment")
    container = deployment["spec"]["template"]["spec"]["containers"][0]
    env = {item["name"]: item["value"] for item in container["env"] if "value" in item}
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    layer, warnings = env_layer({name: value for name, value in env.items() if "__" in name})
    assert layer is not None
    assert warnings == []
    settings = Settings.model_validate(layer.data)
    provider = settings.llm.providers["ollama"]
    assert provider.effective_trust_tier.value == "private"
    assert endpoint_problem(provider, settings.privacy.egress.provider_host_allowlist) is None


def test_a_local_model_without_a_name_is_refused() -> None:
    helm = shutil.which("helm")
    if helm is None:
        pytest.skip("helm is not installed")
    args = [helm, "template", "x", str(CHART), "--set", "localModel.enabled=true"]
    result = subprocess.run(args, check=False, capture_output=True, text=True, timeout=120)
    assert result.returncode != 0
    assert "localModel.model is required" in result.stderr
