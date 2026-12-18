"""The compose stack on the three images, deploy/compose/docker-compose.yml (E39-02)."""

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
COMPOSE = ROOT / "deploy" / "compose" / "docker-compose.yml"
# A documented plain value, not a secret: the first-start password, set in .env.
PLAIN_DEFAULTS = {"CODEKAVACH_ADMIN_PASSWORD"}
SECRETISH = re.compile(r"KEY|SECRET|PASSPHRASE|TOKEN|PASSWORD|CREDENTIAL")

pytestmark = pytest.mark.unit


def _compose() -> dict[str, Any]:
    data = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_no_default_in_the_file_is_a_secret_value() -> None:
    text = COMPOSE.read_text(encoding="utf-8")
    for name, default in re.findall(r"\$\{(\w+):-([^}]*)\}", text):
        if SECRETISH.search(name) and name not in PLAIN_DEFAULTS:
            assert default == "", f"{name} has a default value"
    for service in _compose()["services"].values():
        for name, value in (service.get("environment") or {}).items():
            if SECRETISH.search(name) and name not in PLAIN_DEFAULTS:
                assert value in ("", f"${{{name}:-}}") or re.fullmatch(r"\$\{\w+:-\}", value), name


def test_the_server_is_hardened_and_published_on_loopback() -> None:
    server = _compose()["services"]["server"]
    assert server["ports"][0].startswith("${CODEKAVACH_BIND:-127.0.0.1}:")
    assert server["read_only"] is True
    assert server["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in server["security_opt"]
    assert server["volumes"] == ["codekavach-data:/data"]


def test_one_off_scans_have_no_network_and_a_read_only_source() -> None:
    scan = _compose()["services"]["scan"]
    assert scan["profiles"] == ["scan"]
    assert scan["network_mode"] == "none"
    assert any(volume.endswith(":/src:ro") for volume in scan["volumes"])
    assert scan["environment"]["CODEKAVACH_PROFILE"] == "airgapped"


def test_the_local_model_refuses_cloud_tags_and_the_airgapped_network_is_internal() -> None:
    compose = _compose()
    ollama = compose["services"]["ollama"]
    assert ollama["profiles"] == ["local-llm"]
    assert ollama["environment"]["OLLAMA_NO_CLOUD"] == "1"
    assert "ports" not in ollama
    assert "INSIGHTS.md section 7" in COMPOSE.read_text(encoding="utf-8")
    assert compose["networks"]["airgap"]["internal"] is True
    assert compose["services"]["server-airgapped"]["networks"] == ["airgap"]


def test_every_named_volume_is_declared() -> None:
    compose = _compose()
    declared = set(compose["volumes"])
    for service in compose["services"].values():
        for volume in service.get("volumes", []):
            source = volume.split(":", 1)[0]
            if not source.startswith(("$", ".", "/")):
                assert source in declared, source


def test_the_hosted_terraform_is_marked_as_a_sketch() -> None:
    """deploy/hosted is a sketch (#288): the header says so and it pins no image tag."""
    text = (ROOT / "deploy" / "hosted" / "main.tf").read_text(encoding="utf-8")
    assert text.startswith("# SKETCH - NOT VALIDATED.")
    assert "readonlyRootFilesystem = true" in text
    assert "desired_count   = 1" in text
    assert ":latest" not in text
