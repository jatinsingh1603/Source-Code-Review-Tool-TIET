"""The compose stack, docker-compose.yml: one file, every profile usable (E39-02, #11, #242)."""

import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
import yaml

from codekavach.config import load_settings
from codekavach.config.endpoints import endpoint_problem
from codekavach.config.keys import DEFAULT_KEY_ENV
from codekavach.config.models.llm import BUILTIN_PROVIDERS, PRESETS

ROOT = Path(__file__).resolve().parents[3]
COMPOSE = ROOT / "docker-compose.yml"
ENV_EXAMPLE = ROOT / ".env.example"
HELM_VALUES = ROOT / "deploy" / "helm" / "codekavach" / "values.yaml"
ALLOWLIST = "CODEKAVACH_PRIVACY__EGRESS__PROVIDER_HOST_ALLOWLIST"
OLLAMA_VARIABLES = ("OLLAMA_HOST", "CODEKAVACH_OLLAMA_TRUST_TIER", ALLOWLIST)
# A switch whose name happens to contain a secret-like word.
PLAIN_SWITCHES = {"CODEKAVACH_FORCE_PASSWORD_CHANGE"}
SECRETISH = re.compile(r"KEY|SECRET|PASSPHRASE|TOKEN|PASSWORD|CREDENTIAL")

pytestmark = pytest.mark.unit


def _compose() -> dict[str, Any]:
    data = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_no_default_in_the_file_is_a_secret_value() -> None:
    text = COMPOSE.read_text(encoding="utf-8")
    for name, default in re.findall(r"\$\{(\w+):-([^}]*)\}", text):
        if SECRETISH.search(name) and name not in PLAIN_SWITCHES:
            assert default == "", f"{name} has a default value"
    for service in _compose()["services"].values():
        for name, value in (service.get("environment") or {}).items():
            if SECRETISH.search(name) and name not in PLAIN_SWITCHES:
                assert value in ("", f"${{{name}:-}}") or re.fullmatch(r"\$\{\w+:-\}", value), name


def test_the_server_is_hardened_and_published_on_loopback() -> None:
    server = _compose()["services"]["codekavach"]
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
    assert compose["services"]["codekavach-airgapped"]["networks"] == ["airgap"]


def test_every_named_volume_is_declared() -> None:
    compose = _compose()
    declared = set(compose["volumes"])
    for service in compose["services"].values():
        for volume in service.get("volumes", []):
            source = volume.split(":", 1)[0]
            if not source.startswith(("$", ".", "/")):
                assert source in declared, source


def test_there_is_one_compose_file() -> None:
    found = {
        path.relative_to(ROOT).as_posix()
        for pattern in ("docker-compose*.yml", "deploy/**/*compose*.yml")
        for path in ROOT.glob(pattern)
    }
    # The second one is an override of the first: it names the published image.
    assert found == {"docker-compose.yml", "deploy/docker/compose.ghcr.yml"}


def _tags_of_a_release() -> set[str]:
    """The fixed tags the Images workflow sets on every ``v*`` tag, without a manual run."""
    workflow = (ROOT / ".github" / "workflows" / "images.yml").read_text(encoding="utf-8")
    raw = re.findall(r"type=raw,value=([\w.-]+),enable=\$\{\{ (.*?) \}\}", workflow)
    return {tag for tag, when in raw if when == "startsWith(github.ref, 'refs/tags/v')"}


@pytest.mark.parametrize("name", ["deploy/docker/compose.ghcr.yml", "scripts/demo-docker.sh"])
def test_the_published_image_a_client_gets_by_default_is_the_newest_release(name: str) -> None:
    """A tag that only a manual run moves would hand out whatever was last published by hand."""
    text = (ROOT / name).read_text(encoding="utf-8")
    defaults = re.findall(r"\$\{CODEKAVACH_IMAGE:-(ghcr\.io/[^}]+)\}", text)
    assert defaults
    assert {image.rpartition(":")[2] for image in defaults} <= _tags_of_a_release()


def test_both_servers_are_built_from_the_checkout_and_hardened_alike() -> None:
    services = _compose()["services"]
    server, airgapped = services["codekavach"], services["codekavach-airgapped"]
    assert server["build"]["dockerfile"] == "deploy/docker/Dockerfile.server"
    for key in ("build", "image", "read_only", "cap_drop", "security_opt", "tmpfs"):
        assert airgapped[key] == server[key], key


def _networks(service: dict[str, Any]) -> set[str]:
    return set(service.get("networks") or ["default"])


def _names(service: str, definition: dict[str, Any], network: str) -> set[str]:
    networks = definition.get("networks")
    options = networks.get(network) if isinstance(networks, dict) else None
    return {service, *((options or {}).get("aliases", []))}


@pytest.mark.parametrize("server", ["codekavach", "codekavach-airgapped"])
def test_each_server_shares_a_network_with_a_model_server_of_the_name_it_uses(server: str) -> None:
    services = _compose()["services"]
    profile = (services[server].get("profiles") or ["local-llm"])[0]
    (network,) = _networks(services[server])
    host = urlsplit(services[server]["environment"]["OLLAMA_HOST"]).hostname
    reachable = {
        name
        for service, definition in services.items()
        if "ollama/ollama" in definition["image"] and definition["profiles"] == [profile]
        for name in (
            _names(service, definition, network) if network in _networks(definition) else ()
        )
    }
    assert host in reachable


@pytest.mark.parametrize("server", ["codekavach", "codekavach-airgapped"])
def test_the_compose_environment_gives_a_provider_the_profile_permits(
    server: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """With only a model named in .env, provider ``ollama`` may be sent to (#242)."""
    environment = _compose()["services"][server]["environment"]
    env = {name: _default(str(environment[name])) for name in OLLAMA_VARIABLES}
    env["CODEKAVACH_OLLAMA_MODEL"] = "qwen2.5-coder:7b"
    if profile := environment.get("CODEKAVACH_PROFILE"):
        env["CODEKAVACH_PROFILE"] = profile
    env["CODEKAVACH_HOME"] = str(tmp_path / "home")
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    overrides = {"llm": {"default_provider": "ollama"}}
    settings = load_settings(target=tmp_path, env=env, cli_overrides=overrides).settings
    provider = settings.llm.providers["ollama"]
    assert not provider.is_remote
    assert endpoint_problem(provider, settings.privacy.egress.provider_host_allowlist) is None


def _default(value: str) -> str:
    return re.sub(r"\$\{\w+:-([^}]*)\}", r"\1", value)


def test_only_the_proxy_joins_the_airgapped_network_to_another() -> None:
    services = _compose()["services"]
    on_airgap = {name for name, item in services.items() if "airgap" in _networks(item)}
    assert on_airgap == {"codekavach-airgapped", "ollama-airgapped", "airgapped-proxy"}
    for name in on_airgap - {"airgapped-proxy"}:
        assert _networks(services[name]) == {"airgap"}, name
        assert "ports" not in services[name], name
    proxy = services["airgapped-proxy"]
    assert proxy["command"][-2:] == ["--to", "codekavach-airgapped:8080"]
    assert proxy["ports"] == [
        "${CODEKAVACH_BIND:-127.0.0.1}:${CODEKAVACH_AIRGAPPED_PORT:-8081}:8080"
    ]
    assert proxy["read_only"] is True
    assert proxy["cap_drop"] == ["ALL"]


def test_images_from_elsewhere_are_pinned_by_digest() -> None:
    for name in ("ollama", "ollama-airgapped", "airgapped-proxy"):
        assert re.search(
            r":\d[\w.-]*@sha256:[0-9a-f]{64}\}$", _compose()["services"][name]["image"]
        )


def test_every_documented_provider_key_reaches_the_server_and_none_the_airgapped_one() -> None:
    services = _compose()["services"]
    documented = {name for names in DEFAULT_KEY_ENV.values() for name in names} - {"GH_TOKEN"}
    documented |= {
        preset.api_key.removeprefix("env:") for preset in PRESETS.values() if preset.api_key
    }
    documented |= {
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        *BUILTIN_PROVIDERS.values(),
    }
    server = services["codekavach"]["environment"]
    assert documented - {"OLLAMA_HOST"} <= {
        name for name, value in server.items() if value == f"${{{name}:-}}"
    }
    airgapped = services["codekavach-airgapped"]
    assert not (documented - {"OLLAMA_HOST"}) & set(airgapped["environment"])
    assert "env_file" not in airgapped


def test_the_chart_reads_the_same_provider_keys() -> None:
    values = yaml.safe_load(HELM_VALUES.read_text(encoding="utf-8"))
    chart = {item["name"] for item in values["secrets"]["keys"]}
    compose = _compose()["services"]["codekavach"]["environment"]
    keys = {name for name in compose if name.endswith(("_API_KEY", "_ACCESS_KEY", "_TOKEN"))}
    assert keys - chart == set()


def test_env_example_and_the_compose_file_name_the_same_variables() -> None:
    text = ENV_EXAMPLE.read_text(encoding="utf-8")
    documented = set(re.findall(r"^#?([A-Z][A-Z0-9_]+)=", text, re.MULTILINE))
    used = set(re.findall(r"\$\{(\w+)", COMPOSE.read_text(encoding="utf-8")))
    assert documented - used == set(), "documented in .env.example but read by no service"
    assert used - documented == set(), "read by docker-compose.yml but not in .env.example"


def test_further_providers_come_from_a_file_that_is_never_committed_or_built_in() -> None:
    (extra,) = _compose()["services"]["codekavach"]["env_file"]
    assert extra == {"path": ".env.providers", "required": False}
    # "environment" wins over "env_file", so a key written there would be silently emptied
    guide = (ROOT / "docs" / "guide" / "deploy.md").read_text(encoding="utf-8")
    assert "a key variable written in `.env.providers` is ignored" in guide
    for ignore in (".gitignore", ".dockerignore"):
        assert ".env.*" in (ROOT / ignore).read_text(encoding="utf-8").splitlines()


def test_ci_starts_every_long_running_profile() -> None:
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text("utf-8"))
    steps = workflow["jobs"]["docker"]["steps"]
    (smoke,) = [step for step in steps if "compose-smoke.sh" in str(step.get("run", ""))]
    (build,) = [step for step in steps if "build-push-action" in str(step.get("uses", ""))]
    assert build["with"]["load"] is True
    assert smoke["env"]["CODEKAVACH_IMAGE"] == build["with"]["tags"]
    script = (ROOT / "deploy" / "docker" / "compose-smoke.sh").read_text(encoding="utf-8")
    one_off = {"scan"}  # has no server to check
    for service in _compose()["services"].values():
        for profile in set(service.get("profiles", [])) - one_off:
            assert f"--profile {profile}" in script


def test_the_hosted_terraform_is_marked_as_a_sketch() -> None:
    """deploy/hosted is a sketch (#288): the header says so and it pins no image tag."""
    text = (ROOT / "deploy" / "hosted" / "main.tf").read_text(encoding="utf-8")
    assert text.startswith("# SKETCH - NOT VALIDATED.")
    assert "readonlyRootFilesystem = true" in text
    assert "desired_count   = 1" in text
    assert ":latest" not in text
