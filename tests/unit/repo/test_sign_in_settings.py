"""Every single sign-on setting can be given in each supported deployment, and stays in the server.

The list comes from the code: a new ``CODEKAVACH_GOOGLE_*`` or ``CODEKAVACH_OIDC_*`` variable fails
here until an operator can set it with Docker Compose and with Helm.
"""

from pathlib import Path

import pytest
import yaml

pytest.importorskip("fastapi")

from codekavach.config.env_source import RESERVED_ENV
from codekavach.server.auth import google, oidc
from codekavach.server.results import scan_env

ROOT = Path(__file__).resolve().parents[3]
VALUES = ROOT / "deploy" / "helm" / "codekavach" / "values.yaml"
COMPOSE = ("docker-compose.yml", "deploy/compose/docker-compose.yml")
SETTINGS = sorted(
    {
        value
        for module in (google, oidc)
        for name, value in vars(module).items()
        if name.endswith("_ENV") and isinstance(value, str)
    }
)
SECRETS = {google.CLIENT_SECRET_ENV, oidc.CLIENT_SECRET_ENV}

pytestmark = pytest.mark.unit


def test_the_code_names_the_settings_this_module_checks() -> None:
    assert len(SETTINGS) == 12
    assert set(SETTINGS) > SECRETS


@pytest.mark.parametrize("name", SETTINGS)
def test_the_setting_is_in_the_environment_example(name: str) -> None:
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert f"#{name}=" in text


@pytest.mark.parametrize("path", COMPOSE)
@pytest.mark.parametrize("name", SETTINGS)
def test_both_compose_files_pass_the_setting_to_the_server(path: str, name: str) -> None:
    services = yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))["services"]
    server = services.get("server") or services["codekavach"]
    assert server["environment"][name] == f"${{{name}:-}}"


@pytest.mark.parametrize("name", SETTINGS)
def test_the_chart_takes_plain_values_as_env_and_secrets_from_the_secret(name: str) -> None:
    values = yaml.safe_load(VALUES.read_text(encoding="utf-8"))
    from_secret = {item["name"]: item["optional"] for item in values["secrets"]["keys"]}
    if name in SECRETS:
        assert from_secret[name] is True
        assert name not in values["env"]
    else:
        assert values["env"][name] == ""


@pytest.mark.parametrize("name", SETTINGS)
def test_a_scan_never_sees_the_setting(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(name, "planted")
    monkeypatch.setenv(f"{name}_FILE", "/planted")
    seen = scan_env(tmp_path, "CODEKAVACH_SERVER_VAULT_PASSPHRASE")
    assert "planted" not in " ".join(seen.values())
    assert name in RESERVED_ENV  # documented in the generated variable reference
